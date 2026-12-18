#!/usr/bin/env node
// Single operator entrypoint (`epoch --profile <name> [--dump-config] [--json] ...`).
// Enforces bounded NDJSON projection (8 KiB non-final string cap, 32 KiB line cap).

import { parseArgs } from 'node:util'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  asEpochId,
  asMissionId,
  asSessionId,
  type SessionEventMap,
  type TurnEndReason,
  type VerificationManifest,
} from '../types.ts'
import { Context } from '../kernel/context.ts'
import { resolveProfile } from '../kernel/plugin-host.ts'
import { sha256Hex } from '../ledger/canonical.ts'
import { SessionLedger, verifyHashChain } from '../ledger/session-log.ts'
import { deriveRollout, type EpochRolloutRecord } from '../ledger/rollout.ts'
import { getWorkspacePaths, resolveRepoRoot } from '../authority/workspace.ts'
import { HardPolicyEngine, extractPolicyCandidates } from '../authority/policy.ts'
import { createDecisionPlugin, DeterministicDecisionProvider } from '../authority/decision.ts'
import { createContextProviderPlugin } from '../runtime/context-filter.ts'
import { resolveSandboxProvider, SeatbeltWorktreeSandboxProvider } from '../runtime/sandbox.ts'
import { MissionEngine } from '../runtime/mission.ts'
import { EpochWitness, SemanticVerifier } from '../runtime/verifier.ts'
import { createVerificationGatePlugin } from '../runtime/verification-gate.ts'
import { InMemoryToolRegistry, runAgentTurn } from '../adapters/agent-loop.ts'
import { LlmReplayAdapter, type ReplayTurnFixture } from '../adapters/llm-replay.ts'
import { CodexCliAgentAdapter } from '../adapters/codex-cli.ts'
import { runInstallCli } from './install-commands.ts'
import { runFirewallCli } from './firewall-commands.ts'
import { createToolFirewallPlugin } from '../runtime/tool-firewall.ts'
import { ApprovalStore } from '../authority/approvals.ts'
import { loadTransactionManifest } from '../install/transaction.ts'

const MAX_STRING_BYTES = 8192
const MAX_LINE_BYTES = 32768

function capString(value: string, maxBytes = MAX_STRING_BYTES): string {
  if (Buffer.byteLength(value, 'utf8') <= maxBytes) return value
  const suffix = '…[truncated]'
  const budget = Math.max(0, maxBytes - Buffer.byteLength(suffix, 'utf8'))
  let lo = 0
  let hi = value.length
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2)
    if (Buffer.byteLength(value.slice(0, mid), 'utf8') <= budget) lo = mid
    else hi = mid - 1
  }
  return value.slice(0, lo) + suffix
}

function writeNdjson(record: Record<string, unknown>, isFinal = false): void {
  const sanitized: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(record)) {
    sanitized[k] = typeof v === 'string' && !isFinal ? capString(v, MAX_STRING_BYTES) : v
  }
  let line = JSON.stringify(sanitized)
  if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
    if (typeof sanitized['text'] === 'string') {
      const overhead = Buffer.byteLength(JSON.stringify({ ...sanitized, text: '' }), 'utf8')
      sanitized['text'] = capString(sanitized['text'], Math.max(64, MAX_LINE_BYTES - overhead - 32))
      line = JSON.stringify(sanitized)
    }
    if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
      line = JSON.stringify({
        type: record['type'] ?? 'event',
        sessionId: record['sessionId'],
        reason: record['reason'],
        truncated: true,
      })
    }
  }
  process.stdout.write(line + '\n')
}

function printHelp(): void {
  process.stdout.write(
    [
      'epoch — Epoch Kernel operator CLI (v0.2)',
      '',
      'Usage:',
      '  epoch --profile <headless|replay> --dump-config',
      '  epoch --profile <headless|replay> --json [--fixture <file>] [--ledger <file>] "<prompt>"',
      '  epoch rollout export <ledger.jsonl|epochs-dir> [--out <file>] [--format jsonl|json]',
      '  epoch missions',
      '  epoch --verify-ledger <session.v1.jsonl>',
      '  epoch --export-rollout <session.v1.jsonl>',
      '  epoch plan <install|update> <module> [--source <dir>]',
      '  epoch install <module> [--source <dir>]',
      '  epoch update <module> [--source <dir>]',
      '  epoch uninstall <module>',
      '  epoch manifest validate <module-dir|module.yaml>',
      '  epoch registry | status | doctor',
      '  epoch cache [status|rebuild]',
      '  epoch verify [--fast|--full|--release]',
      '  epoch firewall preapprove <toolName> [argsJson]',
      '  epoch --approve <missionId|txId> [--operation-hash <sha256>]',
      '  epoch --apply <missionId> [--message "<commit message>"]',
      '  epoch --rollback <missionId>',
    ].join('\n') + '\n',
  )
}

function resolveDeniedPatterns(): string[] {
  try {
    const root = resolveRepoRoot(process.cwd())
    return new HardPolicyEngine({ policyFile: getWorkspacePaths(root).policyFile }).getDeniedPatterns()
  } catch {
    return new HardPolicyEngine().getDeniedPatterns()
  }
}

function collectLedgerFiles(targetPath: string): string[] {
  const st = statSync(targetPath)
  if (st.isDirectory()) {
    return readdirSync(targetPath)
      .filter((f) => f.endsWith('.jsonl'))
      .sort()
      .map((f) => join(targetPath, f))
  }
  return [targetPath]
}

function mountPolicyPlugin(ctx: Context, policy: HardPolicyEngine, boundaryRoot: string): void {
  ctx.provide('policy', policy)
  ctx.on('tools/pre-execute', async (req: unknown, next: unknown) => {
    const r = req as { name: string; args: Record<string, unknown> }
    const candidates = extractPolicyCandidates(r.args)
    if (candidates.paths.length > 0) {
      const op = r.name.includes('delete') || r.name.includes('remove')
        ? 'delete'
        : r.name.includes('write') || r.name.includes('edit')
          ? 'write'
          : 'read'
      const ev = policy.evaluateFileOperation({
        operation: op,
        paths: candidates.paths,
        cwd: boundaryRoot,
        boundaryRoot,
      })
      if (ev.action === 'DENY') return { allowed: false, reason: ev.reason, req: r }
    }
    if (candidates.command !== undefined) {
      const ev = policy.evaluateCommand({ rawCommand: candidates.command, cwd: boundaryRoot, boundaryRoot })
      if (ev.action === 'DENY') return { allowed: false, reason: ev.reason, req: r }
    }
    return (next as (req: unknown) => Promise<unknown>)(r)
  })
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    args: process.argv.slice(2),
    allowPositionals: true,
    strict: false,
    options: {
      profile: { type: 'string', default: 'headless' },
      'dump-config': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      fixture: { type: 'string' },
      ledger: { type: 'string' },
      'verify-ledger': { type: 'string' },
      'export-rollout': { type: 'string' },
      out: { type: 'string' },
      format: { type: 'string', default: 'jsonl' },
      missions: { type: 'boolean', default: false },
      approve: { type: 'string' },
      'operation-hash': { type: 'string' },
      apply: { type: 'string' },
      rollback: { type: 'string' },
      message: { type: 'string' },
      timeout: { type: 'string', default: '60000' },
      source: { type: 'string' },
      fast: { type: 'boolean', default: false },
      full: { type: 'boolean', default: false },
      release: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  })

  if (values['help']) {
    printHelp()
    return
  }

  if (typeof values['verify-ledger'] === 'string') {
    const ledger = SessionLedger.openReadOnly(values['verify-ledger'])
    const check = verifyHashChain(ledger.events())
    process.stdout.write(JSON.stringify({ valid: check.valid, events: ledger.length, headHash: ledger.head }) + '\n')
    if (!check.valid) process.exit(1)
    return
  }

  if (typeof values['export-rollout'] === 'string') {
    const ledger = SessionLedger.openReadOnly(values['export-rollout'])
    const rollout = deriveRollout(ledger.events(), { deniedPatterns: resolveDeniedPatterns() })
    process.stdout.write(JSON.stringify(rollout, null, 2) + '\n')
    return
  }

  // `epoch rollout export <file-or-dir> [--out <file>] [--format jsonl|json]`
  if (positionals[0] === 'rollout' && positionals[1] === 'export') {
    const targetPath = positionals[2]
    if (!targetPath || !existsSync(targetPath)) {
      throw new Error(`rollout export requires an existing ledger file or directory (got '${targetPath ?? ''}')`)
    }
    const deniedPatterns = resolveDeniedPatterns()
    const files = collectLedgerFiles(targetPath)
    const records: EpochRolloutRecord[] = files.map((file) => {
      const ledger = SessionLedger.openReadOnly(file)
      return deriveRollout(ledger.events(), { deniedPatterns })
    })
    const format = values['format'] === 'json' ? 'json' : 'jsonl'
    const output =
      format === 'json'
        ? JSON.stringify(records, null, 2) + '\n'
        : records.map((r) => JSON.stringify(r)).join('\n') + (records.length > 0 ? '\n' : '')
    if (typeof values['out'] === 'string') {
      mkdirSync(dirname(values['out']), { recursive: true })
      writeFileSync(values['out'], output, { encoding: 'utf8' })
      process.stdout.write(JSON.stringify({ exported: records.length, out: values['out'], format }) + '\n')
    } else {
      process.stdout.write(output)
    }
    return
  }

  // v0.3 installation-core commands (`plan/install/update/uninstall/manifest/registry/status/doctor/cache/verify`)
  if (await runInstallCli(positionals, values, process.cwd())) {
    return
  }

  // v0.4 tool-firewall operator commands (`firewall preapprove <tool> <argsJson>`)
  if (await runFirewallCli(positionals, values, process.cwd())) {
    return
  }

  // `epoch missions` / `epoch --missions`
  if (values['missions'] || (positionals.length === 1 && positionals[0] === 'missions')) {
    const repoRoot = resolveRepoRoot(process.cwd())
    const ws = getWorkspacePaths(repoRoot)
    const engine = new MissionEngine({
      repoRoot,
      policy: new HardPolicyEngine({ policyFile: ws.policyFile }),
      decisionProvider: new DeterministicDecisionProvider(),
      sandboxProvider: new SeatbeltWorktreeSandboxProvider(),
    })
    const summary = engine.listMissions().map((m) => ({
      missionId: m.missionId,
      state: m.state,
      goal: m.goal,
      worktreePath: m.sandbox?.worktreePath,
      appliedCommit: m.appliedCommit,
      blockReason: m.blockReason,
      updatedAt: m.updatedAt,
    }))
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n')
    return
  }

  if (typeof values['approve'] === 'string' || typeof values['apply'] === 'string' || typeof values['rollback'] === 'string') {
    const repoRoot = resolveRepoRoot(process.cwd())
    const ws = getWorkspacePaths(repoRoot)
    const engine = new MissionEngine({
      repoRoot,
      policy: new HardPolicyEngine({ policyFile: ws.policyFile }),
      decisionProvider: new DeterministicDecisionProvider(),
      sandboxProvider: new SeatbeltWorktreeSandboxProvider(),
    })

    if (typeof values['approve'] === 'string') {
      const approveId = values['approve']
      // Module transaction approvals: `epoch --approve tx-<id>` grants the bound operation_hash.
      if (!existsSync(join(ws.missionsDir, `${approveId}.json`))) {
        const tx = loadTransactionManifest(repoRoot, approveId)
        const approvals = new ApprovalStore(ws.approvalsDir)
        const txRecord = approvals.grant(tx.operationHashInput, { approvedBy: 'operator' })
        if (typeof values['operation-hash'] === 'string' && values['operation-hash'] !== txRecord.operation_hash) {
          throw new Error(`operation_hash mismatch: expected ${txRecord.operation_hash}, got ${values['operation-hash']}`)
        }
        process.stdout.write(
          JSON.stringify({
            txId: tx.txId,
            approved: true,
            operation_hash: txRecord.operation_hash,
            expires_at: txRecord.expires_at,
          }) + '\n',
        )
        return
      }
      const mission = engine.load(asMissionId(approveId))
      const inspection = engine.inspectSandboxDiff(mission)
      if (!inspection.requiredApproval) {
        process.stdout.write(JSON.stringify({ missionId: mission.missionId, approved: false, reason: 'Mission diff does not require approval' }) + '\n')
        return
      }
      const record = engine.approvals.grant(inspection.requiredApproval, { approvedBy: 'operator' })
      if (typeof values['operation-hash'] === 'string' && values['operation-hash'] !== record.operation_hash) {
        throw new Error(`operation_hash mismatch: expected ${record.operation_hash}, got ${values['operation-hash']}`)
      }
      process.stdout.write(JSON.stringify({ missionId: mission.missionId, approved: true, operation_hash: record.operation_hash, expires_at: record.expires_at }) + '\n')
      return
    }

    if (typeof values['apply'] === 'string') {
      const mission = engine.load(asMissionId(values['apply']))
      const res = await engine.verifyAndApply(mission, {
        verifier: { status: 'SUPPORTED', claimVerdict: 'SUPPORTED', summary: 'Operator approved apply', exitCode: 0 },
        attestations: [
          {
            attestationId: `att-${randomUUID().slice(0, 12)}`,
            epochId: asEpochId(`epoch-${mission.missionId}`),
            witnessId: 'epoch-witness',
            claimType: 'epoch-operator-proof',
            verdict: 'SUPPORTED',
            evidenceRefs: [],
            artifactDigests: {},
            rewardDelta: 1.0,
            reason: 'Operator re-apply after bound approval',
            timestamp: new Date().toISOString(),
          },
        ],
        commitMessage: typeof values['message'] === 'string' ? values['message'] : `epoch(${mission.missionId}): ${mission.goal.slice(0, 60)}`,
      })
      process.stdout.write(JSON.stringify(res, null, 2) + '\n')
      if (!res.applied) process.exit(1)
      return
    }

    if (typeof values['rollback'] === 'string') {
      const mission = engine.load(asMissionId(values['rollback']))
      const rolled = await engine.rollback(mission)
      process.stdout.write(JSON.stringify({ missionId: rolled.missionId, state: rolled.state }) + '\n')
      return
    }
  }

  const profileName = typeof values['profile'] === 'string' ? values['profile'] : 'headless'
  const resolved = resolveProfile(profileName)

  if (values['dump-config']) {
    process.stdout.write(JSON.stringify(resolved, null, 2) + '\n')
    return
  }

  const prompt = positionals.join(' ').trim()
  if (!prompt) {
    printHelp()
    process.exit(1)
  }

  const jsonMode = Boolean(values['json'])
  const timeoutMs = Number(values['timeout'] ?? 60_000)

  if (resolved.profile === 'replay') {
    const sessionId = asSessionId(`session-${randomUUID()}`)
    const ledgerPath = typeof values['ledger'] === 'string' ? values['ledger'] : null
    const ledger = new SessionLedger({ filePath: ledgerPath, epochId: asEpochId(`epoch-${sessionId}`) })
    const ctx = new Context()
    const gateCfg = resolved.plugins.find((p) => p.id === 'verification-gate')?.config ?? {}
    ctx.mount(createVerificationGatePlugin(), {
      requireLiveCheckAfterEdits: Boolean(gateCfg['requireLiveCheckAfterEdits'] ?? true),
      maxGateRetries: Number(gateCfg['maxGateRetries'] ?? 3),
    })
    let replayApprovals: ApprovalStore | undefined
    try {
      replayApprovals = new ApprovalStore(getWorkspacePaths(resolveRepoRoot(process.cwd())).approvalsDir)
    } catch {
      replayApprovals = undefined
    }
    ctx.mount(createToolFirewallPlugin(), {
      policy: new HardPolicyEngine(),
      decisionProvider: new DeterministicDecisionProvider(),
      approvals: replayApprovals,
      ledger,
      boundaryRoot: process.cwd(),
    })
    ctx.mount(createContextProviderPlugin(), {})
    const tools = new InMemoryToolRegistry()

    const fixturePath = typeof values['fixture'] === 'string' ? values['fixture'] : ''
    const turns: ReplayTurnFixture[] =
      fixturePath && existsSync(fixturePath)
        ? (JSON.parse(readFileSync(fixturePath, 'utf8')) as ReplayTurnFixture[])
        : [{ text: `SIMULATED replay response for: ${prompt}` }]
    const llm = new LlmReplayAdapter(turns)

    ledger.append('session/open', {
      sessionId,
      profile: resolved.profile,
      providerTarget: resolved.providerTarget,
      isSimulated: true,
    })

    if (jsonMode) {
      writeNdjson({
        type: 'session',
        sessionId,
        profile: resolved.profile,
        providerTarget: resolved.providerTarget,
        isSimulated: true,
      })
    }

    const res = await runAgentTurn({
      ctx,
      sessionId,
      ledger,
      llm,
      tools,
      model: 'llm-replay',
      cwd: process.cwd(),
      userPrompt: prompt,
    })

    if (jsonMode) {
      for (const ev of ledger.events()) {
        if (ev.type === 'tool/call') {
          const p = ev.payload as SessionEventMap['tool/call']
          writeNdjson({ type: 'tool_call', callId: p.callId, name: p.name, arguments: p.arguments })
        } else if (ev.type === 'tool/result') {
          const p = ev.payload as SessionEventMap['tool/result']
          writeNdjson({ type: 'tool_result', callId: p.callId, name: p.name, isError: p.isError })
        }
      }
      writeNdjson(
        {
          type: 'final',
          sessionId,
          isSimulated: true,
          reason: res.reason,
          text: res.finalText,
        },
        true,
      )
    } else {
      process.stdout.write(res.finalText + '\n')
    }
    ctx.disposeAll()
    return
  }

  // Live headless profile: isolated worktree + mandatory Seatbelt confinement + Codex CLI + Witness & MissionEngine
  const repoRoot = resolveRepoRoot(process.cwd())
  const ws = getWorkspacePaths(repoRoot)
  const policy = new HardPolicyEngine({ policyFile: ws.policyFile })
  const decisionProvider = new DeterministicDecisionProvider()
  const sandboxProvider = resolveSandboxProvider(resolved.sandboxProvider)
  const missionEngine = new MissionEngine({
    repoRoot,
    policy,
    decisionProvider,
    sandboxProvider,
  })

  const ctx = new Context()
  const gateCfg = resolved.plugins.find((p) => p.id === 'verification-gate')?.config ?? {}
  ctx.mount(createVerificationGatePlugin(), {
    requireLiveCheckAfterEdits: Boolean(gateCfg['requireLiveCheckAfterEdits'] ?? true),
    maxGateRetries: Number(gateCfg['maxGateRetries'] ?? 3),
  })
  const witnessCfg = resolved.plugins.find((p) => p.id === 'witness')?.config ?? {}
  const verifier = new SemanticVerifier()
  const witness = new EpochWitness({
    supported: typeof witnessCfg['rewardSupported'] === 'number' ? witnessCfg['rewardSupported'] : 1.0,
    contradicted: typeof witnessCfg['rewardContradicted'] === 'number' ? witnessCfg['rewardContradicted'] : -1.0,
  })
  ctx.provide('verifier', verifier)
  ctx.provide('witness', witness)
  mountPolicyPlugin(ctx, policy, repoRoot)
  ctx.mount(createDecisionPlugin(), {})
  ctx.mount(createContextProviderPlugin(), {})

  const mission = missionEngine.create(prompt)
  await missionEngine.start(mission, {
    requireOsSandbox: resolved.requireSandbox,
    sandboxMode: resolved.sandboxMode,
  })

  const sessionId = asSessionId(`session-${randomUUID()}`)
  const ledgerPath =
    typeof values['ledger'] === 'string'
      ? values['ledger']
      : join(missionEngine.ws.epochsDir, `${sessionId}.v1.jsonl`)
  const ledger = new SessionLedger({ filePath: ledgerPath, epochId: asEpochId(`epoch-${sessionId}`) })

  try {
    const adapter = new CodexCliAgentAdapter({ sandboxProvider })
    const run = await adapter.run({
      sandbox: mission.sandbox!,
      prompt,
      timeoutMs,
      ledger,
      sessionId,
    })

    const inspection = missionEngine.inspectSandboxDiff(mission)
    const manifest: VerificationManifest = {
      cwd: mission.sandbox!.worktreePath,
      entrypoint: 'epoch --profile headless --json',
      taskSha256: sha256Hex(prompt),
      timeoutMs,
      successCondition: 'exit 0 and completed',
      providerTarget: run.providerTarget,
    }
    const verifierResult = verifier.verify({
      tier: 'fast',
      cwd: mission.sandbox!.worktreePath,
      commandOutput: run.outputText,
      exitCode: run.exitCode,
    })
    const attestation = await witness.verify({
      epochId: ledger.epochId,
      events: ledger.events(),
      manifest,
    })

    ledger.append('epoch/verified', {
      verifiedRun: {
        seq: ledger.length,
        runId: run.sessionId,
        isSimulated: run.isSimulated,
        exitCode: run.exitCode,
        finalReasonKind: run.finalReasonKind,
      },
    })
    ledger.append('epoch/attested', { attestation })
    ledger.append('epoch/sealed', {
      terminalVerdict: attestation.verdict,
      totalReward: attestation.rewardDelta,
    })

    let missionOutcome: { applied: boolean; state: string; commit?: string; reason: string; requiredApproval?: unknown }
    if (inspection.allTouched.length > 0) {
      missionOutcome = await missionEngine.verifyAndApply(mission, {
        verifier: verifierResult,
        attestations: [attestation],
        commitMessage: `epoch(${mission.missionId}): ${prompt.slice(0, 60)}`,
      })
    } else {
      await missionEngine.rollback(mission)
      missionOutcome = { applied: false, state: mission.state, reason: 'No sandbox file changes to apply' }
    }

    if (jsonMode) {
      writeNdjson({
        type: 'session',
        sessionId: run.sessionId,
        missionId: mission.missionId,
        profile: resolved.profile,
        providerTarget: run.providerTarget,
        isSimulated: run.isSimulated,
        ledgerPath,
      })
      for (const ev of run.events) {
        if (ev.type === 'tool/call') {
          const p = ev.payload as SessionEventMap['tool/call']
          writeNdjson({ type: 'tool_call', callId: p.callId, name: p.name, arguments: p.arguments })
        } else if (ev.type === 'tool/result') {
          const p = ev.payload as SessionEventMap['tool/result']
          writeNdjson({
            type: 'tool_result',
            callId: p.callId,
            name: p.name,
            isError: p.isError,
            text: p.content.map((c) => c.text).join('\n'),
          })
        }
      }
      writeNdjson({
        type: 'epoch',
        missionId: mission.missionId,
        state: missionOutcome.state,
        applied: missionOutcome.applied,
        commit: missionOutcome.commit,
        verdict: attestation.verdict,
        requiredApproval: missionOutcome.requiredApproval,
        ledgerPath,
      })
      const reason: TurnEndReason =
        run.finalReasonKind === 'completed'
          ? { kind: 'completed' }
          : { kind: 'error', code: 'ADAPTER_FAILED', message: `exit ${run.exitCode}` }
      writeNdjson(
        {
          type: 'final',
          sessionId: run.sessionId,
          missionId: mission.missionId,
          isSimulated: run.isSimulated,
          reason,
          exitCode: run.exitCode,
          text: run.outputText,
        },
        true,
      )
    } else {
      process.stdout.write(run.outputText + '\n')
    }

    ctx.disposeAll()
    if (run.exitCode !== 0 || run.finalReasonKind !== 'completed' || missionOutcome.state === 'ROLLED_BACK' && inspection.allTouched.length > 0) {
      process.exit(run.exitCode || 1)
    }
  } catch (err) {
    ctx.disposeAll()
    await missionEngine.rollback(mission)
    throw err
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err)
  process.stderr.write(`epoch error: ${message}\n`)
  process.exit(1)
})
