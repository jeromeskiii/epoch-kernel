#!/usr/bin/env node
// Single operator entrypoint (`epoch --profile <name> [--dump-config] [--json] ...`).
// Enforces bounded NDJSON projection (8 KiB string cap, 32 KiB line cap).

import { parseArgs } from 'node:util'
import { randomUUID } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import {
  asEpochId,
  asSessionId,
  type SessionEventMap,
  type TurnEndReason,
} from '../types.ts'
import { Context } from '../kernel/context.ts'
import { resolveProfile } from '../kernel/plugin-host.ts'
import { SessionLedger, verifyHashChain } from '../ledger/session-log.ts'
import { deriveRollout } from '../ledger/rollout.ts'
import { resolveRepoRoot } from '../authority/workspace.ts'
import { HardPolicyEngine } from '../authority/policy.ts'
import { SeatbeltWorktreeSandboxProvider } from '../runtime/sandbox.ts'
import { MissionEngine } from '../runtime/mission.ts'
import { createVerificationGatePlugin } from '../runtime/verification-gate.ts'
import { InMemoryToolRegistry, runAgentTurn } from '../adapters/agent-loop.ts'
import { LlmReplayAdapter, type ReplayTurnFixture } from '../adapters/llm-replay.ts'
import { CodexCliAgentAdapter } from '../adapters/codex-cli.ts'

const MAX_STRING_BYTES = 8192
const MAX_LINE_BYTES = 32768

function capString(value: string, maxBytes = MAX_STRING_BYTES): string {
  if (Buffer.byteLength(value, 'utf8') <= maxBytes) return value
  return value.slice(0, Math.max(0, maxBytes - 16)) + '…[truncated]'
}

function writeNdjson(record: Record<string, unknown>, isFinal = false): void {
  const sanitized: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(record)) {
    sanitized[k] = typeof v === 'string' && !isFinal ? capString(v) : v
  }
  let line = JSON.stringify(sanitized)
  if (!isFinal && Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
    line = JSON.stringify({ type: record['type'] ?? 'event', truncated: true })
  }
  process.stdout.write(line + '\n')
}

function printHelp(): void {
  process.stdout.write(
    [
      'epoch — Epoch Kernel operator CLI (v0.1)',
      '',
      'Usage:',
      '  epoch --profile <headless|replay> --dump-config',
      '  epoch --profile <headless|replay> --json [--fixture <file>] "<prompt>"',
      '  epoch --verify-ledger <session.v1.jsonl>',
      '  epoch --export-rollout <session.v1.jsonl>',
    ].join('\n') + '\n',
  )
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
      'verify-ledger': { type: 'string' },
      'export-rollout': { type: 'string' },
      timeout: { type: 'string', default: '60000' },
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
    const rollout = deriveRollout(ledger.events())
    process.stdout.write(JSON.stringify(rollout, null, 2) + '\n')
    return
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
    const ledger = new SessionLedger({ epochId: asEpochId(`epoch-${sessionId}`) })
    const ctx = new Context()
    ctx.mount(createVerificationGatePlugin(), { requireLiveCheckAfterEdits: true, maxGateRetries: 3 })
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

  // Live headless profile: isolated worktree + mandatory Seatbelt confinement + Codex CLI adapter
  const repoRoot = resolveRepoRoot(process.cwd())
  const sandboxProvider = new SeatbeltWorktreeSandboxProvider()
  const missionEngine = new MissionEngine({
    repoRoot,
    policy: new HardPolicyEngine(),
    sandboxProvider,
  })

  const mission = missionEngine.create(prompt)
  await missionEngine.start(mission, {
    requireOsSandbox: resolved.requireSandbox,
    sandboxMode: resolved.sandboxMode,
  })

  try {
    const adapter = new CodexCliAgentAdapter({ sandboxProvider })
    const run = await adapter.run({
      sandbox: mission.sandbox!,
      prompt,
      timeoutMs,
    })

    if (jsonMode) {
      writeNdjson({
        type: 'session',
        sessionId: run.sessionId,
        missionId: mission.missionId,
        profile: resolved.profile,
        providerTarget: run.providerTarget,
        isSimulated: run.isSimulated,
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

    await missionEngine.rollback(mission)
    if (run.exitCode !== 0 || run.finalReasonKind !== 'completed') {
      process.exit(run.exitCode || 1)
    }
  } catch (err) {
    await missionEngine.rollback(mission)
    throw err
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err)
  process.stderr.write(`epoch error: ${message}\n`)
  process.exit(1)
})
