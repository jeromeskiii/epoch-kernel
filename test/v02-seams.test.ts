import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  asEpochId,
  asSessionId,
  asToolCallId,
  type ModelMessage,
} from '../src/types.ts'
import { Context } from '../src/kernel/context.ts'
import { SessionLedger } from '../src/ledger/session-log.ts'
import { HardPolicyEngine } from '../src/authority/policy.ts'
import { createDecisionPlugin, DeterministicDecisionProvider } from '../src/authority/decision.ts'
import { createContextProviderPlugin, TieredContextProvider } from '../src/runtime/context-filter.ts'
import { SeatbeltWorktreeSandboxProvider, SEATBELT_BIN } from '../src/runtime/sandbox.ts'
import { MissionEngine } from '../src/runtime/mission.ts'
import { InMemoryToolRegistry, runAgentTurn } from '../src/adapters/agent-loop.ts'
import { LlmReplayAdapter } from '../src/adapters/llm-replay.ts'

const CLI_ARTIFACT = resolve('lib/cli/main.js')

function createTempGitRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-v02-'))
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir })
  execFileSync('git', ['config', 'user.email', 'test@epoch.local'], { cwd: dir })
  execFileSync('git', ['config', 'user.name', 'Epoch Test'], { cwd: dir })
  writeFileSync(join(dir, 'app.txt'), 'v1\n', 'utf8')
  execFileSync('git', ['add', '.'], { cwd: dir })
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir })
  return dir
}

const seatbeltAvailable = process.platform === 'darwin' && existsSync(SEATBELT_BIN)

test('DeterministicDecisionProvider: contextual WARN/GATE rules & tool pre-execute enforcement', async () => {
  const dp = new DeterministicDecisionProvider()

  assert.equal(dp.evaluate({ category: 'file_mutation', targets: ['src/feature.ts'] }).action, 'ALLOW')
  assert.equal(dp.evaluate({ category: 'file_mutation', targets: ['src/authority/policy.ts'] }).action, 'WARN')
  assert.equal(dp.evaluate({ category: 'file_mutation', targets: ['tsconfig.json'] }).action, 'WARN')
  assert.equal(
    dp.evaluate({
      category: 'file_mutation',
      targets: ['src/authority/a.ts', 'src/kernel/b.ts', 'src/runtime/mission.ts'],
    }).action,
    'GATE',
  )
  assert.equal(
    dp.evaluate({
      category: 'file_mutation',
      targets: ['a/1.ts', 'b/2.ts', 'c/3.ts', 'd/4.ts', 'e/5.ts'],
    }).action,
    'GATE',
  )
  assert.equal(dp.evaluate({ category: 'shell', targets: [], argv: ['curl', 'https://example.com'] }).action, 'GATE')
  assert.equal(dp.evaluate({ category: 'shell', targets: [], argv: ['node', '-e', 'process.exit(0)'] }).action, 'GATE')

  // Plugin blocks GATE command inside agent-loop tools/pre-execute waterfall
  const ctx = new Context()
  ctx.mount(createDecisionPlugin(), {})
  const tools = new InMemoryToolRegistry()
  let executed = false
  tools.register({
    name: 'shell',
    description: 'run shell',
    mutating: false,
    parameters: { command: { type: 'string', required: true } },
    async execute() {
      executed = true
      return { ok: true }
    },
    render() {
      return [{ type: 'text', text: 'ok' }]
    },
  })
  const ledger = new SessionLedger({ epochId: asEpochId('ep-dec') })
  await runAgentTurn({
    ctx,
    sessionId: asSessionId('session-dec'),
    ledger,
    llm: new LlmReplayAdapter([
      { toolCalls: [{ name: 'shell', argumentsJson: '{"command":"curl https://example.com"}' }] },
      { text: 'blocked' },
    ]),
    tools,
    model: 'llm-replay',
    cwd: process.cwd(),
    userPrompt: 'fetch',
  })
  assert.equal(executed, false)
  const toolRes = ledger.events().find((e) => e.type === 'tool/result')
  assert.ok(toolRes)
  assert.equal((toolRes.payload as { isError: boolean }).isError, true)
  ctx.disposeAll()
})

test('TieredContextProvider: PIN, KEEP, COMPRESS (preserving stack traces), DISCARD, and I3 ledger preservation', async () => {
  const provider = new TieredContextProvider({ maxToolChars: 200, maxToolLines: 10, headLines: 2, tailLines: 2 })

  const pinMsg: ModelMessage = { role: 'user', content: [{ type: 'text', text: 'Active .suit/policy.yaml constraint' }] }
  const keepMsg: ModelMessage = { role: 'user', content: [{ type: 'text', text: 'Fix bug in src/app.ts' }] }
  const discardMsg: ModelMessage = { role: 'tool', content: [{ type: 'text', text: 'status: pending' }] }
  const longLines = [
    'start line 1',
    'start line 2',
    ...Array.from({ length: 25 }, (_, i) => `verbose build output line ${i}`),
    'AssertionError: expected 1 to equal 2',
    '    at test/app.test.ts:12:5',
    ...Array.from({ length: 15 }, (_, i) => `more noise ${i}`),
    'tail line 1',
    'exit code 1',
  ]
  const compressMsg: ModelMessage = {
    role: 'tool',
    toolCallId: asToolCallId('tc-log'),
    content: [{ type: 'text', text: longLines.join('\n') }],
  }

  assert.equal(provider.classify(pinMsg), 'PIN')
  assert.equal(provider.classify(keepMsg), 'KEEP')
  assert.equal(provider.classify(discardMsg), 'DISCARD')
  assert.equal(provider.classify(compressMsg), 'COMPRESS')

  const filtered = provider.filter([pinMsg, keepMsg, discardMsg, compressMsg])
  assert.equal(filtered.length, 3) // discardMsg dropped
  const compressedText = filtered[2]!.content[0]!.text
  assert.match(compressedText, /\[compressed: omitted \d+ lines\]/)
  assert.match(compressedText, /AssertionError: expected 1 to equal 2/)
  assert.match(compressedText, /at test\/app\.test\.ts:12:5/)
  assert.match(compressedText, /exit code 1/)

  // Hooked into agent-loop: filters messages sent to LLM while preserving full raw ledger (I3)
  const ctx = new Context()
  ctx.mount(createContextProviderPlugin(), { maxToolChars: 120, maxToolLines: 8, headLines: 2, tailLines: 2 })
  const tools = new InMemoryToolRegistry()
  tools.register({
    name: 'run_tests',
    description: 'run tests',
    mutating: false,
    parameters: {},
    async execute() {
      return longLines.join('\n')
    },
    render(_args, val) {
      return [{ type: 'text', text: String(val) }]
    },
  })

  let seenOnStep2: readonly ModelMessage[] = []
  const baseReplay = new LlmReplayAdapter([
    { toolCalls: [{ name: 'run_tests', argumentsJson: '{}' }] },
    { text: 'saw failure' },
  ])
  const spyLlm = {
    id: baseReplay.id,
    isSimulated: true,
    stream(req: Parameters<typeof baseReplay.stream>[0]) {
      seenOnStep2 = req.messages
      return baseReplay.stream(req)
    },
  }

  const ledger = new SessionLedger({ epochId: asEpochId('ep-ctx') })
  await runAgentTurn({
    ctx,
    sessionId: asSessionId('session-ctx'),
    ledger,
    llm: spyLlm,
    tools,
    model: 'llm-replay',
    cwd: process.cwd(),
    userPrompt: 'Run tests',
  })
  const sentToolMsg = seenOnStep2.find((m) => m.role === 'tool')
  assert.ok(sentToolMsg)
  assert.match(sentToolMsg.content[0]!.text, /\[compressed: omitted/)
  // Raw ledger still has full uncompressed tool/result (I3)
  const rawToolEv = ledger.events().find((e) => e.type === 'tool/result')
  assert.ok(rawToolEv)
  const rawText = (rawToolEv.payload as { content: Array<{ text: string }> }).content[0]!.text
  assert.equal(rawText, longLines.join('\n'))
  ctx.disposeAll()
})

test('Multi-mission concurrency: DecisionProvider tightening, APPLY_LOCK_HELD, stale lock recovery, and DRIFT_COLLISION', async () => {
  const repo = createTempGitRepo()
  try {
    const engine = new MissionEngine({
      repoRoot: repo,
      policy: new HardPolicyEngine(),
      decisionProvider: new DeterministicDecisionProvider({ maxTopLevelDirsWithoutGate: 3 }),
      sandboxProvider: new SeatbeltWorktreeSandboxProvider(),
    })

    const okVerifier = { status: 'SUPPORTED' as const, claimVerdict: 'SUPPORTED' as const, summary: 'ok', exitCode: 0 }
    const okAtt = {
      attestationId: 'att-ok',
      epochId: asEpochId('ep-c'),
      witnessId: 'epoch-witness',
      claimType: 'epoch-operator-proof',
      verdict: 'SUPPORTED' as const,
      evidenceRefs: [],
      artifactDigests: {},
      rewardDelta: 1.0,
      reason: 'ok',
      timestamp: new Date().toISOString(),
    }

    // 1. DecisionProvider tightens wide blast radius (3 dirs) from ALLOW -> GATE
    const sandboxOpts = seatbeltAvailable
      ? ({ requireOsSandbox: true, sandboxMode: 'seatbelt' } as const)
      : ({ requireOsSandbox: false, sandboxMode: 'worktree-only' } as const)
    const mWide = engine.create('wide refactor')
    await engine.start(mWide, sandboxOpts)
    for (const dir of ['a', 'b', 'c']) {
      mkdirSync(join(mWide.sandbox!.worktreePath, dir), { recursive: true })
      writeFileSync(join(mWide.sandbox!.worktreePath, dir, 'f.txt'), 'x\n', 'utf8')
    }
    const wideRes = await engine.verifyAndApply(mWide, {
      verifier: okVerifier,
      attestations: [okAtt],
      commitMessage: 'wide',
    })
    assert.equal(wideRes.applied, false)
    assert.equal(wideRes.state, 'BLOCKED')
    assert.ok(wideRes.requiredApproval)
    await engine.rollback(mWide)

    // 2. Concurrent missions m1 & m2 in disjoint worktrees
    const m1 = engine.create('mission 1')
    const m2 = engine.create('mission 2')
    await engine.start(m1, sandboxOpts)
    await engine.start(m2, sandboxOpts)
    assert.notEqual(m1.sandbox!.worktreePath, m2.sandbox!.worktreePath)

    writeFileSync(join(m1.sandbox!.worktreePath, 'm1.txt'), 'one\n', 'utf8')
    writeFileSync(join(m2.sandbox!.worktreePath, 'm2.txt'), 'two\n', 'utf8')

    // Active lock held by current live PID blocks m2 cleanly without deleting its worktree
    const lockPath = join(engine.ws.locksDir, 'apply.lock')
    writeFileSync(lockPath, JSON.stringify({ missionId: 'other', pid: process.pid, ts: new Date().toISOString() }), 'utf8')
    const contended = await engine.verifyAndApply(m2, {
      verifier: okVerifier,
      attestations: [okAtt],
      commitMessage: 'm2 blocked by lock',
    })
    assert.equal(contended.applied, false)
    assert.equal(contended.state, 'BLOCKED')
    assert.match(contended.reason, /APPLY_LOCK_HELD/)
    assert.equal(existsSync(m2.sandbox!.worktreePath), true)

    // Stale lock (dead PID) is reclaimed automatically so m1 commits atomically
    writeFileSync(lockPath, JSON.stringify({ missionId: 'crashed', pid: 999999, ts: new Date().toISOString() }), 'utf8')
    const m1Res = await engine.verifyAndApply(m1, {
      verifier: okVerifier,
      attestations: [okAtt],
      commitMessage: 'apply m1',
    })
    assert.equal(m1Res.applied, true)
    assert.equal(m1Res.state, 'COMPLETED')

    // Now m2 retries apply -> detects HEAD drift (DRIFT_COLLISION) and preserves worktree
    const m2Drift = await engine.verifyAndApply(m2, {
      verifier: okVerifier,
      attestations: [okAtt],
      commitMessage: 'apply m2',
    })
    assert.equal(m2Drift.applied, false)
    assert.equal(m2Drift.state, 'BLOCKED')
    assert.match(m2Drift.reason, /DRIFT_COLLISION/)
    assert.equal(existsSync(m2.sandbox!.worktreePath), true)
    await engine.rollback(m2)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

test('CLI v0.2: --dump-config includes decision & context plugins; rollout export emits JSONL from directory', () => {
  const cfg = JSON.parse(
    execFileSync('node', [CLI_ARTIFACT, '--profile', 'headless', '--dump-config'], { encoding: 'utf8' }),
  ) as { plugins: Array<{ id: string; plugin: string }> }
  const pluginNames = cfg.plugins.map((p) => p.plugin)
  assert.ok(pluginNames.includes('deterministic-decision'))
  assert.ok(pluginNames.includes('tiered-context'))

  const dir = mkdtempSync(join(tmpdir(), 'epoch-rollout-dir-'))
  try {
    const epochsDir = join(dir, 'epochs')
    mkdirSync(epochsDir, { recursive: true })
    for (const id of ['1', '2']) {
      const ledger = new SessionLedger({
        filePath: join(epochsDir, `session-${id}.v1.jsonl`),
        epochId: asEpochId(`ep-${id}`),
      })
      ledger.append('session/open', {
        sessionId: asSessionId(`session-${id}`),
        profile: 'headless',
        providerTarget: 'adapter-codex-cli',
        isSimulated: false,
      })
      ledger.append('user/message', {
        turn: 1,
        step: 1,
        content: [{ type: 'text', text: `task ${id}` }],
        source: { kind: 'user' },
      })
      ledger.append('assistant/message', {
        turn: 1,
        step: 1,
        content: [{ type: 'text', text: `done ${id}` }],
        toolCalls: [],
      })
    }

    const outFile = join(dir, 'trajectories.jsonl')
    const meta = JSON.parse(
      execFileSync('node', [CLI_ARTIFACT, 'rollout', 'export', epochsDir, '--out', outFile], { encoding: 'utf8' }),
    ) as { exported: number; format: string }
    assert.equal(meta.exported, 2)
    assert.equal(meta.format, 'jsonl')

    const lines = readFileSync(outFile, 'utf8').trim().split('\n')
    assert.equal(lines.length, 2)
    const r1 = JSON.parse(lines[0]!) as { schemaVersion: string; sessionId: string }
    const r2 = JSON.parse(lines[1]!) as { schemaVersion: string; sessionId: string }
    assert.equal(r1.schemaVersion, 'epoch-rollout/v1')
    assert.equal(r1.sessionId, 'session-1')
    assert.equal(r2.sessionId, 'session-2')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
