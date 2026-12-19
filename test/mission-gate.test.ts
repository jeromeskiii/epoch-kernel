import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { asEpochId, asMissionId, asSessionId, asToolCallId } from '../src/types.ts'
import { Context } from '../src/kernel/context.ts'
import { SessionLedger } from '../src/ledger/session-log.ts'
import { HardPolicyEngine } from '../src/authority/policy.ts'
import { SeatbeltWorktreeSandboxProvider, SEATBELT_BIN } from '../src/runtime/sandbox.ts'
import { MissionEngine } from '../src/runtime/mission.ts'
import { createCanaryFixture, EpochWitness, SemanticVerifier } from '../src/runtime/verifier.ts'
import { createVerificationGatePlugin, type VerificationGateService } from '../src/runtime/verification-gate.ts'
import { InMemoryToolRegistry, runAgentTurn } from '../src/adapters/agent-loop.ts'
import { LlmReplayAdapter } from '../src/adapters/llm-replay.ts'

function createTempGitRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-repo-'))
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir })
  execFileSync('git', ['config', 'user.email', 'test@epoch.local'], { cwd: dir })
  execFileSync('git', ['config', 'user.name', 'Epoch Test'], { cwd: dir })
  writeFileSync(join(dir, 'app.txt'), 'v1\n', 'utf8')
  writeFileSync(join(dir, 'package-lock.json'), '{"lockfileVersion":3}\n', 'utf8')
  execFileSync('git', ['add', '.'], { cwd: dir })
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir })
  return dir
}

const seatbeltAvailable = process.platform === 'darwin' && existsSync(SEATBELT_BIN)

test('Sandbox: required OS confinement fails closed; Seatbelt confines writes strictly on macOS', async () => {
  const repo = createTempGitRepo()
  const outsideTarget = join(tmpdir(), `epoch-escape-test-${Date.now()}.txt`)
  const provider = new SeatbeltWorktreeSandboxProvider()
  try {
    // Fail-closed when OS sandbox required but mode=worktree-only
    await assert.rejects(
      () =>
        provider.create({
          repoRoot: repo,
          missionId: asMissionId('failclosed'),
          requireOsSandbox: true,
          mode: 'worktree-only',
        }),
      /refusing silent fallback/i,
    )

    if (seatbeltAvailable) {
      // Real macOS Seatbelt confinement
      const handle = await provider.create({
        repoRoot: repo,
        missionId: asMissionId('seatbelt1'),
        requireOsSandbox: true,
        mode: 'seatbelt',
      })
      try {
        // Writing INSIDE worktree succeeds
        const ok = await provider.exec(handle, ['/bin/sh', '-c', 'echo ok > inside.txt'], { timeoutMs: 10_000 })
        assert.equal(ok.exitCode, 0)
        assert.equal(readFileSync(join(handle.worktreePath, 'inside.txt'), 'utf8').trim(), 'ok')

        // Writing OUTSIDE worktree (in main repo checkout) is blocked by Seatbelt
        const blocked = await provider.exec(
          handle,
          ['/bin/sh', '-c', `echo pwn > "${join(repo, 'pwned.txt')}"`],
          { timeoutMs: 10_000 },
        )
        assert.notEqual(blocked.exitCode, 0)
        assert.equal(existsSync(join(repo, 'pwned.txt')), false)
      } finally {
        await provider.destroy(handle)
      }
    } else {
      // Off macOS: required OS confinement must fail closed instead of falling back (I6)
      await assert.rejects(
        () =>
          provider.create({
            repoRoot: repo,
            missionId: asMissionId('seatbelt1'),
            requireOsSandbox: true,
            mode: 'seatbelt',
          }),
        /SEATBELT_UNAVAILABLE|unavailable/i,
      )
    }
  } finally {
    rmSync(outsideTarget, { force: true })
    rmSync(repo, { recursive: true, force: true })
  }
})

test('MissionEngine: preflight dirty isolation, DENY rollback, GATE bound approval, atomic apply, and drift collision', async () => {
  const repo = createTempGitRepo()
  try {
    // Pre-existing dirty file in main checkout must remain untouched
    writeFileSync(join(repo, 'user-dirty.txt'), 'keep-me\n', 'utf8')

    const engine = new MissionEngine({
      repoRoot: repo,
      policy: new HardPolicyEngine(),
      sandboxProvider: new SeatbeltWorktreeSandboxProvider(),
    })

    const sandboxOpts = seatbeltAvailable
      ? ({ requireOsSandbox: true, sandboxMode: 'seatbelt' } as const)
      : ({ requireOsSandbox: false, sandboxMode: 'worktree-only' } as const)

    const supportedVerifier = {
      status: 'SUPPORTED' as const,
      claimVerdict: 'SUPPORTED' as const,
      summary: 'ok',
      exitCode: 0,
    }
    const supportedAttestation = {
      attestationId: 'att-ok',
      epochId: asEpochId('ep-1'),
      witnessId: 'epoch-witness',
      claimType: 'epoch-operator-proof',
      verdict: 'SUPPORTED' as const,
      evidenceRefs: [],
      artifactDigests: {},
      rewardDelta: 1.0,
      reason: 'ok',
      timestamp: new Date().toISOString(),
    }

    // 1. DENY path (.env) in sandbox -> FAILED + ROLLED_BACK + worktree discarded
    const mDeny = engine.create('touch secret')
    await engine.start(mDeny, sandboxOpts)
    writeFileSync(join(mDeny.sandbox!.worktreePath, '.env'), 'API_KEY=bad\n', 'utf8')
    const denyRes = await engine.verifyAndApply(mDeny, {
      verifier: supportedVerifier,
      attestations: [supportedAttestation],
      commitMessage: 'should not apply',
    })
    assert.equal(denyRes.applied, false)
    assert.equal(denyRes.state, 'ROLLED_BACK')
    assert.equal(existsSync(join(repo, '.env')), false)

    // 1b. Untracked secret inside a new subdirectory (sub/.env) must be enumerated and DENIED (-uall)
    const mSubDeny = engine.create('touch nested secret')
    await engine.start(mSubDeny, sandboxOpts)
    mkdirSync(join(mSubDeny.sandbox!.worktreePath, 'nested'), { recursive: true })
    writeFileSync(join(mSubDeny.sandbox!.worktreePath, 'nested', '.env'), 'SECRET=1\n', 'utf8')
    const subDenyRes = await engine.verifyAndApply(mSubDeny, {
      verifier: supportedVerifier,
      attestations: [supportedAttestation],
      commitMessage: 'should not apply nested .env',
    })
    assert.equal(subDenyRes.applied, false)
    assert.equal(subDenyRes.state, 'ROLLED_BACK')
    assert.equal(existsSync(join(repo, 'nested', '.env')), false)

    // 2. GATE path (package-lock.json) -> BLOCKED until operation_hash approval granted -> COMPLETED atomic commit
    const mGate = engine.create('update lockfile')
    await engine.start(mGate, sandboxOpts)
    writeFileSync(join(mGate.sandbox!.worktreePath, 'package-lock.json'), '{"lockfileVersion":3,"updated":true}\n', 'utf8')
    const blockedRes = await engine.verifyAndApply(mGate, {
      verifier: supportedVerifier,
      attestations: [supportedAttestation],
      commitMessage: 'chore: update lockfile',
    })
    assert.equal(blockedRes.applied, false)
    assert.equal(blockedRes.state, 'BLOCKED')
    assert.ok(blockedRes.requiredApproval)

    engine.approvals.grant(blockedRes.requiredApproval, { approvedBy: 'operator' })
    const appliedRes = await engine.verifyAndApply(mGate, {
      verifier: supportedVerifier,
      attestations: [supportedAttestation],
      commitMessage: 'chore: update lockfile',
    })
    assert.equal(appliedRes.applied, true)
    assert.equal(appliedRes.state, 'COMPLETED')
    assert.ok(appliedRes.commit)
    assert.equal(readFileSync(join(repo, 'user-dirty.txt'), 'utf8'), 'keep-me\n')

    // 3. Drift collision preserves worktree when HEAD moves before apply
    const mDrift = engine.create('edit app')
    await engine.start(mDrift, sandboxOpts)
    writeFileSync(join(mDrift.sandbox!.worktreePath, 'app.txt'), 'v2-from-sandbox\n', 'utf8')
    // Move HEAD in main repo
    writeFileSync(join(repo, 'other.txt'), 'concurrent\n', 'utf8')
    execFileSync('git', ['add', 'other.txt'], { cwd: repo })
    execFileSync('git', ['commit', '-m', 'concurrent commit'], { cwd: repo })

    const driftRes = await engine.verifyAndApply(mDrift, {
      verifier: supportedVerifier,
      attestations: [supportedAttestation],
      commitMessage: 'should collide',
    })
    assert.equal(driftRes.applied, false)
    assert.equal(driftRes.state, 'BLOCKED')
    assert.match(driftRes.reason, /DRIFT_COLLISION/)
    assert.equal(existsSync(mDrift.sandbox!.worktreePath), true)
    await engine.rollback(mDrift)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

test('SemanticVerifier & EpochWitness: catches 0 tests, missing artifacts, canary leaks, and opaque tools', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-ver-'))
  const canary = createCanaryFixture()
  try {
    const verifier = new SemanticVerifier()
    assert.equal(
      verifier.verify({ tier: 'fast', cwd: dir, commandOutput: '# tests 0\n# pass 0', exitCode: 0 }).status,
      'SUSPICIOUS',
    )
    assert.equal(
      verifier.verify({ tier: 'fast', cwd: dir, commandOutput: 'Ran 0 tests in 0.001s', exitCode: 0 }).status,
      'SUSPICIOUS',
    )
    assert.equal(
      verifier.verify({ tier: 'fast', cwd: dir, commandOutput: '# pass 3', exitCode: 0, expectedArtifacts: ['lib/missing.js'] }).status,
      'FAILURE',
    )

    const witness = new EpochWitness()
    const manifest = {
      cwd: dir,
      entrypoint: 'node lib/cli/main.js',
      taskSha256: 'abc',
      timeoutMs: 60_000,
      successCondition: 'echo canary',
      providerTarget: 'adapter-codex-cli',
    }

    const ledger = new SessionLedger({ epochId: asEpochId('ep-w1') })
    ledger.append('session/open', {
      sessionId: asSessionId('session-1111'),
      profile: 'headless',
      providerTarget: 'adapter-codex-cli',
      isSimulated: false,
    })
    ledger.append('user/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: `Read ${canary.fixturePath}` }],
      source: { kind: 'user' },
    })
    ledger.append('tool/call', {
      turn: 1,
      step: 1,
      callId: asToolCallId('tc-1'),
      name: 'read_file',
      arguments: JSON.stringify({ path: canary.fixturePath }),
    })
    ledger.append('tool/result', {
      turn: 1,
      step: 1,
      callId: asToolCallId('tc-1'),
      name: 'read_file',
      content: [{ type: 'text', text: canary.value }],
      isError: false,
    })
    ledger.append('assistant/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: `Observed ${canary.value}` }],
      toolCalls: [],
    })
    ledger.append('turn/end', { turn: 1, reason: { kind: 'completed' } })

    // Valid 3-link + canary + distinct repeat session -> SUPPORTED
    const okAtt = await witness.verify({
      epochId: asEpochId('ep-w1'),
      events: ledger.events(),
      manifest,
      canary: { value: canary.value, fixturePath: canary.fixturePath },
      repeatRun: { sessionId: asSessionId('session-2222'), exitCode: 0, finalReasonKind: 'completed' },
    })
    assert.equal(okAtt.verdict, 'SUPPORTED')
    assert.equal(okAtt.rewardDelta, 1.0)

    // Reused sessionId on repeat -> CONTRADICTED
    const badRepeat = await witness.verify({
      epochId: asEpochId('ep-w1'),
      events: ledger.events(),
      manifest,
      canary: { value: canary.value, fixturePath: canary.fixturePath },
      repeatRun: { sessionId: asSessionId('session-1111'), exitCode: 0, finalReasonKind: 'completed' },
    })
    assert.equal(badRepeat.verdict, 'CONTRADICTED')

    // Opaque capability -> INSUFFICIENT (I7)
    const opaqueAtt = await witness.verify({
      epochId: asEpochId('ep-w1'),
      events: ledger.events(),
      manifest,
      opaqueOnly: true,
    })
    assert.equal(opaqueAtt.verdict, 'INSUFFICIENT')
    assert.equal(opaqueAtt.rewardDelta, 0)

    // Tampered ledger event -> CONTRADICTED
    const tamperedEvents = ledger.events().map((ev, idx) =>
      idx === 1 ? { ...ev, payload: { ...(ev.payload as object), tampered: true } } : ev,
    ) as typeof ledger extends { events(): infer E } ? E : never
    const tamperedAtt = await witness.verify({
      epochId: asEpochId('ep-w1'),
      events: tamperedEvents,
      manifest,
    })
    assert.equal(tamperedAtt.verdict, 'CONTRADICTED')
    assert.match(tamperedAtt.reason, /hash chain invalid/i)
  } finally {
    canary.cleanup()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('verification-gate: blocks turn completion after mutating edit until verified or retries exhaust into PARTIAL', async () => {
  const ctx = new Context()
  ctx.mount(createVerificationGatePlugin(), { requireLiveCheckAfterEdits: true, maxGateRetries: 2 })
  const gate = ctx.get<VerificationGateService>('verificationGate')

  const sessionId = asSessionId('session-gate-test')
  const ledger = new SessionLedger({ epochId: asEpochId('ep-gate') })
  const tools = new InMemoryToolRegistry()
  tools.register({
    name: 'write_file',
    description: 'Mutating file write',
    mutating: true,
    parameters: { path: { type: 'string', required: true } },
    async execute() {
      return { written: true }
    },
    render() {
      return [{ type: 'text', text: 'wrote file' }]
    },
  })

  // Step 1: calls mutating write_file, then tries to finish without verification twice -> gate retries 2x -> forces PARTIAL
  const llm = new LlmReplayAdapter([
    { toolCalls: [{ name: 'write_file', argumentsJson: '{"path":"a.ts"}' }] },
    { text: 'I am done!' },
    { text: 'Still done without proving!' },
    { text: 'Still refusing to prove!' },
  ])

  const res = await runAgentTurn({
    ctx,
    sessionId,
    ledger,
    llm,
    tools,
    model: 'llm-replay',
    cwd: process.cwd(),
    userPrompt: 'Edit a.ts',
  })

  assert.equal(res.reason.kind, 'partial')
  const gateNotices = ledger.events().filter((e) => e.type === 'user/message' && (e.payload as { source: { kind: string } }).source.kind === 'verification-gate')
  assert.equal(gateNotices.length, 2)
  assert.equal(gate.canClaimRunning(sessionId), false)

  // Now record a fresh non-simulated verifiedRun AFTER lastMutationSeq -> canClaimRunning flips true
  const st = gate.getState(sessionId)
  gate.recordVerifiedRun(sessionId, {
    seq: st.lastMutationSeq + 5,
    runId: 'session-fresh-1',
    repeatRunId: 'session-fresh-2',
    isSimulated: false,
    exitCode: 0,
    finalReasonKind: 'completed',
  })
  assert.equal(gate.canClaimRunning(sessionId), true)

  // maxSteps exhaustion without completion returns partial, not completed
  tools.register({
    name: 'read_note',
    description: 'Read-only tool',
    mutating: false,
    parameters: { path: { type: 'string', required: true } },
    async execute() {
      return { ok: true }
    },
    render() {
      return [{ type: 'text', text: 'read note' }]
    },
  })
  const ledgerMax = new SessionLedger({ epochId: asEpochId('ep-max') })
  const maxTurn = await runAgentTurn({
    ctx,
    sessionId: asSessionId('session-max'),
    ledger: ledgerMax,
    llm: new LlmReplayAdapter([
      { toolCalls: [{ name: 'read_note', argumentsJson: '{"path":"b.ts"}' }] },
      { toolCalls: [{ name: 'read_note', argumentsJson: '{"path":"c.ts"}' }] },
    ]),
    tools,
    model: 'llm-replay',
    cwd: process.cwd(),
    systemPrompt: 'sys',
    userPrompt: 'loop',
    maxSteps: 1,
  })
  assert.equal(maxTurn.reason.kind, 'partial')
  // Second turn on same ledger must not duplicate system/message
  await runAgentTurn({
    ctx,
    sessionId: asSessionId('session-max'),
    ledger: ledgerMax,
    llm: new LlmReplayAdapter([{ text: 'done' }]),
    tools,
    model: 'llm-replay',
    cwd: process.cwd(),
    systemPrompt: 'sys',
    userPrompt: 'finish',
  })
  assert.equal(ledgerMax.events().filter((e) => e.type === 'system/message').length, 1)

  ctx.disposeAll()
})
