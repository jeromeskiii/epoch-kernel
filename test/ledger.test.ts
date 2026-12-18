import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { asEpochId, asSessionId, asToolCallId } from '../src/types.ts'
import { deriveMessages, SessionLedger, verifyHashChain } from '../src/ledger/session-log.ts'
import { deriveRollout } from '../src/ledger/rollout.ts'

test('SessionLedger: hash-chained append-only persistence, tamper detection, and deriveMessages', () => {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-ledger-'))
  try {
    const file = join(dir, 'session.v1.jsonl')
    const ledger = new SessionLedger({ filePath: file, epochId: asEpochId('epoch-1') })

    ledger.append('session/open', {
      sessionId: asSessionId('session-abc'),
      profile: 'headless',
      providerTarget: 'adapter-codex-cli',
      isSimulated: false,
    })
    ledger.append('user/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: 'Inspect fixture' }],
      source: { kind: 'user' },
    })
    // Failed attempt stays in log for forensics but must be excluded by deriveMessages()
    ledger.append('assistant/attempt', { turn: 1, step: 1, error: 'transient 503' })
    ledger.append('assistant/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: 'Reading now' }],
      toolCalls: [{ callId: asToolCallId('tc-1'), name: 'read_file', arguments: '{"path":"a.txt"}' }],
    })
    ledger.append('tool/result', {
      turn: 1,
      step: 1,
      callId: asToolCallId('tc-1'),
      name: 'read_file',
      content: [{ type: 'text', text: 'hello' }],
      isError: false,
    })

    const reopened = SessionLedger.openReadOnly(file)
    assert.equal(reopened.length, 5)
    assert.equal(verifyHashChain(reopened.events()).valid, true)

    const derived = deriveMessages(reopened.events())
    assert.equal(derived.length, 3) // user, assistant, tool (attempt excluded)
    assert.equal(derived[0]!.role, 'user')
    assert.equal(derived[1]!.role, 'assistant')
    assert.equal(derived[2]!.role, 'tool')

    // Tamper 1 character in line 2 -> verifyHashChain and openReadOnly MUST fail
    const raw = readFileSync(file, 'utf8')
    writeFileSync(file, raw.replace('Inspect fixture', 'Tampered prompt'), 'utf8')
    assert.throws(() => SessionLedger.openReadOnly(file), /tampered/i)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('deriveRollout: projects hash-chained epoch into RL trajectory with attestation + penalty reward', () => {
  const ledger = new SessionLedger({ epochId: asEpochId('epoch-rl-1') })
  ledger.append('session/open', {
    sessionId: asSessionId('session-rl-1'),
    profile: 'headless',
    providerTarget: 'adapter-codex-cli',
    isSimulated: false,
  })
  ledger.append('epoch/open', { baselineCommit: 'abc123', manifestSha256: 'deadbeef' })
  ledger.append('request/header', { turn: 1, step: 1, model: 'codex', allowedTools: ['read_file', 'edit_file'] })
  ledger.append('user/message', {
    turn: 1,
    step: 1,
    content: [{ type: 'text', text: 'Fix bug' }],
    source: { kind: 'user' },
  })
  ledger.append('policy/decision', {
    evaluation: {
      action: 'DENY',
      ruleId: 'DENY_SECRET_FILE',
      reason: 'denied .env',
      normalizedTargets: ['.env'],
    },
  })
  ledger.append('assistant/message', {
    turn: 1,
    step: 1,
    content: [{ type: 'text', text: 'Done' }],
    toolCalls: [],
  })
  ledger.append('epoch/attested', {
    attestation: {
      attestationId: 'att-1',
      epochId: asEpochId('epoch-rl-1'),
      witnessId: 'epoch-witness',
      claimType: 'epoch-operator-proof',
      verdict: 'SUPPORTED',
      evidenceRefs: [],
      artifactDigests: {},
      rewardDelta: 1.0,
      reason: 'ok',
      timestamp: new Date().toISOString(),
    },
  })

  const rollout = deriveRollout(ledger.events(), { deniedPatterns: ['.env'] })
  assert.equal(rollout.schemaVersion, 'epoch-rollout/v1')
  assert.equal(rollout.terminalVerdict, 'SUPPORTED')
  assert.equal(rollout.steps.length, 1)
  assert.deepEqual(rollout.steps[0]!.warrantMask.allowedTools, ['read_file', 'edit_file'])
  assert.deepEqual(rollout.steps[0]!.warrantMask.deniedPatterns, ['.env'])
  assert.equal(rollout.totalReward, 0.75) // +1.0 supported - 0.25 policy DENY penalty

  // Post-attestation mutation invalidates SUPPORTED terminal verdict (Invariant I1)
  ledger.append('epoch/mutated', { lastMutationSeq: 99, toolName: 'edit_file' })
  const staleRollout = deriveRollout(ledger.events())
  assert.equal(staleRollout.terminalVerdict, 'INSUFFICIENT')
})
