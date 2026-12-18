import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { asEpochId, asSessionId } from '../src/types.ts'
import { SessionLedger, verifyHashChain } from '../src/ledger/session-log.ts'

const CLI_ARTIFACT = resolve('lib/cli/main.js')

test('Artifact plane CLI: --dump-config, replay --json NDJSON, --verify-ledger, --export-rollout', () => {
  assert.equal(existsSync(CLI_ARTIFACT), true, 'lib/cli/main.js must be built via build:artifacts')

  // 1. --dump-config confirms real headless adapter vs replay adapter
  const headlessCfg = JSON.parse(
    execFileSync('node', [CLI_ARTIFACT, '--profile', 'headless', '--dump-config'], { encoding: 'utf8' }),
  ) as { providerTarget: string; isSimulated: boolean; sandboxMode: string }
  assert.equal(headlessCfg.providerTarget, 'adapter-codex-cli')
  assert.equal(headlessCfg.isSimulated, false)
  assert.equal(headlessCfg.sandboxMode, 'seatbelt')

  // 2. replay --json emits bounded NDJSON flagged isSimulated: true
  const replayOut = execFileSync('node', [CLI_ARTIFACT, '--profile', 'replay', '--json', 'smoke test'], {
    encoding: 'utf8',
  })
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line) as Record<string, unknown>)

  assert.equal(replayOut[0]!['type'], 'session')
  assert.equal(replayOut[0]!['isSimulated'], true)
  const finalEv = replayOut[replayOut.length - 1]!
  assert.equal(finalEv['type'], 'final')
  assert.equal((finalEv['reason'] as { kind: string }).kind, 'simulated')

  // 3. --verify-ledger & --export-rollout operate on compiled artifact
  const dir = mkdtempSync(join(tmpdir(), 'epoch-cli-'))
  try {
    const file = join(dir, 'session.v1.jsonl')
    const ledger = new SessionLedger({ filePath: file, epochId: asEpochId('ep-cli') })
    ledger.append('session/open', {
      sessionId: asSessionId('session-cli-1'),
      profile: 'headless',
      providerTarget: 'adapter-codex-cli',
      isSimulated: false,
    })
    ledger.append('user/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: 'hi' }],
      source: { kind: 'user' },
    })

    const verifyJson = JSON.parse(
      execFileSync('node', [CLI_ARTIFACT, '--verify-ledger', file], { encoding: 'utf8' }),
    ) as { valid: boolean; events: number }
    assert.equal(verifyJson.valid, true)
    assert.equal(verifyJson.events, 2)

    const rolloutJson = JSON.parse(
      execFileSync('node', [CLI_ARTIFACT, '--export-rollout', file], { encoding: 'utf8' }),
    ) as { schemaVersion: string; sessionId: string }
    assert.equal(rolloutJson.schemaVersion, 'epoch-rollout/v1')
    assert.equal(rolloutJson.sessionId, 'session-cli-1')

    // 4. replay --ledger persists hash-chained log & enforces 32 KiB NDJSON cap on multibyte final output
    const fixtureFile = join(dir, 'big-fixture.json')
    const replayLedgerFile = join(dir, 'replay.v1.jsonl')
    writeFileSync(fixtureFile, JSON.stringify([{ text: '🔥'.repeat(12_000) }]), 'utf8')
    const bigRaw = execFileSync(
      'node',
      [CLI_ARTIFACT, '--profile', 'replay', '--json', '--fixture', fixtureFile, '--ledger', replayLedgerFile, 'big'],
      { encoding: 'utf8' },
    ).trim()
    for (const line of bigRaw.split('\n')) {
      assert.ok(Buffer.byteLength(line, 'utf8') <= 32768, 'NDJSON line exceeded 32 KiB cap')
    }
    const persisted = SessionLedger.openReadOnly(replayLedgerFile)
    assert.equal(verifyHashChain(persisted.events()).valid, true)
    assert.ok(persisted.length >= 4)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
