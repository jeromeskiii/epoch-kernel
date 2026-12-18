import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ApprovalStore, computeOperationHash, type OperationHashInput } from '../src/authority/approvals.ts'

test('ApprovalStore: operation_hash binds to content, single-use, and expires', () => {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-app-'))
  try {
    const store = new ApprovalStore(dir)
    const baseInput: OperationHashInput = {
      missionOrTxId: 'm-123',
      category: 'lockfile_edit',
      normalizedPathsOrArgv: ['package-lock.json'],
      stagedDiffSha256: 'diff-hash-v1',
      baselineCommit: 'commit-aaa',
    }

    const t0 = new Date('2026-12-18T10:00:00Z')
    const rec = store.grant(baseInput, { approvedBy: 'operator', ttlMs: 60_000, now: t0 })
    assert.equal(rec.operation_hash, computeOperationHash(baseInput))

    // Exact match valid before expiry
    assert.equal(store.verify(baseInput, new Date('2026-12-18T10:00:30Z')).valid, true)

    // Any 1-field drift invalidates approval automatically
    assert.equal(store.verify({ ...baseInput, stagedDiffSha256: 'diff-hash-v2' }, t0).valid, false)
    assert.equal(store.verify({ ...baseInput, baselineCommit: 'commit-bbb' }, t0).valid, false)
    assert.equal(store.verify({ ...baseInput, normalizedPathsOrArgv: ['yarn.lock'] }, t0).valid, false)

    // Expired approval rejected
    assert.equal(store.verify(baseInput, new Date('2026-12-18T10:02:00Z')).valid, false)

    // Single-use consumption
    const consumed = store.consume(baseInput, new Date('2026-12-18T10:00:45Z'))
    assert.ok(consumed.consumed_at)
    assert.equal(store.verify(baseInput, new Date('2026-12-18T10:00:46Z')).valid, false)
    assert.throws(() => store.consume(baseInput, new Date('2026-12-18T10:00:46Z')), /already consumed/i)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
