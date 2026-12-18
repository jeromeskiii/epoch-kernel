// Single-use, time-bounded human approvals cryptographically bound to operation_hash.
// Changing the diff, normalized target/argv, category, or baseline_commit invalidates approval.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { HarnessError, type ApprovalRecord } from '../types.ts'
import { sha256Canonical } from '../ledger/canonical.ts'

export interface OperationHashInput {
  readonly missionOrTxId: string
  readonly category: string
  readonly normalizedPathsOrArgv: readonly string[]
  readonly stagedDiffSha256: string
  readonly baselineCommit: string
}

export function computeOperationHash(input: OperationHashInput): string {
  return sha256Canonical([
    input.missionOrTxId,
    input.category,
    [...input.normalizedPathsOrArgv],
    input.stagedDiffSha256,
    input.baselineCommit,
  ])
}

export class ApprovalStore {
  readonly approvalsDir: string

  constructor(approvalsDir: string) {
    this.approvalsDir = approvalsDir
    mkdirSync(this.approvalsDir, { recursive: true })
  }

  grant(
    input: OperationHashInput,
    opts: { approvedBy: string; ttlMs?: number; now?: Date },
  ): ApprovalRecord {
    const now = opts.now ?? new Date()
    const ttlMs = opts.ttlMs ?? 15 * 60_000
    const hash = computeOperationHash(input)
    const record: ApprovalRecord = {
      operation_hash: hash,
      mission_or_tx_id: input.missionOrTxId,
      category: input.category,
      normalized_targets: [...input.normalizedPathsOrArgv],
      staged_diff_sha256: input.stagedDiffSha256,
      baseline_commit: input.baselineCommit,
      approved_by: opts.approvedBy,
      created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + ttlMs).toISOString(),
      consumed_at: null,
    }
    writeFileSync(this.recordPath(hash), JSON.stringify(record, null, 2) + '\n', { encoding: 'utf8' })
    return record
  }

  verify(input: OperationHashInput, now = new Date()): { valid: true; record: ApprovalRecord } | { valid: false; reason: string } {
    const hash = computeOperationHash(input)
    const p = this.recordPath(hash)
    if (!existsSync(p)) {
      return { valid: false, reason: `No approval record matching operation_hash ${hash}` }
    }
    const record = JSON.parse(readFileSync(p, 'utf8')) as ApprovalRecord
    if (record.operation_hash !== hash) {
      return { valid: false, reason: 'Approval record operation_hash mismatch' }
    }
    if (record.consumed_at !== null) {
      return { valid: false, reason: `Approval ${hash} was already consumed at ${record.consumed_at}` }
    }
    if (now.getTime() > Date.parse(record.expires_at)) {
      return { valid: false, reason: `Approval ${hash} expired at ${record.expires_at}` }
    }
    return { valid: true, record }
  }

  consume(input: OperationHashInput, now = new Date()): ApprovalRecord {
    const check = this.verify(input, now)
    if (!check.valid) {
      throw new HarnessError('APPROVAL_INVALID', check.reason)
    }
    const updated: ApprovalRecord = {
      ...check.record,
      consumed_at: now.toISOString(),
    }
    writeFileSync(this.recordPath(updated.operation_hash), JSON.stringify(updated, null, 2) + '\n', {
      encoding: 'utf8',
    })
    return updated
  }

  private recordPath(hash: string): string {
    return join(this.approvalsDir, `${hash}.json`)
  }
}
