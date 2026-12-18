// Mission Engine: explicit state machine, Git preflight baseline, completion lock (I4),
// boundary diff policy inspection, repository apply lock, drift re-check, and atomic apply/rollback.

import { execFileSync } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import {
  asMissionId,
  HarnessError,
  type MissionId,
  type PolicyEvaluation,
  type ProofAttestation,
  type SandboxHandle,
  type SandboxProvider,
  type VerifierResult,
} from '../types.ts'
import { sha256Hex } from '../ledger/canonical.ts'
import { ApprovalStore, type OperationHashInput } from '../authority/approvals.ts'
import { HardPolicyEngine } from '../authority/policy.ts'
import { ensureSuitLayout, getWorkspacePaths, type WorkspacePaths } from '../authority/workspace.ts'

export type MissionState =
  | 'CREATED'
  | 'PREFLIGHT'
  | 'ACTIVE'
  | 'VERIFYING'
  | 'COMPLETED'
  | 'BLOCKED'
  | 'FAILED'
  | 'ROLLING_BACK'
  | 'ROLLED_BACK'
  | 'ABORTED'

export interface PreflightBaseline {
  branch: string
  headCommit: string
  staged: string[]
  unstaged: string[]
  untracked: string[]
  timestamp: string
}

export interface MissionDiffInspection {
  added: string[]
  modified: string[]
  deleted: string[]
  allTouched: string[]
  diffText: string
  diffSha256: string
  diffLineCount: number
  policy: PolicyEvaluation
  requiredApproval?: OperationHashInput
}

export interface MissionRecord {
  missionId: MissionId
  state: MissionState
  goal: string
  createdAt: string
  updatedAt: string
  baseline?: PreflightBaseline
  sandbox?: SandboxHandle
  appliedCommit?: string
  blockReason?: string
  failReason?: string
}

const VALID_TRANSITIONS: Record<MissionState, readonly MissionState[]> = {
  CREATED: ['PREFLIGHT', 'ABORTED'],
  PREFLIGHT: ['ACTIVE', 'BLOCKED', 'FAILED', 'ABORTED'],
  ACTIVE: ['VERIFYING', 'BLOCKED', 'FAILED', 'ROLLING_BACK', 'ABORTED'],
  VERIFYING: ['COMPLETED', 'BLOCKED', 'FAILED', 'ROLLING_BACK', 'ACTIVE'],
  COMPLETED: [],
  BLOCKED: ['ACTIVE', 'VERIFYING', 'ROLLING_BACK', 'ABORTED'],
  FAILED: ['ROLLING_BACK'],
  ROLLING_BACK: ['ROLLED_BACK', 'FAILED'],
  ROLLED_BACK: [],
  ABORTED: [],
}

export function capturePreflightBaseline(repoRoot: string): PreflightBaseline {
  const branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  }).trim()
  const headCommit = execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  }).trim()
  const statusOut = execFileSync('git', ['status', '--porcelain=v1'], {
    cwd: repoRoot,
    encoding: 'utf8',
  })

  const staged: string[] = []
  const unstaged: string[] = []
  const untracked: string[] = []

  for (const line of statusOut.split('\n')) {
    if (!line.trim()) continue
    const x = line[0]
    const y = line[1]
    const filePath = line.slice(3).trim()
    if (x === '?' && y === '?') {
      untracked.push(filePath)
    } else {
      if (x && x !== ' ') staged.push(filePath)
      if (y && y !== ' ') unstaged.push(filePath)
    }
  }

  return {
    branch,
    headCommit,
    staged,
    unstaged,
    untracked,
    timestamp: new Date().toISOString(),
  }
}

export class MissionEngine {
  readonly ws: WorkspacePaths
  readonly policy: HardPolicyEngine
  readonly approvals: ApprovalStore
  readonly sandboxProvider: SandboxProvider

  constructor(opts: {
    repoRoot: string
    policy: HardPolicyEngine
    sandboxProvider: SandboxProvider
  }) {
    this.ws = getWorkspacePaths(opts.repoRoot)
    ensureSuitLayout(this.ws)
    this.policy = opts.policy
    this.approvals = new ApprovalStore(this.ws.approvalsDir)
    this.sandboxProvider = opts.sandboxProvider
  }

  create(goal: string, missionId = asMissionId(randomUUID().slice(0, 12))): MissionRecord {
    const now = new Date().toISOString()
    const record: MissionRecord = {
      missionId,
      state: 'CREATED',
      goal,
      createdAt: now,
      updatedAt: now,
    }
    this.save(record)
    return record
  }

  async start(
    record: MissionRecord,
    opts: { requireOsSandbox: boolean; sandboxMode: 'seatbelt' | 'worktree-only' },
  ): Promise<MissionRecord> {
    this.transition(record, 'PREFLIGHT')
    record.baseline = capturePreflightBaseline(this.ws.repoRoot)
    this.save(record)

    const sandbox = await this.sandboxProvider.create({
      repoRoot: this.ws.repoRoot,
      missionId: record.missionId,
      requireOsSandbox: opts.requireOsSandbox,
      mode: opts.sandboxMode,
    })
    record.sandbox = sandbox
    this.transition(record, 'ACTIVE')
    return record
  }

  inspectSandboxDiff(record: MissionRecord): MissionDiffInspection {
    if (!record.sandbox || !record.baseline) {
      throw new HarnessError('MISSION_NOT_ACTIVE', `Mission ${record.missionId} has no active sandbox`)
    }
    const wt = record.sandbox.worktreePath
    // Include untracked files in diff inspection without modifying baseline repo.
    const statusOut = execFileSync('git', ['status', '--porcelain=v1'], { cwd: wt, encoding: 'utf8' })
    const added: string[] = []
    const modified: string[] = []
    const deleted: string[] = []

    for (const line of statusOut.split('\n')) {
      if (!line.trim()) continue
      const xy = line.slice(0, 2)
      const file = line.slice(3).trim()
      if (xy === '??' || xy.includes('A')) added.push(file)
      else if (xy.includes('D')) deleted.push(file)
      else modified.push(file)
    }

    const allTouched = [...new Set([...added, ...modified, ...deleted])].sort()

    // Compute canonical patch covering tracked changes + untracked files
    let diffText = execFileSync('git', ['diff', record.baseline.headCommit], { cwd: wt, encoding: 'utf8' })
    for (const file of added) {
      const abs = join(wt, file)
      if (existsSync(abs)) {
        diffText += `\n--- /dev/null\n+++ b/${file}\n${readFileSync(abs, 'utf8')}\n`
      }
    }
    const diffSha256 = sha256Hex(diffText)
    const diffLineCount = diffText.split('\n').length

    // Evaluate policy across deleted and written paths
    let policyEval: PolicyEvaluation = {
      action: 'ALLOW',
      ruleId: 'ALLOW_DEFAULT',
      reason: 'All sandbox changes within policy',
      normalizedTargets: allTouched,
    }

    if (deleted.length > 0) {
      const delEval = this.policy.evaluateFileOperation({
        operation: 'delete',
        paths: deleted,
        cwd: wt,
        boundaryRoot: wt,
        diffLineCount,
      })
      policyEval = delEval
    }

    const written = [...added, ...modified]
    if (policyEval.action !== 'DENY' && written.length > 0) {
      const writeEval = this.policy.evaluateFileOperation({
        operation: 'write',
        paths: written,
        cwd: wt,
        boundaryRoot: wt,
        diffLineCount,
      })
      if (writeEval.action === 'DENY' || (writeEval.action === 'GATE' && policyEval.action === 'ALLOW')) {
        policyEval = writeEval
      }
    }

    const requiredApproval: OperationHashInput | undefined =
      policyEval.action === 'GATE'
        ? {
            missionOrTxId: record.missionId,
            category: policyEval.category ?? policyEval.ruleId,
            normalizedPathsOrArgv: allTouched,
            stagedDiffSha256: diffSha256,
            baselineCommit: record.baseline.headCommit,
          }
        : undefined

    return {
      added,
      modified,
      deleted,
      allTouched,
      diffText,
      diffSha256,
      diffLineCount,
      policy: policyEval,
      requiredApproval,
    }
  }

  /**
   * Completion lock (Invariant I4): Only MissionEngine can transition VERIFYING -> COMPLETED,
   * strictly on SUPPORTED verifier + witness verdicts, clean policy (or consumed operation_hash approval),
   * acquired repository apply lock, and zero drift since baseline_commit.
   */
  async verifyAndApply(
    record: MissionRecord,
    evidence: { verifier: VerifierResult; attestations: readonly ProofAttestation[]; commitMessage: string },
  ): Promise<{ applied: boolean; commit?: string; state: MissionState; reason: string; requiredApproval?: OperationHashInput }> {
    if (record.state === 'ACTIVE' || record.state === 'BLOCKED') {
      this.transition(record, 'VERIFYING')
    }
    if (!record.sandbox || !record.baseline) {
      throw new HarnessError('MISSION_NOT_ACTIVE', `Mission ${record.missionId} missing sandbox or baseline`)
    }

    const inspection = this.inspectSandboxDiff(record)

    // 1. Hard Policy DENY -> discard worktree immediately
    if (inspection.policy.action === 'DENY') {
      record.failReason = `Hard policy DENY (${inspection.policy.ruleId}): ${inspection.policy.reason}`
      this.transition(record, 'FAILED')
      await this.rollback(record)
      return { applied: false, state: record.state, reason: record.failReason }
    }

    // 2. Completion Lock: require SUPPORTED verifier & witness attestations
    if (evidence.verifier.status !== 'SUPPORTED' || evidence.verifier.claimVerdict !== 'SUPPORTED') {
      record.blockReason = `Verifier did not return SUPPORTED (${evidence.verifier.status}/${evidence.verifier.claimVerdict}): ${evidence.verifier.summary}`
      this.transition(record, 'BLOCKED')
      return { applied: false, state: record.state, reason: record.blockReason }
    }
    if (evidence.attestations.length === 0 || evidence.attestations.some((a) => a.verdict !== 'SUPPORTED')) {
      const bad = evidence.attestations.find((a) => a.verdict !== 'SUPPORTED')
      record.blockReason = bad
        ? `Witness '${bad.witnessId}' returned ${bad.verdict}: ${bad.reason}`
        : 'No Witness attestation provided (opaque completion denied)'
      this.transition(record, 'BLOCKED')
      return { applied: false, state: record.state, reason: record.blockReason }
    }

    // 3. Gated action requires valid, unconsumed, unexpired operation_hash approval
    if (inspection.policy.action === 'GATE' && inspection.requiredApproval) {
      const check = this.approvals.verify(inspection.requiredApproval)
      if (!check.valid) {
        record.blockReason = `Gated diff requires bound approval (${inspection.policy.ruleId}): ${check.reason}`
        this.transition(record, 'BLOCKED')
        return {
          applied: false,
          state: record.state,
          reason: record.blockReason,
          requiredApproval: inspection.requiredApproval,
        }
      }
    }

    // 4. Acquire repository apply lock and re-check HEAD + touched files for drift
    const releaseLock = this.acquireApplyLock(record.missionId)
    try {
      const currentHead = execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: this.ws.repoRoot,
        encoding: 'utf8',
      }).trim()
      if (currentHead !== record.baseline.headCommit) {
        record.blockReason = `DRIFT_COLLISION: HEAD moved from ${record.baseline.headCommit} to ${currentHead}; preserving worktree ${record.sandbox.worktreePath}`
        this.transition(record, 'BLOCKED')
        return { applied: false, state: record.state, reason: record.blockReason }
      }

      const currentDirty = capturePreflightBaseline(this.ws.repoRoot)
      const preExisting = new Set([
        ...record.baseline.staged,
        ...record.baseline.unstaged,
        ...record.baseline.untracked,
      ])
      const currentDirtySet = new Set([
        ...currentDirty.staged,
        ...currentDirty.unstaged,
        ...currentDirty.untracked,
      ])

      for (const touched of inspection.allTouched) {
        if (currentDirtySet.has(touched) && !preExisting.has(touched)) {
          record.blockReason = `DRIFT_COLLISION: File '${touched}' modified in main checkout since baseline; preserving worktree`
          this.transition(record, 'BLOCKED')
          return { applied: false, state: record.state, reason: record.blockReason }
        }
        if (preExisting.has(touched)) {
          record.blockReason = `DRIFT_COLLISION: File '${touched}' had uncommitted preflight user edits; preserving worktree`
          this.transition(record, 'BLOCKED')
          return { applied: false, state: record.state, reason: record.blockReason }
        }
      }

      // Consume bound approval atomically right before applying
      if (inspection.policy.action === 'GATE' && inspection.requiredApproval) {
        this.approvals.consume(inspection.requiredApproval)
      }

      // Copy added/modified files & remove deleted files from sandbox -> main repo, then single atomic commit
      for (const rel of [...inspection.added, ...inspection.modified]) {
        const srcPath = join(record.sandbox.worktreePath, rel)
        const dstPath = join(this.ws.repoRoot, rel)
        mkdirSync(dirname(dstPath), { recursive: true })
        writeFileSync(dstPath, readFileSync(srcPath, 'utf8'), { encoding: 'utf8' })
      }
      for (const rel of inspection.deleted) {
        const dstPath = join(this.ws.repoRoot, rel)
        if (existsSync(dstPath)) rmSync(dstPath)
      }

      if (inspection.allTouched.length > 0) {
        execFileSync('git', ['add', '--', ...inspection.allTouched], {
          cwd: this.ws.repoRoot,
          encoding: 'utf8',
        })
        execFileSync('git', ['commit', '-m', evidence.commitMessage, '--', ...inspection.allTouched], {
          cwd: this.ws.repoRoot,
          encoding: 'utf8',
        })
      }

      const newHead = execFileSync('git', ['rev-parse', 'HEAD'], {
        cwd: this.ws.repoRoot,
        encoding: 'utf8',
      }).trim()

      record.appliedCommit = newHead
      this.transition(record, 'COMPLETED')
      await this.sandboxProvider.destroy(record.sandbox)
      return { applied: true, commit: newHead, state: record.state, reason: 'Verified and applied atomically' }
    } finally {
      releaseLock()
    }
  }

  async rollback(record: MissionRecord): Promise<MissionRecord> {
    if (record.state !== 'ROLLING_BACK') {
      this.transition(record, 'ROLLING_BACK')
    }
    if (record.sandbox) {
      await this.sandboxProvider.destroy(record.sandbox)
    }
    this.transition(record, 'ROLLED_BACK')
    return record
  }

  transition(record: MissionRecord, next: MissionState): void {
    const allowed = VALID_TRANSITIONS[record.state]
    if (!allowed.includes(next)) {
      throw new HarnessError(
        'INVALID_MISSION_TRANSITION',
        `Illegal mission transition ${record.state} -> ${next} for ${record.missionId}`,
      )
    }
    record.state = next
    record.updatedAt = new Date().toISOString()
    this.save(record)
  }

  private acquireApplyLock(missionId: MissionId): () => void {
    const lockPath = join(this.ws.locksDir, 'apply.lock')
    let fd: number
    try {
      // Atomic O_CREAT | O_EXCL lock acquisition
      fd = openSync(lockPath, 'wx', 0o600)
      writeFileSync(lockPath, JSON.stringify({ missionId, pid: process.pid, ts: new Date().toISOString() }), {
        encoding: 'utf8',
      })
      closeSync(fd)
    } catch {
      throw new HarnessError('APPLY_LOCK_HELD', `Repository apply lock '${lockPath}' is currently held by another mission`)
    }
    return () => {
      try {
        unlinkSync(lockPath)
      } catch {
        // Already removed.
      }
    }
  }

  private save(record: MissionRecord): void {
    const file = join(this.ws.missionsDir, `${record.missionId}.json`)
    writeFileSync(file, JSON.stringify(record, null, 2) + '\n', { encoding: 'utf8' })
  }
}
