// Mission Engine: explicit state machine, Git preflight baseline, completion lock (I4),
// boundary diff policy inspection, repository apply lock, drift re-check, and atomic apply/rollback.

import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import {
  asMissionId,
  HarnessError,
  type DecisionProvider,
  type MissionId,
  type PolicyEvaluation,
  type ProofAttestation,
  type SandboxHandle,
  type SandboxProvider,
  type VerifierResult,
} from '../types.ts'
import { sha256Hex } from '../ledger/canonical.ts'
import { ApprovalStore, type OperationHashInput } from '../authority/approvals.ts'
import { HardPolicyEngine, resolveAuthority } from '../authority/policy.ts'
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
  decision?: PolicyEvaluation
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

interface PorcelainEntry {
  x: string
  y: string
  path: string
  origPath?: string
}

function parsePorcelainZ(cwd: string): PorcelainEntry[] {
  const raw = execFileSync('git', ['status', '--porcelain=v1', '-uall', '-z'], {
    cwd,
    encoding: 'utf8',
  })
  const tokens = raw.split('\0')
  const entries: PorcelainEntry[] = []
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!
    if (!tok) continue
    const x = tok[0] ?? ' '
    const y = tok[1] ?? ' '
    const filePath = tok.slice(3)
    if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
      const origPath = tokens[i + 1]
      i += 1
      entries.push({ x, y, path: filePath, origPath })
    } else {
      entries.push({ x, y, path: filePath })
    }
  }
  return entries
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

  const staged: string[] = []
  const unstaged: string[] = []
  const untracked: string[] = []

  for (const entry of parsePorcelainZ(repoRoot)) {
    if (entry.x === '?' && entry.y === '?') {
      untracked.push(entry.path)
    } else {
      if (entry.x !== ' ') staged.push(entry.path)
      if (entry.y !== ' ') unstaged.push(entry.path)
      if (entry.origPath) staged.push(entry.origPath)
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

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    // EPERM means the process exists under another user; ESRCH means it is gone.
    return (err as { code?: string })?.code === 'EPERM'
  }
}

export class MissionEngine {
  readonly ws: WorkspacePaths
  readonly policy: HardPolicyEngine
  readonly decisionProvider?: DecisionProvider
  readonly approvals: ApprovalStore
  readonly sandboxProvider: SandboxProvider

  constructor(opts: {
    repoRoot: string
    policy: HardPolicyEngine
    decisionProvider?: DecisionProvider
    sandboxProvider: SandboxProvider
  }) {
    this.ws = getWorkspacePaths(opts.repoRoot)
    ensureSuitLayout(this.ws)
    this.policy = opts.policy
    this.decisionProvider = opts.decisionProvider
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
    // Enumerate every untracked file (-uall) and NUL-delimited path (-z) without mangling spaces/renames.
    const added: string[] = []
    const untracked: string[] = []
    const modified: string[] = []
    const deleted: string[] = []

    for (const entry of parsePorcelainZ(wt)) {
      if (entry.x === '?' && entry.y === '?') {
        added.push(entry.path)
        untracked.push(entry.path)
      } else if (entry.x === 'A' || entry.y === 'A') {
        added.push(entry.path)
      } else if (entry.x === 'D' || entry.y === 'D') {
        deleted.push(entry.path)
      } else if (entry.x === 'R' || entry.y === 'R') {
        added.push(entry.path)
        if (entry.origPath) deleted.push(entry.origPath)
      } else {
        modified.push(entry.path)
      }
    }

    const allTouched = [...new Set([...added, ...modified, ...deleted])].sort()

    // `git diff baseline` already includes tracked modifications, staged additions, and deletions;
    // append only untracked files so staged additions are not double-counted.
    let diffText = execFileSync('git', ['diff', record.baseline.headCommit], { cwd: wt, encoding: 'utf8' })
    for (const file of untracked) {
      const abs = join(wt, file)
      if (!existsSync(abs)) continue
      const st = lstatSync(abs)
      if (st.isDirectory()) continue
      if (st.isSymbolicLink()) {
        diffText += `\n--- /dev/null\n+++ b/${file}\n[symlink]\n`
      } else {
        const rawBuf = readFileSync(abs)
        diffText += `\n--- /dev/null\n+++ b/${file}\n${rawBuf.toString('utf8')}\n`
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

    // Evaluate DecisionProvider contextually; Invariant I2 guarantees it can only tighten Hard Policy.
    let decisionEval: PolicyEvaluation | undefined
    if (this.decisionProvider && allTouched.length > 0) {
      decisionEval = this.decisionProvider.evaluate({
        category: policyEval.category ?? 'file_mutation',
        targets: allTouched,
      })
      const effectiveAction = resolveAuthority({
        hardPolicy: policyEval.action,
        hasValidApproval: false,
        deterministicDecision: decisionEval.action,
      })
      if (effectiveAction !== policyEval.action) {
        policyEval = { ...decisionEval, action: effectiveAction, normalizedTargets: allTouched }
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
      decision: decisionEval,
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
    let releaseLock: () => void
    try {
      releaseLock = this.acquireApplyLock(record.missionId)
    } catch (err) {
      if (err instanceof HarnessError && err.code === 'APPLY_LOCK_HELD') {
        record.blockReason = `APPLY_LOCK_HELD: ${err.message}; preserving worktree ${record.sandbox.worktreePath}`
        this.transition(record, 'BLOCKED')
        return { applied: false, state: record.state, reason: record.blockReason }
      }
      throw err
    }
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

      // Copy added/modified files (binary-safe, preserving mode) & remove deleted files, then single atomic commit
      for (const rel of [...inspection.added, ...inspection.modified]) {
        const srcPath = join(record.sandbox.worktreePath, rel)
        const dstPath = join(this.ws.repoRoot, rel)
        mkdirSync(dirname(dstPath), { recursive: true })
        writeFileSync(dstPath, readFileSync(srcPath))
        chmodSync(dstPath, statSync(srcPath).mode & 0o777)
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

  load(missionId: MissionId): MissionRecord {
    const file = join(this.ws.missionsDir, `${missionId}.json`)
    if (!existsSync(file)) {
      throw new HarnessError('MISSION_NOT_FOUND', `Mission '${missionId}' not found`)
    }
    return JSON.parse(readFileSync(file, 'utf8')) as MissionRecord
  }

  listMissions(): MissionRecord[] {
    if (!existsSync(this.ws.missionsDir)) return []
    return readdirSync(this.ws.missionsDir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => JSON.parse(readFileSync(join(this.ws.missionsDir, f), 'utf8')) as MissionRecord)
  }

  private acquireApplyLock(missionId: MissionId): () => void {
    const lockPath = join(this.ws.locksDir, 'apply.lock')
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        // Atomic O_CREAT | O_EXCL lock acquisition
        const fd = openSync(lockPath, 'wx', 0o600)
        writeFileSync(lockPath, JSON.stringify({ missionId, pid: process.pid, ts: new Date().toISOString() }), {
          encoding: 'utf8',
        })
        closeSync(fd)
        return () => {
          try {
            unlinkSync(lockPath)
          } catch {
            // Already removed.
          }
        }
      } catch {
        if (attempt === 0 && existsSync(lockPath)) {
          try {
            const raw = JSON.parse(readFileSync(lockPath, 'utf8')) as { pid?: number }
            if (typeof raw.pid === 'number' && !isPidAlive(raw.pid)) {
              unlinkSync(lockPath)
              continue
            }
          } catch {
            // Corrupt lock file or race; fall through to APPLY_LOCK_HELD.
          }
        }
        throw new HarnessError('APPLY_LOCK_HELD', `Repository apply lock '${lockPath}' is currently held by another mission`)
      }
    }
    throw new HarnessError('APPLY_LOCK_HELD', `Repository apply lock '${lockPath}' is currently held by another mission`)
  }

  private save(record: MissionRecord): void {
    const file = join(this.ws.missionsDir, `${record.missionId}.json`)
    writeFileSync(file, JSON.stringify(record, null, 2) + '\n', { encoding: 'utf8' })
  }
}
