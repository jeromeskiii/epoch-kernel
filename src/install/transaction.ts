// Transactional module lifecycle (v0.3):
// Resolve -> Classify -> Read-Only Plan -> Policy & Decision -> Bound Approval -> Stage in
// .suit/sandbox/tx-<id> -> Targeted Contract Verification -> Atomic Commit (module + .suit/registry.json).
// Never mutates a dirty checkout in place.

import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, rmdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { HarnessError } from '../types.ts'
import { ApprovalStore, type OperationHashInput } from '../authority/approvals.ts'
import { acquireApplyLock, getWorkspacePaths } from '../authority/workspace.ts'
import { capturePreflightBaseline } from '../runtime/mission.ts'
import { runWithProcessGroupTimeout } from '../runtime/sandbox.ts'
import { SemanticVerifier } from '../runtime/verifier.ts'
import type { ModuleTransactionPlan } from './planner.ts'
import { loadRegistryModules, writeRegistryFileAtomically } from './registry.ts'

export type TransactionState = 'BLOCKED_AWAITING_APPROVAL' | 'STAGED' | 'COMPLETED' | 'FAILED'

export interface TransactionManifest {
  txId: string
  action: ModuleTransactionPlan['action']
  module: string
  version: string
  state: TransactionState
  createdAt: string
  updatedAt: string
  planSha256: string
  baselineCommit: string
  touches: Array<{ path: string; action: string; sha256: string | null }>
  contractTests: string[]
  operationHashInput: OperationHashInput
  operationHash: string
  commit?: string
  reason?: string
}

export interface TransactionVerificationDetail {
  contractTestsExitCode: number | null
  registryLoadOk: boolean
  summary: string
}

export interface TransactionResult {
  ok: boolean
  action: ModuleTransactionPlan['action']
  module: string
  version: string
  txId: string
  state: TransactionState
  applied: boolean
  commit?: string
  touches: ModuleTransactionPlan['touches']
  contractTests: string[]
  policy: ModuleTransactionPlan['policy']
  effectiveAction: ModuleTransactionPlan['effectiveAction']
  operationHash: string | null
  requiredApproval?: { operationHash: string; next: string }
  verification?: TransactionVerificationDetail
  reason: string
}

export function transactionManifestPath(repoRoot: string, txId: string): string {
  return join(getWorkspacePaths(repoRoot).transactionsDir, `${txId}.json`)
}

export function loadTransactionManifest(repoRoot: string, txId: string): TransactionManifest {
  const p = transactionManifestPath(repoRoot, txId)
  if (!existsSync(p)) {
    throw new HarnessError('TRANSACTION_NOT_FOUND', `Transaction '${txId}' not found`)
  }
  return JSON.parse(readFileSync(p, 'utf8')) as TransactionManifest
}

function writeTransactionManifest(repoRoot: string, manifest: TransactionManifest): void {
  const dir = getWorkspacePaths(repoRoot).transactionsDir
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, `${manifest.txId}.json`), JSON.stringify(manifest, null, 2) + '\n', { encoding: 'utf8' })
}

function removeWorktree(repoRoot: string, wtPath: string): void {
  try {
    execFileSync('git', ['worktree', 'remove', '--force', wtPath], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch {
    rmSync(wtPath, { recursive: true, force: true })
    try {
      execFileSync('git', ['worktree', 'prune'], { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    } catch {
      // Ignore prune failure.
    }
  }
}

function removeEmptyDirsUpTo(rootAbs: string, stopAbsInclusive: string | null, fileAbs: string): void {
  let dir = dirname(fileAbs)
  while (dir.startsWith(rootAbs) && dir !== rootAbs) {
    try {
      rmdirSync(dir)
    } catch {
      break
    }
    if (stopAbsInclusive && dir === stopAbsInclusive) break
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
}

async function verifyStaged(input: {
  worktreePath: string
  contractTests: readonly string[]
  timeoutMs: number
}): Promise<{ ok: boolean; summary: string; detail: TransactionVerificationDetail }> {
  // Targeted verification A: registry-driven dynamic load of every installed module entry.
  const loads = await loadRegistryModules(input.worktreePath)
  const loadErrors = loads.filter((l) => !l.loaded).flatMap((l) => l.errors.map((e) => `${l.name}: ${e}`))
  const registryLoadOk = loadErrors.length === 0
  if (!registryLoadOk) {
    const summary = `registry load failed: ${loadErrors.join('; ')}`
    return { ok: false, summary, detail: { contractTestsExitCode: null, registryLoadOk, summary } }
  }
  if (input.contractTests.length === 0) {
    const summary = `No contract tests required; registry loaded ${loads.length} module(s)`
    return { ok: true, summary, detail: { contractTestsExitCode: null, registryLoadOk, summary } }
  }

  // Targeted verification B: run only the declared contract tests inside the staged worktree.
  // Strip NODE_TEST_CONTEXT: when epoch itself runs under `node --test`, the nested runner would
  // otherwise treat itself as a runner child and exit 0 without executing assertions.
  const childEnv: Record<string, string | undefined> = { ...process.env }
  delete childEnv['NODE_TEST_CONTEXT']
  const res = await runWithProcessGroupTimeout('node', ['--test', ...input.contractTests], {
    cwd: input.worktreePath,
    env: childEnv,
    timeoutMs: input.timeoutMs,
  })
  const verifier = new SemanticVerifier()
  const verdict = verifier.verify({
    tier: 'fast',
    cwd: input.worktreePath,
    commandOutput: `${res.stdout}\n${res.stderr}`,
    exitCode: res.exitCode,
  })
  const ok = !res.timedOut && res.exitCode === 0 && verdict.status === 'SUPPORTED'
  const tail = `${res.stdout}\n${res.stderr}`.trim().split('\n').slice(-4).join(' | ')
  const summary = ok
    ? `Contract tests passed (${input.contractTests.join(', ')})`
    : `Contract tests failed (exit ${res.exitCode}${res.timedOut ? ', timed out' : ''}): ${tail}`
  return { ok, summary, detail: { contractTestsExitCode: res.exitCode, registryLoadOk, summary } }
}

export async function executeModuleTransaction(opts: {
  repoRoot: string
  plan: ModuleTransactionPlan
  approvals: ApprovalStore
  contractTestTimeoutMs?: number
}): Promise<TransactionResult> {
  const { repoRoot, plan, approvals } = opts
  const ws = getWorkspacePaths(repoRoot)
  const now = () => new Date().toISOString()

  const makeResult = (over: Partial<TransactionResult> & { reason: string }): TransactionResult => ({
    ok: false,
    action: plan.action,
    module: plan.module,
    version: plan.version,
    txId: plan.txId,
    state: 'FAILED',
    applied: false,
    touches: plan.touches,
    contractTests: plan.contractTests,
    policy: plan.policy,
    effectiveAction: plan.effectiveAction,
    operationHash: plan.operationHash,
    ...over,
  })

  const persist = (state: TransactionState, extra: { reason?: string; commit?: string } = {}): void => {
    if (!plan.operationHashInput || !plan.operationHash) return
    const existing = existsSync(transactionManifestPath(repoRoot, plan.txId))
      ? loadTransactionManifest(repoRoot, plan.txId)
      : null
    writeTransactionManifest(repoRoot, {
      txId: plan.txId,
      action: plan.action,
      module: plan.module,
      version: plan.version,
      state,
      createdAt: existing?.createdAt ?? now(),
      updatedAt: now(),
      planSha256: plan.planSha256,
      baselineCommit: plan.baselineCommit,
      touches: plan.touches.map((t) => ({ path: t.path, action: t.action, sha256: t.sha256 })),
      contractTests: plan.contractTests,
      operationHashInput: plan.operationHashInput,
      operationHash: plan.operationHash,
      commit: extra.commit,
      reason: extra.reason,
    })
  }

  // 1. Classification / plan errors fail closed before any staging.
  if (!plan.classificationOk || plan.errors.length > 0) {
    const reason = plan.errors.join('; ') || 'Module classification failed'
    persist('FAILED', { reason })
    return makeResult({ state: 'FAILED', reason })
  }

  // 2. Hard Policy DENY is final (never approvable).
  if (plan.effectiveAction === 'DENY') {
    const reason = `Hard policy DENY (${plan.policy.ruleId}): ${plan.policy.reason}`
    persist('FAILED', { reason })
    return makeResult({ state: 'FAILED', reason })
  }

  // 3. GATE requires a valid, unconsumed, unexpired operation_hash approval.
  if (plan.requiresApproval && plan.operationHashInput) {
    const check = approvals.verify(plan.operationHashInput)
    if (!check.valid) {
      persist('BLOCKED_AWAITING_APPROVAL', { reason: check.reason })
      return makeResult({
        state: 'BLOCKED_AWAITING_APPROVAL',
        requiredApproval: {
          operationHash: plan.operationHash!,
          next: `epoch --approve ${plan.txId}`,
        },
        reason: `Gated action requires bound approval (${plan.policy.ruleId}): ${check.reason}`,
      })
    }
  }

  // 4. Stage in `.suit/sandbox/tx-<id>` (detached baseline worktree; checkout untouched).
  const wtPath = join(ws.sandboxDir, plan.txId)
  mkdirSync(ws.sandboxDir, { recursive: true })
  if (existsSync(wtPath)) removeWorktree(repoRoot, wtPath)
  try {
    execFileSync('git', ['worktree', 'add', '--detach', wtPath, plan.baselineCommit], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (err) {
    const reason = `Failed to stage worktree: ${err instanceof Error ? err.message : String(err)}`
    persist('FAILED', { reason })
    return makeResult({ state: 'FAILED', reason })
  }

  try {
    for (const touch of plan.touches) {
      const dst = join(wtPath, touch.path)
      if (touch.action === 'delete') {
        if (existsSync(dst)) rmSync(dst)
        removeEmptyDirsUpTo(wtPath, plan.targetDir ? join(wtPath, plan.targetDir) : null, dst)
        continue
      }
      const src = join(plan.sourceDir!, touch.sourceRel!)
      mkdirSync(dirname(dst), { recursive: true })
      writeFileSync(dst, readFileSync(src))
      chmodSync(dst, statSync(src).mode & 0o777)
    }
    if (plan.registryAfterFile) writeRegistryFileAtomically(wtPath, plan.registryAfterFile)

    // 5. Targeted contract verification against the staged worktree.
    const verification = await verifyStaged({
      worktreePath: wtPath,
      contractTests: plan.contractTests,
      timeoutMs: opts.contractTestTimeoutMs ?? 60_000,
    })
    if (!verification.ok) {
      removeWorktree(repoRoot, wtPath)
      const reason = `Targeted contract verification failed: ${verification.summary}`
      persist('FAILED', { reason })
      return makeResult({ state: 'FAILED', verification: verification.detail, reason })
    }


    // 6. Atomic apply to the shared checkout under the repository apply lock.
    let releaseLock: () => void
    try {
      releaseLock = acquireApplyLock(ws.locksDir, plan.txId)
    } catch (err) {
      removeWorktree(repoRoot, wtPath)
      const msg = err instanceof Error ? err.message : String(err)
      const reason = `APPLY_LOCK_HELD: ${msg}`
      persist('FAILED', { reason })
      return makeResult({ state: 'FAILED', verification: verification.detail, reason })
    }
    try {
      const currentHead = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim()
      if (currentHead !== plan.baselineCommit) {
        const reason = `DRIFT_COLLISION: HEAD moved from ${plan.baselineCommit} to ${currentHead}`
        persist('FAILED', { reason })
        return makeResult({ state: 'FAILED', verification: verification.detail, reason })
      }
      const dirty = capturePreflightBaseline(repoRoot)
      const dirtyPaths = new Set([...dirty.staged, ...dirty.unstaged, ...dirty.untracked])
      const commitPaths = [...plan.touches.map((t) => t.path), '.suit/registry.json']
      for (const p of commitPaths) {
        if (dirtyPaths.has(p)) {
          const reason = `DRIFT_COLLISION: '${p}' has uncommitted edits in the checkout; refusing in-place mutation`
          persist('FAILED', { reason })
          return makeResult({ state: 'FAILED', verification: verification.detail, reason })
        }
      }
      if (plan.requiresApproval && plan.operationHashInput) approvals.consume(plan.operationHashInput)

      for (const touch of plan.touches) {
        const dst = join(repoRoot, touch.path)
        if (touch.action === 'delete') {
          if (existsSync(dst)) rmSync(dst)
          removeEmptyDirsUpTo(repoRoot, plan.targetDir ? join(repoRoot, plan.targetDir) : null, dst)
          continue
        }
        const staged = join(wtPath, touch.path)
        mkdirSync(dirname(dst), { recursive: true })
        writeFileSync(dst, readFileSync(staged))
        chmodSync(dst, statSync(staged).mode & 0o777)
      }
      if (plan.registryAfterFile) writeRegistryFileAtomically(repoRoot, plan.registryAfterFile)

      execFileSync('git', ['add', '--', ...commitPaths], {
        cwd: repoRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      execFileSync(
        'git',
        ['commit', '-m', `epoch(${plan.txId}): ${plan.action} ${plan.module}@${plan.version}`, '--', ...commitPaths],
        { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      )
      const newHead = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim()
      removeWorktree(repoRoot, wtPath)
      persist('COMPLETED', { commit: newHead, reason: verification.summary })
      return makeResult({
        ok: true,
        state: 'COMPLETED',
        applied: true,
        commit: newHead,
        verification: verification.detail,
        reason: `Applied atomically: ${verification.summary}`,
      })
    } finally {
      releaseLock()
    }
  } catch (err) {
    removeWorktree(repoRoot, wtPath)
    const reason = err instanceof Error ? err.message : String(err)
    persist('FAILED', { reason })
    return makeResult({ state: 'FAILED', reason })
  }
}

