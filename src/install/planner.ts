// Read-only transaction planner (install / update / uninstall). Pure reads only:
// no registry writes, no cache writes, no full-repo scans.

import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import {
  AUTHORITY_RANK,
  HarnessError,
  type AuthorityAction,
  type PolicyEvaluation,
} from '../types.ts'
import { HardPolicyEngine, resolveAuthority } from '../authority/policy.ts'
import { DeterministicDecisionProvider } from '../authority/decision.ts'
import { computeOperationHash, type OperationHashInput } from '../authority/approvals.ts'
import { sha256Canonical, sha256Hex } from '../ledger/canonical.ts'
import { loadArchitecture } from './architecture.ts'
import { classifyModule, contractSha256 } from './manifest.ts'
import {
  loadRegistryFile,
  withRegistryModule,
  withoutRegistryModule,
  type InstalledFileRecord,
  type RegistryFile,
  type RegistryModuleRecord,
} from './registry.ts'

export interface PlannedTouch {
  /** Repo-relative target path. */
  path: string
  action: 'add' | 'modify' | 'delete'
  /** Module-relative source path (null for deletes). */
  sourceRel: string | null
  sha256: string | null
  lineCount: number
}

export interface ModuleTransactionPlan {
  action: 'install' | 'update' | 'uninstall'
  module: string
  version: string
  sourceDir: string | null
  targetDir: string | null
  touches: PlannedTouch[]
  permissions: string[]
  witness: string
  opaque: boolean
  contractTests: string[]
  registryBefore: RegistryModuleRecord | null
  registryAfter: RegistryModuleRecord | null
  registryAfterFile: RegistryFile | null
  policy: PolicyEvaluation
  decision: PolicyEvaluation | null
  effectiveAction: AuthorityAction
  requiresApproval: boolean
  baselineCommit: string
  planSha256: string
  txId: string
  operationHashInput: OperationHashInput | null
  operationHash: string | null
  classificationOk: boolean
  errors: string[]
}

function gitHead(repoRoot: string): string {
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim()
}

function listFilesRecursive(dir: string, prefix = ''): string[] {
  const out: string[] = []
  for (const name of readdirSync(join(dir, prefix)).sort()) {
    if (name === '.git' || name === 'node_modules') continue
    const rel = prefix ? `${prefix}/${name}` : name
    const st = statSync(join(dir, rel))
    if (st.isDirectory()) out.push(...listFilesRecursive(dir, rel))
    else if (st.isFile()) out.push(rel)
  }
  return out
}

function countLines(text: string): number {
  if (text.length === 0) return 0
  return text.split('\n').length
}

export function resolveModuleSource(repoRoot: string, moduleArg: string, cwd: string): string {
  const candidates = [join(cwd, moduleArg), join(repoRoot, moduleArg), join(repoRoot, 'modules', moduleArg)]
  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isDirectory() && existsSync(join(candidate, 'module.yaml'))) {
      return candidate
    }
  }
  throw new HarnessError('MODULE_NOT_FOUND', `No module with module.yaml found for '${moduleArg}'`)
}

interface PlanInput {
  repoRoot: string
  action: 'install' | 'update' | 'uninstall'
  module: string
  version: string
  sourceDir: string | null
  targetDir: string | null
  touches: PlannedTouch[]
  permissions: string[]
  witness: string
  opaque: boolean
  contractTests: string[]
  registryBefore: RegistryModuleRecord | null
  registryAfter: RegistryModuleRecord | null
  registryAfterFile: RegistryFile | null
  errors: string[]
  classificationOk: boolean
}

function pickStricter(current: PolicyEvaluation, candidate: PolicyEvaluation): PolicyEvaluation {
  return AUTHORITY_RANK[candidate.action] > AUTHORITY_RANK[current.action] ? candidate : current
}

function finalizePlan(input: PlanInput): ModuleTransactionPlan {
  const repoRoot = input.repoRoot
  const baselineCommit = gitHead(repoRoot)
  const policyEngine = new HardPolicyEngine({ policyFile: join(repoRoot, '.suit', 'policy.yaml') })
  const decisionProvider = new DeterministicDecisionProvider()

  const writePaths = input.touches.filter((t) => t.action !== 'delete').map((t) => t.path)
  const deletePaths = input.touches.filter((t) => t.action === 'delete').map((t) => t.path)
  const diffLineCount = input.touches.reduce((n, t) => n + t.lineCount, 0)
  const allTargets = input.touches.map((t) => t.path)

  let policy: PolicyEvaluation = {
    action: 'ALLOW',
    ruleId: 'ALLOW_DEFAULT',
    reason: 'Module transaction within policy',
    normalizedTargets: allTargets,
  }
  if (deletePaths.length > 0) {
    policy = pickStricter(
      policy,
      policyEngine.evaluateFileOperation({
        operation: 'delete',
        paths: deletePaths,
        cwd: repoRoot,
        boundaryRoot: repoRoot,
        diffLineCount,
      }),
    )
  }
  if (policy.action !== 'DENY' && writePaths.length > 0) {
    policy = pickStricter(
      policy,
      policyEngine.evaluateFileOperation({
        operation: 'write',
        paths: writePaths,
        cwd: repoRoot,
        boundaryRoot: repoRoot,
        diffLineCount,
      }),
    )
  }

  let decision: PolicyEvaluation | null = null
  if (allTargets.length > 0) {
    decision = decisionProvider.evaluate({ category: `module_${input.action}`, targets: allTargets })
    const effective = resolveAuthority({
      hardPolicy: policy.action,
      hasValidApproval: false,
      deterministicDecision: decision.action,
    })
    if (effective !== policy.action) {
      policy = { ...decision, action: effective, normalizedTargets: allTargets }
    }
  }

  const registryAfter = input.registryAfter
  const planSha256 = sha256Canonical({
    action: input.action,
    module: input.module,
    version: input.version,
    baselineCommit,
    touches: input.touches.map((t) => [t.path, t.action, t.sha256 ?? '']),
    registryAfter: registryAfter
      ? {
          name: registryAfter.name,
          version: registryAfter.version,
          seam: registryAfter.seam,
          entry: registryAfter.entry,
          exports: registryAfter.exports,
          permissions: registryAfter.permissions,
          witness: registryAfter.witness,
          contractTests: registryAfter.contractTests,
          manifestSha256: registryAfter.manifestSha256,
          contractSha256: registryAfter.contractSha256,
          files: registryAfter.files.map((f) => [f.path, f.sha256]),
        }
      : null,
    contractTests: input.contractTests,
  })
  const txId = `tx-${sha256Canonical(['epoch-tx/v1', input.action, input.module, planSha256]).slice(0, 12)}`
  const operationHashInput: OperationHashInput = {
    missionOrTxId: txId,
    category: policy.category ?? policy.ruleId,
    normalizedPathsOrArgv: allTargets,
    stagedDiffSha256: planSha256,
    baselineCommit,
  }
  const operationHash = computeOperationHash(operationHashInput)

  return {
    action: input.action,
    module: input.module,
    version: input.version,
    sourceDir: input.sourceDir,
    targetDir: input.targetDir,
    touches: input.touches,
    permissions: input.permissions,
    witness: input.witness,
    opaque: input.opaque,
    contractTests: input.contractTests,
    registryBefore: input.registryBefore,
    registryAfter,
    registryAfterFile: input.registryAfterFile,
    policy,
    decision,
    effectiveAction: policy.action,
    requiresApproval: policy.action === 'GATE',
    baselineCommit,
    planSha256,
    txId,
    operationHashInput,
    operationHash,
    classificationOk: input.classificationOk && input.errors.length === 0,
    errors: input.errors,
  }
}

export function planModuleTransaction(opts: {
  repoRoot: string
  action: 'install' | 'update'
  moduleDir: string
}): ModuleTransactionPlan {
  const repoRoot = opts.repoRoot
  const errors: string[] = []
  const architecture = loadArchitecture(repoRoot)
  const classification = classifyModule({ moduleDir: opts.moduleDir, architecture, repoRoot })
  errors.push(...classification.errors)
  const manifest = classification.manifest
  if (!manifest) {
    return finalizePlan({
      repoRoot,
      action: opts.action,
      module: '',
      version: '',
      sourceDir: opts.moduleDir,
      targetDir: null,
      touches: [],
      permissions: [],
      witness: '',
      opaque: true,
      contractTests: [],
      registryBefore: null,
      registryAfter: null,
      registryAfterFile: null,
      errors: errors.length > 0 ? errors : ['module manifest could not be parsed'],
      classificationOk: false,
    })
  }

  const registry = loadRegistryFile(repoRoot)
  const existing = registry.modules.find((m) => m.name === manifest.name) ?? null
  const targetDirRel = `${architecture.modulesDir.replace(/\/$/, '')}/${manifest.name}`
  const targetDirAbs = join(repoRoot, targetDirRel)

  if (opts.action === 'install') {
    if (existing) errors.push(`Module '${manifest.name}' is already installed (${existing.version}); use 'epoch update'`)
    if (existsSync(targetDirAbs)) errors.push(`Target directory '${targetDirRel}' already exists`)
  } else {
    if (!existing) errors.push(`Module '${manifest.name}' is not installed; use 'epoch install'`)
    if (!existsSync(targetDirAbs)) errors.push(`Installed directory '${targetDirRel}' is missing`)
  }

  const touches: PlannedTouch[] = []
  for (const rel of listFilesRecursive(opts.moduleDir)) {
    const srcAbs = join(opts.moduleDir, rel)
    const buf = readFileSync(srcAbs)
    const targetPath = `${targetDirRel}/${rel}`
    touches.push({
      path: targetPath,
      action: existsSync(join(repoRoot, targetPath)) ? 'modify' : 'add',
      sourceRel: rel,
      sha256: sha256Hex(buf),
      lineCount: countLines(buf.toString('utf8')),
    })
  }
  if (opts.action === 'update' && existing) {
    const newPaths = new Set(touches.map((t) => t.path))
    for (const file of existing.files) {
      if (!newPaths.has(file.path)) {
        touches.push({ path: file.path, action: 'delete', sourceRel: null, sha256: null, lineCount: 0 })
      }
    }
  }

  const contractHash = contractSha256(repoRoot, manifest.contractTests)
  const filesRecord: InstalledFileRecord[] = touches
    .filter((t) => t.action !== 'delete' && t.sha256 !== null)
    .map((t) => ({ path: t.path, sha256: t.sha256! }))
  const record: RegistryModuleRecord = {
    name: manifest.name,
    version: manifest.version,
    seam: manifest.seam,
    entry: `${targetDirRel}/${manifest.entry}`,
    exports: manifest.exports,
    permissions: manifest.permissions,
    witness: manifest.witness,
    opaque: classification.opaque,
    contractTests: manifest.contractTests,
    manifestSha256: manifest.manifestSha256,
    contractSha256: contractHash,
    files: filesRecord,
    installedAt: opts.action === 'update' && existing ? existing.installedAt : new Date().toISOString(),
  }

  return finalizePlan({
    repoRoot,
    action: opts.action,
    module: manifest.name,
    version: manifest.version,
    sourceDir: opts.moduleDir,
    targetDir: targetDirRel,
    touches,
    permissions: manifest.permissions,
    witness: manifest.witness,
    opaque: classification.opaque,
    contractTests: manifest.contractTests,
    registryBefore: existing,
    registryAfter: record,
    registryAfterFile: withRegistryModule(registry, record),
    errors,
    classificationOk: classification.ok,
  })
}

export function planUninstall(opts: { repoRoot: string; moduleName: string }): ModuleTransactionPlan {
  const repoRoot = opts.repoRoot
  const errors: string[] = []
  const registry = loadRegistryFile(repoRoot)
  const existing = registry.modules.find((m) => m.name === opts.moduleName) ?? null
  if (!existing) errors.push(`Module '${opts.moduleName}' is not installed`)

  const touches: PlannedTouch[] = (existing?.files ?? []).map((f) => ({
    path: f.path,
    action: 'delete',
    sourceRel: null,
    sha256: null,
    lineCount: 0,
  }))
  const registryAfterFile = existing ? withoutRegistryModule(registry, opts.moduleName) : null
  const remainingTests = existing
    ? [...new Set(registryAfterFile!.modules.flatMap((m) => m.contractTests))].sort()
    : []
  const targetDir = existing ? existing.entry.slice(0, existing.entry.lastIndexOf('/')) : null

  return finalizePlan({
    repoRoot,
    action: 'uninstall',
    module: opts.moduleName,
    version: existing?.version ?? '',
    sourceDir: null,
    targetDir,
    touches,
    permissions: existing?.permissions ?? [],
    witness: existing?.witness ?? '',
    opaque: existing?.opaque ?? true,
    contractTests: remainingTests,
    registryBefore: existing,
    registryAfter: null,
    registryAfterFile,
    errors,
    classificationOk: errors.length === 0,
  })
}

