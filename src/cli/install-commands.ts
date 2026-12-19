// v0.3 installation-core operator commands: plan/install/update/uninstall, manifest validate,
// registry, status, doctor (read-only), cache [status|rebuild], verify [--fast|--full|--release].

import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { getWorkspacePaths, resolveRepoRoot } from '../authority/workspace.ts'
import { ApprovalStore } from '../authority/approvals.ts'
import { HardPolicyEngine } from '../authority/policy.ts'
import { capturePreflightBaseline } from '../runtime/mission.ts'
import { SEATBELT_BIN } from '../runtime/sandbox.ts'
import { architecturePath, loadArchitecture, verifyArchitecture } from '../install/architecture.ts'
import { classifyModule } from '../install/manifest.ts'
import { loadRegistryFile, loadRegistryModules } from '../install/registry.ts'
import { planModuleTransaction, planUninstall, resolveModuleSource } from '../install/planner.ts'
import { executeModuleTransaction } from '../install/transaction.ts'
import { readCacheStatus, rebuildCache } from '../install/cache.ts'

interface Check {
  id: string
  ok: boolean
  detail: string
}

function asString(value: unknown): string | null {
  return typeof value === 'string' ? value : null
}

function gitHead(repoRoot: string): string {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim()
  } catch {
    return ''
  }
}

async function fastChecks(repoRoot: string): Promise<Check[]> {
  const checks: Check[] = []
  try {
    const denied = new HardPolicyEngine({ policyFile: getWorkspacePaths(repoRoot).policyFile }).getDeniedPatterns()
    checks.push({ id: 'hard_policy', ok: denied.length > 0, detail: `${denied.length} deny patterns loaded` })
  } catch (err) {
    checks.push({ id: 'hard_policy', ok: false, detail: err instanceof Error ? err.message : String(err) })
  }
  try {
    const arch = loadArchitecture(repoRoot)
    const errs = verifyArchitecture(arch)
    checks.push({
      id: 'architecture',
      ok: errs.length === 0,
      detail: errs.length > 0 ? errs.join('; ') : `${Object.keys(arch.seams).length} seams declared`,
    })
  } catch (err) {
    checks.push({ id: 'architecture', ok: false, detail: err instanceof Error ? err.message : String(err) })
  }
  let registry = null
  try {
    registry = loadRegistryFile(repoRoot)
    checks.push({ id: 'registry', ok: true, detail: `${registry.modules.length} modules registered` })
  } catch (err) {
    checks.push({ id: 'registry', ok: false, detail: err instanceof Error ? err.message : String(err) })
  }
  if (registry) {
    try {
      const loads = await loadRegistryModules(repoRoot)
      const bad = loads.filter((l) => !l.loaded)
      checks.push({
        id: 'registry_modules_load',
        ok: bad.length === 0,
        detail:
          bad.length > 0
            ? bad.map((b) => `${b.name}: ${b.errors.join(', ')}`).join('; ')
            : `${loads.length} module(s) loaded and seam-conformant`,
      })
    } catch (err) {
      checks.push({ id: 'registry_modules_load', ok: false, detail: err instanceof Error ? err.message : String(err) })
    }
    const cache = readCacheStatus(repoRoot, registry)
    checks.push({
      id: 'cache',
      ok: !cache.present || cache.valid,
      detail: !cache.present ? 'absent (optional; run epoch cache rebuild)' : cache.valid ? 'valid' : 'stale (run epoch cache rebuild)',
    })
  }
  return checks
}

function runCheckCommand(id: string, file: string, args: readonly string[], cwd: string, timeoutMs = 120_000): Check {
  try {
    const out = execFileSync(file, args, { cwd, encoding: 'utf8', timeout: timeoutMs, stdio: ['ignore', 'pipe', 'pipe'] })
    const tail = out.trim().split('\n').slice(-1)[0] ?? ''
    return { id, ok: true, detail: tail.slice(0, 200) }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return { id, ok: false, detail: msg.slice(0, 300) }
  }
}

export async function runInstallCli(
  positionals: readonly string[],
  values: Record<string, unknown>,
  cwd: string,
): Promise<boolean> {
  const first = positionals[0]
  const emit = (value: unknown): void => {
    process.stdout.write(JSON.stringify(value, null, 2) + '\n')
  }

  if (first === 'plan' && (positionals[1] === 'install' || positionals[1] === 'update')) {
    const repoRoot = resolveRepoRoot(cwd)
    const modArg = positionals[2]
    if (!modArg) throw new Error(`plan ${positionals[1]} requires a module path or name`)
    const action = positionals[1] === 'update' ? 'update' : 'install'
    const moduleDir = resolveModuleSource(repoRoot, asString(values['source']) ?? modArg, cwd)
    const plan = planModuleTransaction({ repoRoot, action, moduleDir })
    emit(plan)
    if (!plan.classificationOk) process.exitCode = 1
    return true
  }

  if (first === 'manifest' && positionals[1] === 'validate') {
    const repoRoot = resolveRepoRoot(cwd)
    const target = positionals[2]
    if (!target) throw new Error('manifest validate requires a module directory or module.yaml path')
    const abs = resolve(cwd, target)
    if (!existsSync(abs)) throw new Error(`manifest validate: '${target}' does not exist`)
    const moduleDir = statSync(abs).isDirectory() ? abs : dirname(abs)
    let arch = null
    try {
      arch = existsSync(architecturePath(repoRoot)) ? loadArchitecture(repoRoot) : null
    } catch {
      arch = null
    }
    const classification = classifyModule({ moduleDir, architecture: arch, repoRoot })
    emit(classification)
    if (!classification.ok) process.exitCode = 1
    return true
  }

  if (first === 'install' || first === 'update' || first === 'uninstall') {
    const repoRoot = resolveRepoRoot(cwd)
    const action = first
    const modArg = positionals[1]
    if (!modArg) throw new Error(`${action} requires a module path or name`)
    const plan =
      action === 'uninstall'
        ? planUninstall({ repoRoot, moduleName: modArg })
        : planModuleTransaction({
            repoRoot,
            action,
            moduleDir: resolveModuleSource(repoRoot, asString(values['source']) ?? modArg, cwd),
          })
    const approvals = new ApprovalStore(getWorkspacePaths(repoRoot).approvalsDir)
    const result = await executeModuleTransaction({ repoRoot, plan, approvals })
    emit({ ...result, classificationErrors: plan.errors })
    if (!result.ok) process.exitCode = 1
    return true
  }

  if (first === 'registry') {
    const repoRoot = resolveRepoRoot(cwd)
    emit(loadRegistryFile(repoRoot))
    return true
  }

  if (first === 'cache') {
    const repoRoot = resolveRepoRoot(cwd)
    const sub = positionals[1] ?? 'status'
    if (sub === 'rebuild') {
      const registry = loadRegistryFile(repoRoot)
      const res = rebuildCache(repoRoot, registry)
      emit({ status: 'rebuilt', ...res })
      return true
    }
    if (sub === 'status') {
      emit(readCacheStatus(repoRoot, loadRegistryFile(repoRoot)))
      return true
    }
    throw new Error(`Unknown cache subcommand '${sub}' (expected status|rebuild)`)
  }

  if (first === 'status') {
    const repoRoot = resolveRepoRoot(cwd)
    const ws = getWorkspacePaths(repoRoot)
    const registry = loadRegistryFile(repoRoot)
    const cache = readCacheStatus(repoRoot, registry)
    const dirty = capturePreflightBaseline(repoRoot)
    const missionFiles = existsSync(ws.missionsDir)
      ? readdirSync(ws.missionsDir).filter((f) => f.endsWith('.json'))
      : []
    const missionStates = missionFiles.map(
      (f) => (JSON.parse(readFileSync(join(ws.missionsDir, f), 'utf8')) as { state: string }).state,
    )
    emit({
      repoRoot,
      head: gitHead(repoRoot),
      dirty: { staged: dirty.staged.length, unstaged: dirty.unstaged.length, untracked: dirty.untracked.length },
      registry: {
        moduleCount: registry.modules.length,
        modules: registry.modules.map((m) => ({ name: m.name, version: m.version, seam: m.seam, opaque: m.opaque })),
      },
      cache: { present: cache.present, valid: cache.valid, inputsSha256: cache.computedInputsSha256 },
      missions: { total: missionFiles.length, blocked: missionStates.filter((s) => s === 'BLOCKED').length },
    })
    return true
  }


  if (first === 'doctor') {
    const repoRoot = resolveRepoRoot(cwd)
    const checks = await fastChecks(repoRoot)
    // Platform-aware: Seatbelt is macOS-only. Off macOS the check passes with an
    // explanatory detail; missions that require OS confinement still fail closed (I6).
    checks.push({
      id: 'seatbelt',
      ok: process.platform === 'darwin' ? existsSync(SEATBELT_BIN) : true,
      detail:
        process.platform === 'darwin'
          ? SEATBELT_BIN
          : `not applicable on ${process.platform} (Seatbelt is macOS-only; required OS confinement fails closed)`,
    })
    try {
      const v = execFileSync('codex', ['--version'], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe'],
      }).trim()
      checks.push({ id: 'codex_cli', ok: true, detail: v })
    } catch {
      checks.push({ id: 'codex_cli', ok: false, detail: 'codex CLI unavailable' })
    }
    const ok = checks.every((c) => c.ok)
    emit({ ok, repoRoot, checks })
    if (!ok) process.exitCode = 1
    return true
  }

  if (first === 'verify') {
    const repoRoot = resolveRepoRoot(cwd)
    const tier = values['release'] ? 'release' : values['full'] ? 'full' : 'fast'
    const checks = await fastChecks(repoRoot)
    if (tier === 'full' || tier === 'release') {
      checks.push(runCheckCommand('typecheck', 'tsc', ['-p', 'tsconfig.json', '--noEmit'], repoRoot))
    }
    if (tier === 'release') {
      checks.push(runCheckCommand('build_artifacts', 'npm', ['run', 'build:artifacts'], repoRoot))
      checks.push(runCheckCommand('build_check', 'npm', ['run', 'build:check'], repoRoot))
      const testDir = join(repoRoot, 'test')
      const testFiles = existsSync(testDir)
        ? readdirSync(testDir)
            .filter((f) => f.endsWith('.test.ts'))
            .sort()
            .map((f) => `test/${f}`)
        : []
      if (testFiles.length > 0) {
        checks.push(runCheckCommand('tests', 'node', ['--test', ...testFiles], repoRoot, 300_000))
      }
    }
    const ok = checks.every((c) => c.ok)
    emit({ tier, ok, repoRoot, checks })
    if (!ok) process.exitCode = 1
    return true
  }

  return false
}

