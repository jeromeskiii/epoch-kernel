// Workspace root resolution (strict git rev-parse) and dual lexical + realpath boundary checks.

import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, normalize, relative, resolve, sep } from 'node:path'
import { PolicyError } from '../types.ts'

export interface WorkspacePaths {
  readonly repoRoot: string
  readonly suitDir: string
  readonly policyFile: string
  readonly epochsDir: string
  readonly missionsDir: string
  readonly approvalsDir: string
  readonly transactionsDir: string
  readonly sandboxDir: string
  readonly logsDir: string
  readonly locksDir: string
}

export function resolveRepoRoot(cwd: string): string {
  try {
    const out = execFileSync('git', ['rev-parse', '--show-toplevel'], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim()
    if (!out) {
      throw new PolicyError('NO_GIT_ROOT', `Could not resolve Git repository root from ${cwd}`)
    }
    return realpathSync(out)
  } catch (err) {
    if (err instanceof PolicyError) throw err
    throw new PolicyError('NO_GIT_ROOT', `Refusing to run outside a Git repository (${cwd})`)
  }
}

export function getWorkspacePaths(repoRoot: string): WorkspacePaths {
  const realRoot = realpathSync(repoRoot)
  const suitDir = join(realRoot, '.suit')
  return {
    repoRoot: realRoot,
    suitDir,
    policyFile: join(suitDir, 'policy.yaml'),
    epochsDir: join(suitDir, 'epochs'),
    missionsDir: join(suitDir, 'missions'),
    approvalsDir: join(suitDir, 'approvals'),
    transactionsDir: join(suitDir, 'transactions'),
    sandboxDir: join(suitDir, 'sandbox'),
    logsDir: join(suitDir, 'logs'),
    locksDir: join(suitDir, 'locks'),
  }
}

export function ensureSuitLayout(ws: WorkspacePaths): void {
  for (const dir of [
    ws.suitDir,
    ws.epochsDir,
    ws.missionsDir,
    ws.approvalsDir,
    ws.transactionsDir,
    ws.sandboxDir,
    ws.logsDir,
    ws.locksDir,
  ]) {
    mkdirSync(dir, { recursive: true })
  }
}

/**
 * Resolves the realpath of a target even if the final file/leaf does not yet exist
 * by walking up to the deepest existing ancestor and resolving symlinks there.
 */
export function resolveDeepRealpath(candidatePath: string): string {
  const abs = resolve(candidatePath)
  const tail: string[] = []
  let cur = abs
  while (!existsSync(cur)) {
    const parent = dirname(cur)
    if (parent === cur) break
    tail.unshift(basename(cur))
    cur = parent
  }
  const realBase = existsSync(cur) ? realpathSync(cur) : cur
  return tail.length > 0 ? join(realBase, ...tail) : realBase
}

export function isInsideRoot(rootDir: string, candidatePath: string): boolean {
  const rel = relative(rootDir, candidatePath)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

export interface NormalizedTarget {
  readonly input: string
  readonly lexicalPath: string
  readonly realPath: string
  readonly relToBoundary: string
  readonly escapesBoundary: boolean
}

/**
 * Validates BOTH lexical path and realpath against the allowed boundary root.
 * Blocks `../` traversal, symlink escapes, and external mounts.
 */
export function normalizeBoundaryPath(boundaryRoot: string, rawPath: string, cwd = boundaryRoot): NormalizedTarget {
  const realBoundary = realpathSync(boundaryRoot)
  const lexicalRoot = normalize(resolve(boundaryRoot))
  const lexicalPath = normalize(isAbsolute(rawPath) ? rawPath : resolve(cwd, rawPath))
  const realPath = resolveDeepRealpath(lexicalPath)

  const lexicalInside = isInsideRoot(lexicalRoot, lexicalPath) || isInsideRoot(realBoundary, lexicalPath)
  const realInside = isInsideRoot(realBoundary, realPath)
  const escapesBoundary = !lexicalInside || !realInside
  const relToBoundary = escapesBoundary ? realPath : relative(realBoundary, realPath).split(sep).join('/')

  return {
    input: rawPath,
    lexicalPath,
    realPath,
    relToBoundary,
    escapesBoundary,
  }
}
