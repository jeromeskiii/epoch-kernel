// Isolated Git worktree + fail-closed macOS Seatbelt OS confinement + process-group timeout.
// Invariant I6: A git worktree protects the checkout, not the host. Missing OS sandbox fails closed.

import { execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  asSnapshotId,
  SandboxError,
  type MissionId,
  type SandboxExecResult,
  type SandboxHandle,
  type SandboxProvider,
  type SnapshotId,
} from '../types.ts'
import { getWorkspacePaths } from '../authority/workspace.ts'
import { createRtkRewriter, parseRtkMode, type RtkRewriter } from './rtk.ts'

export const SEATBELT_BIN = '/usr/bin/sandbox-exec'

// Allowlist, not a copy of the host env: the operator shell carries API keys, wallet keys and
// agent sockets that agent-run commands must never inherit (BE-001). Callers opt in per key via opts.env.
const INHERITED_ENV_KEYS = ['PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'SHELL', 'TZ'] as const

export function inheritedChildEnv(source: Record<string, string | undefined>): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = {}
  for (const key of INHERITED_ENV_KEYS) {
    if (source[key] !== undefined) env[key] = source[key]
  }
  return env
}

/**
 * Pluggable SandboxProvider resolution (v0.4): only providers actually available in this build
 * resolve; anything else fails closed (Invariant I6: never silently fall back).
 */
export function resolveSandboxProvider(provider: string): SandboxProvider {
  if (provider === 'seatbelt') return new SeatbeltWorktreeSandboxProvider()
  throw new SandboxError(
    'SANDBOX_PROVIDER_UNAVAILABLE',
    `SandboxProvider '${provider}' is not available in this build; refusing silent fallback (I6)`,
  )
}

interface WorktreePorcelainEntry {
  x: string
  y: string
  path: string
  origPath?: string
}

function listWorktreeChanges(worktreePath: string): WorktreePorcelainEntry[] {
  const raw = execFileSync('git', ['status', '--porcelain=v1', '-uall', '-z'], {
    cwd: worktreePath,
    encoding: 'utf8',
  })
  const tokens = raw.split('\0')
  const entries: WorktreePorcelainEntry[] = []
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!
    if (!tok) continue
    const x = tok[0] ?? ' '
    const y = tok[1] ?? ' '
    const path = tok.slice(3)
    if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
      entries.push({ x, y, path, origPath: tokens[i + 1] })
      i += 1
    } else {
      entries.push({ x, y, path })
    }
  }
  return entries
}

function escapeSbpl(p: string): string {
  return p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

/**
 * Generates a strict macOS Seatbelt profile:
 * - Default allow for system reads/exec needed by Node/CLI runtimes
 * - Denies reads to sensitive credential dirs/files (SSH, AWS, GnuPG, kube, docker, gh, gcloud, keychains, netrc, npmrc, git-credentials, pypirc)
 * - Denies ALL file writes except inside the mission worktree, its git admin dir, and temp dirs
 */
export function buildSeatbeltProfile(opts: {
  worktreePath: string
  gitAdminDir: string
  privateTmpDir: string
  allowNetwork: boolean
  extraWritePaths?: readonly string[]
  extraReadPaths?: readonly string[]
  denyReadPaths?: readonly string[]
}): string {
  const home = homedir()
  const wt = existsSync(opts.worktreePath) ? realpathSync(opts.worktreePath) : opts.worktreePath
  const gitDir = existsSync(opts.gitAdminDir) ? realpathSync(opts.gitAdminDir) : opts.gitAdminDir
  const tmpDir = existsSync(opts.privateTmpDir) ? realpathSync(opts.privateTmpDir) : opts.privateTmpDir
  const writable = [
    wt,
    gitDir,
    tmpDir,
    ...(opts.extraWritePaths ?? []),
  ]

  const lines: string[] = [
    '(version 1)',
    '(allow default)',
    // Deny sensitive credential directories and files
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.ssh'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.aws'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.gnupg'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.kube'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.docker'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.config', 'gh'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.config', 'gcloud'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, 'Library', 'Keychains'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.netrc'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.npmrc'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.git-credentials'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.pypirc'))}"))`,
    ...(opts.denyReadPaths ?? []).map((p) => `(deny file-read* (literal "${escapeSbpl(p)}"))`),
    ...(opts.extraReadPaths ?? []).map((p) => `(allow file-read* (subpath "${escapeSbpl(p)}"))`),
    // Deny all writes everywhere, then re-allow strictly inside the mission worktree, its git admin dir, and its private tmpdir
    '(deny file-write*)',
    '(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper"))',
    ...writable.map((p) => `(allow file-write* (subpath "${escapeSbpl(p)}"))`),
  ]
  if (!opts.allowNetwork) {
    lines.push('(deny network-outbound (remote ip))')
  }
  return lines.join('\n')
}

export function runWithProcessGroupTimeout(
  file: string,
  args: readonly string[],
  opts: { cwd: string; env?: Record<string, string | undefined>; timeoutMs: number },
): Promise<SandboxExecResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const started = Date.now()
    const child = spawn(file, args, {
      cwd: opts.cwd,
      env: opts.env ?? process.env,
      detached: true, // Own process group so timeout kills the entire tree
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    let stdout = ''
    let stderr = ''
    let timedOut = false
    let settled = false

    child.stdout?.setEncoding?.('utf8')
    child.stderr?.setEncoding?.('utf8')
    child.stdout?.on('data', (chunk) => {
      stdout += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk) => {
      stderr += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
    })

    const killGroup = () => {
      if (!child.pid) return
      try {
        process.kill(-child.pid, 'SIGTERM')
      } catch {
        try {
          child.kill('SIGTERM')
        } catch {
          // Process already exited.
        }
      }
      setTimeout(() => {
        if (!child.pid || settled) return
        try {
          process.kill(-child.pid, 'SIGKILL')
        } catch {
          // Process already exited.
        }
      }, 1500)
    }

    const timer = setTimeout(() => {
      timedOut = true
      killGroup()
    }, opts.timeoutMs)

    child.on('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })

    child.on('close', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({
        exitCode: timedOut ? 124 : (code ?? 1),
        stdout,
        stderr,
        timedOut,
        durationMs: Date.now() - started,
      })
    })
  })
}

export class SeatbeltWorktreeSandboxProvider implements SandboxProvider {
  readonly id = 'sandbox-seatbelt'
  private readonly metaByHandle = new Map<string, { repoRoot: string; gitAdminDir: string; privateTmpDir: string }>()
  private readonly pausedHandles = new Set<string>()
  private readonly snapshots = new Map<string, { worktreePath: string; commit: string; label: string }>()
  private readonly rtkRewriter: RtkRewriter | null

  constructor(opts: { rtk?: RtkRewriter | null } = {}) {
    if (opts.rtk !== undefined) {
      this.rtkRewriter = opts.rtk
    } else {
      this.rtkRewriter = createRtkRewriter({
        mode: parseRtkMode(process.env['EPOCH_RTK']),
        bin: process.env['EPOCH_RTK_BIN'] ?? 'rtk',
        pathEnv: process.env['PATH'] ?? '/usr/bin:/bin',
        timeoutMs: Number(process.env['EPOCH_RTK_TIMEOUT_MS'] ?? 2000) || 2000,
      })
    }
  }

  async create(spec: {
    repoRoot: string
    missionId: MissionId
    requireOsSandbox: boolean
    mode: 'seatbelt' | 'worktree-only'
  }): Promise<SandboxHandle> {
    if (spec.requireOsSandbox) {
      if (spec.mode !== 'seatbelt') {
        throw new SandboxError(
          'SANDBOX_MODE_REQUIRED',
          `OS confinement is required but mode='${spec.mode}' (refusing silent fallback)`,
        )
      }
      if (process.platform !== 'darwin' || !existsSync(SEATBELT_BIN)) {
        throw new SandboxError(
          'SEATBELT_UNAVAILABLE',
          `Required Seatbelt binary '${SEATBELT_BIN}' is unavailable on ${process.platform}`,
        )
      }
    }

    const ws = getWorkspacePaths(spec.repoRoot)
    mkdirSync(ws.sandboxDir, { recursive: true })
    const baselineCommit = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: ws.repoRoot,
      encoding: 'utf8',
    }).trim()

    const worktreePath = join(ws.sandboxDir, `m-${spec.missionId}`)
    const branchName = `epoch/m-${spec.missionId}`

    if (existsSync(worktreePath)) {
      throw new SandboxError('WORKTREE_EXISTS', `Sandbox worktree already exists at ${worktreePath}`)
    }

    execFileSync('git', ['worktree', 'add', '-b', branchName, worktreePath, baselineCommit], {
      cwd: ws.repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    if (!existsSync(worktreePath)) {
      throw new SandboxError('WORKTREE_MISSING', `Refusing to run: worktree missing at ${worktreePath}`)
    }

    const realWorktree = realpathSync(worktreePath)
    const gitAdminDir = execFileSync('git', ['rev-parse', '--git-dir'], {
      cwd: realWorktree,
      encoding: 'utf8',
    }).trim()
    const absGitAdmin = gitAdminDir.startsWith('/') ? gitAdminDir : join(realWorktree, gitAdminDir)
    const privateTmpDir = join(ws.sandboxDir, `tmp-${spec.missionId}`)
    mkdirSync(privateTmpDir, { recursive: true })
    const realPrivateTmp = realpathSync(privateTmpDir)
    this.metaByHandle.set(spec.missionId, {
      repoRoot: ws.repoRoot,
      gitAdminDir: absGitAdmin,
      privateTmpDir: realPrivateTmp,
    })

    return {
      id: spec.missionId,
      mode: spec.mode,
      worktreePath: realWorktree,
      privateTmpDir: realPrivateTmp,
      branchName,
      baselineCommit,
    }
  }

  async exec(
    handle: SandboxHandle,
    argv: readonly string[],
    opts: { cwd?: string; env?: Record<string, string>; timeoutMs: number; allowNetwork?: boolean; extraReadPaths?: string[] },
  ): Promise<SandboxExecResult> {
    if (!existsSync(handle.worktreePath)) {
      throw new SandboxError('WORKTREE_MISSING', `Sandbox worktree missing at ${handle.worktreePath}`)
    }
    if (this.pausedHandles.has(handle.id)) {
      throw new SandboxError('SANDBOX_PAUSED', `Sandbox '${handle.id}' is paused; call resume() before exec`)
    }
    if (argv.length === 0) {
      throw new SandboxError('EMPTY_ARGV', 'Cannot execute empty argv in sandbox')
    }

    const meta = this.metaByHandle.get(handle.id)
    const privateTmpDir = meta?.privateTmpDir ?? join(handle.worktreePath, '.tmp')
    const cwd = opts.cwd ?? handle.worktreePath
    const env: Record<string, string | undefined> = {
      ...inheritedChildEnv(process.env),
      ...opts.env,
      PWD: cwd,
      TMPDIR: privateTmpDir,
    }

    let execArgv: readonly string[] = argv
    if (this.rtkRewriter) {
      const rw = await this.rtkRewriter.rewrite(argv, { cwd, env })
      if (rw && rw.argv.length > 0) {
        execArgv = rw.argv
        if (handle.mode === 'seatbelt') {
          env['XDG_DATA_HOME'] = env['XDG_DATA_HOME'] ?? privateTmpDir
          env['RTK_TELEMETRY_DISABLED'] = env['RTK_TELEMETRY_DISABLED'] ?? '1'
        }
      }
    }

    if (handle.mode === 'seatbelt') {
      if (!existsSync(SEATBELT_BIN)) {
        throw new SandboxError('SEATBELT_UNAVAILABLE', `Seatbelt binary missing at ${SEATBELT_BIN}`)
      }
      const gitAdminDir = meta?.gitAdminDir ?? join(handle.worktreePath, '.git')
      const repoEnvDeny = meta?.repoRoot
        ? ['.env', '.env.local', '.env.production'].map((f) => join(meta.repoRoot, f))
        : []
      const profile = buildSeatbeltProfile({
        worktreePath: handle.worktreePath,
        gitAdminDir,
        privateTmpDir,
        allowNetwork: opts.allowNetwork ?? false,
        extraReadPaths: opts.extraReadPaths,
        denyReadPaths: repoEnvDeny,
      })
      return runWithProcessGroupTimeout(SEATBELT_BIN, ['-p', profile, '--', ...execArgv], {
        cwd,
        env,
        timeoutMs: opts.timeoutMs,
      })
    }

    return runWithProcessGroupTimeout(execArgv[0]!, execArgv.slice(1), {
      cwd,
      env,
      timeoutMs: opts.timeoutMs,
    })
  }

  /**
   * Worktree sandboxes hold no live VM/process to suspend; pause is control-plane only and makes
   * `exec` reject until `resume` (docs: SPEC §6.3 — no-op-or-guard semantics on seatbelt).
   */
  async pause(handle: SandboxHandle): Promise<void> {
    this.pausedHandles.add(handle.id)
  }

  async resume(handle: SandboxHandle): Promise<void> {
    this.pausedHandles.delete(handle.id)
  }

  /**
   * Side-effect-free clone of the sandbox (working-tree state included) for isolated Witness judging.
   * The fork is an independent detached worktree; mutating it never touches the source sandbox.
   */
  async fork(handle: SandboxHandle): Promise<SandboxHandle> {
    if (!existsSync(handle.worktreePath)) {
      throw new SandboxError('WORKTREE_MISSING', `Sandbox worktree missing at ${handle.worktreePath}`)
    }
    const meta = this.metaByHandle.get(handle.id)
    const sandboxRoot = dirname(handle.worktreePath)
    const repoRoot = meta?.repoRoot ?? dirname(dirname(sandboxRoot))
    const forkId = `fork-${handle.id}-${randomUUID().slice(0, 8)}`
    const forkPath = join(sandboxRoot, forkId)
    if (existsSync(forkPath)) {
      throw new SandboxError('WORKTREE_EXISTS', `Fork worktree already exists at ${forkPath}`)
    }
    execFileSync('git', ['worktree', 'add', '--detach', forkPath, handle.baselineCommit], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const srcWt = handle.worktreePath
    for (const entry of listWorktreeChanges(srcWt)) {
      const dstAbs = join(forkPath, entry.path)
      if (entry.origPath) {
        const removed = join(forkPath, entry.origPath)
        if (existsSync(removed)) rmSync(removed)
      }
      if (entry.x === 'D' || entry.y === 'D') {
        if (existsSync(dstAbs)) rmSync(dstAbs)
        continue
      }
      const srcAbs = join(srcWt, entry.path)
      if (!existsSync(srcAbs)) continue
      mkdirSync(dirname(dstAbs), { recursive: true })
      writeFileSync(dstAbs, readFileSync(srcAbs))
    }
    const realFork = realpathSync(forkPath)
    const gitAdminDir = execFileSync('git', ['rev-parse', '--git-dir'], {
      cwd: realFork,
      encoding: 'utf8',
    }).trim()
    const absGitAdmin = gitAdminDir.startsWith('/') ? gitAdminDir : join(realFork, gitAdminDir)
    const privateTmpDir = join(sandboxRoot, `tmp-${forkId}`)
    mkdirSync(privateTmpDir, { recursive: true })
    const realTmp = realpathSync(privateTmpDir)
    this.metaByHandle.set(forkId, { repoRoot, gitAdminDir: absGitAdmin, privateTmpDir: realTmp })
    return {
      id: forkId,
      mode: handle.mode,
      worktreePath: realFork,
      privateTmpDir: realTmp,
      branchName: `epoch/${forkId}`,
      baselineCommit: handle.baselineCommit,
    }
  }

  /** Captures the sandbox working tree as a git tree/commit pinned under refs/epoch/snapshots/<id>. */
  async snapshot(handle: SandboxHandle, label: string): Promise<SnapshotId> {
    if (!existsSync(handle.worktreePath)) {
      throw new SandboxError('WORKTREE_MISSING', `Sandbox worktree missing at ${handle.worktreePath}`)
    }
    const wt = handle.worktreePath
    execFileSync('git', ['add', '-A'], { cwd: wt, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
    const tree = execFileSync('git', ['write-tree'], { cwd: wt, encoding: 'utf8' }).trim()
    const commit = execFileSync(
      'git',
      ['commit-tree', tree, '-p', handle.baselineCommit, '-m', `epoch snapshot ${label}`],
      { cwd: wt, encoding: 'utf8' },
    ).trim()
    const slug = label.replace(/[^a-zA-Z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'snap'
    const id = `snap-${slug}-${commit.slice(0, 12)}`
    execFileSync('git', ['update-ref', `refs/epoch/snapshots/${id}`, commit], {
      cwd: wt,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    this.snapshots.set(id, { worktreePath: wt, commit, label })
    return asSnapshotId(id)
  }

  async destroy(handle: SandboxHandle): Promise<void> {
    this.pausedHandles.delete(handle.id)
    const meta = this.metaByHandle.get(handle.id)
    let mainRoot = meta?.repoRoot
    if (!mainRoot && existsSync(handle.worktreePath)) {
      const commonDir = execFileSync('git', ['rev-parse', '--git-common-dir'], {
        cwd: handle.worktreePath,
        encoding: 'utf8',
      }).trim()
      mainRoot = commonDir.endsWith('/.git') ? commonDir.slice(0, -5) : commonDir
    }
    if (!mainRoot) {
      mainRoot = dirname(dirname(dirname(handle.worktreePath)))
    }

    try {
      execFileSync('git', ['worktree', 'remove', '--force', handle.worktreePath], {
        cwd: mainRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch {
      rmSync(handle.worktreePath, { recursive: true, force: true })
      try {
        execFileSync('git', ['worktree', 'prune'], {
          cwd: mainRoot,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        })
      } catch {
        // Ignore prune failure if repo root no longer exists.
      }
    }
    try {
      execFileSync('git', ['branch', '-D', handle.branchName], {
        cwd: mainRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch {
      // Branch may already be removed.
    }
    const tmpDir = meta?.privateTmpDir ?? handle.privateTmpDir
    if (tmpDir) {
      rmSync(tmpDir, { recursive: true, force: true })
    }
    this.metaByHandle.delete(handle.id)
  }
}
