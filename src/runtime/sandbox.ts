// Isolated Git worktree + fail-closed macOS Seatbelt OS confinement + process-group timeout.
// Invariant I6: A git worktree protects the checkout, not the host. Missing OS sandbox fails closed.

import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, realpathSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  SandboxError,
  type MissionId,
  type SandboxExecResult,
  type SandboxHandle,
  type SandboxProvider,
} from '../types.ts'
import { getWorkspacePaths } from '../authority/workspace.ts'

export const SEATBELT_BIN = '/usr/bin/sandbox-exec'

function escapeSbpl(p: string): string {
  return p.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

/**
 * Generates a strict macOS Seatbelt profile:
 * - Default allow for system reads/exec needed by Node/CLI runtimes
 * - Denies reads to sensitive user credential dirs (~/.ssh, ~/.aws, ~/.gnupg)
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
  const wt = realpathSync(opts.worktreePath)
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
    `(deny file-read* (subpath "${escapeSbpl(join(home, '.config', 'gh'))}"))`,
    `(deny file-read* (subpath "${escapeSbpl(join(home, 'Library', 'Keychains'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.netrc'))}"))`,
    `(deny file-read* (literal "${escapeSbpl(join(home, '.npmrc'))}"))`,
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
    if (argv.length === 0) {
      throw new SandboxError('EMPTY_ARGV', 'Cannot execute empty argv in sandbox')
    }

    const meta = this.metaByHandle.get(handle.id)
    const privateTmpDir = meta?.privateTmpDir ?? join(handle.worktreePath, '.tmp')
    const cwd = opts.cwd ?? handle.worktreePath
    const env: Record<string, string | undefined> = {
      ...process.env,
      ...opts.env,
      PWD: cwd,
      TMPDIR: privateTmpDir,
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
      return runWithProcessGroupTimeout(SEATBELT_BIN, ['-p', profile, '--', ...argv], {
        cwd,
        env,
        timeoutMs: opts.timeoutMs,
      })
    }

    return runWithProcessGroupTimeout(argv[0]!, argv.slice(1), {
      cwd,
      env,
      timeoutMs: opts.timeoutMs,
    })
  }

  async destroy(handle: SandboxHandle): Promise<void> {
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
