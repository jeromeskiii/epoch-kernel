// RTK (Rust Token Killer) seam adapter for sandbox.exec(argv).
// Rewrites argv arrays via `rtk rewrite` and fails open on any error/timeout/unmatched command.

import { spawn } from 'node:child_process'
import { statSync } from 'node:fs'
import { join, resolve } from 'node:path'

export type RtkMode = 'auto' | 'on' | 'off'

export interface RtkRewriteResult {
  readonly argv: readonly string[]
  readonly command: string
  readonly original: string
}

export interface RtkRewriter {
  readonly binPath: string
  readonly mode: RtkMode
  rewrite(
    argv: readonly string[],
    opts?: { cwd?: string; env?: Record<string, string | undefined> },
  ): Promise<RtkRewriteResult | null>
}

const SAFE_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/

export function parseRtkMode(raw: unknown): RtkMode {
  if (raw === undefined || raw === null || raw === '') return 'auto'
  const s = String(raw).trim().toLowerCase()
  if (s === '0' || s === 'false' || s === 'off') return 'off'
  if (s === '1' || s === 'true' || s === 'on') return 'on'
  return 'auto'
}

export function resolveCommandPath(cmd: string, pathEnv = '/usr/bin:/bin'): string | null {
  if (!cmd) return null
  const sep = process.platform === 'win32' ? ';' : ':'
  const candidates =
    cmd.includes('/') || cmd.includes('\\')
      ? [resolve(cmd)]
      : pathEnv
          .split(sep)
          .filter(Boolean)
          .map((dir) => join(dir, cmd))
  for (const candidate of candidates) {
    try {
      const st = statSync(candidate)
      if (st.isFile() && (process.platform === 'win32' || (st.mode & 0o111) !== 0)) {
        return candidate
      }
    } catch {
      // Not present or unreadable.
    }
  }
  return null
}

export function shellJoin(argv: readonly string[]): string {
  return argv
    .map((arg) => {
      if (arg === '') return "''"
      if (SAFE_WORD.test(arg)) return arg
      return `'${arg.replace(/'/g, "'\\''")}'`
    })
    .join(' ')
}

export function shellSplit(command: string): string[] | null {
  const out: string[] = []
  let cur = ''
  let inToken = false
  let quote: "'" | '"' | null = null
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!
    if (quote === "'") {
      if (c === "'") quote = null
      else cur += c
      continue
    }
    if (quote === '"') {
      if (c === '"') quote = null
      else if (c === '\\' && i + 1 < command.length && /["\\$`\n]/.test(command[i + 1]!)) cur += command[++i]!
      else cur += c
      continue
    }
    if (c === "'" || c === '"') {
      quote = c
      inToken = true
    } else if (c === '\\') {
      if (i + 1 >= command.length) return null
      cur += command[++i]!
      inToken = true
    } else if (c === ' ' || c === '\t' || c === '\n') {
      if (inToken) {
        out.push(cur)
        cur = ''
        inToken = false
      }
    } else if ('|&;<>()'.includes(c)) {
      return null
    } else {
      cur += c
      inToken = true
    }
  }
  if (quote !== null) return null
  if (inToken) out.push(cur)
  return out
}

function runRewriteProbe(
  binPath: string,
  command: string,
  opts: { cwd?: string; env?: Record<string, string | undefined>; timeoutMs: number },
): Promise<{ exitCode: number | null; stdout: string; timedOut: boolean; failed: boolean }> {
  return new Promise((resolvePromise) => {
    const child = spawn(binPath, ['rewrite', '--', command], {
      cwd: opts.cwd,
      env: opts.env,
      detached: process.platform !== 'win32',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let timedOut = false
    let settled = false

    const killTree = () => {
      if (!child.pid) return
      try {
        if (process.platform !== 'win32') process.kill(-child.pid, 'SIGKILL')
        else process.kill(child.pid, 'SIGKILL')
      } catch {
        // Already exited.
      }
    }

    const finish = (res: { exitCode: number | null; stdout: string; timedOut: boolean; failed: boolean }) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise(res)
    }

    const timer = setTimeout(() => {
      timedOut = true
      killTree()
    }, opts.timeoutMs)

    child.stdout?.on('data', (chunk) => {
      if (stdout.length < 64 * 1024) stdout += String(chunk)
    })
    child.on('error', () => finish({ exitCode: null, stdout: '', timedOut, failed: true }))
    child.on('close', (code) => finish({ exitCode: code, stdout, timedOut, failed: false }))
  })
}

export function createRtkRewriter(opts: {
  mode?: RtkMode
  bin?: string
  pathEnv?: string
  timeoutMs?: number
} = {}): RtkRewriter | null {
  const mode = opts.mode ?? 'auto'
  if (mode === 'off') return null
  const pathEnv = opts.pathEnv ?? '/usr/bin:/bin'
  const binPath = resolveCommandPath(opts.bin ?? 'rtk', pathEnv)
  if (!binPath) return null
  const timeoutMs = opts.timeoutMs ?? 2000

  return {
    binPath,
    mode,
    async rewrite(argv, callOpts = {}) {
      if (argv.length === 0) return null
      if (argv[0] === binPath || resolveCommandPath(argv[0]!, pathEnv) === binPath) return null
      const command = shellJoin(argv)
      if (!command) return null
      const res = await runRewriteProbe(binPath, command, {
        cwd: callOpts.cwd,
        env: callOpts.env,
        timeoutMs,
      })
      if (res.failed || res.timedOut) return null
      if (res.exitCode !== 0 && res.exitCode !== 3) return null
      const rewritten = res.stdout.trim()
      if (!rewritten || rewritten === command) return null
      const parts = shellSplit(rewritten)
      if (!parts || parts.length === 0) return null
      if (parts[0] === 'rtk') parts[0] = binPath
      return { argv: parts, command: rewritten, original: command }
    },
  }
}
