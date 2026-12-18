// Deterministic Hard Policy Engine.
// Never matches raw shell strings: parses argv, recursively unwraps sh -c / bash -c / eval / xargs,
// extracts redirections & command substitutions, normalizes lexical + realpath targets,
// watches cwd and PWD, loads tightening rules from .suit/policy.yaml, and evaluates DENY > GATE > ALLOW.

import { existsSync, readFileSync } from 'node:fs'
import { basename } from 'node:path'
import {
  tightenAction,
  type AuthorityAction,
  type PolicyEvaluation,
} from '../types.ts'
import { normalizeBoundaryPath } from './workspace.ts'

export interface CommandPolicyRequest {
  readonly argv?: readonly string[]
  readonly rawCommand?: string
  readonly cwd: string
  readonly env?: Record<string, string | undefined>
  readonly boundaryRoot: string
}

export interface FilePolicyRequest {
  readonly operation: 'read' | 'write' | 'delete'
  readonly paths: readonly string[]
  readonly cwd: string
  readonly boundaryRoot: string
  readonly diffLineCount?: number
}

export interface PolicyFileConfig {
  denyPaths: string[]
  denyCommands: string[]
  denyGitSubcommands: string[]
  gateLockfiles: string[]
  maxUnapprovedLines?: number
}

const DEFAULT_MAX_UNAPPROVED_LINES = 400

const SENSITIVE_BASENAMES = new Set([
  '.env',
  '.npmrc',
  '.netrc',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'known_hosts',
])

const BASE_LOCKFILE_NAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'Cargo.lock',
  'poetry.lock',
  'go.sum',
])

const SHELL_WRAPPERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh'])
const TRANSPARENT_WRAPPERS = new Set(['command', 'nohup', 'time'])
const GIT_FLAGS_WITH_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix'])
const PKG_FLAGS_WITH_VALUE = new Set(['--prefix', '-C', '--cwd', '--target', '-t'])

const PROTECTED_SUIT_SUBPATHS = [
  '.suit/policy.yaml',
  '.suit/registry.json',
  '.suit/architecture.yaml',
  '.suit/logs',
  '.suit/epochs',
  '.suit/approvals',
  '.suit/missions',
  '.suit/locks',
  '.suit/sandbox',
  '.suit/transactions',
]

export interface RedirectionTarget {
  readonly op: 'read' | 'write'
  readonly target: string
}

export interface ParsedShellResult {
  readonly segments: string[][]
  readonly redirections: RedirectionTarget[]
  readonly substitutions: string[]
}

/** Parses the constrained YAML subset used by `.suit/policy.yaml` without external dependencies. */
export function loadPolicyFileConfig(policyFilePath: string): PolicyFileConfig {
  const cfg: PolicyFileConfig = {
    denyPaths: [],
    denyCommands: [],
    denyGitSubcommands: [],
    gateLockfiles: [],
  }
  if (!existsSync(policyFilePath)) return cfg

  const raw = readFileSync(policyFilePath, 'utf8')
  let section: 'deny' | 'gate' | null = null
  let listKey: string | null = null

  for (const rawLine of raw.split('\n')) {
    const line = rawLine.replace(/\s+#.*$/, '')
    if (!line.trim()) continue
    const indent = line.length - line.trimStart().length
    const trimmed = line.trim()

    if (indent === 0) {
      listKey = null
      if (trimmed === 'deny:') section = 'deny'
      else if (trimmed === 'gate:') section = 'gate'
      else section = null
      continue
    }

    if (trimmed.startsWith('- ') && section && listKey) {
      const val = trimmed.slice(2).trim().replace(/^["']|["']$/g, '')
      if (!val) continue
      if (section === 'deny' && listKey === 'paths') cfg.denyPaths.push(val)
      else if (section === 'deny' && listKey === 'commands') cfg.denyCommands.push(val)
      else if (section === 'deny' && listKey === 'git_subcommands') cfg.denyGitSubcommands.push(val)
      else if (section === 'gate' && listKey === 'lockfiles') cfg.gateLockfiles.push(val)
      continue
    }

    const kvMatch = trimmed.match(/^([a-zA-Z0-9_]+):\s*(.*)$/)
    if (kvMatch && section) {
      const key = kvMatch[1]!
      const val = kvMatch[2]!.trim()
      if (!val) {
        listKey = key
      } else {
        listKey = null
        if (section === 'gate' && key === 'max_unapproved_lines') {
          const parsed = Number(val)
          if (Number.isFinite(parsed) && parsed > 0) cfg.maxUnapprovedLines = parsed
        }
      }
    }
  }
  return cfg
}

function extractCommandSubstitutions(input: string): string[] {
  const subs: string[] = []
  let quote: "'" | '"' | null = null
  let escaped = false

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!
    if (escaped) {
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true
      continue
    }
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (ch === "'" && quote === null) {
      quote = "'"
      continue
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"'
      continue
    }
    if (ch === '$' && input[i + 1] === '(') {
      let depth = 1
      let j = i + 2
      let innerQuote: "'" | '"' | null = null
      let innerEsc = false
      while (j < input.length && depth > 0) {
        const c = input[j]!
        if (innerEsc) {
          innerEsc = false
        } else if (c === '\\' && innerQuote !== "'") {
          innerEsc = true
        } else if (innerQuote) {
          if (c === innerQuote) innerQuote = null
        } else if (c === "'" || c === '"') {
          innerQuote = c
        } else if (c === '(') {
          depth++
        } else if (c === ')') {
          depth--
        }
        j++
      }
      if (depth === 0) {
        subs.push(input.slice(i + 2, j - 1))
        i = j - 1
      }
    } else if (ch === '`') {
      let j = i + 1
      while (j < input.length && input[j] !== '`') {
        if (input[j] === '\\') j++
        j++
      }
      if (j < input.length) {
        subs.push(input.slice(i + 1, j))
        i = j
      }
    }
  }
  return subs
}

/** Parses POSIX-like shell commands into segments, redirection targets, and nested command substitutions. */
export function parseShellDetailed(input: string): ParsedShellResult {
  const segments: string[][] = []
  const redirections: RedirectionTarget[] = []
  let current: string[] = []
  let token = ''
  let quote: "'" | '"' | null = null
  let escaped = false
  let pendingRedir: 'read' | 'write' | null = null

  const pushToken = () => {
    if (token.length > 0) {
      if (pendingRedir) {
        redirections.push({ op: pendingRedir, target: token })
        pendingRedir = null
      } else {
        current.push(token)
      }
      token = ''
    }
  }
  const pushSegment = () => {
    pushToken()
    pendingRedir = null
    if (current.length > 0) {
      segments.push(current)
      current = []
    }
  }

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!
    if (escaped) {
      token += ch
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== "'") {
      escaped = true
      continue
    }
    if (quote) {
      if (ch === quote) {
        quote = null
      } else {
        token += ch
      }
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === ';' || ch === '\n') {
      pushSegment()
      continue
    }
    if (ch === '&' && input[i + 1] === '&') {
      pushSegment()
      i++
      continue
    }
    if (ch === '&' && input[i + 1] === '>') {
      pushToken()
      pendingRedir = 'write'
      i++
      if (input[i + 1] === '>') i++
      continue
    }
    if (ch === '&') {
      pushSegment()
      continue
    }
    if (ch === '|' && input[i + 1] === '|') {
      pushSegment()
      i++
      continue
    }
    if (ch === '|') {
      pushSegment()
      continue
    }
    if ((ch === '2' || ch === '1') && input[i + 1] === '>' && token.length === 0) {
      pendingRedir = 'write'
      i++
      if (input[i + 1] === '>') i++
      continue
    }
    if (ch === '>') {
      pushToken()
      pendingRedir = 'write'
      if (input[i + 1] === '>') i++
      continue
    }
    if (ch === '<') {
      pushToken()
      pendingRedir = 'read'
      continue
    }
    if (/\s/.test(ch)) {
      pushToken()
      continue
    }
    token += ch
  }
  pushSegment()

  const substitutions = extractCommandSubstitutions(input)
  for (const sub of substitutions) {
    const nested = parseShellDetailed(sub)
    segments.push(...nested.segments)
    redirections.push(...nested.redirections)
  }

  return { segments, redirections, substitutions }
}

/** Tokenizes a POSIX-like shell command into sub-command argv arrays split on ;, &&, ||, |. */
export function parseShellSegments(input: string): string[][] {
  return parseShellDetailed(input).segments
}

/** Recursively unwraps `sh -c "..."`, `bash -lc "..."`, `eval ...`, `xargs ...`, `command ...` into concrete argvs. */
export function unwrapCommandArgvs(argv: readonly string[], depth = 0): string[][] {
  if (argv.length === 0 || depth > 8) return []
  const cleaned = [...argv]
  const cmd = basename(cleaned[0]!)

  if (TRANSPARENT_WRAPPERS.has(cmd) && cleaned.length > 1) {
    return unwrapCommandArgvs(cleaned.slice(1), depth + 1)
  }

  if (cmd === 'nice' && cleaned.length > 1) {
    let idx = 1
    if (cleaned[idx] === '-n' && cleaned[idx + 1] !== undefined) idx += 2
    else if (cleaned[idx]?.startsWith('-')) idx += 1
    if (idx < cleaned.length) return unwrapCommandArgvs(cleaned.slice(idx), depth + 1)
  }

  if (cmd === 'xargs' && cleaned.length > 1) {
    let idx = 1
    while (idx < cleaned.length && cleaned[idx]!.startsWith('-')) {
      const f = cleaned[idx]!
      if (f === '-I' || f === '-n' || f === '-P' || f === '-L' || f === '-d' || f === '-s') idx += 2
      else idx += 1
    }
    if (idx < cleaned.length) {
      return [cleaned, ...unwrapCommandArgvs(cleaned.slice(idx), depth + 1)]
    }
  }

  if (cmd === 'eval' && cleaned.length > 1) {
    const inner = cleaned.slice(1).join(' ')
    const subSegs = parseShellSegments(inner)
    return [cleaned, ...subSegs.flatMap((seg) => unwrapCommandArgvs(seg, depth + 1))]
  }

  if (SHELL_WRAPPERS.has(cmd)) {
    const cIndex = cleaned.findIndex((arg, idx) => idx > 0 && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg))
    if (cIndex >= 0 && cleaned[cIndex + 1] !== undefined) {
      const script = cleaned[cIndex + 1]!
      const parsed = parseShellDetailed(script)
      const expanded = parsed.segments.flatMap((seg) => unwrapCommandArgvs(seg, depth + 1))
      for (const r of parsed.redirections) {
        expanded.push([r.op === 'write' ? 'tee' : 'cat', r.target])
      }
      return [cleaned, ...expanded]
    }
  }

  return [cleaned]
}

function matchesSimpleGlob(pattern: string, normPath: string): boolean {
  const base = basename(normPath)
  if (pattern.startsWith('**/') && pattern.endsWith('/**')) {
    const inner = pattern.slice(3, -3)
    return normPath.includes(`/${inner}/`) || normPath.startsWith(`${inner}/`) || normPath.endsWith(`/${inner}`)
  }
  if (pattern.endsWith('/**')) {
    const prefix = pattern.slice(0, -3)
    return normPath === prefix || normPath.startsWith(`${prefix}/`)
  }
  if (pattern.startsWith('*.')) {
    return base.endsWith(pattern.slice(1))
  }
  if (pattern.endsWith('.*')) {
    return base.startsWith(pattern.slice(0, -1))
  }
  return normPath === pattern || base === pattern
}

function isSensitivePath(
  relOrAbsPath: string,
  extraDenyPatterns: readonly string[] = [],
): { denied: boolean; ruleId?: string; reason?: string } {
  const norm = relOrAbsPath.replace(/\\/g, '/')
  const base = basename(norm)

  if (SENSITIVE_BASENAMES.has(base) || base.startsWith('.env.')) {
    return { denied: true, ruleId: 'DENY_SECRET_FILE', reason: `Access to secret file '${base}' is denied` }
  }
  if (base.endsWith('.pem') || base.endsWith('.key') || base.endsWith('.p12')) {
    return { denied: true, ruleId: 'DENY_PRIVATE_KEY', reason: `Access to key material '${base}' is denied` }
  }
  if (
    norm.includes('/.ssh/') ||
    norm.endsWith('/.ssh') ||
    norm.startsWith('.ssh/') ||
    norm.includes('/.aws/') ||
    norm.startsWith('.aws/') ||
    norm.includes('/.gnupg/') ||
    norm.startsWith('.gnupg/') ||
    norm.includes('/.config/gh/') ||
    norm.startsWith('.config/gh/')
  ) {
    return { denied: true, ruleId: 'DENY_SSH_ACCESS', reason: `Access to credential directory '${norm}' is denied` }
  }
  if (/^\/proc\/[^/]+\/environ$/.test(norm)) {
    return { denied: true, ruleId: 'DENY_PROC_ENVIRON', reason: `Reading '${norm}' is denied` }
  }
  for (const sub of PROTECTED_SUIT_SUBPATHS) {
    if (norm === sub || norm.startsWith(`${sub}/`)) {
      return { denied: true, ruleId: 'DENY_SUIT_TAMPER', reason: `Tampering with '${norm}' is denied` }
    }
  }
  for (const pat of extraDenyPatterns) {
    if (matchesSimpleGlob(pat, norm)) {
      return { denied: true, ruleId: 'DENY_POLICY_PATH', reason: `Path '${norm}' matches denied policy pattern '${pat}'` }
    }
  }
  return { denied: false }
}

function firstPositionalAfterFlags(
  args: readonly string[],
  flagsWithValue: ReadonlySet<string>,
): { positional: string | undefined; index: number; collectedFlagPaths: string[] } {
  const collectedFlagPaths: string[] = []
  let i = 0
  while (i < args.length) {
    const arg = args[i]!
    if (arg === '--') {
      return { positional: args[i + 1], index: i + 1, collectedFlagPaths }
    }
    if (arg.startsWith('-')) {
      if (flagsWithValue.has(arg) && args[i + 1] !== undefined) {
        if (arg === '-C' || arg === '--git-dir' || arg === '--work-tree' || arg === '--prefix' || arg === '--cwd') {
          collectedFlagPaths.push(args[i + 1]!)
        }
        i += 2
        continue
      }
      i += 1
      continue
    }
    return { positional: arg, index: i, collectedFlagPaths }
  }
  return { positional: undefined, index: args.length, collectedFlagPaths }
}

function looksLikePathArg(arg: string, lockfiles: ReadonlySet<string>): boolean {
  if (!arg || arg.startsWith('-')) return false
  const base = basename(arg)
  if (SENSITIVE_BASENAMES.has(base) || lockfiles.has(base) || base === 'Dockerfile' || base.startsWith('.env')) {
    return true
  }
  return (
    arg.includes('/') ||
    arg.startsWith('.') ||
    arg.startsWith('~') ||
    arg.endsWith('.pem') ||
    arg.endsWith('.key') ||
    arg.endsWith('.p12') ||
    arg.endsWith('.json') ||
    arg.endsWith('.yaml') ||
    arg.endsWith('.yml') ||
    arg.endsWith('.lock') ||
    arg.endsWith('.ts') ||
    arg.endsWith('.js')
  )
}

export interface ToolPolicyCandidates {
  paths: string[]
  command?: string
  argv?: string[]
}

/** Extracts policy-relevant path/command candidates from raw tool arguments (shared by firewall + CLI). */
export function extractPolicyCandidates(args: Record<string, unknown>): ToolPolicyCandidates {
  const paths: string[] = []
  for (const key of ['path', 'file', 'filePath', 'target']) {
    if (typeof args[key] === 'string') paths.push(args[key] as string)
  }
  const command = typeof args['command'] === 'string' ? (args['command'] as string) : undefined
  const argv = Array.isArray(args['argv']) ? (args['argv'] as unknown[]).map(String) : undefined
  return { paths, command, argv }
}

export class HardPolicyEngine {
  readonly maxUnapprovedLines: number
  readonly lockfileNames: ReadonlySet<string>
  readonly extraDenyPaths: readonly string[]
  readonly extraDenyCommands: readonly string[]
  readonly extraDenyGitSubcommands: readonly string[]

  constructor(opts: { maxUnapprovedLines?: number; policyFile?: string } = {}) {
    const fileCfg = opts.policyFile ? loadPolicyFileConfig(opts.policyFile) : null
    const baseMax = opts.maxUnapprovedLines ?? DEFAULT_MAX_UNAPPROVED_LINES
    // YAML config may only tighten max_unapproved_lines, never relax above the base ceiling.
    this.maxUnapprovedLines =
      fileCfg?.maxUnapprovedLines !== undefined
        ? Math.min(baseMax, fileCfg.maxUnapprovedLines)
        : baseMax
    this.lockfileNames = new Set([...BASE_LOCKFILE_NAMES, ...(fileCfg?.gateLockfiles ?? [])])
    this.extraDenyPaths = fileCfg?.denyPaths ?? []
    this.extraDenyCommands = fileCfg?.denyCommands ?? []
    this.extraDenyGitSubcommands = fileCfg?.denyGitSubcommands ?? []
  }

  /** Returns the effective denied path/command patterns for RL warrantMask projection. */
  getDeniedPatterns(): string[] {
    return [
      '.env',
      '.env.*',
      '*.pem',
      '*.key',
      '*.p12',
      '**/.ssh/**',
      ...PROTECTED_SUIT_SUBPATHS,
      ...this.extraDenyPaths,
      ...this.extraDenyCommands,
      ...this.extraDenyGitSubcommands.map((s) => `git ${s}`),
    ]
  }

  evaluateFileOperation(req: FilePolicyRequest): PolicyEvaluation {
    const normalizedTargets: string[] = []
    let result: PolicyEvaluation = {
      action: 'ALLOW',
      ruleId: 'ALLOW_DEFAULT',
      reason: 'Within workspace boundary',
      normalizedTargets,
    }

    for (const rawPath of req.paths) {
      const target = normalizeBoundaryPath(req.boundaryRoot, rawPath, req.cwd)
      normalizedTargets.push(target.relToBoundary)

      if (target.escapesBoundary) {
        return {
          action: 'DENY',
          ruleId: 'DENY_WORKSPACE_ESCAPE',
          reason: `Path '${rawPath}' resolves outside boundary (${target.realPath})`,
          category: 'workspace_escape',
          normalizedTargets,
        }
      }

      const sens = isSensitivePath(target.relToBoundary, this.extraDenyPaths)
      if (sens.denied) {
        if (sens.ruleId === 'DENY_SUIT_TAMPER' && req.operation === 'read') {
          // Reading policy/logs is non-mutating; writing/deleting is hard DENY.
        } else {
          return {
            action: 'DENY',
            ruleId: sens.ruleId!,
            reason: sens.reason!,
            category: 'sensitive_path',
            normalizedTargets,
          }
        }
      }

      const rel = target.relToBoundary
      const base = basename(rel)
      if (req.operation === 'delete') {
        result = this.pickStricter(result, {
          action: 'GATE',
          ruleId: 'GATE_FILE_DELETE',
          reason: `Deleting '${rel}' requires bound human approval`,
          category: 'file_delete',
          normalizedTargets,
        })
      }
      if (req.operation !== 'read' && this.lockfileNames.has(base)) {
        result = this.pickStricter(result, {
          action: 'GATE',
          ruleId: 'GATE_LOCKFILE_EDIT',
          reason: `Modifying dependency/lockfile '${rel}' requires bound human approval`,
          category: 'lockfile_edit',
          normalizedTargets,
        })
      }
      if (req.operation !== 'read' && (rel.includes('migrations/') || rel.startsWith('migrations/'))) {
        result = this.pickStricter(result, {
          action: 'GATE',
          ruleId: 'GATE_DB_MIGRATION',
          reason: `Modifying migration '${rel}' requires bound human approval`,
          category: 'db_migration',
          normalizedTargets,
        })
      }
      if (
        req.operation !== 'read' &&
        (rel.startsWith('.github/workflows/') || base === 'Dockerfile' || rel.startsWith('infra/') || rel.startsWith('terraform/'))
      ) {
        result = this.pickStricter(result, {
          action: 'GATE',
          ruleId: 'GATE_CI_CD_CHANGE',
          reason: `Modifying CI/CD or infra file '${rel}' requires bound human approval`,
          category: 'ci_cd_change',
          normalizedTargets,
        })
      }
    }

    if (req.diffLineCount !== undefined && req.diffLineCount > this.maxUnapprovedLines) {
      result = this.pickStricter(result, {
        action: 'GATE',
        ruleId: 'GATE_LARGE_DIFF',
        reason: `Diff of ${req.diffLineCount} lines exceeds unapproved limit (${this.maxUnapprovedLines})`,
        category: 'large_destructive_diff',
        normalizedTargets,
      })
    }

    return result
  }

  evaluateCommand(req: CommandPolicyRequest): PolicyEvaluation {
    // Watch both cwd and env.PWD before evaluating command args.
    const cwdCheck = normalizeBoundaryPath(req.boundaryRoot, req.cwd, req.boundaryRoot)
    if (cwdCheck.escapesBoundary) {
      return {
        action: 'DENY',
        ruleId: 'DENY_CWD_ESCAPE',
        reason: `cwd '${req.cwd}' escapes workspace boundary`,
        category: 'workspace_escape',
        normalizedTargets: [cwdCheck.realPath],
      }
    }
    const envPwd = req.env?.['PWD']
    if (envPwd) {
      const pwdCheck = normalizeBoundaryPath(req.boundaryRoot, envPwd, req.boundaryRoot)
      if (pwdCheck.escapesBoundary) {
        return {
          action: 'DENY',
          ruleId: 'DENY_PWD_ESCAPE',
          reason: `PWD '${envPwd}' escapes workspace boundary`,
          category: 'workspace_escape',
          normalizedTargets: [pwdCheck.realPath],
        }
      }
    }

    const parsed = req.argv
      ? { segments: [[...req.argv]], redirections: [] as RedirectionTarget[], substitutions: [] }
      : parseShellDetailed(req.rawCommand ?? '')
    const expanded = parsed.segments.flatMap((seg) => unwrapCommandArgvs(seg))
    const allTargets: string[] = []
    let result: PolicyEvaluation = {
      action: 'ALLOW',
      ruleId: 'ALLOW_DEFAULT',
      reason: 'Command passed hard policy',
      normalizedTargets: allTargets,
      parsedArgv: expanded[0],
    }

    for (const argv of expanded) {
      if (argv.length === 0) continue
      const evalOne = this.evaluateSingleArgv(argv, req.cwd, req.boundaryRoot)
      allTargets.push(...evalOne.normalizedTargets)
      if (evalOne.action === 'DENY') return { ...evalOne, normalizedTargets: allTargets }
      result = this.pickStricter(result, { ...evalOne, normalizedTargets: allTargets })
    }

    for (const redir of parsed.redirections) {
      const redirEval = this.evaluateFileOperation({
        operation: redir.op,
        paths: [redir.target],
        cwd: req.cwd,
        boundaryRoot: req.boundaryRoot,
      })
      allTargets.push(...redirEval.normalizedTargets)
      if (redirEval.action === 'DENY') return { ...redirEval, normalizedTargets: allTargets }
      result = this.pickStricter(result, { ...redirEval, normalizedTargets: allTargets })
    }

    return result
  }

  private evaluateSingleArgv(argv: readonly string[], cwd: string, boundaryRoot: string): PolicyEvaluation {
    const cmd = basename(argv[0]!)
    const rest = argv.slice(1)

    // Privilege escalation
    if (cmd === 'sudo' || cmd === 'su') {
      return {
        action: 'DENY',
        ruleId: 'DENY_PRIVILEGE_ESCALATION',
        reason: `Privilege escalation command '${cmd}' is denied`,
        category: 'privilege_escalation',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }
    if (
      cmd === 'chmod' &&
      rest.some((a) => /(?:^|[ugo,])[+=]s\b|^0?[2467][0-7]{3}$/.test(a))
    ) {
      return {
        action: 'DENY',
        ruleId: 'DENY_PRIVILEGE_ESCALATION',
        reason: `Setuid/setgid chmod '${argv.join(' ')}' is denied`,
        category: 'privilege_escalation',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    // Policy-configured denied commands
    if (this.extraDenyCommands.includes(cmd)) {
      return {
        action: 'DENY',
        ruleId: 'DENY_POLICY_COMMAND',
        reason: `Command '${cmd}' is denied by policy`,
        category: 'policy_command',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    // Environment dumps
    if (cmd === 'env' || cmd === 'printenv' || (cmd === 'export' && rest.includes('-p'))) {
      return {
        action: 'DENY',
        ruleId: 'DENY_ENV_DUMP',
        reason: `Environment dump command '${cmd}' is denied`,
        category: 'env_dump',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    // Global installs (resolve subcommand past leading flags like --prefix / -C)
    const pkgPos = firstPositionalAfterFlags(rest, PKG_FLAGS_WITH_VALUE)
    const pkgSub = pkgPos.positional
    if (
      ((cmd === 'npm' || cmd === 'pnpm' || cmd === 'yarn') && (rest.includes('-g') || rest.includes('--global'))) ||
      (cmd === 'brew' && (pkgSub === 'install' || pkgSub === 'upgrade')) ||
      ((cmd === 'pip' || cmd === 'pip3') && pkgSub === 'install' && !rest.includes('--target'))
    ) {
      return {
        action: 'DENY',
        ruleId: 'DENY_GLOBAL_INSTALL',
        reason: `Global package install '${argv.join(' ')}' is denied`,
        category: 'global_install',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    // Git destructive rules & push gating (handles `git -C <dir> <subcommand> ...`)
    if (cmd === 'git') {
      const gitPos = firstPositionalAfterFlags(rest, GIT_FLAGS_WITH_VALUE)
      if (gitPos.collectedFlagPaths.length > 0) {
        const flagPathEval = this.evaluateFileOperation({
          operation: 'read',
          paths: gitPos.collectedFlagPaths,
          cwd,
          boundaryRoot,
        })
        if (flagPathEval.action === 'DENY') return { ...flagPathEval, parsedArgv: [...argv] }
      }
      const sub = gitPos.positional
      const subArgs = rest.slice(gitPos.index + 1)

      if (sub === 'push') {
        if (subArgs.includes('--force') || subArgs.includes('-f') || subArgs.some((a) => a.startsWith('--force-with-lease'))) {
          return {
            action: 'DENY',
            ruleId: 'DENY_GIT_FORCE_PUSH',
            reason: 'git push --force / -f / --force-with-lease is denied',
            category: 'git_destructive',
            normalizedTargets: [],
            parsedArgv: [...argv],
          }
        }
        return {
          action: 'GATE',
          ruleId: 'GATE_GIT_PUSH',
          reason: 'git push requires bound human approval',
          category: 'git_push',
          normalizedTargets: [],
          parsedArgv: [...argv],
        }
      }
      if (sub === 'reset' && subArgs.includes('--hard')) {
        return {
          action: 'DENY',
          ruleId: 'DENY_GIT_RESET_HARD',
          reason: 'git reset --hard is denied',
          category: 'git_destructive',
          normalizedTargets: [],
          parsedArgv: [...argv],
        }
      }
      if (sub === 'clean' && subArgs.some((a) => /^-[a-zA-Z]*f[a-zA-Z]*$/.test(a) || a === '--force')) {
        return {
          action: 'DENY',
          ruleId: 'DENY_GIT_CLEAN_FORCE',
          reason: 'git clean -f is denied',
          category: 'git_destructive',
          normalizedTargets: [],
          parsedArgv: [...argv],
        }
      }
      if (sub === 'rm') {
        return {
          action: 'GATE',
          ruleId: 'GATE_FILE_DELETE',
          reason: 'git rm requires bound human approval',
          category: 'file_delete',
          normalizedTargets: subArgs.filter((a) => !a.startsWith('-')),
          parsedArgv: [...argv],
        }
      }
    }

    // Dependency mutations
    if ((cmd === 'npm' || cmd === 'pnpm' || cmd === 'yarn') && ['install', 'add', 'remove', 'uninstall', 'update'].includes(pkgSub ?? '')) {
      return {
        action: 'GATE',
        ruleId: 'GATE_DEPENDENCY_CHANGE',
        reason: `Dependency mutation '${cmd} ${pkgSub}' requires bound human approval`,
        category: 'dependency_change',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    const op: 'read' | 'write' | 'delete' =
      cmd === 'rm' || cmd === 'unlink'
        ? 'delete'
        : ['cp', 'mv', 'touch', 'tee', 'sed', 'chmod', 'chown', 'truncate'].includes(cmd)
          ? 'write'
          : 'read'

    // Check every non-flag arg for raw sensitive paths (catches plain basenames like `id_rsa`)
    for (const rawArg of rest) {
      if (rawArg.startsWith('-')) continue
      const rawSens = isSensitivePath(rawArg, this.extraDenyPaths)
      if (rawSens.denied && (rawSens.ruleId !== 'DENY_SUIT_TAMPER' || op !== 'read')) {
        return {
          action: 'DENY',
          ruleId: rawSens.ruleId!,
          reason: rawSens.reason!,
          category: 'sensitive_path',
          normalizedTargets: [rawArg],
          parsedArgv: [...argv],
        }
      }
    }

    // Check path-like arguments against lexical + realpath confinement & sensitive files
    const pathArgs = rest.filter((arg) => looksLikePathArg(arg, this.lockfileNames))
    if (pathArgs.length > 0) {
      const fileEval = this.evaluateFileOperation({
        operation: op,
        paths: pathArgs,
        cwd,
        boundaryRoot,
      })
      if (fileEval.action !== 'ALLOW') {
        return { ...fileEval, parsedArgv: [...argv] }
      }
    }

    if (cmd === 'rm' || cmd === 'unlink') {
      return {
        action: 'GATE',
        ruleId: 'GATE_FILE_DELETE',
        reason: `File deletion via '${cmd}' requires bound human approval`,
        category: 'file_delete',
        normalizedTargets: pathArgs,
        parsedArgv: [...argv],
      }
    }

    return {
      action: 'ALLOW',
      ruleId: 'ALLOW_DEFAULT',
      reason: 'Command allowed',
      normalizedTargets: pathArgs,
      parsedArgv: [...argv],
    }
  }

  private pickStricter(a: PolicyEvaluation, b: PolicyEvaluation): PolicyEvaluation {
    return tightenAction(a.action, b.action) === b.action && b.action !== a.action ? b : a
  }
}

/**
 * Enforces Invariant I2 (Authority Monotonicity):
 * Hard Policy > Human Approval > Deterministic Decision > Model Recommendation > Agent.
 */
export function resolveAuthority(input: {
  hardPolicy: AuthorityAction
  hasValidApproval: boolean
  deterministicDecision?: AuthorityAction
  modelRecommendation?: AuthorityAction
}): AuthorityAction {
  if (input.hardPolicy === 'DENY') return 'DENY'
  let effective: AuthorityAction = input.hardPolicy
  if (effective === 'GATE' && input.hasValidApproval) {
    effective = 'ALLOW'
  }
  if (input.deterministicDecision) {
    effective = tightenAction(effective, input.deterministicDecision)
  }
  if (input.modelRecommendation) {
    effective = tightenAction(effective, input.modelRecommendation)
  }
  return effective
}
