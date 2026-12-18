// Deterministic Hard Policy Engine.
// Never matches raw shell strings: parses argv, recursively unwraps sh -c / bash -c / eval,
// normalizes lexical + realpath targets, watches cwd and PWD, then evaluates DENY > GATE > ALLOW.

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

const SENSITIVE_BASENAMES = new Set(['.env', '.npmrc', '.netrc', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'known_hosts'])
const LOCKFILE_NAMES = new Set([
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'Cargo.lock',
  'poetry.lock',
  'go.sum',
])

const SHELL_WRAPPERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh'])

/** Tokenizes a POSIX-like shell command into sub-command argv arrays split on ;, &&, ||, |. */
export function parseShellSegments(input: string): string[][] {
  const segments: string[][] = []
  let current: string[] = []
  let token = ''
  let quote: "'" | '"' | null = null
  let escaped = false

  const pushToken = () => {
    if (token.length > 0) {
      current.push(token)
      token = ''
    }
  }
  const pushSegment = () => {
    pushToken()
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
    if (ch === '|' && input[i + 1] === '|') {
      pushSegment()
      i++
      continue
    }
    if (ch === '|') {
      pushSegment()
      continue
    }
    if (/\s/.test(ch)) {
      pushToken()
      continue
    }
    token += ch
  }
  pushSegment()
  return segments
}

/** Recursively unwraps `sh -c "..."`, `bash -lc "..."`, `eval ...`, `command ...` into concrete argvs. */
export function unwrapCommandArgvs(argv: readonly string[], depth = 0): string[][] {
  if (argv.length === 0 || depth > 8) return []
  const cleaned = [...argv]
  const cmd = basename(cleaned[0]!)

  if (cmd === 'command' && cleaned.length > 1) {
    return unwrapCommandArgvs(cleaned.slice(1), depth + 1)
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
      const subSegs = parseShellSegments(script)
      return [cleaned, ...subSegs.flatMap((seg) => unwrapCommandArgvs(seg, depth + 1))]
    }
  }

  return [cleaned]
}

function isSensitivePath(relOrAbsPath: string): { denied: boolean; ruleId?: string; reason?: string } {
  const norm = relOrAbsPath.replace(/\\/g, '/')
  const base = basename(norm)

  if (SENSITIVE_BASENAMES.has(base) || base.startsWith('.env.')) {
    return { denied: true, ruleId: 'DENY_SECRET_FILE', reason: `Access to secret file '${base}' is denied` }
  }
  if (base.endsWith('.pem') || base.endsWith('.key') || base.endsWith('.p12')) {
    return { denied: true, ruleId: 'DENY_PRIVATE_KEY', reason: `Access to key material '${base}' is denied` }
  }
  if (norm.includes('/.ssh/') || norm.endsWith('/.ssh') || norm.startsWith('.ssh/')) {
    return { denied: true, ruleId: 'DENY_SSH_ACCESS', reason: `Access to SSH directory '${norm}' is denied` }
  }
  if (/^\/proc\/[^/]+\/environ$/.test(norm)) {
    return { denied: true, ruleId: 'DENY_PROC_ENVIRON', reason: `Reading '${norm}' is denied` }
  }
  if (
    norm === '.suit/policy.yaml' ||
    norm.startsWith('.suit/logs/') ||
    norm === '.suit/logs' ||
    norm.startsWith('.suit/epochs/') ||
    norm === '.suit/epochs' ||
    norm.startsWith('.suit/approvals/') ||
    norm === '.suit/approvals'
  ) {
    return { denied: true, ruleId: 'DENY_SUIT_TAMPER', reason: `Tampering with '${norm}' is denied` }
  }
  return { denied: false }
}

function looksLikePathArg(arg: string): boolean {
  if (!arg || arg.startsWith('-')) return false
  return (
    arg.includes('/') ||
    arg.startsWith('.') ||
    arg.startsWith('~') ||
    arg.endsWith('.pem') ||
    arg.endsWith('.key') ||
    arg.endsWith('.json') ||
    arg.endsWith('.yaml') ||
    arg.endsWith('.yml') ||
    arg.endsWith('.lock') ||
    arg.endsWith('.ts') ||
    arg.endsWith('.js')
  )
}

export class HardPolicyEngine {
  readonly maxUnapprovedLines: number

  constructor(opts: { maxUnapprovedLines?: number } = {}) {
    this.maxUnapprovedLines = opts.maxUnapprovedLines ?? 400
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

      const sens = isSensitivePath(target.relToBoundary)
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
      if (req.operation !== 'read' && LOCKFILE_NAMES.has(base)) {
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

    const baseSegments = req.argv ? [[...req.argv]] : parseShellSegments(req.rawCommand ?? '')
    const expanded = baseSegments.flatMap((seg) => unwrapCommandArgvs(seg))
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

    // Global installs
    if (
      ((cmd === 'npm' || cmd === 'pnpm' || cmd === 'yarn') && (rest.includes('-g') || rest.includes('--global'))) ||
      (cmd === 'brew' && (rest[0] === 'install' || rest[0] === 'upgrade')) ||
      ((cmd === 'pip' || cmd === 'pip3') && rest[0] === 'install' && !rest.includes('--target'))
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

    // Git destructive rules & push gating
    if (cmd === 'git') {
      const sub = rest.find((a) => !a.startsWith('-'))
      if (sub === 'push') {
        if (rest.includes('--force') || rest.includes('-f') || rest.some((a) => a.startsWith('--force-with-lease'))) {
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
      if (sub === 'reset' && rest.includes('--hard')) {
        return {
          action: 'DENY',
          ruleId: 'DENY_GIT_RESET_HARD',
          reason: 'git reset --hard is denied',
          category: 'git_destructive',
          normalizedTargets: [],
          parsedArgv: [...argv],
        }
      }
      if (sub === 'clean' && rest.some((a) => /^-[a-zA-Z]*f[a-zA-Z]*$/.test(a) || a === '--force')) {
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
          normalizedTargets: rest.filter((a) => !a.startsWith('-') && a !== 'rm'),
          parsedArgv: [...argv],
        }
      }
    }

    // Dependency mutations
    if ((cmd === 'npm' || cmd === 'pnpm' || cmd === 'yarn') && ['install', 'add', 'remove', 'uninstall', 'update'].includes(rest[0] ?? '')) {
      return {
        action: 'GATE',
        ruleId: 'GATE_DEPENDENCY_CHANGE',
        reason: `Dependency mutation '${cmd} ${rest[0]}' requires bound human approval`,
        category: 'dependency_change',
        normalizedTargets: [],
        parsedArgv: [...argv],
      }
    }

    // Check path-like arguments against lexical + realpath confinement & sensitive files
    const pathArgs = rest.filter(looksLikePathArg)
    if (pathArgs.length > 0) {
      const op: 'read' | 'write' | 'delete' =
        cmd === 'rm' || cmd === 'unlink'
          ? 'delete'
          : ['cp', 'mv', 'touch', 'tee', 'sed', 'chmod', 'chown', 'truncate'].includes(cmd)
            ? 'write'
            : 'read'

      for (const rawArg of pathArgs) {
        // Catch raw /proc/*/environ before boundary normalization
        const rawSens = isSensitivePath(rawArg)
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
