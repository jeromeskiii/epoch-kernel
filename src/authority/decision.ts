// Deterministic DecisionProvider seam (v0.2).
// Evaluates contextual risk (ALLOW | WARN | GATE | DENY) and can only tighten
// Hard Policy via resolveAuthority (Invariant I2: Authority Monotonicity).

import { basename } from 'node:path'
import {
  tightenAction,
  type AuthorityAction,
  type DecisionProvider,
  type PolicyEvaluation,
} from '../types.ts'
import type { Context, PluginDefinition } from '../kernel/context.ts'
import { resolveAuthority } from './policy.ts'

export interface DecisionRule {
  readonly id: string
  readonly action: AuthorityAction
  readonly category: string
  readonly reason: string
  match(input: { category: string; targets: readonly string[]; argv?: readonly string[] }): boolean
}

export interface DeterministicDecisionConfig {
  readonly corePathPrefixes?: readonly string[]
  readonly maxTopLevelDirsWithoutGate?: number
  readonly maxCoreFilesWithoutGate?: number
  readonly customRules?: readonly DecisionRule[]
}

const DEFAULT_CORE_PREFIXES = [
  'src/authority/',
  'src/kernel/',
  'src/runtime/sandbox',
  'src/runtime/mission',
]

const NETWORK_OR_REMOTE_CMDS = new Set(['curl', 'wget', 'nc', 'ncat', 'ssh', 'scp', 'sftp', 'rsync'])
const INLINE_EVAL_FLAGS: Record<string, readonly string[]> = {
  node: ['-e', '--eval', '-p', '--print'],
  python: ['-c'],
  python3: ['-c'],
  ruby: ['-e'],
  perl: ['-e'],
}

function normalizeRel(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

function topLevelDir(rel: string): string {
  const norm = normalizeRel(rel)
  const slash = norm.indexOf('/')
  return slash >= 0 ? norm.slice(0, slash) : '.'
}

export class DeterministicDecisionProvider implements DecisionProvider {
  readonly id = 'deterministic-decision'
  private readonly corePrefixes: readonly string[]
  private readonly maxTopLevelDirs: number
  private readonly maxCoreFiles: number
  private readonly customRules: readonly DecisionRule[]

  constructor(config: DeterministicDecisionConfig = {}) {
    this.corePrefixes = config.corePathPrefixes ?? DEFAULT_CORE_PREFIXES
    this.maxTopLevelDirs = config.maxTopLevelDirsWithoutGate ?? 5
    this.maxCoreFiles = config.maxCoreFilesWithoutGate ?? 3
    this.customRules = config.customRules ?? []
  }

  evaluate(input: {
    category: string
    targets: readonly string[]
    argv?: readonly string[]
  }): PolicyEvaluation {
    const normalizedTargets = input.targets.map(normalizeRel)
    let best: PolicyEvaluation = {
      action: 'ALLOW',
      ruleId: 'DECISION_ALLOW',
      reason: 'Contextual risk within normal bounds',
      category: input.category,
      normalizedTargets,
      parsedArgv: input.argv ? [...input.argv] : undefined,
    }

    const pick = (candidate: PolicyEvaluation) => {
      if (tightenAction(best.action, candidate.action) === candidate.action && candidate.action !== best.action) {
        best = candidate
      }
    }

    // 1. Network exfil / inline script interpreter risk on command argv
    if (input.argv && input.argv.length > 0) {
      const cmd = basename(input.argv[0]!)
      const rest = input.argv.slice(1)
      if (NETWORK_OR_REMOTE_CMDS.has(cmd)) {
        pick({
          action: 'GATE',
          ruleId: 'DECISION_GATE_NETWORK_CMD',
          reason: `Network/transfer command '${cmd}' requires approval`,
          category: 'network_command',
          normalizedTargets,
          parsedArgv: [...input.argv],
        })
      }
      const evalFlags = INLINE_EVAL_FLAGS[cmd]
      if (evalFlags && rest.some((a) => evalFlags.includes(a))) {
        pick({
          action: 'GATE',
          ruleId: 'DECISION_GATE_INLINE_EVAL',
          reason: `Inline interpreter execution '${cmd} ...' requires approval`,
          category: 'inline_eval',
          normalizedTargets,
          parsedArgv: [...input.argv],
        })
      }
    }

    // 2. Wide multi-directory blast radius
    const distinctDirs = new Set(normalizedTargets.map(topLevelDir))
    if (distinctDirs.size >= this.maxTopLevelDirs) {
      pick({
        action: 'GATE',
        ruleId: 'DECISION_GATE_BLAST_RADIUS',
        reason: `Changes span ${distinctDirs.size} top-level directories (threshold: ${this.maxTopLevelDirs})`,
        category: 'wide_blast_radius',
        normalizedTargets,
      })
    }

    // 3. Core kernel / authority / sandbox paths
    const coreHits = normalizedTargets.filter((t) =>
      this.corePrefixes.some((prefix) => t === prefix || t.startsWith(prefix)),
    )
    if (coreHits.length >= this.maxCoreFiles) {
      pick({
        action: 'GATE',
        ruleId: 'DECISION_GATE_CORE_MULTI_TOUCH',
        reason: `Touching ${coreHits.length} core authority/runtime files requires approval`,
        category: 'core_subsystem_change',
        normalizedTargets: coreHits,
      })
    } else if (coreHits.length > 0) {
      pick({
        action: 'WARN',
        ruleId: 'DECISION_WARN_CORE_TOUCH',
        reason: `Modifying core authority/runtime files: ${coreHits.join(', ')}`,
        category: 'core_subsystem_change',
        normalizedTargets: coreHits,
      })
    }

    // 4. Sensitive config / CLI entrypoint files
    const configHits = normalizedTargets.filter((t) => {
      const b = basename(t)
      return b === 'tsconfig.json' || b === 'Makefile' || t.startsWith('src/cli/') || /\.config\.[cm]?[jt]s$/.test(b)
    })
    if (configHits.length > 0) {
      pick({
        action: 'WARN',
        ruleId: 'DECISION_WARN_CONFIG_TOUCH',
        reason: `Modifying build/CLI config files: ${configHits.join(', ')}`,
        category: 'config_change',
        normalizedTargets: configHits,
      })
    }

    // 5. Caller-provided deterministic rules
    for (const rule of this.customRules) {
      if (rule.match({ category: input.category, targets: normalizedTargets, argv: input.argv })) {
        pick({
          action: rule.action,
          ruleId: rule.id,
          reason: rule.reason,
          category: rule.category,
          normalizedTargets,
          parsedArgv: input.argv ? [...input.argv] : undefined,
        })
      }
    }

    return best
  }
}

export function createDecisionPlugin(): PluginDefinition<DeterministicDecisionConfig> {
  return {
    name: 'deterministic-decision',
    witnessId: 'epoch-witness',
    apply(ctx: Context, config: DeterministicDecisionConfig) {
      const provider = new DeterministicDecisionProvider(config)
      ctx.provide('decision', provider)

      ctx.on('tools/pre-execute', async (rawReq: unknown, next: unknown) => {
        const req = rawReq as { name: string; args: Record<string, unknown> }
        const targets: string[] = []
        for (const key of ['path', 'file', 'filePath', 'target']) {
          if (typeof req.args[key] === 'string') targets.push(req.args[key] as string)
        }
        const argv =
          typeof req.args['command'] === 'string'
            ? (req.args['command'] as string).trim().split(/\s+/).filter(Boolean)
            : Array.isArray(req.args['argv'])
              ? (req.args['argv'] as unknown[]).map(String)
              : undefined

        const decision = provider.evaluate({
          category: req.name,
          targets,
          argv,
        })
        const effective = resolveAuthority({
          hardPolicy: 'ALLOW',
          hasValidApproval: false,
          deterministicDecision: decision.action,
        })

        if (effective === 'DENY' || effective === 'GATE') {
          ctx.emit('policy/decision', { evaluation: decision })
          return { allowed: false, reason: `${decision.ruleId}: ${decision.reason}`, req }
        }
        if (effective === 'WARN') {
          ctx.emit('policy/decision', { evaluation: decision })
        }
        return (next as (r: unknown) => Promise<unknown>)(req)
      })
    },
  }
}
