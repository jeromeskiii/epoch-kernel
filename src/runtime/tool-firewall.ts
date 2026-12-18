// Synchronous per-call Tool Firewall (v0.4) for hookable agents (native agent-loop, MCP gateways).
// Pipeline per call: Tool Request -> Hard Policy -> Decision -> Bound Approval -> (executor) -> Ledger Audit.
// Authority Monotonicity (I2) is preserved: DENY is final; GATE requires a single-use content-bound approval.

import {
  AUTHORITY_RANK,
  type AuthorityAction,
  type DecisionProvider,
  type PolicyEvaluation,
} from '../types.ts'
import { extractPolicyCandidates, HardPolicyEngine, resolveAuthority } from '../authority/policy.ts'
import { ApprovalStore, computeOperationHash, type OperationHashInput } from '../authority/approvals.ts'
import { canonicalJson, sha256Hex } from '../ledger/canonical.ts'
import type { SessionLedger } from '../ledger/session-log.ts'
import type { Context, PluginDefinition } from '../kernel/context.ts'

/** Deterministic, operator-precomputable binding for one tool invocation (tool name + canonical args). */
export function toolCallOperationHashInput(toolName: string, args: Record<string, unknown>): OperationHashInput {
  const canonicalArgs = canonicalJson(args)
  return {
    missionOrTxId: `tool:${toolName}`,
    category: 'tool_call',
    normalizedPathsOrArgv: [toolName, canonicalArgs],
    stagedDiffSha256: sha256Hex(canonicalArgs),
    baselineCommit: 'tool-call/v1',
  }
}

export function toolCallOperationHash(toolName: string, args: Record<string, unknown>): string {
  return computeOperationHash(toolCallOperationHashInput(toolName, args))
}

export interface ToolFirewallVerdict {
  allowed: boolean
  action: AuthorityAction
  ruleId: string
  reason: string
  operationHash: string
  approvalConsumed: boolean
  evaluation: PolicyEvaluation
}

export interface ToolFirewallConfig {
  policy: HardPolicyEngine
  decisionProvider: DecisionProvider
  approvals?: ApprovalStore
  ledger?: SessionLedger
  boundaryRoot: string
  cwd?: string
}

export class ToolFirewall {
  readonly id = 'tool-firewall'
  private readonly cfg: ToolFirewallConfig

  constructor(config: ToolFirewallConfig) {
    this.cfg = config
  }

  mediate(input: { toolName: string; args: Record<string, unknown> }): ToolFirewallVerdict {
    const cwd = this.cfg.cwd ?? this.cfg.boundaryRoot
    const candidates = extractPolicyCandidates(input.args)
    const operation =
      input.toolName.includes('delete') || input.toolName.includes('remove')
        ? 'delete'
        : input.toolName.includes('write') || input.toolName.includes('edit')
          ? 'write'
          : 'read'

    let evaluation: PolicyEvaluation = {
      action: 'ALLOW',
      ruleId: 'ALLOW_DEFAULT',
      reason: 'Tool call within policy',
      normalizedTargets: [],
    }
    if (candidates.paths.length > 0) {
      evaluation = this.cfg.policy.evaluateFileOperation({
        operation,
        paths: candidates.paths,
        cwd,
        boundaryRoot: this.cfg.boundaryRoot,
      })
    }
    if (evaluation.action !== 'DENY' && (candidates.command !== undefined || candidates.argv !== undefined)) {
      const cmdEval = this.cfg.policy.evaluateCommand({
        rawCommand: candidates.command,
        argv: candidates.argv,
        cwd,
        boundaryRoot: this.cfg.boundaryRoot,
      })
      if (AUTHORITY_RANK[cmdEval.action] > AUTHORITY_RANK[evaluation.action]) {
        evaluation = { ...cmdEval, normalizedTargets: [...evaluation.normalizedTargets, ...cmdEval.normalizedTargets] }
      }
    }
    if (evaluation.action !== 'DENY') {
      const argv =
        candidates.argv ?? (candidates.command ? candidates.command.trim().split(/\s+/).filter(Boolean) : undefined)
      const decision = this.cfg.decisionProvider.evaluate({
        category: input.toolName,
        targets: candidates.paths,
        argv,
      })
      const effective = resolveAuthority({
        hardPolicy: evaluation.action,
        hasValidApproval: false,
        deterministicDecision: decision.action,
      })
      const base = AUTHORITY_RANK[decision.action] > AUTHORITY_RANK[evaluation.action] ? decision : evaluation
      evaluation = {
        ...base,
        action: effective,
        normalizedTargets: [...new Set([...evaluation.normalizedTargets, ...decision.normalizedTargets])],
      }
    }

    const hashInput = toolCallOperationHashInput(input.toolName, input.args)
    const operationHash = computeOperationHash(hashInput)

    let allowed = false
    let approvalConsumed = false
    let reason = evaluation.reason
    if (evaluation.action === 'DENY') {
      allowed = false
    } else if (evaluation.action === 'GATE') {
      if (!this.cfg.approvals) {
        reason = `Gated tool call '${input.toolName}' blocked: no ApprovalStore mounted (operation_hash ${operationHash})`
      } else {
        const check = this.cfg.approvals.verify(hashInput)
        if (!check.valid) {
          reason = `Gated tool call '${input.toolName}' blocked (${evaluation.ruleId}: ${evaluation.reason}); grant bound approval with 'epoch firewall preapprove' (operation_hash ${operationHash})`
        } else {
          this.cfg.approvals.consume(hashInput)
          approvalConsumed = true
          allowed = true
          reason = `Gate ${evaluation.ruleId} satisfied by bound approval ${operationHash}`
        }
      }
    } else {
      allowed = true
    }

    if (this.cfg.ledger) {
      this.cfg.ledger.append('policy/decision', { evaluation })
      if (approvalConsumed) {
        this.cfg.ledger.append('approval/granted', { operationHash, category: 'tool_call' })
      }
    }

    return {
      allowed,
      action: evaluation.action,
      ruleId: evaluation.ruleId,
      reason,
      operationHash,
      approvalConsumed,
      evaluation,
    }
  }
}

export function createToolFirewallPlugin(): PluginDefinition<ToolFirewallConfig> {
  return {
    name: 'tool-firewall',
    witnessId: 'epoch-witness',
    apply(ctx: Context, config: ToolFirewallConfig) {
      const firewall = new ToolFirewall(config)
      ctx.provide('policy', config.policy)
      ctx.provide('decision', config.decisionProvider)
      ctx.provide('firewall', firewall)

      ctx.on('tools/pre-execute', async (rawReq: unknown, next: unknown) => {
        const req = rawReq as { name: string; args: Record<string, unknown> }
        const verdict = firewall.mediate({ toolName: req.name, args: req.args })
        if (!verdict.allowed) {
          ctx.emit('policy/decision', { evaluation: verdict.evaluation })
          return { allowed: false, reason: `${verdict.ruleId}: ${verdict.reason}`, req }
        }
        if (verdict.evaluation.action === 'WARN') {
          ctx.emit('policy/decision', { evaluation: verdict.evaluation })
        }
        return (next as (r: unknown) => Promise<unknown>)(req)
      })
    },
  }
}

