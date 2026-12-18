// Native RL rollout projection from a verified hash-chained epoch ledger.
// State = deriveMessages(prefix), Action = tool calls under Warrant Action Mask, Reward = attestation delta.

import {
  asEpochId,
  asSessionId,
  type ClaimVerdict,
  type EpochId,
  type HashChainedSessionEvent,
  type ModelMessage,
  type ProofAttestation,
  type SessionEventMap,
  type SessionId,
  type SessionSeq,
  type ToolCallRecord,
} from '../types.ts'
import { verifyHashChain } from './session-log.ts'

export interface RolloutStep {
  seq: SessionSeq
  state: ModelMessage[]
  warrantMask: {
    allowedTools: string[]
    deniedPatterns: string[]
    activeApprovals: string[]
  }
  action: {
    text: string
    toolCalls: ToolCallRecord[]
  }
  observations: Array<{
    callId: string
    name: string
    isError: boolean
    text: string
  }>
  stepReward: number
}

export interface EpochRolloutRecord {
  schemaVersion: 'epoch-rollout/v1'
  epochId: EpochId
  sessionId: SessionId
  ledgerHeadHash: string
  baselineCommit: string
  manifestSha256: string
  isSimulated: boolean
  steps: RolloutStep[]
  attestations: ProofAttestation[]
  terminalVerdict: ClaimVerdict
  totalReward: number
}

export function deriveRollout(
  events: readonly HashChainedSessionEvent[],
  opts: { denyPenalty?: number; deniedPatterns?: readonly string[] } = {},
): EpochRolloutRecord {
  const integrity = verifyHashChain(events)
  if (!integrity.valid) {
    throw new Error(`Cannot derive rollout from tampered ledger: ${integrity.reason}`)
  }

  const denyPenalty = opts.denyPenalty ?? -0.25
  const deniedPatterns = [...(opts.deniedPatterns ?? [])]
  let sessionId = asSessionId('session-unknown')
  let epochId = events[0]?.epochId ?? asEpochId('epoch-unknown')
  let baselineCommit = 'UNKNOWN'
  let manifestSha256 = ''
  let isSimulated = false

  let allowedTools: string[] = []
  const activeApprovals = new Set<string>()
  const attestations: ProofAttestation[] = []
  const steps: RolloutStep[] = []
  const runningMessages: ModelMessage[] = []
  let pendingPenalty = 0
  let lastMutationSeq = 0
  let lastAttestationSeq = 0

  for (let i = 0; i < events.length; i++) {
    const ev = events[i]!
    epochId = ev.epochId

    if (ev.type === 'session/open') {
      const p = ev.payload as SessionEventMap['session/open']
      sessionId = p.sessionId
      isSimulated = p.isSimulated
    } else if (ev.type === 'epoch/open') {
      const p = ev.payload as SessionEventMap['epoch/open']
      baselineCommit = p.baselineCommit
      manifestSha256 = p.manifestSha256 ?? ''
    } else if (ev.type === 'epoch/mutated') {
      lastMutationSeq = Math.max(lastMutationSeq, ev.seq as number)
    } else if (ev.type === 'request/header') {
      const p = ev.payload as SessionEventMap['request/header']
      allowedTools = [...p.allowedTools]
    } else if (ev.type === 'approval/granted') {
      const p = ev.payload as SessionEventMap['approval/granted']
      activeApprovals.add(p.operationHash)
    } else if (ev.type === 'policy/decision') {
      const p = ev.payload as SessionEventMap['policy/decision']
      if (p.evaluation.action === 'DENY') pendingPenalty += denyPenalty
    } else if (ev.type === 'system/message') {
      const p = ev.payload as SessionEventMap['system/message']
      runningMessages.push({ role: 'system', content: p.content, source: { kind: 'system' } })
    } else if (ev.type === 'user/message') {
      const p = ev.payload as SessionEventMap['user/message']
      if (p.source.kind === 'verification-gate') pendingPenalty += denyPenalty
      runningMessages.push({ role: 'user', content: p.content, source: p.source })
    } else if (ev.type === 'tool/result') {
      const p = ev.payload as SessionEventMap['tool/result']
      runningMessages.push({
        role: 'tool',
        toolCallId: p.callId,
        content: p.content,
        isError: p.isError,
      })
    } else if (ev.type === 'epoch/attested') {
      const p = ev.payload as SessionEventMap['epoch/attested']
      attestations.push(p.attestation)
      lastAttestationSeq = Math.max(lastAttestationSeq, ev.seq as number)
    } else if (ev.type === 'assistant/message') {
      const p = ev.payload as SessionEventMap['assistant/message']
      const state = runningMessages.map((m) => ({ ...m }))
      const callIds = new Set(p.toolCalls.map((tc) => tc.callId))
      const observations: RolloutStep['observations'] = []
      for (let j = i + 1; j < events.length; j++) {
        const nextEv = events[j]!
        if (nextEv.type === 'assistant/message') break
        if (nextEv.type === 'tool/result') {
          const tr = nextEv.payload as SessionEventMap['tool/result']
          if (callIds.size === 0 || callIds.has(tr.callId)) {
            observations.push({
              callId: tr.callId,
              name: tr.name,
              isError: tr.isError,
              text: tr.content.map((c) => c.text).join('\n'),
            })
          }
        }
      }
      steps.push({
        seq: ev.seq,
        state,
        warrantMask: {
          allowedTools: [...allowedTools],
          deniedPatterns: [...deniedPatterns],
          activeApprovals: [...activeApprovals],
        },
        action: {
          text: p.content.map((c) => c.text).join('\n'),
          toolCalls: p.toolCalls,
        },
        observations,
        stepReward: pendingPenalty,
      })
      runningMessages.push({
        role: 'assistant',
        content: p.content,
        toolCalls: p.toolCalls.length > 0 ? p.toolCalls : undefined,
      })
      pendingPenalty = 0
    }
  }

  let terminalVerdict: ClaimVerdict = 'INSUFFICIENT'
  const staleMutation = lastMutationSeq > lastAttestationSeq
  if (attestations.some((a) => a.verdict === 'CONTRADICTED')) {
    terminalVerdict = 'CONTRADICTED'
  } else if (!staleMutation && attestations.length > 0 && attestations.every((a) => a.verdict === 'SUPPORTED')) {
    terminalVerdict = 'SUPPORTED'
  }

  const stepRewards = steps.reduce((acc, s) => acc + s.stepReward, 0) + pendingPenalty
  const attestationRewards = attestations.reduce((acc, a) => acc + a.rewardDelta, 0)

  return {
    schemaVersion: 'epoch-rollout/v1',
    epochId,
    sessionId,
    ledgerHeadHash: events[events.length - 1]?.eventHash ?? 'GENESIS',
    baselineCommit,
    manifestSha256,
    isSimulated,
    steps,
    attestations,
    terminalVerdict,
    totalReward: Number((stepRewards + attestationRewards).toFixed(4)),
  }
}
