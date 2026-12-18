// Cordis-style `verification-gate` plugin enforcing Invariant I1:
// CAN_CLAIM_RUNNING <=> verifiedRun.seq > lastMutationSeq && !verifiedRun.isSimulated && repeatVerified.
// Hooks `tools/result` (hard invalidation on edit) and `agent/turn-stopping` (serial completion guard).

import {
  asEpochId,
  type SessionId,
  type VerificationEpochState,
  type VerifiedRunRecord,
} from '../types.ts'
import type { Context, PluginDefinition } from '../kernel/context.ts'

export interface ToolResultHookPayload {
  sessionId: SessionId
  seq: number
  name: string
  mutating: boolean
  isError: boolean
  paths?: string[]
}

export interface AgentStoppingHandle {
  sessionId: SessionId
  inject(msg: { source: { kind: 'verification-gate' }; content: string }): void
  forceTerminalStatus(status: 'PARTIAL' | 'BLOCKED', reason: string): void
}

export interface VerificationGateConfig {
  requireLiveCheckAfterEdits: boolean
  maxGateRetries: number
}

export interface VerificationGateService {
  getState(sessionId: SessionId): VerificationEpochState
  recordVerifiedRun(sessionId: SessionId, run: VerifiedRunRecord): void
  canClaimRunning(sessionId: SessionId): boolean
}

export function createVerificationGatePlugin(): PluginDefinition<VerificationGateConfig> {
  return {
    name: 'verification-gate',
    witnessId: 'epoch-witness',
    apply(ctx: Context, config: VerificationGateConfig) {
      const states = new Map<SessionId, VerificationEpochState>()

      const getOrCreate = (sessionId: SessionId): VerificationEpochState => {
        let st = states.get(sessionId)
        if (!st) {
          st = {
            epochId: asEpochId(`epoch-${sessionId}`),
            lastMutationSeq: 0,
            gateRetries: 0,
          }
          states.set(sessionId, st)
        }
        return st
      }

      const service: VerificationGateService = {
        getState: getOrCreate,
        recordVerifiedRun(sessionId: SessionId, run: VerifiedRunRecord) {
          const st = getOrCreate(sessionId)
          st.verifiedRun = run
        },
        canClaimRunning(sessionId: SessionId): boolean {
          const st = getOrCreate(sessionId)
          const v = st.verifiedRun
          if (!v) return false
          return (
            v.seq > st.lastMutationSeq &&
            !v.isSimulated &&
            v.exitCode === 0 &&
            v.finalReasonKind === 'completed' &&
            Boolean(v.repeatRunId || v.repeatSkippedReason)
          )
        },
      }

      ctx.provide('verificationGate', service)

      // 1. Every successful mutating tool bumps lastMutationSeq and permanently invalidates prior proof.
      ctx.on('tools/result', (raw) => {
        if (!config.requireLiveCheckAfterEdits) return
        const outcome = raw as ToolResultHookPayload
        if (outcome.mutating && !outcome.isError) {
          const st = getOrCreate(outcome.sessionId)
          st.lastMutationSeq = Math.max(st.lastMutationSeq, outcome.seq)
          st.verifiedRun = undefined
          ctx.emit('epoch/mutated', {
            sessionId: outcome.sessionId,
            lastMutationSeq: st.lastMutationSeq,
            toolName: outcome.name,
            paths: outcome.paths,
          })
        }
      })

      // 2. Serial completion interceptor on agent/turn-stopping.
      ctx.on('agent/turn-stopping', async (rawAgent) => {
        if (!config.requireLiveCheckAfterEdits) return 'allow'
        const agent = rawAgent as AgentStoppingHandle
        const st = states.get(agent.sessionId)
        if (!st || st.lastMutationSeq === 0) return 'allow'

        if (service.canClaimRunning(agent.sessionId)) {
          return 'allow'
        }

        if (st.gateRetries < config.maxGateRetries) {
          st.gateRetries += 1
          const why = st.verifiedRun?.isSimulated
            ? 'Previous run used a simulated/replay adapter.'
            : 'You modified files after your last verified operator run.'
          agent.inject({
            source: { kind: 'verification-gate' },
            content: [
              `VERIFICATION GATE BLOCKED COMPLETION (lastMutationSeq=${st.lastMutationSeq}, retry=${st.gateRetries}/${config.maxGateRetries}).`,
              why,
              'Rebuild artifacts (build:artifacts && build:check), execute the locked operator entrypoint,',
              'capture the 3-link evidence chain + canary + repeat run, or report PARTIAL/BLOCKED.',
            ].join(' '),
          })
          return 'continue'
        }

        // Retry ceiling reached: stop loop but strictly forbid RUNNING claim.
        agent.forceTerminalStatus(
          'PARTIAL',
          `Verification gate retry budget (${config.maxGateRetries}) exhausted without post-edit proof`,
        )
        return 'stop-partial'
      })
    },
  }
}
