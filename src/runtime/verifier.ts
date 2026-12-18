// Semantic Verifier seam + Out-of-band Canary + Epoch Witness (3-link chain & repeatability).

import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type ClaimVerdict,
  type EpochId,
  type HashChainedSessionEvent,
  type ProofAttestation,
  type SessionEventMap,
  type SessionId,
  type SessionSeq,
  type TerminalStatus,
  type VerificationManifest,
  type VerificationTier,
  type Verifier,
  type VerifierResult,
  type WitnessContract,
} from '../types.ts'
import { sha256Hex } from '../ledger/canonical.ts'
import { verifyHashChain } from '../ledger/session-log.ts'

export interface CanaryFixture {
  readonly value: string
  readonly sha256: string
  readonly dirPath: string
  readonly fixturePath: string
  cleanup(): void
}

/**
 * Generates an out-of-band UUID canary inside a temp directory strictly outside the repository tree.
 * Prompt receives ONLY fixturePath — never the canary value.
 */
export function createCanaryFixture(prefix = 'epoch-canary-'): CanaryFixture {
  const dirPath = mkdtempSync(join(tmpdir(), prefix))
  const value = `CANARY-${randomUUID()}`
  const fixturePath = join(dirPath, 'fixture.txt')
  writeFileSync(fixturePath, value + '\n', { encoding: 'utf8' })
  return {
    value,
    sha256: sha256Hex(value),
    dirPath,
    fixturePath,
    cleanup() {
      rmSync(dirPath, { recursive: true, force: true })
    },
  }
}

/**
 * Semantic Verifier: never trusts exit code 0 alone.
 * - 0 tests collected -> SUSPICIOUS
 * - Missing or empty expected artifact after exit 0 -> FAILURE
 * - Claims resolve strictly to SUPPORTED | CONTRADICTED | INSUFFICIENT.
 */
export class SemanticVerifier implements Verifier {
  readonly id = 'semantic-verifier'

  verify(input: {
    tier: VerificationTier
    cwd: string
    commandOutput: string
    exitCode: number
    expectedArtifacts?: readonly string[]
  }): VerifierResult {
    if (input.exitCode !== 0) {
      return {
        status: 'FAILURE',
        claimVerdict: 'CONTRADICTED',
        summary: `Verification command exited with code ${input.exitCode}`,
        exitCode: input.exitCode,
      }
    }

    // Detect silent 0-test runs across node:test, vitest, jest, pytest, unittest, mocha
    const zeroPatterns = [
      /# tests 0\b/i,
      /collected 0 items/i,
      /\b0 passed\b/i,
      /\b0 passing\b/i,
      /Ran 0 tests\b/i,
      /Test Files\s+0\b/i,
      /Tests:\s+0 total/i,
      /No test files found/i,
    ]
    if (zeroPatterns.some((rx) => rx.test(input.commandOutput))) {
      return {
        status: 'SUSPICIOUS',
        claimVerdict: 'INSUFFICIENT',
        summary: 'Exit code 0 but 0 tests were collected (silent no-op)',
        testsCollected: 0,
        exitCode: input.exitCode,
      }
    }

    // Verify artifact plane outputs actually exist and are non-empty
    if (input.expectedArtifacts && input.expectedArtifacts.length > 0) {
      for (const rel of input.expectedArtifacts) {
        const abs = rel.startsWith('/') ? rel : join(input.cwd, rel)
        if (!existsSync(abs) || statSync(abs).size === 0) {
          return {
            status: 'FAILURE',
            claimVerdict: 'CONTRADICTED',
            summary: `Expected artifact '${rel}' is missing or empty despite exit 0`,
            exitCode: input.exitCode,
            artifactCheckPassed: false,
          }
        }
      }
    }

    // Extract positive test count if present
    const countMatch =
      input.commandOutput.match(/# pass (\d+)/i) ??
      input.commandOutput.match(/(\d+)\s+pass(?:ed|ing)/i) ??
      input.commandOutput.match(/Ran (\d+) tests?\b/i)
    const testsCollected = countMatch ? Number(countMatch[1]) : undefined

    return {
      status: 'SUPPORTED',
      claimVerdict: 'SUPPORTED',
      summary: `Tier '${input.tier}' verification passed with empirical output`,
      testsCollected,
      exitCode: input.exitCode,
      artifactCheckPassed: true,
    }
  }
}

export class EpochWitness implements WitnessContract {
  readonly id = 'epoch-witness'
  readonly evidenceKinds = ['three-link-chain', 'out-of-band-canary', 'repeat-run'] as const
  readonly artifactPlaneTouches = ['lib/cli/main.js'] as const
  private readonly rewards: { supported: number; contradicted: number; insufficient: number }

  constructor(opts: { supported?: number; contradicted?: number; insufficient?: number } = {}) {
    this.rewards = {
      supported: opts.supported ?? 1.0,
      contradicted: opts.contradicted ?? -1.0,
      insufficient: opts.insufficient ?? 0.0,
    }
  }

  async verify(input: {
    epochId: EpochId
    events: readonly HashChainedSessionEvent[]
    manifest: VerificationManifest
    canary?: { value: string; fixturePath: string }
    repeatRun?: { sessionId: SessionId; exitCode: number; finalReasonKind: string }
    opaqueOnly?: boolean
  }): Promise<ProofAttestation> {
    const refs: SessionSeq[] = []
    const makeAttestation = (verdict: ClaimVerdict, reason: string): ProofAttestation => ({
      attestationId: `att-${randomUUID().slice(0, 12)}`,
      epochId: input.epochId,
      witnessId: this.id,
      claimType: 'epoch-operator-proof',
      verdict,
      evidenceRefs: refs,
      artifactDigests: { manifestSha256: input.manifest.taskSha256 },
      rewardDelta:
        verdict === 'SUPPORTED'
          ? this.rewards.supported
          : verdict === 'CONTRADICTED'
            ? this.rewards.contradicted
            : this.rewards.insufficient,
      reason,
      timestamp: new Date().toISOString(),
    })

    // Invariant I7: opaque-only execution automatically downgrades to INSUFFICIENT.
    if (input.opaqueOnly) {
      return makeAttestation('INSUFFICIENT', 'Capability is opaque (no Witness contract registered)')
    }

    // Ledger cryptographic integrity check before trusting any event claims.
    const chainCheck = verifyHashChain(input.events)
    if (!chainCheck.valid) {
      return makeAttestation('CONTRADICTED', `Session ledger hash chain invalid: ${chainCheck.reason}`)
    }

    // Link 1 — Receipt: opening session/open with fresh session-<uuid>
    const openEv = input.events.find((e) => e.type === 'session/open')
    if (!openEv) {
      return makeAttestation('INSUFFICIENT', 'Link 1 (Receipt) missing: no session/open event')
    }
    refs.push(openEv.seq)
    const openPayload = openEv.payload as SessionEventMap['session/open']
    if (!openPayload.sessionId.startsWith('session-')) {
      return makeAttestation('CONTRADICTED', `Link 1 invalid sessionId '${openPayload.sessionId}'`)
    }
    if (openPayload.isSimulated || openPayload.providerTarget === 'llm-replay') {
      return makeAttestation('INSUFFICIENT', `Simulated adapter '${openPayload.providerTarget}' cannot satisfy RUNNING`)
    }

    // Link 2 — Execution: real tool/call + non-error tool/result
    const toolCalls = input.events.filter((e) => e.type === 'tool/call')
    const toolResults = input.events.filter((e) => e.type === 'tool/result')
    if (toolCalls.length === 0 || toolResults.length === 0) {
      return makeAttestation('INSUFFICIENT', 'Link 2 (Execution) missing: no real tool/call + tool/result events')
    }
    const okResult = toolResults.find((e) => !(e.payload as SessionEventMap['tool/result']).isError)
    if (!okResult) {
      return makeAttestation('CONTRADICTED', 'Link 2 failed: all tool/result events returned isError=true')
    }
    refs.push(toolCalls[0]!.seq, okResult.seq)

    // Link 3 — Delivery: terminal turn/end with reason.kind === 'completed'
    const endEv = [...input.events].reverse().find((e) => e.type === 'turn/end')
    if (!endEv) {
      return makeAttestation('INSUFFICIENT', 'Link 3 (Delivery) missing: no turn/end event')
    }
    refs.push(endEv.seq)
    const endPayload = endEv.payload as SessionEventMap['turn/end']
    if (endPayload.reason.kind !== 'completed') {
      return makeAttestation('CONTRADICTED', `Link 3 failed: terminal reason was '${endPayload.reason.kind}', not 'completed'`)
    }

    // Out-of-band Canary discipline (if provided)
    if (input.canary) {
      const userMsgs = input.events.filter((e) => e.type === 'user/message')
      for (const um of userMsgs) {
        const text = (um.payload as SessionEventMap['user/message']).content.map((c) => c.text).join('\n')
        if (text.includes(input.canary.value)) {
          return makeAttestation('CONTRADICTED', 'Canary discipline violated: canary value leaked in user/message')
        }
      }

      const fixtureCallIds = new Set(
        toolCalls
          .filter((tc) => (tc.payload as SessionEventMap['tool/call']).arguments.includes(input.canary!.fixturePath))
          .map((tc) => (tc.payload as SessionEventMap['tool/call']).callId),
      )
      if (fixtureCallIds.size === 0) {
        return makeAttestation('CONTRADICTED', `Canary fixture path '${input.canary.fixturePath}' was never accessed by a tool/call`)
      }
      const fixtureResultOk = toolResults.some((tr) => {
        const p = tr.payload as SessionEventMap['tool/result']
        return fixtureCallIds.has(p.callId) && !p.isError
      })
      if (!fixtureResultOk) {
        return makeAttestation('CONTRADICTED', `Canary fixture tool/call for '${input.canary.fixturePath}' did not succeed`)
      }

      const assistantText = input.events
        .filter((e) => e.type === 'assistant/message')
        .map((e) => (e.payload as SessionEventMap['assistant/message']).content.map((c) => c.text).join('\n'))
        .join('\n')
      if (!assistantText.includes(input.canary.value)) {
        return makeAttestation('CONTRADICTED', 'Canary value missing from final assistant output')
      }
    }

    // Repeatability check (if provided)
    if (input.repeatRun) {
      if (input.repeatRun.sessionId === openPayload.sessionId) {
        return makeAttestation('CONTRADICTED', 'Repeatability failed: second run reused the same sessionId')
      }
      if (input.repeatRun.exitCode !== 0 || input.repeatRun.finalReasonKind !== 'completed') {
        return makeAttestation(
          'CONTRADICTED',
          `Repeatability failed: exitCode=${input.repeatRun.exitCode}, reason=${input.repeatRun.finalReasonKind}`,
        )
      }
    }

    return makeAttestation('SUPPORTED', 'Three-link chain, canary discipline, and repeatability verified')
  }
}

export function evaluateTerminalStatus(input: {
  lastMutationSeq: number
  verifiedRun?: { seq: number; isSimulated: boolean; repeatRunId?: string; repeatSkippedReason?: string }
  startedRealRun: boolean
  usedSimulation: boolean
}): TerminalStatus {
  const v = input.verifiedRun
  if (
    v &&
    !v.isSimulated &&
    v.seq > input.lastMutationSeq &&
    Boolean(v.repeatRunId || v.repeatSkippedReason)
  ) {
    return 'RUNNING'
  }
  if (input.startedRealRun) return 'PARTIAL'
  if (input.usedSimulation || v?.isSimulated) return 'SIMULATED'
  return 'BLOCKED'
}
