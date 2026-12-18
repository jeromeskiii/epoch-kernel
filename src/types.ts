// Core types, branded IDs, typed errors, session events, and the 6 concrete seams.

declare const BrandSym: unique symbol
export type Branded<T, B extends string> = T & { readonly [BrandSym]: B }

export type SessionId = Branded<string, 'SessionId'>
export type EpochId = Branded<string, 'EpochId'>
export type MissionId = Branded<string, 'MissionId'>
export type ToolCallId = Branded<string, 'ToolCallId'>
export type SessionSeq = Branded<number, 'SessionSeq'>
export type SnapshotId = Branded<string, 'SnapshotId'>

export const asSessionId = (v: string): SessionId => v as SessionId
export const asEpochId = (v: string): EpochId => v as EpochId
export const asMissionId = (v: string): MissionId => v as MissionId
export const asToolCallId = (v: string): ToolCallId => v as ToolCallId
export const asSessionSeq = (v: number): SessionSeq => v as SessionSeq
export const asSnapshotId = (v: string): SnapshotId => v as SnapshotId

export type JsonPrimitive = string | number | boolean | null
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue }

export class HarnessError extends Error {
  readonly code: string
  readonly details?: Record<string, unknown>

  constructor(code: string, message: string, details?: Record<string, unknown>) {
    super(message)
    this.name = new.target.name
    this.code = code
    this.details = details
  }
}

export class LlmError extends HarnessError {}
export class PolicyError extends HarnessError {}
export class SandboxError extends HarnessError {}

// ── Authority & Policy ───────────────────────────────────────────────────────

export type AuthorityAction = 'ALLOW' | 'WARN' | 'GATE' | 'DENY'

export const AUTHORITY_RANK: Record<AuthorityAction, number> = {
  ALLOW: 0,
  WARN: 1,
  GATE: 2,
  DENY: 3,
}

export function tightenAction(a: AuthorityAction, b: AuthorityAction): AuthorityAction {
  return AUTHORITY_RANK[a] >= AUTHORITY_RANK[b] ? a : b
}

export interface PolicyEvaluation {
  action: AuthorityAction
  ruleId: string
  reason: string
  category?: string
  normalizedTargets: string[]
  parsedArgv?: string[]
}

export interface ApprovalRecord {
  operation_hash: string
  mission_or_tx_id: string
  category: string
  normalized_targets: string[]
  staged_diff_sha256: string
  baseline_commit: string
  approved_by: string
  created_at: string
  expires_at: string
  consumed_at: string | null
}

// ── Verification, Evidence & Witness ─────────────────────────────────────────

export type EvidenceStatus = 'SUPPORTED' | 'SUSPICIOUS' | 'FAILURE'
export type ClaimVerdict = 'SUPPORTED' | 'CONTRADICTED' | 'INSUFFICIENT'
export type TerminalStatus = 'RUNNING' | 'PARTIAL' | 'SIMULATED' | 'BLOCKED'
export type VerificationTier = 'fast' | 'full' | 'release'

export interface VerificationManifest {
  cwd: string
  buildCommand?: string
  entrypoint: string
  taskSha256: string
  timeoutMs: number
  successCondition: string
  providerTarget: string
}

export interface VerifiedRunRecord {
  seq: number
  runId: string
  repeatRunId?: string
  repeatSkippedReason?: string
  canarySha256?: string
  isSimulated: boolean
  exitCode: number
  finalReasonKind: string
}

export interface VerificationEpochState {
  epochId: EpochId
  lastMutationSeq: number
  manifest?: VerificationManifest
  gateRetries: number
  verifiedRun?: VerifiedRunRecord
}

export interface ProofAttestation {
  attestationId: string
  epochId: EpochId
  witnessId: string
  claimType: string
  verdict: ClaimVerdict
  evidenceRefs: SessionSeq[]
  artifactDigests: Record<string, string>
  rewardDelta: number
  reason: string
  timestamp: string
}

// ── Session Events & Model Messages ──────────────────────────────────────────

export type ContentBlock =
  | { type: 'text'; text: string }
  | { type: 'thinking'; text: string }

export type MessageSource =
  | { kind: 'user' }
  | { kind: 'verification-gate' }
  | { kind: 'continuation' }
  | { kind: 'system' }

export interface TokenUsage {
  inputTokens: number
  outputTokens: number
}

export interface ToolCallRecord {
  callId: ToolCallId
  name: string
  arguments: string // Raw unparsed JSON string
}

export interface ModelMessage {
  role: 'system' | 'user' | 'assistant' | 'tool'
  content: ContentBlock[]
  toolCalls?: ToolCallRecord[]
  toolCallId?: ToolCallId
  isError?: boolean
  source?: MessageSource
}

export type TurnEndReason =
  | { kind: 'completed' }
  | { kind: 'partial'; detail: string }
  | { kind: 'blocked'; detail: string }
  | { kind: 'simulated'; detail: string }
  | { kind: 'error'; code: string; message: string }

export interface SessionEventMap {
  'session/open': { sessionId: SessionId; profile: string; providerTarget: string; isSimulated: boolean }
  'turn/start': { turn: number }
  'turn/end': { turn: number; reason: TurnEndReason }
  'step/start': { turn: number; step: number }
  'step/end': { turn: number; step: number }
  'request/header': { turn: number; step: number; model: string; allowedTools: string[] }
  'system/message': { turn: number; step: number; content: ContentBlock[] }
  'user/message': { turn: number; step: number; content: ContentBlock[]; source: MessageSource }
  'assistant/message': {
    turn: number
    step: number
    content: ContentBlock[]
    toolCalls: ToolCallRecord[]
    usage?: TokenUsage
    interrupted?: true
  }
  'assistant/attempt': { turn: number; step: number; error: string }
  'tool/call': { turn: number; step: number; callId: ToolCallId; name: string; arguments: string }
  'tool/result': {
    turn: number
    step: number
    callId: ToolCallId
    name: string
    content: ContentBlock[]
    isError: boolean
    error?: { name: string; code: string }
    meta?: JsonValue
    mutated?: boolean
    witnessId?: string
  }
  'epoch/open': { baselineCommit: string; manifestSha256?: string }
  'epoch/mutated': { lastMutationSeq: number; toolName: string; paths?: string[] }
  'epoch/verified': { verifiedRun: VerifiedRunRecord }
  'epoch/attested': { attestation: ProofAttestation }
  'epoch/sealed': { terminalVerdict: ClaimVerdict; totalReward: number }
  'policy/decision': { evaluation: PolicyEvaluation }
  'approval/granted': { operationHash: string; category: string }
}

export type SessionEventType = keyof SessionEventMap

export interface HashChainedSessionEvent<T extends SessionEventType = SessionEventType> {
  seq: SessionSeq
  epochId: EpochId
  ts: string
  prevHash: string
  eventHash: string
  type: T
  payload: SessionEventMap[T]
}

// ── LLM Stream Contract ──────────────────────────────────────────────────────

export type StreamChunk =
  | { type: 'text'; index: number; delta: string }
  | { type: 'thinking'; index: number; delta: string }
  | { type: 'tool-call-start'; index: number; callId: ToolCallId; name: string }
  | { type: 'tool-call-delta'; index: number; callId: ToolCallId; argumentsDelta: string }
  | { type: 'usage'; usage: TokenUsage }
  | { type: 'finish'; reason: 'stop' | 'tool-calls' | 'error' | 'aborted'; error?: string }

export interface LlmAdapter {
  readonly id: string
  readonly isSimulated: boolean
  stream(request: {
    model: string
    messages: readonly ModelMessage[]
    tools: readonly ToolSchema[]
    signal?: AbortSignal
  }): AsyncIterable<StreamChunk>
}

export interface ToolSchema {
  name: string
  description: string
  parameters: Record<string, { type: string; required?: boolean; description?: string }>
  mutating?: boolean
}

// ── The Six Concrete Seams ───────────────────────────────────────────────────

export interface SandboxHandle {
  readonly id: string
  readonly mode: 'seatbelt' | 'worktree-only' | 'microvm'
  readonly worktreePath: string
  readonly privateTmpDir: string
  readonly branchName: string
  readonly baselineCommit: string
}

export interface SandboxExecResult {
  exitCode: number
  stdout: string
  stderr: string
  timedOut: boolean
  durationMs: number
}

export interface SandboxProvider {
  readonly id: string
  create(spec: {
    repoRoot: string
    missionId: MissionId
    requireOsSandbox: boolean
    mode: 'seatbelt' | 'worktree-only'
  }): Promise<SandboxHandle>
  exec(
    handle: SandboxHandle,
    argv: readonly string[],
    opts: { cwd?: string; env?: Record<string, string>; timeoutMs: number; allowNetwork?: boolean; extraReadPaths?: string[] },
  ): Promise<SandboxExecResult>
  destroy(handle: SandboxHandle): Promise<void>
  pause?(handle: SandboxHandle): Promise<void>
  resume?(handle: SandboxHandle): Promise<void>
  fork?(handle: SandboxHandle): Promise<SandboxHandle>
  snapshot?(handle: SandboxHandle, label: string): Promise<SnapshotId>
}

export interface AgentRunResult {
  sessionId: SessionId
  exitCode: number
  finalReasonKind: string
  outputText: string
  providerTarget: string
  isSimulated: boolean
  events: HashChainedSessionEvent[]
}

export interface AgentAdapter {
  readonly id: string
  readonly isSimulated: boolean
  run(input: {
    sandbox: SandboxHandle
    prompt: string
    timeoutMs: number
    extraReadPaths?: string[]
  }): Promise<AgentRunResult>
}

export interface ToolDefinition<TArgs = Record<string, unknown>, TValue = unknown> {
  readonly name: string
  readonly description: string
  readonly mutating: boolean
  readonly witnessId?: string
  readonly parameters: ToolSchema['parameters']
  execute(args: TArgs, exec: { signal?: AbortSignal; cwd: string }): Promise<TValue>
  render(args: TArgs, value: TValue): ContentBlock[]
  presentationMeta?(args: TArgs, value: TValue): JsonValue
}

export interface ToolProvider {
  readonly id: string
  register<TArgs, TValue>(tool: ToolDefinition<TArgs, TValue>): () => void
  listSchemas(): ToolSchema[]
  get(name: string): ToolDefinition | undefined
}

export interface DecisionProvider {
  readonly id: string
  evaluate(input: {
    category: string
    targets: readonly string[]
    argv?: readonly string[]
  }): PolicyEvaluation
}

export interface VerifierResult {
  status: EvidenceStatus
  claimVerdict: ClaimVerdict
  summary: string
  testsCollected?: number
  exitCode: number
  artifactCheckPassed?: boolean
}

export interface Verifier {
  readonly id: string
  verify(input: {
    tier: VerificationTier
    cwd: string
    commandOutput: string
    exitCode: number
    expectedArtifacts?: readonly string[]
  }): VerifierResult
}

export type ContextTier = 'PIN' | 'KEEP' | 'COMPRESS' | 'DISCARD'

export interface ContextProvider {
  readonly id: string
  classify(message: ModelMessage): ContextTier
  filter(messages: readonly ModelMessage[]): ModelMessage[]
}

export interface WitnessContract {
  readonly id: string
  readonly evidenceKinds: readonly string[]
  readonly artifactPlaneTouches: readonly string[]
  verify(input: {
    epochId: EpochId
    events: readonly HashChainedSessionEvent[]
    manifest: VerificationManifest
    canary?: { value: string; fixturePath: string }
    repeatRun?: { sessionId: SessionId; exitCode: number; finalReasonKind: string }
  }): Promise<ProofAttestation>
}
