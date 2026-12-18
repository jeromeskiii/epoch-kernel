// Keyless deterministic replay adapter (marked isSimulated = true).
// Follows ctx.llm contract: usage before finish, nothing after finish, raw JSON argumentsDelta, AbortSignal support.

import {
  asToolCallId,
  LlmError,
  type LlmAdapter,
  type ModelMessage,
  type StreamChunk,
  type ToolSchema,
} from '../types.ts'

export interface ReplayTurnFixture {
  text?: string
  thinking?: string
  toolCalls?: Array<{ id?: string; name: string; argumentsJson: string }>
  usage?: { inputTokens: number; outputTokens: number }
  error?: string
}

export class LlmReplayAdapter implements LlmAdapter {
  readonly id = 'llm-replay'
  readonly isSimulated = true
  private readonly turns: ReplayTurnFixture[]
  private cursor = 0

  constructor(turns: readonly ReplayTurnFixture[]) {
    this.turns = [...turns]
  }

  async *stream(request: {
    model: string
    messages: readonly ModelMessage[]
    tools: readonly ToolSchema[]
    signal?: AbortSignal
  }): AsyncIterable<StreamChunk> {
    if (request.signal?.aborted) {
      yield { type: 'finish', reason: 'aborted' }
      return
    }
    const fixture = this.turns[this.cursor]
    if (!fixture) {
      throw new LlmError('REPLAY_EXHAUSTED', `llm-replay fixture exhausted at step ${this.cursor}`)
    }
    this.cursor += 1

    if (fixture.error) {
      yield { type: 'finish', reason: 'error', error: fixture.error }
      return
    }

    let index = 0
    if (fixture.thinking) {
      yield { type: 'thinking', index, delta: fixture.thinking }
      index += 1
    }
    if (fixture.text) {
      yield { type: 'text', index, delta: fixture.text }
      index += 1
    }
    const calls = fixture.toolCalls ?? []
    for (let i = 0; i < calls.length; i++) {
      const tc = calls[i]!
      const callId = asToolCallId(tc.id ?? `call-replay-${this.cursor}-${i}`)
      yield { type: 'tool-call-start', index, callId, name: tc.name }
      yield { type: 'tool-call-delta', index, callId, argumentsDelta: tc.argumentsJson }
      index += 1
    }

    // Usage MUST arrive strictly before finish.
    yield {
      type: 'usage',
      usage: fixture.usage ?? { inputTokens: 100, outputTokens: 25 },
    }
    yield {
      type: 'finish',
      reason: calls.length > 0 ? 'tool-calls' : 'stop',
    }
  }
}
