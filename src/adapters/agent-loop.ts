// Deterministic Turn/Step driver implementing Invariant I3 (model-visible <=> logged),
// waterfall tool pipeline, and serial `agent/turn-stopping` completion interception.

import {
  asToolCallId,
  HarnessError,
  type ContentBlock,
  type LlmAdapter,
  type MessageSource,
  type SessionId,
  type TokenUsage,
  type ToolCallRecord,
  type ToolDefinition,
  type ToolProvider,
  type ToolSchema,
  type TurnEndReason,
} from '../types.ts'
import type { Context } from '../kernel/context.ts'
import { deriveMessages, SessionLedger } from '../ledger/session-log.ts'
import type { AgentStoppingHandle, ToolResultHookPayload } from '../runtime/verification-gate.ts'

export class InMemoryToolRegistry implements ToolProvider {
  readonly id = 'tools-registry'
  private readonly tools = new Map<string, ToolDefinition>()

  register<TArgs, TValue>(tool: ToolDefinition<TArgs, TValue>): () => void {
    if (this.tools.has(tool.name)) {
      throw new HarnessError('TOOL_EXISTS', `Tool '${tool.name}' already registered`)
    }
    this.tools.set(tool.name, tool as unknown as ToolDefinition)
    return () => {
      this.tools.delete(tool.name)
    }
  }

  listSchemas(): ToolSchema[] {
    return [...this.tools.values()].map((t) => ({
      name: t.name,
      description: t.description,
      parameters: t.parameters,
      mutating: t.mutating,
    }))
  }

  get(name: string): ToolDefinition | undefined {
    return this.tools.get(name)
  }
}

export interface RunTurnOptions {
  ctx: Context
  sessionId: SessionId
  ledger: SessionLedger
  llm: LlmAdapter
  tools: ToolProvider
  model: string
  cwd: string
  systemPrompt?: string
  userPrompt: string
  maxSteps?: number
  signal?: AbortSignal
}

export interface RunTurnResult {
  turn: number
  steps: number
  reason: TurnEndReason
  finalText: string
}

export async function runAgentTurn(opts: RunTurnOptions): Promise<RunTurnResult> {
  const maxSteps = opts.maxSteps ?? 12
  const turn = opts.ledger.events().filter((e) => e.type === 'turn/start').length + 1
  opts.ledger.append('turn/start', { turn })

  const inbox: Array<{ content: ContentBlock[]; source: MessageSource }> = [
    { content: [{ type: 'text', text: opts.userPrompt }], source: { kind: 'user' } },
  ]
  let forcedEnd: TurnEndReason | null = null
  let step = 0
  let finalText = ''

  const stoppingHandle: AgentStoppingHandle = {
    sessionId: opts.sessionId,
    inject(msg) {
      inbox.push({
        content: [{ type: 'text', text: msg.content }],
        source: msg.source,
      })
    },
    forceTerminalStatus(status, detail) {
      forcedEnd = status === 'PARTIAL' ? { kind: 'partial', detail } : { kind: 'blocked', detail }
    },
  }

  try {
    outer: while (step < maxSteps) {
      while (step < maxSteps) {
        const queued = inbox.splice(0, inbox.length)
        if (queued.length === 0 && step > 0) break

        step += 1
        opts.ledger.append('step/start', { turn, step })

        if (step === 1 && opts.systemPrompt) {
          opts.ledger.append('system/message', {
            turn,
            step,
            content: [{ type: 'text', text: opts.systemPrompt }],
          })
        }
        for (const msg of queued) {
          opts.ledger.append('user/message', { turn, step, content: msg.content, source: msg.source })
        }

        const schemas = opts.tools.listSchemas()
        opts.ledger.append('request/header', {
          turn,
          step,
          model: opts.model,
          allowedTools: schemas.map((s) => s.name),
        })

        // Invariant I3: model input is derived purely from the committed ledger.
        const messages = deriveMessages(opts.ledger.events())
        const content: ContentBlock[] = []
        const callBuilders = new Map<string, { name: string; args: string }>()
        let usage: TokenUsage | undefined
        let finishReason: 'stop' | 'tool-calls' | 'error' | 'aborted' = 'stop'
        let streamError: string | undefined

        for await (const chunk of opts.llm.stream({
          model: opts.model,
          messages,
          tools: schemas,
          signal: opts.signal,
        })) {
          if (chunk.type === 'text') {
            content.push({ type: 'text', text: chunk.delta })
          } else if (chunk.type === 'thinking') {
            content.push({ type: 'thinking', text: chunk.delta })
          } else if (chunk.type === 'tool-call-start') {
            callBuilders.set(chunk.callId, { name: chunk.name, args: '' })
          } else if (chunk.type === 'tool-call-delta') {
            const b = callBuilders.get(chunk.callId)
            if (b) b.args += chunk.argumentsDelta
          } else if (chunk.type === 'usage') {
            usage = chunk.usage
          } else if (chunk.type === 'finish') {
            finishReason = chunk.reason
            streamError = chunk.error
          }
        }

        if (finishReason === 'error' || finishReason === 'aborted') {
          opts.ledger.append('assistant/attempt', {
            turn,
            step,
            error: streamError ?? finishReason,
          })
          opts.ledger.append('step/end', { turn, step })
          const reason: TurnEndReason = {
            kind: 'error',
            code: finishReason === 'aborted' ? 'ABORTED' : 'LLM_ERROR',
            message: streamError ?? finishReason,
          }
          opts.ledger.append('turn/end', { turn, reason })
          return { turn, steps: step, reason, finalText }
        }

        const toolCalls: ToolCallRecord[] = [...callBuilders.entries()].map(([id, b]) => ({
          callId: asToolCallId(id),
          name: b.name,
          arguments: b.args,
        }))

        opts.ledger.append('assistant/message', {
          turn,
          step,
          content,
          toolCalls,
          usage,
        })

        const stepText = content
          .filter((b) => b.type === 'text')
          .map((b) => b.text)
          .join('')
        if (stepText) finalText = stepText

        for (const tc of toolCalls) {
          opts.ledger.append('tool/call', {
            turn,
            step,
            callId: tc.callId,
            name: tc.name,
            arguments: tc.arguments,
          })
          const tool = opts.tools.get(tc.name)
          if (!tool) {
            const ev = opts.ledger.append('tool/result', {
              turn,
              step,
              callId: tc.callId,
              name: tc.name,
              content: [{ type: 'text', text: `Unknown tool '${tc.name}'` }],
              isError: true,
              error: { name: 'HarnessError', code: 'UNKNOWN_TOOL' },
            })
            opts.ctx.emit('tools/result', {
              sessionId: opts.sessionId,
              seq: ev.seq as number,
              name: tc.name,
              mutating: false,
              isError: true,
            } satisfies ToolResultHookPayload)
            continue
          }

          try {
            const parsedArgs = (tc.arguments ? JSON.parse(tc.arguments) : {}) as Record<string, unknown>
            const pre = opts.ctx.waterfall(
              'tools/pre-execute',
              (req: { name: string; args: Record<string, unknown> }) => ({ allowed: true, reason: '', req }),
              { name: tc.name, args: parsedArgs },
            )
            if (!pre.allowed) {
              throw new HarnessError('POLICY_DENIED', pre.reason || `Tool '${tc.name}' denied by policy`)
            }
            const value = await tool.execute(pre.req.args, { signal: opts.signal, cwd: opts.cwd })
            const rendered = tool.render(pre.req.args, value)
            const meta = tool.presentationMeta ? tool.presentationMeta(pre.req.args, value) : undefined
            const ev = opts.ledger.append('tool/result', {
              turn,
              step,
              callId: tc.callId,
              name: tc.name,
              content: rendered,
              isError: false,
              meta,
              mutated: tool.mutating,
              witnessId: tool.witnessId,
            })
            opts.ctx.emit('tools/result', {
              sessionId: opts.sessionId,
              seq: ev.seq as number,
              name: tc.name,
              mutating: tool.mutating,
              isError: false,
            } satisfies ToolResultHookPayload)
          } catch (err) {
            const code = err instanceof HarnessError ? err.code : 'TOOL_ERROR'
            const message = err instanceof Error ? err.message : String(err)
            const ev = opts.ledger.append('tool/result', {
              turn,
              step,
              callId: tc.callId,
              name: tc.name,
              content: [{ type: 'text', text: message }],
              isError: true,
              error: { name: err instanceof Error ? err.name : 'Error', code },
            })
            opts.ctx.emit('tools/result', {
              sessionId: opts.sessionId,
              seq: ev.seq as number,
              name: tc.name,
              mutating: tool.mutating,
              isError: true,
            } satisfies ToolResultHookPayload)
          }
        }

        opts.ledger.append('step/end', { turn, step })
        if (toolCalls.length === 0 && inbox.length === 0) break
      }

      // Serial completion guard (`agent/turn-stopping`)
      const decisions = await opts.ctx.serial<string>('agent/turn-stopping', stoppingHandle)
      if (decisions.includes('continue') && inbox.length > 0) {
        continue outer
      }
      break outer
    }

    const reason: TurnEndReason =
      forcedEnd ??
      (opts.llm.isSimulated
        ? { kind: 'simulated', detail: `Adapter '${opts.llm.id}' is simulated` }
        : { kind: 'completed' })
    opts.ledger.append('turn/end', { turn, reason })
    return { turn, steps: step, reason, finalText }
  } catch (err) {
    const code = err instanceof HarnessError ? err.code : 'TURN_ERROR'
    const message = err instanceof Error ? err.message : String(err)
    const reason: TurnEndReason = { kind: 'error', code, message }
    opts.ledger.append('turn/end', { turn, reason })
    throw err
  }
}
