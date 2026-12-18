// Context Intelligence (ContextProvider seam — v0.2).
// Pure deterministic projection over deriveMessages(): classifies every ModelMessage into
// PIN | KEEP | COMPRESS | DISCARD without mutating the underlying append-only ledger (I3).

import type {
  ContentBlock,
  ContextProvider,
  ContextTier,
  ModelMessage,
  ToolCallId,
} from '../types.ts'
import type { Context, PluginDefinition } from '../kernel/context.ts'

export interface TieredContextConfig {
  readonly maxToolChars?: number
  readonly maxToolLines?: number
  readonly headLines?: number
  readonly tailLines?: number
}

const PIN_PATTERNS = [
  /\.suit\/policy\.yaml\b/i,
  /\boperation_hash\b/i,
  /\bVerificationManifest\b/,
  /\bAPPROVAL_GRANTED\b/,
  /\bVERIFICATION GATE\b/,
]

const POLLING_NOISE_PATTERNS = [
  /^\s*(?:status\s*[:=]\s*)?(?:pending|running|in[_ -]?progress|queued|waiting|polling)\b[\s.!]*$/i,
  /^\s*still running\b.*$/i,
  /^\s*no new output\b.*$/i,
  /^\s*heartbeat\b.*$/i,
]

const DIAGNOSTIC_LINE_PATTERN =
  /(?:\berror\b|\bfail(?:ed|ure)?\b|\bERR_[A-Z0-9_]+\b|AssertionError|TypeError|ReferenceError|Exception|Traceback|exit(?:ed)?(?:\s+with)?\s+code|\bnot ok\b|^\s+at\s+|\b# (?:tests|pass|fail)\b|\bRan \d+ tests?\b|\b✖\b)/i

function flattenText(blocks: readonly ContentBlock[]): string {
  return blocks.map((b) => b.text).join('\n')
}

function compressText(
  text: string,
  opts: { headLines: number; tailLines: number },
): string {
  const lines = text.split('\n')
  if (lines.length <= opts.headLines + opts.tailLines + 2) {
    return text
  }

  const keepIdx = new Set<number>()
  for (let i = 0; i < Math.min(opts.headLines, lines.length); i++) keepIdx.add(i)
  for (let i = Math.max(0, lines.length - opts.tailLines); i < lines.length; i++) keepIdx.add(i)
  for (let i = 0; i < lines.length; i++) {
    if (DIAGNOSTIC_LINE_PATTERN.test(lines[i]!)) {
      keepIdx.add(i)
      // Preserve 1 line of surrounding error context
      if (i + 1 < lines.length) keepIdx.add(i + 1)
    }
  }

  const out: string[] = []
  let omitted = 0
  const flushOmitted = () => {
    if (omitted > 0) {
      out.push(`...[compressed: omitted ${omitted} lines]...`)
      omitted = 0
    }
  }

  for (let i = 0; i < lines.length; i++) {
    if (keepIdx.has(i)) {
      flushOmitted()
      out.push(lines[i]!)
    } else {
      omitted += 1
    }
  }
  flushOmitted()
  return out.join('\n')
}

export class TieredContextProvider implements ContextProvider {
  readonly id = 'tiered-context'
  private readonly maxToolChars: number
  private readonly maxToolLines: number
  private readonly headLines: number
  private readonly tailLines: number

  constructor(config: TieredContextConfig = {}) {
    this.maxToolChars = config.maxToolChars ?? 1600
    this.maxToolLines = config.maxToolLines ?? 30
    this.headLines = config.headLines ?? 5
    this.tailLines = config.tailLines ?? 8
  }

  classify(message: ModelMessage): ContextTier {
    const text = flattenText(message.content)

    // PIN: system rules, verification-gate notices, active policy/approval/manifest constraints
    if (
      message.role === 'system' ||
      message.source?.kind === 'system' ||
      message.source?.kind === 'verification-gate' ||
      PIN_PATTERNS.some((rx) => rx.test(text))
    ) {
      return 'PIN'
    }

    // DISCARD: polling / heartbeat / empty status noise (never discard messages with active tool calls)
    if (
      (!message.toolCalls || message.toolCalls.length === 0) &&
      !message.isError &&
      (text.trim().length === 0 || POLLING_NOISE_PATTERNS.some((rx) => rx.test(text.trim())))
    ) {
      return 'DISCARD'
    }

    // COMPRESS: verbose tool output (test, build, install logs) while preserving stack traces & exit codes
    if (message.role === 'tool') {
      const lineCount = text.split('\n').length
      if (text.length > this.maxToolChars || lineCount > this.maxToolLines) {
        return 'COMPRESS'
      }
    }

    return 'KEEP'
  }

  filter(messages: readonly ModelMessage[]): ModelMessage[] {
    // Track callIds referenced by kept assistant messages so tool_call/tool_result pairing stays valid.
    const referencedCallIds = new Set<ToolCallId>()
    for (const msg of messages) {
      if (msg.role === 'assistant' && msg.toolCalls) {
        for (const tc of msg.toolCalls) referencedCallIds.add(tc.callId)
      }
    }

    const out: ModelMessage[] = []
    let lastNonPinSig: string | null = null

    for (const msg of messages) {
      const tier = this.classify(msg)

      if (tier === 'PIN') {
        out.push(msg)
        continue
      }

      const sig = `${msg.role}:${msg.isError ? '1' : '0'}:${flattenText(msg.content).trim()}`

      if (tier === 'DISCARD') {
        if (msg.role === 'tool' && msg.toolCallId && referencedCallIds.has(msg.toolCallId)) {
          out.push({
            ...msg,
            content: [{ type: 'text', text: '[discarded: status/polling noise]' }],
          })
        }
        continue
      }

      // Deduplicate consecutive identical non-error status/tool outputs
      if (
        msg.role === 'tool' &&
        !msg.isError &&
        sig === lastNonPinSig &&
        (!msg.toolCallId || !referencedCallIds.has(msg.toolCallId))
      ) {
        continue
      }
      lastNonPinSig = sig

      if (tier === 'COMPRESS') {
        const compressed = compressText(flattenText(msg.content), {
          headLines: this.headLines,
          tailLines: this.tailLines,
        })
        out.push({
          ...msg,
          content: [{ type: 'text', text: compressed }],
        })
        continue
      }

      out.push(msg)
    }

    return out
  }
}

export function createContextProviderPlugin(): PluginDefinition<TieredContextConfig> {
  return {
    name: 'tiered-context',
    witnessId: 'epoch-witness',
    apply(ctx: Context, config: TieredContextConfig) {
      ctx.provide('contextProvider', new TieredContextProvider(config))
    },
  }
}
