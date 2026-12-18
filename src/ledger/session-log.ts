// Append-only, hash-chained SessionEvent ledger (session.v1.jsonl).
// Invariant I3: model-visible <=> logged. deriveMessages() is a pure fold over committed events.

import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import {
  asEpochId,
  asSessionSeq,
  HarnessError,
  type EpochId,
  type HashChainedSessionEvent,
  type ModelMessage,
  type SessionEventMap,
  type SessionEventType,
} from '../types.ts'
import { sha256Canonical } from './canonical.ts'

export const SESSION_FORMAT_VERSION = 1
export const GENESIS_HASH = 'GENESIS'

export function computeEventHash<T extends SessionEventType>(
  seq: number,
  epochId: EpochId,
  ts: string,
  prevHash: string,
  type: T,
  payload: SessionEventMap[T],
): string {
  return sha256Canonical([seq, epochId, ts, prevHash, type, payload])
}

export function verifyHashChain(
  events: readonly HashChainedSessionEvent[],
): { valid: true } | { valid: false; badSeq: number; reason: string } {
  let expectedPrev = GENESIS_HASH
  for (let i = 0; i < events.length; i++) {
    const ev = events[i]!
    const expectedSeq = i + 1
    if ((ev.seq as number) !== expectedSeq) {
      return { valid: false, badSeq: ev.seq as number, reason: `Expected seq ${expectedSeq}, got ${ev.seq}` }
    }
    if (ev.prevHash !== expectedPrev) {
      return { valid: false, badSeq: ev.seq as number, reason: `prevHash mismatch at seq ${ev.seq}` }
    }
    const recomputed = computeEventHash(ev.seq as number, ev.epochId, ev.ts, ev.prevHash, ev.type, ev.payload)
    if (recomputed !== ev.eventHash) {
      return { valid: false, badSeq: ev.seq as number, reason: `eventHash tampered at seq ${ev.seq}` }
    }
    expectedPrev = ev.eventHash
  }
  return { valid: true }
}

export class SessionLedger {
  readonly filePath: string | null
  private currentEpochId: EpochId
  private readonly items: HashChainedSessionEvent[] = []
  private headHash = GENESIS_HASH

  constructor(opts: { filePath?: string | null; epochId: EpochId }) {
    this.filePath = opts.filePath ?? null
    this.currentEpochId = opts.epochId
    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true })
      if (existsSync(this.filePath)) {
        const raw = readFileSync(this.filePath, 'utf8').trim()
        if (raw.length > 0) {
          const parsed = raw.split('\n').map((line) => JSON.parse(line) as HashChainedSessionEvent)
          const check = verifyHashChain(parsed)
          if (!check.valid) {
            throw new HarnessError('LEDGER_CORRUPT', check.reason, { badSeq: check.badSeq })
          }
          this.items.push(...parsed)
          const last = parsed[parsed.length - 1]
          if (last) {
            this.headHash = last.eventHash
            this.currentEpochId = last.epochId
          }
        }
      }
    }
  }

  get epochId(): EpochId {
    return this.currentEpochId
  }

  setEpochId(next: EpochId): void {
    this.currentEpochId = next
  }

  get head(): string {
    return this.headHash
  }

  get length(): number {
    return this.items.length
  }

  events(): readonly HashChainedSessionEvent[] {
    return this.items
  }

  append<T extends SessionEventType>(type: T, payload: SessionEventMap[T], ts = new Date().toISOString()): HashChainedSessionEvent<T> {
    const seqNum = this.items.length + 1
    const prevHash = this.headHash
    const eventHash = computeEventHash(seqNum, this.currentEpochId, ts, prevHash, type, payload)
    const event: HashChainedSessionEvent<T> = {
      seq: asSessionSeq(seqNum),
      epochId: this.currentEpochId,
      ts,
      prevHash,
      eventHash,
      type,
      payload,
    }
    if (this.filePath) {
      // Append-only write; never overwrites prior committed lines.
      appendFileSync(this.filePath, JSON.stringify(event) + '\n', 'utf8')
    }
    this.items.push(event)
    this.headHash = eventHash
    return event
  }

  static openReadOnly(filePath: string): SessionLedger {
    return new SessionLedger({ filePath, epochId: asEpochId('epoch-readonly') })
  }
}

/**
 * Pure projection: derives the exact ModelMessage[] visible to the LLM from committed events.
 * Failed `assistant/attempt` events are preserved in the log for forensics and skipped here.
 */
export function deriveMessages(events: readonly HashChainedSessionEvent[]): ModelMessage[] {
  const messages: ModelMessage[] = []
  for (const ev of events) {
    switch (ev.type) {
      case 'system/message': {
        const p = ev.payload as SessionEventMap['system/message']
        messages.push({ role: 'system', content: p.content, source: { kind: 'system' } })
        break
      }
      case 'user/message': {
        const p = ev.payload as SessionEventMap['user/message']
        messages.push({ role: 'user', content: p.content, source: p.source })
        break
      }
      case 'assistant/message': {
        const p = ev.payload as SessionEventMap['assistant/message']
        messages.push({
          role: 'assistant',
          content: p.content,
          toolCalls: p.toolCalls.length > 0 ? p.toolCalls : undefined,
        })
        break
      }
      case 'tool/result': {
        const p = ev.payload as SessionEventMap['tool/result']
        messages.push({
          role: 'tool',
          toolCallId: p.callId,
          content: p.content,
          isError: p.isError,
        })
        break
      }
      default:
        break
    }
  }
  return messages
}
