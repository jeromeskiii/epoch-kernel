// Live AgentAdapter wrapping the real vendor `codex exec --json` CLI inside
// an isolated sandbox worktree + Seatbelt confinement + process-group timeout.

import { randomUUID } from 'node:crypto'
import {
  asEpochId,
  asSessionId,
  asToolCallId,
  type AgentAdapter,
  type AgentRunResult,
  type SandboxHandle,
  type SandboxProvider,
} from '../types.ts'
import { SessionLedger } from '../ledger/session-log.ts'

export class CodexCliAgentAdapter implements AgentAdapter {
  readonly id = 'adapter-codex-cli'
  readonly isSimulated = false
  private readonly sandboxProvider: SandboxProvider
  private readonly command: string

  constructor(opts: { sandboxProvider: SandboxProvider; command?: string }) {
    this.sandboxProvider = opts.sandboxProvider
    this.command = opts.command ?? 'codex'
  }

  async run(input: {
    sandbox: SandboxHandle
    prompt: string
    timeoutMs: number
    extraReadPaths?: string[]
  }): Promise<AgentRunResult> {
    const sessionId = asSessionId(`session-${randomUUID()}`)
    const ledger = new SessionLedger({ epochId: asEpochId(`epoch-${sessionId}`) })

    ledger.append('session/open', {
      sessionId,
      profile: 'headless',
      providerTarget: this.id,
      isSimulated: false,
    })
    ledger.append('turn/start', { turn: 1 })
    ledger.append('step/start', { turn: 1, step: 1 })
    ledger.append('user/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: input.prompt }],
      source: { kind: 'user' },
    })

    const argv = [
      this.command,
      'exec',
      '--json',
      '--ephemeral',
      '-C',
      input.sandbox.worktreePath,
      input.prompt,
    ]

    const res = await this.sandboxProvider.exec(input.sandbox, argv, {
      cwd: input.sandbox.worktreePath,
      timeoutMs: input.timeoutMs,
      allowNetwork: true, // Required for live vendor LLM API calls
      extraReadPaths: input.extraReadPaths,
    })

    let outputText = ''
    let toolCounter = 0

    for (const line of res.stdout.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed.startsWith('{')) continue
      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>
        const type = String(parsed['type'] ?? '')
        const item = parsed['item'] as Record<string, unknown> | undefined

        if (type === 'item.completed' && item) {
          const itemType = String(item['type'] ?? '')
          if (itemType === 'agent_message' && typeof item['text'] === 'string') {
            outputText = item['text']
          } else if (itemType === 'command_execution') {
            toolCounter += 1
            const callId = asToolCallId(`codex-cmd-${toolCounter}`)
            const cmd = String(item['command'] ?? '')
            const exitCode = typeof item['exit_code'] === 'number' ? item['exit_code'] : 0
            const aggOut = String(item['aggregated_output'] ?? '')
            ledger.append('tool/call', {
              turn: 1,
              step: 1,
              callId,
              name: 'codex_shell',
              arguments: JSON.stringify({ command: cmd }),
            })
            ledger.append('tool/result', {
              turn: 1,
              step: 1,
              callId,
              name: 'codex_shell',
              content: [{ type: 'text', text: aggOut }],
              isError: exitCode !== 0,
            })
          }
        }
      } catch {
        // Ignore non-JSON log lines on stdout.
      }
    }

    ledger.append('assistant/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: outputText }],
      toolCalls: [],
    })
    ledger.append('step/end', { turn: 1, step: 1 })

    const finalReasonKind = res.timedOut ? 'blocked' : res.exitCode === 0 ? 'completed' : 'error'
    ledger.append('turn/end', {
      turn: 1,
      reason:
        finalReasonKind === 'completed'
          ? { kind: 'completed' }
          : finalReasonKind === 'blocked'
            ? { kind: 'blocked', detail: `Process-group timeout (${input.timeoutMs}ms)` }
            : { kind: 'error', code: 'CLI_EXIT', message: res.stderr.trim() || `exit ${res.exitCode}` },
    })

    return {
      sessionId,
      exitCode: res.exitCode,
      finalReasonKind,
      outputText,
      providerTarget: this.id,
      isSimulated: false,
      events: [...ledger.events()],
    }
  }
}
