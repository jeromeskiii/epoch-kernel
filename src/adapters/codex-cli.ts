// Live AgentAdapter wrapping the real vendor `codex exec --json` CLI inside
// an isolated sandbox worktree + Seatbelt confinement + process-group timeout.

import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import {
  asEpochId,
  asSessionId,
  asToolCallId,
  type AgentAdapter,
  type AgentRunResult,
  type SandboxHandle,
  type SandboxProvider,
  type SessionId,
} from '../types.ts'
import { SessionLedger } from '../ledger/session-log.ts'

/**
 * Stages an isolated per-mission CODEX_HOME inside the sandbox's private temp directory
 * (copying only auth/config) so Codex never mutates the host ~/.codex under Seatbelt.
 */
function prepareIsolatedCodexHome(privateTmpDir: string): string {
  const isolated = join(privateTmpDir, 'codex-home')
  mkdirSync(isolated, { recursive: true })
  const srcHome = process.env['CODEX_HOME'] || join(homedir(), '.codex')
  for (const name of ['auth.json', 'config.toml']) {
    const src = join(srcHome, name)
    if (existsSync(src)) {
      writeFileSync(join(isolated, name), readFileSync(src, 'utf8'), { encoding: 'utf8', mode: 0o600 })
    }
  }
  return isolated
}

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
    ledger?: SessionLedger
    sessionId?: SessionId
  }): Promise<AgentRunResult> {
    const sessionId = input.sessionId ?? asSessionId(`session-${randomUUID()}`)
    const ledger = input.ledger ?? new SessionLedger({ epochId: asEpochId(`epoch-${sessionId}`) })

    ledger.append('session/open', {
      sessionId,
      profile: 'headless',
      providerTarget: this.id,
      isSimulated: false,
    })
    ledger.append('epoch/open', {
      baselineCommit: input.sandbox.baselineCommit,
    })
    ledger.append('turn/start', { turn: 1 })
    ledger.append('step/start', { turn: 1, step: 1 })
    ledger.append('request/header', {
      turn: 1,
      step: 1,
      model: this.command,
      allowedTools: ['codex_shell', 'codex_file_change', 'codex_mcp_tool'],
    })
    ledger.append('user/message', {
      turn: 1,
      step: 1,
      content: [{ type: 'text', text: input.prompt }],
      source: { kind: 'user' },
    })

    const isolatedCodexHome = prepareIsolatedCodexHome(input.sandbox.privateTmpDir)
    const argv = [
      this.command,
      'exec',
      '--json',
      '--ephemeral',
      // Outer macOS Seatbelt enforces OS write confinement; disable nested sandbox-exec inside Codex.
      ...(input.sandbox.mode === 'seatbelt' ? ['--dangerously-bypass-approvals-and-sandbox'] : []),
      '-C',
      input.sandbox.worktreePath,
      input.prompt,
    ]

    const res = await this.sandboxProvider.exec(input.sandbox, argv, {
      cwd: input.sandbox.worktreePath,
      env: { CODEX_HOME: isolatedCodexHome },
      timeoutMs: input.timeoutMs,
      allowNetwork: true, // Required for live vendor LLM API calls
      extraReadPaths: input.extraReadPaths,
    })

    let outputText = ''
    let toolCounter = 0
    let turnFailedError: string | undefined

    for (const line of res.stdout.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed.startsWith('{')) continue
      try {
        const parsed = JSON.parse(trimmed) as Record<string, unknown>
        const type = String(parsed['type'] ?? '')
        const item = parsed['item'] as Record<string, unknown> | undefined

        if (type === 'turn.failed' || type === 'error') {
          const errObj = parsed['error'] as Record<string, unknown> | undefined
          turnFailedError = String(errObj?.['message'] ?? parsed['message'] ?? type)
        } else if (type === 'item.completed' && item) {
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
          } else if (itemType === 'file_change') {
            toolCounter += 1
            const callId = asToolCallId(`codex-file-${toolCounter}`)
            const changes = Array.isArray(item['changes']) ? item['changes'] : []
            const paths = changes
              .map((c) => (typeof (c as { path?: unknown })?.path === 'string' ? (c as { path: string }).path : ''))
              .filter(Boolean)
            ledger.append('tool/call', {
              turn: 1,
              step: 1,
              callId,
              name: 'codex_file_change',
              arguments: JSON.stringify({ changes }),
            })
            const ev = ledger.append('tool/result', {
              turn: 1,
              step: 1,
              callId,
              name: 'codex_file_change',
              content: [{ type: 'text', text: `Changed ${paths.join(', ') || 'files'}` }],
              isError: false,
              mutated: true,
              witnessId: 'epoch-witness',
            })
            ledger.append('epoch/mutated', {
              lastMutationSeq: ev.seq as number,
              toolName: 'codex_file_change',
              paths,
            })
          } else if (itemType === 'mcp_tool_call') {
            toolCounter += 1
            const callId = asToolCallId(`codex-mcp-${toolCounter}`)
            const toolName = String(item['tool'] ?? item['name'] ?? 'codex_mcp_tool')
            const isError = item['status'] === 'failed' || Boolean(item['error'])
            ledger.append('tool/call', {
              turn: 1,
              step: 1,
              callId,
              name: toolName,
              arguments: JSON.stringify(item['arguments'] ?? {}),
            })
            ledger.append('tool/result', {
              turn: 1,
              step: 1,
              callId,
              name: toolName,
              content: [{ type: 'text', text: JSON.stringify(item['result'] ?? item['error'] ?? '') }],
              isError,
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

    const finalReasonKind = res.timedOut
      ? 'blocked'
      : res.exitCode === 0 && !turnFailedError
        ? 'completed'
        : 'error'
    ledger.append('turn/end', {
      turn: 1,
      reason:
        finalReasonKind === 'completed'
          ? { kind: 'completed' }
          : finalReasonKind === 'blocked'
            ? { kind: 'blocked', detail: `Process-group timeout (${input.timeoutMs}ms)` }
            : { kind: 'error', code: 'CLI_EXIT', message: turnFailedError || res.stderr.trim() || `exit ${res.exitCode}` },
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
