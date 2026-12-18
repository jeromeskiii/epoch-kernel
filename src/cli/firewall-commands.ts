// v0.4 firewall operator commands: `epoch firewall preapprove <toolName> [argsJson]`.
// Grants a single-use, time-bounded approval bound to a tool name + canonical JSON arguments.

import { getWorkspacePaths, resolveRepoRoot } from '../authority/workspace.ts'
import { ApprovalStore } from '../authority/approvals.ts'
import { toolCallOperationHashInput } from '../runtime/tool-firewall.ts'

export async function runFirewallCli(
  positionals: readonly string[],
  _values: Record<string, unknown>,
  cwd: string,
): Promise<boolean> {
  if (positionals[0] !== 'firewall') return false
  const sub = positionals[1]
  const repoRoot = resolveRepoRoot(cwd)
  if (sub !== 'preapprove') {
    throw new Error(`Unknown firewall subcommand '${sub ?? ''}' (expected: preapprove)`)
  }
  const toolName = positionals[2]
  if (!toolName) {
    throw new Error("firewall preapprove requires a tool name: epoch firewall preapprove <toolName> '<args-json>'")
  }
  const rawArgs = positionals[3] ?? '{}'
  let args: Record<string, unknown>
  try {
    const parsed = JSON.parse(rawArgs) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('args must be a JSON object')
    }
    args = parsed as Record<string, unknown>
  } catch (err) {
    throw new Error(`firewall preapprove: invalid args JSON: ${err instanceof Error ? err.message : String(err)}`)
  }
  const input = toolCallOperationHashInput(toolName, args)
  const approvals = new ApprovalStore(getWorkspacePaths(repoRoot).approvalsDir)
  const record = approvals.grant(input, { approvedBy: 'operator' })
  process.stdout.write(
    JSON.stringify({
      toolName,
      args,
      operation_hash: record.operation_hash,
      expires_at: record.expires_at,
    }) + '\n',
  )
  return true
}
