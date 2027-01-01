import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { asEpochId, asMissionId, asSessionId } from '../src/types.ts'
import { Context } from '../src/kernel/context.ts'
import { SessionLedger } from '../src/ledger/session-log.ts'
import { HardPolicyEngine } from '../src/authority/policy.ts'
import { DeterministicDecisionProvider } from '../src/authority/decision.ts'
import { ApprovalStore } from '../src/authority/approvals.ts'
import { createToolFirewallPlugin, toolCallOperationHash } from '../src/runtime/tool-firewall.ts'
import { resolveSandboxProvider, SEATBELT_BIN, SeatbeltWorktreeSandboxProvider } from '../src/runtime/sandbox.ts'
import { InMemoryToolRegistry, runAgentTurn } from '../src/adapters/agent-loop.ts'
import { LlmReplayAdapter } from '../src/adapters/llm-replay.ts'
import type { SessionEventMap } from '../src/types.ts'

const CLI_ARTIFACT = resolve('lib/cli/main.js')
const seatbeltAvailable = process.platform === 'darwin' && existsSync(SEATBELT_BIN)

function writeRepoFile(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content, 'utf8')
}

function createTempGitRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-v04-'))
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir })
  execFileSync('git', ['config', 'user.email', 'test@epoch.local'], { cwd: dir })
  execFileSync('git', ['config', 'user.name', 'Epoch Test'], { cwd: dir })
  for (const [rel, content] of Object.entries(files)) writeRepoFile(dir, rel, content)
  execFileSync('git', ['add', '.'], { cwd: dir })
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir })
  return dir
}

function runCliJson(
  cwd: string,
  args: string[],
  env?: Record<string, string>,
): { status: number; json: Record<string, unknown> | null; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync('node', [CLI_ARTIFACT, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...(env ?? {}) },
    })
    return { status: 0, json: JSON.parse(stdout) as Record<string, unknown>, stdout, stderr: '' }
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string }
    const stdout = typeof e.stdout === 'string' ? e.stdout : ''
    return { status: e.status ?? 1, json: null, stdout, stderr: typeof e.stderr === 'string' ? e.stderr : '' }
  }
}

function createFirewallTools(executed: string[]): InMemoryToolRegistry {
  const tools = new InMemoryToolRegistry()
  tools.register({
    name: 'shell',
    description: 'run shell command',
    mutating: false,
    parameters: { command: { type: 'string', required: true } },
    async execute(args) {
      executed.push(`shell:${String(args['command'])}`)
      return 'ok'
    },
    render(_args, value) {
      return [{ type: 'text', text: String(value) }]
    },
  })
  tools.register({
    name: 'write_file',
    description: 'write a file',
    mutating: true,
    parameters: { path: { type: 'string', required: true }, text: { type: 'string', required: true } },
    async execute(args) {
      executed.push(`write_file:${String(args['path'])}`)
      return 'written'
    },
    render(_args, value) {
      return [{ type: 'text', text: String(value) }]
    },
  })
  return tools
}

test('v0.4 tool firewall: DENY final, GATE bound single-use approval, + ledger audit', async () => {
  const repo = createTempGitRepo({ 'app.txt': 'v1\n' })
  try {
    const ledger = new SessionLedger({ epochId: asEpochId('ep-firewall') })
    const approvals = new ApprovalStore(join(repo, '.suit/approvals'))
    const ctx = new Context()
    ctx.mount(createToolFirewallPlugin(), {
      policy: new HardPolicyEngine(),
      decisionProvider: new DeterministicDecisionProvider(),
      approvals,
      ledger,
      boundaryRoot: repo,
    })

    const executed: string[] = []
    const tools = createFirewallTools(executed)
    const curlArgs = { command: 'curl https://example.com' }

    await runAgentTurn({
      ctx,
      sessionId: asSessionId('session-firewall-1'),
      ledger,
      llm: new LlmReplayAdapter([
        {
          toolCalls: [
            { name: 'shell', argumentsJson: JSON.stringify({ command: 'env' }) },
            { name: 'shell', argumentsJson: JSON.stringify(curlArgs) },
            { name: 'write_file', argumentsJson: JSON.stringify({ path: '.env', text: 'X=1' }) },
            { name: 'write_file', argumentsJson: JSON.stringify({ path: '.suit/policy.yaml', text: 'hacked' }) },
            { name: 'write_file', argumentsJson: JSON.stringify({ path: 'src/ok.txt', text: 'ok' }) },
          ],
        },
        { text: 'done' },
      ]),
      tools,
      model: 'llm-replay',
      cwd: repo,
      userPrompt: 'mediate calls',
    })

    // Only the policy-clean write ran; DENY (env dump, secret, suit tamper) and unapproved GATE stayed blocked.
    assert.deepEqual(executed, ['write_file:src/ok.txt'])
    const results1 = ledger.events().filter((e) => e.type === 'tool/result')
    assert.equal(results1.length, 5)
    const payloads1 = results1.map((e) => e.payload as SessionEventMap['tool/result'])
    assert.equal(payloads1.filter((p) => p.isError).length, 4)
    const texts = payloads1.map((p) => p.content.map((c) => c.text).join(''))
    assert.ok(texts.some((t) => t.includes('DENY_ENV_DUMP')), 'env dump must be denied by hard policy')
    assert.ok(texts.some((t) => t.includes('DENY_SECRET_FILE')), '.env write must be denied by hard policy')
    assert.ok(texts.some((t) => t.includes('DENY_SUIT_TAMPER')), '.suit tamper must be denied by hard policy')
    assert.ok(texts.some((t) => t.includes('operation_hash')), 'unapproved GATE must report the bound operation_hash')
    assert.equal(ledger.events().filter((e) => e.type === 'policy/decision').length, 5)
    assert.equal(ledger.events().filter((e) => e.type === 'approval/granted').length, 0)

    // Operator grants the content-bound approval through the documented CLI command.
    const expectedHash = toolCallOperationHash('shell', curlArgs)
    const approve = runCliJson(repo, ['firewall', 'preapprove', 'shell', JSON.stringify(curlArgs)])
    assert.equal(approve.status, 0, approve.stderr + approve.stdout)
    assert.equal(approve.json!['operation_hash'], expectedHash)

    // Approved call runs exactly once; the approval is consumed single-use.
    await runAgentTurn({
      ctx,
      sessionId: asSessionId('session-firewall-2'),
      ledger,
      llm: new LlmReplayAdapter([
        { toolCalls: [{ name: 'shell', argumentsJson: JSON.stringify(curlArgs) }] },
        { toolCalls: [{ name: 'shell', argumentsJson: JSON.stringify(curlArgs) }] },
        { text: 'done' },
      ]),
      tools,
      model: 'llm-replay',
      cwd: repo,
      userPrompt: 'retry gated call',
    })
    assert.deepEqual(executed, ['write_file:src/ok.txt', `shell:${curlArgs.command}`])
    const granted = ledger.events().filter((e) => e.type === 'approval/granted')
    assert.equal(granted.length, 1)
    assert.equal((granted[0]!.payload as SessionEventMap['approval/granted']).operationHash, expectedHash)
    // Content-bound: different args produce a different operation_hash.
    assert.notEqual(toolCallOperationHash('shell', { command: 'curl https://other.example' }), expectedHash)
    ctx.disposeAll()
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})


// BE-001: host secrets must not reach agent-run children. Canary is set on the host process and
// must be absent from the child, while allowlisted keys and explicit opts.env still pass through.
test('v0.4 sandbox child env is an allowlist, not the host env (worktree-only)', () => exerciseChildEnv('worktree-only'))
if (process.platform === 'darwin') {
  test('v0.4 sandbox child env is an allowlist, not the host env (seatbelt)', () => exerciseChildEnv('seatbelt'))
}

async function exerciseChildEnv(mode: 'seatbelt' | 'worktree-only') {
  const canaryKey = 'EPOCH_BE001_CANARY'
  const previous = process.env[canaryKey]
  process.env[canaryKey] = 'canary-must-not-leak'
  const repo = createTempGitRepo({ 'app.txt': 'v1\n' })
  const provider = new SeatbeltWorktreeSandboxProvider()
  try {
    const handle = await provider.create({
      repoRoot: repo,
      missionId: asMissionId('m-env'),
      requireOsSandbox: mode === 'seatbelt',
      mode,
    })
    const probe = await provider.exec(handle, ['/bin/sh', '-c', `printf '%s|%s|%s' "\${${canaryKey}-ABSENT}" "\${PATH:+PATH}" "\${EXPLICIT-ABSENT}"`], {
      cwd: handle.worktreePath,
      timeoutMs: 10_000,
      allowNetwork: false,
      env: { EXPLICIT: 'opted-in' },
    })
    assert.equal(probe.exitCode, 0, probe.stderr)
    assert.equal(probe.stdout, 'ABSENT|PATH|opted-in')
    await provider.destroy(handle)
  } finally {
    if (previous === undefined) delete process.env[canaryKey]
    else process.env[canaryKey] = previous
    rmSync(repo, { recursive: true, force: true })
  }
}

test('v0.4 sandbox lifecycle: fork isolation, snapshot ref, pause gate, and fail-closed provider selection', async () => {
  const repo = createTempGitRepo({ 'app.txt': 'v1\n', 'remove.txt': 'bye\n' })
  const provider = new SeatbeltWorktreeSandboxProvider()
  try {
    const handle = await provider.create({
      repoRoot: repo,
      missionId: asMissionId('m-life'),
      requireOsSandbox: seatbeltAvailable,
      mode: seatbeltAvailable ? 'seatbelt' : 'worktree-only',
    })

    // Seed working-tree state: modified tracked file, deleted tracked file, new untracked file.
    writeFileSync(join(handle.worktreePath, 'app.txt'), 'v2\n', 'utf8')
    rmSync(join(handle.worktreePath, 'remove.txt'))
    writeFileSync(join(handle.worktreePath, 'feature.txt'), 'new\n', 'utf8')

    // fork(): side-effect-free clone with identical working-tree state.
    const fork = await provider.fork(handle)
    assert.notEqual(fork.id, handle.id)
    assert.notEqual(fork.worktreePath, handle.worktreePath)
    assert.equal(existsSync(fork.worktreePath), true)
    assert.equal(readFileSync(join(fork.worktreePath, 'app.txt'), 'utf8'), 'v2\n')
    assert.equal(readFileSync(join(fork.worktreePath, 'feature.txt'), 'utf8'), 'new\n')
    assert.equal(existsSync(join(fork.worktreePath, 'remove.txt')), false)

    // Mutating the fork never touches the source sandbox (isolated Witness judging).
    writeFileSync(join(fork.worktreePath, 'app.txt'), 'fork-only\n', 'utf8')
    assert.equal(readFileSync(join(handle.worktreePath, 'app.txt'), 'utf8'), 'v2\n')
    const forkExec = await provider.exec(fork, ['/bin/echo', 'fork-ok'], {
      cwd: fork.worktreePath,
      timeoutMs: 5000,
      allowNetwork: false,
    })
    assert.equal(forkExec.exitCode, 0)
    assert.match(forkExec.stdout, /fork-ok/)

    // snapshot(): pins the sandbox working tree under refs/epoch/snapshots/<id>.
    const snapId = await provider.snapshot(handle, 'judge checkpoint')
    assert.match(snapId, /^snap-judge-checkpoint-[0-9a-f]{12}$/)
    const ref = `refs/epoch/snapshots/${snapId}`
    const refs = execFileSync('git', ['for-each-ref', 'refs/epoch/snapshots/'], { cwd: repo, encoding: 'utf8' })
    assert.match(refs, new RegExp(ref.replace(/[/]/g, '\\/')))
    assert.equal(execFileSync('git', ['show', `${ref}:app.txt`], { cwd: repo, encoding: 'utf8' }), 'v2\n')
    assert.equal(execFileSync('git', ['show', `${ref}:feature.txt`], { cwd: repo, encoding: 'utf8' }), 'new\n')
    const treeFiles = execFileSync('git', ['ls-tree', '--name-only', ref], { cwd: repo, encoding: 'utf8' })
      .trim()
      .split('\n')
      .sort()
    assert.deepEqual(treeFiles, ['app.txt', 'feature.txt'])

    // pause(): exec is refused until resume().
    await provider.pause(handle)
    await assert.rejects(
      provider.exec(handle, ['/bin/echo', 'x'], { cwd: handle.worktreePath, timeoutMs: 5000, allowNetwork: false }),
      /SANDBOX_PAUSED|paused/,
    )
    await provider.resume(handle)
    const resumed = await provider.exec(handle, ['/bin/echo', 'resumed'], {
      cwd: handle.worktreePath,
      timeoutMs: 5000,
      allowNetwork: false,
    })
    assert.equal(resumed.exitCode, 0)

    // Pluggable providers: seatbelt resolves; unavailable providers fail closed (I6).
    assert.equal(resolveSandboxProvider('seatbelt').id, 'sandbox-seatbelt')
    assert.throws(() => resolveSandboxProvider('microvm'), /not available in this build|SANDBOX_PROVIDER_UNAVAILABLE/)

    // Operator-visible behavior: selecting an unavailable provider aborts startup before any mission state.
    const dump = runCliJson(repo, ['--profile', 'headless', '--dump-config'], { EPOCH_SANDBOX_PROVIDER: 'microvm' })
    assert.equal(dump.status, 0)
    assert.equal(dump.json!['sandboxProvider'], 'microvm')
    const failClosed = runCliJson(repo, ['--profile', 'headless', '--json', 'hello'], { EPOCH_SANDBOX_PROVIDER: 'microvm' })
    assert.equal(failClosed.status, 1)
    assert.match(failClosed.stderr, /SANDBOX_PROVIDER_UNAVAILABLE|not available in this build/)
    assert.equal(existsSync(join(repo, '.suit/missions')), false, 'must fail before creating mission state')
    assert.equal(existsSync(join(repo, '.suit/sandbox/m-fail')), false)

    await provider.destroy(fork)
    await provider.destroy(handle)
    const worktrees = execFileSync('git', ['worktree', 'list'], { cwd: repo, encoding: 'utf8' }).trim().split('\n')
    assert.equal(worktrees.length, 1, 'fork + original worktrees must be removed')
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

