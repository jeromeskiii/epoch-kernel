import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const CLI_ARTIFACT = resolve('lib/cli/main.js')
const SEAMS = ['AgentAdapter', 'ToolProvider', 'DecisionProvider', 'Verifier', 'ContextProvider', 'Witness']
const CACHE_FILES = ['capability-graph.json', 'dependency-graph.json', 'seam-index.json']

const DEMO_INDEX = [
  'export const DemoToolProvider = {',
  "  id: 'demo-tool',",
  '  register() {',
  '    return () => {}',
  '  },',
  '  listSchemas() {',
  '    return []',
  '  },',
  '  get() {',
  '    return undefined',
  '  },',
  '}',
  '',
].join('\n')

function writeRepoFile(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content, 'utf8')
}

function moduleManifest(name: string, version: string, exportsList: string[], contractTests: string[]): string {
  return [
    `name: ${name}`,
    `version: ${version}`,
    'seam: ToolProvider',
    'entry: index.ts',
    'exports:',
    ...exportsList.map((e) => `  - ${e}`),
    'permissions:',
    '  - fs.read',
    'witness: epoch-witness',
    'contract_tests:',
    ...contractTests.map((t) => `  - ${t}`),
    '',
  ].join('\n')
}

function architectureYaml(): string {
  const lines = ['version: 1', 'modules_dir: src/modules', 'seams:']
  for (const seam of SEAMS) {
    lines.push(
      `  ${seam}:`,
      '    owner: src/modules/owner.ts',
      '    contract_tests:',
      '      - test/contracts/smoke.test.ts',
    )
  }
  return lines.join('\n') + '\n'
}

const SMOKE_TEST = [
  "import test from 'node:test'",
  "import assert from 'node:assert/strict'",
  '',
  "test('demo module contract', async () => {",
  "  const mod = await import('../../src/modules/demo/index.ts')",
  "  assert.equal(typeof mod.DemoToolProvider.register, 'function')",
  '})',
  '',
].join('\n')

function createTempRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'epoch-v03-'))
  execFileSync('git', ['init', '-b', 'main'], { cwd: dir })
  execFileSync('git', ['config', 'user.email', 'test@epoch.local'], { cwd: dir })
  execFileSync('git', ['config', 'user.name', 'Epoch Test'], { cwd: dir })
  writeRepoFile(dir, '.gitignore', 'lib/\n.suit/cache/\n.suit/sandbox/\n.suit/transactions/\n.suit/approvals/\n.suit/locks/\n.suit/epochs/\n.suit/missions/\n')
  writeRepoFile(dir, '.suit/policy.yaml', readFileSync(resolve('.suit/policy.yaml'), 'utf8'))
  writeRepoFile(dir, '.suit/architecture.yaml', architectureYaml())
  writeRepoFile(dir, '.suit/registry.json', JSON.stringify({ schemaVersion: 'epoch-registry/v1', modules: [] }, null, 2) + '\n')
  writeRepoFile(dir, 'src/app.ts', 'export const version = 1\n')
  writeRepoFile(dir, 'modules/demo/module.yaml', moduleManifest('demo', '1.0.0', ['DemoToolProvider'], ['test/contracts/smoke.test.ts']))
  writeRepoFile(dir, 'modules/demo/index.ts', DEMO_INDEX)
  writeRepoFile(dir, 'test/contracts/smoke.test.ts', SMOKE_TEST)
  execFileSync('git', ['add', '.'], { cwd: dir })
  execFileSync('git', ['commit', '-m', 'init'], { cwd: dir })
  return dir
}

function commitAll(repo: string, message: string): void {
  execFileSync('git', ['add', '-A'], { cwd: repo })
  execFileSync('git', ['commit', '-m', message], { cwd: repo })
}

function headOf(repo: string): string {
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim()
}

interface CliResult {
  status: number
  stdout: string
  stderr: string
  json: Record<string, any> | null // eslint-disable-line @typescript-eslint/no-explicit-any
}

function runCli(cwd: string, args: string[]): CliResult {
  try {
    const stdout = execFileSync('node', [CLI_ARTIFACT, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { status: 0, stdout, stderr: '', json: parseJson(stdout) }
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string }
    const stdout = typeof e.stdout === 'string' ? e.stdout : ''
    const stderr = typeof e.stderr === 'string' ? e.stderr : ''
    return { status: e.status ?? 1, stdout, stderr, json: parseJson(stdout) }
  }
}

function parseJson(stdout: string): Record<string, any> | null {
  const trimmed = stdout.trim()
  if (!trimmed.startsWith('{')) return null
  try {
    return JSON.parse(trimmed) as Record<string, any>
  } catch {
    return null
  }
}

test('v0.3 classifier: symbol-verified manifest validation (no filename heuristics)', () => {
  const repo = createTempRepo()
  try {
    const okRes = runCli(repo, ['manifest', 'validate', 'modules/demo'])
    assert.equal(okRes.status, 0)
    assert.equal(okRes.json!['ok'], true)
    assert.equal(okRes.json!['symbolsVerified'], true)
    assert.ok((okRes.json!['actualExports'] as string[]).includes('DemoToolProvider'))

    // Missing runtime export is detected deterministically and fails closed.
    writeRepoFile(
      repo,
      'modules/ghost/module.yaml',
      moduleManifest('ghost', '1.0.0', ['GhostProvider'], ['test/contracts/smoke.test.ts']),
    )
    writeRepoFile(repo, 'modules/ghost/index.ts', 'export const NotGhost = 1\n')
    const ghostRes = runCli(repo, ['manifest', 'validate', 'modules/ghost'])
    assert.equal(ghostRes.status, 1)
    assert.equal(ghostRes.json!['ok'], false)
    assert.deepEqual(ghostRes.json!['missingExports'], ['GhostProvider'])
    assert.match((ghostRes.json!['errors'] as string[]).join('; '), /declared export 'GhostProvider' is not exported/)

    // `export *` cannot be symbol-verified deterministically -> rejected.
    writeRepoFile(repo, 'modules/star/other.ts', 'export const StarProvider = {}\n')
    writeRepoFile(repo, 'modules/star/index.ts', "export * from './other.ts'\n")
    writeRepoFile(
      repo,
      'modules/star/module.yaml',
      moduleManifest('star', '1.0.0', ['StarProvider'], ['test/contracts/smoke.test.ts']),
    )
    const starRes = runCli(repo, ['manifest', 'validate', 'modules/star'])
    assert.equal(starRes.status, 1)
    assert.match((starRes.json!['errors'] as string[]).join('; '), /export \*/)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

test('v0.3 plan install is strictly read-only', () => {
  const repo = createTempRepo()
  try {
    const beforeStatus = execFileSync('git', ['status', '--porcelain=v1'], { cwd: repo, encoding: 'utf8' })
    const beforeRegistry = readFileSync(join(repo, '.suit/registry.json'), 'utf8')
    const beforeHead = headOf(repo)

    const res = runCli(repo, ['plan', 'install', 'modules/demo'])
    assert.equal(res.status, 0)
    assert.equal(res.json!['classificationOk'], true)
    assert.equal(res.json!['action'], 'install')
    assert.equal(res.json!['module'], 'demo')
    assert.equal(res.json!['policy']['action'], 'ALLOW')
    assert.equal(res.json!['requiresApproval'], false)
    assert.match(res.json!['txId'] as string, /^tx-[0-9a-f]{12}$/)
    const touchedPaths = (res.json!['touches'] as Array<{ path: string }>).map((t) => t.path).sort()
    assert.deepEqual(touchedPaths, ['src/modules/demo/index.ts', 'src/modules/demo/module.yaml'])
    assert.match(res.json!['operationHash'] as string, /^[0-9a-f]{64}$/)

    // Zero writes: registry, git state, transactions dir, and target dir untouched.
    assert.equal(readFileSync(join(repo, '.suit/registry.json'), 'utf8'), beforeRegistry)
    assert.equal(execFileSync('git', ['status', '--porcelain=v1'], { cwd: repo, encoding: 'utf8' }), beforeStatus)
    assert.equal(headOf(repo), beforeHead)
    assert.equal(existsSync(join(repo, '.suit/transactions')), false)
    assert.equal(existsSync(join(repo, 'src/modules')), false)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})


test('v0.3 install: stages in .suit/sandbox/tx-<id>, contract-verifies, commits atomically, preserves dirty checkout', () => {
  const repo = createTempRepo()
  try {
    // Pre-existing user work (tracked modification + untracked file) must survive byte-for-byte.
    writeRepoFile(repo, 'src/app.ts', 'export const version = 1\n// user edit\n')
    writeRepoFile(repo, 'notes.txt', 'user notes\n')

    const res = runCli(repo, ['install', 'modules/demo'])
    assert.equal(res.status, 0, res.stderr + res.stdout)
    assert.equal(res.json!['ok'], true)
    assert.equal(res.json!['applied'], true)
    assert.equal(res.json!['state'], 'COMPLETED')
    assert.equal(res.json!['verification']['contractTestsExitCode'], 0)
    assert.equal(res.json!['verification']['registryLoadOk'], true)

    const txId = res.json!['txId'] as string
    const commit = res.json!['commit'] as string
    assert.match(commit, /^[0-9a-f]{40}$/)
    assert.equal(headOf(repo), commit)

    // Module installed + registry record committed in the SAME atomic commit.
    assert.equal(existsSync(join(repo, 'src/modules/demo/index.ts')), true)
    assert.equal(existsSync(join(repo, 'src/modules/demo/module.yaml')), true)
    const registry = JSON.parse(readFileSync(join(repo, '.suit/registry.json'), 'utf8')) as {
      modules: Array<{ name: string; version: string; entry: string }>
    }
    assert.equal(registry.modules.length, 1)
    assert.equal(registry.modules[0]!.name, 'demo')
    assert.equal(registry.modules[0]!.entry, 'src/modules/demo/index.ts')

    const committedFiles = execFileSync('git', ['show', '--name-only', '--pretty=format:', commit], {
      cwd: repo,
      encoding: 'utf8',
    })
      .trim()
      .split('\n')
      .filter(Boolean)
      .sort()
    assert.deepEqual(committedFiles, ['.suit/registry.json', 'src/modules/demo/index.ts', 'src/modules/demo/module.yaml'])

    // Dirty checkout preserved: user's tracked edit and untracked file not committed, still present.
    assert.equal(readFileSync(join(repo, 'src/app.ts'), 'utf8'), 'export const version = 1\n// user edit\n')
    assert.equal(readFileSync(join(repo, 'notes.txt'), 'utf8'), 'user notes\n')
    const status = execFileSync('git', ['status', '--porcelain=v1'], { cwd: repo, encoding: 'utf8' })
    assert.match(status, / M src\/app\.ts/)
    assert.match(status, /\?\? notes\.txt/)

    // Staging worktree + apply lock cleaned up; tx manifest is COMPLETED.
    assert.equal(existsSync(join(repo, '.suit/sandbox', txId)), false)
    assert.equal(existsSync(join(repo, '.suit/locks/apply.lock')), false)
    const worktrees = execFileSync('git', ['worktree', 'list'], { cwd: repo, encoding: 'utf8' }).trim().split('\n')
    assert.equal(worktrees.length, 1)
    const txManifest = JSON.parse(readFileSync(join(repo, '.suit/transactions', `${txId}.json`), 'utf8')) as {
      state: string
      commit: string
      operationHash: string
    }
    assert.equal(txManifest.state, 'COMPLETED')
    assert.equal(txManifest.commit, commit)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})


test('v0.3 install fails closed on missing export and failing contract verification (no commit)', () => {
  const repo = createTempRepo()
  try {
    const initialHead = headOf(repo)

    // 1. Missing declared export -> classification failure before staging.
    writeRepoFile(
      repo,
      'modules/ghost/module.yaml',
      moduleManifest('ghost', '1.0.0', ['GhostProvider'], ['test/contracts/smoke.test.ts']),
    )
    writeRepoFile(repo, 'modules/ghost/index.ts', 'export const NotGhost = 1\n')

    // 2. Module whose declared contract suite fails inside the staged worktree.
    writeRepoFile(repo, 'test/contracts/fail.test.ts', "import test from 'node:test'\nimport assert from 'node:assert/strict'\ntest('intentional failure', () => {\n  assert.equal(1, 2)\n})\n")
    writeRepoFile(
      repo,
      'modules/failing/module.yaml',
      moduleManifest('failing', '1.0.0', ['FailingToolProvider'], ['test/contracts/smoke.test.ts', 'test/contracts/fail.test.ts']),
    )
    writeRepoFile(
      repo,
      'modules/failing/index.ts',
      "export const FailingToolProvider = {\n  id: 'failing-tool',\n  register() { return () => {} },\n  listSchemas() { return [] },\n  get() { return undefined },\n}\n",
    )
    commitAll(repo, 'add failing test modules')
    const headBeforeInstall = headOf(repo)

    const ghostRes = runCli(repo, ['install', 'modules/ghost'])
    assert.equal(ghostRes.status, 1)
    assert.equal(ghostRes.json!['state'], 'FAILED')
    assert.match(ghostRes.json!['reason'], /declared export 'GhostProvider' is not exported/)

    const failingRes = runCli(repo, ['install', 'modules/failing'])
    assert.equal(failingRes.status, 1, failingRes.stdout + failingRes.stderr)
    assert.equal(failingRes.json!['state'], 'FAILED')
    assert.match(failingRes.json!['reason'], /Targeted contract verification failed/)
    assert.notEqual(failingRes.json!['verification']['contractTestsExitCode'], 0)

    // Nothing committed, nothing installed, staging worktrees removed.
    assert.equal(headOf(repo), headBeforeInstall)
    assert.equal(existsSync(join(repo, 'src/modules')), false)
    const registry = JSON.parse(readFileSync(join(repo, '.suit/registry.json'), 'utf8')) as { modules: unknown[] }
    assert.equal(registry.modules.length, 0)
    const worktrees = execFileSync('git', ['worktree', 'list'], { cwd: repo, encoding: 'utf8' }).trim().split('\n')
    assert.equal(worktrees.length, 1)
    assert.notEqual(headBeforeInstall, initialHead)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

test('v0.3 update + lean cache invalidation (only 3 cache files, keyed by manifest/contract SHA-256)', () => {
  const repo = createTempRepo()
  try {
    const installRes = runCli(repo, ['install', 'modules/demo'])
    assert.equal(installRes.status, 0, installRes.stderr + installRes.stdout)

    // Cache absent -> absent is allowed, rebuild writes exactly the 3 lean files.
    const absent = runCli(repo, ['cache', 'status'])
    assert.equal(absent.json!['present'], false)
    const rebuilt = runCli(repo, ['cache', 'rebuild'])
    assert.equal(rebuilt.status, 0)
    assert.deepEqual(rebuilt.json!['files'], ['seam-index.json', 'capability-graph.json', 'dependency-graph.json'])
    assert.deepEqual(readdirSync(join(repo, '.suit/cache')).sort(), CACHE_FILES)
    const valid = runCli(repo, ['cache', 'status'])
    assert.equal(valid.json!['valid'], true)

    const seamIndex = JSON.parse(readFileSync(join(repo, '.suit/cache/seam-index.json'), 'utf8')) as {
      seams: Record<string, { modules: Array<{ name: string; version: string }> }>
    }
    assert.equal(seamIndex.seams['ToolProvider']!.modules[0]!.version, '1.0.0')
    const capabilities = JSON.parse(readFileSync(join(repo, '.suit/cache/capability-graph.json'), 'utf8')) as {
      modules: Record<string, { permissions: string[]; seam: string }>
    }
    assert.deepEqual(capabilities.modules['demo']!.permissions, ['fs.read'])

    // Update source to 1.0.1 (manifest + implementation change) and commit it.
    writeRepoFile(repo, 'modules/demo/module.yaml', moduleManifest('demo', '1.0.1', ['DemoToolProvider'], ['test/contracts/smoke.test.ts']))
    writeRepoFile(repo, 'modules/demo/index.ts', `${DEMO_INDEX}export const version = '1.0.1'\n`)
    commitAll(repo, 'demo 1.0.1')

    const updateRes = runCli(repo, ['update', 'modules/demo'])
    assert.equal(updateRes.status, 0, updateRes.stderr + updateRes.stdout)
    assert.equal(updateRes.json!['state'], 'COMPLETED')
    const registry = JSON.parse(readFileSync(join(repo, '.suit/registry.json'), 'utf8')) as {
      modules: Array<{ version: string }>
    }
    assert.equal(registry.modules[0]!.version, '1.0.1')
    assert.match(readFileSync(join(repo, 'src/modules/demo/index.ts'), 'utf8'), /version = '1\.0\.1'/)

    // Cache is now invalidated by the changed manifest SHA-256.
    const stale = runCli(repo, ['cache', 'status'])
    assert.equal(stale.json!['present'], true)
    assert.equal(stale.json!['valid'], false)
    runCli(repo, ['cache', 'rebuild'])
    assert.equal(runCli(repo, ['cache', 'status']).json!['valid'], true)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})


test('v0.3 uninstall requires a bound operation_hash approval (GATE_FILE_DELETE) and removes atomically', () => {
  const repo = createTempRepo()
  try {
    assert.equal(runCli(repo, ['install', 'modules/demo']).status, 0)

    // 1. Uninstall deletes files -> Hard Policy GATE -> blocked awaiting bound approval.
    const blocked = runCli(repo, ['uninstall', 'demo'])
    assert.equal(blocked.status, 1)
    assert.equal(blocked.json!['state'], 'BLOCKED_AWAITING_APPROVAL')
    assert.equal(blocked.json!['applied'], false)
    assert.equal(blocked.json!['policy']['action'], 'GATE')
    assert.match(blocked.json!['reason'], /GATE_FILE_DELETE/)
    const txId = blocked.json!['txId'] as string
    const operationHash = blocked.json!['requiredApproval']['operationHash'] as string
    assert.match(operationHash, /^[0-9a-f]{64}$/)
    assert.equal(blocked.json!['requiredApproval']['next'], `epoch --approve ${txId}`)
    // Nothing removed yet; tx manifest persisted for operator approval.
    assert.equal(existsSync(join(repo, 'src/modules/demo/index.ts')), true)
    const pending = JSON.parse(readFileSync(join(repo, '.suit/transactions', `${txId}.json`), 'utf8')) as {
      state: string
      operationHash: string
    }
    assert.equal(pending.state, 'BLOCKED_AWAITING_APPROVAL')
    assert.equal(pending.operationHash, operationHash)

    // 2. Operator grants the bound approval via the documented `--approve <txId>` path.
    const approveRes = runCli(repo, ['--approve', txId])
    assert.equal(approveRes.status, 0, approveRes.stderr + approveRes.stdout)
    assert.equal(approveRes.json!['approved'], true)
    assert.equal(approveRes.json!['operation_hash'], operationHash)

    // 3. Retry the identical command -> approval valid, staged + verified + committed atomically.
    const applied = runCli(repo, ['uninstall', 'demo'])
    assert.equal(applied.status, 0, applied.stderr + applied.stdout)
    assert.equal(applied.json!['state'], 'COMPLETED')
    assert.equal(applied.json!['applied'], true)
    assert.equal(existsSync(join(repo, 'src/modules/demo')), false)
    const registry = JSON.parse(readFileSync(join(repo, '.suit/registry.json'), 'utf8')) as { modules: unknown[] }
    assert.equal(registry.modules.length, 0)
    const committed = execFileSync('git', ['show', '--name-only', '--pretty=format:', applied.json!['commit'] as string], {
      cwd: repo,
      encoding: 'utf8',
    })
      .trim()
      .split('\n')
      .filter(Boolean)
      .sort()
    assert.deepEqual(committed, ['.suit/registry.json', 'src/modules/demo/index.ts', 'src/modules/demo/module.yaml'])

    // Approval was consumed single-use.
    const approval = JSON.parse(readFileSync(join(repo, '.suit/approvals', `${operationHash}.json`), 'utf8')) as {
      consumed_at: string | null
    }
    assert.notEqual(approval.consumed_at, null)

    // 4. Approval cannot be replayed: a fresh uninstall attempt fails on missing module.
    const again = runCli(repo, ['uninstall', 'demo'])
    assert.equal(again.status, 1)
    assert.match(again.json!['reason'], /not installed/)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

test('v0.3 registry-driven loading + doctor/status/registry/verify --fast', () => {
  const repo = createTempRepo()
  try {
    assert.equal(runCli(repo, ['install', 'modules/demo']).status, 0)

    const registryRes = runCli(repo, ['registry'])
    assert.equal(registryRes.status, 0)
    assert.equal((registryRes.json!['modules'] as unknown[]).length, 1)

    const doctorRes = runCli(repo, ['doctor'])
    assert.equal(doctorRes.status, 0, doctorRes.stdout + doctorRes.stderr)
    assert.equal(doctorRes.json!['ok'], true)
    const checks = doctorRes.json!['checks'] as Array<{ id: string; ok: boolean; detail: string }>
    const seatbeltCheck = checks.find((c) => c.id === 'seatbelt')
    assert.equal(seatbeltCheck?.ok, true)
    if (process.platform === 'darwin') {
      assert.equal(seatbeltCheck!.detail, '/usr/bin/sandbox-exec')
    } else {
      assert.match(seatbeltCheck!.detail, /not applicable/)
    }
    const loadCheck = checks.find((c) => c.id === 'registry_modules_load')
    assert.equal(loadCheck?.ok, true)
    assert.match(loadCheck!.detail, /1 module\(s\) loaded and seam-conformant/)

    const statusRes = runCli(repo, ['status'])
    assert.equal(statusRes.status, 0)
    assert.equal(statusRes.json!['registry']['moduleCount'], 1)
    assert.equal((statusRes.json!['registry']['modules'] as Array<{ name: string; seam: string }>)[0]!.name, 'demo')

    const verifyRes = runCli(repo, ['verify', '--fast'])
    assert.equal(verifyRes.status, 0, verifyRes.stdout + verifyRes.stderr)
    assert.equal(verifyRes.json!['tier'], 'fast')
    assert.equal(verifyRes.json!['ok'], true)

    // Runtime symbol verification: tampering with the installed entry breaks registry-driven loading.
    writeRepoFile(repo, 'src/modules/demo/index.ts', 'export const Renamed = 1\n')
    const tampered = runCli(repo, ['doctor'])
    assert.equal(tampered.status, 1)
    const tamperedCheck = (tampered.json!['checks'] as Array<{ id: string; ok: boolean; detail: string }>).find(
      (c) => c.id === 'registry_modules_load',
    )
    assert.equal(tamperedCheck?.ok, false)
    assert.match(tamperedCheck!.detail, /declared export 'DemoToolProvider' missing/)
  } finally {
    rmSync(repo, { recursive: true, force: true })
  }
})

