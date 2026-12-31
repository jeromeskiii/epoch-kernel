import test from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createRtkRewriter, parseRtkMode, shellJoin, shellSplit } from '../src/runtime/rtk.ts'
import { SeatbeltWorktreeSandboxProvider } from '../src/runtime/sandbox.ts'
import { asMissionId } from '../src/types.ts'

function makeFakeRtk(dir: string): string {
  const bin = join(dir, 'rtk')
  writeFileSync(
    bin,
    `#!/bin/sh
if [ "$1" = "rewrite" ]; then
  shift
  [ "$1" = "--" ] && shift
  case "$1" in
    "git status"*) echo "rtk $1"; exit 0 ;;
    "node "*) exit 1 ;;
    *) exit 2 ;;
  esac
fi
printf 'RTK:%s\\n' "$*"
`,
    { encoding: 'utf8' },
  )
  chmodSync(bin, 0o755)
  return realpathSync(bin)
}

test('RTK: shellJoin/shellSplit round-trip and reject shell operators', () => {
  const argv = ['git', 'commit', '-m', "it's a test"]
  assert.deepEqual(shellSplit(shellJoin(argv)), argv)
  assert.equal(shellSplit('git status | head'), null)
  assert.equal(shellSplit('git status && echo ok'), null)
  assert.equal(shellSplit('git "unterminated'), null)
  assert.equal(parseRtkMode('off'), 'off')
  assert.equal(parseRtkMode('on'), 'on')
  assert.equal(parseRtkMode(undefined), 'auto')
})

test('RTK: SeatbeltWorktreeSandboxProvider rewrites exec argv and fails open', async () => {
  const root = mkdtempSync(join(tmpdir(), 'epoch-rtk-'))
  try {
    const repo = join(root, 'repo')
    execFileSync('git', ['init', '-b', 'main', repo])
    execFileSync('git', ['-C', repo, 'config', 'user.email', 'test@example.com'])
    execFileSync('git', ['-C', repo, 'config', 'user.name', 'Test'])
    writeFileSync(join(repo, 'a.txt'), 'hi\n', { encoding: 'utf8' })
    execFileSync('git', ['-C', repo, 'add', '.'])
    execFileSync('git', ['-C', repo, 'commit', '-m', 'init'])

    const fake = makeFakeRtk(root)
    const rtk = createRtkRewriter({ mode: 'on', bin: fake, pathEnv: root })
    assert.ok(rtk)
    const provider = new SeatbeltWorktreeSandboxProvider({ rtk })
    const handle = await provider.create({
      repoRoot: repo,
      missionId: asMissionId('m-rtk-test'),
      requireOsSandbox: false,
      mode: 'worktree-only',
    })
    try {
      const hit = await provider.exec(handle, ['git', 'status', '--short'], { timeoutMs: 5000 })
      assert.equal(hit.exitCode, 0)
      assert.equal(hit.stdout.trim(), 'RTK:git status --short')

      const pass = await provider.exec(handle, [process.execPath, '-e', 'console.log("raw")'], { timeoutMs: 5000 })
      assert.equal(pass.exitCode, 0)
      assert.equal(pass.stdout.trim(), 'raw')
    } finally {
      await provider.destroy(handle)
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('RTK: real rtk binary rewrites git status (skipped when unavailable)', async (t) => {
  const bin = process.env['EPOCH_RTK_BIN'] ?? 'rtk'
  const rw = createRtkRewriter({ mode: 'on', bin, pathEnv: process.env['PATH'] ?? '/usr/bin:/bin' })
  if (!rw) {
    t.skip(`rtk binary not available (${bin})`)
    return
  }
  const res = await rw.rewrite(['git', 'status'], { cwd: process.cwd(), env: process.env })
  assert.ok(res)
  assert.equal(res.argv[0], rw.binPath)
})
