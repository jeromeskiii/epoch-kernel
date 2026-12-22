// Seatbelt profile unit checks: credential paths stay denied, the mission worktree stays writable,
// and the network clause follows `allowNetwork`. Runs on every platform (profile generation is pure).

import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildSeatbeltProfile } from '../src/runtime/sandbox.ts'

function profile(opts: { allowNetwork?: boolean } = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'epoch-sbpl-'))
  const wt = join(root, 'wt')
  const gitDir = join(root, 'git')
  const tmp = join(root, 'tmp')
  return buildSeatbeltProfile({
    worktreePath: wt,
    gitAdminDir: gitDir,
    privateTmpDir: tmp,
    allowNetwork: opts.allowNetwork ?? false,
  })
}

test('every sensitive credential path is denied', () => {
  const p = profile()
  const home = homedir()
  for (const target of [
    '.ssh',
    '.aws',
    '.gnupg',
    '.kube',
    '.docker',
    join('.config', 'gh'),
    join('.config', 'gcloud'),
    join('Library', 'Keychains'),
    '.netrc',
    '.npmrc',
    '.git-credentials',
    '.pypirc',
  ]) {
    const escaped = join(home, target).replace(/\\/g, '\\\\').replace(/"/g, '\\"')
    assert.ok(p.includes(`"${escaped}"`), `profile should deny ${target}`)
  }
})

test('denials precede the write rules so a later allow cannot re-open them', () => {
  const p = profile()
  const lines = p.split('\n')
  const lastDeny = Math.max(...lines.map((l, i) => (l.startsWith('(deny file-read*') ? i : -1)))
  const firstAllowPath = lines.findIndex((l) => l.startsWith('(allow file-write* (subpath'))
  assert.ok(firstAllowPath > lastDeny, 'path deny rules must come before write allows')
})

test('worktree, git admin dir and private tmp stay writable; everything else does not', () => {
  const root = mkdtempSync(join(tmpdir(), 'epoch-sbpl-'))
  try {
    const profileText = buildSeatbeltProfile({
      worktreePath: root,
      gitAdminDir: join(root, 'git'),
      privateTmpDir: join(root, 'tmp'),
      allowNetwork: true,
    })
    const real = realpathSync(root)
    assert.ok(profileText.includes(`(allow file-write* (subpath "${real}"))`))
    assert.ok(profileText.includes('(deny file-write*)'))
    assert.ok(!profileText.includes('(deny network-outbound'), 'allowNetwork must drop the network deny')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('denyReadPaths is additive and literal', () => {
  const root = mkdtempSync(join(tmpdir(), 'epoch-sbpl-'))
  try {
    const extra = join(root, '.env.production')
    const p = buildSeatbeltProfile({
      worktreePath: root,
      gitAdminDir: join(root, 'git'),
      privateTmpDir: join(root, 'tmp'),
      allowNetwork: false,
      denyReadPaths: [extra],
    })
    assert.ok(p.includes(`(deny file-read* (literal "${extra}"))`))
    assert.ok(p.includes('(deny network-outbound'))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
