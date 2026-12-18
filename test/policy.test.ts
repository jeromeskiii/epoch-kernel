import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { HardPolicyEngine, resolveAuthority } from '../src/authority/policy.ts'

test('HardPolicyEngine: blocks escapes, symlinks, secrets, wrapper evasion, destructive git, and .suit tamper', () => {
  const outer = mkdtempSync(join(tmpdir(), 'epoch-pol-'))
  const ws = join(outer, 'repo')
  const outsideFile = join(outer, 'secret.txt')
  mkdirSync(join(ws, '.suit', 'logs'), { recursive: true })
  writeFileSync(outsideFile, 'top-secret', 'utf8')
  symlinkSync(outsideFile, join(ws, 'escape-link.txt'))

  try {
    const policy = new HardPolicyEngine()

    // Lexical ../ escape
    assert.equal(
      policy.evaluateFileOperation({ operation: 'read', paths: ['../secret.txt'], cwd: ws, boundaryRoot: ws }).action,
      'DENY',
    )
    // Symlink realpath escape
    assert.equal(
      policy.evaluateFileOperation({ operation: 'read', paths: ['escape-link.txt'], cwd: ws, boundaryRoot: ws }).action,
      'DENY',
    )
    // Secrets & private keys
    for (const secret of ['.env', '.env.local', 'certs/prod.pem', 'id.key', '.ssh/id_ed25519']) {
      assert.equal(
        policy.evaluateFileOperation({ operation: 'read', paths: [secret], cwd: ws, boundaryRoot: ws }).action,
        'DENY',
        `expected DENY for ${secret}`,
      )
    }
    // Tampering with .suit/policy.yaml or audit logs
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['.suit/policy.yaml'], cwd: ws, boundaryRoot: ws }).action,
      'DENY',
    )
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['.suit/logs/audit.jsonl'], cwd: ws, boundaryRoot: ws }).action,
      'DENY',
    )

    // Wrapper evasion (sh -c, bash -c, eval), redirections, command substitutions, flag-before-subcommand, chmod +s
    const deniedCommands = [
      'env',
      'printenv',
      'cat /proc/1/environ',
      'sudo ls',
      'chmod +s script.sh',
      'cat id_rsa',
      'echo x >.env',
      'echo x >.suit/policy.yaml',
      'echo $(cat .env)',
      'npm install -g typescript',
      'npm --prefix /tmp install -g typescript',
      'git push --force origin main',
      'git -C . push --force origin main',
      'git push -f origin main',
      'git reset --hard HEAD~1',
      'git clean -fd',
      'sh -c "echo hi && git reset --hard"',
      'bash -lc "eval \'sudo rm -rf .\'"',
    ]
    for (const cmd of deniedCommands) {
      const ev = policy.evaluateCommand({ rawCommand: cmd, cwd: ws, boundaryRoot: ws })
      assert.equal(ev.action, 'DENY', `expected DENY for command: ${cmd}`)
    }

    // Tampering with .suit/missions or .suit/locks is denied
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['.suit/missions/m1.json'], cwd: ws, boundaryRoot: ws }).action,
      'DENY',
    )

    // policy.yaml loading tightens rules (cannot relax built-in ceiling)
    const customPolicyFile = join(ws, '.suit', 'policy.yaml')
    writeFileSync(
      customPolicyFile,
      ['version: 1', 'deny:', '  commands:', '    - "curl"', 'gate:', '  max_unapproved_lines: 50'].join('\n'),
      'utf8',
    )
    const yamlPolicy = new HardPolicyEngine({ policyFile: customPolicyFile })
    assert.equal(yamlPolicy.evaluateCommand({ rawCommand: 'curl https://example.com', cwd: ws, boundaryRoot: ws }).action, 'DENY')
    assert.equal(
      yamlPolicy.evaluateFileOperation({ operation: 'write', paths: ['src/a.ts'], cwd: ws, boundaryRoot: ws, diffLineCount: 80 }).action,
      'GATE',
    )

    // PWD / cwd escape detection
    assert.equal(
      policy.evaluateCommand({ rawCommand: 'ls', cwd: ws, env: { PWD: outer }, boundaryRoot: ws }).action,
      'DENY',
    )
  } finally {
    rmSync(outer, { recursive: true, force: true })
  }
})

test('HardPolicyEngine: GATE rules & Authority Monotonicity (I2)', () => {
  const ws = mkdtempSync(join(tmpdir(), 'epoch-gate-'))
  try {
    const policy = new HardPolicyEngine()

    assert.equal(
      policy.evaluateFileOperation({ operation: 'delete', paths: ['src/old.ts'], cwd: ws, boundaryRoot: ws }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['pnpm-lock.yaml'], cwd: ws, boundaryRoot: ws }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['.github/workflows/ci.yml'], cwd: ws, boundaryRoot: ws }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['src/a.ts'], cwd: ws, boundaryRoot: ws, diffLineCount: 500 }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateCommand({ rawCommand: 'git push origin main', cwd: ws, boundaryRoot: ws }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateCommand({ rawCommand: 'pnpm add lodash', cwd: ws, boundaryRoot: ws }).action,
      'GATE',
    )
    assert.equal(
      policy.evaluateFileOperation({ operation: 'write', paths: ['src/app.ts'], cwd: ws, boundaryRoot: ws }).action,
      'ALLOW',
    )

    // Invariant I2: DENY survives approval and ALLOW recommendations; lower layers can only tighten.
    assert.equal(
      resolveAuthority({
        hardPolicy: 'DENY',
        hasValidApproval: true,
        deterministicDecision: 'ALLOW',
        modelRecommendation: 'ALLOW',
      }),
      'DENY',
    )
    assert.equal(
      resolveAuthority({
        hardPolicy: 'GATE',
        hasValidApproval: true,
        deterministicDecision: 'WARN',
        modelRecommendation: 'ALLOW',
      }),
      'WARN',
    )
  } finally {
    rmSync(ws, { recursive: true, force: true })
  }
})
