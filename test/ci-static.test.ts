// v0.4 CI gates: static operator-entrypoint check, event @mode dispatch contracts,
// committed architecture validity, and deterministic performance budgets.

import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { classifyModule } from '../src/install/manifest.ts'
import { parseSimpleYaml } from '../src/install/yaml.ts'
import { loadArchitecture, verifyArchitecture } from '../src/install/architecture.ts'
import { HardPolicyEngine } from '../src/authority/policy.ts'

const SRC = resolve('src')

function walkTs(dir: string): string[] {
  const out: string[] = []
  for (const name of readdirSync(dir).sort()) {
    const abs = join(dir, name)
    const st = statSync(abs)
    if (st.isDirectory()) out.push(...walkTs(abs))
    else if (st.isFile() && (name.endsWith('.ts') || name.endsWith('.d.ts'))) out.push(abs)
  }
  return out
}

test('static: single operator entrypoint (package bin -> src/cli/main.ts)', () => {
  const pkg = JSON.parse(readFileSync(resolve('package.json'), 'utf8')) as {
    bin: Record<string, string>
    scripts: Record<string, string>
  }
  assert.equal(pkg.bin['epoch'], './lib/cli/main.js')
  assert.match(pkg.scripts['build:check'] ?? '', /--profile headless --dump-config/)

  const files = walkTs(SRC)
  const mains = files.filter((f) => /main\(\)\.catch\(/.test(readFileSync(f, 'utf8')))
  assert.equal(mains.length, 1, `expected exactly one operator entrypoint, found: ${mains.join(', ')}`)
  assert.ok(mains[0]!.endsWith('src/cli/main.ts'))

  const mainSrc = readFileSync(mains[0]!, 'utf8')
  assert.match(mainSrc, /resolveProfile\(profileName\)/, 'entrypoint must resolve profiles through resolveProfile')
})

test('static: event dispatch @mode contracts are documented and consistently honored', () => {
  const ctxSrc = readFileSync(resolve('src/kernel/context.ts'), 'utf8')
  for (const mode of ['emit', 'waterfall', 'waterfallAsync', 'parallel', 'serial', 'bail']) {
    assert.match(ctxSrc, new RegExp(`@mode ${mode === 'waterfallAsync' ? 'waterfall \\(async\\)' : mode}`), `Context must document @mode ${mode}`)
  }

  // Pinned dispatch contracts per SPEC §4.1 / §7.6.
  const EXPECTED: Record<string, string> = {
    'tools/pre-execute': 'waterfallAsync',
    'tools/execute': 'waterfallAsync',
    'tools/post-execute': 'waterfallAsync',
    'agent/turn-stopping': 'serial',
    'tools/result': 'emit',
    'policy/decision': 'emit',
  }

  const found = new Map<string, Set<string>>()
  const callRe = /\.(emit|waterfall|waterfallAsync|parallel|serial|bail)(?:<[^>]*>)?\(\s*'([a-z0-9/_-]+)'/g
  for (const file of walkTs(SRC)) {
    if (file.endsWith('kernel/context.ts')) continue
    const src = readFileSync(file, 'utf8')
    let m: RegExpExecArray | null
    while ((m = callRe.exec(src))) {
      const modes = found.get(m[2]!) ?? new Set<string>()
      modes.add(m[1]!)
      found.set(m[2]!, modes)
    }
  }
  assert.ok(found.size > 0, 'expected event dispatch call sites in src/')

  for (const [event, modes] of found) {
    assert.equal(modes.size, 1, `event '${event}' dispatched with mixed modes: ${[...modes].join(', ')}`)
    const expected = EXPECTED[event]
    if (expected) {
      assert.deepEqual([...modes], [expected], `event '${event}' must dispatch via ${expected}`)
    }
  }
  for (const event of ['tools/pre-execute', 'agent/turn-stopping', 'tools/result', 'policy/decision']) {
    assert.ok(found.has(event), `expected a dispatch call site for pinned event '${event}'`)
  }
})

test('static: committed .suit/architecture.yaml declares all six seams with owners and contract suites', () => {
  const arch = loadArchitecture(resolve('.'))
  assert.deepEqual(verifyArchitecture(arch), [])
  assert.equal(arch.modulesDir, 'src/modules')
})

test('static: deterministic performance budgets (policy, classifier, YAML parser)', () => {
  const policy = new HardPolicyEngine()
  const policyStart = Date.now()
  for (let i = 0; i < 300; i++) {
    policy.evaluateCommand({
      rawCommand: `rm -f src/file-${i}.ts notes.txt`,
      cwd: process.cwd(),
      boundaryRoot: process.cwd(),
    })
  }
  const policyMs = Date.now() - policyStart
  assert.ok(policyMs < 1500, `policy evaluation budget exceeded: ${policyMs}ms`)

  const dir = mkdtempSync(join(tmpdir(), 'epoch-perf-'))
  try {
    writeFileSync(
      join(dir, 'module.yaml'),
      [
        'name: perf',
        'version: 1.0.0',
        'seam: Verifier',
        'entry: index.ts',
        'exports:',
        '  - PerfVerifier',
        'permissions:',
        '  - fs.read',
        'witness: epoch-witness',
        'contract_tests:',
        '  - test/contracts/seams.test.ts',
        '',
      ].join('\n'),
      'utf8',
    )
    writeFileSync(
      join(dir, 'index.ts'),
      'export const PerfVerifier = { id: "perf", verify() { return { status: "SUPPORTED", claimVerdict: "SUPPORTED", summary: "ok", exitCode: 0 } } }\n',
      'utf8',
    )
    const classifyStart = Date.now()
    const classification = classifyModule({ moduleDir: dir })
    const classifyMs = Date.now() - classifyStart
    assert.equal(classification.ok, true, classification.errors.join('; '))
    assert.ok(classifyMs < 250, `classifyModule budget exceeded: ${classifyMs}ms`)

    const bigYaml = Array.from({ length: 500 }, (_, i) => `key${i}:\n  - value${i}`).join('\n')
    const yamlStart = Date.now()
    const parsed = parseSimpleYaml(bigYaml) as Record<string, unknown>
    const yamlMs = Date.now() - yamlStart
    assert.equal(Object.keys(parsed).length, 500)
    assert.ok(yamlMs < 250, `parseSimpleYaml budget exceeded: ${yamlMs}ms`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
