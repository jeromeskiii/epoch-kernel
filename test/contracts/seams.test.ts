// Shared contract suites for the six concrete seams (.suit/architecture.yaml contract_tests).
// Executed automatically as targeted contract verification during module install transactions.
import test from 'node:test'
import assert from 'node:assert/strict'
import { CodexCliAgentAdapter } from '../../src/adapters/codex-cli.ts'
import { InMemoryToolRegistry } from '../../src/adapters/agent-loop.ts'
import { DeterministicDecisionProvider } from '../../src/authority/decision.ts'
import { EpochWitness, SemanticVerifier } from '../../src/runtime/verifier.ts'
import { TieredContextProvider } from '../../src/runtime/context-filter.ts'
import { SeatbeltWorktreeSandboxProvider } from '../../src/runtime/sandbox.ts'
import { asEpochId } from '../../src/types.ts'

test('contract: AgentAdapter seam', () => {
  const adapter = new CodexCliAgentAdapter({ sandboxProvider: new SeatbeltWorktreeSandboxProvider() })
  assert.equal(typeof adapter.id, 'string')
  assert.ok(adapter.id.length > 0)
  assert.equal(typeof adapter.isSimulated, 'boolean')
  assert.equal(typeof adapter.run, 'function')
})

test('contract: ToolProvider seam', () => {
  const registry = new InMemoryToolRegistry()
  assert.equal(typeof registry.id, 'string')
  assert.deepEqual(registry.listSchemas(), [])
  assert.equal(registry.get('missing'), undefined)
  const dispose = registry.register({
    name: 'echo',
    description: 'echo',
    mutating: false,
    parameters: { text: { type: 'string', required: true } },
    async execute(args) {
      return args['text']
    },
    render(_args, value) {
      return [{ type: 'text', text: String(value) }]
    },
  })
  assert.ok(registry.listSchemas().some((s) => s.name === 'echo'))
  dispose()
  assert.equal(registry.get('echo'), undefined)
})

test('contract: DecisionProvider seam', () => {
  const provider = new DeterministicDecisionProvider()
  assert.equal(typeof provider.id, 'string')
  const verdict = provider.evaluate({ category: 'contract', targets: ['src/example.ts'] })
  assert.ok(['ALLOW', 'WARN', 'GATE', 'DENY'].includes(verdict.action))
  assert.equal(verdict.action, 'ALLOW')
})

test('contract: Verifier seam', () => {
  const verifier = new SemanticVerifier()
  assert.equal(typeof verifier.id, 'string')
  const zero = verifier.verify({ tier: 'fast', cwd: process.cwd(), commandOutput: '# tests 0', exitCode: 0 })
  assert.equal(zero.status, 'SUSPICIOUS')
  const failed = verifier.verify({ tier: 'fast', cwd: process.cwd(), commandOutput: '', exitCode: 1 })
  assert.equal(failed.status, 'FAILURE')
  const ok = verifier.verify({ tier: 'fast', cwd: process.cwd(), commandOutput: '# tests 2\n# pass 2', exitCode: 0 })
  assert.equal(ok.status, 'SUPPORTED')
  assert.equal(ok.claimVerdict, 'SUPPORTED')
})

test('contract: ContextProvider seam', () => {
  const provider = new TieredContextProvider({ maxToolChars: 100, maxToolLines: 5, headLines: 1, tailLines: 1 })
  assert.equal(typeof provider.id, 'string')
  assert.equal(provider.classify({ role: 'user', content: [{ type: 'text', text: 'Active .suit/policy.yaml' }] }), 'PIN')
  assert.equal(provider.classify({ role: 'tool', content: [{ type: 'text', text: 'status: pending' }] }), 'DISCARD')
  assert.equal(provider.filter([{ role: 'user', content: [{ type: 'text', text: 'keep me' }] }]).length, 1)
})

test('contract: Witness seam', async () => {
  const witness = new EpochWitness()
  assert.equal(typeof witness.id, 'string')
  assert.ok(Array.isArray(witness.evidenceKinds))
  assert.ok(Array.isArray(witness.artifactPlaneTouches))
  assert.equal(typeof witness.verify, 'function')
  const attestation = await witness.verify({
    epochId: asEpochId('ep-contract'),
    events: [],
    manifest: {
      cwd: process.cwd(),
      entrypoint: 'epoch --profile headless --json',
      taskSha256: 'contract',
      timeoutMs: 60_000,
      successCondition: 'exit 0',
      providerTarget: 'adapter-codex-cli',
    },
  })
  assert.ok(['SUPPORTED', 'CONTRADICTED', 'INSUFFICIENT'].includes(attestation.verdict))
  assert.equal(attestation.verdict, 'INSUFFICIENT')
})
