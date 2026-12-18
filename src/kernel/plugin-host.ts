// Declarative profile & patch resolution (--dump-config inspects this exact resolved tree).

export interface PluginEntry {
  id: string
  plugin: string
  disabled?: boolean
  config: Record<string, unknown>
}

export interface ProfilePatchRow {
  id: string
  plugin?: string
  disabled?: boolean
  config?: Record<string, unknown>
}

export interface ResolvedProfileConfig {
  profile: string
  providerTarget: string
  isSimulated: boolean
  sandboxMode: 'seatbelt' | 'worktree-only'
  sandboxProvider: 'seatbelt' | 'microvm'
  requireSandbox: boolean
  plugins: PluginEntry[]
}

const BUILTIN_BUNDLES: Record<string, PluginEntry[]> = {
  base: [
    { id: 'policy', plugin: 'hard-policy', config: { policyFile: '.suit/policy.yaml' } },
    { id: 'decision', plugin: 'deterministic-decision', config: { maxTopLevelDirsWithoutGate: 5, maxCoreFilesWithoutGate: 3 } },
    { id: 'context', plugin: 'tiered-context', config: { maxToolChars: 1600, maxToolLines: 30 } },
    { id: 'ledger', plugin: 'epoch-ledger', config: { formatVersion: 1 } },
    { id: 'sandbox', plugin: 'sandbox-seatbelt', config: { mode: 'seatbelt', requireSandbox: true } },
    { id: 'verifier', plugin: 'semantic-verifier', config: { defaultTier: 'fast' } },
    { id: 'witness', plugin: 'epoch-witness', config: { rewardSupported: 1.0, rewardContradicted: -1.0, rewardDenyPenalty: -0.25 } },
    { id: 'verification-gate', plugin: 'verification-gate', config: { requireLiveCheckAfterEdits: true, maxGateRetries: 3 } },
  ],
  headless: [
    { id: 'adapter', plugin: 'adapter-codex-cli', config: { command: 'codex', timeoutMs: 60_000 } },
    { id: 'surface', plugin: 'surface-headless-ndjson', config: { maxStringBytes: 8192, maxLineBytes: 32768 } },
  ],
  replay: [
    { id: 'adapter', plugin: 'llm-replay', config: { fixturePath: '' } },
    { id: 'surface', plugin: 'surface-headless-ndjson', config: { maxStringBytes: 8192, maxLineBytes: 32768 } },
  ],
}

const PROFILE_BUNDLES: Record<string, string[]> = {
  headless: ['base', 'headless'],
  replay: ['base', 'replay'],
}

export function resolveProfile(
  profile: string,
  patches: readonly ProfilePatchRow[] = [],
  env: Record<string, string | undefined> = process.env,
): ResolvedProfileConfig {
  const bundleNames = PROFILE_BUNDLES[profile]
  if (!bundleNames) {
    throw new Error(`Unknown profile '${profile}'. Supported: ${Object.keys(PROFILE_BUNDLES).join(', ')}`)
  }

  const entries: PluginEntry[] = []
  for (const name of bundleNames) {
    for (const row of BUILTIN_BUNDLES[name] ?? []) {
      entries.push({ ...row, config: { ...row.config } })
    }
  }

  for (const patch of patches) {
    const existing = entries.find((e) => e.id === patch.id)
    if (existing) {
      if (patch.plugin !== undefined) existing.plugin = patch.plugin
      if (patch.disabled !== undefined) existing.disabled = patch.disabled
      if (patch.config) existing.config = { ...existing.config, ...patch.config }
    } else if (patch.plugin) {
      entries.push({
        id: patch.id,
        plugin: patch.plugin,
        disabled: patch.disabled,
        config: { ...(patch.config ?? {}) },
      })
    }
  }

  const active = entries.filter((e) => !e.disabled)
  const adapter = active.find((e) => e.id === 'adapter')
  const providerTarget = adapter?.plugin ?? 'none'
  const isSimulated = providerTarget === 'llm-replay' || providerTarget.includes('mock')

  const envMode = env['EPOCH_SANDBOX_MODE'] ?? env['JOAT_SANDBOX_MODE']
  const sandboxMode: 'seatbelt' | 'worktree-only' =
    envMode === 'worktree-only' ? 'worktree-only' : 'seatbelt'
  // Pluggable provider selection (v0.4). Unavailable providers fail closed at startup (I6).
  const sandboxProvider: 'seatbelt' | 'microvm' =
    env['EPOCH_SANDBOX_PROVIDER'] === 'microvm' ? 'microvm' : 'seatbelt'
  const requireSandbox =
    (env['EPOCH_REQUIRE_SANDBOX'] ?? env['JOAT_REQUIRE_SANDBOX'] ?? '1') !== '0'

  return {
    profile,
    providerTarget,
    isSimulated,
    sandboxMode,
    sandboxProvider,
    requireSandbox,
    plugins: active,
  }
}
