// `.suit/registry.json` (COMMITTED): installed module ownership table + registry-driven dynamic loading (v0.3).
// Modules are loaded from the registry (never by patching human-authored barrel files).

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { HarnessError } from '../types.ts'
import { checkSeamConformance, type SeamName } from './manifest.ts'

export const REGISTRY_SCHEMA = 'epoch-registry/v1'

export interface InstalledFileRecord {
  path: string
  sha256: string
}

export interface RegistryModuleRecord {
  name: string
  version: string
  seam: SeamName
  entry: string
  exports: string[]
  permissions: string[]
  witness: string
  opaque: boolean
  contractTests: string[]
  manifestSha256: string
  contractSha256: string
  files: InstalledFileRecord[]
  installedAt: string
}

export interface RegistryFile {
  schemaVersion: typeof REGISTRY_SCHEMA
  modules: RegistryModuleRecord[]
}

export interface RegistryLoadResult {
  name: string
  entry: string
  loaded: boolean
  exportsFound: string[]
  missingExports: string[]
  opaque: boolean
  errors: string[]
}

export function registryPath(repoRoot: string): string {
  return join(repoRoot, '.suit', 'registry.json')
}

export function emptyRegistry(): RegistryFile {
  return { schemaVersion: REGISTRY_SCHEMA, modules: [] }
}

export function loadRegistryFile(repoRoot: string): RegistryFile {
  const p = registryPath(repoRoot)
  if (!existsSync(p)) return emptyRegistry()
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(p, 'utf8'))
  } catch {
    throw new HarnessError('REGISTRY_CORRUPT', `Invalid JSON in ${p}`)
  }
  const reg = parsed as Partial<RegistryFile>
  if (!reg || typeof reg !== 'object' || reg.schemaVersion !== REGISTRY_SCHEMA || !Array.isArray(reg.modules)) {
    throw new HarnessError('REGISTRY_CORRUPT', `Registry ${p} does not match schema '${REGISTRY_SCHEMA}'`)
  }
  return reg as RegistryFile
}

export function writeRegistryFileAtomically(repoRoot: string, registry: RegistryFile): void {
  const p = registryPath(repoRoot)
  mkdirSync(join(repoRoot, '.suit'), { recursive: true })
  const tmp = `${p}.tmp`
  writeFileSync(tmp, JSON.stringify(registry, null, 2) + '\n', { encoding: 'utf8' })
  renameSync(tmp, p)
}

export function withRegistryModule(registry: RegistryFile, record: RegistryModuleRecord): RegistryFile {
  const modules = registry.modules.filter((m) => m.name !== record.name).concat([record])
  modules.sort((a, b) => a.name.localeCompare(b.name))
  return { schemaVersion: REGISTRY_SCHEMA, modules }
}

export function withoutRegistryModule(registry: RegistryFile, name: string): RegistryFile {
  return { schemaVersion: REGISTRY_SCHEMA, modules: registry.modules.filter((m) => m.name !== name) }
}

/** Registry-driven dynamic loading: import each installed entry and verify its symbols + seam contract. */
export async function loadRegistryModules(repoRoot: string): Promise<RegistryLoadResult[]> {
  const registry = loadRegistryFile(repoRoot)
  const results: RegistryLoadResult[] = []
  for (const mod of registry.modules) {
    const res: RegistryLoadResult = {
      name: mod.name,
      entry: mod.entry,
      loaded: false,
      exportsFound: [],
      missingExports: [],
      opaque: mod.opaque,
      errors: [],
    }
    const entryAbs = join(repoRoot, mod.entry)
    if (!existsSync(entryAbs)) {
      res.errors.push(`entry '${mod.entry}' not found`)
      results.push(res)
      continue
    }
    try {
      const ns = (await import(pathToFileURL(entryAbs).href)) as Record<string, unknown>
      res.exportsFound = Object.keys(ns).filter((k) => k !== 'default')
      res.missingExports = mod.exports.filter((sym) => !(sym in ns))
      for (const sym of res.missingExports) {
        res.errors.push(`declared export '${sym}' missing from loaded module`)
      }
      const primary = mod.exports[0]
      if (primary && primary in ns) {
        res.errors.push(...checkSeamConformance(mod.seam, ns[primary]))
      }
      res.loaded = res.errors.length === 0
    } catch (err) {
      res.errors.push(`import failed: ${err instanceof Error ? err.message : String(err)}`)
    }
    results.push(res)
  }
  return results
}
