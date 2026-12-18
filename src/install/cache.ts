// Lean install cache (`.suit/cache/`): exactly seam-index.json, capability-graph.json,
// dependency-graph.json — invalidated by manifest/contract SHA-256. No full-repo scans.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { sha256Canonical } from '../ledger/canonical.ts'
import type { RegistryFile, RegistryModuleRecord } from './registry.ts'

export const CACHE_SCHEMA = 'epoch-cache/v1'
export const CACHE_FILES = ['seam-index.json', 'capability-graph.json', 'dependency-graph.json'] as const

export interface CacheStatus {
  present: boolean
  valid: boolean
  computedInputsSha256: string
  cachedInputsSha256: string | null
  files: string[]
  moduleCount: number
}

export function cacheDir(repoRoot: string): string {
  return join(repoRoot, '.suit', 'cache')
}

export function computeCacheInputsSha256(registry: RegistryFile): string {
  const mods = [...registry.modules]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((m) => [m.name, m.version, m.manifestSha256, m.contractSha256])
  return sha256Canonical(mods)
}

function normalizeRepoPath(p: string): string {
  const parts: string[] = []
  for (const seg of p.replace(/\\/g, '/').split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') parts.pop()
    else parts.push(seg)
  }
  return parts.join('/')
}

function scanModuleImports(repoRoot: string, module: RegistryModuleRecord): string[] {
  const out = new Set<string>()
  for (const file of module.files) {
    const abs = join(repoRoot, file.path)
    if (!existsSync(abs)) continue
    const source = readFileSync(abs, 'utf8')
    const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : ''
    const re = /(?:from|import)\s+['"]([^'"]+)['"]/g
    let m: RegExpExecArray | null
    while ((m = re.exec(source))) {
      const spec = m[1]!
      if (spec.startsWith('node:')) continue
      out.add(spec.startsWith('.') ? normalizeRepoPath(`${dir}/${spec}`) : spec)
    }
  }
  return [...out].sort()
}

export function buildCacheContents(repoRoot: string, registry: RegistryFile): Record<string, string> {
  const inputsSha256 = computeCacheInputsSha256(registry)

  const seams: Record<string, { modules: unknown[] }> = {}
  for (const m of registry.modules) {
    const bucket = seams[m.seam] ?? { modules: [] }
    bucket.modules.push({
      name: m.name,
      version: m.version,
      entry: m.entry,
      exports: m.exports,
      manifestSha256: m.manifestSha256,
      contractSha256: m.contractSha256,
    })
    seams[m.seam] = bucket
  }

  const capabilities: Record<string, unknown> = {}
  const deps: Record<string, { imports: string[]; importedBy: string[] }> = {}
  for (const m of registry.modules) {
    capabilities[m.name] = {
      seam: m.seam,
      permissions: m.permissions,
      witness: m.witness,
      opaque: m.opaque,
    }
    deps[m.name] = { imports: scanModuleImports(repoRoot, m), importedBy: [] }
  }
  // Reverse edges: a module is "importedBy" another when its install dir precedes an import target.
  for (const [name, entry] of Object.entries(deps)) {
    for (const importPath of entry.imports) {
      for (const m of registry.modules) {
        if (m.name === name) continue
        const dir = m.entry.includes('/') ? m.entry.slice(0, m.entry.lastIndexOf('/')) : m.entry
        if (importPath === dir || importPath.startsWith(`${dir}/`)) {
          deps[m.name]!.importedBy.push(name)
        }
      }
    }
  }
  for (const entry of Object.values(deps)) entry.importedBy.sort()

  return {
    'seam-index.json': JSON.stringify({ schemaVersion: CACHE_SCHEMA, inputsSha256, seams }, null, 2) + '\n',
    'capability-graph.json':
      JSON.stringify({ schemaVersion: CACHE_SCHEMA, inputsSha256, modules: capabilities }, null, 2) + '\n',
    'dependency-graph.json': JSON.stringify({ schemaVersion: CACHE_SCHEMA, inputsSha256, modules: deps }, null, 2) + '\n',
  }
}

export function rebuildCache(
  repoRoot: string,
  registry: RegistryFile,
): { inputsSha256: string; files: string[]; moduleCount: number } {
  const dir = cacheDir(repoRoot)
  mkdirSync(dir, { recursive: true })
  const contents = buildCacheContents(repoRoot, registry)
  for (const file of CACHE_FILES) {
    writeFileSync(join(dir, file), contents[file]!, { encoding: 'utf8' })
  }
  return {
    inputsSha256: computeCacheInputsSha256(registry),
    files: [...CACHE_FILES],
    moduleCount: registry.modules.length,
  }
}

export function readCacheStatus(repoRoot: string, registry: RegistryFile): CacheStatus {
  const dir = cacheDir(repoRoot)
  const computedInputsSha256 = computeCacheInputsSha256(registry)
  const presentFiles = CACHE_FILES.filter((f) => existsSync(join(dir, f)))
  let cachedInputsSha256: string | null = null
  let valid = presentFiles.length === CACHE_FILES.length
  for (const file of presentFiles) {
    try {
      const parsed = JSON.parse(readFileSync(join(dir, file), 'utf8')) as {
        schemaVersion?: string
        inputsSha256?: string
      }
      if (file === 'seam-index.json') cachedInputsSha256 = parsed.inputsSha256 ?? null
      if (parsed.schemaVersion !== CACHE_SCHEMA || parsed.inputsSha256 !== computedInputsSha256) {
        valid = false
      }
    } catch {
      valid = false
    }
  }
  if (cachedInputsSha256 !== computedInputsSha256) valid = false
  return {
    present: presentFiles.length > 0,
    valid: valid && presentFiles.length === CACHE_FILES.length,
    computedInputsSha256,
    cachedInputsSha256,
    files: presentFiles,
    moduleCount: registry.modules.length,
  }
}
