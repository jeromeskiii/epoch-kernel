// Module manifest (`module.yaml`) parsing, deterministic TS export-symbol scanning, and the
// symbol-verified classifier (v0.3). Never uses filename heuristics or LLM guesses.

import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { HarnessError } from '../types.ts'
import { normalizeBoundaryPath } from '../authority/workspace.ts'
import { sha256Canonical, sha256Hex } from '../ledger/canonical.ts'
import type { ArchitectureConfig } from './architecture.ts'
import { parseSimpleYaml, type YamlValue } from './yaml.ts'

export const SEAMS = ['AgentAdapter', 'ToolProvider', 'DecisionProvider', 'Verifier', 'ContextProvider', 'Witness'] as const
export type SeamName = (typeof SEAMS)[number]

export const ALLOWED_PERMISSIONS = ['fs.read', 'fs.write', 'shell', 'network', 'git', 'dependencies'] as const

/** Required runtime members per seam. The first declared export of a module is its seam binding. */
export const SEAM_MEMBERS: Record<SeamName, readonly string[]> = {
  AgentAdapter: ['id', 'isSimulated', 'run'],
  ToolProvider: ['id', 'register', 'listSchemas', 'get'],
  DecisionProvider: ['id', 'evaluate'],
  Verifier: ['id', 'verify'],
  ContextProvider: ['id', 'classify', 'filter'],
  Witness: ['id', 'evidenceKinds', 'artifactPlaneTouches', 'verify'],
}

export interface ModuleManifest {
  name: string
  version: string
  seam: SeamName
  entry: string
  exports: string[]
  permissions: string[]
  witness: string
  contractTests: string[]
  manifestSha256: string
  raw: string
}

export interface ModuleClassification {
  ok: boolean
  moduleDir: string
  manifest: ModuleManifest | null
  entryPath: string | null
  declaredExports: string[]
  actualExports: string[]
  missingExports: string[]
  contractTests: string[]
  opaque: boolean
  symbolsVerified: boolean
  errors: string[]
}

function isSeamName(value: string): value is SeamName {
  return (SEAMS as readonly string[]).includes(value)
}

function asStringList(value: YamlValue | undefined): string[] {
  if (Array.isArray(value)) return value.map(String)
  if (typeof value === 'string' && value.length > 0) return [value]
  return []
}

export function parseModuleManifest(raw: string): { manifest: ModuleManifest | null; errors: string[] } {
  const errors: string[] = []
  const root = parseSimpleYaml(raw)
  if (typeof root !== 'object' || Array.isArray(root)) {
    return { manifest: null, errors: ['module.yaml must be a mapping'] }
  }
  const obj = root as Record<string, YamlValue>
  const name = typeof obj['name'] === 'string' ? obj['name'] : ''
  const version = typeof obj['version'] === 'string' ? obj['version'] : ''
  const seam = typeof obj['seam'] === 'string' ? obj['seam'] : ''
  const entry = typeof obj['entry'] === 'string' ? obj['entry'] : ''
  const exportsList = asStringList(obj['exports'])
  const permissions = asStringList(obj['permissions'])
  const witness = typeof obj['witness'] === 'string' ? obj['witness'] : ''
  const contractTests = asStringList(obj['contract_tests'])

  if (!/^[a-z0-9][a-z0-9_-]*$/.test(name)) errors.push(`invalid module name '${name}' (expected lowercase [a-z0-9_-])`)
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) errors.push(`invalid version '${version}' (expected semver)`)
  if (!isSeamName(seam)) errors.push(`invalid seam '${seam}' (expected one of ${SEAMS.join(', ')})`)
  if (!entry) errors.push('entry is required')
  if (exportsList.length === 0) errors.push('exports list must declare at least one runtime export')
  for (const perm of permissions) {
    if (!(ALLOWED_PERMISSIONS as readonly string[]).includes(perm)) {
      errors.push(`unknown permission '${perm}' (allowed: ${ALLOWED_PERMISSIONS.join(', ')})`)
    }
  }
  if (witness && !/^[a-z0-9][a-z0-9-]*$/.test(witness)) errors.push(`invalid witness contract id '${witness}'`)
  if (contractTests.length === 0) errors.push('contract_tests must declare at least one required suite')

  if (!name || !version || !isSeamName(seam) || !entry) {
    return { manifest: null, errors }
  }

  return {
    manifest: {
      name,
      version,
      seam,
      entry,
      exports: exportsList,
      permissions,
      witness,
      contractTests,
      manifestSha256: sha256Hex(raw),
      raw,
    },
    errors,
  }
}

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/[^\n]*/g, '$1')
}

/** Deterministic scan of runtime exports from TypeScript source (functions/classes/consts/export lists). */
export function scanExportedSymbols(source: string): string[] {
  const code = stripComments(source)
  const symbols = new Set<string>()
  const declRe = /(?:^|\n)\s*export\s+(?:declare\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)/g
  let m: RegExpExecArray | null
  while ((m = declRe.exec(code))) symbols.add(m[1]!)
  const listRe = /(?:^|\n)\s*export\s*\{([^}]*)\}/g
  while ((m = listRe.exec(code))) {
    for (const part of m[1]!.split(',')) {
      const piece = part.trim()
      if (!piece || piece.startsWith('type ')) continue
      const asMatch = piece.match(/\bas\s+([A-Za-z_$][\w$]*)$/)
      symbols.add(asMatch ? asMatch[1]! : piece.split(/\s+/)[0]!)
    }
  }
  if (/(?:^|\n)\s*export\s+default\b/.test(code)) symbols.add('default')
  return [...symbols].sort()
}

export function hasStarReexport(source: string): boolean {
  return /(?:^|\n)\s*export\s+\*\s+from\b/.test(stripComments(source))
}

/** Static classification: manifest validity, boundary-checked entry, exported symbols, seam/contract wiring. */
export function classifyModule(input: {
  moduleDir: string
  architecture?: ArchitectureConfig | null
  repoRoot?: string
}): ModuleClassification {
  const errors: string[] = []
  const result: ModuleClassification = {
    ok: false,
    moduleDir: input.moduleDir,
    manifest: null,
    entryPath: null,
    declaredExports: [],
    actualExports: [],
    missingExports: [],
    contractTests: [],
    opaque: true,
    symbolsVerified: false,
    errors,
  }

  const manifestPath = join(input.moduleDir, 'module.yaml')
  if (!existsSync(manifestPath)) {
    errors.push(`module.yaml not found in ${input.moduleDir}`)
    return result
  }

  const parsed = parseModuleManifest(readFileSync(manifestPath, 'utf8'))
  errors.push(...parsed.errors)
  if (!parsed.manifest) return result
  const manifest = parsed.manifest
  result.manifest = manifest
  result.declaredExports = manifest.exports
  result.contractTests = manifest.contractTests
  result.opaque = manifest.witness === ''

  const boundary = normalizeBoundaryPath(input.moduleDir, manifest.entry, input.moduleDir)
  result.entryPath = boundary.realPath
  if (boundary.escapesBoundary) {
    errors.push(`entry '${manifest.entry}' escapes the module directory`)
    return result
  }
  if (!existsSync(boundary.realPath) || !statSync(boundary.realPath).isFile()) {
    errors.push(`entry file '${manifest.entry}' does not exist`)
    return result
  }

  const source = readFileSync(boundary.realPath, 'utf8')
  if (hasStarReexport(source)) {
    errors.push(`entry '${manifest.entry}' uses 'export *' which cannot be symbol-verified deterministically`)
  }
  result.actualExports = scanExportedSymbols(source)
  result.missingExports = manifest.exports.filter((sym) => !result.actualExports.includes(sym))
  for (const sym of result.missingExports) {
    errors.push(`declared export '${sym}' is not exported by entry '${manifest.entry}'`)
  }
  result.symbolsVerified = result.missingExports.length === 0 && result.actualExports.length > 0

  // Invariant I7: opaque modules are allowed but must declare a Witness contract when they claim proof.
  if (manifest.seam === 'Witness' && manifest.witness === '') {
    errors.push('Witness seam modules must declare a witness contract id')
  }

  if (input.architecture) {
    const seamArch = input.architecture.seams[manifest.seam]
    if (!seamArch) {
      errors.push(`seam '${manifest.seam}' is not declared in .suit/architecture.yaml`)
    } else {
      for (const required of seamArch.contractTests) {
        if (!manifest.contractTests.includes(required)) {
          errors.push(`required contract test '${required}' missing from module.yaml contract_tests`)
        }
      }
    }
  }

  if (input.repoRoot) {
    for (const testPath of manifest.contractTests) {
      const abs = join(input.repoRoot, testPath)
      if (!existsSync(abs) || !statSync(abs).isFile()) {
        errors.push(`contract test '${testPath}' not found in repository`)
      }
    }
  }

  result.ok = errors.length === 0
  return result
}

/** Runtime conformance check of a module's exported provider against a seam contract. */
export function checkSeamConformance(seam: SeamName, value: unknown): string[] {
  if (value === null || typeof value !== 'object') {
    return [`export value for seam '${seam}' is not an object`]
  }
  const obj = value as Record<string, unknown>
  const errors: string[] = []
  for (const member of SEAM_MEMBERS[seam]) {
    if (!(member in obj) || obj[member] === undefined) {
      errors.push(`missing seam member '${member}' for ${seam}`)
      continue
    }
    const v = obj[member]
    if (member === 'id') {
      if (typeof v !== 'string' || v.length === 0) errors.push(`seam member 'id' must be a non-empty string`)
    } else if (member === 'isSimulated') {
      if (typeof v !== 'boolean') errors.push(`seam member 'isSimulated' must be a boolean`)
    } else if (member === 'evidenceKinds' || member === 'artifactPlaneTouches') {
      if (!Array.isArray(v)) errors.push(`seam member '${member}' must be an array`)
    } else if (typeof v !== 'function') {
      errors.push(`seam member '${member}' must be a function`)
    }
  }
  return errors
}

/** SHA-256 over the declared contract test files (cache/classification invalidation key). */
export function contractSha256(repoRoot: string, contractTests: readonly string[]): string {
  const entries = [...contractTests]
    .sort()
    .map((p) => [p, existsSync(join(repoRoot, p)) ? sha256Hex(readFileSync(join(repoRoot, p), 'utf8')) : ''])
  return sha256Canonical(entries)
}

export function assertModuleDir(moduleDir: string): void {
  if (!existsSync(join(moduleDir, 'module.yaml'))) {
    throw new HarnessError('MODULE_MANIFEST_MISSING', `No module.yaml found in '${moduleDir}'`)
  }
}

