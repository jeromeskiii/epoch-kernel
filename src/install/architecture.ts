// `.suit/architecture.yaml` (v0.3, COMMITTED): declared seams, contract owners, required contract suites.
// Registry-driven module loading and classification resolve against this file — never filename heuristics.

import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { HarnessError } from '../types.ts'
import { SEAMS } from './manifest.ts'
import { parseSimpleYaml, type YamlValue } from './yaml.ts'

export interface SeamArchitecture {
  owner: string
  contractTests: string[]
}

export interface ArchitectureConfig {
  version: number
  modulesDir: string
  seams: Record<string, SeamArchitecture>
}

export function architecturePath(repoRoot: string): string {
  return join(repoRoot, '.suit', 'architecture.yaml')
}

export function parseArchitecture(raw: string): ArchitectureConfig {
  const root = parseSimpleYaml(raw)
  if (typeof root !== 'object' || Array.isArray(root)) {
    throw new HarnessError('ARCHITECTURE_INVALID', 'architecture.yaml must be a mapping')
  }
  const obj = root as Record<string, YamlValue>
  const seams: Record<string, SeamArchitecture> = {}
  const seamsRaw = obj['seams']
  if (seamsRaw && typeof seamsRaw === 'object' && !Array.isArray(seamsRaw)) {
    for (const [name, cfg] of Object.entries(seamsRaw)) {
      const c = (typeof cfg === 'object' && !Array.isArray(cfg) ? cfg : {}) as Record<string, YamlValue>
      const testsRaw = c['contract_tests']
      seams[name] = {
        owner: typeof c['owner'] === 'string' ? c['owner'] : '',
        contractTests: Array.isArray(testsRaw) ? testsRaw.map(String) : [],
      }
    }
  }
  const version = Number(typeof obj['version'] === 'string' ? obj['version'] : '1')
  const modulesDir = typeof obj['modules_dir'] === 'string' && obj['modules_dir'] ? obj['modules_dir'] : 'src/modules'
  return { version: Number.isFinite(version) && version > 0 ? version : 1, modulesDir, seams }
}

export function loadArchitecture(repoRoot: string): ArchitectureConfig {
  const p = architecturePath(repoRoot)
  if (!existsSync(p)) {
    throw new HarnessError('ARCHITECTURE_MISSING', `Missing .suit/architecture.yaml in ${repoRoot}`)
  }
  return parseArchitecture(readFileSync(p, 'utf8'))
}

export function verifyArchitecture(arch: ArchitectureConfig): string[] {
  const errors: string[] = []
  for (const seam of SEAMS) {
    const entry = arch.seams[seam]
    if (!entry) {
      errors.push(`Seam '${seam}' is not declared in .suit/architecture.yaml`)
      continue
    }
    if (!entry.owner) errors.push(`Seam '${seam}' has no declared contract owner`)
    if (entry.contractTests.length === 0) errors.push(`Seam '${seam}' declares no required contract_tests`)
  }
  for (const seam of Object.keys(arch.seams)) {
    if (!(SEAMS as readonly string[]).includes(seam)) {
      errors.push(`Unknown seam '${seam}' declared in .suit/architecture.yaml`)
    }
  }
  return errors
}
