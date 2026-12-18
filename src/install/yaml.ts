// Minimal indentation-based YAML subset parser (maps, lists, scalars) with zero external dependencies.
// ponytail: supports the constrained manifest/architecture subset only; swap for a YAML lib if richer files are needed.

import { HarnessError } from '../types.ts'

export type YamlValue = string | YamlValue[] | { [key: string]: YamlValue }

interface YamlLine {
  indent: number
  text: string
}

function unquote(value: string): string {
  const t = value.trim()
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1)
  }
  return t
}

function parseBlock(lines: readonly YamlLine[], start: number, indent: number): { value: YamlValue; next: number } {
  const first = lines[start]!
  if (first.text.startsWith('- ')) {
    const arr: YamlValue[] = []
    let i = start
    while (i < lines.length && lines[i]!.indent === indent && lines[i]!.text.startsWith('- ')) {
      arr.push(unquote(lines[i]!.text.slice(2)))
      i += 1
    }
    return { value: arr, next: i }
  }

  const obj: { [key: string]: YamlValue } = {}
  let i = start
  while (i < lines.length && lines[i]!.indent === indent) {
    const text = lines[i]!.text
    const m = text.match(/^([A-Za-z0-9_.-]+):(?:\s*(.*))?$/)
    if (!m) {
      throw new HarnessError('YAML_PARSE', `Unsupported YAML line: '${text}'`)
    }
    const key = m[1]!
    const rest = (m[2] ?? '').trim()
    if (rest.length > 0) {
      obj[key] = unquote(rest)
      i += 1
      continue
    }
    const nextLine = lines[i + 1]
    if (nextLine && nextLine.indent > indent) {
      const child = parseBlock(lines, i + 1, nextLine.indent)
      obj[key] = child.value
      i = child.next
    } else {
      obj[key] = ''
      i += 1
    }
  }
  return { value: obj, next: i }
}

export function parseSimpleYaml(raw: string): YamlValue {
  const lines: YamlLine[] = []
  for (const rawLine of raw.split('\n')) {
    const withoutComment = rawLine.replace(/(^|\s+)#.*$/, '$1')
    if (!withoutComment.trim()) continue
    lines.push({
      indent: withoutComment.length - withoutComment.trimStart().length,
      text: withoutComment.trim(),
    })
  }
  if (lines.length === 0) return {}
  const result = parseBlock(lines, 0, lines[0]!.indent)
  if (result.next !== lines.length) {
    throw new HarnessError('YAML_PARSE', `Trailing YAML content near line ${result.next + 1}`)
  }
  return result.value
}
