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
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
    // Double quotes honour `\"` and `\\`; single quotes do not (no `''` escape in this subset).
    return t.slice(1, -1).replace(/\\(["\\])/g, '$1')
  }
  if (t.length >= 2 && t.startsWith("'") && t.endsWith("'")) {
    return t.slice(1, -1)
  }
  return t
}

/**
 * Strip a trailing `# comment`, ignoring `#` that sits inside a quoted scalar.
 * YAML only starts a comment at `#` that begins the line or follows whitespace, so `a#b` survives.
 */
function stripComment(rawLine: string): string {
  let quote: '"' | "'" | null = null
  for (let i = 0; i < rawLine.length; i += 1) {
    const ch = rawLine[i]!
    if (quote === '"' && ch === '\\') {
      i += 1 // skip the escaped character
      continue
    }
    if (quote !== null) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#' && (i === 0 || /\s/.test(rawLine[i - 1]!))) {
      return rawLine.slice(0, i)
    }
  }
  return rawLine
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
  for (const rawLine of raw.split(/\r?\n/)) {
    const withoutComment = stripComment(rawLine)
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
