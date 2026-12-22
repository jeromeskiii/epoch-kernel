// Regression tests for the constrained YAML subset: comment stripping must not eat `#`
// inside quoted scalars, escapes must round-trip, and CRLF input must parse identically.

import test from 'node:test'
import assert from 'node:assert/strict'
import { parseSimpleYaml } from '../src/install/yaml.ts'

test('quoted scalars keep `#` that would otherwise start a comment', () => {
  const parsed = parseSimpleYaml(
    [
      'plain: value # dropped',
      'quoted: "a # b" # dropped',
      'single: \'c # d\' # dropped',
      'escaped: "e \\" # f" # dropped',
      'hashish: a#b',
      'trailing: "#"',
    ].join('\n'),
  ) as Record<string, string>

  assert.equal(parsed.plain, 'value')
  assert.equal(parsed.quoted, 'a # b')
  assert.equal(parsed.single, 'c # d')
  assert.equal(parsed.escaped, 'e " # f')
  assert.equal(parsed.hashish, 'a#b')
  assert.equal(parsed.trailing, '#')
})

test('full-line and indented comments are dropped, inside lists too', () => {
  const parsed = parseSimpleYaml(
    ['# leading', 'module:', '  name: alpha   # trailing', '  tags:', '    - one # dropped', '    - "two # kept"'].join('\n'),
  ) as { module: { name: string; tags: string[] } }

  assert.equal(parsed.module.name, 'alpha')
  assert.deepEqual(parsed.module.tags, ['one', 'two # kept'])
})

test('a quoted `#` does not unbalance the rest of the document', () => {
  const parsed = parseSimpleYaml(['a: "#"', 'b: "x # y"', 'c: z'].join('\n')) as Record<string, string>
  assert.deepEqual(parsed, { a: '#', b: 'x # y', c: 'z' })
})

test('CRLF input parses identically to LF input', () => {
  const lf = ['module:', '  name: alpha', '  tags:', '    - one', '    - two'].join('\n')
  const crlf = lf.replace(/\n/g, '\r\n')
  assert.deepEqual(parseSimpleYaml(crlf), parseSimpleYaml(lf))
  assert.deepEqual((parseSimpleYaml(crlf) as { module: { tags: string[] } }).module.tags, ['one', 'two'])
})

test('CRLF with a trailing newline and comments leaves no stray carriage returns', () => {
  const parsed = parseSimpleYaml('a: 1 # x\r\nb: 2\r\n') as Record<string, string>
  assert.deepEqual(parsed, { a: '1', b: '2' })
})

test('a lone quote character is preserved rather than collapsed', () => {
  const parsed = parseSimpleYaml('a: "\nb: \'') as Record<string, string>
  assert.equal(parsed.a, '"')
  assert.equal(parsed.b, "'")
})
