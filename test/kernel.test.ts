import test from 'node:test'
import assert from 'node:assert/strict'
import { Context } from '../src/kernel/context.ts'
import { resolveProfile } from '../src/kernel/plugin-host.ts'

test('Context: deferred inject, reverse-order effect disposal, and opaque tracking', () => {
  const ctx = new Context()
  const order: string[] = []

  ctx.mount(
    {
      name: 'consumer-plugin',
      inject: ['db'],
      apply(c) {
        order.push('consumer:mount')
        c.effect(() => order.push('consumer:effect-1'))
        c.effect(() => order.push('consumer:effect-2'))
      },
    },
    {},
  )

  // Not mounted until 'db' service is provided
  assert.deepEqual(order, [])
  const disposeDb = ctx.provide('db', { ok: true })
  assert.deepEqual(order, ['consumer:mount'])
  assert.equal(ctx.isOpaquePlugin('consumer-plugin'), true)

  // Disposing 'db' unwinds dependent plugin effects in reverse order
  disposeDb()
  assert.deepEqual(order, ['consumer:mount', 'consumer:effect-2', 'consumer:effect-1'])
})

test('Context: all 5 event dispatch modes (emit, waterfall, parallel, serial, bail)', async () => {
  const ctx = new Context()

  // emit
  const emitted: number[] = []
  ctx.on('e', (v) => emitted.push((v as number) + 1))
  ctx.on('e', (v) => emitted.push((v as number) + 2))
  ctx.emit('e', 10)
  assert.deepEqual(emitted, [11, 12])

  // waterfall (rewrite + next delegation + short-circuit)
  ctx.on('w', (x, next) => (next as (n: number) => number)((x as number) * 2))
  ctx.on('w', (x, next) => ((x as number) > 100 ? -1 : (next as (n: number) => number)((x as number) + 3)))
  assert.equal(ctx.waterfall('w', (n: number) => n, 5), 13)
  assert.equal(ctx.waterfall('w', (n: number) => n, 60), -1)

  // waterfallAsync
  ctx.on('wa', async (x, next) => (next as (n: number) => Promise<number>)((x as number) + 1))
  assert.equal(await ctx.waterfallAsync('wa', async (n: number) => n * 10, 4), 50)

  // parallel
  const par: string[] = []
  ctx.on('p', async () => {
    par.push('a')
  })
  ctx.on('p', async () => {
    par.push('b')
  })
  await ctx.parallel('p')
  assert.deepEqual(par.sort(), ['a', 'b'])

  // serial
  ctx.on('s', async () => 'first')
  ctx.on('s', async () => 'second')
  assert.deepEqual(await ctx.serial<string>('s'), ['first', 'second'])

  // bail
  ctx.on('b', () => undefined)
  ctx.on('b', () => 'winner')
  ctx.on('b', () => 'ignored')
  assert.equal(ctx.bail<string>('b'), 'winner')
})

test('PluginHost: resolveProfile distinguishes real headless vs simulated replay', () => {
  const headless = resolveProfile('headless', [], {})
  assert.equal(headless.providerTarget, 'adapter-codex-cli')
  assert.equal(headless.isSimulated, false)
  assert.equal(headless.sandboxMode, 'seatbelt')
  assert.equal(headless.requireSandbox, true)

  const replay = resolveProfile('replay', [], {})
  assert.equal(replay.providerTarget, 'llm-replay')
  assert.equal(replay.isSimulated, true)
})
