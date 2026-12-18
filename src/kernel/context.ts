// Cordis-style IoC Context: service slots, declarative `inject`, reversible `effect()`,
// and 5 explicit event dispatch modes (emit, waterfall, parallel, serial, bail).

import { HarnessError } from '../types.ts'

export type Disposer = () => void
export type EventMode = 'emit' | 'waterfall' | 'parallel' | 'serial' | 'bail'

export interface PluginDefinition<TConfig = Record<string, unknown>> {
  readonly name: string
  readonly inject?: readonly string[]
  readonly witnessId?: string
  apply(ctx: Context, config: TConfig): void | Disposer
}

interface MountedPlugin {
  readonly name: string
  readonly inject: readonly string[]
  readonly disposers: Disposer[]
  readonly opaque: boolean
  readonly witnessId?: string
  active: boolean
}

export class Context {
  private readonly services = new Map<string, unknown>()
  private readonly listeners = new Map<string, Array<(...args: unknown[]) => unknown>>()
  private readonly plugins: MountedPlugin[] = []
  private readonly pending: Array<{ plugin: PluginDefinition<unknown>; config: unknown }> = []
  private activeDisposers: Disposer[] | null = null

  provide<T>(key: string, value: T): Disposer {
    if (this.services.has(key)) {
      throw new HarnessError('SERVICE_EXISTS', `Service '${key}' is already registered`)
    }
    this.services.set(key, value)
    const disposer: Disposer = () => {
      if (!this.services.has(key)) return
      this.services.delete(key)
      // Automatically dispose mounted plugins that depend on this service.
      for (const mounted of [...this.plugins].reverse()) {
        if (mounted.active && mounted.inject.includes(key)) {
          this.disposePlugin(mounted)
        }
      }
    }
    this.registerEffect(disposer)
    this.flushPending()
    return disposer
  }

  has(key: string): boolean {
    return this.services.has(key)
  }

  get<T>(key: string): T {
    if (!this.services.has(key)) {
      throw new HarnessError('SERVICE_MISSING', `Required service '${key}' is not mounted`)
    }
    return this.services.get(key) as T
  }

  effect(cleanup: Disposer): Disposer {
    let called = false
    const wrapped: Disposer = () => {
      if (called) return
      called = true
      cleanup()
    }
    this.registerEffect(wrapped)
    return wrapped
  }

  on(event: string, listener: (...args: unknown[]) => unknown): Disposer {
    const list = this.listeners.get(event) ?? []
    list.push(listener)
    this.listeners.set(event, list)
    return this.effect(() => {
      const idx = list.indexOf(listener)
      if (idx >= 0) list.splice(idx, 1)
    })
  }

  /** @mode emit — synchronous void fan-out in registration order. */
  emit(event: string, ...args: unknown[]): void {
    for (const fn of [...(this.listeners.get(event) ?? [])]) {
      fn(...args)
    }
  }

  /** @mode waterfall — around-middleware where listeners delegate via next() or short-circuit. */
  waterfall<TArgs extends unknown[], TResult>(
    event: string,
    terminal: (...args: TArgs) => TResult,
    ...args: TArgs
  ): TResult {
    const chain = [...(this.listeners.get(event) ?? [])]
    const dispatch = (idx: number, ...curArgs: TArgs): TResult => {
      if (idx >= chain.length) return terminal(...curArgs)
      const fn = chain[idx]!
      return fn(...curArgs, (...nextArgs: TArgs) =>
        dispatch(idx + 1, ...(nextArgs.length > 0 ? nextArgs : curArgs)),
      ) as TResult
    }
    return dispatch(0, ...args)
  }

  /** @mode waterfall (async) — awaited around-middleware delegating via next() or short-circuiting. */
  async waterfallAsync<TArgs extends unknown[], TResult>(
    event: string,
    terminal: (...args: TArgs) => Promise<TResult> | TResult,
    ...args: TArgs
  ): Promise<TResult> {
    const chain = [...(this.listeners.get(event) ?? [])]
    const dispatch = async (idx: number, ...curArgs: TArgs): Promise<TResult> => {
      if (idx >= chain.length) return await terminal(...curArgs)
      const fn = chain[idx]!
      return (await fn(...curArgs, (...nextArgs: TArgs) =>
        dispatch(idx + 1, ...(nextArgs.length > 0 ? nextArgs : curArgs)),
      )) as TResult
    }
    return dispatch(0, ...args)
  }

  /** @mode parallel — awaited concurrent fan-out, void return. */
  async parallel(event: string, ...args: unknown[]): Promise<void> {
    const chain = [...(this.listeners.get(event) ?? [])]
    await Promise.all(chain.map((fn) => Promise.resolve(fn(...args))))
  }

  /** @mode serial — awaited sequential dispatch returning aggregated values. */
  async serial<TResult = unknown>(event: string, ...args: unknown[]): Promise<TResult[]> {
    const results: TResult[] = []
    for (const fn of [...(this.listeners.get(event) ?? [])]) {
      results.push((await fn(...args)) as TResult)
    }
    return results
  }

  /** @mode bail — synchronous first non-nullish return wins. */
  bail<TResult = unknown>(event: string, ...args: unknown[]): TResult | undefined {
    for (const fn of [...(this.listeners.get(event) ?? [])]) {
      const result = fn(...args)
      if (result !== undefined && result !== null) return result as TResult
    }
    return undefined
  }

  mount<TConfig>(plugin: PluginDefinition<TConfig>, config: TConfig): Disposer {
    const deps = plugin.inject ?? []
    if (deps.every((d) => this.services.has(d))) {
      const mounted = this.activatePlugin(plugin as PluginDefinition<unknown>, config)
      return () => this.disposePlugin(mounted)
    }
    const entry = { plugin: plugin as PluginDefinition<unknown>, config }
    this.pending.push(entry)
    return () => {
      const idx = this.pending.indexOf(entry)
      if (idx >= 0) this.pending.splice(idx, 1)
      const mounted = this.plugins.find((p) => p.name === plugin.name && p.active)
      if (mounted) this.disposePlugin(mounted)
    }
  }

  listPlugins(): Array<{ name: string; active: boolean; opaque: boolean; witnessId?: string }> {
    return this.plugins.map((p) => ({
      name: p.name,
      active: p.active,
      opaque: p.opaque,
      witnessId: p.witnessId,
    }))
  }

  isOpaquePlugin(name: string): boolean {
    const found = this.plugins.find((p) => p.name === name && p.active)
    return !found || found.opaque
  }

  disposeAll(): void {
    for (const mounted of [...this.plugins].reverse()) {
      this.disposePlugin(mounted)
    }
    this.pending.length = 0
    this.services.clear()
    this.listeners.clear()
  }

  private activatePlugin(plugin: PluginDefinition<unknown>, config: unknown): MountedPlugin {
    const disposers: Disposer[] = []
    const prev = this.activeDisposers
    this.activeDisposers = disposers
    try {
      const maybeDispose = plugin.apply(this, config)
      if (typeof maybeDispose === 'function') disposers.push(maybeDispose)
    } catch (err) {
      for (const d of [...disposers].reverse()) d()
      throw err
    } finally {
      this.activeDisposers = prev
    }
    const mounted: MountedPlugin = {
      name: plugin.name,
      inject: plugin.inject ?? [],
      disposers,
      opaque: !plugin.witnessId,
      witnessId: plugin.witnessId,
      active: true,
    }
    this.plugins.push(mounted)
    return mounted
  }

  private disposePlugin(mounted: MountedPlugin): void {
    if (!mounted.active) return
    mounted.active = false
    for (const d of [...mounted.disposers].reverse()) {
      d()
    }
    mounted.disposers.length = 0
  }

  private flushPending(): void {
    let progressed = true
    while (progressed) {
      progressed = false
      for (let i = 0; i < this.pending.length; i++) {
        const entry = this.pending[i]!
        const deps = entry.plugin.inject ?? []
        if (deps.every((d) => this.services.has(d))) {
          this.pending.splice(i, 1)
          this.activatePlugin(entry.plugin, entry.config)
          progressed = true
          break
        }
      }
    }
  }

  private registerEffect(disposer: Disposer): void {
    if (this.activeDisposers) {
      this.activeDisposers.push(disposer)
    }
  }
}
