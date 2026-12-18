// Minimal Node 24 ambient stdlib declarations so `tsc` compiles with zero external @types packages.
// ponytail: replace with `@types/node` if the user approves adding devDependencies.

interface Buffer extends Uint8Array {
  toString(encoding?: string): string
  readonly byteLength: number
}
declare const Buffer: {
  from(input: string | Uint8Array, encoding?: string): Buffer
  byteLength(input: string, encoding?: string): number
}
interface AbortSignal {
  readonly aborted: boolean
  readonly reason: unknown
  addEventListener(type: 'abort', listener: () => void, options?: { once?: boolean }): void
  removeEventListener(type: 'abort', listener: () => void): void
}
declare class AbortController {
  readonly signal: AbortSignal
  abort(reason?: unknown): void
}
declare const process: {
  readonly argv: string[]
  readonly env: Record<string, string | undefined>
  readonly platform: string
  readonly pid: number
  cwd(): string
  exit(code?: number): never
  kill(pid: number, signal?: string | number): boolean
  stdout: { write(chunk: string): boolean }
  stderr: { write(chunk: string): boolean }
  exitCode?: number | string | undefined
}
declare const console: {
  log(...args: unknown[]): void
  error(...args: unknown[]): void
  warn(...args: unknown[]): void
}
declare function setTimeout(fn: (...args: unknown[]) => void, ms: number): ReturnType<typeof setTimeout>
declare function clearTimeout(id: unknown): void

declare module 'node:crypto' {
  export interface Hash {
    update(data: string | Uint8Array): Hash
    digest(encoding: 'hex'): string
  }
  export function createHash(algorithm: string): Hash
  export function randomUUID(): string
}

declare module 'node:fs' {
  export interface Stats {
    isFile(): boolean
    isDirectory(): boolean
    isSymbolicLink(): boolean
    size: number
    mode: number
  }
  export function existsSync(p: string): boolean
  export function mkdirSync(p: string, opts?: { recursive?: boolean }): void
  export function readFileSync(p: string): Buffer
  export function readFileSync(p: string, encoding: 'utf8'): string
  export function writeFileSync(p: string, data: string | Uint8Array, opts?: { encoding?: 'utf8'; flag?: string; mode?: number }): void
  export function appendFileSync(p: string, data: string, encoding?: 'utf8'): void
  export function rmSync(p: string, opts?: { recursive?: boolean; force?: boolean }): void
  export function rmdirSync(p: string): void
  export function realpathSync(p: string): string
  export function lstatSync(p: string): Stats
  export function statSync(p: string): Stats
  export function readdirSync(p: string): string[]
  export function renameSync(oldPath: string, newPath: string): void
  export function unlinkSync(p: string): void
  export function openSync(p: string, flags: string, mode?: number): number
  export function closeSync(fd: number): void
  export function mkdtempSync(prefix: string): string
  export function chmodSync(p: string, mode: number): void
}

declare module 'node:path' {
  export const sep: string
  export function resolve(...paths: string[]): string
  export function join(...paths: string[]): string
  export function dirname(p: string): string
  export function basename(p: string, ext?: string): string
  export function relative(from: string, to: string): string
  export function isAbsolute(p: string): boolean
  export function normalize(p: string): string
}

declare module 'node:os' {
  export function tmpdir(): string
  export function homedir(): string
}

declare module 'node:child_process' {
  export interface ExecFileSyncOptions {
    cwd?: string
    env?: Record<string, string | undefined>
    encoding?: 'utf8'
    stdio?: 'pipe' | 'ignore' | ['pipe' | 'ignore', 'pipe' | 'ignore', 'pipe' | 'ignore']
    maxBuffer?: number
    timeout?: number
  }
  export interface SpawnOptions {
    cwd?: string
    env?: Record<string, string | undefined>
    detached?: boolean
    stdio?: ['pipe' | 'ignore', 'pipe' | 'ignore', 'pipe' | 'ignore']
  }
  export interface ReadableStream {
    setEncoding?(encoding: 'utf8'): void
    on(event: 'data', listener: (chunk: string | Buffer) => void): void
    on(event: 'end', listener: () => void): void
  }
  export interface WritableStream {
    write(chunk: string): boolean
    end(): void
  }
  export interface ChildProcess {
    readonly pid?: number
    readonly stdin: WritableStream | null
    readonly stdout: ReadableStream | null
    readonly stderr: ReadableStream | null
    kill(signal?: string | number): boolean
    on(event: 'error', listener: (err: Error) => void): void
    on(event: 'close', listener: (code: number | null, signal: string | null) => void): void
  }
  export function execFileSync(file: string, args: readonly string[], options?: ExecFileSyncOptions): string
  export function spawn(command: string, args: readonly string[], options?: SpawnOptions): ChildProcess
}

declare module 'node:url' {
  export function pathToFileURL(p: string): { href: string }
}

declare module 'node:util' {
  export interface ParseArgsOptionConfig {
    type: 'string' | 'boolean'
    short?: string
    multiple?: boolean
    default?: string | boolean | string[] | boolean[]
  }
  export interface ParseArgsConfig {
    args?: string[]
    options?: Record<string, ParseArgsOptionConfig>
    allowPositionals?: boolean
    strict?: boolean
  }
  export function parseArgs(config: ParseArgsConfig): {
    values: Record<string, string | boolean | (string | boolean)[] | undefined>
    positionals: string[]
  }
}
