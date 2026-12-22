# Validation Report — Epoch Kernel (v0.3 / v0.4)

**Date:** 2026-12-18

**Scope:** live operator-path verification of the harness, v0.3 Lean Installation Core (`c6bf832`), v0.4 Tool Firewall & Sandbox Lifecycle (`91cfe9a`).

**Method:** documented operator entrypoint (`node lib/cli/main.js`), real Codex CLI inside a Seatbelt-confined worktree, plus source and artifact test suites. Tests include simulated components; the nonce run was live.

## 1. What changed

| Area | Change |
| --- | --- |
| **Live harness baseline** | Ran the documented `--profile headless --json` entrypoint twice (Run A/B) with isolated temp paths and fresh `VERIFY-<16 hex>` nonces under a 60s timeout. Both nonce checks passed. |
| **v0.3 Installation Core** (`c6bf832`) | `module.yaml` manifest parsing + deterministic TS **export-symbol classifier** (no filename heuristics; rejects `export *`), committed `.suit/architecture.yaml` (6 seams, owners, required contract suites) and `.suit/registry.json`, registry-driven dynamic loading, **read-only planner** (`plan install/update`), **transactional install/update/uninstall** staged in `.suit/sandbox/tx-<id>` with targeted contract verification and a Git commit containing module files and registry, `operation_hash` gate approval for deletes, lean 3-file cache (`.suit/cache/`), CLI: `plan`, `install`, `update`, `uninstall`, `manifest validate`, `registry`, `status`, `doctor`, `cache`, `verify [--fast|--full|--release]`. |
| **v0.4 Tool Firewall & Sandbox Lifecycle** (`91cfe9a`) | Synchronous per-call `ToolFirewall` for hookable agents (Hard Policy → Decision → bound single-use approval → audit events `policy/decision` / `approval/granted`), `epoch firewall preapprove <tool> '<args-json>'`, pluggable fail-closed provider selection (`EPOCH_SANDBOX_PROVIDER`), sandbox `pause()`/`resume()`/`fork()`/`snapshot(label)` lifecycle, CI gates (single entrypoint, event `@mode` dispatch contracts, architecture validity, performance budgets). |
| **Shared fixes** | Apply lock moved to `src/authority/workspace.ts` (shared by missions and install transactions); policy candidate extraction shared by CLI policy plugin and firewall. |

## 2. Findings fixed

The IDs below are local to this report and identify fixes already included in earlier commits.

| ID | Finding | Fix | Verification |
| --- | --- | --- | --- |
| **F1** | `acquireApplyLock` reported `APPLY_LOCK_HELD` when `.suit/locks/` did not exist (fresh repos / temp checkouts), instead of treating it as a missing directory. | Shared `acquireApplyLock` now `mkdirSync(locksDir, { recursive: true })`; `MissionEngine` reuses the shared helper (duplicate private copy removed). | `test/v03-installer.test.ts` install + update/uninstall transactions; existing `test/v02-seams.test.ts` lock/drift cases. |
| **F2** | Targeted contract verification spawned `node --test` with inherited `NODE_TEST_CONTEXT`. When `epoch` itself ran under `node --test`, the nested runner exited 0 without executing assertions (silent pass). | `verifyStaged` strips `NODE_TEST_CONTEXT` from the child env before spawning contract tests. | `v0.3 install fails closed on missing export and failing contract verification` (now observes exit 1), plus `test/contracts/seams.test.ts`. |
| **F3** | `uninstall` removed module files but left an empty `src/modules/<name>/` directory behind. | Transaction deletes prune empty directories up to the module target dir (`removeEmptyDirsUpTo`), in both staging worktree and checkout. | `v0.3 uninstall requires a bound operation_hash approval …`. |
| **F4** | Installer YAML subset parser rejected whole-line `#` comments (e.g. header comments in `.suit/architecture.yaml`). | Comment stripping in `src/install/yaml.ts` handles line-leading and inline comments. | `doctor` architecture check; `static: committed .suit/architecture.yaml …` test. |
| **F5** | Static `@mode` dispatch check missed generic dispatch call sites such as `ctx.serial<T>('agent/turn-stopping')`. | Static gate regex allows optional generic arguments and still enforces one pinned mode per event. | `test/ci-static.test.ts` event `@mode` contract test. |
| **F6** | Comment stripping in the YAML subset (F4) was quote-blind: `key: "a # b"` lost everything from the `#`, silently truncating values, and no whitespace rule was applied, so `a#b` was ambiguous. | `stripComment` tracks single/double quote state (with `\"` escape inside double quotes) and only cuts at `#` that starts a line or follows whitespace; `unquote` resolves `\"`/`\\` in double-quoted scalars and no longer collapses a lone `"`/`'`. | `test/yaml-parser.test.ts` (6 cases). |
| **F7** | `parseSimpleYaml` split on `'\n'`, leaving `\r` on every line for CRLF manifests (Windows checkouts, editors with `autocrlf`). | Input splits on `/\r?\n/`, so CRLF parses identically to LF. | `test/yaml-parser.test.ts` CRLF pair. |
| **F8** | Seatbelt profile denied `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, Keychains, `.netrc`, `.npmrc` but left other common credential stores readable by sandboxed agents (`~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.git-credentials`, `~/.pypirc`). `buildSeatbeltProfile` also threw on a non-existent worktree path while tolerating a missing git admin dir/tmpdir. | Denial list extended to the five paths above (docs comment updated); worktree path uses the same `existsSync` guard as the other two. | `test/seatbelt-profile.test.ts` (denial set, deny-before-allow ordering, writable set, additive `denyReadPaths`, network clause). |
| **F9** | `package.json` claimed `0.2.0` while the code, README, SPEC and this report cover v0.3/v0.4. | Version aligned to `0.4.0`. | `npm test` (package version banner). |

## 3. How to verify

```bash
cd /path/to/epoch-kernel

# Source plane
npm run typecheck

# Artifact plane + full test suite (46 tests: base 17, seam contracts 6, v0.3 7, v0.4/CI 6, yaml subset 6, seatbelt profile 4)
npm run build:artifacts && npm run build:check
npm test

# Operator health checks
node lib/cli/main.js doctor          # expect ok: true (7 checks)
node lib/cli/main.js verify --full   # fast checks + tsc --noEmit
node lib/cli/main.js status
node lib/cli/main.js cache status && node lib/cli/main.js cache rebuild

# Focused suites
node --test test/v03-installer.test.ts test/v04-firewall-sandbox.test.ts test/ci-static.test.ts test/contracts/seams.test.ts
node --test test/yaml-parser.test.ts test/seatbelt-profile.test.ts

# Live operator-path check: two isolated runs, fresh nonces, 60s timeout.
# Run from the repository root; write only temporary evidence outside the repo.
set -e
VDIR=$(mktemp -d /tmp/epoch-verify-XXXXXX)
for run in A B; do
  R="$VDIR/run$run"; mkdir -p "$R"
  NONCE="VERIFY-$(openssl rand -hex 8)"
  printf '%s' "$NONCE" > "$R/expected_nonce.txt"
  /usr/bin/timeout 60 node lib/cli/main.js --profile headless --json \
    --ledger "$R/ledger.v1.jsonl" "Return exactly this token and nothing else: $NONCE" \
    > "$R/stdout.ndjson" 2> "$R/stderr.log"
done

# Strict parser lives in the temp dir, not the repository.
cat > "$VDIR/parse-run.mjs" <<'JS'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
const [dir, nonce, flag, forbidden, otherFlag, otherDir] = process.argv.slice(2)
if (!dir || !nonce || flag !== '--forbid' || !forbidden ||
    otherFlag !== '--other-dir' || !otherDir || nonce === forbidden) process.exit(2)
const lines = (file) => {
  const raw = readFileSync(join(dir, file), 'utf8')
  if (!raw.endsWith('\n')) throw Error(`${file}: missing final newline`)
  const rows = raw.slice(0, -1).split('\n')
  if (!rows.length || rows.some(row => !row || Buffer.byteLength(row) > 32768))
    throw Error(`${file}: empty or oversized NDJSON line`)
  return rows
}
const stdout = lines('stdout.ndjson'), ledger = lines('ledger.v1.jsonl')
const out = stdout.map(JSON.parse), events = ledger.map(JSON.parse)
const finals = out.filter(r => r && r.type === 'final')
const opens = events.filter(e => e.type === 'session/open')
const assistants = events.filter(e => e.type === 'assistant/message')
const assert = (ok, message) => { if (!ok) throw Error(message) }
assert(out.every(r => r && typeof r === 'object' && typeof r.type === 'string'), 'bad stdout record')
assert(finals.length === 1 && opens.length === 1 && assistants.length === 1, 'record cardinality')
const final = finals[0], sessionId = opens[0].payload?.sessionId
assert(final.text?.trim() === nonce && final.isSimulated === false &&
  final.reason?.kind === 'completed' && final.exitCode === 0, 'wrong final')
assert(/^session-[0-9a-f-]{36}$/.test(sessionId) && final.sessionId === sessionId &&
  opens[0].payload?.isSimulated === false && opens[0].payload?.profile === 'headless', 'session provenance')
const text = assistants[0].payload?.content?.map(c => c.text ?? '').join('')
assert(text?.trim() === nonce, 'assistant message does not match nonce')
assert(events.every(e => e.epochId === `epoch-${sessionId}`), 'mixed epochs')
assert(events.some(e => e.type === 'epoch/verified') &&
  events.some(e => e.type === 'epoch/attested') &&
  events.some(e => e.type === 'epoch/sealed'), 'missing epoch evidence')
const canonical = v => v === null || typeof v !== 'object' ? JSON.stringify(v) :
  Array.isArray(v) ? `[${v.map(x => canonical(x === undefined ? null : x)).join(',')}]` :
  `{${Object.keys(v).filter(k => v[k] !== undefined).sort()
    .map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
let prev = 'GENESIS'
for (const [i, e] of events.entries()) {
  assert(e.seq === i + 1 && e.prevHash === prev, 'broken ledger sequence')
  const hash = createHash('sha256').update(canonical(
    [e.seq, e.epochId, e.ts, e.prevHash, e.type, e.payload])).digest('hex')
  assert(e.eventHash === hash, 'broken ledger hash')
  prev = hash
}
assert(!`${stdout.join('\n')}\n${ledger.join('\n')}`.includes(forbidden), 'cross-run nonce leak')
const other = readFileSync(join(otherDir, 'ledger.v1.jsonl'), 'utf8')
  .trim().split('\n').map(JSON.parse).filter(e => e.type === 'session/open')
assert(other.length === 1 && other[0].payload?.sessionId !== sessionId, 'shared session')
assert(readFileSync(join(dir, 'stderr.log'), 'utf8') === '', 'stderr not empty')
console.log(`${dir}: PASS (${events.length} hash-chained events, distinct session)`)
JS

# Both runs must have completed before checking symmetric isolation.
node "$VDIR/parse-run.mjs" "$VDIR/runA" "$(< "$VDIR/runA/expected_nonce.txt")" \
  --forbid "$(< "$VDIR/runB/expected_nonce.txt")" --other-dir "$VDIR/runB"
node "$VDIR/parse-run.mjs" "$VDIR/runB" "$(< "$VDIR/runB/expected_nonce.txt")" \
  --forbid "$(< "$VDIR/runA/expected_nonce.txt")" --other-dir "$VDIR/runA"
```

The live command requires macOS Seatbelt, an available configured Codex CLI, Git, Node 24+, and a timeout utility at the shown path. It can create ignored mission state in the repository; the explicit ledger and captured output go to the temporary directory. Inspect logs before sharing them; do not assume they contain no sensitive data.

CI (`.github/workflows/ci.yml`) runs `npm run build:artifacts`, `npm run build:check`, and `npm run test:source` on a matrix of `ubuntu-latest` and `macos-latest`. Node is pinned in the workflow `env:` block; `typescript` (tsc) and `@openai/codex` (codex CLI) are pinned as exact devDependencies in `package.json` and `package-lock.json`, installed with `npm ci`, and tracked weekly by Dependabot (npm + github-actions ecosystems). The macOS job exercises real Seatbelt confinement (`/usr/bin/sandbox-exec`), and the Ubuntu job exercises the platform-aware paths: `epoch doctor` reports Seatbelt as not applicable (`ok: true` with explanatory detail), mission suites run in `worktree-only` mode, and required OS confinement fails closed (I6). Matrix values become the check names (`test (ubuntu-latest)`, `test (macos-latest)`), which are the required contexts in the `protect-main` ruleset — changing the matrix requires a matching ruleset update.


## 4. Validation results

On December 18, 2026, against `a08939f`:

- `npm run build:artifacts` and `npm run build:check`: passed.
- `npm test`: passed, **46/46 tests** (36 at `a08939f`; F6–F9 add 10); this command also rebuilt and checked artifacts.
- Two live headless nonce runs (A/B): both exited 0 within 60s, with exactly one final record each, `isSimulated: false`, `reason.kind: completed`, `exitCode: 0`, and exact nonce match. Each final session ID matched its ledger `session/open`; the logged `assistant/message` matched the nonce. Both ledgers had 12 events with independently recomputed contiguous hash chains. The session IDs differed and neither nonce appeared in the other run's stdout or ledger. A verifier tested with a wrong nonce, a broken chain, and a duplicate final rejected all three.
- Earlier validation against ancestor `91cfe9a`: `npm run typecheck`, `node lib/cli/main.js doctor` (seven checks), and `node lib/cli/main.js verify --full` passed. Those checks were not repeated for this `a08939f` run.

Re-validated on December 19, 2026, against `f256016` (its only change since `a08939f` is this file; code and §3 procedure unchanged):

- `npm run build:artifacts`, `npm run build:check`, and `npm test` (36/36) passed.
- Both live headless nonce runs (A/B) exited 0 within 60s with 3 stdout records and 12 hash-chained ledger events each. The §3 strict parser passed both runs (exact nonce match, `isSimulated: false`, single `session/open`/`assistant/message`, contiguous chain from `GENESIS`, distinct session IDs, symmetric cross-run nonce isolation, empty stderr); a wrong-nonce negative control was rejected (exit 1).

Note (2026-12-19): PR #1 was merged with GitHub's rebase-merge, which re-issued the pre-merge commits under a new committer identity — `f256016` → `5239246` and `f28a27d` → `c36aa2e` (identical trees `e311726` and `2fff774`). Citations above name the pre-merge commits that were actually tested; both remain resolvable on the remote through PR #1's head ref (`refs/pull/1/head`).

The live runs check the operator path, **not** interception of individual Codex tool calls. Temporary evidence under `/tmp` is ephemeral, not a permanent artifact.

## 5. Remaining risks, deferred work, and assumptions

- **Firewall coverage:** The CLI mounts the firewall in the replay/native agent-loop path. Opaque tool calls inside the live Codex CLI are not intercepted per call; MCP gateway integration is not established by these tests. Do not treat the live nonce check as firewall coverage. Firewall enforcement depends on callers using the hook and on recognizable arguments. Audit events require a configured ledger.
- **Approval scope:** Tool-call approval binds the tool name and canonical arguments, not a mission, session, actual filesystem state, or Git baseline; an identical call can consume an outstanding approval. Approvals are time-limited and single-use. Review the target and context before preapproving.
- **Installation recovery:** Verification occurs before application and a successful operation makes a Git commit, but checkout files and the index are modified in sequence. A write or commit failure can leave partial changes; automatic all-or-nothing rollback is not guaranteed. Inspect the checkout and index after failure. Failure-injection and crash-recovery testing remain deferred.
- **Sandbox lifecycle:** `pause()` blocks subsequent provider `exec()` calls; it does not suspend running processes. `snapshot()` runs `git add -A` in the sandbox and changes its index before creating a persistent Git ref. Fork tests cover ordinary modifications, additions and deletions, not complete fidelity for modes, symlinks, ignored files, or staged/unstaged separation. Fork is not yet wired into Witness judging.
- **Provider availability:** No microVM implementation is included; selecting it fails closed. Seatbelt validation assumes macOS and `/usr/bin/sandbox-exec`.
- **Test scope:** Static dispatch checks use pattern matching rather than a TypeScript parser, and timing budgets are environment-sensitive. Passing tests and the live nonce run are not a security audit or proof of complete policy coverage.
