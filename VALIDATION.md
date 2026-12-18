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

## 3. How to verify

```bash
cd /path/to/epoch-kernel

# Source plane
npm run typecheck

# Artifact plane + full test suite (36 tests: base 17, seam contracts 6, v0.3 7, v0.4/CI 6)
npm run build:artifacts && npm run build:check
npm test

# Operator health checks
node lib/cli/main.js doctor          # expect ok: true (7 checks)
node lib/cli/main.js verify --full   # fast checks + tsc --noEmit
node lib/cli/main.js status
node lib/cli/main.js cache status && node lib/cli/main.js cache rebuild

# Focused suites
node --test test/v03-installer.test.ts test/v04-firewall-sandbox.test.ts test/ci-static.test.ts test/contracts/seams.test.ts

# Live operator-path check (isolated temp dir, 60s timeout, strict NDJSON parse)
VDIR=$(mktemp -d /tmp/epoch-verify-XXXXXX)
NONCE="VERIFY-$(openssl rand -hex 8)"
/usr/bin/timeout 60 node lib/cli/main.js --profile headless --json \
  --ledger "$VDIR/ledger.v1.jsonl" "Return exactly this token and nothing else: $NONCE" \
  > "$VDIR/stdout.ndjson" 2> "$VDIR/stderr.log"
# Parse only the single type:"final" record; final.text.trim() must equal $NONCE and
# final.sessionId must match the ledger's session/open.sessionId.
```

The live command requires macOS Seatbelt, an available configured Codex CLI, Git, Node 24+, and a timeout utility at the shown path. It can create ignored mission state in the repository; the explicit ledger and captured output go to the temporary directory. Inspect logs before sharing them; do not assume they contain no sensitive data.


## 4. Validation results

On December 18, 2026, against `91cfe9a` with these documentation edits:

- `npm run typecheck`: passed.
- `npm test`: passed, 36/36 tests; this command rebuilt and checked artifacts before running the suites.
- `node lib/cli/main.js doctor`: passed all seven checks, including Seatbelt and Codex CLI availability.
- `node lib/cli/main.js verify --full`: passed.
- Previously recorded post-v0.4 live headless nonce run: exit 0, one final record, `isSimulated: false`, `reason.kind: completed`, exact nonce match. This checks the live operator path, **not** interception of individual Codex tool calls. The earlier baseline runs predate v0.4. Temporary evidence under `/tmp` is ephemeral, not a permanent artifact.

## 5. Remaining risks, deferred work, and assumptions

- **Firewall coverage:** The CLI mounts the firewall in the replay/native agent-loop path. Opaque tool calls inside the live Codex CLI are not intercepted per call; MCP gateway integration is not established by these tests. Do not treat the live nonce check as firewall coverage. Firewall enforcement depends on callers using the hook and on recognizable arguments. Audit events require a configured ledger.
- **Approval scope:** Tool-call approval binds the tool name and canonical arguments, not a mission, session, actual filesystem state, or Git baseline; an identical call can consume an outstanding approval. Approvals are time-limited and single-use. Review the target and context before preapproving.
- **Installation recovery:** Verification occurs before application and a successful operation makes a Git commit, but checkout files and the index are modified in sequence. A write or commit failure can leave partial changes; automatic all-or-nothing rollback is not guaranteed. Inspect the checkout and index after failure. Failure-injection and crash-recovery testing remain deferred.
- **Sandbox lifecycle:** `pause()` blocks subsequent provider `exec()` calls; it does not suspend running processes. `snapshot()` runs `git add -A` in the sandbox and changes its index before creating a persistent Git ref. Fork tests cover ordinary modifications, additions and deletions, not complete fidelity for modes, symlinks, ignored files, or staged/unstaged separation. Fork is not yet wired into Witness judging.
- **Provider availability:** No microVM implementation is included; selecting it fails closed. Seatbelt validation assumes macOS and `/usr/bin/sandbox-exec`.
- **Test scope:** Static dispatch checks use pattern matching rather than a TypeScript parser, and timing budgets are environment-sensitive. Passing tests and the live nonce run are not a security audit or proof of complete policy coverage.
