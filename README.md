# Epoch Kernel (NT-Harness v0.2)

Proof-carrying, plugin-native TypeScript ESM harness built around **mutation epochs**, zero external runtime dependencies (Node 24 + `tsc`).

See [SPEC.md](./SPEC.md) for the full architecture and invariants.

## Quickstart

```bash
# Build artifact plane (src/ -> lib/) and verify CLI entrypoint
npm run build:artifacts && npm run build:check

# Run full source + artifact test suites
npm test

# Inspect resolved plugin config (confirms live adapter, decision, and context plugins)
node lib/cli/main.js --profile headless --dump-config

# Run one-shot headless execution in an isolated worktree + macOS Seatbelt sandbox
node lib/cli/main.js --profile headless --json "Summarize package.json"

# Inspect missions and approve/apply/rollback BLOCKED gated missions
node lib/cli/main.js missions
node lib/cli/main.js --approve <missionId>
node lib/cli/main.js --apply <missionId>

# Verify a hash-chained epoch ledger or export RL trajectories (JSONL)
node lib/cli/main.js --verify-ledger .suit/epochs/<sessionId>.v1.jsonl
node lib/cli/main.js rollout export .suit/epochs --out rollouts.jsonl
```

## Installation Core (v0.3)

`epoch` installs modules from a manifest directory (`module.yaml`) into `src/modules/<name>/`, registered in `.suit/registry.json` and bound to the seams declared in `.suit/architecture.yaml`.

```yaml
# modules/<name>/module.yaml
name: demo                         # lowercase [a-z0-9_-]
version: 1.0.0
seam: ToolProvider                 # AgentAdapter | ToolProvider | DecisionProvider | Verifier | ContextProvider | Witness
entry: index.ts                    # first declared export is the seam binding
exports:
  - DemoToolProvider
permissions:
  - fs.read                        # fs.read | fs.write | shell | network | git | dependencies
witness: epoch-witness             # '' = opaque (I7: claim resolves INSUFFICIENT)
contract_tests:
  - test/contracts/seams.test.ts   # must include the seam's required suite from .suit/architecture.yaml
```

```bash
# Read-only plan (no writes, no full-repo scans; prints touches, registry diff, policy, txId, operation_hash)
node lib/cli/main.js plan install modules/demo

# Transactional lifecycle: classify -> plan -> policy/decision -> bound approval ->
# stage in .suit/sandbox/tx-<id> -> targeted contract verification -> apply + Git commit (module + registry.json)
node lib/cli/main.js install modules/demo
node lib/cli/main.js update modules/demo
node lib/cli/main.js uninstall demo
node lib/cli/main.js --approve <txId>     # grant bound approval for GATE ops (e.g. file deletes)

# Inspection and checks (read-only)
node lib/cli/main.js manifest validate modules/demo
node lib/cli/main.js registry
node lib/cli/main.js status
node lib/cli/main.js doctor
node lib/cli/main.js cache status && node lib/cli/main.js cache rebuild
node lib/cli/main.js verify --fast        # --full adds tsc --noEmit; --release adds build + tests
```

A gated transaction (e.g. `uninstall`, which deletes files) prints `BLOCKED_AWAITING_APPROVAL` with the bound `operation_hash`; approve it with `epoch --approve <txId>` and rerun the same command. Any change to the module, plan, or baseline commit invalidates the approval.

## Tool Firewall & Sandbox Lifecycle (v0.4)

The replay CLI mounts the synchronous `ToolFirewall` on the native `agent-loop` tool hook: Tool Request → Hard Policy → Decision → Bound Approval → Execute → Ledger Audit. `DENY` calls are final and never approvable; `GATE` calls require a content-bound, single-use approval.

```bash
# Approve one gated tool call, bound to tool name + canonical JSON args (single-use, expiring)
node lib/cli/main.js firewall preapprove shell '{"command":"curl https://example.com"}'
```

- **Ledger audit:** when a ledger is configured, mediated calls record policy decisions and consumed approvals.
- **Pluggable sandbox providers:** `EPOCH_SANDBOX_PROVIDER=seatbelt` (default) resolves; unavailable providers (e.g. `microvm`) fail closed at startup instead of falling back (I6).
- **Sandbox lifecycle:** `pause()`/`resume()` gate `exec`, `fork()` clones a sandbox with its working-tree state for isolated Witness judging, `snapshot(label)` stages sandbox changes with `git add -A` and pins the tree under `refs/epoch/snapshots/<id>`. Pause does not suspend already-running processes.
- **CI gates (`test/ci-static.test.ts`):** single-entrypoint check, event `@mode` dispatch contracts, committed architecture validity, deterministic performance budgets.

The live Codex CLI adapter does **not** mediate opaque tool calls individually. No microVM provider is implemented. Installation applies checkout changes sequentially and does not guarantee rollback after an apply failure. See [VALIDATION.md](./VALIDATION.md) for verification results and remaining risks.

## CI, protections, and contributor roles

- **CI (`.github/workflows/ci.yml`)** runs `build:artifacts`, `build:check`, and the test suite on `ubuntu-latest` and `macos-latest`. Node is pinned in the workflow `env:` block; `typescript` and `@openai/codex` are pinned as exact `devDependencies` in `package.json`/`package-lock.json` and installed with `npm ci`. Dependabot proposes weekly updates for both the npm and github-actions ecosystems; bumps land through pull requests that must pass CI. All Actions updates and npm minor/patch updates are grouped into single pull requests; semver-major npm updates (e.g. TypeScript majors) arrive individually for a deliberate merge decision.
- **`main` is protected by two rulesets.** `protect-main` (no bypass, applies to admins too) blocks deletion and force-pushes and requires the status checks `test (ubuntu-latest)` and `test (macos-latest)`. `require-review-on-main` requires one approving review, dismisses stale reviews on push, and requires resolved review threads.
- **Matrix ↔ ruleset coupling:** matrix values become the check names `test (<os>)`. Changing the `matrix.os` list changes the required check contexts — update the `protect-main` ruleset in the same pull request, or merges are blocked until the expected check name exists.
- **Contributors:** add collaborators with the **write** role, not admin. `require-review-on-main` lets repository admins bypass the review requirement for pull-request merges only (the sole maintainer cannot approve their own PRs); status checks can never be bypassed because they live in the bypass-free `protect-main` ruleset.

## Layout

- `src/kernel/` — Cordis-style IoC `Context` (`provide`, `inject`, `effect`, 5 dispatch modes + `waterfallAsync`) & profile resolver.
- `src/ledger/` — Append-only hash-chained `SessionLedger`, `deriveMessages()`, and `deriveRollout()`.
- `src/authority/` — Git repo root + lexical/`realpath` confinement, Hard Policy Engine (`.suit/policy.yaml`), `DeterministicDecisionProvider`, and `operation_hash` bound approvals.
- `src/runtime/` — Fail-closed Seatbelt + Git worktree sandbox (pause/resume/fork/snapshot lifecycle), Mission Engine (preflight, completion lock, apply lock + stale-PID recovery + drift check), `TieredContextProvider` (`PIN/KEEP/COMPRESS/DISCARD`), Semantic Verifier, `EpochWitness`, `verification-gate`, and the synchronous `ToolFirewall` (v0.4).
- `src/adapters/` — `LlmReplayAdapter`, deterministic `agent-loop`, and live `CodexCliAgentAdapter`.
- `src/install/` — v0.3 Installation Core: manifest parser + symbol-verified classifier, `.suit/architecture.yaml`, `.suit/registry.json` + registry-driven dynamic loading, read-only planner, transactional install/update/uninstall (`.suit/sandbox/tx-<id>`), lean cache (`.suit/cache/`).
- `src/cli/main.ts` — Single operator launcher (`epoch`); `src/cli/install-commands.ts` — v0.3 subcommands.
