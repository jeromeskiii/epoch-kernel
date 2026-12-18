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
# stage in .suit/sandbox/tx-<id> -> targeted contract verification -> atomic commit (module + registry.json)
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

## Layout

- `src/kernel/` — Cordis-style IoC `Context` (`provide`, `inject`, `effect`, 5 dispatch modes + `waterfallAsync`) & profile resolver.
- `src/ledger/` — Append-only hash-chained `SessionLedger`, `deriveMessages()`, and `deriveRollout()`.
- `src/authority/` — Git repo root + lexical/`realpath` confinement, Hard Policy Engine (`.suit/policy.yaml`), `DeterministicDecisionProvider`, and `operation_hash` bound approvals.
- `src/runtime/` — Fail-closed Seatbelt + Git worktree sandbox, Mission Engine (preflight, completion lock, apply lock + stale-PID recovery + drift check), `TieredContextProvider` (`PIN/KEEP/COMPRESS/DISCARD`), Semantic Verifier, `EpochWitness`, and `verification-gate`.
- `src/adapters/` — `LlmReplayAdapter`, deterministic `agent-loop`, and live `CodexCliAgentAdapter`.
- `src/install/` — v0.3 Installation Core: manifest parser + symbol-verified classifier, `.suit/architecture.yaml`, `.suit/registry.json` + registry-driven dynamic loading, read-only planner, transactional install/update/uninstall (`.suit/sandbox/tx-<id>`), lean cache (`.suit/cache/`).
- `src/cli/main.ts` — Single operator launcher (`epoch`); `src/cli/install-commands.ts` — v0.3 subcommands.
