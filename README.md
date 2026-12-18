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

## Layout

- `src/kernel/` — Cordis-style IoC `Context` (`provide`, `inject`, `effect`, 5 dispatch modes + `waterfallAsync`) & profile resolver.
- `src/ledger/` — Append-only hash-chained `SessionLedger`, `deriveMessages()`, and `deriveRollout()`.
- `src/authority/` — Git repo root + lexical/`realpath` confinement, Hard Policy Engine (`.suit/policy.yaml`), `DeterministicDecisionProvider`, and `operation_hash` bound approvals.
- `src/runtime/` — Fail-closed Seatbelt + Git worktree sandbox, Mission Engine (preflight, completion lock, apply lock + stale-PID recovery + drift check), `TieredContextProvider` (`PIN/KEEP/COMPRESS/DISCARD`), Semantic Verifier, `EpochWitness`, and `verification-gate`.
- `src/adapters/` — `LlmReplayAdapter`, deterministic `agent-loop`, and live `CodexCliAgentAdapter`.
- `src/cli/main.ts` — Single operator launcher (`epoch`).
