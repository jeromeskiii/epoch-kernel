# Epoch Kernel (NT-Harness v0.1)

Proof-carrying, plugin-native TypeScript ESM harness built around **mutation epochs**, zero external runtime dependencies (Node 24 + `tsc`).

See [SPEC.md](./SPEC.md) for the full architecture and invariants.

## Quickstart

```bash
# Build artifact plane (src/ -> lib/) and verify CLI entrypoint
npm run build:artifacts && npm run build:check

# Run full source + artifact test suites
npm test

# Inspect resolved plugin config (confirms live adapter vs llm-replay)
node lib/cli/main.js --profile headless --dump-config

# Run one-shot headless execution in an isolated worktree + macOS Seatbelt sandbox
node lib/cli/main.js --profile headless --json "Summarize package.json"

# Verify a hash-chained epoch ledger or export as an RL rollout
node lib/cli/main.js --verify-ledger .suit/epochs/session.v1.jsonl
node lib/cli/main.js --export-rollout .suit/epochs/session.v1.jsonl
```

## Layout

- `src/kernel/` — Cordis-style IoC `Context` (`provide`, `inject`, `effect`, 5 dispatch modes) & profile resolver.
- `src/ledger/` — Append-only hash-chained `SessionLedger`, `deriveMessages()`, and `deriveRollout()`.
- `src/authority/` — Git repo root + lexical/`realpath` confinement, Hard Policy Engine, and `operation_hash` bound approvals.
- `src/runtime/` — Fail-closed Seatbelt + Git worktree sandbox, Mission Engine (preflight, completion lock, apply lock + drift check), Semantic Verifier, `EpochWitness`, and `verification-gate`.
- `src/adapters/` — `LlmReplayAdapter`, deterministic `agent-loop`, and live `CodexCliAgentAdapter`.
- `src/cli/main.ts` — Single operator launcher (`epoch`).
