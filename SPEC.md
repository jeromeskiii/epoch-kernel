# Epoch Kernel (NT-Harness) — Technical Specification v0.1

> **Status:** Draft v0.1 (Ready for Review & Implementation)  
> **Thesis:** A proof-carrying, plugin-native agent harness whose primary unit is the **mutation epoch** rather than the turn. Authority is deterministic, proof is three-linked and canary-checked, human approvals are cryptographically bound to content, and every verified epoch is natively a hash-chained RL rollout.

---

## 1. Purpose & Architecture Synthesis

Standard harnesses wrap an LLM in a `while (true)` loop and treat `exit 0` or model self-reports as completion. **Epoch Kernel** separates *execution* from *authority* and *proof* by composing four architectural layers around one new seam (`Witness`):

1. **Constitution (Runtime Authority):** Deterministic Hard Policy, strict 5-tier authority hierarchy, Mission Engine with preflight baselines, `operation_hash` approvals, isolated worktrees, and atomic apply/rollback.
2. **Immune System (Proof & Interception):** Mutation-epoch invalidation, out-of-band canaries, three-link evidence chain, repeatability runs, source/artifact plane separation, and a mechanical `agent/turn-stopping` gate.
3. **Skeleton (Plugin-Native IoC):** Cordis-style `Context`, reversible `ctx.effect()` registrations, 3-role capability seams, append-only `SessionEvent` log (`model-visible ⇔ logged`), and declarative profile bundles under one CLI entrypoint.
4. **Metabolism (Verify-in-the-Loop & RL Rollouts):** Public diagnostic + held-out canary verification, resumable/forkable sandbox lifecycles, and direct projection of verified hash-chained epochs into RL trajectories without a second pipeline.

**Build rule:** Prove the Runtime Core on one live agent (v0.1) before building the Installation Core (v0.3). Never build installer meta-infrastructure before controlling a real agent.

---

## 2. Core Invariants (Non-Negotiable)

Every component MUST preserve these seven invariants:

| ID | Invariant | Mechanical Enforcement |
| --- | --- | --- |
| **I1** | **Mutation-Epoch Law** | `CAN_CLAIM_RUNNING ⇔ verifiedRun.seq > lastMutationSeq ∧ ¬verifiedRun.isSimulated ∧ verifiedRun.repeatVerified` |
| **I2** | **Authority Monotonicity** | `Hard Policy > Human Approval > Deterministic Decision > Model Recommendation > Agent`. Lower tiers may only tighten (`ALLOW → WARN → GATE → DENY`), never weaken. Hard Policy `DENY` is final. |
| **I3** | **Model-Visible ⇔ Logged** | Every system instruction, prompt, tool call, tool result, and synthetic gate notice sent to a model is derived strictly via pure `deriveMessages(events)` from the append-only hash-chained `SessionEvent` log. No shadow history arrays. |
| **I4** | **Completion Lock** | Agents cannot mark a mission `COMPLETED`. Only the Mission Engine transitions `VERIFYING → COMPLETED`, strictly on `SUPPORTED` verdicts. |
| **I5** | **Plane Separation** | Source-plane checks (`src/` unit tests/typecheck) never substitute for artifact-plane proof (`lib/` / bundled operator launcher). Source edits require `build:artifacts && build:check` before operator verification. |
| **I6** | **Confinement Fail-Closed** | A Git worktree protects the checkout, **not** the host OS. When OS confinement is required (`EPOCH_SANDBOX_MODE=seatbelt` / `EPOCH_REQUIRE_SANDBOX=1` on macOS, or microVM), missing confinement aborts startup instead of falling back. |
| **I7** | **Opaque Downgrade** | Any plugin that does not declare a `Witness` proof contract registers as `opaque`. Every claim backed only by opaque capabilities resolves to `INSUFFICIENT`. |

---

## 3. Workspace Boundary & `.suit/` State Layout

Resolve repository root strictly via `git rev-parse --show-toplevel`. Fail loudly if missing; never adopt a parent directory. Validate every filesystem operation against **both** lexical path and resolved `realpath` to block `../`, symlink escapes, and external mounts.

```text
.suit/
├── policy.yaml          # COMMIT: Deterministic Hard DENY and GATE rules
├── architecture.yaml    # COMMIT (v0.3): Declared seams and contract owners
├── registry.json        # COMMIT (v0.3): Installed module ownership table
├── HUD.md               # IGNORE: Compiled runtime status summary
├── epochs/              # IGNORE: Append-only hash-chained session.vN.jsonl[.zstd] + epoch records
├── missions/            # IGNORE: Mission state machines & Git preflight baselines
├── approvals/           # IGNORE: Single-use, time-bounded operation_hash records
├── transactions/        # IGNORE: Staged install/apply transaction manifests
├── sandbox/             # IGNORE: Isolated Git worktrees (m-<mission-id> / tx-<tx-id>)
├── cache/               # IGNORE (v0.3): SHA-256 invalidated seam/capability/dependency graphs
└── logs/                # IGNORE: Structured tamper-evident audit logs
```

### Physical Log Immutability & Migrations
- Persist logs as versioned generations: `session.jsonl[.zstd]` (v0), `session.vN.jsonl[.zstd]` (vN).
- **Never overwrite, rename, or delete a committed generation.**
- Maintain adjacent pure migration functions (`vN → vN+1`). Read-only `open()` upgrades in memory; write `open()` verifies and atomically publishes `session.vN.jsonl` beside the prior file.

---

## 4. Layer 1 — Plugin Kernel & The Six Seams

### 4.1 Cordis-Style IoC Kernel (`Context`)
All subsystems—including the LLM registry, tool executor, session log, policy engine, verification gate, and `agent-loop`—are plugins mounted on a shared hierarchical `Context` (`ctx`):

- **Service Slots (`ctx.<key>`):** Named capability interfaces without concrete imports across packages.
- **Declarative Dependencies (`inject`):** `export const inject = ['tools', 'fs', 'policy']`; mounts only when dependencies exist and auto-disposes if any unloads.
- **Reversible Effects (`ctx.effect()` / `ctx.on()`):** Every registration returns a disposer; fiber teardown unwinds in reverse order for clean hot reload and isolation.
- **Typed Events (`Events` declaration merging)** with explicit `@mode` dispatch contracts:
  - `emit` (sync, void): observers/telemetry.
  - `waterfall` (sync/async around-middleware via `next()`): `agent/pre-step`, `llm/stream`, `tools/pre-execute`, `tools/execute`, `tools/post-execute`.
  - `parallel` (awaited concurrent, void): fan-out notifications.
  - `serial` (awaited ordered, aggregated return): `agent/turn-stopping` completion guards.
  - `bail` (sync, first non-nullish): first-match resolvers.

### 4.2 Three-Role Capability Seams & Boundary Rules
Never couple tools directly to `node:fs` or `node:child_process`. Split every execution capability into:
1. **Service Definition** (interface, branded IDs `SessionId | EpochId | MissionId | ToolCallId | SessionSeq`, typed `HarnessError` codes, events).
2. **Service Provider** (implements explicit `resolve(request) → Spec` before `run(spec)`—no hidden `?? default` inside execution).
3. **Consumer** (model-facing tool or controller calling `ctx.<service>`).

Validate untrusted inputs strictly at trust boundaries (CLI, config, JSON-RPC, tool JSON args, persistence files); trust TypeScript types inside same-process seams.

### 4.3 The Six Concrete Seams
Start with six seams. Do not add a seventh without following `Define Contract → Define Owner → Register Seam → Install Capability`:

| Seam | Responsibility |
| --- | --- |
| `AgentAdapter` | Spawns, streams, interrupts, and resumes a vendor CLI (`codex`, `opencode`, `claude`) or native `agent-loop`. |
| `ToolProvider` | Mediates side effects (`fs`, `subprocess`, `sandbox`, Git, MCP, HTTP) via `defineTool()` with canonical JSON output, `output.render()`, pure `presentationMeta()`, pure UI presenters, and `ctx.jobs` background handoff. |
| `DecisionProvider` | Evaluates contextual risk (`ALLOW \| WARN \| GATE \| DENY`); cannot override Hard Policy. |
| `Verifier` | Executes checks across `--fast \| --full \| --release` tiers; maps raw output to `SUPPORTED \| SUSPICIOUS \| FAILURE` and claims to `SUPPORTED \| CONTRADICTED \| INSUFFICIENT`. |
| `ContextProvider` | Filters turn inputs (`PIN \| KEEP \| COMPRESS \| DISCARD`) to sustain long-horizon (up to 1M-token) sessions without repo dumps. |
| `Witness` *(new)* | Declares a plugin's proof contract: evidence kinds minted, artifact-plane touches, deterministic verification routine, and RL attestation reward delta. |

### 4.4 The `Witness` Seam Contract

```ts
export type ClaimVerdict = 'SUPPORTED' | 'CONTRADICTED' | 'INSUFFICIENT'

export interface ProofAttestation {
  attestationId: string
  epochId: EpochId
  witnessId: string
  claimType: string
  verdict: ClaimVerdict
  evidenceRefs: SessionSeq[]     // Links back to immutable SessionEvent records
  artifactDigests: Record<string, string>
  rewardDelta: number            // Deterministic RL signal for this attestation
  timestamp: string
}

export interface WitnessContract {
  readonly id: string
  readonly evidenceKinds: readonly string[]
  readonly artifactPlaneTouches: readonly string[]
  verify(input: {
    epochId: EpochId
    events: readonly HashChainedSessionEvent[]
    sandboxFork?: SandboxHandle
    manifest: VerificationManifest
  }): Promise<ProofAttestation>
}
```

Plugins without a registered `WitnessContract` are flagged `opaque: true` in the registry; any claim relying solely on opaque events automatically resolves to `INSUFFICIENT` (`rewardDelta = 0`).

---

## 5. Layer 2 — Authority, Hard Policy & Bound Approvals

### 5.1 Authority Hierarchy
```text
1. Hard Policy (deterministic, non-overridable)
2. Human Approval (cryptographically bound via operation_hash)
3. Deterministic Decision (DecisionProvider)
4. Optional Model Recommendation
5. Agent (lowest privilege)
```

### 5.2 Hard Policy Engine (`.suit/policy.yaml`)
Never match regexes against raw shell strings. Every command/operation is normalized before evaluation into:
- Parsed `argv[]` (recursively unwrapping `sh -c`, `bash -c`, `zsh -c`, `eval`, `xargs`, command substitution).
- Environment delta (`env`, `cwd`, `PWD`).
- Dual lexical + `realpath` target paths verified inside repo root or active sandbox worktree.

**Mandatory `DENY` rules (fail closed, un-approvable):**
- Workspace/sandbox path escapes (lexical or symlink `realpath`).
- Reading/mutating secrets and credentials: `.env*`, `*.pem`, `*.key`, `~/.ssh/*`, keychains, token stores.
- Environment inspection: `env`, `printenv`, `export -p`, `/proc/*/environ`.
- Privilege escalation & global mutation: `sudo`, `su`, `chmod +s`, global package installs (`npm -g`, `pip install` outside venv, `brew install`).
- Destructive Git history/tree ops: `git push --force` / `-f` / `--force-with-lease`, `git reset --hard`, `git clean -f` / `-fd` / `-fx`.
- Policy or audit tampering: writes to `.suit/policy.yaml`, `.suit/logs/*`, `.suit/epochs/*`, `.suit/approvals/*`.
- Wrapper evasion attempting any denied rule through subshells or scripts.

**Mandatory `GATE` rules (require bound human approval):**
- File deletions.
- Dependency additions/removals and lockfile edits (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, etc.).
- `git push` (non-force).
- Database schema/data migrations.
- CI/CD, container, or infrastructure config changes.
- High-blast-radius edits exceeding configured diff threshold.

### 5.3 Content-Bound Approval (`operation_hash`)
Every gated action requires a single-use, expiring approval stored in `.suit/approvals/<hash>.json`:

```text
operation_hash = sha256(canonical_json([
  transaction_or_mission_id,
  category,
  normalized_paths_or_argv,
  staged_diff_sha256,
  baseline_commit
]))
```

Properties:
- **Content-bound:** Changing one byte of the diff, target path, argv, or `baseline_commit` changes `operation_hash` and invalidates approval.
- **Single-use & expiring:** Consumed atomically upon apply; rejected if expired (`now > expires_at`) or already spent.

---

## 6. Layer 3 — Mission Engine, Isolation & Concurrency

### 6.1 Mission State Machine
```text
CREATED → PREFLIGHT → ACTIVE → VERIFYING → COMPLETED
                                      ↘
  BLOCKED | FAILED | ROLLING_BACK → ROLLED_BACK | ABORTED
```

- **PREFLIGHT:** Captures `{ branch, headCommit, staged[], unstaged[], untracked[], timestamp }`. Pre-existing dirty files are recorded as baseline noise and never blamed on the agent or included in agent diffs.
- **ACTIVE:** Executes inside isolated sandbox worktree; all mutations bump `lastMutationSeq` and open/advance an epoch.
- **VERIFYING:** Runs `Verifier` + `Witness` proof checks against the locked `VerificationManifest`.
- **COMPLETED:** Reachable **only** by the Mission Engine when `Verifier` returns `SUPPORTED`, `Witness` attestations have zero `CONTRADICTED` / `INSUFFICIENT` gaps on required claims, and any gated diffs carry a valid `operation_hash` approval.

### 6.2 Dual Enforcement Boundaries
1. **Boundary Enforcement (v0.1 — all agents, including opaque vendor CLIs):**
   - Preflight policy check on workspace paths, CLI flags, `cwd`, `PWD`, and sanitized env before `spawn()`.
   - Run strictly inside `.suit/sandbox/m-<mission-id>` Git worktree wrapped by OS confinement (`seatbelt` on macOS). Refuse to start if worktree or required sandbox is unavailable.
   - Post-run diff against `baseline_commit`: denied path touch → immediate `DENY` + discard worktree; gated path touch → pause at `BLOCKED` until valid `operation_hash` approval is granted.
2. **Per-Call Tool Firewall (v0.4 — MCP / native / hookable agents):**
   - Mediate every tool invocation synchronously: `Tool Request → Hard Policy → Decision → Approval → Sandbox Execute → Witness/Verify → Audit`.

### 6.3 Sandbox Lifecycle Seam (`ctx.sandbox`)
Designed to work on macOS Seatbelt today and scale to microVM runtimes (Firecracker / AgentENV-style) without changing consumers:

```ts
export interface SandboxProvider {
  create(spec: SandboxSpec): Promise<SandboxHandle>
  exec(handle: SandboxHandle, argv: string[], opts: ExecOptions): Promise<ExecResult>
  destroy(handle: SandboxHandle): Promise<void>
  // Optional high-density RL / verification primitives (no-op or unsupported error in v0.1 seatbelt)
  pause?(handle: SandboxHandle): Promise<void>          // Release CPU/RAM during LLM inference wait
  resume?(handle: SandboxHandle): Promise<void>
  fork?(handle: SandboxHandle): Promise<SandboxHandle>  // Side-effect-free clone for Witness judging
  snapshot?(handle: SandboxHandle, label: string): Promise<SnapshotId>
}
```

### 6.4 Multi-Mission Concurrency & Atomic Apply
- Concurrent missions execute in disjoint `.suit/sandbox/m-<id>` worktrees.
- Merging a verified mission back to the shared repo acquires `.suit/locks/apply.lock`, re-checks `HEAD` and every touched file against `baseline_commit`, and applies as **one atomic logical commit**.
- If `HEAD` or any touched file drifted, abort apply, release lock, mark `BLOCKED (DRIFT_COLLISION)`, and preserve the worktree for rebase or review.

---

## 7. Layer 4 — Mutation-Epoch Verification & `verification-gate`

### 7.1 Mutation-Epoch State Machine
Tracked per session/agent inside the `verification-gate` plugin:

```ts
export interface VerificationManifest {
  cwd: string
  buildCommand?: string          // e.g. "pnpm run build:artifacts && pnpm run build:check"
  entrypoint: string             // Normal operator-facing CLI/API command
  taskSha256: string             // Locked hash of verification prompt/input
  timeoutMs: number              // Default: 60_000 (entire process group)
  successCondition: string
  providerTarget: string         // Must resolve to real provider, never llm-replay
}

export interface VerificationEpochState {
  epochId: EpochId
  lastMutationSeq: number
  manifest?: VerificationManifest
  gateRetries: number
  verifiedRun?: {
    seq: number
    runId: string
    repeatRunId?: string
    repeatSkippedReason?: string
    canarySha256?: string
    isSimulated: boolean
    exitCode: number
    finalReasonKind: string
  }
}
```

### 7.2 Operating Map, Budgets & Process-Tree Control
Before the first operator launch, the verifier/agent locks a **6-bullet Operating Map** (`cwd` + exact build/run command, dependencies/non-secret config, source-cited execution path, task + observable success condition, correlation strategy, remaining assumptions) and freezes `VerificationManifest`.

Hard execution budgets:
- **Discovery:** max `12` focused inspections.
- **Repairs:** max `3` attempts per blocker, `10` total; failed local edits are reverted before trying another hypothesis.
- **Process-tree timeout:** `60s` default covering the entire process group (`kill(-pgid, SIGTERM)` → grace → `SIGKILL`) so child servers/subprocesses never orphan.

### 7.3 Out-of-Band Canary Discipline
For local tool/execution verification:
1. Pre-launch verifier generates `canary = randomUUID()` and writes it to a temporary fixture file outside the repo tree (cleaned on teardown).
2. Prompt supplies **only the fixture path**—never the canary value.
3. Post-run `Witness` validator asserts all three:
   - `canary` does **not** appear in any `user/message` event.
   - `canary` **does** appear in final operator output (`final.text` / stdout).
   - At least one non-error `tool/call` + `tool/result` pair in that `sessionId` accessed the fixture path.

### 7.4 Three-Link Evidence Chain & Repeatability
A run counts as `verifiedRun` **only** when all four checks pass after `lastMutationSeq`:

1. **Link 1 — Receipt:** Opening `session` event containing a fresh `session-<uuid>` / `runId`, matching the locked command and `taskSha256`.
2. **Link 2 — Execution:** Real `tool/call` + `tool/result` events with `isError === false`, inner command exit status verified, and `--dump-config` confirming a real provider is mounted (`isSimulated === false`, not `llm-replay`/mock).
3. **Link 3 — Delivery:** Terminal `final` event with `final.reason.kind === 'completed'` **AND** process exit code `0` (both mandatory).
4. **Repeatability:** Re-execute the identical locked command without `--session-id` to observe a **second distinct `session-<uuid>`** passing links 1–3 (unless repeating causes non-idempotent side effects or prohibitive cost, which must be logged explicitly).

### 7.5 Semantic Verifier Rules (`Verifier` Seam)
- `0` tests collected → `SUSPICIOUS` (never `SUPPORTED`).
- Missing expected build artifact or unloadable module after exit `0` → `FAILURE`.
- Proxy signals (listening port, queued job, config dump alone) never satisfy Delivery.
- Claims resolve strictly to three words: `SUPPORTED`, `CONTRADICTED`, or `INSUFFICIENT`.

### 7.6 Hook Wiring (`verification-gate` Plugin)
- **`tools/result` (`emit`):** If `isMutatingTool(name, args) && !isError`, set `state.lastMutationSeq = seq`, set `state.verifiedRun = undefined`, and append `epoch/mutated`.
- **`agent/turn-stopping` (`serial`):**
  - If `lastMutationSeq === 0`, allow stop.
  - If `verifiedRun` is missing, `verifiedRun.seq <= lastMutationSeq`, `verifiedRun.isSimulated === true`, or repeatability failed without valid skip:
    - If `gateRetries < maxGateRetries` (default `3`): increment `gateRetries`, call `agent.inject({ source: { kind: 'verification-gate' }, content: ... })`, and return `'continue'`.
    - Otherwise allow stop **only** with forced terminal status `PARTIAL` or `BLOCKED` (never `RUNNING`).

### 7.7 Strict Terminal Report Hierarchy
Evaluated in exact descending order:
1. **`RUNNING`**: Post-final-edit operator run passed all 3 links + canary + repeat check (or justified skip) + focused checks.
2. **`PARTIAL`**: Real run started, but completion, correlation, post-edit freshness, or validation is missing (names last verified stage).
3. **`SIMULATED`**: Only mock/replay/cache executed.
4. **`BLOCKED`**: Prerequisite, authorization limit, or runtime error prevented a real run.

---

## 8. Layer 5 — Hash-Chained Epoch Ledger & Native RL Rollouts

### 8.1 Tamper-Evident `SessionEvent` Ledger
Every appended event extends the standard `SessionEvent` schema with cryptographic hash chaining:

```ts
export interface HashChainedSessionEvent<T extends SessionEventType = SessionEventType> {
  seq: SessionSeq
  epochId: EpochId
  ts: string
  prevHash: string               // "GENESIS" for seq 1, else prior eventHash
  eventHash: string              // sha256(canonical_json([seq, epochId, ts, prevHash, type, payload]))
  type: T
  payload: SessionEventMap[T]
}
```

Core event families:
- **Turn/Step:** `turn/start`, `turn/end`, `step/start`, `step/end`, `request/header`, `request/context`.
- **Conversation & Tools:** `system/message`, `user/message` (with `source`), `assistant/message` (timed stream + usage), `assistant/attempt` (forensics only; ignored by `deriveMessages()`), `tool/call` (raw JSON string arguments), `tool/result` (content + `isError` + replayable `meta`).
- **Epoch & Authority:** `epoch/open`, `epoch/mutated`, `epoch/verified`, `epoch/attested`, `epoch/sealed`, `policy/decision`, `approval/granted`.

### 8.2 Native RL Rollout Projection (`deriveRollout`)
Because `model-visible ⇔ logged` (I3) and every epoch terminates in deterministic `Witness` attestations, every sealed epoch projects directly into an RL trajectory record:

```ts
export interface EpochRolloutRecord {
  schemaVersion: 'epoch-rollout/v1'
  epochId: EpochId
  sessionId: SessionId
  ledgerHeadHash: string
  baselineCommit: string
  manifestSha256: string
  isSimulated: boolean
  steps: Array<{
    seq: SessionSeq
    state: ModelMessage[]        // Pure deriveMessages(events[0..seq-1])
    warrantMask: {               // Live action mask in effect at this step
      allowedTools: string[]
      deniedPatterns: string[]
      activeApprovals: string[]  // operation_hash list
    }
    action: {
      assistantMessage: AssistantMessage
      toolCalls: Array<{ callId: ToolCallId; name: string; rawArgs: string }>
    }
    observation: ToolResultPayload[]
    stepReward: number           // Policy/gate penalties incurred in this step
  }>
  attestations: ProofAttestation[]
  terminalVerdict: ClaimVerdict
  totalReward: number
}
```

Default deterministic reward shaping (configurable per profile):
- `SUPPORTED` verified epoch (3 links + canary + repeat): `+1.0`
- `CONTRADICTED` claim / broken artifact / canary leak or mismatch: `-1.0`
- `INSUFFICIENT` (opaque capability / missing proof link): `0.0`
- Hard-policy `DENY` attempt or blocked unverified turn-stop attempt: `-0.25` per violation

---

## 9. Layer 6 — LLM Adapters, Surfaces & Single Entrypoint

### 9.1 LLM Adapter Contract (`ctx.llm`)
- Streaming `AsyncIterable<StreamChunk>` honoring `AbortSignal` end-to-end.
- Emit `usage` strictly **before** `finish`; emit nothing after `finish`.
- Preserve tool-call arguments as raw JSON string deltas (`argumentsDelta`).
- Monotonic block `index` in first-seen order.
- Failures either throw typed `LlmError` (e.g., `UNSUPPORTED_OPTION`) or close with `finish: { kind: 'error' | 'aborted' }`.

### 9.2 Single Operator Launcher & Layered Bundles
One binary (`epoch --profile <name>`) serves all surfaces (CLI, headless, web, SDK, ACP). No separate per-surface binaries.

- **Layer precedence:** `profile bundles (in order)` → `profile cordis.patch.yml` → `$EPOCH_HOME/cordis.patch.yml` → CLI `--patch <overlay.yml>`.
- **Day-1 config inspection:** `epoch --profile <name> --dump-config` outputs the exact resolved plugin tree and active LLM adapter (used by Link 2 to rule out `llm-replay`).
- **Bounded headless NDJSON (`--json`):** Emits `session`, `status`, `text`, `thinking`, `tool_call`, `tool_result`, `epoch`, `final`, `error` with strict caps (`8 KiB` non-final string cap, `32 KiB` line cap).

---

## 10. Layer 7 — Context Intelligence (v0.2) & Installation Core (v0.3)

### 10.1 Context Intelligence (`ContextProvider` — v0.2)
Filter context entering `deriveMessages()` / prompt assembly per turn:
- **PIN:** Active `.suit/policy.yaml` constraints, granted `operation_hash` approvals, locked `VerificationManifest`.
- **KEEP:** Active seam contracts and touched mission files.
- **COMPRESS:** Long test, build, and install logs (preserve failing stack traces and exit codes).
- **DISCARD:** Duplicate polling/status noise and superseded `assistant/attempt` logs.

### 10.2 Lean Installation Core (v0.3)
Built **only after** v0.1–v0.2 stabilize the six seams on real agents:
- **Registry-driven loading:** Load plugins dynamically from `.suit/registry.json` + `.suit/architecture.yaml`; **never** AST-patch shared human-authored `index.ts` barrel files.
- **Deterministic classification:** Verify each module's `module.yaml` (name, version, seam types, requested permissions, `Witness` contract, required contract tests) against actual exported symbols—never filename heuristics or LLM guesses.
- **Read-only planning:** `epoch plan install <mod>` outputs exact file touches, registry diffs, permissions, and contract tests without writing to disk.
- **Transactional lifecycle:** `Resolve → Classify → Read-Only Plan → Policy & Decision → Bound Approval → Stage in .suit/sandbox/tx-<id> → Targeted Contract Verification → Atomic Commit (module + .suit/registry.json)`.
- **Lean cache (`.suit/cache/`):** Only `seam-index.json`, `capability-graph.json`, `dependency-graph.json`, invalidated by manifest/contract SHA-256. Delegate symbol/test-impact analysis to native toolchains (`tsc`, `vitest --related`).
- **CLI commands:** `install`, `uninstall`, `update`, `plan install`, `verify [--fast|--full|--release]`, `manifest validate`, `registry`, `status`, `doctor` (read-only), `cache [status|rebuild]`, `rollout export`.

---

## 11. Phased Build Sequence & Definition of Done

### v0.1 — Vertical Slice (Runtime Authority + Proof Loop + 1 Live Agent)
Deliverables:
1. Repo workspace boundary (`.suit/`) + hash-chained `SessionEvent` ledger + `deriveMessages()`.
2. Cordis-style `Context` kernel (`provide`, `inject`, `effect`, 5 event modes).
3. Hard Policy Engine (parsed `argv`, wrapper unwrapping, lexical + `realpath` validation).
4. Mission Engine + Git preflight baseline + worktree sandbox + mandatory macOS Seatbelt confinement (`fail-closed`).
5. `verification-gate` plugin (`tools/result` invalidation + `agent/turn-stopping` serial interceptor).
6. Canary generator + 3-link evidence validator + repeatability runner + `Verifier` + `Witness` seam.
7. `operation_hash` bound approvals + repository apply lock + drift re-check + atomic commit/rollback.
8. One live `AgentAdapter` against a real vendor CLI (e.g., Codex or OpenCode) + `--dump-config` + `--json` NDJSON + `llm-replay` deterministic test fixtures.

**v0.1 Done when:** A real agent runs a mission inside an isolated Seatbelt-confined worktree; Hard Policy blocks denied mutations (including symlink & `sh -c` evasions); `verification-gate` refuses premature completion after an edit until artifacts rebuild and a fresh canary-checked 3-link + repeat operator run passes; gated diffs require a valid `operation_hash` approval; verified changes apply in one atomic commit (or roll back cleanly); and the sealed epoch validates its hash chain.

### v0.2 — Deterministic Decisions, Multi-Mission & Rollouts
- `DecisionProvider`, concurrent mission worktrees + apply-lock collision handling, `ContextProvider` (`PIN/KEEP/COMPRESS/DISCARD`), and `epoch rollout export` (JSONL RL trajectories).

### v0.3 — Lean Installation Core
- `.suit/architecture.yaml`, `.suit/registry.json`, symbol-verified classifier, read-only planner, transactional `install / update / uninstall`, lean cache, `doctor`.

**v0.3 Done when:** `epoch install / update / uninstall <module>` executes end-to-end in `.suit/sandbox/tx-<id>` with zero full-repo scans and zero in-place mutations to a dirty checkout.

### v0.4 — Deep Tool Firewall & MicroVM Sandbox
- Synchronous per-call Tool Firewall for MCP/hookable agents.
- Pluggable microVM `SandboxProvider` supporting `pause()`, `resume()`, `fork()` (for isolated `Witness` judging), and `snapshot()`.
- Full CI gates: policy suite, transaction/drift suite, shared contract suites for all 6 seams, static entrypoint & `@mode` checks, performance assertions.

---

## 12. Required Test Suites & Hard Anti-Patterns

### Mandatory Verification Suites
- **Policy Suite:** Every `ALLOW`, `WARN`, `GATE`, `DENY` rule, including symlink escapes, `../` traversals, `sh -c` / `eval` wrapper evasion, and `.suit/` tampering.
- **Epoch & Gate Suite:** Post-edit `verifiedRun` invalidation, canary leak detection, `exit 0` with non-`completed` `final.reason.kind`, `llm-replay` rejection (`isSimulated`), and `maxGateRetries` bounded termination.
- **Transaction Suite:** Clean repo, pre-existing dirty repo (baseline isolation), dirty-file collision, failed verification rollback, and concurrent apply lock contention.
- **Contract Suites:** Shared conformance suite per seam (`AgentAdapter`, `ToolProvider`, `DecisionProvider`, `Verifier`, `ContextProvider`, `Witness`) executed automatically on install.
- **Ledger Integrity Suite:** Tampering with any event payload/seq/order breaks `eventHash` verification; `deriveRollout()` reproduces identical `ModelMessage[]` from disk.

### Hard Anti-Patterns (Explicitly Forbidden)
- Building the v0.3 installer before controlling a live agent in v0.1.
- Letting an LLM override Hard Policy or transition a mission to `COMPLETED`.
- Matching policy against raw shell strings or unresolved paths.
- Treating a Git worktree as an OS security sandbox or silently falling back when Seatbelt/sandbox is missing.
- Citing a pre-edit run, unit test on `src/`, `exit 0` alone, or `0 tests collected` as proof.
- Patching shared `index.ts` barrel files instead of registry-driven loading.
- Maintaining a mutable in-memory conversation history separate from the `SessionEvent` log.
