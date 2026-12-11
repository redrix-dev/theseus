# SecDef — repository assessment and implementation plan

Written 2026-12-09 against `1c9f6e7` (main), before any SecDef code. Baseline:
`go test ./...` green on Go 1.27.4 / Windows. Every statement below names the
file it was read from; nothing here is from memory of an earlier session.

SecDef is a defensive investigation pack: read-only telemetry, evidence-backed
incident reconstruction, monitoring, handoff and recovery verification. It is
not an offensive tool and ships no execution capability.

---

## 1. Current state of THESEUS

### Architecture

One Go process (`cmd/theseus/main.go`) serving a loopback-only HTTP API
and an embedded React build (`web/dist`, committed). State is one JSON config
file (`internal/config`, `0600`, holds API keys) and one SQLite database
(`internal/store`, modernc pure Go). Agents run in-process on norma
(`vendor/github.com/Autumn-27/norma`, `agentcore.NewSession`).

| Concern | Where it lives | What it does today |
|---|---|---|
| Pack registration | `internal/pack/pack.go` | `pack.Pack` is data (provenance, outcomes, assessment, prompts, tool lists, authorization, methodology). `NewRegistry` validates and resolves every pack × lane at startup; conflicts are startup errors. `main.go` registers only `reveng.Pack`. |
| Pack lifecycle | `engine.packFor` | A project stores `Pack` id; the engine resolves it per lane (`static`/`dynamic`/`execution`) at run start. Unknown id refuses the run. No per-pack enable/disable of lanes or tool families. |
| Orchestration | `engine.Send` → `runLead` (static) or `runChat` (dynamic/execution) | Static: optional planner rounds (`planner.go`, fresh context, JSON out) → parallel workers (`dispatch.go`) → lead/main agent proves. Chat: one agent, fixed tools. |
| Lead / worker / reviewer | `engine.go`, `dispatch.go`, `review.go` | Lead holds `kb_open_question`, `kb_prove_question`, `dispatch_worker`. Workers are fresh sessions with their own allowlist and turn budget. The reviewer is a separate call on the lead's profile that sees question + answer + cited claims + coverage only; `engine.judge` decides in code from its breakdown. |
| Model routing | `config.Profile`, `config.Connection`, `Role.Profile` | Per-role profile (lead, worker, dynamic). Planner and reviewer use the lead's profile. No notion of "local" vs "external" provider; no data-routing policy. |
| Tool registration | `engine.toolsFor` | `avail` map built from: `kb.Tools`, `dispatch_worker`, folder tools (confined `Read/LS/Grep/Glob`, `Write/Edit` when `FolderWrite`), every enabled MCP server's tools. Filtered by the role's allowlist (`Role.Tools`). Never nil (nil = norma defaults incl. Bash). |
| Tool authorization | allowlist only | Authorization is "name is in the role's allowlist". `permission.ModeAuto`; kb tools always `Allowed()`. There is no per-call policy check, no scope parameter check, no mode concept. |
| Chat lanes | `engine/chat.go` | **Fixed** tool set independent of pack: KB trio + `run_step` (arbitrary script via powershell/cmd/python/sh, `executor.go`) + `plan_emit`. Not pack-controlled. |
| Executor | `engine/executor.go`, API `plans/*` | Runs operator-approved scripts verbatim through a shell. Reachable for any project via `/api/projects/{id}/plans/{pid}/execute`. |
| Evidence & proof | `internal/kb/kb.go` | `ValidateClaim` at record time; `CheckProof` at proof time: observed + pack `ProofCapable` provenance + not assumed + verified quote (`VerifyQuote` against the thread's stored `tool_result` events, or attached text artifact) + source_ref when `RequiresSource` + no open conflict. Pack supplies flags, never rules. |
| Rejection | `kb_prove_question`, reviewer, `SetQuestionRefusal` | Refusals are recorded on the question with a trace (`RefusalTrace`), never silently dropped. |
| Coverage | `coverage` table, `kb_record_coverage` | Outcome vocabulary from the pack; note required for negatives. Reviewer sees it. "Absent is not clean" is enforced by the reviewer, not by a query. |
| Conflicts / supersession | `conflicts` table, `ValidateClaim` | Explicit records; open conflict blocks both claims. |
| Corroboration | `kb/corroboration.go` | Independence vector (source, mechanism, acquisition). |
| Persistence | `internal/store/store.go` | Threads, events (every tool_use/tool_result, capped 24k chars), questions, claims, conflicts, artifacts (sha256 blobs), intents, objectives, assertions (findings), procedures, plan runs/revisions, coverage, llm_calls (full request/response). In-place migration guard. **No multi-statement transactions** — every write is one statement. |
| Session persistence | norma transcripts under `data/transcripts/<project>` | The lead resumes its transcript per thread. Workers have none. |
| Export | `kb/report.go` (`GET assertions/{fid}/report`), `ReplayAppendix` (`plans/{pid}/runs/export`) | Markdown. No machine-readable export. |
| Budget / breaker | `guard.RecordProvider` (`BudgetUSD` per run), `guard.Breaker` | Cost cap per run; repeated-identical-failure breaker cancels at 3× limit. Turn caps per role. |
| Untrusted output | `agentcore.Options.UntrustedOutputBoundary` | Tool output framed as data (prompt-level). Default on. |
| Frontend/backend | `internal/api/api.go`, `web/src` | JSON + SSE per thread. UI is React + Vite + shadcn Base UI; pack vocabulary via `web/src/pack.tsx`. |
| Network exposure | `api.localOnly` | Refuses any request whose `Host` is not loopback (DNS rebinding) and cross-origin writes. `-addr` default `127.0.0.1:8790`. **No authentication**: anything on the machine that can reach the port is the operator. |
| Secrets | `config.json` `0600`; API strips keys from `/api/state` | Keys never sent to the browser or to the model. MCP server headers stored in config. |
| Tests | `go test ./...` | Real paths: scripted OpenAI-compatible server, fake MCP server, real SQLite. Every guard mutation-checked (`AGENTS.md`). |
| Packaging | `go build`, committed `vendor/` and `web/dist` | No Docker, no compose, no CI config in the tree. |

### Answers to the spec's specific questions

- **Is THESEUS local, remote or both?** Local only, by construction: the Host
  guard refuses non-loopback names, and there is no login. Port-forwarding it is
  unsupported, not merely undocumented.
- **Can it already prevent shell access for a pack?** No. Chat lanes add
  `run_step` regardless of pack, and the plan executor answers for any project.
  This is the most important gap for SecDef.
- **Can it already enforce "local models only"?** No. A profile has a base URL,
  not a locality, and nothing refuses a run on policy grounds.
- **Does the evidence system fit telemetry?** Yes, unchanged at its core: a
  telemetry query result is a `tool_result` event, so a claim quoting a record
  verbatim verifies through `VerifyQuote` with no new comparator. What it lacks
  is the *original record* behind the text (raw bytes, digest, source,
  ingestion time) — the receipt today is the tool output, not the log line.

---

## 2. Classification of the proposed work

### (1) Existing functionality, no changes

- Claim validation, proof rule, verified-quote receipts, testimony vs proof.
- Coverage ledger mechanics; conflicts; supersession; corroboration vector.
- Planner → bounded workers → main agent → independent reviewer.
- Per-role model profiles, connections, recorded calls with cost/tokens.
- Budget, breaker, turn caps, text-call recovery, untrusted-output framing.
- Loopback Host guard and cross-origin write refusal.
- SQLite store, migration guard, artifacts with sha256.

### (2) Existing functionality requiring extension

- **Pack contract**: a pack declares which lanes it permits (`Lanes`) and
  whether it is read-only (`ReadOnly`). Empty/false keeps today's behaviour for
  `reveng`. The engine and the API refuse anything outside it.
- **Tool broker**: `toolsFor` gains a deterministic policy step (see §4)
  between `avail` and the allowlist, plus per-call argument checks for
  telemetry tools. Kept in the engine; packs supply only data.
- **Profiles**: `Locality` (`local` | `external`, unset = external) and a
  project `DataPolicy` (`local_only`); a run whose resolved profile violates it
  is refused before any request, never re-routed.
- **Report export**: machine-readable (JSON) alongside Markdown.

### (3) New SecDef-specific functionality

- `internal/pack/secdef`: provenance, outcomes, assessment, prompts, tools.
- `internal/telemetry`: adapter interface, normalizer, evidence ledger
  (original record + normalized record + digest), importers (JSONL, CSV,
  EVTX-exported XML/JSON, Sysmon), synthetic datasets.
- Read-only telemetry tools (`ev_sources`, `ev_query`, `ev_get`,
  `ev_process_tree`, `ev_timeline`) built in code, parameterized, scoped.
- Incident record + append-only journal; mode state machine
  (INVESTIGATE → WATCH → HANDOFF → VERIFY, operator-driven).
- WATCH scheduler (deterministic queries over cursors; wakes an investigation
  run only on defined escalation conditions).
- VERIFY: registered remediation actions; deterministic before/after
  comparisons; outcome vocabulary that cannot say "secure".
- HANDOFF report.
- Evaluation harness with ground-truth scenarios and a rules-only baseline.

### (4) Shared framework improvements

- Pack `Lanes` / `ReadOnly` enforcement (also hardens `reveng`: nothing about
  reveng changes, but the boundary becomes a tested rule).
- Store transactions for multi-row commits (evidence import, journal +
  state transition together).
- Provider locality and data policy.

### (5) Deferred (not in this release)

- Everything in spec §16 (containment, isolation, remediation, execution).
  No interface is exposed for them; the pack's `ReadOnly` flag is the
  extension point's lock.
- Authentication and remote exposure (see §6). Local-only release.
- Priority 1 and 2 adapters (Wazuh, osquery, journald, auditd, Zeek, Defender,
  Sentinel, Elastic, Splunk). The adapter interface is designed for live
  queries; none is claimed until exercised.
- Native binary `.evtx` parsing (initial EVTX support is the XML/JSON that
  `wevtutil qe /f:xml` or `Get-WinEvent | ConvertTo-Json` exports; a binary
  parser is either a new dependency to vendor and review or real work).
- Binary-analysis handoff beyond "create a reveng project pointed at an
  artifact the operator supplied".

---

## 3. Key design decisions (summary; reasons in `decisions.md`)

1. **SecDef is a pack plus one new core package, not a new system.** The
   orchestration, proof, coverage and review machinery are reused as-is.
2. **Telemetry tools are in-process, not an MCP server.** The broker must see
   incident scope and mode on every call; an external server would need that
   state passed across a trust boundary. Connector credentials stay in config,
   are read by adapters only, and never appear in a tool schema or result.
3. **The receipt is the original record.** Every imported event is stored raw
   with its SHA-256 and a stable evidence id; tool results print the evidence
   id and the raw record, so a quote verifies against recorded output *and*
   points at an immutable original.
4. **Incident ≡ one SecDef project.** The project's KB is the incident's KB;
   the incident table adds mode, scope, assets, journal. Multiple incidents
   per environment is a later decision.
5. **Static lane only.** SecDef declares `Lanes: [static]`; dynamic and
   execution threads, `run_step`, `plan_emit` and the plan executor are refused
   for it in code.
6. **Local-only release.** No auth in this cycle (spec §12 permits it); the
   Docker QuickStart publishes on `127.0.0.1` only.

---

## 4. The tool broker

The effective tool set for one agent is computed in code, in order, and each
stage can only remove:

```
deployment policy   (binary flags: what this build may ever offer)
  ∩ pack            (ReadOnly pack → only read-only tools; Lanes)
  ∩ incident mode   (tool declares the modes it serves)
  ∩ role            (Role.Tools allowlist; workers never get lead tools)
  ∩ incident scope  (per call: hosts/time window/sources in scope)
  ∩ source perms    (per call: the adapter's declared permission scope)
```

The first four decide which tools are in the request. The last two run on
every call, before the adapter is touched: an out-of-scope host, a time
window outside the incident, an unknown field or operator, or a source the
incident does not grant is refused with a reason and recorded. The model
cannot widen any stage: scope and grants are written only by the API
(operator) and the journal records each change.

Telemetry tool declarations carry: id, version, input schema, output shape,
modes, permissions, sources, side effect (`none`), timeout, output cap,
evidence handling. These are Go values validated at startup, like packs.

---

## 5. Implementation plan

Each phase ends with tests that fail when its guard is removed.

**Phase A — foundations**

1. Pack contract: `Lanes`, `ReadOnly`; engine + API enforcement; tests that a
   read-only static-only pack cannot get `run_step`, `plan_emit`, `Write`,
   `Edit`, MCP write tools, a dynamic thread, or the executor.
2. `internal/pack/secdef` registered beside `reveng`; `reveng` tests unchanged.
3. `internal/telemetry`: `Adapter` interface, `Record` (normalized fields,
   all optional, raw retained), digest, evidence ids; store tables
   `ev_sources`, `ev_records` with a transaction for imports.
4. Broker: tool declarations + per-call scope/argument checks.

**Phase B — vertical slice**

5. JSONL + CSV + synthetic importers; one synthetic incident dataset with a
   ground-truth file.
6. Telemetry tools (`ev_sources`, `ev_query`, `ev_get`, `ev_process_tree`,
   `ev_timeline`), outputs that quote raw records with evidence ids.
7. Incident record + journal; INVESTIGATE runs through the existing static
   lane; claims verify against recorded tool output; reviewer as today.
8. Incident report export (Markdown + JSON) preserving evidence references.

**Phase C — lifecycle**: WATCH scheduler and cursors; HANDOFF report;
VERIFY remediation registry and before/after comparisons.

**Phase D — integrations**: Sysmon/EVTX-export importer; then P1 adapters only
where a test environment exists.

**Phase E — deployment**: Dockerfile + compose (non-root, no socket, named
volume, healthcheck, `127.0.0.1` publish); backup/restore doc.

**Phase F — evaluation**: the 15 scenarios with ground truth; rules-only
baseline runs in CI; model-driven runs need the operator's endpoints and are
reported with numerator/denominator, or reported as not run.

### What this session can and cannot prove

- Code paths, guards and the rules-only baseline: provable here with tests.
- Model-driven investigation quality, single-model vs lead/worker/reviewer
  comparisons, repeated runs: need configured model endpoints and real spend.
  Until they run, the report says "not measured", never "improves".
- Docker: buildable and testable on a Linux Docker host, not on the Windows
  development machine unless Docker Desktop is present.
