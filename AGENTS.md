# THESEUS

THESEUS is the reverse-engineering proof of concept for **Evidence-Constrained
Discovery & Validation (ECDV)**. It runs locally with a Go engine on
[norma](https://github.com/BaaRai/Norma) (pinned as `Autumn-27/norma` v0.4.10
via a `replace`) with a React UI built into the binary. Point it at a project
folder and an MCP server (GhidrAssistMCP), pick a model endpoint, and it runs a
lead agent that delegates bounded work to workers. Everything the model sees is
chosen in the UI; nothing from global agent config is loaded.

The methodology comes from ARTEX (AGPL-3.0). **Ideas only, no copied code**,
so this repo is not bound by AGPL; [docs/lineage.md](docs/lineage.md) records
what was taken and how that was checked. norma itself is
Apache-2.0.

## Layout

| Path | What it is |
|---|---|
| `cmd/theseus` | The server. `-addr 127.0.0.1:8790`, `-data <dir>` (default: user config dir `/theseus`, migrated once from `theseus-deck` or `ghidra-deck`), `-web <dir>` to serve a UI build from disk, `-inbox <dir>` (collectors' root, default `<data>/inbox`), `-tick 15s` (incident lifecycle), `-demo`, `-healthcheck`, `-allow-nonloopback-bind` (containers only; refused otherwise) |
| `cmd/mcp-probe` | Connects to an MCP server like the harness does: tool count, schema cost in tokens, one real call |
| `internal/config` | Profiles, projects (a folder, roles, pack, standing goal). One JSON file in the data dir (`0600`; it holds API keys). A project is built from a domain pack (`DefaultProject(p, …)`) and records its `Pack` id |
| `internal/store` | SQLite (modernc, pure Go): threads, events, objectives, questions, claims, conflicts, coverage, assertions, procedures, llm_calls |
| `internal/kb` | Knowledge-base tools, the **proof rule**, and the re-verify pass (`Reverify`) |
| `internal/guard` | Text-to-call recovery, repeated-failure breaker, call recorder + budget |
| `internal/mcpclient` | Streamable HTTP MCP client and the tolerant input repair |
| `internal/engine` | Builds norma sessions from settings, lead/worker dispatch, folder confinement, endpoint probe |
| `internal/api` | HTTP API, SSE stream, context breakdown, loopback-only guard |
| `internal/telemetry` | SecDef: file importers, normalizer, the evidence tools and their broker, the demo scenario |
| `internal/incident` | SecDef: the incident report (JSON + Markdown), verified at export |
| `internal/inference` | Inference authorization: locations, presets, `Evaluate`, the dispatch `Guard` and hardened transport, the policy `Service` (decisions, acknowledgments). Every model client is built through it ([docs/secdef/inference.md](docs/secdef/inference.md)) |
| `internal/eval`, `cmd/theseus-eval` | SecDef evaluation: 15 synthetic scenarios with ground truth, rules baseline, model-mode plumbing, security acceptance tests ([docs/secdef/evaluation.md](docs/secdef/evaluation.md)) |
| `web/` | React + Vite UI. `npm run build` writes `web/dist`, which `go build` embeds |
| `web/src/views/incident` | The incident workspace (Incident, Evidence, Watch, Recovery, Handoff, Journal), shown for packs with telemetry. See [docs/frontend.md](docs/frontend.md#incident-workspace-packs-with-telemetry) |
| `web/scripts/ui-capture.mjs` | Scripted headless captures (CDP, no dependencies): clicks past the entrance screen, fills forms, and prints console errors and CSP violations |

**Cases** (2026-11-21, ARTEX's task layer): one case per operator
objective, created at run start — the lead's goals and the workers'
coverage attach to it, so a thread carrying several requests still
separates their work. `kb_list` groups goals by case; the Knowledge tab
renders the groups. Goals from before the migration render as "before
cases". Facts stay workspace-scoped by design: knowledge about the
binary is durable project truth, not per-case state.

**Planner split** (2026-11-22, ARTEX's roles): with `planner_mode` on, the fused lead becomes two roles. The **planner** is a fresh-context
call per round (recorded as its own agent, like the reviewer): it sees
a bounded projection — case, open goals, coverage ledger, recent facts,
worker outcomes — never a conversation, and returns goals + single-read
worker intents as JSON. The engine executes them (goals case-stamped,
workers parallel). The **main agent** then proves and reports from a
small prompt: the KB is the only bridge between roles. The fused lead's
cost disease was one context carrying everything (2.7M input tokens in
run 5); in the split, nothing does. Bounded at `plannerRounds` (4).
Off (nil) keeps the fused lead; both paths are tested.

**The UI brand is THESEUS** (2026-11-22): the wordmark in the sidebar, the
page title, the product identity. The repo, module path and binary are
`theseus` (`theseus-deck` until the public release; lowercase only where a
name must be).

For frontend work, read [PRODUCT.md](PRODUCT.md), [DESIGN.md](DESIGN.md), and
the [current frontend guide](docs/frontend.md). The
[Design Lab guide](docs/design-lab.md) covers theme experiments.

## Domain packs (2026-12-01)

The core is general; a **pack** supplies the nouns. `internal/pack` is the
contract (types, registry, validation, lane-scoped imports);
`internal/pack/reveng` is THESEUS's pack — the reverse-engineering vocabulary
that used to be constants in `kb`, `config` and `engine`.

```
internal/pack           Pack, Registry, Provenance, Outcome, Assessment, Import
internal/pack/reveng    var Pack = &pack.Pack{...}   ← today's values, verbatim
internal/pack/packtest  a documents pack that exists only to prove the seam
```

A project selects one pack (`Workspace.Pack`, default the first registered)
and the engine resolves it **per lane** (`static` lead/planner/workers,
`dynamic` chat, `execution` thread). A pack may import another pack's
vocabulary for named lanes; the owner keeps its assessment, prompts and
authorization, because a scale has one ordering and a voice has one owner.
The same provenance ID with different flags in two packs is a **startup
error**, never last-wins — unless the import explicitly `Skip`s it (the owner
already defines it) or `Remap`s it (both definitions are real, renamed).

**The core keeps the mechanisms:** `CheckProof`'s rule (observed + evidence +
a provenance the pack marks `ProofCapable`), attestation against recorded
output, the verifier, the executor's signature gate, "absent is not clean",
budget, breaker, compaction. The pack supplies flags and text, never a rule.

- **Tool names are server-agnostic.** A pack declares MCP tools as
  `mcp__*__<tool>` and its default servers in `Pack.Servers`.
  `Workspace.ToolNames` expands the wildcard against the project's enabled
  servers, so a server called `ida` gets `mcp__ida__get_disassembly` — including
  in micro mode, which used to name `mcp__ghidra__*` outright. Stored allowlists
  hold concrete names, so the Tools view and existing projects are unchanged.
- **The pack does not get a say in whether a claim is proven** — it says which
  *kinds* of claim can prove. Text the artifact's author wrote
  (`binary_text`) is `ProofCapable: false` in `reveng` with a
  `ProofRefusal` sentence; `CheckProof` never learns the word.
- **Tool schemas are built from the pack, not decorated with it.** `source`,
  `outcome` and `severity` enums and their description lines come from
  `p.SourceLine()`, `p.OutcomeLine()`, `p.Assessment.Levels`. The packtest
  test failed twice during 2a on prose that still said "decompiler line" and
  "no_issue_found" — that is the seam working.
- **A nil pack is a panic, not a default.** `engine.New` requires a registry
  and `runCtx.pack` is resolved before the run starts; an unknown pack ID is
  refused by `Send` naming the registered packs. A silent fallback would let
  two projects disagree about what their pack means.
- **Tests that hand-build a `runCtx` must set `pack`** (see `testPack` in
  `internal/engine/packs_test.go`). A zero `runCtx.pack` panics in
  `kb.Tools` rather than quietly using THESEUS's vocabulary.

The UI reads the same payload: `web/src/pack.tsx` provides it and
`web/src/labels.ts` renders a stored id as the pack's label.

`docs/ecdv-vocabulary.md` is the vocabulary; `docs/workflow-map.md` is the
map. Design notes older than the public release are not carried over; the
docs above describe what the code does now.

## SecDef: the defensive pack (2026-12-10, Phases A + B)

A second registered pack (`secdef`, after `reveng`, which stays the default):
incident investigation from **imported** telemetry, read-only, local-only by
default. Read [docs/secdef/README.md](docs/secdef/README.md) (usage, guards
and their tests, threat model, limitations) and
[docs/secdef/decisions.md](docs/secdef/decisions.md) before changing it.

Pack-contract fields it introduced, all core and usable by any pack:

- `Pack.Lanes`: lanes the pack permits (empty = all). secdef is
  `[static]`, so no dynamic or execution thread, plan, executor or `run_step`.
- `Pack.ReadOnly`: `readOnlyFilter` drops every tool that can change
  something, whatever the allowlist says. The KB and `dispatch_worker` are
  exempt **by origin** (built in `toolsFor`), not by name.
- `Pack.DataPolicy`: a new project's default (`local_only` for secdef). Since
  2026-12-10 this is the inference authorization policy
  ([docs/secdef/inference.md](docs/secdef/inference.md), D23–D29): every
  model request passes `inference.Guard`; wider policies need a recorded,
  acknowledged decision in `inference_decisions`.
- `Provenance.RequiresRecord`: a claim's quote must come from the stored raw
  bytes of the evidence record its address names, with an intact digest.
- `Prompts.Reviewer`: the pack's reviewer prompt; registration refuses one
  without the `parts`/`unsupported`/`coverage` reply keys.

**Phase C (2026-12-10): WATCH, VERIFY, HANDOFF.** Watches, collectors,
remediations and notes are operator definitions (`internal/api/lifecycle.go`);
the scheduler (`engine.LifecycleTick`) is code, and a model is only *woken*,
within a budget, with an id-only message. Decisions D13–D19; what is left is
in [ROADMAP.md](ROADMAP.md).

**Phase F (2026-12-10): evaluation.** `go run ./cmd/theseus-eval -out <dir>`
runs the baseline; add `-data <deck data dir> -profile <local profile>` for
the model modes (not yet run: no local model was reachable). D21–D22; the
harness found a real race (a watch skipping records imported mid-tick).

Evidence lives in `ev_sources`/`ev_records` (raw + SHA-256, immutable by
trigger); the incident (mode, scope) and its append-only journal in
`incidents`/`incident_journal`. Agents have no tool that writes scope, grants
or mode: only the operator's API does, with a reason, journaled.

## Vocabulary (2026-12-01, phase 2c)

The code and the UI use these words. Sections below predate the rename and keep
the names they were written with, because they describe runs against the old
schema; the mapping is here so they stay readable.

| Old | Now |
|---|---|
| Workspace | **Project** (`config.Project`, `"projects"`, `/api/projects`) |
| Case | **Objective** (`store.Objective`, `objective_id`) |
| Goal | **Question** (`store.Question`, `kb_open_question`, `kb_prove_question`) |
| Fact | **Claim** (`store.Claim`, `kb_record_claim`, `claim_ids`) |
| — | **Goal**: `Project.Goal`, the standing intent the lead, planner and chat see |

The hierarchy: **Project → Goal (standing) → Objective (per run) → Question →
Intent → Claim → Finding.**

Stored shapes migrate in place: the config key `"workspaces"` is read once and
dropped on the next write; tables and columns are renamed by a guard that is a
no-op on a fresh or already-migrated database (`TestLegacyDatabaseMigrates`
writes the old schema out by hand). Event kinds renamed with the vocabulary and
the timeline reads both spellings, because stored events keep what they were
written with.

## Determinism before inference (2026-12-01)

The engine does not spend a model turn on anything code can decide. Every
mechanism that can be a query, a hash, a regex or a comparison is one; the model
gets only the part that needs judgement. This is not a slogan — it is how the
cheapest, most reliable parts of the harness already work:

- **Receipts**: the evidence quote is looked up in recorded output
  (`VerifyQuote`), never "is this a real quote?" asked of a model.
- **Artifacts**: the SHA-256 is computed, stored and re-checked; a tampered blob
  fails by comparison, not by inspection.
- **Coverage**: absence is computed from the ledger; "what was not examined" is
  a query, and the reviewer is asked about interpretation, not arithmetic.
- **Tool input repair**: decimal addresses, JSON-in-a-string, code fences — all
  repaired in code before the model sees a failure.
- **Tool names**: expanded from configured servers (`pack.Expand`), not guessed.
- **Context breakdown**: built from the recorded request, so "what did this
  cost" needs no model call.
- **Projections**: the planner, reviewer and worker birth prompts are rendered
  with caps and ordering in code; the model chooses what matters inside a
  bounded world, not what to include.

Any new mechanism answers three questions in its design note:

1. **What does code decide?** (the check, the projection, the cap)
2. **What does the model decide, and why can't code?** If the answer is
   "nothing", the mechanism is deterministic and needs no prompt at all.
3. **What does the model-driven path cost in tokens, measured or bounded?**
   A cap or a measured number, not a hope.

Applied in phase 3: the artifact requirement is a branch in `CheckProof`, the
assumption tag is validated in `ValidateClaim`, and the planner's assumptions
block is a query plus a renderer — no prompt was added to make any of it work.

## Methodology (enforced in code)

- Claims carry `confidence: observed | inferred` and a `source`.
  `ValidateClaim` rejects observed claims without evidence and observed claims
  from `reasoning`. A claim also carries a `qualifier` (`source_ref`,
  `environment`); a provenance the pack marks `RequiresSource` — reveng's code
  sources — is refused without a `source_ref`, because two quotes of one
  artifact are one source, not two. `CheckProof` enforces the same flag at
  proof time, so a claim recorded before the rule cannot evade it.
- **Evidence is a verified quote, not a stored label.** At proof time
  `checkEvidence` re-applies the text comparator against the claim's record:
  the thread's stored `tool_result` events (`store.ToolResultTexts`, 24k chars
  per result) and the stored content of any attached text artifact. A
  hash-only artifact verifies only a claim whose evidence cites that digest. A
  quote that matches neither is **testimony**: retained, shown as testimony in
  kb_list/the UI, weighable by the reviewer, and never proof. The stored
  `evidence_kind` (`recorded` / `artifact`) is for display; proof never trusts
  it, because an artifact can be removed.
- **Every cited claim needs a verified quote.** `CheckProof` refuses a claim
  with no verified evidence by name. A provenance whose pack sets
  `RequiresArtifact` must be satisfied by a quote from the attached artifact's
  stored content (or a digest the evidence cites), not by the artifact merely
  being present; reveng's `operator` provenance is that case. Text is the
  comparator; a representation without one cannot verify.
- **The reviewer judges relevance, not correspondence.** The deterministic
  rule (`CheckProof`) enforces provenance class, assumption, artifact,
  conflict and evidence verification; the reviewer sees the verified state
  and judges whether the claims answer the question.
- **The coverage ledger** (`kb_record_coverage`, lead and workers): what
  was examined and how it turned out, including negatives
  (`no_issue_found`, `ruled_out`, `not_applicable` — note required). A
  surface with no entry has not been examined; absent is not clean. The
  ledger is in kb_list and in the reviewer's input, which can refuse a
  proof over unexamined scope via the `coverage` field of its verdict.
- **Reproduction steps** (`kb_prove_question` `repro` array): ordered
  `{action, observed}` steps; each observed quote is verified in code
  against recorded tool output. One unmatched quote refuses the whole
  proof — dropping the block is the downgrade. This is the one place that
  refuses rather than downgrades: a repro is a receipt. (Stored on the
  goal, shown in the Knowledge tab; the seed of the disclosure-proof
  lifecycle.)
- `kb_prove_question` closes a question only on an **observed** claim with a
  verified evidence quote whose source is not `binary_text`
  (`kb.CheckProof`). Text inside the binary is written by its author: evidence,
  never proof. (ARTEX's equivalent refuses facts sourced from the target's own
  response.)
- **Conflicts are records.** Two claims that disagree about one subject are
  recorded (`kb_record_conflict`) rather than one being picked. An open
  conflict blocks *both* claims from proving — `CheckProof` refuses by name —
  until `kb_resolve_conflict` records `conditions_differ`, `superseded`, or
  `remains_open` (which keeps blocking). The planner sees open conflicts
  beside assumptions.
- **Supersession is an explicit edge, not recency.** A claim may name the
  claims it replaces (`supersedes`) with a required `supersede_reason`; a copy
  that changes neither value nor condition is refused. Old rows are never
  edited, so history stays citable; `store.CurrentClaims` is the view that
  leaves superseded claims out (newest eligible claim per subject, optionally
  filtered by environment).
- **History is reproducible under a changing pack.** A question captures the
  project's `Condition` when it opens; a successful proof snapshots the pack
  id and resolved provenance flags (`Question.ProofPolicy`) it was judged
  under. Tightening a pack refuses new proofs and leaves old ones reporting
  the policy they were actually held to.
- **Independence is a vector, never a total** (`kb.Corroborate`): source,
  mechanism and acquisition are computed as connected components per dimension,
  one relation at a time. A cited claim inherits its `derived_from` ancestors'
  identifiers; a derived claim with no acquisition of its own is a restatement
  and adds no chain. A missing identifier or broken derivation leaves that
  dimension **unresolved** rather than counting it as independent.
- **Evidence is a quote today.** The proof record preserves per-claim
  verification in `Question.ProofEvidence` (`kind`, receipt/artifact id)
  beside the policy snapshot. A representation without a text comparator is
  not admitted; structured selectors are a specification question, not an
  implementation detail to invent here.
- The lead (`kb_open_question`, `kb_prove_question`, `dispatch_worker`) hands one
  bounded intent to a fresh worker. Workers have their own small allowlist and
  turn budget and write into the shared knowledge base. Cheap models fail on
  long horizons; bounded workers avoid giving them one.
- The pack's `Methodology` is appended to every system prompt and is not
  editable in the UI, because the tools depend on it.
- Tool output is framed as untrusted data (norma's `UntrustedOutputBoundary`)
  unless the workspace turns it off.

## Guard layers (why each exists)

- **Text-call recovery** (`guard.RecoverProvider`): hosts with a broken
  chat template or tool parser put calls in the text (`<tool_call>{…}`,
  `<function=…><parameter=…>`). Only names the request offered are recovered.
  Recovered calls get ids starting `recovered_`; the Requests view counts them.
  A model that needs recovery on most turns is a hosting problem worth fixing.
- **Breaker** (`guard.Breaker`): blocks a call after `RepeatFailLimit`
  identical failures, cancels the run at 3× that. Fed from loop events, not
  `PostToolUse`, because norma rejects unknown tools and schema-invalid input
  *before* hooks run.
- **Input repair** (`mcpclient.Repair`): code fences, arguments sent as a JSON
  string, numbers as strings, and decimal addresses for string address
  parameters (converted to `0x…`, only for address-like parameter names).
- **Recorder** (`guard.RecordProvider`): every request and response is saved
  with tokens, cost and timing. The Requests view's context breakdown is built
  from the saved request, so it shows exactly what was sent.

## Traps found the hard way

- **agentcore adds tools you didn't ask for.** `agentcore.NewSession` appends
  `TaskOutput`, `TaskStop`, `TaskList`, `Monitor` unless
  `DisableBackgroundTasks: true`. Caught by `TestLeadDispatchesWorkerAndProves`,
  which checks that the recorded request contains only allowlisted tools.
- **A nil tool list means the default tools, which include Bash and Write.**
  `agentcore.Options.Tools == nil` falls back to `tool.DefaultTools()`. An
  empty allowlist must be passed as `[]tool.CoreTool{}`
  (`TestEmptyAllowlistMeansNoTools`).
- **Go encodes a nil slice as `null`; the UI calls `.find`/`.map` on lists.**
  A fresh install (no workspaces yet) rendered a blank page because
  `/api/state` sent `"workspaces":null`. The API normalizes lists
  (`normalizeProjects`, `TestFreshStateHasNoNullLists`), `api.state()` in
  the UI normalizes again, and an error boundary shows any render crash
  instead of a blank page. Any new list field in an API response needs the
  same care.
- **norma's `Read`/`LS`/`Grep`/`Glob` accept any path.** `engine.confined`
  wraps them so paths must resolve inside the project folder.
- **Upstream `Autumn-27/norma` has no v0.4.10 tag.** The ARTEX fork maintains
  it as `BaaRai/Norma`; `go.mod` keeps the same `replace` ARTEX uses. The
  `go.sum` hash matches ARTEX's. proxy.golang.org has the version cached,
  and `vendor/` is committed, so builds work even if the upstream repos
  disappear: **after any `go.mod` change, run `go mod vendor` and commit
  the result** (the build silently uses `vendor/` while it exists).
- **norma's MCP package is stdio-only.** GhidrAssistMCP is HTTP
  (`/mcp` Streamable HTTP, `/sse` legacy). `internal/mcpclient` handles it.
- **GhidrAssistMCP exposes 94 tools by default.** Sending all of them costs
  tokens on every call and confuses weak models. The Tools tab shows the
  per-role token cost; `cmd/mcp-probe` prints the full-catalog cost.
- **GhidrAssistMCP runs slow tools as async tasks.** `get_pseudocode` (and
  others) can answer `Task submitted for async execution … Task ID: … Status:
  PENDING` instead of the result. The wrapper polls `get_task_status`
  (`mcpclient.awaitTask`) so the model always gets the finished result; it is
  not in the allowlists because the model never needs it.
  (`TestAsyncTaskIsAwaited`; confirmed live on whoami.exe, 2026-11-21.)
- **GhidrAssistMCP addresses functions with a `function` parameter**, not
  `address`. Repair treats `function`/`func` as address-like, so a decimal
  number becomes `0x…`.
- **Measured on GhidrAssistMCP 3.1 (2026-11-21):** 94 tools, all schemas ≈
  16.5k tokens per call. The default lead allowlist (21 tools incl. KB and
  folder) is ≈ 3.6k tokens of tools, ≈ 4.1k for the whole first request.
- **The Ghidra container idea doesn't work for reading norma.** ARTEX's
  runtime image holds only the compiled binary; the Go source is in the build
  stage. Read norma from the module cache or a clone.

- **Tool results are stored capped at 24k chars** (`engine.go`, was 6k).
  That stored text is the corpus evidence quotes and repro steps are
  verified against, so the cap must cover what the model actually saw.
  Raising it again? Remember the verification corpus and the UI event
  payload both grow.
- **Existing workspaces keep their old tool allowlists.** The new
  `kb_record_coverage` is in the defaults, but a workspace created before
  it existed must tick it on the Tools tab (lead and worker) before agents
  can record coverage. Same for `kb_record_conflict` / `kb_resolve_conflict`
  (lead) and anything else added to a role's default list.
- **Old proofs were accepted under looser evidence.** The universal
  verification rule (2026-12-02) applies to *new* proof acts. A stored proof
  keeps its answer and policy snapshot; re-proving it re-evaluates every cited
  quote against the record. Operator claims recorded before this rule
  that relied on a hash-only artifact or on someone else's recorded output are
  now testimony: attach the file and quote its text, or re-record the claim
  under the provenance that produced the output. Old `evidence_verified`
  flags are re-checked at proof time, so a stale flag cannot close a question.
- **Old code claims need their source named.** `RequiresSource` is enforced at
  proof time too. A claim recorded before the rule has no `source_ref`, so it
  cannot close a question; record the proposition again with its artifact (a
  new row — the old one stays as history). This is the source dimension of
  independence: without it the corroboration vector is unresolved.
- **The receipt corpus used to launder testimony (fixed 2026-12-10).**
  `ToolResultTexts` included errors, `kb_list` (which prints stored evidence
  back) and worker summaries, so an unverified quote could verify one turn
  after `kb_list` echoed it. The corpus now holds acquisitions only, pairing
  results with calls by **agent + call id**: parallel agents reuse ids, and a
  shared key let a worker's call rename the lead's `kb_list` result. A new
  harness tool that prints stored text must be added to `store.NotAcquisition`.
- **A read-only filter by `IsReadOnly` also removes the KB** (2026-12-10): the
  first SecDef run answered every `kb_` call "unknown tool". Exempt harness
  tools where they are built, never by name prefix.
- **Docker (Phase E):** `compose.yaml` + `Dockerfile` at the root, decisions and
  the verified run in [docs/secdef/docker.md](docs/secdef/docker.md). The
  image's entrypoint carries `-allow-nonloopback-bind`; the published port must
  stay on `127.0.0.1`. On a shared Docker host, test under a throwaway compose
  project (`-p`) and a loopback port that no other service publishes on.
- **Never hand a lifecycle evaluator a copy of the incident** (2026-12-10,
  D22). Scope changes commit with the records they admit; judge records
  against an incident read *after* the records, or a concurrent import is
  skipped for good. Evaluation fakes of the model must answer the reviewer
  non-streaming (`stream:false`, one JSON completion) with the
  `{"parts":[{"part","claims"}],"unsupported":"","coverage":""}` shape.
- **Mutation scripts must compile.** Replacing a guarded `if` with nothing can
  leave a variable unused, which is a build failure and not a caught mutation.
  Disable with `if false && …` instead.
- **Mutation patterns need LF files** (2026-12-10). A file rewritten by a
  Python or Write-tool pass on Windows can end up with CRLF line endings, and
  then a multi-line `mutate.py` pattern silently fails to match. Five of the
  nine UI mutations reported "pattern not found" for that reason. Edit with the
  Edit tool, or normalize with `sed -i 's/\r$//'` before running mutations.
- **The CSP is a guard, not decoration** (`api.securityHeaders`, guarded by
  `TestResponsesConfineThePageToItsOrigin`). Notes and reports render
  operator- and model-written Markdown. `img-src 'self' data: blob:` and
  `connect-src 'self'` stop that Markdown from fetching anything off-box. A
  capture logged the browser blocking `![x](http://…)` in a note. Widening
  either directive, for example to show remote images, reopens exfiltration
  from a local-only incident.
- **A new model caller goes through `buildProvider` with a check** (2026-12-10).
  It refuses a nil check; use `e.providerFor(rc, agent, role, …)` so the
  request is evaluated per attempt and lands in `inference_dispatches`. A
  caller that built its own `http.Client` would bypass the policy and leave
  no activity row: the reviewer mutation in
  `scripts/mutations/inference.json` survived until the test checked that
  row. A new role also needs an `inference.Role` and a `CategoriesFor` entry.
- **A profile marked local must be loopback** (2026-12-10). `local` means
  this host and is checked against the endpoint and the dialled peer; a LAN
  box or `host.docker.internal` is `self_hosted` and needs an authorization.
- **A signal that only reaches the journal needs an attention item.** A watch that
  skips records for scope writes only a `watch_scope` journal entry. The
  Incident page's attention list now surfaces those entries since the last
  scope change. Any new lifecycle signal that the server only journals needs
  the same treatment in `attention.ts`.

## Pointing a custom OpenAI-compatible endpoint at the harness

Grounded in norma's `llm/openai.go` (vendored): the exact contract the other
side must honor. The profile's base URL gets `/chat/completions` appended
(`http://host:port/v1` → `POST /v1/chat/completions`), auth is a bearer
header the endpoint may ignore.

The request (all frames the endpoint receives): `model`, `messages`
(roles `system`/`user`/`assistant`/`tool`; assistant turns may carry
`tool_calls` with `function.arguments` as a JSON *string*; every
`tool_call` is answered by a following `role:"tool"` message — norma
sanitizes, the endpoint may rely on it), `tools` (`function.name`,
`.description`, `.parameters` as JSON Schema), exactly one of
`max_tokens` / `max_completion_tokens`, `temperature` (nullable), `stop`,
`stream:true`, and `stream_options.include_usage:true` on streaming
requests only. Some gateways reject unknown fields — tolerate them.

The response, streaming (`data:` SSE frames, terminated by
`data: [DONE]`): `choices[0].delta` with `content`, `reasoning_content`
(optional, becomes the thinking block), `refusal`, and `tool_calls`
deltas keyed by `index` — the first frame for an index carries `id` +
`function.name`, later frames carry `function.arguments` fragments that
concatenate into one JSON string. `finish_reason`: `stop` | `tool_calls`
| `length` (`length` maps to the probe's `truncated` verdict; an empty
response with `stop` is re-requested twice before surfacing). `usage`
object with `prompt_tokens`, `completion_tokens`, and
`prompt_tokens_details.cached_tokens` — if the backend cannot count
tokens, estimate (chars ÷ 4) and put the real `context_window` in the
profile so compaction sizes correctly. Non-streaming (the profile's
`non_streaming` option) sends `stream:false` and expects the single-JSON
equivalent. A 200 whose body is an error object is treated as an error.

**Tools are the harness's, never the endpoint's.** The gateway sees tool
schemas as data and must return `tool_calls`, not execute anything and
touch no files: project-folder confinement, MCP, and execution all live
in the Go process. A model gateway with zero file access is the correct
posture, and keeps the two projects cleanly separable.

Debugging a new endpoint against the harness: create the profile, run
**Test tool calling** (verdicts: `native`, `recovered`, `in_reasoning`,
`truncated`, `no_call`, `error`), then read the Requests tab — every
request/response body is recorded, so a mismatch is visible on both
sides. The scripted OpenAI-compatible server in `internal/guard`
tests is a minimal reference implementation of this contract.

- **The worker's context window and the tool output cap must add up.** The
  compaction threshold is the profile's context window; one turn's tool
  results land on top of it before compaction can act, and the birth
  prompt (system + schemas + intent + the bounded known-facts block)
  cannot be compacted at all. For an 8,192-token backend: window 5,500,
  role `max_tool_output_chars` 4,000 — not 7,000 + 6,000 (run 5's workers
  were born at 7,505 tokens and died on turn 2 needing 14,435).

## The dynamic tier (2026-11-22, Phase 1: the boundary before the capability)

Static finds plausible things; programs pay for proven ones. The dynamic
tier turns a finding into runtime proof, under an authority structure
that keeps the pen and the trigger in different hands:

- **The vector planner** drafts test plans from a finding (fresh
  context, agent "vector-planner"): hypotheses grounded in cited facts
  (no fabricated scenarios), steps with EXACT script text, NO-GO lines,
  and the four-tier honesty ladder — VERIFIED (runtime observation),
  DEMONSTRATED (the minimal malicious-not-malicious action on disposable
  planted assets, receipts attached — first-class, not euphemized),
  REASONED (static only), NOT_PERFORMED (declined). The highest-value
  vector is the one reachable without direct access: browser-reachable
  endpoints, HTTP listeners inside applications. Drive-by reachability
  outranks local attacker reachability.
- **The operator's approval is the gate**: plans are born DRAFT and
  move to approved/refused only through the API (the UI's Approve
  button); refused is final, requiring a re-draft. Guarded by
  TestPlanLifecycleIsOperatorOrdered, verified by mutation (allowing any
  transition fails it). Nothing in Phase 1 can execute anything - the
  executor does not exist yet.
- **The standing scope** (workspace `dynamic_scope`, operator-edited,
  default recorded in the operator's words) is echoed verbatim into
  every plan and shown in the UI: local owned machines, disposable
  accounts and isolated surfaces, no destructive behavior except on
  planted disposable assets when destruction is the mechanism, targets
  LPE/RCE/stored-XSS, drive-by class above all, no fabricated scenarios.
- **Phase 2 (2026-11-22, shipped): the courier executor.** No model in
  the loop: ExecuteProcedure runs approved steps verbatim via the platform
  shell (cmd /c on Windows), records each in `plan_runs` (exact script,
  output, exit code, duration) and as a `tool_result` event on the
  plan's synthetic thread (`plan-<id>`) — so dynamic facts citing a
  probe output machine-verify through the existing receipts path,
  unchanged. A failed step PAUSES the run (Resume continues past it;
  re-running a failed step needs an amended plan with a fresh
  signature); Abort is final. Steps time out at 180s. Guarded by
  TestExecutorIsACourier, verified by mutation: removing the
  pause-on-failure fails it.
- **Phase 3 (2026-11-22, shipped): report elevation.** The replay
  appendix export (`GET plans/{pid}/runs/export`) assembles every
  approved script with its exact output, exit and duration — the
  replayable record a program's reviewer reads. The finding report
  gains a Runtime validation section listing cited `dynamic`-source
  facts separately from static ones.
- **The living plan (2026-11-22, shipped):** plans change mid-execution,
  and the amendment model follows the work. `AmendPlan` rewrites,
  inserts and deletes PENDING steps freely; every EXECUTED step is
  immutable history (an in-order subsequence match on script and
  description — removal, modification, and reorder-before are refused,
  naming the step and pointing to the report). Each amendment
  snapshots the prior step array and its reason into the revision
  chain; the appendix renders the **Pivot chain** plus the **final
  executed sequence**. Dead ends are explained in the report, never
  deleted. Guarded by TestAmendPlanRewritesPendingTailOnly
  (the operator's a-g scenario), verified by mutation.
- **Thread kinds (2026-11-22, shipped):** the operator works three ways, and
  the thread is the unit (`threads.kind`: static | dynamic | execution,
  `threads.plan_id` binds an execution thread to its plan).
  * **static** — the planner/cases/receipts machinery, untouched.
  * **dynamic** — chat-first (`internal/engine/chat.go`): one agent per
    message, no planner, no workers, no case layer, transcript persisted on
    the thread. Fixed tool assembly, never the allowlist: the KB trio +
    `run_step` (engine: `chatTools`, guarded by TestChatToolsetIsFixed).
    The standing scope is echoed verbatim into the system prompt. The
    model profile is the workspace's `dynamic_role` (Settings; empty
    prompt falls back to the code default, profile to the lead's).
    `run_step` runs one probe script through the same file-based courier
    as the executor; the output lands as a `tool_result` event on the
    thread, so a dynamic fact quoting it EXACTLY machine-verifies through
    the existing receipts path — proven end to end against a scripted
    model in TestChatThreadRunsProbesAndVerifiesReceipts. Created from the
    sidebar's "+ Dynamic chat".
  * **execution** — the third door on the Findings page
    (`POST /findings/{fid}/thread`, engine `OpenExecutionThread`): seeded
    from the finding + its newest executable plan (approved/executing/
    completed; a draft was never signed, refused/aborted are final) in the
    system prompt every turn. `plan_emit` calls the amendment machinery —
    executed courier steps are immutable history, the pending tail is
    free, revisions chain with the reason. `run_step` mirrors every probe
    into the plan's run records with `origin: "thread"`: the run log holds
    every probe, but chat probes never BIND the amendment check (an
    amendment must not restate a chat probe; TestThreadProbesDoNotBind-
    PlanAmendments, mutation-checked). The replay appendix labels
    thread-run probes as such. "Blessed by me" is the harness as-is:
    interjection via the composer, the Stop button, armed by opening the
    thread at all.

## Building, running, and what is left

How to build, run, connect models and drive Ghidra is in
[SETUP.md](SETUP.md). What is not built, untested or proposed is in
[ROADMAP.md](ROADMAP.md): add to it rather than to this file. The live runs
that shaped the harness (models, costs, what failed) are in
[docs/field-runs.md](docs/field-runs.md).

## Testing rules for this repo

Tests exercise the real paths: the proof rule through the tool the model
calls, recovery through the real norma loop against a scripted
OpenAI-compatible server, the MCP client against a fake Streamable HTTP
server. Every guard has been checked by breaking it and watching its test fail
(the core guards: proof rule, binary_text, recovery, background tools, nil
tool list, folder confinement, breaker, MCP session retry; the SecDef and
inference guards are scripted in `scripts/mutations/`, run with
`python -I scripts/mutate.py . scripts/mutations/<file>.json`). Keep it that way: a new guard ships with a test that fails
when the guard is removed.

