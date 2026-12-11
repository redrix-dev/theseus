# THESEUS — how it works, from the operator's seat

This is the repository read as a user journey: what you do, what the harness
does in response, and which file owns each step. `AGENTS.md` is the design
record (why each rule exists); this document is the map (where each rule
lives and what it produces).

The product identity is **THESEUS** in the UI; the repo, module and binary
are `theseus`.

THESEUS is the first proof of concept for **Evidence-Constrained Discovery &
Validation (ECDV)**. For current frontend surfaces, labels, and verification,
see the [frontend guide](frontend.md). The walkthrough below describes the
current implementation. API routes use `/api/projects/{id}`, with
`/assertions` for findings and `/plans` for procedures.

---

## 1. The shape of a session

```
  browser (web/src)                Go process (cmd/theseus)
  ─────────────────                ──────────────────────────────
  Settings ──────────────┐
  Tools    ──────────────┤         config.json  (profiles, connections,
  Onboarding ────────────┴──────▶   projects, roles, budgets)
                                   │
  Threads ─── POST /messages ───▶  engine.Send
    ▲                              │  static  → runLead  (objective → planner/lead
    │  SSE /stream                 │                       → workers → KB)
    │                              │  dynamic → runChat  (one agent, run_step)
    └──────── events ──────────────┤  execution→ runChat  (seeded finding+plan)
                                   │
  Knowledge ◀── GET /kb ─────────  store (SQLite deck.db)
  Findings  ◀── GET /findings ───  questions · claims · coverage · findings
  Requests  ◀── GET /calls ──────  plans · plan_runs · revisions · llm_calls
```

Everything is local: one loopback-only HTTP server (`internal/api`), one JSON
config file holding the API keys, one SQLite database holding every thread,
event, claim, finding, plan and model call, and a folder of transcripts.

---

## 2. The three doors (thread kinds)

A **thread** is the unit of work. Its `kind` decides which machinery runs.
Created from the sidebar: `+ New` (static) or `+ Dynamic chat` (dynamic); an
execution thread is opened from a finding.

| Kind | How you start it | What runs | Tools | Produces |
|---|---|---|---|---|
| `static` | `+ New`, then type an objective | An objective is created; then either the fused lead or planner→workers→main agent | The project allowlist (lead and worker), MCP, folder, KB | Questions, claims, coverage, findings |
| `dynamic` | `+ Dynamic chat` | One agent per message, no planner, no workers | Fixed: KB trio + `run_step` | Claims (source `dynamic`), coverage |
| `execution` | Findings → Open execution thread (needs an approved plan) | One agent per message, seeded with the finding + plan every turn | KB trio + `run_step` + `plan_emit` | Probe records on the plan, amended steps |

`internal/engine/engine.go` `Send` dispatches on `thread.kind`;
`internal/engine/chat.go` owns the two chat lanes; `internal/engine/dispatch.go`
and `planner.go` own the static lane's delegation.

---

## 3. The end-user workflow, step by step

### A. First run — onboarding

1. Start `theseus`. It opens `http://127.0.0.1:8790` and creates
   `%APPDATA%\theseus\` (config, `deck.db`, `transcripts/`, `spill/`).
   An old `theseus-deck` or `ghidra-deck` directory is migrated once if the new one is absent.
2. With no profile and no project, the app shows **Onboarding**
   (`web/src/views/Onboarding.tsx`): one model profile + one project folder.
3. "Open project" writes the profile (`PUT /api/profiles`) and creates the
   project (`POST /api/projects`), which defaults to GhidrAssistMCP at
   `http://127.0.0.1:8080/mcp` and the default lead/worker prompts.

*Where:* `internal/api/api.go` (`state`, `putProfiles`, `createProject`),
`internal/config/config.go` (`DefaultProject`), `internal/pack/reveng`
(the default lead/worker prompts and tool names, as pack data).

### B. Configure — Settings and Tools

Settings has four sections (`web/src/views/Settings.tsx`):

| Section | You set | Effect |
|---|---|---|
| **Project** | Name, project folder, folder write, MCP servers | Folder is the confinement root for file tools; MCP tools appear as `mcp__<name>__<tool>` |
| **Workflow** | Parallel workers, budget/run, repeat-fail limit, untrusted framing, proof review, micro workers, planner split; per-role profile, turns, minutes, tool-output cap, system prompt | Shapes one run: `Project` in `internal/config/config.go` |
| **Model profiles** | Endpoint format, base URL, model, context window, max tokens, prices, headers, session header, non-streaming, text-call recovery | `Profile`; `context_window` drives compaction, prices drive cost and budget |
| **Provider connections** | A shared endpoint + key; link profiles to it, or reuse a standalone profile's key | `Connection` + `ResolveProfile`; keys never reach the browser (`api.state` blanks them) |

**Tools** (`web/src/views/Tools.tsx`) is the allowlist editor. It lists every
tool the project can offer, grouped by source (`kb`, `folder`, `mcp:ghidra`),
with the per-tool schema cost in tokens and a running per-role total. Only
ticked tools are sent. This is the single biggest lever on cost and on weak
models.

Before trusting a profile, run **Test tool calling** in the profile editor:
`POST /api/profiles/probe` → `engine.ProbeToolCalling`
(`internal/engine/probe.go`). Verdicts: `native`, `recovered`,
`in_reasoning`, `truncated`, `no_call`, `error`.

### C. A static investigation

Type an objective in a static thread ("which functions execute raw port I/O?").
From there:

1. **An objective is created** — one per operator message (`engine.Send`). Questions and
   coverage opened during the run are stamped with that objective.
2. **The lead runs** (`runLead`). With `planner_mode` off, it is the fused lead:
   it surveys, opens questions (`kb_open_question`), reads with Ghidra tools, and
   delegates with `dispatch_worker`. With `planner_mode` on, each of up to four
   rounds is: a fresh-context **planner** call (bounded projection → questions +
   single-read intents), the engine runs the intents as parallel **workers**,
   then a small-context **main agent** proves and reports.
3. **Workers are fresh contexts.** Each gets an intent, addresses, the lead's
   context, and a bounded "already known" block (`dispatch.go`
   `knownClaimsBlock`), then the worker role's tools and turn budget. In micro
   mode the allowlist is intersected with a surgical set, turns cap at 4, and
   a one-read discipline is appended.
4. **Everything lands in the knowledge base.** Workers and the lead write
   claims (`kb_record_claim`), coverage (`kb_record_coverage`) and questions.
   Claims are project-scoped, so they persist across objectives; questions and
   coverage are objective-scoped.
5. **A question closes only through the proof path** (`kb_prove_question`). See §5.
6. **A finding is recorded** with `kb_report_finding` when the work establishes
   a security-relevant behavior; it is born `candidate` with machine-checked
   citations.

You watch this live in **Threads**: the timeline (Conversation / Evidence /
All activity), worker groups nested under their intents, and the **Run
details** pane (workers, coverage ledger, calls, cost). The composer sends the
next message; Stop cancels the run; the thread keeps its history.

### D. Dynamic hunting — chat-first

`+ Dynamic chat` is the second door: you steer every turn, nothing runs on its
own. One agent, a fixed toolset (KB trio + `run_step`), no MCP, no workers, no
objective layer. `run_step` runs one probe script (`powershell | cmd | python | sh`)
as a file through its interpreter and records the exact output as a
`tool_result` on the thread. A claim whose evidence quotes that output exactly
machine-verifies — a receipt, not the model's word. The standing scope
(`dynamic_scope`, operator-edited) is echoed verbatim into every system prompt.

### E. From finding to disclosure

The **Findings** page (`web/src/views/Findings.tsx`) is the third door and the
bounty-facing half:

```
  kb_report_finding ──▶ finding (candidate) ──▶ operator sets status
                              │
                              ├─ Report        → GET findings/{id}/report
                              │                   markdown: claims + quotes +
                              │                   repro + runtime section
                              │
                              └─ Draft plan    → vector planner (fresh context,
                                                  agent "vector-planner")
                                                  → plan stored DRAFT
                                                       │
                                     operator Approve / Refuse (API only)
                                                       │
                                              approved → Execute
                                                       │
                                       courier: no model, approved text
                                       byte-exact, 180s/step, records
                                       output + exit + duration
                                                       │
                                     exit≠0 → PAUSED (Resume past it /
                                                Abort / amend)
                                                       │
                                             completed → Run appendix
```

- **The pen and the trigger are in different hands.** The vector planner drafts
  exact scripts, hypotheses grounded in cited claims, a NO-GO list and the
  standing scope; it cannot execute. Only the operator's approve transition
  unlocks the courier.
- **The courier is a courier** (`internal/engine/executor.go`): approved text is
  written to a temp file and run by the interpreter — never re-parsed by a
  shell, so here-strings survive. Every step is recorded in `plan_runs` and as
  a `tool_result` on the plan's synthetic thread (`plan-<id>`), so a dynamic
  claim citing a probe output verifies through the same receipts path.
- **Plans are living documents.** `plan_emit` (on an execution thread) rewrites,
  inserts and deletes PENDING steps; executed steps are immutable history, and
  every amendment snapshots the prior shape and reason into the revision chain.
  The appendix renders the pivot chain and the final executed sequence.
- **A failed step pauses; it does not skip.** Resume continues past it;
  re-running it needs an amended plan with a fresh signature; Abort is final.

### F. Checking the harness itself

**Requests** (`web/src/views/Requests.tsx`) is the developer's view of the same
run: every recorded call with tokens, cost, duration, recovered-call count and
error, filterable by error/recovered, scoped to this thread or the project.
Selecting a call shows the **context breakdown** — how many tokens went to
system, tools and messages, built from the saved request itself.

**Knowledge → Claims → Inspect source** is the defining interaction: it finds
the recorded tool output that contains the claim's quote, marks the passage, and
can open the originating model request. Claim → source → request, in place.

---

## 4. What each view is for

| View | Question it answers |
|---|---|
| **Overview** | What is active, what has been established (questions/claims/coverage, verified quotes), what the latest calls consumed, newest evidence with its source |
| **Threads** | What happened, turn by turn: conversation, evidence, tool calls and results, worker groups, coverage, cost; run details side pane |
| **Knowledge** | Questions by objective with answers/repro/citations; the claims table with confidence, source, address, verified state, re-verify; the coverage ledger |
| **Findings** | What is worth disclosing, its lifecycle, its report, its validation plans and run records |
| **Requests** | Exactly what each model was sent and returned, and what it cost |
| **Tools** | Which tools each role may call and what their schemas cost per call |
| **Settings** | The endpoint, model, folder, MCP, roles, prompts and budgets behind all of it |

---

## 5. The enforcement spine (why the output can be trusted)

These are code, not prompt advice. Each is the reason a downstream artifact is
worth reading.

| Rule | Where | Behaviour |
|---|---|---|
| Claim validation | `kb.ValidateClaim` | Observed claims need evidence; code claims need an address and a `source_ref`; `reasoning` can only be inferred; a supersession needs a reason and a real change; every problem reported at once |
| Evidence verification | `kb.checkEvidence` + `kb_record_claim` | An observed claim's quote is looked up in the thread's recorded `tool_result` text and in attached text artifacts (whitespace-normalized, exact otherwise). Match → `evidence_kind` + `receipt_id`; miss → stored as **testimony**, which cannot prove |
| Proof rule | `kb.CheckProof` + `kb_prove_question` | A question closes only on an observed, proof-capable, non-assumed claim with a verified quote (and an artifact quote when the pack requires one), a `source_ref` when the pack requires one, not party to an open conflict, and whose source is not `binary_text` — text inside the binary is written by its author |
| Independent review | `engine.reviewer` + `judge` | A fresh-context call (agent `reviewer`) splits the question into parts and cites claims for each; `judge` decides in code. The model never gets a bare yes/no |
| Coverage ledger | `kb_record_coverage` | Outcomes `examined / no_issue_found / ruled_out / not_applicable / needs_follow_up`; negatives need a note; the reviewer can refuse over unexamined scope |
| Repro receipts | `kb_prove_question` `repro` | Each `observed` quote must appear in recorded tool output. One miss refuses the whole proof — this one refuses rather than downgrades |
| Findings receipts | `kb_report_finding` | Same rule as proofs; severity enumerated; summary must claim only what the claims establish; lifecycle is operator-owned |
| Plan approval gate | `store.SetPlanStatus` | `draft → approved` only via the API; agents never approve. The store refuses other transitions |
| Courier immutability | `store.AmendPlan` + `executor.go` | Executed steps are an immutable subsequence; approved text runs byte-exact; a failed step pauses |
| Guard layers | `internal/guard` | Text-call recovery, repeated-failure breaker, call recorder + dollar budget |
| Input repair | `mcpclient.Repair` | Code fences, JSON-in-a-string, numeric strings, decimal addresses → `0x…` |
| Async MCP tasks | `mcpclient.awaitTask` | Ghidra's slow tools answer `PENDING` with a task id; the wrapper polls until the result exists |
| Folder confinement | `engine.folderTools` | `Read/LS/Grep/Glob` resolve inside the project folder only |
| Local only | `api.localOnly` | Loopback Host required (DNS-rebinding), cross-origin writes refused |

---

## 6. Data model (SQLite, `internal/store/store.go`)

| Table | Holds | Scope |
|---|---|---|
| `threads` | id, project, title, kind, plan_id | project |
| `events` | the append-only timeline: run, agent, kind, payload | thread |
| `objectives` | one operator objective per static run | project |
| `questions` | open/proven, answer, condition, proof_claims, proof_policy, proof_evidence, repro | objective (legacy: 0) |
| `claims` | claim, confidence, source, address, evidence, qualifier, receipt_id, evidence_kind, supersedes, derived_from, assumed | project |
| `conflicts` | subject, claim_a, claim_b, status, resolution, reason, resolved_by | project |
| `coverage` | surface, outcome, note | objective |
| `assertions` | title, assessment, status, summary, claim_ids, repro | objective |
| `procedures` | authorization, hypotheses, steps, no_go, status, refuse_reason | assertion |
| `plan_runs` | executed script, as-run script, output, exit, duration, origin | plan |
| `plan_revisions` | prior step array + reason per amendment | plan |
| `llm_calls` | full request/response, tokens, cache reads, cost, duration, recovered | run/agent |

**Event kinds** (the Threads timeline is a rendering of these): `user`,
`objective`, `run_start`, `text`, `delta`, `thinking`, `thinking_delta`, `tool_use`,
`tool_result`, `call`, `claim`, `question`, `review`, `coverage`, `finding`,
`worker_start`, `worker_end`, `plan`, `plan_step`, `notice`, `error`,
`run_end`. `delta`/`thinking_delta` stream over SSE but are not persisted.

---

## 7. Repository map

| Path | Responsibility |
|---|---|
| `cmd/theseus` | Server entry: flags, data dir (+ legacy migration), wiring |
| `cmd/mcp-probe` | Connect to an MCP server like the harness does; print tool count and schema cost |
| `internal/config` | Profiles, connections, projects, roles; atomic JSON store. A project is built from a pack (`DefaultProject(p, …)`) and records its `Pack` id |
| `internal/pack` | The domain contract: `Pack`, `Registry`, `Provenance`, `Outcome`, `Assessment`, lane-scoped `Import`, validation, conflict rules |
| `internal/pack/reveng` | THESEUS's pack: the RE provenance, outcomes, prompts, methodology, authorization and tool sets |
| `internal/pack/packtest` | A documents pack that exists only to prove the seam (imported by tests) |
| `internal/store` | SQLite schema + migrations; threads, events, KB, findings, plans, calls |
| `internal/kb` | KB tools, validation, quote verification, proof rule, review contract, `Render`, `Report`, `Reverify`. Takes a `*pack.Pack`: the rules are code, the vocabulary is the pack's |
| `internal/guard` | Text-call recovery, repeated-failure breaker, recorder + dollar budget |
| `internal/mcpclient` | Streamable-HTTP MCP client, tool wrapping, async-task polling, input repair |
| `internal/engine` | Session construction, lead/planner/worker dispatch, chat lanes, executor, vector planner, reviewer, probe, folder confinement, event bus |
| `internal/api` | HTTP routes, SSE stream, context breakdown, loopback guard, embedded UI |
| `web/src` | React UI: `App.tsx` shell, `api.ts` typed client, `views/*`, design lab |
| `docs/` | `ecdv-vocabulary.md`, this map, `frontend.md`, `design-lab.md`, `lineage.md`, `field-runs.md`, `secdef/` |
| `AGENTS.md` | The design record and the traps found the hard way |
| `DESIGN.md`, `PRODUCT.md` | Visual direction; users, purpose, principles |

---

## 8. Where to look when…

| Symptom | First stop |
|---|---|
| A model "can't call tools" | Settings → Test tool calling → `Requests` for the recorded body |
| Workers die at turn 2–3 | `Requests` breakdown: profile context window, tool-output cap, micro mode |
| A question won't close | Knowledge → the question's cited claims: observed? evidence? verified? `binary_text`? reviewer's missing line in the timeline |
| A claim is testimony (no verified quote) | Knowledge → Claims → Re-verify quotes; then Inspect source for what was actually recorded, or attach the artifact and quote it |
| A plan won't execute | Findings: status must be `approved`; a draft was never signed, refused/aborted are final |
| A run costs more than billed | Settings → model prices, especially cache-read; `Requests` for cached tokens |
| The UI is blank | Check `/api/state` — nil Go slices are normalized on both sides (`api.state()`), and an error boundary shows a render crash |
| An MCP tool returns PENDING | It shouldn't: `mcpclient.awaitTask` polls; check the tool name is not in an allowlist by mistake |
