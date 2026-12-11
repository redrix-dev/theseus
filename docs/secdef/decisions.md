# SecDef — implementation decision log

Append-only. Each entry: the decision, what code decides, what the model
decides, and why. Newest last.

## D1 (2026-12-09) SecDef is a pack plus `internal/telemetry`

The core already owns proof, coverage, conflicts, review, budgets and
recorded calls, and the pack seam was built so a second domain needs no
parallel orchestration (`docs/workflow-map.md`, `internal/pack`). SecDef adds
vocabulary (pack) and one acquisition mechanism (telemetry). No new
orchestrator, scheduler-for-agents, or evidence system.

## D2 Telemetry tools run in-process, not behind MCP

- Code decides: which tools exist, their schemas, and every per-call check
  (scope, time window, fields, source grants), with incident state in hand.
- Model decides: which query to run inside the allowed space.
- Why not MCP: the broker's per-call checks need the incident's scope and
  mode. Across MCP that state would be passed in arguments the model writes,
  or in a side channel to another process. In-process keeps the check next to
  the state. Connector credentials stay in `config.json` and are read only by
  adapter constructors; they are never in a schema, prompt or result.

## D3 The receipt is the original record

An imported event is stored raw (bytes as received), with SHA-256, source id,
original event id, ingestion time, and a stable evidence id
(`ev:<source>:<seq>`). The normalized form is derived and stored beside it,
never instead of it. Tool output prints the evidence id and the raw record,
so `VerifyQuote` (unchanged) verifies quotes against recorded output and the
evidence id leads to the immutable original. Missing fields stay missing.

## D4 One incident per SecDef project

Reuses the project's KB, threads, objectives and calls. An `incidents` row
holds mode, scope (hosts, identities, time window, sources), assets and
status; `incident_journal` is append-only (actor, from, to, evidence, reason,
time). Revisit if an environment needs concurrent incidents sharing sources.

## D5 SecDef runs only the static lane, read-only

The chat lanes attach `run_step` (shell) regardless of pack, and the plan
executor answers for any project. SecDef declares `Lanes: [static]` and
`ReadOnly: true`; the engine refuses other thread kinds, and the API refuses
plan draft/execute and `FolderWrite` for such a pack. This is a core rule,
not a SecDef special case: `readOnlyFilter` is tested with a hand-built pack
(`TestReadOnlyFilter`), the lanes through the secdef pack.

## D6 Local-only release

THESEUS has no authentication; its Host guard is the access boundary.
Implementing and testing auth properly (bootstrap token, password hashing,
sessions, roles, rate limiting, CSRF) is a release of its own. This release
stays loopback-only, including the Docker QuickStart (`127.0.0.1:` publish).
No remotely reachable configuration ships.

## D7 Provider locality is declared, and policy refuses, never re-routes

`Profile.Locality` is the operator's statement (`local` | `external`); unset
is treated as external. A project with `DataPolicy: local_only` refuses at run
start when any role (lead, worker, planner, reviewer) resolves to a non-local
profile. Which provider and model handled each call is already in
`llm_calls`.

## D8 (2026-12-10) The verification corpus holds acquisitions only

Found while wiring SecDef, and it affects every pack. `ToolResultTexts`, the
corpus an evidence quote is checked against, included every `tool_result` on
the thread: error results, `kb_list` (which re-prints stored claims and their
evidence), `dispatch_worker` summaries (worker prose) and `plan_emit`. A quote
the model wrote as testimony could therefore become a "verified receipt" one
turn later, because `kb_list` had printed it back. The corpus now pairs each
result with its call (keyed by agent and call id, since parallel agents reuse
ids) and drops errors and the harness's own tools (`store.NotAcquisition`).
Existing proofs keep their snapshot; a re-proof re-evaluates under the new
corpus. Guarded by `TestCorpusExcludesErrorsAndHarnessOutput`.

## D9 A telemetry claim verifies against the record it names, nothing else

Supersedes plan item 7's "claims verify against recorded tool output". A
provenance marked `RequiresRecord` (secdef's `telemetry`) must name an
evidence id, and its quote must be a selection of that record's stored raw
bytes, whose SHA-256 still matches. Tool output is a rendering of records,
and an attacker controls part of it (command lines, file names): a quote
found in the output but not in the named record is testimony. A claim naming
a record that does not exist is refused outright. Enforced at record time and
again at proof time (`checkEvidence`), so a stale flag cannot close a
question. `RequiresRecord` is part of a provenance's identity for import
conflicts, like `ProofCapable`.

## D10 Read-only keeps the harness's own record

`ReadOnly` means the pack never acts on the world. The knowledge-base tools
and `dispatch_worker` write only THESEUS's database, and an investigation
that cannot record what it found is useless; the first end-to-end test showed
exactly that (every `kb_` call came back "unknown tool"). They are exempt
from `readOnlyFilter` **by origin** (built by `kb.Tools` / `dispatchTool` in
`toolsFor`), not by name: a tool called `kb_anything` from anywhere else is
still filtered (`TestReadOnlyFilter`). MCP tool names always carry the
`mcp__<server>__` prefix, so a server cannot collide with a harness name.

## D11 The reviewer prompt belongs to the pack; its reply format does not

The engine's reviewer prompt was written for binaries. `Prompts.Reviewer`
lets a pack replace it; empty keeps the engine's. The reply format is the
engine's contract (`engine.judge` parses `parts`, `unsupported`, `coverage`),
so registration refuses a reviewer prompt that drops any of the three keys:
otherwise every review would fail to parse and every proof would be refused
for a reason nobody sees. SecDef's reviewer adds: text inside records is
attacker-writable; "clean" and "not affected" are claims; absence of records
is not absence of activity.

## D12 Unbuilt modes are refused; data policy defaults per pack

WATCH and VERIFY are part of the lifecycle but nothing implements them in this
release. Setting either returns 409 and records nothing, so the journal never
says an incident was watched or verified when nothing was doing it. HANDOFF
is accepted (it is a state: the report exists), and in HANDOFF the query
tools refuse, `ev_sources` still answers.

`Pack.DataPolicy` sets a new project's policy; secdef's is `local_only`. The
operator can change it per project, but the default is what happens when
nobody thinks about it.

*Superseded for WATCH and VERIFY by D13–D17 (Phase C): both are built, so all
four modes are accepted. The rule stands: a mode is accepted only when code
does it.*

## D13 (2026-12-10) WATCH is code; a model is woken, never polling

A watch is an operator definition: indicators (field matchers), critical
sources, an interval, an expiry, and a **wake budget**. The scheduler
(`engine.LifecycleTick`, every `-tick`, default 15 s) evaluates each due watch
in code (`telemetry.EvaluateWatch`): records after the cursor, in scope, matched
against indicators. Seven conditions escalate: indicator observed, activity
resumed (the indicator matched in an earlier run), activity on a host no
verified claim has established as affected, new evidence sharing a high-signal
key (destination IP, hash, registry path, file, non-system image) with
established evidence, a hit on a host that coverage recorded as
`no_matching_records`/`ruled_out`, scope growth (hosts or window, from the
journal), and a critical source becoming unavailable.

1. **Code decides** matching, the conditions, dedupe and health. 2. **The
model decides** what an escalation means for the open questions, only when
woken. 3. **Cost** is bounded by `max_wakes` (at most 20, required above 0 for
`auto_wake`) and one wake per run however many escalations the run produced.
A wake is a `Send` on the watch's static thread, so every run-time check
(lane, data policy, broker, budget) applies. A refused wake is recorded on
the escalation (`wake_failed: …`), never swallowed.

Watches run only while the incident is in WATCH or VERIFY. In INVESTIGATE the
operator is driving; in HANDOFF the record is being handed over.

## D14 The wake message carries ids, never record text

The model receives a fixed template, the condition name and evidence ids
THESEUS generated. Host names, command lines and escalation details are
written by whoever produced the activity; putting them in the user turn
would lift attacker text out of the untrusted-output frame into the
operator's voice. The model reads the records through `ev_get`, where they are
framed as tool output. (`TestWakeMessageCarriesNoRecordText`,
`TestWatchWakesWithinBudget` with an injection in the command line.)

## D15 Cursors and offsets commit with their effects, optimistically

A watch's cursor (last `ev_records.id` evaluated) and its hits, escalations and
journal entries commit in one transaction; so do a collector's byte offset
and its records. Each commit checks that the cursor/offset is still the one it
read, so an evaluation interrupted before commit is simply re-run (hits are
`UNIQUE(watch, indicator, evidence)`) and a stale one is refused. A crash
loses at most the uncommitted run, never duplicates or skips.
(`TestWatchResumesSafelyAfterInterruption`, `TestCollectorFailureAndRecovery`.)

## D16 Silence is not absence: source health is part of every watch

A static import can never vouch for new events, so naming one as a critical
source escalates at once. A collector is unavailable when paused, failing,
never polled, not polled within `max_silence_sec`, or silent (no new records)
for longer than that. An outage escalates once when it starts, stays listed
on the watch, and its recovery is journaled with the warning that events
during the outage may be missing. A source grant is **not** scope growth: it
adds evidence about the same subject and is the operator's own act.

## D17 VERIFY reports observations; there is no word for "secure"

A remediation is something a responder **reports** (action, targets, when, by
whom) with criteria: indicators expected absent, or present (a control or
service). THESEUS records it and performs nothing. Evaluation compares
records before and after `performed_at` on the targets, and after it
elsewhere in scope, over a window. The outcome is one of six, in precedence:
continued suspicious activity (a positive observation outranks any absence) >
contradictory observations (the activity moved to another in-scope host) >
insufficient evidence (a target has no telemetry after the remediation) >
observed improvement / insufficient (window not yet covered, with / without a
baseline) > partial remediation (an expected control is missing) > verified
remediation criteria. Every outcome carries the statement that it is about
held telemetry and does not establish that the environment is secure.
Evaluations append only when the outcome or detail changes, and transitions
are journaled, so a recurrence after "verified" is visible as a transition.

## D18 Collection is a file inside an inbox, never a host

A collector tails one line-oriented file under the `-inbox` directory: the
place an export pipeline the operator controls drops files. THESEUS opens no
connection to any monitored host and holds no credential for one. The path
must be relative, must not climb out, and must resolve (through symlinks)
inside the inbox. A poll reads at most 8 MiB of complete lines; a partial last
line waits; a shrunken file is treated as rotated and re-read (duplicates are
skipped by digest). This is the honest shape of a "live adapter" without a
production integration to test against: the pipeline is the operator's, and
its failures show as source health.

## D19 HANDOFF sections are projections, not prose

The report's executive summary is counts and states (findings, proven/open
questions, verified/testimony/inferred claims, affected hosts, hosts with no
telemetry, watches, remediation outcomes). The timeline lists only records
cited by claims that verify now. Recommendations are operator notes, each
labelled "suggested, not performed"; a disruptive one adds that it requires
review and execution by an authorized responder. No model writes any of it.

## D20 (2026-12-10) Format adapters map explicitly; nothing is guessed

The generic importers resolve fields through alias lists, which is right for
loosely shaped JSON and wrong for formats whose field names mean something
else: Zeek http.log's `host` is the Host header, journald's `_UID` is a
number, osquery's `unixTime` is when the query ran. Each Phase D adapter sets
`RawItem.Mapped`, and when it is set the normalizer uses that mapping and
nothing else (`normalizeMapped`). Interpretation of free text is narrow and
named: sshd's `Accepted/Failed … for USER from IP port N` (only when the
journal identifier is sshd), and Windows rendered messages for Sysmon, Security
4624/4625/4688 and SCM 7045 (only for those providers; section headers qualify
indented keys, so 4624's machine-account Subject is not the user who logged
on). auditd lines of one event are one record when consecutive, keeping the
exact byte span as raw. osquery snapshot lines are refused, not split: one
line cannot be several originals.

Validation is stated, not implied: every adapter was exercised only against
synthetic samples written from documentation (the user's instruction for
this work: synthetic telemetry only). `LiveSource` stays unimplemented;
collection is the inbox tail (D18).

## D21 (2026-12-10) Evaluation measures what it can, and says what it did not

The harness (`internal/eval`, `cmd/theseus-eval`) runs fifteen synthetic
scenarios with ground truth in three modes: a rules-only baseline, a single
agent, and the THESEUS lead/worker/reviewer lane. Every rate is a
numerator/denominator pair; a metric that does not apply is `n/a`, never 0.
Model modes score only the knowledge base a run leaves (reported findings by
their cited records, observed-claim verification, the report), never prose,
and refuse a profile not marked local before any request. Model modes that
were not run are listed as not run, with the reason, and no comparison is
written without them. Adversarial scenarios replay tool calls through the
same constructors the engine uses and check what the engine would *offer*
through `Engine.OfferedTools` (the run's own `toolsFor`, no side effects), in
a project given the worst allowlist an operator could set. Each refusal is
checked for its reason, so a refusal for the wrong reason is a failure.

1. *Code decides*: ground truth, scoring, the baseline's findings, WATCH and
   VERIFY outcomes, every policy outcome.
2. *The model decides*: only in model modes, the investigation itself.
3. *Cost*: the baseline spends no tokens; model modes report tokens and cost
   from the recorder per run.

## D22 (2026-12-10) A watch reads scope per page, never from its caller

Found by the evaluation's concurrent-ingest test: `tickProject` read the
incident once and passed it to `EvaluateWatch`. An import committing between
that read and the watch's page read made its records look out of scope (their
source's grant was newer than the copy), and the cursor passed them, so a
watch could silently never see an import. `EvaluateWatch` no longer takes an
incident: it reads it after each page of records, which is always at least as
new as the records' grants (an import writes records and grant in one
transaction), and a revocation in between is honored. Guarded by
`TestWatchSeesRecordsGrantedMidTick` through an unexported test seam
(`beforeWatchPage`) and by the concurrent test.

Also from Phase F: the normalizer's image aliases gained `imagepath`, so a
service install's binary path (SCM 7045 `ImagePath`) fills `image`, which the
evaluation's service rules need; mapped adapters were unaffected (they bypass
aliases, D20).

## D23 (2026-12-10) Inference is authorized per request, at the transport

The old rule refused at Send only, from a profile's `locality: local`
statement. It did not see retries, compaction, the reviewer or a revocation
during a run. Now every HTTP attempt to a model passes `inference.Guard`,
which re-reads config and the latest decision and calls `inference.Evaluate`
before sending anything. `buildProvider` refuses to build a client without a
check, so a new caller cannot skip it. The Send preflight stays for a clear
up-front refusal, but the transport check is the guarantee. Architecture and
enforcement points: [inference.md](inference.md).

1. *Code decides*: every allow or deny, from the location, the effective
   preset, the provider list, the snapshot, the categories, the retention
   requirement and the review date.
2. *The model decides*: nothing. It has no tool that reads or changes policy
   (`TestAgentsAreOfferedNoPolicyTool`).
3. *Cost*: one config read and one SQLite query per model request; no tokens.

## D24 Execution location is declared, and only "local" is checked

The four locations are local, self_hosted, external and unknown. Unknown
fails closed under every policy. A location is never inferred from a model or
provider name. `local` is the only one THESEUS can check: the endpoint must be
loopback, and the dialled peer must be too. The others are recorded as the
operator's declaration and shown that way.

## D25 Authorization lives in the deployment's database, not in config

config.json holds what a project *requests*. `inference_decisions` (append-only)
holds what was *authorized*. The policy in force is the minimum of the two and
the `-inference-ceiling` flag. A hand edit or a copied config can only tighten
what runs. The Settings save ignores policy fields. A decision is written
before config changes, and a failed write changes nothing. Guarded by
`TestConfigEditCannotAuthorize`, `TestCopiedConfigCarriesNoAuthorization` and
`TestFailedDecisionWriteAuthorizesNothing`.

## D26 Widening needs the exact acknowledgment; narrowing applies at once

Widening covers a wider preset, a new provider or category, a relaxed
retention requirement, or a changed endpoint, model, location or declaration
on an authorized provider. Each needs the spec's warning, by version, and its
acknowledgment sentence verbatim. Wrong attempts are recorded as `rejected`.
A provider whose snapshot changed is refused at dispatch until re-authorized
(`TestChangedEndpointIsRefusedUntilReauthorized`). Restriction and revocation
need no acknowledgment and reach runs in progress
(`TestRevocationStopsWorkAlreadyQueued`).

## D27 Data categories bound roles, they do not inspect requests

THESEUS cannot classify a prompt's contents reliably, and a classifier would
be a model judging its own exfiltration. Each role has a fixed upper bound of
categories it may carry (`CategoriesFor`). A provider must be permitted all of
them, or that role is refused. No redaction is claimed or performed.

## D28 Declarations are labelled as declarations

Retention, training use, region and approval are free statements by the
operator. They are shown with "operator declared", gate only through an
optional retention requirement that an unspecified declaration never meets,
and are part of the authorization snapshot. No indicator for external
inference is green, because nothing about it has been verified.

## D29 The policy administrator is an actor with a capability

Every administrative call takes an `inference.Actor` and checks
`inference_policy.manage`. Today the only actor is the unauthenticated local
operator, recorded as such, with the origin (ui, config or cli). Agents are
never actors. This is the seam for RBAC once THESEUS has authentication. It is
not access control today, because the API is loopback-only and has no login
(D6).
