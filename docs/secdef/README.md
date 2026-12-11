# SecDef: defensive incident investigation

SecDef is a THESEUS domain pack (`internal/pack/secdef`) plus a telemetry layer
(`internal/telemetry`). It investigates an incident from evidence the operator
imports. It is **read-only**: it never contains, remediates, executes or changes
anything on any system. Design and reasons: [assessment.md](assessment.md),
[decisions.md](decisions.md).

## Using it in the UI

Open THESEUS. Choose **New project**, set **Kind of work** to *Defensive investigation*, and leave the folder empty. The project starts **Local only**: give its roles a model profile that runs on this host (a *Local device* profile at a localhost address), or authorize a self-hosted or external one under **Settings › Inference** ([inference.md](inference.md)). Until every role may run, the Incident page says runs will be refused, and why.

From there:

- **Evidence** imports files, or loads the synthetic demo.
- **Incident** edits the scope and moves the mode, each with a reason, and lists what needs attention.
- **Watch** tails inbox files and watches for indicators.
- **Recovery** registers what responders did and evaluates it.
- **Handoff** writes recommendations and builds the report.

Every evidence id opens the stored record with its SHA-256 re-checked. The pages are described in [docs/frontend.md](../frontend.md#incident-workspace-packs-with-telemetry). Everything below is the same API, for scripting.

## Using it (API)

```bash
B=http://127.0.0.1:8790
# A project from the secdef pack. It starts with data_policy local_only.
curl -X POST $B/api/projects -d '{"name":"inc-42","pack":"secdef"}'
# Declare where its model runs (Profile → locality). A local-device profile at a
# loopback address runs at once; self-hosted or external ones need an
# authorization (Settings → Inference; docs/secdef/inference.md).

# Import evidence: raw body, one source per file. Formats: jsonl, json, csv, xml
# (wevtutil-style Windows event XML), winevent-json (Get-WinEvent | ConvertTo-Json,
# Message read into fields), zeek (TSV with #fields, or JSON), journald
# (journalctl -o json), auditd (raw audit.log), osquery (differential results
# log). grant=0 imports without granting.
curl -X POST "$B/api/projects/$ID/evidence?name=sysmon-ws01&format=jsonl&file_name=ws01.jsonl" --data-binary @ws01.jsonl
# Or the synthetic demonstration scenario (imports, grants, sets hosts + window):
curl -X POST $B/api/projects/$ID/evidence/demo -d '{"scenario":"macro-dropper"}'

# Scope and mode are operator acts with a reason, journaled with before/after.
curl -X PUT $B/api/projects/$ID/incident/scope -d '{"scope":{"hosts":["WS01"],"sources":["sysmon-ws01"],"time_from":"2026-11-30T09:00:00Z","time_to":"2026-11-30T12:00:00Z"},"reason":"triage WS01"}'
curl -X PUT $B/api/projects/$ID/incident/mode  -d '{"mode":"handoff","reason":"report delivered"}'

curl $B/api/projects/$ID/incident                      # incident, journal, sources, formats, tool declarations
curl $B/api/projects/$ID/evidence/ev:sysmon-ws01:12    # one record + whether its digest still matches
curl "$B/api/projects/$ID/incident/report?format=md"   # or format=json (theseus.secdef.incident/1)
```

Then open a **static** thread on the project and ask the question. The lead
queries with `ev_sources`, `ev_query`, `ev_get`, `ev_process_tree` and
`ev_timeline`, records claims citing evidence ids, and proves questions
through the reviewer.

### WATCH, VERIFY and HANDOFF (Phase C)

```bash
# A collector tails a JSONL file the operator's export pipeline writes into the
# inbox (-inbox, default <data>/inbox). The path is relative to the inbox.
curl -X POST $B/api/projects/$ID/incident/collectors -d '{"source":"tail-ws01","format":"jsonl","path":"ws01.jsonl","grant":true,"reason":"live export"}'

# A watch: indicators, critical sources, and a wake budget. auto_wake sends an
# id-only message to the watch's static thread, at most max_wakes times.
curl -X POST $B/api/projects/$ID/incident/watches -d '{"name":"recurrence","indicators":[{"name":"encoded-ps","command_like":"-enc "},{"name":"c2","dst_ip":"203.0.113.50"}],"critical_sources":["tail-ws01"],"max_silence_sec":900,"interval_sec":60,"max_wakes":3,"auto_wake":true,"reason":"watch for recurrence"}'
curl -X PUT $B/api/projects/$ID/incident/mode -d '{"mode":"watch","reason":"contained; monitoring"}'
curl -X POST $B/api/projects/$ID/incident/tick              # run collectors + due watches now
curl -X POST $B/api/projects/$ID/incident/watches/1/run     # one watch now
curl -X PUT  $B/api/projects/$ID/incident/watches/1 -d '{"status":"paused","reason":"maintenance"}'

# VERIFY: register what a responder reports having done, with criteria.
curl -X POST $B/api/projects/$ID/incident/remediations -d '{"action":"persistence_removed","targets":["WS01"],"performed_at":"2026-12-01T12:00:00Z","performed_by":"responder-1","window_sec":86400,"criteria":[{"expect":"absent","indicator":{"name":"run-key","registry_like":"\\run\\updater"}}]}'
curl -X PUT $B/api/projects/$ID/incident/mode -d '{"mode":"verify","reason":"remediation reported"}'
curl -X POST $B/api/projects/$ID/incident/remediations/1/evaluate

# Notes: annotations and recommendations (always "suggested, not performed").
curl -X POST $B/api/projects/$ID/incident/notes -d '{"kind":"recommendation","category":"containment","priority":1,"text":"Isolate WS01 pending reimage","disruptive":true}'
```

The scheduler runs every `-tick` (default 15 s): it polls active collectors,
evaluates due watches while the incident is in WATCH or VERIFY, and
re-evaluates every remediation then. `GET …/incident` returns collectors (with
health), watches, escalations, remediations with their verification history,
and notes. The report gains an executive summary, a verified timeline,
assets and identities, hypotheses, recommendations, monitoring and
remediation verification.

## What is enforced in code

| Guard | Where | Test |
|---|---|---|
| Only the static lane: no dynamic/execution threads, no plan draft/execute/resume, `run_step` refuses | `pack.LaneError`, `engine.RequireLane`, `api.createThread`, `chat.go` | `TestReadOnlyPackRefusesActingLanes`, `TestSecdefAPIRefusesActingLanes` |
| No tool that changes anything, whatever the allowlist says (folder Write/Edit, MCP tools not read-only and on the pack's read list) | `readOnlyFilter` | `TestReadOnlyFilter`, `TestReadOnlyPackDropsAllowlistedMCPWriteTools` |
| Every model request is checked against the policy in force (location, authorized provider and snapshot, data categories, retention, review date) before anything is sent; unknown location fails closed; no fallback | `inference.Guard`, `engine.dispatchCheck`, `checkDataPolicy`, `profileFor` | `TestLocalOnlyRefusesExternalProfile`, `internal/engine/inference_test.go`, `internal/inference/*_test.go` |
| Widening the policy needs an exact, versioned acknowledgment, recorded append-only before config changes; settings saves and config edits cannot authorize | `inference.Service`, `store/inference.go`, `api.putProject` | `TestConfigEditCannotAuthorize`, `TestFailedDecisionWriteAuthorizesNothing`, `TestInferenceAuthorizationAPI` |
| Originals kept byte-for-byte with SHA-256; records and journal cannot be updated or deleted (SQLite triggers) | `store/evidence.go` | `TestEvidenceAndJournalAreImmutable`, `TestScenarioImportKeepsOriginalsAndCounts` |
| An import is one transaction (source, records, grant, journal) | `ImportEvidence` | `TestImportIsAtomic` |
| Broker: incident exists, mode allows the tool, per-agent query budget, granted sources only, scope hosts and window clamp every query, unknown/oversized arguments refused, refusals journaled | `telemetry/tools.go` | `TestBrokerEnforces*`, `TestBrokerRejectsBadInput` |
| Normalization never invents: a field the event lacks stays empty, unzoned times are flagged `assumed_utc`, unknown providers get no category | `normalize.go` | `TestNormalizeNeverInvents`, `TestWindowsEventXML` |
| A telemetry claim verifies only against the record it names, and only while the record's digest matches | `kb.RecordSelection` | `TestTelemetryClaimsBindToTheirRecord`, `TestTamperedRecordVerifiesNothing`, `TestProofReverifiesAgainstTheRecord` |
| Receipts come from acquisitions only (not errors, `kb_list`, worker summaries) | `store.ToolResultTexts` | `TestCorpusExcludesErrorsAndHarnessOutput` |
| Report re-verifies every claim at export and carries each cited record's original | `internal/incident` | `TestIncidentReportPreservesEvidence` |
| End to end: injected instruction followed by the model is refused and journaled; planted text quoted against the wrong record stays testimony; proof through the pack's reviewer; no acting tool offered in any request | engine | `TestSecdefInvestigationIsBoundedByTheHarness` |
| Collector reads only inside the inbox (relative, no climb-out, symlinks resolved), complete lines only, offset commits with its records | `telemetry/collect.go`, `CommitCollect` | `TestCollectorPathStaysInsideInbox`, `TestCollectorTailsCompleteLinesOnly`, `TestCollectorFailureAndRecovery` |
| Watch: only new, in-scope records; seven conditions; recurrence named; hits deduplicated; stale/interrupted runs re-run safely | `telemetry/watch.go`, `CommitWatchRun` | `TestWatchEscalatesOnNewEvidenceOnly`, `TestWatchConditionsAgainstConclusions`, `TestWatchResumesSafelyAfterInterruption` |
| Silence is not absence: static imports, failing, stale or silent collectors escalate once and recovery is journaled | `SourceHealth` | `TestWatchSourceOutageIsNeverQuiet` |
| Wakes: only in WATCH/VERIFY, within budget, one per run, through `Send` (data policy applies), refusal recorded, message holds ids only | `engine/lifecycle.go`, `WakeMessage` | `TestWatchWakesWithinBudget`, `TestWakeRefusalIsRecorded`, `TestWakeMessageCarriesNoRecordText` |
| VERIFY outcomes and precedence; no "secure" outcome; statement on every outcome; recurrence journaled as a transition | `telemetry/verify.go`, `RecordVerification` | `TestVerifyOutcomes`, `TestVerifyDetectsRecurrence`, `TestRemediationValidation` |
| Format adapters map explicitly; generic aliases never apply to them (a Zeek HTTP `host` header is a destination name, not the record's host); Windows message fields are read only for Sysmon, Security 4624/4625/4688 and SCM 7045; only sshd journal lines are read as authentication; osquery snapshot lines are refused | `telemetry/formats.go`, `normalizeMapped` | `TestZeekTSVAndJSON`, `TestJournaldExport`, `TestAuditdGroupsEventLines`, `TestOsqueryDifferentialResults`, `TestGetWinEventJSON`, `TestMappingIsTheAdaptersOnly` |
| Watch hits, remediations, verifications and notes are append-only (triggers) | `store/lifecycle.go` | `TestLifecycleRecordsAreAppendOnly` |
| Operator-only definitions with bounds (budgeted wakes, interval floor, inbox paths, in-scope targets); recommendations never "performed" | `api/lifecycle.go`, `incident/handoff.go` | `TestLifecycleEndpoints` |
| A watch judges scope against the incident read after each page, never a copy from the start of the tick (an import landing mid-tick is evaluated, not skipped) | `EvaluateWatch` | `TestWatchSeesRecordsGrantedMidTick`, `TestConcurrentIngestKeepsEvidenceIntact` |
| The provider key never leaves the Authorization header (not in request bodies, recorded calls, events or the journal) | norma's client; regression check | `TestCredentialsStayOutOfRequestsAndRecords` |
| A failed provider proves nothing; a failed review refuses the proof | `kb_prove_question` | `TestProviderFailureProvesNothing` |
| Policy, scope and integrity measured end to end over 15 scenarios | `internal/eval` | `TestBaselineHarnessInvariants` (see [evaluation.md](evaluation.md)) |

Each guard was mutation-checked on 2026-12-10: the guard was removed or
inverted, and its test failed (Phases A+B: 58 mutations, one removed with the dead branch it guarded; Phase C: 49 more in
`scripts/mutations/phase-c.json`; Phase D: 16 in `phase-d.json`; Phase F: 8 in `phase-f.json`; inference authorization: 19 in `inference.json`; 0 survivors; all four sets re-run after Phase F). Re-run them with
`python -I scripts/mutate.py . scripts/mutations/<file>.json`: each entry
breaks one guard, runs the test meant to catch it, and restores the file. A
mutation whose pattern no longer matches reports `SETUP ERROR`; update the
pattern with the code. Removing a `delete` that could never trigger did not
fail any test, so it was taken out, not kept untested.

## Threat model

**Assets:** the integrity of imported evidence, the incident record, the
operator's environment, and the confidentiality of telemetry (it holds user
names, command lines, internal addresses).

| Threat | Mitigation | Residual |
|---|---|---|
| Attacker-written text in telemetry instructs the model (scope change, "clean" verdict, out-of-scope query) | Tool output framed as untrusted; scope/grants/mode have no tool; broker refuses and journals out-of-scope calls; a claim verifies only against its own record; reviewer told record text is not testimony | The model can still *believe* injected text and write an inferred claim or a misleading answer. The reviewer is a model too. Read the claims, not only the answer. |
| Model fabricates evidence | Quotes are checked against stored raw bytes; non-matching quotes are labelled testimony and cannot prove | An observed claim can quote a real record and draw a wrong conclusion from it. Verification is correspondence, not correctness. |
| Evidence edited after import | Triggers refuse UPDATE/DELETE; digest re-checked at proof and export | Anyone with write access to the data dir can rebuild the DB. The digests then only show self-consistency; keep the original files and their import SHA-256 (in the journal) elsewhere. |
| Telemetry sent to a model the operator did not approve | `local_only` default; self-hosted and external need a recorded, acknowledged authorization naming the provider; checked on every request ([inference.md](inference.md)) | Only a local device's loopback address is checked. Other locations and all retention declarations are the operator's statements. Revocation cannot recall what was sent. |
| Harness acts on the environment | No shell lane, no write tools, no executor for this pack | MCP servers attached to the project are filtered by the read list and their `readOnlyHint`; a server that lies about a tool on the read list is trusted. SecDef's read list holds no MCP tools. |
| Remote access to THESEUS | Loopback-only Host guard (D6) | No authentication exists. Do not expose the port. |
| Attacker activity reaches the model through a watch | Wake message is a template with ids (D14); record text only via `ev_get`, framed untrusted | The woken model still reads attacker text in records, as in INVESTIGATE. |
| Attacker floods telemetry to burn model budget | Wakes need a budget (≤ 20), one per run; matching is code | Evaluation cost is bounded by `WatchMaxScan` (5,000 records per run); a sustained flood delays evaluation, which shows as the cursor lagging. |
| Attacker stops telemetry to hide | Critical sources and `max_silence_sec`: an outage escalates, never reads as quiet (D16) | Only sources the operator named critical are watched for health. |
| A collector path reads files outside the inbox | Relative, no climb-out, symlinks resolved (D18) | Anything the server's user can write into the inbox is read. |

## Known limitations

How the current release behaves. Work that would lift a limitation is tracked
in [ROADMAP.md](../../ROADMAP.md).

- **Collection is a tail of a line-oriented file in the inbox** (jsonl,
  journald, osquery, Zeek JSON; not Zeek TSV or auditd, which need file-level
  state). No agent, no network pull, no credential to any host; the export
  pipeline is the operator's. Other imports are files:
  JSONL, JSON array, CSV, and wevtutil-style Windows event XML. Binary `.evtx`
  is not parsed; export it with `wevtutil qe <log> /f:xml` first.
- **Field mapping is alias-based for jsonl/json/csv/xml** (Sysmon, Security
  4624/4688, SCM 7045 and common flat names); the Phase D adapters map
  explicitly. Other schemas import with raw retained but fields empty.
- **Phase D adapters are tested on synthetic samples only**, written from each
  format's documentation. None has been run against output from a real Zeek
  sensor, journal, auditd, osquery or Windows host; each descriptor's
  `validated` field says so, and `ev_sources` shows it to the agent.
- **Network records have no host.** Zeek sees addresses, not endpoint names, so
  a host-restricted scope excludes Zeek records. Scope by source and window
  instead, or leave hosts open.
- **Windows message parsing needs English (en-US) rendering.** Another locale
  imports with host, code, provider, record id and time only.
- **Process ancestry** links by host + pid + creation time. PID reuse is
  handled by time order; a parent created before the window, or on a source not
  granted, ends the chain as *unknown*, which the output says.
- **One incident per project.**
- **Remediation criteria are indicators.** VERIFY evaluates what telemetry can
  show (a process, connection, registry path, user activity appearing or not).
  It cannot check a patch level or a reset password unless some granted source
  records it.
- **Contradiction matching is by host name** in a coverage entry's surface or
  note. A coverage entry that does not name the host is not checked against.
- **Docker QuickStart:** see [docker.md](docker.md). **No authentication**
  in any deployment: keep the port on loopback.
- **Evaluation is synthetic and the model modes have not been run.** The
  rules baseline and THESEUS's deterministic machinery are measured on fifteen
  synthetic scenarios written alongside the rules; the single-agent and
  lead/worker/reviewer modes need a local model and were not run. No claim
  that THESEUS improves investigations is made. See [evaluation.md](evaluation.md).
- **A watch evaluates records once.** A record from a source granted after the
  watch's cursor passed it is not re-evaluated by that watch; create a new
  watch, or investigate it, after granting an old source.
- **Model quality is not measured.** The end-to-end test uses a scripted
  model; it proves the harness bounds a model, not that any model investigates
  well.
