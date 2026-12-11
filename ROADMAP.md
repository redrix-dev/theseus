# Roadmap

The one place for what THESEUS does not do yet, what has not been tested, and
what is being considered. Nothing here is a commitment or a date. Other
documents describe how the current code behaves and link here for anything
that may change. When an item ships, move it into the docs that describe it
and delete it from this file.

Status words: **Open** (not started), **Partial** (some of it exists),
**Untested** (built, but not run against the real thing), **Not run** (the
harness exists, the measurement does not).

## Evidence and the method

| Item | Status | Notes |
|---|---|---|
| Non-text evidence: binary ranges, typed measurements, image regions | Open | Only a text quote has a comparator. Each kind needs a specified selector and comparator before the schema admits it. |
| Mechanism granularity | Open | Independence groups claims by provenance id. Two versions of one tool count as one mechanism; no tool build identity is recorded. |
| Proposition identity and condition compatibility | Open | Conflicts are recorded explicitly, and current claims group by locator or exact text. There is no proposition or condition algebra. That is a method decision first. |
| Retest lifecycle | Open | Re-run a question's reproduction against a patched build and record a verdict. |
| Folding old worker transcripts out of the lead's context | Open | Run 3's lead peaked at 55k input tokens. Measure with the Requests breakdown before building. |
| Tool selection by relevance per turn | Open | Per-role allowlists cover it today. |
| Legacy SSE MCP transport (`/sse`) | Open | Streamable HTTP only. |
| Refusal-posture probe for candidate models | Open | A probe that sends a few prompts to see when a candidate model refuses, run before choosing it. |
| Reverse-engineering test set with checkable answers | Open | Fixed binaries and known answers, to compare models. |

## SecDef

| Item | Status | Notes |
|---|---|---|
| Format adapters against real sources (Zeek, journald, auditd, osquery, Windows) | Untested | Written from each format's documentation and tested on synthetic samples. Each source's `validated` field says so. |
| Live collection (Wazuh, SIEM APIs, osquery distributed queries) | Open | No instance to validate against. Collection is a tail of files in the inbox. |
| Binary `.evtx` parsing | Open | Export with `wevtutil qe <log> /f:xml` first. |
| Windows event messages in locales other than en-US | Open | Other locales import with host, code, provider, record id and time only. |
| Zeek TSV and auditd tailing | Open | They need file-level state; they import as files. |
| More than one incident per project | Open | |
| Re-evaluating old records when a source is granted later | Open | A watch evaluates each record once. Create a new watch after granting an old source. |
| Model evaluation: single agent vs. lead, worker and reviewer, repeated | Not run | The harness is built and tested against a scripted model. No improvement claim is made until it runs on a real local model. |
| Small local workers with selective escalation | Not run | Needs a local model. Run `theseus-eval -modes theseus` with a worker profile on a small model. |
| Docker on Docker Desktop and arm64 | Untested | Built and run on Debian x86_64 only. |

## Inference governance

| Item | Status | Notes |
|---|---|---|
| Authentication and role-based access | Open | Every local caller is the same unauthenticated operator. The capability check (`inference_policy.manage`) is in place for when accounts exist. |
| Outbound HTTP proxy support | Open | Inference refuses proxies, because a proxy is an unauthorized intermediary. A proxy would have to become something the operator authorizes. |
| Stopping a denied request without retry backoff | Open | The runtime (norma) retries a refused request. Each retry is refused, so nothing is sent, but the run takes a few seconds to stop. |
| Per-request content classification | Open | Categories bound each role and nothing is redacted. A content classifier would need to be code, not a model. |

## Releases and engineering

| Item | Status | Notes |
|---|---|---|
| Continuous integration | Partial | `.github/workflows/ci.yml` runs vet, format, Go tests and the UI build on every push. Mutation runs are still manual. |
| Versioning | Open | Proposal: semantic versioning from `v0.1.0`, tagged on `main`. Stay on 0.x while stored formats (config.json, the database schema, the API) can still change between minor versions. Add a changelog alongside the first tag. |
| Release binaries | Open | Proposal: on a tag, CI builds Windows, Linux and macOS binaries with `-licenses` built in and attaches them with checksums. |
| Reproducible `web/dist` check | Open | CI should fail when `web/dist` does not match `web/src`. It needs a byte-identical build across machines, which has not been verified. |
