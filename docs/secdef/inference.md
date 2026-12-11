# Inference authorization and data governance

Which model may receive a project's data, who decided that, and what was
sent. This page covers the architecture, where the policy is enforced, what
the data categories mean and what they do not, how acknowledgment works,
config behaviour, retention declarations, the audit records, migration and
the limits. The decisions are D23–D29 in [decisions.md](decisions.md).

## The model

**Execution location** is the operator's declaration on a model profile
(`locality` in config.json, "Where this model runs" in Settings):

| Location | Meaning | Checked by THESEUS |
|---|---|---|
| `local` | On this THESEUS host | Yes: the endpoint must be `localhost` or a loopback IP literal, and the connection's peer must be loopback at dial time |
| `self_hosted` | Infrastructure the operator controls, off this host | No |
| `external` | A third party's service | No |
| `""` (unknown) | Not declared | Refused by every policy |

A location is never inferred from a model or provider name.

**Policies (presets)**, ordered narrowest first:

| Preset | Permits |
|---|---|
| `local_only` (Local only, the default for secdef) | `local` profiles only |
| `approved_infrastructure` (Approved infrastructure) | also `self_hosted` profiles named in the authorization |
| `approved_external` (Approved external providers) | also `external` profiles named in the authorization |

`""` is **Unrestricted (legacy)**. It exists only for packs that declare no
data policy (reveng), so existing reverse-engineering projects keep working
unchanged. A secdef project whose stored policy is `""` is treated as
`local_only`.

**The policy in force** is computed per request, never stored:

```
effective = min(requested in config.json, latest recorded authorization, deployment ceiling)
```

- *Requested* is `data_policy` plus `inference` (providers, categories,
  retention requirement) in config.json.
- *Authorization* is the newest non-rejected row in `inference_decisions`
  (in `deck.db`). With none, the grant is local only.
- *Ceiling* is the `-inference-ceiling` flag (unset means no ceiling beyond
  the project's own).

Providers and categories intersect the same way. A request wider than the
grant shows as **Authorization required** and runs under the grant until an
authorization is recorded.

## Where it is enforced

Every model request goes through one constructor, `engine.buildProvider`,
which refuses to build without a check function. The HTTP client it builds is
`inference.Client(&inference.Guard{...})`:

1. **At dispatch, on every attempt** (`inference.Guard.RoundTrip`). Before
   any byte is sent, `engine.dispatchCheck` re-reads config.json and the
   latest decision and runs `inference.Evaluate` for this profile, role and
   destination URL. A denial returns `inference.DeniedError` and sends
   nothing. Because the check runs per HTTP attempt, it covers norma's
   retries, compaction requests, the reviewer, the planner, the vector
   planner, workers, chat, and lifecycle wakes. It also covers a revocation
   that lands while a run is in progress: the next request is refused.
2. **At Send, before a run starts** (`engine.checkDataPolicy`). It evaluates
   every role the run will use (lead, reviewer if review is on, worker; chat
   for dynamic and execution threads) and refuses the whole run up front, so
   an operator sees one clear refusal instead of a run that dies on its first
   request.
3. **At profile resolution** (`engine.profileFor` → `authorizeProfile`).
   Fallback never widens: a role whose own profile is refused is refused. It
   is not silently moved to another profile.
4. **In the transport** (`inference.Transport`). No proxy, including
   environment proxies, because a proxy would be an unauthorized
   intermediary. Keep-alives are off, so every request dials, and redirects
   are refused, so an authorized endpoint cannot forward the request
   elsewhere. A `local` profile's connection must have a loopback peer.
5. **The tool-calling probe** (`engine.Probe`) sends only a fixed synthetic
   prompt with no project data. Its check confirms only that the destination
   is the profile's own endpoint.

`Evaluate` checks the following, in this order:

1. The endpoint is present.
2. The destination is the endpoint's origin.
3. The location is allowed by the effective preset (unknown fails closed;
   `local` must be loopback).
4. The profile is among the authorized providers.
5. Its current endpoint, model, location and declarations match the snapshot
   taken at authorization (`inference.Changes`).
6. Every data category the role may carry is permitted.
7. A retention requirement is met.
8. The declared review-by date has not passed.

## Data categories

The 14 categories (`inference.Categories`) name what project information may
leave this host. These include raw telemetry, original evidence records,
normalized evidence, evidence excerpts, findings, derived summaries,
conversation history, instructions, host and network identifiers, identity
information, artifact contents, tool results, knowledge-base content, and
reports.

**THESEUS does not inspect request contents and does not redact.** Categories
are a conservative upper bound per role (`inference.CategoriesFor`):

- The lead, workers and chat may carry any of them, because they read tool
  output and evidence directly.
- The reviewer, planner and vector planner see bounded projections:
  knowledge-base content, quotes, findings, summaries, instructions, and the
  identifiers that appear in them.
- The probe carries none.

A role is refused unless *every* category it may carry is permitted.
Permitting "findings" but not "tool results" therefore blocks the lead from
that provider while it can still allow the reviewer. A narrower set never
means the data was sanitized.

## Acknowledgment

Any change that permits more than the current grant requires the operator to
acknowledge a warning (`inference.ExternalWarning` "external-v1",
`inference.NetworkWarning` "network-v1"). A change counts as wider if it:

- moves to a wider preset;
- adds a provider;
- adds a category;
- relaxes the retention requirement;
- re-authorizes a provider whose endpoint, model, location or declarations
  changed.

The acknowledgment must match the warning's sentence and version exactly. In
the UI the checkbox starts unticked, and the authorize button stays disabled
until it is ticked. On the command line the sentence is passed verbatim with
`-acknowledge`. A wrong or missing acknowledgment is recorded as a `rejected`
decision and authorizes nothing.

A narrower change (a restriction or revocation) needs no acknowledgment and
applies on the next request.

The decision is recorded **before** config.json is changed. If the record
cannot be written, nothing changes (`TestFailedDecisionWriteAuthorizesNothing`).

## Config behaviour

- `PUT /api/projects/{id}` (the Settings save) ignores incoming `data_policy`
  and `inference`. Only the authorization endpoints change them.
- Editing config.json by hand can only **tighten** what runs: a wider request
  stays pending until a decision exists in `deck.db`.
- Copying config.json to another deployment carries no authorization, because
  the grant lives in that deployment's database
  (`TestCopiedConfigCarriesNoAuthorization`).
- To authorize a hand-edited request without the UI, run:

  ```
  theseus -data <dir> -authorize-inference <project id> -acknowledge "<sentence>" [-justification "..."]
  ```

  Without `-acknowledge`, the command prints the warning and the required
  sentence, then exits 2. `-revoke-inference <id>` returns a project to local
  only.

## Retention and compliance declarations

A profile's `declarations` cover:

- retention: zero, limited, standard, contractual, or unspecified;
- retention period in days;
- training use;
- processing region;
- contract or approval reference;
- account;
- notes;
- a review-by date.

They are shown everywhere with "operator declared". **None is verified.**
THESEUS cannot know a provider's retention, training use or region. A
retention requirement on a policy admits only providers whose *declaration*
matches, and an unspecified declaration never qualifies. Changing a
declaration ends that profile's authorization until it is renewed, because
the authorization was given against the old statement. After the review-by
date the profile is refused.

## Audit records

Both tables are append-only (SQLite triggers refuse UPDATE and DELETE) and
hold no API keys, headers or request content.

**`inference_decisions`** records every authorization, restriction,
revocation and rejected attempt. Each row holds:

- the decision id (`inf-<hex>`), project, time and kind;
- the previous and new revision, and the previous and new policy;
- the provider snapshots (profile, model, endpoint, location, declarations);
- the warning kind and version acknowledged, and the justification;
- for a rejection, the reason;
- the actor (`local-operator`, kind `unauthenticated_local_operator`, and
  the origin: `ui`, `config` or `cli`).

When the project has an incident, the same transaction adds an
`inference_policy` entry to the incident journal.

**`inference_dispatches`** records every attempt to reach a model. Each row
holds:

- project, thread, run, agent and role;
- profile, model, location and destination origin;
- the categories the role may carry;
- the preset and revision in force;
- the outcome: `transmitted`, `provider_failure` or `denied`, with the
  reason.

This is separate from `llm_calls`, which is deleted with its thread.
`transmitted` means the request left; it is not evidence of how the provider
handled it.

The API exposes both: `GET /api/projects/{id}/inference` (status, decisions,
providers, categories, warnings) and `GET .../inference/activity`.

## Migration

- **Profiles marked `local` that point at a LAN or remote address are now
  refused.** Declare them `self_hosted` and authorize them under Approved
  infrastructure.
- **In Docker, a model on the Docker host** (`host.docker.internal`) is not
  loopback from inside the container. Declare it `self_hosted` and authorize
  it.
- Profiles with no locality were "external" before and are **unknown** now,
  which is refused until a location is declared. External profiles in a
  `local_only` project were refused before and still are.
- Existing secdef projects stay local only. Existing reveng projects stay
  Unrestricted (legacy).
- The tables are created on first start; no data is rewritten.

## Limitations

- **The actor is an unauthenticated local operator.** There is no login. The
  capability boundary (`inference.Capability`, `inference_policy.manage`) is
  checked on every administrative call, but every local caller holds it.
  Real RBAC needs authentication first; the hook is `inference.Actor`.
- **norma retries a denied request.** Each retry is checked and refused
  again, so nothing is sent, but a run that is denied mid-flight takes a few
  seconds of backoff to stop.
- **No proxy support.** Environments that require an HTTP proxy for outbound
  traffic cannot reach self-hosted or external models.
- **Locations other than `local`, and all declarations, are statements.**
  Authorization records that the operator accepted the risk for a named
  endpoint; it does not make the provider trustworthy.
- **Revocation cannot recall information already sent.**
- **Categories are per role, not per request.** See above.
