# THESEUS frontend

**THESEUS** is the first ECDV proof of concept. **Evidence-Constrained Discovery & Validation** names the underlying methodology. **Reverse engineering** is the domain of the bundled pack. Use the product name in the app shell and the methodology name when describing its reusable mechanisms.

## Working surfaces

| View | Operator job |
|---|---|
| Overview | Read the latest Objective and open specific review items. **Needs review** links to open Questions, observed Claims with unverified quotes, and draft validation plans. Recent threads and latest evidence sit alongside the review list, with project totals and model usage below. |
| Threads | Read or continue the conversation, filter transcript events, and inspect worker activity and coverage in Run details. |
| Knowledge | Select a Question, Claim, or Coverage record to read it in the inspector. Open **Proof trace** to follow a recorded answer to its cited claims and proof-time sources, or inspect the checks that refused the last recorded attempt. Shared receipt IDs converge on one node. At narrow widths, the trace uses stacked stages with relationship labels. Older refusals retain their text. |
| Findings | Review the reverse-engineering pack’s disclosure records, their severity, validation plans, report exports, and submission metadata. |
| Requests | Compare model calls within a thread or across the project. Inspect context, recorded request and response, errors, timing, token usage, and cost. |
| Tools and Settings | Configure project tool access, role assignments, and shared model profiles and provider connections. A profile records **where the model runs** (local device, self-hosted, external, unknown) and its retention and compliance declarations. Settings › **Inference** shows the policy in force, decision history and recent model requests, and is the only place to widen or revoke it (`views/InferenceAuthorization.tsx`). Every project page shows the policy label in the page head (never green for external) and, under external authorization, the disclosure banner. New projects choose a **kind of work** (domain pack). |

## Incident workspace (packs with telemetry)

A project whose pack declares `ev_query` (today: `secdef`) gets these pages in place of Overview and Findings. The pages live in [views/incident](../web/src/views/incident). Their API client and vocabulary are in [incident.ts](../web/src/incident.ts). The server tells the UI which pack each project uses through `state.pack_views`.

| Page | Operator job |
|---|---|
| Incident | A rail shows the four modes (Investigate, Watch, Hand off, Verify). Clicking a mode opens a change form that requires a reason. **Needs attention** is computed in [attention.ts](../web/src/views/incident/attention.ts) from the incident record alone: refused runs, hosts with no records, rejections, new escalations, unhealthy collectors, records a watch skipped for scope, and remediations without a clean outcome. Each item carries one action. Beside it sit the scope (edited only here, with a reason), the totals and the latest journal entries. |
| Evidence | The sources table shows records, duplicates, time covered, gaps and grants. **Add evidence** offers a file import with format constraints, plus the synthetic demo. A record browser filters every held source, granted or not, through `GET /evidence`. Browsing writes no journal entry. Selecting a row opens the inspector. |
| Watch | Escalations (read state is kept in this browser only), watches (Run now, Pause, Resume, Cancel; cancelling is final) and collectors. **Watch for this** on any record pre-fills a new watch from its fields. |
| Recovery | The not-a-security-statement paragraph comes first. Each remediation shows its outcome, per-criterion counts with evidence links, and target coverage. A criterion that holds is labelled "met in held telemetry", never just "met". |
| Handoff | Recommendations and annotations, plus the report. The report is built on demand because every build is journaled as an export. |
| Journal | The append-only record, filterable by kind, actor and text. Refusals are highlighted. |

Rules the pages keep:

- An evidence id anywhere opens the **record inspector**. It shows the normalized fields, the raw bytes, the SHA-256 and the server's digest re-check.
- A refusal shows the server's own sentence under a "Refused" label. A page never paraphrases a refusal or hides it.
- Absence is described as missing visibility, never as clean.
- The CSP (`img-src 'self' data: blob:`) is what keeps report Markdown inert. An image link in a note is blocked by the CSP instead of fetched. This was verified in a capture, which logged the CSP violation.

## Language and data

- A Goal is the project's standing intent. An Objective belongs to a run, a Question belongs to the investigation, and a Claim may be cited in an answer. A thread can carry multiple runs.
- Use `Assertion`, `Procedure`, and `Assessment` for core concepts. In the reverse-engineering product, operators see findings, validation plans, and severity. The API still serves procedures under `/plans`. Use `Pack` data from [api.ts](../web/src/api.ts) and the helpers in [labels.ts](../web/src/labels.ts) for supplied labels. The sidebar reads the pack’s disclosure label with a built-in fallback. Some view copy is still domain-specific.
- Match a quote to recorded output before describing it as matched. Keep provenance, assumptions, assessment, and disclosure status visible as distinct fields. A coverage entry describes what was examined and its outcome. An absent entry indicates no recorded examination.

## Source and verification

- [App.tsx](../web/src/App.tsx) owns navigation and project context. The app uses shadcn’s Base UI registry under [components/ui](../web/src/components/ui). [theme.css](../web/src/theme.css) maps the existing THESEUS colors to Tailwind 4 semantic tokens. [styles.css](../web/src/styles.css) defines the underlying palette and workspace layouts. View-specific styles sit under [web/src/views](../web/src/views).
- Run `npx shadcn add <component>` from `web/` to add a primitive. [components.json](../web/components.json) selects `base-nova`. Use shared controls for actions, forms, selection, and dialogs. Use view CSS for content-specific layout, including the transcript, proof trace, and evidence inspector.
- For frontend review, run `npm run mock` under `web/` and open `http://127.0.0.1:5175/`. Vite serves the production React app with hot reload and answers API requests locally. Choose **Resume** to view the Atlas sample investigation, or switch to **Empty project** to review empty states. Use `npm run mock:empty` instead to review first-run setup.
- The sample includes proof traces, a linked evidence quote, a failed model request, a finding and a draft plan. Sending a message simulates a streamed reply. Project, model, thread, and status edits live in memory until Vite restarts. Edit [fixtures.ts](../web/src/mock/fixtures.ts) to add review data. File uploads and procedure execution are unavailable in mock mode.
- For live Go integration, run the Go server on loopback and run `npm run dev` under `web/`. Vite forwards `/api` to port 8790. Use an isolated Go data directory for workflow tests with sample content.
- Check desktop and narrow widths with a fresh project, a populated investigation, and a failed recorded request. Verify source inspection and return, visible project scope, keyboard focus, and overflow. `npm run build` produces the tracked `web/dist` bundle embedded by the Go binary.
- Match view settings across screenshot comparisons. For example, keep **Run details** open in both running and completed captures when comparing the worker pane. Include the refused proof's selected check, the request list and detail on narrow screens, and the draft and approved plan. Record browser checks separately from what a screenshot shows. Label timings from mock data as local measurements.
- Mock mode has no incident fixtures yet. To review the incident pages, run a throwaway server: `theseus -addr 127.0.0.1:8791 -data <tmp>/data -inbox <tmp>/inbox -tick 5s -demo`. Seed one profile with `PUT /api/profiles` to skip onboarding. Then drive it with [ui-capture.mjs](../web/scripts/ui-capture.mjs), which uses the Chrome DevTools Protocol, needs no dependencies, and accepts any Chromium through `CHROME=`. A static screenshot only reaches the entrance screen. The script clicks through the screens, fills forms, captures full pages at any viewport, and prints console errors and CSP violations. To exercise a collector, append a JSONL line to a file under `<tmp>/inbox`.
- Use the [Design Lab](design-lab.md) for token experiments and the brand palette in [DESIGN.md](../DESIGN.md) for image direction.
