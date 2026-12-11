# Field runs

Live runs of THESEUS against real binaries and real models, kept as the
record of what each mechanism was built in response to. Read them as
history: model names, prices, gateways and counts are as measured on the
date in each heading and will drift. Setup guidance that is still current
is in [SETUP.md](../SETUP.md); open work is in [ROADMAP.md](../ROADMAP.md).

## Choosing a model

In Settings, a **Provider connection** holds one endpoint and its API key.
To reuse a standalone profile's saved key, add a connection and pick that
profile under **Reuse a saved key**. Link any profiles that should share the
connection, including the source profile if you want future key rotations to
apply to it. Each **Model profile** keeps its model and request settings.
**Workflow** assigns those profiles to the workspace's roles. The server
resolves connection credentials for both runs and the tool-calling probe.

Use **Test tool calling** on a profile before pointing agents at it. Verdicts:
`native` (works), `recovered` (calls written as text; usable, host is
mediocre), `in_reasoning` (call only in the reasoning; fragile), `truncated`
(hit the output cap, often while still thinking: raise max tokens or lower
reasoning), `no_call`, `error`.

- **DeepSeek R1 failed (2026-11-21).** It answered in prose ("I cannot
  directly execute code…") and never named the offered tool: it never saw it.
  DeepSeek's reasoning-model page lists function calling as unsupported for
  `deepseek-reasoner`; their newer thinking-mode models document tool calls.
  The probe now says this in words when a reply never mentions the tool.
- The probe allows at least 8192 output tokens. At 1024, reasoning models can
  spend the whole budget thinking and look broken.
- norma echoes DeepSeek's `reasoning_content` back on later turns, which the
  thinking-mode tool loop requires.

## First real run (2026-11-21, Qwen3.5-9B Q6 in LM Studio, CorsairLLAccess64.sys)

Ten turns, 70 s, all tool calls native, none recovered; correct answer for
"what does the entry point call". The evidence rule rejected three observed
facts with no evidence and the model resubmitted them correctly. Gaps it
exposed, now fixed: facts had no address (now required for code facts), the
model's real conclusions stayed in chat instead of being recorded as inferred
facts (lead prompt), and "name them" produced no renames because the lead had
no rename tool (lead defaults). Existing workspaces keep their old prompt and
tools: use "Reset to default" on the prompt and tick the rename tools on the
Tools tab. Set the profile's context window to LM Studio's loaded context, or
compaction assumes 128k.

## Second run and the proof reviewer (2026-11-21)

The lead opened a goal and recorded addressed facts, but closed "what does
entry call, what does each do, name them" with one fact about one callee, and
named nothing. The proof rule checked the fact's quality, never its
relevance. Now `kb_prove_goal` takes `fact_ids` and an `answer`, and an
independent reviewer call (lead's profile, recorded as agent "reviewer",
sees only goal + answer + cited facts) must split the goal into parts and cite
a fact for each. `engine.judge` decides in code from that breakdown; the model
never gets a bare yes/no. The validator also reports every problem with a
fact at once (run 2 spent two turns on one-at-a-time errors).

Live check against Qwen3.5-9B (`TestReviewerLive`, opt-in via
`DECK_LIVE_URL`/`DECK_LIVE_MODEL`): it rejects run 2's actual proof with a
precise reason and accepts the complete one, but approves "calls and purposes,
not named" — it does not list the naming part. That is the model's limit; a
stronger reviewer model is the fix. Parser lessons from that run: it wrote ids
as strings and put its "Thinking Process" in the reply, so ids are parsed
leniently, the request asks for no thinking, and the budget is 8192.

Same test against GLM-5.3 on OpenCode Go (2026-11-21): all three correct in
11 s, including "not named" ("no fact establishes: naming the called
functions"). Probe: native tool call, correct arguments, 3.1 s. Use a model of
that class for the lead (the reviewer runs on the lead's profile).

Run both live tests:

```bash
DECK_LIVE_URL=https://opencode.ai/inference/go/openai/v1 DECK_LIVE_MODEL=glm-5.3 \
DECK_LIVE_SESSION_HEADER=x-opencode-session DECK_LIVE_KEY=... \
go test ./internal/engine -run Live -v
```

## Third run (2026-11-21, GLM-5.3 on Go for lead and workers)

9 minutes, $1.17, 31 model calls, none failed or recovered. Two parallel
workers; 7 functions renamed with prototypes and comments; 24 observed and 8
inferred facts, including a self-correction. Finding: the driver whitelists
I/O port ranges (AMD LPC 0xCD6/0xCD7, …) and an IOCTL handler performs raw
port reads/writes inside them. Lead calls peaked at 55k input tokens.

The one harness error: `kb_prove_goal` refused with "already proven" because
run 2 had closed goal 1 under the old rules. Proven goals can now be proven
again (the new proof replaces the old only after every check and the review),
and kb_list / the Knowledge tab flag answerless proofs as UNREVIEWED. Renames
were recorded with source `operator` (meant for the human); there is now a
`ghidra_edit` source for edits the agent applied.

## Fourth run (2026-11-21, GLM lead + ariadne-local workers, port-I/O goal)

Same workspace as runs 1–3 (the workers inherited 40 facts via kb_list).
Question: which functions execute raw I/O port instructions. Five
ariadne-local workers, GLM lead. Run ended `max_turns` after $7.18 with
goal #2 open — but the KB now holds the complete, machine-verified answer.

- **All five workers died `prompt_too_long`** — clean 400s from the
  router (needs 8,193 / 8,820 / 9,520 / 16,130 / 22,643 against 8,192).
  Two causes: the worker profile's context window was unset (compaction
  assumed 128k), and one full-function disassembly result is half the
  window. Worker-3 still did 5 turns of verified coverage work before
  dying: a 3B is usable for surgical single-function audits when the
  window holds.
- **The lead then did the audit itself**, 40 turns: an exhaustive
  36-function IN/OUT sweep. It found and extended run 3's result — the
  caller-controlled port primitive (WhitelistedIoPortReadWrite, port from
  the request buffer, whitelist-gated, sole caller Corsair_DeviceControl
  via IOCTL 0x225358) plus RDMSR 0xC0010058 (IOCTL 0x22538C), a
  physical-memory R/W primitive (0x225390), a PCI-config-write primitive,
  and a token gate in DispatchCreate.
- **The receipts pipeline worked, hard.** Four reviewer refusals, each
  correct and each answered with better facts: (1) "no cited fact
  enumerates all 36 functions" → fact 71, the full inventory, verified;
  (2) "the IN path is only decompiler pseudo-ops — no recorded
  disassembly" → IN EAX,DX facts recorded; (3) **"load-bearing facts are
  UNVERIFIED"** — the reviewer refuses paraphrased evidence now,
  including runs-1-3 facts recorded before verification existed;
  (4) the last IOCTL-routing gap. The lead fixed each — then ran out of
  turns mid-proof. Facts 72–101: ~30 per-function no-I/O coverage facts,
  all machine-verified quotes.

Adjustments from this run — code shipped 2026-11-21:

- **Run-start notice when a profile has no context window set** (lead and
  every worker): the compaction-assumes-128k trap now announces itself in
  the timeline instead of killing workers silently.
- **Re-verify pass** (`POST /api/workspaces/{id}/kb/reverify`, a button on
  the Knowledge tab): every unverified observed fact's quote re-checked
  against its thread's recorded tool output, flag stamped in place
  (`kb.Reverify`). Fixes the historical-facts blocker from refusal 3.
- New-workspace default lead `max_turns` 40 → 60 (run 4 died at the cap
  mid-proof).

Operator actions still needed on the existing workspace (defaults only
apply to new ones):

- Worker profile: context window **below** the real limit with headroom
  for one tool result (e.g. 7000 against an 8192 model), and the worker
  role's `max_tool_output_chars` down from the 20000 default (a full
  disassembly is ~15k chars — half an ariadne window in one result).
- Tools tab: tick `kb_record_coverage` for lead and worker.
- Settings: raise the lead's `max_turns`.

## Fifth run (2026-11-21, GLM lead solo, re-derivation case; $4.82)

The first run on the cases/receipts stack. One case ("re-derive the
load-bearing facts with receipt-grade quotes"), 33 turns, 16 minutes,
**reason: completed — all three goals proven with reviewer approval**,
including run 2's answerless goal #1 and run 4's open goal #2.

- The two ariadne workers died on turn 2 (the unbounded known-facts birth
  prompt — fixed after this run in `3ee7d15`, not yet deployed for this
  run). The lead diagnosed them itself in timeline text and soloed the
  work: ~103 new facts, **machine-verified at record time** — the
  receipts pipeline's steady state, no retroactive pass needed.
- **The coverage-aware reviewer loop worked end to end.** First refusal
  on goal #2: "the ledger shows only 7 functions examined." The lead then
  swept every remaining function (facts 170–204: all 36 functions
  disassembled and checked for IN/OUT), recorded ~29 `ruled_out` coverage
  entries with notes, and the second review passed. That is ARTEX's
  "absent is not clean" enforced by the reviewer and answered by the
  agent, live.
- A `ghidra_edit` fact (the `__GSHandlerCheck_SEH` rename) recorded with a
  quote verified against the rename tool's confirmation — the source
  label and the verification working together.
- Goal #1, open since run 2 with one weak fact and no answer, finally
  closed with a real answer on fresh verified facts — the re-proof rule
  built after run 3 completing its first live arc.

Data-hygiene notes from the sweep: fact 175's quote did not verify (its
sibling no-I/O facts did), and facts 174/181 duplicate DispatchUnload.
Minor, but check the sweep's own receipts before citing them blindly.

The ariadne worker path remains unexercised on the fixed binary — it
needs the follow-up case with small intents after rebuilding with
`3ee7d15` (worker window 5500, tool output 4000).

## Sixth run (2026-11-22, planner split + micro workers live; case 4)

First live run of the planner split and the micro-worker tier, on the
MMIO-context case. **All four planner-authored goals proven**, $3.41
recorded over 45 minutes (cache-read pricing not yet set on the profile
— true cost ~$1.3; set it).

- **The planner worked as designed**: bounded projection in, case-stamped
  goals out, four rounds, surgical intents that reasoned precisely from
  worker outcomes ("facts 257-265 nearly complete, the scan callbacks
  still lack provenance"). One v1 drift to fix: the goal text merged
  MMIO framing into the WritePciConfig case — the projection includes
  the workspace's open goals, not just the case's; scope it.
- **Micro workers: alive and honest.** Births at ~3.1k (was 7.5k).
  About half died anyway — the planner asked a worker for two big reads
  of the 125-instruction router (intent-budget rule now in the planner
  prompt), and one burned two of its four turns writing 2k-token prose
  (worker profile max_tokens 2048 → set 512). The other half ran their
  full 4-turn budget, settled, and recorded — **the first
  ariadne-authored facts**.
- **Scouts and seals, validated live**: worker facts 281-283 were wrong
  ("port whitelist structure"). The main agent caught them by name,
  re-derived the whole scan-callback chain with 18 machine-verified
  facts including the definitive origin facts (#291, #299: the only
  store into the out-array, quoted at instruction level), and recorded
  the supersession (#311). A fact whose quote failed transcription
  verification (#323) was left uncited and said so.
- **The receipts philosophy at its peak**: goal #7 was refused twice.
  The second refusal is the project's finest moment of intellectual
  honesty: the answer claimed the parse callbacks' outputs are
  "entirely firmware-derived and hence not attacker-influenced" — the
  reviewer refused because **no static fact can prove the underlying
  firmware/PCI state is immune to influence by other means**. The
  resubmission claimed only what static analysis can prove (no
  caller-input channel reaches the mappings) and passed. That is
  exactly the overclaim discipline a bounty triager applies.

## Seventh run (2026-11-22, the finding; case 8)

The bounty-facing half of the tool exists now. One small case — the KB
already held everything — produced **finding 1**: WHCP-signed
CorsairLLAccess64.sys exposes whitelisted raw x86 port I/O (IN/OUT) to
elevated user-mode callers via IOCTLs 0x225358/0x229354, severity high,
31 cited facts, **12 repro steps all machine-verified**, born candidate
through `kb_report_finding`'s receipts rule. The report export
(`GET findings/1/report`, 384 lines) assembles the submission document:
every evidence quote machine-attested against recorded tool output.

Pre-submission checks before this goes to a program:

- The environment claims (WHCP-signed, v1.0.82.0, auto-start) are
  `operator`-sourced facts — correctly labelled, but re-verify them on
  the actual target rather than submitting from project documentation.
- Fact 442 says the program contains 66 functions; run 5's fact 71 said
  exactly 36. Likely defined-vs-recognized functions in Ghidra or a
  project refresh between runs — resolve before citing either count.

## OpenCode Go (subscription gateway)

From https://opencode.ai/docs/console/go/ (read 2026-11-21): requests must
carry a stable `x-opencode-session` header ("Apps that don't send a session ID
can't use Go models") and the client's own User-Agent; traffic should look
like a coding agent's. THESEUS is not on their validated-client list.

Profile: format OpenAI chat completions, base URL
`https://opencode.ai/inference/go/openai/v1`, Session header
`x-opencode-session`. The engine sends the thread id as the lead's session,
`<thread>-<run>-worker-N` for workers, and `theseus-deck/0.1` as User-Agent (`theseus/0.1` since the rename).
**Pricing (measured against OpenCode's own request logs, 2026-11-22):**
set input $1.40/M, output $4.40/M, and **cache-read $0.26/M** on the
profile. Without the cache-read price the recorder bills cached tokens at
full input rate and overstates a cache-heavy run by ~2.3x ($4.82 recorded
vs $2.14 billed on identical tokens; 84% of run input was cached). The
request logs (per-key JSON export) correlate per-session: the engine sends
the thread id as the lead session and `<thread>-<run>-worker-N`/`-review`
for the others, so per-session costs can be checked line by line.
Anthropic-native models also work through chat completions (Console
translates); norma's Anthropic format would need base
`https://opencode.ai/inference/go/anthropic` (it appends `/v1/messages`).
