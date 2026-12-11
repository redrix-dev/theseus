# ECDV vocabulary, after the rename

**Status:** 2026-12-02, phases 0–5d landed. Every term on this page is now
represented in code (plan A–F: receipts, qualification, conflicts,
supersession, policy snapshots, per-dimension corroboration). This is the
methodology's vocabulary: what ECDV calls each object, independent of THESEUS.
The product implements it; a second product could too.

ECDV = Evidence-Constrained Discovery & Validation.

## The shape of a piece of work

**Project → Goal (standing) → Objective (per request) → Question → Intent →
Claim → Assertion**, with **Coverage** recording what was examined, **Proof**
deciding what closes, and **Procedure** validating what a claim predicts.

## Core vocabulary — owned by ECDV, no domain in it

| Term | Means | Code |
|---|---|---|
| **Project** | A folder, the servers it reaches, the roles that work it, and the vocabulary pack. The unit everything is scoped to. | `config.Project` |
| **Goal** | The operator's standing intent for the project: what the work is for. Biases planning; it is not a proof gate. | `Project.Goal` |
| **Objective** | One operator request's scope. Questions and coverage opened during the run attach to it, so a thread carrying several requests stays separable. | `store.Objective` |
| **Question** | A question about the target with a checkable answer. Closes only through the proof rule. Carries the project's condition at open time. | `store.Question` |
| **Intent** | One worker-sized assignment, stored so "what has already been tried" is a query. `origin`: planner, lead, operator. | `store.Intent` |
| **Claim** | One recorded conclusion: `confidence` observed/inferred, a provenance, a locator, a quote. | `store.Claim` |
| **Provenance** | What a claim may rest on, with flags: proof-capable, requires artifact, requires locator, requires source, may be observed. Supplied by the pack. | `pack.Provenance` |
| **Evidence** | A determinate selection from an identified acquisition, cited by a claim as the material it rests on. Today the selection is a text quote; code locates it in the acquisition and verifies correspondence without interpretation. | `Claim.Evidence`, `kb.checkEvidence` |
| **Receipt** | A recorded acquisition event, identified by its event id. Evidence selects from it; separate acts of examination have distinct receipts even when their output matches. | `kb.VerifyQuote`, `Claim.EvidenceVerified`, `Claim.ReceiptID` |
| **Testimony** | An account offered in support of a claim whose correspondence to an identified acquisition has not been established by a mechanical check. Retained and reviewable; never grounds for proof. | `Claim.EvidenceKind == ""` |
| **Qualification** | The conditions a claim was observed under: source identity (document hash, binary hash, log id) and environment (build, config, deployment). Free-form strings for now; a pack may require the source at record and proof time. | `Claim.Qualifier`, `Provenance.RequiresSource`, `kb.CheckProof` |
| **Assumption** | What the operator believes and cannot prove: `assumed_true` / `assumed_false` plus a reason. Never proves. | `Claim.Assumed`, `Claim.AssumedReason` |
| **Artifact** | A file or its SHA-256 the operator attached. The stored content is an acquisition evidence can select from; a hash-only artifact can verify only a claim whose evidence cites the digest. | `store.Artifact`, `store.ArtifactBytes` |
| **Coverage** | One examined surface and how it turned out, negatives included. A surface with no entry has not been examined. | `store.Coverage` |
| **Proof** | The rule, in code: observed, with a verified evidence quote, proof-capable, not assumed, a verified quote from an artifact when the pack demands one, a source reference when the pack demands one, not party to an open conflict — plus an independent reviewer that judges relevance. The proof snapshots the pack policy and each claim's verification (`ProofPolicy`, `ProofEvidence`). | `kb.CheckProof`, `kb.checkEvidence`, `engine.reviewer`, `Question.ProofPolicy`, `Question.ProofEvidence` |
| **Assessment** | The pack's ordered level on an assertion, and the threshold below which it may not be promoted. | `pack.Assessment`, `Assertion.Assessment` |
| **Assertion** | A claim promoted to external communication, bound to its proofs. The domain may call it something else. | `store.Assertion` |
| **Procedure** | A proposed sequence of actions that would settle hypotheses, with an authorization and a no-go list. Approved as text, executed verbatim. | `store.Procedure` |
| **Hypothesis** | One claim a procedure exists to settle. | `store.Hypothesis` |
| **Authorization** | The standing permission a procedure must stay inside. Text, supplied by the pack. | `pack.Authorization` → `Project.DynamicScope` *(rename pending)* |
| **Lane** | How work runs: `static`, `dynamic`, `execution`. A pack imports vocabulary per lane. | `pack.Lane` |
| **Pack** | The vocabulary a project works in: provenance, outcomes, scale, prompts, tools, authorization. | `internal/pack` |
| **Supersession** | An explicit edge from a new claim to an earlier one, with the reason and the condition that changed. Nothing is edited or deleted; the earlier claim becomes historically scoped. | `Claim.Supersedes`, `Claim.SupersedeReason`, `store.CurrentClaims` |
| **Conflict** | Two eligible claims that assert different values for the same subject under the same conditions. A record with an owner and a resolution, never a winner chosen by recency. | `store.Conflict`, `kb_record_conflict`, `kb.CheckProof` |
| **Independence** | A property of evidence *chains*, measured per relation — source, mechanism, acquisition — as connected components, never collapsed into one count. Missing identifiers leave a dimension unresolved. | `kb.Corroborate` |
| **Corroboration** | Two or more independent chains supporting the same proposition. Reported as counts per dimension; agreement inside one chain is repetition. | `kb.Corroborate`, `kb.Report`, Knowledge view |
| **Reviewer / Verdict** | An independent call that splits a Question into parts and cites the claims for each; the verdict is `parts`, `unsupported`, `coverage`. | `engine.reviewer`, `engine.judge` |

### Independence

Independence is never a scalar. Two claims can share a **source** and not a
**mechanism** (corroboration of the mechanism), share a mechanism and not a
source (corroboration of the sampling), or share both (repetition, worth almost
nothing). The three dimensions are evaluated separately and reported
separately; ten agents quoting one receipt are one acquisition, not ten
observations.

Independence is therefore computed over the record — shared acquisition events,
source references and `derived_from` edges — and can only ever be certified
**as recorded**. Two tools may share an upstream library; the claim is "disjoint
in the record", not "independent in the world".

## Domain vocabulary — the pack's, not ECDV's

Currently `reveng`, and every item here would be different in another domain:

- the word **Finding** for an Assertion (`Pack.DisclosureLabel`)
- source ids: `decompiler`, `disassembly`, `xrefs`, `data`, `binary_text`, `dynamic`, `ghidra_edit`, `operator`, `reasoning`
- outcome ids: `examined`, `no_issue_found`, `ruled_out`, `not_applicable`, `needs_follow_up`
- the assessment levels `informational … critical`
- the lifecycle `candidate → reported → accepted → rejected → duplicate`
- prompts, methodology text, Ghidra tool suffixes, the default server

## Product vocabulary — THESEUS, not ECDV

THESEUS is the reverse-engineering proof of concept that implements ECDV. The
repo, module and binary are `theseus`. The tabs, the wordmark and the model
picker are product surface.

## Retired words

| Retired | Replaced by |
|---|---|
| workspace | Project |
| case | Objective |
| goal (the checkable one) | Question |
| fact | Claim |
| finding (as the core type) | Assertion |
| attack plan | Procedure |
| severity (as the core field) | Assessment |
| standing scope (as the config field) | Authorization |

## Still carrying the old shape

- `Project.DynamicScope` / `json:"dynamic_scope"` — the field name lags the
  concept (Authorization).
- `plan_runs`, `plan_revisions`, `PlanRun`, `PlanRevision` — courier records,
  kept deliberately; `PlanStep` and `PlanHypothesis` did rename.
- `plannerIntent` type name; its wire key has been `question` since phase 1.
- the tool name `kb_report_finding` — left as the domain's word; open question.
- "finding"/"findings" in UI copy — by design, from the pack's label.

## Where this is written down

`AGENTS.md` (Vocabulary, Determinism), and `docs/workflow-map.md` for the map.

## Decisions that shaped this vocabulary

| ID | Decision |
|---|---|
| N1 | Evidence-Constrained Discovery & Validation (ECDV); "framework" retired |
| N2 | Project at every layer; project configuration vs application configuration |
| N3 | Claim is the user-facing word for a recorded conclusion |
| D1 | Operator claims prove with a verified quote from an attached artifact; a claim about recorded probe output is recorded under the provenance that produced it (`dynamic`), and an assumption never proves |
| D2 | The pack owns the assessment scale and the verification threshold |
| D3 | Intents are stored in every lane |
| M1 | One migration release |
| M2 | Attribution, now [lineage.md](lineage.md) |
| P1 | Packs are the item: `internal/pack` contract, specialties as subpackages |
| P2 | Imports are lane-scoped; conflicts are startup errors unless skipped or remapped |
| P3 | Assessment is numeric; labels are the ordered list |
| P4 | The disclosure lifecycle is pack vocabulary |
| P5 | Project / Objective / Question / Claim renamed in one release with a guarded migration |
| P6 | Claim ships in 2c; tool names rename hard; event kinds read both spellings |
| P7 | The standing Goal is one field on the project |

Full rationale and per-run history: git log.