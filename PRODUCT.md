# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

THESEUS serves two equally important users. A reverse engineer follows an investigation, reviews what the agents examined, and checks whether the evidence supports a conclusion. A harness developer inspects what each model received, which tools it called, where work stalled, and what the run cost. One person can do both jobs during the same run.

## Product Purpose

THESEUS is the first implementation and proof of concept for **Evidence-Constrained Discovery & Validation (ECDV)**. ECDV combines bounded agentic inference, persistent evidence-based knowledge, and mechanically enforced validation. THESEUS applies it to binary research through the reverse-engineering domain pack.

Give both users a common record of an investigation. The engineer should be able to trace a finding to the tool output behind it. The developer should be able to use the same run to explain an agent’s behavior and identify which setting or interaction needs attention.

## Operating Context

The operator uses a local browser interface backed by a Go process. A project combines a folder, domain pack, model assignments, role settings, selected tools, and an optional standing Goal. A thread holds conversation and events. Each static run has an Objective that groups its Questions and coverage. Claims persist across objectives within the project.

Knowledge shows Questions, Claims, and Coverage, including evidence quotes, assumptions, and artifact references. Requests exposes recorded model requests and responses, token usage, timing, and cost. Findings is the reverse-engineering pack’s label for Assertions. The core calls a validation plan a Procedure and calls its ordered rating scale an Assessment. See the [frontend guide](docs/frontend.md) for the current UI and its terminology.

## Product Principles

- Give investigation progress and harness diagnostics equal standing. A reader following a conclusion and a reader investigating a failed call should each be able to find the relevant record.
- Show what a verification establishes. A matched quote establishes that the recorded tool output contains those words. The reviewer separately evaluates whether the cited claims answer the question.
- Preserve uncertainty. Distinguish observations from inferences, flag unmatched evidence, and distinguish an examined surface with a negative result from a surface with no coverage entry.
- Keep the operator’s choices visible. Model assignments, tool access, and budgets affect how to interpret a run.

## Brand Commitments

Use THESEUS for the product name, wordmark, and page title. Use ECDV when naming the underlying methodology. The repository, Go module, and executable use `theseus`. See [DESIGN.md](DESIGN.md) for design guidance.
