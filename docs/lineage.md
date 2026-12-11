# Lineage and credits

What THESEUS borrowed, from where, and on what terms. The license texts of
everything compiled into a build are in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). This page credits ideas,
which no license covers.

## The method came from ARTEX. Its code did not.

ECDV adapts the discipline of **ARTEX**, an AGPL-3.0 agent framework for
security research. The debt is to its ideas:

| Idea | In ARTEX | Here |
|---|---|---|
| A question closes only through a proof rule | `prove_goal`, finding verification | `kb.CheckProof`, generalised through domain packs |
| Evidence quotes checked against recorded output | the evidence-quotes rule | `kb.VerifyQuote`, verified at proof time |
| A coverage ledger: absent is not clean | the coverage ledger | `store.Coverage`, the reviewer's coverage verdict |
| Planner, worker and reviewer as separate fresh contexts | the role model | `engine.planner`, workers, `engine.reviewer` |
| A verifier that must cite support for each part | the verification shape | `engine.judge`, decided in code from the model's breakdown |

**No ARTEX code is in this repository.** On 2026-11-21 the two Go trees were
compared with a five-line shingle test. The most any pair of files shared was
four windows, all ordinary Go idiom (import blocks, `if err != nil`). Copied
code would share hundreds. Ideas are not copyrightable, and nothing here is a
derivative work of ARTEX, so AGPL does not reach this repository. Keep it
that way: do not paste ARTEX source here.

## The agent runtime is norma

The engine runs on **norma** (Apache-2.0), which supplies sessions, tools,
providers, compaction and the agent loop. `go.mod` pins it as
`github.com/Autumn-27/norma v0.4.10`. A `replace` points that to
`github.com/BaaRai/Norma v0.4.10`, the maintained fork that carries the
tag, because upstream has no v0.4.10. `go.sum` pins the hash, and `vendor/`
keeps the source and its license, so the build survives either repository
disappearing. If you fork THESEUS, point the `replace` at a fork you control.

## External tools, not bundled

THESEUS connects to tools it neither ships nor relicenses: **Ghidra**
(Apache-2.0) and the **GhidrAssistMCP** plugin over MCP, and whatever model
endpoints the operator configures. Model weights, outputs and terms of
service are between the operator and that provider.

## What is original here

- The domain-pack seam: vocabulary as data, with lane-scoped imports and
  conflict detection at startup.
- ECDV as a written method ([ecdv-vocabulary.md](ecdv-vocabulary.md)).
- The enforcement details: quote verification against stored output,
  machine-checked reproduction steps, coverage-aware review, and the
  assumption and artifact rules.
- The courier executor and the living plan.
- The static, dynamic and execution lanes.
- SecDef and inference authorization.
- The UI, the storage schema and the tests.
- The artwork: the banner (`docs/assets/theseus-banner.jpg`) and the
  entrance video and still (`web/src/assets/idle-b.*`) are Cody Magnuson's
  own work, made in Blender and GIMP, and are covered by the same MIT license.

## Names

The product is **THESEUS** and the method is **ECDV**. The repository, Go
module and binary are `theseus`. Earlier names were `ghidra-deck` and then
`theseus-deck`; the default data directory migrates from either.
