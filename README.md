<p align="center"><img src="docs/assets/theseus-banner.jpg" alt="THESEUS" width="720"></p>

# THESEUS

An agent harness for investigations that have to be right. Models do the
reading and the reasoning. The code decides what counts as proof: every cited
quote is checked against recorded tool output, unexamined scope stays
unexamined, and an independent reviewer has to agree before a question
closes.

THESEUS is the reference implementation of **Evidence-Constrained Discovery &
Validation (ECDV)**. It ships with two domain packs:

- **Reverse engineering.** Binaries through Ghidra over MCP.
- **SecDef.** Read-only incident investigation from imported telemetry, local
  models by default.

It runs as one local binary with a browser UI, and nothing leaves the machine
unless you authorize it.

## Mission

THESEUS exists to make machine-assisted investigation faster without
compromising the integrity of its findings.

A model cannot be its own evidence. Every conclusion should be traceable,
every observation verifiable, and every inference clearly identified for what
it is.

We build these principles into the architecture itself, rather than relying
on a model to follow them.

The goal is simple: give investigators the speed of machine intelligence and
the evidence they need to act with confidence.

## Start

```bash
go build -o theseus ./cmd/theseus   # on Windows: -o theseus.exe
./theseus                           # http://127.0.0.1:8790
```

[SETUP.md](SETUP.md) has the quickstart, the Docker route, model and Ghidra
setup, and the incident walkthrough.

## Documentation

| | |
|---|---|
| [SETUP.md](SETUP.md) | Install, build, run, connect models and tools |
| [ROADMAP.md](ROADMAP.md) | What is not built yet, what is untested, and what is planned |
| [docs/ecdv-vocabulary.md](docs/ecdv-vocabulary.md) | The method and its words |
| [docs/workflow-map.md](docs/workflow-map.md) | How a run moves through the system |
| [docs/secdef/](docs/secdef/README.md) | The defensive pack: usage, guards, threat model, decisions |
| [docs/frontend.md](docs/frontend.md) | The UI |
| [AGENTS.md](AGENTS.md) | Engineering notes for anyone changing the code, human or agent |

## License

MIT, see [LICENSE](LICENSE). Builds include third-party components under
their own licenses, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
and printed by `theseus -licenses`. The method's lineage is credited in
[docs/lineage.md](docs/lineage.md).
