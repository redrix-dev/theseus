# Setting up THESEUS

- [Quickstart](#quickstart): running in two minutes.
- [Walkthroughs](#walkthroughs): build from source, Docker, connecting a
  model, a reverse-engineering project, an incident investigation, working on
  the code.
- [Reference](#reference): flags, data, and troubleshooting.

## Quickstart

You need **Go 1.26 or newer**. Node is not needed: the built UI (`web/dist`)
and every Go dependency (`vendor/`) are committed, so the build works offline.

```bash
git clone https://github.com/redrix-dev/theseus
cd theseus
go build -o theseus ./cmd/theseus   # Windows: -o theseus.exe
./theseus -demo                      # http://127.0.0.1:8790
```

`-demo` adds a **SecDef demo** project with a synthetic incident already
imported, so there is something to look at before you connect a model.
Then:

1. Open http://127.0.0.1:8790.
2. In **Settings › Model profiles**, add a model and declare where it runs.
3. Press **Test tool calling**.
4. Start a thread.

Prefer containers? `docker compose up -d --build` (see [Docker](#docker)).

## Walkthroughs

### Build from source

```bash
go test ./...                                  # the full suite
go build -o theseus ./cmd/theseus               # Windows: -o theseus.exe
```

**On Windows, always name the output `theseus.exe`.** A bare
`-o theseus` writes an extensionless file next to any older `.exe`, and
PowerShell and Explorer keep running the old `.exe`.

**Changed the UI?** Rebuild it first. `go build` embeds whatever `web/dist`
holds at that moment:

```bash
cd web && npm ci && npm run build && cd ..     # type-checks, writes web/dist
go build -o theseus ./cmd/theseus
```

Commit the rebuilt `web/dist` with the `web/src` change, so others can still
build without Node.

**Changed `go.mod`?** Run `go mod vendor` and commit `vendor/`. While
`vendor/` exists the build uses it silently, so an un-vendored change works
on your machine and breaks everywhere else. Then regenerate the license
notices (see [Working on the code](#working-on-the-code)).

To cross-compile:
`GOOS=windows GOARCH=amd64 go build -o theseus.exe ./cmd/theseus`.
The result is a standalone binary.

### Docker

```bash
mkdir -p inbox
docker compose up -d --build                     # http://127.0.0.1:8790
docker compose -f compose.yaml -f compose.demo.yaml up -d --build   # with the demo project
docker compose ps                                # wait for (healthy)
```

The image is distroless, runs as non-root with a read-only root filesystem,
and publishes on `127.0.0.1` only, because THESEUS has no authentication.
[docs/secdef/docker.md](docs/secdef/docker.md) covers the defaults, backup
and restore, and reaching a model on the Docker host.

### Connecting a model

THESEUS talks to any OpenAI-compatible chat-completions endpoint (and
Anthropic's format). Each piece of model setup lives in a different part of
**Settings**:

| What | Where | Holds |
|---|---|---|
| Provider connection | Provider connections | One endpoint and its API key; several profiles can share it |
| Model profile | Model profiles | The model, request settings, context window, prices, and **where it runs** |
| Role assignment | Workflow | Which profile the lead, worker and dynamic chat use (the reviewer and planner use the lead's) |

1. **Declare where the model runs.** Choose *Local device* (this host, at a
   localhost address), *Self-hosted* (your infrastructure, off this host) or
   *External provider*. A profile left *Unknown* is refused. Self-hosted and
   external profiles receive a project's data only after that project
   authorizes them under **Settings › Inference**, and the authorization
   asks you to acknowledge what leaves the machine.
   [docs/secdef/inference.md](docs/secdef/inference.md) explains the rules.
2. **Set the context window** to what the server really loaded. If it is
   unset, compaction assumes 128k tokens and a small model dies on its second
   turn.
3. **Press Test tool calling.** The verdicts are:
   - `native`: works.
   - `recovered`: calls arrive as text. Usable, but the host's template is
     broken.
   - `in_reasoning`: fragile.
   - `truncated`: raise max tokens or lower the reasoning effort.
   - `no_call` / `error`: this model cannot drive the harness.
4. **Set prices**, including the cache-read price, if you want accurate costs.
   Without a cache-read price, cached tokens are billed at the full input
   rate.

Use a strong model for the lead; the proof reviewer runs on the lead's
profile. Small local models work as workers on bounded single-function
intents. For a worker on an 8k-token backend, set the context window to 5,500
and the role's maximum tool output to 4,000 characters, so one tool result
still fits. Which models were measured, and how they did, is recorded in
[docs/field-runs.md](docs/field-runs.md).

Every request and response is recorded. The **Requests** view shows exactly
what was sent, with tokens, timing and cost. That is the first place to look
when a new endpoint misbehaves.

### A reverse-engineering project (Ghidra)

1. Install the **GhidrAssistMCP** plugin in Ghidra and open your binary. The
   plugin serves MCP at `http://127.0.0.1:8080/mcp`.
2. Optionally, check the connection and the cost of the tool schemas:

   ```bash
   go run ./cmd/mcp-probe -url http://127.0.0.1:8080/mcp
   ```

3. In THESEUS, choose **New project**, set the kind of work to *Reverse
   engineering*, and pick the folder the agents may read.
4. Under **Tools**, keep the default allowlists: GhidrAssistMCP offers 94
   tools, and sending all of them costs about 16k tokens per request.
5. Ask a question in a thread.

Without the GUI, Ghidra's headless analyzer can serve the same plugin:

```powershell
$g   = "<ghidra install>\ghidra_<version>_PUBLIC"
$ext = "$env:APPDATA\ghidra\ghidra_<version>_PUBLIC\Extensions"
$env:GHIDRA_USER_EXTENSIONS_DIR = $ext
& "$g\support\analyzeHeadless.bat" C:\path\to\projects Probe -import C:\path\to\binary.exe -overwrite `
  -scriptPath "$ext\GhidrAssistMCP\ghidra_scripts" `
  -postScript GAMCPStartServerScript.java "host=127.0.0.1" "port=8080" "wait=true"
```

Stop the JVM when you are done; the script's `completion_file` option did not
stop it in testing.

### An incident investigation (SecDef)

1. Choose **New project** and set the kind of work to *Defensive
   investigation*. Leave the folder empty. The project starts **Local only**.
2. Give the lead and worker a *Local device* profile. If you need a
   self-hosted or external model instead, authorize it under **Settings ›
   Inference**. Until a role may run, the Incident page says why runs will be
   refused.
3. Use the left rail:
   - **Evidence**: import exports or load the synthetic demo.
   - **Incident**: set the scope and the mode, each with a reason, and see
     what needs attention.
   - **Watch**: tail inbox files and watch for indicators.
   - **Recovery**: register what responders did and verify it against
     telemetry.
   - **Handoff**: build the verified report.
   - **Journal**: everything that changed, append-only.

SecDef never changes anything on any system. Formats, the API, guards and the
threat model are in [docs/secdef/README.md](docs/secdef/README.md).

### Working on the code

```bash
./theseus                      # terminal 1: the API on 8790
cd web && npm run dev               # terminal 2: Vite with hot reload, proxying /api
```

`npm run mock` serves the UI against a mock API with no server running, and
`npm run design` opens the Design Lab ([docs/design-lab.md](docs/design-lab.md)).

Before committing:

```bash
gofmt -l cmd internal && go vet ./... && go test ./...
cd web && npm run build
python -I scripts/mutate.py . scripts/mutations/<area>.json   # when you touched a guard
python -I scripts/third_party_notices.py                      # when a dependency changed
```

A guard ships with a test that fails when the guard is removed. The mutation
files under `scripts/mutations/` break each guard on purpose and expect its
test to catch it. `TestNoticesCoverEveryShippedDependency` fails until the
notices list every dependency that ships. [AGENTS.md](AGENTS.md) holds the
engineering notes and the traps already found.

## Reference

### Flags

| Flag | Default | What it does |
|---|---|---|
| `-addr` | `127.0.0.1:8790` | Listen address. A non-loopback address is refused unless `-allow-nonloopback-bind` is set (containers only). |
| `-data` | user config dir `/theseus` | Config (`0600`, holds API keys) and the SQLite database |
| `-web` | embedded | Serve a UI build from disk |
| `-inbox` | `<data>/inbox` | Folder collectors may read |
| `-tick` | `15s` | Incident lifecycle interval (collectors, watches, verification) |
| `-demo` | off | Create the SecDef demo project if missing |
| `-inference-ceiling` | none | Deployment-wide maximum inference policy |
| `-authorize-inference <id>` | | Authorize the policy config.json requests for a project (with `-acknowledge "<sentence>"`), then exit |
| `-revoke-inference <id>` | | Return a project to local-only inference, then exit |
| `-healthcheck` | | Exit 0 if a running server answers (for containers) |
| `-licenses` | | Print the license and third-party notices, then exit |

### Data

All state is in the `-data` directory:

- `config.json`: profiles, connections and projects. It holds API keys; keep
  it private.
- `deck.db`: threads, the knowledge base, evidence, journals, and inference
  decisions.

Back up both together with the server stopped.

### Troubleshooting

**Rebuilt, but the UI did not change.** Work through these:

- *Is the binary stale?* Check that it holds the current UI:

  ```bash
  a=$(ls web/dist/assets | grep '^index-.*\.js$'); grep -ac "${a%.js}" theseus.exe   # 2 = current, 0 = stale
  ```

- *Did the build write a different file?* On Windows, build with
  `-o theseus.exe` (see above).
- *Was the server still running?* Windows cannot overwrite a running exe:
  stop the server, rebuild, start it again.
- *Is the browser caching?* A hard refresh (Ctrl+Shift+R) rules it out.

**Runs are refused.** The Incident page, and **Settings › Inference**, name
the role and the reason. The usual fixes:

- Declare where the profile runs.
- Point a local-device profile at `localhost`.
- Authorize a self-hosted or external profile.

**A worker dies with `prompt_too_long`.** Lower its context window below the
model's real limit, and lower the role's maximum tool output.
