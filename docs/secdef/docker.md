# Running THESEUS in Docker

`compose.yaml` at the repo root is the QuickStart. It builds from the
committed tree (`vendor/` and `web/dist` are in git, so the build downloads
only the two base images).

```bash
mkdir -p inbox                                   # where exports for collectors go
docker compose up -d --build                     # http://127.0.0.1:8790
docker compose -f compose.yaml -f compose.demo.yaml up -d --build   # plus the synthetic demo project
docker compose ps                                # STATUS shows (healthy)
docker compose logs -f theseus
```

`THESEUS_PORT` changes the host port and `THESEUS_INBOX` the host folder
mounted as the inbox (default `./inbox`).

## What the defaults are, and why

| Default | Why |
|---|---|
| Published on `127.0.0.1` only | THESEUS has no authentication. Anyone who can reach the port controls it, including its model profiles and API keys. Never publish it on `0.0.0.0` or a LAN address. |
| `-allow-nonloopback-bind` inside the image | The server must listen on the container's interface to be reachable through the published port. Without the flag the binary refuses any non-loopback `-addr`, so the exception is visible in the image's entrypoint. The Host-header guard still answers only requests addressed to a loopback name. |
| Non-root (uid 65532), distroless image | No shell, no package manager, nothing to escalate with. |
| Read-only root filesystem, `cap_drop: ALL`, `no-new-privileges` | The process writes only to `/data`. |
| Inbox mounted read-only | Collectors read; nothing in THESEUS can change an export. |
| No Docker socket, no other host path | The container cannot reach the host's containers or files. |
| Named volume `theseus-data` | Config (with API keys) and the evidence database survive rebuilds. |
| Healthcheck `/theseus -healthcheck` | Checks that the server answers and the database responds; names nothing about incidents. |
| SIGTERM handled | `docker stop` shuts down cleanly in under a second, not after the 10 s kill. |

**Network egress is not restricted.** The container can reach whatever the
Docker host can, because a model profile must reach its endpoint. A
`local_only` project (SecDef's default) only sends to local-device profiles,
which must be loopback; anything else needs an authorization
([inference.md](inference.md)). To run with no
network at all (the demo, imports, reports, WATCH/VERIFY without a model), add
`network_mode: none` to the service; the UI is then reachable only with
`docker exec`, so that mode is for offline batch use.

A model on the Docker host is reachable from the container as
`http://host.docker.internal:<port>/v1` (the compose file maps that name to
the host gateway). The model server must listen on an address the
container can reach, which usually means not only `127.0.0.1` on the host.
From inside the container it is **not** loopback: declare that profile
`self_hosted` and authorize it under Approved infrastructure.

## Backup and restore

The volume holds `config.json` (profiles, API keys) and `deck.db` (SQLite:
evidence, journal, claims). Stop the service first so the database is
consistent.

```bash
docker compose stop theseus
docker run --rm -v theseus_theseus-data:/data:ro -v "$PWD":/backup busybox \
  tar czf /backup/theseus-backup-$(date +%Y%m%d).tgz -C /data .
docker compose start theseus
```

Restore into an empty volume:

```bash
docker compose down                     # keeps the volume
docker volume rm theseus_theseus-data
docker volume create theseus_theseus-data
docker run --rm -v theseus_theseus-data:/data -v "$PWD":/backup busybox \
  sh -c 'tar xzf /backup/theseus-backup-YYYYMMDD.tgz -C /data && chown -R 65532:65532 /data'
docker compose up -d
```

The volume name is `<project>_theseus-data`. `compose.yaml` names the project
`theseus`, so the volume is `theseus_theseus-data` unless `-p` overrides it
(`docker volume ls` shows it). Before the rename the project took the folder
name, so an older install's data is in `theseus-deck_theseus-data`. The backup contains API
keys: store it like a credential. Evidence integrity after restore is checked
the same way as always: every record's SHA-256 is re-verified at proof and
export, and the journal holds each import's file digest.

## Verified

On 2026-12-10 the image (32.9 MB) was built and run on a Debian 13 x86_64
host (Docker 29.10.1, Compose 5.8.1) under a throwaway compose project, with
synthetic data only. Observed:

- healthcheck `healthy`; `docker inspect` read back user 65532, read-only
  rootfs, `cap_drop [ALL]`, `no-new-privileges`, not privileged, no Docker
  socket, the inbox bind `rw=false`;
- port binding `127.0.0.1:18790` only (`ss` shows one listener, on loopback);
- `Host: theseus.example` answered 403;
- the demo project created once and still single after a restart, its sources
  intact;
- a journald collector read `ev:tail-lnx01:1` (logon, bob, 10.0.0.99) from the
  read-only inbox; `../data/config.json` refused as leaving the inbox;
- `docker stop` took 0.29 s with exit code 0;
- the backup and restore commands above, run as written: the restored volume,
  started in a second container, served the same sources and journal, and
  record `ev:demo-macro-dropper:9` verified its digest.

Docker Desktop on Windows and macOS was not tested; arm64 was not built.
This run predates the rename from `theseus-deck` to `theseus` (binary path,
image tag and the fixed compose project name); the renamed image has not
been built yet.
