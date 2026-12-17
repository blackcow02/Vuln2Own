# 0013. Local-first single binary, optional container/Fly deploy

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The project must be easy to run locally from a binary for demoing and testing,
and should also be deployable to a hosting service like Fly.io without
maintaining two different ways to run it.

## Decision

`go build ./cmd/vuln2own` produces one self-contained binary that runs locally
with no external services: templates and static assets are embedded
(`go:embed`), SQLite is a file on disk, feeds and the synthetic world are
bundled, and `data/` is read from disk. Running locally is the primary path
for demoing and testing; uploading reports works even when Trivy/Scout are not
installed.

The same binary is deployed in a multi-stage `Dockerfile`, with `fly.toml` as
an optional target. Local and deployed differ only by config (env/flags:
`ADDR`, `DB_PATH`, `TRIVY_CACHE_DIR`, `API_URL`, secrets), not by code paths.

**Fly.io shape:** one machine and one Fly volume mounted at `/data`, holding
SQLite (`/data/vuln2own.db`), scanner caches (`/data/trivy-cache`,
`/data/scout-cache`), uploads and replay data. One machine because a Fly volume
attaches to a single machine and SQLite is single-writer; keep
`min_machines_running = 1` to avoid cold starts on demo day. Secrets are set
with `fly secrets`; the public URL defaults to replay mode (ADR 0012).
`/healthz` stays a cheap liveness check and does not fail while the Trivy DB
warms.

## Consequences

- The demo can always be recorded locally if Fly or the network is flaky.
- Deploying is a Dockerfile + `fly.toml` + volume, with no separate server
  build or code path.
- On Fly, data lives on one volume and cannot scale horizontally; acceptable
  for the demo and documented.

## Alternatives considered

- **Docker-only:** slower local loop and requires Docker for every test.
- **Fly-only:** cannot demo or test offline.
- **Separate server and CLI binaries:** unneeded complexity for this project.
