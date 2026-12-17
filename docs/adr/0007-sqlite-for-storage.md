# 0007. SQLite for storage

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The app stores findings, cases, evidence, verdicts, reports, imports and their
history, plus users and sessions. The demo must be reproducible and the whole
thing deploys as one binary.

## Decision

All data lives in SQLite via `modernc.org/sqlite` (pure Go, no C toolchain),
with migrations embedded in `internal/app/store`. The synthetic world is loaded
from files baked into the container at startup. Tables: `images`, `reports`,
`report_diffs`, `findings`, `cases`, `evidence`, `verdicts`, `digests`,
`imports`, `import_rows`, `merge_decisions`, `finding_events`, `model_calls`,
`users`, `sessions`.

The database file lives on a path from config (`DB_PATH`), which is a local
directory in development and the persistent volume on Fly.io (see ADR 0013).

## Consequences

- Zero external services; the database travels with the app.
- Full audit history (imports, merges, finding events) is easy to query.
- Single-writer limits concurrency; writes stay short and serialised, and a
  Fly volume can only be attached to one machine.

## Alternatives considered

- **Postgres:** an extra service to run and pay for.
- **Supabase:** free projects pause after a week of inactivity, which could
  break the link during judging.
- **In-memory only:** loses import history, merge undo and run replay.
