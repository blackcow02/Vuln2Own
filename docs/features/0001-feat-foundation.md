# 0001. Foundation

- Status: Done
- ADRs: 0005, 0007, 0012, 0013, 0015

## Goal

A runnable single binary with the core domain types, config, SQLite schema,
seeded demo sign-in (roles, sessions, CSRF, timezone) and `/healthz`, so every
later slice builds on a real app shell.

## User story

As a demo user, I can start the binary locally, sign in with a seeded demo
account, and land on a home page that shows my role and team. As a developer,
I have the `core.Service` interface, the database and auth middleware ready
for the next slices.

## Acceptance criteria

- [x] `go build ./cmd/vuln2own` produces one binary; it starts on `ADDR` (default `:8080`)
- [x] `GET /healthz` returns `ok` without touching the database or model
- [x] SQLite opens at `DB_PATH` and applies embedded migrations idempotently
- [x] Schema includes users, sessions, settings, scan_schedules and the findings/cases/imports/model tables
- [x] Seeded demo users exist in every environment: IT Security, plus engineers for HR Systems, Data, Payments, Platform, Customer Portal and Finance Ops; password `demo-password`; hashed with bcrypt
- [x] `GET /login` shows quick sign-in buttons for the seeded users and a normal email/password form
- [x] `POST /login` sets an httpOnly session cookie and redirects to `/`; `POST /logout` clears it (CSRF-protected)
- [x] All app routes except `/login` and `/healthz` require sign-in
- [x] Authenticated mutating requests require the `X-CSRF-Token` header (or form field) matching the session
- [x] Each user has a preferred timezone (default UTC), ready for display formatting
- [x] `internal/web` imports only `internal/core` (plus `auth` and embedded assets), enforced by a test
- [x] Unit tests for store, auth and the login flow pass with `go test ./...`

## Out of scope

- Actual scan/import/triage behaviour (later slices; `Service` methods return `ErrUnavailable` for now)
- Web Awesome/Lucide assets and htmx (arrive with the UI slices)

## Notes

`API_URL` logs that the remote client is pending and uses the in-process
`app.New`; `internal/client` is built in a later slice.
