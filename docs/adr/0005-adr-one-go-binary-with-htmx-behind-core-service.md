# 0005. One Go binary with htmx, behind a core.Service interface

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

The app needs htmx pages, a JSON API, background scans and model calls, all
built and deployed by one developer in a few days.

## Decision

Ship one Go binary using `net/http`. It serves htmx pages, HTML fragments and
the JSON API on separate routes, runs both scanners, and keeps data in SQLite.
Templates use `html/template` (no code generation). Both `internal/api` and
`internal/web` call a `core.Service` interface and nothing below it. `main.go`
uses the in-process implementation (`app.New`) when `API_URL` is empty and the
HTTP client (`client.New(API_URL)`) when it is set. The web layer holds no
state; live updates are plain events rendered as card fragments over SSE.

Rules that keep the split easy: `internal/web` imports only `core` (enforced
by a test); everything the web does the API can do; API JSON types are
separate from database types; auth is middleware from the start; errors are
defined once in `core` and mapped in `api` and `web`.

## Consequences

- One deployable artifact, no Node build step, no frontend/backend drift.
- The API can become its own service later by changing one setting.
- Server-rendered interactivity keeps the UI small and fast to build.

## Alternatives considered

- **Separate SPA (e.g. Next.js) plus API:** more moving parts and a second
  toolchain for no demo benefit.
- **Microservices:** far too much operational overhead for one developer.
