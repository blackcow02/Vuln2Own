# 0022. Nexus Signals API — tabled future work

- Status: Tabled (future work — not implemented)
- Date: 2026-12-19
- Reference: https://docs.fireworks.ai/nexus/signals

## Context

Fireworks' Nexus **Signals API** is a feedback channel for Nexus Auto: you send
outcome signals about routed requests (bool/int/double values such as
`owner_accepted`, `owner_rejected`, `fix_verified`) so Fireworks can tune
Nexus Auto's routing per account. Signals join to a Nexus session or request
via `session_id` (sent as the `x-fireworks-session-id` request header) or
`trace_id` (from the `x-firerouter-trace-id` response header).

The dev-tools work (ADR 0021) already persists `session_id`, `trace_id`,
`run_id` and `case_id` on every `model_calls` row, so the join keys needed for
Signals are captured but not yet used.

## Assessment: developer/platform-level feature

Signals is **mostly developer/platform-level infrastructure**, with end-user
actions as the *source* of the signal:

- **The Signals API call itself** is backend infrastructure: it goes to
  Fireworks to tune Nexus Auto's routing for the account. End users never see
  it and would only notice it indirectly ("the auto-triage owner guesses got
  better over time").
- **Who produces the signal:** end users do — when IT Security reassigns an
  owner (rejecting the auto verdict) or marks/resolves a case (accepting the
  fix). It is an *implicit* feedback loop: users work normally and the app
  translates those actions into signals.
- **The outbox / dev-tools "Signals" view** is developer/operator-facing
  (debugging, confirming signals were sent).
- **End-user-visible option (optional):** an explicit feedback control — e.g.
  👍/👎 "Was this auto-triage right?" in the case drawer — mapping directly to
  a signal. Implicit signals from reassign/resolve need no UI change.
- For the Vuln2Own pitch, Signals is best framed as a **backend quality loop
  for Nexus Auto routing** (owner/fix suggestions improve as the team uses
  it), not as a user-facing feature. It is not essential for the demo; the
  dev-tools call monitor (ADR 0021) is the more tangible developer feature.

## Proposed design (when picked up)

- **Account id:** `GET https://api.fireworks.ai/verifyApiKey` with the
  Fireworks key → `x-fireworks-account-id` (strip `accounts/`); allow
  `FIREWORKS_ACCOUNT_ID` override; cache in memory.
- **Endpoint:** `POST https://api.fireworks.ai/v1/accounts/{account_id}/signals:batch`
  with `Authorization: Bearer <FIREWORKS_API_KEY>`; up to 100 signals per
  atomic batch; each signal: `session_id` or `trace_id`,
  `external_event_id` (idempotent), `signal_name`, `value`
  (`bool_value`/`int_value`/`double_value`).
- **Signals:** `owner_rejected` (IT Security reassigns away from the
  auto-triaged team or unassigns), `owner_accepted` (case marked
  fixed/resolved with the auto-triaged team unchanged), `fix_verified` (case
  marked fixed later resolves), `case_resolved` (any resolution).
- **Session/trace lookup:** for a case, the newest successful `owner` call in
  `model_calls` gives `session_id` (`vuln2own:<runID>:<caseID>`) and
  `trace_id`; prefer `session_id` for case-level signals, `trace_id` for a
  specific call. (Verify whether Fireworks accepts non-UUID session ids; if
  not, generate UUIDs for `x-fireworks-session-id`.)
- **Recording:** outbox table `nexus_signals` (migration 0016) with
  deterministic `external_event_id` (`vuln2own:<caseID>:<signal>:<event-id>`),
  status pending/sent/failed, error, timestamps. Rows inserted in
  `App.ReassignOwner` / `App.MarkFixed` and in the resolution paths
  (`imports.resolveCaseIfAllResolved`, `scan.storeReport`).
- **Sending:** new `internal/app/signals` sender goroutine started from
  `cmd/vuln2own/main.go`, batching pending rows with retry/backoff; disabled
  (rows stay pending, no HTTP) when `NEXUS_SIGNALS=off` (default on when key
  and account id are available).
- **Visibility:** a "Signals" section in the dev-tools drawer listing outbox
  rows (signal, value, case, session, status, error).
- **Tests:** fake signals endpoint asserting headers, batch shape, idempotent
  `external_event_id`, retry/marking; app test that reassign writes
  `owner_rejected` with the case's session id.

## Consequences of tabling it

- No behavior change today; `model_calls.session_id` / `trace_id` are already
  persisted so the integration is purely additive later.
- Signals are write-only (no read-back API) and the batch is atomic, so the
  outbox design is required rather than fire-and-forget.
