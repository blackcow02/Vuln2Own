# 0021. Dev tools drawer for live Nexus API call monitoring

- Status: Accepted
- Date: 2026-12-19

## Context

Every Fireworks/Nexus `/chat/completions` attempt is already persisted in
`model_calls` (task, models, routing, tokens, latency, ok), but only aggregate
stats were visible. We wanted a Chrome-DevTools-style view of live Nexus API
calls — including failures, run/case context and Nexus session/trace IDs —
without exposing it in normal use.

## Decision

- **Gating:** `DEV_TOOLS` env (default off; `1`/`true`/`yes`/`on` enable it,
  `0`/`false`/`no`/`off` disable). When on, IT Security sees a hidden
  bottom-docked drawer on every page toggled by **Ctrl+Alt+F** (Esc closes,
  open state kept in sessionStorage). No sidebar link. The fragment endpoint
  `/dev-tools/calls` returns 404 unless both the env flag and security role
  are present.
- **Live updates:** htmx polling of `/dev-tools/calls` every 1s, started only
  while the drawer is open (JS interval calls `htmx.ajax`). Polling was chosen
  over SSE: no new global broker, no reconnect/replay logic, and the cost (one
  small query + fragment render per second, ≤1s latency) is negligible for a
  single-user dev view. The existing triage SSE hub is run-scoped and closes
  subscriber channels when a run finishes, so it is not reusable here.
- **Call detail (migration 0015):** `model_calls` gains `error`,
  `status_code`, `run_id`, `case_id`, `session_id`, `trace_id`. The infer
  client records HTTP status and error text for every attempt (including
  retries and decode failures) and fills run/case/session from
  `infer.WithCallContext(ctx, CallContext{...})`.
- **Nexus session data:** requests carry `x-fireworks-session-id` when a
  session is set — `vuln2own:<runID>:<caseID>` for a case's four judgments,
  `vuln2own:<runID>:digest:<team>` for digests, `vuln2own:merge:<importID>`
  for fuzzy merges — and the response's `x-firerouter-trace-id` is stored as
  `trace_id`. This is the join key for a future Nexus Signals API integration
  (deferred; not implemented here).
- **UI:** summary (calls, errors, avg latency, tokens, nexus-auto %) + compact
  table of the newest 50 calls: time, task, model served, routing badge,
  tokens, latency, status/error, run/case/session/trace IDs; task filter and
  errors-only toggle. A **History** tab shows all-time aggregates per task
  (calls, errors, avg/max latency, tokens, nexus-auto %, session/trace
  coverage) and per served model/routing. Full history stays in `model_calls`;
  no pruning yet.
- **Payload capture (migration 0016):** when `DEV_TOOLS` is on, the infer
  client also stores the request body and response text (truncated to 64 KiB
  each) on the `model_calls` row; clicking a live call row opens a detail
  panel with the metadata and Request/Response payloads. Off by default and
  older rows have none.

## Consequences

- Zero overhead when the drawer is closed or `DEV_TOOLS` is off.
- Session/trace IDs are now persisted for every call, enabling later Signals
  work (`owner_accepted`/`owner_rejected`/`fix_verified`) without schema
  changes.
- The dev tools view is local/self-hosted only; it shows no prompt or response
  content, just metadata.
