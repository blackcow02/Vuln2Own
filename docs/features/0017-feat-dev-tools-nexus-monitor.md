# 0017. Dev tools drawer — live Nexus API call monitor

- Status: Done
- ADR: [0021](../adr/0021-adr-dev-tools-nexus-call-monitor.md)

## Acceptance criteria

- [x] `DEV_TOOLS` env (default off; `1`/`on`/`true`/`yes` enable) + IT Security role gate the drawer and `/dev-tools/calls`
- [x] Ctrl+Alt+F toggles a bottom-docked dev tools drawer on any page (Esc closes, sessionStorage remembers open); polling every 1s only while open
- [x] Migration 0015 adds error, status_code, run_id, case_id, session_id, trace_id to model_calls
- [x] Infer sends `x-fireworks-session-id` from call context and records `x-firerouter-trace-id`, HTTP status and error text per attempt
- [x] Pipeline/digest/merge attach run, case and session context (`vuln2own:<run>:<case>`, `…:digest:<team>`, `vuln2own:merge:<importID>`)
- [x] `ListModelCalls` service + `ListModelCallsRecent` store (newest first, task filter, errors-only)
- [x] Drawer fragment shows summary + recent calls with model, routing, tokens, latency, status/error and run/case/session/trace IDs
- [x] History tab shows all-time per-task and per-model aggregates (migration 0016 + store/app history methods)
- [x] Payload capture when DEV_TOOLS on: request/response stored per call (64 KiB cap) and shown via click-through call detail panel
- [x] Tests: infer headers/trace/error logging, store recent filters, handler gating/render, DEV_TOOLS config
