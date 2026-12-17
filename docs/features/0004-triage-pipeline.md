# 0004. Evidence, triage pipeline, verdicts and team digests

- Status: Done (HTTP/SSE endpoints and wall UI deferred to the UI slice)
- ADRs: 0003, 0006, 0007, 0012

## Goal

Turn cases into evidence-backed verdicts with four parallel model calls per
case, mark uncertain results for review, produce one digest per team, and
stream run events to subscribers.

## User story

As IT Security, I can start a triage run and watch cases fill in with owner,
priority, reachability and fix outline; as a team engineer, I get one digest
covering my team's cases.

## Acceptance criteria

- [x] `internal/app/evidence` loads the synthetic world and gathers deterministic `ev-N` evidence (cmdb, directory, deploy, ticket, image_labels, naming) per case
- [x] `internal/app/pipeline` runs cases under a concurrency limit and makes the 4 calls per case (owner, priority, reachability, fix) in parallel with strict validators
- [x] Invalid/failed calls set `NeedsReview` and keep partial verdicts; a non-full rerun re-judges needs_review cases
- [x] Incremental runs skip cases with clean verdicts unless `full` is requested
- [x] One digest call per team with judged cases is validated and saved
- [x] Runs are recorded in `runs` (status, counts, calls, duration, error)
- [x] Event hub emits `run-started`, `case-created`, `case-updated`, `run-done`, `error` and replays history to late subscribers
- [x] `Service` wires `StartRun`, `Subscribe`, `ListCases`, `GetCase`, `ReassignOwner`, `MarkFixed`, `TeamDigest`
- [x] `model_calls` logging wired in `cmd/vuln2own`
- [x] Store migration `0003_runs.sql` and queries for evidence, verdicts, digests, finding events and runs + tests
- [x] All unit tests pass; `go vet` clean; binary starts and `/healthz` responds
- [ ] HTTP/SSE endpoints (`/events/{run}`, API routes) and the triage wall UI (UI slice)

## Notes

`RunSync` creates the run row if missing, so tests and future CLI use can call
it directly. Calls counted in a run are logical calls (4 per judged case + 1
per team digest); `model_calls` holds every HTTP attempt including retries.
