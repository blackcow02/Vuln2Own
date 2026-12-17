# 0003. Current-state rule, merge engine, Nexus infer client and prompts

- Status: Done (CrowdStrike import wiring deferred)
- ADRs: 0003, 0006, 0009, 0010

## Goal

The judgment-side foundations: the current-state reconciliation rule, exact and
fuzzy merge, the Nexus Auto client with strict validation and call logging,
and the prompt/JSON schemas for every model task.

## User story

As a developer, I can call any model task through Nexus Auto with bounded
concurrency, strict JSON validation and logged model/tokens/latency, dedupe
findings by code and by model, and reconcile a new export against the previous
state with a partial-export guard.

## Acceptance criteria

- [x] `internal/app/imports.Reconcile`: partial-export guard (held when >20% of previous hosts missing, configurable), still-open, new, resolved (absence resolves even when host missing), reopened; deterministic order
- [x] `internal/app/merge`: `ExactKey`/`ExactMerge` (normalized asset + package + CVE; empty CVE skips exact match)
- [x] `internal/app/merge.FuzzyMerge`: batches to the `fuzzy_merge` task, validates ids/confidence, high → applied, medium/low → review
- [x] `prompts/`: embedded prompts for fuzzy_merge, owner, priority, reachability, fix, digest; strict output structs; `Render`; validators (relied_on grounding, enums, fixed-version grounding)
- [x] `internal/app/infer`: env config, open-weight pin allowlist, per-task model lookup, concurrency semaphore, 429/5xx retries with backoff, strict decode + one validation retry, call logging hook
- [x] Store: migration `0002_case_findings.sql` and queries for findings, imports/import_rows, merge_decisions + undo, cases/case_findings, model_calls
- [x] Unit tests for imports, merge, infer and store pass; `go vet` clean
- [x] Live Nexus Auto call verified: served model reported (`deepseek-v4p1-flash-1214-ultrafast`), routing `nexus-auto`
- [ ] ~1,000-call concurrency/rate-limit check against live Nexus (single call verified so far)
- [ ] Wire imports/merge/infer into `core.Service` and the HTTP/UI flows (with the CrowdStrike import slice)

## Notes

Local dev note: `FIREWORKS_API_KEY` in the dev container is rejected (401) by
api.fireworks.ai; `FW_API_KEY` works. Set `FIREWORKS_API_KEY=$FW_API_KEY` when
running locally.
