# Tasks

Status: Open · In progress · Done · Cut

## Phase 0 — Docs

- [x] ADRs 0001–0015 (`docs/adr/`)
- [x] `docs/design.md` skeleton (as-built)
- [x] `docs/tasks.md` running list

## CrowdStrike imports

- [x] KEV CSV parser, synthetic exports (3 dated + partial), import flow with exact/fuzzy merge, current-state rule, guard/confirm, undo, review queue, UI + API (8d8812a)

## Phase 1 — Implementation

- [x] 1. Foundation — core types + `Service`, config, SQLite schema + migrations, auth (seeded users, roles, quick-login, sessions, CSRF, timezone), server + `/healthz` (bbd43d0)
- [x] 2. Synthetic world + parsers — `gensynth` (CMDB, directory, deploy log, tickets, image labels, KEV/EPSS feeds), `ingest` Trivy + SARIF; CrowdStrike exports/parser deferred to the end (pending sample)
- [x] 3. Imports + merge + infer — current-state rule (absence = resolved, 20% partial-export guard), exact/fuzzy merge, Nexus client + prompts/schemas, store queries (ccfac63); CrowdStrike CSV import wiring deferred
- [ ] 3a. Live Nexus Auto check — served model reporting confirmed (`deepseek-v4p1-flash-1214-ultrafast`, 906 ms); still to verify ~1,000-call concurrency/rate limits
- [x] 4. Triage pipeline + wall — evidence, 4 calls per case (owner, priority, reachability, fix), event hub, needs review, team digests (2dab66a); HTTP/SSE endpoints and wall UI in UI slice
- [x] 5. Scanning + scheduler — Trivy/Scout capability detection, cache + digest pin, report history, diffs, agreement view; flexible schedules + digest pre-check; Docker Scout credentials and schedules in Settings, persisted to SQLite (83a1915); real scan fixtures and UI pages pending
- [x] 6. UI pages — Overview, Vulnerabilities (table/cards, filters, drawer), Resources, Scans & reports, Triage runs, My team/digests, Settings (Scout creds, schedules, timezone), case actions, JSON API and SSE wall (a9d7163); Services page cut; real Trivy fixtures added
- [x] 7. Ship — Dockerfile + Fly config, README, demo script (580d98d); Nexus dashboard screenshots still to capture

## Deployment

- [ ] Fly.io deploy with TLS (Fly-managed certs; no Cloudflare proxy) — evaluate machine size and free-plan cost first
- [ ] Review rate limits and cookie/TLS settings for Fly.io
- [ ] Create public GitHub repo `github.com/blackcow02/vuln2own` and push
- [ ] Create `vuln2own-runtime` Fireworks key and switch app from the dev key before submission

## Cut order (from design summary)

- [ ] Services page
- [ ] Teams page
- [ ] In-app Scout scanning
- [ ] In-app Trivy scanning
- [ ] Hosting
