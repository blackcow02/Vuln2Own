# Tasks

Status: Open · In progress · Done · Cut

## Phase 0 — Docs

- [x] ADRs 0001–0015 (`docs/adr/`)
- [x] `docs/design.md` skeleton (as-built)
- [x] `docs/tasks.md` running list

## Blocked

- [ ] CrowdStrike CSV schema + redacted sample export (needed for parser and synthetic exports)

## Phase 1 — Implementation

- [x] 1. Foundation — core types + `Service`, config, SQLite schema + migrations, auth (seeded users, roles, quick-login, sessions, CSRF, timezone), server + `/healthz` (bbd43d0)
- [ ] 2. Synthetic world + parsers — `gensynth` (CMDB, directory, deploy log, tickets, image labels, 3 CrowdStrike exports, KEV/EPSS feeds), `ingest` Trivy + SARIF now, CrowdStrike parser once sample lands
- [ ] 3. Imports + merge + infer — CrowdStrike import flow, current-state rule (absence = resolved, 20% partial-export guard), exact/fuzzy merge with undo/review queue, Nexus client + prompts/schemas
- [ ] 3a. Test call with model `auto` from `infer` — confirm response reports the served model and rate limits handle ~1,000 calls under concurrency
- [ ] 4. Triage pipeline + wall — evidence, 4 calls per case (owner, priority, reachability, fix), SSE events, needs review, team digests
- [ ] 5. Scanning + scheduler — Trivy/Scout capability detection, cache + digest pin, report history, diffs, agreement view; flexible schedules + digest pre-check; Docker Scout credentials and schedules in Settings, persisted to SQLite
- [ ] 6. UI pages — Overview, Vulnerabilities (table/cards, filters, drawer), Resources, Scans & reports, Triage runs, My team/digests, Settings (Scout creds, schedules, timezone), case actions
- [ ] 7. Ship — Dockerfile + Fly config, README, demo script, Nexus dashboard screenshots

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
