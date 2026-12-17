# Tasks

Status: Open · In progress · Done · Cut

## Phase 0 — Docs

- [x] ADRs 0001–0013 (`docs/adr/`)
- [x] `docs/design.md` skeleton (as-built)
- [x] `docs/tasks.md` running list

## Phase 1 — Implementation

- [ ] 1. Foundation — core types + Service, config, SQLite store + migrations, server + `/healthz`, auth (seeded accounts, sessions, CSRF)
- [ ] 2. Synthetic world + parsers — `gensynth`, `ingest` (CrowdStrike, Trivy, SARIF), `enrich` (bundled KEV/EPSS)
- [ ] 3. Imports + merge + infer — CrowdStrike import flow, current-state rule, exact/fuzzy merge with undo/review queue, Nexus client + prompts
- [ ] 3a. Test call with model `auto` from `infer` — confirm response reports the served model and rate limits handle ~1,000 calls under concurrency
- [ ] 4. Triage pipeline + wall — evidence, four parallel judgments + fix drafts, SSE events, replay mode
- [ ] 5. Scanning — Trivy/Scout capability detection, cache + digest pin, report history, diffs, agreement view; Docker Scout credentials in Settings, persisted to SQLite
- [ ] 6. UI pages — Overview, Vulnerabilities (table/cards, filters, drawer), Resources, Scans & reports, Triage runs, My team/digests, case actions
- [ ] 7. Ship — Dockerfile + Fly config, README, demo script, Nexus dashboard screenshots

## Deployment

- [ ] Fly.io deploy with TLS (Fly-managed certs; no Cloudflare proxy) — evaluate machine size and free-plan cost first
- [ ] Create public GitHub repo `github.com/blackcow02/vuln2own` and push
- [ ] Create `vuln2own-runtime` Fireworks key and switch app from the dev key before submission

## Cut order (from design summary)

- [ ] Services page
- [ ] Teams page
- [ ] Settings page (beyond Docker Scout credentials, which are needed for Scout scanning)
- [ ] In-app Scout scanning
- [ ] In-app Trivy scanning
- [ ] Hosting
