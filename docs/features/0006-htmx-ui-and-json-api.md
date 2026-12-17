# 0006. htmx UI pages, SSE triage wall and JSON API

- Status: Done (Services page cut; real Scout fixture pending)
- ADRs: 0005, 0011, 0012, 0015, 0016

## Goal

A complete server-rendered UI covering the demo flow, plus the `/api/v1` JSON
API over the same `core.Service`, with role scoping and the live triage wall.

## User story

As IT Security, I can see the overview, filter vulnerabilities, open a case
drawer, reassign owners, mark cases fixed, scan or upload reports, manage
schedules, run triage and watch the wall fill, and read/copy every team's
digest. As an engineer, I see only my team's cases and digest.

## Acceptance criteria

- [x] Vendored htmx 2, htmx SSE extension, Lucide SVGs and custom dark CSS served from `/static/`
- [x] Overview tiles (severity, KEV, no owner, Nexus routing, needs review) and open-by-team table
- [x] My team digest + case cards for engineers
- [x] Vulnerabilities table/cards toggle, URL-state filters, role scoping, case drawer with evidence/findings/history and reassign/mark-fixed actions
- [x] Resources tabs (servers, containers), resource pages with reports/diffs/agreement and schedule info
- [x] Scans & reports: scan form with polling job status, report upload, schedule CRUD, tracked images
- [x] Triage runs: run button, live SSE wall of card fragments, past runs, Nexus routing stats
- [x] Teams digests with copy button; Settings (Scout creds, default schedule, timezone, read-only model routing)
- [x] `/api/v1` JSON routes for scans, reports, images, runs + SSE, cases + actions, digests, schedules, settings with auth/CSRF/role checks
- [x] Uploading a real Trivy scan creates cases (exact key), raises severity on merge, enriches KEV/EPSS
- [x] Real Trivy fixtures for node:14, python:3.9-slim, nginx:1.18, alpine:3.9 in `data/scans/` and working `scripts/scan-images.sh`
- [x] All tests pass (`go test ./...`), `go vet` clean; smoke-tested login, upload, pages, drawer, API and static assets
- [ ] Services page (cut per cut order)
- [ ] Live triage run over real cases timed against Nexus Auto (pending)
- [ ] Docker Scout SARIF fixture from a real scan (Scout CLI not installed here)

## Notes

Web Awesome components were dropped in favour of custom CSS + Lucide (ADR
0016). The upload CSRF check now parses multipart forms so the upload form
works with a hidden token.
