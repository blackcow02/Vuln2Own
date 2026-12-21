# Vuln2Own — as-built design

> **Status: in progress — Slices 1–7 plus CrowdStrike KEV imports built (2026-12-17).** This
> document describes what the system actually is as it is built. Sections
> marked _not built yet_ are placeholders. Decisions and their rationale live
> in the linked ADRs; the source design lives in
> [`docs/research/2026-12-17-research/`](research/2026-12-17-research/).

## 1. Purpose and scope

Vuln2Own turns findings from every security scanner into one list of real
issues, each routed to the team that owns it. Scope is frozen for the build
week. **Decisions:** [ADR 0002](adr/0002-adr-product-scope-route-scanner-findings-to-owners.md).

## 2. System overview

One Go binary serves htmx pages, HTML fragments and the JSON API; both layers
call `core.Service` only. **Decisions:**
[ADR 0005](adr/0005-adr-one-go-binary-with-htmx-behind-core-service.md).

**As built (Slice 1):**
- `cmd/vuln2own` — config from env (`ADDR`, `DB_PATH`, `API_URL`,
  `COOKIE_SECURE`, `DEMO_PASSWORD`), opens SQLite, seeds demo users, builds
  the in-process `app.App`, mounts `GET /healthz` and the web handler, shuts
  down gracefully.
- `internal/core` — domain types, `Service` interface, shared errors.
- `internal/app/store` — SQLite (`modernc.org/sqlite`) with embedded
  migrations; users, sessions and settings queries.
- `internal/auth` — bcrypt passwords, hashed session tokens, CSRF validation,
  seeded demo accounts.
- `internal/web` — `html/template` pages (`login.html`, `home.html`) embedded
  via `web/embed.go`; imports only `core`, `auth` and the embedded assets
  (enforced by a test).
- `internal/app` — `App` implements `core.Service`; triage methods (`StartRun`,
  `Subscribe`, `ListCases`, `GetCase`, `ReassignOwner`, `MarkFixed`,
  `TeamDigest`), scan/report methods (`StartScan`, `GetScan`, `UploadReport`,
  `ListImages`, `GetImageReports`, `ListSchedules`, `SaveSchedule`,
  `DeleteSchedule`) and settings (`GetSettings`, `SaveSettings`) are wired.
- `cmd/vuln2own` loads the synthetic world (`SYNTH_DIR`, default
  `data/synthetic`), builds the Nexus `infer` client with a `model_calls`
  logger, logs the effective model per task, builds the scan service (logs
  `trivy`/`scout` capability) and starts the scan scheduler goroutine (30s
  tick, missed runs skipped at startup).
- `internal/api` serves `/api/v1` JSON (mounted at `/api/` in `main`); the web
  layer serves pages/fragments/SSE and static assets at `/static/`.
- `internal/client` is not built yet; `API_URL` logs that the remote client is
  pending and uses the in-process service.

## 3. Runtime and deployment

Local-first single binary; the same artifact runs in a container and on
Fly.io with one volume at `/data`. TLS on Fly.io is handled by Fly's managed
certificates (for `*.fly.dev` and custom domains); no Cloudflare proxy in
front. **Decisions:**
[ADR 0013](adr/0013-adr-local-first-single-binary-optional-fly-deploy.md).

**As built (Slice 7):** multi-stage `Dockerfile` builds the Go binary and
copies a pinned Trivy binary from `aquasec/trivy:0.77.0`; `data/synthetic` and
`data/feeds` are copied into `/app/data`; `/data` is a volume for SQLite,
Trivy cache and uploads; the entrypoint warms the Trivy DB in the background
on first boot. `fly.toml` sets one machine, one volume, `min_machines_running
= 1`, `force_https = true` (Fly-managed TLS), and a `/healthz` check.
`README.md` documents local runs, demo flow, env vars, Nexus usage and Fly
deploy; `docs/demo/script.md` follows the hackathon video segments. Fly deploy
itself and the public GitHub repo are still open tasks — the concrete Fly
deployment runbook is proposed in
[ADR 0026](adr/0026-adr-fly-deploy-runbook.md).

**As built (versioning):** the binary reports `v0.01.<NN>-beta` — base
`v0.01` and a per-day two-digit build sequence (`01`, `02`, …) with `-beta`. `scripts/build.sh` stamps `internal/version.Seq`
via `-ldflags -X`; the counter lives in the gitignored
`tmp/.build-seq-<date>` (override with `BUILD_DATE` / `BUILD_SEQ` for
reproducible builds). The version is logged at startup, returned by
`GET /version`, and shown in the sidebar footer; unstamped builds (`go run`,
`go test`) fall back to `v0.01-beta`. There is no separate build id.

**Desktop mode (experimental branch):** the same binary can open a native
window via Wails v2 (Linux WebKit2GTK 4.1, Windows WebView2). `vuln2own` bare
opens the desktop window in `desktop`-tagged builds; `vuln2own serve` runs the
web server (Docker/Fly use `serve`); `vuln2own version` prints the version.
Desktop mode starts the existing HTTP server on `127.0.0.1:0` and loads a
launcher page in the Wails asset server that navigates the webview to the
loopback URL — no Wails bindings, one code path. `scripts/build-desktop.sh`
builds Linux (CGO, `-tags "desktop production webkit2_41"`) and Windows
(`CGO_ENABLED=0 -tags "desktop production"`). See
[ADR 0025](adr/0025-adr-wails-desktop-shell.md).

## 4. Storage and data model

SQLite (`modernc.org/sqlite`) with embedded migrations; synthetic world
loaded at startup. **Decisions:**
[ADR 0007](adr/0007-adr-sqlite-for-storage.md),
[ADR 0014](adr/0014-adr-scheduled-image-scans.md).

**As built (Slice 1):** migration `0001_init.sql` creates `users` (with
`timezone`), `sessions`, `settings`, `images`, `reports`, `report_diffs`,
`findings`, `cases`, `evidence`, `verdicts`, `digests`, `imports`,
`import_rows`, `merge_decisions`, `finding_events`, `model_calls` and
`scan_schedules`. Queries exist for users, sessions and settings; the other
tables are filled in by later slices.

**As built (Slice 2):** `data/synthetic/master.yaml` is the single source for
the synthetic world (teams, directory, CMDB hosts, images with labels, deploy
log, tickets; traps: departed CMDB owner on `hr-app-02`, no owner on
`db-stg-01`). `cmd/gensynth` validates it and writes `cmdb.csv`,
`directory.csv`, `deploys.csv`, `tickets.csv` and `image-labels.json` into
`data/synthetic/`. Loading this world into SQLite is not built yet. Bundled
feeds live in `data/feeds/` (`kev.json`, `epss.csv.gz`) and are refreshed with
`scripts/fetch-feeds.sh`.

**As built (Slice 3):** migration `0002_case_findings.sql` adds the
`case_findings` join table. Store queries now cover findings (insert, get,
list by source, status/last-seen updates, link to case), imports and
`import_rows`, `merge_decisions` (insert, list, undo with `ErrNotFound` /
`ErrConflict`), cases (create, get, filtered list, status/owner updates) and
`model_calls` (record, list, count).

**As built (Slice 4):** migration `0003_runs.sql` adds `runs` (status, full,
started/finished, case/call counts, tokens, duration, error). Store queries
cover evidence (replace/list per case), verdicts (upsert/get, case priority
update), digests (save/latest per team), `finding_events` (add, list per case
with actor name) and runs (create/get/list/finish).

**As built (Slice 5):** store queries for images (upsert/get/list/set scanned
digest), reports (create/get/latest per image+scanner/list for image),
`report_diffs` (save/get), `scan_schedules` (create/update/record run/delete/
list/get/due) and finding upsert for re-scans.

## 5. Inputs and parsing

CrowdStrike CSV, Trivy JSON and Docker Scout SARIF all parse into one common
finding shape. Resources in scope are servers and container images; repo
scanning and CODEOWNERS/grep evidence are tabled. **Decisions:**
[ADR 0004](adr/0004-adr-inputs-crowdstrike-csv-trivy-json-docker-scout-sarif.md).

**As built (Slice 2):** `internal/app/ingest` has `ParseTrivy` (Trivy JSON:
artifact, digest from repo digests, per-vulnerability findings) and
`ParseSARIF` (Docker Scout SARIF: rule id, properties for package/versions/
severity, level fallback), both producing stable finding ids and the common
finding shape, plus `Detect` to tell the formats apart. `internal/app/enrich`
loads `kev.json` and `epss.csv.gz` and exposes `Lookup(cve) → (kev, epss)`.

**As built (CrowdStrike):** two real Falcon Spotlight exports were reviewed:
the **KEV CSV** (per host + CVE: `Hostname, Asset criticality, Vulnerability
ID, ExPRT rating, CVSS severity, Exploit status, Remediation, Vulnerable
product versions, Vulnerability confidence, Days open`) and the
**Remediations CSV** (per host + product with severity counts, no CVE IDs).
The KEV CSV is the import format: `ingest.ParseCrowdStrikeRows` handles the
UTF-8 BOM, maps each row to a server finding (asset = hostname machine, CVE,
product/version split, severity) and keeps unparseable rows with a reason.
`Detect` recognises the CSV header. `cmd/gensynth` writes three synthetic
exports (`data/synthetic/crowdstrike-2026-12-01/05/12.csv`) in the same layout
plus a partial `crowdstrike-2026-12-12-partial.csv` for the guard. The
Remediations CSV is not imported (no CVEs, aggregated counts).

## 6. Processing pipeline

Facts come from code; the model only judges and drafts. Merge → enrich →
evidence → parallel judgments (4 calls per case: owner, priority, reachability,
fix) → team digests; latest export is current state (absence = resolved, with a
partial-export guard); fuzzy merges are auditable and reversible. **Decisions:**
[ADR 0003](adr/0003-adr-facts-from-data-judgment-from-the-model.md),
[ADR 0006](adr/0006-adr-every-model-call-through-nexus-auto.md),
[ADR 0009](adr/0009-adr-crowdstrike-imports-with-fuzzy-dedupe-and-reversible-merges.md),
[ADR 0010](adr/0010-adr-latest-crowdstrike-export-is-the-current-state.md).

**As built (Slice 3):**
- `internal/app/imports` — pure `Reconcile` current-state rule: partial-export
  guard first (held when more than 20% of previous hosts are missing, default
  configurable), then still-open / new / resolved (absence resolves regardless
  of host presence) / reopened classification.
- `internal/app/merge` — `ExactKey` / `ExactMerge` by normalized asset +
  package + CVE (empty CVE never exact-matches); `FuzzyMerge` batches
  candidates to the `fuzzy_merge` model task and splits high-confidence
  matches (applied) from medium/low (review queue).
- `prompts/` — embedded markdown prompts for `fuzzy_merge`, `owner`,
  `priority`, `reachability`, `fix`, `digest`, strict JSON output structs,
  `Render`, and validators (`ValidateReliedOn` grounding, enum checks,
  fixed-version grounding, fuzzy id/confidence checks).

**As built (CrowdStrike imports):** `internal/app/imports.Importer` applies a
CrowdStrike KEV CSV: SHA-256 duplicate rejection, row audit (including
rejected rows), **import modes** — `complete` (current-state rule: absent
findings/resources are resolved, with a partial-export guard that holds the
import when >20% of previous hosts are missing) or `partial` (add or update
only: no guard, nothing resolved) — exact matching via `Reconcile`, fuzzy
merge through Nexus for unmatched rows (high-confidence applied and undoable,
medium/low in the review queue), current-state updates (still open, new,
resolved, reopened), case creation/reuse with KEV/EPSS enrichment,
`finding_events` (including the reason a finding dropped off on a complete
import, linked to the case history), and import history with merge decisions
and undo. Mode is chosen on upload or inferred from the filename (`partial` →
partial) when left on auto. `ConfirmImport` re-applies a held import with the
guard disabled. Uploads are on Scans & reports (`POST /imports`) and in the
API (`/api/v1/imports`, `/api/v1/merges/{id}/undo`).

**As built (Slice 4):**
- `internal/app/evidence` — `LoadWorld` reads the synthetic CMDB, directory,
  deploy log, tickets and image labels; `Gather` produces `ev-1…` evidence
  items (kinds `cmdb`, `directory`, `deploy`, `ticket`, `image_labels`,
  `naming`) for a case from its findings and asset, deduplicated and
  deterministic. Repos/CODEOWNERS/grep are out of scope.
- `internal/app/pipeline` — triage runs. `RunSync` selects current cases
  (incremental: skips cases with a clean verdict unless `full`), gathers and
  stores evidence, makes the four calls per case (owner, priority,
  reachability, fix) in parallel with `CallValidated` + prompt validators,
  stores the verdict and updates case team/confidence/priority. A failed or
  invalid call sets `NeedsReview` instead of failing the case. After cases, one
  `digest` call per team with cases saves `digests`. Runs are recorded in
  `runs`; an in-memory `Hub` replays event history to late subscribers and
  streams `run-started`, `case-created`, `case-updated`, `run-done`, `error`
  events. `StartRun` launches the run in a background goroutine.
- `internal/app` — `Service` triage methods wired; `ReassignOwner` and
  `MarkFixed` update the case and add `finding_events` (`reassigned`,
  `marked_fixed`, `unmarked_fixed`).
- Not yet built: HTTP/SSE endpoints for runs and cases, and the wall UI.

_Not built yet._

## 7. Scanning and caching

Trivy and Scout are optional runtime capabilities; cache keyed by tag/digest
+ scanner + DB version; Trivy DB warmed into the cache dir, not embedded.
Tracked images can be scanned on a flexible schedule (daily, weekly, monthly at
a time of day, stored UTC, shown in the user's timezone); scheduled scans
resolve the tag to a digest first and skip pulling when digest and DB version
are unchanged. **Decisions:**
[ADR 0008](adr/0008-adr-image-scans-by-tag-optional-digest-pin-cached.md),
[ADR 0014](adr/0014-adr-scheduled-image-scans.md).

**As built (Slice 5):**
- `internal/app/scan/ref.go` — strict `ParseRef` validation (name, tag,
  `@sha256:` digest, Docker Hub registry defaults, no shell metacharacters).
- `internal/app/scan/registry.go` — `RegistryClient.ResolveDigest`: manifest
  HEAD with anonymous Docker Hub bearer token (configurable auth URL/base for
  tests) and generic-registry anonymous HEAD; pinned refs short-circuit.
- `internal/app/scan/capabilities.go` — detects `trivy`, standalone `scout` or
  `docker scout`; `ExecRunner` runs scanners with argument lists only, timeouts,
  output caps, `TRIVY_CACHE_DIR` and `DOCKER_SCOUT_HUB_*` env; never a shell.
- `internal/app/scan/service.go` — `storeReport` applies the current-state
  rule per image+scanner: findings absent from the new report are resolved with
  a case-linked `resolved` history event naming the scanner/report/image, the
  case resolves when all linked findings are resolved, and reappearing findings
  reopen with a `reopened` event; resolved activity is logged.
  `ScanImage` (single-flight per image,
  per-scanner cache: digest+DB version for pinned/digest-checked, 24h
  freshness for tags; `CheckDigest` pre-check for scheduled scans), `StartScan`
  background jobs + `GetScan`, `UploadReport` (Trivy JSON / Scout SARIF, size
  cap, diff vs previous report, findings upsert), `GetImageReports` (history,
  diffs, Trivy/Scout agreement), `ListImages`, schedule CRUD.
- `internal/app/scan/schedule.go` — `NextRun` for daily / weekly (weekdays
  0=Sun..6=Sat) / monthly (1–31 and -1 last day) in UTC, strict-after.
- `internal/app/scan/scheduler.go` — 30s tick, `SkipMissed` advances past-due
  schedules without running, `RunDue` scans due schedules with digest pre-check
  and records last run/next run/error.
- `internal/app/settings.go` — Settings stored in SQLite (`scout.username`,
  `scout.password`, default schedule cadence/days/time); Scout password is
  write-only and never returned.
- `scripts/scan-images.sh` and real Trivy 0.77 output for `node:14`,
  `python:3.9-slim`, `nginx:1.18` and `alpine:3.9` are in `data/scans/`
  (Docker Scout is not installed in this environment, so Scout is upload-only
  for now). Reports stored from scans/uploads also create/reuse one case per
  exact issue (severity raised to the highest seen, KEV/EPSS from the bundled
  feeds) and link the finding to it.
- Not yet built: scanner DB warm-up status in the UI. `TRIVY_DB_VERSION` is
  an env override (default empty) used in the cache key.
- KEV/EPSS feeds auto-refresh: at startup if the bundled feed is older than 24h
  (or missing) the latest is downloaded into `data/feeds` atomically and reloaded
  into the shared `enrich.Feeds` (mutex-protected); a daily ticker repeats it.
  Failed downloads keep the bundled/previous feeds. Controlled by
  `FEEDS_AUTO_REFRESH` (default off for production; set true/1 to enable) and
  `FEEDS_REFRESH_HOURS` (default 24).

**As built (scanner onboarding):** `scan.Service` exposes `ScannerStatuses`
(available / ready / path / reason / hint / DB ready) and `InstallScanner`
(IT Security only). `scan.Installer` downloads pinned releases — Trivy
`v0.77.0` and Docker Scout CLI `v1.30.0` — verifies the release SHA-256
checksums file, and installs the binaries into `~/.local/share/vuln2own/bin`
(`SCANNER_BIN_DIR`). Capability detection checks PATH, `scout`/`docker-scout`,
`docker scout`, and the managed bin dir. When Trivy is available the app warms
the vulnerability DB in the background at startup and after install; the
runner only passes `--skip-db-update` when the DB file exists, otherwise Trivy
downloads it during the scan. The Scans page shows per-scanner status with
Install buttons and disables options that are not ready; API routes
`GET /api/v1/scanners` and `POST /api/v1/scanners/{name}/install`. Manual
install hints and `scripts/install-scanners.sh` cover users who prefer a
system install. The scanner panel is a polling htmx fragment (`/scans/scanners/status`,
`/setup/scanners/status`, every 2s while the Trivy DB is warming or refreshing)
showing a spinner and indeterminate progress bar; Trivy DB freshness is read
from `db/metadata.json` `NextUpdate` — startup and a 6-hour ticker refresh it
in the background, and scans only use `--skip-db-update` when the DB is present
and not stale.

In practice: a fresh install warms the Trivy DB once (~150 MB); after that the
DB is checked every 6 hours and refreshed in the background within ~24 hours of
its last upstream build (when `NextUpdate` passes). To force an immediate
refresh, delete `<trivy cache>/db` (default `~/.cache/trivy/db`) or restart the
app after `NextUpdate` has passed.

## 8. Model calls via Nexus

Every runtime call goes to Fireworks with model `auto` (Nexus Auto), open
weight only, per-task overrides via `MODEL_<TASK>`, logged to `model_calls`.
Development reuses the existing dev key; the app moves to its own
`vuln2own-runtime` key before submission. **Decisions:**
[ADR 0006](adr/0006-adr-every-model-call-through-nexus-auto.md).

**As built (Slice 3):** `internal/app/infer` reads `FIREWORKS_API_KEY`,
`FIREWORKS_BASE_URL`, `MAX_CONCURRENCY` (default 32), `MODEL_DEFAULT`,
`MODEL_<TASK>` and `ALLOWED_MODELS`; refuses pins not in the open-weight
allowlist; semaphore bounds calls in flight; transport retries up to 3
attempts with backoff on 429/5xx (honouring `Retry-After`); strict JSON decode
(`DisallowUnknownFields`, code fences stripped) with one retry that attaches
the validation error; logs a `CallRecord` per HTTP attempt via a `Logger`
hook, which `cmd/vuln2own` wires to `model_calls` (Slice 4).

Live check (`INFER_LIVE_TEST=1`): one `auto` call succeeded — requested
`auto`, served `deepseek-v4p1-flash-1214-ultrafast`, routing `nexus-auto`,
54/29 tokens, 906 ms. Note: in this dev container the `FIREWORKS_API_KEY`
value is rejected with HTTP 401 by api.fireworks.ai, while `FW_API_KEY` works;
for local runs set `FIREWORKS_API_KEY=$FW_API_KEY`.

Development/testing escape hatch: `FIREWORKS_BASE_URL` can point at any local
OpenAI-compatible server (Ollama, llama.cpp) with `MODEL_DEFAULT`/`ALLOWED_MODELS`
set to the local model; routing is logged as `pinned`. This is not the
submitted configuration — the demo and deployed app stay on Nexus Auto.

**Tabled future work:** Nexus Signals API (send `owner_accepted` /
`owner_rejected` / `fix_verified` outcome signals to Fireworks using the
`session_id` / `trace_id` captured on `model_calls`) — see
[ADR 0022](adr/0022-adr-nexus-signals-api-future-work.md). Triage verdict
feedback (thumbs up/down → Signals, local `human_feedback` correction memory,
accuracy metrics) — see
[ADR 0023](adr/0023-adr-triage-verdict-feedback-thumbs-up-down.md).

**As built (Nexus call monitoring):** every inference attempt is persisted in
`model_calls` with task, requested/served model, routing, tokens, latency, ok,
plus (migration 0015) error text, HTTP status, run ID, case ID, Nexus
`session_id` (`x-fireworks-session-id` sent on requests) and `trace_id`
(`x-firerouter-trace-id` from responses). Context comes from
`infer.WithCallContext`: `vuln2own:<runID>:<caseID>` for a case's four
judgments, `vuln2own:<runID>:digest:<team>` for digests,
`vuln2own:merge:<importID>` for fuzzy merges. With `DEV_TOOLS` on (default
off; `1`/`on`/`true`/`yes` enable) IT Security gets a bottom dev-tools drawer
on every page toggled by Ctrl+Alt+F; it polls `/dev-tools/calls` every 1s
while open and lists the newest 50 calls (task filter, errors-only) with
run/case/session/trace IDs; a History tab shows all-time per-task and
per-model aggregates, and clicking a call shows its captured Request/Response
payloads (migration 0016; payload capture only when `DEV_TOOLS` is on, 64 KiB
cap). See [ADR 0021](adr/0021-adr-dev-tools-nexus-call-monitor.md).

## 9. Web UI and auth

htmx + Web Awesome + Lucide, all embedded; seeded demo accounts (quick
sign-in buttons), sessions, CSRF; all views require sign-in; no replay mode.
Times display in the user's preferred timezone. **Decisions:**
[ADR 0011](adr/0011-adr-web-awesome-components-and-lucide-icons.md),
[ADR 0012](adr/0012-adr-seeded-demo-accounts-no-sso-this-week.md),
[ADR 0015](adr/0015-adr-no-replay-mode-sign-in-required.md).

**As built (Slice 1):** `GET /login` renders a plain dark sign-in page with
quick sign-in buttons for the seeded accounts; `POST /login` sets an httpOnly
`vuln2own_session` cookie (Secure when `COOKIE_SECURE=1` or on Fly);
`POST /logout` requires the session CSRF token (`X-CSRF-Token` header or
`csrf_token` form field); `GET /` requires sign-in and shows the user's team,
role and local time in their timezone. Accounts seeded in every environment:
`security@demo.com` (IT Security) plus engineers `mchen@`, `riyer@`, `jlin@`,
`sokafor@`, `avargas@`, `tnguyen@demo.com`; password `demo-password`.

**As built (Slice 6):** htmx 2, the htmx SSE extension, 32 Lucide SVGs and a
custom dark CSS theme are vendored under `web/static/` and embedded (ADR 0016
supersedes the Web Awesome part of ADR 0011). Pages: Overview (`/`),
My team (`/my-team`, engineer home — hidden from the sidebar), Vulnerabilities (`/vulnerabilities`, table/cards toggle,
URL-state filters, case drawer `/cases/{id}` with reassign and mark-fixed
actions), Resources (`/resources`, servers/containers tabs, resource pages),
Scans & reports (`/scans`, scan form with polling job status, report upload,
schedules CRUD, tracked images), Triage runs (`/triage`, run button, live wall
over SSE `/events/{run}`, past runs, Nexus routing stats), Teams (`/teams`,
digests with copy), Settings (`/settings`, Scout creds, default schedule,
timezone, read-only model routing). Engineers are scoped to their own team;
Security-only pages redirect engineers to `/my-team` (not shown in the
sidebar). A **Setup** wizard
(`/setup`) opens after the first IT Security sign-in until dismissed or until
the model key and at least one scanner are ready; it shows the Fireworks key
status, scanner status/install buttons, and data links. Dismissal is stored in
`settings` (`setup.dismissed`). A **Users** page (`/users`, IT Security) lists
accounts, adds users (email, name, team, role, timezone, password,
`can_bulk_assign`), toggles `can_bulk_assign`, and activates/deactivates
accounts; deactivated users cannot sign in and existing sessions are rejected.
The Vulnerabilities bulk-assign bar is shown to users with the security role or
`can_bulk_assign`; the server enforces the same check. **Theme:** each user has a
`theme` preference (`dark` default, `light`, `system`) editable in Settings →
Appearance (available to every role); the layout renders `data-theme` when a
theme is chosen and CSS variables provide dark and light palettes, with a
`prefers-color-scheme` light override for `system`. **Resources are editable**
by IT Security on their detail pages: servers (CMDB host: IP, team, service,
environment, owner name/email — the owner email must exist in the directory) and
containers (owning service). Hosts are seeded into the `hosts` table from the
synthetic world on first run and edits persist in SQLite and update the
in-memory world so later evidence gathering uses them; image service edits go to
`images.service`.

**As built (Watch):** `GET /watch` (any signed-in user, sidebar link) shows a
**dynamic tag cloud** over current cases, a **vulnerability news stream**, and
a cases panel for the selected tag. Tags are derived at query time from the
packages/products of each case's linked findings via `core.TagFor`
(`libssl*` → `openssl`, `Windows Server …` → `windows`, `linux-signed` →
`linux`, `.NET Core` → `.net`, …; unmatched values fall back to their first
token) and counted per distinct case by `Store.CaseTagCounts`; nothing is
stored, so tags change with scans/imports. `CaseFilter.Tag` filters
`ListCaseRows` and the Vulnerabilities filter bar exposes a Tag dropdown
(`?tag=…`), so tags work outside the Watch page too. The news stream
(`core.Service.NewsFeed`) merges CISA KEV additions from the bundled
`data/feeds/kev.json` with optional bundled extra sources — NVD CVE JSON 2.0,
OSV, CISA alerts RSS, MSRC Update Guide RSS — written to `data/feeds/news/`
(`NEWS_DIR`) by `scripts/fetch-news.py` (or the in-app Go fetcher) and loaded
at startup (offline-first). With `NEWS_AUTO_REFRESH=on` (set in `fly.toml`;
default off) the app refreshes the four feeds in the background at startup
when stale (>`NEWS_REFRESH_HOURS`, default 24h) and daily, writing the JSON
files atomically and reloading the in-memory feed (`App.SetNews`); a failing
source keeps its existing file. `NVD_API_KEY` is optional (rate limits). Source chips
(`src=kev|nvd|osv|cisa|msrc`) and a date window (`since=7|30|90|all`) narrow
the stream; clicking tags toggles them in a multi-select (`?tag=a,b`, any
match) that filters both the stream and the cases panel (Vulnerabilities
accepts comma-separated tags too); each
news item links to its source (NVD/OSV/advisory URL) and carries source,
severity/CVSS, tag and KEV due-date/ransomware badges. See
[ADR 0018](adr/0018-adr-watch-page-tech-tags-and-bundled-news-feeds.md).

**As built (container ownership):** tracked container images are classified
**internal** (our container — in the deploy inventory) or **external**
(third-party container we use, not owned by the organisation). Ownership is
stored on `images.ownership` (migration 0012; `""` = auto: images present in
the deploy world are internal, any other scanned image is external). IT
Security can set it on Resources → container detail (Edit resource →
Ownership) or when scanning an image / adding a scan schedule (`ScanRequest` /
`ScanSchedule` `Ownership`; Internal = we can fix, External = we cannot fix). External images still appear in the tag cloud
and in Vulnerabilities, but their cases are marked **external container**
instead of "no owner found", are excluded from the Overview "No owner found"
tile, and are grouped under an **External** row in "Open items by team" (no
owner is expected). On Vulnerabilities they show an "external container" badge
and a "cannot fix" status badge; the drawer hides mark-fixed/reassign actions
with an explanation; `MarkFixed` and `ReassignOwner` reject external cases and
bulk actions skip them with a message, and triage runs never assign an owner
verdict to external cases (we cannot fix or own external containers). See [ADR 0019](adr/0019-adr-container-image-ownership-internal-vs-external.md).

**As built (applications):** applications/services are derived from the
deploy inventory (`evidence.World.Applications`: CMDB `service`, `deploys.csv`
service→host/image, image labels) with their teams, servers and container
images and exposed via `core.Service.ListApplications`. A container image can
be used by **multiple applications**: `images.services_json` (migration 0013,
`core.Image.Services`) stores the list; `UpdateImageServices` validates names
against the applications list and updates world labels; image teams are the
union of its applications' teams. Inventory images inherit their applications
automatically from the deploy log/image labels until edited. Container detail
edits applications with checkboxes plus a free-text "Add application(s)"
input (custom applications not in the inventory are allowed and shown as
custom); the containers list shows them joined; server detail offers the
applications list via datalist. See
[ADR 0020](adr/0020-adr-applications-and-multi-service-containers.md).

**Auto-triage history:** when a triage run judges a case it records a finding
event whose kind is `auto-triaged by <run-id>`, shown in the case drawer
History (legacy `judged` rows display as `auto-triaged`).

**Fix (run status + live past-runs refresh):** runs were created `queued`
and never moved to `running`; the Past runs table was only rendered on page
load so a completed run still showed `queued`. `RunSync` now sets `running`
on start and `finishRun` sets `done`/`failed`; when the wall receives the
final `done` SSE event, a hidden `sse-swap="done"` target swaps in an
`hx-trigger="load"` element that re-fetches `/triage` (`HX-Request` returns
the `triage_runs` fragment) into `#past-runs`, so the row updates without a
manual reload.

**Fix (SSE reconnect loop):** when a run finished, the SSE stream closed and
the browser EventSource reconnected, replaying the whole run history into the
live wall forever. The server now sends a final `event: done` after
`run-done` and the wall sets `sse-close="done"` so htmx closes the connection
without reconnecting.

**Fix (evidence IDs):** `evidence` originally had a global `id` primary key
while each case's evidence IDs restart at `ev-1`, so a triage run over more
than one case failed with `UNIQUE constraint failed: evidence.id`. Migration
0014 rebuilds the table with a composite primary key `(case_id, id)` so
evidence IDs are per-case; existing rows are copied across.

**As built (status lifecycle):** cases have seven statuses — `new` (initial),
`open` (acknowledged / owner assigned), `under_review`, `fixed_awaiting_scan`,
`resolved`, `not_fixable`, `accepted_risk`. New cases from imports and scans
start `new`; owner assignment (triage or manual) moves `new → open`. Manual
changes go through `SetCaseStatus` (history event `status_changed`), available
in the case drawer and as a Vulnerabilities bulk action (`set_status`); the
owning team can set new/open/under_review/fixed_awaiting_scan/not_fixable,
while only IT Security can set `resolved` or `accepted_risk` (enforced
server-side, hidden in the UI);
external containers can never be `fixed_awaiting_scan` or `resolved` (skipped
in bulk with a message). `Current` filters the active statuses (`new`,
`open`, `under_review`, `fixed_awaiting_scan`); each status also has its own
filter option; `Resolved` is `resolved`; `All` shows everything. See
[ADR 0024](adr/0024-adr-case-status-lifecycle-and-bulk-status.md).

**Users ↔ directory sync:** app users (`users` table) are mirrored into the
evidence directory (`evidence.World.People`) at startup, on user creation and
on activation changes — new accounts get a directory entry (title from role,
status active/disabled) and can be selected as CMDB host owners and cited in
triage evidence; existing directory entries keep their name/team/title and only
their status is updated. Host owner validation reads the directory.

**CrowdStrike import helpers:** the CrowdStrike import panel on Scans & reports
includes an example CSV disclosure, a template download
(`GET /imports/template` → `crowdstrike-kev-template.csv`) and a "Generate &
import sample data" action (`POST /imports/sample`) that builds 2–4 random rows
from known hosts and KEV entries and imports them as a partial report for
testing.

**As built (case assignee):** cases keep team assignment (`cases.team`) and
also carry an optional individual assignee (`cases.assignee`, migration 0017,
active user name). `AssignUser` validates the user is active, blocks external
containers and records `assigned` history events; the drawer has an "Assign to
user" form (IT Security any active user; owning team only its team members),
the Vulnerabilities list/cards show the assignee next to the team, and the
bulk bar has an "Assign to user" action. Triage still assigns the team only.

**As built (scan allowlist):** in-app image scans and new schedules are limited
to `SCAN_ALLOWLIST` (default `alpine:3.7`, `alpine:3.8`, `alpine:3.9`,
`alpine:3.10`, `memcached:1.5-alpine`, `haproxy:1.8-alpine`,
`nginx:1.14-alpine`); disallowed requests fail with the allowed list in the
error. Once an image is tracked (added to scans or uploads) it cannot be
re-added as a new scan — `StartScan` rejects it with "already been added to
scans"; schedules may still target a tracked allowlisted image to rescan it
(and are limited to the allowlist); deleting the last schedule untracks the
image. The Scans & reports page shows the list and the single-scan rule.

**Tracked images / schedules lifecycle:** the Tracked images table is
display-only; images are added and removed via scan schedules. Creating a
schedule tracks the image (allowlist enforced); schedules may target an
already-tracked allowlisted image to rescan it. Deleting the last schedule for
an image calls `Store.DeleteImage`, which removes the image row, its reports
(with diffs), container findings, container cases for that resource and
schedules in one transaction and logs `image_deleted` activity — the image is
no longer tracked and can be added/scanned again. Direct new scans
(`StartScan`) still reject already-tracked images ("already been added").

## 10. API surface

**As built (Slice 6):** `internal/api` serves `/api/v1` JSON over `core.Service`
(session-cookie auth, CSRF on mutations, role scoping, JSON errors mapped from
`core` errors):

| Route | Purpose |
| --- | --- |
| `POST /api/v1/scans`, `GET /api/v1/scans/{id}` | start / poll an image scan |
| `POST /api/v1/reports` | multipart upload (`file`, optional `source`) |
| `GET /api/v1/images` | tracked images |
| `GET /api/v1/images/reports?ref=…` (also `/api/v1/images/<ref>/reports`) | history, diffs, agreement |
| `POST /api/v1/runs`, `GET /api/v1/runs/{id}/events` | start a triage run / SSE JSON events |
| `GET /api/v1/cases`, `GET /api/v1/cases/{id}` | list (filtered) / detail |
| `POST /api/v1/cases/{id}/owner`, `POST /api/v1/cases/{id}/fixed` | case actions |
| `GET /api/v1/teams/{team}/digest` | team digest |
| `GET/POST /api/v1/schedules`, `DELETE /api/v1/schedules/{id}` | schedules |
| `GET/PUT /api/v1/settings` | settings (Scout password never returned) |
| `POST /api/v1/imports`, `GET /api/v1/imports`, `GET /api/v1/imports/{id}` | CrowdStrike CSV import, history, detail |
| `POST /api/v1/imports/{id}/confirm`, `POST /api/v1/merges/{id}/undo` | confirm a held import / undo a merge |

## 11. Safety and limits

No replay mode (ADR 0015): every app route requires sign-in, live runs/scans
are rate limited, strict image reference validation and argument-list-only
scanner exec apply, and uploads are capped. The Fireworks key lives only in a
server environment variable; Docker Scout credentials are set in Settings and
persisted in SQLite, never returned by the API or logged. **Decisions:**
[ADR 0012](adr/0012-adr-seeded-demo-accounts-no-sso-this-week.md),
[ADR 0015](adr/0015-adr-no-replay-mode-sign-in-required.md),
[ADR 0008](adr/0008-adr-image-scans-by-tag-optional-digest-pin-cached.md).

**As built (Slice 1):** all routes except `/login` and `/healthz` require a
valid session; logout requires the session CSRF token; session tokens are
stored hashed; expired sessions are deleted at startup. Rate limiting arrives
with the scan/triage slices.

## 12. Open questions and future work

- CrowdStrike **Remediations CSV** (aggregated per host+product, no CVEs) is
  not imported; only the KEV CSV is the finding feed.
- Confirm Nexus Auto rate limits allow ~1,000 calls per run (one live call
  verified; a full live triage run over real cases is still to be timed).
- Docker Scout CLI is not installed in this dev container; Scout is upload-only
  until the standalone binary and credentials are available.
- Fly.io machine size and free-plan terms; rate limits and cookie/TLS settings
  to review for Fly deployment.
- Services page cut per cut order.
- Future work: report-back loop, Zoom bot, MCP server, private registries,
  live connectors, SSO, GitHub App / CI upload tokens.

## 13. Hackathon submission (Fireworks Ultra-fast Buildathon)

### What to submit

A new project and a video that shows it working, submitted from the dashboard
by **Sunday, December 20 at 8:59 PM PST** (Monday, December 21 at 04:59 UTC).

- One project description of up to **180 characters**: intended user, problem
  and approach.
- A **public GitHub repository**.
- A **demo video narrated by a human speaker** (native language allowed;
  AI-generated voiceovers are prohibited and make the entry ineligible),
  covering four segments:
  1. **The problem** — who you're building for and the task they struggle
     with today.
  2. **Your walkthrough** — what you built, how you designed it, and how you
     used Fireworks Nexus with your coding agent and model option.
  3. **A working demo** — run the project on screen with a real input and
     show what it does and the result.
  4. **Your favorite Nexus feature** — say "My favorite feature about
     Fireworks Nexus is…" and finish with an example from the build.
- **Two redacted Nexus screenshots** uploaded per builder from their own
  registered account: first **Analytics → Usage**, then **Savings**. Explain
  how you used Nexus and select "I'm ready to submit". Once everyone confirms,
  one builder submits the project.
- Track and model come from registration. Our entry is **Indie — Open Models,
  No Closed Models** (open-weight only, `nexus auto --providers fireworks`), so
  list that option on the entry. The public repository will be
  `github.com/blackcow02/vuln2own` (not created yet).

### Eligibility gate and judging

Prize eligibility depends on **verified Nexus use**; token count, spend and
estimated savings score nothing. Signing up or activating a subscription does
not count by itself — include a short note on how Nexus activity contributed.

Published criteria so far (official weights are still pending; the kickoff
slides are described as showing how judges score, but their contents have not
been verified — a participant's notes citing them give the Indie weights
below):

| Track | Criteria |
| --- | --- |
| Indie | How well the project uses Nexus (required); originality; ambition; whether the build works end to end. Unconfirmed slide weights: user value 40%, technical execution 30%, originality/ambition 30%. |
| Startup | How well the project uses Nexus (required); technical execution; whether customers could use it tomorrow. |

### Prizes

Awarded separately for the open-weight-only and open + closed categories:
Startup $16,000 / $7,000 / $4,000 for first to third; Indie $11,000 / $4,000 /
$3,000.

### What this means for the project

- **Open-weight only:** every runtime call stays on `auto` (Nexus Auto) with
  no closed-provider keys, matching ADR 0006.
- **Screenshots:** capture the Analytics → Usage and Savings views now and
  throughout build week; they go in `docs/demo/screenshots/`.
- **Public repo:** keep the Zscaler certificates and any `.env` out of the
  repository before publishing.
