# Vuln2Own

**Every vulnerability gets an owner.**

Vuln2Own turns findings from every security scanner into one list of real
issues, each routed to the team that owns it. It reads Trivy JSON, Docker Scout
SARIF and CrowdStrike KEV CSV exports, merges duplicates into one case per real
issue, gathers owner evidence by code, and uses Fireworks Nexus Auto to judge
owner, priority, reachability and fix in parallel — then gives each team one
short digest covering only its own servers and container images.

> Because you can't Patch2Own what nobody owns.

Built for the **Fireworks Ultra-fast Buildathon** (Indie — Open Models, No
Closed Models).

## What it does

- **Inputs:** Trivy JSON, Docker Scout SARIF (scan in-app or upload), CrowdStrike
  KEV CSV exports (import history, exact + Nexus fuzzy merge, current-state
  reconciliation, undo), bundled CISA KEV and EPSS feeds.
- **Scans:** in-app Trivy / Docker Scout scans (when the CLIs are available),
  tag or digest pins, cached reports, report history with fixed/new/unchanged
  diffs, and a Trivy-vs-Scout agreement view.
- **Scheduled scans:** daily, weekly or monthly (UTC, shown in your timezone)
  with a registry digest pre-check so unchanged images are not pulled again.
- **Evidence:** CMDB owner, people directory status, deploy log, tickets, image
  labels and naming patterns — gathered by code, never invented by the model.
- **Judgments:** four parallel Nexus Auto calls per case (owner, priority,
  reachability, fix) with strict JSON validation and a `needs_review` flag on
  failures.
- **Team digests:** one message per team, ready to copy.
- **UI:** server-rendered htmx pages (Overview, My team, Vulnerabilities with
  filters and bulk assign, Resources, Scans & reports, Triage runs with a live
  SSE wall, Teams, Users, Settings) with role-scoped demo accounts.
- **Users:** IT Security can add accounts and deactivate/reactivate them on the
  Users page; bulk assign is allowed for the security role or accounts with the
  `can_bulk_assign` flag.
- **Theme:** Dark (default), Light or System, per user in **Settings → Appearance**.
- **Resources:** IT Security can edit servers (CMDB owner/team/service/env) and
  container images (owning service) from their detail pages; edits persist in
  SQLite and feed later triage evidence.

## Architecture

One Go binary serves the htmx pages, HTML fragments, SSE endpoints and the
`/api/v1` JSON API, and stores everything in SQLite. The web and API layers
call `core.Service` only; `cmd/vuln2own` uses the in-process implementation and
can switch to an HTTP client later via `API_URL`.

See [`docs/design.md`](docs/design.md) for the as-built design and
[`docs/adr/`](docs/adr/) for every decision.

## Run locally

Requirements: Go 1.27+. Optional: `trivy` and Docker Scout CLIs for in-app
scans (uploads work without them).

```bash
export FIREWORKS_API_KEY=...          # Fireworks key used for model calls
go run ./cmd/vuln2own                 # http://localhost:8080
```

Open `http://localhost:8080` and sign in with a demo account (quick buttons
on the login page), password `demo-password`:

| Account | Role |
| --- | --- |
| `security@demo.com` | IT Security — sees every team, scans, triage, settings |
| `mchen@demo.com` | HR Systems engineer |
| `riyer@demo.com` | Data engineer |
| `jlin@demo.com` | Payments engineer |
| `sokafor@demo.com` | Platform engineer |
| `avargas@demo.com` | Customer Portal engineer |
| `tnguyen@demo.com` | Finance Ops engineer |

On the first IT Security sign-in a **Setup** wizard checks the Fireworks key,
the scanners (with one-click Install buttons) and points at the demo data.
Finish or skip it; it stays available from **Setup** in the sidebar.

Demo flow:

1. Sign in as IT Security.
2. **Scans & reports** → upload one of the Trivy fixtures in `data/scans/`
   (or scan an image if `trivy` is installed). Findings become cases.
   Or import the synthetic CrowdStrike exports in order:
   `data/synthetic/crowdstrike-2026-12-01.csv`, `-12-05.csv`, `-12-12.csv`
   (complete — missing resources are resolved with the reason recorded in case
   history). Import `-12-12-partial.csv` to see **partial** mode (filename
   contains `partial`, or pick it in the Report type dropdown): rows are added
   or updated and nothing is resolved. Open an import to read its merge
   decisions, resolved findings and reasons, undo a merge, or confirm a held
   import.
3. **Triage runs** → Start triage run and watch the wall fill over SSE.
4. **Vulnerabilities** → open a case, read the evidence and reasoning, reassign
   or mark fixed.
5. Sign in as an engineer → My team (not in the sidebar; reached via `/my-team`) shows only that team's cases and digest.

### Scanners (optional)

In-app scanning needs `trivy` and/or Docker Scout; **uploading reports works
without any scanner installed**. The **Scans & reports** page shows each
scanner's status and offers a one-click **Install** button (pinned, SHA-256
verified release download into a user-local folder, no root):

- Trivy `v0.77.0` → `~/.local/share/vuln2own/bin/trivy` (override the folder
  with `SCANNER_BIN_DIR`)
- Docker Scout CLI `v1.30.0` → `~/.local/share/vuln2own/bin/scout` (still needs
  Docker Hub username + personal access token in **Settings**)

The first time Trivy is available the app downloads its vulnerability DB in
the background (`trivy image --download-db-only`, ~150 MB) and the Scans /
Setup pages show a spinner and progress bar until it is ready. Trivy's DB is
rebuilt upstream about every 6 hours and its `db/metadata.json` carries a
`NextUpdate` time (about 24 hours after the build); the app checks freshness at
startup and every 6 hours, refreshes in the background when `NextUpdate` has
passed, and a scan run against a missing or stale DB omits `--skip-db-update`
so Trivy downloads it during the scan.

In practice: a fresh install warms once (~150 MB), then the DB is checked every
6h and refreshed within ~24h of its last build — and you can force an immediate
refresh by deleting `<trivy cache>/db` (default `~/.cache/trivy/db`) or
restarting after `NextUpdate` passes.

Manual install alternatives:

```bash
# Trivy via Aqua APT repo, or:
sudo apt-get install trivy
# Docker Scout CLI plugin:
curl -fsSL https://raw.githubusercontent.com/docker/scout-cli/main/install.sh | sh -s --
```

Or run the helper script that installs both pinned, checksum-verified binaries
into `~/.local/bin`:

```bash
./scripts/install-scanners.sh
trivy image --download-db-only
```

The Fly.io image already bundles Trivy and warms the DB on first boot.

### Configuration

Variables can be set in the shell or in a `.env` file in the working directory
(loaded at startup; already-set environment variables win; `.env` is
gitignored — copy `.env.example` to start).

| Variable | Default | Purpose |
| --- | --- | --- |
| `FIREWORKS_API_KEY` | — | Fireworks key for Nexus Auto model calls |
| `FIREWORKS_BASE_URL` | `https://api.fireworks.ai/inference/v1` | Inference endpoint |
| `MAX_CONCURRENCY` | `32` | Model calls in flight |
| `MODEL_DEFAULT` | `auto` | Model for tasks without an override |
| `MODEL_<TASK>` | — | Optional open-weight pin for a task (`OWNER`, `PRIORITY`, `REACHABILITY`, `FIX`, `DIGEST`, `FUZZY_MERGE`) |
| `ALLOWED_MODELS` | — | Comma-separated open-weight allowlist for pins |
| `ADDR` | `:8080` | Listen address |
| `DB_PATH` | `./vuln2own.db` | SQLite file |
| `SYNTH_DIR` | `data/synthetic` | Synthetic CMDB/directory/deploy/ticket world |
| `FEEDS_DIR` | `data/feeds` | Bundled KEV/EPSS feeds |
| `TRIVY_CACHE_DIR` | — | Trivy cache directory (DB + analysis cache) |
| `TRIVY_DB_VERSION` | — | Optional DB version component of the scan cache key |
| `FEEDS_AUTO_REFRESH` | `false` | Refresh KEV/EPSS at startup when older than 24h and daily while running (default off; set `true`/`1` to enable) |
| `FEEDS_REFRESH_HOURS` | `24` | Stale threshold and ticker interval for feed refresh |
| `NEWS_DIR` | `data/feeds/news` | Bundled Watch news feeds (NVD, OSV, CISA alerts, MSRC) written by `scripts/fetch-news.py` |
| `NEWS_AUTO_REFRESH` | `false` | Refresh NVD/OSV/CISA/MSRC news at startup when stale and daily (`on`/`1`/`true` enables; set on in `fly.toml`) |
| `NEWS_REFRESH_HOURS` | `24` | Stale threshold and ticker interval for news refresh |
| `DEV_TOOLS` | `false` | Enable the dev tools drawer (Ctrl+Alt+F) showing live Nexus API calls; `1`/`on`/`true`/`yes` enables |
| `SCANNER_BIN_DIR` | `~/.local/share/vuln2own/bin` | Where the in-app installer puts scanner binaries |
| `COOKIE_SECURE` | auto on Fly | Force the Secure cookie flag |
| `API_URL` | — | Reserved for the remote client |

## How we used Fireworks Nexus

- The whole project was built through the Nexus CLI (`nexus claude on --model
  auto`), so build activity shows under the build key in Nexus Analytics.
- Every runtime model call goes to Fireworks with model `auto` (Nexus Auto) and
  is logged to `model_calls` (task, requested/served model, routing, tokens,
  latency). The Triage runs and Overview pages show the routing split, e.g.
  "N calls · 100% routed by Nexus Auto".
- Open-weight only: no closed-provider keys are stored or sent, pins must be in
  the `ALLOWED_MODELS` allowlist, and the default is `auto`.
- A live check with `auto` returned `deepseek-v4p1-flash-1214-ultrafast`
  (`nexus-auto`) in ~0.9 s.

Nexus Analytics (Usage) and Savings screenshots go in
[`docs/demo/screenshots/`](docs/demo/screenshots/).

## Local OpenAI-compatible endpoint (development/testing only)

For offline development or testing without spending Fireworks credits, the
model layer can point at any local OpenAI-compatible server — Ollama,
`llama-server` from llama.cpp, LM Studio, etc. The app only uses
`<base>/chat/completions`, so no code changes are needed:

```bash
# Ollama example (small CPU-friendly model)
ollama serve
ollama pull qwen2.5:3b-instruct

FIREWORKS_BASE_URL=http://127.0.0.1:11434/v1 \
MODEL_DEFAULT=qwen2.5:3b-instruct \
ALLOWED_MODELS=qwen2.5:3b-instruct \
./vuln2own
```

`ALLOWED_MODELS` is required because any model other than `auto` is treated as
a pin. `FIREWORKS_API_KEY` may stay unset for local servers. With
`llama-server -m model.gguf --port 8081` use
`FIREWORKS_BASE_URL=http://127.0.0.1:8081/v1`.

Notes:

- `model_calls.routing` will record `pinned` instead of `nexus-auto`.
- Small 1–4B CPU models are slower and more likely to fail the strict JSON
  and grounding validators, so more cases land in `needs_review`; 7–8B models
  are more reliable if RAM allows.
- **This is not the submitted configuration.** Hackathon submission requires
  verified Fireworks Nexus usage and the open-weight category, so the demo and
  deployed app stay on Nexus Auto (`MODEL_DEFAULT=auto`); this is only a
  dev/testing escape hatch.

## Versioning

The binary reports its version at startup, on `GET /version`, and in the
sidebar footer, e.g. `v0.01.07-beta`: `v0.01` base and a per-day build
sequence number (`01`, `02`, …, kept in `tmp/.build-seq-<date>`; override with
`BUILD_DATE` / `BUILD_SEQ`). Build:

```bash
./scripts/build.sh          # builds all platforms into tmp/ as v0.01.<NN>-beta
```

## Tests

```bash
go test ./...
go vet ./...
```

A live Nexus Auto smoke test is opt-in:

```bash
INFER_LIVE_TEST=1 go test ./internal/app/infer -run TestLiveAutoCall -v
```

## Deploy on Fly.io

```bash
fly volumes create vuln2own_data -s 2 -r iad
fly secrets set FIREWORKS_API_KEY=...
fly deploy
```

One machine + one volume at `/data` (SQLite, Trivy cache, uploads); TLS is
Fly-managed. The image carries the Go binary and a pinned Trivy binary; the
Trivy DB warms into the volume on first boot. Set `ALLOWED_MODELS` only if you
pin models. Keep `min_machines_running = 1` so scheduled scans run and the
demo has no cold start.

## Project layout

```text
cmd/vuln2own/        the app: config, wiring, routes, scheduler
cmd/gensynth/        generates the synthetic world from data/synthetic/master.yaml
internal/core/       domain types, Service interface, errors
internal/app/        implements core.Service
  ingest/            Trivy JSON, Scout SARIF and CrowdStrike KEV CSV parsers
  enrich/            bundled KEV/EPSS lookup
  evidence/          synthetic world loader + per-case evidence gathering
  imports/           CrowdStrike import flow and current-state rule
  merge/             exact + fuzzy merge
  infer/             Nexus Auto client (retries, strict JSON, call log)
  pipeline/          triage runs, 4 calls/case, digests, event hub
  scan/              scanners, registry digest check, cache, diffs, scheduler
  store/             SQLite, embedded migrations, queries
internal/auth/       sessions, CSRF, bcrypt, seeded demo users
internal/api/        /api/v1 JSON handlers
internal/web/        htmx pages, fragments, SSE wall
web/                 embedded templates, CSS, htmx, Lucide icons
prompts/             model prompts + strict JSON schemas + validators
data/                synthetic world, feeds, real Trivy scans
docs/                research, ADRs, feature briefs, demo script
scripts/             fetch-feeds.sh, scan-images.sh, install-scanners.sh
```

## Known limitations / future work

- The CrowdStrike import format is the **KEV CSV** export (per host + CVE). The
  Remediations CSV (per host + product with counts, no CVE IDs) is not imported.
- Repo scanning, CODEOWNERS and grep reachability are out of scope for the
  demo; resources are servers and container images.
- No SSO or sign-up; demo accounts only.
- Docker Scout in-app scanning needs the Scout CLI and credentials in Settings;
  uploads work without them.
- Services page and live CrowdStrike/GitHub/registry connections are future
  work.

## Desktop mode (Wails)

The `wails-experimental-app` branch adds a native desktop window via
[Wails v2](https://wails.io): the same binary serves the embedded UI in a
native webview.

```bash
./vuln2own-linux-amd64          # open the desktop app (desktop build)
./vuln2own-linux-amd64 serve    # run the web server (default in server builds)
./vuln2own-linux-amd64 version  # print version
```

Build (Linux needs GTK3 + WebKit2GTK 4.1 dev packages):

```bash
sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev
./scripts/build-desktop.sh   # tmp/vuln2own-linux-amd64 + tmp/vuln2own-windows-amd64.exe
```

Runtime on Kubuntu/Ubuntu: `libgtk-3-0 libwebkit2gtk-4.1-0`. The Windows
`.exe` cross-compiles without CGO and needs the WebView2 runtime (present with
Edge on Windows 10/11). `scripts/build.sh` still builds the static
cross-platform server binaries; Docker/Fly run `vuln2own serve`.
