# 0026. Fly.io deployment runbook (one machine + volume, manual flyctl deploy)

- Status: Proposed (not implemented yet)
- Date: 2026-12-19
- Related: [ADR 0013](0013-adr-local-first-single-binary-optional-fly-deploy.md) (local-first single binary, optional Fly deploy)

## Context


Vuln2Own is a single Go binary (embedded templates/static/prompts, SQLite,
Trivy binary, bundled synthetic world + feeds) and the repo already contains a
`Dockerfile` and `fly.toml` targeting one Fly machine + one volume. The Wails
desktop work lives on the separate `wails-experimental-app` branch and is not
part of this deploy — deploy from `main`.

Goal: a repeatable build → deploy → verify flow that puts the app on a public
HTTPS URL (Fly-managed TLS) with persistent data on a volume, for the
hackathon demo and judges.

## Current state (what exists)

- `Dockerfile`: multi-stage — `golang:1.27` build (`CGO_ENABLED=0`), Trivy
  binary from `aquasec/trivy:0.77.0`, `debian:bookworm-slim` runtime; copies
  `data/synthetic` and `data/feeds` (incl. `data/feeds/news`) to `/app/data`;
  `/data` volume; CMD warms Trivy DB in background then runs
  `/usr/local/bin/vuln2own`.
- `fly.toml`: app `vuln2own`, region `iad`, one machine `1gb` shared CPU,
  volume `vuln2own_data` → `/data`, `force_https`, internal port 8080,
  `/healthz` check, `min_machines_running = 1`, `auto_stop = off`.
- Env in `fly.toml`: `ADDR=:8080`, `DB_PATH=/data/vuln2own.db`,
  `TRIVY_CACHE_DIR=/data/trivy-cache`, `SYNTH_DIR=/app/data/synthetic`,
  `FEEDS_DIR=/app/data/feeds`, `NEWS_DIR=/data/news` (volume; empty at first
  boot, filled by the auto-refresh), `NEWS_AUTO_REFRESH=on` (startup +
  daily NVD/OSV/CISA/MSRC refresh into the volume), `FEEDS_AUTO_REFRESH=on`
  and `FEEDS_REFRESH_HOURS=24` (KEV/EPSS refresh at startup when stale and
  daily; bundled files remain the fallback). Optional `fly secrets set NVD_API_KEY=...`
  avoids NVD's slow unauthenticated rate limit on the first fetch.
- `COOKIE_SECURE` auto-enables when `FLY_APP_NAME` is set (Fly TLS). Demo
  accounts seeded at startup with `DEMO_PASSWORD` (default `demo-password`).
- No `fly` CLI in this container and no git remote yet — the deploy itself
  runs from the user's machine (or after installing flyctl + auth here).

## Small repo prep before deploy (main branch)

1. **`Dockerfile`**
   - Stamp the version: `ARG BUILD_SEQ=01` (and optional `ARG BUILD_DATE`) →
     `-ldflags "-s -w -X github.com/blackcow02/vuln2own/internal/version.Seq=${BUILD_SEQ}"`
     so the Fly deployment shows `v0.01.NN-beta` instead of `v0.01-beta`.
   - Add `ENV NEWS_DIR=/app/data/feeds/news` (matches the copied folder).
   - Keep runtime `debian:bookworm-slim` + `ca-certificates`; Trivy DB still
     warms into `/data/trivy-cache` on first boot (ADR 0008).
2. **`.dockerignore`** — exclude build-context clutter and secrets from the
   image build: `.env*`, `*.db`, `tmp/`, `data/scans/` (17 MB sample JSONs,
   not copied by Dockerfile), `docs/`, `*.zip`, `zscaler-*`, `.claude/`,
   `.devcontainer/`, `hack-notes`, `SUMMARY-*`, `mockup-*`. (Current file
   only excludes `.git`, `*.md`, `.github`, `.vscode`, `*.log`, `tmp/` — the
   local SQLite DB, `.env`, certs and `data/scans` currently enter the build
   context.)
3. **`fly.toml`** — add `NEWS_DIR = "/app/data/feeds/news"`; keep
   `FEEDS_AUTO_REFRESH` unset (off: bundled KEV/EPSS/news snapshot is the
   deterministic demo default; can set `FEEDS_AUTO_REFRESH=true` later if we
   want daily refresh in production). Note: `app = "vuln2own"` is a global
   name — if taken, change to `vuln2own-<suffix>` before creating the app.
4. **`README.md`** — replace the 3-line Fly section with the full runbook
   below (install/auth, app create, volume, secrets, deploy, verify, update,
   logs, rollback, destroy, costs, custom domain).
5. **Docs** — update `docs/design.md` §3 "Fly deploy" from open task to
   as-built steps, add `docs/features/0020-feat-fly-deploy.md`, note in
   ADR 0013 that deployment is manual via flyctl (no CI yet).

## Deploy runbook (user-run, from repo root on main)

```bash
# 1. One-time tooling + auth
curl -L https://fly.io/install.sh | sh          # or brew install flyctl
fly auth login                                   # or: fly auth signup

# 2. App + volume (skip if app exists; edit fly.toml app name if taken)
fly apps create vuln2own                         # or: fly launch --no-deploy --copy-config
fly volumes create vuln2own_data -s 2 -r iad     # 2 GB: SQLite + Trivy cache + uploads

# 3. Secrets (never commit these)
fly secrets set FIREWORKS_API_KEY=fw_...         # runtime Nexus key (not the dev key)
# optional: fly secrets set DEMO_PASSWORD='<stronger-demo-password>'
# optional pinning: fly secrets set ALLOWED_MODELS=...

# 4. Build + deploy (remote builder; no local Docker needed)
fly deploy --build-arg BUILD_SEQ=01

# 5. Verify
fly status
fly logs
curl -sS https://vuln2own.fly.dev/healthz        # ok
curl -sS https://vuln2own.fly.dev/version        # v0.01.01-beta
```

Post-deploy smoke on `https://<app>.fly.dev`:
- Sign in (`security@demo.com` / `DEMO_PASSWORD` default `demo-password`).
- Setup wizard: Fireworks key present, Trivy ready (bundled binary; DB warms
  into `/data/trivy-cache` on first boot — first scan may wait for warm-up).
- Upload a Trivy JSON / CrowdStrike CSV, run a triage run (Nexus Auto), check
  Vulnerabilities/Watch/Triage wall.
- `fly ssh console -C "ls -la /data"` → `vuln2own.db`, `trivy-cache/` present;
  redeploy (`fly deploy`) and confirm data persists.

## Operational notes / risks

- **State:** SQLite on the volume + in-process scheduler/SSE/hub → must stay
  single-machine (`max_machines_running = 1`, `min_machines_running = 1`,
  `auto_stop_machines = "off"` — already set). Deploys cause brief downtime.
- **Trivy scans on Fly:** image pulls use container egress; 1 GB RAM is fine
  for small images — bump `[[vm]] memory = "2gb"` if large-image scans OOM.
- **Docker Scout in-app scanning:** no Docker daemon on Fly, so Scout CLI
  install/scan won't work there; report uploads cover Scout. Trivy in-app
  scanning works.
- **Feeds:** bundled snapshot (`data/feeds`, `data/feeds/news`) is in the
  image; `FEEDS_AUTO_REFRESH` off by default (set true for daily KEV/EPSS
  refresh in production). Re-run `scripts/fetch-news.py` and redeploy to
  refresh the news snapshot.
- **Secrets:** `FIREWORKS_API_KEY`, optional `DEMO_PASSWORD` via
  `fly secrets set` only; `.env` is never in the image. `DEV_TOOLS` stays off
  in production.
- **Cost:** 1× shared-cpu-1x 1 GB machine (~$5–7/mo, possibly within
  allowance) + 2 GB volume (~$0.30/mo) + minimal egress. `fly apps destroy
  vuln2own` + `fly volumes destroy vuln2own_data` to tear down.
- **TLS:** Fly-managed on `*.fly.dev` (`force_https = true`); custom domain
  later via `fly certs add` + DNS (no Cloudflare).
- **CI (optional, later):** push to GitHub, add `FLY_API_TOKEN` secret and a
  workflow running `flyctl deploy`; not required for the demo.

## Files

- `Dockerfile` (version ldflags arg, `NEWS_DIR`)
- `.dockerignore` (exclude secrets/DB/certs/sample scans/docs)
- `fly.toml` (`NEWS_DIR`; app name if needed)
- `README.md` (Fly runbook), `docs/design.md` §3, `docs/features/0020-feat-fly-deploy.md`, ADR 0013 note

## Verification

- `docker build -t vuln2own:test .` (if Docker available) or `fly deploy`
  remote build succeeds; image contains `/usr/local/bin/vuln2own`, Trivy,
  `/app/data/{synthetic,feeds,feeds/news}`.
- `curl https://<app>.fly.dev/healthz` → `ok`; `/version` shows stamped
  version; login page loads over HTTPS (Secure cookie accepted).
- First-boot Trivy DB warm appears in `fly logs`; an in-app scan and a
  CrowdStrike import + triage run work; data survives `fly deploy`.
