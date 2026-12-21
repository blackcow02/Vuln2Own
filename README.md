<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
  <img src="docs/assets/logo-light.svg" alt="Vuln2Own" width="320">
</picture>



[![Built for the Fireworks Ultra-fast Buildathon](docs/assets/buildathon-banner.svg)](https://ultra-fast-buildathon.fireworks.ai)

## *Every vulnerability gets an owner because nobody patches what nobody owns.*


**Live demo:** https://vuln2own.fly.dev, password `demo-password` for every demo account (see [Demo accounts](#demo-accounts))\
**Track:** [Fireworks Ultra-fast Buildathon](https://ultra-fast-buildathon.fireworks.ai), Indie, Open models only

## The problem

Software security findings pile up across scanners with no user or team
identified to remediate them, so critical, actively exploited vulnerabilities
sit unfixed.

**Why now:** over the last several months, AI has sped up both sides of
security. AI-assisted research finds and discloses vulnerabilities faster, and
vendors ship security updates to match. The volume of advisories and patches
reaching each team keeps growing. Most organizations still coordinate this
work through email threads, Zoom calls, chat messages and spreadsheets. None of
those tracks who owns a fix, whether it shipped, or whether a re-scan
confirmed it.

The same CVE on the same host shows up once in CrowdStrike, again in Trivy and
again in Docker Scout. Owner records in the CMDB go stale when people leave.
IT Security ends up sending one big broadcast that every engineer ignores,
because most of it isn't theirs.

**Who uses it:**

- **IT Security analysts:** import and scan, triage, and route the work.
- **Engineering teams:** see only the servers and images they own, with a
  digest they can paste into chat.

## Key terms

- **CMDB (Configuration Management Database):** the asset inventory of record
  for the organisation — one row per server with hostname, IP, owning team,
  service, environment, and CMDB owner name/email. Vuln2Own reads it from
  `data/synthetic/cmdb.csv` and uses the owner/team as evidence for triage;
  it is not written back to a real CMDB.
- **People directory:** HR/identity list (name, email, team, title, status) used
  to check whether an owner still works here (e.g. a departed CMDB owner is a
  stale record). App users are synced into this directory in memory.
- **Deploy log:** which container image build runs on which host for which
  service (`deploys.csv`) — maps container findings back to teams/servers.
- **KEV:** CISA's Known Exploited Vulnerabilities catalog (bundled `kev.json`);
  **EPSS:** FIRST's Exploit Prediction Scoring System (bundled `epss.csv.gz`).
- **Case:** one real issue, merged from findings across CrowdStrike, Trivy and
  Scout, that gets a team owner, priority, status and history.

## The solution

Vuln2Own merges scanner findings into one case, then uses Nexus Auto to
assign an owner, priority and fix plan.

In more detail: Vuln2Own reads Trivy JSON, Docker Scout SARIF and CrowdStrike
KEV CSV exports. It merges duplicates into one case per real issue, gathers
owner evidence by code, and uses Fireworks Nexus Auto to judge owner,
priority, reachability and fix in parallel. Each team then gets one short
digest covering only its own servers and container images.

1. **Ingest:** Trivy JSON, Docker Scout SARIF and CrowdStrike KEV CSV exports
   (upload or scan in the app), plus the bundled CISA KEV and EPSS feeds.
2. **Merge:** an exact rule (resource + CVE) runs first. Nexus fuzzy merge
   handles only what the rule can't decide, and every merge can be undone.
3. **Evidence by code:** CMDB (asset inventory) owner, people directory (has the owner left?),
   deploy log, tickets, image labels and naming patterns. The model reads this
   evidence. It never invents it.
4. **Judge in parallel:** four Nexus Auto calls per case (owner, priority,
   reachability, fix). Each call returns strict JSON that is checked against
   a schema and against the evidence. A failed check sets `needs_review`
   instead of guessing.
5. **Route:** each team gets one digest covering only its own resources.
6. **Close on re-test, not self-attestation:** "Mark fixed" only moves a case
   to *awaiting re-test*. A clean later scan or import closes it.

![Case status flow](docs/demo/case-status-flow.png)

## Workflow: import CrowdStrike, then triage

This is the core loop. You can run it on the [live demo](https://vuln2own.fly.dev)
or locally. The CrowdStrike exports, CMDB and directory used here are
**synthetic** (see [Data](#data-whats-real-and-whats-synthetic)); the Trivy
scans are real. Sign in as `security@demo.com` / `demo-password`.

```mermaid
flowchart LR
  A[CrowdStrike KEV CSV] --> B[Import: exact merge]
  B --> C[Nexus fuzzy merge for the rest]
  C --> D[Current-state reconcile: new / resolved / reopened]
  D --> E[Cases]
  E --> F[Triage run: evidence by code]
  F --> G[4 parallel Nexus Auto calls per case: owner, priority, reachability, fix]
  G --> H[Team digests + case owner]
```

### 1. Import the CrowdStrike exports

Go to **Scans & reports → CrowdStrike import**. Choose a file, leave
**Report type** as *Complete*, and click **Import CSV**. Import the three
snapshots in order:

| File | Rows | What you should see |
| --- | --- | --- |
| `data/synthetic/crowdstrike-2026-12-01.csv` | 9 | 9 new findings become cases (status **New**) |
| `data/synthetic/crowdstrike-2026-12-05.csv` | 10 | 2 new (`fin-batch-01`, `portal-web-01`); `hr-db-01 / CVE-2026-32202` is **resolved** because the export no longer reports it |
| `data/synthetic/crowdstrike-2026-12-12.csv` | 11 | 2 new; `hr-db-01` **reopens**; 3 resolved (`data-etl-03`, `db-stg-01`, `hr-app-03 / CVE-2026-96951`); a duplicate `portal-web-01` row is merged by the exact rule; `hr-app-02.demo.local` goes to **Nexus fuzzy merge** and should join `hr-app-02` |

Open any import from the history list to see its merge decisions (with the
model's reasoning), the findings it resolved and why, and an **Undo** button
for each merge.

Two more behaviors you can check:

- **Partial mode:** import `crowdstrike-2026-12-12-partial.csv`. A filename
  containing `partial` selects it, or pick *Partial* under Report type. Rows
  are added or updated, and nothing is resolved.
- **Safety hold:** a complete export that is missing more than 20% of the
  previous hosts is **Held for confirmation**. Nothing is resolved until you
  click **Confirm and apply**.

### 2. Run triage

Go to **Triage runs → Start triage run**. For every open case without a
verdict, the run:

1. gathers evidence by code: CMDB owner, people directory status, deploy log,
   tickets, image labels and naming patterns;
2. makes four Nexus Auto calls in parallel (owner, priority, reachability,
   fix), each returning strict JSON that is validated before it is saved;
3. streams each finished case to the live wall over SSE, with counters for
   calls, time and the Nexus Auto routing split;
4. writes one digest per team.

Cases that fail validation are flagged `needs_review`. A later run retries only
those and the cases with no verdict.

### 3. Check the result

- **Vulnerabilities:** open `hr-app-02`. The CMDB owner (D. Novak) has
  **departed**, and deploys, tickets and naming point to HR Systems. The owner
  reasoning shows this and flags the stale record.
- Open `db-stg-01`. It has no CMDB owner. Reassign it by hand, for example to
  R. Iyer (Data).
- **Teams:** each team's digest, ready to paste.
- Sign in as an engineer (`mchen@demo.com`, `riyer@demo.com`). You see only
  your own team's cases. **Mark fixed** moves a case to *awaiting re-test*, and
  only a clean later import or scan closes it.

You can also upload Trivy JSON or Scout SARIF reports (`data/scans/*.json`)
before step 2. Those findings become cases in the same way.

## Data: what's real and what's synthetic

| Data | Real or synthetic | Source |
| --- | --- | --- |
| Trivy scan reports (`data/scans/`) | **Real** | Trivy scans of public images: node 14, nginx 1.18, python 3.9-slim, alpine 3.9, php 8.5-fpm |
| CISA KEV and EPSS feeds (`data/feeds/`) | **Real** | Public CISA and FIRST feeds, bundled |
| CMDB, people directory, deploy log, tickets, image labels | **Synthetic** | Generated from `data/synthetic/master.yaml` by `go run ./cmd/gensynth` |
| CrowdStrike KEV CSV exports | **Synthetic** | Same generator, in CrowdStrike's KEV export column format |

No real company can publish its asset inventory or staff list, so Vuln2Own
puts a fictional organization around real scanner output. That organization
contains deliberate traps whose correct answer is known in advance, so you can
check the results:

- `hr-app-02`: the CMDB owner has left the company (stale record).
- `db-stg-01`: no CMDB owner at all.
- `hr-app-02.demo.local`: the same host under a different name (tests Nexus fuzzy merge).
- `hr-db-01 / CVE-2026-32202`: resolved on Dec 5, then reappears on Dec 12 (tests reopening).

### Using your own CMDB and directory

The evidence loader reads plain CSV files from `SYNTH_DIR`. To use real data,
export from your CMDB (for example the ServiceNow `cmdb_ci_server` table) and
your HR directory, map the columns, and point `SYNTH_DIR` at that folder:

| File | Columns |
| --- | --- |
| `cmdb.csv` | `hostname,ip,team,service,environment,owner_name,owner_email` |
| `directory.csv` | `name,email,team,title,status` (`active` or `departed`) |
| `deploys.csv`, `tickets.csv`, `image-labels.json` | must exist, but a header-only CSV and `[]` are fine; owner guesses are weaker without them |

Limits: the files load at startup (restart to refresh), there's no scheduled
sync or upload page, and owner edits made in the UI are stored in SQLite, not
written back to the CMDB.

## How this maps to the judging rubric

| Criterion | Where to look |
| --- | --- |
| **User value** | [The problem](#the-problem), [Expected impact](#expected-impact-and-assumptions), [Adoption barriers](#adoption-barriers) |
| **Technical execution** | [Architecture](#architecture), [Failure handling](#failure-handling), [Known limitations](#known-limitations--future-work), `go test ./...` passes |
| **Presentation** | Demo video and [docs/demo/script.md](docs/demo/script.md) |
| **Documentation** | [Workflow](#workflow-import-crowdstrike-then-triage), [Run locally](#run-locally), [Configuration](#configuration), [Reproduce the evaluation](#reproduce-the-evaluation) |

## Expected impact and assumptions

### Measured on the bundled data

Counted directly from the files in `data/` with the same exact key the app
uses (`internal/app/merge/exact.go`). No model is involved. The first three
rows are **real** scanner and feed data. Rows marked *Synthetic* come from the
fictional organization (see [Data](#data-whats-real-and-whats-synthetic)) and
only show the scenarios the demo tests.

| Signal | Count | Why it matters |
| --- | --- | --- |
| Raw Trivy findings across 5 real images | **2,513** | what a scanner hands an engineer |
| Cases after the exact merge (image + package + CVE) | **2,508** | Trivy alone has few duplicates; merging pays off across tools (Trivy + Scout + CrowdStrike) |
| Cases whose CVE is in **CISA KEV** (known exploited) | **11** (0.4%) | the findings that matter are buried |
| *Synthetic:* servers whose CMDB owner has **left** or is **missing** | **2 of 13** | planted test cases, not a real-world rate; they show what happens without owner checks |
| *Synthetic:* CrowdStrike rows marked *Actively used* (Dec 12) | **6 of 11** | planted test cases for prioritization |

### Time saved: worked estimate (assumptions, not measurements)

| Assumption | Value |
| --- | --- |
| Analyst time to find and verify an owner by hand (CMDB, directory, tickets) | 10 min per issue |
| Owner checks needed per week (new KEV/critical issues after merge) | 30 |
| Vuln2Own: analyst reviews the proposed owner and its evidence | 1 min per issue |

→ about **4.5 analyst-hours a week** saved on owner lookup alone
(30 × 9 min). Change the inputs to match your environment.

The largest benefit is in outcomes rather than hours. The 11 known-exploited
findings (real) and the orphaned servers (synthetic test cases) are surfaced and routed, not buried in a
2,513-row broadcast. "Fixed" also requires a clean re-test.

### Before and after

| What changes | Before | With Vuln2Own |
| --- | --- | --- |
| Duplicates across Trivy, Scout and CrowdStrike | merged by hand | one case per issue; merge decisions logged and undoable |
| Owner | manual lookup | evidence gathered by code, owner proposed with reasoning |
| Stale owner | found when a ticket bounces | flagged during triage |
| What engineers receive | one org-wide broadcast | a digest scoped to their team |
| "Fixed" means | the engineer says so | a re-test confirms it |

## Adoption barriers

- Connectors are **file imports** today: CrowdStrike KEV CSV, Trivy JSON and
  Scout SARIF. There are no live API integrations yet.
- Owner evidence comes from a **synthetic** CMDB and directory. A real
  deployment needs CSV exports mapped to the expected columns (see
  [Using your own CMDB](#using-your-own-cmdb-and-directory)). There's no live
  ServiceNow or HR connector yet.
- Sign-in uses demo accounts only. There is no SSO.
- Scout lookups go through Docker's online service. Private company images
  would need IT Security's approval first.

## Failure handling

- **Model output:** strict JSON with schema validation. Owners must be
  grounded in the gathered evidence. Calls are retried, and anything that
  still fails is marked `needs_review` rather than accepted.
- **Rate and cost:** `MAX_CONCURRENCY` caps model calls in flight. Re-runs
  judge only cases with no verdict or flagged `needs_review`. Live runs require
  sign-in.
- **Imports:** a complete export resolves anything it no longer reports and
  records the reason. A *partial* export never resolves anything. Merges can be
  undone, and suspicious imports are held for confirmation.
- **Scanners:** image references are checked against a strict pattern and
  passed as argument lists, never through a shell. Scans have timeouts and size
  limits. A registry digest check skips images that haven't changed.
- **Observability:** every model call is logged to `model_calls` (task,
  requested and served model, routing, tokens, latency). `DEV_TOOLS=1` adds a
  live drawer that shows the calls.

## Reproduce the evaluation

Follow [Workflow: import CrowdStrike, then triage](#workflow-import-crowdstrike-then-triage)
and check each step against its expected result. Then record the triage run's
counters in [Fill in after a live triage run](#fill-in-after-a-live-triage-run).

## Technology

| Layer | What we used | Why |
| --- | --- | --- |
| Language and server | **Go 1.27**, standard `net/http`, one binary | simple deploys; goroutines make the parallel model calls cheap |
| UI | **htmx 2.0.4** + SSE extension, server-rendered HTML templates, Lucide icons | no JavaScript build step; the live triage wall streams over Server-Sent Events |
| Storage | **SQLite** via `modernc.org/sqlite` (pure Go, no CGO), embedded migrations | one file on one volume; easy to reset for a demo |
| AI | **Fireworks Nexus Auto** (`model: "auto"`) through the OpenAI-compatible Chat Completions API | open-weight models, routed per request; see [How we used Fireworks Nexus](#how-we-used-fireworks-nexus) |
| Concurrency | `golang.org/x/sync/errgroup` + a semaphore (`MAX_CONCURRENCY`) | caps model calls in flight |
| Auth | bcrypt (`golang.org/x/crypto`), httpOnly session cookies, CSRF tokens | role-scoped demo accounts |
| Scanners | **Trivy** `v0.77.0`, **Docker Scout** CLI `v1.30.0` (optional) | scan in the app, or upload Trivy JSON / Scout SARIF |
| Threat data | **CISA KEV** and **FIRST EPSS** feeds, bundled | known-exploited and exploit-likelihood signals for priority |
| Synthetic data | `cmd/gensynth` + `gopkg.in/yaml.v3` | builds the fictional organization from one YAML file |
| Hosting | **Fly.io**: one machine, one volume, Docker image with Trivy bundled | live demo at https://vuln2own.fly.dev |
| Desktop (optional) | **Wails v2** | same UI in a native window (`./vuln2own` desktop build; `serve` for web) |
| Built with | **Claude Code through the Nexus CLI** (`nexus claude on --model auto`) | all coding routed through Nexus |

## Architecture

One Go binary serves the htmx pages, the SSE wall and the `/api/v1` JSON API,
and stores everything in SQLite. The web and API layers call `core.Service`
only. See [`docs/design.md`](docs/design.md) and [`docs/adr/`](docs/adr/) for
every decision.

<details><summary>Full feature list</summary>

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

</details>

## Run locally

Requirements: Go 1.27+. Optional: `trivy` and Docker Scout CLIs for in-app
scans (uploads work without them).

```bash
export FIREWORKS_API_KEY=...          # Fireworks key used for model calls
go run ./cmd/vuln2own                 # http://localhost:8080
```

### Develop in the devcontainer

The repo ships a VS Code / devcontainer setup (`.devcontainer/`) for developing
inside a container with Go, the worktree mounts and Claude Code wired through
Nexus.

1. On the host, create `~/.fireworks.env` with a single value:

   ```bash
   FW_API_KEY=<your Fireworks API key>
   ```

   The devcontainer passes this file to the container (`--env-file`) and its
   `postCreateCommand` logs Nexus in with the token, enables Nexus Auto
   (`nexus auto --providers fireworks`) and runs `nexus claude on --model auto`
   — so the container **auto-starts Nexus Claude** (routed through Nexus Auto),
   then downloads Go modules.
2. Open the repo folder in VS Code and **Reopen in Container** (or use the
   devcontainer CLI). Port `8080` is forwarded; the worktree root
   (`../../worktrees/personal/<repo>`) and `~/.gitconfig-personal` are mounted.
3. Inside the container, run the app the same way:

   ```bash
   go run ./cmd/vuln2own serve      # http://localhost:8080
   ```

   The model-call key for the app itself is `FIREWORKS_API_KEY` (set it in
   your shell or a project dotenv; `FW_API_KEY` is the Nexus CLI/build key).

<a id="demo-accounts"></a>Open `http://localhost:8080` and sign in with a demo account (quick buttons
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
5. Sign in as an engineer → Overview is scoped to that team (My team is still at `/my-team`).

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
| `DEV_TOOLS` | `false` | Enable the dev tools drawer (Ctrl+Alt+F) showing live Nexus API calls; `1`/`on`/`true`/`yes` enables |
| `SCAN_ALLOWLIST` | `alpine:3.7,alpine:3.8,alpine:3.9,alpine:3.10,memcached:1.5-alpine,haproxy:1.8-alpine,nginx:1.14-alpine` | Comma-separated images allowed for in-app scans/schedules (demo abuse guard); each image can be scanned once |
| `SCANNER_BIN_DIR` | `~/.local/share/vuln2own/bin` | Where the in-app installer puts scanner binaries |
| `COOKIE_SECURE` | auto on Fly | Force the Secure cookie flag |
| `API_URL` | — | Reserved for the remote client |

## How we used Fireworks Nexus

### Building with Nexus

The whole project was built through the Nexus CLI (`nexus claude on --model
auto`), so build activity shows under the build key in Nexus Analytics.

### Nexus Auto in the scanner evaluation process

Vuln2Own splits the work into **facts**, handled by code, and **judgments**,
handled by Nexus Auto. Parsing, exact dedupe, KEV/EPSS lookup and evidence
gathering are deterministic Go. The model is called only where judgment is
needed, and every answer is checked against the facts before it is saved.

```mermaid
flowchart TD
  S[Trivy JSON / Scout SARIF / CrowdStrike CSV] --> P[Parse + exact merge<br/>code]
  P -->|rows the rule can't match| FM[Nexus Auto: fuzzy_merge<br/>batches of 40]
  P --> C[Cases]
  FM -->|high confidence: applied<br/>medium/low: review queue| C
  C --> E[Evidence by code<br/>CMDB · directory · deploys · tickets · labels · KEV/EPSS]
  E --> O[owner]
  E --> PR[priority]
  E --> R[reachability]
  E --> F[fix]
  O & PR & R & F --> V{Schema + grounding<br/>validators}
  V -->|pass| SAVE[Verdict saved, owner assigned, case to Open]
  V -->|fail twice| NR[needs_review]
  SAVE --> D[Nexus Auto: digest<br/>one per team]
```

**Where Nexus Auto is called:**

| Task | When | Input | Output (strict JSON) | Checked by code |
| --- | --- | --- | --- | --- |
| `fuzzy_merge` | CrowdStrike import, for rows the exact rule can't match | up to 40 candidates (asset, package, versions, CVE, source) | groups of ids with `high`/`medium`/`low` confidence and a reason | every id must come from the batch; only `high` is applied (and can be undone), `medium`/`low` go to a review queue |
| `owner` | triage, per case | case facts + evidence list with ids | team, person, `high`/`conflicting`/`unknown`, `stale_record`, `relied_on` | `relied_on` must cite real evidence ids; a team is required unless confidence is `unknown` |
| `priority` | triage, per case | same | `critical`/`high`/`medium`/`low` + `relied_on` | allowed values; evidence ids |
| `reachability` | triage, per case | same | `reachable`/`not_reachable`/`unknown` + `relied_on` | allowed values; evidence ids |
| `fix` | triage, per case | same + the fixed versions the scanners reported | outline, steps, `fixed_version` | `fixed_version` must be one the scanners reported, so the model can't invent a version |
| `digest` | end of a triage run, per team | that team's judged cases | message + cited case ids | every case id must belong to that team's run |

**How the calls run:**

- **Parallel:** the four judgments for a case run at the same time, and cases
  run concurrently up to `MAX_CONCURRENCY` (default 32) calls in flight.
- **Deterministic settings:** `model: "auto"` and `temperature: 0`. Each call
  sends an `x-fireworks-session-id` (for example `vuln2own:merge:<import id>`),
  so related calls group together on the Nexus side.
- **Retries:**
  - **HTTP errors:** 429 and 5xx responses back off and retry, up to 3
    attempts, honouring `Retry-After`.
  - **Bad answers:** output that fails to parse or validate is retried once,
    with the exact error sent back to the model ("relied_on cites unknown
    evidence id …").
  - **Still failing:** the case is flagged `needs_review`. Nothing unverified
    is saved as fact.
- **Code has the last word:**
  - Container images marked *external* (third-party images the organization
    runs but doesn't build) are never given an owner, whatever the model says.
  - A case moves from **New** to **Open** only when the owner judgment
    passed validation.
- **Works without a model:** if no key is set or Nexus is unreachable, imports
  still apply the exact merge and resolve findings that disappear; only fuzzy
  merge is skipped.

**Observability:** every call is written to the `model_calls` table: task,
requested model, **served model** (from the response), routing (`nexus-auto`
or `pinned`), tokens, latency, status, and Fireworks trace id. The Triage runs
and Overview pages show the routing split, for example "N calls · 100% routed
by Nexus Auto". `DEV_TOOLS=1` adds a live drawer (Ctrl+Alt+F) showing each
request and response.

**Open-weight only:** no closed-provider keys are stored or sent. The default
is `auto`. A per-task pin (`MODEL_OWNER`, `MODEL_FIX`, and so on) must be in
the `ALLOWED_MODELS` allowlist, or the app refuses to start. A live check with
`auto` returned `deepseek-v4p1-flash-1214-ultrafast` (`nexus-auto`) in about
0.9 s.

**Why Nexus Auto fits:** the calls vary a lot. Owner reasoning over conflicting
evidence is harder than choosing a priority from KEV and EPSS. Auto routes each
request to a suitable open model without hand-tuning per task, and the
served-model log shows what it picked.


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

The same Go binary can also run as a native desktop app via
[Wails v2](https://wails.io) (Linux WebKit2GTK, Windows WebView2) — no Electron,
no separate frontend build. The desktop shell starts the existing HTTP server
on `127.0.0.1:<ephemeral port>` and opens it in a native window, so login,
htmx and SSE work exactly as in the browser; all app behavior stays on one
code path. See [ADR 0025](docs/adr/0025-adr-wails-desktop-shell.md).

```bash
./vuln2own-linux-amd64          # open the desktop app (desktop build)
./vuln2own-linux-amd64 serve    # run the web server (also default in server-only builds)
./vuln2own-linux-amd64 version  # print version
```

Build (Linux needs GTK3 + WebKit2GTK 4.1 dev packages):

```bash
sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev
./scripts/build-desktop.sh   # tmp/vuln2own-linux-amd64 (Linux desktop) + tmp/vuln2own-windows-amd64.exe
```

- Runtime on Kubuntu/Ubuntu: `libgtk-3-0 libwebkit2gtk-4.1-0` (install the
  WebKit one if the window fails to start: `sudo apt-get install -y libwebkit2gtk-4.1-0`).
- The Windows `.exe` is cross-compiled without CGO (`-H=windowsgui`) and needs
  the WebView2 runtime, present with Edge on Windows 10/11.
- `scripts/build.sh` still builds the static cross-platform server binaries
  (`CGO_ENABLED=0`, bare invocation = `serve`); Docker/Fly run `vuln2own serve`.
- Desktop mode uses the same env/paths as `serve` (`DB_PATH`, `SYNTH_DIR`,
  `FEEDS_DIR`, `NEWS_DIR`, `FIREWORKS_API_KEY`, …); it forces loopback HTTP so
  secure cookies are disabled in that mode.

## Screenshots

Live captures from https://vuln2own.fly.dev (signed in as IT Security; dark theme).
All images are in [`docs/demo/screenshots/`](docs/demo/screenshots/).

| | |
| --- | --- |
| ![Login](docs/demo/screenshots/live-01-login.png) **Sign in** — seeded demo accounts with quick sign-in buttons (IT Security + S. Okafor, "Show all users" toggle). | ![Overview](docs/demo/screenshots/live-02-overview.png) **Overview** — severity/KEV/no-owner/needs-review tiles and open items by team. |
| ![Vulnerabilities](docs/demo/screenshots/live-03-vulnerabilities.png) **Vulnerabilities** — merged cases with filters (status, severity, source, team, external containers, cannot-fix, tag, KEV) and bulk actions. | ![Case drawer](docs/demo/screenshots/live-04-case-drawer.png) **Case drawer** — verdict (owner, priority, reachability, fix), evidence, findings, comments, status/assignee actions and history. |
| ![Watch](docs/demo/screenshots/live-05-watch.png) **Watch** — vulnerability news stream (CISA KEV + NVD/OSV/CISA/MSRC) and dynamic tag cloud over current cases. | ![Triage runs](docs/demo/screenshots/live-06-triage.png) **Triage runs** — start a Nexus Auto run, live wall, and past runs. |
| ![Resources servers](docs/demo/screenshots/live-07-resources-servers.png) **Resources → servers** — CMDB inventory with teams, environments and edit controls. | ![Resources containers](docs/demo/screenshots/live-08-resources-containers.png) **Resources → containers** — tracked images, applications and internal/external ownership. |
| ![Scans & reports](docs/demo/screenshots/live-09-scans-reports.png) **Scans & reports** — CrowdStrike import, image scans (allowlisted demo images), uploads, schedules, activity, tracked images. | ![Teams](docs/demo/screenshots/live-10-teams.png) **Teams** — per-team digests generated by triage runs. |
| ![Settings](docs/demo/screenshots/live-11-settings.png) **Settings** — Docker Scout credentials (coming soon), default schedule, timezone/theme, model routing. | |
