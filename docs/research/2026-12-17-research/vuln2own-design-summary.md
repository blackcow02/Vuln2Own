# Vuln2Own: design summary

Dec 17, 2026 · @Derek Wolf

## Problem and pitch

Vuln2Own turns findings from every security scanner into one list of real issues, each routed to the team that owns it.

**Problem.** Findings arrive from CrowdStrike (servers), Trivy and Docker Scout (containers and code). Nobody knows who owns each affected system, so IT Security broadcasts everything to everyone through Zoom, email and spreadsheets. Engineers tune it out, real risks get lost, and fixes are never reported back.

**Solution.** Vuln2Own reads every scanner’s output and merges duplicates into one case per real issue. It works out each case’s likely owner from the evidence available and judges whether the case matters, in parallel, within seconds. Each team then gets one short digest covering only its own servers, containers and code.

**Name.** Vuln2Own plays on Pwn2Own, the well-known hacking contest: attackers pwn, defenders give every vulnerability an owner.

**Tagline.** Every vulnerability gets an owner.

**Closing line for the demo.** Because you can’t Patch2Own what nobody owns.

**Guiding rule.** Facts come from data; judgment comes from the model. Versions, severities, CVE details, file and line references and owners on record come from files or code. The model only weighs evidence, decides, explains and drafts text.

## Inputs and scanning

Findings come from three kinds of source through three parsers, one per file format.

| Parser | Reads | Covers | How it arrives |
| --- | --- | --- | --- |
| CrowdStrike CSV | Export from IT Security | Servers | Upload |
| Trivy JSON | `trivy image` and `trivy fs` output | Containers and application code | In-app scan or upload |
| SARIF | `docker scout cves` output | Containers | In-app scan or upload |

### In-app container scanning

The user enters an image and picks Trivy, Docker Scout or both. With both, the two scans run at the same time.

- **Image reference:** a tag such as `node:14`, with an optional digest pin (`sha256:` plus 64 hex characters), or a full reference pasted as `name:tag@sha256:…` or `name@sha256:…`.
- **Trivy:** `trivy image --format json --skip-db-update <ref>`, with its vulnerability database baked into the container at build time.
- **Docker Scout:** standalone binary, `docker scout cves --format sarif registry://<ref>`, authenticated with a Docker Hub username and personal access token stored as a server secret. Confirm the exact standalone invocation at install time.
- **Uploads:** Trivy JSON or Scout SARIF files for private images or scans run elsewhere.

### Report history and updates

Each image keeps a history of reports per scanner. A new report is compared with the previous report **from the same scanner**, giving fixed, new and unchanged counts. Only new findings go to the model; fixed ones close their cases.

When both scanners ran, a separate agreement view shows findings found by both, by Trivy only and by Scout only. The model checks the single-scanner ones for naming mismatches.

### Caching

| Input | What gets scanned | Cache key | Freshness |
| --- | --- | --- | --- |
| Tag only | Whatever the tag points to now | Tag + scanner + database version | About 24 hours |
| Tag + digest, or digest only | Exactly that build | Digest + scanner + database version | Until the database updates |

- The scanned digest is always recorded from Trivy’s output, so history shows when a tag moved.
- If a pinned digest no longer matches the tag, the pinned build is scanned and a note says so.
- **Scan** uses a fresh cached report; **Rescan** forces a new scan.
- Trivy’s analysis cache and Scout’s SBOM cache point at a persistent folder, so forced rescans skip most of the pulling.
- Concurrent requests for the same image wait for the scan already running.

### Fact enrichment

Bundled local files, never live calls during the demo: CISA KEV (actively exploited), EPSS (likelihood of exploitation in 30 days) and NVD descriptions with fixed versions.

## Pipeline

*Diagram: Code gathers the facts; the model only judges and drafts (Vuln2Own pipeline · 6 steps)*

Only the fuzzy merge, the four judgments and the team digests call the model; every fact they use comes from the steps before them.

- **Re-runs are incremental.** After a report update, only new findings enter steps 3–6; unchanged ones keep their earlier verdicts.
- **Owner guesses are grounded.** The owner call sees all the evidence from step 4 and must name which items it relied on, with a confidence level (high, conflicting or unknown).
- **Reachability uses grep hits only.** File and line references appear only if the search found them.
- **Scale.** A full run is roughly cases × 4 calls plus one call per team, about 1,000 calls at the planned data size, run under a concurrency limit.

## CrowdStrike imports and current state

The latest CrowdStrike export is treated as the current state of every host it covers. Each upload becomes an import with a full, auditable history, and the model’s merge decisions can be read and undone.

### How an import works

1. **Upload:** the CSV is dropped on Scans & reports. The original file and its SHA-256 are kept, so the same file uploaded twice is caught at once.
2. **Parse (code):** each row is mapped to the common finding shape. Rows that cannot be parsed are kept with a reason, never dropped silently.
3. **Exact dedupe (code):** same host, CVE and product as a known finding means “still open”, and its last-seen import is updated.
4. **Fuzzy dedupe (Nexus):** the remaining rows go to the model in batches to catch host-name variants, package names that differ between tools and rows with no CVE. High-confidence merges are applied and can be undone; lower-confidence ones go to a review queue.
5. **Reconcile with the previous import:** the current-state rule below is applied.

### Current-state rule

| Situation in the new export | Result |
| --- | --- |
| Finding present before and now | Still open; last seen updated |
| Finding not seen before | New |
| Finding absent, and its host is in the export | Resolved, with the import that resolved it |
| Finding absent, and its host is missing from the export | Stays open and is flagged “host missing” for review |
| A resolved finding reported again | Reopened, keeping its full history |

Example: an issue first seen in the Dec 1 import is absent from the Dec 12 export while its host is present, so it becomes “Resolved Dec 12”; a new issue in the Dec 12 export is added as New.

- **Guard against partial exports:** if an import is missing more than a set share of the hosts in the previous one, it is held for confirmation before anything is resolved.
- **Merged cases:** a case built from several sources (for example CrowdStrike and Trivy) is resolved only when every contributing source’s latest report no longer contains it.
- **Containers and repos** follow the same rule with their own scanner’s latest report per image or repo.

### Import history

- **List** (Import history tab on Scans & reports): when, file, rows, new, resolved, merged by the model, needs review, rejected, Nexus calls.
- **Detail:** summary counts; changes since the previous import (new, resolved, host missing); every merge decision with both sides, confidence and reasoning, and an Undo button; the review queue; rejected rows with reasons; the original file.
- **Vulnerabilities page:** a status filter (Current, Resolved, All). Current is the default; resolved findings show the date and import that resolved them.

### Data and API additions

| Table | Holds |
| --- | --- |
| `imports` | Source, file name, SHA-256, uploaded by and when, status, counts |
| `import_rows` | Raw row, parse result, rejection reason, the finding it became |
| `merge_decisions` | Import, findings merged, decided by code or model, model used, confidence, reasoning, undone at |
| `finding_events` | New, still open, resolved, reopened, host missing: each with its import and time |

`findings` gains first-seen import, last-seen import and resolved-by import.

Routes: `POST /api/v1/imports`, `GET /api/v1/imports`, `GET /api/v1/imports/{id}`, `POST /api/v1/merges/{id}/undo`.

**Demo moment:** open the Dec 12 import, show 47 findings merged by the model, open one and read its reasoning, then show the issue that resolved itself because the latest export no longer reports it.

## Data model

All data lives in SQLite; the synthetic world is loaded from files baked into the container at startup.

| Table | Holds |
| --- | --- |
| `images` | Reference, tag, optional pinned digest, last scanned digest, owning service |
| `reports` | Image, scanner (Trivy or Scout), arrival (scan or upload), digest, scanner database version, timestamp, raw file |
| `report_diffs` | Fixed, new and unchanged lists between consecutive reports from the same scanner |
| `findings` | Source report, asset, package, installed and fixed versions, CVE or other ID, severity |
| `cases` | One real issue after merging: linked findings, service, status |
| `evidence` | Per case: CMDB owner, directory status, naming pattern, deploy log, tickets, image labels, CODEOWNERS, grep hits |
| `verdicts` | Per case: owner, confidence, reasoning, priority, exposure or reachability, fix outline, stale-record flag |
| `digests` | Per team: generated message and the cases it covers |

Also: `users` and `sessions` for sign-in, and the import tables listed under CrowdStrike imports and current state.

**Common finding shape:** source, asset, package, installed version, fixed version, ID, severity. Every parser writes this shape, which is what lets the merge and the diff work across tools.

**Synthetic world (no company data):** three CrowdStrike exports (Dec 1, 5 and 12, about 300 rows each) in which some issues resolve and new ones appear; two demo accounts; a CMDB with some stale owners; a people directory with a few disabled accounts; a deploy log linking repos, images and servers; past tickets; six repos with CODEOWNERS; six teams. Real Trivy and Scout output comes from 3–4 old public images. Deliberate traps: cross-tool duplicates, a mistyped host name, a departed owner, a dev-only package, a KEV-listed CVE. Everything is generated from one master list so the owner guesses make sense.

## Architecture and hosting

One Go binary serves the htmx pages and the JSON API, runs both scanners and keeps data in SQLite, hosted on Fly.io once it works locally.

| Layer | Choice | Notes |
| --- | --- | --- |
| Server | One Go binary, `net/http` | Serves htmx pages, HTML fragments and the JSON API on separate routes |
| Templates | `html/template` or `templ` | Renders pages and fragments |
| Interactivity | htmx | Forms, tabs and buttons swap in HTML fragments from Go |
| Live updates | Server-sent events | htmx SSE extension; the wall fills as each case card arrives |
| UI components | Web Awesome (free core) | Drawer, tabs, badges, progress bar, dialog, copy button; dark theme using the mock-up colours; Inter and JetBrains Mono; Lucide icons |
| Static files | `go:embed` | Web Awesome, fonts, CSS and Lucide SVGs bundled into the binary; no CDN at demo time |
| Concurrency | Goroutines, `errgroup` with `SetLimit` | The concurrency limit for model calls |
| Storage | SQLite via `modernc.org/sqlite` | Pure Go, no C toolchain; synthetic world loaded at startup |
| Scanners | Trivy and Docker Scout binaries | Run with `exec.Command` argument lists; Trivy database baked in; Scout token as a server secret |
| Models | Nexus Auto (model ID `auto`) via the Fireworks inference API | Every runtime model call goes through Nexus; open-weight only (see Fireworks Nexus) |
| Hosting | Fly.io | Check the free-plan terms at sign-up; expect a 1–2 GB machine for scanning |
| Repo | Public GitHub, Dockerfile, README | Optional public image on GitHub’s registry for `docker run` |

### Code structure

The API can become its own service later by changing one setting. The htmx pages never touch the database, scanners or model calls; they call a `core.Service` interface, implemented in-process today and by an HTTP client of the API later.

```text
cmd/vuln2own/main.go      wires everything; picks in-process or remote Service
internal/core/            domain types and the Service interface (no dependencies)
internal/app/             implementation: pipeline, merge, evidence, infer, scan, store
internal/api/             JSON over HTTP at /api/v1; calls core.Service only
internal/web/             htmx pages and fragments; calls core.Service only
internal/client/          (later) core.Service over HTTP to /api/v1
web/templates, web/static embedded with go:embed
```

```go
type Service interface {
    StartScan(ctx context.Context, req ScanRequest) (ScanJob, error)
    UploadReport(ctx context.Context, r ReportUpload) (Report, error)
    StartRun(ctx context.Context, req RunRequest) (Run, error)
    Subscribe(ctx context.Context, runID string) (<-chan Event, error)
    ListCases(ctx context.Context, f CaseFilter) ([]Case, error)
    GetCase(ctx context.Context, id string) (CaseDetail, error)
    TeamDigest(ctx context.Context, team string) (Digest, error)
}
```

`main.go` uses `app.New(...)` when `API_URL` is empty and `client.New(API_URL)` when it is set.

**API routes (versioned from day one)**

| Route | Purpose |
| --- | --- |
| `POST /api/v1/scans` | Start a scan: image, optional digest, scanners |
| `GET /api/v1/scans/{id}` | Scan status and progress |
| `POST /api/v1/reports` | Upload a Trivy, Scout or CrowdStrike file |
| `GET /api/v1/images/{ref}/reports` | Report history and diffs |
| `POST /api/v1/runs` | Start a triage run |
| `GET /api/v1/runs/{id}/events` | Live results as server-sent events (JSON) |
| `GET /api/v1/cases`, `GET /api/v1/cases/{id}` | Cases with filters; one case in detail |
| `GET /api/v1/teams/{team}/digest` | A team’s digest |
| `GET /healthz` | Health check |

**Web routes:** `/`, `/scan` (form post), `/cases/{id}` (drawer fragment), `/events/{run}` (HTML fragments over SSE) and `/digests`, each calling the same `Service` methods.

**Rules that keep the split easy**

1. `internal/web` imports only `core`, never `app`, `store`, `infer` or `scan`; a test lists its imports and fails otherwise.
2. Everything the web does, the API can do: a new need is added to `Service` first, then to both `api` and `web`.
3. API JSON types are separate from database types.
4. Live updates are plain events: the API sends them as JSON, and the web layer renders them as card fragments for htmx.
5. Authentication is middleware from the start: a session cookie for the web pages, a bearer token for API clients.
6. The web layer holds no state; runs, cases and caches live behind `Service`.
7. Errors are defined once in `core` and mapped to HTTP codes in `api` and to messages in `web`.

**Early checks**

- [ ] htmx sends Web Awesome form values (image field, scanner choice) to Go; otherwise use hidden native inputs or `hx-vals`
- [ ] Component event names work with `hx-trigger`
- [ ] Components inserted by htmx swaps and SSE register and render
- [ ] The case drawer opens after its content is swapped in

**Later:** one test running the web handlers against `client.New` and a test API server proves the split works; an MCP server becomes one more API client.

**Not used:** Supabase (free projects pause after a week of inactivity, which could break the link during judging) and Cloudflare Workers (the free plan allows 50 outbound requests per invocation; one run makes about 1,000).

**Safety**

- The default view replays a saved run: instant, free and identical every time.
- Live runs and live scans require sign-in and are rate limited, so a public link can’t spend API credits.
- Image references are checked against a strict pattern and passed to scanners as argument lists, never through a shell.
- Scans have timeouts and size limits, one at a time per image; uploads are capped and must parse as JSON or SARIF.
- Secrets (Fireworks key, Docker Hub token) live only in server environment variables.
- Scout looks vulnerabilities up through Docker’s online service: fine for public images, but company images would need IT Security’s approval.

## Fireworks Nexus

All development and every model call the running app makes go through Fireworks Nexus, so the Analytics and Savings dashboards cover both building and running Vuln2Own.

### Building with Nexus

- The coding agent runs through the Nexus CLI (`nexus claude on --model auto`, already set in the dev container’s `postCreateCommand`). All coding, data generation and debugging happen in that session; no model calls go to other providers during the build.
- Routing preference: set Nexus to open models only, unless the contest rules confirm that the open-weight category covers only the app.
- Screenshots of the Analytics and Savings dashboards are captured every evening, not only on Sunday.

### Running the app on Nexus

- Every backend model call goes to the Fireworks inference API (`https://api.fireworks.ai/inference/v1`, OpenAI-compatible) with the model ID `auto`, which is Nexus Auto. Nexus scores each request and picks the model; the app needs no Nexus CLI.
- Open-weight only at runtime: no closed-provider keys are stored on the Fireworks account or sent as request headers, so closed models have no credential to run with.
- The app uses its own API key (`vuln2own-runtime`), separate from the build key, so Analytics shows build and runtime usage apart.
- The app logs which model served each call, so the wall can show how Nexus split the work.
- This matches the product’s rule: code gathers the facts, and Nexus picks the right model for each judgment.

### Inference calls and model overrides

Every model call is a plain HTTPS request to Fireworks with the runtime API key; `auto` in the model field is what routes it through Nexus. Each task defaults to `auto` and can be pinned to a specific open model through an environment variable.

| Variable | Default | Purpose |
| --- | --- | --- |
| `FIREWORKS_API_KEY` | none (required) | The `vuln2own-runtime` key |
| `FIREWORKS_BASE_URL` | `https://api.fireworks.ai/inference/v1` | Inference endpoint |
| `MAX_CONCURRENCY` | `32` | Calls in flight at once |
| `MODEL_DEFAULT` | `auto` | Model for any task without an override |
| `MODEL_FUZZY_MERGE`, `MODEL_OWNER`, `MODEL_PRIORITY`, `MODEL_REACHABILITY`, `MODEL_FIX`, `MODEL_DIGEST` | empty | Optional pin for that task |

**Lookup rule:** `MODEL_<TASK>` if set, else `MODEL_DEFAULT`, else `auto`.

```go
func modelFor(task string) string {
    if m := os.Getenv("MODEL_" + strings.ToUpper(task)); m != "" {
        return m
    }
    if m := os.Getenv("MODEL_DEFAULT"); m != "" {
        return m
    }
    return "auto"
}
```

**One `infer` function makes every call:**

1. Waits for a slot under `MAX_CONCURRENCY`.
2. Sends the task’s prompt to Fireworks with `model_for(task)`, JSON output and temperature 0.
3. Validates the reply against the task’s Go struct, decoded strictly with unknown fields rejected; one retry with the error attached, then the case is marked “needs review”.
4. Retries rate-limit and server errors with exponential backoff, up to three attempts.
5. Logs served model, routing (`nexus-auto` or `pinned`), tokens and latency to a `model_calls` table that feeds the wall’s counters.

**Override rules**

- Pins must be open-weight model IDs from an allowed list; the app refuses to start otherwise.
- The app prints the effective model per task at startup.
- The wall shows the routing split, for example “1,012 calls · 100% routed by Nexus”.
- Submit with every task on `auto` unless a pin clearly improves the demo, and explain any kept pin in the README.

**Modes:** live runs make real calls for signed-in users; replay reads a saved run and makes none, and is the default on the public link.

### How Nexus shows up in the judging

| Criterion | Nexus evidence |
| --- | --- |
| Required items | Built through the Nexus CLI; Analytics and Savings screenshots |
| Technical execution | Every runtime call routed by Nexus Auto; per-call model log on the wall |
| Presentation / demo | Video closes on the two dashboards, build and runtime keys side by side |
| Docs | README section “How we used Fireworks Nexus” with screenshots and settings |

Savings figures on the dashboard are Fireworks’ estimates against a closed-model baseline; the video and README describe them that way.

### Checks before relying on this

- [ ] Confirm whether the open-weight category applies to build tooling or only to the app
- [ ] Friday: one test call with `auto` from the app; confirm it appears under the runtime key in Analytics and was served by an open model
- [ ] Confirm the response reports which model served the call
- [ ] Confirm Nexus Auto’s rate limits allow about 1,000 calls per run under the concurrency limit

## Screens and navigation

Vuln2Own works like a real application: a sign-in screen, a sidebar of sections, and current vulnerabilities for every server, container and repository. The [app shell mock-up](https://claude.ai/artifact/UmnE6zeUsCBcSXrn7C25vD) is clickable and is the reference for the build.

### Sign-in

- Seeded demo accounts: `security@demo.com` (IT Security, sees every team), `mchen@demo.com` (HR Systems engineer) and riyer@demo.com (Data team engineer); engineers see only their own team.
- Hashed passwords, an httpOnly session cookie, and a CSRF token header that htmx sends on every request that changes something.
- No SSO or sign-up this week; SSO goes on the future-work list.
- Demo moment: Security sees every case; M. Chen sees only the three that are theirs.

### Sidebar sections

| Section | Shows | Default view | Build |
| --- | --- | --- | --- |
| Overview | Tiles by severity, KEV, no owner found, Nexus routing; sources and last scans; open items by team | Tiles | Must have |
| My team | The team digest and its cases; an engineer’s landing page | Cards | Must have |
| Vulnerabilities | Every current issue, merged across sources | Table, with a Cards toggle | Must have |
| Resources | Servers, Containers and Repositories tabs with counts by severity; a row opens that resource’s issues | Table | Must have |
| Scans & reports | Scan an image with Trivy, Scout or both; upload reports; Import history with changes and model merge decisions per import | Form and table | Must have |
| Triage runs | The live card wall during a run; past runs with counters and the Nexus split | Cards | Must have |
| Services | Repo → image → servers grouping | Table | If time allows |
| Teams | Every team’s digest, ready to copy | Cards | If time allows |
| Settings | Model overrides (read-only), data sources, stale CMDB records to review | Lists | If time allows |

### Vulnerabilities page

- **Columns:** severity, ID, package (installed → fixed), resource (type and service), owner with confidence, KEV and EPSS, found by, status.
- **Filters:** status (Current, Resolved or All; Current by default), severity, source, resource type, team or owner, confidence, found by, and text search over CVE, host, image or package. A **group by** option (resource, service, owner) comes after the first build.
- **Table / Cards toggle:** the same query renders a different template fragment.
- **URL state:** the view and every filter live in the query string (for example `?view=cards&sev=critical&kev=1`), so a filtered view can be bookmarked or pasted into Zoom.
- **Detail:** a row opens a drawer with the owner reasoning, the evidence gathered by code and the fix outline; a resource name opens that resource’s page.

### Case actions

The case drawer has two working actions; both are recorded in the case history with who did it and when.

- **Reassign owner:** opens a list of owners. Choosing one moves the case to that team at once, sets its confidence to “Manual” with a note of who reassigned it, updates the owner shown on the Resources page, and puts the case in that engineer’s My team.
- **Mark fixed:** sets the status to “Fixed · awaiting next scan”. It does not resolve the case: the next scan or CrowdStrike import confirms the fix and resolves it under the current-state rule, or the case stays open if the finding is still reported. The action can be undone.
- **History:** the drawer lists first seen, resolved, reassigned and marked-fixed events, matching the `finding_events` table.
- **API:** `POST /api/v1/cases/{id}/owner` and `POST /api/v1/cases/{id}/fixed`, each calling a matching `Service` method.

### Resource page

Name, type, owner with confidence and evidence, last scan; its current vulnerabilities as a table; for containers and repos, report history with fixed, new and unchanged counts and the scanner agreement view.

### How the screens are built

- `wa-page` provides the sidebar layout and collapses it on narrow screens.
- Tables are plain HTML tables in Web Awesome’s native styles; Web Awesome’s free set has no data grid.
- Sorting, filtering and paging happen in Go: the filter form uses `hx-get`, `hx-include` and `hx-push-url`, and Go returns the table fragment.

### Icons

Vuln2Own uses [Lucide](https://lucide.dev) icons (ISC licence) in their outline style, matching the mock-up.

- Only the 20–30 SVG files in use are copied into the repo and embedded with `go:embed`; no icon CDN.
- Lucide is registered as a Web Awesome icon library, so templates write `<wa-icon library="lucide" name="server">` and every component that takes an icon uses Lucide. Check the registration call on Web Awesome’s icons page.
- Fallback if registration is fiddly: a Go template helper, `{{ icon "server" }}`, that outputs the SVG inline and works in htmx fragments.
- Severity is always carried by coloured badges with text; icons are a secondary cue, never the only signal.

| Meaning | Lucide icon |
| --- | --- |
| Server (CrowdStrike) | `server` |
| Container image | `container` |
| Repository | `git-branch` |
| Vulnerability | `bug` |
| Critical or in CISA KEV | `shield-alert` |
| Scan | `scan-line` |
| Upload report | `upload` |
| Team or owner | `users` |
| Search and filters | `search`, `filter` |
| Table and Cards views | `table`, `layout-grid` |
| Settings, sign out | `settings`, `log-out` |

## Demo script and judging fit

The two-minute demo shows chaos turning into routed digests, with a visible speed counter.

1. **The problem (20s):** a Zoom broadcast, an email and a spreadsheet beside raw scanner output. “This is what every engineer gets.”
2. **Sign in as IT Security (10s):** the Overview shows current issues across servers, containers and code.
3. **Import (25s):** upload the Dec 12 CrowdStrike export. Import history shows what is new, what resolved and what the model merged; open one merge and read its reasoning, then show the issue that resolved because the latest export no longer reports it.
4. **Live scan (15s):** start a Both scan on one image; the agreement view shows where Trivy and Scout disagree.
5. **Triage run (25s):** the wall fills while the counter goes from 412 findings to 241 cases and about 1,000 model calls, next to the measured one-at-a-time time.
6. **One case (20s):** hr-app-02. The CMDB owner has left; deploys, tickets and naming all point to HR Systems. The model explains its choice and flags the stale record.
7. **Reassign (15s):** open db-stg-01, which has no owner, and reassign it to R. Iyer on the Data team.
8. **Sign in as R. Iyer (15s):** My team now shows the db-stg-01 issue and a digest ready to paste; mark it fixed and show it waiting for the next scan. “Each team gets only what’s theirs.”

The figures above are placeholders until a real run; the one-at-a-time time must be measured, never estimated. Pre-scan the demo images so they load from cache on camera.

| Criterion (Indie track) | Weight | What carries it |
| --- | --- | --- |
| User value | 40% | A real problem, told from experience |
| Technical execution | 30% | Three-source merge, scanner agreement, evidence-backed owner guesses, facts-versus-judgment split, parallel pipeline |
| Presentation / demo | 25% | Visible speed counter, chaos to routed digests |
| Docs | 5% | README: problem, architecture, how to run |

**Required for submission:** built with Fireworks Nexus; screenshots of the Nexus Analytics and Savings dashboards; a demo video recorded in your own voice.

## Schedule

Submission closes Sunday Dec 20 at 11:59 PM PST (Mon Dec 21, 07:59 UTC).

| When | Goal | Done when |
| --- | --- | --- |
| Thu Dec 17 | Run Trivy and Scout on 3–4 old public images; download KEV and EPSS; build the synthetic world; write the three parsers | All sources load into one list of findings |
| Fri Dec 18 | CrowdStrike imports with the current-state rule, exact and fuzzy merging, evidence gathering, four parallel model calls, streaming wall | All files uploaded, the wall fills with judged cases |
| Sat Dec 19 morning | In-app scanning (Trivy and Scout), report history, diffs, caching, agreement view | A Both scan on one image shows fixed, new and agreement counts |
| Sat Dec 19 afternoon | App shell and sign-in; Vulnerabilities (table and cards), Resources, Scans & reports (with Import history) and Triage runs pages; team digests; Nexus screenshots; rough demo run | The demo runs end to end |
| Sun Dec 20 | Polish, deploy if stable, README, record video, submit, buffer | Submitted |

Do the daily Booster challenge (17:00 UTC, through Dec 19) for Ultra-fast model access.

**Cut order if behind:** the Services, Teams and Settings pages first, then in-app Scout scanning (keep Scout by upload), then in-app Trivy scanning (keep uploads and report updates), then hosting (record locally).

## Scope, risks and open questions

Scope is frozen; new ideas go to the README’s future-work list.

**Out of scope this week:** live CrowdStrike, GitHub or registry connections; private registries; Kubernetes; SBOM formats; ecosystems beyond what Trivy covers; the report-back loop; the Zoom bot or MCP wrapper; any real company data.

| Risk | Mitigation |
| --- | --- |
| Synthetic data doesn’t line up | Generate everything from one master list of teams, people, repos, images and hosts |
| Model invents file references or versions | Show only values from data; the model cites evidence but never creates it |
| Scans are slow or run out of memory | Background jobs with progress, pre-warmed cache, a larger machine, local recording |
| Scout sign-in fails in the container | Fall back to Scout by upload |
| Rate limits or a slow API on camera | Concurrency limit plus the saved-run replay |
| Scope creep | The cut order in Schedule |

**Open questions**

- [ ] Which 3–4 public images and 2 repos to use for real scanner output?
- [ ] Which open-weight model, and what concurrency does it allow?
- [ ] Does the free Docker Hub account allow enough Scout scans for testing and the demo?
- [ ] What Fly.io machine size is needed for scanning, and is it within the free credit?
- [ ] Is the cache freshness window for tag-only scans right at 24 hours?

**Future work:** report-back loop (engineer pastes evidence, closure note drafted), Zoom Team Chat bot, MCP server over the same API, private registries, live CrowdStrike and ServiceNow connections, SSO with the organisation’s identity provider, repository access through a GitHub App or CI (see TODO).

## TODO

### Repository and registry access

The demo uses public and synthetic repos and needs no repository credentials. For real use there are two options.

**Option A: pull with a GitHub App (recommended).**

- Your organisation installs a Vuln2Own GitHub App on the repos it chooses.
- The app asks only for Contents: read and Metadata: read.
- The backend exchanges the app’s private key for an installation token that expires after an hour, then clones or fetches the files it needs.
- Advantages: scoped to chosen repos, no person’s account involved, short-lived tokens, and the organisation can revoke it in one place.
- GitLab and Bitbucket have equivalents (project or group access tokens with read-only scope).

**Option B: push from CI (no repository access at all).**

- Each repo’s CI pipeline runs `trivy fs` on every merge and posts the result to `POST /api/v1/reports` with a Vuln2Own upload token.
- Vuln2Own never reads the code, so this is the easiest to get approved by IT Security.
- The trade-off: no reachability grep and less owner evidence, unless CI also sends CODEOWNERS and a list of call sites.

**What to avoid:** personal access tokens tied to one engineer’s account, and per-repo deploy keys. They work, but they break when the person leaves and are hard to audit.

**How it fits the design**

- Settings gets an “Integrations” area later: connect GitHub, or create an upload token for CI.
- Credential handling: the app’s private key and any tokens live in server secrets, never in SQLite or logs. Installation tokens are fetched when needed and not stored.
- Container registries follow the same pattern: public images need nothing; private ones need a read-only pull credential, stored the same way.
- README framing for judges: “Demo uses public and synthetic repos. In production: read-only GitHub App, or CI pushes Trivy results.”
