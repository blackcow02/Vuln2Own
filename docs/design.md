# Vuln2Own — as-built design

> **Status: early / pre-implementation.** This document describes what the
> system actually is as it is built. Sections marked _not built yet_ are
> placeholders. Decisions and their rationale live in the linked ADRs; the
> source design lives in
> [`docs/research/2026-12-17-research/`](research/2026-12-17-research/).

## 1. Purpose and scope

Vuln2Own turns findings from every security scanner into one list of real
issues, each routed to the team that owns it. Scope is frozen for the build
week. **Decisions:** [ADR 0002](adr/0002-product-scope-route-scanner-findings-to-owners.md).

## 2. System overview

One Go binary serves htmx pages, HTML fragments and the JSON API; both layers
call `core.Service` only. **Decisions:**
[ADR 0005](adr/0005-one-go-binary-with-htmx-behind-core-service.md).

_Not built yet._ Component diagram to be added when the foundation lands.

## 3. Runtime and deployment

Local-first single binary; the same artifact runs in a container and on
Fly.io with one volume at `/data`. TLS on Fly.io is handled by Fly's managed
certificates (for `*.fly.dev` and custom domains); no Cloudflare proxy in
front. **Decisions:**
[ADR 0013](adr/0013-local-first-single-binary-optional-fly-deploy.md).

_Not built yet._

## 4. Storage and data model

SQLite (`modernc.org/sqlite`) with embedded migrations; synthetic world
loaded at startup. Tables include `users` (with `timezone`), `sessions`,
`settings`, `scan_schedules`, plus the findings/cases/imports/model tables.
**Decisions:**
[ADR 0007](adr/0007-sqlite-for-storage.md),
[ADR 0014](adr/0014-scheduled-image-scans.md).

_Not built yet._ Table list to be finalised with the store package.

## 5. Inputs and parsing

CrowdStrike CSV, Trivy JSON and Docker Scout SARIF all parse into one common
finding shape. Resources in scope are servers and container images; repo
scanning and CODEOWNERS/grep evidence are tabled. **Decisions:**
[ADR 0004](adr/0004-inputs-crowdstrike-csv-trivy-json-docker-scout-sarif.md).

_Not built yet._

## 6. Processing pipeline

Facts come from code; the model only judges and drafts. Merge → enrich →
evidence → parallel judgments (4 calls per case: owner, priority, reachability,
fix) → team digests; latest export is current state (absence = resolved, with a
partial-export guard); fuzzy merges are auditable and reversible. **Decisions:**
[ADR 0003](adr/0003-facts-from-data-judgment-from-the-model.md),
[ADR 0006](adr/0006-every-model-call-through-nexus-auto.md),
[ADR 0009](adr/0009-crowdstrike-imports-with-fuzzy-dedupe-and-reversible-merges.md),
[ADR 0010](adr/0010-latest-crowdstrike-export-is-the-current-state.md).

_Not built yet._

## 7. Scanning and caching

Trivy and Scout are optional runtime capabilities; cache keyed by tag/digest
+ scanner + DB version; Trivy DB warmed into the cache dir, not embedded.
Tracked images can be scanned on a flexible schedule (daily, weekly, monthly at
a time of day, stored UTC, shown in the user's timezone); scheduled scans
resolve the tag to a digest first and skip pulling when digest and DB version
are unchanged. **Decisions:**
[ADR 0008](adr/0008-image-scans-by-tag-optional-digest-pin-cached.md),
[ADR 0014](adr/0014-scheduled-image-scans.md).

_Not built yet._

## 8. Model calls via Nexus

Every runtime call goes to Fireworks with model `auto` (Nexus Auto), open
weight only, per-task overrides via `MODEL_<TASK>`, logged to `model_calls`.
Development reuses the existing dev key; the app moves to its own
`vuln2own-runtime` key before submission. **Decisions:**
[ADR 0006](adr/0006-every-model-call-through-nexus-auto.md).

_Not built yet._

## 9. Web UI and auth

htmx + Web Awesome + Lucide, all embedded; seeded demo accounts (quick
sign-in buttons), sessions, CSRF; all views require sign-in; no replay mode.
Times display in the user's preferred timezone. **Decisions:**
[ADR 0011](adr/0011-web-awesome-components-and-lucide-icons.md),
[ADR 0012](adr/0012-seeded-demo-accounts-no-sso-this-week.md),
[ADR 0015](adr/0015-no-replay-mode-sign-in-required.md).

_Not built yet._

## 10. API surface

_Not built yet._ Route table to be added with `internal/api`.

## 11. Safety and limits

No replay mode (ADR 0015): every app route requires sign-in, live runs/scans
are rate limited, strict image reference validation and argument-list-only
scanner exec apply, and uploads are capped. The Fireworks key lives only in a
server environment variable; Docker Scout credentials are set in Settings and
persisted in SQLite, never returned by the API or logged. **Decisions:**
[ADR 0012](adr/0012-seeded-demo-accounts-no-sso-this-week.md),
[ADR 0015](adr/0015-no-replay-mode-sign-in-required.md),
[ADR 0008](adr/0008-image-scans-by-tag-optional-digest-pin-cached.md).

## 12. Open questions and future work

- **Blocked:** CrowdStrike CSV schema and a redacted sample export are needed
  before the CrowdStrike parser and synthetic exports can be finalised.
- Confirm Nexus Auto rate limits allow ~1,000 calls per run.
- Which public container images to use for real scanner output? (Repos are
  tabled; focus is container images.)
- Does the free Docker Hub account allow enough Scout scans?
- Fly.io machine size and free-plan terms; rate limits and cookie/TLS settings
  to review for Fly deployment.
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
