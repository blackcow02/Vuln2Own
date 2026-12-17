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
Fly.io with one volume at `/data`. **Decisions:**
[ADR 0013](adr/0013-local-first-single-binary-optional-fly-deploy.md).

_Not built yet._

## 4. Storage and data model

SQLite (`modernc.org/sqlite`) with embedded migrations; synthetic world
loaded at startup. **Decisions:**
[ADR 0007](adr/0007-sqlite-for-storage.md).

_Not built yet._ Table list to be finalised with the store package.

## 5. Inputs and parsing

CrowdStrike CSV, Trivy JSON and Docker Scout SARIF all parse into one common
finding shape. **Decisions:**
[ADR 0004](adr/0004-inputs-crowdstrike-csv-trivy-json-docker-scout-sarif.md).

_Not built yet._

## 6. Processing pipeline

Facts come from code; the model only judges and drafts. Merge → enrich →
evidence → parallel judgments → team digests; latest export is current state;
fuzzy merges are auditable and reversible. **Decisions:**
[ADR 0003](adr/0003-facts-from-data-judgment-from-the-model.md),
[ADR 0006](adr/0006-every-model-call-through-nexus-auto.md),
[ADR 0009](adr/0009-crowdstrike-imports-with-fuzzy-dedupe-and-reversible-merges.md),
[ADR 0010](adr/0010-latest-crowdstrike-export-is-the-current-state.md).

_Not built yet._

## 7. Scanning and caching

Trivy and Scout are optional runtime capabilities; cache keyed by tag/digest
+ scanner + DB version; Trivy DB warmed into the cache dir, not embedded.
**Decisions:**
[ADR 0008](adr/0008-image-scans-by-tag-optional-digest-pin-cached.md).

_Not built yet._

## 8. Model calls via Nexus

Every runtime call goes to Fireworks with model `auto` (Nexus Auto), open
weight only, per-task overrides via `MODEL_<TASK>`, logged to `model_calls`.
**Decisions:**
[ADR 0006](adr/0006-every-model-call-through-nexus-auto.md).

_Not built yet._

## 9. Web UI and auth

htmx + Web Awesome + Lucide, all embedded; seeded demo accounts, sessions,
CSRF; replay default, live behind sign-in. **Decisions:**
[ADR 0011](adr/0011-web-awesome-components-and-lucide-icons.md),
[ADR 0012](adr/0012-seeded-demo-accounts-no-sso-this-week.md).

_Not built yet._

## 10. API surface

_Not built yet._ Route table to be added with `internal/api`.

## 11. Safety and limits

Replay by default; sign-in and rate limits for live runs/scans; strict image
reference validation and argument-list-only scanner exec; upload caps.
**Decisions:**
[ADR 0012](adr/0012-seeded-demo-accounts-no-sso-this-week.md),
[ADR 0008](adr/0008-image-scans-by-tag-optional-digest-pin-cached.md).

## 12. Open questions and future work

- Open-weight category: build tooling or app only? (noted in ADR 0006)
- Confirm Nexus Auto rate limits allow ~1,000 calls per run.
- Which public images and repos to use for real scanner output?
- Does the free Docker Hub account allow enough Scout scans?
- Fly.io machine size and free-plan terms.
- Future work: report-back loop, Zoom bot, MCP server, private registries,
  live connectors, SSO, GitHub App / CI upload tokens.
