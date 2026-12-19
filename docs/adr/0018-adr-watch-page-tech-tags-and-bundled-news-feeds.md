# 0018. Watch page with dynamic technology tags and bundled vulnerability news feeds

- Status: Accepted
- Date: 2026-12-19

## Context

Owners need context for triage: which technologies their findings touch and
which vulnerabilities are being exploited right now. Hardcoding a list of
technology tags would drift from real scan data; pulling NVD/OSV/RSS live at
runtime would add rate limits, flakiness and network dependencies to the demo.
The CISA KEV feed is already bundled in `data/feeds/kev.json`.

## Decision

- Add a **Watch** page (`/watch`, any signed-in user) with three parts:
  a **dynamic tag cloud** over current cases, a **vulnerability news stream**,
  and a **cases panel** filtered by the selected tag.
- Tags are **derived at query time** from the packages/products of each case's
  linked findings (Trivy/Scout `package`, CrowdStrike product strings) via a
  small normaliser (`core.TagFor`: `libssl*` → `openssl`, `Windows Server …` →
  `windows`, `linux-signed` → `linux`, `.NET Core` → `.net`, …; unmatched
  values fall back to their first token). Nothing is stored, so tags appear and
  retire automatically as scans/imports change the findings.
- The same tag is a **cross-cutting filter**: `CaseFilter.Tag` filters
  `ListCases` (SQL `EXISTS` over `case_findings`/`findings` with prefix
  expansion from `core.TagPrefixes`) and the Vulnerabilities filter bar exposes
  a Tag dropdown (`?tag=…`).
- The **news stream** is a normalised `core.NewsItem` list combining CISA KEV
  additions (from `enrich.Feeds`, newest `dateAdded` first) with optional
  bundled sources: **NVD** CVE JSON 2.0 (recent CVEs per keyword), **OSV**
  package advisories, **CISA alerts RSS** and **MSRC Update Guide RSS**.
  `scripts/fetch-news.py` writes them to `data/feeds/news/*.json` (`NEWS_DIR`),
  committed/ baked into the image and loaded at startup — **offline-first**,
  refreshed by running the script (cron/CI/manual), not by the app at runtime.
  Missing files simply mean fewer sources. Source chips and a date window
  (`since=7|30|90|all`) narrow the stream; tag selection filters both the
  stream (by item tags) and the cases panel.
- No model calls are involved; this is structured feed data and SQL
  aggregation.

## Consequences

- Demo is deterministic offline and survives NVD/OSV rate limits.
- Bundled news is a snapshot: freshness depends on re-running
  `scripts/fetch-news.py` (same model as `data/feeds/kev.json`). A runtime
  auto-refresh for news can be added later behind an env toggle if wanted.
- Tag quality depends on the alias map; unknown packages still surface as
  their own tag instead of being dropped.
