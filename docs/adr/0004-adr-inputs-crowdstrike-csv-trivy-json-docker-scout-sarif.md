# 0004. Inputs: CrowdStrike CSV, Trivy JSON, Docker Scout SARIF

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

Findings come from three sources in three formats: a CrowdStrike CSV export
for servers, Trivy JSON for containers and application code, and Docker Scout
SARIF for containers. Merge and diff logic must work across all of them.

## Decision

Write one parser per format — `internal/app/ingest/crowdstrike.go`,
`trivy.go`, `sarif.go` — and have each write the common finding shape:
source, asset, package, installed version, fixed version, ID, severity. Rows
that cannot be parsed are kept with a reason, never dropped silently. Reports
arrive by in-app scan or upload; CrowdStrike CSVs arrive by upload.
Repository scanning (`trivy fs`) is out of scope for the demo (repos tabled);
the inputs are server findings (CrowdStrike CSV) and container image findings
(Trivy JSON, Docker Scout SARIF).

## Consequences

- Merge, diff and enrichment work on one shape regardless of source.
- A new scanner later means one new parser and nothing downstream.
- Parser-level rejections stay auditable in `import_rows`.

## Alternatives considered

- **SBOM formats:** out of scope for this week.
- **Live CrowdStrike or registry APIs:** deferred; uploads and in-app scans
  cover the demo and are reproducible.
