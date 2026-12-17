# 0009. Model-driven fuzzy merge must be auditable and reversible

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

CrowdStrike exports and cross-tool findings contain host-name variants,
package names that differ between tools, and rows with no CVE. Some duplicates
can be caught by code; others need judgment. Wrong merges must be fixable, and
a judge should be able to read why two findings were merged.

## Decision

Dedupe in two stages. Exact dedupe by code first: same host, CVE and product
means "still open". The remainder goes to the model in batches for fuzzy
dedupe. High-confidence merges are applied and can be undone; lower-confidence
merges go to a review queue. Nothing is merged silently.

Every merge decision is recorded in `merge_decisions` with the import, both
findings, whether code or model decided, model used, confidence, reasoning and
when it was undone. The import detail view shows every decision and an Undo
button; `POST /api/v1/merges/{id}/undo` reverses one. Original uploaded files
and their SHA-256 are kept, so the same file uploaded twice is caught at once.

The import flow itself (upload → parse → exact dedupe → fuzzy dedupe →
reconcile with the previous import, plus the import history screens) is a
feature built on top of this decision.

## Consequences

- Import history is fully auditable and wrong merges are reversible.
- Fuzzy merges cost model calls; only new rows go to the model.
- The model's reasoning is visible in the UI, which is also a demo moment.

## Alternatives considered

- **Exact matching only:** misses host-name variants and cross-tool duplicates.
- **Auto-apply every model merge:** silent wrong merges with no audit trail.
