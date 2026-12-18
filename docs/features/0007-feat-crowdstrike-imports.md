# 0007. CrowdStrike KEV CSV imports

- Status: Done
- ADRs: 0004, 0009, 0010

## Goal

Import CrowdStrike Falcon Spotlight exports as server findings, dedupe them by
code and through Nexus, reconcile the latest export as current state, and keep
a fully auditable import history with reversible model merges.

## Format decision

Two real exports were reviewed:

- **KEV CSV** — per host + CVE (`Hostname, Asset criticality, Vulnerability ID,
  ExPRT rating, CVSS severity, Exploit status, Remediation, Vulnerable product
  versions, Vulnerability confidence, Days open`). Chosen: maps 1:1 to the
  common finding shape with the hostname (machine) as the resource, small
  enough for the demo, supports KEV/EPSS enrichment.
- **Remediations CSV** — per host + product with severity counts and no CVE
  IDs (~73k aggregated findings). Not imported; kept as future host-metadata
  enrichment (internet exposure, asset criticality, groups).

## Acceptance criteria

- [x] `ingest.ParseCrowdStrikeRows` handles the UTF-8 BOM, splits product/version, maps rows to server findings (asset = hostname) and keeps rejected rows with reasons
- [x] `ingest.Detect` recognises the CrowdStrike CSV header
- [x] `cmd/gensynth` writes `crowdstrike-2026-12-01.csv`, `-12-05.csv`, `-12-12.csv` and `-12-12-partial.csv` in the same layout
- [x] Synthetic scenario covers new findings, resolved findings, a host disappearing, a resolve-then-reopen gap, a hostname variant and a product-name variant (fuzzy merge), and a partial export (guard)
- [x] Import flow: SHA-256 duplicate rejection, row audit, guard (>20% missing hosts → held, nothing changed), exact matching, Nexus fuzzy merge (high applied + undoable; medium/low review queue), current-state updates, case creation with KEV/EPSS enrichment, finding events
- [x] `ConfirmImport` applies a held import with the guard disabled
- [x] `UndoMerge` detaches merged findings and gives each its own case
- [x] Import history and detail pages (`/scans` upload + list, `/imports/{id}`) with merge decisions, undo, review queue, rejected rows, confirm
- [x] API: `POST/GET /api/v1/imports`, `GET /api/v1/imports/{id}`, `POST /api/v1/imports/{id}/confirm`, `POST /api/v1/merges/{id}/undo`
- [x] Tests for parser, gensynth, import sequence, duplicate, undo, held/confirm; live smoke test through the UI with Nexus fuzzy merge (Dec 12: 2 merged, 3 resolved, 1 new, 1 reopened)
- [x] Docs updated (design, README, tasks)

## Import modes and drop-off history

- **Complete** import: the file is the current state; findings/resources no
  longer present are resolved (with the >20% missing-host guard). Each resolved
  finding records why in its case history (`no longer reported in complete
  import "<file>"` or `host <host> no longer appears in complete import
  "<file>"`) and the import detail lists all resolved findings and reasons.
- **Partial** import: add or update only — no guard, nothing resolved; mode is
  chosen on upload or inferred from a filename containing `partial`.
- Stored on `imports.mode` (migration 0005) and shown in import history/detail.

## Notes

Live smoke run with the synthetic exports produced: Dec 1 → 9 new; Dec 5 → 2
new, 1 resolved; Dec 12 → 1 new, 3 resolved, 2 model merges; partial → held
with no model calls.
