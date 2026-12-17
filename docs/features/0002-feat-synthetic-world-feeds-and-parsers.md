# 0002. Synthetic world, feeds and image parsers

- Status: Done (CrowdStrike parser deferred)
- ADRs: 0004, 0007

## Goal

A consistent synthetic world generated from one master file, bundled KEV/EPSS
feeds with a refresh script, and parsers that turn Trivy JSON and Docker Scout
SARIF into the common finding shape.

## User story

As a developer, I can regenerate the synthetic world deterministically, load
KEV/EPSS without network calls, and parse Trivy and Scout output into findings
that later slices can store, merge and enrich.

## Acceptance criteria

- [x] `data/synthetic/master.yaml` defines teams, directory, hosts, images with labels, deploys and tickets
- [x] `cmd/gensynth` validates the master (unknown teams/owners/hosts/images/services rejected) and writes `cmdb.csv`, `directory.csv`, `deploys.csv`, `tickets.csv`, `image-labels.json`
- [x] Synthetic traps present: departed CMDB owner on `hr-app-02`, missing owner on `db-stg-01`
- [x] `scripts/fetch-feeds.sh` downloads CISA KEV and EPSS into `data/feeds/`
- [x] `internal/app/enrich` loads `kev.json` + `epss.csv.gz` and looks up KEV/EPSS by CVE
- [x] `internal/app/ingest` parses Trivy JSON and SARIF into `core.Finding` with stable ids, digest and normalised severity
- [x] `Detect` identifies Trivy vs Scout reports and rejects unknown JSON
- [x] Unit tests for gensynth, enrich, Trivy, SARIF and Detect pass
- [ ] CrowdStrike CSV parser and three synthetic CrowdStrike exports (deferred until a redacted sample is available)

## Out of scope

- Loading the synthetic world and feeds into SQLite (later slice)
- Real scanner output in `data/scans/` (scanning slice)
