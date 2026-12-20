# 0022. CrowdStrike CSV template download and random sample import

- Status: Done

## Acceptance criteria

- [x] Scans & reports → CrowdStrike import shows an "Example CSV rows" disclosure with the expected header and two sample rows
- [x] "Download CSV template" (`GET /imports/template`, IT Security) returns `crowdstrike-kev-template.csv` with the standard header and sample rows
- [x] "Generate & import sample data" (`POST /imports/sample`, IT Security + CSRF) builds 2–4 random rows from known hosts and KEV entries, imports as a partial report (`sample-<ts>-partial.csv`) and opens the import detail
- [x] Tests cover template download and sample import
