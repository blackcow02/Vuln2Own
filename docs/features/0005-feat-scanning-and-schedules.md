# 0005. Scanning, report history, diffs, agreement and scheduled scans

- Status: Done (UI pages in the UI slice; real scan fixtures pending)
- ADRs: 0008, 0012, 0014

## Goal

Scan container images with Trivy and Docker Scout when available, cache and
diff reports, show scanner agreement, upload reports, and run flexible
scheduled scans that only pull when the image changed.

## User story

As IT Security, I can scan an image with Trivy/Scout or upload a report, see
fixed/new/unchanged counts and where the two scanners disagree, and set a
daily/weekly/monthly schedule for tracked images. As the operator, I can enter
Docker Scout credentials and schedule defaults in Settings, persisted in SQLite.

## Acceptance criteria

- [x] `ParseRef` validates strict image references (tag, digest pin, registry defaults)
- [x] `RegistryClient.ResolveDigest` resolves tags via registry v2 manifest HEAD (Docker Hub bearer token + generic registries), pinned refs short-circuit
- [x] Capability detection for trivy / scout / docker scout; runner uses argument lists only with timeouts and output caps
- [x] Scan cache: digest+DB version for pinned/digest-checked scans, 24h freshness for tag-only; single-flight per image
- [x] `CheckDigest` scheduled path skips unchanged images without pulling
- [x] Scan reports stored with raw bytes, digest, DB version, sha256; findings upserted; diff vs previous report from same scanner saved
- [x] `UploadReport` parses Trivy JSON and Scout SARIF, rejects CrowdStrike (deferred) and oversize/empty uploads
- [x] `GetImageReports` returns history, diffs and agreement (both / trivy-only / scout-only)
- [x] `NextRun` supports daily, weekly (weekday list) and monthly (1–31, -1 last day) in UTC
- [x] Scheduler ticks, skips missed runs, runs due schedules with digest pre-check, records last/next run and error
- [x] Schedule CRUD and Settings (Scout username/password, schedule defaults) persisted in SQLite; password never returned
- [x] Store queries for images, reports, report diffs, schedules and finding upsert + tests
- [x] All unit tests pass; `go vet` clean; binary logs scanner capabilities and starts scheduler
- [ ] Real Trivy/Scout output for demo images in `data/scans/` (pending)
- [ ] Settings and Scans & reports UI pages (UI slice)

## Notes

`TRIVY_DB_VERSION` (env, default empty) participates in the cache key; when
empty the DB version is treated as constant. Scout availability requires both
the CLI and credentials in Settings.
