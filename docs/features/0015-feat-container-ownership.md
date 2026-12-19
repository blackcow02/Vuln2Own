# 0015. Container image ownership — internal vs external containers

- Status: Done
- ADR: [0019](../adr/0019-adr-container-image-ownership-internal-vs-external.md)

## Acceptance criteria

- [x] Migration 0012 adds `images.ownership`; auto classification: in deploy inventory → internal, otherwise external
- [x] `core.Service.UpdateImageOwnership` (IT Security only) accepts `internal`, `external` or auto
- [x] Container detail shows an Internal/External badge and an Ownership select in Edit resource; containers list marks external images
- [x] Cases on external images show "external container" instead of "no owner found" (case card + drawer), are excluded from Overview "No owner found", and appear under an External team row
- [x] External images still count in the Watch tag cloud; `ssl_client` folds into `busybox`
- [x] Scan form and schedule form include a required ownership select (Internal — we can fix / External — we cannot fix); applied to the image record
- [x] Vulnerabilities table shows "external container" instead of "no owner found" and a "cannot fix" badge; the case drawer explains external containers and hides actions; `MarkFixed`/`ReassignOwner` reject external cases; bulk actions skip them with a message; triage runs never assign an owner verdict to external cases
- [x] Tests for classification, case marking, override, validation, ownership on scan/schedule, and external fix/assign guards
