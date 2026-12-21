# 0024. Demo image scan allowlist and single-scan rule

- Status: Done

## Acceptance criteria

- [x] `SCAN_ALLOWLIST` env (default `alpine:3.7,alpine:3.8,alpine:3.9,alpine:3.10,memcached:1.5-alpine,haproxy:1.8-alpine,nginx:1.14-alpine`) limits in-app scans and schedule creation; Docker Hub `library/` prefixes are normalised
- [x] Disallowed scans fail with a message listing the allowed images
- [x] Once an image is tracked/added to scans it cannot be re-added as a new scan — clear error message; schedules may still target a tracked allowlisted image to rescan it, and deleting the last schedule untracks the image
- [x] Scans page shows the allowed image list and the single-scan rule; schedules panel notes the same restriction
- [x] Tests for allowlist rejection, library-prefix matching, duplicate rejection and config defaults
