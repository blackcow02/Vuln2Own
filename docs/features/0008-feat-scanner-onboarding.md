# 0008. Scanner onboarding: status, one-click install, DB warm-up

- Status: Done
- ADRs: 0008, 0012, 0013

## Goal

Make in-app scanning work for a local binary user without manual setup, while
keeping uploads as the zero-install path.

## Acceptance criteria

- [x] Capability detection checks PATH, managed bin dir, `scout`, `docker-scout` and `docker scout`
- [x] `Installer` downloads pinned Trivy `v0.77.0` and Docker Scout CLI `v1.30.0` releases, verifies SHA-256 against the release checksums file, and installs to `~/.local/share/vuln2own/bin` (`SCANNER_BIN_DIR`)
- [x] `Service.ScannerStatuses` reports available/ready/path/reason/hint/DB-ready for trivy and scout
- [x] `Service.InstallScanner` installs a scanner and refreshes capabilities/runner; Scout still requires Docker Hub creds in Settings
- [x] Trivy DB warms in the background at startup and after install; runner only uses `--skip-db-update` when the DB file exists
- [x] Scans page shows scanner status cards, Install buttons, hints and Settings link; scan form disables options that are not ready
- [x] API: `GET /api/v1/scanners`, `POST /api/v1/scanners/{name}/install`
- [x] `scripts/install-scanners.sh` installs both binaries into `~/.local/bin` with checksum verification
- [x] Tests for installer (success, checksum mismatch, Scout, unsupported platform, DB args) pass
- [x] README and design doc updated

## Notes

The Fly.io image already bundles Trivy and warms the DB in the entrypoint, so
this mainly improves the local binary experience.
