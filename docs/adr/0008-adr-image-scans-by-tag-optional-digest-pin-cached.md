# 0008. Image scans: tag/digest pin, runtime cache on volume, DB warmed not embedded

- Status: Accepted
- Date: 2026-12-17
- Source: docs/research/2026-12-17-research/

## Context

In-app scanning must run Trivy and Docker Scout on an image, show fixed/new
counts across reports, and be fast enough for a live demo. Tags move; scans are
slow and cost Docker Hub quota. The app must also run from a single local
binary, where scanners may or may not be installed, and in a container on
Fly.io where image size and first-boot time matter.

## Decision

**References and cache.** Users enter an image reference: a tag with optional
digest pin, or a full `name:tag@sha256:…` / `name@sha256:…` reference.
References are validated against a strict pattern and passed to scanners as
argument lists, never through a shell. Cache key: tag + scanner + database
version (~24h freshness), or digest + scanner + database version (until the
database updates). The scanned digest is always recorded from Trivy's output.
A pinned digest that no longer matches the tag is still scanned, with a note.
Scan uses a fresh cached report; Rescan forces a new scan. Concurrent requests
for the same image wait on the running scan. Trivy's analysis cache and
Scout's SBOM cache point at a persistent folder so rescans skip most pulling.
Scheduled rescans first resolve the tag to a digest through the registry and
skip pulling when the digest and the Trivy DB version are unchanged
(ADR 0014).

**Scanners are optional runtime capabilities.** The binary never embeds Trivy
or its database. At startup `internal/app/scan` checks what is present:
`trivy` on PATH (plus a ready DB), `scout` on PATH plus Docker Hub
credentials. Docker Scout credentials are entered in the app's Settings
section and persisted in SQLite; they are never returned by the API or
written to logs. Unavailable scanners are disabled in the UI with a reason;
uploads always work. Local runs use whatever `trivy` is on PATH and its normal
cache.

**Container/Fly.** The image carries the pinned Trivy binary (copied from the
official image in the multi-stage build); Scout is optional. The Trivy
vulnerability DB is **not** baked into an image layer: at startup the app
warms it in the background into the cache directory (`TRIVY_CACHE_DIR`, on the
persistent volume), then scans run with `--skip-db-update`. Until it is ready
the UI shows "preparing Trivy database". If first-boot warm-up proves flaky
on demo day, the fallback is a build-time warm in the Dockerfile with the same
pinned Trivy version.

## Consequences

- Repeat scans and the live demo hit the cache; history shows when a tag moved.
- The app works without scanners (uploads, replay) and locally without any
  container setup.
- The image stays smaller and the DB can refresh without a rebuild; first boot
  needs network access to warm the DB.
- The DB is warmed once (~150 MB), then checked every 6 hours and refreshed
  when Trivy's `NextUpdate` (about 24 hours after the last upstream build)
  passes; scans against a missing or stale DB omit `--skip-db-update`. Force an
  immediate refresh by deleting `<trivy cache>/db` or restarting after
  `NextUpdate`.
- Scout depends on Docker's online service and a Hub token; uploads cover the
  fallback.

## Alternatives considered

- **Baking the Trivy DB into the image:** deterministic cold start, but adds
  ~200 MB to every image and needs a rebuild to refresh; kept as fallback.
- **Always rescan:** slow and quota-hungry.
- **No digest pinning:** cannot tell which build a report describes.
