#!/usr/bin/env bash
# Scan the four demo images with Trivy (and optionally Docker Scout) into data/scans/.
# Requires trivy on PATH; Docker Scout is used only if `scout` or `docker scout` exists.
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p data/scans

IMAGES=(
  "node:14"
  "python:3.9-slim"
  "nginx:1.18"
  "alpine:3.9"
)

sanitize() {
  printf '%s' "$1" | tr ':/' '--'
}

if ! command -v trivy >/dev/null 2>&1; then
  echo "trivy not found on PATH" >&2
  exit 1
fi

# Update the vulnerability DB once up front; the scans below then reuse it with
# --skip-db-update. On a warm cache this is a fast no-op check.
trivy image --format json --download-db-only >/dev/null

for image in "${IMAGES[@]}"; do
  out="data/scans/trivy-$(sanitize "$image").json"
  echo "Trivy scan: $image -> $out"
  trivy image --format json --skip-db-update "$image" >"$out"
done

# Optional: Docker Scout SARIF output, skipped silently if the CLI is unavailable.
if command -v scout >/dev/null 2>&1; then
  SCOUT=(scout)
elif command -v docker >/dev/null 2>&1 && docker scout version >/dev/null 2>&1; then
  SCOUT=(docker scout)
else
  SCOUT=()
fi

if [ "${#SCOUT[@]}" -gt 0 ]; then
  for image in "${IMAGES[@]}"; do
    out="data/scans/scout-$(sanitize "$image").sarif"
    echo "Scout scan: $image -> $out"
    "${SCOUT[@]}" cves "$image" --format sarif >"$out" || \
      echo "WARN: Docker Scout failed for $image; skipping" >&2
  done
fi

ls -lh data/scans/
