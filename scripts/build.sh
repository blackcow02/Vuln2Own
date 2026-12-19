#!/usr/bin/env bash
# Build vuln2own for all platforms into tmp/ with the UTC date and a per-day
# sequence number stamped into the version: v0.01.YYYYMMDD.NN-beta.
set -euo pipefail

cd "$(dirname "$0")/.."
DATE="${BUILD_DATE:-$(date -u +%Y%m%d)}"           # YYYYMMDD
mkdir -p tmp
SEQ_FILE="tmp/.build-seq-${DATE}"
if [ -n "${BUILD_SEQ:-}" ]; then
  SEQ="$BUILD_SEQ"
else
  LAST=0
  [ -f "$SEQ_FILE" ] && LAST=$(cat "$SEQ_FILE" 2>/dev/null || echo 0)
  case "$LAST" in ''|*[!0-9]*) LAST=0 ;; esac
  SEQ=$((LAST + 1))
fi
printf '%s\n' "$((10#$SEQ))" > "$SEQ_FILE"
SEQ_PAD=$(printf '%02d' "$((10#$SEQ))")
PKG="github.com/blackcow02/vuln2own/internal/version"
LDFLAGS="-X '${PKG}.Date=${DATE}' -X '${PKG}.Seq=${SEQ_PAD}'"

for target in "linux amd64" "linux arm64" "darwin arm64" "darwin amd64" "windows amd64"; do
  set -- $target
  out="tmp/vuln2own-$1-$2"
  [ "$1" = "windows" ] && out="${out}.exe"
  GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/vuln2own
done
cp tmp/vuln2own-linux-amd64 tmp/vuln2own
echo "built v0.01.${DATE}.${SEQ_PAD}-beta into tmp/"
