#!/usr/bin/env bash
# Build vuln2own for all platforms into tmp/ with the version and UTC build
# number (YYYYMMDD.HHMMSS) stamped in.
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-v0.01-beta}"
BUILD="${BUILD:-$(date -u +%Y%m%d.%H%M%S)}"
PKG="github.com/blackcow02/vuln2own/internal/version"
LDFLAGS="-X '${PKG}.Version=${VERSION}' -X '${PKG}.Build=${BUILD}'"

mkdir -p tmp
for target in "linux amd64" "linux arm64" "darwin arm64" "darwin amd64" "windows amd64"; do
  set -- $target
  out="tmp/vuln2own-$1-$2"
  [ "$1" = "windows" ] && out="${out}.exe"
  GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/vuln2own
done
cp tmp/vuln2own-linux-amd64 tmp/vuln2own
echo "built ${VERSION} (build ${BUILD}) into tmp/"
