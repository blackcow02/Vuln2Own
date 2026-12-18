#!/usr/bin/env bash
# Build vuln2own for all platforms into tmp/ with the version and UTC build
# timestamp stamped in.
set -euo pipefail

cd "$(dirname "$0")/.."
VERSION="${VERSION:-v0.01-beta}"
BUILT_AT="${BUILT_AT:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
PKG="github.com/blackcow02/vuln2own/internal/version"
LDFLAGS="-X '${PKG}.Version=${VERSION}' -X '${PKG}.BuiltAt=${BUILT_AT}'"

mkdir -p tmp
for target in "linux amd64" "linux arm64" "darwin arm64" "darwin amd64" "windows amd64"; do
  set -- $target
  out="tmp/vuln2own-$1-$2"
  [ "$1" = "windows" ] && out="${out}.exe"
  GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/vuln2own
done
cp tmp/vuln2own-linux-amd64 tmp/vuln2own
echo "built ${VERSION}+${BUILT_AT} into tmp/"
