#!/usr/bin/env bash
# Build the Wails desktop variant (bare invocation opens a native window;
# `serve` still runs the web server). Linux needs CGO + GTK3/WebKit2GTK dev
# packages; the Windows build cross-compiles without CGO.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! pkg-config --exists gtk+-3.0 webkit2gtk-4.1; then
  echo "missing GTK3/WebKit2GTK 4.1 dev packages; install with:" >&2
  echo "  sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev" >&2
  exit 1
fi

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
LDFLAGS="-X '${PKG}.Seq=${SEQ_PAD}'"

# Linux desktop (CGO, WebKit2GTK 4.1).
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -tags "desktop production webkit2_41" \
  -ldflags "$LDFLAGS" -o tmp/vuln2own-linux-amd64 ./cmd/vuln2own
cp tmp/vuln2own-linux-amd64 tmp/vuln2own

# Windows desktop (no CGO; needs the WebView2 runtime, present with Edge on
# Windows 10/11). Uses the default icon/manifest; build with the Wails CLI on
# Windows later if you want the branded installer/icon.
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags "desktop production" \
  -ldflags "$LDFLAGS -H=windowsgui" -o tmp/vuln2own-windows-amd64.exe ./cmd/vuln2own

echo "built desktop v0.01.${SEQ_PAD}-beta into tmp/ (linux amd64 + windows amd64)"
