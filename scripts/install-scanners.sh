#!/usr/bin/env bash
# Install pinned, checksum-verified Trivy and Docker Scout binaries into
# ~/.local/bin (or $INSTALL_DIR). No root required. Uploads still work without
# any scanner installed.
set -euo pipefail

TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
SCOUT_VERSION="${SCOUT_VERSION:-1.30.0}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
TMPDIR_DL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_DL"' EXIT

mkdir -p "$INSTALL_DIR"

os="$(uname -s)"
arch="$(uname -m)"
case "$os/$arch" in
  Linux/x86_64)   trivy_asset="Linux-64bit.tar.gz"; scout_os="linux";  scout_arch="amd64" ;;
  Linux/aarch64)  trivy_asset="Linux-ARM64.tar.gz"; scout_os="linux";  scout_arch="arm64" ;;
  Darwin/arm64)   trivy_asset="macOS-ARM64.tar.gz"; scout_os="darwin"; scout_arch="arm64" ;;
  Darwin/x86_64)  trivy_asset="macOS-64bit.tar.gz"; scout_os="darwin"; scout_arch="amd64" ;;
  *) echo "unsupported platform: $os/$arch" >&2; exit 1 ;;
esac

verify_and_extract() {
  local url="$1" checksums_url="$2" asset="$3" member="$4" dest="$5"
  local archive="$TMPDIR_DL/$asset" checksums="$TMPDIR_DL/checksums.txt"
  echo "downloading $asset ..."
  curl -fsSL -o "$archive" "$url"
  curl -fsSL -o "$checksums" "$checksums_url"
  local want got
  want="$(awk -v a="$asset" '$2 == a {print $1; exit}' "$checksums" | tr 'A-F' 'a-f')"
  if [ -z "$want" ]; then
    echo "no checksum found for $asset" >&2
    exit 1
  fi
  got="$(sha256sum "$archive" | awk '{print $1}' | tr 'A-F' 'a-f')"
  if [ "$want" != "$got" ]; then
    echo "checksum mismatch for $asset (want $want, got $got)" >&2
    exit 1
  fi
  tar -xzf "$archive" -C "$TMPDIR_DL" "$member"
  install -m 0755 "$TMPDIR_DL/$member" "$dest"
  echo "installed $dest"
}

verify_and_extract \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_asset}" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" \
  "trivy_${TRIVY_VERSION}_${trivy_asset}" "trivy" "$INSTALL_DIR/trivy"

verify_and_extract \
  "https://github.com/docker/scout-cli/releases/download/v${SCOUT_VERSION}/docker-scout_${SCOUT_VERSION}_${scout_os}_${scout_arch}.tar.gz" \
  "https://github.com/docker/scout-cli/releases/download/v${SCOUT_VERSION}/docker-scout_${SCOUT_VERSION}_checksums.txt" \
  "docker-scout_${SCOUT_VERSION}_${scout_os}_${scout_arch}.tar.gz" "docker-scout" "$INSTALL_DIR/scout"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "note: add $INSTALL_DIR to your PATH: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac

echo
echo "next steps:"
echo "  1. warm the Trivy database:  $INSTALL_DIR/trivy image --download-db-only"
echo "  2. Docker Scout: save Docker Hub username + personal access token in Vuln2Own Settings"
echo "  3. restart vuln2own — startup should log scanners: trivy=true scout=true"
