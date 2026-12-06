#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

VERSION=""
SKIP_BUILD=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    *)
      VERSION="$1"
      shift
      ;;
  esac
done

if [ -z "${VERSION}" ]; then
  VERSION="$(awk '
    /^\[workspace\.package\]$/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version[[:space:]]*=/ {
      gsub(/^[^"]*"|".*$/, "", $0)
      print
      exit
    }
  ' Cargo.toml)"
fi
VERSION="${VERSION:-0.1.0}"
VERSION="${VERSION#v}"

if [ "${SKIP_BUILD}" -eq 0 ]; then
  cargo build --release --locked --workspace
fi

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64) DEB_ARCH="amd64" ;;
  arm64|aarch64) DEB_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture for .deb packaging: ${RAW_ARCH}" >&2
    exit 1
    ;;
esac

DIST_DIR="${REPO_ROOT}/dist"
PKG_ROOT="${DIST_DIR}/deb-staging-${VERSION}-${DEB_ARCH}"
DEB_PATH="${DIST_DIR}/envdrop_${VERSION}_${DEB_ARCH}.deb"

rm -rf "${PKG_ROOT}" "${DEB_PATH}"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/doc/envdrop"

install -m 0755 "${REPO_ROOT}/target/release/envdrop-app" "${PKG_ROOT}/usr/bin/envdrop-app"
install -m 0755 "${REPO_ROOT}/target/release/envdrop-relay" "${PKG_ROOT}/usr/bin/envdrop-relay"
install -m 0644 "${REPO_ROOT}/packaging/linux/envdrop.desktop" "${PKG_ROOT}/usr/share/applications/envdrop.desktop"

for doc in README.md PROTOCOL.md SECURITY.md; do
  if [ -f "${REPO_ROOT}/${doc}" ]; then
    install -m 0644 "${REPO_ROOT}/${doc}" "${PKG_ROOT}/usr/share/doc/envdrop/${doc}"
  fi
done

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: envdrop
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: EnvDrop Contributors <noreply@envdrop.local>
Depends: libc6, libssl3t64 | libssl3, libgtk-3-0t64 | libgtk-3-0, libgl1, libxkbcommon0
Recommends: git, xdg-desktop-portal
Description: Zero-trust P2P E2EE .env secret sharing desktop app and relay
 EnvDrop transfers .env secrets end-to-end encrypted (SPAKE2 + HKDF-SHA256 +
 XChaCha20-Poly1305) over an ephemeral blind WebSocket relay with SAS
 verification, Git Protection, Smart ENV Merge, and 0600 atomic file writes.
EOF

dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${DEB_PATH}"
rm -rf "${PKG_ROOT}"

echo "Debian package: ${DEB_PATH}"
