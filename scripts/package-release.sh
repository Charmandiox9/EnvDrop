#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

VERSION="${1:-}"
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

if [ -z "${VERSION}" ]; then
  echo "Release version cannot be empty." >&2
  exit 1
fi

cargo build --release --locked --workspace

OS_NAME="$(uname -s)"
RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64) ARCH_LABEL="x86_64" ;;
  arm64|aarch64) ARCH_LABEL="aarch64" ;;
  *) ARCH_LABEL="${RAW_ARCH}" ;;
esac

DIST_DIR="${REPO_ROOT}/dist"
mkdir -p "${DIST_DIR}"

copy_docs_and_relay() {
  local stage_dir="$1"
  local relay_stage_dir="${stage_dir}/deploy/relay"
  mkdir -p "${relay_stage_dir}"

  for doc in README.md PROTOCOL.md; do
    if [ -f "${REPO_ROOT}/${doc}" ]; then
      cp "${REPO_ROOT}/${doc}" "${stage_dir}/"
    fi
  done

  if [ -f "${REPO_ROOT}/SECURITY.md" ]; then
    cp "${REPO_ROOT}/SECURITY.md" "${stage_dir}/"
  fi

  for relay_file in Dockerfile docker-compose.yml nginx.conf README.md; do
    if [ -f "${REPO_ROOT}/deploy/relay/${relay_file}" ]; then
      cp "${REPO_ROOT}/deploy/relay/${relay_file}" "${relay_stage_dir}/"
    fi
  done
}

case "${OS_NAME}" in
  Darwin)
    PKG_NAME="envdrop-${VERSION}-macos-${ARCH_LABEL}"
    STAGE_DIR="${DIST_DIR}/${PKG_NAME}"
    ARCHIVE_PATH="${DIST_DIR}/${PKG_NAME}.tar.gz"
    APP_CONTENTS="${STAGE_DIR}/EnvDrop.app/Contents"

    rm -rf "${STAGE_DIR}" "${ARCHIVE_PATH}"
    mkdir -p "${APP_CONTENTS}/MacOS"

    cp "${REPO_ROOT}/target/release/envdrop-app" "${APP_CONTENTS}/MacOS/envdrop-app"
    chmod +x "${APP_CONTENTS}/MacOS/envdrop-app"

    cat > "${APP_CONTENTS}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>EnvDrop</string>
  <key>CFBundleIdentifier</key>
  <string>io.envdrop.app</string>
  <key>CFBundleExecutable</key>
  <string>envdrop-app</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

    cp "${REPO_ROOT}/target/release/envdrop-relay" "${STAGE_DIR}/envdrop-relay"
    chmod +x "${STAGE_DIR}/envdrop-relay"
    copy_docs_and_relay "${STAGE_DIR}"

    tar -C "${DIST_DIR}" -czf "${ARCHIVE_PATH}" "${PKG_NAME}"
    rm -rf "${STAGE_DIR}"
    ;;
  Linux)
    PKG_NAME="envdrop-${VERSION}-linux-${ARCH_LABEL}"
    STAGE_DIR="${DIST_DIR}/${PKG_NAME}"
    ARCHIVE_PATH="${DIST_DIR}/${PKG_NAME}.tar.gz"

    rm -rf "${STAGE_DIR}" "${ARCHIVE_PATH}"
    mkdir -p "${STAGE_DIR}"

    cp "${REPO_ROOT}/target/release/envdrop-app" "${STAGE_DIR}/envdrop-app"
    cp "${REPO_ROOT}/target/release/envdrop-relay" "${STAGE_DIR}/envdrop-relay"
    chmod +x "${STAGE_DIR}/envdrop-app" "${STAGE_DIR}/envdrop-relay"

    cp "${REPO_ROOT}/packaging/linux/envdrop.desktop" "${STAGE_DIR}/envdrop.desktop"
    cp "${REPO_ROOT}/packaging/linux/install.sh" "${STAGE_DIR}/install.sh"
    cp "${REPO_ROOT}/packaging/linux/uninstall.sh" "${STAGE_DIR}/uninstall.sh"
    chmod +x "${STAGE_DIR}/install.sh" "${STAGE_DIR}/uninstall.sh"

    copy_docs_and_relay "${STAGE_DIR}"

    tar -C "${DIST_DIR}" -czf "${ARCHIVE_PATH}" "${PKG_NAME}"
    rm -rf "${STAGE_DIR}"

    if command -v dpkg-deb >/dev/null 2>&1; then
      bash "${REPO_ROOT}/scripts/package-deb.sh" --skip-build "${VERSION}"
    fi
    ;;
  *)
    echo "Unsupported OS: ${OS_NAME}" >&2
    exit 1
    ;;
esac

SUM_FILES=("$(basename "${ARCHIVE_PATH}")")
for deb_file in "${DIST_DIR}"/envdrop_"${VERSION}"_*.deb; do
  if [ -f "${deb_file}" ]; then
    SUM_FILES+=("$(basename "${deb_file}")")
  fi
done

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${DIST_DIR}" && sha256sum "${SUM_FILES[@]}" > SHA256SUMS.txt)
elif command -v shasum >/dev/null 2>&1; then
  (cd "${DIST_DIR}" && shasum -a 256 "${SUM_FILES[@]}" > SHA256SUMS.txt)
else
  echo "Neither sha256sum nor shasum is available." >&2
  exit 1
fi

echo "Archive: ${ARCHIVE_PATH}"
echo "SHA256:  $(cat "${DIST_DIR}/SHA256SUMS.txt")"
