#!/usr/bin/env bash
set -euo pipefail

MODE="user"
if [ "${1:-}" = "--system" ]; then
  MODE="system"
fi

if [ "${MODE}" = "system" ]; then
  BIN_DIR="/usr/local/bin"
  APP_DIR="/usr/share/applications"
else
  BIN_DIR="${HOME}/.local/bin"
  APP_DIR="${HOME}/.local/share/applications"
fi

rm -f "${BIN_DIR}/envdrop-app" "${BIN_DIR}/envdrop-relay" "${APP_DIR}/envdrop.desktop"
echo "EnvDrop removed from ${BIN_DIR} and ${APP_DIR}"
