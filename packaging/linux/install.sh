#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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

mkdir -p "${BIN_DIR}" "${APP_DIR}"

install -m 0755 "${SCRIPT_DIR}/envdrop-app" "${BIN_DIR}/envdrop-app"
install -m 0755 "${SCRIPT_DIR}/envdrop-relay" "${BIN_DIR}/envdrop-relay"
install -m 0644 "${SCRIPT_DIR}/envdrop.desktop" "${APP_DIR}/envdrop.desktop"

echo "EnvDrop installed to ${BIN_DIR} and ${APP_DIR}/envdrop.desktop"
if [ "${MODE}" = "user" ]; then
  case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) echo "Note: add ${BIN_DIR} to your PATH to launch envdrop-app from a terminal." ;;
  esac
fi
