#!/usr/bin/env bash
# install-local.sh — Build and install all 8 AgentKit binaries into ~/.local/bin
#
# REQUIRES:
#   Runtime: bash 3.2+, cargo, rustc (>= 1.85)
#   Files:   Cargo.toml workspace root
#   Dirs:    ~/.local/bin (created unless --dry-run)
#   External: none (supports --offline when crates are cached)
#
# Usage:
#   ./scripts/install-local.sh [--dry-run] [--prefix /custom/bin] [--offline]

set -euo pipefail

DRY_RUN=0
OFFLINE_FLAG=""
PREFIX="${HOME}/.local/bin"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --offline)
      OFFLINE_FLAG="--offline"
      shift
      ;;
    --prefix)
      if [ "$#" -lt 2 ]; then
        echo "Error: --prefix requires a directory argument" >&2
        exit 2
      fi
      PREFIX="$2"
      case "$PREFIX" in
        -*) PREFIX="./${PREFIX}" ;;
      esac
      shift 2
      ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
BINS="agentkit agentshield agentlog agentmeter agentpost agentgraph agentmem agentmux"

echo "AgentKit local installer (8 binaries)"
echo "  Workspace: ${ROOT_DIR}"
echo "  Prefix:    ${PREFIX}"
echo "  Dry-run:   ${DRY_RUN}"

if [ "$DRY_RUN" -eq 1 ]; then
  if [ -n "$OFFLINE_FLAG" ]; then
    echo "[dry-run] Would run: cargo build --workspace --release --locked --offline"
  else
    echo "[dry-run] Would run: cargo build --workspace --release --locked"
  fi
  for b in $BINS; do
    echo "[dry-run] Would install: ${ROOT_DIR}/target/release/${b} -> ${PREFIX}/${b}"
  done
  exit 0
fi

cd "$ROOT_DIR"
if [ -n "$OFFLINE_FLAG" ]; then
  cargo build --workspace --release --locked --offline
else
  cargo build --workspace --release --locked
fi

mkdir -p -- "$PREFIX"
CURRENT_TMP=""
cleanup_tmp() {
  if [ -n "$CURRENT_TMP" ] && [ -e "$CURRENT_TMP" ]; then
    rm -f -- "$CURRENT_TMP"
  fi
}
trap cleanup_tmp EXIT

for b in $BINS; do
  src="${ROOT_DIR}/target/release/${b}"
  dst="${PREFIX}/${b}"
  if [ ! -f "$src" ]; then
    echo "Error: expected built binary not found: ${src}" >&2
    exit 1
  fi
  CURRENT_TMP="${dst}.tmp.$$"
  cp -- "$src" "$CURRENT_TMP"
  chmod 0755 "$CURRENT_TMP"
  mv -- "$CURRENT_TMP" "$dst"
  CURRENT_TMP=""
  echo "  installed: ${dst}"
done

echo ""
echo "Done. Verify with: ${PREFIX}/agentkit doctor"
echo "Try the live showcase: ${PREFIX}/agentkit demo"
