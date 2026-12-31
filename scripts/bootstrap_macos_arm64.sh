#!/usr/bin/env bash
# Spar Native Apple Silicon (macos-arm64) 3-Stage Fixed-Point Bootstrap & Smoke Launcher
# Zero Xcode, zero Clang, zero ld64, zero Python, zero Perl required on target Mac.
# Delegates 100% of verification, SHA-256 fixed-point checking, atomic install, native smokes,
# and live Darwin Seatbelt kernel tests to pure-SparLang `tools/spar_bootstrap_verify.spar`.
#
# Usage:
#   ./scripts/bootstrap_macos_arm64.sh [path/to/spar-macos-arm64-seed] [install-path]
#
# Default seed path:    ./bin/spar-macos-arm64
# Default install path: bin/spar (pass bin/spar-macos-arm64 on local dev Macs to keep Linux bin/spar untouched)

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ORIG_PWD="$(pwd)"
SEED_ARG="${1:-}"
INSTALL_ARG="${2:-}"

resolve_path_from_orig() {
    local p="$1"
    if [[ "$p" == /* ]]; then
        printf '%s\n' "$p"
    else
        printf '%s/%s\n' "$ORIG_PWD" "$p"
    fi
}

if [[ -n "$SEED_ARG" ]]; then
    SEED_RAW="$(resolve_path_from_orig "$SEED_ARG")"
else
    SEED_RAW="${ROOT}/bin/spar-macos-arm64"
fi

if [[ -n "$INSTALL_ARG" ]]; then
    INSTALL_RAW="$(resolve_path_from_orig "$INSTALL_ARG")"
else
    INSTALL_RAW="${ROOT}/bin/spar"
fi

cd -- "$ROOT"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_OS" != "Darwin" || "$HOST_ARCH" != "arm64" ]]; then
    echo "[ERROR] Host must be Apple Silicon macOS (Darwin arm64; detected: ${HOST_OS} ${HOST_ARCH})." >&2
    exit 1
fi
MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo unknown)"
echo "[spar-macos-arm64] Host verified: ${HOST_OS} ${HOST_ARCH} (macOS ${MACOS_VER})"

if [[ -L "$SEED_RAW" ]]; then
    echo "[ERROR] Refusing symlink seed binary: $SEED_RAW" >&2
    exit 1
fi
if [[ ! -f "$SEED_RAW" ]]; then
    echo "[ERROR] Seed binary not found: $SEED_RAW" >&2
    echo "" >&2
    echo "Produce the macOS ARM64 bootstrap seed on an ARM64 Linux host (works directly out of the box):" >&2
    echo "  ./bin/spar build stage1/spar1.spar --target=macos-arm64 -o bin/spar-macos-arm64" >&2
    echo "" >&2
    echo "Then copy bin/spar-macos-arm64 to this Mac and re-run:" >&2
    echo "  ./scripts/bootstrap_macos_arm64.sh ./bin/spar-macos-arm64" >&2
    exit 1
fi
SEED_DIR="$(cd -- "$(dirname -- "$SEED_RAW")" && pwd)"
SEED="${SEED_DIR}/$(basename -- "$SEED_RAW")"

# Pre-execution signature gate: never execute an unsigned/tampered seed before building the verifier
/usr/bin/codesign --verify --strict --verbose -- "$SEED"
[[ -x "$SEED" ]] || chmod -- +x "$SEED"

if [[ ! -f "stage1/spar1.spar" || ! -f "tools/spar_bootstrap_verify.spar" ]]; then
    echo "[ERROR] Missing stage1/spar1.spar or tools/spar_bootstrap_verify.spar — run from the Spar repository root." >&2
    exit 1
fi

if [[ "$INSTALL_RAW" == "/" || "$INSTALL_RAW" == */ ]]; then
    echo "[ERROR] Invalid install path (must be a file path, not a directory): $INSTALL_RAW" >&2
    exit 1
fi
if [[ -L "$INSTALL_RAW" ]]; then
    echo "[ERROR] Refusing symlink install path: $INSTALL_RAW" >&2
    exit 1
fi

INSTALL_DIR="$(dirname -- "$INSTALL_RAW")"
mkdir -p -- "$INSTALL_DIR"
INSTALL_PATH="$(cd -- "$INSTALL_DIR" && pwd)/$(basename -- "$INSTALL_RAW")"

TMP_WORK="$(mktemp -d /tmp/spar_mac_boot_XXXXXX)"
trap 'rm -rf -- "$TMP_WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

VERIFIER="${TMP_WORK}/spar_bootstrap_verify"
"$SEED" build tools/spar_bootstrap_verify.spar --target=macos-arm64 -o "$VERIFIER"
chmod -- +x "$VERIFIER"

if [[ "${SPAR_ALLOW_STAGE4:-0}" == "1" ]]; then
    "$VERIFIER" --target=macos-arm64 --seed="$SEED" --install="$INSTALL_PATH" --work-dir="$TMP_WORK" --allow-stage4
else
    "$VERIFIER" --target=macos-arm64 --seed="$SEED" --install="$INSTALL_PATH" --work-dir="$TMP_WORK"
fi
