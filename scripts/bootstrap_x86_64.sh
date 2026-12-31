#!/usr/bin/env bash
# Spar Native x86_64 Linux 3-Stage Fixed-Point Bootstrap & Verification Launcher
# Zero C compiler, zero libc, zero assembler/linker, zero readelf/ldd/sha256sum required.
# Delegates 100% of binary verification, SHA-256 fixed-point checking, atomic install, and
# minimal 568 B hello / W^X checks to pure-SparLang `tools/spar_bootstrap_verify.spar`.
#
# Usage:
#   ./scripts/bootstrap_x86_64.sh [path/to/spar-x86_64-seed] [install-path]
#
# Default seed path:    ./bin/spar-x86_64
# Default install path: bin/spar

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
    SEED_RAW="${ROOT}/bin/spar-x86_64"
fi

if [[ -n "$INSTALL_ARG" ]]; then
    INSTALL_RAW="$(resolve_path_from_orig "$INSTALL_ARG")"
else
    INSTALL_RAW="${ROOT}/bin/spar"
fi

cd -- "$ROOT"

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_OS" != "Linux" || "$HOST_ARCH" != "x86_64" ]]; then
    echo "[ERROR] Host must be Linux x86_64 (detected: ${HOST_OS} ${HOST_ARCH})." >&2
    exit 1
fi
echo "[spar-x86_64] Host verified: ${HOST_OS} ${HOST_ARCH}"

if [[ -L "$SEED_RAW" ]]; then
    echo "[ERROR] Refusing symlink seed binary: $SEED_RAW" >&2
    exit 1
fi
if [[ ! -f "$SEED_RAW" ]]; then
    echo "[ERROR] Seed binary not found: $SEED_RAW" >&2
    echo "" >&2
    echo "Produce the x86_64 bootstrap seed on an ARM64 Linux host with:" >&2
    echo "  ./bin/spar build stage1/spar1.spar --target=x86_64 -o bin/spar-x86_64" >&2
    echo "" >&2
    echo "Then copy bin/spar-x86_64 to this x86_64 Linux host and re-run:" >&2
    echo "  ./scripts/bootstrap_x86_64.sh ./bin/spar-x86_64" >&2
    exit 1
fi
SEED_DIR="$(cd -- "$(dirname -- "$SEED_RAW")" && pwd)"
SEED="${SEED_DIR}/$(basename -- "$SEED_RAW")"

# Pre-execution ELF magic/arch gate before invoking seed to build the pure-SparLang verifier
SEED_MAGIC="$(od -An -tx1 -N4 -- "$SEED" | tr -d ' \n')"
SEED_MACH="$(od -An -tu2 -j18 -N2 -- "$SEED" | tr -d ' \n')"
if [[ "$SEED_MAGIC" != "7f454c46" || "$SEED_MACH" != "62" ]]; then
    echo "[ERROR] Seed $SEED is not an x86_64 ELF64 executable (magic=${SEED_MAGIC}, e_machine=${SEED_MACH})." >&2
    exit 1
fi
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

TMP_WORK="$(mktemp -d /tmp/spar_x64_boot_XXXXXX)"
trap 'rm -rf -- "$TMP_WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

VERIFIER="${TMP_WORK}/spar_bootstrap_verify"
"$SEED" build tools/spar_bootstrap_verify.spar --target=x86_64 -o "$VERIFIER"
chmod -- +x "$VERIFIER"

if [[ "${SPAR_ALLOW_STAGE4:-0}" == "1" ]]; then
    "$VERIFIER" --target=x86_64 --seed="$SEED" --install="$INSTALL_PATH" --work-dir="$TMP_WORK" --allow-stage4
else
    "$VERIFIER" --target=x86_64 --seed="$SEED" --install="$INSTALL_PATH" --work-dir="$TMP_WORK"
fi

if [[ "${SPAR_SKIP_TESTS:-0}" != "1" ]]; then
    echo ""
    echo "[spar-x86_64] Running full comprehensive test suite: python3 tests/run_all_comprehensive.py"
    SPAR_BIN="${SPAR_BIN:-$INSTALL_PATH}" python3 tests/run_all_comprehensive.py
fi
