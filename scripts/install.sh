#!/usr/bin/env bash
# SparLang One-Line Standalone Installer (Linux aarch64/x86_64 & Apple Silicon macOS)
# Zero-C, zero-LLVM, zero-Xcode, SHA-256 verified before atomic same-FS install.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/sparlang/spar/main/scripts/install.sh | bash
#   SPAR_VERSION=v0.9.5 SPAR_INSTALL_DIR="$HOME/.local/bin" bash scripts/install.sh
#   GITHUB_TOKEN=... bash scripts/install.sh   # optional Bearer auth for private repos / higher API limits

set -eu

REPO="sparlang/spar"
INSTALL_DIR="${SPAR_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${SPAR_VERSION:-latest}"
AUTH_TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Linux)
    case "$ARCH_RAW" in
      aarch64|arm64) PLAT_SUFFIX="linux-aarch64" ;;
      x86_64|amd64)  PLAT_SUFFIX="linux-x86_64" ;;
      *)
        echo "error: unsupported Linux architecture: $ARCH_RAW (supported: aarch64, x86_64)" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH_RAW" in
      arm64|aarch64) PLAT_SUFFIX="macos-arm64" ;;
      *)
        echo "error: unsupported macOS architecture: $ARCH_RAW (supported: arm64 / Apple Silicon)" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported OS: $OS_RAW (on Windows, use scripts/install.ps1)" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required to download SparLang" >&2
  exit 1
fi

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/spar-install.XXXXXX")"
STAGE_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGE_BIN" ] && [ -f "$STAGE_BIN" ]; then
    rm -f "$STAGE_BIN"
  fi
}
trap cleanup EXIT INT TERM

# D1b: When GITHUB_TOKEN/GH_TOKEN is set, use a 0600 curl config (never exposes token in argv/ps)
# and resolve release assets via GitHub REST API (works for BOTH private and public repos).
CURL_AUTH_CFG=""
CURL_BIN_CFG=""
RELEASE_JSON=""
if [ -n "$AUTH_TOKEN" ]; then
  case "$AUTH_TOKEN" in
    *[\"\'\\]*|*[[:space:]]*)
      echo "error: invalid characters in GITHUB_TOKEN/GH_TOKEN" >&2
      exit 1
      ;;
  esac
  CURL_AUTH_CFG="${TMP_DIR}/curl-auth.cfg"
  CURL_BIN_CFG="${TMP_DIR}/curl-bin.cfg"
  (
    umask 077
    printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/vnd.github+json"\n' "$AUTH_TOKEN" > "$CURL_AUTH_CFG"
    printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/octet-stream"\n' "$AUTH_TOKEN" > "$CURL_BIN_CFG"
  )
  if [ "$VERSION" = "latest" ]; then
    API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  else
    API_URL="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
  fi
  RELEASE_JSON="${TMP_DIR}/release.json"
  curl -fsSL -K "$CURL_AUTH_CFG" "$API_URL" -o "$RELEASE_JSON"
fi

# RT-C3: Walk asset objects one-by-one across both single-line and multi-line JSON (BSD & GNU awk safe).
find_api_asset_url() {
  awk -v want="$1" '
    { doc = doc "\n" $0 }
    END {
      s = doc
      pat = "\"url\"[[:space:]]*:[[:space:]]*\"https://api\\.github\\.com/repos/[^\"]+/releases/assets/[0-9]+\""
      while (match(s, pat)) {
        u = substr(s, RSTART, RLENGTH)
        sub(/^"url"[[:space:]]*:[[:space:]]*"/, "", u)
        sub(/"$/, "", u)
        rest = substr(s, RSTART + RLENGTH)
        if (match(rest, pat)) {
          chunk = substr(rest, 1, RSTART - 1)
          next_s = substr(rest, RSTART)
        } else {
          chunk = rest
          next_s = ""
        }
        if (match(chunk, /"name"[[:space:]]*:[[:space:]]*"/)) {
          after = substr(chunk, RSTART + RLENGTH)
          if (substr(after, 1, length(want) + 1) == want "\"") {
            print u
            exit 0
          }
        }
        s = next_s
      }
    }
  ' "$RELEASE_JSON"
}

fetch_release_file() {
  _fname="$1"
  _out="$2"
  if [ -n "$CURL_BIN_CFG" ]; then
    _aurl="$(find_api_asset_url "$_fname")"
    if [ -z "$_aurl" ]; then
      echo "error: release asset '${_fname}' not found in ${REPO} (${VERSION})" >&2
      exit 1
    fi
    # Never use --location-trusted: curl automatically strips Authorization on cross-host redirects.
    curl -fsSL -K "$CURL_BIN_CFG" "$_aurl" -o "$_out"
  else
    curl -fsSL "${BASE_URL}/${_fname}" -o "$_out"
  fi
}

# RT-C1: Fetch SHA256SUMS.txt first so versioned release assets (spar-vX.Y.Z-<plat>) resolve cleanly!
echo "Fetching checksum manifest (${VERSION}) from ${REPO}..."
fetch_release_file "SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

MANIFEST_LINE="$(awk -v suf="-${PLAT_SUFFIX}" '
  NF >= 2 {
    f = $2
    sub(/^\*/, "", f)
    if (f ~ /^spar-[^\/\\]+$/ && substr(f, length(f) - length(suf) + 1) == suf) {
      print $1 " " f
      exit 0
    }
  }
' "${TMP_DIR}/SHA256SUMS.txt")"

EXPECTED="$(printf '%s\n' "$MANIFEST_LINE" | awk '{print $1}')"
ASSET="$(printf '%s\n' "$MANIFEST_LINE" | awk '{print $2}')"

if [ -z "$EXPECTED" ] || [ -z "$ASSET" ]; then
  echo "error: no asset ending in -${PLAT_SUFFIX} found in SHA256SUMS.txt (fail-closed)" >&2
  exit 1
fi

echo "Downloading ${ASSET} from ${REPO}..."
fetch_release_file "${ASSET}" "${TMP_DIR}/${ASSET}"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum found; refusing unverified install (fail-closed)" >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "error: SHA-256 mismatch for ${ASSET}!" >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

echo "SHA-256 verified: ${ACTUAL}"

# RT-M4: Stage inside INSTALL_DIR before rename so mv -f is guaranteed atomic on the same filesystem!
mkdir -p "$INSTALL_DIR"
STAGE_BIN="${INSTALL_DIR}/.spar.tmp.$$"
cp "${TMP_DIR}/${ASSET}" "$STAGE_BIN"
chmod 0755 "$STAGE_BIN"
if [ "$OS_RAW" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$STAGE_BIN" 2>/dev/null || true
fi
mv -f "$STAGE_BIN" "${INSTALL_DIR}/spar"
STAGE_BIN=""

echo "Installed: ${INSTALL_DIR}/spar"
"${INSTALL_DIR}/spar" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add SparLang to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo ""
echo "Try your first program:"
echo "  printf 'allow stdout\nrun { print(\"Hello from SparLang!\") }\n' > hello.spar"
echo "  spar run hello.spar"
