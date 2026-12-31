#!/usr/bin/env bash
# Optional SparLang Always-Canonical Git pre-commit hook (Bash 3.2+ / POSIX clean).
# Checks the exact staged Git index blobs (safe for partial `git add -p`, spaces, and non-ASCII paths).
# Install: cp scripts/pre-commit-fmt.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
set -euo pipefail

SPAR_BIN="${SPAR_BIN:-./bin/spar}"
if [ ! -x "$SPAR_BIN" ]; then
    SPAR_BIN="$(command -v spar || true)"
fi
if [ -z "$SPAR_BIN" ] || [ ! -x "$SPAR_BIN" ]; then
    echo "error: spar binary not found (set SPAR_BIN or build bin/spar)" >&2
    exit 1
fi

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/spar_precommit.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT

fail=0
idx=0
while IFS= read -r -d '' f; do
    case "$f" in
        stage0/*) continue ;;
        *.spar) ;;
        *) continue ;;
    esac
    idx=$((idx + 1))
    tmpfile="$tmpdir/staged_${idx}.spar"
    git show ":$f" > "$tmpfile"
    if ! "$SPAR_BIN" fmt --check "$tmpfile" >/dev/null 2>&1; then
        echo "needs formatting (staged): $f" >&2
        fail=1
    fi
done < <(git -c core.quotepath=false diff --cached --name-only -z --diff-filter=ACM)

if [ "$fail" -ne 0 ]; then
    echo "pre-commit: run '$SPAR_BIN fmt -w <file>' (or '$SPAR_BIN fmt -w .') and re-stage." >&2
    exit 1
fi
