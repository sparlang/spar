#!/usr/bin/env bash
# =============================================================================
# harden_public_repo.sh — Run immediately after flipping a repo Public
# Enables GitHub controls that require Public visibility (or GitHub Pro):
#   1. Private Vulnerability Reporting (Security -> Advisories)
#   2. Secret Scanning + Push Protection
#   3. Branch protection on `main` (block force-push & deletion, require PRs)
#   4. Re-verifies default_branch=main, Actions read-only token, Dependabot,
#      and presence of LICENSE, SECURITY.md, AI_PROMPTS.md on main.
#
# Usage:
#   ./scripts/harden_public_repo.sh <owner/repo>
# Example:
#   ./scripts/harden_public_repo.sh sparlang/spar
# =============================================================================
set -euo pipefail

if [[ $# -ne 1 || "$1" != */* ]]; then
  echo "Usage: $0 <owner/repo>" >&2
  exit 2
fi

REPO="$1"
echo "=== Hardening Public Repo: ${REPO} ==="

# 1. Verify governance files on main
files=$(gh api "repos/${REPO}/contents?ref=main" --jq '[.[].name] | join(",")')
for req in LICENSE SECURITY.md AI_PROMPTS.md; do
  if [[ "$files" != *"$req"* ]]; then
    echo "ERROR: ${REPO} is missing ${req} on main!" >&2
    exit 1
  fi
done
echo "  [OK] LICENSE, SECURITY.md, AI_PROMPTS.md present on main"

# 2. Enforce default_branch=main, Dependabot alerts/fixes, Actions read-only token
gh api -X PATCH "repos/${REPO}" -f default_branch=main -F allow_auto_merge=false -F delete_branch_on_merge=true >/dev/null
gh api -X PUT "repos/${REPO}/vulnerability-alerts" >/dev/null
gh api -X PUT "repos/${REPO}/automated-security-fixes" >/dev/null
gh api -X PUT "repos/${REPO}/actions/permissions/workflow" -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false >/dev/null
echo "  [OK] default=main, Dependabot alerts+fixes ON, Actions GITHUB_TOKEN=read-only"

# 3. Enable Private Vulnerability Reporting (Public repos)
gh api -X PUT "repos/${REPO}/private-vulnerability-reporting" >/dev/null
echo "  [OK] Private Vulnerability Reporting enabled"

# 4. Enable Secret Scanning + Push Protection (Public repos)
gh api -X PATCH "repos/${REPO}" --input - >/dev/null <<'JSON'
{
  "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" }
  }
}
JSON
echo "  [OK] Secret Scanning + Push Protection enabled"

# 5. Protect `main` branch (require PRs for external contributors, block force-push & deletion)
gh api -X PUT "repos/${REPO}/branches/main/protection" --input - >/dev/null <<'JSON'
{
  "required_status_checks": null,
  "enforce_admins": false,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "required_approving_review_count": 1
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
echo "  [OK] Branch protection enabled on main (PR review required, force-push & delete blocked)"
echo "=== DONE: ${REPO} is hardened for public release! ==="
