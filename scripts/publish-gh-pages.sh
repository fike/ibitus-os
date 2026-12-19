#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds site/ + mdBook docs/ via scripts/build-site.sh and pushes an idempotent
# single-commit orphan snapshot to GitHub Pages (gh-pages branch).
# Compatible with .git-less virtual workspaces (e.g. Sumex VirtualWorkspace).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REMOTE="${SUMEX_PAGES_REMOTE:-git@github.com:fike/ibitus-os.git}"
BRANCH="${SUMEX_PAGES_BRANCH:-gh-pages}"
GIT_AUTHOR_NAME="${SUMEX_GIT_AUTHOR_NAME:-Sumex CI}"
GIT_AUTHOR_EMAIL="${SUMEX_GIT_AUTHOR_EMAIL:-sumex-ci@users.noreply.github.com}"
DRY_RUN=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [--dry-run] [-h|--help]

Builds the IbitusOS static site and mdBook portal and publishes to ${BRANCH}.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

for req in git mdbook python3; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: required tool '${req}' not found on PATH" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

STAGE_DIR="${TMP_DIR}/site"
"${ROOT_DIR}/scripts/build-site.sh" --out "$STAGE_DIR"

cd "$STAGE_DIR"
git init -q -b "$BRANCH"
git config user.name "$GIT_AUTHOR_NAME"
git config user.email "$GIT_AUTHOR_EMAIL"
git config commit.gpgsign false
git add -A
NEW_TREE="$(git write-tree)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "dry-run: built ${BRANCH} tree ${NEW_TREE}"
  exit 0
fi

if git fetch -q --depth=1 "$REMOTE" "refs/heads/${BRANCH}:refs/remotes/origin/${BRANCH}" 2>/dev/null; then
  REMOTE_TREE="$(git rev-parse "refs/remotes/origin/${BRANCH}^{tree}")"
  if [[ "$NEW_TREE" == "$REMOTE_TREE" ]]; then
    echo "${BRANCH} tree ${NEW_TREE} is already up to date; skipping push."
    exit 0
  fi
fi

git commit -q -m "chore(site): deploy documentation site"
git push -q --force "$REMOTE" "HEAD:refs/heads/${BRANCH}"
echo "Published ${BRANCH} tree ${NEW_TREE} to ${REMOTE}"
