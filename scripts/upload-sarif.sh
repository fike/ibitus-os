#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Uploads a Uirapia SARIF 2.1.0 report directly to GitHub Code Scanning via the
# REST API (gzip + base64) so Sumex post_merge runs can populate Security alerts
# without GitHub Actions OIDC.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OWNER_REPO="$(python3 - "$ROOT_DIR" <<'PY'
import json, os, re, subprocess, sys
root = sys.argv[1]
try:
    url = subprocess.check_output(
        ["git", "-C", root, "remote", "get-url", "origin"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()
    m = re.search(r"(?:github\.com[:/])([^/]+/[^/]+?)(?:\.git)?$", url)
    if m:
        print(m.group(1))
        raise SystemExit(0)
except Exception:
    pass
repo_id = ""
harness = os.path.join(root, ".agents", "harness.json")
if os.path.isfile(harness):
    with open(harness, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    repo_id = str(data.get("repo") or "").strip()
if not repo_id:
    repo_id = os.path.basename(root)
print(f"fike/{repo_id}")
PY
)"
DEFAULT_REPO="${OWNER_REPO}"
SARIF_PATH=""
REPO="${SUMEX_GITHUB_REPO:-${DEFAULT_REPO}}"
GIT_REF="${SUMEX_GIT_REF:-refs/heads/main}"
COMMIT_SHA="${SUMEX_COMMIT_SHA:-}"
OPTIONAL=0
DRY_RUN=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Uploads a SARIF 2.1.0 report to GitHub Code Scanning (POST /repos/<owner>/<repo>/code-scanning/sarifs).

Options:
  --sarif <PATH>       Existing SARIF 2.1.0 file (default: runs uirapia scan . --git-history=auto --format sarif)
  --repo <owner/repo>  Target GitHub repository (default: ${DEFAULT_REPO}; env: SUMEX_GITHUB_REPO)
  --ref <GIT_REF>      Git ref associated with the scan (default: refs/heads/main; env: SUMEX_GIT_REF)
  --commit <SHA>       40-char commit SHA (default: SUMEX_COMMIT_SHA, git HEAD, or API main branch)
  --optional           Exit 0 when SUMEX_UPLOAD_SARIF != 1 or GH_TOKEN/GITHUB_TOKEN is unset
  --dry-run            Validate arguments and tool availability without network calls
  -h, --help           Show this help message
EOF
}

require_arg() {
  if [[ "$2" -lt 2 ]]; then
    echo "ERROR: ${1} requires an argument" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sarif)
      require_arg "$1" "$#"
      SARIF_PATH="$2"
      shift 2
      ;;
    --repo)
      require_arg "$1" "$#"
      REPO="$2"
      shift 2
      ;;
    --ref)
      require_arg "$1" "$#"
      GIT_REF="$2"
      shift 2
      ;;
    --commit)
      require_arg "$1" "$#"
      COMMIT_SHA="$2"
      shift 2
      ;;
    --optional)
      OPTIONAL=1
      shift
      ;;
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

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: invalid --repo '${REPO}' (expected owner/repo)" >&2
  exit 2
fi

if [[ -z "$GIT_REF" || "$GIT_REF" =~ [[:space:]] ]]; then
  echo "ERROR: invalid --ref '${GIT_REF}'" >&2
  exit 2
fi

if [[ -n "$COMMIT_SHA" && ! "$COMMIT_SHA" =~ ^[0-9a-fA-F]{40}$ ]]; then
  echo "ERROR: --commit must be a 40-character hexadecimal SHA" >&2
  exit 2
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: required tool 'python3' not found on PATH" >&2
    exit 1
  fi
  if [[ -z "$SARIF_PATH" ]] && ! command -v uirapia >/dev/null 2>&1; then
    echo "ERROR: required tool 'uirapia' not found on PATH (or pass --sarif)" >&2
    exit 1
  fi
  echo "[dry-run] Would POST gzip+base64 SARIF to https://api.github.com/repos/${REPO}/code-scanning/sarifs (ref=${GIT_REF}, optional=${OPTIONAL})"
  exit 0
fi

TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [[ "$OPTIONAL" -eq 1 ]]; then
  if [[ "${SUMEX_UPLOAD_SARIF:-0}" != "1" ]]; then
    echo "[info] SUMEX_UPLOAD_SARIF!=1; skipping SARIF upload to ${REPO}."
    exit 0
  fi
  if [[ -z "$TOKEN" ]]; then
    echo "[info] GH_TOKEN/GITHUB_TOKEN unset; skipping optional SARIF upload to ${REPO}."
    exit 0
  fi
fi

if [[ -z "$TOKEN" ]]; then
  echo "ERROR: GH_TOKEN or GITHUB_TOKEN must be set for SARIF upload" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$ROOT_DIR"

if [[ -z "$SARIF_PATH" ]]; then
  if ! command -v uirapia >/dev/null 2>&1; then
    echo "ERROR: uirapia not found on PATH (or pass --sarif)" >&2
    exit 1
  fi
  SARIF_PATH="${TMP_DIR}/uirapia.sarif"
  uirapia scan . --git-history=auto --format sarif > "$SARIF_PATH"
fi

if [[ ! -s "$SARIF_PATH" ]]; then
  echo "ERROR: SARIF file not found or empty: ${SARIF_PATH}" >&2
  exit 1
fi

if [[ -z "$COMMIT_SHA" && -e "${ROOT_DIR}/.git" ]] && command -v git >/dev/null 2>&1; then
  COMMIT_SHA="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || true)"
fi

export SARIF_UPLOAD_TOKEN="$TOKEN"
python3 - "$SARIF_PATH" "$REPO" "$GIT_REF" "$COMMIT_SHA" <<'PY'
import base64
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.request

sarif_path, repo, git_ref, commit_sha = sys.argv[1:5]
token = os.environ.get("SARIF_UPLOAD_TOKEN", "")
if not token:
    raise SystemExit("ERROR: upload token missing")

with open(sarif_path, "rb") as fh:
    raw = fh.read()
try:
    parsed = json.loads(raw)
except Exception as exc:
    raise SystemExit(f"ERROR: invalid SARIF JSON in '{sarif_path}': {exc}")
if not isinstance(parsed, dict) or "runs" not in parsed:
    raise SystemExit(f"ERROR: '{sarif_path}' is not a valid SARIF 2.1.0 document (missing 'runs')")

headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "ibitus-sumex-sarif-uploader/1.0",
}

if not commit_sha:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/main",
        headers=headers,
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        commit_sha = str(data.get("sha", ""))
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"ERROR: failed resolving main commit SHA for {repo}: HTTP {exc.code}")
    except Exception as exc:
        raise SystemExit(f"ERROR: failed resolving main commit SHA for {repo}: {exc}")

if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
    raise SystemExit(f"ERROR: invalid resolved commit SHA '{commit_sha}'")

encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")
payload = json.dumps(
    {
        "commit_sha": commit_sha,
        "ref": git_ref,
        "sarif": encoded,
        "tool_name": "uirapia",
    }
).encode("utf-8")

req = urllib.request.Request(
    f"https://api.github.com/repos/{repo}/code-scanning/sarifs",
    data=payload,
    headers={**headers, "Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        status = resp.status
        body = resp.read().decode("utf-8", errors="replace")
except urllib.error.HTTPError as exc:
    detail = exc.read().decode("utf-8", errors="replace")[:300]
    raise SystemExit(f"ERROR: SARIF upload to {repo} failed: HTTP {exc.code}: {detail}")
except Exception as exc:
    raise SystemExit(f"ERROR: SARIF upload to {repo} failed: {exc}")

if status not in (200, 201, 202):
    raise SystemExit(f"ERROR: unexpected HTTP status {status} uploading SARIF to {repo}")

sarif_id = ""
try:
    sarif_id = str(json.loads(body).get("id", ""))
except Exception:
    sarif_id = ""
print(f"PASS: uploaded SARIF to {repo} (commit={commit_sha[:12]}, ref={git_ref}, status={status}, id={sarif_id or 'n/a'})")
PY
