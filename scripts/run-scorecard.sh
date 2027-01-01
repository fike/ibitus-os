#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs OpenSSF Scorecard locally (or with --repo when GITHUB_AUTH_TOKEN is exported),
# enforces local supply-chain checks (Binary-Artifacts, Dangerous-Workflow,
# Dependency-Update-Tool, License, Pinned-Dependencies, Security-Policy,
# Token-Permissions, Vulnerabilities), and optionally compares against the
# published OpenSSF Scorecard API JSON (`--compare-api`).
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
DEFAULT_REPO="github.com/${OWNER_REPO}"
# Pinned upstream Scorecard CLI container digest; .github/workflows/scorecard.yml
# pins ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 (v2.6.0).
SCORECARD_IMAGE="${SCORECARD_IMAGE:-ghcr.io/ossf/scorecard@sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f}"
SCORECARD_REPO="${SCORECARD_REPO:-${DEFAULT_REPO}}"
COMPARE_API="${SCORECARD_COMPARE_API:-0}"
STRICT_API="${SCORECARD_STRICT_API:-0}"
API_URL="${SCORECARD_API_URL:-}"
LOCAL_JSON=""
API_JSON=""
NOW_ISO="${SCORECARD_NOW_ISO:-}"
MAX_AGE_DAYS="${SCORECARD_MAX_AGE_DAYS:-14}"
MAX_DIVERGENCE="${SCORECARD_MAX_DIVERGENCE:-1}"
FORCE_LOCAL_ONLY=0
REQUIRE_REPO_MODE=0
OFFLINE_MODE="${SCORECARD_OFFLINE:-0}"
DRY_RUN=0

usage() {
  cat <<EOF
OpenSSF Scorecard Runner & API Divergence Checker

Usage:
  $(basename "$0") [options]

Options:
  --compare-api                  Compare local scores against published Scorecard API JSON
                                 (env: SCORECARD_COMPARE_API=1)
  --strict-api                   Fail on API-only checks below target baselines
                                 (env: SCORECARD_STRICT_API=1)
  --repo <github.com/owner/repo> Repository identifier for --repo mode and API lookups
                                 (default: ${DEFAULT_REPO}; env: SCORECARD_REPO)
  --repo-mode                    Force --repo=<repo> mode (requires GITHUB_AUTH_TOKEN)
  --local-only                   Force --local=<repo> mode even if GITHUB_AUTH_TOKEN is set
  --offline                      Skip network-only Vulnerabilities check (7 local supply-chain checks)
  --api-url <https://...>        Override Scorecard API JSON URL (env: SCORECARD_API_URL)
  --local-json <path>            Use pre-generated local Scorecard JSON (skips scorecard/docker)
  --api-json <path>              Use pre-generated API Scorecard JSON (implies --compare-api)
  --now-iso <iso8601>            Override UTC reference timestamp for staleness checks
  --max-age-days <days>          Max allowed age of API Scorecard publication (default: 14)
  --max-divergence <points>      Min score delta flagged as unexpected divergence (default: 1)
  --dry-run                      Validate arguments and tool availability without executing Scorecard
  -h, --help                     Show this help message
EOF
}

require_arg() {
  local opt="$1"
  local count="$2"
  if [[ "$count" -lt 2 ]]; then
    echo "error: ${opt} requires an argument" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --compare-api)
      COMPARE_API=1
      shift
      ;;
    --strict-api)
      STRICT_API=1
      shift
      ;;
    --repo-mode)
      REQUIRE_REPO_MODE=1
      shift
      ;;
    --local-only)
      FORCE_LOCAL_ONLY=1
      shift
      ;;
    --offline)
      OFFLINE_MODE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --repo)
      require_arg "$1" "$#"
      SCORECARD_REPO="$2"
      shift 2
      ;;
    --repo=*)
      SCORECARD_REPO="${1#--repo=}"
      shift
      ;;
    --api-url)
      require_arg "$1" "$#"
      API_URL="$2"
      shift 2
      ;;
    --api-url=*)
      API_URL="${1#--api-url=}"
      shift
      ;;
    --local-json)
      require_arg "$1" "$#"
      LOCAL_JSON="$2"
      shift 2
      ;;
    --local-json=*)
      LOCAL_JSON="${1#--local-json=}"
      shift
      ;;
    --api-json)
      require_arg "$1" "$#"
      API_JSON="$2"
      COMPARE_API=1
      shift 2
      ;;
    --api-json=*)
      API_JSON="${1#--api-json=}"
      COMPARE_API=1
      shift
      ;;
    --now-iso)
      require_arg "$1" "$#"
      NOW_ISO="$2"
      shift 2
      ;;
    --now-iso=*)
      NOW_ISO="${1#--now-iso=}"
      shift
      ;;
    --max-age-days)
      require_arg "$1" "$#"
      MAX_AGE_DAYS="$2"
      shift 2
      ;;
    --max-age-days=*)
      MAX_AGE_DAYS="${1#--max-age-days=}"
      shift
      ;;
    --max-divergence)
      require_arg "$1" "$#"
      MAX_DIVERGENCE="$2"
      shift 2
      ;;
    --max-divergence=*)
      MAX_DIVERGENCE="${1#--max-divergence=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$SCORECARD_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  SCORECARD_REPO="github.com/${SCORECARD_REPO}"
elif [[ ! "$SCORECARD_REPO" =~ ^github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "error: invalid repository '${SCORECARD_REPO}' (expected github.com/owner/repo or owner/repo)" >&2
  exit 2
fi

if [[ ! "$MAX_AGE_DAYS" =~ ^[0-9]+$ ]]; then
  echo "error: --max-age-days must be a non-negative integer (got '${MAX_AGE_DAYS}')" >&2
  exit 2
fi

if [[ ! "$MAX_DIVERGENCE" =~ ^[0-9]+$ ]]; then
  echo "error: --max-divergence must be a non-negative integer (got '${MAX_DIVERGENCE}')" >&2
  exit 2
fi

if [[ -z "$API_URL" ]]; then
  API_URL="https://api.securityscorecards.dev/projects/${SCORECARD_REPO}"
fi

if [[ -n "$API_URL" && "$API_URL" != https://* ]]; then
  echo "error: --api-url must use https:// (got '${API_URL}')" >&2
  exit 2
fi

if [[ -z "$LOCAL_JSON" && "$OFFLINE_MODE" != "1" ]]; then
  case "${CARGO_NET_OFFLINE:-}" in
    [Tt][Rr][Uu][Ee]|1)
      OFFLINE_MODE=1
      ;;
  esac
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  runner="missing"
  if [[ -n "$LOCAL_JSON" ]]; then
    runner="local-json"
  elif [[ "${SCORECARD_FORCE_DOCKER:-0}" != "1" ]] && command -v scorecard >/dev/null 2>&1; then
    runner="native-scorecard"
  elif command -v docker >/dev/null 2>&1; then
    runner="docker:${SCORECARD_IMAGE}"
  fi
  if [[ "$runner" == "missing" ]]; then
    echo "error: neither native scorecard binary nor docker is available (or pass --local-json)" >&2
    exit 1
  fi
  mode="local"
  if [[ "$FORCE_LOCAL_ONLY" -eq 0 && -n "${GITHUB_AUTH_TOKEN:-}" ]]; then
    mode="repo"
  fi
  if [[ "$OFFLINE_MODE" == "1" ]]; then
    checks="7 offline checks"
  else
    checks="8 checks (incl. Vulnerabilities)"
  fi
  echo "[dry-run] repo=${SCORECARD_REPO} mode=${mode} runner=${runner} checks='${checks}' compare_api=${COMPARE_API} strict_api=${STRICT_API}"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
SNAP_DIR="${TMP_DIR}/repo"
OUT_JSON="${TMP_DIR}/scorecard.json"
FETCHED_API_JSON="${TMP_DIR}/scorecard-api.json"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cd "$ROOT_DIR"

if [[ -n "$LOCAL_JSON" ]]; then
  if [[ ! -s "$LOCAL_JSON" ]]; then
    echo "error: --local-json file not found or empty: ${LOCAL_JSON}" >&2
    exit 1
  fi
  OUT_JSON="$LOCAL_JSON"
else
  if [[ "$REQUIRE_REPO_MODE" -eq 1 && -z "${GITHUB_AUTH_TOKEN:-}" ]]; then
    echo "error: --repo-mode requires GITHUB_AUTH_TOKEN to be exported" >&2
    exit 1
  fi

  USE_NATIVE=0
  if [[ "${SCORECARD_FORCE_DOCKER:-0}" != "1" ]] && command -v scorecard >/dev/null 2>&1; then
    USE_NATIVE=1
  elif ! command -v docker >/dev/null 2>&1; then
    echo "error: neither native scorecard binary nor docker is available (or pass --local-json)" >&2
    exit 1
  fi

  SC_CHECK_FLAGS=()
  if [[ "$OFFLINE_MODE" == "1" ]]; then
    SC_CHECK_FLAGS=("--checks=Binary-Artifacts,Dangerous-Workflow,Dependency-Update-Tool,License,Pinned-Dependencies,Security-Policy,Token-Permissions")
  fi

  if [[ "$FORCE_LOCAL_ONLY" -eq 0 && -n "${GITHUB_AUTH_TOKEN:-}" ]]; then
    if [[ "$USE_NATIVE" -eq 1 ]]; then
      echo "Running OpenSSF Scorecard (native scorecard, --repo=${SCORECARD_REPO})..."
      scorecard --repo="$SCORECARD_REPO" --format=json ${SC_CHECK_FLAGS[@]+"${SC_CHECK_FLAGS[@]}"} > "$OUT_JSON" || true
    else
      echo "Running OpenSSF Scorecard (${SCORECARD_IMAGE}, --repo=${SCORECARD_REPO})..."
      docker run --rm -e GITHUB_AUTH_TOKEN "$SCORECARD_IMAGE" \
        --repo="$SCORECARD_REPO" \
        --format=json ${SC_CHECK_FLAGS[@]+"${SC_CHECK_FLAGS[@]}"} > "$OUT_JSON" || true
    fi
  else
    mkdir -p "$SNAP_DIR"
    if [[ -e "${ROOT_DIR}/.git" ]]; then
      python3 - "$ROOT_DIR" "$SNAP_DIR" <<'PY'
import os
import shutil
import subprocess
import sys

root_dir, snap_dir = sys.argv[1:3]
skip_prefixes = ("presentations/", ".site-dist/", "dist/", "out/", "cache/", "mutants.out")
raw = subprocess.check_output(
    ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    cwd=root_dir,
)
for entry in raw.split(b"\0"):
    if not entry:
        continue
    rel = os.fsdecode(entry)
    if rel.startswith(skip_prefixes):
        continue
    src = os.path.join(root_dir, rel)
    if not os.path.lexists(src):
        continue
    if os.path.isdir(src) and not os.path.islink(src):
        continue
    dst = os.path.join(snap_dir, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.islink(src):
        if os.path.lexists(dst):
            os.unlink(dst)
        os.symlink(os.readlink(src), dst)
    else:
        shutil.copy2(src, dst)
PY
    else
      tar \
        --exclude='./.git' \
        --exclude='./target' \
        --exclude='./dist' \
        --exclude='./.site-dist' \
        --exclude='./out' \
        --exclude='./cache' \
        --exclude='./presentations' \
        --exclude='./node_modules' \
        --exclude='./.sumex-data*' \
        --exclude='./mutants.out*' \
        -cf - . | tar -xf - -C "$SNAP_DIR"
    fi
    chmod 0755 "$TMP_DIR"
    chmod -R a+rX "$SNAP_DIR"

    if [[ "$USE_NATIVE" -eq 1 ]]; then
      echo "Running OpenSSF Scorecard (native scorecard, --local=snapshot)..."
      scorecard --local="$SNAP_DIR" --format=json ${SC_CHECK_FLAGS[@]+"${SC_CHECK_FLAGS[@]}"} > "$OUT_JSON" || true
    else
      echo "Running OpenSSF Scorecard (${SCORECARD_IMAGE}, --local=/repo)..."
      docker run --rm -v "${SNAP_DIR}:/repo:ro" "$SCORECARD_IMAGE" \
        --local=/repo \
        --format=json ${SC_CHECK_FLAGS[@]+"${SC_CHECK_FLAGS[@]}"} > "$OUT_JSON" || true
    fi
  fi

  if [[ ! -s "$OUT_JSON" ]]; then
    echo "error: Scorecard did not produce ${OUT_JSON}" >&2
    exit 1
  fi
fi

EFFECTIVE_API_JSON=""
if [[ "$COMPARE_API" == "1" ]]; then
  if [[ -n "$API_JSON" ]]; then
    if [[ ! -s "$API_JSON" ]]; then
      echo "error: --api-json file not found or empty: ${API_JSON}" >&2
      exit 1
    fi
    EFFECTIVE_API_JSON="$API_JSON"
  else
    if ! command -v curl >/dev/null 2>&1; then
      echo "error: curl is required to fetch published Scorecard results from ${API_URL}" >&2
      exit 1
    fi
    echo "Fetching published OpenSSF Scorecard JSON from ${API_URL}..."
    if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 20 -o "$FETCHED_API_JSON" "$API_URL"; then
      echo "error: missing or unreachable published Scorecard results at ${API_URL} (verify .github/workflows/scorecard.yml has run on the default branch)" >&2
      exit 1
    fi
    if [[ ! -s "$FETCHED_API_JSON" ]]; then
      echo "error: Scorecard API returned empty payload from ${API_URL}" >&2
      exit 1
    fi
    EFFECTIVE_API_JSON="$FETCHED_API_JSON"
  fi
fi

python3 - \
  "$OUT_JSON" \
  "$COMPARE_API" \
  "$EFFECTIVE_API_JSON" \
  "$NOW_ISO" \
  "$MAX_AGE_DAYS" \
  "$MAX_DIVERGENCE" \
  "$STRICT_API" \
  "$OFFLINE_MODE" <<'PY'
from datetime import datetime, timezone
import json
import re
import sys

(
    local_path,
    compare_api_flag,
    api_path,
    now_iso_raw,
    max_age_days_raw,
    max_divergence_raw,
    strict_api_flag,
    offline_flag,
) = sys.argv[1:9]

compare_api = compare_api_flag == "1"
strict_api = strict_api_flag == "1"
offline_mode = offline_flag == "1"
max_age_days = int(max_age_days_raw)
max_divergence = int(max_divergence_raw)


def load_scorecard_json(path: str, label: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception as exc:
        raise SystemExit(f"error: failed to parse {label} Scorecard JSON '{path}': {exc}")
    if not isinstance(payload, dict) or not isinstance(payload.get("checks"), list):
        raise SystemExit(f"error: invalid {label} Scorecard JSON structure in '{path}' (missing checks list)")
    return payload


def parse_iso8601_utc(raw: str, label: str) -> datetime:
    text = raw.strip()
    if not text:
        raise ValueError(f"{label} timestamp is empty")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    text = re.sub(r"\.(\d{6})\d+", r".\1", text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def extract_scores(data: dict) -> dict[str, int]:
    scores: dict[str, int] = {}
    for chk in data.get("checks", []):
        if not isinstance(chk, dict):
            continue
        name = chk.get("name", "")
        if not name:
            continue
        raw_score = chk.get("score", -1)
        try:
            scores[name] = int(raw_score)
        except (TypeError, ValueError):
            scores[name] = -1
    return scores


def extract_reasons(data: dict) -> dict[str, str]:
    reasons: dict[str, str] = {}
    for chk in data.get("checks", []):
        if not isinstance(chk, dict):
            continue
        name = chk.get("name", "")
        if not name:
            continue
        reason = chk.get("reason", "")
        reasons[name] = reason if isinstance(reason, str) else ""
    return reasons


local_data = load_scorecard_json(local_path, "local")

required_mins = {
    "Binary-Artifacts": 10,
    "Dangerous-Workflow": 10,
    "Dependency-Update-Tool": 10,
    "License": 9,  # Local mode max is 9/10; 10/10 adds GitHub API license classification.
    "Pinned-Dependencies": 10,
    "Security-Policy": 10,
    "Token-Permissions": 10,
}
if not offline_mode:
    required_mins["Vulnerabilities"] = 10

local_scores = extract_scores(local_data)
print(f"OpenSSF Scorecard Aggregate: {local_data.get('score', '?')}/10")
for chk in local_data.get("checks", []):
    name = chk.get("name", "")
    score = chk.get("score", -1)
    reason = chk.get("reason", "")
    print(f"  - {name:<24} {score:>2}/10 | {reason}")
    for d in chk.get("details") or []:
        if "Warn:" in d:
            print(f"      {d}")

failed_local = [
    f"{name} ({local_scores.get(name, -1)} < {minimum})"
    for name, minimum in sorted(required_mins.items())
    if local_scores.get(name, -1) < minimum
]
if failed_local:
    print(
        f"\nerror: required Scorecard checks below threshold: {', '.join(failed_local)}",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"\nAll {len(required_mins)} required local OpenSSF Scorecard checks met their target scores.")

if not compare_api:
    sys.exit(0)

api_data = load_scorecard_json(api_path, "API")
api_date_raw = api_data.get("date")
if not isinstance(api_date_raw, str) or not api_date_raw.strip():
    print("\nerror: API Scorecard JSON missing valid 'date' field", file=sys.stderr)
    sys.exit(1)

try:
    api_date = parse_iso8601_utc(api_date_raw, "API date")
except ValueError as exc:
    print(f"\nerror: invalid API Scorecard 'date' ({api_date_raw!r}): {exc}", file=sys.stderr)
    sys.exit(1)

if now_iso_raw:
    try:
        now_utc = parse_iso8601_utc(now_iso_raw, "--now-iso")
    except ValueError as exc:
        print(f"\nerror: invalid --now-iso timestamp ({now_iso_raw!r}): {exc}", file=sys.stderr)
        sys.exit(1)
else:
    now_utc = datetime.now(timezone.utc)

age_days = (now_utc - api_date).total_seconds() / 86400.0
api_scores = extract_scores(api_data)
api_reasons = extract_reasons(api_data)

print(
    f"\nPublished API Scorecard Aggregate: {api_data.get('score', '?')}/10 "
    f"(date={api_date_raw}, age={age_days:.2f}d, max_age={max_age_days}d)"
)

staleness_failures: list[str] = []
if age_days > max_age_days:
    staleness_failures.append(
        f"published API Scorecard data is stale ({age_days:.2f}d > {max_age_days}d; date={api_date_raw})"
    )

allowed_variances = {
    ("License", 9, 10): "local --local mode caps License at 9/10 without GitHub API classification",
}

divergence_failures: list[str] = []
comparison_warnings: list[str] = []
print("\nLocal vs Published API Check Comparison:")
for name in sorted(set(local_scores) | set(required_mins)):
    l_score = local_scores.get(name, -1)
    if l_score < 0:
        print(f"  [local-na] {name:<24} local={l_score:>2}/10  api={api_scores.get(name, 'missing')}")
        continue

    a_score = api_scores.get(name)
    a_reason = api_reasons.get(name, "")
    if a_score is None or a_score < 0:
        if (
            name == "Packaging"
            and l_score == 10
            and a_score == -1
            and "packaging workflow not detected" in a_reason.lower()
        ):
            print(
                f"  [WARN]     {name:<24} local={l_score:>2}/10  api={a_score:>2}/10 "
                "(pre-first-publish API state: packaging workflow not detected)"
            )
            comparison_warnings.append(
                f"{name} (local {l_score}/10 vs api {a_score}/10: packaging workflow not detected)"
            )
            continue
        a_label = "missing" if a_score is None else f"{a_score}/10"
        print(f"  [DIVERGED] {name:<24} local={l_score:>2}/10  api={a_label}")
        divergence_failures.append(f"{name} (local {l_score}/10 vs api {a_label})")
        continue

    if l_score == a_score:
        print(f"  [match]    {name:<24} local={l_score:>2}/10  api={a_score:>2}/10")
    elif (name, l_score, a_score) in allowed_variances:
        note = allowed_variances[(name, l_score, a_score)]
        print(f"  [allowed]  {name:<24} local={l_score:>2}/10  api={a_score:>2}/10 ({note})")
    elif abs(l_score - a_score) >= max_divergence:
        print(f"  [DIVERGED] {name:<24} local={l_score:>2}/10  api={a_score:>2}/10")
        divergence_failures.append(f"{name} (local {l_score}/10 vs api {a_score}/10)")
    else:
        print(
            f"  [delta]    {name:<24} local={l_score:>2}/10  api={a_score:>2}/10 "
            f"(within max_divergence={max_divergence})"
        )

api_only_policy = {
    "Branch-Protection": (0, 6, "Enable branch protection / rulesets with required status checks on main"),
    "CI-Tests": (0, 5, "Ensure PR CI Check Runs / status checks run consistently"),
    "CII-Best-Practices": (0, 5, "Register and maintain OpenSSF Best Practices badge (bestpractices.dev)"),
    "Code-Review": (0, 5, "Require maintainer/peer review approvals on PRs"),
    "Maintained": (1, 8, "Active commit/issue cadence in the last 90 days"),
    "Signed-Releases": (0, 8, "Publish signed release archives/provenance"),
}

api_failures: list[str] = []
api_warnings: list[str] = []
print("\nAPI-Only Governance & Supply-Chain Baseline:")
for name in sorted(api_only_policy):
    hard_min, target_min, guidance = api_only_policy[name]
    score = api_scores.get(name)
    if score is None or score < 0:
        state = "missing" if score is None else f"{score}/10"
        if hard_min > 0 or strict_api:
            print(f"  [FAIL] {name:<24} {state:>7} (required >= {target_min if strict_api else hard_min}/10)")
            api_failures.append(f"{name} ({state})")
        else:
            print(f"  [WARN] {name:<24} {state:>7} (target >= {target_min}/10) | {guidance}")
            api_warnings.append(f"{name} ({state})")
        continue

    if score < hard_min:
        if (
            name == "Maintained"
            and score == 0
            and "created within the last 90 days" in api_reasons.get(name, "").lower()
        ):
            if strict_api:
                print(
                    f"  [FAIL] {name:<24} {score:>2}/10  (< strict target {target_min}/10; "
                    f"project created within last 90 days) | {guidance}"
                )
                api_failures.append(
                    f"{name} ({score}/10 < {target_min}/10; created within last 90 days)"
                )
            else:
                print(
                    f"  [WARN] {name:<24} {score:>2}/10  (project created within last 90 days; "
                    f"< target {target_min}/10) | {guidance}"
                )
                api_warnings.append(f"{name} ({score}/10; created within last 90 days)")
        else:
            print(f"  [FAIL] {name:<24} {score:>2}/10  (< hard floor {hard_min}/10) | {guidance}")
            api_failures.append(f"{name} ({score}/10 < {hard_min}/10)")
    elif score < target_min:
        if strict_api:
            print(f"  [FAIL] {name:<24} {score:>2}/10  (< strict target {target_min}/10) | {guidance}")
            api_failures.append(f"{name} ({score}/10 < {target_min}/10)")
        else:
            print(f"  [WARN] {name:<24} {score:>2}/10  (< target {target_min}/10) | {guidance}")
            api_warnings.append(f"{name} ({score}/10 < {target_min}/10)")
    else:
        print(f"  [OK]   {name:<24} {score:>2}/10  (target >= {target_min}/10)")

if staleness_failures or divergence_failures or api_failures:
    if staleness_failures:
        print(f"\nerror: Scorecard API staleness violation: {'; '.join(staleness_failures)}", file=sys.stderr)
    if divergence_failures:
        print(
            f"\nerror: unexpected local vs API Scorecard divergence: {', '.join(divergence_failures)}",
            file=sys.stderr,
        )
    if api_failures:
        print(
            f"\nerror: API-only Scorecard baseline failures: {', '.join(api_failures)}",
            file=sys.stderr,
        )
    sys.exit(1)

if comparison_warnings:
    print(f"\nNote: {len(comparison_warnings)} local vs API check(s) emitted pre-publish warning(s).")
if api_warnings:
    print(f"\nNote: {len(api_warnings)} API-only check(s) below target baseline (run with --strict-api to enforce).")
print(f"\nAPI Scorecard comparison passed (fresh within {max_age_days} days, zero unexpected divergences).")
PY
