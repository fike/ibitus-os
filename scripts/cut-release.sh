#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Topological 4-repo release readiness & orchestration helper (quatiara -> ibitus-os -> boasaba -> monangar).
# Defaults strictly to --dry-run (read-only); never pushes tags or remotes automatically.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_ROOT="$(cd "${REPO_ROOT}/.." && pwd)"

TAG=""
DRY_RUN=1
EXPLICIT_DRY_RUN=0
EXECUTE=0
ALLOW_DIRTY=0
STRICT_PINS=0
SKIP_E2E=0
CHECK_PARITY_ONLY=0

REPOS=(quatiara ibitus-os boasaba monangar)
SHARED_SCRIPTS=(
  verify.sh
  release-check.sh
  package-release.sh
  run-scorecard.sh
  upload-sarif.sh
  sync-agents.sh
  test-sync-agents.sh
)
RUST_REPOS=(quatiara boasaba ibitus-os)
RUST_SHARED_SCRIPTS=(run-tests.sh)

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Topological release orchestrator across quatiara -> ibitus-os -> boasaba -> monangar.
Defaults to --dry-run (never mutates files, branches, tags, or remotes).

Options:
  --tag vX.Y.Z           Target SemVer release tag (required unless --check-script-parity)
  --workspace-root DIR   Parent directory containing all 4 repos (default: ${WORKSPACE_ROOT})
  --dry-run              Read-only readiness report and planned commands (default; overrides --execute)
  --execute              Run pre-release checks and create local signed tags (never pushes)
  --allow-dirty          Allow uncommitted changes during --dry-run inspection
  --strict-pins          Fail in --dry-run if quatiara tag pins, Cargo.toml versions, or CHANGELOG entries are PENDING
  --skip-e2e             Skip live QEMU E2E commands in the monangar release plan
  --check-script-parity  Check SHA-256 parity of all 6 shared scripts across 4 repos and run-tests.sh across the 3 Rust repos
  -h, --help             Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tag requires a value (e.g. v0.3.0)" >&2
        exit 2
      fi
      TAG="$2"
      shift 2
      ;;
    --workspace-root)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --workspace-root requires a directory" >&2
        exit 2
      fi
      WORKSPACE_ROOT="$2"
      shift 2
      ;;
    --dry-run)
      EXPLICIT_DRY_RUN=1
      DRY_RUN=1
      shift
      ;;
    --execute)
      EXECUTE=1
      shift
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    --strict-pins)
      STRICT_PINS=1
      shift
      ;;
    --skip-e2e)
      SKIP_E2E=1
      shift
      ;;
    --check-script-parity)
      CHECK_PARITY_ONLY=1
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

if [[ "$EXECUTE" -eq 1 && "$EXPLICIT_DRY_RUN" -eq 0 ]]; then
  DRY_RUN=0
fi

if [[ "$CHECK_PARITY_ONLY" -eq 0 && -z "$TAG" ]]; then
  echo "ERROR: --tag vX.Y.Z is required" >&2
  usage >&2
  exit 2
fi

if [[ -n "$TAG" && ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9.-]+)?$ ]]; then
  echo "ERROR: invalid SemVer tag '${TAG}' (expected vX.Y.Z)" >&2
  exit 2
fi

for r in "${REPOS[@]}"; do
  dir="${WORKSPACE_ROOT}/${r}"
  if [[ ! -d "${dir}/.git" ]]; then
    echo "ERROR: repository '${r}' missing or not a git checkout at '${dir}'" >&2
    exit 1
  fi
done

echo "==> [cut-release] Check 1/3: 4-repo shared script SHA-256 parity"
parity_fail=0
for s in "${SHARED_SCRIPTS[@]}"; do
  hashes="$(
    for r in "${REPOS[@]}"; do
      f="${WORKSPACE_ROOT}/${r}/scripts/${s}"
      if [[ ! -f "$f" ]]; then
        echo "MISSING:${r}/${s}"
      else
        sha256sum "$f" | awk '{print $1}'
      fi
    done | sort -u
  )"
  count="$(printf '%s\n' "$hashes" | wc -l)"
  if [[ "$count" -ne 1 || "$hashes" == MISSING:* ]]; then
    echo "  [FAIL] scripts/${s} drifted across repositories" >&2
    for r in "${REPOS[@]}"; do
      f="${WORKSPACE_ROOT}/${r}/scripts/${s}"
      if [[ -f "$f" ]]; then
        echo "         $(sha256sum "$f")" >&2
      else
        echo "         MISSING ${f}" >&2
      fi
    done
    parity_fail=1
  else
    echo "  [PASS] scripts/${s} (${hashes:0:12}...)"
  fi
done
for s in "${RUST_SHARED_SCRIPTS[@]}"; do
  hashes="$(
    for r in "${RUST_REPOS[@]}"; do
      f="${WORKSPACE_ROOT}/${r}/scripts/${s}"
      if [[ ! -f "$f" ]]; then
        echo "MISSING:${r}/${s}"
      else
        sha256sum "$f" | awk '{print $1}'
      fi
    done | sort -u
  )"
  count="$(printf '%s\n' "$hashes" | wc -l)"
  if [[ "$count" -ne 1 || "$hashes" == MISSING:* ]]; then
    echo "  [FAIL] scripts/${s} drifted across Rust repositories" >&2
    for r in "${RUST_REPOS[@]}"; do
      f="${WORKSPACE_ROOT}/${r}/scripts/${s}"
      if [[ -f "$f" ]]; then
        echo "         $(sha256sum "$f")" >&2
      else
        echo "         MISSING ${f}" >&2
      fi
    done
    parity_fail=1
  else
    echo "  [PASS] scripts/${s} (3 Rust repos, ${hashes:0:12}...)"
  fi
done
if [[ "$parity_fail" -ne 0 ]]; then
  echo "ERROR: shared script parity check failed." >&2
  exit 1
fi

if [[ "$CHECK_PARITY_ONLY" -eq 1 ]]; then
  echo "PASS: all ${#SHARED_SCRIPTS[@]} shared scripts match across 4 repos and ${#RUST_SHARED_SCRIPTS[@]} Rust script(s) match across 3 Rust repos."
  exit 0
fi

echo "==> [cut-release] Check 2/3: ADR-0001 decoupling (boasaba -> zero ibitus-os imports)"
python3 - "${WORKSPACE_ROOT}/boasaba" <<'PY'
import os, re, sys

root = sys.argv[1]
pat = re.compile(r"\bibitus[-_]os\b|\.\./ibitus-os")
violations = []

cargo = os.path.join(root, "Cargo.toml")
with open(cargo, "r", encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, 1):
        if pat.search(line):
            violations.append(f"Cargo.toml:{lineno}: {line.strip()}")

src_dir = os.path.join(root, "src")
if os.path.isdir(src_dir):
    for cur_root, _, files in os.walk(src_dir):
        for fn in sorted(files):
            if not fn.endswith(".rs"):
                continue
            fp = os.path.join(cur_root, fn)
            rel = os.path.relpath(fp, root)
            with open(fp, "r", encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    stripped = line.strip()
                    if stripped.startswith(("//", "/*")):
                        continue
                    if pat.search(stripped):
                        violations.append(f"{rel}:{lineno}: {stripped}")

if violations:
    print("ERROR: ADR-0001 violation(s) found in boasaba:", file=sys.stderr)
    for v in violations:
        print(f"  - {v}", file=sys.stderr)
    raise SystemExit(1)
print("  [PASS] boasaba has zero ibitus-os crate/path dependencies or imports.")
PY

echo "==> [cut-release] Check 3/3: Git state, version, CHANGELOG, and quatiara tag pin readiness (${TAG})"
SEMVER="${TAG#v}"
pending_count=0
git_fail=0

for r in "${REPOS[@]}"; do
  dir="${WORKSPACE_ROOT}/${r}"
  branch="$(git -C "$dir" rev-parse --abbrev-ref HEAD)"
  dirty="$(git -C "$dir" status --porcelain)"
  if [[ "$branch" != "main" ]]; then
    if [[ "$ALLOW_DIRTY" -eq 1 && "$DRY_RUN" -eq 1 ]]; then
      echo "  [WARN] ${r}: on branch '${branch}' (expected 'main')"
    else
      echo "  [FAIL] ${r}: on branch '${branch}' (expected 'main')" >&2
      git_fail=1
    fi
  fi
  if [[ -n "$dirty" ]]; then
    if [[ "$ALLOW_DIRTY" -eq 1 && "$DRY_RUN" -eq 1 ]]; then
      echo "  [WARN] ${r}: working tree is dirty (--allow-dirty)"
    else
      echo "  [FAIL] ${r}: working tree is dirty" >&2
      git_fail=1
    fi
  fi
done

if [[ "$git_fail" -ne 0 ]]; then
  echo "ERROR: git cleanliness/branch check failed." >&2
  exit 1
fi

readiness_out="$(python3 - "$WORKSPACE_ROOT" "$TAG" "$SEMVER" <<'PY'
import os, re, subprocess, sys, tomllib

ws, tag, semver = sys.argv[1], sys.argv[2], sys.argv[3]
pending = 0
quatiara_tag_sha = None
quatiara_head_sha = None
q_dir = os.path.join(ws, "quatiara")
if os.path.isdir(os.path.join(q_dir, ".git")):
    res = subprocess.run(
        ["git", "-C", q_dir, "rev-parse", "--verify", f"{tag}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if res.returncode == 0:
        quatiara_tag_sha = res.stdout.strip()
    head_res = subprocess.run(
        ["git", "-C", q_dir, "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if head_res.returncode == 0:
        quatiara_head_sha = head_res.stdout.strip()

def report(ok, label, detail):
    global pending
    status = "READY" if ok else "PENDING"
    if not ok:
        pending += 1
    print(f"  [{status}] {label}: {detail}")

for repo in ("quatiara", "ibitus-os", "boasaba", "monangar"):
    root = os.path.join(ws, repo)
    cl_path = os.path.join(root, "CHANGELOG.md")
    has_cl = False
    if os.path.isfile(cl_path):
        with open(cl_path, "r", encoding="utf-8") as fh:
            has_cl = bool(re.search(rf"^## \[{re.escape(semver)}\](?:\s|$|-)", fh.read(), re.MULTILINE))
    report(has_cl, f"{repo}/CHANGELOG.md", f"## [{semver}]" if has_cl else f"missing ## [{semver}]")

    cargo_path = os.path.join(root, "Cargo.toml")
    if os.path.isfile(cargo_path):
        with open(cargo_path, "rb") as fh:
            data = tomllib.load(fh)
        pkg = data.get("workspace", {}).get("package") or data.get("package") or {}
        ver = pkg.get("version", "<missing>")
        report(ver == semver, f"{repo}/Cargo.toml version", f"{ver} (target {semver})")

    if repo in ("ibitus-os", "boasaba"):
        for rel in ("Cargo.toml", "fuzz/Cargo.toml"):
            cp = os.path.join(root, rel)
            if not os.path.isfile(cp):
                continue
            with open(cp, "r", encoding="utf-8") as fh:
                txt = fh.read()
            m = re.search(r'quatiara\s*=\s*\{[^}]*\}', txt)
            if rel != "Cargo.toml" and m is None:
                continue
            snippet = m.group(0) if m else "<not found>"
            pinned = bool(re.search(rf'tag\s*=\s*"{re.escape(tag)}"', snippet))
            if not pinned and quatiara_tag_sha:
                pinned = bool(re.search(rf'rev\s*=\s*"{re.escape(quatiara_tag_sha)}"', snippet))
            if not pinned and not quatiara_tag_sha and quatiara_head_sha:
                pinned = bool(re.search(rf'rev\s*=\s*"{re.escape(quatiara_head_sha)}"', snippet))
            report(pinned, f"{repo}/{rel} quatiara pin", snippet)

print(f"PENDING_COUNT={pending}")
PY
)"
echo "$readiness_out" | grep -v '^PENDING_COUNT='
pending_count="$(echo "$readiness_out" | awk -F= '/^PENDING_COUNT=/{print $2}')"

if [[ "$pending_count" -gt 0 && ( "$STRICT_PINS" -eq 1 || "$DRY_RUN" -eq 0 ) ]]; then
  echo "ERROR: ${pending_count} release readiness check(s) still PENDING for ${TAG}." >&2
  exit 1
fi

echo "==> [cut-release] Topological execution plan for ${TAG}"
for r in "${REPOS[@]}"; do
  dir="${WORKSPACE_ROOT}/${r}"
  echo "  -> ${r} (${dir}):"
  echo "     ./scripts/release-check.sh --tag ${TAG}"
  echo "     ./scripts/package-release.sh --verify --offline --tag ${TAG}"
  if [[ "$r" == "monangar" && "$SKIP_E2E" -eq 0 ]]; then
    for e2e in run-poc1-functional.sh run-dogfood-e2e.sh run-v020-substrate-e2e.sh run-luks2-e2e.sh run-maintenance-e2e.sh run-installer-e2e.sh run-kernel-caps-e2e.sh run-sysext-e2e.sh run-prod-profile-e2e.sh run-ab-dr-e2e.sh; do
      echo "     ./scripts/${e2e}"
    done
  fi
  echo "     git tag -s ${TAG} -m \"Release ${r} ${TAG}\""
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN COMPLETE: no files, tags, or remotes modified (pending=${pending_count})."
  exit 0
fi

for r in "${REPOS[@]}"; do
  dir="${WORKSPACE_ROOT}/${r}"
  echo "==> [cut-release] Executing release checks for ${r} (${TAG})"
  (
    cd "$dir"
    ./scripts/release-check.sh --tag "$TAG"
    ./scripts/package-release.sh --verify --offline --tag "$TAG"
    if [[ "$r" == "monangar" && "$SKIP_E2E" -eq 0 ]]; then
      for e2e in run-poc1-functional.sh run-dogfood-e2e.sh run-v020-substrate-e2e.sh run-luks2-e2e.sh run-maintenance-e2e.sh run-installer-e2e.sh run-kernel-caps-e2e.sh run-sysext-e2e.sh run-prod-profile-e2e.sh run-ab-dr-e2e.sh; do
        "./scripts/${e2e}"
      done
    fi
    git tag -s "$TAG" -m "Release ${r} ${TAG}"
  )
done

echo "PASS: local signed tags created for ${TAG} across all 4 repos. Push manually after final approval."
