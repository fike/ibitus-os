#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Unified pre-PR verification gate (SPDX headers, shellcheck, harness parity,
# Rust lints/tests/docs/deny or monangar manifests/dry-runs, site build, and uirapia scan).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
STRICT=0
SKIP_UIRAPIA=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [--strict] [--skip-uirapia] [-h|--help]

Runs unified local verification checks modeled on CI/Sumex gates.
  --strict        Require optional tools (shellcheck, cargo-deny, mdbook, uirapia) to be installed.
  --skip-uirapia  Skip Step 5 (used when CI runs Uirapia in a dedicated job with full git history).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict)
      STRICT=1
      shift
      ;;
    --skip-uirapia)
      SKIP_UIRAPIA=1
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

cd "$REPO_ROOT"

REPO_ID="$(python3 - "$REPO_ROOT" <<'PY'
import json, os, re, subprocess, sys
root = sys.argv[1]
harness = os.path.join(root, ".agents", "harness.json")
if os.path.isfile(harness):
    with open(harness, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("repo"):
        print(data["repo"])
        raise SystemExit(0)
try:
    url = subprocess.check_output(
        ["git", "-C", root, "remote", "get-url", "origin"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()
    m = re.search(r"[:/]([^/]+?)(?:\.git)?$", url)
    if m:
        print(m.group(1))
        raise SystemExit(0)
except Exception:
    pass
print(os.path.basename(root))
PY
)"

echo "==> [${REPO_ID}] Step 1/5: SPDX Apache-2.0 header audit"
python3 - "$REPO_ROOT" <<'PY'
import os, sys

root = os.path.abspath(sys.argv[1])
skip_dirs = {"target", ".git", ".site-dist", "cache", ".venv", "node_modules"}
missing = []

for cur_root, dirs, files in os.walk(root):
    dirs[:] = [d for d in sorted(dirs) if d not in skip_dirs]
    for fn in sorted(files):
        fp = os.path.join(cur_root, fn)
        rel = os.path.relpath(fp, root).replace("\\", "/")
        is_target = (
            fn.endswith(".rs")
            or fn.endswith((".proto", ".cedar", ".cedarschema", ".wit"))
            or fn == "Cargo.toml"
            or rel == ".sumex/pipeline.ts"
            or (fn.endswith(".sh") and rel.startswith(("scripts/", "image/", "toolchain/")))
            or (fn.endswith(".yml") and rel.startswith(".github/workflows/"))
            or (rel.startswith("site/") and fn.endswith((".html", ".css", ".js")))
        )
        if not is_target:
            continue
        with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
            head = "".join(fh.readline() for _ in range(6))
        if "SPDX-License-Identifier: Apache-2.0" not in head:
            missing.append(rel)

if missing:
    print("ERROR: missing 'SPDX-License-Identifier: Apache-2.0' header in:", file=sys.stderr)
    for rel in missing:
        print(f"  - {rel}", file=sys.stderr)
    raise SystemExit(1)

print("PASS: all source, build, script, and workflow files declare Apache-2.0 SPDX.")
PY

echo "==> [${REPO_ID}] Step 2/5: Shell syntax (bash -n) and shellcheck"
sh_files=()
for search_dir in scripts image toolchain; do
  if [[ -d "$search_dir" ]]; then
    while IFS= read -r -d '' f; do
      sh_files+=("$f")
    done < <(find "$search_dir" -maxdepth 2 -type f -name '*.sh' -print0 | sort -z)
  fi
done

if [[ "${#sh_files[@]}" -gt 0 ]]; then
  bash -n "${sh_files[@]}"
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x -P SCRIPTDIR "${sh_files[@]}"
  elif [[ "$STRICT" -eq 1 ]]; then
    echo "ERROR: shellcheck not found on PATH (--strict)" >&2
    exit 1
  else
    echo "[info] shellcheck not found; skipped"
  fi
fi

if [[ -d .github/workflows ]]; then
  if command -v actionlint >/dev/null 2>&1; then
    actionlint
  else
    echo "[info] actionlint not found; skipped workflow lint"
  fi
fi

echo "==> [${REPO_ID}] Step 3/5: Multi-agent harness parity"
./scripts/test-sync-agents.sh

echo "==> [${REPO_ID}] Step 4/5: Repository-specific build, lint, and test gates"
if [[ -f Cargo.toml ]]; then
  cargo fmt --all -- --check
  if [[ "$REPO_ID" == "quatiara" ]]; then
    cargo check --no-default-features --locked
    cargo check --no-default-features --features policy --locked
    cargo check --no-default-features --features grpc-transport --locked
    cargo check --no-default-features --features client-transport --locked
    cargo clippy --workspace --all-targets --all-features -- -D warnings
  else
    cargo clippy --workspace --all-targets -- -D warnings
  fi
  if [[ -f fuzz/Cargo.toml ]]; then
    cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
  fi
  if [[ "$REPO_ID" == "quatiara" ]]; then
    ./scripts/check-proto-compat.sh v0.2.0 --allow-missing-baseline
    if command -v cargo-semver-checks >/dev/null 2>&1; then
      cargo semver-checks check-release --baseline-rev v0.2.0
    else
      echo "[info] cargo-semver-checks not installed; skipped"
    fi
    cargo test --no-default-features --locked
    if [[ "${IBITUS_NO_NEXTEST:-0}" -eq 0 ]] && command -v cargo-nextest >/dev/null 2>&1; then
      cargo nextest run --workspace --all-features --locked
      cargo test --doc --workspace --all-features --locked
    else
      cargo test --workspace --all-features --locked
    fi
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps
  else
    if [[ "${IBITUS_NO_NEXTEST:-0}" -eq 0 ]] && command -v cargo-nextest >/dev/null 2>&1; then
      cargo nextest run --workspace --locked
      cargo test --doc --workspace --locked
    else
      cargo test --workspace --locked
    fi
    if [[ "$REPO_ID" == "ibitus-os" ]]; then
      cargo check --locked -p oquenad --tests
    fi
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  fi
  if cargo deny --version >/dev/null 2>&1; then
    cargo deny check
    if [[ -f fuzz/Cargo.toml ]]; then
      cargo deny --manifest-path fuzz/Cargo.toml check
    fi
  elif [[ "$STRICT" -eq 1 ]]; then
    echo "ERROR: cargo-deny not found on PATH (--strict)" >&2
    exit 1
  else
    echo "[info] cargo-deny not found; skipped"
  fi
fi

if [[ "$REPO_ID" == "monangar" ]]; then
  ./image/verify-manifest.sh
  ./scripts/test-rootfs-audit.sh
  ./scripts/test-common-and-repro.sh
  if [[ "$STRICT" -eq 1 ]]; then
    ./scripts/test-storage-utils.sh --strict
  else
    ./scripts/test-storage-utils.sh
  fi
  ./scripts/build-storage-utils.sh --dry-run
  ./scripts/build-erofs-verity.sh --dry-run
  ./scripts/build-sysext.sh --dry-run
  ./scripts/build-kernel.sh --dry-run
  ./scripts/build-ntpd-rs.sh --dry-run
  ./scripts/build-uki-disk.sh --dry-run
  ./scripts/build-installer-media.sh --dry-run
  ./scripts/build-release-images.sh --dry-run --tag v0.3.0
  ./scripts/enroll-ovmf-vars.sh --dry-run
  ./scripts/run-qemu-poc1.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-poc1-functional.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-poc1-soak.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-dogfood-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-luks2-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-maintenance-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-installer-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-v020-substrate-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-prod-profile-e2e.sh --dry-run
  IBITUS_OS_DIR=/nonexistent ./scripts/run-ab-dr-e2e.sh --dry-run
  ./scripts/run-sysext-e2e.sh --dry-run
  ./scripts/run-kernel-caps-e2e.sh --dry-run
fi

if [[ "$REPO_ID" == "ibitus-os" ]]; then
  ./scripts/bootstrap-github-repos.sh --help >/dev/null
  ./scripts/cut-release.sh --help >/dev/null
  if command -v mdbook >/dev/null 2>&1; then
    ./scripts/build-site.sh
    ./scripts/publish-gh-pages.sh --dry-run
  elif [[ "$STRICT" -eq 1 ]]; then
    echo "ERROR: mdbook not found on PATH (--strict)" >&2
    exit 1
  else
    echo "[info] mdbook not found; skipped site build"
  fi
fi

if [[ -f scripts/run-scorecard.sh ]]; then
  ./scripts/run-scorecard.sh --dry-run
fi
if [[ "${SKIP_UIRAPIA:-0}" -eq 0 ]] && command -v uirapia >/dev/null 2>&1; then
  if [[ -f scripts/package-release.sh ]]; then
    ./scripts/package-release.sh --dry-run
  fi
  if [[ -f scripts/upload-sarif.sh ]]; then
    ./scripts/upload-sarif.sh --dry-run
  fi
elif [[ "$STRICT" -eq 1 && "${SKIP_UIRAPIA:-0}" -eq 0 ]]; then
  echo "ERROR: uirapia not found on PATH (--strict)" >&2
  exit 1
else
  echo "[info] skipping package-release/upload-sarif --dry-run (uirapia unavailable or --skip-uirapia)"
fi

echo "==> [${REPO_ID}] Step 5/5: Uirapia AppSec scan"
if [[ "$SKIP_UIRAPIA" -eq 1 ]]; then
  echo "[info] uirapia scan skipped (--skip-uirapia)"
elif command -v uirapia >/dev/null 2>&1; then
  uirapia_ver="$(uirapia --version 2>&1 || true)"
  if python3 - "$uirapia_ver" <<'PY'
import re, sys
m = re.search(r"(\d+)\.(\d+)\.(\d+)", sys.argv[1])
if not m:
    raise SystemExit(1)
ver = tuple(int(x) for x in m.groups())
raise SystemExit(0 if ver >= (0, 3, 0) else 1)
PY
  then
    uirapia scan . --git-history=auto
  elif [[ "$STRICT" -eq 1 ]]; then
    echo "ERROR: uirapia >= 0.3.0 required (--strict), found '${uirapia_ver}'" >&2
    exit 1
  else
    echo "[warn] uirapia < 0.3.0 detected ('${uirapia_ver}'); running legacy 'uirapia scan .' without --git-history=auto" >&2
    uirapia scan .
  fi
elif [[ "$STRICT" -eq 1 ]]; then
  echo "ERROR: uirapia not found on PATH (--strict)" >&2
  exit 1
else
  echo "[info] uirapia not found; skipped AppSec scan"
fi

echo "PASS: [${REPO_ID}] scripts/verify.sh completed cleanly."
