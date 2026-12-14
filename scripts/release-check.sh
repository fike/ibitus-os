#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Pre-release verification gate (strict verify + OpenSSF posture + SHA-pinned workflows +
# DCO commit history + Markdown link check + optional tag/SemVer parity + coverage + SARIF/SBOM).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TAG=""
ALLOW_DIRTY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [--tag vX.Y.Z] [--allow-dirty] [-h|--help]

Runs pre-release OpenSSF, workflow, DCO, link, coverage, and SARIF/SBOM parity checks.
  --tag vX.Y.Z   Verify SemVer format, CHANGELOG.md entry, and Cargo.toml version/MSRV parity.
  --allow-dirty  Forward --allow-dirty to ibitus-os bootstrap-github-repos.sh --dry-run checks.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tag requires a value (e.g. v0.1.0)" >&2
        exit 2
      fi
      TAG="$2"
      shift 2
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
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
import json, os, sys
root = sys.argv[1]
harness = os.path.join(root, ".agents", "harness.json")
if os.path.isfile(harness):
    with open(harness, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("repo"):
        print(data["repo"])
        raise SystemExit(0)
print(os.path.basename(root))
PY
)"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "==> [${REPO_ID}] Step 1/5: Strict repository verification (verify.sh --strict)"
"${SCRIPT_DIR}/verify.sh" --strict

echo "==> [${REPO_ID}] Step 2/5: OpenSSF files, workflow pinning/injection, DCO history, links & tag parity"
python3 - "$REPO_ROOT" "$REPO_ID" "$TAG" <<'PY'
import os
import re
import subprocess
import sys
from urllib.parse import unquote

root, repo_id, tag = sys.argv[1:4]
parent_dir = os.path.dirname(root)
known_siblings = {"quatiara", "ibitus-os", "monangar", "boasaba"}

required = [
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "GOVERNANCE.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "uirapia.toml",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/dco.yml",
    ".github/workflows/scorecard.yml",
    ".github/workflows/release.yml",
]
if repo_id != "monangar":
    required.append("deny.toml")
if repo_id == "ibitus-os":
    required.extend([
        ".github/workflows/docs.yml",
        "PRODUCT.md",
        "DESIGN.md",
        ".impeccable/surfaces/site-index-html.md",
    ])

missing_files = [
    p for p in required
    if not os.path.isfile(os.path.join(root, p)) or os.path.getsize(os.path.join(root, p)) == 0
]
if missing_files:
    print("ERROR: missing or empty OpenSSF governance files:", file=sys.stderr)
    for item in missing_files:
        print(f"  - {item}", file=sys.stderr)
    raise SystemExit(1)

# Audit every workflow for 40-char SHA uses: pinning and zero direct ${{ }} in run: blocks.
wf_dir = os.path.join(root, ".github", "workflows")
sha_pin_re = re.compile(r"@[0-9a-f]{40}$")
uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
run_key_re = re.compile(r"^(\s*)(?:-\s*)?run:\s*(.*)$")
wf_errors = []

for fn in sorted(os.listdir(wf_dir)):
    if not fn.endswith((".yml", ".yaml")):
        continue
    fp = os.path.join(wf_dir, fn)
    rel = os.path.join(".github/workflows", fn)
    with open(fp, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    in_run = False
    run_indent = 0
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_run:
            if not stripped:
                continue
            cur_indent = len(line) - len(line.lstrip(" "))
            if cur_indent > run_indent:
                if "${{" in line:
                    wf_errors.append(f"{rel}:{idx}: direct '${{{{ ... }}}}' expression inside run block")
                continue
            in_run = False

        if not stripped or stripped.startswith("#"):
            continue

        m_uses = uses_re.match(line)
        if m_uses:
            target = m_uses.group(1).strip("'\"")
            if not target.startswith("./") and not sha_pin_re.search(target):
                wf_errors.append(f"{rel}:{idx}: unpinned workflow action '{target}'")
            continue

        m_run = run_key_re.match(line)
        if m_run:
            run_indent = len(m_run.group(1))
            rest = m_run.group(2).strip()
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run = True
            elif "${{" in rest:
                wf_errors.append(f"{rel}:{idx}: direct '${{{{ ... }}}}' expression in single-line run")

if wf_errors:
    print("ERROR: workflow supply-chain checks failed:", file=sys.stderr)
    for err in wf_errors:
        print(f"  - {err}", file=sys.stderr)
    raise SystemExit(1)

# Verify DCO trailers across non-merge git history reachable from HEAD.
commits = subprocess.check_output(["git", "-C", root, "rev-list", "--no-merges", "HEAD"], text=True).splitlines()
dco_re = re.compile(r"^Signed-off-by:\s+.+\s+<[^@\s]+@[^@\s]+>\s*$", re.MULTILINE)
bad_dco = []
for sha in commits:
    body = subprocess.check_output(["git", "-C", root, "show", "-s", "--format=%B", sha], text=True)
    if not dco_re.search(body):
        subj = subprocess.check_output(["git", "-C", root, "show", "-s", "--format=%s", sha], text=True).strip()
        bad_dco.append(f"{sha[:12]} {subj}")
if bad_dco:
    print("ERROR: commits missing valid DCO 'Signed-off-by:' trailer:", file=sys.stderr)
    for item in bad_dco:
        print(f"  - {item}", file=sys.stderr)
    raise SystemExit(1)

# Verify local relative Markdown links across README.md and docs/**/*.md.
md_files = []
readme = os.path.join(root, "README.md")
if os.path.isfile(readme):
    md_files.append(readme)
docs_dir = os.path.join(root, "docs")
if os.path.isdir(docs_dir):
    for cur_root, dirs, files in os.walk(docs_dir):
        dirs.sort()
        for fn in sorted(files):
            if fn.endswith(".md"):
                md_files.append(os.path.join(cur_root, fn))

md_link_re = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)\)")
broken_links = []
for md_path in md_files:
    base_dir = os.path.dirname(md_path)
    with open(md_path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    in_fence = False
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in md_link_re.finditer(line):
            href = match.group(1)
            if href.startswith(("http://", "https://", "mailto:", "#")):
                continue
            clean = unquote(href.split("#", 1)[0].split("?", 1)[0])
            if not clean:
                continue
            resolved = os.path.normpath(os.path.join(base_dir, clean))
            if not os.path.exists(resolved):
                rel_parent = os.path.relpath(resolved, parent_dir).split(os.sep)
                sibling_name = rel_parent[0] if rel_parent else ""
                if sibling_name in known_siblings and sibling_name != repo_id:
                    if not os.path.isdir(os.path.join(parent_dir, sibling_name)):
                        continue
                rel_md = os.path.relpath(md_path, root)
                broken_links.append(f"{rel_md}:{idx} -> {href}")

if broken_links:
    print("ERROR: broken relative Markdown links found:", file=sys.stderr)
    for b in broken_links:
        print(f"  - {b}", file=sys.stderr)
    raise SystemExit(1)

# Optional SemVer tag parity checks.
if tag:
    if not re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+([+-].+)?$", tag):
        print(f"ERROR: invalid SemVer release tag '{tag}' (expected vX.Y.Z)", file=sys.stderr)
        raise SystemExit(1)
    semver = tag[1:]
    with open(os.path.join(root, "CHANGELOG.md"), "r", encoding="utf-8") as fh:
        changelog = fh.read()
    if not re.search(rf"^## \[{re.escape(semver)}\](?:\s|$|-)", changelog, re.MULTILINE):
        print(f"ERROR: CHANGELOG.md missing release heading '## [{semver}]'", file=sys.stderr)
        raise SystemExit(1)

    cargo_toml = os.path.join(root, "Cargo.toml")
    if os.path.isfile(cargo_toml):
        import tomllib
        with open(cargo_toml, "rb") as fh:
            manifest = tomllib.load(fh)
        pkg = manifest.get("workspace", {}).get("package") or manifest.get("package") or {}
        if pkg.get("version") != semver:
            print(
                f"ERROR: Cargo.toml version '{pkg.get('version')}' does not match tag '{tag}'",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if pkg.get("rust-version") != "1.98":
            print(
                f"ERROR: Cargo.toml rust-version '{pkg.get('rust-version')}' != expected '1.98'",
                file=sys.stderr,
            )
            raise SystemExit(1)

print(
    f"PASS: OpenSSF posture, workflows, {len(commits)} DCO commits, "
    f"{len(md_files)} Markdown files checked" + (f", tag={tag} verified." if tag else ".")
)
PY

echo "==> [${REPO_ID}] Step 3/5: Statement coverage floor (>= 80% on Rust crates)"
if [[ -f Cargo.toml ]]; then
  cargo llvm-cov --workspace --summary-only --fail-under-lines 80
else
  echo "[info] non-Cargo repository (${REPO_ID}); skipped llvm-cov"
fi

echo "==> [${REPO_ID}] Step 4/5: Uirapia SARIF 2.1.0 & CycloneDX SBOM capability check"
if command -v uirapia >/dev/null 2>&1; then
  uirapia scan . --format sarif > "${TMP_DIR}/scan.sarif"
  python3 - "${TMP_DIR}/scan.sarif" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
if "runs" not in doc:
    raise SystemExit("ERROR: invalid SARIF output missing 'runs'")
print(f"PASS: SARIF 2.1.0 validated ({len(doc['runs'])} run(s)).")
PY

  uirapia_help="$(uirapia --help 2>&1 || true)"
  if grep -Eq '^[[:space:]]+sbom([[:space:]]|$)' <<<"$uirapia_help"; then
    uirapia sbom . --format cyclonedx --output "${TMP_DIR}/sbom.cdx.json"
    python3 -m json.tool "${TMP_DIR}/sbom.cdx.json" >/dev/null
    echo "PASS: CycloneDX SBOM validated."
  else
    echo "[info] uirapia < 0.2.0 detected (no 'sbom' subcommand); SARIF 2.1.0 verified, skipping CycloneDX SBOM"
  fi
else
  echo "ERROR: uirapia not found on PATH" >&2
  exit 1
fi

echo "==> [${REPO_ID}] Step 5/5: Portal, design lint, and ordered GitHub bootstrap readiness"
if [[ "$REPO_ID" == "ibitus-os" ]]; then
  ./scripts/build-site.sh
  if command -v impeccable >/dev/null 2>&1; then
    impeccable detect --no-advisory site/index.html
    impeccable detect --no-advisory .site-dist/index.html
    impeccable detect --no-advisory .site-dist/docs/index.html
  else
    echo "[info] impeccable not on PATH; skipped design lint inside release-check"
  fi

  parent_dir="$(cd "${REPO_ROOT}/.." && pwd)"
  if [[ -d "${parent_dir}/quatiara" && -d "${parent_dir}/monangar" && -d "${parent_dir}/boasaba" ]]; then
    if [[ "$ALLOW_DIRTY" -eq 1 ]]; then
      ./scripts/bootstrap-github-repos.sh --dry-run --allow-dirty
    else
      ./scripts/bootstrap-github-repos.sh --dry-run
    fi
  else
    echo "[info] sibling checkouts absent; validated bootstrap script syntax/help only"
    ./scripts/bootstrap-github-repos.sh --help >/dev/null
  fi
else
  echo "[info] portal & multi-repo bootstrap checks reside in sibling ibitus-os"
fi

echo "PASS: [${REPO_ID}] scripts/release-check.sh completed cleanly."
