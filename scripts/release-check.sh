#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Pre-release verification gate (strict verify + OpenSSF posture + SHA-pinned workflows +
# DCO commit history + Markdown link check + optional tag/SemVer parity + coverage + SARIF/SBOM).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TAG=""
ALLOW_DIRTY=0
SKIP_VERIFY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [--tag vX.Y.Z] [--allow-dirty] [--skip-verify|--reuse-results] [-h|--help]

Runs pre-release OpenSSF, workflow, DCO, link, coverage, and SARIF/SBOM parity checks.
  --tag vX.Y.Z                 Verify SemVer format, CHANGELOG.md entry, and Cargo.toml version/MSRV parity.
  --allow-dirty                Forward --allow-dirty to ibitus-os bootstrap-github-repos.sh --dry-run checks.
  --skip-verify, --reuse-results
                               Skip Step 1 (verify.sh --strict) when invoked inside a CI DAG that already ran it.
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
    --skip-verify|--reuse-results)
      SKIP_VERIFY=1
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

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

if [[ "$SKIP_VERIFY" -eq 1 ]]; then
  echo "==> [${REPO_ID}] Step 1/5: Strict repository verification skipped (--skip-verify)"
else
  echo "==> [${REPO_ID}] Step 1/5: Strict repository verification (verify.sh --strict)"
  "${SCRIPT_DIR}/verify.sh" --strict
fi

if [[ "$REPO_ID" == "ibitus-os" ]]; then
  echo "==> [${REPO_ID}] Production build feature guardrails (forbid --all-features & test features)"
  python3 - "$REPO_ROOT" <<'PY'
import os, re, subprocess, sys

root = sys.argv[1]
forbidden = ("--all-features", "synthetic-telemetry", "test-mocks", "test-hooks")
for rel in ("scripts/package-release.sh", ".github/workflows/release.yml"):
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        continue
    text = open(path, "r", encoding="utf-8").read()
    for lineno, line in enumerate(text.splitlines(), 1):
        if "cargo build" in line and "--release" in line:
            for tok in forbidden:
                if tok in line:
                    raise SystemExit(f"ERROR: {rel}:{lineno} enables forbidden release flag/feature '{tok}': {line.strip()}")
    # Also scan multi-line cargo build --release blocks.
    for m in re.finditer(r"cargo build[^\n]*--release[^\n]*(?:\\\n[^\n]*)*", text):
        block = m.group(0)
        for tok in forbidden:
            if tok in block:
                raise SystemExit(f"ERROR: {rel} enables forbidden release flag/feature '{tok}' in block: {block!r}")

for label, cmd in [
    (
        "musl system cotes",
        [
            "cargo", "tree", "-e", "features,no-dev", "--locked",
            "--target", "x86_64-unknown-linux-musl",
            "-p", "ipisd", "-p", "oquenad", "-p", "pisasud",
            "-p", "arond", "-p", "pisand", "-p", "ocad", "-p", "maiand",
        ],
    ),
    ("ibctl", ["cargo", "tree", "-e", "features,no-dev", "--locked", "-p", "ibctl"]),
]:
    out = subprocess.check_output(cmd, cwd=root, text=True)
    for feat in ("synthetic-telemetry", "test-mocks", "test-hooks"):
        if feat in out:
            raise SystemExit(f"ERROR: forbidden test feature '{feat}' present in {label} production feature graph")
print("PASS: zero forbidden flags or test features in production release builds.")
PY
fi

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
    ".sumex/pipeline.ts",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/workflows/dco.yml",
    ".github/workflows/scorecard.yml",
]
if repo_id != "monangar":
    required.append("deny.toml")
if repo_id == "ibitus-os":
    required.extend([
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
run_key_re = re.compile(r"^(\s*(?:-\s*)?)run:\s*(.*)$")
block_scalar_re = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")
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
            if block_scalar_re.match(rest):
                in_run = True
            elif "${{" in rest:
                wf_errors.append(f"{rel}:{idx}: direct '${{{{ ... }}}}' expression in single-line run")

if wf_errors:
    print("ERROR: workflow supply-chain checks failed:", file=sys.stderr)
    for err in wf_errors:
        print(f"  - {err}", file=sys.stderr)
    raise SystemExit(1)

# Verify DCO trailers across non-merge git history reachable from HEAD when .git is present.
if os.path.exists(os.path.join(root, ".git")):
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
else:
    commits = []
    print("[info] .git metadata absent (e.g. Sumex VirtualWorkspace); skipped git DCO history check")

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

    if repo_id in ("boasaba", "ibitus-os"):
        sibling_sha = None
        sibling_quatiara = os.path.join(parent_dir, "quatiara")
        if os.path.isdir(os.path.join(sibling_quatiara, ".git")):
            res = subprocess.run(
                ["git", "-C", sibling_quatiara, "rev-parse", "--verify", f"{tag}^{{commit}}"],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                sibling_sha = res.stdout.strip()
        observed_pins = []
        for rel in ("Cargo.toml", "fuzz/Cargo.toml"):
            cp = os.path.join(root, rel)
            if not os.path.isfile(cp):
                continue
            with open(cp, "r", encoding="utf-8") as fh:
                txt = fh.read()
            m = re.search(r"quatiara\s*=\s*\{[^}]*\}", txt)
            if rel != "Cargo.toml" and m is None:
                continue
            if m is None:
                print(f"ERROR: {rel} missing quatiara git dependency declaration", file=sys.stderr)
                raise SystemExit(1)
            snippet = m.group(0)
            m_tag = re.search(r'tag\s*=\s*"([^"]+)"', snippet)
            m_rev = re.search(r'rev\s*=\s*"([^"]+)"', snippet)
            if m_tag and m_tag.group(1) == tag:
                observed_pins.append((rel, ("tag", m_tag.group(1))))
            elif m_rev and sibling_sha and m_rev.group(1) == sibling_sha:
                observed_pins.append((rel, ("rev", m_rev.group(1))))
            else:
                expected_hint = f'tag = "{tag}"' + (f' or rev = "{sibling_sha}"' if sibling_sha else "")
                print(
                    f"ERROR: {rel} quatiara pin does not match {expected_hint}: {snippet}",
                    file=sys.stderr,
                )
                raise SystemExit(1)
        unique_pins = {p for _, p in observed_pins}
        if len(unique_pins) > 1:
            print(
                f"ERROR: inconsistent quatiara pins across manifests: {observed_pins}",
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
  if [[ "$REPO_ID" == "quatiara" ]]; then
    cargo llvm-cov --workspace --all-features --summary-only --fail-under-lines 80
  else
    cargo llvm-cov --workspace --summary-only --fail-under-lines 80
  fi
else
  echo "[info] non-Cargo repository (${REPO_ID}); skipped llvm-cov"
fi

echo "==> [${REPO_ID}] Step 4/5: Uirapia v0.3.0 SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0 & Advisory Status"
if command -v uirapia >/dev/null 2>&1; then
  uirapia_ver="$(uirapia --version 2>&1 || true)"
  if ! python3 - "$uirapia_ver" <<'PY'
import re, sys
m = re.search(r"(\d+)\.(\d+)\.(\d+)", sys.argv[1])
if not m:
    print(f"ERROR: unable to parse uirapia version from {sys.argv[1]!r}", file=sys.stderr)
    raise SystemExit(1)
ver = tuple(int(x) for x in m.groups())
if ver < (0, 3, 0):
    print(
        f"ERROR: uirapia >= 0.3.0 required, found '{sys.argv[1].strip()}'; "
        "upgrade via https://github.com/fike/uirapia/releases/tag/v0.3.0",
        file=sys.stderr,
    )
    raise SystemExit(1)
print(f"PASS: uirapia {'.'.join(str(x) for x in ver)} verified.")
PY
  then
    exit 1
  fi

  uirapia scan . --git-history=auto --format sarif > "${TMP_DIR}/scan.sarif"
  python3 - "${TMP_DIR}/scan.sarif" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
if doc.get("version") != "2.1.0":
    raise SystemExit(f"ERROR: expected SARIF version '2.1.0', got {doc.get('version')!r}")
runs = doc.get("runs")
if not isinstance(runs, list) or not runs:
    raise SystemExit("ERROR: invalid SARIF output missing non-empty 'runs'")
print(f"PASS: SARIF 2.1.0 validated ({len(runs)} run(s)).")
PY

  uirapia advisories status . --format json > "${TMP_DIR}/advisories-status.json"
  python3 - "${TMP_DIR}/advisories-status.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
for key in ("effective_advisories_count", "workspace_lockfiles_count", "workspace_lockfiles"):
    if key not in doc:
        raise SystemExit(f"ERROR: advisories status JSON missing '{key}'")
print(
    f"PASS: Advisories status validated (effective_advisories_count={doc['effective_advisories_count']}, "
    f"workspace_lockfiles_count={doc['workspace_lockfiles_count']})."
)
PY

  sbom_args=(sbom . --format cyclonedx --with-vex --output "${TMP_DIR}/sbom.cdx.json")
  vex_args=(sbom . --format openvex --output "${TMP_DIR}/triage.openvex.json")
  if [[ -f .uirapia-baseline.json ]]; then
    sbom_args+=(--baseline .uirapia-baseline.json)
    vex_args+=(--baseline .uirapia-baseline.json)
  fi
  uirapia "${sbom_args[@]}"
  uirapia "${vex_args[@]}"

  python3 - "${TMP_DIR}/sbom.cdx.json" "${TMP_DIR}/triage.openvex.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    bom = json.load(fh)
if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.6":
    raise SystemExit(
        f"ERROR: expected CycloneDX 1.6 SBOM, got bomFormat={bom.get('bomFormat')!r} specVersion={bom.get('specVersion')!r}"
    )
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    vex = json.load(fh)
ctx = vex.get("@context", "")
if "openvex.dev/ns/v0.2.0" not in str(ctx) or not isinstance(vex.get("statements"), list):
    raise SystemExit("ERROR: invalid OpenVEX v0.2.0 document")
print(
    f"PASS: CycloneDX 1.6 SBOM ({len(bom.get('components', []))} component(s)) and "
    f"OpenVEX v0.2.0 ({len(vex['statements'])} statement(s)) validated."
)
PY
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
    all_on_main=1
    for sibling in quatiara ibitus-os monangar boasaba; do
      if [[ "$(git -C "${parent_dir}/${sibling}" branch --show-current 2>/dev/null || true)" != "main" ]]; then
        all_on_main=0
        break
      fi
    done
    if [[ "$all_on_main" -eq 1 ]]; then
      if [[ "$ALLOW_DIRTY" -eq 1 ]]; then
        ./scripts/bootstrap-github-repos.sh --dry-run --allow-dirty
      else
        ./scripts/bootstrap-github-repos.sh --dry-run
      fi
    else
      echo "[info] sibling checkouts not all on 'main'; validated bootstrap script syntax/help only"
      ./scripts/bootstrap-github-repos.sh --help >/dev/null
    fi
  else
    echo "[info] sibling checkouts absent; validated bootstrap script syntax/help only"
    ./scripts/bootstrap-github-repos.sh --help >/dev/null
  fi
else
  echo "[info] portal & multi-repo bootstrap checks reside in sibling ibitus-os"
fi

echo "PASS: [${REPO_ID}] scripts/release-check.sh completed cleanly."
