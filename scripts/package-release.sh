#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Deterministic release packager, CycloneDX 1.6 SBOM generator, SHA256SUMS verifier,
# and optional keyed Cosign signer + GitHub Release uploader for Sumex release runs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ID="$(python3 - "$ROOT_DIR" <<'PY'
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
TAG="${SUMEX_RELEASE_TAG:-${RELEASE_TAG:-}}"
OUT_DIR=""
VERIFY_ONLY=0
OFFLINE=0
SIGN_LOCAL=0
REQUIRE_RELEASE_KEYS=0
MONANGAR_FACTORY_ONLY="${MONANGAR_FACTORY_ONLY:-0}"
PUBLISH=0
if [[ "${SUMEX_PUBLISH_RELEASE:-0}" == "1" ]]; then
  PUBLISH=1
fi
DRY_RUN=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Packages deterministic release archive, CycloneDX 1.6 SBOM, and SHA256SUMS.txt
for ${REPO_ID}, optionally signing with keyed Cosign and uploading to GitHub Release.

Options:
  --tag <vX.Y.Z>   Release tag (default: SUMEX_RELEASE_TAG/RELEASE_TAG, Cargo.toml, or CHANGELOG.md)
  --out <DIR>      Output directory (default: dist; or temp dir when --verify is set)
  --verify         Force local non-publish verification in a temp dir unless --out is provided
  --offline        Skip 'uirapia advisories sync .' before generating SBOM (and use cached image inputs)
  --factory-only         On monangar, package only the factory scripts tarball (skip OS image/UKI/ISO build)
  --require-release-keys On monangar, require institutional UEFI and PCR policy signing keys
  --sign-local     Sign SHA256SUMS.txt with keyed COSIGN_KEY and verify via cosign verify-blob (no upload)
  --publish        Sign SHA256SUMS.txt (COSIGN_KEY) and upload/create GitHub Release (GH_TOKEN)
  --dry-run        Validate tag, output path, and tool availability without building artifacts
  -h, --help       Show this help message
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
    --tag)
      require_arg "$1" "$#"
      TAG="$2"
      shift 2
      ;;
    --out)
      require_arg "$1" "$#"
      OUT_DIR="$2"
      shift 2
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    --factory-only)
      MONANGAR_FACTORY_ONLY=1
      shift
      ;;
    --require-release-keys)
      REQUIRE_RELEASE_KEYS=1
      shift
      ;;
    --sign-local)
      SIGN_LOCAL=1
      shift
      ;;
    --publish)
      PUBLISH=1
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

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  PUBLISH=0
fi

resolve_default_tag() {
  python3 - "$ROOT_DIR" "$REPO_ID" <<'PY'
import os
import re
import sys

root, repo_id = sys.argv[1:3]
cargo_toml = os.path.join(root, "Cargo.toml")
changelog = os.path.join(root, "CHANGELOG.md")

if os.path.isfile(cargo_toml):
    with open(cargo_toml, "r", encoding="utf-8") as fh:
        text = fh.read()
    section = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s
            continue
        if section in ("[package]", "[workspace.package]"):
            m = re.match(r'^version\s*=\s*"([^"]+)"', s)
            if m:
                print(f"v{m.group(1)}")
                raise SystemExit(0)

if os.path.isfile(changelog):
    with open(changelog, "r", encoding="utf-8") as fh:
        text = fh.read()
    for line in text.splitlines():
        m = re.match(r"^##\s+\[(\d+\.\d+\.\d+[^]]*)\]", line.strip())
        if m:
            print(f"v{m.group(1)}")
            raise SystemExit(0)

raise SystemExit(f"ERROR: could not determine default release tag for {repo_id}")
PY
}

if [[ -z "$TAG" ]]; then
  TAG="$(resolve_default_tag)"
fi

if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$ ]]; then
  echo "ERROR: invalid release tag '${TAG}' (expected vX.Y.Z[...])" >&2
  exit 2
fi

validate_out_dir() {
  python3 - "$1" "$ROOT_DIR" <<'PY'
import os
import sys

raw_out, repo_root = sys.argv[1:3]
if not raw_out or not raw_out.strip():
    raise SystemExit("ERROR: --out directory must not be empty")
if ".." in raw_out.replace("\\", "/").split("/"):
    raise SystemExit(f"ERROR: refusing --out path containing '..': {raw_out}")
cleaned = raw_out.rstrip("/") or "/"
abs_out = os.path.abspath(cleaned)
probe = "/"
for part in abs_out.strip("/").split("/"):
    if not part:
        continue
    probe = os.path.join(probe, part)
    if os.path.islink(probe):
        raise SystemExit(f"ERROR: refusing symlink component '{probe}' in --out target: {raw_out}")

real_repo = os.path.realpath(repo_root)
real_out = os.path.realpath(abs_out)
home = os.path.realpath(os.path.expanduser("~"))
tmp_roots = [os.path.realpath("/tmp")]
if os.environ.get("TMPDIR"):
    tmp_roots.append(os.path.realpath(os.environ["TMPDIR"]))

if real_out in ("/", home, real_repo):
    raise SystemExit(f"ERROR: refusing dangerous --out directory: {raw_out}")

in_repo = real_out.startswith(real_repo + os.sep)
in_tmp = any(real_out != t and real_out.startswith(t + os.sep) for t in tmp_roots)
if not (in_repo or in_tmp):
    raise SystemExit(f"ERROR: --out must resolve strictly under {real_repo}/ or /tmp/: {raw_out}")
PY
}

if [[ -n "$OUT_DIR" ]]; then
  if ! validate_out_dir "$OUT_DIR"; then
    exit 2
  fi
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  required_tools=(tar sha256sum python3 uirapia)
  if [[ "$REPO_ID" == "ibitus-os" ]]; then
    required_tools+=(cargo musl-gcc)
  fi
  if [[ "$PUBLISH" -eq 1 ]]; then
    required_tools+=(gh)
  fi
  if [[ ( "$PUBLISH" -eq 1 || "$SIGN_LOCAL" -eq 1 ) && "${SUMEX_ALLOW_UNSIGNED:-0}" != "1" ]]; then
    required_tools+=(cosign)
  fi
  for tool in "${required_tools[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "ERROR: required tool '${tool}' not found on PATH" >&2
      exit 1
    fi
  done
  if [[ "$REPO_ID" == "monangar" && "$MONANGAR_FACTORY_ONLY" != "1" && -x "${SCRIPT_DIR}/build-release-images.sh" ]]; then
    "${SCRIPT_DIR}/build-release-images.sh" --dry-run --tag "$TAG"
  fi
  target_out="${OUT_DIR:-dist}"
  if [[ "$VERIFY_ONLY" -eq 1 && -z "$OUT_DIR" ]]; then
    target_out="<mktemp>"
  fi
  echo "[dry-run] repo=${REPO_ID} tag=${TAG} out=${target_out} verify=${VERIFY_ONLY} offline=${OFFLINE} sign_local=${SIGN_LOCAL} publish=${PUBLISH}"
  exit 0
fi

TMP_OUT=""
if [[ "$VERIFY_ONLY" -eq 1 && -z "$OUT_DIR" ]]; then
  TMP_OUT="$(mktemp -d)"
  OUT_DIR="$TMP_OUT"
elif [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="${ROOT_DIR}/dist"
  if ! validate_out_dir "$OUT_DIR"; then
    exit 2
  fi
fi

cleanup() {
  if [[ -n "$TMP_OUT" && -d "$TMP_OUT" ]]; then
    rm -rf "$TMP_OUT"
  fi
}
trap cleanup EXIT

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

cd "$ROOT_DIR"

if [[ "$OFFLINE" -eq 0 ]]; then
  uirapia advisories sync .
fi

case "$REPO_ID" in
  quatiara)
    STAGE_NAME="quatiara-${TAG}-contracts"
    STAGE_DIR="${OUT_ABS}/${STAGE_NAME}"
    rm -rf "$STAGE_DIR"
    mkdir -p "$STAGE_DIR"
    cp -R proto wit policy docs LICENSE NOTICE README.md "${STAGE_DIR}/"
    tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner \
      -I 'gzip -n' -C "$OUT_ABS" -cf "${OUT_ABS}/${STAGE_NAME}.tar.gz" "$STAGE_NAME"
    rm -rf "$STAGE_DIR"
    uirapia sbom . --format cyclonedx --with-vex --baseline .uirapia-baseline.json \
      --output "${OUT_ABS}/quatiara-${TAG}.cdx.json"
    ;;
  boasaba)
    STAGE_NAME="boasaba-${TAG}-adapter"
    STAGE_DIR="${OUT_ABS}/${STAGE_NAME}"
    rm -rf "$STAGE_DIR"
    mkdir -p "$STAGE_DIR"
    cp -R Cargo.toml Cargo.lock src LICENSE NOTICE README.md "${STAGE_DIR}/"
    tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner \
      -I 'gzip -n' -C "$OUT_ABS" -cf "${OUT_ABS}/${STAGE_NAME}.tar.gz" "$STAGE_NAME"
    rm -rf "$STAGE_DIR"
    uirapia sbom . --format cyclonedx --with-vex --baseline .uirapia-baseline.json \
      --output "${OUT_ABS}/boasaba-${TAG}.cdx.json"
    ;;
  ibitus-os)
    TARGET_ROOT="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
    # Fail-closed production feature guard: forbid dev/test features in release binaries (#158).
    forbidden_re='synthetic-telemetry|test-mocks|test-hooks'
    if cargo tree -e features,no-dev --locked \
      --target x86_64-unknown-linux-musl \
      -p ipisd -p oquenad -p pisasud -p arond -p pisand -p ocad -p maiand \
      | grep -E "$forbidden_re"; then
      echo "ERROR: forbidden test feature detected in musl release dependency graph" >&2
      exit 1
    fi
    if cargo tree -e features,no-dev --locked -p ibctl | grep -E "$forbidden_re"; then
      echo "ERROR: forbidden test feature detected in ibctl release dependency graph" >&2
      exit 1
    fi
    CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked \
      --target x86_64-unknown-linux-musl \
      -p ipisd -p oquenad -p pisasud -p arond -p pisand -p ocad -p maiand
    cargo build --release --locked -p ibctl
    "${TARGET_ROOT}/release/ibctl" --help >/dev/null

    STAGE_NAME="ibitus-os-${TAG}-x86_64-linux"
    STAGE_DIR="${OUT_ABS}/${STAGE_NAME}"
    rm -rf "$STAGE_DIR"
    mkdir -p "$STAGE_DIR"
    MUSL_BIN="${TARGET_ROOT}/x86_64-unknown-linux-musl/release"
    cp \
      "${MUSL_BIN}/ipisd" \
      "${MUSL_BIN}/ibitus-cryptsetup" \
      "${MUSL_BIN}/ibitus-install" \
      "${MUSL_BIN}/oquenad" \
      "${MUSL_BIN}/pisasud" \
      "${MUSL_BIN}/arond" \
      "${MUSL_BIN}/pisand" \
      "${MUSL_BIN}/ocad" \
      "${MUSL_BIN}/ibitus-cotis-probe" \
      "${MUSL_BIN}/maiand" \
      "${TARGET_ROOT}/release/ibctl" \
      LICENSE NOTICE README.md \
      "${STAGE_DIR}/"
    tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner \
      -I 'gzip -n' -C "$OUT_ABS" -cf "${OUT_ABS}/${STAGE_NAME}.tar.gz" "$STAGE_NAME"
    rm -rf "$STAGE_DIR"
    uirapia sbom . --format cyclonedx --with-vex --baseline .uirapia-baseline.json \
      --output "${OUT_ABS}/ibitus-os-${TAG}.cdx.json"
    ;;
  monangar)
    STAGE_NAME="monangar-${TAG}-factory"
    STAGE_DIR="${OUT_ABS}/${STAGE_NAME}"
    rm -rf "$STAGE_DIR"
    mkdir -p "$STAGE_DIR"
    cp -R kernel image scripts tools toolchain benchmarks docs LICENSE NOTICE README.md "${STAGE_DIR}/"
    tar --sort=name --mtime="@0" --owner=0 --group=0 --numeric-owner \
      -I 'gzip -n' -C "$OUT_ABS" -cf "${OUT_ABS}/${STAGE_NAME}.tar.gz" "$STAGE_NAME"
    rm -rf "$STAGE_DIR"
    if [[ "$MONANGAR_FACTORY_ONLY" != "1" && -x "${SCRIPT_DIR}/build-release-images.sh" ]]; then
      img_args=(--tag "$TAG" --out "$OUT_ABS")
      if [[ "$OFFLINE" -eq 1 ]]; then
        img_args+=(--offline)
      fi
      if [[ "$PUBLISH" -eq 1 || "$REQUIRE_RELEASE_KEYS" -eq 1 ]]; then
        img_args+=(--require-release-keys)
      fi
      "${SCRIPT_DIR}/build-release-images.sh" "${img_args[@]}"
    fi
    uirapia sbom . --format cyclonedx --with-vex \
      --output "${OUT_ABS}/monangar-${TAG}.cdx.json"
    ;;
  *)
    echo "ERROR: unsupported REPO_ID '${REPO_ID}'" >&2
    exit 2
    ;;
esac

(
  cd "$OUT_ABS"
  shopt -s nullglob
  assets=("${REPO_ID}-${TAG}"*)
  if [[ "${#assets[@]}" -eq 0 ]]; then
    echo "ERROR: no release artifacts produced matching ${REPO_ID}-${TAG}*" >&2
    exit 1
  fi
  LC_ALL=C sha256sum "${assets[@]}" | LC_ALL=C sort -k2 > SHA256SUMS.txt
  sha256sum -c SHA256SUMS.txt
  cat SHA256SUMS.txt
)

if [[ "$PUBLISH" -eq 0 && "$SIGN_LOCAL" -eq 0 ]]; then
  echo "PASS: [${REPO_ID}] packaged and verified release artifacts for ${TAG} (publish=0)."
  exit 0
fi

if [[ "$PUBLISH" -eq 1 ]]; then
  if [[ -z "${GH_TOKEN:-}" ]]; then
    echo "ERROR: GH_TOKEN must be set when --publish / SUMEX_PUBLISH_RELEASE=1" >&2
    exit 1
  fi
  if ! command -v gh >/dev/null 2>&1; then
    echo "ERROR: gh CLI not found on PATH" >&2
    exit 1
  fi
fi

sign_and_verify_local() {
  if [[ "${SUMEX_ALLOW_UNSIGNED:-0}" == "1" ]]; then
    return 0
  fi
  if [[ -z "${COSIGN_KEY:-}" ]]; then
    echo "ERROR: COSIGN_KEY must be set to sign SHA256SUMS.txt (or set SUMEX_ALLOW_UNSIGNED=1)" >&2
    exit 1
  fi
  if ! command -v cosign >/dev/null 2>&1; then
    echo "ERROR: cosign not found on PATH" >&2
    exit 1
  fi
  (
    cd "$OUT_ABS"
    tmp_pub=""
    # shellcheck disable=SC2329
    cleanup_pub() {
      if [[ -n "$tmp_pub" && -f "$tmp_pub" ]]; then
        rm -f "$tmp_pub"
      fi
    }
    trap cleanup_pub EXIT
    sign_args=(sign-blob --yes --key env://COSIGN_KEY --bundle SHA256SUMS.txt.sigstore.json)
    if [[ "$OFFLINE" -eq 1 ]]; then
      sign_args+=(--tlog-upload=false)
    fi
    cosign "${sign_args[@]}" SHA256SUMS.txt
    if [[ ! -s SHA256SUMS.txt.sigstore.json ]]; then
      echo "ERROR: missing non-empty SHA256SUMS.txt.sigstore.json signature bundle" >&2
      exit 1
    fi
    if [[ -n "${COSIGN_PUB_KEY:-}" ]]; then
      if [[ ! -f "$COSIGN_PUB_KEY" ]]; then
        echo "ERROR: COSIGN_PUB_KEY not found at '${COSIGN_PUB_KEY}'" >&2
        exit 1
      fi
      pub_path="$COSIGN_PUB_KEY"
    else
      tmp_pub="$(mktemp)"
      cosign public-key --key env://COSIGN_KEY > "$tmp_pub"
      pub_path="$tmp_pub"
    fi
    verify_args=(verify-blob --key "$pub_path" --bundle SHA256SUMS.txt.sigstore.json)
    if [[ "$OFFLINE" -eq 1 ]]; then
      verify_args+=(--insecure-ignore-tlog=true)
    fi
    cosign "${verify_args[@]}" SHA256SUMS.txt
  )
}

sign_and_verify_local

if [[ "$PUBLISH" -eq 0 ]]; then
  echo "PASS: [${REPO_ID}] packaged, signed, and verified release artifacts for ${TAG} (publish=0)."
  exit 0
fi

UPLOAD_FILES=()

shopt -s nullglob
for f in "${OUT_ABS}/${REPO_ID}-${TAG}"* "${OUT_ABS}/SHA256SUMS.txt"; do
  UPLOAD_FILES+=("$f")
done
if [[ -s "${OUT_ABS}/SHA256SUMS.txt.sigstore.json" ]]; then
  UPLOAD_FILES+=("${OUT_ABS}/SHA256SUMS.txt.sigstore.json")
fi

RELEASE_REPO="${SUMEX_GITHUB_REPO:-fike/${REPO_ID}}"
if gh release view "$TAG" --repo "$RELEASE_REPO" >/dev/null 2>&1; then
  gh release upload "$TAG" --repo "$RELEASE_REPO" "${UPLOAD_FILES[@]}" --clobber
else
  gh release create "$TAG" --repo "$RELEASE_REPO" "${UPLOAD_FILES[@]}" \
    --title "${REPO_ID} ${TAG}" --generate-notes
fi

echo "PASS: [${REPO_ID}] published release artifacts for ${TAG} to ${RELEASE_REPO}."
