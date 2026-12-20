#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Safely validates, launches, and hardens the four public IbitusOS GitHub repositories
# in strict dependency order: quatiara -> ibitus-os -> monangar -> boasaba.
# Defaults to --dry-run (zero GitHub or git remote mutations). Pass --execute to apply.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IBITUS_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_ROOT="$(cd "${IBITUS_ROOT}/.." && pwd)"

OWNER="fike"
PROTOCOL="ssh"
MODE="dry-run"
ALLOW_DIRTY=0
ENFORCE_ADMINS=0
CI_PLANE="sumex"

# Ordered strictly so downstream repositories exist before dependent builds/mirrors.
REPOS=("quatiara" "ibitus-os" "monangar" "boasaba")

usage() {
  cat <<EOF
Usage: $(basename "$0") [--dry-run] [--execute] [--owner OWNER] [--workspace-root DIR] [--protocol ssh|https] [--ci-plane gha|sumex] [--allow-dirty] [--enforce-admins]

Options:
  --dry-run             Print pre-flight results and exact GitHub API/git commands (default).
  --execute             Actually create/update public GitHub repos, push main, and harden security settings.
  --owner OWNER         GitHub user or organization owner (default: ${OWNER}).
  --workspace-root DIR  Directory containing quatiara, ibitus-os, monangar, boasaba (default: ${WORKSPACE_ROOT}).
  --protocol PROTO      Git remote protocol: ssh or https (default: ${PROTOCOL}).
  --ci-plane PLANE      Required CI check plane: sumex (default: Sumex CI + gh-pages branch) or gha.
  --allow-dirty         Allow dirty working trees during --dry-run inspection (rejected with --execute).
  --enforce-admins      Also enforce branch protection rules on repository administrators.
  -h, --help            Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      MODE="dry-run"
      shift
      ;;
    --execute)
      MODE="execute"
      shift
      ;;
    --owner)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --owner requires an argument" >&2
        exit 2
      fi
      OWNER="$2"
      shift 2
      ;;
    --workspace-root)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --workspace-root requires an argument" >&2
        exit 2
      fi
      WORKSPACE_ROOT="$2"
      shift 2
      ;;
    --protocol)
      if [[ $# -lt 2 || ( "$2" != "ssh" && "$2" != "https" ) ]]; then
        echo "ERROR: --protocol must be 'ssh' or 'https'" >&2
        exit 2
      fi
      PROTOCOL="$2"
      shift 2
      ;;
    --ci-plane)
      if [[ $# -lt 2 || ( "$2" != "gha" && "$2" != "sumex" ) ]]; then
        echo "ERROR: --ci-plane must be 'gha' or 'sumex'" >&2
        exit 2
      fi
      CI_PLANE="$2"
      shift 2
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    --enforce-admins)
      ENFORCE_ADMINS=1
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

if [[ "$MODE" == "execute" && "$ALLOW_DIRTY" -eq 1 ]]; then
  echo "ERROR: --allow-dirty cannot be combined with --execute" >&2
  exit 2
fi

for tool in git python3 gh; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not found on PATH" >&2
    exit 1
  fi
done

if [[ "$MODE" == "execute" ]]; then
  if ! gh auth status >/dev/null 2>&1; then
    echo "ERROR: GitHub CLI is not authenticated. Run 'gh auth login' first." >&2
    exit 1
  fi
else
  if gh auth status >/dev/null 2>&1; then
    echo "[pre-flight] gh auth status: authenticated"
  else
    echo "[pre-flight] gh auth status: not authenticated (dry-run continues)"
  fi
fi

repo_remote_url() {
  local repo="$1"
  if [[ "$PROTOCOL" == "ssh" ]]; then
    printf 'git@github.com:%s/%s.git\n' "$OWNER" "$repo"
  else
    printf 'https://github.com/%s/%s.git\n' "$OWNER" "$repo"
  fi
}

repo_metadata_json() {
  local repo="$1"
  local op="$2"
  python3 - "$repo" "$OWNER" "$ENFORCE_ADMINS" "$CI_PLANE" "$op" <<'PY'
import json
import sys

repo, owner, enforce_admins_raw, ci_plane, op = sys.argv[1:6]
enforce_admins = enforce_admins_raw == "1"

meta = {
    "quatiara": {
        "description": "Node-sovereign gRPC/Protobuf, WASI 0.3 WIT, Cedar policy contracts, and ADRs for IbitusOS",
        "homepage": f"https://{owner}.github.io/ibitus-os/docs/reference/contracts-quatiara.html",
        "topics": ["ibitus-os", "rust", "protobuf", "grpc", "wasi", "cedar", "spiffe", "security"],
        "ci_context": "Verify Contracts, Policy & Rust Crate",
    },
    "ibitus-os": {
        "description": "Immutable, API-first, zero-root distributed server OS synthesizing Aurae and Plan 9 in Rust",
        "homepage": f"https://{owner}.github.io/ibitus-os/",
        "topics": ["ibitus-os", "operating-system", "rust", "aurae", "plan9", "ebpf", "spiffe", "cgroup-v2"],
        "ci_context": "Verify Workspace (10 crates)",
    },
    "monangar": {
        "description": "Reproducible KSPP Linux 6.12 kernel, signed UKI, deterministic EROFS + dm-verity builder, and PoC harness for IbitusOS",
        "homepage": f"https://{owner}.github.io/ibitus-os/docs/how-to/reproducible-uki-erofs-images.html",
        "topics": ["ibitus-os", "linux-kernel", "kspp", "erofs", "dm-verity", "unified-kernel-image", "qemu", "tpm2"],
        "ci_context": "Verify Kernel Config, Manifests & Scripts",
    },
    "boasaba": {
        "description": "Fail-closed Kubernetes CRI and Nomad external orchestrator bridge consuming only quatiara for IbitusOS",
        "homepage": f"https://{owner}.github.io/ibitus-os/docs/how-to/external-orchestrators-boasaba.html",
        "topics": ["ibitus-os", "rust", "kubernetes", "cri", "nomad", "firecracker", "cloud-hypervisor", "wasi"],
        "ci_context": "Verify Orchestrator Adapter Crate",
    },
}[repo]

if op == "desc":
    print(meta["description"])
elif op == "homepage":
    print(meta["homepage"])
elif op == "settings":
    print(json.dumps({
        "has_wiki": False,
        "has_projects": False,
        "delete_branch_on_merge": True,
        "allow_squash_merge": True,
        "allow_merge_commit": False,
        "allow_rebase_merge": True,
    }))
elif op == "topics":
    print(json.dumps({"names": meta["topics"]}))
elif op == "protection":
    ci_check = "Sumex CI" if ci_plane == "sumex" else meta["ci_context"]
    print(json.dumps({
        "required_status_checks": {
            "strict": True,
            "contexts": [ci_check, "Verify DCO Signed-off-by"],
        },
        "enforce_admins": enforce_admins,
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
            "required_approving_review_count": 1,
        },
        "restrictions": None,
        "required_linear_history": True,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "required_conversation_resolution": True,
    }))
elif op == "secret_scanning":
    print(json.dumps({
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        }
    }))
elif op == "pages":
    if ci_plane == "sumex":
        print(json.dumps({
            "build_type": "legacy",
            "source": {"branch": "gh-pages", "path": "/"},
        }))
    else:
        print(json.dumps({
            "build_type": "workflow"
        }))
else:
    raise SystemExit(f"unknown op: {op}")
PY
}

verify_repo_preflight() {
  local repo="$1"
  local repo_dir="${WORKSPACE_ROOT}/${repo}"

  if [[ ! -d "$repo_dir" ]]; then
    echo "ERROR: missing repository directory ${repo_dir}" >&2
    exit 1
  fi
  if ! git -C "$repo_dir" rev-parse --git-dir >/dev/null 2>&1; then
    echo "ERROR: ${repo_dir} is not a git repository" >&2
    exit 1
  fi

  local branch
  branch="$(git -C "$repo_dir" branch --show-current)"
  if [[ "$branch" != "main" ]]; then
    echo "ERROR: ${repo} current branch is '${branch}', expected 'main'" >&2
    exit 1
  fi

  local dirty
  dirty="$(git -C "$repo_dir" status --porcelain)"
  if [[ -n "$dirty" ]]; then
    if [[ "$MODE" == "dry-run" && "$ALLOW_DIRTY" -eq 1 ]]; then
      echo "[pre-flight] ${repo}: dirty working tree tolerated due to --allow-dirty"
    else
      echo "ERROR: ${repo} has uncommitted changes; commit or clean before proceeding" >&2
      exit 1
    fi
  fi

  local head_msg
  head_msg="$(git -C "$repo_dir" log -1 --format=%B HEAD)"
  if ! grep -Eq '^Signed-off-by:[[:space:]]+.+[[:space:]]+<[^@[:space:]]+@[^@[:space:]]+>[[:space:]]*$' <<<"$head_msg"; then
    echo "ERROR: ${repo} HEAD commit is missing a DCO 'Signed-off-by:' trailer" >&2
    exit 1
  fi

  local required_files=(
    "LICENSE"
    "NOTICE"
    "SECURITY.md"
    "GOVERNANCE.md"
    "CODE_OF_CONDUCT.md"
    "CONTRIBUTING.md"
    ".sumex/pipeline.ts"
    ".github/CODEOWNERS"
    ".github/dependabot.yml"
    ".github/workflows/dco.yml"
    ".github/workflows/scorecard.yml"
  )
  if [[ "$repo" == "ibitus-os" ]]; then
    required_files+=("PRODUCT.md" "DESIGN.md")
  fi
  if [[ "$repo" != "monangar" ]]; then
    required_files+=("deny.toml")
  fi

  for rel in "${required_files[@]}"; do
    if [[ ! -f "${repo_dir}/${rel}" ]]; then
      echo "ERROR: ${repo} missing required OSS governance file: ${rel}" >&2
      exit 1
    fi
  done

  echo "[pre-flight] ${repo}: PASS (branch=main, DCO HEAD OK, all governance files present)"
}

echo "==> Running ordered pre-flight audit (${REPOS[*]})"
for repo in "${REPOS[@]}"; do
  verify_repo_preflight "$repo"
done

for idx in "${!REPOS[@]}"; do
  repo="${REPOS[$idx]}"
  step_num="$((idx + 1))"
  repo_dir="${WORKSPACE_ROOT}/${repo}"
  remote_url="$(repo_remote_url "$repo")"
  desc="$(repo_metadata_json "$repo" desc)"
  homepage="$(repo_metadata_json "$repo" homepage)"

  echo ""
  echo "==> [${step_num}/${#REPOS[@]}] Target repository: ${OWNER}/${repo}"

  if [[ "$MODE" == "dry-run" ]]; then
    echo "[dry-run] Would ensure public repo ${OWNER}/${repo} (description: '${desc}', homepage: '${homepage}')"
    echo "[dry-run] Would configure repo policy & topics via gh api PATCH /repos/${OWNER}/${repo} and PUT .../topics"
    echo "[dry-run] Would configure git origin='${remote_url}' (if absent) and push 'main'"
    echo "[dry-run] Would enable vulnerability-alerts, automated-security-fixes, private-vulnerability-reporting, and secret scanning push protection"
    echo "[dry-run] Would apply main branch protection: $(repo_metadata_json "$repo" protection)"
    if [[ "$repo" == "ibitus-os" ]]; then
      if [[ "$CI_PLANE" == "sumex" ]]; then
        echo "[dry-run] Would configure GitHub Pages from branch gh-pages (published by Sumex post_merge)"
      else
        echo "[dry-run] Would trigger workflow docs.yml and enable GitHub Pages (build_type=workflow)"
      fi
    fi
    continue
  fi

  if ! gh repo view "${OWNER}/${repo}" >/dev/null 2>&1; then
    gh repo create "${OWNER}/${repo}" --public --description "$desc" --homepage "$homepage"
  else
    gh repo edit "${OWNER}/${repo}" --description "$desc" --homepage "$homepage"
  fi

  repo_metadata_json "$repo" settings | gh api -X PATCH "/repos/${OWNER}/${repo}" --input - >/dev/null
  repo_metadata_json "$repo" topics | gh api -X PUT "/repos/${OWNER}/${repo}/topics" --input - >/dev/null

  if ! git -C "$repo_dir" remote get-url origin >/dev/null 2>&1; then
    git -C "$repo_dir" remote add origin "$remote_url"
  fi
  git -C "$repo_dir" push -u origin main

  gh api -X PUT "/repos/${OWNER}/${repo}/vulnerability-alerts" >/dev/null
  gh api -X PUT "/repos/${OWNER}/${repo}/automated-security-fixes" >/dev/null
  gh api -X PUT "/repos/${OWNER}/${repo}/private-vulnerability-reporting" >/dev/null || \
    echo "[warn] Could not toggle private-vulnerability-reporting automatically on ${OWNER}/${repo}" >&2
  repo_metadata_json "$repo" secret_scanning | \
    gh api -X PATCH "/repos/${OWNER}/${repo}" --input - >/dev/null || \
    echo "[warn] Could not toggle secret scanning via API on ${OWNER}/${repo}" >&2

  repo_metadata_json "$repo" protection | \
    gh api -X PUT "/repos/${OWNER}/${repo}/branches/main/protection" --input - >/dev/null

  if [[ "$repo" == "ibitus-os" ]]; then
    if [[ "$CI_PLANE" != "sumex" ]]; then
      gh workflow run docs.yml --repo "${OWNER}/${repo}" || true
    fi
    repo_metadata_json "$repo" pages | \
      gh api -X POST "/repos/${OWNER}/${repo}/pages" --input - >/dev/null || \
      repo_metadata_json "$repo" pages | \
      gh api -X PUT "/repos/${OWNER}/${repo}/pages" --input - >/dev/null || \
      echo "[warn] Verify GitHub Pages deployment activation (${CI_PLANE})" >&2
  fi
done

echo ""
if [[ "$MODE" == "dry-run" ]]; then
  echo "DRY-RUN COMPLETE: zero GitHub repositories created, zero remotes modified."
else
  echo "LAUNCH COMPLETE: all 4 repositories created, pushed, and hardened in order."
fi
