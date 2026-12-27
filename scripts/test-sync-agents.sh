#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies multi-agent adapter projection, license/size/BiDi guardrails, and zero drift.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYNC_SCRIPT="${ROOT_DIR}/scripts/sync-agents.sh"

if [[ ! -x "$SYNC_SCRIPT" ]]; then
  echo "error: missing executable ${SYNC_SCRIPT}" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

SANDBOX="${TMP_DIR}/repo"
mkdir -p "$SANDBOX"

eval "$(python3 - "$ROOT_DIR/.agents/harness.json" <<'PY'
import json, shlex, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    cfg = json.load(fh)
print(f"SCOPED_RULE={shlex.quote(cfg['scoped_rule_path'])}")
print(f"CURSOR_RULE={shlex.quote(cfg['cursor_rule_file'])}")
PY
)"

FIRST_SKILL="$(find "${ROOT_DIR}/.agents/skills" -mindepth 1 -maxdepth 1 -type d | sort | head -n 1 | xargs basename)"
FIRST_AGENT="$(find "${ROOT_DIR}/.agents/subagents" -mindepth 1 -maxdepth 1 -name '*.md' | sort | head -n 1 | xargs -I{} basename {} .md)"

cp "${ROOT_DIR}/AGENTS.md" "${SANDBOX}/AGENTS.md"
mkdir -p "${SANDBOX}/$(dirname "$SCOPED_RULE")"
cp "${ROOT_DIR}/${SCOPED_RULE}" "${SANDBOX}/${SCOPED_RULE}"
cp -R "${ROOT_DIR}/.agents" "${SANDBOX}/.agents"

# 1. Fresh sandbox without generated adapters must fail --check
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to fail before adapters are generated" >&2
  exit 1
fi

# 2. Project adapters and verify --check passes
"$SYNC_SCRIPT" --root "$SANDBOX" >/dev/null
"$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null

for required in \
  "CLAUDE.md" \
  "GEMINI.md" \
  ".mcp.json" \
  ".cursor/mcp.json" \
  "$CURSOR_RULE" \
  ".vscode/mcp.json" \
  ".github/copilot-instructions.md" \
  ".claude/skills/${FIRST_SKILL}/SKILL.md" \
  ".claude/agents/${FIRST_AGENT}.md" \
  ".cursor/agents/${FIRST_AGENT}.md" \
  ".github/agents/${FIRST_AGENT}.agent.md"; do
  if [[ ! -f "${SANDBOX}/${required}" ]]; then
    echo "error: missing projected file ${required}" >&2
    exit 1
  fi
done

# 3. Drift detection when a generated file is modified manually
echo "manual drift" >> "${SANDBOX}/CLAUDE.md"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to detect drift in CLAUDE.md" >&2
  exit 1
fi
"$SYNC_SCRIPT" --root "$SANDBOX" >/dev/null

# 3b. Stale directory detection & cleanup under .claude/agents
mkdir -p "${SANDBOX}/.claude/agents/stale-dir"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to detect stale directory under .claude/agents" >&2
  exit 1
fi
"$SYNC_SCRIPT" --root "$SANDBOX" >/dev/null
if [[ -e "${SANDBOX}/.claude/agents/stale-dir" ]]; then
  echo "error: expected sync to remove stale directory under .claude/agents" >&2
  exit 1
fi

# 4. License validation on SKILL.md
SKILL_FILE="${SANDBOX}/.agents/skills/${FIRST_SKILL}/SKILL.md"
ORIG_SKILL="$(cat "$SKILL_FILE")"
sed 's/license: Apache-2.0/license: GPL-3.0/' "$SKILL_FILE" > "${SKILL_FILE}.bad"
mv "${SKILL_FILE}.bad" "$SKILL_FILE"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to reject non-Apache-2.0 skill license" >&2
  exit 1
fi
printf '%s\n' "$ORIG_SKILL" > "$SKILL_FILE"

# 5. BiDi override rejection in AGENTS.md
ORIG_AGENTS="$(cat "${SANDBOX}/AGENTS.md")"
python3 - "${SANDBOX}/AGENTS.md" <<'PY'
import sys
with open(sys.argv[1], "a", encoding="utf-8") as fh:
    fh.write("\n\u202e\n")
PY
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to reject Unicode BiDi override" >&2
  exit 1
fi

# 6. Size budget cap (24,000 bytes) on AGENTS.md
python3 -c 'print("# Oversized\n" + ("a" * 24500))' > "${SANDBOX}/AGENTS.md"
if "$SYNC_SCRIPT" --check --root "$SANDBOX" >/dev/null 2>&1; then
  echo "error: expected --check to reject AGENTS.md > 24000 bytes" >&2
  exit 1
fi
printf '%s\n' "$ORIG_AGENTS" > "${SANDBOX}/AGENTS.md"

# 7. Verify live repository has zero drift
"$SYNC_SCRIPT" --check --root "$ROOT_DIR"

echo "All multi-agent harness validation and zero-drift checks passed."
