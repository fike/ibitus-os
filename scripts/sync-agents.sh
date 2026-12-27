#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Projects AGENTS.md, the scoped rule file, and .agents/ definitions into Claude Code,
# Cursor, VS Code, Gemini/Antigravity, and GitHub Copilot adapter files, or checks for drift.
set -euo pipefail

DEFAULT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_DIR="$DEFAULT_ROOT"
CHECK_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --root)
      if [[ $# -lt 2 ]]; then
        echo "error: --root requires a directory argument" >&2
        exit 2
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $(basename "$0") [--check] [--root <dir>]"
      exit 0
      ;;
    *)
      echo "error: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

python3 - "$ROOT_DIR" "$CHECK_ONLY" <<'PY'
import json
import os
import re
import shutil
import sys

root = os.path.abspath(sys.argv[1])
check_only = sys.argv[2] == "1"

MAX_AGENTS_MD_BYTES = 24_000
BIDI_CODEPOINTS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(1)


def check_no_bidi(text: str, origin: str) -> None:
    for ch in BIDI_CODEPOINTS:
        if ch in text:
            fail(f"{origin}: forbidden Unicode BiDi override U+{ord(ch):04X}")


def parse_frontmatter(raw: str, origin: str):
    normalized = raw.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        fail(f"{origin}: missing YAML frontmatter opening '---'")
    rest = normalized[4:]
    m_close = re.search(r"\n---(?:\n|$)", rest)
    if not m_close:
        fail(f"{origin}: missing YAML frontmatter closing '---'")
    fm_block = rest[:m_close.start()]
    body = rest[m_close.end():].lstrip("\n")
    fields = {}
    for line in fm_block.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        if ":" not in trimmed:
            fail(f"{origin}: malformed frontmatter line {line!r}")
        key, val = trimmed.split(":", 1)
        clean_val = val.strip()
        if len(clean_val) >= 2 and (
            (clean_val[0] == '"' and clean_val[-1] == '"')
            or (clean_val[0] == "'" and clean_val[-1] == "'")
        ):
            clean_val = clean_val[1:-1]
        fields[key.strip()] = clean_val
    return fields, body


def load_harness_config():
    cfg_rel = ".agents/harness.json"
    cfg_path = os.path.join(root, cfg_rel)
    if not os.path.isfile(cfg_path):
        fail(f"missing {cfg_rel}")
    with open(cfg_path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key in ("repo", "scoped_rule_path", "cursor_rule_file", "cursor_rule_glob", "cursor_rule_desc"):
        if not cfg.get(key):
            fail(f"{cfg_rel}: missing required key '{key}'")
    return cfg


def validate_rule_budgets(scoped_rel: str):
    contents = {}
    for rel in ("AGENTS.md", scoped_rel):
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            fail(f"missing required rule file {rel}")
        with open(full, "r", encoding="utf-8") as fh:
            text = fh.read()
        check_no_bidi(text, rel)
        byte_len = len(text.encode("utf-8"))
        if byte_len > MAX_AGENTS_MD_BYTES:
            fail(f"{rel} exceeds {MAX_AGENTS_MD_BYTES} byte rule cap ({byte_len} bytes)")
        contents[rel] = text
    return contents


def validate_skills_dir(rel_dir: str):
    full_dir = os.path.join(root, rel_dir)
    if not os.path.isdir(full_dir):
        fail(f"missing skills directory {rel_dir}")
    skills = []
    for entry in sorted(os.listdir(full_dir)):
        skill_dir = os.path.join(full_dir, entry)
        if not os.path.isdir(skill_dir):
            continue
        rel_md = os.path.join(rel_dir, entry, "SKILL.md")
        full_md = os.path.join(skill_dir, "SKILL.md")
        if not os.path.isfile(full_md):
            fail(f"missing {rel_md}")
        with open(full_md, "r", encoding="utf-8") as fh:
            raw = fh.read()
        check_no_bidi(raw, rel_md)
        fields, _ = parse_frontmatter(raw, rel_md)
        name = fields.get("name", "")
        if name != entry:
            fail(f"{rel_md}: skill name '{name}' must match directory '{entry}'")
        desc = fields.get("description", "")
        if not (1 <= len(desc) <= 1024):
            fail(f"{rel_md}: description must be 1..=1024 chars")
        lic = fields.get("license", "")
        if lic != "Apache-2.0":
            fail(f"{rel_md}: expected 'license: Apache-2.0', got '{lic}'")
        skills.append({"name": name, "raw": raw, "origin": rel_md})
    if not skills:
        fail(f"no skills found in {rel_dir}")
    return skills


def load_subagents(rel_dir: str):
    full_dir = os.path.join(root, rel_dir)
    if not os.path.isdir(full_dir):
        fail(f"missing subagents directory {rel_dir}")
    specs = []
    for entry in sorted(os.listdir(full_dir)):
        if not entry.endswith(".md"):
            continue
        rel_md = os.path.join(rel_dir, entry)
        full_md = os.path.join(full_dir, entry)
        with open(full_md, "r", encoding="utf-8") as fh:
            raw = fh.read()
        check_no_bidi(raw, rel_md)
        fields, body = parse_frontmatter(raw, rel_md)
        for req in ("name", "description", "claude_tools", "copilot_tools", "license"):
            if not fields.get(req):
                fail(f"{rel_md}: missing '{req}' in frontmatter")
        if fields["license"] != "Apache-2.0":
            fail(f"{rel_md}: expected 'license: Apache-2.0', got '{fields['license']}'")
        expected_stem = entry[:-3]
        if fields["name"] != expected_stem:
            fail(f"{rel_md}: subagent name '{fields['name']}' must match file stem '{expected_stem}'")
        specs.append({
            "name": fields["name"],
            "description": fields["description"],
            "claude_tools": fields["claude_tools"],
            "copilot_tools": fields["copilot_tools"],
            "body": body,
            "origin": rel_md,
        })
    if not specs:
        fail(f"no subagent specs found in {rel_dir}")
    return specs


cfg = load_harness_config()
scoped_rel = cfg["scoped_rule_path"]
rules = validate_rule_budgets(scoped_rel)
skills = validate_skills_dir(".agents/skills")
subagents = load_subagents(".agents/subagents")

drift = []


def ensure_file(rel_path: str, expected: str) -> None:
    full = os.path.join(root, rel_path)
    current = None
    if os.path.isfile(full) and not os.path.islink(full):
        with open(full, "r", encoding="utf-8") as fh:
            current = fh.read()
    if current == expected:
        return
    if check_only:
        drift.append(f"out-of-sync file: {rel_path}")
        return
    os.makedirs(os.path.dirname(full), exist_ok=True)
    if os.path.islink(full):
        os.unlink(full)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(expected)


claude_md = (
    "<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
    "<!-- Generated by `./scripts/sync-agents.sh` — edit `AGENTS.md` instead. -->\n\n"
    "@AGENTS.md\n"
)
ensure_file("CLAUDE.md", claude_md)

gemini_md = (
    "<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
    "<!-- Generated by `./scripts/sync-agents.sh` — edit `AGENTS.md` instead. -->\n\n"
    "@AGENTS.md\n"
)
ensure_file("GEMINI.md", gemini_md)

expected_claude_skills = set()
for sk in skills:
    expected_claude_skills.add(sk["name"])
    ensure_file(f".claude/skills/{sk['name']}/SKILL.md", sk["raw"])

claude_skills_root = os.path.join(root, ".claude/skills")
if os.path.islink(claude_skills_root):
    if check_only:
        drift.append("stale symlink: .claude/skills")
    else:
        os.unlink(claude_skills_root)
elif os.path.isdir(claude_skills_root):
    for entry in sorted(os.listdir(claude_skills_root)):
        if entry not in expected_claude_skills:
            rel_stale = f".claude/skills/{entry}"
            if check_only:
                drift.append(f"stale generated skill: {rel_stale}")
            else:
                stale_path = os.path.join(claude_skills_root, entry)
                if os.path.isdir(stale_path) and not os.path.islink(stale_path):
                    shutil.rmtree(stale_path)
                else:
                    os.unlink(stale_path)

skills_json = json.dumps({"entries": [{"path": ".agents/skills"}]}, indent=2) + "\n"
ensure_file(".agents/skills.json", skills_json)

mcp_json = json.dumps(
    {
        "mcpServers": {
            "sumex": {
                "url": "http://127.0.0.1:8080/mcp",
            },
            "uirapia": {
                "command": "uirapia",
                "args": ["mcp"],
            },
        }
    },
    indent=2,
) + "\n"
for mcp_rel in (".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"):
    ensure_file(mcp_rel, mcp_json)

vscode_mcp_json = json.dumps(
    {
        "servers": {
            "sumex": {
                "type": "http",
                "url": "http://127.0.0.1:8080/mcp",
            },
            "uirapia": {
                "type": "stdio",
                "command": "uirapia",
                "args": ["mcp"],
            },
        }
    },
    indent=2,
) + "\n"
ensure_file(".vscode/mcp.json", vscode_mcp_json)

cursor_mdc = (
    "---\n"
    f"description: {json.dumps(cfg['cursor_rule_desc'])}\n"
    f"globs: {json.dumps(cfg['cursor_rule_glob'])}\n"
    "alwaysApply: false\n"
    "---\n\n"
    f"{rules[scoped_rel]}"
)
ensure_file(cfg["cursor_rule_file"], cursor_mdc)

copilot_instructions = (
    "<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
    "<!-- Generated by `./scripts/sync-agents.sh` from `AGENTS.md` — do not edit manually. -->\n\n"
    f"{rules['AGENTS.md']}"
)
ensure_file(".github/copilot-instructions.md", copilot_instructions)

expected_claude_agents = set()
expected_cursor_agents = set()
expected_copilot_agents = set()

for spec in subagents:
    name = spec["name"]
    desc_yaml = json.dumps(spec["description"])
    body = spec["body"]
    origin = spec["origin"]

    expected_claude_agents.add(f"{name}.md")
    ensure_file(
        f".claude/agents/{name}.md",
        (
            f"---\nname: {name}\ndescription: {desc_yaml}\ntools: {spec['claude_tools']}\n---\n\n"
            f"<!-- Generated by `./scripts/sync-agents.sh` from `{origin}` -->\n\n{body}"
        ),
    )

    expected_cursor_agents.add(f"{name}.md")
    ensure_file(
        f".cursor/agents/{name}.md",
        (
            f"---\nname: {name}\ndescription: {desc_yaml}\n---\n\n"
            f"<!-- Generated by `./scripts/sync-agents.sh` from `{origin}` -->\n\n{body}"
        ),
    )

    expected_copilot_agents.add(f"{name}.agent.md")
    ensure_file(
        f".github/agents/{name}.agent.md",
        (
            f"---\nname: {name}\ndescription: {desc_yaml}\ntools: {spec['copilot_tools']}\n---\n\n"
            f"<!-- Generated by `./scripts/sync-agents.sh` from `{origin}` -->\n\n{body}"
        ),
    )

for rel_dir, expected_names in (
    (".claude/agents", expected_claude_agents),
    (".cursor/agents", expected_cursor_agents),
    (".github/agents", expected_copilot_agents),
):
    full_dir = os.path.join(root, rel_dir)
    if not os.path.isdir(full_dir):
        continue
    for entry in sorted(os.listdir(full_dir)):
        if entry not in expected_names:
            rel_stale = f"{rel_dir}/{entry}"
            if check_only:
                drift.append(f"stale generated entry: {rel_stale}")
            else:
                stale_path = os.path.join(full_dir, entry)
                if os.path.isdir(stale_path) and not os.path.islink(stale_path):
                    shutil.rmtree(stale_path)
                else:
                    os.unlink(stale_path)

if drift:
    joined = "\n  - ".join(drift)
    fail(
        f"multi-agent adapter drift detected ({len(drift)} item(s)):\n  - {joined}\n"
        "Run `./scripts/sync-agents.sh` to synchronize."
    )

mode_label = "verified" if check_only else "synchronized"
print(
    f"Multi-agent harness ({cfg['repo']}) {mode_label}: {len(skills)} skill(s), "
    f"{len(subagents)} subagent(s)."
)
PY
