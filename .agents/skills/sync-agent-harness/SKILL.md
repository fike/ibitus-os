---
name: sync-agent-harness
description: "Synchronizes AGENTS.md, crates/AGENTS.md, .agents/skills, and .agents/subagents into Claude, Cursor, Copilot, VS Code, and Gemini adapter files and verifies zero drift."
license: Apache-2.0
---

# Sync Multi-Agent Harness

`AGENTS.md`, `crates/AGENTS.md`, and `.agents/` are the **single source of truth**. Never hand-edit generated files (`CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.github/agents/`, `.github/copilot-instructions.md`, `.mcp.json`, `.vscode/mcp.json`).

1. Edit `AGENTS.md`, `crates/AGENTS.md`, `.agents/skills/*/SKILL.md`, or `.agents/subagents/*.md`.
2. Regenerate adapters: `./scripts/sync-agents.sh`
3. Verify zero drift, valid Apache-2.0 metadata, rule size budgets, and zero Unicode BiDi overrides: `./scripts/test-sync-agents.sh`
4. Run `uirapia scan .` to confirm all generated adapter and MCP configs pass security checks.
