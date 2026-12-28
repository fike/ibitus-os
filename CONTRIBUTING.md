# Contributing to IbitusOS (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ibitus-os` follows an **Issue-First**, **Test-Driven Development (TDD)** loop with atomic, bisectable commits.

## Red -> Green -> Refactor Workflow

1. **RED:** Add a failing unit or integration test expressing the desired invariant (`cargo test --workspace`).
2. **GREEN:** Implement the minimal, clean Rust code required to satisfy the test.
3. **REFACTOR:** Keep functions modular, avoid `unsafe`, and verify all quality gates pass.

## Commit & PR Standards

- Use [Conventional Commits](https://www.conventionalcommits.org/) with DCO sign-off (`git commit -s`).
- Keep changes atomic and scoped to a single linked GitHub Issue.
- Contract changes belong in [`quatiara`](https://github.com/fike/quatiara) first via an ADR and `.proto`/Cedar update.

## Mandatory Local Verification (`.sumex/pipeline.ts`)

Run the unified verification and pre-release gates:

```bash
# Pre-PR unified gate (SPDX, shellcheck, harness parity, fmt, anti-panic clippy, fuzz, tests, rustdoc, deny, site, uirapia):
./scripts/verify.sh --strict

# Pre-release parity gate (adds >=80% coverage, workflow SHA/injection audit, DCO history, links, SARIF/SBOM, and repo launch dry-run):
./scripts/release-check.sh --tag v0.2.0

# Deep scheduled mutation checks:
cargo mutants -p tecus --in-place --no-shuffle --timeout 30
cargo mutants -p ipisd --file crates/ipisd/src/manifest.rs --file crates/ipisd/src/cgroup.rs --in-place --no-shuffle --timeout 30
```

## Multi-Agent Harness

Edit `AGENTS.md`, `crates/AGENTS.md`, or `.agents/` and run `./scripts/sync-agents.sh` to update `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`.
