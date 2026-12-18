---
name: verify-and-release-gates
description: "Runs ibitus-os pre-PR quality gates matching .sumex/pipeline.ts (fmt, clippy, fuzz-clippy, workspace tests, cargo-mutants, coverage >= 80%, cargo-deny, uirapia SAST, and sync-agents)."
license: Apache-2.0
---

# Verify `ibitus-os` Quality Gates

Run the unified deterministic scripts so results match `.sumex/pipeline.ts` (`pre_pr` -> `release` -> `scheduled`) and `.github/workflows/*.yml`:

1. **Unified Pre-PR Gate (SPDX headers, `shellcheck`, harness parity, `fmt`, anti-panic `clippy`, `fuzz-clippy`, `test --locked`, `RUSTDOCFLAGS="-D warnings" doc`, `cargo deny`, `build-site`, `uirapia scan --git-history=auto`):**
   ```bash
   ./scripts/verify.sh --strict
   ```
2. **Pre-Release Parity Gate (`verify.sh --strict` + coverage `>= 80%`, workflow SHA/injection audit, DCO history, link audit, SARIF 2.1.0, `advisories status`, CycloneDX 1.6 `--with-vex` SBOM, OpenVEX v0.2.0, and `bootstrap-github-repos.sh` check):**
   ```bash
   ./scripts/release-check.sh --tag vX.Y.Z
   ```
3. **Scheduled Deep Mutation Gate (`stage: "scheduled"`):**
   ```bash
   cargo mutants -p tecus --in-place --no-shuffle --timeout 30
   cargo mutants -p ipisd --file crates/ipisd/src/manifest.rs --file crates/ipisd/src/cgroup.rs --in-place --no-shuffle --timeout 30
   ```
