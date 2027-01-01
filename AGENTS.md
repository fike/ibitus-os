# Agent Guidelines (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ibitus-os` contains the sovereign host control-plane and data-plane Rust crates (`tecus`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`) backed by [`quatiara`](https://github.com/fike/quatiara) contracts (pinned by git `rev` in `Cargo.toml`).

## Non-Negotiable Architecture Rules

1. **`ipisd` Must Stay Minimal and Synchronous:** NEVER add `tokio`, `reqwest`, `tonic`, `rustls`, or unbounded allocations to `crates/ipisd`. PID 1 uses only bounded buffers and synchronous `rustix` calls.
2. **Enforce `init.scope` Before Delegating Cgroup v2:** Always move PID 1 into `init.scope/cgroup.procs` before enabling controllers on `cgroup.subtree_control`.
3. **Mandatory TLS 1.3 mTLS + Cedar PEP (`oquenad`):** Never add unauthenticated HTTP/gRPC endpoints or TLS 1.2 fallback. Extract peer SPIFFE SAN URIs via `x509-parser` and evaluate `quatiara::policy::PolicyEvaluator`.
4. **No Secret or Certificate Literals:** Generate all test certificates ephemerally via `rcgen`. Never commit PEMs, private keys, or token literals.
5. **No `std::env::set_var`, `unsafe`, or Production Panics:** All 11 workspace crates (`tecus`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, and `ibctl`) enforce `#![forbid(unsafe_code)]`. Production code denies `unwrap_used`, `expect_used`, `panic`, and `dbg_macro` (`[workspace.lints.clippy]`).
6. **Keep `ebpf/raicus` and `fuzz/` Isolated:** Do not add nightly/`bpf-linker` eBPF crates or `libfuzzer-sys` targets to `[workspace].members`.
7. **Multi-Agent Harness (`AGENTS.md`, `crates/AGENTS.md`, `.agents/`):** Never hand-edit generated adapter files (`CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.github/agents/`, `.github/copilot-instructions.md`, `.mcp.json`, `.vscode/mcp.json`). Run `./scripts/sync-agents.sh` after source edits.
8. **Documentation & Portal Discipline (`docs/`, `site/`, `PRODUCT.md`, `DESIGN.md`):** Keep `docs/` Diátaxis structure, `docs/SUMMARY.md`, and `site/` synchronized via `./scripts/build-site.sh`, label Phase 2–4 daemons as planned vs. PoC-1 implemented, and preserve zero-CDN defensive JS/CSS.
9. **Unified Gates Before Commit or Release:**
   - Pre-PR gate: `./scripts/verify.sh --strict` (SPDX headers, `shellcheck`, harness parity, `fmt`, anti-panic `clippy`, `fuzz-clippy`, `test --locked`, `RUSTDOCFLAGS="-D warnings" doc`, `deny`, `build-site`, `uirapia scan`)
   - Pre-release parity gate: `./scripts/release-check.sh --tag vX.Y.Z` (coverage `>= 80%`, SHA-pinned workflow check, DCO history, link audit, SARIF / CycloneDX SBOM, `bootstrap-github-repos.sh --dry-run`)
   - Deep mutation gate (`scheduled` in `.sumex/pipeline.ts`): `cargo mutants -p tecus --in-place --no-shuffle --timeout 30` and `cargo mutants -p ipisd --file crates/ipisd/src/manifest.rs --file crates/ipisd/src/cgroup.rs --in-place --no-shuffle --timeout 30`
