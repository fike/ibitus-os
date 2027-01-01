# How to Run Mutation Testing, Fuzzing & Quality Gates

<!-- SPDX-License-Identifier: Apache-2.0 -->

> **Audience:** For contributors and maintainers running quality gates, mutation testing, and fuzzers.

Every IbitusOS repository maintains uniform staged CI (`pre_pr` -> `post_merge` -> `release` -> `scheduled`) via `.sumex/pipeline.ts`, compiler anti-panic lints (`deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)` in Rust production code), mutation-testing floors, and AppSec scanning (`uirapia.toml`).

## Unified Verification & Pre-Release Gates (`verify.sh`, `release-check.sh`)

Run the deterministic gate scripts (requires `protoc` and `cmake`; `quatiara` is pinned by git `rev` in `Cargo.toml`, so no sibling `../quatiara` checkout is required):

```bash
# Pre-PR unified gate (SPDX Apache-2.0 headers, shellcheck, harness parity,
# fmt, anti-panic clippy, fuzz-clippy, locked tests, rustdoc, cargo-deny, site, uirapia):
./scripts/verify.sh --strict

# Pre-release parity gate (adds >=80% coverage, workflow SHA/injection audit,
# DCO commit history, Markdown link checks, tag parity, SARIF/SBOM, and repo launch dry-run):
./scripts/release-check.sh --tag v0.2.0
```

## Mutation Testing with `cargo-mutants`

Run `cargo-mutants` using `--in-place` (or standard out-of-tree copy) to measure test sensitivity across core modules.

**Verified `v0.2.0` baselines** (tag `v0.2.0`, 2026-12-27, commit `829bc2d`; line coverage: `quatiara 96.16%`, `boasaba 93.43%`, `ibitus-os 82.71%`): `ocad/src/policy.rs` **`86/86`**, `quatiara` **`161/172`**, `boasaba` **`181/221`**, `tecus` **`123/179`**. The inline per-file counts in the commands below record the historical **`v0.1.0`** baseline runs (`489` mutants in `ibitus-os`, `554` total across the 4-repo suite, `0` missed):

```bash
# Transactional WAL & saga recovery engine (historical v0.1.0: 58 mutants -> 0 missed)
cargo mutants -p tecus --in-place --no-shuffle --timeout 30

# PID 1 manifest & cgroup v2 leaf logic (historical v0.1.0: 50 mutants -> 0 missed)
cargo mutants -p ipisd \
  --file crates/ipisd/src/manifest.rs \
  --file crates/ipisd/src/cgroup.rs \
  --in-place --no-shuffle --timeout 30

# Gateway service handlers, telemetry parsers & saga steps (historical v0.1.0: 108 mutants -> 0 missed)
cargo mutants -p oquenad \
  --file crates/oquenad/src/service/node_service.rs \
  --file crates/oquenad/src/service/pisasu_service.rs \
  --file crates/oquenad/src/service/telemetry.rs \
  --in-place --no-shuffle --timeout 60

# Durable slot/volume/image state machine (historical v0.1.0: 68 mutants -> 0 missed)
cargo mutants -p pisasud \
  --file crates/pisasud/src/state/mod.rs \
  --file crates/pisasud/src/state/storage.rs \
  --file crates/pisasud/src/state/validation.rs \
  --in-place --no-shuffle --timeout 60

# CotisSpec validation & audit log (historical v0.1.0: 49 mutants -> 0 missed)
cargo mutants -p ocad --file crates/ocad/src/policy.rs --in-place --no-shuffle --timeout 60

# TPM 2.0 CRB, clock gate & ES256 Factotum JWT signer (historical v0.1.0: 80 mutants -> 0 missed)
cargo mutants -p arond \
  --file crates/arond/src/clock.rs \
  --file crates/arond/src/jwt.rs \
  --file crates/arond/src/tpm/linux.rs \
  --file crates/arond/src/tpm/quote.rs \
  --in-place --no-shuffle --timeout 60

# Sysfs/procfs net validation (v0.1.0: 31 -> 0 missed) & ustar bundle/redaction (v0.1.0: 45 -> 0 missed)
cargo mutants -p pisand --file crates/pisand/src/sysfs.rs --in-place --no-shuffle --timeout 60
cargo mutants -p maiand --file crates/maiand/src/bundle.rs --in-place --no-shuffle --timeout 60
```

In sibling crates:
- `quatiara`: `cargo mutants --all-features --no-shuffle -j 8 --timeout 30` (`v0.2.0`: `161/172` caught; historical `v0.1.0`: `43` tested, `0` missed).
- `boasaba`: `cargo mutants --in-place --no-shuffle --timeout 60` (`v0.2.0`: `181/221` caught; historical `v0.1.0`: `22` tested, `0` missed).

## LibFuzzer Targets

`quatiara`, `ibitus-os`, and `boasaba` each isolate `fuzz/` from standard workspace builds (`ibitus-os/Cargo.toml` lists `fuzz` in `workspace.exclude`, and every `fuzz/Cargo.toml` declares its own `[workspace]`) so stable toolchains never break on fuzz-only dependencies (`libfuzzer-sys`). Validate compilation with `cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings` or run nightly fuzzing against:

- `quatiara/fuzz`: `fuzz_spiffe_and_policy`
- `ibitus-os/fuzz`: `fuzz_manifest_and_sysctl`, `fuzz_x509_spiffe`, `fuzz_tecus_wal`
- `boasaba/fuzz`: `fuzz_tier_mapper_and_cri`

## Static Website, Launch Script & Unified Check Coverage (`ibitus-os`)

```bash
./scripts/build-site.sh
shellcheck scripts/*.sh
./scripts/bootstrap-github-repos.sh --dry-run
./scripts/verify.sh --strict
```
