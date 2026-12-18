# IbitusOS Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

Welcome to the canonical **IbitusOS** engineering documentation, organized using the **Diátaxis** framework (`tutorials/`, `how-to/`, `reference/`, `explanation/`) alongside security engineering records (`security/`) and Architecture Decision Records (`adr/`).

> **Implementation honesty:** Phase 0 contracts (`quatiara`), all 10 `ibitus-os` workspace crates (`tecus`, `ibitus-cotis-rt`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad` + `ibitus-cotis-probe`, `maiand`, `ibctl`), the `monangar` UKI/EROFS/`ext4` QEMU pipeline, and live `boasaba::BoasabaClient` mTLS bridging are verified in the **Dogfood MVP**. Hardware hypervisor VMMs (`Firecracker`, `Cloud Hypervisor`), `Wasmtime` WASI 0.3 components, `raicus` eBPF `sockmap`/LSM programs, `asoium` L4 mTLS proxy, dual-SPIRE HA server clusters, LUKS2 TPM PCR sealing, TUF download automation, UEFI 3-fail auto-fallback, and Horizon 2 Asterinas/OSTD research remain explicitly labeled as **Planned** throughout these docs.

## Tutorials (Learning-Oriented)

- [Quickstart: Build and Boot IbitusOS PoC-1 in QEMU/KVM](./tutorials/quickstart-poc1.md) — Install the host toolchain, cross-compile `ipisd` and `oquenad`, assemble a signed UKI + EROFS + `dm-verity` GPT image, boot QEMU/OVMF/`swtpm`, and execute authenticated `ibctl` calls.

## How-To Guides (Task-Oriented)

- [Authorize Workload & Operator Calls with PQ-mTLS and Cedar](./how-to/cedar-spiffe-authorization.md) — Issue SPIFFE X.509-SVID certificates, understand `oquenad`'s single-SAN extractor, and extend `default-deny.cedar`.
- [Build Reproducible Signed UKI + EROFS + dm-verity Images](./how-to/reproducible-uki-erofs-images.md) — Run `monangar`'s deterministic kernel, EROFS, `dm-verity`, and rootless GPT assembly scripts.
- [Run Mutation Testing, LibFuzzer Targets & Quality Gates](./how-to/verification-mutation-and-fuzzing.md) — Execute `cargo-mutants`, fuzz target checks, `cargo-llvm-cov`, `cargo-deny`, harness drift checks, and `uirapia`.
- [Connect External Orchestrators Without Coupling via Boasaba](./how-to/external-orchestrators-boasaba.md) — Translate CRI / Nomad sandboxes fail-closed into `quatiara` RPCs without importing host runtime internals.
- [Prepare OSS Governance & Launch the Public Repositories](./how-to/open-source-release-and-governance.md) — Run pre-publish Apache-2.0/OpenSSF checks, ordered `quatiara`-first GitHub launch via `bootstrap-github-repos.sh`, and verifiable SLSA/Cosign releases.

## Reference (Specification-Oriented)

- [CLI, PID 1 & All 6 System Cotes](./reference/cli-and-daemons.md) — Exact flags, environment variables, `system-cotes.toml` schema, `ibitus-cotis-rt` / `tecus` constants, and exit invariants verified against source.
- [Quatiara Contracts, WIT World, Cedar Schema & Tecus WAL](./reference/contracts-quatiara.md) — All 7 `.proto` gRPC services, `ibitus:cotis@0.1.0` WASI 0.3 world, Cedar entity schema, and WAL v1 recovery format.
- [Repository Topology & Old Tupi Taxonomy](./reference/taxonomy-and-repositories.md) — Naming etymology across all 16 first-party components and four-repository separation.
- [PoC Gates (PoC-1 to PoC-5) & Measured Status](./reference/poc-gates-and-status.md) — Quantitative acceptance criteria and observed QEMU/KVM PoC-1 metrics.

## Explanation & Security (Understanding-Oriented)

- [Core Concepts & Systems Glossary](./explanation/concepts-and-glossary.md) — Structured primer on Cotes, Zero-Root/Zero-Shell, Plan 9 namespaces without 9P, SPIFFE/ML-KEM/Cedar, Factotum TPM SRK sealing, `tecus` sagas, `dm-verity`, UKI, Framekernels, and quick-reference glossary.
- [Component Architecture: What Each Component Does](./explanation/components-deep-dive.md) — Detailed responsibility map of all 10 `ibitus-os` crates, `quatiara`, `monangar`, `boasaba`, and planned `raicus`/`asoium` with runtime IPC, isolation, and A/B state diagrams.
- [Architecture Synthesis & Horizon 1 -> Horizon 2 Evolution](./explanation/architecture-and-two-horizons.md) — How IbitusOS reconciles Aurae, Plan 9 private namespaces (without 9P lockstep overhead), and Multi-Tier execution.
- [Horizon 2: Rust Framekernel Evolution](./explanation/horizon-2-framekernel.md) — Structural TCB ceiling of Linux, ground-truth `v0.1.0` crate coupling audit, incremental 4-step adoption path, and falsifiable Go/No-Go gates (**Planned Phase 4 Research**).
- [Empirical Precedents, Failure Modes & Benchmark Protocol](./explanation/benchmarks-and-precedents.md) — Architectural lessons drawn from Aurae, Plan 9, Talos Linux (`#12822`), Bottlerocket, IncusOS, Oxide Helios/Omicron, and Layerbase microVM studies.
- [Phased Engineering Roadmap (Phases 0–4)](./explanation/roadmap.md) — Deliverables, gate criteria, and risk mitigations from contract lock through Framekernel research.
- [Security Assurance Case](./security/assurance-case.md) — Claims, architectural arguments, and test/mutation/telemetry evidence.
- [STRIDE Threat Model & Root-Elimination Controls](./security/threat-model.md) — Trust boundaries, zero-root controls, `io_uring` confinement, and operational failure mitigations.
- [Architecture Decision Records (ADR-0001..ADR-0007)](./adr/README.md) — Historical and structural decisions governing the four repositories and static documentation portal.
