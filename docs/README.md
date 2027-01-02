# IbitusOS Documentation Hub

<!-- SPDX-License-Identifier: Apache-2.0 -->

Welcome to the canonical **IbitusOS** engineering documentation: an immutable, zero-SSH, zero-root Linux server OS written in Rust. Guides are organized using the **Diátaxis** framework (`tutorials/`, `how-to/`, `reference/`, `explanation/`) alongside security records (`security/`) and Architecture Decision Records (`adr/`).

## Start Here by Role

- **New to IbitusOS (5 min):** Read [IbitusOS in 5 Minutes](./tutorials/ibitusos-in-5-minutes.md) for the plain-English overview, comparison vs. Talos/Bottlerocket/hardened Debian, and Old Tupi name cheat sheet.
- **Booting a real VM today:** Follow [Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM](./tutorials/quickstart-poc1.md).
- **Operating a node day to day:** Jump to [Day-2 Node Operations](./how-to/day2-node-operations.md) and [CLI, PID 1 & All 7 System Cotes](./reference/cli-and-daemons.md).
- **Connecting Kubernetes/Nomad or auditing security:** Go to [Boasaba](./how-to/external-orchestrators-boasaba.md), [Security Assurance Case](./security/assurance-case.md), or [Threat Model](./security/threat-model.md).

> **Implementation honesty (`v0.3.0` verified on `main`, pre-tag):**
> - **Verified on `main`:** `quatiara` (71 RPCs, 25 Actions, 5 roles incl. `orchestrator`), all **11 `ibitus-os` crates** (`ipisd` `epoll`/`pidfd` PID 1, `ibitus-cotis-rt`, `ibitus-tpm2-wire` `IBTPMv3`, `tecus`, `oquenad`, `pisasud`, `arond` + `ntp-ctl` producer & offline SVID re-enrollment, `pisand` LACP/VLAN/bridge/VRF, `ocad` default-deny seccomp + Landlock W^X + `overlayfs` + Nested Cotes, `maiand`, `ibctl`), **`boasaba` + `boasaba-cri` CRI v1 daemon**, and `monangar` (10/10 QEMU/KVM E2Es, `ibctl doctor --profile prod 7/7 PASS`, unattended NVMe ISO/PXE installer, Day-0 Maintenance Mode, 11 deterministic release assets, C11 hardened `storage-utils`).
> - **Planned (`v0.4.0+` / Phases 2–4):** Hardware hypervisors (`Firecracker`, `Cloud Hypervisor`), `Wasmtime` WASI 0.3, `raicus` eBPF programs, `asoium` L4 proxy, dual-SPIRE HA server clusters, full remote TUF orchestration, literal 24h wall-clock soak (`monangar#45`), and Horizon 2 Asterinas/OSTD research.

## Tutorials (Learning-Oriented)

- [Start Here: IbitusOS in 5 Minutes](./tutorials/ibitusos-in-5-minutes.md): Plain-English mental model, OS comparison table, Old Tupi cheat sheet, and role-based reading paths.
- [Quickstart: Build and Boot IbitusOS PoC-1 in QEMU/KVM](./tutorials/quickstart-poc1.md): Install the host toolchain, cross-compile `ipisd` and `oquenad`, assemble a signed UKI + EROFS + `dm-verity` GPT image, boot QEMU/OVMF/`swtpm`, and execute authenticated `ibctl` calls.

## How-To Guides (Task-Oriented)

- [Day-2 Node Operations](./how-to/day2-node-operations.md): Contexts, fleet fan-out, `ibctl doctor`, `NodeConfig`, `SignedPolicyBundle`, M-of-N break-glass, TPM attestation quotes, LUKS2 escrow, `ResetNode`, streaming OTA, `sysext`, and interactive Debug PTY sessions.
- [Day-0, A/B Rollback, LUKS2 DR & ResetNode Runbooks](./how-to/day0-dr-and-reset-runbooks.md): Day-0 seed and Maintenance Mode bootstrap, `v0.2.0 <-> v0.3.0` A/B rollback and `tecus` migrations, offline `IBESC1\0` LUKS2 disaster recovery, and cryptographic `ResetNode` decommissioning.

- [Authorize Workload & Operator Calls with PQ-mTLS and Cedar](./how-to/cedar-spiffe-authorization.md): Issue SPIFFE X.509-SVID certificates, understand `oquenad`'s single-SAN extractor, and extend `default-deny.cedar`.
- [Build Reproducible Signed UKI + EROFS + dm-verity Images](./how-to/reproducible-uki-erofs-images.md): Run `monangar`'s deterministic kernel, EROFS, `dm-verity`, and rootless GPT assembly scripts.
- [Run Mutation Testing, LibFuzzer Targets & Quality Gates](./how-to/verification-mutation-and-fuzzing.md): Execute `cargo-mutants`, fuzz target checks, `cargo-llvm-cov`, `cargo-deny`, harness drift checks, and `uirapia`.
- [Connect External Orchestrators Without Coupling via Boasaba](./how-to/external-orchestrators-boasaba.md): Translate CRI / Nomad sandboxes fail-closed into `quatiara` RPCs without importing host runtime internals.
- [Prepare OSS Governance & Launch the Public Repositories](./how-to/open-source-release-and-governance.md): Run pre-publish Apache-2.0/OpenSSF checks, ordered `quatiara`-first GitHub launch via `bootstrap-github-repos.sh`, and verifiable SLSA/Cosign releases.

## Reference (Specification-Oriented)

- [CLI, PID 1 & All 7 System Cotes](./reference/cli-and-daemons.md): Exact flags, environment variables, `system-cotes.toml` schema, `ibitus-cotis-rt` / `tecus` constants, and exit invariants verified against source.
- [Quatiara Contracts, WIT World, Cedar Schema & Tecus WAL](./reference/contracts-quatiara.md): All 8 `.proto` files (7 gRPC services, 71 RPCs), `ibitus:cotis@0.1.0` WASI 0.3 world, Cedar entity schema (25 Actions, 5 roles, `immutable-forbid.cedar`), and `tecus` WAL v1 + bidirectional migrations.
- [Repository Topology & Old Tupi Taxonomy](./reference/taxonomy-and-repositories.md): Naming etymology across all 17 taxonomy entries and four-repository separation.
- [PoC Gates (PoC-1 to PoC-5) & Measured Status](./reference/poc-gates-and-status.md): Quantitative acceptance criteria and observed QEMU/KVM PoC-1 metrics.

## Explanation & Security (Understanding-Oriented)

- [Core Concepts & Systems Glossary](./explanation/concepts-and-glossary.md): Structured primer on Cotes, Zero-Root/Zero-Shell, Plan 9 namespaces without 9P, SPIFFE/ML-KEM/Cedar, Factotum TPM SRK sealing, `tecus` sagas, `dm-verity`, UKI, Framekernels, and quick-reference glossary.
- [Lifecycle, Trust Chain & Operations Model](./explanation/lifecycle-trust-and-operations-model.md): Consolidated "who signs what" trust matrix, storage/ephemerality and LUKS2 DR recovery, Day-0 to decommissioning lifecycle, networking model, `sysext` extensibility, and `ibitus.v0` to `ibitus.v1` + continuous docs policy.
- [Component Architecture: What Each Component Does](./explanation/components-deep-dive.md): Detailed responsibility map of all 11 `ibitus-os` crates, `quatiara`, `monangar`, `boasaba`, and planned `raicus`/`asoium` with runtime IPC, isolation, and A/B state diagrams.
- [Architecture Synthesis & Horizon 1 -> Horizon 2 Evolution](./explanation/architecture-and-two-horizons.md): How IbitusOS reconciles Aurae, Plan 9 private namespaces (without 9P lockstep overhead), and Multi-Tier execution.
- [Horizon 2: Rust Framekernel Evolution](./explanation/horizon-2-framekernel.md): Structural TCB ceiling of Linux, ground-truth `v0.2.0` crate coupling audit, incremental 4-step adoption path, and falsifiable Go/No-Go gates (**Planned Phase 4 Research**).
- [Empirical Precedents, Failure Modes & Benchmark Protocol](./explanation/benchmarks-and-precedents.md): Architectural lessons drawn from Aurae, Plan 9, Talos Linux (`#12822`), Bottlerocket, IncusOS, Oxide Helios/Omicron, and Layerbase microVM studies.
- [Phased Engineering Roadmap (Phases 0–4)](./explanation/roadmap.md): Deliverables, gate criteria, and risk mitigations from contract lock through Framekernel research.
- [Security Assurance Case](./security/assurance-case.md): Claims, architectural arguments, and test/mutation/telemetry evidence.
- [STRIDE Threat Model & Root-Elimination Controls](./security/threat-model.md): Trust boundaries, zero-root controls, `io_uring` confinement, and operational failure mitigations.
- [Architecture Decision Records (ADR-0001..ADR-0008)](./adr/README.md): Historical and structural decisions governing the four repositories, `v0.2.0` dynamic policy/debug contracts, and static documentation portal.
