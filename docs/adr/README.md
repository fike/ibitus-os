# Architectural Decision Records (ADRs)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Canonical architecture decisions `ADR-0001` through `ADR-0008` are maintained in [`quatiara`](https://github.com/fike/quatiara/tree/main/docs/adr). `ADR-0007` is also mirrored locally below so the `mdBook` portal documents website and Diátaxis governance alongside the codebase.

| ID | Title | Scope | Canonical Location |
| :--- | :--- | :--- | :--- |
| **ADR-0001** | Hybrid Four-Repository Topology | Physical separation of `quatiara`, `ibitus-os`, `monangar`, and `boasaba` (*Principle of Least Awareness*) | [`quatiara` ADR-0001](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0001-hybrid-four-repo-topology.md) |
| **ADR-0002** | Day-0 Seed Bootstrap and `ntpd-rs` Pre-Attestation Gate | TPM 2.0 Bottom Turtle keys (`a.pem`/`b.pem`) and fail-closed time sync before SVID minting | [`quatiara` ADR-0002](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0002-day0-bootstrap-and-ntpd-rs-time-gate.md) |
| **ADR-0003** | Minimal Synchronous `ipisd` Event Loop and Cgroup v2 `init.scope` Leaf | Zero async/TLS in PID 1; leaf migration prior to `+cpu +memory +io +pids` delegation | [`quatiara` ADR-0003](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0003-minimal-ipisd-event-loop-and-cgroupv2-leaf.md) |
| **ADR-0004** | Cedar Policy Enforcement Point in `oquenad` and `arond` Factotum Custody | Separation of UDS `SO_PEERCRED` attestation from remote mTLS RPC evaluation | [`quatiara` ADR-0004](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0004-cedar-pep-and-arond-factotum-boundary.md) |
| **ADR-0005** | Encrypted State Partition, Storage Contract, and `tecus` Durable WAL | Schema-versioned JSONL WAL with `sync_data()`, torn-tail recovery, and compensation undo | [`quatiara` ADR-0005](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0005-encrypted-state-partition-storage-and-tecus-wal.md) |
| **ADR-0006** | MicroVM Guest Init Agent and Snapshot Integrity Guardrails | Mandatory `Writeback`+ durability, monotonic clock resync, and no post-crash snapshot reuse | [`quatiara` ADR-0006](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0006-microvm-guest-init-and-snapshot-safety.md) |
| **[ADR-0007](./ADR-0007-static-website-mdbook-and-tech-writer.md)** | Static Website, Zero-Duplication `mdBook` Portal, and Tech Writer Harness | Standards-based `site/`, custom-themed `/docs/`, zero-CDN JS, and synchronized multi-agent writer docs | Local & [`quatiara` ADR-0007](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0007-static-website-mdbook-and-tech-writer.md) |
| **ADR-0008** | `v0.2.0` Contracts, Dynamic Policy Bundles & Debug Sessions | `NodeConfig`, `SignedPolicyBundle`, `immutable-forbid.cedar`, M-of-N break-glass, `OpenDebugSession`, quotes, `sysext`, and `ResetNode` | [`quatiara` ADR-0008](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0008-v020-contracts-dynamic-policy-and-debug-sessions.md) |
