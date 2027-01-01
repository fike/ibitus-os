# Crate Engineering Rules (`crates/AGENTS.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Rules applying to all workspace crates under `crates/` in **ibitus-os**:

1. **Minimal Synchronous PID 1 (`crates/ipisd`):** Never add `tokio`, `tonic`, `rustls`, Protobuf parsers, or unbounded allocations to `ipisd`. Use `rustix` synchronous syscalls and fixed-capacity ring buffers (`MAX_EVENTS = 256`).
2. **Cgroup v2 No Internal Process Constraint:** Always migrate PID 1 into `init.scope/cgroup.procs` before writing controllers to `cgroup.subtree_control`.
3. **Post-Quantum TLS 1.3 mTLS + Cedar PEP (`crates/oquenad`, `crates/ibctl`):** Use `aws-lc-rs` (`TLS13` only), extract peer SPIFFE SAN URIs via `x509-parser`, and enforce `quatiara::policy::PolicyEvaluator` default-deny rules before serving RPCs.
4. **Zero Embedded Secrets or PEM Literals:** Synthesize test PKIs dynamically via `rcgen`; never commit static PEM certificates, private keys, or token literals.
5. **Durable Saga WAL (`crates/tecus`):** Flush versioned JSONL WAL records with `sync_data()`, heal uncommitted torn tails safely on open, and compensate steps in strict reverse order.
6. **Safety & Mutation Floors:** All 11 workspace crates (`tecus`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`) enforce `#![forbid(unsafe_code)]`; keep mutation floors clean on `tecus`, `ipisd` (`manifest.rs`, `cgroup.rs`), and `ocad` (`policy.rs`).
