# `ocad` — Multi-Tier Cotis Runtime & Debug PTY

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ocad` (*oka* — "house") enforces fail-closed workload policy, unsafe-free Tier 1 isolation, and TTL-bounded Debug Cotis sessions (`#![forbid(unsafe_code)]`). Includes companion probe binary `ibitus-cotis-probe`.

- **Key entrypoints:** `src/server.rs`, `src/policy.rs`, `src/trampoline.rs`, `src/bin/ibitus-cotis-probe.rs`
- **Capabilities (`v0.2.0`):** Ed25519 `trust_attestation`, 2-stage Tier 1 trampoline (6 namespaces, `pivot_root`, `51`-syscall `x86_64` `seccompiler` BPF filter), and isolated `pivot_root` Debug PTY (`1..=900 s`, exit `124` on TTL).
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p ocad --locked
```
