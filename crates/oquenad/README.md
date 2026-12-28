# `oquenad` — API Gateway & Cedar Policy Enforcement Point

<!-- SPDX-License-Identifier: Apache-2.0 -->

`oquenad` (*okena* — "door, gate") is the sole network-facing control-plane gateway (`#![forbid(unsafe_code)]`), enforcing mandatory PQ-TLS 1.3 mTLS and Cedar default-deny policies across all 7 `quatiara.v0` services.

- **Key entrypoints:** `src/cli.rs`, `src/node_config.rs`, `src/service.rs`, `src/tls.rs`, `src/auth.rs`
- **Capabilities (`v0.2.0`):** Hybrid ML-KEM (`--require-pq true`), `SIGHUP` + 1 s cert hot reload, single `spiffe://` SAN extraction, `SignedPolicyBundle` swaps, M-of-N `BreakGlassOverride` (`quorum >= 2`), `NodeConfig`, and `ResetNode`.
- **Docs:** [PQ-mTLS & Cedar Authorization](../../docs/how-to/cedar-spiffe-authorization.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p oquenad --locked
```
