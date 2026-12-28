# `ibctl` — Remote PQ-mTLS Operator CLI

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ibctl` replaces interactive SSH sessions and local shells with typed remote gRPC administration over post-quantum TLS 1.3 mTLS (`#![forbid(unsafe_code)]`).

- **Key entrypoints:** `src/main.rs`, `src/contexts.rs`, `src/doctor.rs`, `src/client.rs`
- **Capabilities (`v0.2.0`):** Saved `0600` `contexts.toml` profiles, `--nodes` fleet fan-out (`<= 64` nodes, concurrency `8`), 7-check `ibctl doctor`, `apply`/`diff`, `aron quote`, `escrow-key`, `sysext`, `reset`, and `completions`.
- **Docs:** [Day-2 Node Operations](../../docs/how-to/day2-node-operations.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p ibctl --locked
```
