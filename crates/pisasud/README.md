# `pisasud` — Atomic A/B OTA, `sysext` & Storage System Cotis

<!-- SPDX-License-Identifier: Apache-2.0 -->

`pisasud` (*pysasu* — "new") owns `PisasuService` and `StorageService` (`#![forbid(unsafe_code)]`), keeping updates, OS extensions, volumes, and recovery escrow crash-safe through `tecus` sagas.

- **Key entrypoints:** `src/server.rs`, `src/state.rs`
- **Capabilities (`v0.2.0`):** Streaming HTTP/file OTA, Cosign static/keyless OCI pulls, detached-verity `sysext` mounting (`ibitus-sysext-v1`), 3-fail UEFI A/B rollback reconciliation, persistent volumes, and `IBESC1\0` LUKS2 recovery escrow.
- **Docs:** [Day-2 Node Operations](../../docs/how-to/day2-node-operations.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p pisasud --locked
```
