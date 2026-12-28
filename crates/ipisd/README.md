# `ipisd` — Minimalist Synchronous PID 1 Supervisor

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ipisd` (*ypy* — "beginning, first") is IbitusOS's synchronous `rustix` PID 1 supervisor (`#![forbid(unsafe_code)]`), holding zero async runtimes, TLS stacks, or Protobuf parsers (`1.28–1.39 MiB` RSS).

- **Key entrypoints:** `src/cli.rs`, `src/bootstrap.rs`, `src/manifest.rs`, `src/cgroup.rs`, `src/day0.rs`
- **Capabilities (`v0.2.0`):** `init.scope` migration (`Kthread: 1` exempt), Day-0 Ed25519 seed verification, TPM2-sealed LUKS2 unlock, `/dev/watchdog`, 7 KSPP sysctls, and `--cotis-exec` 12-cap drop.
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p ipisd --locked
```
