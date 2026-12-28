# `maiand` — Zero-SSH Observability & Forensics System Cotis

<!-- SPDX-License-Identifier: Apache-2.0 -->

`maiand` (*maîána* — "watcher, guard") serves typed read-only diagnostics, hardware health, event streams, and redacted support bundles without SSH (`#![forbid(unsafe_code)]`).

- **Key entrypoints:** `src/server.rs`, `src/bundle.rs`
- **Capabilities (`v0.2.0`):** `/proc` and cgroup v2 stats, `/dev/kmsg`, `pstore`/NVMe/EDAC/thermal telemetry, `WatchEvents`, PQ-mTLS OpenMetrics/OTLP export, and in-memory redacted POSIX `ustar` `.tar` bundles (`<= 32 MiB`).
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p maiand --locked
```
