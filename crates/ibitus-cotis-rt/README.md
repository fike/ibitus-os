# `ibitus-cotis-rt` — Shared Hardened System Cotis Runtime

<!-- SPDX-License-Identifier: Apache-2.0 -->

`ibitus-cotis-rt` centralizes Unix Domain Socket hardening, kernel peer authentication, lifecycle shutdown, and bounded audit logging shared across all System Cotes (`#![forbid(unsafe_code)]`).

- **Key invariants:** `--socket-mode` `0600` (`0700` dir) or `0660` (`0750` dir), symlink refusal, `PeerAuthPolicy` (`SO_PEERCRED` UID + `/proc/<pid>/cgroup` boundary), `SIGTERM`/`SIGINT` graceful shutdown, and `4 MiB` `flock(2)` rotating JSONL logs.
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p ibitus-cotis-rt --locked
```
