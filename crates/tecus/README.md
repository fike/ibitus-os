# `tecus` — Transactional Saga Engine & CRC32C WAL v1

<!-- SPDX-License-Identifier: Apache-2.0 -->

`tecus` (*teko* — "rule, conduct") executes multi-step mutations with reverse-order compensation and crash-safe persistence (`#![forbid(unsafe_code)]`).

- **Key invariants:** Sortable ULID `SagaId`, `SCHEMA_VERSION = 1` CRC32C-framed (Castagnoli) JSONL WAL flushed via `File::sync_data()`, `flock(2)`, and `O_NOFOLLOW`, torn-tail truncation (mid-file corruption fails closed), plus bidirectional `MigrationRegistry` (`N <-> N + 1`) and `StateSnapshotManifest`.
- **Docs:** [Quatiara Contracts & WAL](../../docs/reference/contracts-quatiara.md) · [Component Architecture](../../docs/explanation/components-deep-dive.md)

```bash
cargo test -p tecus --locked
```
