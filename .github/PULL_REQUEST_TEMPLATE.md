<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the change concisely (`tecus`, `ibitus-cotis-rt`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`, or `ebpf/raicus`).
- Confirm whether a `quatiara` contract/ADR update precedes this PR.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked` and line coverage (`>= 80%`) pass locally
- [ ] `cargo deny check` and `uirapia scan .` report zero violations or findings
- [ ] `ipisd` remains synchronous (zero `tokio`/TLS/protobuf dependencies)
