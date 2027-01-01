<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Summarize the change concisely (`tecus`, `ibitus-cotis-rt`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`, or `ebpf/raicus`).
- Confirm whether a `quatiara` contract/ADR update precedes this PR.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] Each commit is an atomic logical change that builds and passes tests independently
- [ ] `./scripts/verify.sh --strict` passes (SPDX, `shellcheck`, `actionlint`, harness parity, `fmt`, `clippy`, `fuzz-clippy`, `cargo-nextest`/`cargo test`, `rustdoc`, `cargo deny`, site build, and `uirapia scan .`)
- [ ] Line coverage (`>= 80%`) passes locally
- [ ] `ipisd` remains synchronous (zero `tokio`/TLS/protobuf dependencies)
