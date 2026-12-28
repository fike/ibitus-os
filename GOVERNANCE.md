# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS (`ibitus-os`)** implements the compartmentalized Rust PID 1 (`ipisd`), all 6 shipped System Cotes (`oquenad`, `arond`, `ocad`, `pisand`, `maiand`, `pisasud`), shared runtime (`ibitus-cotis-rt`), planned L4 data-plane components (`asoium`, `raicus`), saga engine (`tecus`), and remote operator CLI (`ibctl`). It is governed in alignment with **The Apache Way** and **OpenSSF Best Practices**.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Open Source:** All workspace crates, eBPF modules, guest init tools, and documentation are licensed under the [Apache License, Version 2.0](./LICENSE).
2. **Compartmentalized PID 1:** `ipisd` runs synchronously on `rustix` without TLS stacks, protobuf parsers, or external network clients, isolating the node from control-plane leaks or crashes.
3. **Zero Ambient Authority & Zero Shell:** Neither `ibitus-os` daemons nor host images provide `/bin/sh`, `sshd`, `sudo`, or global `root`. All administration flows through `oquenad` over TLS 1.3 mTLS gated by `quatiara` Cedar policies.
4. **Memory-Safe First:** All user-space control-plane crates prohibit `unsafe` (`#![forbid(unsafe_code)]`, or minimal audited boundaries with `#![deny(unsafe_code)]` only where mandated by kernel FFI).

## 2. Governance Model & Roles

- **Users & Reporters:** Anyone opening bug reports or feature/RFC issues via [`.github/ISSUE_TEMPLATE/`](./.github/ISSUE_TEMPLATE/).
- **Contributors:** Anyone submitting a DCO-signed Pull Request passing all verification, coverage, supply-chain, and SAST gates.
- **Committers & Subsystem Stewards** *(merit-based)*: Regular contributors demonstrating strong security and systems engineering rigor.
- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on releases, security advisories, and architecture changes.

## 3. Contribution Integrity & Quality Gates

- **Developer Certificate of Origin (DCO):** Every commit MUST include a DCO sign-off (`git commit -s`).
- **Mandatory Quality Gates:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check`, `cargo llvm-cov --workspace --summary-only --fail-under-lines 80`, and `uirapia scan .`.

## 4. Security & Releases

- Releases follow [Semantic Versioning 2.0.0](https://semver.org/) and [`CHANGELOG.md`](./CHANGELOG.md).
- Security reports follow Coordinated Vulnerability Disclosure in [`SECURITY.md`](./SECURITY.md).
