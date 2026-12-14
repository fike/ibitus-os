# Security Assurance Case

<!-- SPDX-License-Identifier: Apache-2.0 -->

This assurance case maps top-level security claims for **IbitusOS** to concrete code boundaries, static checks, mutation testing, and runtime evidence.

| Security Claim | Architectural & Compiler Controls | Observed Verification Evidence |
| :--- | :--- | :--- |
| **Zero host interactive shell, SSH, or SUID surface** | `monangar/scripts/build-erofs-verity.sh` scans for `/6000` permissions and forbidden binaries (`/bin/sh`, `sshd`, `sudo`, `/etc/passwd`) pre-pack; `ipisd::manifest` and `ocad::policy` forbid executing shells | Live PoC-1 & Dogfood EROFS rootfs contain only signed OS daemons, certs, and `/etc/ibitus/system-cotes.toml`; unit tests reject shell manifests and shell `CotisSpec`s |
| **Memory-safe control-plane crates (`unsafe`-free)** | `#![forbid(unsafe_code)]` in `quatiara`, `tecus`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`, and `boasaba`; `#![deny(unsafe_code)]` in `ipisd` (only safe `rustix` wrappers) | Enforced cleanly under `cargo clippy --workspace --all-targets -- -D warnings` |
| **PID 1 fault and memory-leak containment** | `ipisd` holds zero async executors, zero TLS stacks, zero Protobuf parsers; bounded 256-event ring buffer; all 6 System Cotes capped under `/sys/fs/cgroup/system/<name>` | Live PoC-1 (`0.75 MiB`) & 6-Cotis Dogfood (`0.79 MiB`) VM runs; `1,000` forced `oquenad` restarts leave peer Cotes intact |
| **Mandatory post-quantum TLS 1.3 mTLS + Cedar PEP** | `oquenad::tls` configures `rustls` `aws_lc_rs` PQ TLS 1.3 + `WebPkiClientVerifier`; rejects plaintext probes and missing/multi `spiffe://` SANs; `PolicyEvaluator` enforces Cedar default-deny | Plaintext TCP/UDS probes rejected; untrusted SPIFFE ID denied in both integration tests and live QEMU VM (`Code::PermissionDenied`); 100 hot cert rotations clean |
| **Immutable rootfs integrity at block layer** | Hardened Linux `6.12.121` (`CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y`, `CONFIG_DM_VERITY=y`, `CONFIG_EROFS_FS=y`) boots read-only `/dev/dm-0` via signed UKI `.cmdline` `dm-mod.create` | `veritysetup verify` succeeds pre-disk; live `oquenad` probes `/proc/self/mountinfo` + `/sys/block/dm-0/ro` reporting `dm_verity_enforced = true` |
| **Mutation & supply-chain resistance** | Locked `Cargo.lock`, `cargo deny check`, `cargo-mutants` on core validation/crypto/state/WAL/redaction modules, `uirapia` SAST/Secrets/Agentic scan | `0` missed mutants across **`554`** tested targets (`quatiara` `43`, `boasaba` `22`, `tecus` `58`, `ipisd` `50`, `oquenad` `108`, `pisasud` `68`, `ocad` `49`, `pisand` `31`, `arond` `80`, `maiand` `45`); `0` findings in `uirapia scan .` across all 4 repos |
