# Security Assurance Case

<!-- SPDX-License-Identifier: Apache-2.0 -->

This assurance case maps top-level security claims for **IbitusOS** to concrete code boundaries, static checks, mutation testing, and runtime evidence.

| Security Claim | Architectural & Compiler Controls | Observed Verification Evidence |
| :--- | :--- | :--- |
| **Zero host interactive shell, SSH, or SUID surface** | `monangar/scripts/build-erofs-verity.sh` scans for `/6000` permissions, private keys, and forbidden binaries (`/bin/sh`, `sshd`, `sudo`, `/etc/passwd`) pre-pack; `ipisd::manifest` and `ocad::policy` forbid executing shells | Live PoC-1 & Dogfood EROFS rootfs contain only signed OS daemons, public certs, and `/usr/lib/ibitus/system-cotes.toml` (private keys live exclusively on `/var/lib/ibitus`); unit tests reject shell manifests and shell `CotisSpec`s |
| **Memory-safe control-plane crates (`unsafe`-free)** | `#![forbid(unsafe_code)]` across `quatiara`, all 11 `ibitus-os` workspace crates (`tecus`, `ibitus-cotis-rt`, `ibitus-tpm2-wire`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`), and `boasaba` | Enforced cleanly under `cargo clippy --workspace --all-targets -- -D warnings` |
| **PID 1 fault and memory-leak containment** | `ipisd` holds zero async executors, zero TLS stacks, zero Protobuf parsers; bounded 256-event ring buffer; all 6 System Cotes capped under `/sys/fs/cgroup/system/<name>` | Live PoC-1 (`1.28 MiB`) & 6-Cotis Dogfood (`1.39 MiB`) VM runs; `1,000` forced `oquenad` restarts leave peer Cotes intact |
| **Mandatory post-quantum TLS 1.3 mTLS + Cedar PEP** | `oquenad::tls` configures `rustls` `aws_lc_rs` PQ TLS 1.3 + `WebPkiClientVerifier`; rejects plaintext probes and missing/multi `spiffe://` SANs; `PolicyEvaluator` enforces Cedar default-deny | Plaintext TCP/UDS probes rejected; untrusted SPIFFE ID denied in both integration tests and live QEMU VM (`Code::PermissionDenied`); 100 hot cert rotations clean |
| **Immutable rootfs integrity at block layer** | Hardened Linux `6.12.121` (`CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y`, `CONFIG_DM_VERITY=y`, `CONFIG_EROFS_FS=y`) boots read-only `/dev/dm-0` via signed UKI `.cmdline` `dm-mod.create` | `veritysetup verify` succeeds pre-disk; live `oquenad` probes `/proc/self/mountinfo` + `/sys/block/dm-0/ro` reporting `dm_verity_enforced = true` |
| **Mutation & supply-chain resistance** | Locked `Cargo.lock`, `cargo deny check`, `cargo-mutants`, `uirapia` SAST/Secrets/Agentic scan, SLSA provenance & keyless Cosign | `v0.2.0` coverage: `quatiara 96.16%`, `boasaba 93.43%`, `ibitus-os 82.71%`; `cargo-mutants`: `ocad/src/policy.rs` `86/86`, `quatiara` `161/172`, `boasaba` `181/221`, `tecus` `123/179`; `0` findings in `uirapia scan .` across all 4 repos |
| **`v0.2.0` boot, attestation & OTA hardening** | Signed Day-0 Ed25519 seed, `ntpd-rs` NTS clock gate, TPM2 LUKS2 unseal/`IBESC1\0` escrow/`ResetNode`, TPM 2.0 quotes + offline verifier, Cosign keyless Fulcio/Rekor, detached-verity `sysext`, `immutable-forbid.cedar` + M-of-N break-glass, 3-fail UEFI rollback | Verified by live `run-v020-substrate-e2e.sh` (`28.662 s` 3-fail rollback), `run-sysext-e2e.sh` (Merkle parity + 1-byte tamper reject), and `run-dogfood-e2e.sh` (encrypted `TPM2_Unseal` post-reboot) |

## Honest Caveats & Open Assurance Items

- **Support bundle redaction limits (`maiand`):** Pattern-based cursor-safe redaction scrubs known credential formats (PEM keys, bearer tokens, env secrets), but operators should still review custom application logs before external sharing; `--no-sanitize` requires `InspectExportUnsanitized` **and** `SO_PEERCRED` matching `oquenad`'s gateway UID.
- **Open PoC-1 soak criteria:** Long-duration soak tests (`100,000` sequential RPC calls and `24 h` sustained TLS stability) remain pending hardware validation — see [PoC Gates & Verification Status](../reference/poc-gates-and-status.md).
- **Lab vs. production posture:** Minimal PoC-1 and `ext4` Dogfood runs omit `ntpd-rs` or LUKS2 encryption where explicitly noted; strict production readiness requires passing all 7 checks in `ibctl doctor`.

## Next Steps

- [STRIDE Threat Model](./threat-model.md)
- [Verification, Mutation & Fuzzing](../how-to/verification-mutation-and-fuzzing.md)
- [Core Concepts & Glossary](../explanation/concepts-and-glossary.md)
