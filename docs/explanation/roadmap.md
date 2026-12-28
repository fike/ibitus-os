# Phased Engineering Roadmap (Phases 0–4)

<!-- SPDX-License-Identifier: Apache-2.0 -->

| Phase | Core Objective | Concrete Technical Deliverables | Exit Gate & Current Status |
| :--- | :--- | :--- | :--- |
| **Phase 0: Contracts & Reproducible Build** | Lock node APIs, threat boundaries & image factory | `quatiara` (7 `.proto` services, WIT `ibitus:cotis@0.1.0`, Cedar default-deny + `immutable-forbid`, ADRs `0001–0008`), `boasaba` tier mapper + mTLS `BoasabaClient`, `monangar` 8 GiB EROFS + `dm-verity` + signed `systemd-boot`/UKI + `sysext` | **DONE (`v0.2.0`)** — `quatiara 96.16%` cov (`161/172` mutants), `boasaba 93.43%` cov (`181/221` mutants). |
| **Phase 1: Immutable Substrate & `ipisd`** | Bootable zero-shell OS & PQ-mTLS gateway | Hardened Linux `6.12.121` KSPP (`lockdown=integrity`, `io_uring_disabled=2`), synchronous `ipisd` PID 1 (Day-0, LUKS2 TPM2 unseal, watchdog), `oquenad` PQ-mTLS (`NodeConfig`, `SignedPolicyBundle`, break-glass, `ResetNode`), `tecus` migrations, `pisasud` streaming OTA/Cosign/`sysext`/3-fail UEFI rollback, `ibctl` (`doctor`, contexts, `apply`/`diff`), QEMU PoC-1 (`5.723 s` / `1.28 MiB`) & Dogfood (`5.475 s` / `1.39 MiB`) | **DONE (`v0.2.0`)** · *Remaining:* full remote TUF metadata repo & 24 h soak test. |
| **Phase 2: HA Identity & eBPF/L4 Data Plane** | Eliminate static secrets & enable mesh networking | **PoC-2 & PoC-4:** `arond` (`/dev/tpmrm0` CRB, `ntpd-rs` NTS gate, quotes, auto SVID rotation & `ibitus-cotis-rt` `SO_PEERCRED` **shipped in `v0.2.0`**; **Planned:** dual-SPIRE HA server cluster), `pisand` (live WireGuard Generic Netlink + DHCPv4/SLAAC/DNS **shipped in `v0.2.0`**; **Planned:** eBPF loader), `raicus` (`aya` `sockmap`/`connect*`), `asoium` L4 mTLS proxy | **`v0.2.0` Core Shipped; HA SPIRE & eBPF Planned** |
| **Phase 3: Multi-Tier Engine & Zero-SSH Obs** | Full production workloads & remote API debugging | **PoC-3 & PoC-5:** `ocad` (Tier 1 51-syscall seccomp-BPF, Ed25519 attestation & interactive Debug PTY `pivot_root` **shipped in `v0.2.0`**; **Planned:** `youki`, Firecracker, Cloud Hypervisor, Wasmtime WASI 0.3, `ocad-guest`), `maiand` (`pstore`/hardware/`WatchEvents`/OpenMetrics/OTLP/`ustar` **shipped in `v0.2.0`**; **Planned:** KRSI/USDT eBPF probes), live `boasaba` verified | **Tier 1 & Zero-SSH Shipped; VMMs/WASI/KRSI Planned** |
| **Phase 4: Fleet Scale, Audit & Framekernel** | External audit, TEEs & Horizon 2 evaluation | External security review, AMD SEV-SNP / Intel TDX attestation integration, experimental `ipisd` + `oquenad` + Tier 1 evaluation on Rust Framekernel ([Horizon 2 guide](./horizon-2-framekernel.md)) | **Planned (Additive Horizon 2)** |

## Next Steps

- [PoC Gates & Measured Status](../reference/poc-gates-and-status.md)
- [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md)
- [Component Architecture](./components-deep-dive.md)
