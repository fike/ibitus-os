# STRIDE Threat Model & Root-Elimination Controls

<!-- SPDX-License-Identifier: Apache-2.0 -->

Canonical threat definitions live in `quatiara/docs/security/threat-model.md`. This reference summarizes the trust boundaries and active defense-in-depth mitigations applied across the host kernel, userspace Cotes, and external bridges.

![IbitusOS PQ-mTLS Gateway, Cedar Default-Deny Engine, and arond Factotum Custody](../assets/authz-mtls-cedar-arond.svg)

## Trust Boundaries

1. **Hardware & Boot Root (`UEFI` + `TPM 2.0` + `UKI`):** Signed `systemd-boot` + UKI embed an immutable `.cmdline` ignoring external bootloader overrides; sections measure into TPM PCR 11/12, and `/var/lib/ibitus` supports TPM 2.0-sealed LUKS2 encryption (`--require-luks2`), recovery key escrow (`IBESC1\0`), and `ResetNode` wipe (`v0.2.0`).
2. **PID 1 Supervisor (`ipisd`):** Synchronous `rustix` supervisor migrated into `init.scope` cgroup v2 leaf; verifies Day-0 Ed25519 seeds, feeds `/dev/watchdog`, exempts Linux kernel threads (`Kthread: 1`), and enforces `memory.max` and `pids.max` caps on every System Cotis.
3. **API Gateway (`oquenad`):** Exposes all remote/UDS RPCs behind PQ-TLS 1.3 mTLS and Cedar default-deny policies (`default-deny.cedar`) unconditionally merged with `immutable-forbid.cedar` (supporting Ed25519-signed `SignedPolicyBundle` hot-swaps and M-of-N `BreakGlassOverride` with `quorum >= 2`), logging transitions to crash-safe `tecus` WAL files.
4. **Workload & Debug Cotes:** Tiered isolation (active `ocad` 2-stage Tier 1 trampoline with Ed25519 `CotisTrustAttestationVerifier` and planned Phase 3 `youki` for trusted code only, KVM MicroVMs for untrusted/stateful/`io_uring` workloads, WASI 0.3 for zero-ambient-authority components) plus pinned Cedar `forbid` rules barring Debug Cotes (`AttachDebugCotis` & interactive `pivot_root` `OpenDebugSession` PTY) from System Cotes, host root, or `> 900 s` TTLs.

## Root-Elimination Matrix

| Threat / Attack Surface | Mandatory Control | Mechanism & Status |
| :--- | :--- | :--- |
| **UID 0 container escape to host** | User namespaces + zero SUID/SGID + `PR_SET_NO_NEW_PRIVS` | `monangar` rejects `/6000` bits at build time (**Active**); `ocad` enforces a 2-stage trampoline (6 namespaces + `pivot_root` + 51-syscall `seccomp-BPF` + `clone`/x32 block + `NoNewPrivs` + non-zero UID/GID + cgroup v2 caps) on Tier 1 containers (**Active `v0.2.0`**; `youki` rootless UserNS mapping **Phase 3**). |
| **`io_uring` kernel exploits** | `kernel.io_uring_disabled=2` + KVM isolation (`Tier 2`) | Enforced by `cmdline.txt` and `ipisd::bootstrap` (**Active**); `ocad::policy` and `boasaba::TierMapper` block `io_uring` from Tier 1 OCI & Tier 3 WASI (**Active**). |
| **Cgroup v1 `release_agent` escape** | Cgroup v1 options disabled (`CONFIG_MEMCG_V1`, `CONFIG_CPUSETS_V1`, `CONFIG_CGROUP_CPUACCT`, etc. unset) + `cgroup_no_v1=all` + `nsdelegate` | Verified in `linux-6.12-kspp.config`, `cmdline.txt`, and `ipisd::bootstrap` (**Active**). |
| **Host filesystem & kernel tampering** | EROFS + `dm-verity` (`ro`) + `lockdown=integrity` + immutable `/etc` + kernel `CONFIG_SECURITY_LANDLOCK=y` | Verified in live PoC-1 & Dogfood QEMU boots (**Active**; userspace Landlock ruleset enforcement in `ocad` Planned Phase 3 / `v0.3.0`). |
| **Unauthorized API callers / lateral movement** | Mandatory TLS 1.3 PQ-mTLS + strict single-URI `spiffe://` SAN + Cedar default-deny + `SO_PEERCRED` | Enforced by `oquenad` and `ibitus-cotis-rt` across TCP and UDS listeners (**Active `v0.2.0`**); encrypted HMAC `TPM2_Unseal`, `GetAttestationQuote`, `ntpd-rs` NTS clock gate, and auto SVID rotation active in `arond`, while dual-SPIRE HA server clusters remain **Phase 2**. |
| **Supply-chain / update & extension tampering** | Cosign keyless (Fulcio CA + Rekor SET), detached `dm-verity` v1 `sysext`, 3-fail UEFI rollback | Active in `pisasud` and `monangar` (`build-sysext.sh`, `run-sysext-e2e.sh`, `run-v020-substrate-e2e.sh`) (**Active `v0.2.0`**); full remote TUF metadata repo orchestration remains **Phase 2**. |
| **MicroVM silent data loss / snapshot clock freeze** | `DiskCacheMode::Writeback` floor + post-restore clock resync (`ADR-0006`) | Enforced fail-closed by `quatiara`, `ocad::policy`, and `boasaba::TierMapper` (**Active**); Firecracker/Cloud Hypervisor `ocad-guest` VMMs (**Phase 3**). |

## Vulnerability Disclosure

Report security issues confidentially following [`SECURITY.md`](https://github.com/fike/ibitus-os/blob/main/SECURITY.md) or GitHub Private Vulnerability Reporting.
