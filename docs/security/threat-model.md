# STRIDE Threat Model & Root-Elimination Controls

<!-- SPDX-License-Identifier: Apache-2.0 -->

Canonical threat definitions live in [`quatiara/docs/security/threat-model.md`](https://github.com/fike/quatiara/blob/main/docs/security/threat-model.md). This reference summarizes the trust boundaries, network exposure, residual risks, and active defense-in-depth mitigations applied across the host kernel, userspace Cotes, and external bridges.

![IbitusOS Trust Chain, Separate Keyrings and Key Custody Boundaries](../assets/trust-chain-and-key-custody.svg)

## Network & Offline Boundary

IbitusOS nodes require zero cloud connectivity and emit zero telemetry beacons after boot.

![Network Exposure and Air-Gapped Offline Boundary](../assets/node-network-and-offline-boundary.svg)

| Channel | Direction | Default | Offline / Air-Gapped Equivalent |
| :--- | :--- | :--- | :--- |
| `oquenad` `:7443` / UDS | Inbound | Always on (PQ-mTLS) | Local UDS (`unix:///run/ibitus/oquenad.sock`) |
| `maiand` `/metrics` | Inbound | Disabled (`--openmetrics-listen`) | Pull on demand via `ibctl inspect metrics` |
| `arond` `/.well-known/jwks.json` | Inbound | Disabled (`--jwks-listen`) | Distribute public key offline / `ibctl aron bundle` |
| `ntpd-rs` NTS (`TCP/4460`, `UDP/123`) | Outbound | Required when `--require-nts` | `--allow-unsynced-rtc` (lab/VM only) |
| `pisasud` OTA / OCI pulls | Outbound | On operator RPC only | `file://` (`--ota-file-root`) + offline Fulcio/Rekor verification |
| `arond` ACME / `maiand` OTLP | Outbound | Disabled until configured | `unix://` local CA / pull-only telemetry |
| `pisand` DHCPv4 / SLAAC / DNS / WireGuard | Outbound | Opt-in per interface | Static CIDR / routes only |

## STRIDE Threat Mapping

| STRIDE Category | Primary Threat in IbitusOS | Mitigating Control |
| :--- | :--- | :--- |
| **Spoofing** | Forged operator, node, or workload identity | Single-SAN `spiffe://` PQ-TLS 1.3 mTLS, TPM 2.0 quotes, Ed25519 Day-0 & trust attestation |
| **Tampering** | Rootfs, OTA, policy bundle, or WAL modification | EROFS + `dm-verity`, `lockdown=integrity`, Cosign Fulcio/Rekor, Ed25519 bundles, CRC32C WAL |
| **Repudiation** | Unattributed emergency override or debug session | Single-use `ticket_id`, `audit_event_id`, `flock(2)` rotating JSONL, `tecus` ULID saga logs |
| **Information Disclosure** | Leaked private keys, secrets in support bundles, host `/proc` | Factotum TPM sealing (`arond`), `hidepid=invisible`, `maiand` redaction, `0600` files & key zeroization |
| **Denial of Service** | PID 1 OOM, unbounded RPC/TTY/bundle payloads | Synchronous `ipisd` (`1.28–1.39 MiB`), cgroup v2 caps, bounded `64 KiB`/`8 MiB`/`32 MiB` limits |
| **Elevation of Privilege** | Container escape to UID 0 or weakened Cedar policy | Zero SUID/shells, 2-stage Tier 1 trampoline, `immutable-forbid.cedar`, M-of-N break-glass (`quorum >= 2`) |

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

## Out of Scope & Residual Risks

To avoid false confidence, IbitusOS intentionally does **not** claim protection against the following in `v0.2.0`:

- **Physical host compromise or cold-boot attacks** without platform memory encryption (SME/SEV/TDX) and measured TPM 2.0 Secure Boot enabled in hardware firmware.
- **Compromised firmware / UEFI vendor signing keys** or malicious upstream hardware microcode.
- **Malicious M-of-N operator collusion:** Two or more compromised break-glass approver keys can still request bounded (`1..=900 s`) emergency overrides, though never bypassing `immutable-forbid.cedar`.
- **Untrusted/multi-tenant workloads placed on Tier 1 OCI:** Tier 1 relies on Linux namespaces + `seccomp-BPF` and is strictly for attested first-party workloads; hardware-isolated Tier 2 MicroVMs and Tier 3 WASI 0.3 land in Phase 3.
- **Side-channel attacks (Spectre/Meltdown/cache timing) and full eBPF KRSI monitoring**, which remain hardware-dependent or planned for Phase 3 (`raicus`).
- **Compromised upstream build toolchain** before reproducible multi-builder attestations and remote TUF orchestration (Phase 2).

## Vulnerability Disclosure

Report security issues confidentially following [`SECURITY.md`](https://github.com/fike/ibitus-os/blob/main/SECURITY.md) or GitHub Private Vulnerability Reporting.

## Next Steps

- [Security Assurance Case](./assurance-case.md)
- [PQ-mTLS & Cedar Authorization](../how-to/cedar-spiffe-authorization.md)
- [Day-2 Node Operations (`v0.2.0`)](../how-to/day2-node-operations.md)
