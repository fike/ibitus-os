# PoC Gates (PoC-1 to PoC-5) & Measured Status

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS gates every major capability on falsifiable hypotheses (**H1–H5**) tested through five incremental Proofs of Concept defined in the architectural study and codified in `monangar/benchmarks/poc1-gate.toml`.

## Wave 8J Verification Snapshot (`v0.3.0` ready on `main`, pre-tag)

Latest bare-metal QEMU/KVM results collected on clean `main` (`quatiara@84abc15`, `ibitus-os@f4d2356`, `boasaba@79621ec`, `monangar@1159e53`) under the strict default `< 10.0 s` boot gate:

| Gate | Threshold | Wave 8J Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Strict prod cold boot** | `< 10.0 s` | **`3.042 s`** (`ipisd` RSS **`2.83 MiB`**, custom non-snakeoil Secure Boot, `IBTPMv3` LUKS2, deferred watchdog, `ibctl doctor --profile prod` **`7/7 PASS (0 WAIVED)`**, untrusted UKI rejected) | **PASS** |
| **PoC-1 & 7-Cotis Dogfood** | `< 10.0 s` / `< 8 MiB` | PoC-1 **`7.969 s`** / **`2.00 MiB`** · Dogfood **`7.644 s`** / **`2.48 MiB`** (`7/7` Cotes) | **PASS** |
| **Remaining 7 QEMU/KVM E2Es** | All green | `v020-substrate` (`20.379 s` fallback), `luks2` (`42 s`, `luks2 < watchdog < cotes`, `ResetNode` wipe), `maintenance` (`15 s`), `installer` (`27 s`), `kernel-caps` (`3049 ms`), `sysext --require-qemu` (`16 s`), `ab-dr` (`60 s`, `v0.2.0 <-> v0.3.0` + offline `IBESC1\0` DR) | **PASS** |
| **Release ISO (`--require-release-keys`)** | `11/11` + Boot 1/2 | `build-release-images.sh --tag v0.2.0 --offline --require-release-keys` + Boot 1 `COMPLETE` + Boot 2 (`swtpm` restarted, LUKS2 TPM-unseal + watchdog + 7 Cotes) | **PASS** |
| **PoC-1 Soak (`accelerated`)** | `100k` RPCs / `1k` restarts / `17,280` TLS | **`60,320 rps` (`0` err, `p99=459 µs`, `p99.9=842 µs`)** · **`1,000` restarts (`0` fail)** · **`17,280` TLS rotations (`0` err)** *(optional literal 24h burn-in deferred to `v0.4.0`)* | **PASS** |
| **Live `swtpm`, coverage & `critest`** | `>= 80%` lines | **`4/4` `live_swtpm`** · `ibitus-os` **`80.75%`** · `boasaba` **`87.59%`** · `quatiara` **`95.71%`** · `critest v1.32.0` Runtime info **`2/2`** *(unpinned pulls intentionally rejected)* · `30/30` Chrome 159 CDP (`maxCLS=0.0001`) · `0` `uirapia` findings | **PASS** |

## Historical `v0.2.0` Baseline Measurements (Reference)

Executed via `monangar/scripts/run-poc1-functional.sh` on Ubuntu `x86_64` with QEMU/KVM (`q35,smm=on,accel=kvm`), OVMF UEFI, and `swtpm` TPM 2.0 CRB:

![IbitusOS PoC-1 Empirical Gates](../assets/poc1-empirical-gates.svg)

| PoC-1 Criterion | Threshold Gate | Measured Result | Verification Mechanism | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Cold boot to PQ-mTLS RPC** | `< 10.0 s` | **`5.723 s`** (PoC-1) · **`5.475 s`** (Dogfood 6-Cotis) *(rerun: `5.488 s` / `5.555 s`)* | Timed monotonic clock from QEMU launch until `ibctl node info` TLS 1.3 handshake + RPC reply (see [phase breakdown](#understanding-boot-time-actual-vm-startup-vs-automated-test-timer)) | **PASS** |
| **`ipisd` PID 1 memory (`VmRSS`)** | `< 8.00 MiB` | **`1.28 MiB`** (PoC-1) · **`1.39 MiB`** (Dogfood 6-Cotis) *(rerun: `1.38–1.40 MiB`)* | Live `/proc/1/status` read reported via `ibctl node health` (`ipisd_rss_bytes`) | **PASS** |
| **Hardened KSPP kernel substrate** | Linux `6.12+`, KSPP, zero DRM/SND/Cgroup v1 | **`6.12.121` (`x86_64`)** | Built from kernel.org SHA-256 verified tarball + verified `.config` & zero panics | **PASS** |
| **Read-only EROFS + `dm-verity`** | `dm_verity_enforced = true`, zero shells/SUID | **`true`** (`verity-root` `/dev/dm-0`) | `mountinfo` + `/sys/block/dm-0/{dev,ro,dm/name}` + `mkfs.erofs` pre-flight check | **PASS** |
| **TPM 2.0 CRB availability** | `tpm_ready = true` | **`true`** (`/dev/tpmrm0`) | Live `/dev/tpmrm0` probe inside `oquenad` | **PASS** |
| **Default-deny Cedar over mTLS** | Untrusted SPIFFE SAN denied | **`PermissionDenied`** | Live call with `spiffe://ibitus.internal/workload/untrusted` client cert | **PASS** |
| **Supervisor fault containment** | `1,000` forced `oquenad` restarts, bounded heap | **`1,000` restarts, `256` ring cap, `0` peer drops** | In-process `ipisd` supervisor unit test | **PASS** |
| **TLS hot cert rotation** | Zero failed handshakes across continuous rotation | **`100` consecutive rotations (`0` errors)** | `oquenad` integration test with atomic `ReloadableCertResolver` | **PASS** |
| **6-Cotis Dogfood + cross-reboot `ext4` + Tier 1 Cotis** | All 6 System Cotes live; persistent state across `ibctl node reboot`; Tier 1 execution & support bundle | **`6/6` Cotes, `tier1_pid=110`, `dogfood-vol` + `boot_confirmed=true` post-reboot** | `monangar/scripts/run-dogfood-e2e.sh` on `/dev/vda6` (`ext4`) + live `ibctl` suite | **PASS** |
| **100k RPC soak + 24 h TLS rotation + UEFI 3-fail TUF rollback** | 100,000 RPC soak + 24 h zero FD/heap growth; TUF A/B UEFI fallback | *(3-fail UEFI auto-fallback verified at `21.448–28.662 s` in `run-v020-substrate-e2e.sh`; `run-sysext-e2e.sh --require-qemu` PASS; `pisasud` durable `slots.json` + WAL active; remote TUF repo & 24 h soak open)* | `tecus` migrations/snapshots, `pisasud` warm-reboot slots, `run-v020-substrate-e2e.sh` & `run-sysext-e2e.sh` verified | **In Progress** |

## Understanding Boot Time: Actual VM Startup vs. Automated Test Timer

If you are reading these numbers for the first time, it helps to separate **two different things**:

1. **How fast IbitusOS itself starts:** Once Linux mounts the verified root filesystem, `ipisd` (PID 1) launches all 6 System Cotes in under **`0.2 s`** (`0.182 s` measured from `ipisd: mounts ready` to `arond: ready`). On an idle host, a warm reboot back to all 6 System Cotes takes about **`2.3 s`**.
2. **What the automated test script reports (`~5.5 s`):** The PoC-1 and Dogfood scripts launch QEMU and immediately start polling `ibctl node info` from `t = 0`. Because QEMU's virtual port forwarding (`hostfwd`) accepts TCP connections *before* the guest finishes booting, the very first `ibctl` call waits out its default **`5.0 s` TLS handshake timeout** (`quatiara::transport::TransportTimeouts::default().tls_handshake`) before retrying and succeeding immediately.

That creates a **5-second staircase effect**: if the virtual machine finishes booting before `5 s`, the script reports `~5.5 s`; if a busy host pushes real VM boot slightly past `5 s` (for example `7.2 s`), the script catches a second `5 s` wait and reports `~10.7 s` — even though the VM itself still booted in under `10 s`.

| Host Load Regime | Early Kernel Init (`kvm_intel`) | Actual Guest Ready (`oquenad: ready`) | First Encrypted API Reply (No Retry Wait) | Polled Harness Timer (`run-*.sh`) | Key Observation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Idle (`load ~0.23`)** | `0.22–0.27 s` | Ready ~`3.5 s` before the first `5.0 s` timeout | — | **`5.488–5.723 s`** (`5.475–5.555 s` Dogfood) | Warm reboot to `6/6` Cotes: **`~2.3 s`** (`ipisd` `1.38 MiB` RSS) |
| **Light load (`load 0.48–1.24`)** | `3.67 s` *(probe)* | **`5.593–5.803 s`** | **`5.835 s`** | — | `ipisd: mounts ready` → `6/6` Cotes in **`0.18 s`** (`182 ms`, `1.40 MiB` RSS) |
| **Busy CI contention (`load 6.0–7.4`)** | `5.27–6.82 s` | **`7.238 s`** | **`7.502 s`** | **`10.710–10.793 s`** *(+5 s step)* | Concurrent `sumex-worker`/Kata VMs triggered a second `5.0 s` `hostfwd` retry |
| **Heavy burst (`load 10.80`)** | `4.48 s` | **`9.118 s`** (`arond`: `9.147 s`) | — | — | `dm-verity` + EROFS + `ext4` recovery finished in **`0.27 s`** — still **`< 10.0 s`** |

### Why `< 10.0 s` Remains the Right Acceptance Gate

- **It measures the full verified chain:** UEFI Secure Boot, `systemd-boot`, signed UKI, read-only `dm-verity` root (no initramfs), `ext4` state mount, TPM 2.0 readiness, all 6 System Cotes, and the first post-quantum mTLS + Cedar-checked API reply.
- **IbitusOS itself is not the bottleneck:** `ipisd` and all 6 System Cotes add under **`0.2 s`**, while firmware POST (`1.05–2.55 s`) and host-load-sensitive kernel startup dominate cold-boot time.
- **It leaves honest headroom for production:** Real servers add `LUKS2` TPM 2.0 unsealing, `ntpd-rs` NTS clock synchronization, and bare-metal firmware initialization.
- **It tolerates shared CI noise better than a razor-thin cap** — as long as readers check serial readiness (`oquenad: ready`) when diagnosing a `~10.7 s` jump under heavy CPU load.

## Post-Release `v0.2.0` End-to-End & Live Day-2 Verification

In addition to the release baseline above, a full post-release `v0.2.0` smoke verification across all four repositories (`quatiara` `22/22`, `boasaba` `10/10`, `monangar/image/verify-manifest.sh`, and freshly rebuilt `ibctl 0.2.0` + static-pie `musl` daemons) passed every live QEMU/KVM check:

- **All 4 official `monangar` QEMU/KVM E2E suites PASS:**
  - `run-poc1-functional.sh`: **`5.488 s`** idle boot, **`1.38 MiB`** `ipisd` RSS, Cedar default-deny, and 1-byte `root-a` `dm-verity` corruption aborting fail-closed.
  - `run-dogfood-e2e.sh`: **`5.555 s`** idle boot, **`1.38 MiB`** `ipisd` RSS, `6/6` non-root Cotes, `tier1_pid=112`, `lsm_denials=4`, cross-reboot `ext4` persistence, and offline `debugfs` TPM custody check (`jwt-signer.sealed` present, `jwt-signer.pkcs8` absent, `server.key` on state partition only).
  - `run-v020-substrate-e2e.sh`: **`21.448 s`** 3-fail UEFI rollback (`uefi_attempts=4`, `ibitus-slot-b+0-3.efi`, `verity_errors_logged=11`, `ntpd-rs 1.9.0`, rootless LUKS2 v2 `aes-xts-plain64`).
  - `run-sysext-e2e.sh --require-qemu`: **PASS (`14 s`)**, negative pre-pack audits, reproducibility, CMS `.ko`/`.ko.zst`, read-only EROFS + `dm-verity` mount, and 1-byte tamper fail-closed rejection.
- **10/10 live `v0.2.0` Day-2 operator checks PASS** (against the booted 6-Cotis Dogfood VM):
  1. `ibctl completions` (`bash`, `zsh`, `fish`).
  2. `ibctl context` (`0600` `contexts.toml`, active context) + `--nodes` bounded fan-out partial-failure reporting.
  3. `ibctl doctor`: returns **`4/7 PASS`** (`rc=1`) as expected on the non-LUKS/non-NTS Dogfood image (`mtls_node_info`, `node_health`, `pisasu_slot`, `system_cotes` PASS; `clock_readiness`, `aron_attestation` without `--svid-cert`, and `state_partition` fail closed).
  4. `ibctl node day0-status`: valid JSON (`seed_present: false` on Dogfood image).
  5. `ibctl aron quote`: live `swtpm` TPM 2.0 `ecdsa-p256-sha256` quote (PCRs 7, 11, 12) verified offline, `--expected-pcr` mismatch rejected, and booting the Dogfood disk without its paired `swtpm` state kept `arond` fail-closed.
  6. `ibctl inspect`: `hardware`, `telemetry-config`, `metrics --format openmetrics --raw` (50 `ibitus_*` lines + `# EOF`), and `watch --tail 25` capturing a live `CEDAR_DENIAL`.
  7. `ibctl pisasu sysext list` (`0` extensions registered).
  8. Declarative `NodeConfig`: `diff` (drift) → `apply --dry-run` (no mutation) → `apply` (saga committed, `smoke-v020-vol` created) → `diff` (`in_sync=true`).
  9. Negative `v0.2.0` guardrails: `storage escrow-key` refused `table` mode without `--out`, invalid `SignedPolicyBundle` rejected, and wrong `node reset --confirm-token` rejected with the node remaining healthy.
  10. `ibctl cotis debug`: attached ephemeral Debug Cotis (`dbg-smoke-probe-*`) to a Tier 1 Workload Cotis and cleaned up via `stop`/`free`.

## Planned & Partially Exercised PoC-2 to PoC-5 Matrix

| ID | Target Component(s) | Hypotheses | Core Go / No-Go Gates | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PoC-2** | `arond` (`/dev/tpmrm0` CRB, ECDH-encrypted HMAC unseal, `GetAttestationQuote`, `ntp-ctl` producer, auto SVID rotation & offline-expired re-enrollment live; dual-SPIRE HA `v0.4.0`) | H2, H3 | Zero-SSH dual-SPIRE HA attestation (`0` handshake errors on Server A kill/wipe), `clock skew` fail-closed gate, UDS `SO_PEERCRED` vs mTLS benchmark | **Local `v0.3.0` (pre-tag) PASS · Dual-SPIRE HA Planned (`v0.4.0`)** |
| **PoC-3** | `ocad` Multi-Tier (default-deny seccomp allowlist, Landlock W^X, `overlayfs`, Nested Cotes, `openat2` `ustar`, hardened `ExecCotis` & Debug PTY live; Firecracker, CH, Wasmtime `v0.4.0`) | H1, POSIX Conciliation | Firecracker wake `< 100 ms` with `Writeback` disk cache + clock resync; Cloud Hypervisor `p99 < 25 ms` under contention; WASI 0.3 zero ambient filesystem access | **Tier 1 W^X + Nested Cotes PASS · VMMs & WASI Planned (`v0.4.0`)** |
| **PoC-4** | `pisand` (`NETLINK_ROUTE`, LACP/VLAN/bridge/VRF with rollback, WireGuard, DHCPv4/SLAAC/DNS live) + `raicus` eBPF + `asoium` | H3, H4 | `>= 30%` local TCP latency drop via authorized intra-tenant `sockmap`; `<= 15%` p99 overhead on `asoium` at 3,200 RPS; `virtio-fs` DAX `> 10x` over 9P2000.L; `iceoryx2` `< 1 µs` | **`pisand` `v0.3.0` (pre-tag) PASS · `raicus`/`asoium` Planned (`v0.4.0`)** |
| **PoC-5** | `maiand` (`InspectService`, bounded `pstore`, Ed25519 `policy-bundle.json`, NVMe/EDAC/thermal, `WatchEvents`, OpenMetrics/OTLP, `ustar` bundles live) + Debug PTY + `raicus` KRSI eBPF | H5 | Diagnose 3 injected faults in `< 5 min` without SSH; automatic Debug Cotis TTL expiry; `EPERM` + KRSI audit event on `io_uring_setup` escape attempt | **Zero-SSH `v0.3.0` (pre-tag) PASS · KRSI eBPF Planned (`v0.4.0`)** |

## Next Steps

- [Phased Engineering Roadmap](../explanation/roadmap.md)
- [Empirical Precedents & Benchmark Protocol](../explanation/benchmarks-and-precedents.md)
- [Quickstart: PoC-1 in QEMU/KVM](../tutorials/quickstart-poc1.md)
