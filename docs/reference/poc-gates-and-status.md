# PoC Gates (PoC-1 to PoC-5) & Measured Status

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS gates every major capability on falsifiable hypotheses (**H1–H5**) tested through five incremental Proofs of Concept defined in the architectural study and codified in `monangar/benchmarks/poc1-gate.toml`.

## Observed PoC-1 Measurements (Verified Hardware/QEMU Run)

Executed via `monangar/scripts/run-poc1-functional.sh` on Ubuntu `x86_64` with QEMU/KVM (`q35,smm=on,accel=kvm`), OVMF UEFI, and `swtpm` TPM 2.0 CRB:

![IbitusOS PoC-1 Empirical Gates](../assets/poc1-empirical-gates.svg)

| PoC-1 Criterion | Threshold Gate | Measured Result | Verification Mechanism | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Cold boot to PQ-mTLS RPC** | `< 10.0 s` | **`5.723 s`** (PoC-1) · **`5.475 s`** (Dogfood 6-Cotis) | Timed monotonic clock from QEMU launch until `ibctl node info` TLS 1.3 handshake + RPC reply | **PASS** |
| **`ipisd` PID 1 memory (`VmRSS`)** | `< 8.00 MiB` | **`1.28 MiB`** (PoC-1) · **`1.39 MiB`** (Dogfood 6-Cotis) | Live `/proc/1/status` read reported via `ibctl node health` (`ipisd_rss_bytes`) | **PASS** |
| **Hardened KSPP kernel substrate** | Linux `6.12+`, KSPP, zero DRM/SND/Cgroup v1 | **`6.12.121` (`x86_64`)** | Built from kernel.org SHA-256 verified tarball + verified `.config` & zero panics | **PASS** |
| **Read-only EROFS + `dm-verity`** | `dm_verity_enforced = true`, zero shells/SUID | **`true`** (`verity-root` `/dev/dm-0`) | `mountinfo` + `/sys/block/dm-0/{dev,ro,dm/name}` + `mkfs.erofs` pre-flight check | **PASS** |
| **TPM 2.0 CRB availability** | `tpm_ready = true` | **`true`** (`/dev/tpmrm0`) | Live `/dev/tpmrm0` probe inside `oquenad` | **PASS** |
| **Default-deny Cedar over mTLS** | Untrusted SPIFFE SAN denied | **`PermissionDenied`** | Live call with `spiffe://ibitus.internal/workload/untrusted` client cert | **PASS** |
| **Supervisor fault containment** | `1,000` forced `oquenad` restarts, bounded heap | **`1,000` restarts, `256` ring cap, `0` peer drops** | In-process `ipisd` supervisor unit test | **PASS** |
| **TLS hot cert rotation** | Zero failed handshakes across continuous rotation | **`100` consecutive rotations (`0` errors)** | `oquenad` integration test with atomic `ReloadableCertResolver` | **PASS** |
| **6-Cotis Dogfood + cross-reboot `ext4` + Tier 1 Cotis** | All 6 System Cotes live; persistent state across `ibctl node reboot`; Tier 1 execution & support bundle | **`6/6` Cotes, `tier1_pid=110`, `dogfood-vol` + `boot_confirmed=true` post-reboot** | `monangar/scripts/run-dogfood-e2e.sh` on `/dev/vda6` (`ext4`) + live `ibctl` suite | **PASS** |
| **100k RPC soak + 24 h TLS rotation + UEFI 3-fail TUF rollback** | 100,000 RPC soak + 24 h zero FD/heap growth; TUF A/B UEFI fallback | *(3-fail UEFI auto-fallback verified in `run-v020-substrate-e2e.sh`; `pisasud` durable `slots.json` + WAL active; remote TUF & 24 h soak open)* | `tecus` crash recovery, `pisasud` warm-reboot slots & `run-v020-substrate-e2e.sh` verified; extended soaks next | **In Progress** |

## Planned & Partially Exercised PoC-2 to PoC-5 Matrix

| ID | Target Component(s) | Hypotheses | Core Go / No-Go Gates | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PoC-2** | `arond` (`/dev/tpmrm0` + Factotum ES256 + clock gate live; dual-SPIRE HA & `SO_PEERCRED` Phase 2) | H2, H3 | Zero-SSH dual-SPIRE HA attestation (`0` handshake errors on Server A kill/wipe), `clock skew` fail-closed gate, UDS `SO_PEERCRED` vs mTLS benchmark | **Dogfood Local PASS · Dual-SPIRE HA Planned (Phase 2)** |
| **PoC-3** | `ocad` Multi-Tier (`trampoline.rs` Tier 1 active; `youki`, Firecracker, Cloud Hypervisor, Wasmtime Phase 3) | H1, POSIX Conciliation | Firecracker wake `< 100 ms` with `Writeback` disk cache + clock resync; Cloud Hypervisor `p99 < 25 ms` under contention; WASI 0.3 zero ambient filesystem access | **Tier 1 Dogfood PASS · VMMs & WASI Planned (Phase 3)** |
| **PoC-4** | `pisand` (`NETLINK_ROUTE` live) + `raicus` eBPF (`sockmap`/`sk_msg`) + `asoium` + WireGuard | H3, H4 | `>= 30%` local TCP latency drop via authorized intra-tenant `sockmap`; `<= 15%` p99 overhead on `asoium` at 3,200 RPS; `virtio-fs` DAX `> 10x` over 9P2000.L; `iceoryx2` `< 1 µs` | **`NETLINK_ROUTE` PASS · `raicus`/`asoium` Planned (Phase 2–3)** |
| **PoC-5** | `maiand` (`InspectService`, LSM JSONL, `ustar` bundle live) + `ibctl` + KRSI eBPF | H5 | Diagnose 3 injected faults in `< 5 min` without SSH; automatic Debug Cotis TTL expiry; `EPERM` + KRSI audit event on `io_uring_setup` escape attempt | **Inspect & Bundle PASS · KRSI eBPF Planned (Phase 3)** |
