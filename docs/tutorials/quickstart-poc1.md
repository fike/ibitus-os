# Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM

<!-- SPDX-License-Identifier: Apache-2.0 -->

This tutorial walks through running the complete Phase 1 / PoC-1 pipeline on an Ubuntu `x86_64` host: compiling a hardened Linux `6.12.121` kernel, building `static-pie` `musl` binaries of `ipisd` and `oquenad`, packing a deterministic zero-shell EROFS + `dm-verity` root filesystem inside a signed Unified Kernel Image (UKI), booting it under QEMU/KVM + OVMF UEFI + `swtpm` TPM 2.0, and executing authenticated `ibctl` calls over post-quantum TLS 1.3 mTLS.

![IbitusOS Measured Immutable Boot Chain and 8 GiB GPT A/B Layout](../assets/boot-chain-immutable-ab.svg)

> **New to IbitusOS?** Read [IbitusOS in 5 Minutes](./ibitusos-in-5-minutes.md) first if you only want the plain-English architecture. This tutorial builds Linux `6.12.121` from source (~10–15 min cold, cached afterward), uses ~10 GiB disk, and boots a live QEMU/KVM VM (**`x86_64` and `/dev/kvm` required**; there is no TCG fallback).

## Prerequisites

All four sibling repositories should sit under the same parent directory (`quatiara/`, `ibitus-os/`, `monangar/`, `boasaba/`), with `/dev/kvm` accessible and `rustup` installed:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  erofs-utils systemd-ukify systemd-boot-efi ovmf qemu-system-x86 \
  swtpm swtpm-tools mtools dosfstools cryptsetup-bin sbsigntool \
  gdisk fdisk bison flex libelf-dev libssl-dev bc zstd musl-tools \
  cmake python3-pefile protobuf-compiler
rustup target add x86_64-unknown-linux-musl
```

Verify every host dependency resolves cleanly:

```bash
cd monangar
./toolchain/check-host-deps.sh
./image/verify-manifest.sh
```

Expected check footer:

```text
==> Check complete (0 optional host tools delegated to container toolchain).
PASS: All kernel KSPP, cmdline, supply-chain pinning, A/B partition, GPT UUID, and rootfs manifest checks succeeded.
```

## Run the End-to-End PoC-1 Pipeline

Execute the orchestrator script inside `monangar/`:

```bash
./scripts/run-poc1-functional.sh
```

What the pipeline executes automatically:

1. **Kernel build (`scripts/build-kernel.sh`):** Downloads Linux `6.12.121` from `cdn.kernel.org`, verifies its PGP signature and SHA-256 digest against `sha256sums.asc`, merges `x86_64_defconfig` with `kernel/linux-6.12-kspp.config`, asserts critical KSPP flags (`CONFIG_DM_INIT=y`, `CONFIG_EROFS_FS=y`, `CONFIG_DM_VERITY=y`, `CONFIG_CGROUP_SCHED=y`, `# CONFIG_DRM is not set`, and disabled cgroup v1 symbols including `CONFIG_MEMCG_V1`, `CONFIG_CPUSETS_V1`, `CONFIG_CGROUP_CPUACCT` plus `cgroup_no_v1=all`), and builds `cache/vmlinuz-6.12.121-ibitus` (cached on subsequent runs).
2. **Static musl daemons + host CLI:** Builds `ipisd` and `oquenad` in `../ibitus-os` targeting `x86_64-unknown-linux-musl` (`CC_x86_64_unknown_linux_musl=musl-gcc`) so the guest rootfs needs zero dynamic shared libraries, and builds host `ibctl`.
3. **Ephemeral PKI + zero-shell staging:** Generates an ephemeral EC P-256 CA, `oquenad` server SVID, authorized operator SVID, and untrusted workload SVID under `out/poc1-pki/`, and signs UEFI artifacts with `/usr/share/ovmf/PkKek-1-snakeoil.{key,pem}` (override via `IBITUS_UEFI_KEY` / `IBITUS_UEFI_CERT`). Stages binaries, `/usr/lib/ibitus/certs/*`, `/usr/lib/ibitus/system-cotes.toml`, and empty mount directories (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/var`).
4. **EROFS + `dm-verity` + signed UKI + GPT A/B disk (`scripts/build-erofs-verity.sh`, `scripts/build-uki-disk.sh`):**
   - Verifies zero SUID/SGID bits, zero private keys, and zero forbidden shells (`/bin/sh`, `sshd`, `sudo`).
   - Creates deterministic `zstd` EROFS + SHA-256 `dm-verity` Merkle tree and embeds `PARTUUID`-pinned `dm-mod.waitfor` + `dm-mod.create="verity-root,... 1 restart_on_corruption"` in signed Slot A/B UKIs + `systemd-boot`.
   - Writes the 8 GiB GPT disk rootlessly into `out/ibitus-disk.img` (seeding `server.key` exclusively onto `state`, never inside EROFS; default manifest `/usr/lib/ibitus/system-cotes.toml`).
5. **QEMU/KVM + OVMF + `swtpm` boot + verification (`scripts/run-qemu-poc1.sh`):** Boots QEMU (`q35,smm=on,accel=kvm`), forwards host `127.0.0.1:17443` to guest `:7443`, polls `ibctl` over HTTPS PQ-mTLS, asserts PoC-1 gates, checks `pisasu confirm-boot`, verifies Cedar denies the untrusted SPIFFE ID, and inspects serial logs (`out/poc1-serial.log`).

## Observed Reference Output

A reference run measured on Linux `x86_64` produces output matching:

```text
PASS [PoC-1 JSON gates]: boot=5.723s (<10s), kernel=6.12.121, secure_boot_enabled=True, tpm_ready=True, dm_verity_enforced=True, ipisd_rss=1.28 MiB (<8 MiB), oquenad_pid=82, saga_id=01M9R8VDFQ19B5SFDN86WKM07G
PASS [PoC-1 negative authz]: untrusted SPIFFE ID denied -> ibctl error: gRPC error: code: 'The caller does not have permission to execute the specified operation', message: "SPIFFE principal 'spiffe://ibitus.internal/workload/untrusted' denied by Cedar policy"
PASS [PoC-1 negative dm-verity]: tampered root-a block aborted/restarted fail-closed without reaching userspace!
PASS [PoC-1 serial log]: clean PID 1 + efivarfs(ro) + oquenad boot with zero kernel panics.
PASS: Full PoC-1 end-to-end functional test succeeded!
```

> **How to read the `~5.5 s` boot timer:** Once Linux mounts the verified root filesystem, `ipisd` starts all 6 System Cotes in under **`0.2 s`** (idle warm reboot takes **`~2.3 s`**). The automated script starts polling `ibctl node info` at `t = 0` over QEMU's virtual port (`hostfwd`), which accepts TCP before the guest finishes booting—so the first attempt waits out `ibctl`'s default **`5.0 s` TLS handshake timeout** before retrying. On a busy host, actual boot crossing `5 s` (for example `7.2 s`) steps the reported timer up by `+5 s` to `~10.7 s` even though the VM itself booted in `< 10 s`. See the full breakdown in [PoC Gates & Measured Status](../reference/poc-gates-and-status.md#understanding-boot-time-actual-vm-startup-vs-automated-test-timer).

## Manual Inspection Inside Your Terminal

To keep a VM running interactively after building `out/ibitus-disk.img`, start QEMU with `run-qemu-poc1.sh` in one terminal:

```bash
cd monangar
./scripts/run-qemu-poc1.sh --disk out/ibitus-disk.img --allow-reboot
```

Then, in a second terminal, run `ibctl` with explicit mTLS flags pointing to the ephemeral test PKI:

```bash
../ibitus-os/target/release/ibctl \
  --endpoint https://127.0.0.1:17443 \
  --server-name localhost \
  --ca-cert out/poc1-pki/ca.pem \
  --client-cert out/poc1-pki/operator.pem \
  --client-key out/poc1-pki/operator.key \
  --output json node health
```

## Troubleshooting

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `no /dev/kvm` or permission error | Host lacks KVM acceleration or user lacks `kvm` group | Enable virtualization in BIOS/host and add user to `kvm` (`no TCG fallback`). |
| `Code::PermissionDenied` | Missing/multi `spiffe://` SAN or unpermitted Cedar role | Use `/role/operator/<name>` in the matching `trust_domain` (see [PQ-mTLS & Cedar](../how-to/cedar-spiffe-authorization.md)). |
| `STA_UNSYNC` / clock gate error | VM/host RTC unsynced or `ntpd-rs` missing | Start `ntpd-rs` NTS sync, or pass `--allow-unsynced-rtc` on offline lab VMs (`--require-nts` overrides it). |
| `Code::Unavailable` | Optional backend UDS flag unset on `oquenad` | Start `oquenad` with `--pisasud-uds` / `--arond-uds` / `--pisand-uds` / `--ocad-uds` / `--maiand-uds`. |
| `AssertionError: ... boot gate failed (~10.7s >= 10.0s)` | Busy host CPU/CI contention pushed real VM boot past `5 s` (e.g., `7.2 s`), triggering a second `5.0 s` `ibctl` TLS handshake retry over `hostfwd` | Re-run on an idle host, or check `oquenad: ready` in `out/poc1-serial.log` / `out/dogfood/dogfood-serial.log` (see [boot breakdown](../reference/poc-gates-and-status.md#understanding-boot-time-actual-vm-startup-vs-automated-test-timer)). |
| `ibctl doctor` exits `1` on dev VM | The Dogfood lab VM intentionally fails closed on `#3` (`clock_readiness`), `#4` (`aron_attestation`, since `--svid-cert` is unset), and `#5` (`state_partition`, `ext4` without LUKS2), passing **`4/7`** | Expected on minimal lab VMs; verify individual `ibctl node health` fields instead. |
| `IBITUS_*` env vars ignored | A pinned `--context`, `--nodes`, or `active_context` wins | Unset `active_context` or pass explicit CLI flags (`--endpoint`, `--ca-cert`, etc.). |
| `build-sysext.sh` zstd import error | Default `python3` is older than `3.14` | Run with Python `3.14` (provides stdlib `compression.zstd`). |

## Run the 6-Cotis Dogfood E2E Suite (Persistent `ext4` + Reboot)

To verify all six compartmentalized System Cotes (`oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`), `/dev/vda6` `ext4` state persistence, Tier 1 `ibitus-cotis-probe` execution, sanitized POSIX `ustar` support bundle extraction, and warm QEMU reboot via `ibctl node reboot`:

```bash
cd monangar
./scripts/run-dogfood-e2e.sh
```

A reference run boots cleanly in `5.475 s` (`< 10 s`), holds `ipisd` at `1.39 MiB` RSS (`< 8 MiB`), verifies `6/6` running System Cotes, and confirms `dogfood-vol` and `boot_confirmed = true` survive a warm QEMU reboot.

## Additional `v0.2.0` End-to-End Suites

```bash
cd monangar
./scripts/run-v020-substrate-e2e.sh      # ntpd-rs 1.9.0, Day-0 seed, watchdog, LUKS2 & 3-fail UEFI rollback (21.448–28.662 s)
./scripts/run-sysext-e2e.sh --require-qemu # Signed EROFS + detached dm-verity v1 sysext & CMS .ko verification
```

## Next Steps

- Try [Day-2 Node Operations (`v0.2.0`)](../how-to/day2-node-operations.md) for contexts, `NodeConfig`, attestation quotes, `sysext`, and Debug PTY sessions.
- Review [PQ-mTLS & Cedar Authorization](../how-to/cedar-spiffe-authorization.md) to see how `oquenad` extracts SPIFFE IDs and evaluates Cedar policies.
- Read [Architecture & Two-Horizon Evolution](../explanation/architecture-and-two-horizons.md) to understand why `ipisd` runs without async runtimes or TLS stacks.
