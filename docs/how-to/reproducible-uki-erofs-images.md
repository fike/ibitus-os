# How to Build Reproducible UKI, EROFS & dm-verity Images

<!-- SPDX-License-Identifier: Apache-2.0 -->

`monangar` (the IbitusOS image factory) constructs deterministic, bootable disk images and signed OS extensions without requiring `sudo`, loopback block devices, interactive shells, or desktop/sound drivers. Prerequisite tools are listed in [Quickstart: PoC-1](../tutorials/quickstart-poc1.md).

![IbitusOS Measured Immutable Boot Chain and 8 GiB GPT A/B Layout](../assets/boot-chain-immutable-ab.svg)

## 1. Hardened Linux 6.12+ KSPP Kernel & `ntpd-rs`

`monangar/kernel/linux-6.12-kspp.config` applies Kernel Self Protection Project defaults on top of `x86_64_defconfig` via `scripts/build-kernel.sh` (with optional signed kernel modules via `linux-6.12-kspp-signed-modules.config`):

- **Early Boot & Integrity:** `CONFIG_EFI_STUB=y`, `CONFIG_DEVTMPFS_MOUNT=y`, `CONFIG_EROFS_FS=y`, `CONFIG_EROFS_FS_ZIP_ZSTD=y`, `CONFIG_DM_INIT=y`, `CONFIG_DM_VERITY=y`, `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y`.
- **Cgroup v2, Hardware Telemetry & Encryption (`v0.2.0`):** Disables legacy cgroup v1 symbols (`CONFIG_MEMCG_V1`, `CONFIG_CPUSETS_V1`, `CONFIG_CGROUP_CPUACCT`, `CONFIG_CGROUP_DEBUG`, `CONFIG_CGROUP_DEVICE`, `CONFIG_CGROUP_NET_CLASSID`, `CONFIG_NET_CLS_CGROUP`, `CONFIG_CGROUP_NET_PRIO` unset + `cgroup_no_v1=all` on cmdline), enables `CONFIG_CGROUPS=y`, `CONFIG_CGROUP_SCHED=y`, `CONFIG_FAIR_GROUP_SCHED=y`, `CONFIG_MEMCG=y`, `CONFIG_BLK_CGROUP=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_BPF_LSM=y`, `CONFIG_SECCOMP_FILTER=y`, plus `pstore`, hardware watchdog, EDAC, DMI sysfs, and LUKS2/TPM crypto support.
- **Attack-Surface Removal:** Explicitly unsets `CONFIG_DRM`, `CONFIG_SOUND`, `CONFIG_SND`, `CONFIG_BT`, `CONFIG_WLAN`, `CONFIG_WIRELESS`, `CONFIG_FB`, and `CONFIG_VT`.
- **Time Sync (`scripts/build-ntpd-rs.sh`):** Verifies pinned `ntpd-rs 1.9.0` SHA-256 and cross-compiles static-pie `musl` `ntp-daemon` and `ntp-ctl` (NTS enabled) for the `arond` clock gate.

## 2. Deterministic EROFS & `dm-verity` Tree

`scripts/build-erofs-verity.sh` enforces zero SUID/SGID binaries and rejects forbidden shell/privilege files (`/bin/sh`, `/bin/bash`, `/usr/sbin/sshd`, `/usr/bin/sudo`, `/etc/passwd`) before generating fixed-epoch filesystem and hash images:

```bash
./scripts/build-erofs-verity.sh --rootfs-dir out/rootfs --out-dir out
```

Key flags applied internally:

- `mkfs.erofs -z zstd --all-root -T "${SOURCE_DATE_EPOCH}" -U "${ROOTFS_UUID}"`
- `veritysetup format --data-block-size=4096 --hash-block-size=4096 --hash=sha256 --uuid="${ROOTFS_UUID}" --salt="${VERITY_SALT}"`
- Immediate verification with `veritysetup verify` and emission of `out/ibitus-rootfs.verity.env` (`DATA_BLOCKS`, `NUM_SECTORS`, `ROOT_HASH`, `SALT`, `HASH_START_BLOCK=1`).

## 3. Signed UKI and Rootless GPT A/B Assembly

`scripts/build-uki-disk.sh` composes an immutable `.cmdline` from `kernel/cmdline.txt` plus `init=/usr/libexec/ibitus/ipisd` and a **`PARTUUID`-pinned** `dm-mod.waitfor=PARTUUID=...,PARTUUID=...` + `dm-mod.create="verity-root,,,ro, 0 ${NUM_SECTORS} verity 1 PARTUUID=... PARTUUID=... 4096 4096 ${DATA_BLOCKS} 1 sha256 ${ROOT_HASH} ${SALT} 1 restart_on_corruption"` table:

```bash
./scripts/build-uki-disk.sh \
  --kernel cache/vmlinuz-6.12.121-ibitus \
  --erofs out/ibitus-rootfs.erofs \
  --verity out/ibitus-rootfs.verity \
  --verity-env out/ibitus-rootfs.verity.env \
  --uefi-key /usr/share/ovmf/PkKek-1-snakeoil.key \
  --uefi-cert /usr/share/ovmf/PkKek-1-snakeoil.pem \
  --format-state \
  --state-seed-dir out/state-seed \
  --out-dir out
```

The script invokes `/usr/bin/python3 /usr/bin/ukify` (preventing virtualenv/pyenv `pefile` shadowing), deterministically signs `systemd-boot` and Slot A/B UKIs with `sbsign` / `sbverify` (with optional `--day0-seed`, `--slot-b-tries`, and `--luks-keyfile`), asserts via `ukify inspect` that `dm-mod.create` kept its quotes intact, partitions an **8 GiB** sparse file (`ESP` 512 MiB, `root-a` 2 GiB, `verity-a` 64 MiB, `root-b` 2 GiB, `verity-b` 64 MiB, `state` ~3.37 GiB), builds a rootless FAT32 ESP with `mkfs.vfat` + `mcopy`, and writes partition payloads directly via `dd conv=notrunc seek=`.

> **Build defaults to know:**
> - `--extra-cmdline` defaults to the QEMU SLIRP address (`ip=10.0.2.15::10.0.2.2:255.255.255.0:ibitus-poc1:eth0:off`); override it for bare-metal or bridged LAN deployments.
> - `--luks-keyfile` uses `--pbkdf pbkdf2 --pbkdf-force-iterations 1000` inside the offline builder for deterministic CI/test KDF speed; production nodes should re-enroll TPM2-sealed keyslots with stronger KDF parameters.
> - `--format-state` initializes `/dev/vda6` as `ext4` (`--state-seed-dir` pre-populates files such as `pisasu/slots.json` or public configs without root loopback mounts).

## 4. Authoring & Mounting a Custom Signed `sysext` Extension (`v0.2.0`)

Build reproducible read-only `/usr` extensions with Ed25519 `ibitus-sysext-v1` signatures, CMS-verified `.ko`/`.ko.zst` modules (`--kernel-cert`, mandatory whenever any `.ko*` file is present), and strict `dm-verity` v1 superblock/Merkle root parity with `pisasud`:

> **Prerequisite:** `monangar/scripts/build-sysext.sh` requires **Python 3.14** (stdlib `compression.zstd`) for deterministic module inspection/compression.

```bash
# 1. Stage read-only files under /usr (zero shells, zero SUID/SGID, non-executable firmware)
mkdir -p out/sysext-src/usr/bin
cp /path/to/my-tool out/sysext-src/usr/bin/my-tool

# 2. Generate an Ed25519 signing key outside the repo (never commit private keys)
openssl genpkey -algorithm ED25519 -out /tmp/sysext-ed25519.pem

# 3. Pack & sign deterministically (emits 7 files in out/sysext/)
./scripts/build-sysext.sh \
  --name net-tools \
  --version 1.0.0 \
  --src-dir out/sysext-src \
  --signing-key /tmp/sysext-ed25519.pem \
  --key-id ibitus-sysext-1 \
  --out-dir out/sysext
# Pass --kernel-cert /path/to/kernel-signing-cert.pem if shipping .ko / .ko.zst modules
```

`build-sysext.sh` emits **7 artifacts** per extension: `<name>.erofs`, `<name>.verity`, `<name>.roothash`, `<name>.verity.env`, `<name>.sig`, `<name>.raw.sig`, and `<name>.manifest.json`. Configure `pisasud` with `--sysext-root` and `--sysext-trust-anchors`, then mount via `ibctl`:

```bash
ibctl pisasu sysext mount \
  --name net-tools \
  --image /var/lib/ibitus/sysext/net-tools.erofs \
  --verity-hash "$(cat out/sysext/net-tools.roothash)" \
  --signature /var/lib/ibitus/sysext/net-tools.sig

./scripts/run-sysext-e2e.sh         # Pre-pack negative audits, reproducibility & live QEMU mount/tamper test
./scripts/run-v020-substrate-e2e.sh # ntpd-rs, Day-0 seed, watchdog, LUKS2 & 3-fail UEFI rollback (28.662 s)
```

> **Important bootstrap detail (`ipisd` mounts):** `ipisd` reads `/usr/lib/ibitus/system-cotes.toml` (falling back to `/etc/ibitus/system-cotes.toml`) and keeps **`/etc` immutable on the read-only rootfs** (it does **not** mount writable `tmpfs` over `/etc`). Only **public** certificates (`ca.pem`, `server.pem`) live in immutable EROFS under `/usr/lib/ibitus/certs/`; private keys never enter EROFS and reside exclusively on persistent `/var/lib/ibitus` (`ext4` or TPM2-sealed LUKS2), alongside durable `tecus` WAL logs under `/var/lib/ibitus/tecus/`.
