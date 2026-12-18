# How to Build Reproducible UKI, EROFS & dm-verity Images

<!-- SPDX-License-Identifier: Apache-2.0 -->

`monangar` constructs IbitusOS disk images deterministically without requiring `sudo`, loopback block devices, interactive shells, or desktop/sound drivers.

![IbitusOS Measured Immutable Boot Chain and 5 GiB GPT A/B Layout](../assets/boot-chain-immutable-ab.svg)

## 1. Hardened Linux 6.12+ KSPP Kernel

`monangar/kernel/linux-6.12-kspp.config` applies Kernel Self Protection Project defaults on top of `x86_64_defconfig` via `scripts/build-kernel.sh`:

- **Early Boot & Integrity:** `CONFIG_EFI_STUB=y`, `CONFIG_DEVTMPFS_MOUNT=y`, `CONFIG_EROFS_FS=y`, `CONFIG_EROFS_FS_ZIP_ZSTD=y`, `CONFIG_DM_INIT=y`, `CONFIG_DM_VERITY=y`, `CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y`.
- **Cgroup v2 & Isolation:** `# CONFIG_CGROUP_V1 is not set`, `CONFIG_CGROUPS=y`, `CONFIG_CGROUP_SCHED=y`, `CONFIG_FAIR_GROUP_SCHED=y`, `CONFIG_MEMCG=y`, `CONFIG_BLK_CGROUP=y`, `CONFIG_CGROUP_PIDS=y`, `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_BPF_LSM=y`, `CONFIG_SECCOMP_FILTER=y`.
- **Attack-Surface Removal:** Explicitly unsets `CONFIG_DRM`, `CONFIG_SOUND`, `CONFIG_SND`, `CONFIG_BT`, `CONFIG_WLAN`, `CONFIG_WIRELESS`, `CONFIG_FB`, and `CONFIG_VT`.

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

`scripts/build-uki-disk.sh` composes an immutable `.cmdline` from `kernel/cmdline.txt` plus `init=/usr/libexec/ibitus/ipisd` and the exact `dm-mod.create="verity-root,,,ro, 0 ${NUM_SECTORS} verity 1 /dev/vda2 /dev/vda3 4096 4096 ${DATA_BLOCKS} 1 sha256 ${ROOT_HASH} ${SALT}"` table:

```bash
./scripts/build-uki-disk.sh \
  --kernel cache/vmlinuz-6.12.121-ibitus \
  --erofs out/ibitus-rootfs.erofs \
  --verity out/ibitus-rootfs.verity \
  --verity-env out/ibitus-rootfs.verity.env \
  --uefi-key out/poc1-pki/uefi-dev.key \
  --uefi-cert out/poc1-pki/uefi-dev.crt \
  --out-dir out
```

The script invokes `/usr/bin/python3 /usr/bin/ukify` (preventing virtualenv/pyenv `pefile` shadowing), signs and checks the PE binary with `sbsign` / `sbverify`, asserts via `ukify inspect` that `dm-mod.create` kept its quotes intact, partitions a 5 GiB sparse file (`ESP`, `root-a`, `verity-a`, `root-b`, `verity-b`, `state`), builds a rootless FAT32 ESP with `mkfs.vfat` + `mcopy`, and writes partition payloads directly via `dd conv=notrunc seek=`.

> **Important bootstrap detail (`ipisd` mounts):** `ipisd` reads `/etc/ibitus/system-cotes.toml` *before* mounting writable `tmpfs` over `/etc`. Place immutable runtime certificates under `/usr/lib/ibitus/certs/` (inside EROFS) and mutable WAL logs (e.g., `tecus`) under `/run/ibitus/tecus/` (`tmpfs`).
