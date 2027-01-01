// SPDX-License-Identifier: Apache-2.0
//! Kernel `/proc`/`/sys` dm-verity, watchdog, Day-0 seed, and RSS telemetry probes.

use super::*;

/// How `NodeState` obtains kernel, hardware RoT, and PID 1 telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryMode {
    /// Deterministic synthetic baseline enabled only for tests or the `synthetic-telemetry` feature.
    #[cfg(any(test, feature = "synthetic-telemetry"))]
    Synthetic,
    /// Live inspection of `/proc`, `/sys`, and `/dev/tpmrm0` on a running IbitusOS node.
    Live,
}

pub(super) const MAX_WATCHDOG_STATUS_BYTES: usize = 16 * 1024;
pub(super) const MAX_WATCHDOG_STALENESS_MS: u64 = 30_000;
pub(super) const MAX_DAY0_STATUS_BYTES: usize = 64 * 1024;

/// Boot-immutable kernel and Root-of-Trust telemetry probed once per `NodeState` lifetime.
///
/// Caching `SecureBoot` avoids repeating synchronous UEFI Runtime Services `GetVariable`
/// (`efivarfs`) SMI/SMM firmware traps on every `GetNodeInfo` / `GetHealth` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BootImmutableTelemetry {
    pub kernel_release: String,
    pub secure_boot_enabled: bool,
}

impl BootImmutableTelemetry {
    pub(super) fn probe_from_sysroot(root: &Path) -> Self {
        let kernel_release = fs::read_to_string(root.join("proc/sys/kernel/osrelease"))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::OS.to_owned());

        let secure_boot_enabled = fs::read(
            root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
        )
        .ok()
        .is_some_and(|bytes| bytes.get(4) == Some(&1));

        Self {
            kernel_release,
            secure_boot_enabled,
        }
    }
}

pub(super) fn probe_tpm_ready(root: &Path) -> bool {
    fs::symlink_metadata(root.join("dev/tpmrm0"))
        .ok()
        .is_some_and(|meta| {
            let ft = meta.file_type();
            if root == Path::new("/") {
                ft.is_char_device()
            } else {
                ft.is_char_device() || ft.is_file()
            }
        })
}

#[derive(serde::Deserialize)]
pub(super) struct DiskWatchdogStatus {
    healthy: bool,
    last_pet_unix_ms: u64,
    #[serde(default)]
    disarmed: bool,
}

#[derive(serde::Deserialize)]
pub(super) struct DiskDay0SeedStatus {
    seed_present: bool,
    signature_verified: bool,
    #[serde(default)]
    source: String,
    #[serde(default)]
    signer_key_id: String,
    #[serde(default)]
    trust_domain: String,
    #[serde(default)]
    verified_unix_ms: u64,
    #[serde(default)]
    detail: String,
}

pub(super) fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return None;
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

pub(super) fn probe_watchdog_status(root: &Path) -> (bool, u64) {
    let Some(bytes) = read_regular_file_bounded(
        &root.join("run/ibitus/watchdog-status.json"),
        MAX_WATCHDOG_STATUS_BYTES,
    ) else {
        return (false, 0);
    };
    let Ok(st) = serde_json::from_slice::<DiskWatchdogStatus>(&bytes) else {
        return (false, 0);
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let fresh = st.last_pet_unix_ms > 0
        && st.last_pet_unix_ms <= now_ms.saturating_add(5_000)
        && now_ms.saturating_sub(st.last_pet_unix_ms) <= MAX_WATCHDOG_STALENESS_MS;
    (st.healthy && !st.disarmed && fresh, st.last_pet_unix_ms)
}

pub(super) fn read_day0_seed_status_from_sysroot(root: &Path) -> GetDay0SeedStatusResponse {
    let path = root.join("run/ibitus/day0-seed-status.json");
    let Some(bytes) = read_regular_file_bounded(&path, MAX_DAY0_STATUS_BYTES) else {
        return GetDay0SeedStatusResponse {
            seed_present: false,
            signature_verified: false,
            source: Day0SeedSource::Unspecified as i32,
            signer_key_id: String::new(),
            trust_domain: String::new(),
            verified_unix_ms: 0,
            detail: "day-0 seed status unavailable".to_owned(),
        };
    };
    let Ok(st) = serde_json::from_slice::<DiskDay0SeedStatus>(&bytes) else {
        return GetDay0SeedStatusResponse {
            seed_present: true,
            signature_verified: false,
            source: Day0SeedSource::Unspecified as i32,
            signer_key_id: String::new(),
            trust_domain: String::new(),
            verified_unix_ms: 0,
            detail: "malformed day-0 seed status JSON".to_owned(),
        };
    };
    let source = match st.source.as_str() {
        "smbios_oem" => Day0SeedSource::SmbiosOem,
        "efi_companion" => Day0SeedSource::EfiCompanion,
        "nocloud_verified" => Day0SeedSource::NocloudVerified,
        _ => Day0SeedSource::Unspecified,
    };
    GetDay0SeedStatusResponse {
        seed_present: st.seed_present,
        signature_verified: st.signature_verified,
        source: source as i32,
        signer_key_id: st.signer_key_id,
        trust_domain: st.trust_domain,
        verified_unix_ms: st.verified_unix_ms,
        detail: st.detail,
    }
}

/// Snapshot of node kernel, Root-of-Trust, `dm-verity`, and `ipisd` memory metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTelemetry {
    /// Kernel release string reported via `/proc/sys/kernel/osrelease` or OS fallback.
    pub kernel_release: String,
    /// Whether UEFI Secure Boot variable indicates enforcement mode.
    pub secure_boot_enabled: bool,
    /// Whether TPM 2.0 resource manager (`/dev/tpmrm0`) is present.
    pub tpm_ready: bool,
    /// Whether `/` is mounted read-only as `erofs` over a verified `dm-verity` block device.
    pub dm_verity_enforced: bool,
    /// Resident Set Size (`VmRSS`) in bytes of PID 1 (`ipisd`).
    pub ipisd_rss_bytes: u64,
    /// Whether PID 1 watchdog keepalive is active and fresh.
    pub watchdog_healthy: bool,
    /// Unix epoch timestamp in milliseconds of the last successful watchdog pet.
    pub watchdog_last_pet_unix_ms: u64,
}

impl RuntimeTelemetry {
    /// Returns the deterministic synthetic baseline for offline unit/integration tests.
    #[cfg(any(test, feature = "synthetic-telemetry"))]
    #[must_use]
    pub fn synthetic_default() -> Self {
        Self {
            kernel_release: std::env::consts::OS.to_owned(),
            secure_boot_enabled: true,
            tpm_ready: true,
            dm_verity_enforced: true,
            ipisd_rss_bytes: 0,
            watchdog_healthy: true,
            watchdog_last_pet_unix_ms: 0,
        }
    }

    /// Probes the running Linux host filesystem (`/proc`, `/sys`, `/dev`) for live telemetry.
    #[must_use]
    pub fn probe_live() -> Self {
        Self::probe_from_sysroot(Path::new("/"))
    }

    /// Probes dynamic telemetry fields under `root` reusing boot-immutable `boot` fields.
    pub(super) fn probe_dynamic_with_boot(root: &Path, boot: &BootImmutableTelemetry) -> Self {
        let tpm_ready = probe_tpm_ready(root);

        let dm_verity_enforced = fs::read_to_string(root.join("proc/mounts"))
            .ok()
            .and_then(|mounts| parse_proc_mounts_root_dm_name(&mounts).map(str::to_owned))
            .is_some_and(|dm_name| sysfs_dm_name_is_verity(&root.join("sys/block"), &dm_name))
            || fs::read_to_string(root.join("proc/self/mountinfo"))
                .ok()
                .and_then(|info| parse_mountinfo_root_erofs_dev(&info))
                .is_some_and(|dev_id| sysfs_has_dm_verity_device(&root.join("sys/block"), &dev_id));

        let ipisd_rss_bytes = fs::read_to_string(root.join("proc/1/status"))
            .ok()
            .and_then(|status| parse_proc_status_vm_rss_bytes(&status))
            .or_else(|| {
                fs::read_to_string(root.join("sys/fs/cgroup/init.scope/memory.current"))
                    .ok()
                    .and_then(|raw| raw.trim().parse::<u64>().ok())
            })
            .unwrap_or(0);

        let (watchdog_healthy, watchdog_last_pet_unix_ms) = probe_watchdog_status(root);

        Self {
            kernel_release: boot.kernel_release.clone(),
            secure_boot_enabled: boot.secure_boot_enabled,
            tpm_ready,
            dm_verity_enforced,
            ipisd_rss_bytes,
            watchdog_healthy,
            watchdog_last_pet_unix_ms,
        }
    }

    /// Probes live telemetry under an arbitrary sysroot directory (allowing deterministic testing).
    #[must_use]
    pub fn probe_from_sysroot(root: &Path) -> Self {
        let boot = BootImmutableTelemetry::probe_from_sysroot(root);
        Self::probe_dynamic_with_boot(root, &boot)
    }
}

/// Parses `/proc/mounts` content and returns the device-mapper block name (e.g. `dm-0`)
/// when `/` is mounted read-only on `erofs` backed by `/dev/dm-*`.
#[must_use]
pub fn parse_proc_mounts_root_dm_name(mounts: &str) -> Option<&str> {
    mounts.lines().find_map(|line| {
        let mut cols = line.split_whitespace();
        let (Some(source), Some(mountpoint), Some(fstype), Some(options)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            return None;
        };
        let dm_name = source.strip_prefix("/dev/")?;
        (dm_name.starts_with("dm-")
            && !dm_name.contains('/')
            && mountpoint == "/"
            && fstype == "erofs"
            && options.split(',').any(|opt| opt == "ro"))
        .then_some(dm_name)
    })
}

/// Parses `/proc/mounts` content and returns `true` if `/` is mounted read-only on `erofs`
/// backed by a device-mapper device (`/dev/dm-*`).
#[must_use]
pub fn parse_proc_mounts_dm_verity(mounts: &str) -> bool {
    parse_proc_mounts_root_dm_name(mounts).is_some()
}

/// Parses `/proc/self/mountinfo` and returns `major:minor` for a read-only `erofs` mount at `/`.
///
/// This handles initramfs-free `dm-mod.create` boots where `/proc/mounts` lists `/dev/root`
/// while `/proc/self/mountinfo` records the underlying `dm-*` device `major:minor`.
#[must_use]
pub fn parse_mountinfo_root_erofs_dev(mountinfo: &str) -> Option<String> {
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_cols = left.split_whitespace();
        let Some(dev_id) = left_cols.nth(2) else {
            continue;
        };
        let Some(mountpoint) = left_cols.nth(1) else {
            continue;
        };
        let Some(options) = left_cols.next() else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        if mountpoint == "/"
            && fstype == "erofs"
            && options.split(',').any(|opt| opt == "ro")
            && !dev_id.is_empty()
        {
            return Some(dev_id.to_owned());
        }
    }
    None
}

pub(super) fn dm_sysfs_dir_is_verity(dir: &Path) -> bool {
    let ro_enforced = fs::read_to_string(dir.join("ro"))
        .ok()
        .is_some_and(|v| v.trim() == "1");
    if !ro_enforced {
        return false;
    }
    let dm_uuid = fs::read_to_string(dir.join("dm/uuid"))
        .ok()
        .map(|v| v.trim().to_owned())
        .unwrap_or_default();
    if !dm_uuid.is_empty() {
        return dm_uuid.starts_with("CRYPT-VERITY") || dm_uuid.starts_with("VERITY-");
    }
    fs::read_to_string(dir.join("dm/name"))
        .ok()
        .is_some_and(|v| v.trim() == "verity-root")
}

pub(super) fn sysfs_dm_name_is_verity(sys_block_dir: &Path, dm_name: &str) -> bool {
    if !dm_name.starts_with("dm-") || dm_name.contains('/') || dm_name.contains("..") {
        return false;
    }
    dm_sysfs_dir_is_verity(&sys_block_dir.join(dm_name))
}

pub(super) fn sysfs_has_dm_verity_device(sys_block_dir: &Path, expected_dev: &str) -> bool {
    let Ok(entries) = fs::read_dir(sys_block_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("dm-") {
            continue;
        }
        let dir = entry.path();
        let dev_matches = fs::read_to_string(dir.join("dev"))
            .ok()
            .is_some_and(|v| v.trim() == expected_dev);
        if dev_matches && dm_sysfs_dir_is_verity(&dir) {
            return true;
        }
    }
    false
}

/// Extracts `VmRSS` in bytes from `/proc/<pid>/status` content (converting reported `kB` to bytes).
#[must_use]
pub fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let num_str = parts.next()?;
        let unit = parts.next()?;
        if unit != "kB" {
            return None;
        }
        let kb = num_str.parse::<u64>().ok()?;
        return kb.checked_mul(1024);
    }
    None
}
