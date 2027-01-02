// SPDX-License-Identifier: Apache-2.0
//! Early PID 1 filesystem mounts and KSPP sysctl hardening plan (`ipisd`).

use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{FileType, Mode, OFlags, chown, fstat, major, minor, open, stat};
use rustix::mount::{MountFlags, UnmountFlags, mount, mount_remount, unmount};
use rustix::process::{Gid, Uid, geteuid};
use rustix::system::{RebootCommand, reboot};
use thiserror::Error;

use crate::luks::{
    CryptsetupActivator, DEFAULT_LUKS_PCRS, DEFAULT_LUKS_STATUS_PATH, DEFAULT_STATE_MAPPER_NAME,
    DEFAULT_TPM_DEVICE, LinuxTpmrmUnsealer, LuksUnlockConfig, is_luks2_device,
    unlock_luks2_state_device, write_luks_token_metadata,
};
use crate::manifest::SystemCotisSpec;

/// Declarative mount entry executed by `ipisd` during early PID 1 bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    /// Filesystem source label (`proc`, `sysfs`, `cgroup2`, `tmpfs`).
    pub source: &'static str,
    /// Absolute mountpoint target inside the root namespace.
    pub target: &'static str,
    /// Filesystem type string.
    pub fstype: &'static str,
    /// Mount flags (using `NOSUID`/`NODEV`/`NOEXEC` where appropriate).
    pub no_suid: bool,
    /// Disallow device nodes on mountpoint.
    pub no_dev: bool,
    /// Disallow binary execution on mountpoint.
    pub no_exec: bool,
    /// Optional mount options string (e.g. `nsdelegate` for cgroup2).
    pub options: Option<&'static str>,
}

/// Hardened sysctl key-value pair enforced at boot before starting System Cotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlEntry {
    /// Dotted sysctl key (e.g. `kernel.io_uring_disabled`).
    pub key: &'static str,
    /// Expected string value written to `/proc/sys/...`.
    pub value: &'static str,
    /// When `true`, skip cleanly if the sysctl node is absent (e.g. `kernel.sysrq`
    /// when `CONFIG_MAGIC_SYSRQ` is compiled out of the kernel).
    pub optional_when_absent: bool,
}

/// Complete sysctl baseline protecting the Horizon 1 Linux kernel surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysctlPlan {
    /// Ordered sysctl hardening entries.
    pub entries: Vec<SysctlEntry>,
}

impl Default for SysctlPlan {
    fn default() -> Self {
        Self {
            entries: vec![
                // Disable io_uring globally for host/Tier-1 workloads (ADR-0006 / Threat Model).
                SysctlEntry {
                    key: "kernel.io_uring_disabled",
                    value: "2",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "kernel.kptr_restrict",
                    value: "2",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "kernel.dmesg_restrict",
                    value: "1",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "kernel.unprivileged_bpf_disabled",
                    value: "1",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "fs.protected_hardlinks",
                    value: "1",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "fs.protected_symlinks",
                    value: "1",
                    optional_when_absent: false,
                },
                SysctlEntry {
                    key: "kernel.sysrq",
                    value: "0",
                    optional_when_absent: true,
                },
            ],
        }
    }
}

/// Complete early bootstrap specification for `ipisd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootPlan {
    /// Virtual filesystems mounted immediately upon PID 1 entry.
    pub mounts: Vec<MountSpec>,
    /// Sysctl hardening settings applied prior to spawning any System Cotis.
    pub sysctls: SysctlPlan,
}

impl Default for BootPlan {
    fn default() -> Self {
        Self {
            mounts: vec![
                MountSpec {
                    source: "proc",
                    target: "/proc",
                    fstype: "proc",
                    no_suid: true,
                    no_dev: true,
                    no_exec: true,
                    options: Some("hidepid=invisible,gid=1010"),
                },
                MountSpec {
                    source: "sysfs",
                    target: "/sys",
                    fstype: "sysfs",
                    no_suid: true,
                    no_dev: true,
                    no_exec: true,
                    options: None,
                },
                MountSpec {
                    source: "cgroup2",
                    target: "/sys/fs/cgroup",
                    fstype: "cgroup2",
                    no_suid: true,
                    no_dev: true,
                    no_exec: true,
                    options: Some("nsdelegate"),
                },
                MountSpec {
                    source: "bpf",
                    target: "/sys/fs/bpf",
                    fstype: "bpf",
                    no_suid: true,
                    no_dev: true,
                    no_exec: true,
                    options: Some("mode=0700"),
                },
                MountSpec {
                    source: "tmpfs",
                    target: "/run",
                    fstype: "tmpfs",
                    no_suid: true,
                    no_dev: true,
                    no_exec: true,
                    options: Some("mode=0755,size=64m"),
                },
            ],
            sysctls: SysctlPlan::default(),
        }
    }
}

/// Errors encountered while applying early boot mounts or sysctl values.
#[derive(Debug, Error)]
pub enum BootError {
    /// Failed to mount a kernel/tmpfs filesystem via `rustix::mount::mount`.
    #[error("mount failed for {target} ({fstype}): {message}")]
    Mount {
        /// Target mountpoint.
        target: String,
        /// Filesystem type.
        fstype: String,
        /// Diagnostic message.
        message: String,
    },
    /// Invalid sysctl key format.
    #[error("invalid sysctl key '{0}'")]
    InvalidSysctlKey(String),
    /// Failed to write sysctl parameter under `/proc/sys`.
    #[error("failed writing sysctl {path}: {source}")]
    SysctlIo {
        /// Target `/proc/sys/...` path.
        path: PathBuf,
        /// OS error.
        source: std::io::Error,
    },
    /// Failed to create or set permissions on a runtime or state directory.
    #[error("failed preparing directory {path}: {source}")]
    DirIo {
        /// Target directory path.
        path: PathBuf,
        /// OS error.
        source: std::io::Error,
    },
    /// Failed to update kernel reboot control (e.g. disabling Ctrl-Alt-Del).
    #[error("reboot control failed: {0}")]
    RebootControl(String),
}

/// Converts a dotted sysctl key (e.g. `kernel.io_uring_disabled`) to its relative path under `proc_sys_root`.
pub fn sysctl_path(proc_sys_root: &Path, key: &str) -> Result<PathBuf, BootError> {
    if key.is_empty() || key.contains('/') || key.contains("..") {
        return Err(BootError::InvalidSysctlKey(key.to_owned()));
    }
    let mut path = proc_sys_root.to_path_buf();
    for segment in key.split('.') {
        if segment.is_empty() {
            return Err(BootError::InvalidSysctlKey(key.to_owned()));
        }
        path.push(segment);
    }
    Ok(path)
}

/// Writes all sysctl parameters in `plan` under `proc_sys_root` (e.g. `/proc/sys` or tempdir in tests).
pub fn apply_sysctls_to_root(proc_sys_root: &Path, plan: &SysctlPlan) -> Result<(), BootError> {
    for entry in &plan.entries {
        let target = sysctl_path(proc_sys_root, entry.key)?;
        if entry.optional_when_absent && !target.exists() {
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| BootError::SysctlIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        if let Err(source) = fs::write(&target, format!("{}\n", entry.value)) {
            if entry.optional_when_absent && source.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(BootError::SysctlIo {
                path: target,
                source,
            });
        }
    }
    Ok(())
}

/// Returns `true` when the current process is Linux PID 1.
#[must_use]
pub fn is_pid_one() -> bool {
    rustix::process::getpid().is_init()
}

/// Disables immediate kernel reboot on Ctrl-Alt-Del so `SIGINT` is delivered to PID 1 instead.
pub fn disable_ctrl_alt_del() -> Result<(), BootError> {
    reboot(RebootCommand::CadOff).map_err(|err| BootError::RebootControl(err.to_string()))
}

/// Executes kernel and tmpfs mounts declared in `plan` using safe `rustix::mount`.
pub fn execute_mounts(plan: &BootPlan) -> Result<(), BootError> {
    for spec in &plan.mounts {
        if !Path::new(spec.target).exists() {
            fs::create_dir_all(spec.target).map_err(|e| BootError::Mount {
                target: spec.target.to_owned(),
                fstype: spec.fstype.to_owned(),
                message: e.to_string(),
            })?;
        }
        let mut flags = MountFlags::empty();
        if spec.no_suid {
            flags |= MountFlags::NOSUID;
        }
        if spec.no_dev {
            flags |= MountFlags::NODEV;
        }
        if spec.no_exec {
            flags |= MountFlags::NOEXEC;
        }
        let data_cstr =
            spec.options
                .map(CString::new)
                .transpose()
                .map_err(|err| BootError::Mount {
                    target: spec.target.to_owned(),
                    fstype: spec.fstype.to_owned(),
                    message: err.to_string(),
                })?;
        match mount(
            spec.source,
            spec.target,
            spec.fstype,
            flags,
            data_cstr.as_deref(),
        ) {
            Ok(()) => {}
            Err(rustix::io::Errno::BUSY) => {
                mount_remount(spec.target, flags, spec.options.unwrap_or("")).map_err(|err| {
                    BootError::Mount {
                        target: spec.target.to_owned(),
                        fstype: spec.fstype.to_owned(),
                        message: format!("remount on EBUSY failed: {err}"),
                    }
                })?;
            }
            Err(err) => {
                return Err(BootError::Mount {
                    target: spec.target.to_owned(),
                    fstype: spec.fstype.to_owned(),
                    message: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Outcome recorded when mounting the node persistent state partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateMountOutcome {
    /// Mounted persistent block device formatted as `ext4`.
    Ext4,
    /// Unlocked LUKS2 state device via TPM 2.0 PCR policy and mounted `ext4`.
    Luks2Ext4,
    /// Mounted ephemeral `tmpfs` fallback because no writable block device was attached.
    TmpfsFallback,
    /// Target directory does not exist in the immutable rootfs (PoC-1 stateless compatibility).
    Skipped,
}

/// LUKS2 activation options passed to [`mount_state_partition_with_luks`].
#[derive(Debug, Clone)]
pub struct LuksMountOptions<'a> {
    /// Require LUKS2 encryption (reject plaintext ext4 or tmpfs fallback when enabled).
    pub require_luks2: bool,
    /// Path to the TPM 2.0 PCR-bound `IBTPMv2\0` or `IBTPMv3\0` sealed key blob.
    pub sealed_blob_path: &'a Path,
    /// Path to the signed `PcrPolicyBundle` JSON used for `IBTPMv3\0` `TPM2_PolicyAuthorize`.
    pub pcr_policy_path: &'a Path,
    /// Path to `/dev/tpmrm0`.
    pub tpm_device_path: &'a Path,
    /// Path to `/run/ibitus/state-luks-status.json`.
    pub status_path: &'a Path,
}

/// Mounts the persistent state partition, unlocking LUKS2 via TPM 2.0 PCR policy when the
/// device header starts with `LUKS\xba\xbe` v2, failing closed on plaintext when
/// `luks_opts.require_luks2` is enabled.
pub fn mount_state_partition_with_luks(
    device: &Path,
    target: &Path,
    allow_ephemeral_state: bool,
    luks_opts: &LuksMountOptions<'_>,
) -> Result<StateMountOutcome, BootError> {
    if !target.exists() {
        return Ok(StateMountOutcome::Skipped);
    }

    if is_pid_one() && device.starts_with("/dev") {
        for _ in 0..20u8 {
            if fs::symlink_metadata(device).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    if fs::symlink_metadata(device).is_ok() {
        let is_luks = is_luks2_device(device).map_err(|e| BootError::Mount {
            target: target.display().to_string(),
            fstype: "luks2".to_owned(),
            message: e.to_string(),
        })?;
        if is_luks {
            let unlock_cfg = LuksUnlockConfig {
                device: device.to_path_buf(),
                sealed_blob_path: luks_opts.sealed_blob_path.to_path_buf(),
                mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
                expected_pcrs: DEFAULT_LUKS_PCRS.to_vec(),
                status_path: luks_opts.status_path.to_path_buf(),
            };
            let unsealer = LinuxTpmrmUnsealer::new(luks_opts.tpm_device_path)
                .with_pcr_policy_path(luks_opts.pcr_policy_path);
            let activator = CryptsetupActivator::default();
            let (mapper_dev, header) =
                unlock_luks2_state_device(&unlock_cfg, &unsealer, &activator).map_err(|e| {
                    BootError::Mount {
                        target: target.display().to_string(),
                        fstype: "luks2".to_owned(),
                        message: e.to_string(),
                    }
                })?;
            let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
            match mount(&mapper_dev, target, "ext4", flags, None) {
                Ok(()) => {}
                Err(rustix::io::Errno::BUSY) => {
                    if let Err(err) =
                        verify_mount_source(target, &mapper_dev, Path::new("/proc/self/mountinfo"))
                    {
                        let _ = activator.close_luks2(DEFAULT_STATE_MAPPER_NAME);
                        return Err(err);
                    }
                    if let Err(err) = mount_remount(target, flags, "") {
                        let _ = activator.close_luks2(DEFAULT_STATE_MAPPER_NAME);
                        return Err(BootError::Mount {
                            target: target.display().to_string(),
                            fstype: "ext4".to_owned(),
                            message: format!("remount on EBUSY failed: {err}"),
                        });
                    }
                }
                Err(err) => {
                    let _ = activator.close_luks2(DEFAULT_STATE_MAPPER_NAME);
                    return Err(BootError::Mount {
                        target: target.display().to_string(),
                        fstype: "ext4".to_owned(),
                        message: err.to_string(),
                    });
                }
            }
            if let Err(err) = write_luks_token_metadata(
                target,
                &header,
                DEFAULT_LUKS_PCRS,
                DEFAULT_STATE_MAPPER_NAME,
            ) {
                let _ = unmount(target, rustix::mount::UnmountFlags::empty());
                let _ = activator.close_luks2(DEFAULT_STATE_MAPPER_NAME);
                return Err(BootError::DirIo {
                    path: target.join("pisasu/luks-tpm2.token"),
                    source: err,
                });
            }
            return Ok(StateMountOutcome::Luks2Ext4);
        }
        if luks_opts.require_luks2 {
            return Err(BootError::Mount {
                target: target.display().to_string(),
                fstype: "luks2".to_owned(),
                message: "plaintext state device rejected because --require-luks2 is enabled"
                    .to_owned(),
            });
        }
    } else if luks_opts.require_luks2 {
        return Err(BootError::Mount {
            target: target.display().to_string(),
            fstype: "luks2".to_owned(),
            message: format!(
                "state device '{}' not found and --require-luks2 is enabled",
                device.display()
            ),
        });
    }

    mount_state_partition(device, target, allow_ephemeral_state)
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = ((oct[0] - b'0') << 6) | ((oct[1] - b'0') << 3) | (oct[2] - b'0');
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Verifies on `EBUSY` that `target` is already mounted from `expected_device` (as `ext4`)
/// by inspecting `/proc/self/mountinfo` (matching source path or block `major:minor`).
pub(crate) fn verify_mount_source(
    target: &Path,
    expected_device: &Path,
    mountinfo_path: &Path,
) -> Result<(), BootError> {
    let target_str = target.to_string_lossy();
    let expected_str = expected_device.to_string_lossy();
    let expected_devno = stat(expected_device).ok().and_then(|st| {
        (FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice)
            .then(|| format!("{}:{}", major(st.st_rdev), minor(st.st_rdev)))
    });
    let content = fs::read_to_string(mountinfo_path).map_err(|e| BootError::Mount {
        target: target_str.to_string(),
        fstype: "ext4".to_owned(),
        message: format!("EBUSY mount source check failed reading mountinfo: {e}"),
    })?;
    let mut matched: Option<(String, String, String)> = None;
    for line in content.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split(' ').collect();
        let post_fields: Vec<&str> = post.split(' ').collect();
        if pre_fields.len() < 5 || post_fields.len() < 2 {
            continue;
        }
        let mnt_point = unescape_mountinfo_field(pre_fields[4]);
        if mnt_point == target_str {
            let devno = pre_fields[2].to_owned();
            let fstype = post_fields[0].to_owned();
            let src = unescape_mountinfo_field(post_fields[1]);
            matched = Some((devno, fstype, src));
        }
    }
    let Some((devno, fstype, src)) = matched else {
        return Err(BootError::Mount {
            target: target_str.to_string(),
            fstype: "ext4".to_owned(),
            message: format!(
                "EBUSY at '{}' but no matching entry found in mountinfo",
                target.display()
            ),
        });
    };
    let dev_match = src == expected_str || expected_devno.as_deref() == Some(devno.as_str());
    if fstype != "ext4" || !dev_match {
        return Err(BootError::Mount {
            target: target_str.to_string(),
            fstype: "ext4".to_owned(),
            message: format!(
                "EBUSY at '{}' is mounted as fstype='{fstype}' source='{src}' (dev {devno}), expected ext4 from '{}'",
                target.display(),
                expected_device.display()
            ),
        });
    }
    Ok(())
}

impl<'a> LuksMountOptions<'a> {
    /// Returns default production paths for TPM 2.0 and LUKS2 status metadata.
    #[must_use]
    pub fn with_defaults(require_luks2: bool, sealed_blob_path: &'a Path) -> Self {
        Self {
            require_luks2,
            sealed_blob_path,
            pcr_policy_path: Path::new(crate::luks::DEFAULT_PCR_POLICY_PATH),
            tpm_device_path: Path::new(DEFAULT_TPM_DEVICE),
            status_path: Path::new(DEFAULT_LUKS_STATUS_PATH),
        }
    }

    /// Overrides the signed `PcrPolicyBundle` path used when unsealing `IBTPMv3\0` blobs.
    #[must_use]
    pub fn with_pcr_policy_path(mut self, path: &'a Path) -> Self {
        self.pcr_policy_path = path;
        self
    }
}

/// Outcome recorded when mounting the read-only UEFI variable filesystem (`efivarfs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfivarMountOutcome {
    /// Mounted read-only with `nosuid,nodev,noexec` (or already mounted).
    MountedReadOnly,
    /// Target path does not exist or the kernel omits `efivarfs`.
    Skipped,
}

/// Mounts `efivarfs` read-only onto `target` with `nosuid,nodev,noexec` when exposed by the kernel
/// (`CONFIG_EFIVAR_FS`), enabling Secure Boot telemetry (`oquenad`) without granting UEFI variable
/// write access. Skips cleanly when `target` is absent or the kernel returns `ENODEV`.
pub fn mount_efivarfs_readonly(target: &Path) -> Result<EfivarMountOutcome, BootError> {
    if !target.exists() {
        return Ok(EfivarMountOutcome::Skipped);
    }
    let flags = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    match mount("efivarfs", target, "efivarfs", flags, None) {
        Ok(()) => Ok(EfivarMountOutcome::MountedReadOnly),
        Err(rustix::io::Errno::BUSY) => match mount_remount(target, flags, "") {
            Ok(()) => Ok(EfivarMountOutcome::MountedReadOnly),
            Err(rustix::io::Errno::NODEV) => Ok(EfivarMountOutcome::Skipped),
            Err(err) => Err(BootError::Mount {
                target: target.display().to_string(),
                fstype: "efivarfs".to_owned(),
                message: format!("remount on EBUSY failed: {err}"),
            }),
        },
        Err(rustix::io::Errno::NODEV) => Ok(EfivarMountOutcome::Skipped),
        Err(err) => Err(BootError::Mount {
            target: target.display().to_string(),
            fstype: "efivarfs".to_owned(),
            message: err.to_string(),
        }),
    }
}

/// Outcome recorded when mounting the EFI System Partition (`vfat`) onto `/boot/efi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EspMountOutcome {
    /// Mounted `vfat` with `nosuid,nodev,noexec,quiet` (enabling `pisasud` OTA commits).
    Mounted,
    /// Target directory or block device absent.
    Skipped,
}

/// Mounts the EFI System Partition (`vfat`) onto `target` with `nosuid,nodev,noexec,utf8,quiet`
/// so `ipisd` can read `state-luks.sealed`/`day0-seed.json` and `pisasud` can stage UKIs on FAT32
/// without `fchmod` returning `EPERM`.
pub fn mount_esp_partition(
    device: &Path,
    target: &Path,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
) -> Result<EspMountOutcome, BootError> {
    if !target.exists() {
        return Ok(EspMountOutcome::Skipped);
    }
    if is_pid_one() && device.starts_with("/dev") {
        for _ in 0..20u8 {
            if fs::symlink_metadata(device).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    match fs::symlink_metadata(device) {
        Ok(meta) => {
            if !meta.file_type().is_block_device() {
                return Err(BootError::Mount {
                    target: target.display().to_string(),
                    fstype: "vfat".to_owned(),
                    message: format!("ESP device '{}' is not a block device", device.display()),
                });
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(EspMountOutcome::Skipped),
        Err(err) => {
            return Err(BootError::Mount {
                target: target.display().to_string(),
                fstype: "vfat".to_owned(),
                message: err.to_string(),
            });
        }
    }
    let opts_str = match (owner_uid, owner_gid) {
        (Some(u), Some(g)) => format!("uid={u},gid={g},fmask=0027,dmask=0027,utf8,quiet"),
        _ => "fmask=0077,dmask=0077,utf8,quiet".to_owned(),
    };
    let opts = CString::new(opts_str.as_str()).map_err(|e| BootError::Mount {
        target: target.display().to_string(),
        fstype: "vfat".to_owned(),
        message: e.to_string(),
    })?;
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    match mount(device, target, "vfat", flags, Some(opts.as_c_str())) {
        Ok(()) => Ok(EspMountOutcome::Mounted),
        Err(rustix::io::Errno::BUSY) => {
            mount_remount(target, flags, opts_str.as_str()).map_err(|err| BootError::Mount {
                target: target.display().to_string(),
                fstype: "vfat".to_owned(),
                message: format!("remount on EBUSY failed: {err}"),
            })?;
            Ok(EspMountOutcome::Mounted)
        }
        Err(err) => Err(BootError::Mount {
            target: target.display().to_string(),
            fstype: "vfat".to_owned(),
            message: err.to_string(),
        }),
    }
}

/// Requested PID 1 host power state transition read from `/run/ibitus/power.request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    /// Gracefully stop System Cotes, sync disks, and invoke `LINUX_REBOOT_CMD_RESTART`.
    Reboot,
    /// Gracefully stop System Cotes, sync disks, and invoke `LINUX_REBOOT_CMD_POWER_OFF`.
    PowerOff,
}

/// Mounts the persistent state partition (`ext4` on `device`) onto `target` with
/// `nosuid,nodev,noexec`. Fails closed if `device` exists and is not a block device or `ext4`
/// mount fails; falls back to hardened `tmpfs` only when `allow_ephemeral_state` is `true` and
/// the block device is absent.
pub fn mount_state_partition(
    device: &Path,
    target: &Path,
    allow_ephemeral_state: bool,
) -> Result<StateMountOutcome, BootError> {
    if !target.exists() {
        return Ok(StateMountOutcome::Skipped);
    }

    if is_pid_one() && device.starts_with("/dev") {
        for _ in 0..20u8 {
            if fs::symlink_metadata(device).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    match fs::symlink_metadata(device) {
        Ok(meta) => {
            if !meta.file_type().is_block_device() {
                return Err(BootError::Mount {
                    target: target.display().to_string(),
                    fstype: "ext4".to_owned(),
                    message: format!("state device '{}' is not a block device", device.display()),
                });
            }
            match mount(device, target, "ext4", flags, None) {
                Ok(()) => Ok(StateMountOutcome::Ext4),
                Err(rustix::io::Errno::BUSY) => {
                    verify_mount_source(target, device, Path::new("/proc/self/mountinfo"))?;
                    mount_remount(target, flags, "").map_err(|err| BootError::Mount {
                        target: target.display().to_string(),
                        fstype: "ext4".to_owned(),
                        message: format!("remount on EBUSY failed: {err}"),
                    })?;
                    Ok(StateMountOutcome::Ext4)
                }
                Err(err) => Err(BootError::Mount {
                    target: target.display().to_string(),
                    fstype: "ext4".to_owned(),
                    message: err.to_string(),
                }),
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !allow_ephemeral_state {
                return Err(BootError::Mount {
                    target: target.display().to_string(),
                    fstype: "ext4".to_owned(),
                    message: format!(
                        "state device '{}' not found and ephemeral tmpfs fallback is disabled",
                        device.display()
                    ),
                });
            }
            let opts = CString::new("mode=0750,size=128m").map_err(|e| BootError::Mount {
                target: target.display().to_string(),
                fstype: "tmpfs".to_owned(),
                message: e.to_string(),
            })?;
            mount("tmpfs", target, "tmpfs", flags, Some(opts.as_c_str())).map_err(|e| {
                BootError::Mount {
                    target: target.display().to_string(),
                    fstype: "tmpfs".to_owned(),
                    message: e.to_string(),
                }
            })?;
            Ok(StateMountOutcome::TmpfsFallback)
        }
        Err(err) => Err(BootError::Mount {
            target: target.display().to_string(),
            fstype: "ext4".to_owned(),
            message: err.to_string(),
        }),
    }
}

/// Creates expected runtime directories under `run_root` (`0750`) and writable subdirectories
/// under `state_root` (`0700` for `aron`, `0750` for sibling state directories).
pub fn ensure_runtime_dirs(run_root: &Path, state_root: &Path) -> Result<(), BootError> {
    let run_ibitus = run_root.join("ibitus");
    fs::create_dir_all(&run_ibitus).map_err(|source| BootError::DirIo {
        path: run_ibitus.clone(),
        source,
    })?;
    fs::set_permissions(&run_ibitus, Permissions::from_mode(0o750)).map_err(|source| {
        BootError::DirIo {
            path: run_ibitus,
            source,
        }
    })?;

    let run_tecus = run_root.join("ibitus/tecus");
    fs::create_dir_all(&run_tecus).map_err(|source| BootError::DirIo {
        path: run_tecus.clone(),
        source,
    })?;
    fs::set_permissions(&run_tecus, Permissions::from_mode(0o750)).map_err(|source| {
        BootError::DirIo {
            path: run_tecus,
            source,
        }
    })?;

    let run_ntpd = run_root.join("ibitus/ntpd-rs");
    fs::create_dir_all(&run_ntpd).map_err(|source| BootError::DirIo {
        path: run_ntpd.clone(),
        source,
    })?;
    fs::set_permissions(&run_ntpd, Permissions::from_mode(0o750)).map_err(|source| {
        BootError::DirIo {
            path: run_ntpd,
            source,
        }
    })?;

    if state_root.exists() {
        for sub in [
            "pisasu", "pisan", "aron", "arond", "certs", "cotes", "volumes", "images", "tecus",
            "ntpd-rs", "maiand",
        ] {
            let dir = state_root.join(sub);
            fs::create_dir_all(&dir).map_err(|source| BootError::DirIo {
                path: dir.clone(),
                source,
            })?;
            let mode = if sub == "aron" || sub == "pisan" || sub == "maiand" {
                0o700
            } else {
                0o750
            };
            fs::set_permissions(&dir, Permissions::from_mode(mode))
                .map_err(|source| BootError::DirIo { path: dir, source })?;
        }
    }

    Ok(())
}

fn apply_ocad_cgroup_delegation<F>(
    cgroup_root: &Path,
    ocad_uid: u32,
    ocad_gid: u32,
    ipc_gid: u32,
    mut chown_fn: F,
) -> Result<(), BootError>
where
    F: FnMut(&Path, u32, u32, Option<u32>) -> Result<(), BootError>,
{
    // SR-10: Keep delegation strictly under `<cgroup_root>/workloads`; root `cgroup.procs`
    // remains `0644 root:root` because `ocad` runs inside sibling leaf `workloads/ocad`.
    let workloads_cg = cgroup_root.join("workloads");
    if workloads_cg.exists() {
        chown_fn(&workloads_cg, ocad_uid, ipc_gid, Some(0o0750))?;
        for node in ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads"] {
            let p = workloads_cg.join(node);
            if p.exists() {
                chown_fn(&p, ocad_uid, ocad_gid, None)?;
            }
        }
    }
    Ok(())
}

/// Provisions per-Cotis runtime directories (`audit` `02770`, `power` `0700`, `<name>` `02750`
/// for non-root Cotes, `state/oquenad` `0700`) and applies least-privilege ownership when running
/// as root with non-root System Cotes configured.
pub fn prepare_cotis_runtime_ownership(
    run_root: &Path,
    state_root: &Path,
    cgroup_root: &Path,
    dev_root: &Path,
    specs: &[SystemCotisSpec],
) -> Result<(), BootError> {
    let mk_chmod = |path: &Path, mode: u32| -> Result<(), BootError> {
        fs::create_dir_all(path).map_err(|source| BootError::DirIo {
            path: path.to_path_buf(),
            source,
        })?;
        fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|source| BootError::DirIo {
            path: path.to_path_buf(),
            source,
        })
    };
    let do_chown = |path: &Path, uid: u32, gid: u32, mode: Option<u32>| -> Result<(), BootError> {
        chown(path, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|err| {
            BootError::DirIo {
                path: path.to_path_buf(),
                source: std::io::Error::from(err),
            }
        })?;
        if let Some(m) = mode {
            fs::set_permissions(path, Permissions::from_mode(m)).map_err(|source| {
                BootError::DirIo {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
        }
        Ok(())
    };

    let run_ibitus = run_root.join("ibitus");
    let audit_dir = run_ibitus.join("audit");
    let power_dir = run_ibitus.join("power");
    let power_pisasud_dir = run_ibitus.join("power-pisasud");
    let ntpd_run_dir = run_ibitus.join("ntpd-rs");
    mk_chmod(&audit_dir, 0o2770)?;
    mk_chmod(&power_dir, 0o0700)?;
    mk_chmod(&power_pisasud_dir, 0o0700)?;
    let has_nonroot_arond = specs.iter().any(|s| s.name == "arond" && s.uid.is_some());
    mk_chmod(
        &ntpd_run_dir,
        if has_nonroot_arond { 0o2750 } else { 0o0750 },
    )?;
    for spec in specs {
        let dir_mode = if spec.uid.is_some() { 0o2750 } else { 0o0750 };
        mk_chmod(&run_ibitus.join(&spec.name), dir_mode)?;
    }
    let oquenad_state = state_root.join("oquenad");
    if state_root.exists() {
        mk_chmod(&oquenad_state, 0o2750)?;
    }

    if geteuid().as_raw() != 0 || !specs.iter().any(|s| s.uid.is_some()) {
        return Ok(());
    }

    let ipc_gid = specs
        .iter()
        .find_map(|s| s.supplementary_gids.first().copied())
        .unwrap_or(1000);

    do_chown(&run_ibitus, 0, ipc_gid, Some(0o0750))?;
    let day0_bootstrap = run_ibitus.join("day0-bootstrap.json");
    if day0_bootstrap.exists() {
        do_chown(&day0_bootstrap, 0, ipc_gid, Some(0o0640))?;
    }
    do_chown(&audit_dir, 0, ipc_gid, Some(0o2770))?;
    if state_root.exists() {
        do_chown(state_root, 0, ipc_gid, Some(0o0750))?;
        let tecus_dir = state_root.join("tecus");
        if tecus_dir.exists() {
            do_chown(&tecus_dir, 0, ipc_gid, Some(0o1770))?;
        }
    }

    for spec in specs {
        let Some(u) = spec.uid else {
            continue;
        };
        let g = spec.gid.unwrap_or(u);
        do_chown(&run_ibitus.join(&spec.name), u, ipc_gid, Some(0o2750))?;
        match spec.name.as_str() {
            "oquenad" => {
                do_chown(&power_dir, u, g, Some(0o0700))?;
                let run_tecus = run_ibitus.join("tecus");
                if run_tecus.exists() {
                    do_chown(&run_tecus, u, g, Some(0o0750))?;
                }
                if oquenad_state.exists() {
                    // SGID ipc_gid so maiand can read policy-bundle.json while server.key stays 0600.
                    do_chown(&oquenad_state, u, ipc_gid, Some(0o2750))?;
                    let server_key = oquenad_state.join("server.key");
                    if server_key.exists() {
                        do_chown(&server_key, u, g, Some(0o0600))?;
                    }
                }
            }
            "arond" => {
                do_chown(&ntpd_run_dir, u, ipc_gid, Some(0o2750))?;
                let aron_dir = state_root.join("aron");
                if aron_dir.exists() {
                    do_chown(&aron_dir, u, g, Some(0o0700))?;
                }
                for shared in ["arond", "certs"] {
                    let p = state_root.join(shared);
                    if p.exists() {
                        do_chown(&p, u, ipc_gid, Some(0o2750))?;
                    }
                }
                let tpm = dev_root.join("tpmrm0");
                if tpm.exists() {
                    do_chown(&tpm, u, g, Some(0o0600))?;
                }
            }
            "pisasud" => {
                do_chown(&power_pisasud_dir, u, g, Some(0o0700))?;
                let pisasu_dir = state_root.join("pisasu");
                if pisasu_dir.exists() {
                    do_chown(&pisasu_dir, u, g, Some(0o0750))?;
                }
                for sub in ["volumes", "images"] {
                    let p = state_root.join(sub);
                    if p.exists() {
                        do_chown(&p, u, ipc_gid, Some(0o2750))?;
                    }
                }
                let loop_ctrl = dev_root.join("loop-control");
                if loop_ctrl.exists() {
                    do_chown(&loop_ctrl, 0, g, Some(0o0660))?;
                }
                if let Ok(entries) = fs::read_dir(dev_root) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name_str = name.to_string_lossy();
                        if let Some(rest) = name_str.strip_prefix("loop")
                            && !rest.is_empty()
                            && rest.bytes().all(|b| b.is_ascii_digit())
                        {
                            do_chown(&entry.path(), 0, g, Some(0o0660))?;
                        }
                    }
                }
                let mapper_dir = dev_root.join("mapper");
                if mapper_dir.exists() {
                    do_chown(&mapper_dir, 0, g, Some(0o0770))?;
                    let mapper_ctrl = mapper_dir.join("control");
                    if mapper_ctrl.exists() {
                        do_chown(&mapper_ctrl, 0, g, Some(0o0660))?;
                    }
                }
                for default_slot in ["vda2", "vda3", "vda4", "vda5"] {
                    let slot_path = dev_root.join(default_slot);
                    if slot_path.exists() {
                        do_chown(&slot_path, 0, g, Some(0o0660))?;
                    }
                }
                let mut iter = spec.args.iter();
                while let Some(arg) = iter.next() {
                    if matches!(
                        arg.as_str(),
                        "--slot-a-root" | "--slot-a-verity" | "--slot-b-root" | "--slot-b-verity"
                    ) && let Some(raw_target) = iter.next()
                        && let Some(rel) = Path::new(raw_target)
                            .strip_prefix("/dev")
                            .ok()
                            .filter(|p| !p.as_os_str().is_empty())
                    {
                        let mapped = dev_root.join(rel);
                        if mapped.exists() {
                            do_chown(&mapped, 0, g, Some(0o0660))?;
                        }
                    }
                }
            }
            "pisand" => {
                let pisan_dir = state_root.join("pisan");
                if pisan_dir.exists() {
                    do_chown(&pisan_dir, u, g, Some(0o0700))?;
                }
                let netns_dir = run_root.join("netns");
                if netns_dir.exists() {
                    do_chown(&netns_dir, u, ipc_gid, Some(0o0755))?;
                }
                let run_cni_net_d = run_ibitus.join("cni/net.d");
                if run_cni_net_d.exists() {
                    do_chown(&run_cni_net_d, u, ipc_gid, Some(0o0750))?;
                }
                if state_root.exists() {
                    let state_cni_net_d = state_root.join("cni/net.d");
                    if state_cni_net_d.exists() {
                        do_chown(&state_cni_net_d, u, ipc_gid, Some(0o0750))?;
                    }
                    let state_cni_bin = state_root.join("cni/bin");
                    if state_cni_bin.exists() {
                        do_chown(&state_cni_bin, 0, ipc_gid, Some(0o0755))?;
                    }
                }
            }
            "maiand" => {
                let maiand_dir = state_root.join("maiand");
                if maiand_dir.exists() {
                    do_chown(&maiand_dir, u, g, Some(0o0700))?;
                }
                let kmsg = dev_root.join("kmsg");
                if kmsg.exists() {
                    do_chown(&kmsg, 0, g, Some(0o0640))?;
                }
            }
            "ntpd-rs" | "ntp-daemon" => {
                let ntpd_dir = state_root.join("ntpd-rs");
                if ntpd_dir.exists() {
                    do_chown(&ntpd_dir, u, g, Some(0o0750))?;
                }
            }
            "ocad" => {
                let cotes_dir = state_root.join("cotes");
                if cotes_dir.exists() {
                    // SGID ipc_gid so pisasud (ImageGC) can enumerate active Cotis references.
                    do_chown(&cotes_dir, u, ipc_gid, Some(0o2750))?;
                }
                apply_ocad_cgroup_delegation(cgroup_root, u, g, ipc_gid, do_chown)?;
            }
            _ => {}
        }
    }

    Ok(())
}

const MAX_POWER_REQUEST_BYTES: usize = 64;

/// Reads and unlinks a pending power transition command (`reboot` or `poweroff`) at `request_path`,
/// allowing only UID 0 or the current effective UID.
#[must_use]
pub fn check_power_request(request_path: &Path) -> Option<PowerAction> {
    let allowed = [0u32, rustix::process::geteuid().as_raw()];
    check_power_request_owned(request_path, &allowed)
}

/// Safely reads and unlinks a pending power transition command at `request_path` using
/// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, requiring a regular file owned by one of `allowed_uids`
/// and at most `64` bytes in length.
#[must_use]
pub fn check_power_request_owned(request_path: &Path, allowed_uids: &[u32]) -> Option<PowerAction> {
    let fd = open(
        request_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    if !allowed_uids.contains(&st.st_uid) {
        return None;
    }
    if st.st_size < 0 || st.st_size > 64 {
        return None;
    }

    let mut file = fs::File::from(fd);
    let mut buf = Vec::with_capacity(65);
    (&mut file).take(65).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_POWER_REQUEST_BYTES {
        return None;
    }

    let raw = std::str::from_utf8(&buf).ok()?;
    let _ = fs::remove_file(request_path);
    match raw.trim() {
        "reboot" | "reboot-maintenance" => Some(PowerAction::Reboot),
        "poweroff" | "shutdown" => Some(PowerAction::PowerOff),
        _ => None,
    }
}

/// Source metadata used to re-mount a filesystem RW if `reboot()` fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRecoverySpec {
    /// Target mountpoint path.
    pub target: PathBuf,
    /// Block device or virtual source string (`ext4` device, `tmpfs`, or `vfat` device).
    pub source: PathBuf,
    /// Filesystem type string (`ext4`, `tmpfs`, `vfat`).
    pub fstype: &'static str,
    /// Optional mount option string.
    pub options: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TeardownState {
    Unmounted,
    RemountedReadOnly,
}

trait PowerMountOps {
    fn sync_fs(&self);
    fn unmount_target(&mut self, target: &Path) -> Result<(), rustix::io::Errno>;
    fn remount_ro(&mut self, spec: &MountRecoverySpec) -> Result<(), String>;
    fn remount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String>;
    fn mount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String>;
    fn call_reboot(&mut self, action: PowerAction) -> Result<(), String>;
}

struct RustixPowerMountOps;

impl PowerMountOps for RustixPowerMountOps {
    fn sync_fs(&self) {
        rustix::fs::sync();
    }

    fn unmount_target(&mut self, target: &Path) -> Result<(), rustix::io::Errno> {
        unmount(target, UnmountFlags::empty())
    }

    fn remount_ro(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
        let flags =
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        mount_remount(&spec.target, flags, spec.options.as_deref().unwrap_or(""))
            .map_err(|e| e.to_string())
    }

    fn remount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        mount_remount(&spec.target, flags, spec.options.as_deref().unwrap_or(""))
            .map_err(|e| e.to_string())
    }

    fn mount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        let opts = spec
            .options
            .as_deref()
            .map(CString::new)
            .transpose()
            .map_err(|e| e.to_string())?;
        mount(
            &spec.source,
            &spec.target,
            spec.fstype,
            flags,
            opts.as_deref(),
        )
        .map_err(|e| e.to_string())
    }

    fn call_reboot(&mut self, action: PowerAction) -> Result<(), String> {
        let cmd = match action {
            PowerAction::Reboot => RebootCommand::Restart,
            PowerAction::PowerOff => RebootCommand::PowerOff,
        };
        reboot(cmd).map_err(|err| err.to_string())
    }
}

fn execute_host_power_action_inner(
    action: PowerAction,
    mounts: &[MountRecoverySpec],
    ops: &mut dyn PowerMountOps,
) -> Result<(), String> {
    ops.sync_fs();
    let mut torn_down: Vec<(&MountRecoverySpec, TeardownState)> = Vec::new();
    for spec in mounts {
        if !spec.target.exists() {
            continue;
        }
        match ops.unmount_target(&spec.target) {
            Ok(()) => torn_down.push((spec, TeardownState::Unmounted)),
            Err(rustix::io::Errno::BUSY) => {
                if ops.remount_ro(spec).is_ok() {
                    torn_down.push((spec, TeardownState::RemountedReadOnly));
                }
            }
            Err(_) => {}
        }
    }
    ops.sync_fs();

    let Err(reboot_err) = ops.call_reboot(action) else {
        return Ok(());
    };

    for (spec, st) in torn_down.into_iter().rev() {
        let recovery_res = match st {
            TeardownState::Unmounted => ops.mount_rw(spec),
            TeardownState::RemountedReadOnly => ops.remount_rw(spec),
        };
        if let Err(err) = recovery_res {
            eprintln!(
                "ipisd warning: failed recovering mount '{}' after failed reboot: {err}",
                spec.target.display()
            );
        }
    }
    Err(reboot_err)
}

/// Synchronizes filesystems, unmounts or read-only-remounts each entry in `mounts`, and issues
/// the kernel reboot syscall. If `reboot()` fails, restores affected mounts to read-write.
pub fn execute_host_power_action_with_recovery(
    action: PowerAction,
    mounts: &[MountRecoverySpec],
) -> Result<(), String> {
    let mut ops = RustixPowerMountOps;
    execute_host_power_action_inner(action, mounts, &mut ops)
}

/// Synchronizes filesystems, unmounts `state_mount`, and issues the kernel reboot syscall.
pub fn execute_host_power_action(action: PowerAction, state_mount: &Path) -> Result<(), String> {
    let specs = [MountRecoverySpec {
        target: state_mount.to_path_buf(),
        source: PathBuf::from("ext4"),
        fstype: "ext4",
        options: None,
    }];
    execute_host_power_action_with_recovery(action, &specs)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn default_boot_plan_enforces_cgroup_nsdelegate_and_io_uring_lockdown() {
        let plan = BootPlan::default();
        assert!(plan.mounts.iter().any(|m| {
            m.target == "/sys/fs/cgroup" && m.fstype == "cgroup2" && m.options == Some("nsdelegate")
        }));
        assert!(plan.mounts.iter().any(|m| {
            m.target == "/sys/fs/bpf"
                && m.fstype == "bpf"
                && m.no_suid
                && m.no_dev
                && m.no_exec
                && m.options == Some("mode=0700")
        }));
        assert!(
            plan.mounts
                .iter()
                .any(|m| m.target == "/run" && m.no_suid && m.no_dev && m.no_exec)
        );
        assert!(
            !plan.mounts.iter().any(|m| m.target == "/etc"),
            "/etc must remain immutable on rootfs instead of empty tmpfs"
        );
        assert!(plan.sysctls.entries.iter().any(|e| {
            e.key == "kernel.io_uring_disabled" && e.value == "2" && !e.optional_when_absent
        }));
        assert!(
            plan.sysctls
                .entries
                .iter()
                .any(|e| e.key == "kernel.sysrq" && e.value == "0" && e.optional_when_absent)
        );
    }

    #[test]
    fn applies_sysctls_into_target_proc_sys_tree() {
        let dir = tempdir().unwrap();
        let plan = SysctlPlan::default();
        apply_sysctls_to_root(dir.path(), &plan).expect("writes sysctl tree");

        assert_eq!(
            fs::read_to_string(dir.path().join("kernel/io_uring_disabled")).unwrap(),
            "2\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("kernel/unprivileged_bpf_disabled")).unwrap(),
            "1\n"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("fs/protected_symlinks")).unwrap(),
            "1\n"
        );
    }

    #[test]
    fn optional_sysrq_writes_when_present_and_skips_when_absent() {
        let dir = tempdir().unwrap();
        let plan = SysctlPlan::default();
        apply_sysctls_to_root(dir.path(), &plan).expect("writes mandatory sysctls");

        let sysrq_path = dir.path().join("kernel/sysrq");
        assert!(
            !sysrq_path.exists(),
            "optional kernel.sysrq must not be fabricated when absent"
        );

        fs::write(&sysrq_path, "1\n").unwrap();
        apply_sysctls_to_root(dir.path(), &plan).expect("overwrites existing sysrq");
        assert_eq!(fs::read_to_string(&sysrq_path).unwrap(), "0\n");

        // Mandatory entries remain strictly fail-closed when writing fails (e.g., target is a directory).
        let fail_dir = tempdir().unwrap();
        fs::create_dir_all(fail_dir.path().join("kernel/io_uring_disabled")).unwrap();
        let err = apply_sysctls_to_root(fail_dir.path(), &plan).unwrap_err();
        assert!(matches!(err, BootError::SysctlIo { .. }));
    }

    #[test]
    fn rejects_invalid_sysctl_keys_and_reports_non_init_pid() {
        let dir = tempdir().unwrap();
        assert!(matches!(
            sysctl_path(dir.path(), "kernel..bad"),
            Err(BootError::InvalidSysctlKey(_))
        ));
        assert!(matches!(
            sysctl_path(dir.path(), "../escape"),
            Err(BootError::InvalidSysctlKey(_))
        ));
        // Unit test process runs as regular PID, never PID 1.
        assert!(!is_pid_one());
    }

    #[test]
    fn mounts_skip_when_missing_creates_runtime_dirs_and_consumes_power_requests() {
        let dir = tempdir().unwrap();
        let missing_target = dir.path().join("absent-state");
        assert_eq!(
            mount_state_partition(Path::new("/dev/nonexistent"), &missing_target, false).unwrap(),
            StateMountOutcome::Skipped
        );

        let run_root = dir.path().join("run");
        let state_root = dir.path().join("state");
        fs::create_dir_all(&run_root).unwrap();
        fs::create_dir_all(&state_root).unwrap();
        ensure_runtime_dirs(&run_root, &state_root).unwrap();
        assert!(run_root.join("ibitus/tecus").is_dir());
        assert!(run_root.join("ibitus/ntpd-rs").is_dir());
        assert!(state_root.join("pisasu").is_dir());
        assert!(state_root.join("ntpd-rs").is_dir());
        assert!(state_root.join("volumes").is_dir());
        assert_eq!(
            fs::metadata(run_root.join("ibitus"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(state_root.join("aron"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(state_root.join("pisasu"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );

        let power_file = run_root.join("ibitus/power.request");
        assert_eq!(check_power_request(&power_file), None);

        fs::write(&power_file, "reboot\n").unwrap();
        assert_eq!(check_power_request(&power_file), Some(PowerAction::Reboot));
        assert!(!power_file.exists());

        fs::write(&power_file, "poweroff\n").unwrap();
        assert_eq!(
            check_power_request(&power_file),
            Some(PowerAction::PowerOff)
        );

        fs::write(&power_file, "invalid\n").unwrap();
        assert_eq!(check_power_request(&power_file), None);

        // Existing non-block device must fail closed as fstype="ext4" (never tmpfs fallback).
        let fake_device = dir.path().join("fake-vda6");
        fs::write(&fake_device, b"corrupt-dev").unwrap();
        match mount_state_partition(&fake_device, &state_root, true) {
            Err(BootError::Mount { fstype, .. }) => assert_eq!(fstype, "ext4"),
            other => panic!("expected ext4 BootError::Mount, got {other:?}"),
        }

        // Absent device with allow_ephemeral_state=false fails closed as ext4.
        match mount_state_partition(Path::new("/dev/nonexistent"), &state_root, false) {
            Err(BootError::Mount { fstype, .. }) => assert_eq!(fstype, "ext4"),
            other => {
                panic!("expected ext4 BootError::Mount when ephemeral disabled, got {other:?}")
            }
        }

        // Absent device with allow_ephemeral_state=true triggers tmpfs mount attempt (hits expected EPERM unprivileged).
        match mount_state_partition(Path::new("/dev/nonexistent"), &state_root, true) {
            Err(BootError::Mount { fstype, .. }) => assert_eq!(fstype, "tmpfs"),
            other => panic!("expected tmpfs BootError::Mount, got {other:?}"),
        }

        // --require-luks2 rejects plaintext files and absent devices fail-closed.
        let req_opts = LuksMountOptions::with_defaults(true, Path::new("/tmp/missing.sealed"));
        match mount_state_partition_with_luks(&fake_device, &state_root, true, &req_opts) {
            Err(BootError::Mount {
                fstype, message, ..
            }) => {
                assert_eq!(fstype, "luks2");
                assert!(message.contains("--require-luks2"));
            }
            other => panic!("expected luks2 rejection, got {other:?}"),
        }
        match mount_state_partition_with_luks(
            Path::new("/dev/nonexistent"),
            &state_root,
            true,
            &req_opts,
        ) {
            Err(BootError::Mount { fstype, .. }) => assert_eq!(fstype, "luks2"),
            other => panic!("expected luks2 rejection for absent device, got {other:?}"),
        }
    }

    #[test]
    fn power_request_rejects_symlink_oversized_fifo_and_unauthorized_uid() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real-req");
        fs::write(&target, "reboot\n").unwrap();
        let link = dir.path().join("power.link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(check_power_request(&link), None);
        assert!(target.exists());

        let big = dir.path().join("power.big");
        fs::write(&big, "r".repeat(65)).unwrap();
        assert_eq!(check_power_request(&big), None);
        assert!(big.exists());

        let fifo = dir.path().join("power.fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(check_power_request(&fifo), None);

        let wrong_uid = dir.path().join("power.uid");
        fs::write(&wrong_uid, "poweroff\n").unwrap();
        let disallowed = u32::MAX - 1;
        assert_eq!(check_power_request_owned(&wrong_uid, &[disallowed]), None);
        assert!(wrong_uid.exists());

        let shutdown_file = dir.path().join("power.shutdown");
        fs::write(&shutdown_file, "shutdown\n").unwrap();
        assert_eq!(
            check_power_request(&shutdown_file),
            Some(PowerAction::PowerOff)
        );
        assert!(!shutdown_file.exists());

        let maint_file = dir.path().join("power.maint");
        fs::write(&maint_file, "reboot-maintenance\n").unwrap();
        assert_eq!(check_power_request(&maint_file), Some(PowerAction::Reboot));
        assert!(!maint_file.exists());
    }

    #[test]
    fn ensure_runtime_dirs_reports_dir_io_on_file_conflict() {
        let dir = tempdir().unwrap();
        let bad_run = dir.path().join("run-file");
        fs::write(&bad_run, b"not-a-dir").unwrap();
        let state_root = dir.path().join("state");
        fs::create_dir_all(&state_root).unwrap();
        let err = ensure_runtime_dirs(&bad_run, &state_root).unwrap_err();
        assert!(matches!(err, BootError::DirIo { .. }));
    }

    #[test]
    fn mount_efivarfs_readonly_skips_missing_and_attempts_mount_when_present() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("absent-efivars");
        assert_eq!(
            mount_efivarfs_readonly(&missing).unwrap(),
            EfivarMountOutcome::Skipped
        );

        let present = dir.path().join("efivars");
        fs::create_dir_all(&present).unwrap();
        let res = mount_efivarfs_readonly(&present);
        assert!(
            matches!(res, Ok(EfivarMountOutcome::Skipped))
                || matches!(res, Err(BootError::Mount { ref fstype, .. }) if fstype == "efivarfs")
        );
    }

    #[test]
    fn prepares_cotis_runtime_dirs_with_least_privilege_modes() {
        let dir = tempdir().unwrap();
        let run_root = dir.path().join("run");
        let state_root = dir.path().join("state");
        let cg_root = dir.path().join("cg");
        let dev_root = dir.path().join("dev");
        fs::create_dir_all(&run_root).unwrap();
        fs::create_dir_all(&state_root).unwrap();
        fs::create_dir_all(&cg_root).unwrap();
        fs::create_dir_all(&dev_root).unwrap();
        ensure_runtime_dirs(&run_root, &state_root).unwrap();

        let specs = vec![
            SystemCotisSpec {
                name: "oquenad".to_owned(),
                exec_path: "/usr/libexec/ibitus/oquenad".to_owned(),
                args: vec![],
                memory_max_bytes: 1024,
                pids_max: 8,
                restart_on_failure: true,
                uid: Some(1001),
                gid: Some(1001),
                supplementary_gids: vec![1000, 1010],
                capabilities: vec![],
                after: vec![],
                ready_path: None,
                ready_timeout_ms: 0,
            },
            SystemCotisSpec {
                name: "rootless-none".to_owned(),
                exec_path: "/usr/libexec/ibitus/arond".to_owned(),
                args: vec![],
                memory_max_bytes: 1024,
                pids_max: 8,
                restart_on_failure: true,
                uid: None,
                gid: None,
                supplementary_gids: vec![],
                capabilities: vec![],
                after: vec![],
                ready_path: None,
                ready_timeout_ms: 0,
            },
        ];

        prepare_cotis_runtime_ownership(&run_root, &state_root, &cg_root, &dev_root, &specs)
            .unwrap();
        let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode_of(&run_root.join("ibitus/audit")), 0o2770);
        assert_eq!(mode_of(&run_root.join("ibitus/power")), 0o0700);
        assert_eq!(mode_of(&run_root.join("ibitus/power-pisasud")), 0o0700);
        assert_eq!(mode_of(&run_root.join("ibitus/ntpd-rs")), 0o0750);
        assert_eq!(mode_of(&run_root.join("ibitus/oquenad")), 0o2750);
        assert_eq!(mode_of(&run_root.join("ibitus/rootless-none")), 0o0750);
        assert_eq!(mode_of(&state_root.join("oquenad")), 0o2750);
        assert_eq!(mode_of(&state_root.join("certs")), 0o0750);
        assert_eq!(mode_of(&state_root.join("arond")), 0o0750);
        assert_eq!(mode_of(&state_root.join("maiand")), 0o0700);

        let nonroot_arond = vec![SystemCotisSpec {
            name: "arond".to_owned(),
            exec_path: "/usr/libexec/ibitus/arond".to_owned(),
            args: vec![],
            memory_max_bytes: 1024,
            pids_max: 8,
            restart_on_failure: true,
            uid: Some(1002),
            gid: Some(1002),
            supplementary_gids: vec![1000, 1010],
            capabilities: vec![],
            after: vec![],
            ready_path: None,
            ready_timeout_ms: 0,
        }];
        prepare_cotis_runtime_ownership(
            &run_root,
            &state_root,
            &cg_root,
            &dev_root,
            &nonroot_arond,
        )
        .unwrap();
        assert_eq!(mode_of(&run_root.join("ibitus/ntpd-rs")), 0o2750);

        // SR-10: root cgroup.procs must never be touched; only workloads/ and its 3 control files.
        let sr10_cg = dir.path().join("sr10-cgroup");
        let sr10_wl = sr10_cg.join("workloads");
        fs::create_dir_all(&sr10_wl).unwrap();
        fs::write(sr10_cg.join("cgroup.procs"), "").unwrap();
        for node in ["cgroup.procs", "cgroup.subtree_control", "cgroup.threads"] {
            fs::write(sr10_wl.join(node), "").unwrap();
        }
        let mut recorded = Vec::new();
        apply_ocad_cgroup_delegation(&sr10_cg, 1006, 1006, 1000, |path, u, g, mode| {
            recorded.push((path.to_path_buf(), u, g, mode));
            Ok(())
        })
        .unwrap();
        assert!(
            !recorded
                .iter()
                .any(|(p, ..)| p == &sr10_cg.join("cgroup.procs"))
        );
        assert_eq!(
            recorded,
            vec![
                (sr10_wl.clone(), 1006, 1000, Some(0o0750)),
                (sr10_wl.join("cgroup.procs"), 1006, 1006, None),
                (sr10_wl.join("cgroup.subtree_control"), 1006, 1006, None),
                (sr10_wl.join("cgroup.threads"), 1006, 1006, None),
            ]
        );
    }

    #[test]
    fn verify_mount_source_enforces_matching_ext4_mapper_device() {
        let dir = tempdir().unwrap();
        let mountinfo = dir.path().join("mountinfo");
        fs::write(
            &mountinfo,
            "42 1 252:0 / /var/lib/ibitus rw,nosuid,nodev,noexec - ext4 /dev/mapper/ibitus-state rw\n",
        )
        .unwrap();
        assert!(
            verify_mount_source(
                Path::new("/var/lib/ibitus"),
                Path::new("/dev/mapper/ibitus-state"),
                &mountinfo,
            )
            .is_ok()
        );
        assert!(
            verify_mount_source(
                Path::new("/var/lib/ibitus"),
                Path::new("/dev/vda6"),
                &mountinfo,
            )
            .is_err()
        );
        assert!(
            verify_mount_source(
                Path::new("/var/lib/other"),
                Path::new("/dev/mapper/ibitus-state"),
                &mountinfo,
            )
            .is_err()
        );
        fs::write(
            &mountinfo,
            "43 1 0:42 / /var/lib/ibitus rw,nosuid,nodev,noexec - tmpfs /dev/mapper/ibitus-state rw\n",
        )
        .unwrap();
        assert!(
            verify_mount_source(
                Path::new("/var/lib/ibitus"),
                Path::new("/dev/mapper/ibitus-state"),
                &mountinfo,
            )
            .is_err()
        );
    }

    #[test]
    fn ensure_runtime_dirs_sets_pisan_dir_to_0700() {
        let dir = tempdir().unwrap();
        let run_root = dir.path().join("run");
        let state_root = dir.path().join("state");
        fs::create_dir_all(&state_root).unwrap();
        ensure_runtime_dirs(&run_root, &state_root).unwrap();
        assert_eq!(
            fs::metadata(state_root.join("pisan"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[test]
    fn mount_esp_partition_skips_when_target_or_device_absent() {
        let dir = tempdir().unwrap();
        assert_eq!(
            mount_esp_partition(
                Path::new("/dev/nonexistent"),
                &dir.path().join("missing-esp"),
                None,
                None
            )
            .unwrap(),
            EspMountOutcome::Skipped
        );
        let esp = dir.path().join("esp");
        fs::create_dir_all(&esp).unwrap();
        assert_eq!(
            mount_esp_partition(Path::new("/dev/nonexistent"), &esp, Some(1003), Some(1003))
                .unwrap(),
            EspMountOutcome::Skipped
        );
        let fake_blk = dir.path().join("fake-vda1");
        fs::write(&fake_blk, b"not-blk").unwrap();
        assert!(matches!(
            mount_esp_partition(&fake_blk, &esp, None, None),
            Err(BootError::Mount { fstype, .. }) if fstype == "vfat"
        ));
    }

    #[test]
    fn power_action_falls_back_to_ro_on_ebusy_and_restores_rw_on_failed_reboot() {
        struct MockOps {
            ebusy_target: Option<PathBuf>,
            events: Vec<String>,
        }
        impl PowerMountOps for MockOps {
            fn sync_fs(&self) {}
            fn unmount_target(&mut self, target: &Path) -> Result<(), rustix::io::Errno> {
                if self.ebusy_target.as_deref() == Some(target) {
                    self.events
                        .push(format!("unmount-busy:{}", target.display()));
                    Err(rustix::io::Errno::BUSY)
                } else {
                    self.events.push(format!("unmount-ok:{}", target.display()));
                    Ok(())
                }
            }
            fn remount_ro(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
                self.events
                    .push(format!("remount-ro:{}", spec.target.display()));
                Ok(())
            }
            fn remount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
                self.events
                    .push(format!("remount-rw:{}", spec.target.display()));
                Ok(())
            }
            fn mount_rw(&mut self, spec: &MountRecoverySpec) -> Result<(), String> {
                self.events
                    .push(format!("mount-rw:{}", spec.target.display()));
                Ok(())
            }
            fn call_reboot(&mut self, _action: PowerAction) -> Result<(), String> {
                Err("EPERM simulated".to_owned())
            }
        }

        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let esp_dir = dir.path().join("esp");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&esp_dir).unwrap();
        let specs = [
            MountRecoverySpec {
                target: state_dir.clone(),
                source: PathBuf::from("/dev/mapper/ibitus-state"),
                fstype: "ext4",
                options: None,
            },
            MountRecoverySpec {
                target: esp_dir.clone(),
                source: PathBuf::from("/dev/vda1"),
                fstype: "vfat",
                options: Some("uid=1003,gid=1003,fmask=0027,dmask=0027,utf8,quiet".to_owned()),
            },
        ];
        let mut ops = MockOps {
            ebusy_target: Some(state_dir.clone()),
            events: Vec::new(),
        };
        let err =
            execute_host_power_action_inner(PowerAction::Reboot, &specs, &mut ops).unwrap_err();
        assert!(err.contains("EPERM"));
        assert!(
            ops.events
                .contains(&format!("remount-ro:{}", state_dir.display()))
        );
        assert!(
            ops.events
                .contains(&format!("remount-rw:{}", state_dir.display()))
        );
        assert!(
            ops.events
                .contains(&format!("unmount-ok:{}", esp_dir.display()))
        );
        assert!(
            ops.events
                .contains(&format!("mount-rw:{}", esp_dir.display()))
        );
    }
}
