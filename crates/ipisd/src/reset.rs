// SPDX-License-Identifier: Apache-2.0
//! Privileged PID 1 (`ipisd`) factory-reset execution delegated from unprivileged `oquenad` (`#149`).

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RawDir, SeekFrom as RustixSeekFrom, fchmod, fstat, fsync,
    open, openat, seek, statat, unlinkat,
};
use rustix::mount::{UnmountFlags, unmount};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bootstrap::PowerAction;
use crate::day0::write_atomic_file;
use crate::luks::{DEFAULT_CRYPTSETUP_BIN, DEFAULT_STATE_MAPPER_NAME, DEFAULT_TPM_DEVICE};

/// Default runtime path monitored by PID 1 `ipisd` for delegated `ResetNode` requests.
pub const DEFAULT_RESET_REQUEST_PATH: &str = "/run/ibitus/power/reset.request";
/// Default maintenance-mode marker written before destructive reset actions.
pub const DEFAULT_MAINTENANCE_MARKER_PATH: &str = "/run/ibitus/maintenance.mode";
/// Default `blkdiscard` binary path on immutable rootfs.
pub const DEFAULT_BLKDISCARD_BIN: &str = "/usr/sbin/blkdiscard";

const MAX_RESET_REQUEST_BYTES: usize = 4_096;
const MAX_RESET_REASON_BYTES: usize = 512;
const MAX_CMD_STDERR_BYTES: usize = 16 * 1024;
const CMD_TIMEOUT: Duration = Duration::from_secs(30);

const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
const LUKS2_BINARY_HEADER_BYTES: u64 = 4_096;
const MIN_LUKS2_HEADER_BYTES: u64 = 16_384;
const MAX_LUKS2_HEADER_BYTES: u64 = 4 * 1024 * 1024;
const LUKS2_HEADER_OFFSETS: &[u64] = &[
    16_384, 32_768, 65_536, 131_072, 262_144, 524_288, 1_048_576, 2_097_152, 4_194_304,
];
const DEFAULT_KEYSLOT_WIPE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LUKS2_WIPE_BYTES: u64 = 64 * 1024 * 1024;
const RANDOM_CHUNK_BYTES: usize = 65_536;
const MAX_TPM_RESPONSE_BYTES: usize = 4_096;
const TPM_POLL_TIMEOUT_MS: i64 = 5_000;

/// Schema version 1 reset request written by `oquenad` into `/run/ibitus/power/reset.request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetRequest {
    /// Request schema version (must equal `1`).
    pub schema_version: u32,
    /// `tecus` saga identifier recorded before delegation.
    pub saga_id: String,
    /// Erase persistent state directory contents, close dm-crypt, and wipe LUKS2 headers/keyslots.
    pub wipe_state_partition: bool,
    /// Shred TPM seal artifacts and issue `TPM2_Clear(TPM_RH_LOCKOUT)`.
    pub clear_tpm_seal: bool,
    /// Write maintenance marker and reboot (otherwise power off).
    pub reboot_to_maintenance: bool,
    /// Bounded operator audit reason string.
    #[serde(default)]
    pub reason: String,
}

/// Host paths used by PID 1 `ipisd` when executing a delegated [`ResetRequest`].
#[derive(Debug, Clone)]
pub struct HostResetConfig {
    /// Persistent state mountpoint (`/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Backing block device or image path for persistent state (`/dev/vda6`).
    pub state_device: PathBuf,
    /// Mounted ESP directory (`/boot/efi`).
    pub esp_mount: PathBuf,
    /// Path to the TPM-sealed LUKS2 blob on ESP.
    pub tpm_sealed_blob_path: PathBuf,
    /// Path to runtime maintenance mode marker.
    pub maintenance_marker_path: PathBuf,
    /// Path to `/dev/tpmrm0`.
    pub tpm_device: PathBuf,
    /// Path to `cryptsetup` (`ibitus-cryptsetup`).
    pub cryptsetup_bin: PathBuf,
    /// Path to `blkdiscard`.
    pub blkdiscard_bin: PathBuf,
    /// Active `dm-crypt` mapper name (`ibitus-state`).
    pub mapper_name: String,
}

impl HostResetConfig {
    /// Returns default production paths derived from `state_device` and `tpm_sealed_blob_path`.
    #[must_use]
    pub fn with_defaults(state_device: PathBuf, tpm_sealed_blob_path: PathBuf) -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/ibitus"),
            state_device,
            esp_mount: PathBuf::from("/boot/efi"),
            tpm_sealed_blob_path,
            maintenance_marker_path: PathBuf::from(DEFAULT_MAINTENANCE_MARKER_PATH),
            tpm_device: PathBuf::from(DEFAULT_TPM_DEVICE),
            cryptsetup_bin: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
            blkdiscard_bin: PathBuf::from(DEFAULT_BLKDISCARD_BIN),
            mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
        }
    }
}

/// Safely reads, validates, and unlinks a delegated [`ResetRequest`] owned by `allowed_uids`.
#[must_use]
pub fn check_reset_request_owned(
    request_path: &Path,
    allowed_uids: &[u32],
) -> Option<ResetRequest> {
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
    let max_u64 = u64::try_from(MAX_RESET_REQUEST_BYTES).unwrap_or(4_096);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return None;
    }

    let mut buf = Vec::with_capacity(MAX_RESET_REQUEST_BYTES + 1);
    File::from(fd)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_RESET_REQUEST_BYTES {
        return None;
    }
    let _ = fs::remove_file(request_path);

    let req: ResetRequest = serde_json::from_slice(&buf).ok()?;
    if req.schema_version != 1 {
        return None;
    }
    if req.reason.len() > MAX_RESET_REASON_BYTES {
        return None;
    }
    if !req.wipe_state_partition && !req.clear_tpm_seal && !req.reboot_to_maintenance {
        return None;
    }
    Some(req)
}

/// Executes privileged factory-reset steps as PID 1 after all System Cotes have stopped,
/// returning the follow-up [`PowerAction`].
pub fn execute_privileged_reset(
    req: &ResetRequest,
    cfg: &HostResetConfig,
) -> Result<PowerAction, String> {
    let mut noop = || {};
    execute_privileged_reset_with_pet(req, cfg, &mut noop)
}

/// Executes privileged factory-reset steps while invoking `pet` around potentially slow
/// shredding, TPM clear, and LUKS2 crypto-erase steps so the hardware watchdog stays fed.
pub fn execute_privileged_reset_with_pet(
    req: &ResetRequest,
    cfg: &HostResetConfig,
    pet: &mut dyn FnMut(),
) -> Result<PowerAction, String> {
    let mut errors = Vec::new();
    let rng = SystemRandom::new();

    pet();
    if req.reboot_to_maintenance {
        let payload = serde_json::json!({
            "maintenance": true,
            "reason": req.reason,
            "saga_id": req.saga_id,
        });
        match serde_json::to_vec(&payload) {
            Ok(encoded) => {
                if let Err(err) = write_atomic_file(&cfg.maintenance_marker_path, &encoded, 0o640) {
                    errors.push(format!("write maintenance marker: {err}"));
                }
            }
            Err(err) => errors.push(format!("serialize maintenance marker: {err}")),
        }
    }

    if req.clear_tpm_seal {
        let targets = [
            cfg.tpm_sealed_blob_path.clone(),
            cfg.state_dir.join("pisasu/luks-tpm2.token"),
            cfg.state_dir.join("pisasu/recovery-escrow.json"),
            cfg.state_dir.join("aron/jwt-signer.sealed"),
            cfg.state_dir.join("aron/jwt-signer.pkcs8"),
            cfg.state_dir.join("aron/ak.blob"),
            cfg.state_dir.join("aron/ak.sealed"),
            cfg.state_dir.join("oquenad/server.key"),
        ];
        for path in &targets {
            pet();
            if let Err(err) = shred_and_unlink_path(path, &rng) {
                errors.push(err);
            }
            pet();
        }
        pet();
        if let Err(err) = clear_tpm_device(&cfg.tpm_device) {
            errors.push(err);
        }
        pet();
    }

    if req.wipe_state_partition {
        if let Err(err) = wipe_state_directory_with_pet(&cfg.state_dir, &rng, pet) {
            errors.push(err);
        }
        pet();
        rustix::fs::sync();
        if cfg.state_dir.exists() && is_mountpoint_active(&cfg.state_dir) {
            match unmount(&cfg.state_dir, UnmountFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::INVAL) | Err(rustix::io::Errno::NOENT) => {}
                Err(err) => errors.push(format!("unmount state_dir: {err}")),
            }
        }
        let mapper_path = PathBuf::from("/dev/mapper").join(&cfg.mapper_name);
        if fs::symlink_metadata(&mapper_path).is_ok()
            && let Err(err) = close_dm_crypt(&cfg.cryptsetup_bin, &cfg.mapper_name)
        {
            errors.push(err);
        }
        pet();
        if let Err(err) = crypto_erase_luks2_header(&cfg.state_device, &cfg.blkdiscard_bin, &rng) {
            errors.push(err);
        }
        pet();
    }

    rustix::fs::sync();
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(if req.reboot_to_maintenance {
        PowerAction::Reboot
    } else {
        PowerAction::PowerOff
    })
}

fn is_mountpoint_active(mount_path: &Path) -> bool {
    let target = mount_path.to_string_lossy();
    let Ok(info) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    info.lines().any(|line| {
        line.split_once(" - ")
            .and_then(|(left, _)| left.split(' ').nth(4))
            .is_some_and(|mp| mp == target)
    })
}

fn os_err(err: rustix::io::Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(err.raw_os_error())
}

fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(os_err)
}

fn openat_dir_nofollow(dirfd: BorrowedFd<'_>, name: &OsStr) -> std::io::Result<OwnedFd> {
    openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(os_err)
}

fn read_dir_names(dirfd: BorrowedFd<'_>) -> std::io::Result<Vec<OsString>> {
    seek(dirfd, RustixSeekFrom::Start(0)).map_err(os_err)?;
    let mut buf = [MaybeUninit::<u8>::uninit(); 8_192];
    let mut names = Vec::new();
    let mut raw = RawDir::new(dirfd, &mut buf);
    while let Some(entry_res) = raw.next() {
        let entry = entry_res.map_err(os_err)?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(names)
}

fn openat_regular_for_shred(dirfd: BorrowedFd<'_>, name: &OsStr) -> std::io::Result<(File, u64)> {
    let st = statat(dirfd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(os_err)?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "refusing non-regular file during cryptographic wipe",
        ));
    }
    if st.st_nlink > 1 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "refusing hardlinked file during cryptographic wipe",
        ));
    }
    let wr_flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let wr_fd = match openat(dirfd, name, wr_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::ACCESS) => {
            let ro_fd = openat(
                dirfd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(os_err)?;
            let ro_st = fstat(&ro_fd).map_err(os_err)?;
            if FileType::from_raw_mode(ro_st.st_mode) != FileType::RegularFile || ro_st.st_nlink > 1
            {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "read-only wipe target failed identity validation",
                ));
            }
            fchmod(&ro_fd, Mode::from_raw_mode(0o600)).map_err(os_err)?;
            let reopened = openat(dirfd, name, wr_flags, Mode::empty()).map_err(os_err)?;
            let wr_st = fstat(&reopened).map_err(os_err)?;
            if wr_st.st_dev != ro_st.st_dev || wr_st.st_ino != ro_st.st_ino {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "wipe target identity changed across fchmod",
                ));
            }
            reopened
        }
        Err(err) => return Err(os_err(err)),
    };
    let wr_st = fstat(&wr_fd).map_err(os_err)?;
    if FileType::from_raw_mode(wr_st.st_mode) != FileType::RegularFile || wr_st.st_nlink > 1 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "opened wipe target failed identity validation",
        ));
    }
    Ok((File::from(wr_fd), u64::try_from(wr_st.st_size).unwrap_or(0)))
}

fn overwrite_region_random(
    file: &mut File,
    offset: u64,
    length: u64,
    rng: &SystemRandom,
) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek offset {offset}: {e}"))?;
    let mut chunk = Zeroizing::new(vec![0u8; RANDOM_CHUNK_BYTES]);
    let mut remaining = length;
    while remaining > 0 {
        rng.fill(chunk.as_mut_slice())
            .map_err(|_| "CSPRNG wipe generation failed".to_owned())?;
        let take =
            usize::try_from(remaining.min(u64::try_from(RANDOM_CHUNK_BYTES).unwrap_or(65_536)))
                .unwrap_or(RANDOM_CHUNK_BYTES);
        let slice = chunk
            .get(..take)
            .ok_or_else(|| "wipe chunk slice out of bounds".to_owned())?;
        file.write_all(slice)
            .map_err(|e| format!("write random wipe bytes: {e}"))?;
        remaining = remaining.saturating_sub(u64::try_from(take).unwrap_or(0));
    }
    Ok(())
}

fn shred_and_unlink_path(path: &Path, rng: &SystemRandom) -> Result<bool, String> {
    let Some(file_name) = path.file_name() else {
        return Err(format!("wipe target '{}' lacks filename", path.display()));
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dirfd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "open parent '{}' for wipe: {err}",
                parent.display()
            ));
        }
    };
    let st = match statat(dirfd.as_fd(), file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(err) => return Err(format!("stat '{}': {err}", path.display())),
    };
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Symlink {
        unlinkat(dirfd.as_fd(), file_name, AtFlags::empty())
            .map_err(|e| format!("unlink symlink '{}': {e}", path.display()))?;
        let _ = fsync(dirfd.as_fd());
        return Ok(true);
    }
    if ft != FileType::RegularFile {
        return Err(format!(
            "wipe target '{}' is not a regular file",
            path.display()
        ));
    }
    let (mut file, len) = openat_regular_for_shred(dirfd.as_fd(), file_name)
        .map_err(|e| format!("open '{}' for shred: {e}", path.display()))?;
    if len > 0 {
        overwrite_region_random(&mut file, 0, len, rng)?;
        file.sync_all()
            .map_err(|e| format!("sync shredded '{}': {e}", path.display()))?;
    }
    drop(file);
    unlinkat(dirfd.as_fd(), file_name, AtFlags::empty())
        .map_err(|e| format!("unlink '{}': {e}", path.display()))?;
    let _ = fsync(dirfd.as_fd());
    Ok(true)
}

fn wipe_state_directory_with_pet(
    state_dir: &Path,
    rng: &SystemRandom,
    pet: &mut dyn FnMut(),
) -> Result<usize, String> {
    let dirfd = match open_dir_nofollow(state_dir) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(format!("open state_dir '{}': {err}", state_dir.display()));
        }
    };
    let mut errors = Vec::new();
    let removed = wipe_dirfd_contents(dirfd.as_fd(), state_dir, rng, pet, &mut errors);
    if let Err(err) = fsync(dirfd.as_fd()) {
        errors.push(format!("fsync state_dir '{}': {err}", state_dir.display()));
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(removed)
}

fn wipe_dirfd_contents(
    dirfd: BorrowedFd<'_>,
    label: &Path,
    rng: &SystemRandom,
    pet: &mut dyn FnMut(),
    errors: &mut Vec<String>,
) -> usize {
    let names = match read_dir_names(dirfd) {
        Ok(list) => list,
        Err(err) => {
            errors.push(format!("readdir '{}': {err}", label.display()));
            return 0;
        }
    };
    let mut removed = 0usize;
    for name in names {
        pet();
        let entry_path = label.join(&name);
        let st = match statat(dirfd, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(err) => {
                errors.push(format!("stat '{}': {err}", entry_path.display()));
                continue;
            }
        };
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {
                let child = match openat_dir_nofollow(dirfd, &name) {
                    Ok(fd) => fd,
                    Err(err) => {
                        errors.push(format!("open dir '{}': {err}", entry_path.display()));
                        continue;
                    }
                };
                removed = removed.saturating_add(wipe_dirfd_contents(
                    child.as_fd(),
                    &entry_path,
                    rng,
                    pet,
                    errors,
                ));
                drop(child);
                match unlinkat(dirfd, &name, AtFlags::REMOVEDIR) {
                    Ok(()) => removed = removed.saturating_add(1),
                    Err(err) => {
                        errors.push(format!("rmdir '{}': {err}", entry_path.display()));
                    }
                }
            }
            FileType::RegularFile => {
                match openat_regular_for_shred(dirfd, &name).and_then(|(mut f, len)| {
                    if len > 0 {
                        overwrite_region_random(&mut f, 0, len, rng)
                            .map_err(std::io::Error::other)?;
                        f.sync_all()?;
                    }
                    Ok(())
                }) {
                    Ok(()) => match unlinkat(dirfd, &name, AtFlags::empty()) {
                        Ok(()) => removed = removed.saturating_add(1),
                        Err(err) => {
                            errors.push(format!("unlink '{}': {err}", entry_path.display()));
                        }
                    },
                    Err(err) => errors.push(format!("shred '{}': {err}", entry_path.display())),
                }
            }
            _ => match unlinkat(dirfd, &name, AtFlags::empty()) {
                Ok(()) => removed = removed.saturating_add(1),
                Err(err) => errors.push(format!("unlink '{}': {err}", entry_path.display())),
            },
        }
    }
    removed
}

/// Builds the 27-byte `TPM2_Clear(TPM_RH_LOCKOUT)` command frame using `TPM_RS_PW`.
#[must_use]
pub fn build_tpm2_clear_command() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(27);
    cmd.extend_from_slice(&0x8002u16.to_be_bytes());
    cmd.extend_from_slice(&27u32.to_be_bytes());
    cmd.extend_from_slice(&0x0000_0126u32.to_be_bytes());
    cmd.extend_from_slice(&0x4000_000Au32.to_be_bytes());
    cmd.extend_from_slice(&9u32.to_be_bytes());
    cmd.extend_from_slice(&0x4000_0009u32.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.push(0u8);
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd
}

/// Sends `TPM2_Clear(TPM_RH_LOCKOUT)` to `tpm_device` if it exists as a character device.
pub fn clear_tpm_device(tpm_device: &Path) -> Result<bool, String> {
    let fd = match open(
        tpm_device,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(err) => {
            return Err(format!("open TPM device '{}': {err}", tpm_device.display()));
        }
    };
    let st = fstat(&fd).map_err(|e| format!("fstat TPM device: {e}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(format!(
            "TPM device '{}' is not a character device",
            tpm_device.display()
        ));
    }
    let mut file = File::from(fd);
    let cmd = build_tpm2_clear_command();
    file.write_all(&cmd)
        .map_err(|e| format!("write TPM2_Clear: {e}"))?;
    let ts = Timespec {
        tv_sec: TPM_POLL_TIMEOUT_MS / 1000,
        tv_nsec: (TPM_POLL_TIMEOUT_MS % 1000) * 1_000_000,
    };
    let mut pfd = [PollFd::new(&file, PollFlags::IN)];
    match poll(&mut pfd, Some(&ts)) {
        Ok(0) => return Err("timed out waiting for TPM2_Clear response".to_owned()),
        Ok(_) => {}
        Err(err) => return Err(format!("poll TPM2_Clear response: {err}")),
    }
    let mut resp = Zeroizing::new(vec![0u8; MAX_TPM_RESPONSE_BYTES]);
    let n = file
        .read(resp.as_mut_slice())
        .map_err(|e| format!("read TPM2_Clear response: {e}"))?;
    if n < 10 {
        return Err(format!("truncated TPM2_Clear response ({n} bytes)"));
    }
    let rc_bytes = resp
        .get(6..10)
        .ok_or_else(|| "TPM2_Clear response header out of bounds".to_owned())?;
    let rc = u32::from_be_bytes([rc_bytes[0], rc_bytes[1], rc_bytes[2], rc_bytes[3]]);
    if rc != 0 {
        return Err(format!("TPM2_Clear failed with response code 0x{rc:08x}"));
    }
    Ok(true)
}

fn read_header_at(
    file: &mut File,
    offset: u64,
    total_len: u64,
    expected_magic: &[u8; 6],
) -> Result<Option<u64>, String> {
    if offset.saturating_add(16) > total_len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek LUKS2 header at {offset}: {e}"))?;
    let mut prefix = Vec::with_capacity(16);
    Read::by_ref(file)
        .take(16)
        .read_to_end(&mut prefix)
        .map_err(|e| format!("read LUKS2 header at {offset}: {e}"))?;
    if prefix.len() < 16 || prefix.get(0..6) != Some(expected_magic.as_slice()) {
        return Ok(None);
    }
    let version = u16::from_be_bytes([
        prefix.get(6).copied().unwrap_or(0),
        prefix.get(7).copied().unwrap_or(0),
    ]);
    if version != 2 {
        return Ok(None);
    }
    let hdr_size = u64::from_be_bytes([
        prefix.get(8).copied().unwrap_or(0),
        prefix.get(9).copied().unwrap_or(0),
        prefix.get(10).copied().unwrap_or(0),
        prefix.get(11).copied().unwrap_or(0),
        prefix.get(12).copied().unwrap_or(0),
        prefix.get(13).copied().unwrap_or(0),
        prefix.get(14).copied().unwrap_or(0),
        prefix.get(15).copied().unwrap_or(0),
    ]);
    if !(MIN_LUKS2_HEADER_BYTES..=MAX_LUKS2_HEADER_BYTES).contains(&hdr_size)
        || !hdr_size.is_power_of_two()
    {
        return Ok(None);
    }
    Ok(Some(hdr_size))
}

fn parse_json_u64(val: Option<&serde_json::Value>) -> Option<u64> {
    match val? {
        serde_json::Value::String(s) => s.parse::<u64>().ok(),
        serde_json::Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn compute_luks2_wipe_end(
    file: &mut File,
    hdr_size: u64,
    json_offset: Option<u64>,
    total_len: u64,
) -> u64 {
    let base = hdr_size.saturating_mul(2);
    let mut target_end = base;
    let mut parsed_json = false;
    if let Some(j_off) = json_offset {
        let max_json_len = hdr_size.saturating_sub(LUKS2_BINARY_HEADER_BYTES);
        let avail = total_len.saturating_sub(j_off).min(max_json_len);
        if avail > 0 && file.seek(SeekFrom::Start(j_off)).is_ok() {
            let mut raw = Vec::new();
            if Read::by_ref(file).take(avail).read_to_end(&mut raw).is_ok() {
                let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                if let Some(slice) = raw.get(..nul_pos)
                    && let Ok(doc) = serde_json::from_slice::<serde_json::Value>(slice)
                {
                    parsed_json = true;
                    let mut seg_min: Option<u64> = None;
                    if let Some(segments) =
                        doc.get("segments").and_then(serde_json::Value::as_object)
                    {
                        for seg in segments.values() {
                            if let Some(off) = parse_json_u64(seg.get("offset")) {
                                seg_min = Some(seg_min.map_or(off, |cur| cur.min(off)));
                            }
                        }
                    }
                    let mut keyslot_end = 0u64;
                    if let Some(keyslots) =
                        doc.get("keyslots").and_then(serde_json::Value::as_object)
                    {
                        for ks in keyslots.values() {
                            if let Some(area) = ks.get("area")
                                && let Some(off) = parse_json_u64(area.get("offset"))
                                && let Some(sz) = parse_json_u64(area.get("size"))
                            {
                                keyslot_end = keyslot_end.max(off.saturating_add(sz));
                            }
                        }
                    }
                    if let Some(sm) = seg_min
                        && sm > base
                    {
                        target_end = sm.max(keyslot_end);
                    } else if keyslot_end > base {
                        target_end = keyslot_end;
                    }
                }
            }
        }
    }
    if !parsed_json {
        target_end = base.max(DEFAULT_KEYSLOT_WIPE_BYTES);
    }
    target_end.min(MAX_LUKS2_WIPE_BYTES).min(total_len)
}

/// Cryptographically erases primary and secondary LUKS2 headers and keyslot area when `path`
/// contains a valid LUKS2 container header. Returns `Ok(false)` if `path` is absent or not LUKS2.
pub fn crypto_erase_luks2_header(
    path: &Path,
    blkdiscard_bin: &Path,
    rng: &SystemRandom,
) -> Result<bool, String> {
    let fd = match open(
        path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(err) => return Err(format!("open LUKS2 target '{}': {err}", path.display())),
    };
    let st = fstat(&fd).map_err(|e| format!("fstat '{}': {e}", path.display()))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        ));
    }
    let mut file = File::from(fd);
    let total_len = file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("seek LUKS2 target '{}': {e}", path.display()))?;
    let hdr_info = if let Some(h) = read_header_at(&mut file, 0, total_len, LUKS2_MAGIC)? {
        Some((
            h,
            (total_len > LUKS2_BINARY_HEADER_BYTES).then_some(LUKS2_BINARY_HEADER_BYTES),
        ))
    } else {
        let mut found = None;
        for &offset in LUKS2_HEADER_OFFSETS {
            if offset.saturating_add(16) > total_len {
                break;
            }
            if let Some(h) = read_header_at(&mut file, offset, total_len, LUKS2_SECONDARY_MAGIC)?
                && h == offset
            {
                let js = offset.saturating_add(LUKS2_BINARY_HEADER_BYTES);
                found = Some((h, (total_len > js).then_some(js)));
                break;
            }
        }
        found
    };
    let Some((hdr_size, json_offset)) = hdr_info else {
        return Ok(false);
    };
    let wipe_end = compute_luks2_wipe_end(&mut file, hdr_size, json_offset, total_len);
    overwrite_region_random(&mut file, 0, wipe_end, rng)?;
    file.sync_all()
        .map_err(|e| format!("sync erased LUKS2 target '{}': {e}", path.display()))?;
    if ft == FileType::BlockDevice {
        let len_str = wipe_end.to_string();
        let secure_args = ["--secure", "--offset", "0", "--length", &len_str, "--"];
        if run_bounded_cmd(blkdiscard_bin, &secure_args, Some(path)).is_err() {
            let plain_args = ["--offset", "0", "--length", &len_str, "--"];
            let _ = run_bounded_cmd(blkdiscard_bin, &plain_args, Some(path));
        }
    }
    Ok(true)
}

fn close_dm_crypt(cryptsetup_bin: &Path, mapper_name: &str) -> Result<(), String> {
    let args = ["close", "--disable-udev", "--", mapper_name];
    run_bounded_cmd(cryptsetup_bin, &args, None).map(|_| ())
}

fn run_bounded_cmd(bin: &Path, args: &[&str], trailing_arg: Option<&Path>) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(p) = trailing_arg {
        cmd.arg(p);
    }
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn '{}': {e}", bin.display()))?;
    let stderr_handle = child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe
                .take(u64::try_from(MAX_CMD_STDERR_BYTES).unwrap_or(16_384))
                .read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("command '{}' timed out", bin.display()));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(format!("wait '{}': {err}", bin.display()));
            }
        }
    };
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if !status.success() {
        return Err(format!(
            "'{}' exited {status}: {}",
            bin.display(),
            String::from_utf8_lossy(&stderr_bytes).trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn check_reset_request_validates_uid_symlink_size_schema_and_flags() {
        let dir = tempdir().unwrap();
        let req_path = dir.path().join("reset.request");
        let valid = serde_json::json!({
            "schema_version": 1,
            "saga_id": "01JTEST",
            "wipe_state_partition": true,
            "clear_tpm_seal": true,
            "reboot_to_maintenance": true,
            "reason": "unit-test"
        });
        fs::write(&req_path, serde_json::to_vec(&valid).unwrap()).unwrap();
        let parsed = check_reset_request_owned(&req_path, &[rustix::process::geteuid().as_raw()])
            .expect("valid reset request");
        assert!(parsed.wipe_state_partition && parsed.clear_tpm_seal);
        assert!(!req_path.exists());

        // Reject wrong owner.
        fs::write(&req_path, serde_json::to_vec(&valid).unwrap()).unwrap();
        assert!(check_reset_request_owned(&req_path, &[u32::MAX - 1]).is_none());
        assert!(req_path.exists());

        // Reject symlink.
        let link = dir.path().join("reset.link");
        std::os::unix::fs::symlink(&req_path, &link).unwrap();
        assert!(check_reset_request_owned(&link, &[rustix::process::geteuid().as_raw()]).is_none());

        // Reject oversized.
        fs::write(&req_path, vec![b'a'; MAX_RESET_REQUEST_BYTES + 1]).unwrap();
        assert!(
            check_reset_request_owned(&req_path, &[rustix::process::geteuid().as_raw()]).is_none()
        );

        // Reject unsupported schema and empty actions.
        let bad_schema = serde_json::json!({
            "schema_version": 2,
            "saga_id": "x",
            "wipe_state_partition": true,
            "clear_tpm_seal": false,
            "reboot_to_maintenance": false
        });
        fs::write(&req_path, serde_json::to_vec(&bad_schema).unwrap()).unwrap();
        assert!(
            check_reset_request_owned(&req_path, &[rustix::process::geteuid().as_raw()]).is_none()
        );

        let no_ops = serde_json::json!({
            "schema_version": 1,
            "saga_id": "x",
            "wipe_state_partition": false,
            "clear_tpm_seal": false,
            "reboot_to_maintenance": false
        });
        fs::write(&req_path, serde_json::to_vec(&no_ops).unwrap()).unwrap();
        assert!(
            check_reset_request_owned(&req_path, &[rustix::process::geteuid().as_raw()]).is_none()
        );
    }

    #[test]
    fn execute_privileged_reset_shreds_seals_wipes_state_and_erases_luks2_headers() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(state_dir.join("aron")).unwrap();
        fs::create_dir_all(state_dir.join("oquenad")).unwrap();
        fs::write(state_dir.join("aron/jwt-signer.sealed"), b"sealed-secret").unwrap();
        fs::write(state_dir.join("aron/ak.blob"), b"ak-blob-secret").unwrap();
        fs::write(state_dir.join("oquenad/server.key"), b"key-bytes").unwrap();
        fs::write(state_dir.join("extra.bin"), b"payload").unwrap();

        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&outside, state_dir.join("escape-link")).unwrap();

        let esp_blob = dir.path().join("esp/state-luks.sealed");
        fs::create_dir_all(esp_blob.parent().unwrap()).unwrap();
        fs::write(&esp_blob, b"sealed-luks").unwrap();

        // Build synthetic primary+secondary LUKS2 file.
        let luks_file = dir.path().join("state.luks2");
        let hdr_size = 16_384u64;
        let mut raw = vec![0u8; 65_536];
        raw[0..6].copy_from_slice(LUKS2_MAGIC);
        raw[6..8].copy_from_slice(&2u16.to_be_bytes());
        raw[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        raw[hdr_size as usize..hdr_size as usize + 6].copy_from_slice(LUKS2_SECONDARY_MAGIC);
        raw[hdr_size as usize + 6..hdr_size as usize + 8].copy_from_slice(&2u16.to_be_bytes());
        raw[hdr_size as usize + 8..hdr_size as usize + 16].copy_from_slice(&hdr_size.to_be_bytes());
        fs::write(&luks_file, &raw).unwrap();

        let marker = dir.path().join("run/maintenance.mode");
        let cfg = HostResetConfig {
            state_dir: state_dir.clone(),
            state_device: luks_file.clone(),
            esp_mount: dir.path().join("esp"),
            tpm_sealed_blob_path: esp_blob.clone(),
            maintenance_marker_path: marker.clone(),
            tpm_device: dir.path().join("no-tpmrm0"),
            cryptsetup_bin: PathBuf::from("/usr/bin/false"),
            blkdiscard_bin: PathBuf::from("/usr/bin/false"),
            mapper_name: "nonexistent-reset-mapper".to_owned(),
        };
        let req = ResetRequest {
            schema_version: 1,
            saga_id: "01JRESET".to_owned(),
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: true,
            reason: "factory-reset-test".to_owned(),
        };
        let mut pet_calls = 0usize;
        let action = execute_privileged_reset_with_pet(&req, &cfg, &mut || {
            pet_calls = pet_calls.saturating_add(1);
        })
        .unwrap();
        assert!(
            pet_calls > 10,
            "expected repeated watchdog pet calls during reset"
        );
        assert_eq!(action, PowerAction::Reboot);
        assert!(marker.exists());
        assert!(!esp_blob.exists());
        assert!(!state_dir.join("aron/ak.blob").exists());
        assert!(state_dir.is_dir());
        assert!(fs::read_dir(&state_dir).unwrap().next().is_none());
        assert_eq!(fs::read(&outside).unwrap(), b"keep-me");

        let after_luks = fs::read(&luks_file).unwrap();
        assert_ne!(&after_luks[0..6], LUKS2_MAGIC);
        assert_ne!(
            &after_luks[hdr_size as usize..hdr_size as usize + 6],
            LUKS2_SECONDARY_MAGIC
        );

        // Non-chardev TPM device fails closed.
        let bad_tpm = dir.path().join("fake-tpm");
        fs::write(&bad_tpm, b"x").unwrap();
        assert!(clear_tpm_device(&bad_tpm).is_err());
        assert_eq!(build_tpm2_clear_command().len(), 27);
    }
}
