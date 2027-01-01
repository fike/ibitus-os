// SPDX-License-Identifier: Apache-2.0
//! Remote cryptographic wipe and factory-reset primitives for `oquenad` (`#29`).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ibitus_cotis_rt::dirfs::{
    EntryKind, create_marker_file_atomic, fsync_dir, open_char_device_nofollow, open_dir_nofollow,
    open_file_for_luks_erase, openat_dir_nofollow, openat_regular_for_shred, poll_readable,
    poll_writable, read_dir_names, statat_kind_nofollow, unlinkat_in_dir,
};
use zeroize::Zeroizing;

/// Default runtime marker instructing Day-0/boot tooling to enter Maintenance Mode.
pub const DEFAULT_MAINTENANCE_MARKER_PATH: &str = "/run/ibitus/maintenance.mode";
/// Default TPM 2.0 PCR-sealed LUKS2 blob path on the ESP.
pub const DEFAULT_TPM_SEALED_BLOB_PATH: &str = "/boot/efi/EFI/ibitus/state-luks.sealed";
/// Default persistent state directory root.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/ibitus";
/// Default `blkdiscard` binary path on immutable rootfs.
const DEFAULT_BLKDISCARD_BIN: &str = "/usr/sbin/blkdiscard";
/// LUKS2 primary magic bytes (`"LUKS\xba\xbe"`).
const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
/// LUKS2 secondary (backup) magic bytes (`"SKUL\xba\xbe"`).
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

/// Configurable target paths for remote cryptographic wipe and factory reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetConfig {
    /// Persistent state directory root (default `/var/lib/ibitus`).
    pub state_dir: PathBuf,
    /// Optional raw LUKS2 block device or image path whose headers and keyslots will be erased.
    pub luks_device: Option<PathBuf>,
    /// TPM 2.0 PCR-sealed LUKS2 blob path on the ESP.
    pub tpm_sealed_blob_path: PathBuf,
    /// Maintenance-mode marker JSON path written before destructive reset steps.
    pub maintenance_marker_path: PathBuf,
    /// Optional TPM 2.0 resource manager device node (e.g. `/dev/tpmrm0`) for `TPM2_Clear`.
    pub tpm_device: Option<PathBuf>,
}

impl Default for ResetConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            luks_device: None,
            tpm_sealed_blob_path: PathBuf::from(DEFAULT_TPM_SEALED_BLOB_PATH),
            maintenance_marker_path: PathBuf::from(DEFAULT_MAINTENANCE_MARKER_PATH),
            tpm_device: None,
        }
    }
}

/// Validates that `confirmation_token` equals `RESET:<node_id>` in constant time without
/// echoing the expected token on mismatch.
pub fn validate_reset_confirmation(node_id: &str, token: &str) -> Result<(), String> {
    let trimmed_id = node_id.trim();
    if trimmed_id.is_empty() {
        return Err("node_id is empty; refusing factory reset".to_owned());
    }
    let expected = format!("RESET:{trimmed_id}");
    if verify_slices_are_equal(token.as_bytes(), expected.as_bytes()).is_err() {
        return Err("invalid confirmation_token".to_owned());
    }
    Ok(())
}

/// Returns `true` when `state_dir` requires an explicit `--luks-device` because either
/// `pisasu/luks-tpm2.token` is present or kernel `mountinfo` + `sysfs` report a `CRYPT-` backing.
#[must_use]
pub fn state_partition_requires_luks_device(
    state_dir: &Path,
    mountinfo_path: &Path,
    sys_block_root: &Path,
) -> bool {
    let token_path = state_dir.join("pisasu/luks-tpm2.token");
    if fs::symlink_metadata(&token_path).is_ok() {
        return true;
    }
    let Ok(mountinfo) = fs::read_to_string(mountinfo_path) else {
        return false;
    };
    let resolved = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let target_str = resolved.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_dev = "";
    for line in mountinfo.lines() {
        let Some((left, _right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_cols = left.split_whitespace();
        let Some(dev_id) = left_cols.nth(2) else {
            continue;
        };
        let Some(mountpoint) = left_cols.nth(1) else {
            continue;
        };
        let matches = mountpoint == "/"
            || target_str == mountpoint
            || target_str.starts_with(&format!("{mountpoint}/"));
        if matches && mountpoint.len() >= best_len {
            best_len = mountpoint.len();
            best_dev = dev_id;
        }
    }
    if best_dev.is_empty() {
        return false;
    }
    let Ok(entries) = fs::read_dir(sys_block_root) else {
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
        if fs::read_to_string(dir.join("dev"))
            .ok()
            .is_some_and(|v| v.trim() == best_dev)
        {
            return fs::read_to_string(dir.join("dm/uuid"))
                .ok()
                .is_some_and(|uuid| uuid.trim().starts_with("CRYPT-"));
        }
    }
    false
}

/// Cryptographically erases the full primary and secondary LUKS2 headers (`2 * hdr_size`) and
/// the binary keyslot region up to `data_offset` by overwriting with CSPRNG bytes via
/// `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Supports retrying after an interrupted wipe where only the secondary `SKUL\xba\xbe` header
/// remains intact. Returns `Ok(false)` when `path` does not exist; fails closed otherwise.
pub fn crypto_erase_luks2_header(path: &Path) -> Result<bool, String> {
    let Some((mut file, ft, raw_len)) = open_file_for_luks_erase(path)
        .map_err(|e| format!("open LUKS2 target '{}': {e}", path.display()))?
    else {
        return Ok(false);
    };
    if ft != EntryKind::RegularFile && ft != EntryKind::BlockDevice {
        return Err(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        ));
    }

    let total_len = if ft == EntryKind::BlockDevice {
        file.seek(SeekFrom::End(0))
            .map_err(|e| format!("seek LUKS2 target '{}': {e}", path.display()))?
    } else {
        raw_len
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewind LUKS2 target '{}': {e}", path.display()))?;

    let (hdr_size, json_offset) = detect_luks2_header(&mut file, total_len, path)?;
    let wipe_end = compute_luks2_wipe_end(&mut file, hdr_size, json_offset, total_len);
    let rng = SystemRandom::new();
    overwrite_region_random(&mut file, 0, wipe_end, &rng)?;
    file.sync_all()
        .map_err(|e| format!("sync LUKS2 target '{}': {e}", path.display()))?;

    if ft == EntryKind::BlockDevice {
        best_effort_blkdiscard(path, wipe_end);
    }
    Ok(true)
}

/// Builds the standard 27-byte `TPM2_Clear(TPM_RH_LOCKOUT)` command frame using `TPM_RS_PW`.
#[must_use]
pub fn build_tpm2_clear_command() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(27);
    cmd.extend_from_slice(&0x8002u16.to_be_bytes()); // TPM_ST_SESSIONS
    cmd.extend_from_slice(&27u32.to_be_bytes()); // commandSize
    cmd.extend_from_slice(&0x0000_0126u32.to_be_bytes()); // TPM_CC_CLEAR
    cmd.extend_from_slice(&0x4000_000Au32.to_be_bytes()); // TPM_RH_LOCKOUT
    cmd.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    cmd.extend_from_slice(&0x4000_0009u32.to_be_bytes()); // TPM_RS_PW
    cmd.extend_from_slice(&0u16.to_be_bytes()); // nonceCaller size
    cmd.push(0u8); // sessionAttributes
    cmd.extend_from_slice(&0u16.to_be_bytes()); // hmac size
    cmd
}

fn parse_tpm2_clear_response(resp: &[u8], bytes_read: usize) -> Result<(), String> {
    if bytes_read < 10 {
        return Err(format!(
            "truncated TPM2_Clear response ({bytes_read} bytes)"
        ));
    }
    let size_bytes = resp
        .get(2..6)
        .ok_or_else(|| "TPM2_Clear response size out of bounds".to_owned())?;
    let declared_size =
        u32::from_be_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]);
    let declared_usize = usize::try_from(declared_size)
        .map_err(|_| "TPM2_Clear response size overflow".to_owned())?;
    if declared_usize < 10 || declared_usize != bytes_read {
        return Err(format!(
            "TPM2_Clear responseSize mismatch (declared={declared_usize}, read={bytes_read})"
        ));
    }
    let rc_bytes = resp
        .get(6..10)
        .ok_or_else(|| "TPM2_Clear response header out of bounds".to_owned())?;
    let rc = u32::from_be_bytes([rc_bytes[0], rc_bytes[1], rc_bytes[2], rc_bytes[3]]);
    if rc != 0 {
        return Err(format!("TPM2_Clear failed with response code 0x{rc:08x}"));
    }
    Ok(())
}

/// Sends `TPM2_Clear(TPM_RH_LOCKOUT)` to `tpm_device` when configured. Returns `Ok(false)` if
/// `tpm_device` is `None` or does not exist; fails closed on invalid device type or non-zero RC.
pub fn clear_tpm_device_if_configured(tpm_device: Option<&Path>) -> Result<bool, String> {
    let Some(dev) = tpm_device else {
        return Ok(false);
    };
    let Some(mut file) = open_char_device_nofollow(dev)
        .map_err(|e| format!("open TPM device '{}': {e}", dev.display()))?
    else {
        return Ok(false);
    };

    let cmd = build_tpm2_clear_command();
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_millis(u64::try_from(TPM_POLL_TIMEOUT_MS).unwrap_or(5_000));
    let mut written = 0usize;
    while written < cmd.len() {
        let Some(rem) = cmd.get(written..) else {
            break;
        };
        match file.write(rem) {
            Ok(0) => {
                return Err(format!(
                    "short write (EOF) sending TPM2_Clear to '{}'",
                    dev.display()
                ));
            }
            Ok(n) => written = written.saturating_add(n),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let left_ms = i64::try_from(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis(),
                )
                .unwrap_or(0);
                if left_ms <= 0
                    || !poll_writable(&file, left_ms)
                        .map_err(|e| format!("poll TPM device writable '{}': {e}", dev.display()))?
                {
                    return Err(format!(
                        "timed out writing TPM2_Clear command to '{}'",
                        dev.display()
                    ));
                }
            }
            Err(err) => {
                return Err(format!("write TPM2_Clear to '{}': {err}", dev.display()));
            }
        }
    }

    let mut resp = Zeroizing::new(vec![0u8; MAX_TPM_RESPONSE_BYTES]);
    let n = loop {
        match file.read(resp.as_mut_slice()) {
            Ok(read_n) => break read_n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let left_ms = i64::try_from(
                    deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis(),
                )
                .unwrap_or(0);
                if left_ms <= 0
                    || !poll_readable(&file, left_ms)
                        .map_err(|e| format!("poll TPM device '{}': {e}", dev.display()))?
                {
                    return Err(format!(
                        "timed out waiting for TPM2_Clear response on '{}'",
                        dev.display()
                    ));
                }
            }
            Err(err) => {
                return Err(format!(
                    "read TPM2_Clear response from '{}': {err}",
                    dev.display()
                ));
            }
        }
    };
    parse_tpm2_clear_response(resp.as_slice(), n)
        .map_err(|err| format!("{err} on '{}'", dev.display()))?;
    Ok(true)
}

/// Overwrites and unlinks TPM-sealed blobs, Factotum keys, AK blobs, and gateway keys via dirfd
/// operations. Aggregates errors across all targets so one failure never skips destroying other keys.
pub fn clear_tpm_seal_artifacts(
    sealed_blob_path: &Path,
    state_dir: &Path,
) -> Result<usize, String> {
    let rng = SystemRandom::new();
    let targets = [
        sealed_blob_path.to_path_buf(),
        state_dir.join("pisasu/luks-tpm2.token"),
        state_dir.join("pisasu/recovery-escrow.json"),
        state_dir.join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL),
        state_dir.join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL),
        state_dir.join(ibitus_cotis_rt::ARON_AK_BLOB_REL),
        state_dir.join("oquenad/server.key"),
    ];
    let mut removed = 0usize;
    let mut errors = Vec::new();
    for path in &targets {
        match shred_and_unlink_path(path, &rng) {
            Ok(true) => removed = removed.saturating_add(1),
            Ok(false) => {}
            Err(err) => errors.push(err),
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(removed)
}

/// Recursively wipes all entries inside `state_dir` using `dirfd`-anchored operations without
/// following symlinks or deleting `state_dir` itself.
pub fn wipe_state_directory(state_dir: &Path) -> Result<usize, String> {
    let dirfd = match open_dir_nofollow(state_dir) {
        Ok(fd) => fd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => {
            return Err(format!(
                "open state_dir '{}' (refusing symlinks): {err}",
                state_dir.display()
            ));
        }
    };
    let rng = SystemRandom::new();
    let mut errors = Vec::new();
    let removed = wipe_dirfd_contents(dirfd.as_fd(), state_dir, &rng, &mut errors);
    if let Err(err) = fsync_dir(dirfd.as_fd()) {
        errors.push(format!("fsync state_dir '{}': {err}", state_dir.display()));
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(removed)
}

/// Atomically writes the Maintenance Mode JSON marker (`0o640`) with symlink safety and parent `fsync`.
pub fn write_maintenance_marker(path: &Path, reason: &str) -> Result<(), String> {
    let payload = serde_json::json!({
        "maintenance": true,
        "reason": reason,
    });
    let encoded =
        serde_json::to_vec(&payload).map_err(|e| format!("serialize maintenance marker: {e}"))?;
    create_marker_file_atomic(path, &encoded, 0o640)
        .map_err(|e| format!("write maintenance marker '{}': {e}", path.display()))
}

fn detect_luks2_header(
    file: &mut File,
    total_len: u64,
    path: &Path,
) -> Result<(u64, Option<u64>), String> {
    if let Some(hdr_size) = read_header_at(file, 0, total_len, LUKS2_MAGIC)? {
        let json_off = (total_len > LUKS2_BINARY_HEADER_BYTES).then_some(LUKS2_BINARY_HEADER_BYTES);
        return Ok((hdr_size, json_off));
    }
    for &offset in LUKS2_HEADER_OFFSETS {
        if offset.saturating_add(16) > total_len {
            break;
        }
        if let Some(hdr_size) = read_header_at(file, offset, total_len, LUKS2_SECONDARY_MAGIC)?
            && hdr_size == offset
        {
            let json_start = offset.saturating_add(LUKS2_BINARY_HEADER_BYTES);
            let json_off = (total_len > json_start).then_some(json_start);
            return Ok((hdr_size, json_off));
        }
    }
    Err(format!(
        "target '{}' does not contain a valid primary or secondary LUKS2 header",
        path.display()
    ))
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

fn parse_json_u64(val: Option<&serde_json::Value>) -> Option<u64> {
    match val? {
        serde_json::Value::String(s) => s.parse::<u64>().ok(),
        serde_json::Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

fn best_effort_blkdiscard(path: &Path, length: u64) {
    let len_str = length.to_string();
    let secure = run_blkdiscard_bounded(
        &["--secure", "--offset", "0", "--length", &len_str, "--"],
        path,
    );
    if secure.is_ok() {
        return;
    }
    if run_blkdiscard_bounded(&["--offset", "0", "--length", &len_str, "--"], path).is_err() {
        tracing::warn!(
            path = %path.display(),
            bytes = length,
            "blkdiscard unavailable or unsupported after CSPRNG LUKS2 header/keyslot wipe"
        );
    }
}

fn run_blkdiscard_bounded(args: &[&str], path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(DEFAULT_BLKDISCARD_BIN);
    cmd.args(args)
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(coverage)]
    if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile_file);
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(st)) => return Err(st.to_string()),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("blkdiscard timed out".to_owned());
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err.to_string());
            }
        }
    }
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
        let chunk_cap = u64::try_from(RANDOM_CHUNK_BYTES).unwrap_or(65_536);
        let take = usize::try_from(remaining.min(chunk_cap)).unwrap_or(RANDOM_CHUNK_BYTES);
        let slice = chunk
            .get(..take)
            .ok_or_else(|| "random wipe slice out of bounds".to_owned())?;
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
                "open parent dir '{}' for wipe: {err}",
                parent.display()
            ));
        }
    };
    let res = shred_and_unlink_at(dirfd.as_fd(), file_name, path, rng)?;
    if res {
        fsync_dir(dirfd.as_fd())
            .map_err(|e| format!("fsync parent dir '{}': {e}", parent.display()))?;
    }
    Ok(res)
}

fn shred_and_unlink_at(
    dirfd: std::os::fd::BorrowedFd<'_>,
    name: &OsStr,
    display_path: &Path,
    rng: &SystemRandom,
) -> Result<bool, String> {
    let ft = match statat_kind_nofollow(dirfd, name) {
        Ok(ft) => ft,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("stat '{}': {err}", display_path.display())),
    };
    if ft == EntryKind::Symlink {
        return Err(format!(
            "refusing to follow symlink during cryptographic wipe: '{}'",
            display_path.display()
        ));
    }
    if ft != EntryKind::RegularFile {
        return Ok(false);
    }
    let (mut f, file_len) = openat_regular_for_shred(dirfd, name)
        .map_err(|e| format!("open '{}' for shred: {e}", display_path.display()))?;
    if file_len > 0 {
        overwrite_region_random(&mut f, 0, file_len, rng)?;
        f.sync_all()
            .map_err(|e| format!("sync '{}' after shred: {e}", display_path.display()))?;
    }
    drop(f);
    unlinkat_in_dir(dirfd, name, false)
        .map_err(|e| format!("unlink '{}': {e}", display_path.display()))?;
    Ok(true)
}

fn wipe_dirfd_contents(
    dirfd: std::os::fd::BorrowedFd<'_>,
    dir_path: &Path,
    rng: &SystemRandom,
    errors: &mut Vec<String>,
) -> usize {
    let names = match read_dir_names(dirfd) {
        Ok(n) => n,
        Err(err) => {
            errors.push(format!("read_dir '{}': {err}", dir_path.display()));
            return 0;
        }
    };
    let mut count = 0usize;
    for name in names {
        let entry_path = dir_path.join(OsStr::from_bytes(name.as_bytes()));
        let ft = match statat_kind_nofollow(dirfd, &name) {
            Ok(ft) => ft,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                errors.push(format!("stat '{}': {err}", entry_path.display()));
                continue;
            }
        };
        if ft == EntryKind::Symlink {
            match unlinkat_in_dir(dirfd, &name, false) {
                Ok(()) => count = count.saturating_add(1),
                Err(err) => {
                    errors.push(format!("unlink symlink '{}': {err}", entry_path.display()))
                }
            }
        } else if ft == EntryKind::Directory {
            match openat_dir_nofollow(dirfd, &name) {
                Ok(child_fd) => {
                    count = count.saturating_add(wipe_dirfd_contents(
                        child_fd.as_fd(),
                        &entry_path,
                        rng,
                        errors,
                    ));
                    if let Err(err) = fsync_dir(child_fd.as_fd()) {
                        errors.push(format!("fsync '{}': {err}", entry_path.display()));
                    }
                    drop(child_fd);
                    match unlinkat_in_dir(dirfd, &name, true) {
                        Ok(()) => count = count.saturating_add(1),
                        Err(err) => errors.push(format!("rmdir '{}': {err}", entry_path.display())),
                    }
                }
                Err(err) => errors.push(format!("open dir '{}': {err}", entry_path.display())),
            }
        } else if ft == EntryKind::RegularFile {
            match shred_and_unlink_at(dirfd, &name, &entry_path, rng) {
                Ok(true) => count = count.saturating_add(1),
                Ok(false) => {}
                Err(err) => errors.push(err),
            }
        } else {
            match unlinkat_in_dir(dirfd, &name, false) {
                Ok(()) => count = count.saturating_add(1),
                Err(err) => errors.push(format!("unlink '{}': {err}", entry_path.display())),
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    fn synthetic_luks2_image(hdr_size: u64, total_len: usize, with_json_layout: bool) -> Vec<u8> {
        let mut buf = vec![0x11u8; total_len];
        let hs = usize::try_from(hdr_size).unwrap();
        buf[0..6].copy_from_slice(LUKS2_MAGIC);
        buf[6..8].copy_from_slice(&2u16.to_be_bytes());
        buf[8..16].copy_from_slice(&hdr_size.to_be_bytes());
        if total_len >= hs + 16 {
            buf[hs..hs + 6].copy_from_slice(LUKS2_SECONDARY_MAGIC);
            buf[hs + 6..hs + 8].copy_from_slice(&2u16.to_be_bytes());
            buf[hs + 8..hs + 16].copy_from_slice(&hdr_size.to_be_bytes());
        }
        if with_json_layout {
            let data_off = 1_048_576u64;
            let ks_off = hs * 2;
            let json = serde_json::json!({
                "keyslots": {
                    "0": {
                        "area": {
                            "offset": ks_off.to_string(),
                            "size": "262144"
                        }
                    }
                },
                "segments": {
                    "0": {
                        "offset": data_off.to_string()
                    }
                }
            });
            let encoded = serde_json::to_vec(&json).unwrap();
            buf[4_096..4_096 + encoded.len()].copy_from_slice(&encoded);
            buf[4_096 + encoded.len()] = 0;
            buf[hs + 4_096..hs + 4_096 + encoded.len()].copy_from_slice(&encoded);
            buf[hs + 4_096 + encoded.len()] = 0;
        }
        buf
    }

    #[test]
    fn validates_exact_reset_confirmation_token_constant_time() {
        assert!(validate_reset_confirmation("node-01", "RESET:node-01").is_ok());
        assert!(validate_reset_confirmation("node-01", "").is_err());
        let err = validate_reset_confirmation("node-01", "RESET:node-02").unwrap_err();
        assert!(!err.contains("RESET:node-01"));
        assert!(validate_reset_confirmation("node-01", " RESET:node-01 ").is_err());
        assert!(validate_reset_confirmation("", "RESET:").is_err());
    }

    #[test]
    fn crypto_erases_full_256k_luks2_headers_keyslots_retry_and_partial_secondary() {
        let dir = tempdir().unwrap();
        assert!(!crypto_erase_luks2_header(&dir.path().join("absent.img")).unwrap());

        // 256 KiB primary + 256 KiB secondary + keyslot area up to 1 MiB data_offset.
        let luks_path = dir.path().join("vda6.luks");
        let total = 1_048_576 + 4_096;
        let img = synthetic_luks2_image(262_144, total, true);
        fs::write(&luks_path, &img).unwrap();
        assert!(crypto_erase_luks2_header(&luks_path).unwrap());
        let after = fs::read(&luks_path).unwrap();
        assert_ne!(&after[0..6], LUKS2_MAGIC);
        // Past old 64 KiB cap inside primary header.
        assert_ne!(&after[100_000..100_032], &vec![0x11u8; 32][..]);
        // Full secondary header.
        assert_ne!(&after[262_144..262_150], LUKS2_SECONDARY_MAGIC);
        assert_ne!(&after[400_000..400_032], &vec![0x11u8; 32][..]);
        // Keyslot area before data_offset erased.
        assert_ne!(&after[600_000..600_032], &vec![0x11u8; 32][..]);
        // Data past data_offset untouched.
        assert_eq!(&after[1_048_576..total], &vec![0x11u8; 4_096][..]);

        // Crashed reset retry: primary magic wiped, secondary SKUL\xba\xbe intact.
        let retry_path = dir.path().join("retry.luks");
        let mut retry_img = synthetic_luks2_image(65_536, 131_072 + 1_024, false);
        retry_img[0..6].copy_from_slice(&[0x99u8; 6]);
        fs::write(&retry_path, &retry_img).unwrap();
        assert!(crypto_erase_luks2_header(&retry_path).unwrap());
        let retry_after = fs::read(&retry_path).unwrap();
        assert_ne!(&retry_after[65_536..65_542], LUKS2_SECONDARY_MAGIC);

        // Partial secondary header (file shorter than 2 * hdr_size) still wipes to EOF.
        let partial_path = dir.path().join("partial.luks");
        let mut partial_img = vec![0x33u8; 40_000];
        partial_img[0..6].copy_from_slice(LUKS2_MAGIC);
        partial_img[6..8].copy_from_slice(&2u16.to_be_bytes());
        partial_img[8..16].copy_from_slice(&32_768u64.to_be_bytes());
        fs::write(&partial_path, &partial_img).unwrap();
        assert!(crypto_erase_luks2_header(&partial_path).unwrap());
        let partial_after = fs::read(&partial_path).unwrap();
        assert_ne!(&partial_after[39_968..40_000], &vec![0x33u8; 32][..]);

        let plain = dir.path().join("plain.img");
        fs::write(&plain, b"not-a-luks-device").unwrap();
        assert!(crypto_erase_luks2_header(&plain).is_err());

        let link = dir.path().join("luks.link");
        std::os::unix::fs::symlink(&luks_path, &link).unwrap();
        assert!(crypto_erase_luks2_header(&link).is_err());
    }

    #[test]
    fn shreds_large_and_readonly_wipes_all_subdirs_aggregates_errors_and_writes_0640_marker() {
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let sealed = dir.path().join("state-luks.sealed");
        fs::write(&sealed, b"sealed-blob").unwrap();
        fs::create_dir_all(state_dir.join("pisasu")).unwrap();
        fs::create_dir_all(state_dir.join("aron")).unwrap();
        fs::create_dir_all(state_dir.join("oquenad")).unwrap();
        fs::create_dir_all(state_dir.join("custom-dir")).unwrap();
        fs::write(state_dir.join("pisasu/luks-tpm2.token"), b"tok").unwrap();
        fs::write(
            state_dir.join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL),
            b"sealed-key",
        )
        .unwrap();
        fs::write(
            state_dir.join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL),
            b"raw-key",
        )
        .unwrap();
        fs::write(
            state_dir.join(ibitus_cotis_rt::ARON_AK_BLOB_REL),
            b"ak-blob",
        )
        .unwrap();
        fs::write(state_dir.join("oquenad/server.key"), b"srv").unwrap();
        // > 1 MiB file must still be shredded and unlinked.
        fs::write(
            state_dir.join("custom-dir/big.bin"),
            vec![0x42u8; 1_200_000],
        )
        .unwrap();
        // 0o444 read-only blob must be fchmod'd and shredded cleanly.
        let ro_file = state_dir.join("custom-dir/ro-blob");
        fs::write(&ro_file, b"oci-blob").unwrap();
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();

        // Symlink on one TPM target errors, yet ALL remaining targets are still shredded!
        let victim = dir.path().join("victim");
        fs::write(&victim, b"keep").unwrap();
        fs::remove_file(&sealed).unwrap();
        std::os::unix::fs::symlink(&victim, &sealed).unwrap();
        assert!(clear_tpm_seal_artifacts(&sealed, &state_dir).is_err());
        assert!(victim.exists());
        assert!(!state_dir.join("pisasu/luks-tpm2.token").exists());
        assert!(
            !state_dir
                .join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL)
                .exists()
        );
        assert!(
            !state_dir
                .join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL)
                .exists()
        );
        assert!(!state_dir.join(ibitus_cotis_rt::ARON_AK_BLOB_REL).exists());
        assert!(!state_dir.join("oquenad/server.key").exists());

        // Wipes arbitrary non-hardcoded subdirs and leaves state_dir intact.
        let wiped = wipe_state_directory(&state_dir).unwrap();
        assert!(wiped > 0);
        assert!(state_dir.exists());
        assert!(!state_dir.join("custom-dir").exists());
        assert!(!state_dir.join("pisasu").exists());

        // Refuse symlinked state_dir.
        let sym_state = dir.path().join("sym-state");
        std::os::unix::fs::symlink(&state_dir, &sym_state).unwrap();
        assert!(wipe_state_directory(&sym_state).is_err());

        // Maintenance marker written with 0o640 permissions.
        let marker = dir.path().join("run/maintenance.mode");
        write_maintenance_marker(&marker, "decommission").unwrap();
        assert_eq!(
            fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
        assert_eq!(parsed["maintenance"], true);
        assert_eq!(parsed["reason"], "decommission");

        // TPM2_Clear frame check and non-char-device rejection.
        let cmd = build_tpm2_clear_command();
        assert_eq!(cmd.len(), 27);
        assert_eq!(&cmd[0..2], &0x8002u16.to_be_bytes());
        assert_eq!(&cmd[6..10], &0x0000_0126u32.to_be_bytes());
        assert_eq!(&cmd[10..14], &0x4000_000Au32.to_be_bytes());
        assert!(!clear_tpm_device_if_configured(None).unwrap());
        assert!(!clear_tpm_device_if_configured(Some(&dir.path().join("no-tpm"))).unwrap());
        assert!(clear_tpm_device_if_configured(Some(&victim)).is_err());

        // Encrypted state detection via token file and mountinfo/sysfs.
        let sys_block = dir.path().join("sys_block");
        fs::create_dir_all(sys_block.join("dm-1/dm")).unwrap();
        fs::write(sys_block.join("dm-1/dev"), "254:1\n").unwrap();
        fs::write(sys_block.join("dm-1/dm/uuid"), "CRYPT-LUKS2-abc\n").unwrap();
        let mi = dir.path().join("mountinfo");
        let canon = fs::canonicalize(&state_dir).unwrap();
        fs::write(
            &mi,
            format!(
                "10 1 254:1 / {} rw - ext4 /dev/mapper/state rw\n",
                canon.display()
            ),
        )
        .unwrap();
        assert!(state_partition_requires_luks_device(
            &state_dir, &mi, &sys_block
        ));
        fs::write(&mi, "10 1 252:1 / / rw - ext4 /dev/vda2 rw\n").unwrap();
        assert!(!state_partition_requires_luks_device(
            &state_dir, &mi, &sys_block
        ));
    }

    #[test]
    fn validates_tpm2_clear_response_size_and_rc() {
        let ok_resp = [0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_tpm2_clear_response(&ok_resp, 10).is_ok());
        // Truncated (< 10 bytes).
        assert!(parse_tpm2_clear_response(&ok_resp[..9], 9).is_err());
        // Declared size > bytes read.
        let mut big = ok_resp;
        big[5] = 0x0b;
        assert!(parse_tpm2_clear_response(&big, 10).is_err());
        // Declared size < bytes read.
        let mut extra = ok_resp.to_vec();
        extra.push(0x00);
        assert!(parse_tpm2_clear_response(&extra, 11).is_err());
        // Non-zero TPM RC.
        let mut bad_rc = ok_resp;
        bad_rc[9] = 0x01;
        assert!(parse_tpm2_clear_response(&bad_rc, 10).is_err());
    }
}
