// SPDX-License-Identifier: Apache-2.0
//! Synchronous LUKS2 header inspection, TPM 2.0 PCR-bound (`IBTPMv2\0`) unsealing,
//! and stdin-only `cryptsetup` activation for the encrypted state partition (`ipisd`).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{AES_128, DecryptingKey, DecryptionContext, UnboundCipherKey};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::rand::SystemRandom;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::day0::{read_bounded_regular_file, write_atomic_file};

/// LUKS2 primary header magic bytes (`"LUKS\xba\xbe"`).
pub const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
/// Fixed size in bytes of the LUKS2 binary header preceding the JSON metadata area.
pub const LUKS2_BINARY_HEADER_LEN: usize = 4_096;
/// Minimum valid LUKS2 total header size (`16 KiB`).
pub const MIN_LUKS2_HEADER_BYTES: usize = 16_384;
/// Maximum LUKS2 header bytes read into memory (`4 MiB`).
pub const MAX_LUKS2_HEADER_BYTES: usize = 4 * 1024 * 1024;
/// Maximum TPM sealed blob file size accepted (`16 KiB`).
pub const MAX_SEALED_BLOB_BYTES: usize = 16 * 1024;
/// Default device-mapper name created for `/dev/vda6`.
pub const DEFAULT_STATE_MAPPER_NAME: &str = "ibitus-state";
/// Default path to the TPM 2.0 PCR-sealed LUKS2 keyfile on the read-only ESP.
pub const DEFAULT_LUKS_SEALED_BLOB_PATH: &str = "/boot/efi/EFI/ibitus/state-luks.sealed";
/// Default runtime JSON status written after unlock attempt and read by `pisasud`.
pub const DEFAULT_LUKS_STATUS_PATH: &str = "/run/ibitus/state-luks-status.json";
/// Default Linux TPM 2.0 resource manager device node.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";
/// Default PCR policy binding for the state partition key (`Secure Boot`, `UKI`, `cmdline`).
pub const DEFAULT_LUKS_PCRS: &[u8] = &[7, 11, 12];
/// Version 2 PCR-bound sealed blob magic matching `arond::tpm::encode_sealed_blob_v2`.
pub const SEALED_BLOB_V2_MAGIC: &[u8; 8] = b"IBTPMv2\0";
/// Default path to the `cryptsetup` binary on immutable rootfs.
pub const DEFAULT_CRYPTSETUP_BIN: &str = "/usr/sbin/cryptsetup";
/// LUKS2 expected symmetric cipher specification.
pub const EXPECTED_LUKS2_CIPHER: &str = "aes-xts-plain64";

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_STARTUP: u32 = 0x0000_0144;
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RH_PW: u32 = 0x4000_0009;
const TPM_SE_POLICY: u8 = 0x01;
const TPM_SE_TRIAL: u8 = 0x03;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_RC_INITIALIZE: u32 = 0x0000_0100;
const TPM_RC_POLICY_FAIL: u32 = 0x0000_099D;
const TPM_RC_POLICY_FAIL_BASE: u32 = 0x0000_009D;
const MAX_TPM_RESPONSE_BYTES: usize = 4_096;
const MAX_SEAL_SECRET_BYTES: usize = 128;
const MAX_CRYPTSETUP_STDERR_BYTES: usize = 16 * 1024;
const DEFAULT_CRYPTSETUP_TIMEOUT: Duration = Duration::from_secs(30);
const TPM_IO_TIMEOUT: Duration = Duration::from_secs(5);
const TPMA_SESSION_CONTINUE: u8 = 0x01;
const TPMA_SESSION_ENCRYPT: u8 = 0x40;
const SWTPM_CMD_SEND_COMMAND: u32 = 8;

/// Verified metadata parsed from a LUKS2 primary header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Luks2HeaderInfo {
    /// LUKS2 container UUID.
    pub uuid: String,
    /// Optional human-readable LUKS2 label.
    pub label: String,
    /// Total header size in bytes (binary + JSON metadata area).
    pub hdr_size: u64,
    /// Data segment encryption cipher string (`aes-xts-plain64`).
    pub cipher: String,
    /// Sorted active numeric keyslot indices.
    pub active_keyslots: Vec<u32>,
    /// Optional PCR indices declared by an `ibitus-tpm2` token in the LUKS2 header.
    pub tpm2_pcrs: Vec<u8>,
}

/// Non-secret runtime unlock status persisted to `/run/ibitus/state-luks-status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateLuksStatus {
    /// True when `/dev/mapper/<mapper_name>` was unlocked from a valid LUKS2 header.
    pub encrypted: bool,
    /// True when key material was unsealed from a PCR-bound `IBTPMv2\0` TPM blob.
    pub tpm_pcr_sealed: bool,
    /// Verified LUKS2 UUID (empty on failure).
    pub luks_uuid: String,
    /// Device-mapper target path (empty on failure).
    pub mapper_device: String,
    /// PCR indices enforced during unseal.
    pub tpm_pcr_indices: Vec<u32>,
    /// Concise status or failure reason.
    pub detail: String,
}

/// Non-secret marker written to `<state_mount>/pisasu/luks-tpm2.token` (`0o600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2TokenMetadata {
    /// Token metadata schema version.
    pub version: u32,
    /// Verified LUKS2 container UUID.
    pub luks_uuid: String,
    /// PCR indices enforced during unlock.
    pub tpm_pcr_indices: Vec<u32>,
    /// Active device-mapper name (`ibitus-state`).
    pub mapper_name: String,
}

/// Parameters controlling [`unlock_luks2_state_device`].
#[derive(Debug, Clone)]
pub struct LuksUnlockConfig {
    /// Source LUKS2 block device path (e.g. `/dev/vda6`).
    pub device: PathBuf,
    /// Sealed `IBTPMv2\0` blob path on ESP.
    pub sealed_blob_path: PathBuf,
    /// Target device-mapper name (e.g. `ibitus-state`).
    pub mapper_name: String,
    /// Expected PCR indices enforced during TPM 2.0 unsealing.
    pub expected_pcrs: Vec<u8>,
    /// Runtime status JSON output path (`/run/ibitus/state-luks-status.json`).
    pub status_path: PathBuf,
}

/// Errors encountered while inspecting, unsealing, or activating a LUKS2 state device.
#[derive(Debug, Error)]
pub enum LuksError {
    /// I/O error reading a device header, sealed blob, or status file.
    #[error("LUKS2 I/O error at {path}: {source}")]
    Io {
        /// Filesystem path involved.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Invalid LUKS2 magic, version, checksum, cipher, or JSON metadata area.
    #[error("invalid LUKS2 header: {0}")]
    InvalidHeader(String),
    /// Invalid `IBTPMv2\0` sealed blob encoding or PCR policy mismatch.
    #[error("invalid sealed TPM blob: {0}")]
    InvalidSealedBlob(String),
    /// TPM rejected the PCR authorization policy (`TPM_RC_POLICY_FAIL`).
    #[error("TPM PCR policy rejected unseal (code 0x{0:08x})")]
    TpmPolicyRejected(u32),
    /// TPM returned a non-zero error response code.
    #[error("TPM unseal command failed (code 0x{0:08x})")]
    TpmResponseCode(u32),
    /// Malformed or truncated TPM wire response frame.
    #[error("malformed TPM response: {0}")]
    MalformedTpmResponse(String),
    /// `cryptsetup` activation failed or exited non-zero.
    #[error("LUKS2 activation failed: {0}")]
    Activation(String),
}

/// Parses and SHA-256-verifies a LUKS2 primary binary header and JSON metadata area.
pub fn parse_luks2_header(raw: &[u8]) -> Result<Luks2HeaderInfo, LuksError> {
    if raw.len() < LUKS2_BINARY_HEADER_LEN {
        return Err(LuksError::InvalidHeader(
            "header shorter than 4096 bytes".to_owned(),
        ));
    }
    let magic = raw
        .get(0..6)
        .ok_or_else(|| LuksError::InvalidHeader("missing magic".to_owned()))?;
    if magic != LUKS2_MAGIC {
        return Err(LuksError::InvalidHeader("bad LUKS2 magic".to_owned()));
    }
    let version = read_u16_be(raw, 6).ok_or_else(|| LuksError::InvalidHeader("version".into()))?;
    if version != 2 {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS version {version} (expected 2)"
        )));
    }
    let hdr_size_u64 =
        read_u64_be(raw, 8).ok_or_else(|| LuksError::InvalidHeader("hdr_size".into()))?;
    let max_u64 = u64::try_from(MAX_LUKS2_HEADER_BYTES).unwrap_or(u64::MAX);
    let min_u64 = u64::try_from(MIN_LUKS2_HEADER_BYTES).unwrap_or(16_384);
    if hdr_size_u64 < min_u64 || hdr_size_u64 > max_u64 || !hdr_size_u64.is_power_of_two() {
        return Err(LuksError::InvalidHeader(format!(
            "invalid LUKS2 hdr_size {hdr_size_u64}"
        )));
    }
    let hdr_size = usize::try_from(hdr_size_u64)
        .map_err(|_| LuksError::InvalidHeader("hdr_size overflow".to_owned()))?;
    if raw.len() < hdr_size {
        return Err(LuksError::InvalidHeader(format!(
            "header buffer ({}) smaller than declared hdr_size ({hdr_size})",
            raw.len()
        )));
    }

    let csum_alg = read_nul_ascii(raw, 72, 104)?;
    if csum_alg != "sha256" {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS2 csum_alg '{csum_alg}' (expected 'sha256')"
        )));
    }

    let stored_csum = raw
        .get(448..480)
        .ok_or_else(|| LuksError::InvalidHeader("missing checksum field".to_owned()))?;
    let prefix = raw
        .get(..448)
        .ok_or_else(|| LuksError::InvalidHeader("missing header prefix".to_owned()))?;
    let suffix = raw
        .get(512..hdr_size)
        .ok_or_else(|| LuksError::InvalidHeader("missing header suffix".to_owned()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(prefix);
    for _ in 0..64u8 {
        ctx.update(&[0u8]);
    }
    ctx.update(suffix);
    let computed = ctx.finish();
    if computed.as_ref() != stored_csum {
        return Err(LuksError::InvalidHeader(
            "LUKS2 SHA-256 header checksum mismatch".to_owned(),
        ));
    }

    let label = read_nul_ascii(raw, 24, 72)?;
    let uuid = read_nul_ascii(raw, 168, 208)?;
    if uuid.is_empty() {
        return Err(LuksError::InvalidHeader("missing LUKS2 UUID".to_owned()));
    }

    let json_area = raw
        .get(LUKS2_BINARY_HEADER_LEN..hdr_size)
        .ok_or_else(|| LuksError::InvalidHeader("missing JSON metadata area".to_owned()))?;
    let trimmed_end = json_area
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(json_area.len());
    let json_slice = json_area
        .get(..trimmed_end)
        .ok_or_else(|| LuksError::InvalidHeader("JSON trim out of bounds".to_owned()))?;
    let meta: serde_json::Value = serde_json::from_slice(json_slice)
        .map_err(|e| LuksError::InvalidHeader(format!("invalid JSON area: {e}")))?;

    let cipher = meta
        .get("segments")
        .and_then(|s| s.get("0"))
        .and_then(|s0| s0.get("encryption"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    if cipher != EXPECTED_LUKS2_CIPHER {
        return Err(LuksError::InvalidHeader(format!(
            "unsupported LUKS2 cipher '{cipher}' (expected '{EXPECTED_LUKS2_CIPHER}')"
        )));
    }

    let mut active_keyslots = Vec::new();
    if let Some(slots) = meta.get("keyslots").and_then(serde_json::Value::as_object) {
        for slot_name in slots.keys() {
            if let Ok(idx) = slot_name.parse::<u32>() {
                active_keyslots.push(idx);
            }
        }
        active_keyslots.sort_unstable();
    }

    let mut tpm2_pcrs = Vec::new();
    if let Some(tokens) = meta.get("tokens").and_then(serde_json::Value::as_object) {
        for val in tokens.values() {
            if val.get("type").and_then(serde_json::Value::as_str) == Some("ibitus-tpm2")
                && let Some(arr) = val.get("pcr_indices").and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    if let Some(n) = item.as_u64()
                        && let Ok(p) = u8::try_from(n)
                        && p < 24
                        && !tpm2_pcrs.contains(&p)
                    {
                        tpm2_pcrs.push(p);
                    }
                }
                tpm2_pcrs.sort_unstable();
                break;
            }
        }
    }

    Ok(Luks2HeaderInfo {
        uuid,
        label,
        hdr_size: hdr_size_u64,
        cipher,
        active_keyslots,
        tpm2_pcrs,
    })
}

/// Returns `true` when `path` begins with the LUKS2 magic and version 2 marker.
pub fn is_luks2_device(path: &Path) -> Result<bool, LuksError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let st = fstat(&fd).map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut prefix = Vec::with_capacity(8);
    io::Read::by_ref(&mut file)
        .take(8)
        .read_to_end(&mut prefix)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(prefix.len() == 8
        && prefix.get(0..6) == Some(LUKS2_MAGIC.as_slice())
        && read_u16_be(&prefix, 6) == Some(2))
}

/// Reads the LUKS2 primary header from a device or image file (bounded to [`MAX_LUKS2_HEADER_BYTES`]).
pub fn read_luks2_header_from_path(path: &Path) -> Result<Luks2HeaderInfo, LuksError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let st = fstat(&fd).map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft != FileType::RegularFile && ft != FileType::BlockDevice {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 target '{}' is neither regular file nor block device",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut buf = Vec::with_capacity(LUKS2_BINARY_HEADER_LEN);
    io::Read::by_ref(&mut file)
        .take(u64::try_from(LUKS2_BINARY_HEADER_LEN).unwrap_or(4_096))
        .read_to_end(&mut buf)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() < LUKS2_BINARY_HEADER_LEN {
        return Err(LuksError::InvalidHeader(
            "device shorter than LUKS2 binary header".to_owned(),
        ));
    }
    let hdr_size_u64 =
        read_u64_be(&buf, 8).ok_or_else(|| LuksError::InvalidHeader("hdr_size".into()))?;
    let max_u64 = u64::try_from(MAX_LUKS2_HEADER_BYTES).unwrap_or(u64::MAX);
    let min_u64 = u64::try_from(MIN_LUKS2_HEADER_BYTES).unwrap_or(16_384);
    if hdr_size_u64 < min_u64 || hdr_size_u64 > max_u64 || !hdr_size_u64.is_power_of_two() {
        return Err(LuksError::InvalidHeader(format!(
            "invalid LUKS2 hdr_size {hdr_size_u64}"
        )));
    }
    let remaining = hdr_size_u64.saturating_sub(u64::try_from(buf.len()).unwrap_or(4_096));
    let mut rest = Vec::with_capacity(usize::try_from(remaining).unwrap_or(0));
    io::Read::by_ref(&mut file)
        .take(remaining)
        .read_to_end(&mut rest)
        .map_err(|source| LuksError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    buf.extend_from_slice(&rest);
    parse_luks2_header(&buf)
}

/// Decoded PCR-bound `IBTPMv2\0` components: `(pcr_indices, pub_blob, priv_blob)`.
pub type DecodedSealedBlobV2 = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Decodes a strictly PCR-bound `IBTPMv2\0` sealed blob returning `(pcrs, pub_blob, priv_blob)`.
/// Rejects `IBTPMv1\0` and any malformed, duplicate, unsorted, empty, or trailing-byte input.
pub fn decode_sealed_blob_v2(blob: &[u8]) -> Result<DecodedSealedBlobV2, LuksError> {
    let magic = blob
        .get(0..8)
        .ok_or_else(|| LuksError::InvalidSealedBlob("truncated magic".to_owned()))?;
    if magic != SEALED_BLOB_V2_MAGIC {
        return Err(LuksError::InvalidSealedBlob(
            "expected IBTPMv2 PCR-bound sealed blob".to_owned(),
        ));
    }
    let count = usize::from(
        *blob
            .get(8)
            .ok_or_else(|| LuksError::InvalidSealedBlob("missing PCR count".to_owned()))?,
    );
    if count == 0 || count > 24 {
        return Err(LuksError::InvalidSealedBlob(format!(
            "invalid PCR count {count}"
        )));
    }
    let pcrs_end = 9usize
        .checked_add(count)
        .ok_or_else(|| LuksError::InvalidSealedBlob("PCR list offset overflow".to_owned()))?;
    let raw_pcrs = blob
        .get(9..pcrs_end)
        .ok_or_else(|| LuksError::InvalidSealedBlob("truncated PCR list".to_owned()))?;
    let pcrs = canonical_pcr_list(raw_pcrs)?;
    if pcrs.len() != count {
        return Err(LuksError::InvalidSealedBlob(
            "sealed blob contains duplicate PCR indices".to_owned(),
        ));
    }
    if raw_pcrs != pcrs.as_slice() {
        return Err(LuksError::InvalidSealedBlob(
            "sealed blob PCR list must be strictly sorted ascending".to_owned(),
        ));
    }

    let pub_len = usize::from(
        read_u16_be(blob, pcrs_end)
            .ok_or_else(|| LuksError::InvalidSealedBlob("truncated pub_len".to_owned()))?,
    );
    let pub_start = pcrs_end
        .checked_add(2)
        .ok_or_else(|| LuksError::InvalidSealedBlob("pub offset overflow".to_owned()))?;
    let pub_end = pub_start
        .checked_add(pub_len)
        .ok_or_else(|| LuksError::InvalidSealedBlob("pub end overflow".to_owned()))?;
    let pub_blob = blob
        .get(pub_start..pub_end)
        .ok_or_else(|| LuksError::InvalidSealedBlob("truncated pub_blob".to_owned()))?
        .to_vec();

    let priv_len = usize::from(
        read_u16_be(blob, pub_end)
            .ok_or_else(|| LuksError::InvalidSealedBlob("truncated priv_len".to_owned()))?,
    );
    let priv_start = pub_end
        .checked_add(2)
        .ok_or_else(|| LuksError::InvalidSealedBlob("priv offset overflow".to_owned()))?;
    let priv_end = priv_start
        .checked_add(priv_len)
        .ok_or_else(|| LuksError::InvalidSealedBlob("priv end overflow".to_owned()))?;
    let priv_blob = blob
        .get(priv_start..priv_end)
        .ok_or_else(|| LuksError::InvalidSealedBlob("truncated priv_blob".to_owned()))?
        .to_vec();

    if priv_end != blob.len() {
        return Err(LuksError::InvalidSealedBlob(
            "trailing bytes after priv_blob".to_owned(),
        ));
    }
    Ok((pcrs, pub_blob, priv_blob))
}

/// Low-level synchronous TPM 2.0 command/response wire transport.
pub trait TpmWireTransport {
    /// Writes a TPM 2.0 command frame and reads the bounded response frame into zeroizing memory.
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError>;
}

/// Real `/dev/tpmrm0` character-device transport opened with
/// `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub struct FileTpmTransport {
    file: File,
    path: PathBuf,
}

impl FileTpmTransport {
    /// Opens character device `path` read/write without following symlinks.
    pub fn open(path: &Path) -> Result<Self, LuksError> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| LuksError::Io {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(err.raw_os_error()),
        })?;
        let st = fstat(&fd).map_err(|err| LuksError::Io {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(err.raw_os_error()),
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
            return Err(LuksError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TPM device is not a character device",
                ),
            });
        }
        Ok(Self {
            file: File::from(fd),
            path: path.to_path_buf(),
        })
    }
}

fn wait_fd_ready(
    file: &File,
    flags: PollFlags,
    deadline: Instant,
    path: &Path,
) -> Result<(), LuksError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LuksError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(io::ErrorKind::TimedOut, "TPM device poll timed out"),
            });
        }
        let ts = Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(5),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut pfd = [PollFd::new(file, flags)];
        match poll(&mut pfd, Some(&ts)) {
            Ok(0) => {
                return Err(LuksError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::new(io::ErrorKind::TimedOut, "TPM device poll timed out"),
                });
            }
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => {
                return Err(LuksError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::from_raw_os_error(err.raw_os_error()),
                });
            }
        }
    }
}

impl TpmWireTransport for FileTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let deadline = Instant::now() + TPM_IO_TIMEOUT;
        let mut written = 0usize;
        while written < cmd.len() {
            match self.file.write(&cmd[written..]) {
                Ok(0) => {
                    return Err(LuksError::Io {
                        path: self.path.clone(),
                        source: io::Error::new(io::ErrorKind::WriteZero, "short write to TPM"),
                    });
                }
                Ok(n) => written = written.saturating_add(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd_ready(&self.file, PollFlags::OUT, deadline, &self.path)?;
                }
                Err(source) => {
                    return Err(LuksError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        let mut buf = Zeroizing::new(vec![0u8; MAX_TPM_RESPONSE_BYTES]);
        let n = loop {
            wait_fd_ready(&self.file, PollFlags::IN, deadline, &self.path)?;
            match self.file.read(buf.as_mut_slice()) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(source) => {
                    return Err(LuksError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        };
        if n < 10 {
            return Err(LuksError::MalformedTpmResponse(format!(
                "short TPM response ({n} bytes)"
            )));
        }
        buf.truncate(n);
        Ok(buf)
    }
}

/// `swtpm` UnixIO (`--server type=unixio`) transport using MSSIM command framing for offline
/// PCR-policy sealing.
pub struct UnixSocketTpmTransport {
    stream: std::os::unix::net::UnixStream,
    path: PathBuf,
}

impl UnixSocketTpmTransport {
    /// Connects to an `swtpm` data Unix domain socket with bounded read/write timeouts.
    pub fn connect(path: &Path) -> Result<Self, LuksError> {
        let stream =
            std::os::unix::net::UnixStream::connect(path).map_err(|source| LuksError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let _ = stream.set_read_timeout(Some(TPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(TPM_IO_TIMEOUT));
        Ok(Self {
            stream,
            path: path.to_path_buf(),
        })
    }
}

impl TpmWireTransport for UnixSocketTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let cmd_len = u32::try_from(cmd.len()).map_err(|_| {
            LuksError::MalformedTpmResponse("TPM command length overflow".to_owned())
        })?;
        let mut frame = Vec::with_capacity(9usize.saturating_add(cmd.len()));
        frame.extend_from_slice(&SWTPM_CMD_SEND_COMMAND.to_be_bytes());
        frame.push(0); // locality 0
        frame.extend_from_slice(&cmd_len.to_be_bytes());
        frame.extend_from_slice(cmd);
        self.stream
            .write_all(&frame)
            .map_err(|source| LuksError::Io {
                path: self.path.clone(),
                source,
            })?;
        self.stream.flush().map_err(|source| LuksError::Io {
            path: self.path.clone(),
            source,
        })?;

        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|source| LuksError::Io {
                path: self.path.clone(),
                source,
            })?;
        let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
            LuksError::MalformedTpmResponse("swtpm response length overflow".to_owned())
        })?;
        if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&resp_len) {
            return Err(LuksError::MalformedTpmResponse(format!(
                "swtpm response length {resp_len} out of bounds"
            )));
        }
        let mut resp = Zeroizing::new(vec![0u8; resp_len]);
        self.stream
            .read_exact(resp.as_mut_slice())
            .map_err(|source| LuksError::Io {
                path: self.path.clone(),
                source,
            })?;
        let mut ack = [0u8; 4];
        self.stream
            .read_exact(&mut ack)
            .map_err(|source| LuksError::Io {
                path: self.path.clone(),
                source,
            })?;
        Ok(resp)
    }
}

/// Sends `TPM2_Startup(TPM_SU_CLEAR)` on `transport`, accepting success or `TPM_RC_INITIALIZE`
/// (already initialized).
pub fn send_tpm2_startup_clear(transport: &mut dyn TpmWireTransport) -> Result<(), LuksError> {
    let mut cmd = Vec::with_capacity(12);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&12u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_STARTUP.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes()); // TPM_SU_CLEAR
    let resp = transport.transact(&cmd)?;
    if resp.len() < 10 {
        return Err(LuksError::MalformedTpmResponse(
            "short TPM2_Startup response".to_owned(),
        ));
    }
    let rc = read_u32_be(&resp, 6).unwrap_or(u32::MAX);
    if rc == 0 || rc == TPM_RC_INITIALIZE {
        return Ok(());
    }
    Err(LuksError::TpmResponseCode(rc))
}

/// Seals `secret` under the ECC P-256 Storage Root Key bound to explicit SHA-256 `pcr_values`
/// (`PolicyPCR` via trial session), returning an `IBTPMv2\0` blob accepted by
/// [`LinuxTpmrmUnsealer::unseal_with_transport`].
pub fn seal_pcr_bound_v2(
    transport: &mut dyn TpmWireTransport,
    secret: &[u8],
    pcr_values: &[(u8, [u8; 32])],
) -> Result<Vec<u8>, LuksError> {
    if secret.is_empty() || secret.len() > MAX_SEAL_SECRET_BYTES {
        return Err(LuksError::InvalidSealedBlob(format!(
            "seal secret length must be 1..={MAX_SEAL_SECRET_BYTES} bytes"
        )));
    }
    if pcr_values.is_empty() {
        return Err(LuksError::InvalidSealedBlob(
            "at least one PCR value is required".to_owned(),
        ));
    }
    let mut sorted = pcr_values.to_vec();
    sorted.sort_unstable_by_key(|(idx, _)| *idx);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "duplicate PCR index {}",
                pair[0].0
            )));
        }
    }
    for (idx, _) in &sorted {
        if *idx >= 24 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "PCR index {idx} out of range (0..24)"
            )));
        }
    }
    let pcr_indices: Vec<u8> = sorted.iter().map(|(idx, _)| *idx).collect();
    let mut dig_ctx = digest::Context::new(&digest::SHA256);
    for (_, val) in &sorted {
        dig_ctx.update(val);
    }
    let expected_pcr_digest: [u8; 32] = dig_ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("PCR digest length".to_owned()))?;

    let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
    parse_tpm_header(&srk_resp, TPM_ST_SESSIONS)?;
    let srk_handle = read_u32_be(&srk_resp, 10)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK handle".to_owned()))?;

    let seal_res = (|| -> Result<Vec<u8>, LuksError> {
        let rng = SystemRandom::new();
        let trial_nonce = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
            .map_err(|e| LuksError::MalformedTpmResponse(format!("trial nonce RNG: {e}")))?
            .expose();
        let mut trial_cmd = Vec::with_capacity(48);
        trial_cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        trial_cmd.extend_from_slice(&0u32.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&16u16.to_be_bytes());
        trial_cmd.extend_from_slice(&trial_nonce);
        trial_cmd.extend_from_slice(&0u16.to_be_bytes());
        trial_cmd.push(TPM_SE_TRIAL);
        trial_cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        write_cmd_len(&mut trial_cmd)?;
        let trial_resp = transport.transact(&trial_cmd)?;
        parse_tpm_header(&trial_resp, TPM_ST_NO_SESSIONS)?;
        let trial_sess = read_u32_be(&trial_resp, 10).ok_or_else(|| {
            LuksError::MalformedTpmResponse("missing trial session handle".to_owned())
        })?;

        let policy_digest = (|| -> Result<Vec<u8>, LuksError> {
            let pol_cmd =
                build_policy_pcr_with_digest_cmd(trial_sess, &expected_pcr_digest, &pcr_indices)?;
            let pol_resp = transport.transact(&pol_cmd)?;
            parse_tpm_header(&pol_resp, TPM_ST_NO_SESSIONS)?;

            let mut get_dig = Vec::with_capacity(14);
            get_dig.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
            get_dig.extend_from_slice(&0u32.to_be_bytes());
            get_dig.extend_from_slice(&TPM_CC_POLICY_GET_DIGEST.to_be_bytes());
            get_dig.extend_from_slice(&trial_sess.to_be_bytes());
            write_cmd_len(&mut get_dig)?;
            let dig_resp = transport.transact(&get_dig)?;
            parse_tpm_header(&dig_resp, TPM_ST_NO_SESSIONS)?;
            let mut doff = 10usize;
            Ok(read_tpm2b(&dig_resp, &mut doff)?.to_vec())
        })();
        let _ = transport.transact(&build_flush_context_cmd(trial_sess));
        let policy_digest = policy_digest?;

        let mut create_cmd = Zeroizing::new(Vec::with_capacity(128 + secret.len()));
        create_cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        create_cmd.extend_from_slice(&0u32.to_be_bytes());
        create_cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
        create_cmd.extend_from_slice(&srk_handle.to_be_bytes());
        push_auth_session(create_cmd.as_mut(), TPM_RH_PW);
        let sens_len = u16::try_from(4 + secret.len())
            .map_err(|_| LuksError::InvalidSealedBlob("secret overflow".to_owned()))?;
        let data_len = u16::try_from(secret.len())
            .map_err(|_| LuksError::InvalidSealedBlob("secret overflow".to_owned()))?;
        create_cmd.extend_from_slice(&sens_len.to_be_bytes());
        create_cmd.extend_from_slice(&0u16.to_be_bytes()); // userAuth
        create_cmd.extend_from_slice(&data_len.to_be_bytes());
        create_cmd.extend_from_slice(secret);

        let pol_len = u16::try_from(policy_digest.len())
            .map_err(|_| LuksError::MalformedTpmResponse("policy digest overflow".to_owned()))?;
        let mut pub_area = Vec::with_capacity(16 + policy_digest.len());
        pub_area.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        // fixedTPM | fixedParent | adminWithPolicy (strictly NO userWithAuth).
        pub_area.extend_from_slice(&0x0000_0092u32.to_be_bytes());
        pub_area.extend_from_slice(&pol_len.to_be_bytes());
        pub_area.extend_from_slice(&policy_digest);
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes());
        let pub_area_len = u16::try_from(pub_area.len())
            .map_err(|_| LuksError::MalformedTpmResponse("pub area overflow".to_owned()))?;
        create_cmd.extend_from_slice(&pub_area_len.to_be_bytes());
        create_cmd.extend_from_slice(&pub_area);
        create_cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
        create_cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR
        write_cmd_len(create_cmd.as_mut_slice())?;

        let create_resp = transport.transact(create_cmd.as_slice())?;
        parse_tpm_header(&create_resp, TPM_ST_SESSIONS)?;
        let mut coff = 14usize;
        let priv_blob = read_tpm2b(&create_resp, &mut coff)?;
        let pub_blob = read_tpm2b(&create_resp, &mut coff)?;
        let pcr_count = u8::try_from(pcr_indices.len())
            .map_err(|_| LuksError::InvalidSealedBlob("PCR count overflow".to_owned()))?;
        let pub_blob_len = u16::try_from(pub_blob.len())
            .map_err(|_| LuksError::MalformedTpmResponse("pub_blob overflow".to_owned()))?;
        let priv_blob_len = u16::try_from(priv_blob.len())
            .map_err(|_| LuksError::MalformedTpmResponse("priv_blob overflow".to_owned()))?;

        let mut blob = Vec::with_capacity(
            SEALED_BLOB_V2_MAGIC.len()
                + 1
                + pcr_indices.len()
                + 4
                + pub_blob.len()
                + priv_blob.len(),
        );
        blob.extend_from_slice(SEALED_BLOB_V2_MAGIC);
        blob.push(pcr_count);
        blob.extend_from_slice(&pcr_indices);
        blob.extend_from_slice(&pub_blob_len.to_be_bytes());
        blob.extend_from_slice(pub_blob);
        blob.extend_from_slice(&priv_blob_len.to_be_bytes());
        blob.extend_from_slice(priv_blob);
        Ok(blob)
    })();
    let _ = transport.transact(&build_flush_context_cmd(srk_handle));
    seal_res
}

/// Abstract TPM 2.0 PCR-policy unsealing backend.
pub trait TpmUnsealBackend {
    /// Unseals an `IBTPMv2\0` blob enforcing `expected_pcrs`.
    fn unseal_pcr_bound(
        &self,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError>;
}

/// Synchronous Linux `/dev/tpmrm0` unsealer executing the full PCR-policy session sequence
/// on a single open resource-manager file descriptor.
pub struct LinuxTpmrmUnsealer {
    /// Path to `/dev/tpmrm0`.
    pub tpm_path: PathBuf,
}

impl LinuxTpmrmUnsealer {
    /// Creates a new unsealer targeting `tpm_path`.
    #[must_use]
    pub fn new(tpm_path: impl Into<PathBuf>) -> Self {
        Self {
            tpm_path: tpm_path.into(),
        }
    }

    /// Executes `CreatePrimary(SRK) -> Load -> StartAuthSession(salted, AES-128-CFB, POLICY) ->
    /// PolicyPCR -> Unseal(encrypted response + HMAC verification)` with best-effort
    /// `FlushContext` cleanup on every exit path.
    pub fn unseal_with_transport(
        &self,
        transport: &mut dyn TpmWireTransport,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let wanted = canonical_pcr_list(expected_pcrs)?;
        let (blob_pcrs, pub_blob, priv_blob) = decode_sealed_blob_v2(sealed_blob)?;
        if blob_pcrs != wanted {
            return Err(LuksError::InvalidSealedBlob(format!(
                "sealed blob PCR list {blob_pcrs:?} does not match expected {wanted:?}"
            )));
        }

        let rng = SystemRandom::new();
        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        parse_tpm_header(&srk_resp, TPM_ST_SESSIONS)?;
        let srk_handle = read_u32_be(&srk_resp, 10)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK handle".to_owned()))?;
        let (srk_pub_x, srk_pub_y) = parse_create_primary_ecc_point(&srk_resp)?;

        let result = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = transport.transact(&load_cmd)?;
            parse_tpm_header(&load_resp, TPM_ST_SESSIONS)?;
            let item_handle = read_u32_be(&load_resp, 10)
                .ok_or_else(|| LuksError::MalformedTpmResponse("missing Load handle".to_owned()))?;
            let item_name = parse_load_item_name(&load_resp)?;

            let inner = (|| {
                let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y)?;
                let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| {
                        LuksError::MalformedTpmResponse(format!("session entropy RNG: {e}"))
                    })?
                    .expose();
                let start_cmd = build_start_auth_session_salted_cmd(
                    srk_handle,
                    TPM_SE_POLICY,
                    &caller_entropy,
                    &eph_x,
                    &eph_y,
                );
                let start_resp = transport.transact(&start_cmd)?;
                parse_tpm_header(&start_resp, TPM_ST_NO_SESSIONS)?;
                let session_handle = read_u32_be(&start_resp, 10).ok_or_else(|| {
                    LuksError::MalformedTpmResponse("missing sessionHandle".to_owned())
                })?;
                let start_nonce_tpm = parse_start_session_nonce_tpm(&start_resp)?;
                let session_key =
                    kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)?;

                let sess_res = (|| {
                    let pol_cmd = build_policy_pcr_cmd(session_handle, &blob_pcrs)?;
                    let pol_resp = transport.transact(&pol_cmd)?;
                    parse_tpm_header(&pol_resp, TPM_ST_NO_SESSIONS)?;

                    let unseal_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .map_err(|e| {
                            LuksError::MalformedTpmResponse(format!("unseal nonce RNG: {e}"))
                        })?
                        .expose();
                    let session_attrs = TPMA_SESSION_CONTINUE | TPMA_SESSION_ENCRYPT;
                    let cp_hash = compute_unseal_cp_hash(&item_name)?;
                    let cmd_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &cp_hash,
                        &unseal_nonce_caller,
                        &start_nonce_tpm,
                        session_attrs,
                    )?;
                    let unseal_cmd = build_unseal_encrypted_cmd(
                        item_handle,
                        session_handle,
                        &unseal_nonce_caller,
                        session_attrs,
                        &cmd_hmac,
                    );
                    let unseal_resp = transport.transact(&unseal_cmd)?;
                    parse_unseal_encrypted_response(
                        &unseal_resp,
                        &session_key,
                        &unseal_nonce_caller,
                    )
                })();
                let _ = transport.transact(&build_flush_context_cmd(session_handle));
                sess_res
            })();
            let _ = transport.transact(&build_flush_context_cmd(item_handle));
            inner
        })();
        let _ = transport.transact(&build_flush_context_cmd(srk_handle));
        result
    }
}

impl TpmUnsealBackend for LinuxTpmrmUnsealer {
    fn unseal_pcr_bound(
        &self,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let mut transport = FileTpmTransport::open(&self.tpm_path)?;
        self.unseal_with_transport(&mut transport, sealed_blob, expected_pcrs)
    }
}

/// Abstract LUKS2 device-mapper activator.
pub trait LuksActivator {
    /// Opens `device` as `/dev/mapper/<mapper_name>` passing `secret_bytes` strictly via stdin.
    fn open_luks2(
        &self,
        device: &Path,
        mapper_name: &str,
        secret_bytes: &[u8],
    ) -> Result<PathBuf, LuksError>;
}

/// Production `cryptsetup` activator forwarding key material exclusively via `Stdio::piped()`
/// with `--disable-udev`, `DM_DISABLE_UDEV=1`, `env_clear()`, bounded stderr, and timeout kill+reap.
pub struct CryptsetupActivator {
    /// Absolute path to `cryptsetup` binary.
    pub binary: PathBuf,
    /// Hard upper bound on `cryptsetup open` wall-clock runtime.
    pub timeout: Duration,
}

impl Default for CryptsetupActivator {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
            timeout: DEFAULT_CRYPTSETUP_TIMEOUT,
        }
    }
}

impl LuksActivator for CryptsetupActivator {
    fn open_luks2(
        &self,
        device: &Path,
        mapper_name: &str,
        secret_bytes: &[u8],
    ) -> Result<PathBuf, LuksError> {
        validate_mapper_name(mapper_name)?;
        let mut cmd = Command::new(&self.binary);
        cmd.args([
            "open",
            "--type",
            "luks2",
            "--disable-udev",
            "--key-file",
            "-",
            "--",
        ])
        .arg(device)
        .arg(mapper_name)
        .env_clear()
        .env("DM_DISABLE_UDEV", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        #[cfg(coverage)]
        if let Some(profile_file) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile_file);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| LuksError::Activation(format!("spawn cryptsetup: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(secret_bytes).and_then(|()| stdin.flush()) {
                drop(stdin);
                let _ = child.kill();
                let _ = child.wait();
                return Err(LuksError::Activation(format!(
                    "write cryptsetup stdin: {e}"
                )));
            }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LuksError::Activation(
                "cryptsetup stdin pipe unavailable".to_owned(),
            ));
        }

        let stderr_handle = child.stderr.take().map(|err_pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err_pipe
                    .take(u64::try_from(MAX_CRYPTSETUP_STDERR_BYTES).unwrap_or(16_384))
                    .read_to_end(&mut buf);
                buf
            })
        });
        let deadline = Instant::now() + self.timeout;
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
                    return Err(LuksError::Activation(format!(
                        "cryptsetup timed out after {}s",
                        self.timeout.as_secs()
                    )));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(LuksError::Activation(format!("wait cryptsetup: {e}")));
                }
            }
        };
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            return Err(LuksError::Activation(format!(
                "cryptsetup exited with {}: {}",
                status,
                stderr.trim()
            )));
        }
        Ok(PathBuf::from("/dev/mapper").join(mapper_name))
    }
}

/// Validates a LUKS2 header, unseals the `IBTPMv2\0` blob via `unsealer`, activates
/// `/dev/mapper/<mapper_name>` via stdin-only `activator`, and persists status JSON (`0o644`).
pub fn unlock_luks2_state_device(
    cfg: &LuksUnlockConfig,
    unsealer: &dyn TpmUnsealBackend,
    activator: &dyn LuksActivator,
) -> Result<(PathBuf, Luks2HeaderInfo), LuksError> {
    let pcr_u32: Vec<u32> = cfg.expected_pcrs.iter().map(|&p| u32::from(p)).collect();
    let outcome = (|| -> Result<(PathBuf, Luks2HeaderInfo), LuksError> {
        validate_mapper_name(&cfg.mapper_name)?;
        let expected_pcrs = canonical_pcr_list(&cfg.expected_pcrs)?;
        let header = read_luks2_header_from_path(&cfg.device)?;
        if !header.tpm2_pcrs.is_empty() && header.tpm2_pcrs != expected_pcrs {
            return Err(LuksError::InvalidHeader(format!(
                "LUKS2 ibitus-tpm2 token PCRs {:?} do not match expected {expected_pcrs:?}",
                header.tpm2_pcrs
            )));
        }
        let sealed = read_bounded_regular_file(&cfg.sealed_blob_path, MAX_SEALED_BLOB_BYTES)
            .map_err(|e| LuksError::InvalidSealedBlob(e.to_string()))?;
        let unsealed = unsealer.unseal_pcr_bound(&sealed, &expected_pcrs)?;
        let mapper_dev = activator.open_luks2(&cfg.device, &cfg.mapper_name, &unsealed)?;
        Ok((mapper_dev, header))
    })();

    match outcome {
        Ok((mapper_dev, header)) => {
            let status = StateLuksStatus {
                encrypted: true,
                tpm_pcr_sealed: true,
                luks_uuid: header.uuid.clone(),
                mapper_device: mapper_dev.display().to_string(),
                tpm_pcr_indices: pcr_u32,
                detail: "unlocked".to_owned(),
            };
            persist_luks_status(&cfg.status_path, &status);
            Ok((mapper_dev, header))
        }
        Err(err) => {
            let status = StateLuksStatus {
                encrypted: false,
                tpm_pcr_sealed: false,
                luks_uuid: String::new(),
                mapper_device: String::new(),
                tpm_pcr_indices: pcr_u32,
                detail: err.to_string(),
            };
            persist_luks_status(&cfg.status_path, &status);
            Err(err)
        }
    }
}

/// Writes non-secret `Luks2TokenMetadata` JSON (`0o600`) to `<state_mount>/pisasu/luks-tpm2.token`.
pub fn write_luks_token_metadata(
    state_mount: &Path,
    header: &Luks2HeaderInfo,
    expected_pcrs: &[u8],
    mapper_name: &str,
) -> io::Result<()> {
    let pisasu_dir = state_mount.join("pisasu");
    fs::create_dir_all(&pisasu_dir)?;
    let meta = Luks2TokenMetadata {
        version: 1,
        luks_uuid: header.uuid.clone(),
        tpm_pcr_indices: expected_pcrs.iter().map(|&p| u32::from(p)).collect(),
        mapper_name: mapper_name.to_owned(),
    };
    let encoded = serde_json::to_vec(&meta).map_err(io::Error::other)?;
    write_atomic_file(&pisasu_dir.join("luks-tpm2.token"), &encoded, 0o600)
}

fn persist_luks_status(path: &Path, status: &StateLuksStatus) {
    if let Ok(encoded) = serde_json::to_vec(status) {
        let _ = write_atomic_file(path, &encoded, 0o644);
    }
}

fn validate_mapper_name(name: &str) -> Result<(), LuksError> {
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(LuksError::Activation(format!(
            "invalid mapper name '{name}'"
        )))
    }
}

fn canonical_pcr_list(raw: &[u8]) -> Result<Vec<u8>, LuksError> {
    if raw.is_empty() {
        return Err(LuksError::InvalidSealedBlob(
            "expected PCR policy list must not be empty".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for &idx in raw {
        if idx >= 24 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "PCR index {idx} out of range (0..24)"
            )));
        }
        if !out.contains(&idx) {
            out.push(idx);
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([*slice.first()?, *slice.get(1)?]))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
    ]))
}

fn read_u64_be(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        *slice.first()?,
        *slice.get(1)?,
        *slice.get(2)?,
        *slice.get(3)?,
        *slice.get(4)?,
        *slice.get(5)?,
        *slice.get(6)?,
        *slice.get(7)?,
    ]))
}

fn read_nul_ascii(bytes: &[u8], start: usize, end: usize) -> Result<String, LuksError> {
    let slice = bytes
        .get(start..end)
        .ok_or_else(|| LuksError::InvalidHeader("truncated ASCII header field".to_owned()))?;
    let nul_pos = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = slice
        .get(..nul_pos)
        .ok_or_else(|| LuksError::InvalidHeader("header field trim failed".to_owned()))?;
    std::str::from_utf8(text)
        .map(str::to_owned)
        .map_err(|_| LuksError::InvalidHeader("non-UTF8 LUKS2 header field".to_owned()))
}

fn write_cmd_len(cmd: &mut [u8]) -> Result<(), LuksError> {
    let total = u32::try_from(cmd.len())
        .map_err(|_| LuksError::MalformedTpmResponse("TPM command length overflow".to_owned()))?;
    let dst = cmd
        .get_mut(2..6)
        .ok_or_else(|| LuksError::MalformedTpmResponse("TPM header truncated".to_owned()))?;
    dst.copy_from_slice(&total.to_be_bytes());
    Ok(())
}

fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<(), LuksError> {
    if resp.len() < 10 {
        return Err(LuksError::MalformedTpmResponse(
            "TPM response shorter than 10-byte header".to_owned(),
        ));
    }
    let tag = read_u16_be(resp, 0)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing TPM tag".to_owned()))?;
    let size = usize::try_from(
        read_u32_be(resp, 2)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing TPM size".to_owned()))?,
    )
    .map_err(|_| LuksError::MalformedTpmResponse("TPM size overflow".to_owned()))?;
    let rc = read_u32_be(resp, 6)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing TPM rc".to_owned()))?;
    if size != resp.len() || size < 10 {
        return Err(LuksError::MalformedTpmResponse(format!(
            "TPM response size mismatch: declared={size}, actual={}",
            resp.len()
        )));
    }
    if rc != 0 {
        if rc == TPM_RC_POLICY_FAIL || (rc & 0x0FF) == TPM_RC_POLICY_FAIL_BASE {
            return Err(LuksError::TpmPolicyRejected(rc));
        }
        return Err(LuksError::TpmResponseCode(rc));
    }
    if tag != expected_tag {
        return Err(LuksError::MalformedTpmResponse(format!(
            "expected TPM tag 0x{expected_tag:04x}, got 0x{tag:04x}"
        )));
    }
    Ok(())
}

fn push_auth_session(buf: &mut Vec<u8>, session_handle: u32) {
    buf.extend_from_slice(&9u32.to_be_bytes());
    buf.extend_from_slice(&session_handle.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.push(0);
    buf.extend_from_slice(&0u16.to_be_bytes());
}

fn build_flush_context_cmd(handle: u32) -> [u8; 14] {
    let tag = TPM_ST_NO_SESSIONS.to_be_bytes();
    let len = 14u32.to_be_bytes();
    let cc = TPM_CC_FLUSH_CONTEXT.to_be_bytes();
    let h = handle.to_be_bytes();
    [
        tag[0], tag[1], len[0], len[1], len[2], len[3], cc[0], cc[1], cc[2], cc[3], h[0], h[1],
        h[2], h[3],
    ]
}

fn build_create_primary_srk_cmd() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(64);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE_PRIMARY.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    cmd.extend_from_slice(&4u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());

    let mut public = Vec::with_capacity(30);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&0x0003_0072u32.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    public.extend_from_slice(&128u16.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());

    let pub_len = u16::try_from(public.len()).unwrap_or(0);
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn build_load_cmd(
    srk_handle: u32,
    priv_blob: &[u8],
    pub_blob: &[u8],
) -> Result<Vec<u8>, LuksError> {
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| LuksError::InvalidSealedBlob("private blob overflow".to_owned()))?;
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| LuksError::InvalidSealedBlob("public blob overflow".to_owned()))?;
    let mut cmd = Vec::with_capacity(
        32usize
            .saturating_add(priv_blob.len())
            .saturating_add(pub_blob.len()),
    );
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_LOAD.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    cmd.extend_from_slice(&priv_len.to_be_bytes());
    cmd.extend_from_slice(priv_blob);
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(pub_blob);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn read_tpm2b<'a>(buf: &'a [u8], offset: &mut usize) -> Result<&'a [u8], LuksError> {
    let len = usize::from(
        read_u16_be(buf, *offset)
            .ok_or_else(|| LuksError::MalformedTpmResponse("truncated TPM2B length".to_owned()))?,
    );
    let start = offset
        .checked_add(2)
        .ok_or_else(|| LuksError::MalformedTpmResponse("TPM2B offset overflow".to_owned()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| LuksError::MalformedTpmResponse("TPM2B end overflow".to_owned()))?;
    let slice = buf
        .get(start..end)
        .ok_or_else(|| LuksError::MalformedTpmResponse("truncated TPM2B payload".to_owned()))?;
    *offset = end;
    Ok(slice)
}

fn copy_ecc_coord_32(coord: &[u8]) -> Result<[u8; 32], LuksError> {
    if coord.is_empty() || coord.len() > 32 {
        return Err(LuksError::MalformedTpmResponse(format!(
            "invalid ECC coordinate length {}",
            coord.len()
        )));
    }
    let mut out = Vec::with_capacity(32);
    out.resize(32 - coord.len(), 0);
    out.extend_from_slice(coord);
    out.try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("ECC coord pad error".to_owned()))
}

fn parse_create_primary_ecc_point(resp: &[u8]) -> Result<([u8; 32], [u8; 32]), LuksError> {
    let param_size = usize::try_from(
        read_u32_be(resp, 14)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing parameterSize".to_owned()))?,
    )
    .map_err(|_| LuksError::MalformedTpmResponse("parameterSize overflow".to_owned()))?;
    let params = resp
        .get(18..18usize.saturating_add(param_size))
        .ok_or_else(|| LuksError::MalformedTpmResponse("CreatePrimary params truncated".into()))?;
    let mut off = 0usize;
    let public = read_tpm2b(params, &mut off)?;
    let mut p = 0usize;
    let obj_type = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK public.type".into()))?;
    p += 2;
    if obj_type != TPM_ALG_ECC {
        return Err(LuksError::MalformedTpmResponse(format!(
            "expected ECC SRK (0x{TPM_ALG_ECC:04x}), got 0x{obj_type:04x}"
        )));
    }
    let _name_alg = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK nameAlg".into()))?;
    p += 2;
    let _attrs = read_u32_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK attrs".into()))?;
    p += 4;
    let _auth_policy = read_tpm2b(public, &mut p)?;
    let sym_alg = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK sym_alg".into()))?;
    p += 2;
    if sym_alg != TPM_ALG_NULL {
        p = p.saturating_add(4); // keyBits + mode
    }
    let ecc_scheme = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK ecc_scheme".into()))?;
    p += 2;
    if ecc_scheme != TPM_ALG_NULL {
        p = p.saturating_add(2); // scheme hashAlg
    }
    let curve_id = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK curveID".into()))?;
    p += 2;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(LuksError::MalformedTpmResponse(format!(
            "expected NIST P-256 SRK curve, got 0x{curve_id:04x}"
        )));
    }
    let kdf_scheme = read_u16_be(public, p)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK kdf".into()))?;
    p += 2;
    if kdf_scheme != TPM_ALG_NULL {
        p = p.saturating_add(2);
    }
    let x = copy_ecc_coord_32(read_tpm2b(public, &mut p)?)?;
    let y = copy_ecc_coord_32(read_tpm2b(public, &mut p)?)?;
    Ok((x, y))
}

fn parse_load_item_name(resp: &[u8]) -> Result<Vec<u8>, LuksError> {
    let param_size = usize::try_from(
        read_u32_be(resp, 14)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing Load parameterSize".into()))?,
    )
    .map_err(|_| LuksError::MalformedTpmResponse("Load parameterSize overflow".into()))?;
    let params = resp
        .get(18..18usize.saturating_add(param_size))
        .ok_or_else(|| LuksError::MalformedTpmResponse("Load params truncated".into()))?;
    let mut off = 0usize;
    let name = read_tpm2b(params, &mut off)?;
    if name.is_empty() || off != params.len() {
        return Err(LuksError::MalformedTpmResponse(
            "invalid Load TPM2B_NAME length".into(),
        ));
    }
    Ok(name.to_vec())
}

type EccSessionSalt = ([u8; 32], [u8; 32], Zeroizing<[u8; 32]>);

fn derive_ecc_session_salt(
    rng: &SystemRandom,
    srk_pub_x: &[u8; 32],
    srk_pub_y: &[u8; 32],
) -> Result<EccSessionSalt, LuksError> {
    let eph_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng)
        .map_err(|_| LuksError::MalformedTpmResponse("ECDH P-256 keygen failed".into()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| LuksError::MalformedTpmResponse("ECDH P-256 pubkey failed".into()))?;
    let eph_bytes = eph_pub.as_ref();
    if eph_bytes.len() != 65 || eph_bytes[0] != 0x04 {
        return Err(LuksError::MalformedTpmResponse(
            "unexpected ephemeral P-256 public key encoding".into(),
        ));
    }
    let eph_x: [u8; 32] = eph_bytes[1..33]
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("eph_x slice".into()))?;
    let eph_y: [u8; 32] = eph_bytes[33..65]
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("eph_y slice".into()))?;

    let mut peer_point = Vec::with_capacity(65);
    peer_point.push(0x04);
    peer_point.extend_from_slice(srk_pub_x);
    peer_point.extend_from_slice(srk_pub_y);
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer_point);

    let salt = agreement::agree_ephemeral(
        eph_priv,
        &peer_pub,
        LuksError::MalformedTpmResponse("ECDH agreement with SRK failed".into()),
        |z_x| {
            // TPM 2.0 Part 1 §11.4.10.3 KDFe(SHA-256, Z, "SECRET", PartyUInfo=eph_x, PartyVInfo=srk_x, 256)
            let mut ctx = digest::Context::new(&digest::SHA256);
            ctx.update(&1u32.to_be_bytes());
            ctx.update(z_x);
            ctx.update(b"SECRET\0");
            ctx.update(&eph_x);
            ctx.update(srk_pub_x);
            let d = ctx.finish();
            let arr: [u8; 32] = d
                .as_ref()
                .try_into()
                .map_err(|_| LuksError::MalformedTpmResponse("KDFe digest length".into()))?;
            Ok(Zeroizing::new(arr))
        },
    )?;
    Ok((eph_x, eph_y, salt))
}

fn kdfa_sha256(
    key: &[u8],
    label_with_nul: &[u8],
    context_u: &[u8],
    context_v: &[u8],
) -> Result<Zeroizing<[u8; 32]>, LuksError> {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(&1u32.to_be_bytes());
    ctx.update(label_with_nul);
    ctx.update(context_u);
    ctx.update(context_v);
    ctx.update(&256u32.to_be_bytes());
    let tag = ctx.sign();
    let arr: [u8; 32] = tag
        .as_ref()
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("KDFa digest length".into()))?;
    Ok(Zeroizing::new(arr))
}

fn compute_unseal_cp_hash(item_name: &[u8]) -> Result<[u8; 32], LuksError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
    ctx.update(item_name);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("cpHash digest length".into()))
}

fn compute_session_hmac(
    session_key: &[u8],
    p_hash: &[u8; 32],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    session_attrs: u8,
) -> Result<[u8; 32], LuksError> {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, session_key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(p_hash);
    ctx.update(nonce_newer);
    ctx.update(nonce_older);
    ctx.update(&[session_attrs]);
    ctx.sign()
        .as_ref()
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("session HMAC length".into()))
}

fn build_start_auth_session_salted_cmd(
    tpm_key: u32,
    session_type: u8,
    caller_entropy: &[u8; 16],
    eph_x: &[u8; 32],
    eph_y: &[u8; 32],
) -> Vec<u8> {
    // encryptedSalt = TPM2B_ENCRYPTED_SECRET wrapping TPMS_ECC_POINT (2+32+2+32 = 68 bytes).
    let mut cmd = Vec::with_capacity(120);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
    cmd.extend_from_slice(&tpm_key.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(caller_entropy);
    cmd.extend_from_slice(&68u16.to_be_bytes());
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(eph_x);
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(eph_y);
    cmd.push(session_type);
    cmd.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    cmd.extend_from_slice(&128u16.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn parse_start_session_nonce_tpm(resp: &[u8]) -> Result<Vec<u8>, LuksError> {
    let mut off = 14usize;
    let nonce = read_tpm2b(resp, &mut off)?;
    if nonce.len() < 16 || off != resp.len() {
        return Err(LuksError::MalformedTpmResponse(
            "invalid StartAuthSession nonceTPM".into(),
        ));
    }
    Ok(nonce.to_vec())
}

fn build_policy_pcr_cmd(session_handle: u32, pcr_indices: &[u8]) -> Result<Vec<u8>, LuksError> {
    build_policy_pcr_with_digest_cmd(session_handle, &[], pcr_indices)
}

fn build_policy_pcr_with_digest_cmd(
    session_handle: u32,
    pcr_digest: &[u8],
    pcr_indices: &[u8],
) -> Result<Vec<u8>, LuksError> {
    let mut mask_b0 = 0u8;
    let mut mask_b1 = 0u8;
    let mut mask_b2 = 0u8;
    for &idx in pcr_indices {
        match idx {
            0..=7 => mask_b0 |= 1u8 << idx,
            8..=15 => mask_b1 |= 1u8 << (idx - 8),
            16..=23 => mask_b2 |= 1u8 << (idx - 16),
            _ => {
                return Err(LuksError::InvalidSealedBlob(format!(
                    "PCR index {idx} out of range"
                )));
            }
        }
    }
    let dig_len = u16::try_from(pcr_digest.len())
        .map_err(|_| LuksError::InvalidSealedBlob("PCR digest overflow".to_owned()))?;
    let mut cmd = Vec::with_capacity(28usize.saturating_add(pcr_digest.len()));
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_POLICY_PCR.to_be_bytes());
    cmd.extend_from_slice(&session_handle.to_be_bytes());
    cmd.extend_from_slice(&dig_len.to_be_bytes());
    cmd.extend_from_slice(pcr_digest);
    cmd.extend_from_slice(&1u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.push(3);
    cmd.push(mask_b0);
    cmd.push(mask_b1);
    cmd.push(mask_b2);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn build_unseal_encrypted_cmd(
    item_handle: u32,
    auth_session_handle: u32,
    nonce_caller: &[u8; 16],
    session_attrs: u8,
    cmd_hmac: &[u8; 32],
) -> Vec<u8> {
    let auth_len = 4u32 + 2 + 16 + 1 + 2 + 32;
    let mut cmd = Vec::with_capacity(18 + auth_len as usize);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_UNSEAL.to_be_bytes());
    cmd.extend_from_slice(&item_handle.to_be_bytes());
    cmd.extend_from_slice(&auth_len.to_be_bytes());
    cmd.extend_from_slice(&auth_session_handle.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(nonce_caller);
    cmd.push(session_attrs);
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(cmd_hmac);
    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn parse_unseal_encrypted_response(
    resp: &[u8],
    session_key: &[u8; 32],
    unseal_nonce_caller: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, LuksError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(
        read_u32_be(resp, 10)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing parameterSize".to_owned()))?,
    )
    .map_err(|_| LuksError::MalformedTpmResponse("parameterSize overflow".to_owned()))?;
    if param_size < 2 {
        return Err(LuksError::MalformedTpmResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal params end overflow".to_owned()))?;
    let enc_params = resp
        .get(14..param_end)
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal params truncated".to_owned()))?;
    let auth_resp = resp
        .get(param_end..)
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal auth area missing".to_owned()))?;

    let mut aoff = 0usize;
    let resp_nonce_tpm = read_tpm2b(auth_resp, &mut aoff)?;
    let resp_attrs = *auth_resp
        .get(aoff)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing resp sessionAttributes".into()))?;
    aoff = aoff.saturating_add(1);
    let resp_hmac = read_tpm2b(auth_resp, &mut aoff)?;
    if resp_hmac.len() != 32 || aoff != auth_resp.len() {
        return Err(LuksError::MalformedTpmResponse(
            "invalid Unseal response auth area".into(),
        ));
    }

    let out_len = usize::from(
        read_u16_be(enc_params, 0)
            .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal outData size".to_owned()))?,
    );
    if 2usize.saturating_add(out_len) != enc_params.len() {
        return Err(LuksError::MalformedTpmResponse(
            "Unseal outData length mismatch".to_owned(),
        ));
    }
    let ciphertext = enc_params
        .get(2..)
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal outData truncated".to_owned()))?;

    // TPM 2.0 Part 1 §21.2 (encrypt-then-MAC): response parameter encryption runs before
    // BuildResponseAuth, so rpHash covers the marshaled encrypted response parameters.
    let mut rp_ctx = digest::Context::new(&digest::SHA256);
    rp_ctx.update(&0u32.to_be_bytes());
    rp_ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
    rp_ctx.update(enc_params);
    let rp_hash = rp_ctx.finish();

    let mut mac_msg = Vec::with_capacity(32 + resp_nonce_tpm.len() + unseal_nonce_caller.len() + 1);
    mac_msg.extend_from_slice(rp_hash.as_ref());
    mac_msg.extend_from_slice(resp_nonce_tpm);
    mac_msg.extend_from_slice(unseal_nonce_caller);
    mac_msg.push(resp_attrs);
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, session_key),
        &mac_msg,
        resp_hmac,
    )
    .map_err(|_| {
        LuksError::MalformedTpmResponse("TPM2_Unseal response HMAC verification failed".into())
    })?;

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    if !plaintext.is_empty() {
        let key_iv = kdfa_sha256(session_key, b"CFB\0", resp_nonce_tpm, unseal_nonce_caller)?;
        let iv_bytes: [u8; IV_LEN_128_BIT] = key_iv[16..32]
            .try_into()
            .map_err(|_| LuksError::MalformedTpmResponse("CFB IV slice".into()))?;
        let unbound = UnboundCipherKey::new(&AES_128, &key_iv[0..16])
            .map_err(|_| LuksError::MalformedTpmResponse("AES-128 key init failed".into()))?;
        let dec = DecryptingKey::cfb128(unbound)
            .map_err(|_| LuksError::MalformedTpmResponse("AES-128-CFB init failed".into()))?;
        dec.decrypt(
            plaintext.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::from(&iv_bytes)),
        )
        .map_err(|_| LuksError::MalformedTpmResponse("AES-128-CFB decrypt failed".into()))?;
    }

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn build_synthetic_luks2_header(cipher: &str, uuid: &str, with_token: bool) -> Vec<u8> {
        let mut hdr = vec![0u8; MIN_LUKS2_HEADER_BYTES];
        hdr[0..6].copy_from_slice(LUKS2_MAGIC);
        hdr[6..8].copy_from_slice(&2u16.to_be_bytes());
        hdr[8..16].copy_from_slice(&(MIN_LUKS2_HEADER_BYTES as u64).to_be_bytes());
        hdr[24..36].copy_from_slice(b"ibitus-state");
        hdr[72..78].copy_from_slice(b"sha256");
        hdr[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());

        let tokens_json = if with_token {
            serde_json::json!({
                "0": {
                    "type": "ibitus-tpm2",
                    "pcr_indices": [7, 11, 12]
                }
            })
        } else {
            serde_json::json!({})
        };
        let meta = serde_json::json!({
            "keyslots": { "0": { "type": "luks2" }, "1": { "type": "luks2" } },
            "tokens": tokens_json,
            "segments": { "0": { "type": "crypt", "encryption": cipher } }
        });
        let encoded = serde_json::to_vec(&meta).unwrap();
        hdr[LUKS2_BINARY_HEADER_LEN..LUKS2_BINARY_HEADER_LEN + encoded.len()]
            .copy_from_slice(&encoded);

        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(&hdr);
        let csum = ctx.finish();
        hdr[448..480].copy_from_slice(csum.as_ref());
        hdr
    }

    fn build_v2_blob(pcrs: &[u8], pub_blob: &[u8], priv_blob: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SEALED_BLOB_V2_MAGIC);
        out.push(u8::try_from(pcrs.len()).unwrap());
        out.extend_from_slice(pcrs);
        out.extend_from_slice(&u16::try_from(pub_blob.len()).unwrap().to_be_bytes());
        out.extend_from_slice(pub_blob);
        out.extend_from_slice(&u16::try_from(priv_blob.len()).unwrap().to_be_bytes());
        out.extend_from_slice(priv_blob);
        out
    }

    struct MockUnsealer {
        result: Result<Vec<u8>, u32>,
    }

    impl TpmUnsealBackend for MockUnsealer {
        fn unseal_pcr_bound(
            &self,
            _sealed_blob: &[u8],
            _expected_pcrs: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
            match &self.result {
                Ok(bytes) => Ok(Zeroizing::new(bytes.clone())),
                Err(rc) => Err(LuksError::TpmPolicyRejected(*rc)),
            }
        }
    }

    struct MockActivator {
        captured_len: std::sync::Mutex<Option<usize>>,
    }

    impl LuksActivator for MockActivator {
        fn open_luks2(
            &self,
            _device: &Path,
            mapper_name: &str,
            secret_bytes: &[u8],
        ) -> Result<PathBuf, LuksError> {
            *self.captured_len.lock().unwrap() = Some(secret_bytes.len());
            Ok(PathBuf::from("/dev/mapper").join(mapper_name))
        }
    }

    struct EncryptedMockTpm {
        srk_priv: Option<agreement::PrivateKey>,
        srk_pub_x: [u8; 32],
        srk_pub_y: [u8; 32],
        item_name: Vec<u8>,
        secret: Vec<u8>,
        session_key: Option<Zeroizing<[u8; 32]>>,
        commands: Vec<u32>,
        tamper_hmac: bool,
        fail_policy: bool,
    }

    impl TpmWireTransport for EncryptedMockTpm {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
            use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext};
            let cc = read_u32_be(cmd, 6).unwrap_or(0);
            self.commands.push(cc);
            match cc {
                TPM_CC_CREATE_PRIMARY => {
                    let mut public = Vec::new();
                    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
                    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    public.extend_from_slice(&0x0003_0072u32.to_be_bytes());
                    public.extend_from_slice(&0u16.to_be_bytes());
                    public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
                    public.extend_from_slice(&128u16.to_be_bytes());
                    public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
                    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
                    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
                    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
                    public.extend_from_slice(&32u16.to_be_bytes());
                    public.extend_from_slice(&self.srk_pub_x);
                    public.extend_from_slice(&32u16.to_be_bytes());
                    public.extend_from_slice(&self.srk_pub_y);
                    let param_len = 2 + public.len();
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x8000_0001u32.to_be_bytes());
                    out.extend_from_slice(&(param_len as u32).to_be_bytes());
                    out.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    out.extend_from_slice(&public);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_LOAD => {
                    let param_len = 2 + self.item_name.len();
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x8000_0002u32.to_be_bytes());
                    out.extend_from_slice(&(param_len as u32).to_be_bytes());
                    out.extend_from_slice(&(self.item_name.len() as u16).to_be_bytes());
                    out.extend_from_slice(&self.item_name);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_START_AUTH_SESSION => {
                    let mut off = 18usize;
                    let nonce_caller = read_tpm2b(cmd, &mut off)?.to_vec();
                    let enc_salt = read_tpm2b(cmd, &mut off)?;
                    let mut soff = 0usize;
                    let eph_x = copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff)?)?;
                    let eph_y = copy_ecc_coord_32(read_tpm2b(enc_salt, &mut soff)?)?;
                    let mut eph_pt = Vec::with_capacity(65);
                    eph_pt.push(0x04);
                    eph_pt.extend_from_slice(&eph_x);
                    eph_pt.extend_from_slice(&eph_y);
                    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, eph_pt);
                    let srk_priv = self.srk_priv.take().unwrap();
                    let salt = agreement::agree(
                        &srk_priv,
                        &peer_pub,
                        LuksError::MalformedTpmResponse("mock ECDH".into()),
                        |z_x| {
                            let mut ctx = digest::Context::new(&digest::SHA256);
                            ctx.update(&1u32.to_be_bytes());
                            ctx.update(z_x);
                            ctx.update(b"SECRET\0");
                            ctx.update(&eph_x);
                            ctx.update(&self.srk_pub_x);
                            let mut v = Vec::with_capacity(32);
                            v.extend_from_slice(ctx.finish().as_ref());
                            let arr: [u8; 32] = v.try_into().unwrap();
                            Ok(Zeroizing::new(arr))
                        },
                    )?;
                    let nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                        .unwrap()
                        .expose();
                    let sess_key =
                        kdfa_sha256(salt.as_slice(), b"ATH\0", &nonce_tpm, &nonce_caller)?;
                    self.session_key = Some(sess_key);

                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0x0300_0001u32.to_be_bytes());
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&nonce_tpm);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_POLICY_PCR => {
                    if self.fail_policy {
                        return Ok(Zeroizing::new(tpm_status_resp(
                            TPM_ST_NO_SESSIONS,
                            TPM_RC_POLICY_FAIL,
                        )));
                    }
                    Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0)))
                }
                TPM_CC_UNSEAL => {
                    // Parse unseal nonceCaller & attrs from auth area.
                    let mut aoff = 22usize;
                    let nonce_caller = read_tpm2b(cmd, &mut aoff)?.to_vec();
                    let attrs = cmd[aoff];
                    assert_eq!(attrs, TPMA_SESSION_CONTINUE | TPMA_SESSION_ENCRYPT);
                    let sess_key = self.session_key.as_ref().unwrap();
                    let resp_nonce_tpm =
                        aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                            .unwrap()
                            .expose();
                    let key_iv = kdfa_sha256(
                        sess_key.as_slice(),
                        b"CFB\0",
                        &resp_nonce_tpm,
                        &nonce_caller,
                    )?;
                    let iv: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                    let enc = EncryptingKey::cfb128(
                        UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap(),
                    )
                    .unwrap();
                    let mut ct = self.secret.clone();
                    enc.less_safe_encrypt(
                        &mut ct,
                        EncryptionContext::Iv128(FixedLength::from(&iv)),
                    )
                    .unwrap();
                    let mut rp_ctx = digest::Context::new(&digest::SHA256);
                    rp_ctx.update(&0u32.to_be_bytes());
                    rp_ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
                    rp_ctx.update(&(ct.len() as u16).to_be_bytes());
                    rp_ctx.update(&ct);
                    let mut rp_hash = [0u8; 32];
                    rp_hash.copy_from_slice(rp_ctx.finish().as_ref());
                    let mut mac = compute_session_hmac(
                        sess_key.as_slice(),
                        &rp_hash,
                        &resp_nonce_tpm,
                        &nonce_caller,
                        attrs,
                    )?;
                    if self.tamper_hmac {
                        mac[0] ^= 0xFF;
                    }
                    let param_len = 2 + ct.len();
                    let mut out = Vec::new();
                    out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&0u32.to_be_bytes());
                    out.extend_from_slice(&(param_len as u32).to_be_bytes());
                    out.extend_from_slice(&(self.secret.len() as u16).to_be_bytes());
                    out.extend_from_slice(&ct);
                    out.extend_from_slice(&16u16.to_be_bytes());
                    out.extend_from_slice(&resp_nonce_tpm);
                    out.push(attrs);
                    out.extend_from_slice(&32u16.to_be_bytes());
                    out.extend_from_slice(&mac);
                    write_cmd_len(&mut out)?;
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_FLUSH_CONTEXT => Ok(Zeroizing::new(tpm_status_resp(TPM_ST_NO_SESSIONS, 0))),
                other => Err(LuksError::MalformedTpmResponse(format!(
                    "unexpected cc 0x{other:08x}"
                ))),
            }
        }
    }

    fn tpm_status_resp(tag: u16, rc: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&10u32.to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out
    }

    #[test]
    fn parses_valid_luks2_header_and_rejects_tamper_cipher_and_bad_magic() {
        let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
        let valid = build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true);
        let parsed = parse_luks2_header(&valid).unwrap();
        assert_eq!(parsed.uuid, uuid);
        assert_eq!(parsed.label, "ibitus-state");
        assert_eq!(parsed.cipher, EXPECTED_LUKS2_CIPHER);
        assert_eq!(parsed.active_keyslots, vec![0, 1]);
        assert_eq!(parsed.tpm2_pcrs, vec![7, 11, 12]);

        let mut tampered = valid.clone();
        tampered[4100] ^= 0x01;
        assert!(matches!(
            parse_luks2_header(&tampered),
            Err(LuksError::InvalidHeader(_))
        ));

        let wrong_cipher = build_synthetic_luks2_header("aes-cbc-essiv:sha256", uuid, false);
        assert!(matches!(
            parse_luks2_header(&wrong_cipher),
            Err(LuksError::InvalidHeader(_))
        ));

        let mut bad_magic = valid;
        bad_magic[0] = b'X';
        assert!(matches!(
            parse_luks2_header(&bad_magic),
            Err(LuksError::InvalidHeader(_))
        ));
    }

    #[test]
    fn decodes_v2_sealed_blob_and_rejects_v1_duplicate_unsorted_and_trailing() {
        let valid = build_v2_blob(&[7, 11, 12], b"pub", b"priv");
        let (pcrs, pub_b, priv_b) = decode_sealed_blob_v2(&valid).unwrap();
        assert_eq!(pcrs, vec![7, 11, 12]);
        assert_eq!(pub_b, b"pub");
        assert_eq!(priv_b, b"priv");

        let mut v1 = Vec::from(*b"IBTPMv1\0");
        v1.extend_from_slice(&[0, 1, 9, 0, 1, 8]);
        assert!(decode_sealed_blob_v2(&v1).is_err());
        assert!(decode_sealed_blob_v2(&build_v2_blob(&[], b"p", b"q")).is_err());
        assert!(decode_sealed_blob_v2(&build_v2_blob(&[7, 7], b"p", b"q")).is_err());
        assert!(decode_sealed_blob_v2(&build_v2_blob(&[12, 7], b"p", b"q")).is_err());
        let mut trailing = valid;
        trailing.push(0xAA);
        assert!(decode_sealed_blob_v2(&trailing).is_err());
    }

    #[test]
    fn unlocks_luks2_device_writes_status_and_fails_closed_on_policy_reject() {
        let dir = tempdir().unwrap();
        let dev = dir.path().join("vda6.img");
        let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
        fs::write(
            &dev,
            build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true),
        )
        .unwrap();
        assert!(is_luks2_device(&dev).unwrap());

        let blob_path = dir.path().join("state-luks.sealed");
        fs::write(&blob_path, build_v2_blob(&[7, 11, 12], b"pub", b"priv")).unwrap();
        let status_path = dir.path().join("run/state-luks-status.json");

        let cfg = LuksUnlockConfig {
            device: dev.clone(),
            sealed_blob_path: blob_path,
            mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
            expected_pcrs: DEFAULT_LUKS_PCRS.to_vec(),
            status_path: status_path.clone(),
        };
        let activator = MockActivator {
            captured_len: std::sync::Mutex::new(None),
        };
        let (mapper, header) = unlock_luks2_state_device(
            &cfg,
            &MockUnsealer {
                result: Ok(vec![0x42; 32]),
            },
            &activator,
        )
        .unwrap();
        assert_eq!(mapper, PathBuf::from("/dev/mapper/ibitus-state"));
        assert_eq!(header.uuid, uuid);
        assert_eq!(*activator.captured_len.lock().unwrap(), Some(32));

        let ok_status: StateLuksStatus =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        assert!(ok_status.encrypted);
        assert!(ok_status.tpm_pcr_sealed);
        assert_eq!(ok_status.luks_uuid, uuid);

        let err = unlock_luks2_state_device(
            &cfg,
            &MockUnsealer {
                result: Err(TPM_RC_POLICY_FAIL),
            },
            &activator,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LuksError::TpmPolicyRejected(TPM_RC_POLICY_FAIL)
        ));
        let fail_status: StateLuksStatus =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        assert!(!fail_status.encrypted);
        assert!(!fail_status.tpm_pcr_sealed);

        let state_mnt = dir.path().join("state");
        write_luks_token_metadata(&state_mnt, &header, DEFAULT_LUKS_PCRS, "ibitus-state").unwrap();
        let token: Luks2TokenMetadata =
            serde_json::from_slice(&fs::read(state_mnt.join("pisasu/luks-tpm2.token")).unwrap())
                .unwrap();
        assert_eq!(token.luks_uuid, uuid);
        assert_eq!(token.tpm_pcr_indices, vec![7, 11, 12]);
    }

    #[test]
    fn tpm_wire_unsealer_runs_full_policy_sequence_and_flushes_handles() {
        let blob = build_v2_blob(&[7, 11, 12], b"pub-data", b"priv-data");
        let unsealer = LinuxTpmrmUnsealer::new("/dev/tpmrm0");
        let mut ok_wire = {
            let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let srk_pub = srk_priv.compute_public_key().unwrap();
            let srk_bytes = srk_pub.as_ref();
            EncryptedMockTpm {
                srk_priv: Some(srk_priv),
                srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
                srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
                item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
                secret: b"unsealed-luks-passphrase".to_vec(),
                session_key: None,
                commands: Vec::new(),
                tamper_hmac: false,
                fail_policy: false,
            }
        };
        let secret_out = unsealer
            .unseal_with_transport(&mut ok_wire, &blob, &[7, 11, 12])
            .unwrap();
        assert_eq!(secret_out.as_slice(), b"unsealed-luks-passphrase");
        assert_eq!(
            ok_wire.commands,
            vec![
                TPM_CC_CREATE_PRIMARY,
                TPM_CC_LOAD,
                TPM_CC_START_AUTH_SESSION,
                TPM_CC_POLICY_PCR,
                TPM_CC_UNSEAL,
                TPM_CC_FLUSH_CONTEXT,
                TPM_CC_FLUSH_CONTEXT,
                TPM_CC_FLUSH_CONTEXT,
            ]
        );

        let mut tamper_wire = {
            let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let srk_pub = srk_priv.compute_public_key().unwrap();
            let srk_bytes = srk_pub.as_ref();
            EncryptedMockTpm {
                srk_priv: Some(srk_priv),
                srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
                srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
                item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
                secret: b"unsealed-luks-passphrase".to_vec(),
                session_key: None,
                commands: Vec::new(),
                tamper_hmac: true,
                fail_policy: false,
            }
        };
        assert!(matches!(
            unsealer.unseal_with_transport(&mut tamper_wire, &blob, &[7, 11, 12]),
            Err(LuksError::MalformedTpmResponse(_))
        ));

        let mut fail_wire = {
            let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let srk_pub = srk_priv.compute_public_key().unwrap();
            let srk_bytes = srk_pub.as_ref();
            EncryptedMockTpm {
                srk_priv: Some(srk_priv),
                srk_pub_x: srk_bytes[1..33].try_into().unwrap(),
                srk_pub_y: srk_bytes[33..65].try_into().unwrap(),
                item_name: b"\x00\x0bitem-name-digest-bytes-0123456789".to_vec(),
                secret: b"unsealed-luks-passphrase".to_vec(),
                session_key: None,
                commands: Vec::new(),
                tamper_hmac: false,
                fail_policy: true,
            }
        };
        let err = unsealer
            .unseal_with_transport(&mut fail_wire, &blob, &[7, 11, 12])
            .unwrap_err();
        assert!(matches!(
            err,
            LuksError::TpmPolicyRejected(TPM_RC_POLICY_FAIL)
        ));
        assert_eq!(
            fail_wire
                .commands
                .iter()
                .filter(|&&c| c == TPM_CC_FLUSH_CONTEXT)
                .count(),
            3
        );
    }

    #[test]
    fn rejects_header_tpm2_pcr_mismatch_and_non_chardev_tpm_and_trailing_bytes() {
        let dir = tempdir().unwrap();
        let dev = dir.path().join("vda6.img");
        let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
        fs::write(
            &dev,
            build_synthetic_luks2_header(EXPECTED_LUKS2_CIPHER, uuid, true),
        )
        .unwrap();
        let blob_path = dir.path().join("state-luks.sealed");
        fs::write(&blob_path, build_v2_blob(&[7, 11], b"pub", b"priv")).unwrap();
        let cfg = LuksUnlockConfig {
            device: dev.clone(),
            sealed_blob_path: blob_path,
            mapper_name: DEFAULT_STATE_MAPPER_NAME.to_owned(),
            expected_pcrs: vec![7, 11],
            status_path: dir.path().join("status.json"),
        };
        let activator = MockActivator {
            captured_len: std::sync::Mutex::new(None),
        };
        assert!(matches!(
            unlock_luks2_state_device(
                &cfg,
                &MockUnsealer {
                    result: Ok(vec![0x42; 32]),
                },
                &activator,
            ),
            Err(LuksError::InvalidHeader(_))
        ));
        assert!(FileTpmTransport::open(&dev).is_err());

        // Exact TPM response length check rejects trailing bytes.
        let mut with_trailing = tpm_status_resp(TPM_ST_NO_SESSIONS, 0);
        with_trailing.push(0xAA);
        assert!(parse_tpm_header(&with_trailing, TPM_ST_NO_SESSIONS).is_err());
    }

    #[test]
    fn live_swtpm_salted_encrypted_policy_pcr_unseal_interop() {
        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use std::os::unix::net::UnixStream;
        if !Path::new("/usr/bin/swtpm").exists() {
            return;
        }
        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("tpmstate");
        fs::create_dir_all(&state_dir).unwrap();
        let data_sock = dir.path().join("swtpm.sock");
        let ctrl_sock = dir.path().join("swtpm.ctrl");

        struct ChildGuard(std::process::Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let child = Command::new("/usr/bin/swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={}", state_dir.display()),
                "--server",
                &format!("type=unixio,path={}", data_sock.display()),
                "--ctrl",
                &format!("type=unixio,path={}", ctrl_sock.display()),
                "--flags",
                "not-need-init,startup-clear",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _guard = ChildGuard(child);

        for _ in 0..50 {
            if data_sock.exists() && ctrl_sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        // Send CMD_INIT (0x00000001) on ctrl socket? With --flags startup-clear, swtpm is ready
        // on the data socket immediately for TPM_SEND_COMMAND (0x00000008).
        struct SwtpmSimTransport(UnixStream);
        impl TpmWireTransport for SwtpmSimTransport {
            fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
                let mut frame = Vec::with_capacity(9 + cmd.len());
                frame.extend_from_slice(&8u32.to_be_bytes()); // TPM_SEND_COMMAND
                frame.push(0); // locality 0
                frame.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
                frame.extend_from_slice(cmd);
                self.0.write_all(&frame).unwrap();
                self.0.flush().unwrap();
                let mut len_buf = [0u8; 4];
                self.0.read_exact(&mut len_buf).unwrap();
                let resp_len = u32::from_be_bytes(len_buf) as usize;
                let mut resp = Zeroizing::new(vec![0u8; resp_len]);
                self.0.read_exact(resp.as_mut_slice()).unwrap();
                let mut ack = [0u8; 4];
                self.0.read_exact(&mut ack).unwrap();
                Ok(resp)
            }
        }
        let mut ctrl = UnixStream::connect(&ctrl_sock).unwrap();
        ctrl.write_all(&1u32.to_be_bytes()).unwrap(); // CMD_INIT
        ctrl.write_all(&0u32.to_be_bytes()).unwrap(); // init flags
        let mut init_ack = [0u8; 4];
        ctrl.read_exact(&mut init_ack).unwrap();

        let data = UnixStream::connect(&data_sock).unwrap();
        let mut wire = SwtpmSimTransport(data);

        // Exercise send_tpm2_startup_clear and seal_pcr_bound_v2 -> unseal round-trip.
        send_tpm2_startup_clear(&mut wire).unwrap();
        let zero_pcr = [0u8; 32];
        let secret = b"swtpm-luks2-interop-passphrase!!";
        let sealed_v2 = seal_pcr_bound_v2(
            &mut wire,
            secret,
            &[(7, zero_pcr), (11, zero_pcr), (12, zero_pcr)],
        )
        .unwrap();
        let unsealer = LinuxTpmrmUnsealer::new("/dev/tpmrm0");
        let recovered = unsealer
            .unseal_with_transport(&mut wire, &sealed_v2, &[7, 11, 12])
            .unwrap();
        assert_eq!(recovered.as_slice(), secret);

        // Drop the first single-client swtpm connection before reconnecting with UnixSocketTpmTransport.
        drop(wire);
        let mut unix_wire = UnixSocketTpmTransport::connect(&data_sock).unwrap();
        let sealed_unix = seal_pcr_bound_v2(
            &mut unix_wire,
            secret,
            &[(7, zero_pcr), (11, zero_pcr), (12, zero_pcr)],
        )
        .unwrap();
        let rec_unix = unsealer
            .unseal_with_transport(&mut unix_wire, &sealed_unix, &[7, 11, 12])
            .unwrap();
        assert_eq!(rec_unix.as_slice(), secret);

        // Wrong PCR value fails TPM2_PolicyPCR on unseal.
        let bad_sealed = seal_pcr_bound_v2(
            &mut unix_wire,
            secret,
            &[(7, [0xAA; 32]), (11, zero_pcr), (12, zero_pcr)],
        )
        .unwrap();
        assert!(matches!(
            unsealer.unseal_with_transport(&mut unix_wire, &bad_sealed, &[7, 11, 12]),
            Err(LuksError::TpmPolicyRejected(_))
        ));
    }

    #[test]
    fn cryptsetup_activator_disables_udev_clears_env_bounds_stderr_and_times_out() {
        let _sub_guard = crate::SUBPROCESS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let script = dir.path().join("mock-cryptsetup");
        let args_out = dir.path().join("args.txt");
        let env_out = dir.path().join("env.txt");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n/usr/bin/env > '{}'\nIFS= read -r _ || true\ni=0\nwhile [ \"$i\" -lt 512 ]; do\n  printf 'EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE' >&2\n  i=$((i + 1))\ndone\nexit 2\n",
                args_out.display(),
                env_out.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let activator = CryptsetupActivator {
            binary: script.clone(),
            timeout: Duration::from_secs(5),
        };
        let err = activator
            .open_luks2(Path::new("/dev/null"), "ibitus-state", b"secret\n")
            .unwrap_err();
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("exited with"),
            "unexpected cryptsetup error: {err_msg}"
        );
        assert!(err_msg.len() <= MAX_CRYPTSETUP_STDERR_BYTES + 128);

        let recorded_args = fs::read_to_string(&args_out).unwrap();
        assert!(recorded_args.contains("--disable-udev"));
        let recorded_env = fs::read_to_string(&env_out).unwrap();
        assert!(recorded_env.contains("DM_DISABLE_UDEV=1"));
        assert!(!recorded_env.contains("HOME="));

        // Timeout kills and reaps hung subprocess.
        let sleeper = dir.path().join("mock-sleep");
        fs::write(&sleeper, "#!/bin/sh\n/bin/sleep 10\n").unwrap();
        fs::set_permissions(&sleeper, fs::Permissions::from_mode(0o755)).unwrap();
        let slow = CryptsetupActivator {
            binary: sleeper,
            timeout: Duration::from_millis(120),
        };
        let timeout_err = slow
            .open_luks2(Path::new("/dev/null"), "ibitus-state", b"secret")
            .unwrap_err();
        assert!(timeout_err.to_string().contains("timed out"));
    }
}
