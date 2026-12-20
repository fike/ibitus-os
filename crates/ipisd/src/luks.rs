// SPDX-License-Identifier: Apache-2.0
//! Synchronous LUKS2 header inspection, TPM 2.0 PCR-bound (`IBTPMv2\0`) unsealing,
//! and stdin-only `cryptsetup` activation for the encrypted state partition (`ipisd`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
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
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RH_PW: u32 = 0x4000_0009;
const TPM_SE_POLICY: u8 = 0x01;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_RC_POLICY_FAIL: u32 = 0x0000_099D;
const TPM_RC_POLICY_FAIL_BASE: u32 = 0x0000_009D;
const MAX_TPM_RESPONSE_BYTES: usize = 4_096;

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
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| LuksError::Io {
        path: path.to_path_buf(),
        source: io::Error::from(e),
    })?;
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
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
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
    /// Writes a TPM 2.0 command frame and reads the bounded response frame.
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, LuksError>;
}

/// Real `/dev/tpmrm0` character-device transport opened with `O_NOFOLLOW | O_CLOEXEC`.
pub struct FileTpmTransport {
    file: File,
    path: PathBuf,
}

impl FileTpmTransport {
    /// Opens `path` read/write without following symlinks.
    pub fn open(path: &Path) -> Result<Self, LuksError> {
        let flags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC).bits().cast_signed();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(flags)
            .open(path)
            .map_err(|source| LuksError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }
}

impl TpmWireTransport for FileTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, LuksError> {
        self.file.write_all(cmd).map_err(|source| LuksError::Io {
            path: self.path.clone(),
            source,
        })?;
        self.file.flush().map_err(|source| LuksError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut buf = Vec::with_capacity(MAX_TPM_RESPONSE_BYTES);
        let limit = u64::try_from(MAX_TPM_RESPONSE_BYTES).unwrap_or(4_096);
        let n = io::Read::by_ref(&mut self.file)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|source| LuksError::Io {
                path: self.path.clone(),
                source,
            })?;
        if n < 10 {
            return Err(LuksError::MalformedTpmResponse(format!(
                "short TPM response ({n} bytes)"
            )));
        }
        Ok(buf)
    }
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

    /// Executes `CreatePrimary(SRK) -> Load -> StartAuthSession(POLICY) -> PolicyPCR -> Unseal`
    /// with best-effort `FlushContext` cleanup on every exit path.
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

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        parse_tpm_header(&srk_resp, TPM_ST_SESSIONS)?;
        let srk_handle = read_u32_be(&srk_resp, 10)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK handle".to_owned()))?;

        let result = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = transport.transact(&load_cmd)?;
            parse_tpm_header(&load_resp, TPM_ST_SESSIONS)?;
            let item_handle = read_u32_be(&load_resp, 10)
                .ok_or_else(|| LuksError::MalformedTpmResponse("missing Load handle".to_owned()))?;

            let inner = (|| {
                let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                    .map_err(|e| {
                        LuksError::MalformedTpmResponse(format!("session entropy RNG: {e}"))
                    })?
                    .expose();
                let start_cmd = build_start_auth_session_cmd(TPM_SE_POLICY, &caller_entropy);
                let start_resp = transport.transact(&start_cmd)?;
                parse_tpm_header(&start_resp, TPM_ST_NO_SESSIONS)?;
                let session_handle = read_u32_be(&start_resp, 10).ok_or_else(|| {
                    LuksError::MalformedTpmResponse("missing sessionHandle".to_owned())
                })?;

                let sess_res = (|| {
                    let pol_cmd = build_policy_pcr_cmd(session_handle, &blob_pcrs)?;
                    let pol_resp = transport.transact(&pol_cmd)?;
                    parse_tpm_header(&pol_resp, TPM_ST_NO_SESSIONS)?;

                    let unseal_cmd = build_unseal_cmd(item_handle, session_handle);
                    let unseal_resp = transport.transact(&unseal_cmd)?;
                    parse_unseal_response(&unseal_resp)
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

/// Production `cryptsetup` activator forwarding key material exclusively via `Stdio::piped()`.
pub struct CryptsetupActivator {
    /// Absolute path to `cryptsetup` binary.
    pub binary: PathBuf,
}

impl Default for CryptsetupActivator {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_CRYPTSETUP_BIN),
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
        let mut child = Command::new(&self.binary)
            .args(["open", "--type", "luks2", "--key-file", "-"])
            .arg(device)
            .arg(mapper_name)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| LuksError::Activation(format!("spawn cryptsetup: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(secret_bytes)
                .and_then(|()| stdin.flush())
                .map_err(|e| LuksError::Activation(format!("write cryptsetup stdin: {e}")))?;
        } else {
            return Err(LuksError::Activation(
                "cryptsetup stdin pipe unavailable".to_owned(),
            ));
        }
        let output = child
            .wait_with_output()
            .map_err(|e| LuksError::Activation(format!("wait cryptsetup: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LuksError::Activation(format!(
                "cryptsetup exited with {}: {}",
                output.status,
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
        let header = read_luks2_header_from_path(&cfg.device)?;
        let sealed = read_bounded_regular_file(&cfg.sealed_blob_path, MAX_SEALED_BLOB_BYTES)
            .map_err(|e| LuksError::InvalidSealedBlob(e.to_string()))?;
        let unsealed = unsealer.unseal_pcr_bound(&sealed, &cfg.expected_pcrs)?;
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
    if size > resp.len() || size < 10 {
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

fn build_start_auth_session_cmd(session_type: u8, caller_entropy: &[u8; 16]) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(43);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(caller_entropy);
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.push(session_type);
    cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn build_policy_pcr_cmd(session_handle: u32, pcr_indices: &[u8]) -> Result<Vec<u8>, LuksError> {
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
    let mut cmd = Vec::with_capacity(28);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_POLICY_PCR.to_be_bytes());
    cmd.extend_from_slice(&session_handle.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&1u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.push(3);
    cmd.push(mask_b0);
    cmd.push(mask_b1);
    cmd.push(mask_b2);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn build_unseal_cmd(item_handle: u32, auth_session_handle: u32) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(28);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_UNSEAL.to_be_bytes());
    cmd.extend_from_slice(&item_handle.to_be_bytes());
    push_auth_session(&mut cmd, auth_session_handle);
    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn parse_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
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
    let params = resp
        .get(14..14usize.saturating_add(param_size))
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal params truncated".to_owned()))?;
    let data_len = usize::from(
        read_u16_be(params, 0)
            .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal outData size".to_owned()))?,
    );
    let data = params
        .get(2..2usize.saturating_add(data_len))
        .ok_or_else(|| LuksError::MalformedTpmResponse("Unseal outData truncated".to_owned()))?;
    Ok(Zeroizing::new(data.to_vec()))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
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

    struct MockWireTransport {
        responses: VecDeque<Vec<u8>>,
        commands: Vec<u32>,
    }

    impl TpmWireTransport for MockWireTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Vec<u8>, LuksError> {
            let cc = read_u32_be(cmd, 6).unwrap_or(0);
            self.commands.push(cc);
            self.responses
                .pop_front()
                .ok_or_else(|| LuksError::MalformedTpmResponse("no mock response".to_owned()))
        }
    }

    fn tpm_handle_resp(tag: u16, handle: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(14);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&handle.to_be_bytes());
        out
    }

    fn tpm_status_resp(tag: u16, rc: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(10);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&10u32.to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out
    }

    fn tpm_unseal_resp(payload: &[u8]) -> Vec<u8> {
        let param_len = payload.len() + 2;
        let total = 14 + param_len;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        out.extend_from_slice(&u32::try_from(total).unwrap().to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(param_len).unwrap().to_be_bytes());
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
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
        let mut ok_wire = MockWireTransport {
            responses: VecDeque::from([
                tpm_handle_resp(TPM_ST_SESSIONS, 0x8000_0001),
                tpm_handle_resp(TPM_ST_SESSIONS, 0x8000_0002),
                tpm_handle_resp(TPM_ST_NO_SESSIONS, 0x0300_0001),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
                tpm_unseal_resp(b"unsealed-luks-passphrase"),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
            ]),
            commands: Vec::new(),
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

        let mut fail_wire = MockWireTransport {
            responses: VecDeque::from([
                tpm_handle_resp(TPM_ST_SESSIONS, 0x8000_0001),
                tpm_handle_resp(TPM_ST_SESSIONS, 0x8000_0002),
                tpm_handle_resp(TPM_ST_NO_SESSIONS, 0x0300_0001),
                tpm_status_resp(TPM_ST_NO_SESSIONS, TPM_RC_POLICY_FAIL),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
                tpm_status_resp(TPM_ST_NO_SESSIONS, 0),
            ]),
            commands: Vec::new(),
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
}
