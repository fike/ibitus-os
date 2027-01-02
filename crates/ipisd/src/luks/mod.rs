// SPDX-License-Identifier: Apache-2.0
//! Synchronous LUKS2 header inspection, TPM 2.0 PCR-bound (`IBTPMv2\0`) unsealing,
//! and stdin-only `cryptsetup` activation for the encrypted state partition (`ipisd`).

mod activate;
mod header;
#[cfg(test)]
mod tests;
mod tpm;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use ibitus_tpm2_wire::{
    self as tpm2, EncryptedCreateParams, FileTpmTransport as WireFileTpmTransport, TPM_ALG_NULL,
    TPM_ALG_SHA256, TPM_CC_POLICY_GET_DIGEST, TPM_CC_START_AUTH_SESSION, TPM_RH_NULL, TPM_SE_HMAC,
    TPM_SE_POLICY, TPM_SE_TRIAL, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPMA_SESSION_CONTINUE,
    TPMA_SESSION_ENCRYPT, TpmWireError, UnixSocketTpmTransport as WireUnixSocketTpmTransport,
    build_create_primary_srk_cmd, build_create_sealed_encrypted_cmd, build_flush_context_cmd,
    build_load_cmd, build_policy_pcr_cmd, build_policy_pcr_with_digest_cmd,
    build_start_auth_session_salted_cmd, build_unseal_encrypted_cmd, compute_session_hmac,
    compute_unseal_cp_hash, derive_ecc_session_salt, kdfa_sha256, parse_create_encrypted_response,
    parse_create_primary_ecc_and_name, parse_create_primary_ecc_point, parse_load_item_name,
    parse_start_auth_session_salted_response, parse_unseal_encrypted_response,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::day0::{read_bounded_regular_file, write_atomic_file};

pub use activate::{
    CryptsetupActivator, LuksActivator, unlock_luks2_state_device, write_luks_token_metadata,
};
pub use header::{is_luks2_device, parse_luks2_header, read_luks2_header_from_path};
pub use tpm::{
    DecodedSealedBlobV2, FileTpmTransport, LinuxTpmrmUnsealer, TpmUnsealBackend, TpmWireTransport,
    UnixSocketTpmTransport, decode_sealed_blob_v2, seal_pcr_authorized_v3, seal_pcr_bound_v2,
    send_tpm2_startup_clear, stage_arond_pcr_policy_bundle,
};

use header::*;

/// LUKS2 primary header magic bytes (`"LUKS\xba\xbe"`).
pub const LUKS2_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
/// LUKS2 secondary header magic bytes (`"SKUL\xba\xbe"`).
pub const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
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
/// Default path to the signed `PcrPolicyBundle` JSON authorizing A/B UKI PCR 11 values on ESP.
pub const DEFAULT_PCR_POLICY_PATH: &str = "/boot/efi/EFI/ibitus/pcr-policy.json";
/// Default staged copy of `pcr-policy.json` written by `ipisd` for non-root `arond`.
pub const DEFAULT_AROND_PCR_POLICY_PATH: &str = "/run/ibitus/arond/pcr-policy.json";
/// Default runtime JSON status written after unlock attempt and read by `pisasud`.
pub const DEFAULT_LUKS_STATUS_PATH: &str = "/run/ibitus/state-luks-status.json";
/// Default Linux TPM 2.0 resource manager device node.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";
/// Default PCR policy binding for the state partition key (`Secure Boot`, `UKI`, `cmdline`).
pub const DEFAULT_LUKS_PCRS: &[u8] = tpm2::DEFAULT_SEAL_PCRS;
/// Version 2 PCR-bound sealed blob magic matching `arond::tpm::encode_sealed_blob_v2`.
pub const SEALED_BLOB_V2_MAGIC: &[u8; 8] = tpm2::SEALED_BLOB_V2_MAGIC;
/// Default path to the `cryptsetup` binary on immutable rootfs.
pub const DEFAULT_CRYPTSETUP_BIN: &str = "/usr/sbin/cryptsetup";
/// LUKS2 expected symmetric cipher specification.
pub const EXPECTED_LUKS2_CIPHER: &str = "aes-xts-plain64";

pub(super) const MAX_SEAL_SECRET_BYTES: usize = tpm2::MAX_SEAL_SECRET_BYTES;
pub(super) const MAX_CRYPTSETUP_STDERR_BYTES: usize = 16 * 1024;
pub(super) const DEFAULT_CRYPTSETUP_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn map_wire_err(err: TpmWireError, path: Option<&Path>) -> LuksError {
    match err {
        TpmWireError::Io(msg) => LuksError::Io {
            path: path.map_or_else(|| PathBuf::from(DEFAULT_TPM_DEVICE), Path::to_path_buf),
            source: io::Error::other(msg),
        },
        TpmWireError::PolicyFailed(rc) => LuksError::TpmPolicyRejected(rc),
        TpmWireError::ResponseCode(rc) => LuksError::TpmResponseCode(rc),
        TpmWireError::MalformedResponse(msg) => LuksError::MalformedTpmResponse(msg),
        TpmWireError::InvalidInput(msg) => LuksError::InvalidSealedBlob(msg),
    }
}

pub(super) struct WireTransportAdapter<'a>(&'a mut dyn TpmWireTransport);

impl tpm2::TpmWireTransport for WireTransportAdapter<'_> {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        self.0
            .transact(cmd)
            .map_err(|e| TpmWireError::Io(e.to_string()))
    }
}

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

pub(super) fn persist_luks_status(path: &Path, status: &StateLuksStatus) {
    if let Ok(encoded) = serde_json::to_vec(status) {
        let _ = write_atomic_file(path, &encoded, 0o644);
    }
}

pub(super) fn validate_mapper_name(name: &str) -> Result<(), LuksError> {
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

pub(super) fn canonical_pcr_list(raw: &[u8]) -> Result<Vec<u8>, LuksError> {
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
