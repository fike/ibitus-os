// SPDX-License-Identifier: Apache-2.0
//! Synchronous, zero-`tokio`, `#![forbid(unsafe_code)]` TPM 2.0 wire protocol codec,
//! salted ECDH session cryptography, sealed blob encoding, and `/dev/tpmrm0` / `swtpm`
//! transports shared between `ipisd` (PID 1) and `arond`.

#![forbid(unsafe_code)]

use std::time::Duration;

use thiserror::Error;

pub mod commands;
pub mod ek;
#[cfg(test)]
mod ek_tests;
pub mod policy_authorize;
#[cfg(test)]
mod policy_authorize_tests;
pub mod session;
pub mod transport;

pub use commands::*;
pub use ek::*;
pub use policy_authorize::*;
pub use session::*;
pub use transport::*;

/// TPM 2.0 command/response structure tag without authorization sessions.
pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
/// TPM 2.0 command/response structure tag with authorization sessions.
pub const TPM_ST_SESSIONS: u16 = 0x8002;
/// `TPM2_CreatePrimary` command code.
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
/// `TPM2_Startup` command code.
pub const TPM_CC_STARTUP: u32 = 0x0000_0144;
/// `TPM2_Create` command code.
pub const TPM_CC_CREATE: u32 = 0x0000_0153;
/// `TPM2_Load` command code.
pub const TPM_CC_LOAD: u32 = 0x0000_0157;
/// `TPM2_Quote` command code.
pub const TPM_CC_QUOTE: u32 = 0x0000_0158;
/// `TPM2_Unseal` command code.
pub const TPM_CC_UNSEAL: u32 = 0x0000_015E;
/// `TPM2_FlushContext` command code.
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
/// `TPM2_LoadExternal` command code.
pub const TPM_CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
/// `TPM2_PolicyAuthorize` command code.
pub const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
/// `TPM2_StartAuthSession` command code.
pub const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
/// `TPM2_VerifySignature` command code.
pub const TPM_CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
/// `TPM2_GetCapability` command code.
pub const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
/// `TPM2_GetRandom` command code.
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
/// `TPM2_PCR_Read` command code.
pub const TPM_CC_PCR_READ: u32 = 0x0000_017E;
/// `TPM2_PolicyPCR` command code.
pub const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
/// `TPM2_PCR_Extend` command code.
pub const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
/// `TPM2_PolicyGetDigest` command code.
pub const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
/// `TPMT_TK_VERIFIED` structure tag (`TPM_ST_VERIFIED`).
pub const TPM_ST_VERIFIED: u16 = 0x8022;
/// `TPM_CAP_TPM_PROPERTIES` capability selector.
pub const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
/// `TPM_PT_MANUFACTURER` property selector.
pub const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
/// Owner hierarchy permanent handle (`TPM_RH_OWNER`).
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
/// Null hierarchy permanent handle (`TPM_RH_NULL`).
pub const TPM_RH_NULL: u32 = 0x4000_0007;
/// Password authorization session handle (`TPM_RH_PW`).
pub const TPM_RH_PW: u32 = 0x4000_0009;
/// Endorsement hierarchy permanent handle (`TPM_RH_ENDORSEMENT`).
pub const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
/// HMAC authorization session type (`TPM_SE_HMAC`).
pub const TPM_SE_HMAC: u8 = 0x00;
/// Policy authorization session type (`TPM_SE_POLICY`).
pub const TPM_SE_POLICY: u8 = 0x01;
/// Trial policy session type (`TPM_SE_TRIAL`).
pub const TPM_SE_TRIAL: u8 = 0x03;
/// `TPMA_SESSION_CONTINUE` attribute bit.
pub const TPMA_SESSION_CONTINUE: u8 = 0x01;
/// `TPMA_SESSION_DECRYPT` attribute bit (command parameter encryption).
pub const TPMA_SESSION_DECRYPT: u8 = 0x20;
/// `TPMA_SESSION_ENCRYPT` attribute bit (response parameter encryption).
pub const TPMA_SESSION_ENCRYPT: u8 = 0x40;
/// `TPM_ALG_AES` algorithm identifier.
pub const TPM_ALG_AES: u16 = 0x0006;
/// `TPM_ALG_KEYEDHASH` algorithm identifier.
pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
/// `TPM_ALG_SHA256` algorithm identifier.
pub const TPM_ALG_SHA256: u16 = 0x000B;
/// `TPM_ALG_NULL` algorithm identifier.
pub const TPM_ALG_NULL: u16 = 0x0010;
/// `TPM_ALG_ECDSA` algorithm identifier.
pub const TPM_ALG_ECDSA: u16 = 0x0018;
/// `TPM_ALG_ECC` algorithm identifier.
pub const TPM_ALG_ECC: u16 = 0x0023;
/// `TPM_ALG_CFB` algorithm identifier.
pub const TPM_ALG_CFB: u16 = 0x0043;
/// `TPM_ECC_NIST_P256` curve identifier.
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
/// `TPM_RC_INITIALIZE` response code (TPM already initialized).
pub const TPM_RC_INITIALIZE: u32 = 0x0000_0100;
/// `TPM_RC_OBJECT_MEMORY` transient warning (out of object slot memory).
pub const TPM_RC_OBJECT_MEMORY: u32 = 0x0000_0902;
/// `TPM_RC_SESSION_MEMORY` transient warning (out of session slot memory).
pub const TPM_RC_SESSION_MEMORY: u32 = 0x0000_0903;
/// `TPM_RC_YIELDED` transient warning (command yielded, retry).
pub const TPM_RC_YIELDED: u32 = 0x0000_0908;
/// `TPM_RC_TESTING` transient warning (self-test in progress).
pub const TPM_RC_TESTING: u32 = 0x0000_090A;
/// `TPM_RC_RETRY` transient warning (TPM busy, retry).
pub const TPM_RC_RETRY: u32 = 0x0000_0922;
/// `TPM_RC_POLICY_FAIL` response code (with session index modifier).
pub const TPM_RC_POLICY_FAIL: u32 = 0x0000_099D;
/// Base format-one `TPM_RC_POLICY_FAIL` code (`rc & 0x0FF`).
pub const TPM_RC_POLICY_FAIL_BASE: u32 = 0x0000_009D;

/// Returns `true` when `rc` is a transient TPM 2.0 warning safe to retry with backoff.
#[must_use]
pub const fn is_retryable_tpm_rc(rc: u32) -> bool {
    matches!(
        rc,
        TPM_RC_OBJECT_MEMORY
            | TPM_RC_SESSION_MEMORY
            | TPM_RC_YIELDED
            | TPM_RC_TESTING
            | TPM_RC_RETRY
    )
}
/// Object attribute: `fixedTPM`.
pub const TPM_OBJ_ATTR_FIXED_TPM: u32 = 0x0000_0002;
/// Object attribute: `fixedParent`.
pub const TPM_OBJ_ATTR_FIXED_PARENT: u32 = 0x0000_0010;
/// Object attribute: `sensitiveDataOrigin`.
pub const TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// Object attribute: `userWithAuth`.
pub const TPM_OBJ_ATTR_USER_WITH_AUTH: u32 = 0x0000_0040;
/// Object attribute: `adminWithPolicy`.
pub const TPM_OBJ_ATTR_ADMIN_WITH_POLICY: u32 = 0x0000_0080;
/// Object attribute: `restricted`.
pub const TPM_OBJ_ATTR_RESTRICTED: u32 = 0x0001_0000;
/// Object attribute: `decrypt`.
pub const TPM_OBJ_ATTR_DECRYPT: u32 = 0x0002_0000;
/// Object attribute: `sign` / `decrypt`.
pub const TPM_OBJ_ATTR_SIGN_ENCRYPT: u32 = 0x0004_0000;
/// Version 1 sealed blob magic (`IBTPMv1\0`).
pub const SEALED_BLOB_MAGIC: &[u8; 8] = b"IBTPMv1\0";
/// Version 2 PCR-bound sealed blob magic (`IBTPMv2\0`).
pub const SEALED_BLOB_V2_MAGIC: &[u8; 8] = b"IBTPMv2\0";
/// Version 3 `TPM2_PolicyAuthorize`-bound sealed blob magic (`IBTPMv3\0`).
pub const SEALED_BLOB_V3_MAGIC: &[u8; 8] = b"IBTPMv3\0";
/// Default `policyRef` domain separator bound into `IBTPMv3\0` `TPM2_PolicyAuthorize` blobs.
pub const DEFAULT_PCR_POLICY_REF: &[u8] = b"ibitus-pcr-auth-v1";
/// Default SHA-256 PCR indices authorized via signed `PcrPolicyBundle` (`UKI` PCR 11).
pub const DEFAULT_AUTHORIZED_SEAL_PCRS: &[u8] = &[11];
/// Default SHA-256 PCR indices pinned verbatim across A/B OTA updates (`Secure Boot`, `cmdline`).
pub const DEFAULT_PINNED_SEAL_PCRS: &[u8] = &[7, 12];
/// Maximum `policyRef` length in bytes for `IBTPMv3\0` blobs.
pub const MAX_PCR_POLICY_REF_BYTES: usize = 64;
/// Maximum number of authorized PCR entries permitted in a `PcrPolicyBundle`.
pub const MAX_PCR_POLICY_ENTRIES: usize = 32;
/// Maximum serialized byte size permitted when reading `pcr-policy.json` (256 KiB).
pub const MAX_PCR_POLICY_JSON_BYTES: usize = 256 * 1024;
/// Maximum TPM 2.0 response frame size accepted by transports (4 KiB).
pub const MAX_TPM_RESPONSE_BYTES: usize = 4_096;
/// Maximum secret size accepted by sealed object builders (128 bytes).
pub const MAX_SEAL_SECRET_BYTES: usize = 128;
/// Highest valid SHA-256 PCR index (`0..=23`).
pub const MAX_PCR_INDEX: u8 = 23;
/// Default poll/socket timeout for synchronous TPM 2.0 I/O.
pub const TPM_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Default SHA-256 PCR indices bound into sealed blobs (Secure Boot, UKI, kernel cmdline).
pub const DEFAULT_SEAL_PCRS: &[u8] = &[7, 11, 12];
/// `swtpm` MSSIM command identifier for `CMD_SEND_COMMAND`.
pub const SWTPM_CMD_SEND_COMMAND: u32 = 8;

/// Errors produced by synchronous TPM 2.0 wire encoding, session crypto, or transport I/O.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TpmWireError {
    /// Device open, poll, read, write, or socket I/O failure.
    #[error("TPM I/O error: {0}")]
    Io(String),
    /// TPM rejected authorization policy (`TPM_RC_POLICY_FAIL`).
    #[error("TPM PCR policy rejected command (code 0x{0:08x})")]
    PolicyFailed(u32),
    /// TPM returned a non-zero error response code.
    #[error("TPM command failed (code 0x{0:08x})")]
    ResponseCode(u32),
    /// Malformed, truncated, or unauthenticated TPM wire frame.
    #[error("malformed TPM wire frame: {0}")]
    MalformedResponse(String),
    /// Caller-supplied parameter violated bounds or canonical encoding rules.
    #[error("invalid TPM input: {0}")]
    InvalidInput(String),
}

/// Bounds-checked slice extraction returning a descriptive error on overflow or truncation.
pub fn read_slice<'a>(
    buf: &'a [u8],
    start: usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], TpmWireError> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| TpmWireError::MalformedResponse(format!("{label} offset overflow")))?;
    buf.get(start..end)
        .ok_or_else(|| TpmWireError::MalformedResponse(format!("{label} truncated")))
}

/// Reads a big-endian `u16` at `offset` with bounds checking.
pub fn read_u16_be(buf: &[u8], offset: usize, label: &str) -> Result<u16, TpmWireError> {
    let bytes = read_slice(buf, offset, 2, label)?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse(format!("{label} truncated")))?;
    Ok(u16::from_be_bytes(arr))
}

/// Reads a big-endian `u32` at `offset` with bounds checking.
pub fn read_u32_be(buf: &[u8], offset: usize, label: &str) -> Result<u32, TpmWireError> {
    let bytes = read_slice(buf, offset, 4, label)?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse(format!("{label} truncated")))?;
    Ok(u32::from_be_bytes(arr))
}

/// Writes the total frame byte length into bytes `2..6` of a TPM 2.0 command header.
pub fn write_cmd_len(cmd: &mut [u8]) -> Result<(), TpmWireError> {
    let len = u32::try_from(cmd.len())
        .map_err(|_| TpmWireError::MalformedResponse("TPM command length overflow".to_owned()))?;
    let slot = cmd.get_mut(2..6).ok_or_else(|| {
        TpmWireError::MalformedResponse("TPM command shorter than header".to_owned())
    })?;
    slot.copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// Reads a length-prefixed `TPM2B_*` field from `buf` starting at `*offset` and advances `*offset`.
pub fn read_tpm2b<'a>(
    buf: &'a [u8],
    offset: &mut usize,
    label: &str,
) -> Result<&'a [u8], TpmWireError> {
    let len = usize::from(read_u16_be(buf, *offset, label)?);
    let start = offset
        .checked_add(2)
        .ok_or_else(|| TpmWireError::MalformedResponse(format!("{label} offset overflow")))?;
    let slice = read_slice(buf, start, len, label)?;
    *offset = start
        .checked_add(len)
        .ok_or_else(|| TpmWireError::MalformedResponse(format!("{label} end overflow")))?;
    Ok(slice)
}

/// Left-pads a `1..=32`-byte big-endian ECC coordinate into a fixed 32-byte array.
pub fn copy_ecc_coord_32(coord: &[u8]) -> Result<[u8; 32], TpmWireError> {
    if coord.is_empty() || coord.len() > 32 {
        return Err(TpmWireError::MalformedResponse(format!(
            "invalid ECC coordinate length {}",
            coord.len()
        )));
    }
    let mut out = Vec::with_capacity(32);
    out.resize(32 - coord.len(), 0);
    out.extend_from_slice(coord);
    out.try_into()
        .map_err(|_| TpmWireError::MalformedResponse("ECC coordinate conversion failed".to_owned()))
}

/// Validates SHA-256 PCR indices (`0..=23`), sorts ascending, and deduplicates.
pub fn canonical_pcr_indices(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    let mut out = Vec::with_capacity(pcr_indices.len());
    for &idx in pcr_indices {
        if idx > MAX_PCR_INDEX {
            return Err(TpmWireError::InvalidInput(format!(
                "PCR index {idx} exceeds SHA-256 bank limit 0..={MAX_PCR_INDEX}"
            )));
        }
        out.push(idx);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Encodes a 24-bit SHA-256 PCR selection bitmap (`sizeofSelect = 3`).
pub fn encode_pcr_selection(pcr_indices: &[u8]) -> Result<[u8; 3], TpmWireError> {
    let mut bitmap = [0u8; 3];
    for idx in canonical_pcr_indices(pcr_indices)? {
        let byte_idx = usize::from(idx / 8);
        let bit_shift = idx % 8;
        let slot = bitmap.get_mut(byte_idx).ok_or_else(|| {
            TpmWireError::MalformedResponse("PCR bitmap index overflow".to_owned())
        })?;
        *slot |= 1u8 << bit_shift;
    }
    Ok(bitmap)
}

/// Appends a single-bank SHA-256 `TPML_PCR_SELECTION` list to `buf`.
pub fn push_pcr_selection_list(buf: &mut Vec<u8>, pcr_indices: &[u8]) -> Result<(), TpmWireError> {
    let bitmap = encode_pcr_selection(pcr_indices)?;
    buf.extend_from_slice(&1u32.to_be_bytes());
    buf.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    buf.push(3);
    buf.extend_from_slice(&bitmap);
    Ok(())
}

/// Appends an empty-nonce password/policy authorization session area referencing `session_handle`.
pub fn push_auth_session(buf: &mut Vec<u8>, session_handle: u32) {
    buf.extend_from_slice(&9u32.to_be_bytes());
    buf.extend_from_slice(&session_handle.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.push(0);
    buf.extend_from_slice(&0u16.to_be_bytes());
}
