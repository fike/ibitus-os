// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust TPM 2.0 CRB client operating directly against `/dev/tpmrm0` (ADR-0004).

mod linux;
#[cfg(any(test, feature = "test-mocks"))]
mod mock;
#[cfg(test)]
mod policy_authorize_tests;
mod quote;
#[cfg(test)]
mod tests;
mod wire;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write as _};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(any(test, feature = "test-mocks"))]
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
#[cfg(any(test, feature = "test-mocks"))]
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use ibitus_tpm2_wire::{
    self as tpm2, FileTpmTransport as WireFileTpmTransport, MAX_PCR_INDEX, TPM_ALG_AES,
    TPM_ALG_ECC, TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CAP_TPM_PROPERTIES,
    TPM_CC_CREATE, TPM_CC_QUOTE, TPM_ECC_NIST_P256, TPM_OBJ_ATTR_FIXED_PARENT,
    TPM_OBJ_ATTR_FIXED_TPM, TPM_OBJ_ATTR_RESTRICTED, TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN,
    TPM_OBJ_ATTR_SIGN_ENCRYPT, TPM_OBJ_ATTR_USER_WITH_AUTH, TPM_PT_MANUFACTURER, TPM_RH_PW,
    TPM_SE_HMAC, TPM_SE_POLICY, TPM_SE_TRIAL, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
    TPMA_SESSION_CONTINUE, TPMA_SESSION_ENCRYPT, TpmWireError, build_create_sealed_encrypted_cmd,
    build_start_auth_session_salted_cmd, build_unseal_encrypted_cmd, compute_session_hmac,
    compute_unseal_cp_hash, derive_ecc_session_salt, kdfa_sha256, parse_create_encrypted_response,
    parse_create_primary_ecc_and_name, parse_create_primary_ecc_point, parse_load_item_name,
    parse_start_auth_session_salted_response, parse_unseal_encrypted_response, push_auth_session,
};
use quatiara::validation::{validate_attestation_nonce, validate_pcr_mask};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};
use thiserror::Error;
use zeroize::Zeroizing;

pub use linux::LinuxTpmrmDevice;
#[cfg(any(test, feature = "test-mocks"))]
pub use mock::MockTpmDevice;
pub use quote::{
    build_create_ak_cmd, build_quote_cmd, build_tpms_attest_quote, compute_ak_key_id,
    extract_ecc_p256_spki_from_tpm2b_public, parse_pcr_read_values, parse_quote_response,
    pcr_mask_to_indices, verify_attestation_quote, verify_attestation_quote_with_pins,
};
pub use wire::{
    build_create_primary_srk_cmd, build_create_sealed_cmd, build_flush_context_cmd,
    build_get_capability_cmd, build_get_random_cmd, build_load_cmd, build_pcr_read_cmd,
    build_policy_get_digest_cmd, build_policy_pcr_cmd, build_start_auth_session_cmd,
    build_unseal_cmd, encode_pcr_selection, encode_sealed_blob_v2, parse_create_primary_response,
    parse_create_response, parse_get_capability_manufacturer, parse_get_random_response,
    parse_load_response, parse_pcr_read_digest, parse_policy_get_digest_response,
    parse_start_auth_session_response, parse_tpm_header, parse_unseal_response,
};

use quote::*;
use wire::*;

pub(super) const MAX_AK_BLOB_BYTES: usize = 16 * 1024;
pub(super) const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
pub(super) const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
pub(super) const AK_BLOB_MAGIC: &[u8; 8] = b"IBTAK01\0";
pub(super) const MAX_SEALED_SECRET_LEN: usize = tpm2::MAX_SEAL_SECRET_BYTES;
pub(super) const MAX_PCR_READ_CHUNK: usize = 8;

/// RFC 5480 ASN.1 DER prefix for an uncompressed NIST P-256 `SubjectPublicKeyInfo`.
pub(super) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Default SHA-256 PCR indices bound into sealed Factotum blobs (Secure Boot, UKI, kernel cmdline).
pub const DEFAULT_SEAL_PCRS: &[u8] = tpm2::DEFAULT_SEAL_PCRS;
/// Default attestation PCR selection bitmask covering PCRs 7, 11, and 12.
pub const DEFAULT_ATTESTATION_PCR_MASK: u32 = (1 << 7) | (1 << 11) | (1 << 12);
/// Signature algorithm identifier emitted for TPM 2.0 attestation quotes.
pub const ATTESTATION_SIG_ALG: &str = "ecdsa-p256-sha256";

pub(super) fn map_wire_err(err: TpmWireError) -> TpmError {
    match err {
        TpmWireError::Io(msg) => TpmError::Io(msg),
        TpmWireError::ResponseCode(rc) | TpmWireError::PolicyFailed(rc) => {
            TpmError::ResponseCode(rc)
        }
        TpmWireError::MalformedResponse(msg) | TpmWireError::InvalidInput(msg) => {
            TpmError::MalformedResponse(msg)
        }
    }
}

/// Errors returned while talking to a TPM 2.0 device node or decoding CRB responses.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TpmError {
    /// Device node missing or I/O failed.
    #[error("TPM resource manager I/O error: {0}")]
    Io(String),
    /// Malformed or truncated TPM response buffer.
    #[error("malformed TPM response: {0}")]
    MalformedResponse(String),
    /// TPM returned non-zero response code (`TPM_RC`).
    #[error("TPM returned failure code 0x{0:08x}")]
    ResponseCode(u32),
}

/// Raw TPM 2.0 attestation quote produced by [`TpmBackend::generate_quote`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationQuote {
    /// 91-byte X.509 `SubjectPublicKeyInfo` DER encoding of the ECDSA P-256 Attestation Key (AK).
    pub ak_public_der: Vec<u8>,
    /// Lowercase hex SHA-256 fingerprint of `ak_public_der`.
    pub ak_key_id: String,
    /// Raw `TPMS_ATTEST` structure bytes signed by the AK.
    pub tpms_attest: Vec<u8>,
    /// Canonical ASN.1 DER ECDSA P-256 SHA-256 signature over `tpms_attest`.
    pub signature: Vec<u8>,
    /// Signature algorithm identifier (`"ecdsa-p256-sha256"`).
    pub signature_algorithm: String,
    /// Bitmask of selected SHA-256 PCR indices (`0..=23`).
    pub pcr_mask: u32,
    /// Map of PCR index -> 32-byte SHA-256 digest included in the quote digest.
    pub pcr_values: BTreeMap<u32, Vec<u8>>,
}

impl From<&quatiara::v0::GetAttestationQuoteResponse> for AttestationQuote {
    fn from(resp: &quatiara::v0::GetAttestationQuoteResponse) -> Self {
        Self {
            ak_public_der: resp.ak_public_der.clone(),
            ak_key_id: resp.ak_key_id.clone(),
            tpms_attest: resp.tpms_attest.clone(),
            signature: resp.signature.clone(),
            signature_algorithm: resp.signature_algorithm.clone(),
            pcr_mask: resp.pcr_mask,
            pcr_values: resp
                .pcr_values
                .iter()
                .map(|(&k, v)| (k, v.clone()))
                .collect(),
        }
    }
}

/// Verified TPM 2.0 attestation quote fields returned by [`verify_attestation_quote`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuote {
    /// Verified lowercase hex SHA-256 fingerprint of the AK public key.
    pub ak_key_id: String,
    /// Verified SHA-256 PCR bitmask.
    pub pcr_mask: u32,
    /// Verified nonce (`extraData`) bound inside `TPMS_ATTEST`.
    pub nonce: Vec<u8>,
    /// Verified `pcrDigest` extracted from `TPMS_QUOTE_INFO`.
    pub pcr_digest: [u8; 32],
    /// Verified PCR index -> 32-byte SHA-256 digest values.
    pub pcr_values: BTreeMap<u32, Vec<u8>>,
}

/// Errors returned by offline TPM 2.0 quote verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuoteVerifyError {
    /// Input nonce or PCR mask violated shared `quatiara` validation bounds.
    #[error("invalid attestation parameter: {0}")]
    InvalidParameter(String),
    /// Unsupported signature algorithm label.
    #[error("unsupported signature algorithm '{0}'")]
    UnsupportedAlgorithm(String),
    /// Attestation Key DER encoding or `ak_key_id` fingerprint mismatch.
    #[error("invalid attestation key: {0}")]
    InvalidAttestationKey(String),
    /// ECDSA P-256 signature verification over `tpms_attest` failed.
    #[error("attestation quote signature verification failed")]
    InvalidSignature,
    /// Malformed or unexpected `TPMS_ATTEST` header/fields.
    #[error("malformed TPMS_ATTEST structure: {0}")]
    MalformedAttest(String),
    /// Nonce (`extraData`) did not match caller expectation (replay protection).
    #[error("attestation nonce mismatch")]
    NonceMismatch,
    /// Selected PCR bitmask inside `TPMS_ATTEST` differed from expected mask.
    #[error("PCR mask mismatch: expected 0x{expected:06x}, got 0x{actual:06x}")]
    PcrMaskMismatch {
        /// Expected PCR bitmask.
        expected: u32,
        /// Mask encoded inside `TPMS_QUOTE_INFO`.
        actual: u32,
    },
    /// Supplied PCR values did not match `pcrDigest` or caller-pinned expectations.
    #[error("PCR digest or value mismatch: {0}")]
    PcrMismatch(String),
}

/// Abstract TPM 2.0 device interface enabling mockable unit tests.
pub trait TpmBackend: Send + Sync {
    /// Probes `TPM2_GetCapability(TPM_PT_MANUFACTURER)` to prove live resource-manager access.
    fn probe_manufacturer(&self) -> Result<String, TpmError>;

    /// Requests `num_bytes` hardware random bytes from `TPM2_GetRandom`.
    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError>;

    /// Seals `plaintext` under the TPM Storage Root Key (SRK) so only this TPM can recover it.
    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError>;

    /// Unseals a previously wrapped blob via the TPM SRK into zeroizing memory.
    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError>;

    /// Generates a signed TPM 2.0 SHA-256 PCR quote bound to `nonce` and `pcr_mask`.
    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError>;
}

pub(super) trait TpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError>;
}

pub(super) struct FileTransport {
    inner: WireFileTpmTransport,
}

impl FileTransport {
    fn open(path: &Path) -> Result<Self, TpmError> {
        Ok(Self {
            inner: WireFileTpmTransport::open(path).map_err(map_wire_err)?,
        })
    }
}

#[cfg(test)]
pub(super) fn read_exact_tpm_response<R: Read, F>(
    reader: &mut R,
    mut wait_readable: F,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, TpmError>
where
    F: FnMut() -> Result<(), TpmError>,
{
    tpm2::read_exact_tpm_response(
        reader,
        || wait_readable().map_err(|e| TpmWireError::Io(e.to_string())),
        path,
    )
    .map_err(map_wire_err)
}

impl TpmTransport for FileTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        tpm2::TpmWireTransport::transact(&mut self.inner, cmd).map_err(map_wire_err)
    }
}

pub(super) fn flush_best_effort(transport: &mut dyn TpmTransport, handle: u32) {
    let _ = transport.transact(&build_flush_context_cmd(handle));
}
