// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust TPM 2.0 CRB client operating directly against `/dev/tpmrm0` (ADR-0004).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-mocks"))]
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{
    AES_128, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
#[cfg(any(test, feature = "test-mocks"))]
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use quatiara::validation::{validate_attestation_nonce, validate_pcr_mask};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};
use thiserror::Error;
use zeroize::Zeroizing;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_QUOTE: u32 = 0x0000_0158;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
const TPM_CC_PCR_READ: u32 = 0x0000_017E;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RH_PW: u32 = 0x4000_0009;
const TPM_SE_HMAC: u8 = 0x00;
const TPM_SE_POLICY: u8 = 0x01;
const TPM_SE_TRIAL: u8 = 0x03;
const TPMA_SESSION_CONTINUE: u8 = 0x01;
const TPMA_SESSION_DECRYPT: u8 = 0x20;
const TPMA_SESSION_ENCRYPT: u8 = 0x40;
const MAX_AK_BLOB_BYTES: usize = 16 * 1024;
const TPM_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TPM_RESPONSE_BYTES: usize = 4_096;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_OBJ_ATTR_FIXED_TPM: u32 = 0x0000_0002;
const TPM_OBJ_ATTR_FIXED_PARENT: u32 = 0x0000_0010;
const TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
const TPM_OBJ_ATTR_USER_WITH_AUTH: u32 = 0x0000_0040;
const TPM_OBJ_ATTR_ADMIN_WITH_POLICY: u32 = 0x0000_0080;
const TPM_OBJ_ATTR_RESTRICTED: u32 = 0x0001_0000;
const TPM_OBJ_ATTR_SIGN_ENCRYPT: u32 = 0x0004_0000;
const SEALED_BLOB_MAGIC: &[u8; 8] = b"IBTPMv1\0";
const SEALED_BLOB_V2_MAGIC: &[u8; 8] = b"IBTPMv2\0";
const AK_BLOB_MAGIC: &[u8; 8] = b"IBTAK01\0";
#[cfg(any(test, feature = "test-mocks"))]
const MOCK_SEALED_MAGIC: &[u8; 8] = b"MOCKTPM1";
const MAX_SEALED_SECRET_LEN: usize = 128;
const MAX_PCR_INDEX: u8 = 23;
const MAX_PCR_READ_CHUNK: usize = 8;

/// RFC 5480 ASN.1 DER prefix for an uncompressed NIST P-256 `SubjectPublicKeyInfo`.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Default SHA-256 PCR indices bound into sealed Factotum blobs (Secure Boot, UKI, kernel cmdline).
pub const DEFAULT_SEAL_PCRS: &[u8] = &[7, 11, 12];
/// Default attestation PCR selection bitmask covering PCRs 7, 11, and 12.
pub const DEFAULT_ATTESTATION_PCR_MASK: u32 = (1 << 7) | (1 << 11) | (1 << 12);
/// Signature algorithm identifier emitted for TPM 2.0 attestation quotes.
pub const ATTESTATION_SIG_ALG: &str = "ecdsa-p256-sha256";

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

trait TpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError>;
}

struct FileTransport {
    file: File,
    path: PathBuf,
}

impl FileTransport {
    fn open(path: &Path) -> Result<Self, TpmError> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            TpmError::Io(format!(
                "open {}: {}",
                path.display(),
                io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        let st = fstat(&fd).map_err(|e| {
            TpmError::Io(format!(
                "fstat {}: {}",
                path.display(),
                io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
            return Err(TpmError::Io(format!(
                "TPM device {} is not a character device",
                path.display()
            )));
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
) -> Result<(), TpmError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TpmError::Io(format!(
                "TPM device {} poll timed out",
                path.display()
            )));
        }
        let ts = Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(5),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut pfd = [PollFd::new(file, flags)];
        match poll(&mut pfd, Some(&ts)) {
            Ok(0) => {
                return Err(TpmError::Io(format!(
                    "TPM device {} poll timed out",
                    path.display()
                )));
            }
            Ok(_) => {
                let rev = pfd
                    .first()
                    .map(PollFd::revents)
                    .unwrap_or_else(PollFlags::empty);
                if rev.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
                    return Err(TpmError::Io(format!(
                        "TPM device {} poll error ({rev:?})",
                        path.display()
                    )));
                }
                if !rev.intersects(flags) {
                    continue;
                }
                return Ok(());
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                return Err(TpmError::Io(format!(
                    "poll {}: {}",
                    path.display(),
                    io::Error::from_raw_os_error(e.raw_os_error())
                )));
            }
        }
    }
}

fn read_exact_tpm_response<R: Read, F>(
    reader: &mut R,
    mut wait_readable: F,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, TpmError>
where
    F: FnMut() -> Result<(), TpmError>,
{
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    let mut scratch = Zeroizing::new([0u8; 512]);
    let mut expected_len: Option<usize> = None;

    // On Linux `/dev/tpmrm0` opened with `O_NONBLOCK`, `tpm_common_read()` returns `0`
    // (not `-EAGAIN`) while `tpm_dev_async_work` is still running; always wait for `POLLIN`
    // before the initial read.
    wait_readable()?;

    loop {
        let remaining = match expected_len {
            Some(total) => {
                if buf.len() >= total {
                    break;
                }
                total - buf.len()
            }
            None => 10usize.saturating_sub(buf.len()),
        };
        let max_chunk = remaining.min(scratch.len());
        let dst = scratch
            .get_mut(..max_chunk)
            .ok_or_else(|| TpmError::MalformedResponse("TPM read slice overflow".to_owned()))?;
        let n = match reader.read(dst) {
            Ok(0) => {
                return Err(TpmError::MalformedResponse(format!(
                    "premature EOF reading TPM response from {} ({} bytes received)",
                    path.display(),
                    buf.len()
                )));
            }
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                wait_readable()?;
                continue;
            }
            Err(err) => {
                return Err(TpmError::Io(format!("read {}: {err}", path.display())));
            }
        };
        if let Some(chunk) = scratch.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if expected_len.is_none() && buf.len() >= 10 {
            let total = usize::try_from(read_u32_be(&buf, 2, "responseSize")?)
                .map_err(|_| TpmError::MalformedResponse("responseSize overflow".to_owned()))?;
            if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&total) {
                return Err(TpmError::MalformedResponse(format!(
                    "declared TPM responseSize {total} outside 10..={MAX_TPM_RESPONSE_BYTES}"
                )));
            }
            expected_len = Some(total);
            if total > buf.capacity() {
                let extra = total - buf.len();
                buf.reserve(extra);
            }
            if buf.len() == total {
                break;
            }
        }
    }
    Ok(buf)
}

impl TpmTransport for FileTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let deadline = Instant::now() + TPM_IO_TIMEOUT;
        let mut written = 0usize;
        while written < cmd.len() {
            let slice = cmd
                .get(written..)
                .ok_or_else(|| TpmError::MalformedResponse("TPM write slice error".to_owned()))?;
            match self.file.write(slice) {
                Ok(0) => {
                    return Err(TpmError::Io(format!(
                        "write {}: short write (0 bytes)",
                        self.path.display()
                    )));
                }
                Ok(n) => written = written.saturating_add(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd_ready(&self.file, PollFlags::OUT, deadline, &self.path)?;
                }
                Err(err) => {
                    return Err(TpmError::Io(format!(
                        "write {}: {err}",
                        self.path.display()
                    )));
                }
            }
        }
        let mut reader = self
            .file
            .try_clone()
            .map_err(|e| TpmError::Io(format!("clone {}: {e}", self.path.display())))?;
        let poll_file = &self.file;
        let path = &self.path;
        read_exact_tpm_response(
            &mut reader,
            || wait_fd_ready(poll_file, PollFlags::IN, deadline, path),
            path,
        )
    }
}

fn flush_best_effort(transport: &mut dyn TpmTransport, handle: u32) {
    let _ = transport.transact(&build_flush_context_cmd(handle));
}

/// Live Linux `/dev/tpmrm0` resource-manager backend (`#![forbid(unsafe_code)]`).
///
/// Opens a single `/dev/tpmrm0` file descriptor per multi-command operation so the Linux kernel
/// TPM Resource Manager preserves transient `srk_handle`, session, and `item_handle` contexts
/// across `CreatePrimary` -> `PolicyPCR` -> `Create`/`Load` -> `Unseal` -> `FlushContext`.
#[derive(Debug, Clone)]
pub struct LinuxTpmrmDevice {
    /// Device node path (typically `/dev/tpmrm0`).
    pub path: PathBuf,
    /// SHA-256 PCR indices bound into sealed blobs via `TPM2_PolicyPCR` (defaults to `[7, 11, 12]`).
    pub pcr_indices: Vec<u8>,
    /// Optional path persisting the restricted ECC P-256 Attestation Key blob (`0o600`).
    pub ak_blob_path: Option<PathBuf>,
    ak_lock: Arc<Mutex<()>>,
}

impl LinuxTpmrmDevice {
    /// Constructs a live TPM backend pointing to `path`, binding sealed blobs to [`DEFAULT_SEAL_PCRS`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            pcr_indices: DEFAULT_SEAL_PCRS.to_vec(),
            ak_blob_path: None,
            ak_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Overrides the SHA-256 PCR indices bound into `TPM2_PolicyPCR` sealing policies.
    #[must_use]
    pub fn with_pcr_indices(mut self, pcrs: Vec<u8>) -> Self {
        self.pcr_indices = canonical_pcr_indices(&pcrs).unwrap_or(pcrs);
        self
    }

    /// Configures the atomic `0o600` file path storing the persistent TPM Attestation Key blob.
    #[must_use]
    pub fn with_ak_blob_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ak_blob_path = Some(path.into());
        self
    }

    fn generate_quote_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        nonce: &[u8],
        pcr_mask: u32,
    ) -> Result<AttestationQuote, TpmError> {
        validate_attestation_nonce(nonce)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let pcr_indices = pcr_mask_to_indices(pcr_mask)?;

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let quote_res = (|| {
            let (ak_pub, ak_priv) = {
                let _ak_guard = self
                    .ak_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let loaded = match &self.ak_blob_path {
                    Some(path) => load_ak_blob_if_present(path)?,
                    None => None,
                };
                match loaded {
                    Some(pair) => pair,
                    None => {
                        let create_cmd = build_create_ak_cmd(srk_handle)?;
                        let create_resp = transport.transact(&create_cmd)?;
                        let (priv_blob, pub_blob) = parse_create_response(&create_resp)?;
                        validate_ak_object_attributes(&pub_blob)?;
                        if let Some(path) = &self.ak_blob_path {
                            save_ak_blob_atomic(path, &pub_blob, &priv_blob)?;
                        }
                        (pub_blob, priv_blob)
                    }
                }
            };
            validate_ak_object_attributes(&ak_pub)?;
            let ak_public_der = extract_ecc_p256_spki_from_tpm2b_public(&ak_pub)?;
            let ak_key_id = compute_ak_key_id(&ak_public_der);

            let load_cmd = build_load_cmd(srk_handle, &ak_priv, &ak_pub)?;
            let load_resp = transport.transact(&load_cmd)?;
            let ak_handle = parse_load_response(&load_resp)?;
            let inner = (|| {
                for _attempt in 0..2 {
                    let quote_cmd = build_quote_cmd(ak_handle, nonce, &pcr_indices)?;
                    let quote_resp = transport.transact(&quote_cmd)?;
                    let (tpms_attest, signature) = parse_quote_response(&quote_resp)?;
                    let quoted_digest = extract_tpms_attest_pcr_digest(&tpms_attest)?;
                    let pcr_values = read_pcrs_chunked(transport, &pcr_indices)?;
                    let mut ctx = digest::Context::new(&digest::SHA256);
                    for idx in &pcr_indices {
                        let val = pcr_values.get(&u32::from(*idx)).ok_or_else(|| {
                            TpmError::MalformedResponse(format!("missing PCR {idx} after quote"))
                        })?;
                        ctx.update(val);
                    }
                    if ctx.finish().as_ref() == quoted_digest.as_slice() {
                        return Ok(AttestationQuote {
                            ak_public_der,
                            ak_key_id,
                            tpms_attest,
                            signature,
                            signature_algorithm: ATTESTATION_SIG_ALG.to_owned(),
                            pcr_mask,
                            pcr_values,
                        });
                    }
                }
                Err(TpmError::MalformedResponse(
                    "PCR values changed relative to TPM2_Quote pcrDigest".to_owned(),
                ))
            })();
            flush_best_effort(transport, ak_handle);
            inner
        })();
        flush_best_effort(transport, srk_handle);
        quote_res
    }

    fn seal_secret_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        if plaintext.is_empty() || plaintext.len() > MAX_SEALED_SECRET_LEN {
            return Err(TpmError::MalformedResponse(
                "sealed secret length outside 1..=128 byte bound".to_owned(),
            ));
        }
        let pcrs = canonical_pcr_indices(&self.pcr_indices)?;
        let rng = SystemRandom::new();
        let auth_policy = if pcrs.is_empty() {
            Vec::new()
        } else {
            let pcr_read_cmd = build_pcr_read_cmd(&pcrs)?;
            let pcr_read_resp = transport.transact(&pcr_read_cmd)?;
            let pcr_digest = parse_pcr_read_digest(&pcr_read_resp, pcrs.len())?;

            let mut nonce = [0u8; 16];
            rng.fill(&mut nonce)
                .map_err(|e| TpmError::MalformedResponse(format!("session nonce RNG: {e}")))?;
            let start_resp =
                transport.transact(&build_start_auth_session_cmd(TPM_SE_TRIAL, &nonce))?;
            let trial_session = parse_start_auth_session_response(&start_resp)?;
            let policy_res = (|| {
                let policy_cmd = build_policy_pcr_cmd(trial_session, Some(&pcr_digest), &pcrs)?;
                let policy_resp = transport.transact(&policy_cmd)?;
                parse_tpm_header(&policy_resp, TPM_ST_NO_SESSIONS)?;
                let digest_resp =
                    transport.transact(&build_policy_get_digest_cmd(trial_session))?;
                parse_policy_get_digest_response(&digest_resp)
            })();
            flush_best_effort(transport, trial_session);
            policy_res?
        };

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let (srk_pub_x, srk_pub_y, srk_name) = parse_create_primary_ecc_and_name(&srk_resp)?;
        let create_res = (|| {
            let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y)?;
            let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                .map_err(|e| TpmError::MalformedResponse(format!("session entropy RNG: {e}")))?
                .expose();
            let start_cmd = build_start_auth_session_salted_cmd(
                srk_handle,
                TPM_SE_HMAC,
                &caller_entropy,
                &eph_x,
                &eph_y,
            );
            let start_resp = transport.transact(&start_cmd)?;
            let (session_handle, start_nonce_tpm) =
                parse_start_auth_session_salted_response(&start_resp)?;
            let session_key =
                kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)?;

            let sess_res = (|| {
                let create_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| TpmError::MalformedResponse(format!("create nonce RNG: {e}")))?
                    .expose();
                let cmd = build_create_sealed_encrypted_cmd(
                    srk_handle,
                    &srk_name,
                    session_handle,
                    &session_key,
                    &create_nonce_caller,
                    &start_nonce_tpm,
                    plaintext,
                    &auth_policy,
                )?;
                let resp = transport.transact(&cmd)?;
                let (priv_blob, pub_blob) =
                    parse_create_encrypted_response(&resp, &session_key, &create_nonce_caller)?;
                if pcrs.is_empty() {
                    encode_sealed_blob(&pub_blob, &priv_blob)
                } else {
                    encode_sealed_blob_v2(&pcrs, &pub_blob, &priv_blob)
                }
            })();
            flush_best_effort(transport, session_handle);
            sess_res
        })();
        flush_best_effort(transport, srk_handle);
        create_res
    }

    fn unseal_secret_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let expected_pcrs = canonical_pcr_indices(&self.pcr_indices)?;
        let (blob_pcrs, pub_blob, priv_blob) = decode_sealed_blob(sealed)?;
        if !expected_pcrs.is_empty() && blob_pcrs != expected_pcrs {
            return Err(TpmError::MalformedResponse(
                "sealed blob PCR policy mismatch".to_owned(),
            ));
        }
        if expected_pcrs.is_empty() && !blob_pcrs.is_empty() {
            return Err(TpmError::MalformedResponse(
                "PCR-bound sealed blob requires non-empty TPM PCR policy".to_owned(),
            ));
        }

        let rng = SystemRandom::new();
        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let (srk_pub_x, srk_pub_y) = parse_create_primary_ecc_point(&srk_resp)?;
        let unseal_res = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = transport.transact(&load_cmd)?;
            let item_handle = parse_load_response(&load_resp)?;
            let item_name = parse_load_item_name(&load_resp)?;
            let inner = (|| {
                let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y)?;
                let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| TpmError::MalformedResponse(format!("session entropy RNG: {e}")))?
                    .expose();
                let session_type = if blob_pcrs.is_empty() {
                    TPM_SE_HMAC
                } else {
                    TPM_SE_POLICY
                };
                let start_cmd = build_start_auth_session_salted_cmd(
                    srk_handle,
                    session_type,
                    &caller_entropy,
                    &eph_x,
                    &eph_y,
                );
                let start_resp = transport.transact(&start_cmd)?;
                let (session_handle, start_nonce_tpm) =
                    parse_start_auth_session_salted_response(&start_resp)?;
                let session_key =
                    kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)?;

                let sess_res = (|| {
                    if !blob_pcrs.is_empty() {
                        let policy_cmd = build_policy_pcr_cmd(session_handle, None, &blob_pcrs)?;
                        let policy_resp = transport.transact(&policy_cmd)?;
                        parse_tpm_header(&policy_resp, TPM_ST_NO_SESSIONS)?;
                    }
                    let unseal_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .map_err(|e| TpmError::MalformedResponse(format!("unseal nonce RNG: {e}")))?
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
                flush_best_effort(transport, session_handle);
                sess_res
            })();
            flush_best_effort(transport, item_handle);
            inner
        })();
        flush_best_effort(transport, srk_handle);
        unseal_res
    }
}

impl TpmBackend for LinuxTpmrmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        let cmd = build_get_capability_cmd();
        let resp = transport.transact(&cmd)?;
        parse_get_capability_manufacturer(&resp)
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if num_bytes == 0 {
            return Err(TpmError::MalformedResponse(
                "get_random num_bytes must be positive".to_owned(),
            ));
        }
        let mut transport = FileTransport::open(&self.path)?;
        let target = usize::from(num_bytes);
        let mut out = Vec::with_capacity(target);
        for _ in 0..4 {
            let needed = target.saturating_sub(out.len());
            let remaining = u16::try_from(needed).unwrap_or(u16::MAX);
            let cmd = build_get_random_cmd(remaining);
            let resp = transport.transact(&cmd)?;
            let chunk = parse_get_random_response(&resp)?;
            if chunk.is_empty() {
                return Err(TpmError::MalformedResponse(
                    "TPM2_GetRandom returned 0 bytes".to_owned(),
                ));
            }
            let take = chunk.len().min(needed);
            let slice = chunk.get(..take).ok_or_else(|| {
                TpmError::MalformedResponse("GetRandom slice overflow".to_owned())
            })?;
            out.extend_from_slice(slice);
            if out.len() == target {
                return Ok(out);
            }
        }
        Err(TpmError::MalformedResponse(format!(
            "TPM2_GetRandom returned {} of {target} requested bytes",
            out.len()
        )))
    }

    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
        if plaintext.is_empty() || plaintext.len() > MAX_SEALED_SECRET_LEN {
            return Err(TpmError::MalformedResponse(
                "sealed secret length outside 1..=128 byte bound".to_owned(),
            ));
        }
        let mut transport = FileTransport::open(&self.path)?;
        self.seal_secret_with_transport(&mut transport, plaintext)
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        self.unseal_secret_with_transport(&mut transport, sealed)
    }

    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        self.generate_quote_with_transport(&mut transport, nonce, pcr_mask)
    }
}

#[cfg(any(test, feature = "test-mocks"))]
struct MockAk {
    key_pair: EcdsaKeyPair,
    spki_der: Vec<u8>,
    key_id: String,
}

#[cfg(any(test, feature = "test-mocks"))]
impl std::fmt::Debug for MockAk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockAk")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-mocks"))]
fn generate_mock_ak() -> Result<Arc<MockAk>, TpmError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|e| TpmError::MalformedResponse(format!("generate mock AK: {e}")))?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .map_err(|e| TpmError::MalformedResponse(format!("parse mock AK: {e}")))?;
    let pub_sec1 = key_pair.public_key().as_ref();
    let mut spki_der = Vec::with_capacity(P256_SPKI_PREFIX.len().saturating_add(pub_sec1.len()));
    spki_der.extend_from_slice(&P256_SPKI_PREFIX);
    spki_der.extend_from_slice(pub_sec1);
    let key_id = compute_ak_key_id(&spki_der);
    Ok(Arc::new(MockAk {
        key_pair,
        spki_der,
        key_id,
    }))
}

#[cfg(any(test, feature = "test-mocks"))]
fn derive_mock_pcrs(seed: u8) -> BTreeMap<u8, [u8; 32]> {
    let mut map = BTreeMap::new();
    for idx in 0..=MAX_PCR_INDEX {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"ibitus-mock-pcr|");
        ctx.update(&[seed, idx]);
        let sum = ctx.finish();
        if let Ok(arr) = sum.as_ref().try_into() {
            map.insert(idx, arr);
        }
    }
    map
}

/// Deterministic in-memory TPM backend gated strictly to unit/integration tests (`test-mocks`).
#[cfg(any(test, feature = "test-mocks"))]
#[derive(Debug, Clone)]
pub struct MockTpmDevice {
    /// Fixed manufacturer string or simulated error.
    pub manufacturer: Result<String, String>,
    /// Fixed entropy byte returned by `get_random` and used to key mock SRK wrapping.
    pub random_seed: u8,
    ak: Option<Arc<MockAk>>,
    pcr_values: BTreeMap<u8, [u8; 32]>,
}

#[cfg(any(test, feature = "test-mocks"))]
impl MockTpmDevice {
    /// Returns a healthy mock TPM reporting manufacturer `"SWTP"` with an ECDSA P-256 AK.
    #[must_use]
    pub fn healthy() -> Self {
        let seed = 0x5au8;
        Self {
            manufacturer: Ok("SWTP".to_owned()),
            random_seed: seed,
            ak: generate_mock_ak().ok(),
            pcr_values: derive_mock_pcrs(seed),
        }
    }

    /// Returns a failing mock TPM simulating missing or locked `/dev/tpmrm0`.
    #[must_use]
    pub fn failing(msg: &str) -> Self {
        Self {
            manufacturer: Err(msg.to_owned()),
            random_seed: 0,
            ak: None,
            pcr_values: BTreeMap::new(),
        }
    }

    /// Overrides the simulated manufacturer string returned by `probe_manufacturer`.
    #[must_use]
    pub fn with_manufacturer(mut self, manufacturer: Result<String, String>) -> Self {
        self.manufacturer = manufacturer;
        self
    }

    /// Overrides the simulated SHA-256 digest of PCR `index` (`0..=23`).
    #[must_use]
    pub fn with_pcr_value(mut self, index: u8, value: [u8; 32]) -> Self {
        if index <= MAX_PCR_INDEX {
            self.pcr_values.insert(index, value);
        }
        self
    }

    fn derive_mock_srk(&self) -> Result<LessSafeKey, TpmError> {
        let mfg = self
            .manufacturer
            .as_ref()
            .map_err(|e| TpmError::Io(e.clone()))?;
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"ibitus-mock-tpm-srk|");
        ctx.update(mfg.as_bytes());
        ctx.update(&[self.random_seed]);
        let key_bytes = ctx.finish();
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes.as_ref())
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        Ok(LessSafeKey::new(unbound))
    }
}

#[cfg(any(test, feature = "test-mocks"))]
impl TpmBackend for MockTpmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        self.manufacturer
            .as_ref()
            .cloned()
            .map_err(|e| TpmError::Io(e.clone()))
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if let Err(err) = &self.manufacturer {
            return Err(TpmError::Io(err.clone()));
        }
        Ok(vec![self.random_seed; usize::from(num_bytes)])
    }

    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
        let key = self.derive_mock_srk()?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let mut buf = Zeroizing::new(Vec::with_capacity(
            plaintext.len().saturating_add(AES_256_GCM.tag_len()),
        ));
        buf.extend_from_slice(plaintext);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(MOCK_SEALED_MAGIC),
            &mut *buf,
        )
        .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;

        let cap = MOCK_SEALED_MAGIC
            .len()
            .saturating_add(nonce_bytes.len())
            .saturating_add(buf.len());
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(MOCK_SEALED_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let key = self.derive_mock_srk()?;
        let header_len = MOCK_SEALED_MAGIC.len().saturating_add(12);
        let magic = sealed.get(..MOCK_SEALED_MAGIC.len());
        let nonce_slice = sealed.get(MOCK_SEALED_MAGIC.len()..header_len);
        let ct_slice = sealed.get(header_len..);
        let (Some(magic), Some(nonce_slice), Some(ct_slice)) = (magic, nonce_slice, ct_slice)
        else {
            return Err(TpmError::MalformedResponse(
                "invalid mock TPM sealed blob header".to_owned(),
            ));
        };
        if magic != MOCK_SEALED_MAGIC {
            return Err(TpmError::MalformedResponse(
                "invalid mock TPM sealed blob header".to_owned(),
            ));
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(nonce_slice);
        let mut ciphertext = Zeroizing::new(ct_slice.to_vec());
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(MOCK_SEALED_MAGIC),
                &mut ciphertext,
            )
            .map_err(|_| TpmError::ResponseCode(0x0000_01DF))?
            .len();
        ciphertext.truncate(plain_len);
        Ok(ciphertext)
    }

    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError> {
        if let Err(err) = &self.manufacturer {
            return Err(TpmError::Io(err.clone()));
        }
        validate_attestation_nonce(nonce)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let indices = pcr_mask_to_indices(pcr_mask)?;
        let ak = self
            .ak
            .as_ref()
            .ok_or_else(|| TpmError::Io("mock AK unavailable".to_owned()))?;

        let mut pcr_values = BTreeMap::new();
        let mut digest_ctx = digest::Context::new(&digest::SHA256);
        for idx in &indices {
            let val = self.pcr_values.get(idx).copied().ok_or_else(|| {
                TpmError::MalformedResponse(format!("missing mock PCR index {idx}"))
            })?;
            digest_ctx.update(&val);
            pcr_values.insert(u32::from(*idx), val.to_vec());
        }
        let pcr_digest: [u8; 32] = digest_ctx
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| TpmError::MalformedResponse("unexpected SHA-256 length".to_owned()))?;

        let tpms_attest = build_tpms_attest_quote(nonce, &indices, &pcr_digest)?;
        let rng = SystemRandom::new();
        let sig = ak
            .key_pair
            .sign(&rng, &tpms_attest)
            .map_err(|e| TpmError::MalformedResponse(format!("sign mock quote: {e}")))?;

        Ok(AttestationQuote {
            ak_public_der: ak.spki_der.clone(),
            ak_key_id: ak.key_id.clone(),
            tpms_attest,
            signature: sig.as_ref().to_vec(),
            signature_algorithm: ATTESTATION_SIG_ALG.to_owned(),
            pcr_mask,
            pcr_values,
        })
    }
}

fn read_slice<'a>(
    buf: &'a [u8],
    start: usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], TpmError> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| TpmError::MalformedResponse(format!("{label} offset overflow")))?;
    buf.get(start..end)
        .ok_or_else(|| TpmError::MalformedResponse(format!("{label} truncated")))
}

fn read_u16_be(buf: &[u8], offset: usize, label: &str) -> Result<u16, TpmError> {
    let bytes = read_slice(buf, offset, 2, label)?;
    let arr: [u8; 2] = bytes
        .try_into()
        .map_err(|_| TpmError::MalformedResponse(format!("{label} truncated")))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(buf: &[u8], offset: usize, label: &str) -> Result<u32, TpmError> {
    let bytes = read_slice(buf, offset, 4, label)?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| TpmError::MalformedResponse(format!("{label} truncated")))?;
    Ok(u32::from_be_bytes(arr))
}

fn write_cmd_len(cmd: &mut [u8]) -> Result<(), TpmError> {
    let len = u32::try_from(cmd.len())
        .map_err(|_| TpmError::MalformedResponse("TPM command length overflow".to_owned()))?;
    let slot = cmd
        .get_mut(2..6)
        .ok_or_else(|| TpmError::MalformedResponse("TPM command shorter than header".to_owned()))?;
    slot.copy_from_slice(&len.to_be_bytes());
    Ok(())
}

fn canonical_pcr_indices(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmError> {
    let mut out = Vec::with_capacity(pcr_indices.len());
    for &idx in pcr_indices {
        if idx > MAX_PCR_INDEX {
            return Err(TpmError::MalformedResponse(format!(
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
pub fn encode_pcr_selection(pcr_indices: &[u8]) -> Result<[u8; 3], TpmError> {
    let mut bitmap = [0u8; 3];
    for idx in canonical_pcr_indices(pcr_indices)? {
        let byte_idx = usize::from(idx / 8);
        let bit_shift = idx % 8;
        let slot = bitmap
            .get_mut(byte_idx)
            .ok_or_else(|| TpmError::MalformedResponse("PCR bitmap index overflow".to_owned()))?;
        *slot |= 1u8 << bit_shift;
    }
    Ok(bitmap)
}

fn push_pcr_selection_list(buf: &mut Vec<u8>, pcr_indices: &[u8]) -> Result<(), TpmError> {
    let bitmap = encode_pcr_selection(pcr_indices)?;
    buf.extend_from_slice(&1u32.to_be_bytes()); // count = 1 bank
    buf.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    buf.push(3); // sizeofSelect
    buf.extend_from_slice(&bitmap);
    Ok(())
}

/// Validates and parses the 10-byte TPM 2.0 CRB response header, decoding errors before payload bounds.
pub fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<usize, TpmError> {
    if resp.len() < 10 {
        return Err(TpmError::MalformedResponse(
            "response shorter than 10-byte header".to_owned(),
        ));
    }
    let tag = read_u16_be(resp, 0, "header tag")?;
    if tag != expected_tag && tag != TPM_ST_NO_SESSIONS {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected TPM response tag 0x{tag:04x}"
        )));
    }
    let resp_size = usize::try_from(read_u32_be(resp, 2, "responseSize")?)
        .map_err(|_| TpmError::MalformedResponse("responseSize overflow".to_owned()))?;
    if resp_size < 10 || resp_size != resp.len() {
        return Err(TpmError::MalformedResponse(format!(
            "responseSize={resp_size} does not match frame length {}",
            resp.len()
        )));
    }
    let rc = read_u32_be(resp, 6, "responseCode")?;
    if rc != 0 {
        return Err(TpmError::ResponseCode(rc));
    }
    if tag != expected_tag {
        return Err(TpmError::MalformedResponse(format!(
            "expected TPM tag 0x{expected_tag:04x}, got 0x{tag:04x}"
        )));
    }
    Ok(resp_size)
}

/// Encodes a `TPM2_GetCapability` CRB command querying `TPM_PT_MANUFACTURER`.
#[must_use]
pub fn build_get_capability_cmd() -> [u8; 22] {
    let mut cmd = [0u8; 22];
    if let Some(s) = cmd.get_mut(0..2) {
        s.copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(2..6) {
        s.copy_from_slice(&22u32.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(6..10) {
        s.copy_from_slice(&TPM_CC_GET_CAPABILITY.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(10..14) {
        s.copy_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(14..18) {
        s.copy_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(18..22) {
        s.copy_from_slice(&1u32.to_be_bytes());
    }
    cmd
}

/// Encodes a `TPM2_GetRandom` CRB command requesting `num_bytes`.
#[must_use]
pub fn build_get_random_cmd(num_bytes: u16) -> [u8; 12] {
    let mut cmd = [0u8; 12];
    if let Some(s) = cmd.get_mut(0..2) {
        s.copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(2..6) {
        s.copy_from_slice(&12u32.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(6..10) {
        s.copy_from_slice(&TPM_CC_GET_RANDOM.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(10..12) {
        s.copy_from_slice(&num_bytes.to_be_bytes());
    }
    cmd
}

/// Encodes a `TPM2_FlushContext` command to release a transient handle.
#[must_use]
pub fn build_flush_context_cmd(handle: u32) -> [u8; 14] {
    let tag = TPM_ST_NO_SESSIONS.to_be_bytes();
    let len = 14u32.to_be_bytes();
    let cc = TPM_CC_FLUSH_CONTEXT.to_be_bytes();
    let h = handle.to_be_bytes();
    [
        tag[0], tag[1], len[0], len[1], len[2], len[3], cc[0], cc[1], cc[2], cc[3], h[0], h[1],
        h[2], h[3],
    ]
}

/// Encodes a `TPM2_PCR_Read` command targeting the given SHA-256 PCR indices.
pub fn build_pcr_read_cmd(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmError> {
    let mut cmd = Vec::with_capacity(20);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_PCR_READ.to_be_bytes());
    push_pcr_selection_list(&mut cmd, pcr_indices)?;
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Parses a `TPM2_PCR_Read` response and returns the SHA-256 digest over concatenated PCR values.
pub fn parse_pcr_read_digest(resp: &[u8], expected_count: usize) -> Result<[u8; 32], TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    // Skip 10-byte header + 4-byte pcrUpdateCounter.
    let mut pos = 14usize;
    let sel_count = usize::try_from(read_u32_be(resp, pos, "pcrSelectionOut.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrSelectionOut.count overflow".to_owned()))?;
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrSelectionOut offset overflow".to_owned()))?;
    for _ in 0..sel_count {
        let sizeof_select = usize::from(
            *read_slice(
                resp,
                pos.checked_add(2).ok_or_else(|| {
                    TpmError::MalformedResponse("selection offset overflow".to_owned())
                })?,
                1,
                "sizeofSelect",
            )?
            .first()
            .ok_or_else(|| TpmError::MalformedResponse("sizeofSelect missing".to_owned()))?,
        );
        pos = pos
            .checked_add(3)
            .and_then(|v| v.checked_add(sizeof_select))
            .ok_or_else(|| TpmError::MalformedResponse("selection entry overflow".to_owned()))?;
    }
    let digest_count = usize::try_from(read_u32_be(resp, pos, "pcrValues.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrValues.count overflow".to_owned()))?;
    if digest_count != expected_count {
        return Err(TpmError::MalformedResponse(format!(
            "PCR read returned {digest_count} digests, expected {expected_count}"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrValues offset overflow".to_owned()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    for _ in 0..digest_count {
        let d_len = usize::from(read_u16_be(resp, pos, "pcrDigest.size")?);
        pos = pos
            .checked_add(2)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest size overflow".to_owned()))?;
        let d_bytes = read_slice(resp, pos, d_len, "pcrDigest.buffer")?;
        ctx.update(d_bytes);
        pos = pos
            .checked_add(d_len)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest advance overflow".to_owned()))?;
    }
    let out: [u8; 32] =
        ctx.finish().as_ref().try_into().map_err(|_| {
            TpmError::MalformedResponse("unexpected SHA-256 digest length".to_owned())
        })?;
    Ok(out)
}

/// Encodes a `TPM2_StartAuthSession` command (`TPM_SE_TRIAL` or `TPM_SE_POLICY`, unsalted/unbound).
#[must_use]
pub fn build_start_auth_session_cmd(session_type: u8, nonce_caller: &[u8; 16]) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(43);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes()); // tpmKey
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes()); // bind
    cmd.extend_from_slice(&16u16.to_be_bytes()); // nonceCaller.size
    cmd.extend_from_slice(nonce_caller);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // encryptedSalt.size
    cmd.push(session_type);
    cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // authHash
    let _ = write_cmd_len(&mut cmd);
    cmd
}

/// Parses the session handle returned by `TPM2_StartAuthSession`.
pub fn parse_start_auth_session_response(resp: &[u8]) -> Result<u32, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    read_u32_be(resp, 10, "sessionHandle")
}

/// Encodes a `TPM2_PolicyPCR` command binding `session_handle` to `pcr_indices` (and optional digest).
pub fn build_policy_pcr_cmd(
    session_handle: u32,
    pcr_digest: Option<&[u8]>,
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let digest_bytes = pcr_digest.unwrap_or(&[]);
    let digest_len = u16::try_from(digest_bytes.len())
        .map_err(|_| TpmError::MalformedResponse("pcrDigest exceeds u16".to_owned()))?;
    let mut cmd = Vec::with_capacity(28usize.saturating_add(digest_bytes.len()));
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_POLICY_PCR.to_be_bytes());
    cmd.extend_from_slice(&session_handle.to_be_bytes());
    cmd.extend_from_slice(&digest_len.to_be_bytes());
    cmd.extend_from_slice(digest_bytes);
    push_pcr_selection_list(&mut cmd, pcr_indices)?;
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Encodes a `TPM2_PolicyGetDigest` command for `session_handle`.
#[must_use]
pub fn build_policy_get_digest_cmd(session_handle: u32) -> [u8; 14] {
    let tag = TPM_ST_NO_SESSIONS.to_be_bytes();
    let len = 14u32.to_be_bytes();
    let cc = TPM_CC_POLICY_GET_DIGEST.to_be_bytes();
    let h = session_handle.to_be_bytes();
    [
        tag[0], tag[1], len[0], len[1], len[2], len[3], cc[0], cc[1], cc[2], cc[3], h[0], h[1],
        h[2], h[3],
    ]
}

/// Parses the `policyDigest` bytes from a `TPM2_PolicyGetDigest` response.
pub fn parse_policy_get_digest_response(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let len = usize::from(read_u16_be(resp, 10, "policyDigest.size")?);
    let bytes = read_slice(resp, 12, len, "policyDigest.buffer")?;
    Ok(bytes.to_vec())
}

fn push_auth_session(buf: &mut Vec<u8>, session_handle: u32) {
    buf.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    buf.extend_from_slice(&session_handle.to_be_bytes()); // sessionHandle
    buf.extend_from_slice(&0u16.to_be_bytes()); // nonce.size
    // Keep session open across commands only for flush cleanup; TPM2_FlushContext releases explicitly.
    buf.push(0); // sessionAttributes
    buf.extend_from_slice(&0u16.to_be_bytes()); // hmac.size
}

/// Encodes a `TPM2_CreatePrimary` command creating a primary ECC NIST P-256 Storage Root Key.
#[must_use]
pub fn build_create_primary_srk_cmd() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(64);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE_PRIMARY.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);

    // inSensitive: TPM2B_SENSITIVE_CREATE (empty userAuth + empty data)
    cmd.extend_from_slice(&4u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());

    // inPublic: ECC P-256 SRK template
    let mut public = Vec::with_capacity(30);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    // fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | restricted | decrypt
    public.extend_from_slice(&0x0003_0072u32.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    public.extend_from_slice(&128u16.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // ECC scheme
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.x
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.y

    let pub_len = u16::try_from(public.len()).unwrap_or(0);
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count

    let _ = write_cmd_len(&mut cmd);
    cmd
}

fn build_sealed_public_area(auth_policy: &[u8]) -> Result<Vec<u8>, TpmError> {
    let policy_len = u16::try_from(auth_policy.len())
        .map_err(|_| TpmError::MalformedResponse("authPolicy exceeds u16".to_owned()))?;
    // inPublic: TPM_ALG_KEYEDHASH sealed data object
    let obj_attrs = if auth_policy.is_empty() {
        TPM_OBJ_ATTR_FIXED_TPM | TPM_OBJ_ATTR_FIXED_PARENT | TPM_OBJ_ATTR_USER_WITH_AUTH
    } else {
        TPM_OBJ_ATTR_FIXED_TPM | TPM_OBJ_ATTR_FIXED_PARENT | TPM_OBJ_ATTR_ADMIN_WITH_POLICY
    };
    let mut public = Vec::with_capacity(14usize.saturating_add(auth_policy.len()));
    public.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&obj_attrs.to_be_bytes());
    public.extend_from_slice(&policy_len.to_be_bytes());
    public.extend_from_slice(auth_policy);
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
    public.extend_from_slice(&0u16.to_be_bytes()); // unique
    Ok(public)
}

/// Encodes a `TPM2_Create` command wrapping `plaintext` inside a sealed `TPM_ALG_KEYEDHASH` object.
///
/// When `auth_policy` is non-empty, `userWithAuth` is cleared and `adminWithPolicy` is set so
/// `TPM_RH_PW` cannot bypass the `TPM2_PolicyPCR` authorization policy.
pub fn build_create_sealed_cmd(
    srk_handle: u32,
    plaintext: &[u8],
    auth_policy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let data_len = u16::try_from(plaintext.len())
        .map_err(|_| TpmError::MalformedResponse("plaintext exceeds u16".to_owned()))?;
    let sens_inner_len = data_len
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("sensitive length overflow".to_owned()))?;

    let cap = 64usize
        .saturating_add(plaintext.len())
        .saturating_add(auth_policy.len());
    let mut cmd = Zeroizing::new(Vec::with_capacity(cap));
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);

    cmd.extend_from_slice(&sens_inner_len.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes()); // userAuth.size
    cmd.extend_from_slice(&data_len.to_be_bytes()); // data.size
    cmd.extend_from_slice(plaintext);

    let public = build_sealed_public_area(auth_policy)?;
    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("public size overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count

    write_cmd_len(cmd.as_mut_slice())?;
    Ok(cmd)
}

#[allow(clippy::too_many_arguments)]
fn build_create_sealed_encrypted_cmd(
    srk_handle: u32,
    srk_name: &[u8],
    session_handle: u32,
    session_key: &[u8; 32],
    nonce_caller: &[u8; 16],
    nonce_tpm: &[u8],
    plaintext: &[u8],
    auth_policy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let data_len = u16::try_from(plaintext.len())
        .map_err(|_| TpmError::MalformedResponse("plaintext exceeds u16".to_owned()))?;
    let sens_inner_len = data_len
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("sensitive length overflow".to_owned()))?;

    let mut in_sensitive_body = Zeroizing::new(Vec::with_capacity(usize::from(sens_inner_len)));
    in_sensitive_body.extend_from_slice(&0u16.to_be_bytes()); // userAuth.size
    in_sensitive_body.extend_from_slice(&data_len.to_be_bytes()); // data.size
    in_sensitive_body.extend_from_slice(plaintext);

    // TPM 2.0 Part 1 §19.6.8 / §21.1: command parameter decryption uses nonceNewer = nonceCaller.
    let key_iv = kdfa_sha256(session_key, b"CFB\0", nonce_caller, nonce_tpm)?;
    let aes_key = read_slice(key_iv.as_slice(), 0, 16, "create CFB AES key")?;
    let iv_bytes: [u8; IV_LEN_128_BIT] = read_slice(key_iv.as_slice(), 16, 16, "create CFB IV")?
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("create CFB IV slice".to_owned()))?;
    let unbound = UnboundCipherKey::new(&AES_128, aes_key)
        .map_err(|_| TpmError::MalformedResponse("AES-128 key init failed".to_owned()))?;
    let enc = EncryptingKey::cfb128(unbound)
        .map_err(|_| TpmError::MalformedResponse("AES-128-CFB encrypt init failed".to_owned()))?;
    enc.less_safe_encrypt(
        in_sensitive_body.as_mut_slice(),
        EncryptionContext::Iv128(FixedLength::from(&iv_bytes)),
    )
    .map_err(|_| TpmError::MalformedResponse("AES-128-CFB encrypt failed".to_owned()))?;

    let public = build_sealed_public_area(auth_policy)?;
    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("public size overflow".to_owned()))?;

    let mut params = Vec::with_capacity(
        2usize
            .saturating_add(in_sensitive_body.len())
            .saturating_add(2)
            .saturating_add(public.len())
            .saturating_add(6),
    );
    // TPM2B_SENSITIVE_CREATE.size stays cleartext; payload bytes are CFB-encrypted.
    params.extend_from_slice(&sens_inner_len.to_be_bytes());
    params.extend_from_slice(in_sensitive_body.as_slice());
    params.extend_from_slice(&pub_len.to_be_bytes());
    params.extend_from_slice(&public);
    params.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    params.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count

    // TPM 2.0 Part 1 §21.2: cpHash is computed over the encrypted command parameters.
    let mut cp_ctx = digest::Context::new(&digest::SHA256);
    cp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
    cp_ctx.update(srk_name);
    cp_ctx.update(&params);
    let cp_hash: [u8; 32] = cp_ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("create cpHash length".to_owned()))?;

    let session_attrs = TPMA_SESSION_CONTINUE | TPMA_SESSION_DECRYPT;
    let cmd_hmac = compute_session_hmac(
        session_key,
        &cp_hash,
        nonce_caller,
        nonce_tpm,
        session_attrs,
    )?;

    let auth_len = 4u32 + 2 + 16 + 1 + 2 + 32;
    let mut cmd = Zeroizing::new(Vec::with_capacity(
        18usize
            .saturating_add(auth_len as usize)
            .saturating_add(params.len()),
    ));
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    cmd.extend_from_slice(&auth_len.to_be_bytes());
    cmd.extend_from_slice(&session_handle.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(nonce_caller);
    cmd.push(session_attrs);
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(&cmd_hmac);
    cmd.extend_from_slice(&params);

    write_cmd_len(cmd.as_mut_slice())?;
    Ok(cmd)
}

fn parse_create_encrypted_response(
    resp: &[u8],
    session_key: &[u8; 32],
    create_nonce_caller: &[u8; 16],
) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Create parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 4 {
        return Err(TpmError::MalformedResponse(
            "Create parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Create parameter slice")?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmError::MalformedResponse("Create params end overflow".to_owned()))?;
    let auth_resp = resp
        .get(param_end..)
        .ok_or_else(|| TpmError::MalformedResponse("Create auth area missing".to_owned()))?;

    let mut aoff = 0usize;
    let resp_nonce_tpm = read_tpm2b(auth_resp, &mut aoff, "Create resp nonceTPM")?;
    let resp_attrs = *auth_resp.get(aoff).ok_or_else(|| {
        TpmError::MalformedResponse("missing Create sessionAttributes".to_owned())
    })?;
    aoff = aoff.saturating_add(1);
    let resp_hmac = read_tpm2b(auth_resp, &mut aoff, "Create resp HMAC")?;
    if resp_hmac.len() != 32 || aoff != auth_resp.len() {
        return Err(TpmError::MalformedResponse(
            "invalid Create response auth area".to_owned(),
        ));
    }

    let mut rp_ctx = digest::Context::new(&digest::SHA256);
    rp_ctx.update(&0u32.to_be_bytes());
    rp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
    rp_ctx.update(params);
    let rp_hash = rp_ctx.finish();

    let mut mac_msg = Vec::with_capacity(32 + resp_nonce_tpm.len() + create_nonce_caller.len() + 1);
    mac_msg.extend_from_slice(rp_hash.as_ref());
    mac_msg.extend_from_slice(resp_nonce_tpm);
    mac_msg.extend_from_slice(create_nonce_caller);
    mac_msg.push(resp_attrs);
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, session_key),
        &mac_msg,
        resp_hmac,
    )
    .map_err(|_| {
        TpmError::MalformedResponse("TPM2_Create response HMAC verification failed".to_owned())
    })?;

    let mut poff = 0usize;
    let priv_blob = read_tpm2b(params, &mut poff, "Create outPrivate")?.to_vec();
    let pub_blob = read_tpm2b(params, &mut poff, "Create outPublic")?.to_vec();
    Ok((priv_blob, pub_blob))
}

/// Encodes a `TPM2_Load` command under `srk_handle`.
pub fn build_load_cmd(
    srk_handle: u32,
    priv_blob: &[u8],
    pub_blob: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("private blob overflow".to_owned()))?;
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("public blob overflow".to_owned()))?;

    let cap = 32usize
        .saturating_add(priv_blob.len())
        .saturating_add(pub_blob.len());
    let mut cmd = Vec::with_capacity(cap);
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

/// Encodes a `TPM2_Unseal` command authorized by `auth_session_handle` (policy session or `TPM_RH_PW`).
#[must_use]
pub fn build_unseal_cmd(item_handle: u32, auth_session_handle: u32) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(28);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_UNSEAL.to_be_bytes());
    cmd.extend_from_slice(&item_handle.to_be_bytes());
    push_auth_session(&mut cmd, auth_session_handle);
    let _ = write_cmd_len(&mut cmd);
    cmd
}

/// Parses the transient handle returned by `TPM2_CreatePrimary`.
pub fn parse_create_primary_response(resp: &[u8]) -> Result<u32, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    read_u32_be(resp, 10, "CreatePrimary handle")
}

/// Parses `(outPrivate, outPublic)` from a `TPM2_Create` response.
pub fn parse_create_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Create parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 4 {
        return Err(TpmError::MalformedResponse(
            "Create parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Create parameter slice")?;
    let priv_len = usize::from(read_u16_be(params, 0, "Create outPrivate size")?);
    let priv_blob = read_slice(params, 2, priv_len, "Create outPrivate")?.to_vec();
    let pub_offset = 2usize.checked_add(priv_len).ok_or_else(|| {
        TpmError::MalformedResponse("Create outPublic offset overflow".to_owned())
    })?;
    let pub_len = usize::from(read_u16_be(params, pub_offset, "Create outPublic size")?);
    let pub_data_offset = pub_offset
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("Create outPublic data overflow".to_owned()))?;
    let pub_blob = read_slice(params, pub_data_offset, pub_len, "Create outPublic")?.to_vec();
    Ok((priv_blob, pub_blob))
}

/// Parses the loaded object handle from a `TPM2_Load` response.
pub fn parse_load_response(resp: &[u8]) -> Result<u32, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    read_u32_be(resp, 10, "Load handle")
}

fn read_tpm2b<'a>(buf: &'a [u8], offset: &mut usize, label: &str) -> Result<&'a [u8], TpmError> {
    let len = usize::from(read_u16_be(buf, *offset, label)?);
    let start = offset
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse(format!("{label} offset overflow")))?;
    let slice = read_slice(buf, start, len, label)?;
    *offset = start
        .checked_add(len)
        .ok_or_else(|| TpmError::MalformedResponse(format!("{label} end overflow")))?;
    Ok(slice)
}

fn copy_ecc_coord_32(coord: &[u8]) -> Result<[u8; 32], TpmError> {
    if coord.is_empty() || coord.len() > 32 {
        return Err(TpmError::MalformedResponse(format!(
            "invalid ECC coordinate length {}",
            coord.len()
        )));
    }
    let mut out = Vec::with_capacity(32);
    out.resize(32 - coord.len(), 0);
    out.extend_from_slice(coord);
    out.try_into()
        .map_err(|_| TpmError::MalformedResponse("ECC coordinate conversion failed".to_owned()))
}

type SrkEccPointAndName = ([u8; 32], [u8; 32], Vec<u8>);
type AkKeyBlobs = (Vec<u8>, Vec<u8>);

fn parse_create_primary_ecc_and_name(resp: &[u8]) -> Result<SrkEccPointAndName, TpmError> {
    let param_size = usize::try_from(read_u32_be(resp, 14, "CreatePrimary parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 18, param_size, "CreatePrimary params")?;
    let mut off = 0usize;
    let public = read_tpm2b(params, &mut off, "SRK outPublic")?;
    let mut p = 0usize;
    let obj_type = read_u16_be(public, p, "SRK public.type")?;
    p += 2;
    if obj_type != TPM_ALG_ECC {
        return Err(TpmError::MalformedResponse(format!(
            "expected ECC SRK (0x{TPM_ALG_ECC:04x}), got 0x{obj_type:04x}"
        )));
    }
    let name_alg = read_u16_be(public, p, "SRK nameAlg")?;
    p += 2;
    if name_alg != TPM_ALG_SHA256 {
        return Err(TpmError::MalformedResponse(format!(
            "expected SHA-256 SRK nameAlg, got 0x{name_alg:04x}"
        )));
    }
    let _attrs = read_u32_be(public, p, "SRK attrs")?;
    p += 4;
    let _auth_policy = read_tpm2b(public, &mut p, "SRK authPolicy")?;
    let sym_alg = read_u16_be(public, p, "SRK sym_alg")?;
    p += 2;
    if sym_alg != TPM_ALG_NULL {
        p = p.saturating_add(4);
    }
    let ecc_scheme = read_u16_be(public, p, "SRK ecc_scheme")?;
    p += 2;
    if ecc_scheme != TPM_ALG_NULL {
        p = p.saturating_add(2);
    }
    let curve_id = read_u16_be(public, p, "SRK curveID")?;
    p += 2;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(TpmError::MalformedResponse(format!(
            "expected NIST P-256 SRK curve, got 0x{curve_id:04x}"
        )));
    }
    let kdf_scheme = read_u16_be(public, p, "SRK kdf")?;
    p += 2;
    if kdf_scheme != TPM_ALG_NULL {
        p = p.saturating_add(2);
    }
    let x = copy_ecc_coord_32(read_tpm2b(public, &mut p, "SRK unique.x")?)?;
    let y = copy_ecc_coord_32(read_tpm2b(public, &mut p, "SRK unique.y")?)?;
    let mut name = Vec::with_capacity(34);
    name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    name.extend_from_slice(digest::digest(&digest::SHA256, public).as_ref());
    Ok((x, y, name))
}

fn parse_create_primary_ecc_point(resp: &[u8]) -> Result<([u8; 32], [u8; 32]), TpmError> {
    let (x, y, _) = parse_create_primary_ecc_and_name(resp)?;
    Ok((x, y))
}

fn parse_load_item_name(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    let param_size = usize::try_from(read_u32_be(resp, 14, "Load parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("Load parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 18, param_size, "Load params")?;
    let mut off = 0usize;
    let name = read_tpm2b(params, &mut off, "Load TPM2B_NAME")?;
    if name.is_empty() || off != params.len() {
        return Err(TpmError::MalformedResponse(
            "invalid Load TPM2B_NAME length".to_owned(),
        ));
    }
    Ok(name.to_vec())
}

type EccSessionSalt = ([u8; 32], [u8; 32], Zeroizing<[u8; 32]>);

fn derive_ecc_session_salt(
    rng: &SystemRandom,
    srk_pub_x: &[u8; 32],
    srk_pub_y: &[u8; 32],
) -> Result<EccSessionSalt, TpmError> {
    let eph_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng)
        .map_err(|_| TpmError::MalformedResponse("ECDH P-256 keygen failed".to_owned()))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| TpmError::MalformedResponse("ECDH P-256 pubkey failed".to_owned()))?;
    let eph_bytes = eph_pub.as_ref();
    if eph_bytes.len() != 65 || eph_bytes.first().copied() != Some(0x04) {
        return Err(TpmError::MalformedResponse(
            "unexpected ephemeral P-256 public key encoding".to_owned(),
        ));
    }
    let eph_x: [u8; 32] = read_slice(eph_bytes, 1, 32, "eph_x")?
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("eph_x slice".to_owned()))?;
    let eph_y: [u8; 32] = read_slice(eph_bytes, 33, 32, "eph_y")?
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("eph_y slice".to_owned()))?;

    let mut peer_point = Vec::with_capacity(65);
    peer_point.push(0x04);
    peer_point.extend_from_slice(srk_pub_x);
    peer_point.extend_from_slice(srk_pub_y);
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer_point);

    let salt = agreement::agree_ephemeral(
        eph_priv,
        &peer_pub,
        TpmError::MalformedResponse("ECDH agreement with SRK failed".to_owned()),
        |z_x| {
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
                .map_err(|_| TpmError::MalformedResponse("KDFe digest length".to_owned()))?;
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
) -> Result<Zeroizing<[u8; 32]>, TpmError> {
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
        .map_err(|_| TpmError::MalformedResponse("KDFa digest length".to_owned()))?;
    Ok(Zeroizing::new(arr))
}

fn compute_unseal_cp_hash(item_name: &[u8]) -> Result<[u8; 32], TpmError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
    ctx.update(item_name);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("cpHash digest length".to_owned()))
}

fn compute_session_hmac(
    session_key: &[u8],
    p_hash: &[u8; 32],
    nonce_newer: &[u8],
    nonce_older: &[u8],
    session_attrs: u8,
) -> Result<[u8; 32], TpmError> {
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, session_key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    ctx.update(p_hash);
    ctx.update(nonce_newer);
    ctx.update(nonce_older);
    ctx.update(&[session_attrs]);
    ctx.sign()
        .as_ref()
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("session HMAC length".to_owned()))
}

fn build_start_auth_session_salted_cmd(
    tpm_key: u32,
    session_type: u8,
    caller_entropy: &[u8; 16],
    eph_x: &[u8; 32],
    eph_y: &[u8; 32],
) -> Vec<u8> {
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

fn parse_start_auth_session_salted_response(resp: &[u8]) -> Result<(u32, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let handle = read_u32_be(resp, 10, "sessionHandle")?;
    let mut off = 14usize;
    let nonce = read_tpm2b(resp, &mut off, "StartAuthSession nonceTPM")?;
    if nonce.len() < 16 || off != resp.len() {
        return Err(TpmError::MalformedResponse(
            "invalid StartAuthSession nonceTPM".to_owned(),
        ));
    }
    Ok((handle, nonce.to_vec()))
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
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Unseal parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 2 {
        return Err(TpmError::MalformedResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let enc_params = read_slice(resp, 14, param_size, "Unseal encrypted params")?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmError::MalformedResponse("Unseal params end overflow".to_owned()))?;
    let auth_resp = resp
        .get(param_end..)
        .ok_or_else(|| TpmError::MalformedResponse("Unseal auth area missing".to_owned()))?;

    let mut aoff = 0usize;
    let resp_nonce_tpm = read_tpm2b(auth_resp, &mut aoff, "Unseal resp nonceTPM")?;
    let resp_attrs = *auth_resp
        .get(aoff)
        .ok_or_else(|| TpmError::MalformedResponse("missing resp sessionAttributes".to_owned()))?;
    aoff = aoff.saturating_add(1);
    let resp_hmac = read_tpm2b(auth_resp, &mut aoff, "Unseal resp HMAC")?;
    if resp_hmac.len() != 32 || aoff != auth_resp.len() {
        return Err(TpmError::MalformedResponse(
            "invalid Unseal response auth area".to_owned(),
        ));
    }
    let out_len = usize::from(read_u16_be(enc_params, 0, "Unseal outData size")?);
    if 2usize.saturating_add(out_len) != enc_params.len() {
        return Err(TpmError::MalformedResponse(
            "Unseal outData length mismatch".to_owned(),
        ));
    }
    let ciphertext = read_slice(enc_params, 2, out_len, "Unseal ciphertext")?;

    // TPM 2.0 Part 1 §21.2 (encrypt-then-MAC): rpHash covers the encrypted response parameters.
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
        TpmError::MalformedResponse("TPM2_Unseal response HMAC verification failed".to_owned())
    })?;

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    if !plaintext.is_empty() {
        let key_iv = kdfa_sha256(session_key, b"CFB\0", resp_nonce_tpm, unseal_nonce_caller)?;
        let iv_bytes: [u8; IV_LEN_128_BIT] = read_slice(key_iv.as_slice(), 16, 16, "CFB IV")?
            .try_into()
            .map_err(|_| TpmError::MalformedResponse("CFB IV slice".to_owned()))?;
        let unbound = UnboundCipherKey::new(&AES_128, read_slice(key_iv.as_slice(), 0, 16, "AES")?)
            .map_err(|_| TpmError::MalformedResponse("AES-128 key init failed".to_owned()))?;
        let dec = DecryptingKey::cfb128(unbound)
            .map_err(|_| TpmError::MalformedResponse("AES-128-CFB init failed".to_owned()))?;
        dec.decrypt(
            plaintext.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::from(&iv_bytes)),
        )
        .map_err(|_| TpmError::MalformedResponse("AES-128-CFB decrypt failed".to_owned()))?;
    }
    Ok(plaintext)
}

/// Parses the unsealed sensitive bytes from a `TPM2_Unseal` response into zeroizing storage.
pub fn parse_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Unseal parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 2 {
        return Err(TpmError::MalformedResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Unseal parameter slice")?;
    let data_len = usize::from(read_u16_be(params, 0, "Unseal outData size")?);
    let data = read_slice(params, 2, data_len, "Unseal outData")?;
    Ok(Zeroizing::new(data.to_vec()))
}

fn encode_sealed_blob(pub_blob: &[u8], priv_blob: &[u8]) -> Result<Vec<u8>, TpmError> {
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("private blob overflow".to_owned()))?;
    let cap = SEALED_BLOB_MAGIC
        .len()
        .saturating_add(4)
        .saturating_add(pub_blob.len())
        .saturating_add(priv_blob.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(SEALED_BLOB_MAGIC);
    out.extend_from_slice(&pub_len.to_be_bytes());
    out.extend_from_slice(pub_blob);
    out.extend_from_slice(&priv_len.to_be_bytes());
    out.extend_from_slice(priv_blob);
    Ok(out)
}

/// Encodes a version 2 PCR-bound sealed TPM blob (`IBTPMv2\0`).
pub fn encode_sealed_blob_v2(
    pcr_indices: &[u8],
    pub_blob: &[u8],
    priv_blob: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let pcrs = canonical_pcr_indices(pcr_indices)?;
    let pcr_count = u8::try_from(pcrs.len())
        .map_err(|_| TpmError::MalformedResponse("PCR index count overflow".to_owned()))?;
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("private blob overflow".to_owned()))?;
    let cap = SEALED_BLOB_V2_MAGIC
        .len()
        .saturating_add(1)
        .saturating_add(pcrs.len())
        .saturating_add(4)
        .saturating_add(pub_blob.len())
        .saturating_add(priv_blob.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(SEALED_BLOB_V2_MAGIC);
    out.push(pcr_count);
    out.extend_from_slice(&pcrs);
    out.extend_from_slice(&pub_len.to_be_bytes());
    out.extend_from_slice(pub_blob);
    out.extend_from_slice(&priv_len.to_be_bytes());
    out.extend_from_slice(priv_blob);
    Ok(out)
}

type DecodedSealedBlob = (Vec<u8>, Vec<u8>, Vec<u8>);

fn decode_sealed_blob(blob: &[u8]) -> Result<DecodedSealedBlob, TpmError> {
    let magic = read_slice(blob, 0, 8, "sealed TPM blob magic")?;
    let (pcrs, mut pos) = if magic == SEALED_BLOB_MAGIC {
        (Vec::new(), 8usize)
    } else if magic == SEALED_BLOB_V2_MAGIC {
        let count = usize::from(
            *read_slice(blob, 8, 1, "sealed PCR count")?
                .first()
                .ok_or_else(|| {
                    TpmError::MalformedResponse("sealed PCR count missing".to_owned())
                })?,
        );
        let raw_pcrs = read_slice(blob, 9, count, "sealed PCR list")?;
        let pcrs = canonical_pcr_indices(raw_pcrs)?;
        if pcrs.len() != count || pcrs.is_empty() {
            return Err(TpmError::MalformedResponse(
                "sealed TPM v2 blob has empty or duplicate PCR list".to_owned(),
            ));
        }
        let next = 9usize
            .checked_add(count)
            .ok_or_else(|| TpmError::MalformedResponse("sealed offset overflow".to_owned()))?;
        (pcrs, next)
    } else {
        return Err(TpmError::MalformedResponse(
            "invalid sealed TPM blob magic".to_owned(),
        ));
    };

    let pub_len = usize::from(read_u16_be(blob, pos, "sealed TPM public length")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("sealed public offset overflow".to_owned()))?;
    let pub_blob = read_slice(blob, pos, pub_len, "sealed TPM public blob")?.to_vec();
    pos = pos
        .checked_add(pub_len)
        .ok_or_else(|| TpmError::MalformedResponse("sealed private offset overflow".to_owned()))?;
    let priv_len = usize::from(read_u16_be(blob, pos, "sealed TPM private length")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("sealed private data overflow".to_owned()))?;
    let end = pos
        .checked_add(priv_len)
        .ok_or_else(|| TpmError::MalformedResponse("sealed blob end overflow".to_owned()))?;
    if blob.len() != end {
        return Err(TpmError::MalformedResponse(
            "sealed TPM private blob length mismatch".to_owned(),
        ));
    }
    let priv_blob = read_slice(blob, pos, priv_len, "sealed TPM private blob")?.to_vec();
    Ok((pcrs, pub_blob, priv_blob))
}

/// Parses a `TPM2_GetCapability(TPM_PT_MANUFACTURER)` response and returns the 4-char vendor tag.
pub fn parse_get_capability_manufacturer(resp: &[u8]) -> Result<String, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    // 10-byte header + 1 moreData + 4 cap + 4 count + 4 prop + 4 value = 27 bytes
    let echoed_cap = read_u32_be(resp, 11, "capability")?;
    if echoed_cap != TPM_CAP_TPM_PROPERTIES {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected capability 0x{echoed_cap:08x}"
        )));
    }
    let count = read_u32_be(resp, 15, "capability count")?;
    if count == 0 {
        return Err(TpmError::MalformedResponse(
            "empty capability property list".to_owned(),
        ));
    }
    let echoed_prop = read_u32_be(resp, 19, "capability property")?;
    if echoed_prop != TPM_PT_MANUFACTURER {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected property 0x{echoed_prop:08x}"
        )));
    }
    let val_bytes = read_slice(resp, 23, 4, "manufacturer value")?;
    if val_bytes.iter().all(|b| b.is_ascii_graphic()) {
        Ok(String::from_utf8_lossy(val_bytes).into_owned())
    } else {
        let raw = read_u32_be(val_bytes, 0, "raw manufacturer value")?;
        Ok(format!("0x{raw:08x}"))
    }
}

/// Parses a `TPM2_GetRandom` response packet and extracts returned entropy bytes.
pub fn parse_get_random_response(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let len = usize::from(read_u16_be(resp, 10, "GetRandom length")?);
    let expected = 12usize
        .checked_add(len)
        .ok_or_else(|| TpmError::MalformedResponse("GetRandom length overflow".to_owned()))?;
    if resp.len() != expected {
        return Err(TpmError::MalformedResponse(
            "GetRandom payload length mismatch".to_owned(),
        ));
    }
    Ok(read_slice(resp, 12, len, "GetRandom payload")?.to_vec())
}

/// Converts a validated non-zero 24-bit TPM PCR selection mask into sorted ascending indices `0..=23`.
pub fn pcr_mask_to_indices(mask: u32) -> Result<Vec<u8>, TpmError> {
    validate_pcr_mask(mask).map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
    let mut indices = Vec::new();
    for idx in 0..=MAX_PCR_INDEX {
        if (mask & (1u32 << idx)) != 0 {
            indices.push(idx);
        }
    }
    Ok(indices)
}

/// Computes the lowercase hex SHA-256 fingerprint of an X.509 SPKI DER attestation key.
#[must_use]
pub fn compute_ak_key_id(ak_public_der: &[u8]) -> String {
    let sum = digest::digest(&digest::SHA256, ak_public_der);
    let mut hex = String::with_capacity(64);
    for b in sum.as_ref() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Encodes a `TPM2_Create` command producing a restricted ECC NIST P-256 ECDSA-SHA256 Attestation Key.
pub fn build_create_ak_cmd(srk_handle: u32) -> Result<Vec<u8>, TpmError> {
    let mut cmd = Vec::with_capacity(96);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);

    // inSensitive: empty userAuth + empty data
    cmd.extend_from_slice(&4u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());

    let obj_attrs = TPM_OBJ_ATTR_FIXED_TPM
        | TPM_OBJ_ATTR_FIXED_PARENT
        | TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN
        | TPM_OBJ_ATTR_USER_WITH_AUTH
        | TPM_OBJ_ATTR_RESTRICTED
        | TPM_OBJ_ATTR_SIGN_ENCRYPT;
    let mut public = Vec::with_capacity(32);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&obj_attrs.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
    public.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes()); // scheme
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // scheme hashAlg
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.x
    public.extend_from_slice(&0u16.to_be_bytes()); // unique.y

    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("AK public template overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Extracts the 91-byte X.509 `SubjectPublicKeyInfo` DER key from a `TPMT_PUBLIC` ECC P-256 blob.
pub fn extract_ecc_p256_spki_from_tpm2b_public(pub_blob: &[u8]) -> Result<Vec<u8>, TpmError> {
    let key_type = read_u16_be(pub_blob, 0, "TPMT_PUBLIC.type")?;
    if key_type != TPM_ALG_ECC {
        return Err(TpmError::MalformedResponse(format!(
            "expected TPM_ALG_ECC AK, got 0x{key_type:04x}"
        )));
    }
    let mut pos = 8usize; // type(2) + nameAlg(2) + objectAttributes(4)
    let policy_len = usize::from(read_u16_be(pub_blob, pos, "authPolicy.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(policy_len))
        .ok_or_else(|| TpmError::MalformedResponse("authPolicy offset overflow".to_owned()))?;

    let sym_alg = read_u16_be(pub_blob, pos, "symmetric.algorithm")?;
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("symmetric offset overflow".to_owned()))?;
    match sym_alg {
        TPM_ALG_NULL => {}
        TPM_ALG_AES => {
            pos = pos
                .checked_add(4)
                .ok_or_else(|| TpmError::MalformedResponse("AES params overflow".to_owned()))?;
        }
        other => {
            return Err(TpmError::MalformedResponse(format!(
                "unsupported AK symmetric alg 0x{other:04x}"
            )));
        }
    }

    let scheme = read_u16_be(pub_blob, pos, "scheme.scheme")?;
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("scheme offset overflow".to_owned()))?;
    match scheme {
        TPM_ALG_NULL => {}
        TPM_ALG_ECDSA => {
            pos = pos
                .checked_add(2)
                .ok_or_else(|| TpmError::MalformedResponse("ECDSA hash overflow".to_owned()))?;
        }
        other => {
            return Err(TpmError::MalformedResponse(format!(
                "unsupported AK ECC scheme 0x{other:04x}"
            )));
        }
    }

    let curve_id = read_u16_be(pub_blob, pos, "curveID")?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported AK curve 0x{curve_id:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("curveID offset overflow".to_owned()))?;

    let kdf = read_u16_be(pub_blob, pos, "kdf.scheme")?;
    if kdf != TPM_ALG_NULL {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported AK KDF scheme 0x{kdf:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("kdf offset overflow".to_owned()))?;

    let x_len = usize::from(read_u16_be(pub_blob, pos, "unique.x.size")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("unique.x offset overflow".to_owned()))?;
    let x_bytes = read_slice(pub_blob, pos, x_len, "unique.x")?;
    pos = pos
        .checked_add(x_len)
        .ok_or_else(|| TpmError::MalformedResponse("unique.x advance overflow".to_owned()))?;

    let y_len = usize::from(read_u16_be(pub_blob, pos, "unique.y.size")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("unique.y offset overflow".to_owned()))?;
    let y_bytes = read_slice(pub_blob, pos, y_len, "unique.y")?;

    if x_len > 32 || y_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECC P-256 coordinate exceeds 32 bytes".to_owned(),
        ));
    }

    let mut spki = Vec::with_capacity(91);
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.push(0x04);
    let mut x_pad = [0u8; 32];
    if let Some(dst) = x_pad.get_mut(32usize.saturating_sub(x_len)..) {
        dst.copy_from_slice(x_bytes);
    }
    let mut y_pad = [0u8; 32];
    if let Some(dst) = y_pad.get_mut(32usize.saturating_sub(y_len)..) {
        dst.copy_from_slice(y_bytes);
    }
    spki.extend_from_slice(&x_pad);
    spki.extend_from_slice(&y_pad);
    Ok(spki)
}

/// Encodes a `TPM2_Quote` command signed by `ak_handle` with `qualifyingData`.
pub fn build_quote_cmd(
    ak_handle: u32,
    qualifying_data: &[u8],
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let qd_len = u16::try_from(qualifying_data.len())
        .map_err(|_| TpmError::MalformedResponse("qualifyingData exceeds u16".to_owned()))?;
    let mut cmd = Vec::with_capacity(48usize.saturating_add(qualifying_data.len()));
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_QUOTE.to_be_bytes());
    cmd.extend_from_slice(&ak_handle.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    cmd.extend_from_slice(&qd_len.to_be_bytes());
    cmd.extend_from_slice(qualifying_data);
    // Use the restricted AK's built-in ECDSA-SHA256 signing scheme.
    cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    push_pcr_selection_list(&mut cmd, pcr_indices)?;
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn encode_asn1_unsigned_int(raw: &[u8]) -> Result<Vec<u8>, TpmError> {
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = raw
        .get(first_nz..)
        .ok_or_else(|| TpmError::MalformedResponse("ECDSA coordinate slice error".to_owned()))?;
    let mut body = Vec::with_capacity(trimmed.len().saturating_add(1));
    if trimmed.is_empty() {
        body.push(0);
    } else {
        if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
    }
    Ok(body)
}

fn encode_ecdsa_rs_to_asn1_der(r: &[u8], s: &[u8]) -> Result<Vec<u8>, TpmError> {
    let r_int = encode_asn1_unsigned_int(r)?;
    let s_int = encode_asn1_unsigned_int(s)?;
    let r_len = u8::try_from(r_int.len())
        .map_err(|_| TpmError::MalformedResponse("ECDSA r INTEGER length overflow".to_owned()))?;
    let s_len = u8::try_from(s_int.len())
        .map_err(|_| TpmError::MalformedResponse("ECDSA s INTEGER length overflow".to_owned()))?;
    let seq_len = 2usize
        .saturating_add(r_int.len())
        .saturating_add(2)
        .saturating_add(s_int.len());
    let seq_len_u8 = u8::try_from(seq_len).map_err(|_| {
        TpmError::MalformedResponse("ECDSA DER SEQUENCE length overflow".to_owned())
    })?;

    let mut der = Vec::with_capacity(2usize.saturating_add(seq_len));
    der.push(0x30);
    der.push(seq_len_u8);
    der.push(0x02);
    der.push(r_len);
    der.extend_from_slice(&r_int);
    der.push(0x02);
    der.push(s_len);
    der.extend_from_slice(&s_int);
    Ok(der)
}

/// Parses `(tpms_attest, asn1_der_signature)` from a `TPM2_Quote` response.
pub fn parse_quote_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Quote parameterSize")?)
        .map_err(|_| TpmError::MalformedResponse("Quote parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 14, param_size, "Quote parameter slice")?;

    let quoted_len = usize::from(read_u16_be(params, 0, "quoted.size")?);
    let tpms_attest = read_slice(params, 2, quoted_len, "quoted.attestationData")?.to_vec();
    let mut pos = 2usize
        .checked_add(quoted_len)
        .ok_or_else(|| TpmError::MalformedResponse("Quote signature offset overflow".to_owned()))?;

    let sig_alg = read_u16_be(params, pos, "signature.sigAlg")?;
    if sig_alg != TPM_ALG_ECDSA {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported quote signature alg 0x{sig_alg:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.hash offset overflow".to_owned()))?;
    let hash_alg = read_u16_be(params, pos, "signature.hash")?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(TpmError::MalformedResponse(format!(
            "unsupported quote hash alg 0x{hash_alg:04x}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.r offset overflow".to_owned()))?;

    let r_len = usize::from(read_u16_be(params, pos, "signature.r.size")?);
    if r_len == 0 || r_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECDSA signature.r length outside 1..=32".to_owned(),
        ));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.r data overflow".to_owned()))?;
    let r = read_slice(params, pos, r_len, "signature.r")?;
    pos = pos
        .checked_add(r_len)
        .ok_or_else(|| TpmError::MalformedResponse("signature.s offset overflow".to_owned()))?;

    let s_len = usize::from(read_u16_be(params, pos, "signature.s.size")?);
    if s_len == 0 || s_len > 32 {
        return Err(TpmError::MalformedResponse(
            "ECDSA signature.s length outside 1..=32".to_owned(),
        ));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("signature.s data overflow".to_owned()))?;
    let s = read_slice(params, pos, s_len, "signature.s")?;

    let der_sig = encode_ecdsa_rs_to_asn1_der(r, s)?;
    Ok((tpms_attest, der_sig))
}

fn validate_ak_object_attributes(pub_blob: &[u8]) -> Result<(), TpmError> {
    let attrs = read_u32_be(pub_blob, 4, "AK objectAttributes")?;
    let required = TPM_OBJ_ATTR_RESTRICTED | TPM_OBJ_ATTR_FIXED_TPM | TPM_OBJ_ATTR_SIGN_ENCRYPT;
    if (attrs & required) != required {
        return Err(TpmError::MalformedResponse(format!(
            "AK objectAttributes 0x{attrs:08x} missing required bits (0x{required:08x})"
        )));
    }
    Ok(())
}

/// Parses individual SHA-256 PCR digests from a `TPM2_PCR_Read` response in ascending index order.
pub fn parse_pcr_read_values(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<BTreeMap<u32, Vec<u8>>, TpmError> {
    parse_pcr_read_values_with_counter(resp, expected_indices).map(|(_, values)| values)
}

fn parse_pcr_read_values_with_counter(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<(u32, BTreeMap<u32, Vec<u8>>), TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let update_counter = read_u32_be(resp, 10, "pcrUpdateCounter")?;
    let mut pos = 14usize; // 10-byte header + 4-byte pcrUpdateCounter
    let sel_count = usize::try_from(read_u32_be(resp, pos, "pcrSelectionOut.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrSelectionOut.count overflow".to_owned()))?;
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrSelectionOut offset overflow".to_owned()))?;
    for _ in 0..sel_count {
        let sizeof_select = usize::from(
            *read_slice(
                resp,
                pos.checked_add(2).ok_or_else(|| {
                    TpmError::MalformedResponse("selection offset overflow".to_owned())
                })?,
                1,
                "sizeofSelect",
            )?
            .first()
            .ok_or_else(|| TpmError::MalformedResponse("sizeofSelect missing".to_owned()))?,
        );
        pos = pos
            .checked_add(3)
            .and_then(|v| v.checked_add(sizeof_select))
            .ok_or_else(|| TpmError::MalformedResponse("selection entry overflow".to_owned()))?;
    }
    let digest_count = usize::try_from(read_u32_be(resp, pos, "pcrValues.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrValues.count overflow".to_owned()))?;
    if digest_count != expected_indices.len() {
        return Err(TpmError::MalformedResponse(format!(
            "PCR read returned {digest_count} digests, expected {}",
            expected_indices.len()
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrValues offset overflow".to_owned()))?;

    let mut out = BTreeMap::new();
    for &idx in expected_indices {
        let d_len = usize::from(read_u16_be(resp, pos, "pcrDigest.size")?);
        if d_len != 32 {
            return Err(TpmError::MalformedResponse(format!(
                "PCR {idx} digest length {d_len} != 32"
            )));
        }
        pos = pos
            .checked_add(2)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest size overflow".to_owned()))?;
        let d_bytes = read_slice(resp, pos, d_len, "pcrDigest.buffer")?;
        out.insert(u32::from(idx), d_bytes.to_vec());
        pos = pos
            .checked_add(d_len)
            .ok_or_else(|| TpmError::MalformedResponse("pcrDigest advance overflow".to_owned()))?;
    }
    Ok((update_counter, out))
}

fn read_pcrs_chunked(
    transport: &mut dyn TpmTransport,
    indices: &[u8],
) -> Result<BTreeMap<u32, Vec<u8>>, TpmError> {
    for _attempt in 0..3 {
        let mut out = BTreeMap::new();
        let mut expected_counter: Option<u32> = None;
        let mut counter_changed = false;
        for chunk in indices.chunks(MAX_PCR_READ_CHUNK) {
            let cmd = build_pcr_read_cmd(chunk)?;
            let resp = transport.transact(&cmd)?;
            let (counter, values) = parse_pcr_read_values_with_counter(&resp, chunk)?;
            if let Some(prev) = expected_counter {
                if counter != prev {
                    counter_changed = true;
                    break;
                }
            } else {
                expected_counter = Some(counter);
            }
            out.extend(values);
        }
        if !counter_changed {
            return Ok(out);
        }
    }
    Err(TpmError::MalformedResponse(
        "TPM PCR update counter changed mid-read".to_owned(),
    ))
}

fn extract_tpms_attest_pcr_digest(tpms_attest: &[u8]) -> Result<[u8; 32], TpmError> {
    let magic = read_u32_be(tpms_attest, 0, "magic")?;
    if magic != TPM_GENERATED_VALUE {
        return Err(TpmError::MalformedResponse(format!(
            "bad TPMS_ATTEST magic 0x{magic:08x}"
        )));
    }
    let attest_type = read_u16_be(tpms_attest, 4, "type")?;
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(TpmError::MalformedResponse(format!(
            "bad TPMS_ATTEST type 0x{attest_type:04x}"
        )));
    }
    let mut pos = 6usize;
    let qs_len = usize::from(read_u16_be(tpms_attest, pos, "qualifiedSigner.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(qs_len))
        .ok_or_else(|| TpmError::MalformedResponse("qualifiedSigner overflow".to_owned()))?;
    let extra_len = usize::from(read_u16_be(tpms_attest, pos, "extraData.size")?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(extra_len))
        .and_then(|v| v.checked_add(17))
        .and_then(|v| v.checked_add(8))
        .ok_or_else(|| TpmError::MalformedResponse("clock/firmware overflow".to_owned()))?;
    let sel_count = usize::try_from(read_u32_be(tpms_attest, pos, "pcrSelect.count")?)
        .map_err(|_| TpmError::MalformedResponse("pcrSelect.count overflow".to_owned()))?;
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("pcrSelect offset overflow".to_owned()))?;
    for _ in 0..sel_count {
        let sizeof_select = usize::from(
            *read_slice(
                tpms_attest,
                pos.checked_add(2).ok_or_else(|| {
                    TpmError::MalformedResponse("sizeofSelect offset overflow".to_owned())
                })?,
                1,
                "sizeofSelect",
            )?
            .first()
            .ok_or_else(|| TpmError::MalformedResponse("sizeofSelect missing".to_owned()))?,
        );
        pos = pos
            .checked_add(3)
            .and_then(|v| v.checked_add(sizeof_select))
            .ok_or_else(|| TpmError::MalformedResponse("pcrSelect entry overflow".to_owned()))?;
    }
    let digest_len = usize::from(read_u16_be(tpms_attest, pos, "pcrDigest.size")?);
    if digest_len != 32 {
        return Err(TpmError::MalformedResponse(format!(
            "expected 32-byte TPMS_ATTEST pcrDigest, got {digest_len}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("pcrDigest offset overflow".to_owned()))?;
    let digest_slice = read_slice(tpms_attest, pos, 32, "pcrDigest.buffer")?;
    digest_slice
        .try_into()
        .map_err(|_| TpmError::MalformedResponse("pcrDigest length mismatch".to_owned()))
}

fn save_ak_blob_atomic(path: &Path, pub_blob: &[u8], priv_blob: &[u8]) -> Result<(), TpmError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .recursive(true)
            .create(parent)
            .map_err(|e| TpmError::Io(format!("create AK dir {}: {e}", parent.display())))?;
    }
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("AK pub blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("AK priv blob overflow".to_owned()))?;
    let mut encoded = Vec::with_capacity(
        AK_BLOB_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(pub_blob.len())
            .saturating_add(priv_blob.len()),
    );
    encoded.extend_from_slice(AK_BLOB_MAGIC);
    encoded.extend_from_slice(&pub_len.to_be_bytes());
    encoded.extend_from_slice(pub_blob);
    encoded.extend_from_slice(&priv_len.to_be_bytes());
    encoded.extend_from_slice(priv_blob);

    let mut suffix = [0u8; 8];
    SystemRandom::new()
        .fill(&mut suffix)
        .map_err(|e| TpmError::Io(format!("AK tmp suffix RNG: {e}")))?;
    let mut hex_suffix = String::with_capacity(16);
    for b in suffix {
        let _ = write!(hex_suffix, "{b:02x}");
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.{hex_suffix}.tmp", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let mode = Mode::from_raw_mode(0o600);
    let fd = open(
        &tmp_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode,
    )
    .map_err(|e| TpmError::Io(format!("create AK tmp: {e}")))?;
    let _ = fchmod(&fd, mode);
    let mut f = File::from(fd);
    if let Err(err) = f.write_all(&encoded).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(TpmError::Io(format!("write AK tmp: {err}")));
    }
    drop(f);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(TpmError::Io(format!("rename AK blob: {err}")));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_fd) = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    {
        let _ = File::from(dir_fd).sync_all();
    }
    Ok(())
}

fn load_ak_blob_if_present(path: &Path) -> Result<Option<AkKeyBlobs>, TpmError> {
    match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => read_ak_blob_fd(fd, path).map(Some),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(err) => Err(TpmError::Io(format!(
            "open AK blob {}: {err}",
            path.display()
        ))),
    }
}

#[cfg(test)]
fn load_ak_blob(path: &Path) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| TpmError::Io(format!("open AK blob {}: {e}", path.display())))?;
    read_ak_blob_fd(fd, path)
}

fn read_ak_blob_fd(fd: rustix::fd::OwnedFd, path: &Path) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let st =
        fstat(&fd).map_err(|e| TpmError::Io(format!("fstat AK blob {}: {e}", path.display())))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(TpmError::Io(format!(
            "refused non-regular AK blob {}",
            path.display()
        )));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(TpmError::Io(format!(
            "refused overly permissive AK blob {} mode {:o}",
            path.display(),
            st.st_mode & 0o777
        )));
    }
    if st.st_uid != rustix::process::geteuid().as_raw() {
        return Err(TpmError::Io(format!(
            "refused AK blob {} not owned by effective uid",
            path.display()
        )));
    }
    let max_u64 = u64::try_from(MAX_AK_BLOB_BYTES).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return Err(TpmError::MalformedResponse(format!(
            "AK blob {} exceeds {MAX_AK_BLOB_BYTES} bytes",
            path.display()
        )));
    }
    let mut file = File::from(fd);
    let mut raw = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| TpmError::Io(format!("read AK blob {}: {e}", path.display())))?;
    if raw.len() > MAX_AK_BLOB_BYTES {
        return Err(TpmError::MalformedResponse(format!(
            "AK blob {} exceeded {MAX_AK_BLOB_BYTES} bytes",
            path.display()
        )));
    }
    let magic = read_slice(&raw, 0, AK_BLOB_MAGIC.len(), "AK blob magic")?;
    if magic != AK_BLOB_MAGIC {
        return Err(TpmError::MalformedResponse(
            "invalid AK blob magic".to_owned(),
        ));
    }
    let mut pos = AK_BLOB_MAGIC.len();
    let pub_len = usize::from(read_u16_be(&raw, pos, "AK pub len")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("AK pub offset overflow".to_owned()))?;
    let pub_blob = read_slice(&raw, pos, pub_len, "AK pub blob")?.to_vec();
    pos = pos
        .checked_add(pub_len)
        .ok_or_else(|| TpmError::MalformedResponse("AK priv offset overflow".to_owned()))?;
    let priv_len = usize::from(read_u16_be(&raw, pos, "AK priv len")?);
    pos = pos
        .checked_add(2)
        .ok_or_else(|| TpmError::MalformedResponse("AK priv data overflow".to_owned()))?;
    let end = pos
        .checked_add(priv_len)
        .ok_or_else(|| TpmError::MalformedResponse("AK blob end overflow".to_owned()))?;
    if end != raw.len() {
        return Err(TpmError::MalformedResponse(
            "AK blob length mismatch".to_owned(),
        ));
    }
    let priv_blob = read_slice(&raw, pos, priv_len, "AK priv blob")?.to_vec();
    Ok((pub_blob, priv_blob))
}

/// Builds a TPM 2.0 spec-compliant `TPMS_ATTEST` quote payload for tests and mock attestation.
pub fn build_tpms_attest_quote(
    extra_data: &[u8],
    pcr_indices: &[u8],
    pcr_digest: &[u8; 32],
) -> Result<Vec<u8>, TpmError> {
    let extra_len = u16::try_from(extra_data.len())
        .map_err(|_| TpmError::MalformedResponse("extraData exceeds u16".to_owned()))?;
    let qs_digest = digest::digest(&digest::SHA256, b"ibitus-mock-ak-qualified-signer");
    let mut out = Vec::with_capacity(130usize.saturating_add(extra_data.len()));
    out.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
    out.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
    // qualifiedSigner: 34-byte SHA-256 TPM2B_NAME matching real TPM 2.0 firmware.
    out.extend_from_slice(&34u16.to_be_bytes());
    out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    out.extend_from_slice(qs_digest.as_ref());
    // extraData: TPM2B_DATA qualifying value
    out.extend_from_slice(&extra_len.to_be_bytes());
    out.extend_from_slice(extra_data);
    // clockInfo: clock(8) + resetCount(4) + restartCount(4) + safe(1) = 17 bytes
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(1);
    // firmwareVersion: 8 bytes
    out.extend_from_slice(&1u64.to_be_bytes());
    // TPMS_QUOTE_INFO.pcrSelect
    push_pcr_selection_list(&mut out, pcr_indices)?;
    // TPMS_QUOTE_INFO.pcrDigest
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(pcr_digest);
    Ok(out)
}

/// Offline verifier validating an attestation quote's AK fingerprint, ECDSA P-256 signature,
/// `TPMS_ATTEST` magic/type, `qualifiedSigner`, replay nonce, `TPMS_CLOCK_INFO.safe`, PCR mask,
/// trailing bytes, SHA-256 `pcrDigest`, and optional pinned PCRs.
pub fn verify_attestation_quote(
    quote: &AttestationQuote,
    expected_nonce: &[u8],
    expected_pcr_mask: u32,
    expected_pcrs: Option<&BTreeMap<u32, Vec<u8>>>,
) -> Result<VerifiedQuote, QuoteVerifyError> {
    verify_attestation_quote_with_pins(
        quote,
        expected_nonce,
        expected_pcr_mask,
        expected_pcrs,
        None,
        None,
    )
}

/// Offline verifier extending [`verify_attestation_quote`] with optional trusted AK key-ID and
/// `qualifiedSigner` pinning.
pub fn verify_attestation_quote_with_pins(
    quote: &AttestationQuote,
    expected_nonce: &[u8],
    expected_pcr_mask: u32,
    expected_pcrs: Option<&BTreeMap<u32, Vec<u8>>>,
    trusted_ak_key_ids: Option<&[&str]>,
    expected_qualified_signer: Option<&[u8]>,
) -> Result<VerifiedQuote, QuoteVerifyError> {
    let ak_public_der = quote.ak_public_der.as_slice();
    let ak_key_id = quote.ak_key_id.as_str();
    let tpms_attest = quote.tpms_attest.as_slice();
    let signature = quote.signature.as_slice();
    let signature_algorithm = quote.signature_algorithm.as_str();
    let pcr_values = &quote.pcr_values;
    validate_attestation_nonce(expected_nonce)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;
    validate_pcr_mask(expected_pcr_mask)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;

    if quote.pcr_mask != expected_pcr_mask {
        return Err(QuoteVerifyError::PcrMaskMismatch {
            expected: expected_pcr_mask,
            actual: quote.pcr_mask,
        });
    }

    if signature_algorithm != ATTESTATION_SIG_ALG {
        return Err(QuoteVerifyError::UnsupportedAlgorithm(
            signature_algorithm.to_owned(),
        ));
    }
    if ak_public_der.len() != 91
        || ak_public_der.get(..P256_SPKI_PREFIX.len()) != Some(&P256_SPKI_PREFIX)
        || ak_public_der.get(P256_SPKI_PREFIX.len()).copied() != Some(0x04)
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "expected 91-byte uncompressed NIST P-256 SPKI DER".to_owned(),
        ));
    }
    let expected_key_id = compute_ak_key_id(ak_public_der);
    if !ak_key_id.eq_ignore_ascii_case(&expected_key_id) {
        return Err(QuoteVerifyError::InvalidAttestationKey(format!(
            "ak_key_id mismatch (expected {expected_key_id}, got {ak_key_id})"
        )));
    }
    if let Some(trusted) = trusted_ak_key_ids
        && (trusted.is_empty()
            || !trusted
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&expected_key_id)))
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "ak_key_id is not in trusted AK allowlist".to_owned(),
        ));
    }
    let sec1_point = ak_public_der
        .get(P256_SPKI_PREFIX.len()..)
        .ok_or_else(|| QuoteVerifyError::InvalidAttestationKey("missing SEC1 point".to_owned()))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, sec1_point)
        .verify(tpms_attest, signature)
        .map_err(|_| QuoteVerifyError::InvalidSignature)?;

    let magic = read_u32_be(tpms_attest, 0, "magic")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if magic != TPM_GENERATED_VALUE {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "bad magic 0x{magic:08x} (expected 0x{TPM_GENERATED_VALUE:08x})"
        )));
    }
    let attest_type = read_u16_be(tpms_attest, 4, "type")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "bad attest type 0x{attest_type:04x} (expected 0x{TPM_ST_ATTEST_QUOTE:04x})"
        )));
    }

    let mut pos = 6usize;
    let qs_len = usize::from(
        read_u16_be(tpms_attest, pos, "qualifiedSigner.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    if !(4..=68).contains(&qs_len) {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "qualifiedSigner length {qs_len} outside 4..=68"
        )));
    }
    let qs_start = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("qualifiedSigner overflow".to_owned()))?;
    let qualified_signer = read_slice(tpms_attest, qs_start, qs_len, "qualifiedSigner")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if let Some(exp_qs) = expected_qualified_signer
        && qualified_signer != exp_qs
    {
        return Err(QuoteVerifyError::InvalidAttestationKey(
            "TPMS_ATTEST qualifiedSigner mismatch".to_owned(),
        ));
    }
    pos = qs_start
        .checked_add(qs_len)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("qualifiedSigner overflow".to_owned()))?;

    let extra_len = usize::from(
        read_u16_be(tpms_attest, pos, "extraData.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    pos = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("extraData offset overflow".to_owned()))?;
    let extra_data = read_slice(tpms_attest, pos, extra_len, "extraData")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if extra_data != expected_nonce {
        return Err(QuoteVerifyError::NonceMismatch);
    }
    let clock_pos = pos
        .checked_add(extra_len)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock offset overflow".to_owned()))?;
    let clock_safe = *read_slice(
        tpms_attest,
        clock_pos
            .checked_add(16)
            .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock safe overflow".to_owned()))?,
        1,
        "TPMS_CLOCK_INFO.safe",
    )
    .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?
    .first()
    .ok_or_else(|| QuoteVerifyError::MalformedAttest("TPMS_CLOCK_INFO.safe missing".to_owned()))?;
    if clock_safe != 1 {
        return Err(QuoteVerifyError::MalformedAttest(
            "TPMS_CLOCK_INFO.safe must be 1 (clock unsafe)".to_owned(),
        ));
    }
    pos = clock_pos
        .checked_add(17) // TPMS_CLOCK_INFO
        .and_then(|v| v.checked_add(8)) // firmwareVersion
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("clock/firmware overflow".to_owned()))?;

    let sel_count = read_u32_be(tpms_attest, pos, "pcrSelect.count")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if sel_count != 1 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected exactly 1 PCR selection bank, got {sel_count}"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrSelect offset overflow".to_owned()))?;
    let sel_alg = read_u16_be(tpms_attest, pos, "pcrSelect.hash")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    if sel_alg != TPM_ALG_SHA256 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected SHA-256 PCR bank, got 0x{sel_alg:04x}"
        )));
    }
    let sizeof_select = usize::from(
        *read_slice(
            tpms_attest,
            pos.checked_add(2).ok_or_else(|| {
                QuoteVerifyError::MalformedAttest("sizeofSelect offset overflow".to_owned())
            })?,
            1,
            "pcrSelect.sizeofSelect",
        )
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?
        .first()
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("sizeofSelect missing".to_owned()))?,
    );
    if sizeof_select != 3 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected sizeofSelect=3, got {sizeof_select}"
        )));
    }
    let bitmap = read_slice(
        tpms_attest,
        pos.checked_add(3).ok_or_else(|| {
            QuoteVerifyError::MalformedAttest("bitmap offset overflow".to_owned())
        })?,
        3,
        "pcrSelect.pcrSelect",
    )
    .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    let actual_mask = u32::from(bitmap.first().copied().unwrap_or(0))
        | (u32::from(bitmap.get(1).copied().unwrap_or(0)) << 8)
        | (u32::from(bitmap.get(2).copied().unwrap_or(0)) << 16);
    if actual_mask != expected_pcr_mask {
        return Err(QuoteVerifyError::PcrMaskMismatch {
            expected: expected_pcr_mask,
            actual: actual_mask,
        });
    }
    pos = pos
        .checked_add(6)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest offset overflow".to_owned()))?;

    let digest_len = usize::from(
        read_u16_be(tpms_attest, pos, "pcrDigest.size")
            .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?,
    );
    if digest_len != 32 {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "expected 32-byte pcrDigest, got {digest_len}"
        )));
    }
    pos = pos
        .checked_add(2)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest data overflow".to_owned()))?;
    let end = pos
        .checked_add(32)
        .ok_or_else(|| QuoteVerifyError::MalformedAttest("pcrDigest end overflow".to_owned()))?;
    if end != tpms_attest.len() {
        return Err(QuoteVerifyError::MalformedAttest(format!(
            "unexpected trailing bytes in TPMS_ATTEST ({} vs expected {end})",
            tpms_attest.len()
        )));
    }
    let pcr_digest_slice = read_slice(tpms_attest, pos, 32, "pcrDigest.buffer")
        .map_err(|e| QuoteVerifyError::MalformedAttest(e.to_string()))?;
    let pcr_digest: [u8; 32] = pcr_digest_slice
        .try_into()
        .map_err(|_| QuoteVerifyError::MalformedAttest("pcrDigest length mismatch".to_owned()))?;

    let expected_indices = pcr_mask_to_indices(expected_pcr_mask)
        .map_err(|e| QuoteVerifyError::InvalidParameter(e.to_string()))?;
    if pcr_values.len() != expected_indices.len() {
        return Err(QuoteVerifyError::PcrMismatch(format!(
            "received {} PCR values, expected {}",
            pcr_values.len(),
            expected_indices.len()
        )));
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    for idx in expected_indices {
        let key = u32::from(idx);
        let val = pcr_values
            .get(&key)
            .ok_or_else(|| QuoteVerifyError::PcrMismatch(format!("missing PCR {idx}")))?;
        if val.len() != 32 {
            return Err(QuoteVerifyError::PcrMismatch(format!(
                "PCR {idx} length {} != 32",
                val.len()
            )));
        }
        ctx.update(val);
    }
    let computed = ctx.finish();
    if computed.as_ref() != pcr_digest {
        return Err(QuoteVerifyError::PcrMismatch(
            "computed SHA-256 over PCR values does not match TPMS_ATTEST pcrDigest".to_owned(),
        ));
    }

    if let Some(pinned) = expected_pcrs {
        for (idx, exp_val) in pinned {
            let actual = pcr_values.get(idx).ok_or_else(|| {
                QuoteVerifyError::PcrMismatch(format!("expected PCR {idx} absent"))
            })?;
            if actual != exp_val {
                return Err(QuoteVerifyError::PcrMismatch(format!(
                    "PCR {idx} value differs from expected digest"
                )));
            }
        }
    }

    Ok(VerifiedQuote {
        ak_key_id: expected_key_id,
        pcr_mask: actual_mask,
        nonce: expected_nonce.to_vec(),
        pcr_digest,
        pcr_values: pcr_values.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum UnsealTamper {
        None,
        FlipHmac,
        FlipCiphertext,
        FlipAttrs,
        FlipCreateHmac,
        FlipCreateAttrs,
        FlipCreateParams,
    }

    type SealedEntry = (Vec<u8>, Vec<u8>, Vec<u8>);

    struct InMemoryTpmRmTransport {
        pcr_values: HashMap<u8, [u8; 32]>,
        next_handle: u32,
        live_handles: HashMap<u32, String>,
        sealed_store: HashMap<u32, SealedEntry>,
        session_digests: HashMap<u32, Vec<u8>>,
        session_keys: HashMap<u32, (Zeroizing<[u8; 32]>, Vec<u8>)>,
        srk_priv: agreement::PrivateKey,
        srk_pub_x: [u8; 32],
        srk_pub_y: [u8; 32],
        last_object_attrs: Option<u32>,
        flushed_handles: Vec<u32>,
        transact_calls: usize,
        last_create_cmd: Vec<u8>,
        last_unseal_resp: Vec<u8>,
        tamper: UnsealTamper,
    }

    impl InMemoryTpmRmTransport {
        fn new(seed: u8) -> Self {
            let mut pcr_values = HashMap::new();
            for pcr in [7u8, 11u8, 12u8] {
                pcr_values.insert(pcr, [pcr.wrapping_add(seed); 32]);
            }
            let srk_priv = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let srk_pub = srk_priv.compute_public_key().unwrap();
            let srk_bytes = srk_pub.as_ref();
            let srk_pub_x: [u8; 32] = srk_bytes[1..33].try_into().unwrap();
            let srk_pub_y: [u8; 32] = srk_bytes[33..65].try_into().unwrap();
            Self {
                pcr_values,
                next_handle: 0x8000_0001,
                live_handles: HashMap::new(),
                sealed_store: HashMap::new(),
                session_digests: HashMap::new(),
                session_keys: HashMap::new(),
                srk_priv,
                srk_pub_x,
                srk_pub_y,
                last_object_attrs: None,
                flushed_handles: Vec::new(),
                transact_calls: 0,
                last_create_cmd: Vec::new(),
                last_unseal_resp: Vec::new(),
                tamper: UnsealTamper::None,
            }
        }

        fn build_srk_public(&self) -> Vec<u8> {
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
            public
        }

        fn alloc_handle(&mut self, kind: &str) -> u32 {
            let h = self.next_handle;
            self.next_handle += 1;
            self.live_handles.insert(h, kind.to_owned());
            h
        }

        fn pcr_digest_for(&self, pcrs: &[u8]) -> [u8; 32] {
            let mut ctx = digest::Context::new(&digest::SHA256);
            for pcr in pcrs {
                ctx.update(self.pcr_values.get(pcr).unwrap_or(&[0u8; 32]));
            }
            ctx.finish().as_ref().try_into().unwrap()
        }

        fn resp_error(rc: u32) -> Zeroizing<Vec<u8>> {
            let mut out = vec![0x80, 0x01, 0, 0, 0, 10];
            out.extend_from_slice(&rc.to_be_bytes());
            Zeroizing::new(out)
        }
    }

    impl TpmTransport for InMemoryTpmRmTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
            self.transact_calls += 1;
            let cc = read_u32_be(cmd, 6, "cc").unwrap();
            match cc {
                TPM_CC_PCR_READ => {
                    let bitmap = &cmd[17..20];
                    let mut selected = Vec::new();
                    for idx in 0u8..24 {
                        if (bitmap[(idx / 8) as usize] & (1u8 << (idx % 8))) != 0 {
                            selected.push(idx);
                        }
                    }
                    let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&1u32.to_be_bytes());
                    out.extend_from_slice(&cmd[10..20]);
                    out.extend_from_slice(&(selected.len() as u32).to_be_bytes());
                    for pcr in selected {
                        out.extend_from_slice(&32u16.to_be_bytes());
                        out.extend_from_slice(self.pcr_values.get(&pcr).unwrap_or(&[0u8; 32]));
                    }
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_START_AUTH_SESSION => {
                    let tpm_key = read_u32_be(cmd, 10, "tpm_key").unwrap();
                    let h = self.alloc_handle("session");
                    self.session_digests.insert(h, Vec::new());
                    if tpm_key == TPM_RH_NULL {
                        let mut out = vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0];
                        out.extend_from_slice(&h.to_be_bytes());
                        return Ok(Zeroizing::new(out));
                    }
                    let mut off = 18usize;
                    let nonce_caller = read_tpm2b(cmd, &mut off, "nonceCaller").unwrap().to_vec();
                    let enc_salt = read_tpm2b(cmd, &mut off, "encSalt").unwrap();
                    let mut eoff = 0usize;
                    let eph_x = read_tpm2b(enc_salt, &mut eoff, "eph_x").unwrap();
                    let eph_y = read_tpm2b(enc_salt, &mut eoff, "eph_y").unwrap();
                    let mut peer = Vec::with_capacity(65);
                    peer.push(0x04);
                    peer.extend_from_slice(eph_x);
                    peer.extend_from_slice(eph_y);
                    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer);
                    let salt = agreement::agree(
                        &self.srk_priv,
                        &peer_pub,
                        TpmError::Io("ecdh".into()),
                        |z_x| {
                            let mut ctx = digest::Context::new(&digest::SHA256);
                            ctx.update(&1u32.to_be_bytes());
                            ctx.update(z_x);
                            ctx.update(b"SECRET\0");
                            ctx.update(eph_x);
                            ctx.update(&self.srk_pub_x);
                            let arr: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                            Ok(Zeroizing::new(arr))
                        },
                    )
                    .unwrap();
                    let rng = SystemRandom::new();
                    let nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .unwrap()
                        .expose();
                    let sk =
                        kdfa_sha256(salt.as_slice(), b"ATH\0", &nonce_tpm, &nonce_caller).unwrap();
                    self.session_keys.insert(h, (sk, nonce_tpm.to_vec()));
                    let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    out.extend_from_slice(&(nonce_tpm.len() as u16).to_be_bytes());
                    out.extend_from_slice(&nonce_tpm);
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_POLICY_PCR => {
                    let h = read_u32_be(cmd, 10, "session").unwrap();
                    if !self.live_handles.contains_key(&h) {
                        return Ok(Self::resp_error(0x0000_008B));
                    }
                    let d_len = usize::from(read_u16_be(cmd, 14, "dlen").unwrap());
                    let bitmap_off = 16 + d_len + 7;
                    let bitmap = &cmd[bitmap_off..bitmap_off + 3];
                    let mut selected = Vec::new();
                    for idx in 0u8..24 {
                        if (bitmap[(idx / 8) as usize] & (1u8 << (idx % 8))) != 0 {
                            selected.push(idx);
                        }
                    }
                    let actual_digest = self.pcr_digest_for(&selected);
                    if d_len > 0 && &cmd[16..16 + d_len] != actual_digest.as_slice() {
                        return Ok(Self::resp_error(0x0000_099D));
                    }
                    let mut pctx = digest::Context::new(&digest::SHA256);
                    pctx.update(b"policy-pcr|");
                    pctx.update(&actual_digest);
                    self.session_digests
                        .insert(h, pctx.finish().as_ref().to_vec());
                    Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
                }
                TPM_CC_POLICY_GET_DIGEST => {
                    let h = read_u32_be(cmd, 10, "session").unwrap();
                    let d = self.session_digests.get(&h).cloned().unwrap_or_default();
                    let mut out = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&(d.len() as u16).to_be_bytes());
                    out.extend_from_slice(&d);
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_CREATE_PRIMARY => {
                    let h = self.alloc_handle("srk");
                    let public = self.build_srk_public();
                    let mut params = Vec::new();
                    params.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    params.extend_from_slice(&public);
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_CREATE => {
                    self.last_create_cmd = cmd.to_vec();
                    let srk = read_u32_be(cmd, 10, "srk").unwrap();
                    if self.live_handles.get(&srk).map(String::as_str) != Some("srk") {
                        return Ok(Self::resp_error(0x0000_008B));
                    }
                    let auth_size =
                        usize::try_from(read_u32_be(cmd, 14, "auth_size").unwrap()).unwrap();
                    let sess = read_u32_be(cmd, 18, "sess").unwrap();
                    let params = &cmd[18 + auth_size..];

                    let (secret, public, resp_auth_opt) = if sess == TPM_RH_PW {
                        let sens_len = usize::from(read_u16_be(params, 0, "sens_len").unwrap());
                        let data_len = usize::from(read_u16_be(params, 4, "data_len").unwrap());
                        let secret = params[6..6 + data_len].to_vec();
                        let pub_off = 2 + sens_len;
                        let pub_len = usize::from(read_u16_be(params, pub_off, "pub_len").unwrap());
                        let public = params[pub_off + 2..pub_off + 2 + pub_len].to_vec();
                        (secret, public, None)
                    } else {
                        let Some((session_key, old_nonce_tpm)) = self.session_keys.get(&sess)
                        else {
                            return Ok(Self::resp_error(0x0000_098E));
                        };
                        let mut aoff = 22usize;
                        let nonce_caller =
                            read_tpm2b(cmd, &mut aoff, "nonceCaller").unwrap().to_vec();
                        let attrs = cmd[aoff];
                        aoff += 1;
                        let got_hmac = read_tpm2b(cmd, &mut aoff, "cmdHmac").unwrap();
                        assert_eq!(attrs & TPMA_SESSION_DECRYPT, TPMA_SESSION_DECRYPT);

                        let srk_pub = self.build_srk_public();
                        let mut srk_name = vec![0x00, 0x0B];
                        srk_name
                            .extend_from_slice(digest::digest(&digest::SHA256, &srk_pub).as_ref());
                        let mut cp_ctx = digest::Context::new(&digest::SHA256);
                        cp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
                        cp_ctx.update(&srk_name);
                        cp_ctx.update(params);
                        let cp_hash: [u8; 32] = cp_ctx.finish().as_ref().try_into().unwrap();
                        let want_hmac = compute_session_hmac(
                            session_key.as_slice(),
                            &cp_hash,
                            &nonce_caller,
                            old_nonce_tpm,
                            attrs,
                        )
                        .unwrap();
                        assert_eq!(got_hmac, want_hmac.as_slice());

                        let sens_len = usize::from(read_u16_be(params, 0, "sens_len").unwrap());
                        let mut sens_body = params[2..2 + sens_len].to_vec();
                        let key_iv = kdfa_sha256(
                            session_key.as_slice(),
                            b"CFB\0",
                            &nonce_caller,
                            old_nonce_tpm,
                        )
                        .unwrap();
                        let iv_bytes: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                        let unbound = UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap();
                        let dec = DecryptingKey::cfb128(unbound).unwrap();
                        dec.decrypt(
                            &mut sens_body,
                            DecryptionContext::Iv128(FixedLength::from(&iv_bytes)),
                        )
                        .unwrap();
                        let data_len = usize::from(read_u16_be(&sens_body, 2, "data_len").unwrap());
                        let secret = sens_body[4..4 + data_len].to_vec();
                        let pub_off = 2 + sens_len;
                        let pub_len = usize::from(read_u16_be(params, pub_off, "pub_len").unwrap());
                        let public = params[pub_off + 2..pub_off + 2 + pub_len].to_vec();
                        (
                            secret,
                            public,
                            Some((session_key.clone(), nonce_caller, attrs)),
                        )
                    };

                    let attrs = read_u32_be(&public, 4, "attrs").unwrap();
                    self.last_object_attrs = Some(attrs);
                    let pol_len = usize::from(read_u16_be(&public, 8, "pol_len").unwrap());
                    let policy = public[10..10 + pol_len].to_vec();
                    let mut priv_b = Vec::new();
                    priv_b.extend_from_slice(&(policy.len() as u16).to_be_bytes());
                    priv_b.extend_from_slice(&policy);
                    priv_b.extend_from_slice(&secret);
                    let mut resp_params = Vec::new();
                    resp_params.extend_from_slice(&(priv_b.len() as u16).to_be_bytes());
                    resp_params.extend_from_slice(&priv_b);
                    resp_params.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    resp_params.extend_from_slice(&public);
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&(resp_params.len() as u32).to_be_bytes());
                    if let Some((session_key, nonce_caller, sess_attrs)) = resp_auth_opt {
                        let rng = SystemRandom::new();
                        let resp_nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                            .unwrap()
                            .expose();
                        let mut rp_ctx = digest::Context::new(&digest::SHA256);
                        rp_ctx.update(&0u32.to_be_bytes());
                        rp_ctx.update(&TPM_CC_CREATE.to_be_bytes());
                        rp_ctx.update(&resp_params);
                        let rp_hash: [u8; 32] = rp_ctx.finish().as_ref().try_into().unwrap();
                        let mut resp_hmac = compute_session_hmac(
                            session_key.as_slice(),
                            &rp_hash,
                            &resp_nonce_tpm,
                            &nonce_caller,
                            sess_attrs,
                        )
                        .unwrap();
                        let mut resp_attrs = sess_attrs;
                        match self.tamper {
                            UnsealTamper::FlipCreateHmac => resp_hmac[0] ^= 0x01,
                            UnsealTamper::FlipCreateAttrs => resp_attrs ^= 0x01,
                            UnsealTamper::FlipCreateParams => {
                                if let Some(b) = resp_params.get_mut(2) {
                                    *b ^= 0x01;
                                }
                            }
                            _ => {}
                        }
                        out.extend_from_slice(&resp_params);
                        out.extend_from_slice(&(resp_nonce_tpm.len() as u16).to_be_bytes());
                        out.extend_from_slice(&resp_nonce_tpm);
                        out.push(resp_attrs);
                        out.extend_from_slice(&(resp_hmac.len() as u16).to_be_bytes());
                        out.extend_from_slice(&resp_hmac);
                    } else {
                        out.extend_from_slice(&resp_params);
                    }
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_LOAD => {
                    let srk = read_u32_be(cmd, 10, "srk").unwrap();
                    if self.live_handles.get(&srk).map(String::as_str) != Some("srk") {
                        return Ok(Self::resp_error(0x0000_008B));
                    }
                    let priv_len = usize::from(read_u16_be(cmd, 27, "priv_len").unwrap());
                    let priv_b = &cmd[29..29 + priv_len];
                    let pol_len = usize::from(read_u16_be(priv_b, 0, "pol_len").unwrap());
                    let policy = priv_b[2..2 + pol_len].to_vec();
                    let secret = priv_b[2 + pol_len..].to_vec();
                    let mut name_ctx = digest::Context::new(&digest::SHA256);
                    name_ctx.update(priv_b);
                    let mut item_name = vec![0x00, 0x0B];
                    item_name.extend_from_slice(name_ctx.finish().as_ref());
                    let h = self.alloc_handle("item");
                    self.sealed_store
                        .insert(h, (policy, secret, item_name.clone()));
                    let mut params = Vec::new();
                    params.extend_from_slice(&(item_name.len() as u16).to_be_bytes());
                    params.extend_from_slice(&item_name);
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_UNSEAL => {
                    let item = read_u32_be(cmd, 10, "item").unwrap();
                    let sess = read_u32_be(cmd, 18, "sess").unwrap();
                    let Some((policy, secret, item_name)) = self.sealed_store.get(&item) else {
                        return Ok(Self::resp_error(0x0000_008B));
                    };
                    if !policy.is_empty() {
                        let actual = self.session_digests.get(&sess).cloned().unwrap_or_default();
                        if &actual != policy {
                            return Ok(Self::resp_error(0x0000_099D));
                        }
                    }
                    let Some((session_key, old_nonce_tpm)) = self.session_keys.get(&sess) else {
                        return Ok(Self::resp_error(0x0000_098E));
                    };
                    let mut aoff = 22usize;
                    let nonce_caller = read_tpm2b(cmd, &mut aoff, "nonceCaller").unwrap();
                    let attrs = cmd[aoff];
                    aoff += 1;
                    let got_hmac = read_tpm2b(cmd, &mut aoff, "cmdHmac").unwrap();
                    let cp_hash = compute_unseal_cp_hash(item_name).unwrap();
                    let want_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &cp_hash,
                        nonce_caller,
                        old_nonce_tpm,
                        attrs,
                    )
                    .unwrap();
                    assert_eq!(got_hmac, want_hmac.as_slice());

                    let rng = SystemRandom::new();
                    let resp_nonce_tpm = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .unwrap()
                        .expose();
                    let key_iv = kdfa_sha256(
                        session_key.as_slice(),
                        b"CFB\0",
                        &resp_nonce_tpm,
                        nonce_caller,
                    )
                    .unwrap();
                    let iv_bytes: [u8; IV_LEN_128_BIT] = key_iv[16..32].try_into().unwrap();
                    let unbound = UnboundCipherKey::new(&AES_128, &key_iv[0..16]).unwrap();
                    let enc = aws_lc_rs::cipher::EncryptingKey::cfb128(unbound).unwrap();
                    let mut ciphertext = secret.clone();
                    enc.less_safe_encrypt(
                        &mut ciphertext,
                        aws_lc_rs::cipher::EncryptionContext::Iv128(FixedLength::from(&iv_bytes)),
                    )
                    .unwrap();

                    let mut enc_params = Vec::new();
                    enc_params.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
                    enc_params.extend_from_slice(&ciphertext);
                    let mut rp_ctx = digest::Context::new(&digest::SHA256);
                    rp_ctx.update(&0u32.to_be_bytes());
                    rp_ctx.update(&TPM_CC_UNSEAL.to_be_bytes());
                    rp_ctx.update(&enc_params);
                    let rp_hash: [u8; 32] = rp_ctx.finish().as_ref().try_into().unwrap();
                    let mut resp_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &rp_hash,
                        &resp_nonce_tpm,
                        nonce_caller,
                        attrs,
                    )
                    .unwrap();
                    let mut resp_attrs = attrs;
                    match self.tamper {
                        UnsealTamper::None => {}
                        UnsealTamper::FlipHmac => resp_hmac[0] ^= 0x01,
                        UnsealTamper::FlipCiphertext => {
                            if let Some(b) = enc_params.get_mut(2) {
                                *b ^= 0x01;
                            }
                        }
                        UnsealTamper::FlipAttrs => resp_attrs ^= 0x01,
                        UnsealTamper::FlipCreateHmac
                        | UnsealTamper::FlipCreateAttrs
                        | UnsealTamper::FlipCreateParams => {}
                    }

                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&(enc_params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&enc_params);
                    out.extend_from_slice(&(resp_nonce_tpm.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp_nonce_tpm);
                    out.push(resp_attrs);
                    out.extend_from_slice(&(resp_hmac.len() as u16).to_be_bytes());
                    out.extend_from_slice(&resp_hmac);
                    write_cmd_len(&mut out).unwrap();
                    self.last_unseal_resp = out.clone();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let h = read_u32_be(cmd, 10, "flush").unwrap();
                    self.live_handles.remove(&h);
                    self.sealed_store.remove(&h);
                    self.session_digests.remove(&h);
                    self.session_keys.remove(&h);
                    self.flushed_handles.push(h);
                    Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
                }
                _ => Ok(Self::resp_error(0x0000_0143)),
            }
        }
    }

    #[test]
    fn single_fd_pcr_bound_seal_and_unseal_enforce_policy_and_flush_handles() {
        let dev = LinuxTpmrmDevice::new("/dev/tpmrm0");
        assert_eq!(dev.pcr_indices, vec![7, 11, 12]);
        let mut rm = InMemoryTpmRmTransport::new(0x10);
        let secret = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .unwrap()
            .expose();

        let sealed = dev.seal_secret_with_transport(&mut rm, &secret).unwrap();
        assert_eq!(&sealed[..8], SEALED_BLOB_V2_MAGIC);
        assert!(
            !rm.last_create_cmd
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "plaintext secret must never appear on TPM bus during TPM2_Create"
        );
        // Must clear userWithAuth (0x40) and set adminWithPolicy (0x80) => 0x92.
        assert_eq!(rm.last_object_attrs, Some(0x0000_0092));
        assert!(
            rm.live_handles.is_empty(),
            "all seal handles must be flushed"
        );

        // Tampering TPM2_Create response HMAC, attrs, or params must fail closed.
        for mode in [
            UnsealTamper::FlipCreateHmac,
            UnsealTamper::FlipCreateAttrs,
            UnsealTamper::FlipCreateParams,
        ] {
            rm.tamper = mode;
            assert!(matches!(
                dev.seal_secret_with_transport(&mut rm, &secret),
                Err(TpmError::MalformedResponse(_))
            ));
            assert!(rm.live_handles.is_empty());
        }
        rm.tamper = UnsealTamper::None;

        let unsealed = dev.unseal_secret_with_transport(&mut rm, &sealed).unwrap();
        assert_eq!(&*unsealed, &secret);
        assert!(
            !rm.last_unseal_resp
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "plaintext secret must never appear on TPM bus during TPM2_Unseal"
        );
        assert!(
            rm.live_handles.is_empty(),
            "all unseal handles must be flushed"
        );

        // Tampering HMAC, ciphertext, or response session attributes must fail closed.
        for mode in [
            UnsealTamper::FlipHmac,
            UnsealTamper::FlipCiphertext,
            UnsealTamper::FlipAttrs,
        ] {
            rm.tamper = mode;
            assert!(matches!(
                dev.unseal_secret_with_transport(&mut rm, &sealed),
                Err(TpmError::MalformedResponse(_))
            ));
            assert!(rm.live_handles.is_empty());
        }
        rm.tamper = UnsealTamper::None;

        // Empty-PCR IBTPMv1 blob uses salted TPM_SE_HMAC encrypted session when PCR policy is empty.
        let no_pcr_dev = LinuxTpmrmDevice::new("/dev/tpmrm0").with_pcr_indices(Vec::new());
        let v1_sealed = no_pcr_dev
            .seal_secret_with_transport(&mut rm, &secret)
            .unwrap();
        assert_eq!(&v1_sealed[..8], SEALED_BLOB_MAGIC);
        let v1_unsealed = no_pcr_dev
            .unseal_secret_with_transport(&mut rm, &v1_sealed)
            .unwrap();
        assert_eq!(&*v1_unsealed, &secret);
        assert!(
            !rm.last_unseal_resp
                .windows(secret.len())
                .any(|w| w == secret.as_slice())
        );

        // Changing PCR 7 must fail unsealing with TPM_RC_POLICY_FAIL (0x099D).
        rm.pcr_values.insert(7, [0xEEu8; 32]);
        assert_eq!(
            dev.unseal_secret_with_transport(&mut rm, &sealed),
            Err(TpmError::ResponseCode(0x0000_099D))
        );

        // Downgrading to unauthenticated IBTPMv1 blob must fail closed when PCRs are configured.
        let v1_blob = encode_sealed_blob(b"pub", b"priv").unwrap();
        assert!(matches!(
            dev.unseal_secret_with_transport(&mut rm, &v1_blob),
            Err(TpmError::MalformedResponse(_))
        ));
    }

    #[test]
    fn file_transport_rejects_non_char_devices_and_reassembles_short_reads() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("not-tpm");
        fs::write(&regular, b"x").unwrap();
        assert!(FileTransport::open(&regular).is_err());

        let sym = dir.path().join("sym-tpm");
        std::os::unix::fs::symlink(&regular, &sym).unwrap();
        assert!(FileTransport::open(&sym).is_err());

        assert!(FileTransport::open(dir.path()).is_err());

        let fifo = dir.path().join("fifo-tpm");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(FileTransport::open(&fifo).is_err());
        }

        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ChunkedReader<'a> {
            data: &'a [u8],
            chunks: &'a [usize],
            pos: usize,
            idx: usize,
            ready: Arc<AtomicBool>,
        }
        impl Read for ChunkedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                // Simulate Linux `/dev/tpmrm0` `O_NONBLOCK` returning Ok(0) before POLLIN.
                if !self.ready.load(Ordering::Acquire) || self.pos >= self.data.len() {
                    return Ok(0);
                }
                let step = self
                    .chunks
                    .get(self.idx)
                    .copied()
                    .unwrap_or(self.data.len());
                self.idx += 1;
                if step == 0 {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "retry"));
                }
                let take = step.min(buf.len()).min(self.data.len() - self.pos);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }

        let mut frame = vec![0x80, 0x01, 0, 0, 0, 20, 0, 0, 0, 0];
        frame.extend_from_slice(&[0x5Au8; 10]);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_cb = Arc::clone(&ready);
        let mut r = ChunkedReader {
            data: &frame,
            chunks: &[3, 0, 7, 5, 5],
            pos: 0,
            idx: 0,
            ready,
        };
        let mut waits = 0usize;
        let out = read_exact_tpm_response(
            &mut r,
            || {
                waits += 1;
                ready_cb.store(true, Ordering::Release);
                Ok(())
            },
            Path::new("/dev/tpmrm0"),
        )
        .unwrap();
        assert_eq!(out.as_slice(), frame.as_slice());
        assert_eq!(waits, 2);

        // Premature EOF fails closed after reading available bytes.
        let truncated = &frame[..12];
        let ready_eof = Arc::new(AtomicBool::new(true));
        let mut r_eof = ChunkedReader {
            data: truncated,
            chunks: &[12],
            pos: 0,
            idx: 0,
            ready: ready_eof,
        };
        assert!(matches!(
            read_exact_tpm_response(&mut r_eof, || Ok(()), Path::new("/dev/tpmrm0")),
            Err(TpmError::MalformedResponse(_))
        ));

        // Declared size < 10 and > 4096 fail closed.
        for bad_len in [9u32, 4_097u32] {
            let mut bad_hdr = vec![0x80, 0x01];
            bad_hdr.extend_from_slice(&bad_len.to_be_bytes());
            bad_hdr.extend_from_slice(&0u32.to_be_bytes());
            let mut r_bad = ChunkedReader {
                data: &bad_hdr,
                chunks: &[10],
                pos: 0,
                idx: 0,
                ready: Arc::new(AtomicBool::new(true)),
            };
            assert!(matches!(
                read_exact_tpm_response(&mut r_bad, || Ok(()), Path::new("/dev/tpmrm0")),
                Err(TpmError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn encodes_and_parses_tpm_capability_random_and_seal_frames() {
        let cap = build_get_capability_cmd();
        assert_eq!(cap.len(), 22);
        assert_eq!(&cap[0..2], &0x8001u16.to_be_bytes());
        assert_eq!(&cap[6..10], &TPM_CC_GET_CAPABILITY.to_be_bytes());

        let mut resp = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        resp.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        resp.extend_from_slice(&1u32.to_be_bytes());
        resp.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        resp.extend_from_slice(b"SWTP");
        assert_eq!(parse_get_capability_manufacturer(&resp).unwrap(), "SWTP");

        let mut err_resp = resp.clone();
        err_resp[9] = 0x1e;
        assert_eq!(
            parse_get_capability_manufacturer(&err_resp),
            Err(TpmError::ResponseCode(0x1e))
        );
        assert_eq!(
            parse_get_capability_manufacturer(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0x1e]),
            Err(TpmError::ResponseCode(0x1e))
        );
        assert!(matches!(
            parse_get_capability_manufacturer(&[0u8; 4]),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut bad_tag = resp.clone();
        bad_tag[0] = 0x00;
        assert!(matches!(
            parse_get_capability_manufacturer(&bad_tag),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut mismatch_cap = resp.clone();
        mismatch_cap[14] = 0x01;
        assert!(matches!(
            parse_get_capability_manufacturer(&mismatch_cap),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut mismatch_prop = resp.clone();
        mismatch_prop[22] = 0x01;
        assert!(matches!(
            parse_get_capability_manufacturer(&mismatch_prop),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut trunc_cap = resp[..26].to_vec();
        trunc_cap[5] = 26;
        assert!(matches!(
            parse_get_capability_manufacturer(&trunc_cap),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut size_mismatch = resp.clone();
        size_mismatch.push(0);
        assert!(matches!(
            parse_get_capability_manufacturer(&size_mismatch),
            Err(TpmError::MalformedResponse(_))
        ));

        assert_eq!(
            parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01]),
            Err(TpmError::ResponseCode(0x0101))
        );
        assert_eq!(
            parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x22]),
            Err(TpmError::ResponseCode(0x0922))
        );

        let rng_cmd = build_get_random_cmd(8);
        assert_eq!(&rng_cmd[6..10], &TPM_CC_GET_RANDOM.to_be_bytes());
        let mut rng_resp = vec![0x80, 0x01, 0, 0, 0, 16, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4];
        assert_eq!(
            parse_get_random_response(&rng_resp).unwrap(),
            vec![1, 2, 3, 4]
        );
        assert!(
            parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]),
            Err(TpmError::MalformedResponse(_))
        ));
        rng_resp[5] = 15;
        rng_resp.pop();
        assert!(matches!(
            parse_get_random_response(&rng_resp),
            Err(TpmError::MalformedResponse(_))
        ));

        // PCR selection and wire builders.
        assert_eq!(
            encode_pcr_selection(&[12, 7, 11, 7]).unwrap(),
            [0x80, 0x18, 0x00]
        );
        assert!(encode_pcr_selection(&[24]).is_err());
        let pcr_cmd = build_pcr_read_cmd(&[7, 11, 12]).unwrap();
        assert_eq!(&pcr_cmd[6..10], &TPM_CC_PCR_READ.to_be_bytes());
        let start_cmd = build_start_auth_session_cmd(TPM_SE_TRIAL, &[1u8; 16]);
        assert_eq!(&start_cmd[6..10], &TPM_CC_START_AUTH_SESSION.to_be_bytes());
        let pol_cmd = build_policy_pcr_cmd(0x0300_0001, Some(&[2u8; 32]), &[7, 11, 12]).unwrap();
        assert_eq!(&pol_cmd[6..10], &TPM_CC_POLICY_PCR.to_be_bytes());
        let getd_cmd = build_policy_get_digest_cmd(0x0300_0001);
        assert_eq!(&getd_cmd[6..10], &TPM_CC_POLICY_GET_DIGEST.to_be_bytes());

        let srk_cmd = build_create_primary_srk_cmd();
        assert_eq!(&srk_cmd[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&srk_cmd[6..10], &TPM_CC_CREATE_PRIMARY.to_be_bytes());
        let srk_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 1];
        assert_eq!(
            parse_create_primary_response(&srk_resp).unwrap(),
            0x8000_0001
        );
        assert_eq!(
            parse_create_primary_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01]),
            Err(TpmError::ResponseCode(0x0101))
        );

        let create_cmd = build_create_sealed_cmd(0x8000_0001, b"secret-kek", &[]).unwrap();
        assert_eq!(&create_cmd[6..10], &TPM_CC_CREATE.to_be_bytes());
        assert_eq!(
            u32::from_be_bytes([create_cmd[2], create_cmd[3], create_cmd[4], create_cmd[5]])
                as usize,
            create_cmd.len()
        );
        assert_eq!(&create_cmd[14..18], &9u32.to_be_bytes());
        assert_eq!(&create_cmd[18..22], &TPM_RH_PW.to_be_bytes());
        let mut create_resp = vec![0x80, 0x02, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 10];
        create_resp.extend_from_slice(&[0, 3, 1, 2, 3, 0, 3, 4, 5, 6]);
        let (priv_b, pub_b) = parse_create_response(&create_resp).unwrap();
        assert_eq!(priv_b, vec![1, 2, 3]);
        assert_eq!(pub_b, vec![4, 5, 6]);
        assert!(
            parse_create_primary_response(&[0x80, 0x02, 0, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]).is_err()
        );
        assert!(
            parse_create_response(&[0x80, 0x02, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 1, 0]).is_err()
        );
        assert!(
            parse_create_response(&[0x80, 0x02, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 10, 0, 0])
                .is_err()
        );
        assert!(
            parse_create_response(&[
                0x80, 0x02, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 5, 0, 1, 9, 0, 9
            ])
            .is_err()
        );

        let load_cmd = build_load_cmd(0x8000_0001, &priv_b, &pub_b).unwrap();
        assert_eq!(&load_cmd[6..10], &TPM_CC_LOAD.to_be_bytes());
        let load_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 2];
        assert_eq!(parse_load_response(&load_resp).unwrap(), 0x8000_0002);
        assert!(parse_load_response(&[0x80, 0x02, 0, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]).is_err());

        let unseal_cmd = build_unseal_cmd(0x8000_0002, TPM_RH_PW);
        assert_eq!(&unseal_cmd[6..10], &TPM_CC_UNSEAL.to_be_bytes());
        let mut unseal_resp = vec![0x80, 0x02, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 6];
        unseal_resp.extend_from_slice(&[0, 4, 9, 8, 7, 6]);
        assert_eq!(
            &*parse_unseal_response(&unseal_resp).unwrap(),
            &[9, 8, 7, 6]
        );
        assert!(
            parse_unseal_response(&[0x80, 0x02, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 1, 0]).is_err()
        );
        assert!(
            parse_unseal_response(&[0x80, 0x02, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 3, 0, 10, 0])
                .is_err()
        );

        let flush_cmd = build_flush_context_cmd(0x8000_0001);
        assert_eq!(&flush_cmd[6..10], &TPM_CC_FLUSH_CONTEXT.to_be_bytes());

        let blob = encode_sealed_blob(&pub_b, &priv_b).unwrap();
        assert_eq!(
            decode_sealed_blob(&blob).unwrap(),
            (vec![], pub_b.clone(), priv_b.clone())
        );
        let blob2 = encode_sealed_blob_v2(&[12, 7], &pub_b, &priv_b).unwrap();
        assert_eq!(
            decode_sealed_blob(&blob2).unwrap(),
            (vec![7, 12], pub_b, priv_b)
        );
        assert!(decode_sealed_blob(b"BADMAGIC\x00\x01\x00\x01").is_err());
        assert!(decode_sealed_blob(&blob[..blob.len() - 1]).is_err());
        assert!(decode_sealed_blob(b"IBTPMv1\0\x00\x10").is_err());
        let mut trunc_priv_hdr = encode_sealed_blob(b"pub", b"priv").unwrap();
        trunc_priv_hdr.truncate(8 + 2 + 3 + 1);
        assert!(decode_sealed_blob(&trunc_priv_hdr).is_err());
    }

    #[test]
    fn mock_tpm_and_missing_device_behave_cleanly() {
        let ok = MockTpmDevice::healthy();
        assert_eq!(ok.probe_manufacturer().unwrap(), "SWTP");
        assert_eq!(ok.get_random(16).unwrap().len(), 16);

        let secret = [0x42u8; 32];
        let mut sealed = ok.seal_secret(&secret).unwrap();
        assert_ne!(&sealed[sealed.len() - 32..], &secret);
        assert_eq!(&*ok.unseal_secret(&sealed).unwrap(), &secret);

        let last = sealed.len() - 1;
        sealed[last] ^= 0xff;
        assert!(matches!(
            ok.unseal_secret(&sealed),
            Err(TpmError::ResponseCode(_))
        ));

        let other_tpm = MockTpmDevice::healthy().with_manufacturer(Ok("OTHR".to_owned()));
        let sealed_ok = ok.seal_secret(&secret).unwrap();
        assert!(other_tpm.unseal_secret(&sealed_ok).is_err());

        let fail = MockTpmDevice::failing("no tpm");
        assert!(fail.probe_manufacturer().is_err());
        assert!(fail.get_random(4).is_err());
        assert!(fail.seal_secret(&secret).is_err());
        assert!(fail.unseal_secret(&sealed_ok).is_err());

        let missing = LinuxTpmrmDevice::new("/dev/does-not-exist-tpmrm0");
        assert!(matches!(missing.probe_manufacturer(), Err(TpmError::Io(_))));
        assert!(matches!(missing.get_random(4), Err(TpmError::Io(_))));
        assert!(matches!(
            missing.get_random(0),
            Err(TpmError::MalformedResponse(_))
        ));
        assert!(matches!(
            missing.seal_secret(&[]),
            Err(TpmError::MalformedResponse(_))
        ));
        assert!(matches!(
            missing.seal_secret(&[0u8; MAX_SEALED_SECRET_LEN + 1]),
            Err(TpmError::MalformedResponse(_))
        ));
        assert!(matches!(missing.seal_secret(&secret), Err(TpmError::Io(_))));
        assert!(matches!(
            missing.unseal_secret(&encode_sealed_blob(b"pub", b"priv").unwrap()),
            Err(TpmError::Io(_))
        ));
        assert!(ok.unseal_secret(b"BAD").is_err());
        assert!(ok.unseal_secret(MOCK_SEALED_MAGIC).is_err());

        let mut zero_count = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        zero_count.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        zero_count.extend_from_slice(&0u32.to_be_bytes());
        zero_count.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        zero_count.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            parse_get_capability_manufacturer(&zero_count),
            Err(TpmError::MalformedResponse(_))
        ));

        let mut raw_vendor = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        raw_vendor.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        raw_vendor.extend_from_slice(&1u32.to_be_bytes());
        raw_vendor.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        raw_vendor.extend_from_slice(&[0x00, 0x10, 0x20, 0x30]);
        assert_eq!(
            parse_get_capability_manufacturer(&raw_vendor).unwrap(),
            "0x00102030"
        );
    }

    fn asn1_der_to_raw_rs(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(der[0], 0x30);
        let r_len = usize::from(der[3]);
        let r_start = 4;
        let r_raw = &der[r_start..r_start + r_len];
        let s_len_idx = r_start + r_len + 1;
        let s_len = usize::from(der[s_len_idx]);
        let s_raw = &der[s_len_idx + 1..s_len_idx + 1 + s_len];
        let trim = |v: &[u8]| {
            let s = v.strip_prefix(&[0]).unwrap_or(v);
            assert!(s.len() <= 32);
            s.to_vec()
        };
        (trim(r_raw), trim(s_raw))
    }

    fn build_mock_ak_public_area(spki_der: &[u8]) -> Vec<u8> {
        let mut pub_area = Vec::new();
        pub_area.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        pub_area.extend_from_slice(&0x0005_0072u32.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
        pub_area.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf
        let x = &spki_der[27..59];
        let y = &spki_der[59..91];
        pub_area.extend_from_slice(&32u16.to_be_bytes());
        pub_area.extend_from_slice(x);
        pub_area.extend_from_slice(&32u16.to_be_bytes());
        pub_area.extend_from_slice(y);
        pub_area
    }

    struct QuoteWireTransport {
        ak: Arc<MockAk>,
        pcrs: BTreeMap<u8, [u8; 32]>,
        pcr_read_calls: usize,
        create_ak_calls: usize,
        next_handle: u32,
        flushed: Vec<u32>,
    }

    impl TpmTransport for QuoteWireTransport {
        fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
            let cc = read_u32_be(cmd, 6, "cc")?;
            match cc {
                TPM_CC_PCR_READ => {
                    self.pcr_read_calls = self.pcr_read_calls.saturating_add(1);
                    let bitmap = read_slice(cmd, 17, 3, "bitmap")?;
                    let mut indices = Vec::new();
                    for i in 0..=MAX_PCR_INDEX {
                        if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                            indices.push(i);
                        }
                    }
                    assert!(indices.len() <= MAX_PCR_READ_CHUNK);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&1u32.to_be_bytes()); // pcrUpdateCounter
                    push_pcr_selection_list(&mut resp, &indices)?;
                    resp.extend_from_slice(&(u32::try_from(indices.len()).unwrap()).to_be_bytes());
                    for i in indices {
                        let d = self.pcrs.get(&i).unwrap();
                        resp.extend_from_slice(&32u16.to_be_bytes());
                        resp.extend_from_slice(d);
                    }
                    write_cmd_len(&mut resp)?;
                    Ok(Zeroizing::new(resp))
                }
                TPM_CC_CREATE_PRIMARY => {
                    self.next_handle = self.next_handle.saturating_add(1);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&self.next_handle.to_be_bytes());
                    write_cmd_len(&mut resp)?;
                    Ok(Zeroizing::new(resp))
                }
                TPM_CC_CREATE => {
                    self.create_ak_calls = self.create_ak_calls.saturating_add(1);
                    let pub_area = build_mock_ak_public_area(&self.ak.spki_der);
                    let priv_area = b"opaque-tpm-ak-priv".to_vec();
                    let mut params = Vec::new();
                    params.extend_from_slice(
                        &(u16::try_from(priv_area.len()).unwrap()).to_be_bytes(),
                    );
                    params.extend_from_slice(&priv_area);
                    params
                        .extend_from_slice(&(u16::try_from(pub_area.len()).unwrap()).to_be_bytes());
                    params.extend_from_slice(&pub_area);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&(u32::try_from(params.len()).unwrap()).to_be_bytes());
                    resp.extend_from_slice(&params);
                    write_cmd_len(&mut resp)?;
                    Ok(Zeroizing::new(resp))
                }
                TPM_CC_LOAD => {
                    self.next_handle = self.next_handle.saturating_add(1);
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&self.next_handle.to_be_bytes());
                    write_cmd_len(&mut resp)?;
                    Ok(Zeroizing::new(resp))
                }
                TPM_CC_QUOTE => {
                    // Header(10) + akHandle(4) + authSize(4) + auth(9) = 27
                    let qualifying_len = usize::from(read_u16_be(cmd, 27, "qualifyingData.size")?);
                    let qualifying_data = read_slice(cmd, 29, qualifying_len, "qualifyingData")?;
                    let sel_off = 29 + qualifying_len + 2 + 4 + 2 + 1;
                    let bitmap = read_slice(cmd, sel_off, 3, "bitmap")?;
                    let mut indices = Vec::new();
                    for i in 0..=MAX_PCR_INDEX {
                        if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                            indices.push(i);
                        }
                    }
                    let mut ctx = digest::Context::new(&digest::SHA256);
                    for i in &indices {
                        ctx.update(self.pcrs.get(i).unwrap());
                    }
                    let pcr_digest: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
                    let attest = build_tpms_attest_quote(qualifying_data, &indices, &pcr_digest)?;
                    let der_sig = self
                        .ak
                        .key_pair
                        .sign(&SystemRandom::new(), &attest)
                        .unwrap();
                    let (r, s) = asn1_der_to_raw_rs(der_sig.as_ref());

                    let mut params = Vec::new();
                    params.extend_from_slice(&(u16::try_from(attest.len()).unwrap()).to_be_bytes());
                    params.extend_from_slice(&attest);
                    params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
                    params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                    params.extend_from_slice(&(u16::try_from(r.len()).unwrap()).to_be_bytes());
                    params.extend_from_slice(&r);
                    params.extend_from_slice(&(u16::try_from(s.len()).unwrap()).to_be_bytes());
                    params.extend_from_slice(&s);

                    let mut resp = Vec::new();
                    resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&(u32::try_from(params.len()).unwrap()).to_be_bytes());
                    resp.extend_from_slice(&params);
                    write_cmd_len(&mut resp)?;
                    Ok(Zeroizing::new(resp))
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let handle = read_u32_be(cmd, 10, "flush handle")?;
                    self.flushed.push(handle);
                    Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
                }
                other => Err(TpmError::MalformedResponse(format!(
                    "unexpected cc 0x{other:08x}"
                ))),
            }
        }
    }

    #[test]
    fn quote_wire_protocol_chunks_gt_8_pcrs_persists_ak_and_verifies_strictly() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let ak_path = dir.path().join("aron/ak.blob");
        let dev = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&ak_path);
        let mut wire = QuoteWireTransport {
            ak: generate_mock_ak().unwrap(),
            pcrs: derive_mock_pcrs(0x73),
            pcr_read_calls: 0,
            create_ak_calls: 0,
            next_handle: 0x8000_0000,
            flushed: Vec::new(),
        };

        // 10 selected PCRs MUST chunk across two TPM2_PCR_Read calls (<= 8 per call).
        let mask_10: u32 = (1 << 0)
            | (1 << 1)
            | (1 << 2)
            | (1 << 3)
            | (1 << 4)
            | (1 << 5)
            | (1 << 6)
            | (1 << 7)
            | (1 << 11)
            | (1 << 12);
        let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose();

        let quote1 = dev
            .generate_quote_with_transport(&mut wire, &nonce, mask_10)
            .unwrap();
        assert_eq!(wire.pcr_read_calls, 2);
        assert_eq!(wire.create_ak_calls, 1);
        assert_eq!(wire.flushed.len(), 2);
        assert_eq!(
            fs::metadata(&ak_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let verified =
            verify_attestation_quote(&quote1, &nonce, mask_10, Some(&quote1.pcr_values)).unwrap();
        assert_eq!(verified.ak_key_id, quote1.ak_key_id);
        assert_eq!(verified.pcr_mask, mask_10);

        // Second quote reloads persisted AK without calling TPM2_Create again.
        let quote2 = dev
            .generate_quote_with_transport(&mut wire, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .unwrap();
        assert_eq!(wire.create_ak_calls, 1);
        assert_eq!(quote2.ak_key_id, quote1.ak_key_id);

        // Replay nonce mismatch.
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 0xFF;
        assert!(matches!(
            verify_attestation_quote(&quote1, &wrong_nonce, mask_10, None),
            Err(QuoteVerifyError::NonceMismatch)
        ));

        // Tampered signature rejected.
        let mut bad_sig_quote = quote1.clone();
        let last = bad_sig_quote.signature.len() - 1;
        bad_sig_quote.signature[last] ^= 0x01;
        assert!(matches!(
            verify_attestation_quote(&bad_sig_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::InvalidSignature)
        ));

        // Tampered PCR value rejected.
        let mut bad_pcr_quote = quote1.clone();
        bad_pcr_quote.pcr_values.get_mut(&7).unwrap()[0] ^= 0xFF;
        assert!(matches!(
            verify_attestation_quote(&bad_pcr_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::PcrMismatch(_))
        ));

        // Bad ak_key_id rejected.
        let mut bad_ak_quote = quote1.clone();
        bad_ak_quote.ak_key_id = "f".repeat(64);
        assert!(matches!(
            verify_attestation_quote(&bad_ak_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::InvalidAttestationKey(_))
        ));

        // Bad magic inside signed attest rejected.
        let mut bad_magic_quote = quote1.clone();
        bad_magic_quote.tpms_attest[0] ^= 0xFF;
        let bad_magic_sig = wire
            .ak
            .key_pair
            .sign(&SystemRandom::new(), &bad_magic_quote.tpms_attest)
            .unwrap();
        bad_magic_quote.signature = bad_magic_sig.as_ref().to_vec();
        assert!(matches!(
            verify_attestation_quote(&bad_magic_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::MalformedAttest(_))
        ));

        // Expected PCR mismatch rejected.
        let mut pinned = quote1.pcr_values.clone();
        pinned.get_mut(&11).unwrap()[0] ^= 0xAA;
        assert!(matches!(
            verify_attestation_quote(&quote1, &nonce, mask_10, Some(&pinned)),
            Err(QuoteVerifyError::PcrMismatch(_))
        ));

        // Bounds rejections.
        assert!(verify_attestation_quote(&quote1, b"short", mask_10, None).is_err());
        assert!(verify_attestation_quote(&quote1, &nonce, 1 << 24, None).is_err());

        // MockTpmDevice healthy & failing quote behavior.
        let mock = MockTpmDevice::healthy();
        let mq = mock
            .generate_quote(&nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .unwrap();
        assert!(verify_attestation_quote(&mq, &nonce, DEFAULT_ATTESTATION_PCR_MASK, None).is_ok());
        assert!(
            MockTpmDevice::failing("no tpm")
                .generate_quote(&nonce, DEFAULT_ATTESTATION_PCR_MASK)
                .is_err()
        );

        // Hardened verify_attestation_quote_with_pins & M6 negative cases.
        let qs_len = usize::from(read_u16_be(&quote1.tpms_attest, 6, "qs_len").unwrap());
        let valid_qs = quote1.tpms_attest[8..8 + qs_len].to_vec();
        let ak_id_ref = quote1.ak_key_id.as_str();
        assert!(
            verify_attestation_quote_with_pins(
                &quote1,
                &nonce,
                mask_10,
                None,
                Some(&[ak_id_ref]),
                Some(&valid_qs),
            )
            .is_ok()
        );
        // Empty or untrusted AK pin list rejected.
        assert!(matches!(
            verify_attestation_quote_with_pins(&quote1, &nonce, mask_10, None, Some(&[]), None),
            Err(QuoteVerifyError::InvalidAttestationKey(_))
        ));
        assert!(matches!(
            verify_attestation_quote_with_pins(
                &quote1,
                &nonce,
                mask_10,
                None,
                Some(&["deadbeef"]),
                None,
            ),
            Err(QuoteVerifyError::InvalidAttestationKey(_))
        ));
        assert!(matches!(
            verify_attestation_quote_with_pins(
                &quote1,
                &nonce,
                mask_10,
                None,
                None,
                Some(&[0x00, 0x0B, 0xAA, 0xBB]),
            ),
            Err(QuoteVerifyError::InvalidAttestationKey(_))
        ));
        // Mismatched quote.pcr_mask field rejected.
        let mut wrong_mask_quote = quote1.clone();
        wrong_mask_quote.pcr_mask = DEFAULT_ATTESTATION_PCR_MASK;
        assert!(matches!(
            verify_attestation_quote(&wrong_mask_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::PcrMaskMismatch { .. })
        ));
        // Trailing bytes appended to signed tpms_attest rejected.
        let mut trailing_quote = quote1.clone();
        trailing_quote.tpms_attest.push(0x42);
        trailing_quote.signature = wire
            .ak
            .key_pair
            .sign(&SystemRandom::new(), &trailing_quote.tpms_attest)
            .unwrap()
            .as_ref()
            .to_vec();
        assert!(matches!(
            verify_attestation_quote(&trailing_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::MalformedAttest(_))
        ));
        // TPMS_CLOCK_INFO.safe == 0 rejected.
        let mut unsafe_clock_quote = quote1.clone();
        let extra_len_off = 8 + qs_len;
        let extra_len =
            usize::from(read_u16_be(&unsafe_clock_quote.tpms_attest, extra_len_off, "el").unwrap());
        let safe_off = extra_len_off + 2 + extra_len + 16;
        unsafe_clock_quote.tpms_attest[safe_off] = 0;
        unsafe_clock_quote.signature = wire
            .ak
            .key_pair
            .sign(&SystemRandom::new(), &unsafe_clock_quote.tpms_attest)
            .unwrap()
            .as_ref()
            .to_vec();
        assert!(matches!(
            verify_attestation_quote(&unsafe_clock_quote, &nonce, mask_10, None),
            Err(QuoteVerifyError::MalformedAttest(_))
        ));
        // Empty qualifiedSigner rejected.
        let mut empty_qs = quote1.clone();
        let mut rebuilt = Vec::new();
        rebuilt.extend_from_slice(&empty_qs.tpms_attest[..6]);
        rebuilt.extend_from_slice(&0u16.to_be_bytes());
        rebuilt.extend_from_slice(&empty_qs.tpms_attest[8 + qs_len..]);
        empty_qs.tpms_attest = rebuilt;
        empty_qs.signature = wire
            .ak
            .key_pair
            .sign(&SystemRandom::new(), &empty_qs.tpms_attest)
            .unwrap()
            .as_ref()
            .to_vec();
        assert!(matches!(
            verify_attestation_quote(&empty_qs, &nonce, mask_10, None),
            Err(QuoteVerifyError::MalformedAttest(_))
        ));
    }

    #[test]
    fn ak_blob_hardening_pcr_counter_race_and_concurrent_ak_creation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        // load_ak_blob rejects symlink, directory, overly permissive mode, and >16 KiB blob.
        let good_path = dir.path().join("ak.blob");
        save_ak_blob_atomic(&good_path, b"pub", b"priv").unwrap();
        assert!(load_ak_blob(dir.path()).is_err());

        let sym_path = dir.path().join("ak.sym");
        std::os::unix::fs::symlink(&good_path, &sym_path).unwrap();
        assert!(load_ak_blob(&sym_path).is_err());

        let world_path = dir.path().join("ak-world.blob");
        save_ak_blob_atomic(&world_path, b"pub", b"priv").unwrap();
        fs::set_permissions(&world_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_ak_blob(&world_path).is_err());

        let big_path = dir.path().join("ak-big.blob");
        fs::write(&big_path, vec![0u8; MAX_AK_BLOB_BYTES + 1]).unwrap();
        fs::set_permissions(&big_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_ak_blob(&big_path).is_err());

        // read_pcrs_chunked rejects changing pcrUpdateCounter across chunks.
        struct FlipCounterTransport {
            pcrs: BTreeMap<u8, [u8; 32]>,
            counter: u32,
        }
        impl TpmTransport for FlipCounterTransport {
            fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
                self.counter = self.counter.saturating_add(1);
                let bitmap = read_slice(cmd, 17, 3, "bitmap")?;
                let mut indices = Vec::new();
                for i in 0..=MAX_PCR_INDEX {
                    if bitmap[usize::from(i / 8)] & (1u8 << (i % 8)) != 0 {
                        indices.push(i);
                    }
                }
                let mut resp = Vec::new();
                resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&0u32.to_be_bytes());
                resp.extend_from_slice(&self.counter.to_be_bytes());
                push_pcr_selection_list(&mut resp, &indices)?;
                resp.extend_from_slice(&(u32::try_from(indices.len()).unwrap()).to_be_bytes());
                for i in indices {
                    resp.extend_from_slice(&32u16.to_be_bytes());
                    resp.extend_from_slice(self.pcrs.get(&i).unwrap());
                }
                write_cmd_len(&mut resp)?;
                Ok(Zeroizing::new(resp))
            }
        }
        let pcrs = derive_mock_pcrs(0x21);
        let mut flipper = FlipCounterTransport {
            pcrs: pcrs.clone(),
            counter: 0,
        };
        let ten_pcrs = [0, 1, 2, 3, 4, 5, 6, 7, 11, 12];
        assert!(matches!(
            read_pcrs_chunked(&mut flipper, &ten_pcrs),
            Err(TpmError::MalformedResponse(_))
        ));

        // generate_quote_with_transport fails closed if post-quote PCR read mismatches pcrDigest.
        struct DriftingPcrQuoteTransport {
            ak: Arc<MockAk>,
            pcrs: BTreeMap<u8, [u8; 32]>,
            next_handle: u32,
        }
        impl TpmTransport for DriftingPcrQuoteTransport {
            fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
                let cc = read_u32_be(cmd, 6, "cc")?;
                match cc {
                    TPM_CC_CREATE_PRIMARY | TPM_CC_LOAD => {
                        self.next_handle += 1;
                        let mut r = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0];
                        r.extend_from_slice(&self.next_handle.to_be_bytes());
                        Ok(Zeroizing::new(r))
                    }
                    TPM_CC_CREATE => {
                        let pub_area = build_mock_ak_public_area(&self.ak.spki_der);
                        let priv_area = b"p".to_vec();
                        let mut params = Vec::new();
                        params.extend_from_slice(&(priv_area.len() as u16).to_be_bytes());
                        params.extend_from_slice(&priv_area);
                        params.extend_from_slice(&(pub_area.len() as u16).to_be_bytes());
                        params.extend_from_slice(&pub_area);
                        let mut r = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                        r.extend_from_slice(&(params.len() as u32).to_be_bytes());
                        r.extend_from_slice(&params);
                        write_cmd_len(&mut r)?;
                        Ok(Zeroizing::new(r))
                    }
                    TPM_CC_QUOTE => {
                        let qlen = usize::from(read_u16_be(cmd, 27, "ql")?);
                        let qd = read_slice(cmd, 29, qlen, "qd")?;
                        let attest = build_tpms_attest_quote(qd, &[7, 11, 12], &[0xAAu8; 32])?;
                        let sig = self
                            .ak
                            .key_pair
                            .sign(&SystemRandom::new(), &attest)
                            .unwrap();
                        let (r_bytes, s_bytes) = asn1_der_to_raw_rs(sig.as_ref());
                        let mut params = Vec::new();
                        params.extend_from_slice(&(attest.len() as u16).to_be_bytes());
                        params.extend_from_slice(&attest);
                        params.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
                        params.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                        params.extend_from_slice(&(r_bytes.len() as u16).to_be_bytes());
                        params.extend_from_slice(&r_bytes);
                        params.extend_from_slice(&(s_bytes.len() as u16).to_be_bytes());
                        params.extend_from_slice(&s_bytes);
                        let mut r = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                        r.extend_from_slice(&(params.len() as u32).to_be_bytes());
                        r.extend_from_slice(&params);
                        write_cmd_len(&mut r)?;
                        Ok(Zeroizing::new(r))
                    }
                    TPM_CC_PCR_READ => {
                        let mut r = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
                        r.extend_from_slice(&1u32.to_be_bytes());
                        push_pcr_selection_list(&mut r, &[7, 11, 12])?;
                        r.extend_from_slice(&3u32.to_be_bytes());
                        for i in [7u8, 11, 12] {
                            r.extend_from_slice(&32u16.to_be_bytes());
                            r.extend_from_slice(self.pcrs.get(&i).unwrap());
                        }
                        write_cmd_len(&mut r)?;
                        Ok(Zeroizing::new(r))
                    }
                    TPM_CC_FLUSH_CONTEXT => {
                        Ok(Zeroizing::new(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]))
                    }
                    other => Err(TpmError::MalformedResponse(format!("cc 0x{other:08x}"))),
                }
            }
        }
        let dev = LinuxTpmrmDevice::new("/dev/tpmrm0");
        let mut drifter = DriftingPcrQuoteTransport {
            ak: generate_mock_ak().unwrap(),
            pcrs: pcrs.clone(),
            next_handle: 0x8000_0000,
        };
        let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose();
        assert!(matches!(
            dev.generate_quote_with_transport(&mut drifter, &nonce, DEFAULT_ATTESTATION_PCR_MASK),
            Err(TpmError::MalformedResponse(_))
        ));

        // Concurrent quote generation sharing cloned LinuxTpmrmDevice serializes AK creation.
        let conc_ak = dir.path().join("conc/ak.blob");
        let dev1 = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&conc_ak);
        let dev2 = dev1.clone();
        let shared_ak = generate_mock_ak().unwrap();
        let shared_creates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sc1 = Arc::clone(&shared_creates);
        let sc2 = Arc::clone(&shared_creates);
        let ak1 = Arc::clone(&shared_ak);
        let ak2 = Arc::clone(&shared_ak);
        let pcrs1 = pcrs.clone();
        let pcrs2 = pcrs;

        let t1 = std::thread::spawn(move || {
            let mut w = QuoteWireTransport {
                ak: ak1,
                pcrs: pcrs1,
                pcr_read_calls: 0,
                create_ak_calls: 0,
                next_handle: 0x8000_0000,
                flushed: Vec::new(),
            };
            let q = dev1
                .generate_quote_with_transport(&mut w, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
                .unwrap();
            sc1.fetch_add(w.create_ak_calls, std::sync::atomic::Ordering::SeqCst);
            q.ak_key_id
        });
        let t2 = std::thread::spawn(move || {
            let mut w = QuoteWireTransport {
                ak: ak2,
                pcrs: pcrs2,
                pcr_read_calls: 0,
                create_ak_calls: 0,
                next_handle: 0x8000_1000,
                flushed: Vec::new(),
            };
            let q = dev2
                .generate_quote_with_transport(&mut w, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
                .unwrap();
            sc2.fetch_add(w.create_ak_calls, std::sync::atomic::Ordering::SeqCst);
            q.ak_key_id
        });
        let id1 = t1.join().unwrap();
        let id2 = t2.join().unwrap();
        assert_eq!(id1, id2);
        assert_eq!(
            shared_creates.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "ak_lock must serialize first-boot AK creation so only 1 thread calls TPM2_Create"
        );
    }

    #[test]
    fn live_swtpm_salted_encrypted_create_unseal_and_quote_interop() {
        use std::os::unix::net::UnixStream;
        use std::process::{Command, Stdio};

        if !Path::new("/usr/bin/swtpm").exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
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

        let mut ctrl = UnixStream::connect(&ctrl_sock).unwrap();
        ctrl.write_all(&1u32.to_be_bytes()).unwrap(); // CMD_INIT
        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
        let mut init_ack = [0u8; 4];
        ctrl.read_exact(&mut init_ack).unwrap();

        struct CapturingSwtpmTransport {
            stream: UnixStream,
            last_create_cmd: Vec<u8>,
        }
        impl TpmTransport for CapturingSwtpmTransport {
            fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
                if cmd.len() >= 10 && read_u32_be(cmd, 6, "cc").ok() == Some(TPM_CC_CREATE) {
                    self.last_create_cmd = cmd.to_vec();
                }
                let mut frame = Vec::with_capacity(9 + cmd.len());
                frame.extend_from_slice(&8u32.to_be_bytes()); // TPM_SEND_COMMAND
                frame.push(0); // locality 0
                frame.extend_from_slice(&(cmd.len() as u32).to_be_bytes());
                frame.extend_from_slice(cmd);
                self.stream.write_all(&frame).unwrap();
                self.stream.flush().unwrap();
                let mut len_buf = [0u8; 4];
                self.stream.read_exact(&mut len_buf).unwrap();
                let resp_len = u32::from_be_bytes(len_buf) as usize;
                let mut resp = Zeroizing::new(vec![0u8; resp_len]);
                self.stream.read_exact(resp.as_mut_slice()).unwrap();
                let mut ack = [0u8; 4];
                self.stream.read_exact(&mut ack).unwrap();
                Ok(resp)
            }
        }

        let data = UnixStream::connect(&data_sock).unwrap();
        let mut wire = CapturingSwtpmTransport {
            stream: data,
            last_create_cmd: Vec::new(),
        };
        let startup = [
            0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00,
        ];
        let startup_resp = wire.transact(&startup).unwrap();
        let rc = read_u32_be(&startup_resp, 6, "startup_rc").unwrap();
        assert!(
            rc == 0 || rc == 0x0000_0100,
            "unexpected startup rc 0x{rc:08x}"
        );

        let secret = *b"swtpm-encrypted-factotum-kek-32b";

        // 1. PCR-bound IBTPMv2 seal/unseal over ECDH-salted TPMA_SESSION_DECRYPT/ENCRYPT.
        let dev_v2 = LinuxTpmrmDevice::new("/dev/tpmrm0");
        let sealed_v2 = dev_v2
            .seal_secret_with_transport(&mut wire, &secret)
            .unwrap();
        assert_eq!(&sealed_v2[..8], SEALED_BLOB_V2_MAGIC);
        assert!(
            !wire
                .last_create_cmd
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "plaintext KEK leaked on swtpm TPM2_Create wire!"
        );
        let recovered_v2 = dev_v2
            .unseal_secret_with_transport(&mut wire, &sealed_v2)
            .unwrap();
        assert_eq!(recovered_v2.as_slice(), secret.as_slice());

        // 2. Empty-PCR IBTPMv1 seal/unseal over ECDH-salted TPMA_SESSION_DECRYPT/ENCRYPT.
        let dev_v1 = LinuxTpmrmDevice::new("/dev/tpmrm0").with_pcr_indices(Vec::new());
        let sealed_v1 = dev_v1
            .seal_secret_with_transport(&mut wire, &secret)
            .unwrap();
        assert_eq!(&sealed_v1[..8], SEALED_BLOB_MAGIC);
        assert!(
            !wire
                .last_create_cmd
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "plaintext KEK leaked on swtpm v1 TPM2_Create wire!"
        );
        let recovered_v1 = dev_v1
            .unseal_secret_with_transport(&mut wire, &sealed_v1)
            .unwrap();
        assert_eq!(recovered_v1.as_slice(), secret.as_slice());

        // 3. Live swtpm quote generation and strict verification.
        let ak_path = dir.path().join("aron/ak.blob");
        let dev_q = LinuxTpmrmDevice::new("/dev/tpmrm0").with_ak_blob_path(&ak_path);
        let nonce: [u8; 32] = aws_lc_rs::rand::generate(&SystemRandom::new())
            .unwrap()
            .expose();
        let quote = dev_q
            .generate_quote_with_transport(&mut wire, &nonce, DEFAULT_ATTESTATION_PCR_MASK)
            .unwrap();
        let qs_len = usize::from(read_u16_be(&quote.tpms_attest, 6, "qs_len").unwrap());
        let qs = &quote.tpms_attest[8..8 + qs_len];
        let verified = verify_attestation_quote_with_pins(
            &quote,
            &nonce,
            DEFAULT_ATTESTATION_PCR_MASK,
            Some(&quote.pcr_values),
            Some(&[quote.ak_key_id.as_str()]),
            Some(qs),
        )
        .unwrap();
        assert_eq!(verified.ak_key_id, quote.ak_key_id);
    }
}
