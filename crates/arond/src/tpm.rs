// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust TPM 2.0 CRB client operating directly against `/dev/tpmrm0` (ADR-0004).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(any(test, feature = "test-mocks"))]
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use thiserror::Error;
use zeroize::Zeroizing;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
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
const TPM_SE_POLICY: u8 = 0x01;
const TPM_SE_TRIAL: u8 = 0x03;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_OBJ_ATTR_FIXED_TPM: u32 = 0x0000_0002;
const TPM_OBJ_ATTR_FIXED_PARENT: u32 = 0x0000_0010;
const TPM_OBJ_ATTR_USER_WITH_AUTH: u32 = 0x0000_0040;
const TPM_OBJ_ATTR_ADMIN_WITH_POLICY: u32 = 0x0000_0080;
const SEALED_BLOB_MAGIC: &[u8; 8] = b"IBTPMv1\0";
const SEALED_BLOB_V2_MAGIC: &[u8; 8] = b"IBTPMv2\0";
#[cfg(any(test, feature = "test-mocks"))]
const MOCK_SEALED_MAGIC: &[u8; 8] = b"MOCKTPM1";
const MAX_SEALED_SECRET_LEN: usize = 128;
const MAX_PCR_INDEX: u8 = 23;

/// Default SHA-256 PCR indices bound into sealed Factotum blobs (Secure Boot, UKI, kernel cmdline).
pub const DEFAULT_SEAL_PCRS: &[u8] = &[7, 11, 12];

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
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| TpmError::Io(format!("open {}: {e}", path.display())))?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }
}

impl TpmTransport for FileTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        self.file
            .write_all(cmd)
            .map_err(|e| TpmError::Io(format!("write {}: {e}", self.path.display())))?;
        let mut buf = Zeroizing::new(vec![0u8; 4096]);
        let n = self
            .file
            .read(buf.as_mut_slice())
            .map_err(|e| TpmError::Io(format!("read {}: {e}", self.path.display())))?;
        buf.truncate(n);
        Ok(buf)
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
}

impl LinuxTpmrmDevice {
    /// Constructs a live TPM backend pointing to `path`, binding sealed blobs to [`DEFAULT_SEAL_PCRS`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            pcr_indices: DEFAULT_SEAL_PCRS.to_vec(),
        }
    }

    /// Overrides the SHA-256 PCR indices bound into `TPM2_PolicyPCR` sealing policies.
    #[must_use]
    pub fn with_pcr_indices(mut self, pcrs: Vec<u8>) -> Self {
        self.pcr_indices = canonical_pcr_indices(&pcrs).unwrap_or(pcrs);
        self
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
        let auth_policy = if pcrs.is_empty() {
            Vec::new()
        } else {
            let pcr_read_cmd = build_pcr_read_cmd(&pcrs)?;
            let pcr_read_resp = transport.transact(&pcr_read_cmd)?;
            let pcr_digest = parse_pcr_read_digest(&pcr_read_resp, pcrs.len())?;

            let mut nonce = [0u8; 16];
            SystemRandom::new()
                .fill(&mut nonce)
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
        let create_res = (|| {
            let cmd = build_create_sealed_cmd(srk_handle, plaintext, &auth_policy)?;
            let resp = transport.transact(&cmd)?;
            let (priv_blob, pub_blob) = parse_create_response(&resp)?;
            if pcrs.is_empty() {
                encode_sealed_blob(&pub_blob, &priv_blob)
            } else {
                encode_sealed_blob_v2(&pcrs, &pub_blob, &priv_blob)
            }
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

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let unseal_res = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = transport.transact(&load_cmd)?;
            let item_handle = parse_load_response(&load_resp)?;
            let inner = if blob_pcrs.is_empty() {
                let unseal_cmd = build_unseal_cmd(item_handle, TPM_RH_PW);
                let unseal_resp = transport.transact(&unseal_cmd)?;
                parse_unseal_response(&unseal_resp)
            } else {
                let mut nonce = [0u8; 16];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|e| TpmError::MalformedResponse(format!("session nonce RNG: {e}")))?;
                let start_resp =
                    transport.transact(&build_start_auth_session_cmd(TPM_SE_POLICY, &nonce))?;
                let policy_session = parse_start_auth_session_response(&start_resp)?;
                let sess_res = (|| {
                    let policy_cmd = build_policy_pcr_cmd(policy_session, None, &blob_pcrs)?;
                    let policy_resp = transport.transact(&policy_cmd)?;
                    parse_tpm_header(&policy_resp, TPM_ST_NO_SESSIONS)?;
                    let unseal_cmd = build_unseal_cmd(item_handle, policy_session);
                    let unseal_resp = transport.transact(&unseal_cmd)?;
                    parse_unseal_response(&unseal_resp)
                })();
                flush_best_effort(transport, policy_session);
                sess_res
            };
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
}

/// Deterministic in-memory TPM backend gated strictly to unit/integration tests (`test-mocks`).
#[cfg(any(test, feature = "test-mocks"))]
#[derive(Debug, Clone)]
pub struct MockTpmDevice {
    /// Fixed manufacturer string or simulated error.
    pub manufacturer: Result<String, String>,
    /// Fixed entropy byte returned by `get_random` and used to key mock SRK wrapping.
    pub random_seed: u8,
}

#[cfg(any(test, feature = "test-mocks"))]
impl MockTpmDevice {
    /// Returns a healthy mock TPM reporting manufacturer `"SWTP"`.
    #[must_use]
    pub fn healthy() -> Self {
        Self {
            manufacturer: Ok("SWTP".to_owned()),
            random_seed: 0x5a,
        }
    }

    /// Returns a failing mock TPM simulating missing or locked `/dev/tpmrm0`.
    #[must_use]
    pub fn failing(msg: &str) -> Self {
        Self {
            manufacturer: Err(msg.to_owned()),
            random_seed: 0,
        }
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
    let mut cmd = [0u8; 14];
    if let Some(s) = cmd.get_mut(0..2) {
        s.copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(2..6) {
        s.copy_from_slice(&14u32.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(6..10) {
        s.copy_from_slice(&TPM_CC_FLUSH_CONTEXT.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(10..14) {
        s.copy_from_slice(&handle.to_be_bytes());
    }
    cmd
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
    let mut cmd = [0u8; 14];
    if let Some(s) = cmd.get_mut(0..2) {
        s.copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(2..6) {
        s.copy_from_slice(&14u32.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(6..10) {
        s.copy_from_slice(&TPM_CC_POLICY_GET_DIGEST.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(10..14) {
        s.copy_from_slice(&session_handle.to_be_bytes());
    }
    cmd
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
    let policy_len = u16::try_from(auth_policy.len())
        .map_err(|_| TpmError::MalformedResponse("authPolicy exceeds u16".to_owned()))?;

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

    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("public size overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count

    write_cmd_len(cmd.as_mut_slice())?;
    Ok(cmd)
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct InMemoryTpmRmTransport {
        pcr_values: HashMap<u8, [u8; 32]>,
        next_handle: u32,
        live_handles: HashMap<u32, String>,
        sealed_store: HashMap<u32, (Vec<u8>, Vec<u8>)>,
        session_digests: HashMap<u32, Vec<u8>>,
        last_object_attrs: Option<u32>,
        flushed_handles: Vec<u32>,
        transact_calls: usize,
    }

    impl InMemoryTpmRmTransport {
        fn new(seed: u8) -> Self {
            let mut pcr_values = HashMap::new();
            for pcr in [7u8, 11u8, 12u8] {
                pcr_values.insert(pcr, [pcr.wrapping_add(seed); 32]);
            }
            Self {
                pcr_values,
                next_handle: 0x8000_0001,
                live_handles: HashMap::new(),
                sealed_store: HashMap::new(),
                session_digests: HashMap::new(),
                last_object_attrs: None,
                flushed_handles: Vec::new(),
                transact_calls: 0,
            }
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
                    out.extend_from_slice(&1u32.to_be_bytes()); // update counter
                    out.extend_from_slice(&cmd[10..20]); // echo pcrSelectionOut
                    out.extend_from_slice(&(selected.len() as u32).to_be_bytes());
                    for pcr in selected {
                        out.extend_from_slice(&32u16.to_be_bytes());
                        out.extend_from_slice(self.pcr_values.get(&pcr).unwrap_or(&[0u8; 32]));
                    }
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_START_AUTH_SESSION => {
                    let h = self.alloc_handle("session");
                    self.session_digests.insert(h, Vec::new());
                    let mut out = vec![0x80, 0x01, 0, 0, 0, 14, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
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
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_CREATE => {
                    let srk = read_u32_be(cmd, 10, "srk").unwrap();
                    if self.live_handles.get(&srk).map(String::as_str) != Some("srk") {
                        return Ok(Self::resp_error(0x0000_008B));
                    }
                    let sens_len = usize::from(read_u16_be(cmd, 27, "sens_len").unwrap());
                    let data_len = usize::from(read_u16_be(cmd, 31, "data_len").unwrap());
                    let secret = cmd[33..33 + data_len].to_vec();
                    let pub_off = 29 + sens_len;
                    let pub_len = usize::from(read_u16_be(cmd, pub_off, "pub_len").unwrap());
                    let public = cmd[pub_off + 2..pub_off + 2 + pub_len].to_vec();
                    let attrs = read_u32_be(&public, 4, "attrs").unwrap();
                    self.last_object_attrs = Some(attrs);
                    let pol_len = usize::from(read_u16_be(&public, 8, "pol_len").unwrap());
                    let policy = public[10..10 + pol_len].to_vec();
                    // Pack policy + secret in simulated outPrivate.
                    let mut priv_b = Vec::new();
                    priv_b.extend_from_slice(&(policy.len() as u16).to_be_bytes());
                    priv_b.extend_from_slice(&policy);
                    priv_b.extend_from_slice(&secret);
                    let mut params = Vec::new();
                    params.extend_from_slice(&(priv_b.len() as u16).to_be_bytes());
                    params.extend_from_slice(&priv_b);
                    params.extend_from_slice(&(public.len() as u16).to_be_bytes());
                    params.extend_from_slice(&public);
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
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
                    let h = self.alloc_handle("item");
                    self.sealed_store.insert(h, (policy, secret));
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0];
                    out.extend_from_slice(&h.to_be_bytes());
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_UNSEAL => {
                    let item = read_u32_be(cmd, 10, "item").unwrap();
                    let sess = read_u32_be(cmd, 18, "sess").unwrap();
                    let Some((policy, secret)) = self.sealed_store.get(&item) else {
                        return Ok(Self::resp_error(0x0000_008B));
                    };
                    if !policy.is_empty() {
                        let actual = self.session_digests.get(&sess).cloned().unwrap_or_default();
                        if &actual != policy {
                            return Ok(Self::resp_error(0x0000_099D)); // TPM_RC_POLICY_FAIL
                        }
                    }
                    let mut params = Vec::new();
                    params.extend_from_slice(&(secret.len() as u16).to_be_bytes());
                    params.extend_from_slice(secret);
                    let mut out = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
                    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
                    out.extend_from_slice(&params);
                    write_cmd_len(&mut out).unwrap();
                    Ok(Zeroizing::new(out))
                }
                TPM_CC_FLUSH_CONTEXT => {
                    let h = read_u32_be(cmd, 10, "flush").unwrap();
                    self.live_handles.remove(&h);
                    self.sealed_store.remove(&h);
                    self.session_digests.remove(&h);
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
        let secret = [0xABu8; 32];

        let sealed = dev.seal_secret_with_transport(&mut rm, &secret).unwrap();
        assert_eq!(&sealed[..8], SEALED_BLOB_V2_MAGIC);
        // Must clear userWithAuth (0x40) and set adminWithPolicy (0x80) => 0x92.
        assert_eq!(rm.last_object_attrs, Some(0x0000_0092));
        assert!(
            rm.live_handles.is_empty(),
            "all seal handles must be flushed"
        );

        let unsealed = dev.unseal_secret_with_transport(&mut rm, &sealed).unwrap();
        assert_eq!(&*unsealed, &secret);
        assert!(
            rm.live_handles.is_empty(),
            "all unseal handles must be flushed"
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

        let other_tpm = MockTpmDevice {
            manufacturer: Ok("OTHR".to_owned()),
            random_seed: 0x5a,
        };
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
}
