// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust TPM 2.0 CRB client operating directly against `/dev/tpmrm0` (ADR-0004).

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::PathBuf;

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
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_PW: u32 = 0x4000_0009;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const SEALED_BLOB_MAGIC: &[u8; 8] = b"IBTPMv1\0";
const MOCK_SEALED_MAGIC: &[u8; 8] = b"MOCKTPM1";
const MAX_SEALED_SECRET_LEN: usize = 128;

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

/// Live Linux `/dev/tpmrm0` resource-manager backend (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct LinuxTpmrmDevice {
    /// Device node path (typically `/dev/tpmrm0`).
    pub path: PathBuf,
}

impl LinuxTpmrmDevice {
    /// Constructs a live TPM backend pointing to `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn transact(&self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| TpmError::Io(format!("open {}: {e}", self.path.display())))?;
        dev.write_all(cmd)
            .map_err(|e| TpmError::Io(format!("write {}: {e}", self.path.display())))?;
        let mut buf = vec![0u8; 4096];
        let n = dev
            .read(&mut buf)
            .map_err(|e| TpmError::Io(format!("read {}: {e}", self.path.display())))?;
        buf.truncate(n);
        Ok(buf)
    }

    fn flush_best_effort(&self, handle: u32) {
        let _ = self.transact(&build_flush_context_cmd(handle));
    }
}

impl TpmBackend for LinuxTpmrmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        let cmd = build_get_capability_cmd();
        let resp = self.transact(&cmd)?;
        parse_get_capability_manufacturer(&resp)
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if num_bytes == 0 {
            return Err(TpmError::MalformedResponse(
                "get_random num_bytes must be positive".to_owned(),
            ));
        }
        let target = usize::from(num_bytes);
        let mut out = Vec::with_capacity(target);
        for _ in 0..4 {
            let remaining = u16::try_from(target - out.len()).unwrap_or(u16::MAX);
            let cmd = build_get_random_cmd(remaining);
            let resp = self.transact(&cmd)?;
            let chunk = parse_get_random_response(&resp)?;
            if chunk.is_empty() {
                return Err(TpmError::MalformedResponse(
                    "TPM2_GetRandom returned 0 bytes".to_owned(),
                ));
            }
            let take = chunk.len().min(target - out.len());
            out.extend_from_slice(&chunk[..take]);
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
        let srk_resp = self.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let create_res = (|| {
            let cmd = build_create_sealed_cmd(srk_handle, plaintext)?;
            let resp = self.transact(&cmd)?;
            let (priv_blob, pub_blob) = parse_create_response(&resp)?;
            encode_sealed_blob(&pub_blob, &priv_blob)
        })();
        self.flush_best_effort(srk_handle);
        create_res
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let (pub_blob, priv_blob) = decode_sealed_blob(sealed)?;
        let srk_resp = self.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let unseal_res = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = self.transact(&load_cmd)?;
            let item_handle = parse_load_response(&load_resp)?;
            let inner = (|| {
                let unseal_cmd = build_unseal_cmd(item_handle);
                let unseal_resp = self.transact(&unseal_cmd)?;
                parse_unseal_response(&unseal_resp)
            })();
            self.flush_best_effort(item_handle);
            inner
        })();
        self.flush_best_effort(srk_handle);
        unseal_res
    }
}

/// Deterministic in-memory TPM backend for offline unit tests and CI.
#[derive(Debug, Clone)]
pub struct MockTpmDevice {
    /// Fixed manufacturer string or simulated error.
    pub manufacturer: Result<String, String>,
    /// Fixed entropy byte returned by `get_random` and used to key mock SRK wrapping.
    pub random_seed: u8,
}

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
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(MOCK_SEALED_MAGIC),
            &mut buf,
        )
        .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;

        let mut out = Vec::with_capacity(MOCK_SEALED_MAGIC.len() + nonce_bytes.len() + buf.len());
        out.extend_from_slice(MOCK_SEALED_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let key = self.derive_mock_srk()?;
        let header_len = MOCK_SEALED_MAGIC.len() + 12;
        if sealed.len() < header_len || &sealed[..MOCK_SEALED_MAGIC.len()] != MOCK_SEALED_MAGIC {
            return Err(TpmError::MalformedResponse(
                "invalid mock TPM sealed blob header".to_owned(),
            ));
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&sealed[MOCK_SEALED_MAGIC.len()..header_len]);
        let mut ciphertext = Zeroizing::new(sealed[header_len..].to_vec());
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

/// Validates and parses the 10-byte TPM 2.0 CRB response header, decoding errors before payload bounds.
pub fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<usize, TpmError> {
    if resp.len() < 10 {
        return Err(TpmError::MalformedResponse(
            "response shorter than 10-byte header".to_owned(),
        ));
    }
    let tag = u16::from_be_bytes([resp[0], resp[1]]);
    if tag != expected_tag && tag != TPM_ST_NO_SESSIONS {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected TPM response tag 0x{tag:04x}"
        )));
    }
    let resp_size = usize::try_from(u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]))
        .map_err(|_| TpmError::MalformedResponse("responseSize overflow".to_owned()))?;
    if resp_size < 10 || resp_size != resp.len() {
        return Err(TpmError::MalformedResponse(format!(
            "responseSize={resp_size} does not match frame length {}",
            resp.len()
        )));
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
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
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&22u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_GET_CAPABILITY.to_be_bytes());
    cmd[10..14].copy_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    cmd[14..18].copy_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    cmd[18..22].copy_from_slice(&1u32.to_be_bytes());
    cmd
}

/// Encodes a `TPM2_GetRandom` CRB command requesting `num_bytes`.
#[must_use]
pub fn build_get_random_cmd(num_bytes: u16) -> [u8; 12] {
    let mut cmd = [0u8; 12];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_GET_RANDOM.to_be_bytes());
    cmd[10..12].copy_from_slice(&num_bytes.to_be_bytes());
    cmd
}

/// Encodes a `TPM2_FlushContext` command to release a transient handle.
#[must_use]
pub fn build_flush_context_cmd(handle: u32) -> [u8; 14] {
    let mut cmd = [0u8; 14];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&14u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_FLUSH_CONTEXT.to_be_bytes());
    cmd[10..14].copy_from_slice(&handle.to_be_bytes());
    cmd
}

fn push_password_auth(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    buf.extend_from_slice(&TPM_RH_PW.to_be_bytes()); // sessionHandle
    buf.extend_from_slice(&0u16.to_be_bytes()); // nonce.size
    buf.push(0); // sessionAttributes
    buf.extend_from_slice(&0u16.to_be_bytes()); // hmac.size
}

fn finalize_cmd_len(cmd: &mut [u8]) -> Result<(), TpmError> {
    let len = u32::try_from(cmd.len())
        .map_err(|_| TpmError::MalformedResponse("TPM command length overflow".to_owned()))?;
    cmd[2..6].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// Encodes a `TPM2_CreatePrimary` command creating a primary ECC NIST P-256 Storage Root Key.
#[must_use]
pub fn build_create_primary_srk_cmd() -> Vec<u8> {
    let mut cmd = Vec::with_capacity(64);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE_PRIMARY.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
    push_password_auth(&mut cmd);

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

    let len = u32::try_from(cmd.len()).unwrap_or(0);
    cmd[2..6].copy_from_slice(&len.to_be_bytes());
    cmd
}

/// Encodes a `TPM2_Create` command wrapping `plaintext` inside a sealed `TPM_ALG_KEYEDHASH` object.
pub fn build_create_sealed_cmd(srk_handle: u32, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
    let data_len = u16::try_from(plaintext.len())
        .map_err(|_| TpmError::MalformedResponse("plaintext exceeds u16".to_owned()))?;
    let sens_inner_len = data_len
        .checked_add(4)
        .ok_or_else(|| TpmError::MalformedResponse("sensitive length overflow".to_owned()))?;

    let mut cmd = Vec::with_capacity(64 + plaintext.len());
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_password_auth(&mut cmd);

    cmd.extend_from_slice(&sens_inner_len.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes()); // userAuth.size
    cmd.extend_from_slice(&data_len.to_be_bytes()); // data.size
    cmd.extend_from_slice(plaintext);

    // inPublic: TPM_ALG_KEYEDHASH sealed data object (fixedTPM | fixedParent | userWithAuth)
    let mut public = Vec::with_capacity(14);
    public.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&0x0000_0052u32.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // scheme
    public.extend_from_slice(&0u16.to_be_bytes()); // unique

    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmError::MalformedResponse("public size overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
    cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR.count

    finalize_cmd_len(&mut cmd)?;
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

    let mut cmd = Vec::with_capacity(32 + priv_blob.len() + pub_blob.len());
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_LOAD.to_be_bytes());
    cmd.extend_from_slice(&srk_handle.to_be_bytes());
    push_password_auth(&mut cmd);
    cmd.extend_from_slice(&priv_len.to_be_bytes());
    cmd.extend_from_slice(priv_blob);
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(pub_blob);
    finalize_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Encodes a `TPM2_Unseal` command for a loaded sealed object handle.
#[must_use]
pub fn build_unseal_cmd(item_handle: u32) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(28);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_UNSEAL.to_be_bytes());
    cmd.extend_from_slice(&item_handle.to_be_bytes());
    push_password_auth(&mut cmd);
    let len = u32::try_from(cmd.len()).unwrap_or(0);
    cmd[2..6].copy_from_slice(&len.to_be_bytes());
    cmd
}

/// Parses the transient handle returned by `TPM2_CreatePrimary`.
pub fn parse_create_primary_response(resp: &[u8]) -> Result<u32, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    if resp.len() < 14 {
        return Err(TpmError::MalformedResponse(
            "CreatePrimary response truncated".to_owned(),
        ));
    }
    Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
}

/// Parses `(outPrivate, outPublic)` from a `TPM2_Create` response.
pub fn parse_create_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    if resp.len() < 16 {
        return Err(TpmError::MalformedResponse(
            "Create response truncated".to_owned(),
        ));
    }
    let param_size = usize::try_from(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmError::MalformedResponse("parameter offset overflow".to_owned()))?;
    if resp.len() < param_end || param_size < 4 {
        return Err(TpmError::MalformedResponse(
            "Create parameter slice truncated".to_owned(),
        ));
    }
    let params = &resp[14..param_end];
    let priv_len = usize::from(u16::from_be_bytes([params[0], params[1]]));
    let priv_end = 2 + priv_len;
    if params.len() < priv_end + 2 {
        return Err(TpmError::MalformedResponse(
            "Create outPrivate truncated".to_owned(),
        ));
    }
    let priv_blob = params[2..priv_end].to_vec();
    let pub_len = usize::from(u16::from_be_bytes([params[priv_end], params[priv_end + 1]]));
    let pub_end = priv_end + 2 + pub_len;
    if params.len() < pub_end {
        return Err(TpmError::MalformedResponse(
            "Create outPublic truncated".to_owned(),
        ));
    }
    let pub_blob = params[priv_end + 2..pub_end].to_vec();
    Ok((priv_blob, pub_blob))
}

/// Parses the loaded object handle from a `TPM2_Load` response.
pub fn parse_load_response(resp: &[u8]) -> Result<u32, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    if resp.len() < 14 {
        return Err(TpmError::MalformedResponse(
            "Load response truncated".to_owned(),
        ));
    }
    Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
}

/// Parses the unsealed sensitive bytes from a `TPM2_Unseal` response into zeroizing storage.
pub fn parse_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    if resp.len() < 16 {
        return Err(TpmError::MalformedResponse(
            "Unseal response truncated".to_owned(),
        ));
    }
    let param_size = usize::try_from(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
        .map_err(|_| TpmError::MalformedResponse("parameterSize overflow".to_owned()))?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmError::MalformedResponse("parameter offset overflow".to_owned()))?;
    if resp.len() < param_end || param_size < 2 {
        return Err(TpmError::MalformedResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let params = &resp[14..param_end];
    let data_len = usize::from(u16::from_be_bytes([params[0], params[1]]));
    if params.len() < 2 + data_len {
        return Err(TpmError::MalformedResponse(
            "Unseal outData truncated".to_owned(),
        ));
    }
    Ok(Zeroizing::new(params[2..2 + data_len].to_vec()))
}

fn encode_sealed_blob(pub_blob: &[u8], priv_blob: &[u8]) -> Result<Vec<u8>, TpmError> {
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmError::MalformedResponse("private blob overflow".to_owned()))?;
    let mut out =
        Vec::with_capacity(SEALED_BLOB_MAGIC.len() + 4 + pub_blob.len() + priv_blob.len());
    out.extend_from_slice(SEALED_BLOB_MAGIC);
    out.extend_from_slice(&pub_len.to_be_bytes());
    out.extend_from_slice(pub_blob);
    out.extend_from_slice(&priv_len.to_be_bytes());
    out.extend_from_slice(priv_blob);
    Ok(out)
}

fn decode_sealed_blob(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    let min_len = SEALED_BLOB_MAGIC.len() + 4;
    if blob.len() < min_len || &blob[..SEALED_BLOB_MAGIC.len()] != SEALED_BLOB_MAGIC {
        return Err(TpmError::MalformedResponse(
            "invalid sealed TPM blob magic".to_owned(),
        ));
    }
    let mut pos = SEALED_BLOB_MAGIC.len();
    let pub_len = usize::from(u16::from_be_bytes([blob[pos], blob[pos + 1]]));
    pos += 2;
    if blob.len() < pos + pub_len + 2 {
        return Err(TpmError::MalformedResponse(
            "sealed TPM public blob truncated".to_owned(),
        ));
    }
    let pub_blob = blob[pos..pos + pub_len].to_vec();
    pos += pub_len;
    let priv_len = usize::from(u16::from_be_bytes([blob[pos], blob[pos + 1]]));
    pos += 2;
    if blob.len() != pos + priv_len {
        return Err(TpmError::MalformedResponse(
            "sealed TPM private blob length mismatch".to_owned(),
        ));
    }
    let priv_blob = blob[pos..pos + priv_len].to_vec();
    Ok((pub_blob, priv_blob))
}

/// Parses a `TPM2_GetCapability(TPM_PT_MANUFACTURER)` response and returns the 4-char vendor tag.
pub fn parse_get_capability_manufacturer(resp: &[u8]) -> Result<String, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    // 10-byte header + 1 moreData + 4 cap + 4 count + 4 prop + 4 value = 27 bytes
    if resp.len() < 27 {
        return Err(TpmError::MalformedResponse(
            "capability response truncated".to_owned(),
        ));
    }
    let echoed_cap = u32::from_be_bytes([resp[11], resp[12], resp[13], resp[14]]);
    if echoed_cap != TPM_CAP_TPM_PROPERTIES {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected capability 0x{echoed_cap:08x}"
        )));
    }
    let count = u32::from_be_bytes([resp[15], resp[16], resp[17], resp[18]]);
    if count == 0 {
        return Err(TpmError::MalformedResponse(
            "empty capability property list".to_owned(),
        ));
    }
    let echoed_prop = u32::from_be_bytes([resp[19], resp[20], resp[21], resp[22]]);
    if echoed_prop != TPM_PT_MANUFACTURER {
        return Err(TpmError::MalformedResponse(format!(
            "unexpected property 0x{echoed_prop:08x}"
        )));
    }
    let val_bytes = &resp[23..27];
    if val_bytes.iter().all(|b| b.is_ascii_graphic()) {
        Ok(String::from_utf8_lossy(val_bytes).into_owned())
    } else {
        let raw = u32::from_be_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
        Ok(format!("0x{raw:08x}"))
    }
}

/// Parses a `TPM2_GetRandom` response packet and extracts returned entropy bytes.
pub fn parse_get_random_response(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    if resp.len() < 12 {
        return Err(TpmError::MalformedResponse(
            "GetRandom response shorter than 12 bytes".to_owned(),
        ));
    }
    let len = usize::from(u16::from_be_bytes([resp[10], resp[11]]));
    if resp.len() != 12 + len {
        return Err(TpmError::MalformedResponse(
            "GetRandom payload length mismatch".to_owned(),
        ));
    }
    Ok(resp[12..12 + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Error response code triggers ResponseCode error even in a 10-byte error packet.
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

        // GetRandom decodes 10-byte TPM2 errors before payload length check (B4 fix).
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

        // Exercise SRK seal/unseal wire builders & parsers.
        let srk_cmd = build_create_primary_srk_cmd();
        assert_eq!(&srk_cmd[0..2], &TPM_ST_SESSIONS.to_be_bytes());
        assert_eq!(&srk_cmd[6..10], &TPM_CC_CREATE_PRIMARY.to_be_bytes());
        let srk_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 1];
        assert_eq!(
            parse_create_primary_response(&srk_resp).unwrap(),
            0x8000_0001
        );
        // SESSIONS header error returned in 0x8001 frame still yields ResponseCode.
        assert_eq!(
            parse_create_primary_response(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01]),
            Err(TpmError::ResponseCode(0x0101))
        );

        let create_cmd = build_create_sealed_cmd(0x8000_0001, b"secret-kek").unwrap();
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
        assert_eq!(
            u32::from_be_bytes([load_cmd[2], load_cmd[3], load_cmd[4], load_cmd[5]]) as usize,
            load_cmd.len()
        );
        let load_resp = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0, 0, 0x80, 0, 0, 2];
        assert_eq!(parse_load_response(&load_resp).unwrap(), 0x8000_0002);
        assert!(parse_load_response(&[0x80, 0x02, 0, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]).is_err());

        let unseal_cmd = build_unseal_cmd(0x8000_0002);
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
        assert_eq!(decode_sealed_blob(&blob).unwrap(), (pub_b, priv_b));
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

        // Exercise zero property count & non-ASCII raw manufacturer tag branches.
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
