// SPDX-License-Identifier: Apache-2.0
//! TPM 2.0 command frame builders, response parsers, encrypted session framing,
//! and `IBTPMv1\0` / `IBTPMv2\0` sealed blob codecs.

use aws_lc_rs::cipher::{
    AES_128, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use zeroize::Zeroizing;

use crate::{
    SEALED_BLOB_MAGIC, SEALED_BLOB_V2_MAGIC, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC,
    TPM_ALG_KEYEDHASH, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CAP_TPM_PROPERTIES, TPM_CC_CREATE,
    TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT, TPM_CC_GET_CAPABILITY, TPM_CC_GET_RANDOM,
    TPM_CC_LOAD, TPM_CC_PCR_READ, TPM_CC_POLICY_GET_DIGEST, TPM_CC_POLICY_PCR,
    TPM_CC_START_AUTH_SESSION, TPM_CC_STARTUP, TPM_CC_UNSEAL, TPM_ECC_NIST_P256,
    TPM_OBJ_ATTR_ADMIN_WITH_POLICY, TPM_OBJ_ATTR_FIXED_PARENT, TPM_OBJ_ATTR_FIXED_TPM,
    TPM_OBJ_ATTR_USER_WITH_AUTH, TPM_PT_MANUFACTURER, TPM_RC_POLICY_FAIL, TPM_RC_POLICY_FAIL_BASE,
    TPM_RH_NULL, TPM_RH_OWNER, TPM_RH_PW, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS,
    TPMA_SESSION_CONTINUE, TPMA_SESSION_DECRYPT, TpmWireError, canonical_pcr_indices,
    compute_create_cp_hash, compute_session_hmac, copy_ecc_coord_32, kdfa_sha256,
    push_auth_session, push_pcr_selection_list, read_slice, read_tpm2b, read_u16_be, read_u32_be,
    write_cmd_len,
};

/// Extracted ECC NIST P-256 SRK public coordinates and TPM2 `Name` (`(x, y, name)`).
pub type SrkEccPointAndName = ([u8; 32], [u8; 32], Vec<u8>);

/// Decoded sealed blob components: `(pcr_indices, pub_blob, priv_blob)`.
pub type DecodedSealedBlob = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Validates and parses the 10-byte TPM 2.0 response header, decoding policy failures and error
/// codes before tag checks.
pub fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<usize, TpmWireError> {
    if resp.len() < 10 {
        return Err(TpmWireError::MalformedResponse(
            "response shorter than 10-byte header".to_owned(),
        ));
    }
    let tag = read_u16_be(resp, 0, "header tag")?;
    if tag != expected_tag && tag != TPM_ST_NO_SESSIONS {
        return Err(TpmWireError::MalformedResponse(format!(
            "unexpected TPM response tag 0x{tag:04x}"
        )));
    }
    let resp_size = usize::try_from(read_u32_be(resp, 2, "responseSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("responseSize overflow".to_owned()))?;
    if resp_size < 10 || resp_size != resp.len() {
        return Err(TpmWireError::MalformedResponse(format!(
            "responseSize={resp_size} does not match frame length {}",
            resp.len()
        )));
    }
    let rc = read_u32_be(resp, 6, "responseCode")?;
    if rc != 0 {
        if rc == TPM_RC_POLICY_FAIL || (rc & 0x0FF) == TPM_RC_POLICY_FAIL_BASE {
            return Err(TpmWireError::PolicyFailed(rc));
        }
        return Err(TpmWireError::ResponseCode(rc));
    }
    if tag != expected_tag {
        return Err(TpmWireError::MalformedResponse(format!(
            "expected TPM tag 0x{expected_tag:04x}, got 0x{tag:04x}"
        )));
    }
    Ok(resp_size)
}

/// Encodes a `TPM2_Startup(TPM_SU_CLEAR)` command.
#[must_use]
pub fn build_startup_cmd() -> [u8; 12] {
    let mut cmd = [0u8; 12];
    if let Some(s) = cmd.get_mut(0..2) {
        s.copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(2..6) {
        s.copy_from_slice(&12u32.to_be_bytes());
    }
    if let Some(s) = cmd.get_mut(6..10) {
        s.copy_from_slice(&TPM_CC_STARTUP.to_be_bytes());
    }
    // bytes 10..12 remain 0x0000 (TPM_SU_CLEAR).
    cmd
}

/// Encodes a `TPM2_GetCapability` command querying `TPM_PT_MANUFACTURER`.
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

/// Encodes a `TPM2_GetRandom` command requesting `num_bytes`.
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

/// Encodes a `TPM2_FlushContext` command releasing transient `handle`.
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
pub fn build_pcr_read_cmd(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    let mut cmd = Vec::with_capacity(20);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_PCR_READ.to_be_bytes());
    push_pcr_selection_list(&mut cmd, pcr_indices)?;
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Parses a `TPM2_PCR_Read` response and returns the SHA-256 digest over concatenated PCR values.
pub fn parse_pcr_read_digest(resp: &[u8], expected_count: usize) -> Result<[u8; 32], TpmWireError> {
    parse_pcr_read_digest_checked(resp, expected_count, None)
}

/// Parses a `TPM2_PCR_Read` response verifying the echoed `pcrSelectionOut` matches `TPM_ALG_SHA256`
/// and the exact 24-bit bitmap for `expected_indices`, every digest is 32 bytes, and there are no
/// trailing bytes.
pub fn parse_pcr_read_digest_for_indices(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<[u8; 32], TpmWireError> {
    let expected_bitmap = crate::encode_pcr_selection(expected_indices)?;
    parse_pcr_read_digest_checked(resp, expected_indices.len(), Some(expected_bitmap))
}

fn parse_pcr_read_raw_checked(
    resp: &[u8],
    expected_count: usize,
    expected_bitmap: Option<[u8; 3]>,
) -> Result<Vec<[u8; 32]>, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let mut pos = 14usize;
    let sel_count =
        usize::try_from(read_u32_be(resp, pos, "pcrSelectionOut.count")?).map_err(|_| {
            TpmWireError::MalformedResponse("pcrSelectionOut.count overflow".to_owned())
        })?;
    if sel_count != 1 {
        return Err(TpmWireError::MalformedResponse(format!(
            "pcrSelectionOut.count {sel_count} != 1"
        )));
    }
    pos = pos.checked_add(4).ok_or_else(|| {
        TpmWireError::MalformedResponse("pcrSelectionOut offset overflow".to_owned())
    })?;
    let hash_alg = read_u16_be(resp, pos, "pcrSelectionOut.hash")?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(TpmWireError::MalformedResponse(format!(
            "pcrSelectionOut.hash 0x{hash_alg:04x} != TPM_ALG_SHA256"
        )));
    }
    let sizeof_select = usize::from(
        *read_slice(
            resp,
            pos.checked_add(2).ok_or_else(|| {
                TpmWireError::MalformedResponse("selection offset overflow".to_owned())
            })?,
            1,
            "sizeofSelect",
        )?
        .first()
        .ok_or_else(|| TpmWireError::MalformedResponse("sizeofSelect missing".to_owned()))?,
    );
    if sizeof_select != 3 {
        return Err(TpmWireError::MalformedResponse(format!(
            "pcrSelectionOut.sizeofSelect {sizeof_select} != 3"
        )));
    }
    let select_bytes = read_slice(
        resp,
        pos.checked_add(3).ok_or_else(|| {
            TpmWireError::MalformedResponse("pcrSelect offset overflow".to_owned())
        })?,
        3,
        "pcrSelect",
    )?;
    let actual_bitmap = [select_bytes[0], select_bytes[1], select_bytes[2]];
    if let Some(exp) = expected_bitmap {
        if actual_bitmap != exp {
            return Err(TpmWireError::MalformedResponse(format!(
                "pcrSelectionOut bitmap {actual_bitmap:?} != expected {exp:?}"
            )));
        }
    } else {
        let bits = usize::try_from(
            actual_bitmap[0].count_ones()
                + actual_bitmap[1].count_ones()
                + actual_bitmap[2].count_ones(),
        )
        .unwrap_or(0);
        if bits != expected_count {
            return Err(TpmWireError::MalformedResponse(format!(
                "pcrSelectionOut selected {bits} PCRs, expected {expected_count}"
            )));
        }
    }
    pos = pos
        .checked_add(6)
        .ok_or_else(|| TpmWireError::MalformedResponse("selection entry overflow".to_owned()))?;
    let digest_count = usize::try_from(read_u32_be(resp, pos, "pcrValues.count")?)
        .map_err(|_| TpmWireError::MalformedResponse("pcrValues.count overflow".to_owned()))?;
    if digest_count != expected_count {
        return Err(TpmWireError::MalformedResponse(format!(
            "PCR read returned {digest_count} digests, expected {expected_count}"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| TpmWireError::MalformedResponse("pcrValues offset overflow".to_owned()))?;
    let mut values = Vec::with_capacity(digest_count);
    for _ in 0..digest_count {
        let d_len = usize::from(read_u16_be(resp, pos, "pcrDigest.size")?);
        if d_len != 32 {
            return Err(TpmWireError::MalformedResponse(format!(
                "PCR digest length {d_len} != 32"
            )));
        }
        pos = pos
            .checked_add(2)
            .ok_or_else(|| TpmWireError::MalformedResponse("pcrDigest size overflow".to_owned()))?;
        let d_bytes = read_slice(resp, pos, d_len, "pcrDigest.buffer")?;
        let arr: [u8; 32] = d_bytes.try_into().map_err(|_| {
            TpmWireError::MalformedResponse("unexpected SHA-256 digest length".to_owned())
        })?;
        values.push(arr);
        pos = pos.checked_add(d_len).ok_or_else(|| {
            TpmWireError::MalformedResponse("pcrDigest advance overflow".to_owned())
        })?;
    }
    if pos != resp.len() {
        return Err(TpmWireError::MalformedResponse(format!(
            "TPM2_PCR_Read response has {} trailing byte(s)",
            resp.len().saturating_sub(pos)
        )));
    }
    Ok(values)
}

fn parse_pcr_read_digest_checked(
    resp: &[u8],
    expected_count: usize,
    expected_bitmap: Option<[u8; 3]>,
) -> Result<[u8; 32], TpmWireError> {
    let values = parse_pcr_read_raw_checked(resp, expected_count, expected_bitmap)?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    for v in &values {
        ctx.update(v);
    }
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("unexpected SHA-256 digest length".to_owned()))
}

/// Parses a `TPM2_PCR_Read` response into sorted `(pcr_index, sha256_digest)` pairs after
/// verifying the echoed `pcrSelectionOut` matches `expected_indices` and there are no trailing bytes.
pub fn parse_pcr_read_values_for_indices(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<Vec<(u8, [u8; 32])>, TpmWireError> {
    let canonical = canonical_pcr_indices(expected_indices)?;
    let expected_bitmap = crate::encode_pcr_selection(&canonical)?;
    let raw = parse_pcr_read_raw_checked(resp, canonical.len(), Some(expected_bitmap))?;
    Ok(canonical.into_iter().zip(raw).collect())
}

/// Reads the live SHA-256 values of `pcr_indices` from `transport`, returning sorted `(idx, digest)` pairs.
pub fn read_pcr_values(
    transport: &mut dyn crate::TpmWireTransport,
    pcr_indices: &[u8],
) -> Result<Vec<(u8, [u8; 32])>, TpmWireError> {
    let canonical = canonical_pcr_indices(pcr_indices)?;
    if canonical.is_empty() {
        return Err(TpmWireError::InvalidInput(
            "at least one PCR index is required".to_owned(),
        ));
    }
    let cmd = build_pcr_read_cmd(&canonical)?;
    let resp = transport.transact(&cmd)?;
    parse_pcr_read_values_for_indices(&resp, &canonical)
}

/// Encodes an unsalted, unbound `TPM2_StartAuthSession` command (`TPM_SE_TRIAL` or `TPM_SE_POLICY`).
#[must_use]
pub fn build_start_auth_session_cmd(session_type: u8, nonce_caller: &[u8; 16]) -> Vec<u8> {
    let mut cmd = Vec::with_capacity(43);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(nonce_caller);
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.push(session_type);
    cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

/// Parses the session handle returned by `TPM2_StartAuthSession`.
pub fn parse_start_auth_session_response(resp: &[u8]) -> Result<u32, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    read_u32_be(resp, 10, "sessionHandle")
}

/// Encodes an ECDH-salted AES-128-CFB `TPM2_StartAuthSession` command.
#[must_use]
pub fn build_start_auth_session_salted_cmd(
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

/// Parses `(session_handle, nonce_tpm)` from a salted `TPM2_StartAuthSession` response.
pub fn parse_start_auth_session_salted_response(
    resp: &[u8],
) -> Result<(u32, Vec<u8>), TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let handle = read_u32_be(resp, 10, "sessionHandle")?;
    let mut off = 14usize;
    let nonce = read_tpm2b(resp, &mut off, "StartAuthSession nonceTPM")?;
    if nonce.len() < 16 || off != resp.len() {
        return Err(TpmWireError::MalformedResponse(
            "invalid StartAuthSession nonceTPM".to_owned(),
        ));
    }
    Ok((handle, nonce.to_vec()))
}

/// Encodes a `TPM2_PolicyPCR` command binding `session_handle` to `pcr_indices` (and optional digest).
pub fn build_policy_pcr_cmd(
    session_handle: u32,
    pcr_digest: Option<&[u8]>,
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmWireError> {
    let digest_bytes = pcr_digest.unwrap_or(&[]);
    let digest_len = u16::try_from(digest_bytes.len())
        .map_err(|_| TpmWireError::MalformedResponse("pcrDigest exceeds u16".to_owned()))?;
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

/// Encodes a `TPM2_PolicyPCR` command with an explicit SHA-256 `pcr_digest` slice.
pub fn build_policy_pcr_with_digest_cmd(
    session_handle: u32,
    pcr_digest: &[u8],
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmWireError> {
    build_policy_pcr_cmd(session_handle, Some(pcr_digest), pcr_indices)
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
pub fn parse_policy_get_digest_response(resp: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let len = usize::from(read_u16_be(resp, 10, "policyDigest.size")?);
    let bytes = read_slice(resp, 12, len, "policyDigest.buffer")?;
    Ok(bytes.to_vec())
}

/// Encodes a `TPM2_CreatePrimary` command creating an ECC NIST P-256 Storage Root Key.
#[must_use]
pub fn build_create_primary_srk_cmd() -> Vec<u8> {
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

/// Parses the transient handle returned by `TPM2_CreatePrimary`.
pub fn parse_create_primary_response(resp: &[u8]) -> Result<u32, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    read_u32_be(resp, 10, "CreatePrimary handle")
}

/// Parses the ECC NIST P-256 public coordinates and TPM2 `Name` from a `TPM2_CreatePrimary` reply.
pub fn parse_create_primary_ecc_and_name(resp: &[u8]) -> Result<SrkEccPointAndName, TpmWireError> {
    let param_size = usize::try_from(read_u32_be(resp, 14, "CreatePrimary parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 18, param_size, "CreatePrimary params")?;
    let mut off = 0usize;
    let public = read_tpm2b(params, &mut off, "SRK outPublic")?;
    let mut p = 0usize;
    let obj_type = read_u16_be(public, p, "SRK public.type")?;
    p += 2;
    if obj_type != TPM_ALG_ECC {
        return Err(TpmWireError::MalformedResponse(format!(
            "expected ECC SRK (0x{TPM_ALG_ECC:04x}), got 0x{obj_type:04x}"
        )));
    }
    let name_alg = read_u16_be(public, p, "SRK nameAlg")?;
    p += 2;
    if name_alg != TPM_ALG_SHA256 {
        return Err(TpmWireError::MalformedResponse(format!(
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
        return Err(TpmWireError::MalformedResponse(format!(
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

/// Parses `(x, y)` coordinates of the ECC P-256 SRK from a `TPM2_CreatePrimary` reply.
pub fn parse_create_primary_ecc_point(resp: &[u8]) -> Result<([u8; 32], [u8; 32]), TpmWireError> {
    let (x, y, _) = parse_create_primary_ecc_and_name(resp)?;
    Ok((x, y))
}

/// Builds the `TPMT_PUBLIC` area for a sealed `TPM_ALG_KEYEDHASH` object.
///
/// When `auth_policy` is non-empty, `userWithAuth` is cleared and `adminWithPolicy` is set so
/// `TPM_RH_PW` cannot bypass the policy.
pub fn build_sealed_public_area(auth_policy: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    let policy_len = u16::try_from(auth_policy.len())
        .map_err(|_| TpmWireError::MalformedResponse("authPolicy exceeds u16".to_owned()))?;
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
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes());
    Ok(public)
}

/// Encodes an unencrypted `TPM2_Create` command wrapping `plaintext` inside a sealed object.
pub fn build_create_sealed_cmd(
    srk_handle: u32,
    plaintext: &[u8],
    auth_policy: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    let data_len = u16::try_from(plaintext.len())
        .map_err(|_| TpmWireError::MalformedResponse("plaintext exceeds u16".to_owned()))?;
    let sens_inner_len = data_len
        .checked_add(4)
        .ok_or_else(|| TpmWireError::MalformedResponse("sensitive length overflow".to_owned()))?;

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
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&data_len.to_be_bytes());
    cmd.extend_from_slice(plaintext);

    let public = build_sealed_public_area(auth_policy)?;
    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmWireError::MalformedResponse("public size overflow".to_owned()))?;
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());

    write_cmd_len(cmd.as_mut_slice())?;
    Ok(cmd)
}

/// Parameters for [`build_create_sealed_encrypted_cmd`].
pub struct EncryptedCreateParams<'a> {
    /// Transient SRK handle.
    pub srk_handle: u32,
    /// TPM2 `Name` of the SRK object.
    pub srk_name: &'a [u8],
    /// Salted session handle from `TPM2_StartAuthSession`.
    pub session_handle: u32,
    /// Derived 32-byte `sessionKey`.
    pub session_key: &'a [u8; 32],
    /// Fresh 16-byte caller nonce for `TPM2_Create`.
    pub nonce_caller: &'a [u8; 16],
    /// Latest TPM nonce returned by `TPM2_StartAuthSession`.
    pub nonce_tpm: &'a [u8],
    /// Secret payload to seal under AES-128-CFB command encryption.
    pub plaintext: &'a [u8],
    /// Optional `TPM2_PolicyPCR` authorization digest.
    pub auth_policy: &'a [u8],
}

/// Encodes an ECDH-salted AES-128-CFB encrypted `TPM2_Create` command with session HMAC.
pub fn build_create_sealed_encrypted_cmd(
    p: &EncryptedCreateParams<'_>,
) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    let data_len = u16::try_from(p.plaintext.len())
        .map_err(|_| TpmWireError::MalformedResponse("plaintext exceeds u16".to_owned()))?;
    let sens_inner_len = data_len
        .checked_add(4)
        .ok_or_else(|| TpmWireError::MalformedResponse("sensitive length overflow".to_owned()))?;

    let mut in_sensitive_body = Zeroizing::new(Vec::with_capacity(usize::from(sens_inner_len)));
    in_sensitive_body.extend_from_slice(&0u16.to_be_bytes());
    in_sensitive_body.extend_from_slice(&data_len.to_be_bytes());
    in_sensitive_body.extend_from_slice(p.plaintext);

    let key_iv = kdfa_sha256(p.session_key, b"CFB\0", p.nonce_caller, p.nonce_tpm)?;
    let aes_key = read_slice(key_iv.as_slice(), 0, 16, "create CFB AES key")?;
    let iv_bytes: [u8; IV_LEN_128_BIT] = read_slice(key_iv.as_slice(), 16, 16, "create CFB IV")?
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("create CFB IV slice".to_owned()))?;
    let unbound = UnboundCipherKey::new(&AES_128, aes_key)
        .map_err(|_| TpmWireError::MalformedResponse("AES-128 key init failed".to_owned()))?;
    let enc = EncryptingKey::cfb128(unbound).map_err(|_| {
        TpmWireError::MalformedResponse("AES-128-CFB encrypt init failed".to_owned())
    })?;
    enc.less_safe_encrypt(
        in_sensitive_body.as_mut_slice(),
        EncryptionContext::Iv128(FixedLength::from(&iv_bytes)),
    )
    .map_err(|_| TpmWireError::MalformedResponse("AES-128-CFB encrypt failed".to_owned()))?;

    let public = build_sealed_public_area(p.auth_policy)?;
    let pub_len = u16::try_from(public.len())
        .map_err(|_| TpmWireError::MalformedResponse("public size overflow".to_owned()))?;

    let mut params = Vec::with_capacity(
        2usize
            .saturating_add(in_sensitive_body.len())
            .saturating_add(2)
            .saturating_add(public.len())
            .saturating_add(6),
    );
    params.extend_from_slice(&sens_inner_len.to_be_bytes());
    params.extend_from_slice(in_sensitive_body.as_slice());
    params.extend_from_slice(&pub_len.to_be_bytes());
    params.extend_from_slice(&public);
    params.extend_from_slice(&0u16.to_be_bytes());
    params.extend_from_slice(&0u32.to_be_bytes());

    let cp_hash = compute_create_cp_hash(p.srk_name, &params)?;
    let session_attrs = TPMA_SESSION_CONTINUE | TPMA_SESSION_DECRYPT;
    let cmd_hmac = compute_session_hmac(
        p.session_key,
        &cp_hash,
        p.nonce_caller,
        p.nonce_tpm,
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
    cmd.extend_from_slice(&p.srk_handle.to_be_bytes());
    cmd.extend_from_slice(&auth_len.to_be_bytes());
    cmd.extend_from_slice(&p.session_handle.to_be_bytes());
    cmd.extend_from_slice(&16u16.to_be_bytes());
    cmd.extend_from_slice(p.nonce_caller);
    cmd.push(session_attrs);
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(&cmd_hmac);
    cmd.extend_from_slice(&params);

    write_cmd_len(cmd.as_mut_slice())?;
    Ok(cmd)
}

/// Parses `(outPrivate, outPublic)` from a `TPM2_Create` response.
pub fn parse_create_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Create parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 4 {
        return Err(TpmWireError::MalformedResponse(
            "Create parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Create parameter slice")?;
    let mut off = 0usize;
    let priv_blob = read_tpm2b(params, &mut off, "Create outPrivate")?.to_vec();
    let pub_blob = read_tpm2b(params, &mut off, "Create outPublic")?.to_vec();
    Ok((priv_blob, pub_blob))
}

/// Verifies the response HMAC and parses `(outPrivate, outPublic)` from an encrypted `TPM2_Create`.
pub fn parse_create_encrypted_response(
    resp: &[u8],
    session_key: &[u8; 32],
    create_nonce_caller: &[u8; 16],
) -> Result<(Vec<u8>, Vec<u8>), TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Create parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 4 {
        return Err(TpmWireError::MalformedResponse(
            "Create parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Create parameter slice")?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmWireError::MalformedResponse("Create params end overflow".to_owned()))?;
    let auth_resp = resp
        .get(param_end..)
        .ok_or_else(|| TpmWireError::MalformedResponse("Create auth area missing".to_owned()))?;

    let mut aoff = 0usize;
    let resp_nonce_tpm = read_tpm2b(auth_resp, &mut aoff, "Create resp nonceTPM")?;
    let resp_attrs = *auth_resp.get(aoff).ok_or_else(|| {
        TpmWireError::MalformedResponse("missing Create sessionAttributes".to_owned())
    })?;
    aoff = aoff.saturating_add(1);
    let resp_hmac = read_tpm2b(auth_resp, &mut aoff, "Create resp HMAC")?;
    if resp_hmac.len() != 32 || aoff != auth_resp.len() {
        return Err(TpmWireError::MalformedResponse(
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
        TpmWireError::MalformedResponse("TPM2_Create response HMAC verification failed".to_owned())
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
) -> Result<Vec<u8>, TpmWireError> {
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("private blob overflow".to_owned()))?;
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("public blob overflow".to_owned()))?;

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

/// Parses the loaded object handle from a `TPM2_Load` response.
pub fn parse_load_response(resp: &[u8]) -> Result<u32, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    read_u32_be(resp, 10, "Load handle")
}

/// Parses the `TPM2B_NAME` returned in a `TPM2_Load` response.
pub fn parse_load_item_name(resp: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    let param_size = usize::try_from(read_u32_be(resp, 14, "Load parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("Load parameterSize overflow".to_owned()))?;
    let params = read_slice(resp, 18, param_size, "Load params")?;
    let mut off = 0usize;
    let name = read_tpm2b(params, &mut off, "Load TPM2B_NAME")?;
    if name.is_empty() || off != params.len() {
        return Err(TpmWireError::MalformedResponse(
            "invalid Load TPM2B_NAME length".to_owned(),
        ));
    }
    Ok(name.to_vec())
}

/// Encodes an unencrypted `TPM2_Unseal` command authorized by `auth_session_handle`.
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

/// Encodes an encrypted-response `TPM2_Unseal` command with session HMAC.
#[must_use]
pub fn build_unseal_encrypted_cmd(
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

/// Parses an unencrypted `TPM2_Unseal` response into zeroizing storage.
pub fn parse_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Unseal parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 2 {
        return Err(TpmWireError::MalformedResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let params = read_slice(resp, 14, param_size, "Unseal parameter slice")?;
    let data_len = usize::from(read_u16_be(params, 0, "Unseal outData size")?);
    let data = read_slice(params, 2, data_len, "Unseal outData")?;
    Ok(Zeroizing::new(data.to_vec()))
}

/// Verifies encrypt-then-MAC response HMAC and decrypts an AES-128-CFB `TPM2_Unseal` response.
pub fn parse_unseal_encrypted_response(
    resp: &[u8],
    session_key: &[u8; 32],
    unseal_nonce_caller: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_SESSIONS)?;
    let param_size = usize::try_from(read_u32_be(resp, 10, "Unseal parameterSize")?)
        .map_err(|_| TpmWireError::MalformedResponse("parameterSize overflow".to_owned()))?;
    if param_size < 2 {
        return Err(TpmWireError::MalformedResponse(
            "Unseal parameter slice truncated".to_owned(),
        ));
    }
    let enc_params = read_slice(resp, 14, param_size, "Unseal encrypted params")?;
    let param_end = 14usize
        .checked_add(param_size)
        .ok_or_else(|| TpmWireError::MalformedResponse("Unseal params end overflow".to_owned()))?;
    let auth_resp = resp
        .get(param_end..)
        .ok_or_else(|| TpmWireError::MalformedResponse("Unseal auth area missing".to_owned()))?;

    let mut aoff = 0usize;
    let resp_nonce_tpm = read_tpm2b(auth_resp, &mut aoff, "Unseal resp nonceTPM")?;
    let resp_attrs = *auth_resp.get(aoff).ok_or_else(|| {
        TpmWireError::MalformedResponse("missing resp sessionAttributes".to_owned())
    })?;
    aoff = aoff.saturating_add(1);
    let resp_hmac = read_tpm2b(auth_resp, &mut aoff, "Unseal resp HMAC")?;
    if resp_hmac.len() != 32 || aoff != auth_resp.len() {
        return Err(TpmWireError::MalformedResponse(
            "invalid Unseal response auth area".to_owned(),
        ));
    }
    let out_len = usize::from(read_u16_be(enc_params, 0, "Unseal outData size")?);
    if 2usize.saturating_add(out_len) != enc_params.len() {
        return Err(TpmWireError::MalformedResponse(
            "Unseal outData length mismatch".to_owned(),
        ));
    }
    let ciphertext = read_slice(enc_params, 2, out_len, "Unseal ciphertext")?;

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
        TpmWireError::MalformedResponse("TPM2_Unseal response HMAC verification failed".to_owned())
    })?;

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    if !plaintext.is_empty() {
        let key_iv = kdfa_sha256(session_key, b"CFB\0", resp_nonce_tpm, unseal_nonce_caller)?;
        let iv_bytes: [u8; IV_LEN_128_BIT] = read_slice(key_iv.as_slice(), 16, 16, "CFB IV")?
            .try_into()
            .map_err(|_| TpmWireError::MalformedResponse("CFB IV slice".to_owned()))?;
        let unbound = UnboundCipherKey::new(&AES_128, read_slice(key_iv.as_slice(), 0, 16, "AES")?)
            .map_err(|_| TpmWireError::MalformedResponse("AES-128 key init failed".to_owned()))?;
        let dec = DecryptingKey::cfb128(unbound)
            .map_err(|_| TpmWireError::MalformedResponse("AES-128-CFB init failed".to_owned()))?;
        dec.decrypt(
            plaintext.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::from(&iv_bytes)),
        )
        .map_err(|_| TpmWireError::MalformedResponse("AES-128-CFB decrypt failed".to_owned()))?;
    }
    Ok(plaintext)
}

/// Encodes a version 1 sealed blob (`IBTPMv1\0`, without PCR list).
pub fn encode_sealed_blob(pub_blob: &[u8], priv_blob: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("private blob overflow".to_owned()))?;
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

/// Encodes a version 2 PCR-bound sealed blob (`IBTPMv2\0`).
pub fn encode_sealed_blob_v2(
    pcr_indices: &[u8],
    pub_blob: &[u8],
    priv_blob: &[u8],
) -> Result<Vec<u8>, TpmWireError> {
    let pcrs = canonical_pcr_indices(pcr_indices)?;
    let pcr_count = u8::try_from(pcrs.len())
        .map_err(|_| TpmWireError::MalformedResponse("PCR index count overflow".to_owned()))?;
    let pub_len = u16::try_from(pub_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(priv_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("private blob overflow".to_owned()))?;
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

fn decode_sealed_blob_tail(
    blob: &[u8],
    mut pos: usize,
) -> Result<(Vec<u8>, Vec<u8>), TpmWireError> {
    let pub_len = usize::from(read_u16_be(blob, pos, "sealed TPM public length")?);
    pos = pos.checked_add(2).ok_or_else(|| {
        TpmWireError::MalformedResponse("sealed public offset overflow".to_owned())
    })?;
    let pub_blob = read_slice(blob, pos, pub_len, "sealed TPM public blob")?.to_vec();
    pos = pos.checked_add(pub_len).ok_or_else(|| {
        TpmWireError::MalformedResponse("sealed private offset overflow".to_owned())
    })?;
    let priv_len = usize::from(read_u16_be(blob, pos, "sealed TPM private length")?);
    pos = pos.checked_add(2).ok_or_else(|| {
        TpmWireError::MalformedResponse("sealed private data overflow".to_owned())
    })?;
    let end = pos
        .checked_add(priv_len)
        .ok_or_else(|| TpmWireError::MalformedResponse("sealed blob end overflow".to_owned()))?;
    if blob.len() != end {
        return Err(TpmWireError::MalformedResponse(
            "sealed TPM private blob length mismatch".to_owned(),
        ));
    }
    let priv_blob = read_slice(blob, pos, priv_len, "sealed TPM private blob")?.to_vec();
    Ok((pub_blob, priv_blob))
}

/// Strictly decodes a version 2 PCR-bound `IBTPMv2\0` sealed blob, rejecting `IBTPMv1\0`,
/// empty/duplicate/unsorted PCR lists, and trailing bytes.
pub fn decode_sealed_blob_v2(blob: &[u8]) -> Result<DecodedSealedBlob, TpmWireError> {
    let magic = read_slice(blob, 0, 8, "sealed TPM blob magic")?;
    if magic != SEALED_BLOB_V2_MAGIC {
        return Err(TpmWireError::InvalidInput(
            "expected IBTPMv2 PCR-bound sealed blob".to_owned(),
        ));
    }
    let count = usize::from(
        *read_slice(blob, 8, 1, "sealed PCR count")?
            .first()
            .ok_or_else(|| TpmWireError::InvalidInput("missing PCR count".to_owned()))?,
    );
    if count == 0 || count > 24 {
        return Err(TpmWireError::InvalidInput(format!(
            "invalid PCR count {count}"
        )));
    }
    let raw_pcrs = read_slice(blob, 9, count, "sealed PCR list")?;
    let pcrs = canonical_pcr_indices(raw_pcrs)?;
    if pcrs.len() != count {
        return Err(TpmWireError::InvalidInput(
            "sealed blob contains duplicate PCR indices".to_owned(),
        ));
    }
    if raw_pcrs != pcrs.as_slice() {
        return Err(TpmWireError::InvalidInput(
            "sealed blob PCR list must be strictly sorted ascending".to_owned(),
        ));
    }
    let next = 9usize
        .checked_add(count)
        .ok_or_else(|| TpmWireError::InvalidInput("PCR list offset overflow".to_owned()))?;
    let (pub_blob, priv_blob) = decode_sealed_blob_tail(blob, next)?;
    Ok((pcrs, pub_blob, priv_blob))
}

/// Decodes either a version 1 (`IBTPMv1\0`) or version 2 (`IBTPMv2\0`) sealed blob.
pub fn decode_sealed_blob_any(blob: &[u8]) -> Result<DecodedSealedBlob, TpmWireError> {
    let magic = read_slice(blob, 0, 8, "sealed TPM blob magic")?;
    if magic == SEALED_BLOB_MAGIC {
        let (pub_blob, priv_blob) = decode_sealed_blob_tail(blob, 8)?;
        Ok((Vec::new(), pub_blob, priv_blob))
    } else if magic == SEALED_BLOB_V2_MAGIC {
        let count = usize::from(
            *read_slice(blob, 8, 1, "sealed PCR count")?
                .first()
                .ok_or_else(|| {
                    TpmWireError::MalformedResponse("sealed PCR count missing".to_owned())
                })?,
        );
        let raw_pcrs = read_slice(blob, 9, count, "sealed PCR list")?;
        let pcrs = canonical_pcr_indices(raw_pcrs)?;
        if pcrs.len() != count || pcrs.is_empty() {
            return Err(TpmWireError::MalformedResponse(
                "sealed TPM v2 blob has empty or duplicate PCR list".to_owned(),
            ));
        }
        let next = 9usize
            .checked_add(count)
            .ok_or_else(|| TpmWireError::MalformedResponse("sealed offset overflow".to_owned()))?;
        let (pub_blob, priv_blob) = decode_sealed_blob_tail(blob, next)?;
        Ok((pcrs, pub_blob, priv_blob))
    } else {
        Err(TpmWireError::MalformedResponse(
            "invalid sealed TPM blob magic".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::{self, SystemRandom};

    use super::*;
    use crate::encode_pcr_selection;
    use crate::transport::{TpmWireTransport, read_exact_tpm_response, send_tpm2_startup_clear};
    use std::io::Cursor;
    use std::path::Path;

    struct FakeTransport(Vec<u8>);

    impl TpmWireTransport for FakeTransport {
        fn transact(&mut self, _cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
            Ok(Zeroizing::new(self.0.clone()))
        }
    }

    #[test]
    fn sealed_blob_v1_and_v2_round_trip_and_strict_rejections() {
        let v1 = encode_sealed_blob(b"pub", b"priv").unwrap();
        assert_eq!(
            decode_sealed_blob_any(&v1).unwrap(),
            (Vec::new(), b"pub".to_vec(), b"priv".to_vec())
        );
        assert!(matches!(
            decode_sealed_blob_v2(&v1),
            Err(TpmWireError::InvalidInput(_))
        ));

        let v2 = encode_sealed_blob_v2(&[12, 7, 11, 7], b"pub2", b"priv2").unwrap();
        assert_eq!(
            decode_sealed_blob_v2(&v2).unwrap(),
            (vec![7, 11, 12], b"pub2".to_vec(), b"priv2".to_vec())
        );
        assert_eq!(
            decode_sealed_blob_any(&v2).unwrap(),
            (vec![7, 11, 12], b"pub2".to_vec(), b"priv2".to_vec())
        );

        let mut unsorted = v2.clone();
        unsorted[9] = 11;
        unsorted[10] = 7;
        assert!(decode_sealed_blob_v2(&unsorted).is_err());

        let mut trailing = v2;
        trailing.push(0xAA);
        assert!(decode_sealed_blob_v2(&trailing).is_err());
    }

    #[test]
    fn header_parser_classifies_policy_fail_and_startup_clear() {
        let mut policy_fail = Vec::new();
        policy_fail.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        policy_fail.extend_from_slice(&10u32.to_be_bytes());
        policy_fail.extend_from_slice(&TPM_RC_POLICY_FAIL.to_be_bytes());
        assert_eq!(
            parse_tpm_header(&policy_fail, TPM_ST_SESSIONS),
            Err(TpmWireError::PolicyFailed(TPM_RC_POLICY_FAIL))
        );

        let mut already_init = Vec::new();
        already_init.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        already_init.extend_from_slice(&10u32.to_be_bytes());
        already_init.extend_from_slice(&crate::TPM_RC_INITIALIZE.to_be_bytes());
        let mut fake = FakeTransport(already_init);
        assert!(send_tpm2_startup_clear(&mut fake).is_ok());
    }

    #[test]
    fn builds_commands_and_reassembles_response() {
        let rng = SystemRandom::new();
        let nonce: [u8; 16] = rand::generate(&rng).unwrap().expose();
        let cmd = build_start_auth_session_cmd(crate::TPM_SE_TRIAL, &nonce);
        assert_eq!(read_u32_be(&cmd, 2, "len").unwrap() as usize, cmd.len());

        let pol = build_policy_pcr_with_digest_cmd(0x0300_0001, &[0u8; 0], &[7, 11, 12]).unwrap();
        assert_eq!(read_u32_be(&pol, 2, "len").unwrap() as usize, pol.len());

        let mut frame = Vec::new();
        frame.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        frame.extend_from_slice(&14u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        let mut cursor = Cursor::new(frame.clone());
        let got = read_exact_tpm_response(&mut cursor, || Ok(()), Path::new("/dev/null")).unwrap();
        assert_eq!(got.as_slice(), frame.as_slice());

        let sel = encode_pcr_selection(&[7, 11, 12]).unwrap();
        assert_eq!(sel, [0x80, 0x18, 0x00]);
    }
}
