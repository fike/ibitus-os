// SPDX-License-Identifier: Apache-2.0
//! Thin `TpmError`-mapping wrappers around `ibitus_tpm2_wire`.

use super::*;

pub(super) fn read_slice<'a>(
    buf: &'a [u8],
    start: usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], TpmError> {
    tpm2::read_slice(buf, start, len, label).map_err(map_wire_err)
}

pub(super) fn read_u16_be(buf: &[u8], offset: usize, label: &str) -> Result<u16, TpmError> {
    tpm2::read_u16_be(buf, offset, label).map_err(map_wire_err)
}

pub(super) fn read_u32_be(buf: &[u8], offset: usize, label: &str) -> Result<u32, TpmError> {
    tpm2::read_u32_be(buf, offset, label).map_err(map_wire_err)
}

pub(super) fn write_cmd_len(cmd: &mut [u8]) -> Result<(), TpmError> {
    tpm2::write_cmd_len(cmd).map_err(map_wire_err)
}

pub(super) fn canonical_pcr_indices(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmError> {
    tpm2::canonical_pcr_indices(pcr_indices).map_err(map_wire_err)
}

/// Encodes a 24-bit SHA-256 PCR selection bitmap (`sizeofSelect = 3`).
pub fn encode_pcr_selection(pcr_indices: &[u8]) -> Result<[u8; 3], TpmError> {
    tpm2::encode_pcr_selection(pcr_indices).map_err(map_wire_err)
}

pub(super) fn push_pcr_selection_list(
    buf: &mut Vec<u8>,
    pcr_indices: &[u8],
) -> Result<(), TpmError> {
    tpm2::push_pcr_selection_list(buf, pcr_indices).map_err(map_wire_err)
}

/// Validates and parses the 10-byte TPM 2.0 CRB response header, decoding errors before payload bounds.
pub fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<usize, TpmError> {
    tpm2::parse_tpm_header(resp, expected_tag).map_err(map_wire_err)
}

/// Encodes a `TPM2_GetCapability` CRB command querying `TPM_PT_MANUFACTURER`.
#[must_use]
pub fn build_get_capability_cmd() -> [u8; 22] {
    tpm2::build_get_capability_cmd()
}

/// Encodes a `TPM2_GetRandom` CRB command requesting `num_bytes`.
#[must_use]
pub fn build_get_random_cmd(num_bytes: u16) -> [u8; 12] {
    tpm2::build_get_random_cmd(num_bytes)
}

/// Encodes a `TPM2_FlushContext` command to release a transient handle.
#[must_use]
pub fn build_flush_context_cmd(handle: u32) -> [u8; 14] {
    tpm2::build_flush_context_cmd(handle)
}

/// Encodes a `TPM2_PCR_Read` command targeting the given SHA-256 PCR indices.
pub fn build_pcr_read_cmd(pcr_indices: &[u8]) -> Result<Vec<u8>, TpmError> {
    tpm2::build_pcr_read_cmd(pcr_indices).map_err(map_wire_err)
}

/// Parses a `TPM2_PCR_Read` response and returns the SHA-256 digest over concatenated PCR values.
pub fn parse_pcr_read_digest(resp: &[u8], expected_count: usize) -> Result<[u8; 32], TpmError> {
    tpm2::parse_pcr_read_digest(resp, expected_count).map_err(map_wire_err)
}

/// Parses a `TPM2_PCR_Read` response verifying the echoed `pcrSelectionOut` bank/bitmap matches
/// `expected_indices`, every digest is 32 bytes, and there are no trailing bytes.
pub fn parse_pcr_read_digest_for_indices(
    resp: &[u8],
    expected_indices: &[u8],
) -> Result<[u8; 32], TpmError> {
    tpm2::parse_pcr_read_digest_for_indices(resp, expected_indices).map_err(map_wire_err)
}

/// Encodes a `TPM2_StartAuthSession` command (`TPM_SE_TRIAL` or `TPM_SE_POLICY`, unsalted/unbound).
#[must_use]
pub fn build_start_auth_session_cmd(session_type: u8, nonce_caller: &[u8; 16]) -> Vec<u8> {
    tpm2::build_start_auth_session_cmd(session_type, nonce_caller)
}

/// Parses the session handle returned by `TPM2_StartAuthSession`.
pub fn parse_start_auth_session_response(resp: &[u8]) -> Result<u32, TpmError> {
    tpm2::parse_start_auth_session_response(resp).map_err(map_wire_err)
}

/// Encodes a `TPM2_PolicyPCR` command binding `session_handle` to `pcr_indices` (and optional digest).
pub fn build_policy_pcr_cmd(
    session_handle: u32,
    pcr_digest: Option<&[u8]>,
    pcr_indices: &[u8],
) -> Result<Vec<u8>, TpmError> {
    tpm2::build_policy_pcr_cmd(session_handle, pcr_digest, pcr_indices).map_err(map_wire_err)
}

/// Encodes a `TPM2_PolicyGetDigest` command for `session_handle`.
#[must_use]
pub fn build_policy_get_digest_cmd(session_handle: u32) -> [u8; 14] {
    tpm2::build_policy_get_digest_cmd(session_handle)
}

/// Parses the `policyDigest` bytes from a `TPM2_PolicyGetDigest` response.
pub fn parse_policy_get_digest_response(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    tpm2::parse_policy_get_digest_response(resp).map_err(map_wire_err)
}

/// Encodes a `TPM2_CreatePrimary` command creating a primary ECC NIST P-256 Storage Root Key.
#[must_use]
pub fn build_create_primary_srk_cmd() -> Vec<u8> {
    tpm2::build_create_primary_srk_cmd()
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
    tpm2::build_create_sealed_cmd(srk_handle, plaintext, auth_policy).map_err(map_wire_err)
}

/// Encodes a `TPM2_Load` command under `srk_handle`.
pub fn build_load_cmd(
    srk_handle: u32,
    priv_blob: &[u8],
    pub_blob: &[u8],
) -> Result<Vec<u8>, TpmError> {
    tpm2::build_load_cmd(srk_handle, priv_blob, pub_blob).map_err(map_wire_err)
}

/// Encodes a `TPM2_Unseal` command authorized by `auth_session_handle` (policy session or `TPM_RH_PW`).
#[must_use]
pub fn build_unseal_cmd(item_handle: u32, auth_session_handle: u32) -> Vec<u8> {
    tpm2::build_unseal_cmd(item_handle, auth_session_handle)
}

/// Parses the transient handle returned by `TPM2_CreatePrimary`.
pub fn parse_create_primary_response(resp: &[u8]) -> Result<u32, TpmError> {
    tpm2::parse_create_primary_response(resp).map_err(map_wire_err)
}

/// Parses `(outPrivate, outPublic)` from a `TPM2_Create` response.
pub fn parse_create_response(resp: &[u8]) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
    tpm2::parse_create_response(resp).map_err(map_wire_err)
}

/// Parses the loaded object handle from a `TPM2_Load` response.
pub fn parse_load_response(resp: &[u8]) -> Result<u32, TpmError> {
    tpm2::parse_load_response(resp).map_err(map_wire_err)
}

pub(super) type AkKeyBlobs = (Vec<u8>, Vec<u8>);

/// Parses the unsealed sensitive bytes from a `TPM2_Unseal` response into zeroizing storage.
pub fn parse_unseal_response(resp: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    tpm2::parse_unseal_response(resp).map_err(map_wire_err)
}

pub(super) fn encode_sealed_blob(pub_blob: &[u8], priv_blob: &[u8]) -> Result<Vec<u8>, TpmError> {
    tpm2::encode_sealed_blob(pub_blob, priv_blob).map_err(map_wire_err)
}

/// Encodes a version 2 PCR-bound sealed TPM blob (`IBTPMv2\0`).
pub fn encode_sealed_blob_v2(
    pcr_indices: &[u8],
    pub_blob: &[u8],
    priv_blob: &[u8],
) -> Result<Vec<u8>, TpmError> {
    tpm2::encode_sealed_blob_v2(pcr_indices, pub_blob, priv_blob).map_err(map_wire_err)
}

pub(super) type DecodedSealedBlob = (Vec<u8>, Vec<u8>, Vec<u8>);

pub(super) fn decode_sealed_blob(blob: &[u8]) -> Result<DecodedSealedBlob, TpmError> {
    tpm2::decode_sealed_blob_any(blob).map_err(map_wire_err)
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
