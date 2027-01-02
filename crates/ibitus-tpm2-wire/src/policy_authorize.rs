// SPDX-License-Identifier: Apache-2.0
//! TPM 2.0 `TPM2_PolicyAuthorize` (`IBTPMv3\0`) wire codec, signed `PcrPolicyBundle` verification,
//! PE UKI PCR 11 calculator, and synchronous salted seal/unseal helpers (`#172`).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{self, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    EncryptedCreateParams, MAX_PCR_POLICY_ENTRIES, MAX_PCR_POLICY_JSON_BYTES,
    MAX_PCR_POLICY_REF_BYTES, MAX_SEAL_SECRET_BYTES, SEALED_BLOB_V3_MAGIC, TPM_ALG_ECC,
    TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_LOAD_EXTERNAL, TPM_CC_PCR_EXTEND,
    TPM_CC_POLICY_AUTHORIZE, TPM_CC_POLICY_PCR, TPM_CC_VERIFY_SIGNATURE, TPM_ECC_NIST_P256,
    TPM_OBJ_ATTR_SIGN_ENCRYPT, TPM_RH_NULL, TPM_RH_OWNER, TPM_RH_PW, TPM_SE_HMAC, TPM_SE_POLICY,
    TPM_SE_TRIAL, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_ST_VERIFIED, TPMA_SESSION_CONTINUE,
    TPMA_SESSION_ENCRYPT, TpmWireError, TpmWireTransport, build_create_primary_srk_cmd,
    build_create_sealed_encrypted_cmd, build_flush_context_cmd, build_load_cmd, build_pcr_read_cmd,
    build_policy_get_digest_cmd, build_policy_pcr_cmd, build_start_auth_session_cmd,
    build_start_auth_session_salted_cmd, build_unseal_encrypted_cmd, canonical_pcr_indices,
    compute_session_hmac, compute_unseal_cp_hash, derive_ecc_session_salt, kdfa_sha256,
    parse_create_encrypted_response, parse_create_primary_ecc_and_name,
    parse_create_primary_ecc_point, parse_create_primary_response, parse_load_item_name,
    parse_load_response, parse_pcr_read_digest_for_indices, parse_policy_get_digest_response,
    parse_start_auth_session_response, parse_start_auth_session_salted_response, parse_tpm_header,
    parse_unseal_encrypted_response, push_auth_session, push_pcr_selection_list, read_slice,
    read_tpm2b, read_u16_be, read_u32_be, write_cmd_len,
};

const MAX_PE_SECTIONS: usize = 256;
const MAX_PE_SECTION_VIRTUAL_BYTES: usize = 128 * 1024 * 1024;
const UKI_MEASURED_SECTIONS: &[&[u8]] = &[
    b".linux",
    b".osrel",
    b".cmdline",
    b".initrd",
    b".ucode",
    b".splash",
    b".dtb",
    b".uname",
    b".sbat",
    b".pcrpkey",
    b".profile",
    b".dtbauto",
    b".hwids",
];

/// Parameters sealing a secret under `IBTPMv3\0` (`TPM2_PolicyAuthorize` + optional pinned PCRs).
pub struct PolicyAuthorizeSealParams<'a> {
    /// Sorted, deduplicated PCR indices authorized by `key_sign` (e.g. `[11]`).
    pub authorized_pcrs: &'a [u8],
    /// Sorted, deduplicated PCR indices pinned verbatim (e.g. `[7, 12]`).
    pub pinned_pcrs: &'a [u8],
    /// SHA-256 over concatenated live digests of `pinned_pcrs` (`None` iff `pinned_pcrs` is empty).
    pub pinned_pcr_digest: Option<&'a [u8; 32]>,
    /// TPM2 `Name` (`0x000B || SHA256(TPMT_PUBLIC)`) of the ECDSA P-256 policy authority key.
    pub key_sign: &'a [u8; 34],
    /// Policy reference domain separator bytes (`<= 64` bytes).
    pub policy_ref: &'a [u8],
}

/// Decoded `IBTPMv3\0` `TPM2_PolicyAuthorize`-bound sealed blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlobV3 {
    /// Canonical sorted PCR indices satisfied via `PolicyPCR -> PolicyAuthorize`.
    pub authorized_pcrs: Vec<u8>,
    /// Canonical sorted PCR indices pinned directly after `PolicyAuthorize`.
    pub pinned_pcrs: Vec<u8>,
    /// Expected TPM2 `Name` of the external ECDSA P-256 authority key.
    pub key_sign: [u8; 34],
    /// Domain separator bytes bound into `PolicyAuthorize`.
    pub policy_ref: Vec<u8>,
    /// TPM `TPM2B_PUBLIC` bytes of the sealed object.
    pub pub_blob: Vec<u8>,
    /// TPM `TPM2B_PRIVATE` bytes of the sealed object.
    pub priv_blob: Vec<u8>,
}

/// One ECDSA P-256 signed PCR policy entry authorizing a specific UKI PCR measurement set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrPolicyBundleEntry {
    /// Human-readable label (e.g. `"slot-a"`, `"slot-b"`).
    pub label: String,
    /// Sorted SHA-256 PCR indices covered by `pcr_digest_hex` (e.g. `[11]`).
    pub authorized_pcrs: Vec<u8>,
    /// Lowercase hex SHA-256 over the concatenated live values of `authorized_pcrs`.
    pub pcr_digest_hex: String,
    /// Lowercase hex `TPM2_PolicyPCR` trial digest matching `authorized_pcrs` + `pcr_digest_hex`.
    pub approved_policy_hex: String,
    /// Domain-separation `policyRef` string matching the sealed blob.
    pub policy_ref: String,
    /// Lowercase hex 32-byte ECDSA P-256 signature `r` coordinate.
    pub sig_r_hex: String,
    /// Lowercase hex 32-byte ECDSA P-256 signature `s` coordinate.
    pub sig_s_hex: String,
}

/// Signed collection of authorized PCR policy entries sharing one ECDSA P-256 authority key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcrPolicyBundle {
    /// Bundle schema version (must equal `1`).
    pub version: u32,
    /// Key identifier for operator visibility.
    pub key_id: String,
    /// Lowercase hex 32-byte uncompressed NIST P-256 public key `x` coordinate.
    pub pub_x_hex: String,
    /// Lowercase hex 32-byte uncompressed NIST P-256 public key `y` coordinate.
    pub pub_y_hex: String,
    /// Authorized signed PCR policy entries (at most [`MAX_PCR_POLICY_ENTRIES`]).
    pub entries: Vec<PcrPolicyBundleEntry>,
}

/// Builds the canonical `TPMT_PUBLIC` area for an external ECDSA P-256 `PolicyAuthorize` key.
#[must_use]
pub fn build_ecdsa_p256_public_area(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut public = Vec::with_capacity(88);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    // Public-only external signature verification key: sign/encrypt bit only.
    public.extend_from_slice(&TPM_OBJ_ATTR_SIGN_ENCRYPT.to_be_bytes());
    public.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric = NULL
    public.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes()); // scheme = ECDSA
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // hashAlg = SHA-256
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes()); // curveID = NIST P-256
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // kdf = NULL
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(x);
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(y);
    public
}

/// Computes the TPM2 `Name` (`0x000B || SHA256(TPMT_PUBLIC)`) for an ECDSA P-256 authority key.
#[must_use]
pub fn compute_ecdsa_p256_key_sign_name(x: &[u8; 32], y: &[u8; 32]) -> [u8; 34] {
    let pub_area = build_ecdsa_p256_public_area(x, y);
    let dig = digest::digest(&digest::SHA256, &pub_area);
    let mut name = [0u8; 34];
    name[0..2].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    name[2..34].copy_from_slice(dig.as_ref());
    name
}

/// Encodes `TPM2_LoadExternal` loading a public-only ECDSA P-256 key into `TPM_RH_OWNER`
/// (required so `TPM2_VerifySignature` returns a non-null ticket for `TPM2_PolicyAuthorize`).
#[must_use]
pub fn build_load_external_ecdsa_p256_cmd(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let public = build_ecdsa_p256_public_area(x, y);
    let pub_len = u16::try_from(public.len()).unwrap_or(0);
    let mut cmd = Vec::with_capacity(20 + public.len());
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_LOAD_EXTERNAL.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes()); // inPrivate = empty
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    cmd.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

/// Parses `(object_handle, name)` from a `TPM2_LoadExternal` response.
pub fn parse_load_external_response(resp: &[u8]) -> Result<(u32, Vec<u8>), TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let handle = read_u32_be(resp, 10, "LoadExternal handle")?;
    let mut off = 14usize;
    let name = read_tpm2b(resp, &mut off, "LoadExternal name")?;
    if name.len() != 34 || off != resp.len() {
        return Err(TpmWireError::MalformedResponse(
            "invalid LoadExternal TPM2B_NAME".to_owned(),
        ));
    }
    Ok((handle, name.to_vec()))
}

/// Encodes `TPM2_VerifySignature` for an ECDSA P-256 SHA-256 signature over pre-hashed `digest`.
pub fn build_verify_signature_ecdsa_p256_cmd(
    key_handle: u32,
    digest_bytes: &[u8; 32],
    sig_r: &[u8; 32],
    sig_s: &[u8; 32],
) -> Result<Vec<u8>, TpmWireError> {
    let mut cmd = Vec::with_capacity(128);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_VERIFY_SIGNATURE.to_be_bytes());
    cmd.extend_from_slice(&key_handle.to_be_bytes());
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(digest_bytes);
    cmd.extend_from_slice(&TPM_ALG_ECDSA.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(sig_r);
    cmd.extend_from_slice(&32u16.to_be_bytes());
    cmd.extend_from_slice(sig_s);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

/// Parses and validates the `TPMT_TK_VERIFIED` ticket returned by `TPM2_VerifySignature`.
pub fn parse_verify_signature_response(resp: &[u8]) -> Result<Vec<u8>, TpmWireError> {
    parse_tpm_header(resp, TPM_ST_NO_SESSIONS)?;
    let tag = read_u16_be(resp, 10, "VerifySignature ticket.tag")?;
    if tag != TPM_ST_VERIFIED {
        return Err(TpmWireError::MalformedResponse(format!(
            "unexpected ticket tag 0x{tag:04x}, expected TPM_ST_VERIFIED (0x{TPM_ST_VERIFIED:04x})"
        )));
    }
    let hierarchy = read_u32_be(resp, 12, "VerifySignature ticket.hierarchy")?;
    if hierarchy == TPM_RH_NULL {
        return Err(TpmWireError::MalformedResponse(
            "VerifySignature returned null-hierarchy ticket".to_owned(),
        ));
    }
    let mut off = 16usize;
    let ticket_digest = read_tpm2b(resp, &mut off, "VerifySignature ticket.digest")?;
    if ticket_digest.is_empty() || off != resp.len() {
        return Err(TpmWireError::MalformedResponse(
            "invalid VerifySignature ticket digest".to_owned(),
        ));
    }
    Ok(read_slice(resp, 10, off - 10, "TPMT_TK_VERIFIED")?.to_vec())
}

/// Encodes `TPM2_PolicyAuthorize`. Passing `None` for `check_ticket` emits the null ticket
/// accepted by `TPM_SE_TRIAL` sessions.
pub fn build_policy_authorize_cmd(
    session_handle: u32,
    approved_policy: &[u8],
    policy_ref: &[u8],
    key_sign: &[u8; 34],
    check_ticket: Option<&[u8]>,
) -> Result<Vec<u8>, TpmWireError> {
    let app_len = u16::try_from(approved_policy.len())
        .map_err(|_| TpmWireError::InvalidInput("approvedPolicy exceeds u16".to_owned()))?;
    let ref_len = u16::try_from(policy_ref.len())
        .map_err(|_| TpmWireError::InvalidInput("policyRef exceeds u16".to_owned()))?;
    let ticket = match check_ticket {
        Some(t) => t,
        None => &build_policy_authorize_null_ticket_bytes(),
    };
    let mut cmd = Vec::with_capacity(64 + approved_policy.len() + policy_ref.len() + ticket.len());
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_POLICY_AUTHORIZE.to_be_bytes());
    cmd.extend_from_slice(&session_handle.to_be_bytes());
    cmd.extend_from_slice(&app_len.to_be_bytes());
    cmd.extend_from_slice(approved_policy);
    cmd.extend_from_slice(&ref_len.to_be_bytes());
    cmd.extend_from_slice(policy_ref);
    cmd.extend_from_slice(&34u16.to_be_bytes());
    cmd.extend_from_slice(key_sign);
    cmd.extend_from_slice(ticket);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn build_policy_authorize_null_ticket_bytes() -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&TPM_ST_VERIFIED.to_be_bytes());
    out[2..6].copy_from_slice(&TPM_RH_NULL.to_be_bytes());
    out
}

/// Encodes `TPM2_PCR_Extend` extending SHA-256 PCR `pcr_index` with `digest_bytes`.
pub fn build_pcr_extend_sha256_cmd(
    pcr_index: u8,
    digest_bytes: &[u8; 32],
) -> Result<Vec<u8>, TpmWireError> {
    if pcr_index > crate::MAX_PCR_INDEX {
        return Err(TpmWireError::InvalidInput(format!(
            "PCR index {pcr_index} out of range 0..={}",
            crate::MAX_PCR_INDEX
        )));
    }
    let mut cmd = Vec::with_capacity(64);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_PCR_EXTEND.to_be_bytes());
    cmd.extend_from_slice(&u32::from(pcr_index).to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    cmd.extend_from_slice(&1u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.extend_from_slice(digest_bytes);
    write_cmd_len(&mut cmd)?;
    Ok(cmd)
}

fn extend_policy_pcr(
    current: &[u8; 32],
    pcr_indices: &[u8],
    pcr_concat_digest: &[u8; 32],
) -> Result<[u8; 32], TpmWireError> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(current);
    ctx.update(&TPM_CC_POLICY_PCR.to_be_bytes());
    let mut sel = Vec::with_capacity(10);
    push_pcr_selection_list(&mut sel, pcr_indices)?;
    ctx.update(&sel);
    ctx.update(pcr_concat_digest);
    ctx.finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("PolicyPCR digest length".to_owned()))
}

/// Computes the SHA-256 `TPM2_PolicyPCR` policy digest starting from `0^32`.
pub fn compute_policy_pcr_digest(
    pcr_indices: &[u8],
    pcr_concat_digest: &[u8; 32],
) -> Result<[u8; 32], TpmWireError> {
    let canonical = canonical_pcr_indices(pcr_indices)?;
    if canonical.is_empty() {
        return Err(TpmWireError::InvalidInput(
            "PolicyPCR requires at least one PCR index".to_owned(),
        ));
    }
    extend_policy_pcr(&[0u8; 32], &canonical, pcr_concat_digest)
}

/// Computes the SHA-256 `TPM2_PolicyAuthorize` policy digest after resetting on `key_sign` and
/// `policy_ref`.
#[must_use]
pub fn compute_policy_authorize_digest(key_sign: &[u8; 34], policy_ref: &[u8]) -> [u8; 32] {
    let mut first = digest::Context::new(&digest::SHA256);
    first.update(&[0u8; 32]);
    first.update(&TPM_CC_POLICY_AUTHORIZE.to_be_bytes());
    first.update(key_sign);
    let intermediate = first.finish();

    let mut second = digest::Context::new(&digest::SHA256);
    second.update(intermediate.as_ref());
    second.update(policy_ref);
    let mut out = [0u8; 32];
    out.copy_from_slice(second.finish().as_ref());
    out
}

/// Computes `TPM2_PolicyAuthorize` followed by optional `TPM2_PolicyPCR(pinned_pcrs)`.
pub fn compute_policy_authorize_with_pinned_digest(
    key_sign: &[u8; 34],
    policy_ref: &[u8],
    pinned_pcrs: &[u8],
    pinned_concat_digest: Option<&[u8; 32]>,
) -> Result<[u8; 32], TpmWireError> {
    let base = compute_policy_authorize_digest(key_sign, policy_ref);
    let pinned = canonical_pcr_indices(pinned_pcrs)?;
    if pinned.is_empty() {
        return Ok(base);
    }
    let dig = pinned_concat_digest.ok_or_else(|| {
        TpmWireError::InvalidInput(
            "pinned_pcr_digest required when pinned_pcrs is non-empty".to_owned(),
        )
    })?;
    extend_policy_pcr(&base, &pinned, dig)
}

/// Computes the SHA-256 `aHash` (`SHA256(approvedPolicy || policyRef)`) signed by `key_sign`.
#[must_use]
pub fn compute_policy_authorize_check_hash(
    approved_policy: &[u8; 32],
    policy_ref: &[u8],
) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(approved_policy);
    ctx.update(policy_ref);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Returns `true` when `raw` starts with the `IBTPMv3\0` sealed blob magic header.
#[must_use]
pub fn is_sealed_blob_v3(raw: &[u8]) -> bool {
    raw.len() >= SEALED_BLOB_V3_MAGIC.len() && &raw[..8] == SEALED_BLOB_V3_MAGIC
}

fn validate_v3_pcr_sets(
    authorized_pcrs: &[u8],
    pinned_pcrs: &[u8],
    key_sign: &[u8; 34],
    policy_ref: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TpmWireError> {
    let auth = canonical_pcr_indices(authorized_pcrs)?;
    if auth.is_empty() {
        return Err(TpmWireError::InvalidInput(
            "IBTPMv3 authorized_pcrs must not be empty".to_owned(),
        ));
    }
    let pinned = canonical_pcr_indices(pinned_pcrs)?;
    if auth.iter().any(|p| pinned.contains(p)) {
        return Err(TpmWireError::InvalidInput(
            "IBTPMv3 authorized_pcrs and pinned_pcrs must be disjoint".to_owned(),
        ));
    }
    if key_sign[0..2] != TPM_ALG_SHA256.to_be_bytes() {
        return Err(TpmWireError::InvalidInput(
            "IBTPMv3 key_sign must use SHA-256 TPM2 nameAlg".to_owned(),
        ));
    }
    if policy_ref.len() > MAX_PCR_POLICY_REF_BYTES {
        return Err(TpmWireError::InvalidInput(format!(
            "policy_ref length {} exceeds {MAX_PCR_POLICY_REF_BYTES}",
            policy_ref.len()
        )));
    }
    Ok((auth, pinned))
}

/// Encodes a version 3 `TPM2_PolicyAuthorize`-bound `IBTPMv3\0` sealed blob.
pub fn encode_sealed_blob_v3(blob: &SealedBlobV3) -> Result<Vec<u8>, TpmWireError> {
    let (auth, pinned) = validate_v3_pcr_sets(
        &blob.authorized_pcrs,
        &blob.pinned_pcrs,
        &blob.key_sign,
        &blob.policy_ref,
    )?;
    let auth_len = u8::try_from(auth.len())
        .map_err(|_| TpmWireError::InvalidInput("authorized_pcrs count overflow".to_owned()))?;
    let pin_len = u8::try_from(pinned.len())
        .map_err(|_| TpmWireError::InvalidInput("pinned_pcrs count overflow".to_owned()))?;
    let ref_len = u8::try_from(blob.policy_ref.len())
        .map_err(|_| TpmWireError::InvalidInput("policy_ref length overflow".to_owned()))?;
    let pub_len = u16::try_from(blob.pub_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("public blob overflow".to_owned()))?;
    let priv_len = u16::try_from(blob.priv_blob.len())
        .map_err(|_| TpmWireError::MalformedResponse("private blob overflow".to_owned()))?;
    let cap = 8
        + 1
        + auth.len()
        + 1
        + pinned.len()
        + 34
        + 1
        + blob.policy_ref.len()
        + 4
        + blob.pub_blob.len()
        + blob.priv_blob.len();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(SEALED_BLOB_V3_MAGIC);
    out.push(auth_len);
    out.extend_from_slice(&auth);
    out.push(pin_len);
    out.extend_from_slice(&pinned);
    out.extend_from_slice(&blob.key_sign);
    out.push(ref_len);
    out.extend_from_slice(&blob.policy_ref);
    out.extend_from_slice(&pub_len.to_be_bytes());
    out.extend_from_slice(&blob.pub_blob);
    out.extend_from_slice(&priv_len.to_be_bytes());
    out.extend_from_slice(&blob.priv_blob);
    Ok(out)
}

/// Strictly decodes an `IBTPMv3\0` sealed blob, rejecting overlaps, unsorted PCR lists, bad
/// `key_sign` headers, oversized `policy_ref`, or trailing bytes.
pub fn decode_sealed_blob_v3(raw: &[u8]) -> Result<SealedBlobV3, TpmWireError> {
    if !is_sealed_blob_v3(raw) {
        return Err(TpmWireError::InvalidInput(
            "expected IBTPMv3 PolicyAuthorize sealed blob".to_owned(),
        ));
    }
    let mut pos = 8usize;
    let auth_len = usize::from(
        *read_slice(raw, pos, 1, "v3 auth_count")?
            .first()
            .ok_or_else(|| TpmWireError::InvalidInput("missing v3 auth_count".to_owned()))?,
    );
    pos += 1;
    let raw_auth = read_slice(raw, pos, auth_len, "v3 authorized_pcrs")?;
    pos += auth_len;
    let auth = canonical_pcr_indices(raw_auth)?;
    if auth.is_empty() || auth.len() != auth_len || raw_auth != auth.as_slice() {
        return Err(TpmWireError::InvalidInput(
            "v3 authorized_pcrs must be non-empty, unique, and sorted ascending".to_owned(),
        ));
    }
    let pin_len = usize::from(
        *read_slice(raw, pos, 1, "v3 pin_count")?
            .first()
            .ok_or_else(|| TpmWireError::InvalidInput("missing v3 pin_count".to_owned()))?,
    );
    pos += 1;
    let raw_pin = read_slice(raw, pos, pin_len, "v3 pinned_pcrs")?;
    pos += pin_len;
    let pinned = canonical_pcr_indices(raw_pin)?;
    if pinned.len() != pin_len || raw_pin != pinned.as_slice() {
        return Err(TpmWireError::InvalidInput(
            "v3 pinned_pcrs must be unique and sorted ascending".to_owned(),
        ));
    }
    let key_sign: [u8; 34] = read_slice(raw, pos, 34, "v3 key_sign")?
        .try_into()
        .map_err(|_| TpmWireError::InvalidInput("invalid v3 key_sign".to_owned()))?;
    pos += 34;
    let ref_len = usize::from(
        *read_slice(raw, pos, 1, "v3 policy_ref_len")?
            .first()
            .ok_or_else(|| TpmWireError::InvalidInput("missing v3 policy_ref_len".to_owned()))?,
    );
    pos += 1;
    let policy_ref = read_slice(raw, pos, ref_len, "v3 policy_ref")?.to_vec();
    pos += ref_len;
    let (authorized_pcrs, pinned_pcrs) =
        validate_v3_pcr_sets(&auth, &pinned, &key_sign, &policy_ref)?;

    let pub_len = usize::from(read_u16_be(raw, pos, "v3 pub_len")?);
    pos += 2;
    let pub_blob = read_slice(raw, pos, pub_len, "v3 pub_blob")?.to_vec();
    pos += pub_len;
    let priv_len = usize::from(read_u16_be(raw, pos, "v3 priv_len")?);
    pos += 2;
    let priv_blob = read_slice(raw, pos, priv_len, "v3 priv_blob")?.to_vec();
    pos += priv_len;
    if pos != raw.len() {
        return Err(TpmWireError::MalformedResponse(
            "IBTPMv3 blob contains trailing bytes".to_owned(),
        ));
    }
    Ok(SealedBlobV3 {
        authorized_pcrs,
        pinned_pcrs,
        key_sign,
        policy_ref,
        pub_blob,
        priv_blob,
    })
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_32(raw: &str, label: &str) -> Result<[u8; 32], TpmWireError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TpmWireError::InvalidInput(format!(
            "{label} must be 64 hex characters"
        )));
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(trimmed.as_bytes().as_chunks::<2>().0) {
        let s = std::str::from_utf8(pair)
            .map_err(|_| TpmWireError::InvalidInput(format!("{label} non-UTF8 hex")))?;
        *slot = u8::from_str_radix(s, 16)
            .map_err(|_| TpmWireError::InvalidInput(format!("{label} invalid hex byte")))?;
    }
    Ok(out)
}

/// Verified PCR policy entry digests and signature coordinates:
/// `(pcr_digest, approved_policy, sig_r, sig_s)`.
pub type VerifiedPcrPolicyEntry = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

/// Verifies an entry's `approved_policy_hex` derivation and ECDSA P-256 signature over
/// `approved_policy || policy_ref`.
pub fn verify_pcr_policy_entry_signature(
    pub_x: &[u8; 32],
    pub_y: &[u8; 32],
    entry: &PcrPolicyBundleEntry,
) -> Result<VerifiedPcrPolicyEntry, TpmWireError> {
    if entry.policy_ref.len() > MAX_PCR_POLICY_REF_BYTES {
        return Err(TpmWireError::InvalidInput(format!(
            "entry '{}' policy_ref exceeds {MAX_PCR_POLICY_REF_BYTES} bytes",
            entry.label
        )));
    }
    let pcrs = canonical_pcr_indices(&entry.authorized_pcrs)?;
    if pcrs.is_empty() || pcrs.len() != entry.authorized_pcrs.len() || pcrs != entry.authorized_pcrs
    {
        return Err(TpmWireError::InvalidInput(format!(
            "entry '{}' authorized_pcrs must be non-empty, unique, and sorted ascending",
            entry.label
        )));
    }
    let pcr_digest = decode_hex_32(&entry.pcr_digest_hex, "pcr_digest_hex")?;
    let approved_policy = decode_hex_32(&entry.approved_policy_hex, "approved_policy_hex")?;
    let expected_approved = compute_policy_pcr_digest(&pcrs, &pcr_digest)?;
    if approved_policy != expected_approved {
        return Err(TpmWireError::InvalidInput(format!(
            "entry '{}' approved_policy does not match PolicyPCR digest",
            entry.label
        )));
    }
    let sig_r = decode_hex_32(&entry.sig_r_hex, "sig_r_hex")?;
    let sig_s = decode_hex_32(&entry.sig_s_hex, "sig_s_hex")?;
    let mut pub_uncompressed = [0u8; 65];
    pub_uncompressed[0] = 0x04;
    pub_uncompressed[1..33].copy_from_slice(pub_x);
    pub_uncompressed[33..65].copy_from_slice(pub_y);
    let mut msg = Vec::with_capacity(32 + entry.policy_ref.len());
    msg.extend_from_slice(&approved_policy);
    msg.extend_from_slice(entry.policy_ref.as_bytes());
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&sig_r);
    sig[32..64].copy_from_slice(&sig_s);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pub_uncompressed)
        .verify(&msg, &sig)
        .map_err(|_| TpmWireError::PolicyFailed(0x0000_009D))?;
    Ok((pcr_digest, approved_policy, sig_r, sig_s))
}

/// Signs an authorized PCR policy entry using a raw PKCS#8 DER ECDSA P-256 private key, returning
/// `(entry, pub_x, pub_y)`.
pub fn sign_pcr_policy_entry_ecdsa_p256(
    pkcs8_der: &[u8],
    label: &str,
    authorized_pcrs: &[u8],
    pcr_values: &[(u8, [u8; 32])],
    policy_ref: &[u8],
) -> Result<(PcrPolicyBundleEntry, [u8; 32], [u8; 32]), TpmWireError> {
    if label.trim().is_empty() {
        return Err(TpmWireError::InvalidInput(
            "label must not be empty".to_owned(),
        ));
    }
    if policy_ref.len() > MAX_PCR_POLICY_REF_BYTES {
        return Err(TpmWireError::InvalidInput(format!(
            "policy_ref exceeds {MAX_PCR_POLICY_REF_BYTES} bytes"
        )));
    }
    let policy_ref_str = std::str::from_utf8(policy_ref)
        .map_err(|_| TpmWireError::InvalidInput("policy_ref must be valid UTF-8".to_owned()))?;
    let auth = canonical_pcr_indices(authorized_pcrs)?;
    if auth.is_empty() {
        return Err(TpmWireError::InvalidInput(
            "authorized_pcrs must not be empty".to_owned(),
        ));
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    for idx in &auth {
        let (_, val) = pcr_values
            .iter()
            .find(|(i, _)| i == idx)
            .ok_or_else(|| TpmWireError::InvalidInput(format!("missing PCR {idx} digest value")))?;
        ctx.update(val);
    }
    let pcr_digest: [u8; 32] = ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| TpmWireError::MalformedResponse("PCR digest length".to_owned()))?;
    let approved_policy = compute_policy_pcr_digest(&auth, &pcr_digest)?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der)
        .map_err(|e| TpmWireError::InvalidInput(format!("invalid ECDSA P-256 PKCS#8 DER: {e}")))?;
    let pub_bytes = kp.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(TpmWireError::InvalidInput(
            "unexpected ECDSA P-256 public key encoding".to_owned(),
        ));
    }
    let pub_x: [u8; 32] = read_slice(pub_bytes, 1, 32, "pub_x")?
        .try_into()
        .map_err(|_| TpmWireError::InvalidInput("pub_x slice".to_owned()))?;
    let pub_y: [u8; 32] = read_slice(pub_bytes, 33, 32, "pub_y")?
        .try_into()
        .map_err(|_| TpmWireError::InvalidInput("pub_y slice".to_owned()))?;

    let mut msg = Vec::with_capacity(32 + policy_ref.len());
    msg.extend_from_slice(&approved_policy);
    msg.extend_from_slice(policy_ref);
    let sig = kp
        .sign(&SystemRandom::new(), &msg)
        .map_err(|_| TpmWireError::MalformedResponse("ECDSA P-256 signing failed".to_owned()))?;
    let sig_bytes = sig.as_ref();
    let sig_r = read_slice(sig_bytes, 0, 32, "sig_r")?;
    let sig_s = read_slice(sig_bytes, 32, 32, "sig_s")?;
    let entry = PcrPolicyBundleEntry {
        label: label.to_owned(),
        authorized_pcrs: auth,
        pcr_digest_hex: hex_encode_lower(&pcr_digest),
        approved_policy_hex: hex_encode_lower(&approved_policy),
        policy_ref: policy_ref_str.to_owned(),
        sig_r_hex: hex_encode_lower(sig_r),
        sig_s_hex: hex_encode_lower(sig_s),
    };
    Ok((entry, pub_x, pub_y))
}

impl PcrPolicyBundle {
    /// Decodes the bundle's `(pub_x, pub_y)` coordinates.
    pub fn public_coords(&self) -> Result<([u8; 32], [u8; 32]), TpmWireError> {
        Ok((
            decode_hex_32(&self.pub_x_hex, "pub_x_hex")?,
            decode_hex_32(&self.pub_y_hex, "pub_y_hex")?,
        ))
    }

    /// Computes the TPM2 `Name` of the bundle's authority key.
    pub fn key_sign(&self) -> Result<[u8; 34], TpmWireError> {
        let (x, y) = self.public_coords()?;
        Ok(compute_ecdsa_p256_key_sign_name(&x, &y))
    }

    /// Validates schema version, bounds, key coordinates, consistent `authorized_pcrs`/`policy_ref`,
    /// and every ECDSA P-256 signature.
    pub fn validate(&self) -> Result<(), TpmWireError> {
        if self.version != 1 {
            return Err(TpmWireError::InvalidInput(format!(
                "unsupported PcrPolicyBundle version {}",
                self.version
            )));
        }
        if self.key_id.trim().is_empty() {
            return Err(TpmWireError::InvalidInput(
                "PcrPolicyBundle key_id must not be empty".to_owned(),
            ));
        }
        if self.entries.is_empty() || self.entries.len() > MAX_PCR_POLICY_ENTRIES {
            return Err(TpmWireError::InvalidInput(format!(
                "PcrPolicyBundle entries count {} outside 1..={MAX_PCR_POLICY_ENTRIES}",
                self.entries.len()
            )));
        }
        let (x, y) = self.public_coords()?;
        let first_pcrs = &self.entries[0].authorized_pcrs;
        let first_ref = &self.entries[0].policy_ref;
        for entry in &self.entries {
            if &entry.authorized_pcrs != first_pcrs || &entry.policy_ref != first_ref {
                return Err(TpmWireError::InvalidInput(
                    "all PcrPolicyBundle entries must share authorized_pcrs and policy_ref"
                        .to_owned(),
                ));
            }
            let _ = verify_pcr_policy_entry_signature(&x, &y, entry)?;
        }
        Ok(())
    }

    /// Returns the shared canonical `authorized_pcrs` list after validating consistency.
    pub fn authorized_pcrs(&self) -> Result<Vec<u8>, TpmWireError> {
        self.validate()?;
        Ok(self.entries[0].authorized_pcrs.clone())
    }

    /// Returns the shared `policy_ref` bytes after validating consistency.
    pub fn policy_ref(&self) -> Result<Vec<u8>, TpmWireError> {
        self.validate()?;
        Ok(self.entries[0].policy_ref.as_bytes().to_vec())
    }

    /// Finds and cryptographically verifies an entry matching live PCRs and `policy_ref`.
    pub fn select_matching_entry(
        &self,
        authorized_pcrs: &[u8],
        live_pcr_digest: &[u8; 32],
        policy_ref: &[u8],
    ) -> Result<&PcrPolicyBundleEntry, TpmWireError> {
        self.validate()?;
        let (x, y) = self.public_coords()?;
        let want_hex = hex_encode_lower(live_pcr_digest);
        for entry in &self.entries {
            if entry.authorized_pcrs == authorized_pcrs
                && entry.policy_ref.as_bytes() == policy_ref
                && entry.pcr_digest_hex.eq_ignore_ascii_case(&want_hex)
            {
                let _ = verify_pcr_policy_entry_signature(&x, &y, entry)?;
                return Ok(entry);
            }
        }
        Err(TpmWireError::PolicyFailed(0x0000_009D))
    }

    /// Verifies and idempotently merges `entry` into this bundle (preserving existing entries).
    pub fn merge_entry(&mut self, entry: PcrPolicyBundleEntry) -> Result<(), TpmWireError> {
        let (x, y) = self.public_coords()?;
        let _ = verify_pcr_policy_entry_signature(&x, &y, &entry)?;
        if let Some(first) = self.entries.first()
            && (entry.authorized_pcrs != first.authorized_pcrs
                || entry.policy_ref != first.policy_ref)
        {
            return Err(TpmWireError::InvalidInput(
                "merged entry authorized_pcrs/policy_ref mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.pcr_digest_hex.eq_ignore_ascii_case(&entry.pcr_digest_hex))
        {
            *existing = entry;
            return Ok(());
        }
        if self.entries.len() >= MAX_PCR_POLICY_ENTRIES {
            return Err(TpmWireError::InvalidInput(format!(
                "PcrPolicyBundle reached max {MAX_PCR_POLICY_ENTRIES} entries"
            )));
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Loads and validates a `PcrPolicyBundle` JSON file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
    pub fn load_from_path(path: &Path) -> Result<Self, TpmWireError> {
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| TpmWireError::Io(format!("open '{}': {e}", path.display())))?;
        let st =
            fstat(&fd).map_err(|e| TpmWireError::Io(format!("fstat '{}': {e}", path.display())))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(TpmWireError::InvalidInput(format!(
                "PCR policy '{}' is not a regular file",
                path.display()
            )));
        }
        let max_u64 = u64::try_from(MAX_PCR_POLICY_JSON_BYTES).unwrap_or(262_144);
        if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
            return Err(TpmWireError::InvalidInput(format!(
                "PCR policy '{}' exceeds {MAX_PCR_POLICY_JSON_BYTES} bytes",
                path.display()
            )));
        }
        let mut raw = Vec::new();
        File::from(fd)
            .take(max_u64.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| TpmWireError::Io(format!("read '{}': {e}", path.display())))?;
        if raw.len() > MAX_PCR_POLICY_JSON_BYTES {
            return Err(TpmWireError::InvalidInput(format!(
                "PCR policy '{}' exceeds {MAX_PCR_POLICY_JSON_BYTES} bytes",
                path.display()
            )));
        }
        let bundle: Self = serde_json::from_slice(&raw)
            .map_err(|e| TpmWireError::InvalidInput(format!("parse PCR policy JSON: {e}")))?;
        bundle.validate()?;
        Ok(bundle)
    }
}

fn read_u16_le(buf: &[u8], off: usize, label: &str) -> Result<u16, TpmWireError> {
    let b = read_slice(buf, off, 2, label)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize, label: &str) -> Result<u32, TpmWireError> {
    let b = read_slice(buf, off, 4, label)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Computes the expected SHA-256 PCR 11 digest for a UKI PE image matching `systemd-stub` /
/// `systemd-measure calculate --bank=sha256 --phase=` (excluding `.pcrsig`).
pub fn calculate_uki_pcr11_from_pe(uki_bytes: &[u8]) -> Result<[u8; 32], TpmWireError> {
    if read_slice(uki_bytes, 0, 2, "PE MZ header")? != b"MZ" {
        return Err(TpmWireError::InvalidInput(
            "missing PE MZ header".to_owned(),
        ));
    }
    let pe_off = usize::try_from(read_u32_le(uki_bytes, 0x3C, "e_lfanew")?)
        .map_err(|_| TpmWireError::InvalidInput("e_lfanew overflow".to_owned()))?;
    if read_slice(uki_bytes, pe_off, 4, "PE signature")? != b"PE\0\0" {
        return Err(TpmWireError::InvalidInput(
            "missing PE\\0\\0 signature".to_owned(),
        ));
    }
    let num_sections = usize::from(read_u16_le(uki_bytes, pe_off + 6, "NumberOfSections")?);
    let opt_hdr_size = usize::from(read_u16_le(uki_bytes, pe_off + 20, "SizeOfOptionalHeader")?);
    if num_sections == 0 || num_sections > MAX_PE_SECTIONS {
        return Err(TpmWireError::InvalidInput(format!(
            "PE section count {num_sections} outside 1..={MAX_PE_SECTIONS}"
        )));
    }
    let table_off = pe_off
        .checked_add(24)
        .and_then(|v| v.checked_add(opt_hdr_size))
        .ok_or_else(|| TpmWireError::InvalidInput("PE section table offset overflow".to_owned()))?;

    let mut sections: Vec<(&[u8], usize, usize, usize)> = Vec::new();
    for idx in 0..num_sections {
        let entry_off = table_off
            .checked_add(idx.saturating_mul(40))
            .ok_or_else(|| TpmWireError::InvalidInput("PE section offset overflow".to_owned()))?;
        let raw_name = read_slice(uki_bytes, entry_off, 8, "PE section name")?;
        let end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        let name = &raw_name[..end];
        if !UKI_MEASURED_SECTIONS.contains(&name) {
            continue;
        }
        let virt_size = usize::try_from(read_u32_le(uki_bytes, entry_off + 8, "VirtualSize")?)
            .map_err(|_| TpmWireError::InvalidInput("VirtualSize overflow".to_owned()))?;
        let raw_size = usize::try_from(read_u32_le(uki_bytes, entry_off + 16, "SizeOfRawData")?)
            .map_err(|_| TpmWireError::InvalidInput("SizeOfRawData overflow".to_owned()))?;
        let raw_ptr = usize::try_from(read_u32_le(uki_bytes, entry_off + 20, "PointerToRawData")?)
            .map_err(|_| TpmWireError::InvalidInput("PointerToRawData overflow".to_owned()))?;
        if virt_size > MAX_PE_SECTION_VIRTUAL_BYTES {
            return Err(TpmWireError::InvalidInput(
                "PE section VirtualSize exceeds 128 MiB limit".to_owned(),
            ));
        }
        let _ = read_slice(uki_bytes, raw_ptr, raw_size, "PE section data")?;
        sections.push((name, raw_ptr, raw_size, virt_size));
    }
    if !sections.iter().any(|(n, _, _, _)| *n == b".linux") {
        return Err(TpmWireError::InvalidInput(
            "UKI PE image is missing required .linux section".to_owned(),
        ));
    }

    const ZERO_PAD: [u8; 8192] = [0u8; 8192];
    let mut pcr = [0u8; 32];
    for &wanted in UKI_MEASURED_SECTIONS {
        let Some(&(_, raw_ptr, raw_size, virt_size)) =
            sections.iter().find(|(n, _, _, _)| *n == wanted)
        else {
            continue;
        };
        let mut name_nul = Vec::with_capacity(wanted.len() + 1);
        name_nul.extend_from_slice(wanted);
        name_nul.push(0);
        let h_name = digest::digest(&digest::SHA256, &name_nul);
        let mut ctx1 = digest::Context::new(&digest::SHA256);
        ctx1.update(&pcr);
        ctx1.update(h_name.as_ref());
        pcr.copy_from_slice(ctx1.finish().as_ref());

        let raw_data = read_slice(uki_bytes, raw_ptr, raw_size, "PE section data")?;
        let mut data_ctx = digest::Context::new(&digest::SHA256);
        if virt_size > 0 && raw_data.len() >= virt_size {
            data_ctx.update(&raw_data[..virt_size]);
        } else {
            data_ctx.update(raw_data);
            let mut rem = virt_size.saturating_sub(raw_data.len());
            while rem > 0 {
                let chunk = rem.min(ZERO_PAD.len());
                data_ctx.update(&ZERO_PAD[..chunk]);
                rem -= chunk;
            }
        }
        let h_data = data_ctx.finish();
        let mut ctx2 = digest::Context::new(&digest::SHA256);
        ctx2.update(&pcr);
        ctx2.update(h_data.as_ref());
        pcr.copy_from_slice(ctx2.finish().as_ref());
    }
    Ok(pcr)
}

fn flush_wire(transport: &mut dyn TpmWireTransport, handle: u32) {
    let _ = transport.transact(&build_flush_context_cmd(handle));
}

fn build_policy_authorize_null_check_ticket_placeholder() -> [u8; 32] {
    [0u8; 32]
}

/// Seals `secret` into an `IBTPMv3\0` blob bound to `TPM2_PolicyAuthorize(key_sign, policy_ref)`
/// plus optional pinned PCRs over an ECDH-salted AES-128-CFB session.
pub fn seal_policy_authorized_v3(
    transport: &mut dyn TpmWireTransport,
    secret: &[u8],
    params: &PolicyAuthorizeSealParams<'_>,
) -> Result<Vec<u8>, TpmWireError> {
    if secret.is_empty() || secret.len() > MAX_SEAL_SECRET_BYTES {
        return Err(TpmWireError::InvalidInput(format!(
            "seal secret length must be 1..={MAX_SEAL_SECRET_BYTES} bytes"
        )));
    }
    let (auth_pcrs, pinned_pcrs) = validate_v3_pcr_sets(
        params.authorized_pcrs,
        params.pinned_pcrs,
        params.key_sign,
        params.policy_ref,
    )?;
    let expected_policy = compute_policy_authorize_with_pinned_digest(
        params.key_sign,
        params.policy_ref,
        &pinned_pcrs,
        params.pinned_pcr_digest,
    )?;

    let rng = SystemRandom::new();
    let trial_nonce = rand::generate::<[u8; 16]>(&rng)
        .map_err(|_| TpmWireError::MalformedResponse("trial nonce RNG".to_owned()))?
        .expose();
    let start_resp =
        transport.transact(&build_start_auth_session_cmd(TPM_SE_TRIAL, &trial_nonce))?;
    let trial_sess = parse_start_auth_session_response(&start_resp)?;
    let auth_policy = (|| -> Result<Vec<u8>, TpmWireError> {
        let placeholder = build_policy_authorize_null_check_ticket_placeholder();
        let auth_cmd = build_policy_authorize_cmd(
            trial_sess,
            &placeholder,
            params.policy_ref,
            params.key_sign,
            None,
        )?;
        parse_tpm_header(&transport.transact(&auth_cmd)?, TPM_ST_NO_SESSIONS)?;
        if !pinned_pcrs.is_empty() {
            let dig = params.pinned_pcr_digest.ok_or_else(|| {
                TpmWireError::InvalidInput("missing pinned_pcr_digest".to_owned())
            })?;
            let pcr_cmd = build_policy_pcr_cmd(trial_sess, Some(dig), &pinned_pcrs)?;
            parse_tpm_header(&transport.transact(&pcr_cmd)?, TPM_ST_NO_SESSIONS)?;
        }
        let dig_resp = transport.transact(&build_policy_get_digest_cmd(trial_sess))?;
        parse_policy_get_digest_response(&dig_resp)
    })();
    flush_wire(transport, trial_sess);
    let auth_policy = auth_policy?;
    if auth_policy.as_slice() != expected_policy.as_slice() {
        return Err(TpmWireError::MalformedResponse(
            "trial PolicyAuthorize digest mismatch against local computation".to_owned(),
        ));
    }

    let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
    let srk_handle = parse_create_primary_response(&srk_resp)?;
    let (srk_x, srk_y, srk_name) = parse_create_primary_ecc_and_name(&srk_resp)?;
    let create_res = (|| -> Result<Vec<u8>, TpmWireError> {
        let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_x, &srk_y)?;
        let caller_entropy = rand::generate::<[u8; 16]>(&rng)
            .map_err(|_| TpmWireError::MalformedResponse("session entropy RNG".to_owned()))?
            .expose();
        let sess_resp = transport.transact(&build_start_auth_session_salted_cmd(
            srk_handle,
            TPM_SE_HMAC,
            &caller_entropy,
            &eph_x,
            &eph_y,
        ))?;
        let (session_handle, start_nonce_tpm) =
            parse_start_auth_session_salted_response(&sess_resp)?;
        let session_key =
            kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)?;
        let inner = (|| -> Result<Vec<u8>, TpmWireError> {
            let create_nonce_caller = rand::generate::<[u8; 16]>(&rng)
                .map_err(|_| TpmWireError::MalformedResponse("create nonce RNG".to_owned()))?
                .expose();
            let create_cmd = build_create_sealed_encrypted_cmd(&EncryptedCreateParams {
                srk_handle,
                srk_name: &srk_name,
                session_handle,
                session_key: &session_key,
                nonce_caller: &create_nonce_caller,
                nonce_tpm: &start_nonce_tpm,
                plaintext: secret,
                auth_policy: &auth_policy,
            })?;
            let create_resp = transport.transact(&create_cmd)?;
            let (priv_blob, pub_blob) =
                parse_create_encrypted_response(&create_resp, &session_key, &create_nonce_caller)?;
            encode_sealed_blob_v3(&SealedBlobV3 {
                authorized_pcrs: auth_pcrs,
                pinned_pcrs,
                key_sign: *params.key_sign,
                policy_ref: params.policy_ref.to_vec(),
                pub_blob,
                priv_blob,
            })
        })();
        flush_wire(transport, session_handle);
        inner
    })();
    flush_wire(transport, srk_handle);
    create_res
}

/// Unseals an `IBTPMv3\0` blob using `TPM2_LoadExternal(TPM_RH_OWNER) -> TPM2_VerifySignature ->
/// PolicyPCR(authorized) -> PolicyAuthorize -> optional PolicyPCR(pinned) -> encrypted Unseal`.
pub fn unseal_policy_authorized_v3(
    transport: &mut dyn TpmWireTransport,
    sealed_raw: &[u8],
    expected_pcrs: &[u8],
    bundle: &PcrPolicyBundle,
) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    let blob = decode_sealed_blob_v3(sealed_raw)?;
    let expected = canonical_pcr_indices(expected_pcrs)?;
    let mut union = blob.authorized_pcrs.clone();
    union.extend_from_slice(&blob.pinned_pcrs);
    union.sort_unstable();
    union.dedup();
    if union != expected {
        return Err(TpmWireError::InvalidInput(format!(
            "IBTPMv3 PCR union {union:?} does not match expected {expected:?}"
        )));
    }
    bundle.validate()?;
    if bundle.key_sign()? != blob.key_sign {
        return Err(TpmWireError::PolicyFailed(0x0000_009D));
    }

    let pcr_read_resp = transport.transact(&build_pcr_read_cmd(&blob.authorized_pcrs)?)?;
    let live_auth_digest =
        parse_pcr_read_digest_for_indices(&pcr_read_resp, &blob.authorized_pcrs)?;
    let entry =
        bundle.select_matching_entry(&blob.authorized_pcrs, &live_auth_digest, &blob.policy_ref)?;
    let (pub_x, pub_y) = bundle.public_coords()?;
    let (_, approved_policy, sig_r, sig_s) =
        verify_pcr_policy_entry_signature(&pub_x, &pub_y, entry)?;
    let check_hash = compute_policy_authorize_check_hash(&approved_policy, &blob.policy_ref);

    // 1. Verify signature externally in TPM_RH_OWNER to obtain a valid TPMT_TK_VERIFIED ticket.
    let load_ext_resp = transport.transact(&build_load_external_ecdsa_p256_cmd(&pub_x, &pub_y))?;
    let (ext_handle, ext_name) = parse_load_external_response(&load_ext_resp)?;
    let ticket_res = (|| -> Result<Vec<u8>, TpmWireError> {
        if ext_name.as_slice() != blob.key_sign.as_slice() {
            return Err(TpmWireError::MalformedResponse(
                "LoadExternal keySign Name mismatch".to_owned(),
            ));
        }
        let ver_cmd =
            build_verify_signature_ecdsa_p256_cmd(ext_handle, &check_hash, &sig_r, &sig_s)?;
        parse_verify_signature_response(&transport.transact(&ver_cmd)?)
    })();
    flush_wire(transport, ext_handle);
    let check_ticket = ticket_res?;

    // 2. Load sealed object under SRK and satisfy PolicyAuthorize (+ optional pinned PolicyPCR).
    let rng = SystemRandom::new();
    let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
    let srk_handle = parse_create_primary_response(&srk_resp)?;
    let (srk_x, srk_y) = parse_create_primary_ecc_point(&srk_resp)?;
    let unseal_res = (|| -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        let load_resp = transport.transact(&build_load_cmd(
            srk_handle,
            &blob.priv_blob,
            &blob.pub_blob,
        )?)?;
        let item_handle = parse_load_response(&load_resp)?;
        let item_name = parse_load_item_name(&load_resp)?;
        let inner = (|| -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
            let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_x, &srk_y)?;
            let caller_entropy = rand::generate::<[u8; 16]>(&rng)
                .map_err(|_| TpmWireError::MalformedResponse("session entropy RNG".to_owned()))?
                .expose();
            let sess_resp = transport.transact(&build_start_auth_session_salted_cmd(
                srk_handle,
                TPM_SE_POLICY,
                &caller_entropy,
                &eph_x,
                &eph_y,
            ))?;
            let (session_handle, start_nonce_tpm) =
                parse_start_auth_session_salted_response(&sess_resp)?;
            let session_key =
                kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)?;
            let sess_res = (|| -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
                let auth_pcr_cmd =
                    build_policy_pcr_cmd(session_handle, None, &blob.authorized_pcrs)?;
                parse_tpm_header(&transport.transact(&auth_pcr_cmd)?, TPM_ST_NO_SESSIONS)?;

                let pol_auth_cmd = build_policy_authorize_cmd(
                    session_handle,
                    &approved_policy,
                    &blob.policy_ref,
                    &blob.key_sign,
                    Some(&check_ticket),
                )?;
                parse_tpm_header(&transport.transact(&pol_auth_cmd)?, TPM_ST_NO_SESSIONS)?;

                if !blob.pinned_pcrs.is_empty() {
                    let pin_pcr_cmd =
                        build_policy_pcr_cmd(session_handle, None, &blob.pinned_pcrs)?;
                    parse_tpm_header(&transport.transact(&pin_pcr_cmd)?, TPM_ST_NO_SESSIONS)?;
                }

                let unseal_nonce_caller = rand::generate::<[u8; 16]>(&rng)
                    .map_err(|_| TpmWireError::MalformedResponse("unseal nonce RNG".to_owned()))?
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
                parse_unseal_encrypted_response(&unseal_resp, &session_key, &unseal_nonce_caller)
            })();
            flush_wire(transport, session_handle);
            sess_res
        })();
        flush_wire(transport, item_handle);
        inner
    })();
    flush_wire(transport, srk_handle);
    unseal_res
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use tempfile::tempdir;

    use super::*;
    use crate::{DEFAULT_PCR_POLICY_REF, UnixSocketTpmTransport, send_tpm2_startup_clear};

    struct SwtpmGuard(Child);
    impl Drop for SwtpmGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start_swtpm(state_dir: &Path, data_sock: &Path, ctrl_sock: &Path) -> SwtpmGuard {
        let _ = std::fs::remove_file(data_sock);
        let _ = std::fs::remove_file(ctrl_sock);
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
        let guard = SwtpmGuard(child);
        for _ in 0..50 {
            if data_sock.exists() && ctrl_sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let mut ctrl = UnixStream::connect(ctrl_sock).unwrap();
        ctrl.write_all(&1u32.to_be_bytes()).unwrap();
        ctrl.write_all(&0u32.to_be_bytes()).unwrap();
        let mut ack = [0u8; 4];
        ctrl.read_exact(&mut ack).unwrap();
        guard
    }

    fn build_synthetic_uki_pe(cmdline: &[u8], pcrsig_ignored: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84 + 2..0x84 + 4].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
        pe[0x84 + 16..0x84 + 18].copy_from_slice(&0u16.to_le_bytes()); // opt header 0
        let sections: [(&[u8; 8], &[u8], u32); 3] = [
            (b".linux\0\0", b"kernel-payload", 0x200),
            (b".cmdline", cmdline, 0x280),
            (b".pcrsig\0", pcrsig_ignored, 0x300),
        ];
        for (i, (name, data, ptr)) in sections.iter().enumerate() {
            let off = 0x80 + 24 + i * 40;
            pe[off..off + 8].copy_from_slice(*name);
            let len = u32::try_from(data.len()).unwrap();
            pe[off + 8..off + 12].copy_from_slice(&len.to_le_bytes());
            pe[off + 16..off + 20].copy_from_slice(&len.to_le_bytes());
            pe[off + 20..off + 24].copy_from_slice(&ptr.to_le_bytes());
            let p = usize::try_from(*ptr).unwrap();
            pe[p..p + data.len()].copy_from_slice(data);
        }
        pe
    }

    #[test]
    fn sealed_blob_v3_bundle_and_uki_pcr11_round_trip_and_rejections() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let slot_a = [0x11u8; 32];
        let slot_b = [0x22u8; 32];
        let (entry_a, pub_x, pub_y) = sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-a",
            &[11],
            &[(11, slot_a)],
            DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let (entry_b, _, _) = sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-b",
            &[11],
            &[(11, slot_b)],
            DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let key_sign = compute_ecdsa_p256_key_sign_name(&pub_x, &pub_y);
        let mut bundle = PcrPolicyBundle {
            version: 1,
            key_id: "ota-pcr-1".to_owned(),
            pub_x_hex: hex_encode_lower(&pub_x),
            pub_y_hex: hex_encode_lower(&pub_y),
            entries: vec![entry_a],
        };
        bundle.validate().unwrap();
        bundle.merge_entry(entry_b.clone()).unwrap();
        assert_eq!(bundle.entries.len(), 2);
        bundle.merge_entry(entry_b).unwrap();
        assert_eq!(bundle.entries.len(), 2);

        let mut bad_bundle = bundle.clone();
        bad_bundle.entries[0].sig_r_hex = hex_encode_lower(&[0xFFu8; 32]);
        assert!(bad_bundle.validate().is_err());

        let v3 = SealedBlobV3 {
            authorized_pcrs: vec![11],
            pinned_pcrs: vec![7, 12],
            key_sign,
            policy_ref: DEFAULT_PCR_POLICY_REF.to_vec(),
            pub_blob: b"pub".to_vec(),
            priv_blob: b"priv".to_vec(),
        };
        let encoded = encode_sealed_blob_v3(&v3).unwrap();
        assert!(is_sealed_blob_v3(&encoded));
        assert_eq!(decode_sealed_blob_v3(&encoded).unwrap(), v3);

        let mut overlap = v3.clone();
        overlap.pinned_pcrs = vec![7, 11];
        assert!(encode_sealed_blob_v3(&overlap).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(decode_sealed_blob_v3(&trailing).is_err());

        // UKI PCR 11 ignores .pcrsig and changes when .cmdline changes.
        let uki_a1 = build_synthetic_uki_pe(b"ibitus.slot=a", b"sig1");
        let uki_a2 = build_synthetic_uki_pe(b"ibitus.slot=a", b"sig2");
        let uki_b = build_synthetic_uki_pe(b"ibitus.slot=b", b"sig1");
        assert_eq!(
            calculate_uki_pcr11_from_pe(&uki_a1).unwrap(),
            calculate_uki_pcr11_from_pe(&uki_a2).unwrap()
        );
        assert_ne!(
            calculate_uki_pcr11_from_pe(&uki_a1).unwrap(),
            calculate_uki_pcr11_from_pe(&uki_b).unwrap()
        );
        assert!(calculate_uki_pcr11_from_pe(b"not-a-pe").is_err());
    }

    #[test]
    fn live_swtpm_policy_authorize_slot_a_to_b_and_tamper_rejections() {
        if !Path::new("/usr/bin/swtpm").exists() {
            return;
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let wrong_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();

        let ext_a = [0xAAu8; 32];
        let ext_b = [0xBBu8; 32];
        let ext_bad = [0xCCu8; 32];
        let pcr11_a: [u8; 32] = {
            let mut c = digest::Context::new(&digest::SHA256);
            c.update(&[0u8; 32]);
            c.update(&ext_a);
            c.finish().as_ref().try_into().unwrap()
        };
        let pcr11_b: [u8; 32] = {
            let mut c = digest::Context::new(&digest::SHA256);
            c.update(&[0u8; 32]);
            c.update(&ext_b);
            c.finish().as_ref().try_into().unwrap()
        };
        let pcr11_bad: [u8; 32] = {
            let mut c = digest::Context::new(&digest::SHA256);
            c.update(&[0u8; 32]);
            c.update(&ext_bad);
            c.finish().as_ref().try_into().unwrap()
        };
        let pinned_digest: [u8; 32] = {
            let mut c = digest::Context::new(&digest::SHA256);
            c.update(&[0u8; 32]);
            c.update(&[0u8; 32]);
            c.finish().as_ref().try_into().unwrap()
        };

        let (entry_a, pub_x, pub_y) = sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-a",
            &[11],
            &[(11, pcr11_a)],
            DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let (entry_b, _, _) = sign_pcr_policy_entry_ecdsa_p256(
            pkcs8.as_ref(),
            "slot-b",
            &[11],
            &[(11, pcr11_b)],
            DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let key_sign = compute_ecdsa_p256_key_sign_name(&pub_x, &pub_y);
        let bundle = PcrPolicyBundle {
            version: 1,
            key_id: "ota-key-1".to_owned(),
            pub_x_hex: hex_encode_lower(&pub_x),
            pub_y_hex: hex_encode_lower(&pub_y),
            entries: vec![entry_a, entry_b],
        };

        let dir = tempdir().unwrap();
        let s1 = dir.path().join("s1");
        std::fs::create_dir_all(&s1).unwrap();

        // Instance 1: Slot A -> seal -> unseal OK.
        let sock1 = dir.path().join("sw1.sock");
        let ctrl1 = dir.path().join("sw1.ctrl");
        let _g1 = start_swtpm(&s1, &sock1, &ctrl1);
        let mut t1 = UnixSocketTpmTransport::connect(&sock1).unwrap();
        send_tpm2_startup_clear(&mut t1).unwrap();
        parse_tpm_header(
            &t1.transact(&build_pcr_extend_sha256_cmd(11, &ext_a).unwrap())
                .unwrap(),
            TPM_ST_SESSIONS,
        )
        .unwrap();
        let secret = *b"ibitus-policy-authorize-secret!!";
        let sealed = seal_policy_authorized_v3(
            &mut t1,
            &secret,
            &PolicyAuthorizeSealParams {
                authorized_pcrs: &[11],
                pinned_pcrs: &[7, 12],
                pinned_pcr_digest: Some(&pinned_digest),
                key_sign: &key_sign,
                policy_ref: DEFAULT_PCR_POLICY_REF,
            },
        )
        .unwrap();
        let rec_a = unseal_policy_authorized_v3(&mut t1, &sealed, &[7, 11, 12], &bundle).unwrap();
        assert_eq!(rec_a.as_slice(), secret.as_slice());

        // Instance 2 (reusing s1 TPM state via fresh reboot simulation): copy s1 NV/permall to s2?
        // swtpm stores SRK seed in tpm2-00.permall, so restart swtpm on s1 after shutting down!
        drop(t1);
        drop(_g1);
        let _g1b = start_swtpm(&s1, &sock1, &ctrl1);
        let mut t1b = UnixSocketTpmTransport::connect(&sock1).unwrap();
        send_tpm2_startup_clear(&mut t1b).unwrap();
        parse_tpm_header(
            &t1b.transact(&build_pcr_extend_sha256_cmd(11, &ext_b).unwrap())
                .unwrap(),
            TPM_ST_SESSIONS,
        )
        .unwrap();
        let rec_b = unseal_policy_authorized_v3(&mut t1b, &sealed, &[7, 11, 12], &bundle).unwrap();
        assert_eq!(rec_b.as_slice(), secret.as_slice());

        // Forged key bundle must fail closed on Slot B.
        let (forged_entry, fx, fy) = sign_pcr_policy_entry_ecdsa_p256(
            wrong_pkcs8.as_ref(),
            "forged",
            &[11],
            &[(11, pcr11_b)],
            DEFAULT_PCR_POLICY_REF,
        )
        .unwrap();
        let forged_bundle = PcrPolicyBundle {
            version: 1,
            key_id: "forged".to_owned(),
            pub_x_hex: hex_encode_lower(&fx),
            pub_y_hex: hex_encode_lower(&fy),
            entries: vec![forged_entry],
        };
        assert!(matches!(
            unseal_policy_authorized_v3(&mut t1b, &sealed, &[7, 11, 12], &forged_bundle),
            Err(TpmWireError::PolicyFailed(_))
        ));

        // Tampered PCR 7 (Secure Boot) on Slot B must fail closed.
        parse_tpm_header(
            &t1b.transact(&build_pcr_extend_sha256_cmd(7, &[0x99u8; 32]).unwrap())
                .unwrap(),
            TPM_ST_SESSIONS,
        )
        .unwrap();
        assert!(matches!(
            unseal_policy_authorized_v3(&mut t1b, &sealed, &[7, 11, 12], &bundle),
            Err(TpmWireError::PolicyFailed(_))
        ));

        // Unauthorized PCR 11 must fail closed.
        drop(t1b);
        drop(_g1b);
        let _g1c = start_swtpm(&s1, &sock1, &ctrl1);
        let mut t1c = UnixSocketTpmTransport::connect(&sock1).unwrap();
        send_tpm2_startup_clear(&mut t1c).unwrap();
        parse_tpm_header(
            &t1c.transact(&build_pcr_extend_sha256_cmd(11, &ext_bad).unwrap())
                .unwrap(),
            TPM_ST_SESSIONS,
        )
        .unwrap();
        assert!(matches!(
            unseal_policy_authorized_v3(&mut t1c, &sealed, &[7, 11, 12], &bundle),
            Err(TpmWireError::PolicyFailed(_))
        ));
        let _ = pcr11_bad;
    }

    #[test]
    fn calculate_uki_pcr11_streams_large_virtual_zero_padding() {
        let raw_linux = b"KERNEL-BYTES-1234";
        let virt_size = 16usize * 1024 * 1024;
        let pe_off = 0x40usize;
        let opt_hdr = 0x10usize;
        let table_off = pe_off + 24 + opt_hdr;
        let data_off = table_off + 40;
        let mut pe = vec![0u8; data_off + raw_linux.len()];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        pe[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_hdr as u16).to_le_bytes());
        pe[table_off..table_off + 6].copy_from_slice(b".linux");
        pe[table_off + 8..table_off + 12].copy_from_slice(&(virt_size as u32).to_le_bytes());
        pe[table_off + 16..table_off + 20].copy_from_slice(&(raw_linux.len() as u32).to_le_bytes());
        pe[table_off + 20..table_off + 24].copy_from_slice(&(data_off as u32).to_le_bytes());
        pe[data_off..].copy_from_slice(raw_linux);

        let actual = calculate_uki_pcr11_from_pe(&pe).unwrap();

        let mut expected = [0u8; 32];
        let h_name = digest::digest(&digest::SHA256, b".linux\0");
        let mut c1 = digest::Context::new(&digest::SHA256);
        c1.update(&expected);
        c1.update(h_name.as_ref());
        expected.copy_from_slice(c1.finish().as_ref());

        let mut dctx = digest::Context::new(&digest::SHA256);
        dctx.update(raw_linux);
        let zeros = [0u8; 4096];
        let mut rem = virt_size - raw_linux.len();
        while rem > 0 {
            let n = rem.min(zeros.len());
            dctx.update(&zeros[..n]);
            rem -= n;
        }
        let h_data = dctx.finish();
        let mut c2 = digest::Context::new(&digest::SHA256);
        c2.update(&expected);
        c2.update(h_data.as_ref());
        expected.copy_from_slice(c2.finish().as_ref());

        assert_eq!(actual, expected);
    }
}
