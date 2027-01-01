// SPDX-License-Identifier: Apache-2.0
//! TCG Endorsement Key (EK) ECC NIST P-256 primary reader and fingerprint normalization
//! for Day-0 Maintenance Mode attestation (`fike/monangar#12`).

use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};

use crate::{
    TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_CREATE_PRIMARY,
    TPM_ECC_NIST_P256, TPM_OBJ_ATTR_ADMIN_WITH_POLICY, TPM_OBJ_ATTR_DECRYPT,
    TPM_OBJ_ATTR_FIXED_PARENT, TPM_OBJ_ATTR_FIXED_TPM, TPM_OBJ_ATTR_RESTRICTED,
    TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN, TPM_RH_ENDORSEMENT, TPM_RH_PW, TPM_ST_SESSIONS,
    TpmWireError, TpmWireTransport, build_flush_context_cmd, parse_create_primary_ecc_and_name,
    parse_create_primary_response, push_auth_session, write_cmd_len,
};

/// Schema version written to `/run/ibitus/tpm-ek.json`.
pub const TPM_EK_SCHEMA_VERSION: u32 = 1;

/// Algorithm identifier for the TCG default ECC NIST P-256 Endorsement Key template.
pub const TPM_EK_ALG_ECC_P256: &str = "ecc_nist_p256";

/// TCG EK Credential Profile default SHA-256 `authPolicy` digest (PolicySecret `TPM_RH_ENDORSEMENT`).
const TCG_EK_DEFAULT_AUTH_POLICY_SHA256: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];

/// Public TPM 2.0 Endorsement Key identity exported to `/run/ibitus/tpm-ek.json` (`0644`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmEkIdentity {
    /// Record schema version (always `1`).
    pub schema_version: u32,
    /// Public key algorithm identifier (`"ecc_nist_p256"`).
    pub algorithm: String,
    /// Lowercase 64-hex SHA-256 digest of the uncompressed SEC1 point (`0x04 || x || y`).
    pub fingerprint_sha256: String,
    /// Lowercase hex encoding of the 34-byte TPM 2.0 `Name` (`0x000B || SHA256(TPMT_PUBLIC)`).
    pub tpm_name_hex: String,
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Validates a SHA-256 fingerprint with optional case-insensitive `sha256:` prefix and returns
/// the canonical lowercase 64-character hexadecimal string.
pub fn normalize_sha256_fingerprint(raw: &str) -> Result<String, TpmWireError> {
    let trimmed = raw.trim();
    let hex_part = if let Some((prefix, rest)) = trimmed.split_once(':') {
        if !prefix.eq_ignore_ascii_case("sha256") {
            return Err(TpmWireError::InvalidInput(format!(
                "unsupported fingerprint prefix '{prefix}:' (expected 'sha256:')"
            )));
        }
        rest
    } else {
        trimmed
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TpmWireError::InvalidInput(format!(
            "SHA-256 fingerprint must be exactly 64 hex characters, got length {}",
            hex_part.len()
        )));
    }
    Ok(hex_part.to_ascii_lowercase())
}

/// Computes `SHA-256(0x04 || x || y)` as a lowercase 64-hex fingerprint string for an ECC P-256 EK.
#[must_use]
pub fn compute_ek_ecc_p256_fingerprint(x: &[u8; 32], y: &[u8; 32]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&[0x04]);
    ctx.update(x);
    ctx.update(y);
    let dig = ctx.finish();
    encode_lower_hex(dig.as_ref())
}

/// Encodes a `TPM2_CreatePrimary` command for the TCG default ECC NIST P-256 Endorsement Key
/// template under `TPM_RH_ENDORSEMENT`.
#[must_use]
pub fn build_create_primary_ek_ecc_p256_cmd() -> Vec<u8> {
    let attrs = TPM_OBJ_ATTR_FIXED_TPM
        | TPM_OBJ_ATTR_FIXED_PARENT
        | TPM_OBJ_ATTR_SENSITIVE_DATA_ORIGIN
        | TPM_OBJ_ATTR_ADMIN_WITH_POLICY
        | TPM_OBJ_ATTR_RESTRICTED
        | TPM_OBJ_ATTR_DECRYPT;

    let mut public = Vec::with_capacity(128);
    public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    public.extend_from_slice(&attrs.to_be_bytes());
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&TCG_EK_DEFAULT_AUTH_POLICY_SHA256);
    // Symmetric: AES-128-CFB.
    public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
    public.extend_from_slice(&128u16.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
    // ECC scheme: TPM_ALG_NULL.
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // Curve: NIST P-256, KDF: TPM_ALG_NULL.
    public.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
    public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
    // Unique point (32 zero bytes each per TCG EK template L-1/B.4.4).
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&[0u8; 32]);
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&[0u8; 32]);

    let mut cmd = Vec::with_capacity(180);
    cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_CREATE_PRIMARY.to_be_bytes());
    cmd.extend_from_slice(&TPM_RH_ENDORSEMENT.to_be_bytes());
    push_auth_session(&mut cmd, TPM_RH_PW);
    // Empty inSensitive (userAuth len = 0, data len = 0).
    cmd.extend_from_slice(&4u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u16.to_be_bytes());
    let pub_len = u16::try_from(public.len()).unwrap_or(0);
    cmd.extend_from_slice(&pub_len.to_be_bytes());
    cmd.extend_from_slice(&public);
    // Empty outsideInfo and creationPCR.
    cmd.extend_from_slice(&0u16.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes());
    let _ = write_cmd_len(&mut cmd);
    cmd
}

/// Parses `(transient_handle, TpmEkIdentity)` from a `TPM2_CreatePrimary` EK response.
pub fn parse_create_primary_ek_response(resp: &[u8]) -> Result<(u32, TpmEkIdentity), TpmWireError> {
    let handle = parse_create_primary_response(resp)?;
    let (x, y, name) = parse_create_primary_ecc_and_name(resp)?;
    let identity = TpmEkIdentity {
        schema_version: TPM_EK_SCHEMA_VERSION,
        algorithm: TPM_EK_ALG_ECC_P256.to_owned(),
        fingerprint_sha256: compute_ek_ecc_p256_fingerprint(&x, &y),
        tpm_name_hex: encode_lower_hex(&name),
    };
    Ok((handle, identity))
}

/// Derives the public ECC NIST P-256 Endorsement Key from `transport`, computes its SHA-256
/// fingerprint, and always flushes the transient handle before returning.
pub fn read_tpm2_ek_fingerprint(
    transport: &mut dyn TpmWireTransport,
) -> Result<TpmEkIdentity, TpmWireError> {
    let cmd = build_create_primary_ek_ecc_p256_cmd();
    let resp = transport.transact(&cmd)?;
    let handle = parse_create_primary_response(&resp)?;
    let parsed = (|| -> Result<TpmEkIdentity, TpmWireError> {
        let (x, y, name) = parse_create_primary_ecc_and_name(&resp)?;
        Ok(TpmEkIdentity {
            schema_version: TPM_EK_SCHEMA_VERSION,
            algorithm: TPM_EK_ALG_ECC_P256.to_owned(),
            fingerprint_sha256: compute_ek_ecc_p256_fingerprint(&x, &y),
            tpm_name_hex: encode_lower_hex(&name),
        })
    })();
    let _ = transport.transact(&build_flush_context_cmd(handle));
    parsed
}
