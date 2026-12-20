// SPDX-License-Identifier: Apache-2.0
//! Standalone offline TPM 2.0 attestation quote verifier and TCG event-log header sanity parser.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use quatiara::v0::GetAttestationQuoteResponse;
use quatiara::validation::{validate_attestation_nonce, validate_pcr_mask};
use thiserror::Error;

const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000B;
const ATTESTATION_SIG_ALG: &str = "ecdsa-p256-sha256";
const DEFAULT_ATTESTATION_PCR_MASK: u32 = (1 << 7) | (1 << 11) | (1 << 12);
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Verified offline summary returned by [`verify_quote_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuoteSummary {
    /// Verified lowercase hex SHA-256 fingerprint of `ak_public_der`.
    pub ak_key_id: String,
    /// Verified SHA-256 PCR bitmask.
    pub pcr_mask: u32,
    /// Verified `pcrDigest` extracted from `TPMS_QUOTE_INFO`.
    pub pcr_digest_hex: String,
    /// Detected TCG event log format header (`crypto-agile-spec-id-03`, `sha1-legacy`, `empty`, or `unknown`).
    pub event_log_format: &'static str,
}

/// Errors produced when offline verification of a `GetAttestationQuoteResponse` fails.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttestVerifyError {
    /// Parameter or input encoding error.
    #[error("invalid attestation input: {0}")]
    InvalidInput(String),
    /// Unsupported signature algorithm label.
    #[error("unsupported signature algorithm '{0}'")]
    UnsupportedAlgorithm(String),
    /// AK DER encoding or `ak_key_id` fingerprint mismatch.
    #[error("invalid attestation key: {0}")]
    InvalidAttestationKey(String),
    /// ECDSA P-256 signature verification failed.
    #[error("attestation quote signature verification failed")]
    InvalidSignature,
    /// Malformed or unexpected `TPMS_ATTEST` structure.
    #[error("malformed TPMS_ATTEST: {0}")]
    MalformedAttest(String),
    /// Nonce (`extraData`) did not match caller nonce.
    #[error("attestation nonce mismatch")]
    NonceMismatch,
    /// PCR mask differed from caller request.
    #[error("PCR mask mismatch: expected 0x{expected:06x}, got 0x{actual:06x}")]
    PcrMaskMismatch {
        /// Expected PCR mask.
        expected: u32,
        /// Actual mask inside `TPMS_QUOTE_INFO`.
        actual: u32,
    },
    /// PCR digest or pinned PCR value mismatch.
    #[error("PCR verification failed: {0}")]
    PcrMismatch(String),
}

/// Encodes raw bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Parses an even-length hexadecimal string into raw bytes.
pub fn parse_hex_bytes(raw: &str) -> Result<Vec<u8>, AttestVerifyError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || !stripped.len().is_multiple_of(2) {
        return Err(AttestVerifyError::InvalidInput(
            "hex value must be non-empty and even-length".to_owned(),
        ));
    }
    let bytes = stripped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AttestVerifyError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AttestVerifyError::InvalidInput(format!(
            "invalid hex character '{}'",
            char::from(b)
        ))),
    }
}

/// Parses a PCR mask flag supplied as decimal or `0x`-prefixed hexadecimal.
pub fn parse_pcr_mask(raw: Option<&str>) -> Result<u32, AttestVerifyError> {
    let Some(s) = raw else {
        return Ok(DEFAULT_ATTESTATION_PCR_MASK);
    };
    let trimmed = s.trim();
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u32>()
    }
    .map_err(|e| AttestVerifyError::InvalidInput(format!("invalid pcr_mask '{trimmed}': {e}")))?;
    validate_pcr_mask(val).map_err(|e| AttestVerifyError::InvalidInput(e.to_string()))
}

/// Parses `--expected-pcr <IDX=64-HEX>` into `(index, 32-byte digest)`.
pub fn parse_expected_pcr_arg(raw: &str) -> Result<(u32, Vec<u8>), AttestVerifyError> {
    let Some((idx_str, hex_str)) = raw.split_once('=') else {
        return Err(AttestVerifyError::InvalidInput(format!(
            "expected PCR '{raw}' must use format IDX=HEX"
        )));
    };
    let idx = idx_str.trim().parse::<u32>().map_err(|e| {
        AttestVerifyError::InvalidInput(format!("invalid PCR index '{idx_str}': {e}"))
    })?;
    if idx > 23 {
        return Err(AttestVerifyError::InvalidInput(format!(
            "PCR index {idx} outside 0..=23"
        )));
    }
    let val = parse_hex_bytes(hex_str)?;
    if val.len() != 32 {
        return Err(AttestVerifyError::InvalidInput(format!(
            "PCR {idx} expected digest must be 32 bytes (64 hex chars), got {}",
            val.len()
        )));
    }
    Ok((idx, val))
}

/// Classifies the header of a TCG binary measured-boot event log without failing on absent logs.
#[must_use]
pub fn classify_tcg_event_log(log: &[u8]) -> &'static str {
    if log.is_empty() {
        return "empty";
    }
    // TCG Crypto Agile Spec ID Event03 carries ASCII "Spec ID Event03\0" at offset 32.
    if log.len() >= 48 && log.get(32..48) == Some(b"Spec ID Event03\0") {
        return "crypto-agile-spec-id-03";
    }
    // Legacy SHA-1 TCG PC Client event log header is at least 32 bytes (`pcrIndex`, `eventType`, `digest[20]`, `eventSize`).
    if log.len() >= 32 {
        return "sha1-legacy";
    }
    "unknown"
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, AttestVerifyError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("offset overflow".to_owned()))?;
    let s = buf
        .get(off..end)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("truncated u16".to_owned()))?;
    let arr: [u8; 2] = s
        .try_into()
        .map_err(|_| AttestVerifyError::MalformedAttest("truncated u16".to_owned()))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, AttestVerifyError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("offset overflow".to_owned()))?;
    let s = buf
        .get(off..end)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("truncated u32".to_owned()))?;
    let arr: [u8; 4] = s
        .try_into()
        .map_err(|_| AttestVerifyError::MalformedAttest("truncated u32".to_owned()))?;
    Ok(u32::from_be_bytes(arr))
}

/// Offline verifier checking AK fingerprint, ECDSA P-256 signature, `TPMS_ATTEST` magic/type,
/// replay nonce, PCR mask, SHA-256 `pcrDigest`, optional pinned PCRs, and TCG log header.
pub fn verify_quote_response(
    resp: &GetAttestationQuoteResponse,
    expected_nonce: &[u8],
    expected_pcr_mask: u32,
    expected_pcrs: Option<&BTreeMap<u32, Vec<u8>>>,
) -> Result<VerifiedQuoteSummary, AttestVerifyError> {
    validate_attestation_nonce(expected_nonce)
        .map_err(|e| AttestVerifyError::InvalidInput(e.to_string()))?;
    validate_pcr_mask(expected_pcr_mask)
        .map_err(|e| AttestVerifyError::InvalidInput(e.to_string()))?;
    if resp.signature_algorithm != ATTESTATION_SIG_ALG {
        return Err(AttestVerifyError::UnsupportedAlgorithm(
            resp.signature_algorithm.clone(),
        ));
    }
    if resp.ak_public_der.len() != 91
        || resp.ak_public_der.get(..P256_SPKI_PREFIX.len()) != Some(&P256_SPKI_PREFIX)
        || resp.ak_public_der.get(P256_SPKI_PREFIX.len()).copied() != Some(0x04)
    {
        return Err(AttestVerifyError::InvalidAttestationKey(
            "expected 91-byte uncompressed NIST P-256 SPKI DER".to_owned(),
        ));
    }
    let computed_ak_id = encode_hex(digest::digest(&digest::SHA256, &resp.ak_public_der).as_ref());
    if !resp.ak_key_id.eq_ignore_ascii_case(&computed_ak_id) {
        return Err(AttestVerifyError::InvalidAttestationKey(format!(
            "ak_key_id mismatch (expected {computed_ak_id}, got {})",
            resp.ak_key_id
        )));
    }
    let sec1 = resp
        .ak_public_der
        .get(P256_SPKI_PREFIX.len()..)
        .ok_or_else(|| AttestVerifyError::InvalidAttestationKey("missing SEC1 point".to_owned()))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, sec1)
        .verify(&resp.tpms_attest, &resp.signature)
        .map_err(|_| AttestVerifyError::InvalidSignature)?;

    let attest = &resp.tpms_attest;
    let magic = read_u32_be(attest, 0)?;
    if magic != TPM_GENERATED_VALUE {
        return Err(AttestVerifyError::MalformedAttest(format!(
            "bad magic 0x{magic:08x}"
        )));
    }
    let attest_type = read_u16_be(attest, 4)?;
    if attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(AttestVerifyError::MalformedAttest(format!(
            "bad attest type 0x{attest_type:04x}"
        )));
    }

    let mut pos = 6usize;
    let qs_len = usize::from(read_u16_be(attest, pos)?);
    pos = pos
        .checked_add(2)
        .and_then(|v| v.checked_add(qs_len))
        .ok_or_else(|| AttestVerifyError::MalformedAttest("qualifiedSigner overflow".to_owned()))?;

    let extra_len = usize::from(read_u16_be(attest, pos)?);
    pos = pos.checked_add(2).ok_or_else(|| {
        AttestVerifyError::MalformedAttest("extraData offset overflow".to_owned())
    })?;
    let extra_end = pos
        .checked_add(extra_len)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("extraData end overflow".to_owned()))?;
    let extra = attest
        .get(pos..extra_end)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("extraData truncated".to_owned()))?;
    if extra != expected_nonce {
        return Err(AttestVerifyError::NonceMismatch);
    }
    pos = extra_end
        .checked_add(25) // TPMS_CLOCK_INFO(17) + firmwareVersion(8)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("clockInfo overflow".to_owned()))?;

    let sel_count = read_u32_be(attest, pos)?;
    if sel_count != 1 {
        return Err(AttestVerifyError::MalformedAttest(format!(
            "expected 1 PCR selection bank, got {sel_count}"
        )));
    }
    pos = pos
        .checked_add(4)
        .ok_or_else(|| AttestVerifyError::MalformedAttest("pcrSelect overflow".to_owned()))?;
    if read_u16_be(attest, pos)? != TPM_ALG_SHA256 {
        return Err(AttestVerifyError::MalformedAttest(
            "expected SHA-256 PCR bank".to_owned(),
        ));
    }
    let sizeof_select = attest
        .get(pos.saturating_add(2))
        .copied()
        .ok_or_else(|| AttestVerifyError::MalformedAttest("sizeofSelect truncated".to_owned()))?;
    if sizeof_select != 3 {
        return Err(AttestVerifyError::MalformedAttest(
            "expected sizeofSelect=3".to_owned(),
        ));
    }
    let bm_start = pos.saturating_add(3);
    let bm = attest
        .get(bm_start..bm_start.saturating_add(3))
        .ok_or_else(|| {
            AttestVerifyError::MalformedAttest("pcrSelect bitmap truncated".to_owned())
        })?;
    let actual_mask = u32::from(bm[0]) | (u32::from(bm[1]) << 8) | (u32::from(bm[2]) << 16);
    if actual_mask != expected_pcr_mask {
        return Err(AttestVerifyError::PcrMaskMismatch {
            expected: expected_pcr_mask,
            actual: actual_mask,
        });
    }
    pos = bm_start.saturating_add(3);

    let digest_len = usize::from(read_u16_be(attest, pos)?);
    if digest_len != 32 {
        return Err(AttestVerifyError::MalformedAttest(format!(
            "expected 32-byte pcrDigest, got {digest_len}"
        )));
    }
    pos = pos.saturating_add(2);
    let pcr_digest = attest
        .get(pos..pos.saturating_add(32))
        .ok_or_else(|| AttestVerifyError::MalformedAttest("pcrDigest truncated".to_owned()))?;

    let mut expected_indices = Vec::new();
    for idx in 0u32..=23 {
        if (expected_pcr_mask & (1u32 << idx)) != 0 {
            expected_indices.push(idx);
        }
    }
    if resp.pcr_values.len() != expected_indices.len() {
        return Err(AttestVerifyError::PcrMismatch(format!(
            "received {} PCR values, expected {}",
            resp.pcr_values.len(),
            expected_indices.len()
        )));
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    for idx in expected_indices {
        let val = resp
            .pcr_values
            .get(&idx)
            .ok_or_else(|| AttestVerifyError::PcrMismatch(format!("missing PCR {idx}")))?;
        if val.len() != 32 {
            return Err(AttestVerifyError::PcrMismatch(format!(
                "PCR {idx} length {} != 32",
                val.len()
            )));
        }
        ctx.update(val);
    }
    if ctx.finish().as_ref() != pcr_digest {
        return Err(AttestVerifyError::PcrMismatch(
            "SHA-256 over PCR values does not match TPMS_ATTEST pcrDigest".to_owned(),
        ));
    }

    if let Some(pinned) = expected_pcrs {
        for (idx, exp) in pinned {
            let actual = resp.pcr_values.get(idx).ok_or_else(|| {
                AttestVerifyError::PcrMismatch(format!("expected PCR {idx} absent"))
            })?;
            if actual != exp {
                return Err(AttestVerifyError::PcrMismatch(format!(
                    "PCR {idx} value mismatch"
                )));
            }
        }
    }

    Ok(VerifiedQuoteSummary {
        ak_key_id: computed_ak_id,
        pcr_mask: actual_mask,
        pcr_digest_hex: encode_hex(pcr_digest),
        event_log_format: classify_tcg_event_log(&resp.tcg_event_log),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_pcr_masks_expected_pcrs_and_tcg_log_headers() {
        assert_eq!(parse_hex_bytes("0x0aFF").unwrap(), vec![0x0a, 0xff]);
        assert_eq!(encode_hex(&[0x0a, 0xff]), "0aff");
        assert!(parse_hex_bytes("abc").is_err());
        assert!(parse_hex_bytes("zz").is_err());

        assert_eq!(parse_pcr_mask(None).unwrap(), DEFAULT_ATTESTATION_PCR_MASK);
        assert_eq!(parse_pcr_mask(Some("0x1880")).unwrap(), 0x1880);
        assert_eq!(parse_pcr_mask(Some("128")).unwrap(), 1 << 7);
        assert!(parse_pcr_mask(Some("0")).is_err());

        let expected_hex = encode_hex(digest::digest(&digest::SHA256, b"pcr7-seed").as_ref());
        let (idx, bytes) = parse_expected_pcr_arg(&format!("7={expected_hex}")).unwrap();
        assert_eq!(idx, 7);
        assert_eq!(bytes.len(), 32);
        assert!(parse_expected_pcr_arg("7").is_err());
        assert!(parse_expected_pcr_arg(&format!("24={expected_hex}")).is_err());
        assert!(parse_expected_pcr_arg("7=abcd").is_err());

        assert_eq!(classify_tcg_event_log(&[]), "empty");
        let mut agile = vec![0u8; 64];
        agile[32..48].copy_from_slice(b"Spec ID Event03\0");
        assert_eq!(classify_tcg_event_log(&agile), "crypto-agile-spec-id-03");
        assert_eq!(classify_tcg_event_log(&[0u8; 32]), "sha1-legacy");
        assert_eq!(classify_tcg_event_log(&[0u8; 8]), "unknown");
    }
}
