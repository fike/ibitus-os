// SPDX-License-Identifier: Apache-2.0
//! Post-expiration X.509-SVID re-enrollment attestation (`TPM2_Quote` bound to
//! `Replay-Nonce` + CSR DER) and expiry-aware authority routing (`#163`).

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::spiffe::SpiffeId;
use serde::{Deserialize, Serialize};

use crate::clock::ClockProbe;
use crate::svid::{RenewedSvidBundle, SvidAuthority, SvidError, inspect_leaf_validity};
use crate::tpm::{
    ATTESTATION_SIG_ALG, AttestationQuote, TpmBackend, compute_ak_key_id,
    verify_attestation_quote_with_pins,
};

/// Domain separator prefixed to re-enrollment `TPM2_Quote` qualifying data hashes.
pub const REENROLL_QUALIFYING_DOMAIN: &[u8] = b"ibitus-svid-reenroll-v1\0";

/// Grace window before `notAfter` during which a failing mTLS renewal may fall back to
/// the configured post-expiration re-enrollment authority.
pub const DEFAULT_REENROLL_EXPIRY_GRACE_SECS: u64 = 60;

/// Hardware-attested TPM-AK quote binding an ACME `Replay-Nonce` and PKCS#10 CSR DER
/// for post-expiration X.509-SVID re-enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmReenrollAttestation {
    /// Base64-encoded X.509 `SubjectPublicKeyInfo` DER of the ECDSA P-256 Attestation Key (AK).
    pub ak_public_der_b64: String,
    /// Lowercase hex SHA-256 fingerprint of the AK public key DER.
    pub ak_key_id: String,
    /// Base64-encoded raw `TPMS_ATTEST` structure signed by the AK.
    pub tpms_attest_b64: String,
    /// Base64-encoded canonical ASN.1 DER ECDSA P-256 SHA-256 signature over `TPMS_ATTEST`.
    pub signature_b64: String,
    /// Signature algorithm identifier (must equal `"ecdsa-p256-sha256"`).
    pub signature_algorithm: String,
    /// Bitmask of selected SHA-256 PCR indices (`0..=23`).
    pub pcr_mask: u32,
    /// Map of PCR index -> lowercase hex 32-byte SHA-256 digest included in the quote.
    pub pcr_values: BTreeMap<u8, String>,
    /// Lowercase hex 32-byte SHA-256 qualifying data hash bound inside `TPMS_ATTEST.extraData`.
    pub qualifying_data_hex: String,
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_bytes(raw: &str, label: &str) -> Result<Vec<u8>, SvidError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(SvidError::Validation(format!("invalid {label} hex length")));
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = bytes[i];
        let lo = bytes[i + 1];
        if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
            return Err(SvidError::Validation(format!(
                "invalid hex character in {label}"
            )));
        }
        let s = std::str::from_utf8(&bytes[i..i + 2])
            .map_err(|_| SvidError::Validation(format!("non-UTF-8 {label}")))?;
        let val = u8::from_str_radix(s, 16)
            .map_err(|_| SvidError::Validation(format!("bad hex byte in {label}")))?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

/// Computes the 32-byte SHA-256 qualifying data bound into a re-enrollment `TPM2_Quote`:
/// `SHA256(REENROLL_QUALIFYING_DOMAIN || len(replay_nonce) BE u32 || replay_nonce || SHA256(csr_der))`.
#[must_use]
pub fn compute_reenroll_qualifying_data(replay_nonce: &str, csr_der: &[u8]) -> [u8; 32] {
    let csr_hash = digest::digest(&digest::SHA256, csr_der);
    let nonce_bytes = replay_nonce.as_bytes();
    let nonce_len = u32::try_from(nonce_bytes.len()).unwrap_or(u32::MAX);

    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(REENROLL_QUALIFYING_DOMAIN);
    ctx.update(&nonce_len.to_be_bytes());
    ctx.update(nonce_bytes);
    ctx.update(csr_hash.as_ref());
    let out = ctx.finish();
    out.as_ref()
        .try_into()
        .unwrap_or_else(|_| std::array::from_fn(|_| u8::default()))
}

/// Generates a hardware-attested [`TpmReenrollAttestation`] binding `replay_nonce` and `csr_der`
/// via `tpm.generate_quote`.
pub fn build_tpm_reenroll_attestation(
    tpm: &dyn TpmBackend,
    pcr_mask: u32,
    replay_nonce: &str,
    csr_der: &[u8],
) -> Result<TpmReenrollAttestation, SvidError> {
    if replay_nonce.is_empty() {
        return Err(SvidError::InvalidConfig(
            "re-enrollment replay nonce must be non-empty".to_owned(),
        ));
    }
    if csr_der.is_empty() {
        return Err(SvidError::Crypto(
            "re-enrollment CSR DER payload is empty".to_owned(),
        ));
    }
    let qualifying_data = compute_reenroll_qualifying_data(replay_nonce, csr_der);
    let quote = tpm
        .generate_quote(qualifying_data.as_slice(), pcr_mask)
        .map_err(|e| SvidError::Authority(format!("TPM re-enrollment quote failed: {e}")))?;

    let mut pcr_values = BTreeMap::new();
    for (idx, val) in quote.pcr_values {
        let idx_u8 = u8::try_from(idx).map_err(|_| {
            SvidError::Validation(format!("TPM quote PCR index {idx} exceeds u8 range"))
        })?;
        pcr_values.insert(idx_u8, hex_encode_lower(&val));
    }

    Ok(TpmReenrollAttestation {
        ak_public_der_b64: STANDARD.encode(&quote.ak_public_der),
        ak_key_id: quote.ak_key_id,
        tpms_attest_b64: STANDARD.encode(&quote.tpms_attest),
        signature_b64: STANDARD.encode(&quote.signature),
        signature_algorithm: quote.signature_algorithm,
        pcr_mask: quote.pcr_mask,
        pcr_values,
        qualifying_data_hex: hex_encode_lower(&qualifying_data),
    })
}

/// Strictly verifies a [`TpmReenrollAttestation`] against `replay_nonce`, `csr_der`,
/// `expected_pcr_mask`, and optional pinned AK key-ID allowlist.
pub fn verify_tpm_reenroll_attestation(
    proof: &TpmReenrollAttestation,
    replay_nonce: &str,
    csr_der: &[u8],
    expected_pcr_mask: u32,
    pinned_ak_key_ids: Option<&[String]>,
) -> Result<(), SvidError> {
    if replay_nonce.is_empty() || csr_der.is_empty() {
        return Err(SvidError::Validation(
            "re-enrollment verification requires non-empty nonce and CSR DER".to_owned(),
        ));
    }
    if proof.signature_algorithm != ATTESTATION_SIG_ALG {
        return Err(SvidError::Validation(format!(
            "unsupported attestation signature_algorithm '{}'",
            proof.signature_algorithm
        )));
    }
    if proof.pcr_mask != expected_pcr_mask {
        return Err(SvidError::Validation(format!(
            "attestation pcr_mask 0x{:x} != expected 0x{expected_pcr_mask:x}",
            proof.pcr_mask
        )));
    }
    let qualifying_data = compute_reenroll_qualifying_data(replay_nonce, csr_der);
    let expected_qual_hex = hex_encode_lower(&qualifying_data);
    if proof.qualifying_data_hex != expected_qual_hex {
        return Err(SvidError::Validation(
            "attestation qualifying_data_hex mismatch against nonce and CSR".to_owned(),
        ));
    }

    let ak_public_der = STANDARD
        .decode(&proof.ak_public_der_b64)
        .map_err(|e| SvidError::Validation(format!("decode ak_public_der_b64: {e}")))?;
    let tpms_attest = STANDARD
        .decode(&proof.tpms_attest_b64)
        .map_err(|e| SvidError::Validation(format!("decode tpms_attest_b64: {e}")))?;
    let signature = STANDARD
        .decode(&proof.signature_b64)
        .map_err(|e| SvidError::Validation(format!("decode signature_b64: {e}")))?;

    let computed_ak_id = compute_ak_key_id(&ak_public_der);
    if proof.ak_key_id != computed_ak_id {
        return Err(SvidError::Validation(
            "attestation ak_key_id does not match ak_public_der SHA-256".to_owned(),
        ));
    }

    let mut pcr_values = BTreeMap::new();
    for (&idx, hex_val) in &proof.pcr_values {
        let raw = decode_hex_bytes(hex_val, "pcr_values")?;
        if raw.len() != 32 {
            return Err(SvidError::Validation(format!(
                "PCR {idx} digest length {} != 32",
                raw.len()
            )));
        }
        pcr_values.insert(u32::from(idx), raw);
    }

    let quote = AttestationQuote {
        ak_public_der,
        ak_key_id: proof.ak_key_id.clone(),
        tpms_attest,
        signature,
        signature_algorithm: proof.signature_algorithm.clone(),
        pcr_mask: proof.pcr_mask,
        pcr_values,
    };

    let pin_refs: Option<Vec<&str>> =
        pinned_ak_key_ids.map(|ids| ids.iter().map(String::as_str).collect());
    verify_attestation_quote_with_pins(
        &quote,
        &qualifying_data,
        expected_pcr_mask,
        None,
        pin_refs.as_deref(),
        None,
    )
    .map_err(|e| SvidError::Validation(format!("TPM re-enrollment quote rejected: {e}")))?;
    Ok(())
}

/// Returns `true` when `cert_pem` is absent, empty, unparseable, or expired at `now_secs`.
#[must_use]
pub fn leaf_is_missing_or_expired(cert_pem: Option<&[u8]>, now_secs: u64) -> bool {
    let Some(pem) = cert_pem else {
        return true;
    };
    if pem.is_empty() {
        return true;
    }
    let Ok((_not_before, not_after)) = inspect_leaf_validity(pem) else {
        return true;
    };
    now_secs >= not_after
}

/// Composite [`SvidAuthority`] that keeps strict mTLS (`primary`) while the active X.509-SVID
/// is valid and switches to `reenroll` (local `unix://` or TPM-AK-attested PQ-TLS 1.3 HTTPS)
const CA_ROTATION_REENROLL_THRESHOLD: u32 = 3;

/// when the leaf is missing, expired, or within `expiry_grace_secs` of `notAfter` on failure.
pub struct ReenrollAwareAuthority {
    primary: Arc<dyn SvidAuthority>,
    reenroll: Arc<dyn SvidAuthority>,
    clock: Arc<dyn ClockProbe>,
    expiry_grace_secs: u64,
    consecutive_primary_failures: std::sync::atomic::AtomicU32,
}

impl ReenrollAwareAuthority {
    /// Creates a new [`ReenrollAwareAuthority`] with [`DEFAULT_REENROLL_EXPIRY_GRACE_SECS`].
    #[must_use]
    pub fn new(
        primary: Arc<dyn SvidAuthority>,
        reenroll: Arc<dyn SvidAuthority>,
        clock: Arc<dyn ClockProbe>,
    ) -> Self {
        Self {
            primary,
            reenroll,
            clock,
            expiry_grace_secs: DEFAULT_REENROLL_EXPIRY_GRACE_SECS,
            consecutive_primary_failures: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Overrides the expiry grace window during which a failing mTLS call may fall back.
    #[must_use]
    pub fn with_expiry_grace_secs(mut self, secs: u64) -> Self {
        self.expiry_grace_secs = secs;
        self
    }
}

#[tonic::async_trait]
impl SvidAuthority for ReenrollAwareAuthority {
    async fn renew_svid(
        &self,
        csr_der: &[u8],
        node_spiffe: &SpiffeId,
        current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError> {
        let now = self.clock.now_unix_secs();
        if leaf_is_missing_or_expired(current_cert_pem, now) {
            tracing::info!(
                spiffe_id = %node_spiffe,
                "active X.509-SVID missing or expired; routing to re-enrollment authority"
            );
            return self
                .reenroll
                .renew_svid(csr_der, node_spiffe, current_cert_pem)
                .await;
        }

        match self
            .primary
            .renew_svid(csr_der, node_spiffe, current_cert_pem)
            .await
        {
            Ok(bundle) => {
                self.consecutive_primary_failures
                    .store(0, std::sync::atomic::Ordering::SeqCst);
                Ok(bundle)
            }
            Err(primary_err) => {
                let failures = self
                    .consecutive_primary_failures
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    .saturating_add(1);
                let near_expiry = current_cert_pem
                    .and_then(|pem| inspect_leaf_validity(pem).ok())
                    .is_some_and(|(_, not_after)| {
                        now.saturating_add(self.expiry_grace_secs) >= not_after
                    });
                if near_expiry || failures >= CA_ROTATION_REENROLL_THRESHOLD {
                    tracing::warn!(
                        error = %primary_err,
                        spiffe_id = %node_spiffe,
                        grace_secs = self.expiry_grace_secs,
                        consecutive_failures = failures,
                        "primary mTLS renewal failed; falling back to re-enrollment authority"
                    );
                    return self
                        .reenroll
                        .renew_svid(csr_der, node_spiffe, current_cert_pem)
                        .await;
                }
                Err(primary_err)
            }
        }
    }
}
