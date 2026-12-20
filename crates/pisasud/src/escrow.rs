// SPDX-License-Identifier: Apache-2.0
//! ECIES-P256 + HKDF-SHA256 + AES-256-GCM wrapping for LUKS2 recovery key escrow (`pisasud`).

use std::fmt::Write as _;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{
    ECDH_P256, EphemeralPrivateKey, PrivateKey, UnparsedPublicKey, agree, agree_ephemeral,
};
use aws_lc_rs::digest;
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use thiserror::Error;
use zeroize::Zeroizing;

/// Magic header identifying an IbitusOS ECIES-P256 recovery key escrow envelope.
pub const ESCROW_ENVELOPE_MAGIC: &[u8; 7] = b"IBESC1\0";
/// Hard upper bound on wrapping public/private key PEM inputs (`16 KiB`).
pub const MAX_WRAPPING_PEM_BYTES: usize = 16_384;
/// Domain-separation prefix passed to HKDF-SHA256 expansion.
pub const ESCROW_HKDF_INFO_PREFIX: &[u8] = b"ibitus-luks-recovery-escrow-v1\0";
/// Exact ASN.1 DER prefix for an uncompressed EC P-256 SubjectPublicKeyInfo (total 91 bytes).
const P256_SPKI_DER_PREFIX: &[u8; 26] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ESCROW_HEADER_LEN: usize = 7 + 65 + 32 + 12;
const AES_GCM_TAG_LEN: usize = 16;

/// Errors raised while parsing PEM wrapping keys or sealing/opening escrow envelopes.
#[derive(Debug, Error)]
pub enum EscrowError {
    /// Invalid, empty, oversized, or non-P-256 PEM wrapping key.
    #[error("invalid wrapping key PEM: {0}")]
    InvalidPem(String),
    /// Malformed or truncated escrow envelope.
    #[error("invalid escrow envelope: {0}")]
    InvalidEnvelope(String),
    /// Cryptographic agreement, KDF, or AEAD failure.
    #[error("escrow crypto error: {0}")]
    Crypto(String),
}

/// Output produced by [`wrap_recovery_key_for_escrow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedEscrowBlob {
    /// Binary `IBESC1\0` ECIES-P256 + AES-256-GCM envelope.
    pub wrapped_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 fingerprint identifying the recovery key without exposing it.
    pub key_fingerprint_sha256: String,
}

/// Parses a PEM-encoded EC P-256 `SubjectPublicKeyInfo` (`BEGIN PUBLIC KEY`) returning the
/// 65-byte uncompressed SEC1 point (`0x04 || X || Y`).
pub fn parse_p256_spki_pem(pem: &[u8]) -> Result<Vec<u8>, EscrowError> {
    let der = decode_pem_block(pem, "PUBLIC KEY")?;
    if der.len() != P256_SPKI_DER_PREFIX.len() + 65 {
        return Err(EscrowError::InvalidPem(format!(
            "expected 91-byte P-256 SPKI DER, got {} bytes",
            der.len()
        )));
    }
    if der.get(..P256_SPKI_DER_PREFIX.len()) != Some(P256_SPKI_DER_PREFIX.as_slice()) {
        return Err(EscrowError::InvalidPem(
            "public key is not an EC P-256 (prime256v1) SubjectPublicKeyInfo".to_owned(),
        ));
    }
    let point = der
        .get(P256_SPKI_DER_PREFIX.len()..)
        .ok_or_else(|| EscrowError::InvalidPem("missing EC point bytes".to_owned()))?;
    if point.first() != Some(&0x04) {
        return Err(EscrowError::InvalidPem(
            "EC P-256 public key must be uncompressed (0x04 prefix)".to_owned(),
        ));
    }
    Ok(point.to_vec())
}

/// Parses a PEM-encoded EC P-256 private key (`PRIVATE KEY` PKCS#8 or `EC PRIVATE KEY` SEC1).
pub fn parse_p256_private_pem(pem: &[u8]) -> Result<Zeroizing<Vec<u8>>, EscrowError> {
    if let Ok(der) = decode_pem_block(pem, "PRIVATE KEY") {
        return Ok(Zeroizing::new(der));
    }
    decode_pem_block(pem, "EC PRIVATE KEY").map(Zeroizing::new)
}

/// Wraps `recovery_material` to a recipient EC P-256 `SubjectPublicKeyInfo` PEM using
/// ephemeral ECDH-P256 + HKDF-SHA256 + AES-256-GCM.
pub fn wrap_recovery_key_for_escrow(
    recovery_material: &[u8],
    wrapping_public_key_pem: &[u8],
) -> Result<WrappedEscrowBlob, EscrowError> {
    if recovery_material.is_empty() {
        return Err(EscrowError::InvalidEnvelope(
            "recovery material must not be empty".to_owned(),
        ));
    }
    let recipient_point = parse_p256_spki_pem(wrapping_public_key_pem)?;
    let rng = SystemRandom::new();
    let ephem_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| EscrowError::Crypto("ephemeral P-256 keygen failed".to_owned()))?;
    let ephem_pub = ephem_priv
        .compute_public_key()
        .map_err(|_| EscrowError::Crypto("ephemeral P-256 pubkey compute failed".to_owned()))?;
    let hkdf_label_salt = aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
        .map_err(|_| EscrowError::Crypto("HKDF salt RNG failed".to_owned()))?
        .expose();
    let gcm_tag_iv = aws_lc_rs::rand::generate::<[u8; 12]>(&rng)
        .map_err(|_| EscrowError::Crypto("AES-GCM IV RNG failed".to_owned()))?
        .expose();

    let mut header = Vec::with_capacity(ESCROW_HEADER_LEN);
    header.extend_from_slice(ESCROW_ENVELOPE_MAGIC);
    header.extend_from_slice(ephem_pub.as_ref());
    header.extend_from_slice(&hkdf_label_salt);
    header.extend_from_slice(&gcm_tag_iv);

    let peer_pub = UnparsedPublicKey::new(&ECDH_P256, recipient_point.as_slice());
    let ciphertext = agree_ephemeral(
        ephem_priv,
        peer_pub,
        EscrowError::Crypto("ECDH-P256 agreement failed".to_owned()),
        |shared_secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &hkdf_label_salt).extract(shared_secret);
            let info = [
                ESCROW_HKDF_INFO_PREFIX,
                ephem_pub.as_ref(),
                recipient_point.as_slice(),
            ];
            let okm = prk
                .expand(&info, &AES_256_GCM)
                .map_err(|_| EscrowError::Crypto("HKDF-SHA256 expand failed".to_owned()))?;
            let sealing = LessSafeKey::new(UnboundKey::from(okm));
            let mut in_out = recovery_material.to_vec();
            sealing
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(gcm_tag_iv),
                    Aad::from(header.as_slice()),
                    &mut in_out,
                )
                .map_err(|_| EscrowError::Crypto("AES-256-GCM seal failed".to_owned()))?;
            Ok(in_out)
        },
    )?;

    let mut wrapped_bytes = Vec::with_capacity(header.len().saturating_add(ciphertext.len()));
    wrapped_bytes.extend_from_slice(&header);
    wrapped_bytes.extend_from_slice(&ciphertext);

    let fp = digest::digest(&digest::SHA256, recovery_material);
    Ok(WrappedEscrowBlob {
        wrapped_bytes,
        key_fingerprint_sha256: encode_hex_lower(fp.as_ref()),
    })
}

/// Unwraps an `IBESC1\0` escrow envelope using the recipient's EC P-256 private key PEM.
pub fn unwrap_recovery_key_from_escrow(
    wrapped_bytes: &[u8],
    private_key_pem: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EscrowError> {
    if wrapped_bytes.len() < ESCROW_HEADER_LEN + AES_GCM_TAG_LEN + 1 {
        return Err(EscrowError::InvalidEnvelope(
            "escrow envelope truncated".to_owned(),
        ));
    }
    if wrapped_bytes.get(..7) != Some(ESCROW_ENVELOPE_MAGIC.as_slice()) {
        return Err(EscrowError::InvalidEnvelope(
            "invalid escrow envelope magic".to_owned(),
        ));
    }
    let header = wrapped_bytes
        .get(..ESCROW_HEADER_LEN)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing header".to_owned()))?;
    let ephem_pub = wrapped_bytes
        .get(7..72)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing ephemeral point".to_owned()))?;
    if ephem_pub.first() != Some(&0x04) {
        return Err(EscrowError::InvalidEnvelope(
            "ephemeral point must be uncompressed".to_owned(),
        ));
    }
    let hkdf_label_salt = wrapped_bytes
        .get(72..104)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing salt".to_owned()))?;
    let iv_slice = wrapped_bytes
        .get(104..116)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing GCM IV".to_owned()))?;
    let iv_arr: [u8; 12] = iv_slice
        .try_into()
        .map_err(|_| EscrowError::InvalidEnvelope("invalid GCM IV length".to_owned()))?;
    let ct_slice = wrapped_bytes
        .get(ESCROW_HEADER_LEN..)
        .ok_or_else(|| EscrowError::InvalidEnvelope("missing ciphertext".to_owned()))?;

    let priv_der = parse_p256_private_pem(private_key_pem)?;
    let recipient_priv = PrivateKey::from_private_key_der(&ECDH_P256, priv_der.as_slice())
        .map_err(|_| EscrowError::InvalidPem("rejected EC P-256 private key DER".to_owned()))?;
    let recipient_pub = recipient_priv
        .compute_public_key()
        .map_err(|_| EscrowError::Crypto("recipient pubkey compute failed".to_owned()))?;

    agree(
        &recipient_priv,
        UnparsedPublicKey::new(&ECDH_P256, ephem_pub),
        EscrowError::Crypto("ECDH-P256 static agreement failed".to_owned()),
        |shared_secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, hkdf_label_salt).extract(shared_secret);
            let info = [ESCROW_HKDF_INFO_PREFIX, ephem_pub, recipient_pub.as_ref()];
            let okm = prk
                .expand(&info, &AES_256_GCM)
                .map_err(|_| EscrowError::Crypto("HKDF-SHA256 expand failed".to_owned()))?;
            let opening = LessSafeKey::new(UnboundKey::from(okm));
            let mut in_out = ct_slice.to_vec();
            let plaintext = opening
                .open_in_place(
                    Nonce::assume_unique_for_key(iv_arr),
                    Aad::from(header),
                    &mut in_out,
                )
                .map_err(|_| {
                    EscrowError::Crypto(
                        "AES-256-GCM authentication or decryption failed".to_owned(),
                    )
                })?;
            Ok(Zeroizing::new(plaintext.to_vec()))
        },
    )
}

fn decode_pem_block(pem: &[u8], label: &str) -> Result<Vec<u8>, EscrowError> {
    if pem.is_empty() || pem.len() > MAX_WRAPPING_PEM_BYTES {
        return Err(EscrowError::InvalidPem(format!(
            "PEM length must be 1..={MAX_WRAPPING_PEM_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(pem)
        .map_err(|_| EscrowError::InvalidPem("PEM input is not valid UTF-8".to_owned()))?;
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut in_block = false;
    let mut finished = false;
    let mut body = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_block {
            if trimmed == begin_marker {
                if finished {
                    return Err(EscrowError::InvalidPem(
                        "multiple PEM blocks are not permitted".to_owned(),
                    ));
                }
                in_block = true;
            } else {
                return Err(EscrowError::InvalidPem(format!(
                    "expected '{begin_marker}'"
                )));
            }
        } else if trimmed == end_marker {
            in_block = false;
            finished = true;
        } else {
            body.push_str(trimmed);
        }
    }
    if in_block || !finished || body.is_empty() {
        return Err(EscrowError::InvalidPem(format!(
            "incomplete or empty '{label}' PEM block"
        )));
    }
    STANDARD
        .decode(body.as_bytes())
        .map_err(|e| EscrowError::InvalidPem(format!("invalid base64 in PEM: {e}")))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_p256_pem_pair() -> (Vec<u8>, Vec<u8>) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        (
            kp.public_key_pem().into_bytes(),
            kp.serialize_pem().into_bytes(),
        )
    }

    #[test]
    fn wraps_and_unwraps_ecies_p256_and_rejects_tamper_wrong_key_and_bad_pem() {
        let (pub_pem, priv_pem) = generate_p256_pem_pair();
        let (other_pub_pem, other_priv_pem) = generate_p256_pem_pair();
        let material = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
            .unwrap()
            .expose();

        let wrapped = wrap_recovery_key_for_escrow(&material, &pub_pem).unwrap();
        assert_eq!(
            wrapped.wrapped_bytes.get(..7),
            Some(ESCROW_ENVELOPE_MAGIC.as_slice())
        );
        assert_eq!(wrapped.key_fingerprint_sha256.len(), 64);

        let opened = unwrap_recovery_key_from_escrow(&wrapped.wrapped_bytes, &priv_pem).unwrap();
        assert_eq!(opened.as_slice(), material.as_slice());

        // Wrong recipient key fails closed.
        assert!(unwrap_recovery_key_from_escrow(&wrapped.wrapped_bytes, &other_priv_pem).is_err());

        // Tampered ciphertext fails AEAD tag check.
        let mut tampered_ct = wrapped.wrapped_bytes.clone();
        if let Some(last) = tampered_ct.last_mut() {
            *last ^= 0xFF;
        }
        assert!(unwrap_recovery_key_from_escrow(&tampered_ct, &priv_pem).is_err());

        // Tampered header AAD fails AEAD tag check.
        let mut tampered_hdr = wrapped.wrapped_bytes.clone();
        tampered_hdr[80] ^= 0x01;
        assert!(unwrap_recovery_key_from_escrow(&tampered_hdr, &priv_pem).is_err());

        // Wrong SPKI PEM / oversized / empty / non-P256 DER rejected.
        assert!(parse_p256_spki_pem(b"").is_err());
        assert!(parse_p256_spki_pem(&vec![b'a'; MAX_WRAPPING_PEM_BYTES + 1]).is_err());
        assert!(parse_p256_spki_pem(&priv_pem).is_err());
        let bad_spki = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode([0x30u8; 91])
        );
        assert!(parse_p256_spki_pem(bad_spki.as_bytes()).is_err());

        // Confirm second keypair also wraps cleanly (distinct ciphertext).
        let wrapped2 = wrap_recovery_key_for_escrow(&material, &other_pub_pem).unwrap();
        assert_ne!(wrapped2.wrapped_bytes, wrapped.wrapped_bytes);
        assert_eq!(
            wrapped2.key_fingerprint_sha256,
            wrapped.key_fingerprint_sha256
        );
    }
}
