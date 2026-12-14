// SPDX-License-Identifier: Apache-2.0
//! Factotum ES256 (`P-256`) JWT-SVID signing key custody and JWS compact minting (`aws-lc-rs`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;

/// Default JWT-SVID lifetime in seconds (5 minutes, per SPIFFE profile).
pub const DEFAULT_JWT_TTL_SECS: u64 = 300;
/// Hard upper bound on JWT-SVID lifetime in seconds (1 hour).
pub const MAX_JWT_TTL_SECS: u64 = 3_600;

/// Errors returned during Factotum key generation, loading, signing, or verification.
#[derive(Debug, Error)]
pub enum JwtError {
    /// Empty or invalid audience / TTL parameters.
    #[error("invalid JWT-SVID claim parameter: {0}")]
    InvalidClaim(String),
    /// Filesystem I/O failure managing confined private key file.
    #[error("Factotum key custody I/O error: {0}")]
    Io(String),
    /// Cryptographic key parsing or ECDSA signing failure.
    #[error("ES256 signing error: {0}")]
    Crypto(String),
}

/// Local Factotum ES256 signer keeping the ECDSA P-256 private key strictly inside `arond`.
pub struct FactotumSigner {
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
    public_key_bytes: Vec<u8>,
}

impl FactotumSigner {
    /// Loads existing PKCS#8 key from `<state_dir>/aron/jwt-signer.pkcs8` or generates a new `0600` key.
    pub fn load_or_generate(state_dir: &Path) -> Result<Self, JwtError> {
        let aron_dir = state_dir.join("aron");
        fs::create_dir_all(&aron_dir).map_err(|e| JwtError::Io(e.to_string()))?;
        let key_path = aron_dir.join("jwt-signer.pkcs8");
        let rng = SystemRandom::new();

        let pkcs8_bytes = if key_path.exists() {
            fs::read(&key_path).map_err(|e| JwtError::Io(e.to_string()))?
        } else {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|e| JwtError::Crypto(e.to_string()))?;
            let tmp_path = key_path.with_extension("pkcs8.tmp");
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp_path)
                    .map_err(|e| JwtError::Io(e.to_string()))?;
                f.write_all(doc.as_ref())
                    .map_err(|e| JwtError::Io(e.to_string()))?;
                f.sync_all().map_err(|e| JwtError::Io(e.to_string()))?;
            }
            fs::rename(&tmp_path, &key_path).map_err(|e| JwtError::Io(e.to_string()))?;
            doc.as_ref().to_vec()
        };

        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes)
            .map_err(|e| JwtError::Crypto(e.to_string()))?;
        let public_key_bytes = key_pair.public_key().as_ref().to_vec();

        Ok(Self {
            key_pair,
            rng,
            public_key_bytes,
        })
    }

    /// Returns the uncompressed SEC1 public key bytes (safe to export for signature verification).
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Mints a compact ES256 JWS JWT-SVID and returns `(compact_token, expires_unix_ms)`.
    pub fn mint_es256_jwt(
        &self,
        subject: &str,
        audiences: &[String],
        now_unix_secs: u64,
        ttl_secs: u64,
    ) -> Result<(String, u64), JwtError> {
        if audiences.is_empty() || audiences.iter().any(|a| a.trim().is_empty()) {
            return Err(JwtError::InvalidClaim(
                "at least one non-empty audience is required".to_owned(),
            ));
        }
        let effective_ttl = if ttl_secs == 0 {
            DEFAULT_JWT_TTL_SECS
        } else {
            ttl_secs
        };
        if effective_ttl > MAX_JWT_TTL_SECS {
            return Err(JwtError::InvalidClaim(format!(
                "requested TTL {effective_ttl}s exceeds maximum {MAX_JWT_TTL_SECS}s"
            )));
        }

        let header = r#"{"alg":"ES256","typ":"JWT"}"#;
        let exp = now_unix_secs.saturating_add(effective_ttl);
        let aud_json = serde_json_array(audiences);
        let sub_esc = json_escape(subject);
        let claims =
            format!(r#"{{"sub":"{sub_esc}","aud":{aud_json},"iat":{now_unix_secs},"exp":{exp}}}"#);

        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.as_bytes())
        );
        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|e| JwtError::Crypto(e.to_string()))?;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        Ok((token, exp.saturating_mul(1000)))
    }
}

/// Verifies a compact ES256 JWS produced by `FactotumSigner` against raw SEC1 public key bytes.
pub fn verify_es256_jwt(token: &str, public_key_bytes: &[u8]) -> Result<String, JwtError> {
    let mut parts = token.split('.');
    let (Some(hdr), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Crypto(
            "JWT must have exactly 3 dot-separated segments".to_owned(),
        ));
    };
    let signing_input = format!("{hdr}.{payload}");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key_bytes);
    verifier
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;

    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    String::from_utf8(decoded).map_err(|e| JwtError::Crypto(e.to_string()))
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn serde_json_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(item));
        out.push('"');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn generates_0600_key_reloads_and_signs_verifiable_es256_jwt() {
        let dir = tempdir().unwrap();
        let signer = FactotumSigner::load_or_generate(dir.path()).unwrap();
        let mode = fs::metadata(dir.path().join("aron/jwt-signer.pkcs8"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let (jwt, exp_ms) = signer
            .mint_es256_jwt(
                "spiffe://ibitus.internal/workload/api\n\x07",
                &[
                    "https://payments.internal".to_owned(),
                    "https://ledger.internal".to_owned(),
                    "https://audit.internal".to_owned(),
                ],
                1_750_000_000,
                MAX_JWT_TTL_SECS,
            )
            .unwrap();
        assert_eq!(exp_ms, 1_750_003_600_000);

        // Reload signer from disk and verify signature using persisted key's public key.
        let reloaded = FactotumSigner::load_or_generate(dir.path()).unwrap();
        let claims = verify_es256_jwt(&jwt, reloaded.public_key_bytes()).unwrap();
        assert!(claims.contains(r#""sub":"spiffe://ibitus.internal/workload/api""#));
        assert!(claims.contains(
            r#""aud":["https://payments.internal","https://ledger.internal","https://audit.internal"]"#
        ));
        assert!(!claims.contains('\n'));
        assert!(!claims.contains('\x07'));

        // Reject empty audience, excessive TTL, or tampered JWT signature.
        assert!(
            signer
                .mint_es256_jwt("sub", &[], 1_750_000_000, 300)
                .is_err()
        );
        assert!(
            signer
                .mint_es256_jwt("sub", &["aud".to_owned()], 1_750_000_000, 9_999)
                .is_err()
        );
        let mut tampered = jwt.clone();
        tampered.push('A');
        assert!(verify_es256_jwt(&tampered, reloaded.public_key_bytes()).is_err());
    }
}
