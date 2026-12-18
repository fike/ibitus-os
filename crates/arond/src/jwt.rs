// SPDX-License-Identifier: Apache-2.0
//! Factotum ES256 (`P-256`) JWT-SVID signing key custody, TPM SRK sealing, JWKS export, and JWS validation (`aws-lc-rs`).

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::tpm::{TpmBackend, TpmError};

/// Default JWT-SVID lifetime in seconds (5 minutes, per SPIFFE profile).
pub const DEFAULT_JWT_TTL_SECS: u64 = 300;
/// Hard upper bound on JWT-SVID lifetime in seconds (1 hour).
pub const MAX_JWT_TTL_SECS: u64 = 3_600;

const SEALED_ENVELOPE_AAD: &[u8] = b"ibitus-arond-jwt-signer-v1";
const SEALED_ENVELOPE_MODE: &str = "tpm2-srk-aead";

/// Errors returned during Factotum key generation, loading, signing, or verification.
#[derive(Debug, Error)]
pub enum JwtError {
    /// Empty or invalid audience, subject, or TTL parameters.
    #[error("invalid JWT-SVID claim parameter: {0}")]
    InvalidClaim(String),
    /// Filesystem I/O failure managing confined private key file.
    #[error("Factotum key custody I/O error: {0}")]
    Io(String),
    /// Cryptographic key parsing, sealing, or ECDSA signing/verification failure.
    #[error("ES256 cryptographic error: {0}")]
    Crypto(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedKeyEnvelope {
    version: u32,
    mode: String,
    sealed_kek_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

/// Validation policy enforced by [`verify_es256_jwt`].
#[derive(Debug, Clone)]
pub struct JwtValidationParams<'a> {
    /// Current Unix epoch time in seconds evaluated against `exp` and `nbf`.
    pub now_unix_secs: u64,
    /// Optional required audience that must appear in the token's `aud` claim.
    pub expected_audience: Option<&'a str>,
    /// Optional required subject SPIFFE URI that must match `sub`.
    pub expected_subject: Option<&'a str>,
    /// Clock skew leeway in seconds tolerated for `exp` and `nbf`.
    pub leeway_secs: u64,
}

/// Verified JWT-SVID claims returned by [`verify_es256_jwt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedJwtClaims {
    /// Subject SPIFFE URI (`sub`).
    pub sub: String,
    /// Audience list (`aud`).
    pub aud: Vec<String>,
    /// Issued-at Unix timestamp (`iat`).
    pub iat: u64,
    /// Optional not-before Unix timestamp (`nbf`).
    #[serde(default)]
    pub nbf: Option<u64>,
    /// Expiration Unix timestamp (`exp`).
    pub exp: u64,
    /// Key identifier (`kid`) from JWS protected header.
    #[serde(default)]
    pub kid: Option<String>,
}

/// Local Factotum ES256 signer keeping the ECDSA P-256 private key strictly inside `arond`.
pub struct FactotumSigner {
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
    public_key_bytes: Vec<u8>,
}

impl FactotumSigner {
    /// Loads existing Factotum signing key or generates a TPM-sealed key when `tpm` is available,
    /// falling back to atomic `O_CREAT | O_EXCL` `0600` PKCS#8 custody only when TPM hardware is absent.
    pub fn load_or_generate_with_tpm(
        state_dir: &Path,
        tpm: &dyn TpmBackend,
    ) -> Result<Self, JwtError> {
        Self::load_or_generate_inner(state_dir, Some(tpm))
    }

    /// Loads or generates an atomic `O_CREAT | O_EXCL` `0600` Factotum signing key without TPM wrapping.
    pub fn load_or_generate(state_dir: &Path) -> Result<Self, JwtError> {
        Self::load_or_generate_inner(state_dir, None)
    }

    fn load_or_generate_inner(
        state_dir: &Path,
        tpm: Option<&dyn TpmBackend>,
    ) -> Result<Self, JwtError> {
        let aron_dir = ensure_secure_aron_dir(state_dir)?;
        let sealed_path = aron_dir.join("jwt-signer.sealed");
        let raw_path = aron_dir.join("jwt-signer.pkcs8");
        let rng = SystemRandom::new();

        let pkcs8_bytes: Zeroizing<Vec<u8>> = if fs::symlink_metadata(&sealed_path).is_ok() {
            let tpm_ref = tpm.ok_or_else(|| {
                JwtError::Crypto("jwt-signer.sealed present without TPM backend".to_owned())
            })?;
            let raw_env = read_existing_secret_file(&sealed_path)?;
            unseal_pkcs8_envelope(&raw_env, tpm_ref)?
        } else if fs::symlink_metadata(&raw_path).is_ok() {
            read_existing_secret_file(&raw_path)?
        } else {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|e| JwtError::Crypto(e.to_string()))?;
            let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());

            if let Some(tpm_ref) = tpm {
                let mut kek = Zeroizing::new([0u8; 32]);
                rng.fill(&mut *kek)
                    .map_err(|e| JwtError::Crypto(e.to_string()))?;
                match tpm_ref.seal_secret(&*kek) {
                    Ok(sealed_kek) => {
                        let envelope = build_sealed_envelope(&pkcs8, &kek, &sealed_kek, &rng)?;
                        write_new_secret_file(&sealed_path, &envelope)?;
                    }
                    Err(TpmError::Io(err)) => {
                        tracing::warn!(
                            error = %err,
                            "TPM resource manager unavailable; persisting 0600 PKCS#8 key without TPM seal"
                        );
                        write_new_secret_file(&raw_path, &pkcs8)?;
                    }
                    Err(err) => {
                        return Err(JwtError::Crypto(format!("TPM SRK seal failed: {err}")));
                    }
                }
            } else {
                write_new_secret_file(&raw_path, &pkcs8)?;
            }
            pkcs8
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

    /// Computes the RFC 7638 JWK SHA-256 thumbprint used as `kid`.
    pub fn kid(&self) -> Result<String, JwtError> {
        let (x, y) = jwk_coordinates(&self.public_key_bytes)?;
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let sum = digest::digest(&digest::SHA256, canonical.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(sum.as_ref()))
    }

    /// Serializes the public ECDSA P-256 verification key as an RFC 7517 JWKS JSON document.
    pub fn jwks_json(&self) -> Result<String, JwtError> {
        let (x, y) = jwk_coordinates(&self.public_key_bytes)?;
        let kid = self.kid()?;
        let doc = serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": kid,
                "x": x,
                "y": y,
            }]
        });
        Ok(doc.to_string())
    }

    /// Atomically refreshes the public `<state_dir>/jwks.json` endpoint payload (`0644`), refusing symlinks.
    pub fn write_jwks_file(&self, path: &Path) -> Result<(), JwtError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| JwtError::Io(e.to_string()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(JwtError::Io(format!(
                "refused symlink or non-regular JWKS path '{}'",
                path.display()
            )));
        }
        let body = self.jwks_json()?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| JwtError::Io(e.to_string()))?;
        f.write_all(body.as_bytes())
            .map_err(|e| JwtError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| JwtError::Io(e.to_string()))?;
        Ok(())
    }

    /// Mints a compact ES256 JWS JWT-SVID and returns `(compact_token, expires_unix_ms)`.
    pub fn mint_es256_jwt(
        &self,
        subject: &str,
        audiences: &[String],
        now_unix_secs: u64,
        ttl_secs: u64,
    ) -> Result<(String, u64), JwtError> {
        validate_claim_str(subject, "subject")?;
        if audiences.is_empty() {
            return Err(JwtError::InvalidClaim(
                "at least one non-empty audience is required".to_owned(),
            ));
        }
        for aud in audiences {
            validate_claim_str(aud, "audience")?;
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

        let exp = now_unix_secs.saturating_add(effective_ttl);
        let header = JwtHeader {
            alg: "ES256".to_owned(),
            typ: "JWT".to_owned(),
            kid: Some(self.kid()?),
        };
        let claims = VerifiedJwtClaims {
            sub: subject.to_owned(),
            aud: audiences.to_vec(),
            iat: now_unix_secs,
            nbf: Some(now_unix_secs),
            exp,
            kid: None,
        };
        let header_json =
            serde_json::to_string(&header).map_err(|e| JwtError::Crypto(e.to_string()))?;
        let claims_json =
            serde_json::to_string(&claims).map_err(|e| JwtError::Crypto(e.to_string()))?;

        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims_json.as_bytes())
        );
        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|e| JwtError::Crypto(e.to_string()))?;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        Ok((token, exp.saturating_mul(1000)))
    }
}

/// Strictly verifies a compact ES256 JWS against `public_key_bytes`, header (`alg`/`typ`), signature,
/// timestamps (`exp`/`nbf` + `leeway_secs`), audience, and subject.
pub fn verify_es256_jwt(
    token: &str,
    public_key_bytes: &[u8],
    params: &JwtValidationParams<'_>,
) -> Result<VerifiedJwtClaims, JwtError> {
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Crypto(
            "JWT must have exactly 3 dot-separated segments".to_owned(),
        ));
    };
    if hdr_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(JwtError::Crypto(
            "JWT segments must not be empty".to_owned(),
        ));
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|e| JwtError::Crypto(format!("decode JWT header: {e}")))?;
    let hdr: JwtHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| JwtError::Crypto(format!("parse JWT header JSON: {e}")))?;
    if hdr.alg != "ES256" {
        return Err(JwtError::Crypto(format!(
            "unsupported JWT alg '{}': expected ES256",
            hdr.alg
        )));
    }
    if !hdr.typ.eq_ignore_ascii_case("JWT") {
        return Err(JwtError::Crypto(format!(
            "unexpected JWT typ '{}': expected JWT",
            hdr.typ
        )));
    }

    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key_bytes);
    verifier
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;

    let decoded_payload = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let mut claims: VerifiedJwtClaims = serde_json::from_slice(&decoded_payload)
        .map_err(|e| JwtError::Crypto(format!("parse JWT claims JSON: {e}")))?;
    claims.kid = hdr.kid;

    validate_claim_str(&claims.sub, "sub")?;
    if claims.aud.is_empty() {
        return Err(JwtError::InvalidClaim("JWT aud claim is empty".to_owned()));
    }
    for aud in &claims.aud {
        validate_claim_str(aud, "aud")?;
    }
    if claims.iat > claims.exp {
        return Err(JwtError::InvalidClaim(
            "JWT iat exceeds exp timestamp".to_owned(),
        ));
    }
    if params.now_unix_secs > claims.exp.saturating_add(params.leeway_secs) {
        return Err(JwtError::InvalidClaim("JWT-SVID has expired".to_owned()));
    }
    if let Some(nbf) = claims.nbf
        && params.now_unix_secs.saturating_add(params.leeway_secs) < nbf
    {
        return Err(JwtError::InvalidClaim(
            "JWT-SVID is not yet valid (nbf)".to_owned(),
        ));
    }
    if let Some(expected_aud) = params.expected_audience
        && !claims.aud.iter().any(|a| a == expected_aud)
    {
        return Err(JwtError::InvalidClaim(format!(
            "JWT aud missing expected audience '{expected_aud}'"
        )));
    }
    if let Some(expected_sub) = params.expected_subject
        && claims.sub != expected_sub
    {
        return Err(JwtError::InvalidClaim(format!(
            "JWT sub '{}' does not match expected '{expected_sub}'",
            claims.sub
        )));
    }

    Ok(claims)
}

fn validate_claim_str(value: &str, field: &str) -> Result<(), JwtError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(JwtError::InvalidClaim(format!(
            "{field} must be non-empty without control characters"
        )));
    }
    Ok(())
}

fn jwk_coordinates(public_key_bytes: &[u8]) -> Result<(String, String), JwtError> {
    if public_key_bytes.len() != 65 || public_key_bytes[0] != 0x04 {
        return Err(JwtError::Crypto(
            "expected 65-byte uncompressed P-256 public key".to_owned(),
        ));
    }
    Ok((
        URL_SAFE_NO_PAD.encode(&public_key_bytes[1..33]),
        URL_SAFE_NO_PAD.encode(&public_key_bytes[33..65]),
    ))
}

fn ensure_secure_aron_dir(state_dir: &Path) -> Result<PathBuf, JwtError> {
    fs::create_dir_all(state_dir).map_err(|e| JwtError::Io(e.to_string()))?;
    let aron_dir = state_dir.join("aron");
    match fs::symlink_metadata(&aron_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(JwtError::Io(format!(
                    "refused symlink or non-directory '{}'",
                    aron_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(&aron_dir)
                .map_err(|e| JwtError::Io(e.to_string()))?;
        }
        Err(err) => return Err(JwtError::Io(err.to_string())),
    }
    fs::set_permissions(&aron_dir, Permissions::from_mode(0o700))
        .map_err(|e| JwtError::Io(e.to_string()))?;
    Ok(aron_dir)
}

fn write_new_secret_file(path: &Path, bytes: &[u8]) -> Result<(), JwtError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(JwtError::Io(format!(
            "refused symlink at secret key path '{}'",
            path.display()
        )));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| JwtError::Io(e.to_string()))?;
    f.write_all(bytes)
        .map_err(|e| JwtError::Io(e.to_string()))?;
    f.sync_all().map_err(|e| JwtError::Io(e.to_string()))?;
    Ok(())
}

fn read_existing_secret_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    let meta = fs::symlink_metadata(path).map_err(|e| JwtError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(JwtError::Io(format!(
            "refused symlink or non-regular secret key '{}'",
            path.display()
        )));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(JwtError::Io(format!(
            "refused overly permissive secret key mode on '{}'",
            path.display()
        )));
    }
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| JwtError::Io(e.to_string()))
}

fn build_sealed_envelope(
    pkcs8: &[u8],
    kek: &[u8; 32],
    sealed_kek: &[u8],
    rng: &SystemRandom,
) -> Result<Vec<u8>, JwtError> {
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, kek).map_err(|e| JwtError::Crypto(e.to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = pkcs8.to_vec();
    if let Err(err) = key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(SEALED_ENVELOPE_AAD),
        &mut buf,
    ) {
        use zeroize::Zeroize;
        buf.zeroize();
        return Err(JwtError::Crypto(err.to_string()));
    }
    let env = SealedKeyEnvelope {
        version: 1,
        mode: SEALED_ENVELOPE_MODE.to_owned(),
        sealed_kek_b64: URL_SAFE_NO_PAD.encode(sealed_kek),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(&buf),
    };
    serde_json::to_vec(&env).map_err(|e| JwtError::Crypto(e.to_string()))
}

fn unseal_pkcs8_envelope(
    raw_env: &[u8],
    tpm: &dyn TpmBackend,
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    let env: SealedKeyEnvelope = serde_json::from_slice(raw_env)
        .map_err(|e| JwtError::Crypto(format!("parse sealed envelope: {e}")))?;
    if env.version != 1 || env.mode != SEALED_ENVELOPE_MODE {
        return Err(JwtError::Crypto(format!(
            "unsupported sealed key envelope v{} ({})",
            env.version, env.mode
        )));
    }
    let sealed_kek = URL_SAFE_NO_PAD
        .decode(&env.sealed_kek_b64)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&env.nonce_b64)
        .map_err(|e| JwtError::Crypto(e.to_string()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| JwtError::Crypto("invalid AES-GCM nonce length".to_owned()))?;
    let mut ciphertext = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(&env.ciphertext_b64)
            .map_err(|e| JwtError::Crypto(e.to_string()))?,
    );

    let kek = tpm
        .unseal_secret(&sealed_kek)
        .map_err(|e| JwtError::Crypto(format!("TPM unseal KEK: {e}")))?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, &kek).map_err(|e| JwtError::Crypto(e.to_string()))?;
    let key = LessSafeKey::new(unbound);
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::from(SEALED_ENVELOPE_AAD),
            &mut ciphertext,
        )
        .map_err(|_| JwtError::Crypto("sealed key envelope authentication failed".to_owned()))?
        .len();
    ciphertext.truncate(plain_len);
    Ok(ciphertext)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    use crate::tpm::MockTpmDevice;

    use super::*;

    #[test]
    fn hardens_key_custody_tpm_seal_jwks_and_strict_jwt_verification() {
        // Software fallback path writes 0700 aron/ dir + 0600 PKCS#8 and exports valid JWKS.
        let dir = tempdir().unwrap();
        let signer = FactotumSigner::load_or_generate(dir.path()).unwrap();
        let dir_mode = fs::metadata(dir.path().join("aron"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let key_mode = fs::metadata(dir.path().join("aron/jwt-signer.pkcs8"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);

        let jwks_path = dir.path().join("jwks.json");
        signer.write_jwks_file(&jwks_path).unwrap();
        let jwks: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&jwks_path).unwrap()).unwrap();
        assert_eq!(jwks["keys"][0]["alg"], "ES256");
        let kid = signer.kid().unwrap();
        assert_eq!(kid.len(), 43);
        assert_ne!(kid, "xyzzy");
        assert_eq!(jwks["keys"][0]["kid"], kid);
        assert_eq!(
            jwks["keys"][0]["x"],
            URL_SAFE_NO_PAD.encode(&signer.public_key_bytes()[1..33])
        );
        assert_eq!(
            jwks["keys"][0]["y"],
            URL_SAFE_NO_PAD.encode(&signer.public_key_bytes()[33..65])
        );
        assert!(jwk_coordinates(&[0x04; 64]).is_err());
        assert!(jwk_coordinates(&[0x03; 65]).is_err());

        let (jwt, exp_ms) = signer
            .mint_es256_jwt(
                "spiffe://ibitus.internal/workload/api",
                &[
                    "https://payments.internal".to_owned(),
                    "https://ledger.internal".to_owned(),
                ],
                1_750_000_000,
                MAX_JWT_TTL_SECS,
            )
            .unwrap();
        assert_eq!(exp_ms, 1_750_003_600_000);

        let reloaded = FactotumSigner::load_or_generate(dir.path()).unwrap();
        let ok_params = JwtValidationParams {
            now_unix_secs: 1_750_000_100,
            expected_audience: Some("https://payments.internal"),
            expected_subject: Some("spiffe://ibitus.internal/workload/api"),
            leeway_secs: 5,
        };
        let verified = verify_es256_jwt(&jwt, reloaded.public_key_bytes(), &ok_params).unwrap();
        assert_eq!(verified.sub, "spiffe://ibitus.internal/workload/api");
        assert_eq!(
            verified.kid.as_deref(),
            Some(signer.kid().unwrap().as_str())
        );

        // Reject control characters in subject or audience (A2.2 fix), empty audience, excess TTL.
        assert!(
            signer
                .mint_es256_jwt(
                    "spiffe://ibitus.internal/workload/api\x07",
                    &["https://aud".to_owned()],
                    1_750_000_000,
                    300,
                )
                .is_err()
        );
        assert!(
            signer
                .mint_es256_jwt(
                    "spiffe://ibitus.internal/workload/api",
                    &["\x07".to_owned()],
                    1_750_000_000,
                    300,
                )
                .is_err()
        );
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

        // Strict verification rejects wrong audience, wrong subject, expired tokens, future nbf, and alg != ES256.
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    expected_audience: Some("https://wrong.internal"),
                    ..ok_params.clone()
                },
            )
            .is_err()
        );
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    expected_subject: Some("spiffe://ibitus.internal/workload/other"),
                    ..ok_params.clone()
                },
            )
            .is_err()
        );
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    now_unix_secs: 1_750_004_000,
                    ..ok_params.clone()
                },
            )
            .is_err()
        );
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    now_unix_secs: 1_749_999_900,
                    ..ok_params.clone()
                },
            )
            .is_err()
        );

        let mut parts: Vec<&str> = jwt.split('.').collect();
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        parts[0] = &none_hdr;
        assert!(
            verify_es256_jwt(&parts.join("."), reloaded.public_key_bytes(), &ok_params).is_err()
        );

        let mut tampered = jwt.clone();
        tampered.push('A');
        assert!(verify_es256_jwt(&tampered, reloaded.public_key_bytes(), &ok_params).is_err());
        assert!(verify_es256_jwt("..", reloaded.public_key_bytes(), &ok_params).is_err());
        assert!(verify_es256_jwt("a..c", reloaded.public_key_bytes(), &ok_params).is_err());
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    now_unix_secs: 1_750_003_605,
                    ..ok_params.clone()
                },
            )
            .is_ok()
        );
        assert!(
            verify_es256_jwt(
                &jwt,
                reloaded.public_key_bytes(),
                &JwtValidationParams {
                    now_unix_secs: 1_749_999_995,
                    ..ok_params.clone()
                },
            )
            .is_ok()
        );

        // Overly permissive or symlinked existing key file is refused fail-closed.
        fs::set_permissions(
            dir.path().join("aron/jwt-signer.pkcs8"),
            Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(FactotumSigner::load_or_generate(dir.path()).is_err());

        // Symlink or regular file at aron/ or jwks.json or secret file is refused.
        let sym_dir = tempdir().unwrap();
        symlink(dir.path(), sym_dir.path().join("aron")).unwrap();
        assert!(FactotumSigner::load_or_generate(sym_dir.path()).is_err());
        let file_dir = tempdir().unwrap();
        fs::write(file_dir.path().join("aron"), b"not-a-dir").unwrap();
        assert!(FactotumSigner::load_or_generate(file_dir.path()).is_err());
        let sym_key_dir = tempdir().unwrap();
        ensure_secure_aron_dir(sym_key_dir.path()).unwrap();
        symlink(
            dir.path().join("aron/jwt-signer.pkcs8"),
            sym_key_dir.path().join("aron/jwt-signer.pkcs8"),
        )
        .unwrap();
        assert!(FactotumSigner::load_or_generate(sym_key_dir.path()).is_err());

        let jwks_sym = tempdir().unwrap();
        let jwks_sym_path = jwks_sym.path().join("jwks.json");
        symlink(jwks_sym.path().join("target"), &jwks_sym_path).unwrap();
        assert!(signer.write_jwks_file(&jwks_sym_path).is_err());

        // TPM SRK sealing writes jwt-signer.sealed (0600) and never writes plaintext jwt-signer.pkcs8.
        let tpm_dir = tempdir().unwrap();
        let tpm = MockTpmDevice::healthy();
        let tpm_signer = FactotumSigner::load_or_generate_with_tpm(tpm_dir.path(), &tpm).unwrap();
        assert!(tpm_dir.path().join("aron/jwt-signer.sealed").exists());
        assert!(!tpm_dir.path().join("aron/jwt-signer.pkcs8").exists());
        let tpm_reloaded = FactotumSigner::load_or_generate_with_tpm(tpm_dir.path(), &tpm).unwrap();
        assert_eq!(
            tpm_signer.public_key_bytes(),
            tpm_reloaded.public_key_bytes()
        );
        assert!(
            unseal_pkcs8_envelope(
                br#"{"version":2,"mode":"tpm2-srk-aead","sealed_kek_b64":"AA","nonce_b64":"AA","ciphertext_b64":"AA"}"#,
                &tpm
            )
            .is_err()
        );
        assert!(
            unseal_pkcs8_envelope(
                br#"{"version":1,"mode":"plaintext","sealed_kek_b64":"AA","nonce_b64":"AA","ciphertext_b64":"AA"}"#,
                &tpm
            )
            .is_err()
        );

        // Software fallback works cleanly when TPM IO is unavailable.
        let no_tpm_dir = tempdir().unwrap();
        let no_tpm = MockTpmDevice::failing("no tpm");
        FactotumSigner::load_or_generate_with_tpm(no_tpm_dir.path(), &no_tpm).unwrap();
        assert!(no_tpm_dir.path().join("aron/jwt-signer.pkcs8").exists());
    }
}
