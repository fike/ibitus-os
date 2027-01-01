// SPDX-License-Identifier: Apache-2.0
//! Day-0 Maintenance Mode PQ-TLS 1.3 leaf-certificate and TPM-EK URI SAN pinning verifier
//! for `ibctl apply` (`fike/monangar#12`).

use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::client::ClientError;

/// URI SAN prefix embedded by `oquenad` in its ephemeral Day-0 Maintenance Mode certificate.
pub const TPM_EK_URI_PREFIX: &str = "urn:ibitus:tpm-ek:sha256:";

/// Parses an optional `sha256:`-prefixed 64-character hex digest into `(raw_32_bytes, lower_hex)`.
pub fn parse_sha256_pin(raw: &str) -> Result<([u8; 32], String), ClientError> {
    let trimmed = raw.trim();
    let hex_part = if let Some((prefix, rest)) = trimmed.split_once(':') {
        if !prefix.eq_ignore_ascii_case("sha256") {
            return Err(ClientError::BundleIntegrity(format!(
                "unsupported fingerprint prefix '{prefix}:' (expected 'sha256:')"
            )));
        }
        rest
    } else {
        trimmed
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ClientError::BundleIntegrity(format!(
            "SHA-256 fingerprint must be exactly 64 hex characters, got length {}",
            hex_part.len()
        )));
    }
    let lower = hex_part.to_ascii_lowercase();
    let mut bytes = [0u8; 32];
    for (idx, chunk) in bytes.iter_mut().enumerate() {
        let pair = lower
            .get(idx * 2..idx * 2 + 2)
            .ok_or_else(|| ClientError::BundleIntegrity("hex slice overflow".to_owned()))?;
        *chunk = u8::from_str_radix(pair, 16)
            .map_err(|_| ClientError::BundleIntegrity("invalid hex byte".to_owned()))?;
    }
    Ok((bytes, lower))
}

/// Fail-closed TLS 1.3 `ServerCertVerifier` pinning the exact leaf certificate DER SHA-256
/// digest and optional `urn:ibitus:tpm-ek:sha256:<ek_hex>` URI SAN printed on serial console.
#[derive(Debug)]
pub struct PinnedMaintenanceCertVerifier {
    expected_cert_sha256: [u8; 32],
    expected_tpm_ek_uri: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl PinnedMaintenanceCertVerifier {
    /// Constructs a new verifier pinning `cert_sha256` and optional `tpm_ek_hex`.
    pub fn new(
        cert_fingerprint: &str,
        tpm_ek_fingerprint: Option<&str>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, ClientError> {
        let (expected_cert_sha256, _) = parse_sha256_pin(cert_fingerprint)?;
        let expected_tpm_ek_uri = match tpm_ek_fingerprint {
            Some(raw) => {
                let (_, ek_hex) = parse_sha256_pin(raw)?;
                Some(format!("{TPM_EK_URI_PREFIX}{ek_hex}"))
            }
            None => None,
        };
        Ok(Self {
            expected_cert_sha256,
            expected_tpm_ek_uri,
            provider,
        })
    }
}

impl ServerCertVerifier for PinnedMaintenanceCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = digest::digest(&digest::SHA256, end_entity.as_ref());
        if verify_slices_are_equal(actual.as_ref(), &self.expected_cert_sha256).is_err() {
            return Err(RustlsError::General(
                "maintenance TLS certificate SHA-256 fingerprint mismatch".to_owned(),
            ));
        }
        let (_, cert) = parse_x509_certificate(end_entity.as_ref())
            .map_err(|e| RustlsError::General(format!("invalid maintenance leaf X.509: {e}")))?;
        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now_secs < cert.validity().not_before.timestamp()
            || now_secs > cert.validity().not_after.timestamp()
        {
            return Err(RustlsError::General(
                "maintenance TLS certificate expired or not yet valid".to_owned(),
            ));
        }
        if let Some(ref expected_uri) = self.expected_tpm_ek_uri {
            let mut matched = false;
            if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
                for name in &san_ext.value.general_names {
                    if let GeneralName::URI(uri) = name
                        && verify_slices_are_equal(uri.as_bytes(), expected_uri.as_bytes()).is_ok()
                    {
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                return Err(RustlsError::General(
                    "maintenance TLS certificate missing pinned TPM EK URI SAN".to_owned(),
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General(
            "TLS 1.2 is forbidden for Day-0 Maintenance Mode".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a PQ-TLS 1.3-only `ClientConfig` pinning `cert_fingerprint` and optional
/// `tpm_ek_fingerprint` (`with_no_client_auth()` strictly for Day-0 Maintenance Mode).
pub fn build_maintenance_client_config(
    cert_fingerprint: &str,
    tpm_ek_fingerprint: Option<&str>,
) -> Result<Arc<ClientConfig>, ClientError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut base = rustls::crypto::aws_lc_rs::default_provider();
    base.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(base);
    let verifier = Arc::new(PinnedMaintenanceCertVerifier::new(
        cert_fingerprint,
        tpm_ek_fingerprint,
        Arc::clone(&provider),
    )?);
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| ClientError::BundleIntegrity(format!("TLS 1.3 client setup: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
    use rustls::pki_types::ServerName;

    use super::*;

    #[test]
    fn parse_sha256_pin_accepts_prefixed_and_rejects_bad_inputs() {
        let hex = "AB".repeat(32);
        let (bytes, lower) = parse_sha256_pin(&format!("sha256:{hex}")).unwrap();
        assert_eq!(bytes, [0xABu8; 32]);
        assert_eq!(lower, "ab".repeat(32));
        let (bytes2, _) = parse_sha256_pin(&lower).unwrap();
        assert_eq!(bytes2, [0xABu8; 32]);
        assert!(parse_sha256_pin("sha512:abc").is_err());
        assert!(parse_sha256_pin("1234").is_err());
        assert!(parse_sha256_pin(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn verifier_pins_leaf_sha256_and_optional_tpm_ek_uri_san() {
        let ek_hex = "cd".repeat(32);
        let wrong_ek = "ef".repeat(32);
        let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params.subject_alt_names.push(SanType::URI(
            format!("{TPM_EK_URI_PREFIX}{ek_hex}").try_into().unwrap(),
        ));
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let cert_fp = {
            let d = digest::digest(&digest::SHA256, cert_der.as_ref());
            d.as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let sni = ServerName::try_from("localhost").unwrap();
        let now = UnixTime::now();

        let ok_verifier =
            PinnedMaintenanceCertVerifier::new(&cert_fp, Some(&ek_hex), Arc::clone(&provider))
                .unwrap();
        assert!(
            ok_verifier
                .verify_server_cert(&cert_der, &[], &sni, &[], now)
                .is_ok()
        );

        let bad_cert_verifier = PinnedMaintenanceCertVerifier::new(
            &"00".repeat(32),
            Some(&ek_hex),
            Arc::clone(&provider),
        )
        .unwrap();
        assert!(
            bad_cert_verifier
                .verify_server_cert(&cert_der, &[], &sni, &[], now)
                .is_err()
        );

        let bad_ek_verifier =
            PinnedMaintenanceCertVerifier::new(&cert_fp, Some(&wrong_ek), Arc::clone(&provider))
                .unwrap();
        assert!(
            bad_ek_verifier
                .verify_server_cert(&cert_der, &[], &sni, &[], now)
                .is_err()
        );

        assert!(build_maintenance_client_config(&cert_fp, Some(&ek_hex)).is_ok());
    }
}
