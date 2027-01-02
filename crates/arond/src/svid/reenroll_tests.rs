// SPDX-License-Identifier: Apache-2.0
//! Unit and loopback integration tests for offline-expired X.509-SVID re-enrollment (`#163`).

use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{BasicConstraints, IsCa, Issuer, date_time_ymd};
use rustls::ServerConfig;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio_rustls::TlsAcceptor;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::FromDer as _;

use super::*;
use crate::clock::FixedClockProbe;
use crate::tpm::{DEFAULT_ATTESTATION_PCR_MASK, MockTpmDevice, TpmBackend};

struct CsrPubKey(Vec<u8>);

impl PublicKeyData for CsrPubKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

struct ReenrollTestCa {
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: Vec<u8>,
}

impl ReenrollTestCa {
    fn new(cn: &str) -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, cn);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        Self {
            ca_key,
            ca_params,
            ca_pem: ca_cert.pem().into_bytes(),
        }
    }

    fn sign_leaf(
        &self,
        spiffe_uri: &str,
        not_before_secs: u64,
        not_after_secs: u64,
        dns_names: &[&str],
    ) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(
            dns_names
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before_secs);
        params.not_after = epoch + Duration::from_secs(not_after_secs);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (
            cert.pem().into_bytes(),
            Zeroizing::new(key.serialize_pem().into_bytes()),
        )
    }

    fn sign_csr_der(&self, csr_der: &[u8], not_before_secs: u64, not_after_secs: u64) -> Vec<u8> {
        let (_, csr) = X509CertificationRequest::from_der(csr_der).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before_secs);
        params.not_after = epoch + Duration::from_secs(not_after_secs);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        for ext in csr.requested_extensions().into_iter().flatten() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for gn in &san.general_names {
                    match gn {
                        x509_parser::extensions::GeneralName::URI(uri) => {
                            params
                                .subject_alt_names
                                .push(SanType::URI((*uri).try_into().unwrap()));
                        }
                        x509_parser::extensions::GeneralName::DNSName(dns) => {
                            params
                                .subject_alt_names
                                .push(SanType::DnsName((*dns).try_into().unwrap()));
                        }
                        _ => {}
                    }
                }
            }
        }
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let pub_key = CsrPubKey(
            csr.certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .as_ref()
                .to_vec(),
        );
        params
            .signed_by(&pub_key, &issuer)
            .unwrap()
            .pem()
            .into_bytes()
    }
}

struct CountingAuthority {
    calls: Arc<AtomicUsize>,
    fail_with: Option<String>,
    bundle: Option<RenewedSvidBundle>,
}

#[tonic::async_trait]
impl SvidAuthority for CountingAuthority {
    async fn renew_svid(
        &self,
        _csr_der: &[u8],
        _node_spiffe: &SpiffeId,
        _current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = &self.fail_with {
            return Err(SvidError::Authority(msg.clone()));
        }
        Ok(self.bundle.clone().unwrap())
    }
}

#[test]
fn tpm_reenroll_attestation_verifies_and_rejects_tampering() {
    let tpm = MockTpmDevice::healthy();
    let nonce = "fresh-reenroll-nonce-01";
    let csr_der = b"synthetic-pkcs10-csr-der-bytes";
    let proof =
        build_tpm_reenroll_attestation(&tpm, DEFAULT_ATTESTATION_PCR_MASK, nonce, csr_der).unwrap();
    let pin = vec![proof.ak_key_id.clone()];

    verify_tpm_reenroll_attestation(
        &proof,
        nonce,
        csr_der,
        DEFAULT_ATTESTATION_PCR_MASK,
        Some(&pin),
    )
    .unwrap();

    // Rejections across binding, mask, algorithm, pin, encoding, and signature.
    assert!(
        build_tpm_reenroll_attestation(&tpm, DEFAULT_ATTESTATION_PCR_MASK, "", csr_der).is_err()
    );
    assert!(
        build_tpm_reenroll_attestation(&tpm, DEFAULT_ATTESTATION_PCR_MASK, nonce, b"").is_err()
    );
    assert!(
        verify_tpm_reenroll_attestation(
            &proof,
            "different-nonce",
            csr_der,
            DEFAULT_ATTESTATION_PCR_MASK,
            Some(&pin)
        )
        .is_err()
    );
    assert!(
        verify_tpm_reenroll_attestation(
            &proof,
            nonce,
            b"tampered-csr",
            DEFAULT_ATTESTATION_PCR_MASK,
            Some(&pin)
        )
        .is_err()
    );
    assert!(verify_tpm_reenroll_attestation(&proof, nonce, csr_der, 1 << 7, Some(&pin)).is_err());
    assert!(
        verify_tpm_reenroll_attestation(
            &proof,
            nonce,
            csr_der,
            DEFAULT_ATTESTATION_PCR_MASK,
            Some(&["deadbeef".to_owned()])
        )
        .is_err()
    );
    let mut bad_alg = proof.clone();
    bad_alg.signature_algorithm = "rsa-pss".to_owned();
    assert!(
        verify_tpm_reenroll_attestation(
            &bad_alg,
            nonce,
            csr_der,
            DEFAULT_ATTESTATION_PCR_MASK,
            None
        )
        .is_err()
    );
    let mut bad_b64 = proof.clone();
    bad_b64.signature_b64 = "%%%not-base64%%%".to_owned();
    assert!(
        verify_tpm_reenroll_attestation(
            &bad_b64,
            nonce,
            csr_der,
            DEFAULT_ATTESTATION_PCR_MASK,
            None
        )
        .is_err()
    );
    let mut bad_sig = proof;
    let mut sig_bytes = STANDARD.decode(&bad_sig.signature_b64).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0xFF;
    bad_sig.signature_b64 = STANDARD.encode(&sig_bytes);
    assert!(
        verify_tpm_reenroll_attestation(
            &bad_sig,
            nonce,
            csr_der,
            DEFAULT_ATTESTATION_PCR_MASK,
            None
        )
        .is_err()
    );
}

#[tokio::test]
async fn reenroll_aware_authority_routes_strictly_by_leaf_expiry() {
    let ca = ReenrollTestCa::new("routing-ca");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now = 1_760_000_000u64;
    let (healthy_pem, _) = ca.sign_leaf(&spiffe.to_string(), now - 60, now + 3600, &[]);
    let (near_exp_pem, _) = ca.sign_leaf(&spiffe.to_string(), now - 60, now + 30, &[]);
    let (expired_pem, _) = ca.sign_leaf(&spiffe.to_string(), now - 3600, now - 10, &[]);

    assert!(leaf_is_missing_or_expired(None, now));
    assert!(leaf_is_missing_or_expired(Some(b""), now));
    assert!(leaf_is_missing_or_expired(Some(b"not-pem"), now));
    assert!(leaf_is_missing_or_expired(Some(&expired_pem), now));
    assert!(!leaf_is_missing_or_expired(Some(&healthy_pem), now));

    let fake_bundle = RenewedSvidBundle {
        cert_pem: healthy_pem.clone(),
        ca_pem: ca.ca_pem.clone(),
        expires_unix_ms: (now + 3600) * 1000,
    };

    // Healthy leaf failing primary must NOT fall back to re-enrollment.
    let p_calls = Arc::new(AtomicUsize::new(0));
    let r_calls = Arc::new(AtomicUsize::new(0));
    let routing = ReenrollAwareAuthority::new(
        Arc::new(CountingAuthority {
            calls: Arc::clone(&p_calls),
            fail_with: Some("primary-transient".to_owned()),
            bundle: None,
        }),
        Arc::new(CountingAuthority {
            calls: Arc::clone(&r_calls),
            fail_with: None,
            bundle: Some(fake_bundle.clone()),
        }),
        Arc::new(FixedClockProbe {
            now,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    assert!(
        routing
            .renew_svid(b"csr", &spiffe, Some(&healthy_pem))
            .await
            .is_err()
    );
    assert_eq!(p_calls.load(Ordering::SeqCst), 1);
    assert_eq!(r_calls.load(Ordering::SeqCst), 0);

    // Near-expiry leaf within grace window falls back on primary failure.
    assert!(
        routing
            .renew_svid(b"csr", &spiffe, Some(&near_exp_pem))
            .await
            .is_ok()
    );
    assert_eq!(p_calls.load(Ordering::SeqCst), 2);
    assert_eq!(r_calls.load(Ordering::SeqCst), 1);

    // Expired leaf routes directly to re-enrollment without touching primary.
    assert!(
        routing
            .renew_svid(b"csr", &spiffe, Some(&expired_pem))
            .await
            .is_ok()
    );
    assert_eq!(p_calls.load(Ordering::SeqCst), 2);
    assert_eq!(r_calls.load(Ordering::SeqCst), 2);

    // Server-auth-only HTTPS without TPM backend fails closed before opening any socket.
    let no_tpm = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse("https://127.0.0.1:1/acme").unwrap(),
        Some(AcmeTlsMaterials::ServerAuthOnlyInline {
            ca_pem: ca.ca_pem.clone(),
        }),
    )
    .unwrap();
    assert!(matches!(
        no_tpm.renew_svid(b"csr", &spiffe, Some(&expired_pem)).await,
        Err(SvidError::InvalidConfig(_))
    ));
}

#[tokio::test]
async fn expired_leaf_reenrolls_over_pq_https_and_uds_and_blocks_unsynced_clock() {
    let dir = tempdir().unwrap();
    let ca = Arc::new(ReenrollTestCa::new("reenroll-e2e-ca"));
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let (srv_cert, srv_key) = ca.sign_leaf(
        "spiffe://ibitus.internal/authority/ca",
        now_secs - 60,
        now_secs + 3600,
        &["localhost"],
    );
    let (expired_cert, expired_key) = ca.sign_leaf(
        &spiffe.to_string(),
        now_secs - 7200,
        now_secs - 300,
        &["localhost"],
    );

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("server.pem");
    let key_path = dir.path().join("server.key");
    let status_path = dir.path().join("arond-svid-status.json");
    fs::write(&ca_path, &ca.ca_pem).unwrap();
    fs::write(&cert_path, &expired_cert).unwrap();
    fs::write(&key_path, expired_key.as_slice()).unwrap();

    let tpm: Arc<dyn TpmBackend> = Arc::new(MockTpmDevice::healthy());
    let probe_nonce = generate::<[u8; 32]>(&SystemRandom::new()).unwrap().expose();
    let expected_ak = tpm
        .generate_quote(&probe_nonce, DEFAULT_ATTESTATION_PCR_MASK)
        .unwrap()
        .ak_key_id;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let srv_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&srv_cert)
        .map(Result::unwrap)
        .collect();
    let srv_priv = PrivateKeyDer::from_pem_slice(&srv_key).unwrap();
    let srv_tls_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(srv_certs, srv_priv)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_tls_cfg));
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();

    let ca_srv = Arc::clone(&ca);
    let ak_pin = expected_ak.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((raw, _)) = tcp_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let ca_ref = Arc::clone(&ca_srv);
            let ak_ref = ak_pin.clone();
            tokio::spawn(async move {
                let mut tls = acc.accept(raw).await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                loop {
                    let n = tls.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = find_header_end(&buf[..total]) {
                        let hdr_s = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                        let cl: usize = hdr_s
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                let hdr_end = find_header_end(&buf[..total]).unwrap();
                let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                let mut parts = hdr_str.lines().next().unwrap().split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();
                if method == "GET" && path == "/acme/directory" {
                    let body = br#"{"newNonce":"/acme/new-nonce","reenroll":"/acme/reenroll"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                } else if method == "HEAD" && path == "/acme/new-nonce" {
                    let _ = tls
                        .write_all(b"HTTP/1.1 204 No Content\r\nReplay-Nonce: r-nonce-99\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "POST" && path == "/acme/reenroll" {
                    let req_json: serde_json::Value =
                        serde_json::from_slice(&buf[hdr_end + 4..total]).unwrap();
                    let csr_der = STANDARD
                        .decode(req_json["csr_der_b64"].as_str().unwrap())
                        .unwrap();
                    let proof: TpmReenrollAttestation =
                        serde_json::from_value(req_json["tpm_attestation"].clone()).unwrap();
                    verify_tpm_reenroll_attestation(
                        &proof,
                        "r-nonce-99",
                        &csr_der,
                        DEFAULT_ATTESTATION_PCR_MASK,
                        Some(&[ak_ref]),
                    )
                    .unwrap();
                    let signed = ca_ref.sign_csr_der(&csr_der, now_secs - 10, now_secs + 3600);
                    let resp_body = serde_json::to_vec(&serde_json::json!({
                        "cert_pem": String::from_utf8(signed).unwrap(),
                        "ca_pem": String::from_utf8(ca_ref.ca_pem.clone()).unwrap(),
                    }))
                    .unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(&resp_body).await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let primary_calls = Arc::new(AtomicUsize::new(0));
    let primary = Arc::new(CountingAuthority {
        calls: Arc::clone(&primary_calls),
        fail_with: Some("expired mTLS rejected".to_owned()),
        bundle: None,
    });
    let reenroll = Arc::new(
        AcmeMtlsAuthority::new(
            AcmeEndpoint::parse(&format!("https://localhost:{}/acme", tcp_addr.port())).unwrap(),
            Some(AcmeTlsMaterials::ServerAuthOnlyPath {
                ca_path: ca_path.clone(),
            }),
        )
        .unwrap()
        .with_tpm_reenroll_backend(Arc::clone(&tpm), DEFAULT_ATTESTATION_PCR_MASK),
    );
    let authority = Arc::new(ReenrollAwareAuthority::new(
        primary,
        reenroll,
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    ));

    // Unsynced clock must still block re-enrollment fail-closed.
    let mut cfg = SvidRotatorConfig::new(
        spiffe.clone(),
        &cert_path,
        &key_path,
        &ca_path,
        &status_path,
    );
    cfg.dns_names = vec!["localhost".to_owned()];
    let blocked = SvidRotator::new(
        cfg.clone(),
        authority.clone(),
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 900_000,
            max_micros: 500_000,
        }),
    );
    assert!(matches!(
        blocked.maybe_rotate().await,
        Err(SvidError::ClockSkewBlocked(_))
    ));

    // Synced clock completes re-enrollment via TPM-AK proof over PQ-TLS 1.3.
    let rotator = SvidRotator::new(
        cfg,
        authority,
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    let st = rotator.maybe_rotate().await.unwrap().unwrap();
    assert_eq!(st.renewal_error, None);
    assert_eq!(primary_calls.load(Ordering::SeqCst), 0);
    assert!(!rotator.needs_renewal());
    srv_task.abort();

    // UDS re-enrollment enforces SO_PEERCRED UID allowlist.
    let uds_path = dir.path().join("reenroll.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let ca_uds = Arc::clone(&ca);
    let uds_task = tokio::spawn(async move {
        let (mut s, _) = uds_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0usize;
        loop {
            let n = s.read(&mut buf[total..]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            total += n;
            if find_header_end(&buf[..total]).is_some() {
                break;
            }
        }
        let body = br#"{"newNonce":"/new-nonce","renew":"/renew"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nReplay-Nonce: u1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.write_all(body).await;
        let _ = s.shutdown().await;
        let _ = ca_uds;
    });
    let deny_uds = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
        None,
    )
    .unwrap()
    .with_allowed_uds_peer_uids(vec![u32::MAX - 1]);
    assert!(deny_uds.renew_svid(b"csr", &spiffe, None).await.is_err());
    let _ = uds_task.await;
}

#[tokio::test]
async fn reenroll_falls_back_after_three_failures_badnonce_retries_trailing_der_and_backoff() {
    use std::sync::atomic::AtomicBool;

    // 1. Backoff with ±20% jitter stays within 8s..=300s bounds.
    for attempt in [1u32, 2, 3, 5, 10] {
        let d = rotator::compute_backoff_with_jitter(attempt);
        assert!(d >= Duration::from_secs(8), "backoff too short: {d:?}");
        assert!(d <= Duration::from_secs(300), "backoff too long: {d:?}");
    }

    // 2. ReenrollAwareAuthority falls back after 3 consecutive primary failures and resets on Ok.
    struct FlakyPrimary {
        fail: AtomicBool,
        calls: AtomicUsize,
        bundle: RenewedSvidBundle,
    }
    #[tonic::async_trait]
    impl SvidAuthority for FlakyPrimary {
        async fn renew_svid(
            &self,
            _: &[u8],
            _: &SpiffeId,
            _: Option<&[u8]>,
        ) -> Result<RenewedSvidBundle, SvidError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                Err(SvidError::Authority("ca rotated".to_owned()))
            } else {
                Ok(self.bundle.clone())
            }
        }
    }
    struct CountReenroll {
        calls: AtomicUsize,
        bundle: RenewedSvidBundle,
    }
    #[tonic::async_trait]
    impl SvidAuthority for CountReenroll {
        async fn renew_svid(
            &self,
            _: &[u8],
            _: &SpiffeId,
            _: Option<&[u8]>,
        ) -> Result<RenewedSvidBundle, SvidError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.bundle.clone())
        }
    }

    let ca = ReenrollTestCa::new("wave8f-ca");
    let now_secs = 1_760_000_000u64;
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let (valid_cert, _valid_key) = ca.sign_leaf(
        &spiffe.to_string(),
        now_secs - 60,
        now_secs + 86_400,
        &["localhost"],
    );
    let sample_bundle = RenewedSvidBundle {
        cert_pem: valid_cert.clone(),
        ca_pem: ca.ca_pem.clone(),
        expires_unix_ms: (now_secs + 86_400) * 1000,
    };

    let primary = Arc::new(FlakyPrimary {
        fail: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
        bundle: sample_bundle.clone(),
    });
    let reenroll = Arc::new(CountReenroll {
        calls: AtomicUsize::new(0),
        bundle: sample_bundle.clone(),
    });
    let aware = ReenrollAwareAuthority::new(
        primary.clone(),
        reenroll.clone(),
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    // Calls 1 and 2 fail without falling back; call 3 hits threshold and succeeds via reenroll.
    assert!(
        aware
            .renew_svid(b"csr", &spiffe, Some(&valid_cert))
            .await
            .is_err()
    );
    assert_eq!(reenroll.calls.load(Ordering::SeqCst), 0);
    assert!(
        aware
            .renew_svid(b"csr", &spiffe, Some(&valid_cert))
            .await
            .is_err()
    );
    assert_eq!(reenroll.calls.load(Ordering::SeqCst), 0);
    assert!(
        aware
            .renew_svid(b"csr", &spiffe, Some(&valid_cert))
            .await
            .is_ok()
    );
    assert_eq!(reenroll.calls.load(Ordering::SeqCst), 1);

    // Primary Ok resets consecutive failure counter.
    primary.fail.store(false, Ordering::SeqCst);
    assert!(
        aware
            .renew_svid(b"csr", &spiffe, Some(&valid_cert))
            .await
            .is_ok()
    );
    primary.fail.store(true, Ordering::SeqCst);
    assert!(
        aware
            .renew_svid(b"csr", &spiffe, Some(&valid_cert))
            .await
            .is_err()
    );
    assert_eq!(reenroll.calls.load(Ordering::SeqCst), 1);

    // 3. Trailing DER bytes rejected by inspect_leaf_validity.
    let mut der = CertificateDer::pem_slice_iter(&valid_cert)
        .next()
        .unwrap()
        .unwrap()
        .to_vec();
    der.push(0x00);
    let mut trailing_pem = String::from("-----BEGIN CERTIFICATE-----\n");
    let b64 = STANDARD.encode(&der);
    for line in b64.as_bytes().chunks(64) {
        trailing_pem.push_str(std::str::from_utf8(line).unwrap());
        trailing_pem.push('\n');
    }
    trailing_pem.push_str("-----END CERTIFICATE-----\n");
    assert!(inspect_leaf_validity(trailing_pem.as_bytes()).is_err());

    // 4. AcmeMtlsAuthority retries once on HTTP 400 badNonce using fresh Replay-Nonce.
    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("badnonce.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let resp_cert = String::from_utf8(valid_cert).unwrap();
    let resp_ca = String::from_utf8(ca.ca_pem).unwrap();
    let srv_task = tokio::spawn(async move {
        let mut renew_attempts = 0usize;
        for _ in 0..3 {
            let Ok((mut s, _)) = uds_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 32 * 1024];
            let mut total = 0usize;
            loop {
                let n = s.read(&mut buf[total..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
                if let Some(hdr_end) = find_header_end(&buf[..total]) {
                    let hdr_s = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                    let cl: usize = hdr_s
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if total >= hdr_end + 4 + cl {
                        break;
                    }
                }
            }
            let first = std::str::from_utf8(&buf[..total]).unwrap();
            if first.starts_with("GET /directory ") {
                let body = br#"{"newNonce":"/new-nonce","renew":"/renew"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: first-n\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.write_all(body).await;
            } else if first.starts_with("POST /renew ") {
                renew_attempts += 1;
                if renew_attempts == 1 {
                    let body = br#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: fresh-n\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(body).await;
                } else {
                    assert!(first.contains("Replay-Nonce: fresh-n"));
                    let body = serde_json::to_vec(&serde_json::json!({
                        "cert_pem": resp_cert,
                        "ca_pem": resp_ca,
                    }))
                    .unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.write_all(&body).await;
                }
            }
            let _ = s.shutdown().await;
        }
        renew_attempts
    });
    let client = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
        None,
    )
    .unwrap();
    assert!(client.renew_svid(b"csr", &spiffe, None).await.is_ok());
    assert_eq!(srv_task.await.unwrap(), 2);
}
