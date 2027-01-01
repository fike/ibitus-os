// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `arond::svid` rotation, ACME mTLS/UDS client, validation, and atomic storage.

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicUsize;

use rcgen::{BasicConstraints, IsCa, Issuer, date_time_ymd};
use rustls::ServerConfig;
use rustls::server::WebPkiClientVerifier;
use tempfile::tempdir;
use tokio::net::{TcpListener, UnixListener};
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use super::acme::{
    decode_chunked_body, format_host_port, normalize_endpoint_path, parse_http_headers,
};
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::FromDer as _;

struct CsrPubKey(Vec<u8>);

impl PublicKeyData for CsrPubKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

use super::*;
use crate::clock::FixedClockProbe;

struct TestCa {
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: Vec<u8>,
}

impl TestCa {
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
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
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
        params.not_before = epoch + Duration::from_secs(not_before_unix_secs);
        params.not_after = epoch + Duration::from_secs(not_after_unix_secs);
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

    fn sign_csr_der(
        &self,
        csr_der: &[u8],
        not_before_unix_secs: u64,
        not_after_unix_secs: u64,
        override_spiffe: Option<&str>,
        extra_uri: Option<&str>,
    ) -> Vec<u8> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let (_, csr) = X509CertificationRequest::from_der(csr_der).unwrap();
        let raw_pub = csr
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .as_ref()
            .to_vec();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before_unix_secs);
        params.not_after = epoch + Duration::from_secs(not_after_unix_secs);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        if let Some(spiffe) = override_spiffe {
            params
                .subject_alt_names
                .push(SanType::URI(spiffe.try_into().unwrap()));
        } else if let Some(exts) = csr.requested_extensions() {
            for ext in exts {
                if let ParsedExtension::SubjectAlternativeName(san) = ext {
                    for gn in &san.general_names {
                        match gn {
                            GeneralName::URI(uri) => {
                                params
                                    .subject_alt_names
                                    .push(SanType::URI((*uri).try_into().unwrap()));
                            }
                            GeneralName::DNSName(dns) => {
                                params
                                    .subject_alt_names
                                    .push(SanType::DnsName((*dns).try_into().unwrap()));
                            }
                            GeneralName::IPAddress(raw) if raw.len() == 4 => {
                                let arr: [u8; 4] = (*raw).try_into().unwrap();
                                params
                                    .subject_alt_names
                                    .push(SanType::IpAddress(IpAddr::from(arr)));
                            }
                            GeneralName::IPAddress(raw) if raw.len() == 16 => {
                                let arr: [u8; 16] = (*raw).try_into().unwrap();
                                params
                                    .subject_alt_names
                                    .push(SanType::IpAddress(IpAddr::from(arr)));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some(extra) = extra_uri {
            params
                .subject_alt_names
                .push(SanType::URI(extra.try_into().unwrap()));
        }
        let cert = params.signed_by(&CsrPubKey(raw_pub), &issuer).unwrap();
        cert.pem().into_bytes()
    }
}

struct StaticAuthority {
    ca: TestCa,
    now_secs: u64,
    ttl_secs: i64,
    override_spiffe: Option<String>,
    extra_uri: Option<String>,
    wrong_key: bool,
    fail_msg: Option<String>,
    calls: AtomicUsize,
}

#[tonic::async_trait]
impl SvidAuthority for StaticAuthority {
    async fn renew_svid(
        &self,
        csr_der: &[u8],
        node_spiffe: &SpiffeId,
        _current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = &self.fail_msg {
            return Err(SvidError::Authority(msg.clone()));
        }
        let nb = self.now_secs.saturating_sub(10);
        let na = self
            .now_secs
            .saturating_add(u64::try_from(self.ttl_secs).unwrap());
        let cert_pem = if self.wrong_key {
            let (wrong_cert, _) = self.ca.sign_leaf(&node_spiffe.to_string(), nb, na, &[]);
            wrong_cert
        } else {
            self.ca.sign_csr_der(
                csr_der,
                nb,
                na,
                self.override_spiffe.as_deref(),
                self.extra_uri.as_deref(),
            )
        };
        let (_, not_after_secs) = inspect_leaf_validity(&cert_pem)?;
        Ok(RenewedSvidBundle {
            cert_pem,
            ca_pem: self.ca.ca_pem.clone(),
            expires_unix_ms: not_after_secs.saturating_mul(1000),
        })
    }
}

#[test]
fn renewal_deadline_respects_one_third_lifetime_and_minimum_floor() {
    // 3600s lifetime -> lifetime/3 = 1200s > 300s -> deadline = not_after - 1200
    assert_eq!(compute_renewal_deadline_secs(1000, 4600, 300), 3400);
    // 600s lifetime -> lifetime/3 = 200s < 300s -> deadline = not_after - 300
    assert_eq!(compute_renewal_deadline_secs(1000, 1600, 300), 1300);
    // Saturating underflow when lifetime < renew_before_secs
    assert_eq!(compute_renewal_deadline_secs(100, 200, 500), 0);
}

#[tokio::test]
async fn rotator_renews_atomically_enforces_clock_skew_and_validates_bundle() {
    let dir = tempdir().unwrap();
    let ca = TestCa::new("ibitus-test-ca");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = 1_750_000_000u64;

    // Seed an expiring leaf (lifetime 300s, created 250s ago, expires in 50s -> past 2/3 deadline).
    let (init_cert, init_key) = ca.sign_leaf(
        &spiffe.to_string(),
        now_secs - 250,
        now_secs + 50,
        &["localhost"],
    );

    let cert_path = dir.path().join("certs/server.pem");
    let key_path = dir.path().join("certs/server.key");
    let ca_path = dir.path().join("certs/ca.pem");
    let status_path = dir.path().join("run/arond-svid-status.json");
    atomic_write_file_nofollow(&cert_path, &init_cert, 0o644).unwrap();
    atomic_write_file_nofollow(&key_path, &init_key, 0o600).unwrap();
    atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();

    let cfg = SvidRotatorConfig {
        renew_before_secs: 30,
        poll_interval: Duration::from_millis(50),
        ..SvidRotatorConfig::new(
            spiffe.clone(),
            &cert_path,
            &key_path,
            &ca_path,
            &status_path,
        )
    };

    // 1. Fail-closed clock skew gate blocks rotation and records renewal_error without touching certs.
    let skewed_clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 900_000,
        max_micros: 500_000,
    });
    let auth_ok = Arc::new(StaticAuthority {
        ca,
        now_secs,
        ttl_secs: 3600,
        override_spiffe: None,
        extra_uri: None,
        wrong_key: false,
        fail_msg: None,
        calls: AtomicUsize::new(0),
    });
    let skewed_rotator = SvidRotator::new(cfg.clone(), auth_ok.clone(), skewed_clock);
    assert!(skewed_rotator.needs_renewal());
    let err = skewed_rotator.maybe_rotate().await.unwrap_err();
    assert!(matches!(err, SvidError::ClockSkewBlocked(_)));
    assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&cert_path).unwrap(), init_cert);
    let status_skew = read_svid_status(&status_path).unwrap();
    assert!(status_skew.renewal_error.is_some());
    assert_eq!(status_skew.last_rotated_unix_ms, None);

    let healthy_clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 0,
        max_micros: 500_000,
    });

    // 2. Mismatched SPKI, wrong SPIFFE SAN, and extra URI SAN are rejected without overwriting files.
    for (wrong_key, override_spiffe, extra_uri) in [
        (true, None, None),
        (
            false,
            Some("spiffe://ibitus.internal/system/wrong".to_owned()),
            None,
        ),
        (false, None, Some("https://evil.example/extra".to_owned())),
    ] {
        let bad_auth = Arc::new(StaticAuthority {
            ca: TestCa::new("bad-ca"),
            now_secs,
            ttl_secs: 3600,
            override_spiffe,
            extra_uri,
            wrong_key,
            fail_msg: None,
            calls: AtomicUsize::new(0),
        });
        let r = SvidRotator::new(cfg.clone(), bad_auth, healthy_clock.clone());
        assert!(matches!(
            r.rotate_once().await,
            Err(SvidError::Validation(_))
        ));
        assert_eq!(fs::read(&cert_path).unwrap(), init_cert);
        assert_eq!(fs::read(&key_path).unwrap(), *init_key);
    }

    // 3. Healthy rotation atomically updates cert (0644), key (0600), CA (0644), and status JSON.
    let rotator = SvidRotator::new(cfg, auth_ok.clone(), healthy_clock);
    let rotated = rotator.maybe_rotate().await.unwrap().unwrap();
    assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 1);
    assert_eq!(rotated.spiffe_id, spiffe.to_string());
    assert_eq!(rotated.last_rotated_unix_ms, Some(now_secs * 1000));
    assert!(rotated.not_after_unix_ms > now_secs * 1000);
    assert_eq!(rotated.renewal_error, None);
    assert!(!rotator.needs_renewal());

    // Second call within window is a no-op.
    assert!(rotator.maybe_rotate().await.unwrap().is_none());
    assert_eq!(auth_ok.calls.load(Ordering::SeqCst), 1);

    assert_eq!(
        fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&ca_path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&status_path).unwrap().permissions().mode() & 0o777,
        0o644
    );

    let disk_status: serde_json::Value =
        serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
    assert_eq!(disk_status["spiffe_id"], spiffe.to_string());
    assert_eq!(disk_status["last_rotated_unix_ms"], now_secs * 1000);
    assert!(disk_status["renewal_error"].is_null());

    // Symlink protection on atomic_write_file_nofollow.
    let sym = dir.path().join("certs/evil.link");
    std::os::unix::fs::symlink(&cert_path, &sym).unwrap();
    assert!(atomic_write_file_nofollow(&sym, b"bad", 0o644).is_err());
}

#[tokio::test]
async fn acme_mtls_authority_renews_over_pq_tls13_mtls_and_uds() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempdir().unwrap();
    let ca = TestCa::new("ibitus-acme-ca");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let (srv_cert, srv_key) = ca.sign_leaf(
        "spiffe://ibitus.internal/system/acme-ca",
        now_secs - 60,
        now_secs + 3600,
        &["localhost"],
    );
    let (cli_cert, cli_key) = ca.sign_leaf(
        "spiffe://ibitus.internal/node/node-01",
        now_secs - 60,
        now_secs + 300,
        &[],
    );

    let ca_path = dir.path().join("ca.pem");
    let cli_cert_path = dir.path().join("client.pem");
    let cli_key_path = dir.path().join("client.key");
    atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();
    atomic_write_file_nofollow(&cli_cert_path, &cli_cert, 0o644).unwrap();
    atomic_write_file_nofollow(&cli_key_path, &cli_key, 0o600).unwrap();

    // Build mandatory PQ-TLS 1.3 mTLS test ACME server.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(provider);
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&ca.ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let srv_certs: Vec<_> = CertificateDer::pem_slice_iter(&srv_cert)
        .map(|c| c.unwrap())
        .collect();
    let srv_key_der = PrivateKeyDer::from_pem_slice(&srv_key).unwrap();
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(srv_certs, srv_key_der)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(server_cfg);

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();

    let ca_clone = TestCa {
        ca_key: KeyPair::from_pem(&ca.ca_key.serialize_pem()).unwrap(),
        ca_params: ca.ca_params.clone(),
        ca_pem: ca.ca_pem.clone(),
    };
    let observed_quote = Arc::new(std::sync::Mutex::new(None::<String>));
    let observed_quote_srv = Arc::clone(&observed_quote);

    let tcp_srv = tokio::spawn(async move {
        loop {
            let Ok((raw, _)) = tcp_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let ca_ref = TestCa {
                ca_key: KeyPair::from_pem(&ca_clone.ca_key.serialize_pem()).unwrap(),
                ca_params: ca_clone.ca_params.clone(),
                ca_pem: ca_clone.ca_pem.clone(),
            };
            let q_lock = Arc::clone(&observed_quote_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(raw).await else {
                    return;
                };
                let mut req_buf = vec![0u8; 16384];
                let mut total = 0usize;
                while total < req_buf.len() {
                    let Ok(n) = tls.read(&mut req_buf[total..]).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = find_header_end(&req_buf[..total]) {
                        let hdr_str = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
                        let cl = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                let hdr_end = find_header_end(&req_buf[..total]).unwrap();
                let hdr_str = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
                let first_line = hdr_str.lines().next().unwrap();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();

                if method == "GET" && path == "/acme/directory" {
                    let body = br#"{"newNonce":"/acme/new-nonce","renew":"/acme/renew"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                } else if method == "HEAD" && path == "/acme/new-nonce" {
                    let resp = "HTTP/1.1 204 No Content\r\nReplay-Nonce: test-nonce-123\r\nConnection: close\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes()).await;
                } else if method == "POST" && path == "/acme/renew" {
                    for line in hdr_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("x-ibitus-tpm-quote")
                        {
                            *q_lock.lock().unwrap() = Some(v.trim().to_owned());
                        }
                    }
                    let body_bytes = &req_buf[hdr_end + 4..total];
                    let req_json: serde_json::Value = serde_json::from_slice(body_bytes).unwrap();
                    let csr_der = STANDARD
                        .decode(req_json["csr_der_b64"].as_str().unwrap())
                        .unwrap();
                    let now_u64 = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let signed_pem =
                        ca_ref.sign_csr_der(&csr_der, now_u64 - 10, now_u64 + 7200, None, None);
                    let resp_json = serde_json::to_vec(&serde_json::json!({
                        "cert_pem": String::from_utf8(signed_pem).unwrap(),
                        "ca_pem": String::from_utf8(ca_ref.ca_pem.clone()).unwrap(),
                    }))
                    .unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_json.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(&resp_json).await;
                } else {
                    let _ = tls
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let endpoint_url = format!("https://localhost:{}/acme", tcp_addr.port());
    let authority = Arc::new(
        AcmeMtlsAuthority::new_https_from_paths(
            &endpoint_url,
            &ca_path,
            &cli_cert_path,
            &cli_key_path,
        )
        .unwrap()
        .with_tpm_quote_provider(Arc::new(|acme_nonce| {
            assert_eq!(acme_nonce, "test-nonce-123");
            Some(("dHBtLXF1b3Rl".to_owned(), "deadbeef".to_owned()))
        })),
    );

    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/node/node-01").unwrap();
    let status_path = dir.path().join("arond-svid-status.json");
    let rotator = SvidRotator::new(
        SvidRotatorConfig {
            renew_before_secs: 600, // force renewal on 300s cert
            poll_interval: Duration::from_millis(50),
            ..SvidRotatorConfig::new(
                spiffe.clone(),
                &cli_cert_path,
                &cli_key_path,
                &ca_path,
                &status_path,
            )
        },
        authority,
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );

    let rotated = rotator.maybe_rotate().await.unwrap().unwrap();
    assert!(rotated.not_after_unix_ms > now_secs * 1000 + 3600 * 1000);
    assert_eq!(
        observed_quote.lock().unwrap().as_deref(),
        Some("dHBtLXF1b3Rl")
    );
    let (_, new_leaf_der) = {
        let pem = fs::read(&cli_cert_path).unwrap();
        let der = CertificateDer::pem_slice_iter(&pem)
            .next()
            .unwrap()
            .unwrap();
        let (_, parsed) = parse_x509_certificate(der.as_ref()).unwrap();
        let _x: X509Certificate<'_> = parsed;
        (pem, der)
    };
    assert!(!new_leaf_der.as_ref().is_empty());

    // Plaintext http:// TCP endpoints must be rejected.
    assert!(AcmeEndpoint::parse("http://127.0.0.1:8080/acme").is_err());

    // Verify UDS UnixStream transport as well.
    let uds_path = dir.path().join("acme.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let uds_ca = TestCa::new("ibitus-uds-ca");
    let uds_ca_pem = uds_ca.ca_pem.clone();
    let uds_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = uds_listener.accept().await else {
                break;
            };
            let mut req_buf = vec![0u8; 8192];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            let first = req_str.lines().next().unwrap_or("");
            if first.starts_with("GET /directory") {
                let body = br#"{"renew":"/renew"}"#;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: uds-nonce-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            } else {
                let hdr_end = find_header_end(&req_buf[..n]).unwrap();
                let body_json: serde_json::Value =
                    serde_json::from_slice(&req_buf[hdr_end + 4..n]).unwrap();
                let csr_der = STANDARD
                    .decode(body_json["csr_der_b64"].as_str().unwrap())
                    .unwrap();
                let now_u64 = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let signed = uds_ca.sign_csr_der(&csr_der, now_u64 - 5, now_u64 + 1800, None, None);
                let resp_body = serde_json::to_vec(&serde_json::json!({
                    "cert_pem": String::from_utf8(signed).unwrap(),
                    "ca_pem": String::from_utf8(uds_ca_pem.clone()).unwrap(),
                }))
                .unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                    resp_body.len()
                );
                sock.write_all(hdr.as_bytes()).await.unwrap();
                sock.write_all(&resp_body).await.unwrap();
                sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            }
        }
    });

    let uds_auth = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
        None,
    )
    .unwrap();
    let kp_uds = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p_uds = CertificateParams::new(Vec::<String>::new()).unwrap();
    p_uds.subject_alt_names.push(SanType::URI(
        spiffe.to_string().as_str().try_into().unwrap(),
    ));
    let csr_uds = p_uds.serialize_request(&kp_uds).unwrap();
    let uds_bundle = uds_auth
        .renew_svid(csr_uds.der(), &spiffe, None)
        .await
        .unwrap();
    assert!(
        validate_renewed_bundle(
            &uds_bundle,
            &kp_uds.subject_public_key_info(),
            &spiffe,
            now_secs
        )
        .is_ok()
    );

    uds_srv.await.unwrap();
    tcp_srv.abort();
}

#[tokio::test]
async fn rotate_once_refuses_symlink_cert_without_mutating_ca_key_or_status() {
    let dir = tempdir().unwrap();
    let ca = TestCa::new("ibitus-symlink-ca");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = 1_750_000_000u64;

    let (init_cert, init_key) = ca.sign_leaf(
        &spiffe.to_string(),
        now_secs - 100,
        now_secs + 600,
        &["localhost"],
    );
    let decoy_target = dir.path().join("decoy.pem");
    atomic_write_file_nofollow(&decoy_target, &init_cert, 0o644).unwrap();

    let cert_path = dir.path().join("certs/server.pem");
    let key_path = dir.path().join("certs/server.key");
    let ca_path = dir.path().join("certs/ca.pem");
    let status_path = dir.path().join("run/arond-svid-status.json");
    fs::create_dir_all(dir.path().join("certs")).unwrap();
    std::os::unix::fs::symlink(&decoy_target, &cert_path).unwrap();
    atomic_write_file_nofollow(&key_path, &init_key, 0o600).unwrap();
    atomic_write_file_nofollow(&ca_path, &ca.ca_pem, 0o644).unwrap();

    let initial_status = SvidRuntimeStatus {
        spiffe_id: spiffe.to_string(),
        not_after_unix_ms: (now_secs + 600) * 1000,
        last_rotated_unix_ms: Some((now_secs - 100) * 1000),
        renewal_error: None,
    };
    write_svid_status(&status_path, &initial_status).unwrap();
    let initial_status_bytes = fs::read(&status_path).unwrap();

    let auth = Arc::new(StaticAuthority {
        ca: TestCa::new("ibitus-new-ca"),
        now_secs,
        ttl_secs: 3600,
        override_spiffe: None,
        extra_uri: None,
        wrong_key: false,
        fail_msg: None,
        calls: AtomicUsize::new(0),
    });
    let clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 0,
        max_micros: 500_000,
    });
    let rotator = SvidRotator::new(
        SvidRotatorConfig::new(spiffe, &cert_path, &key_path, &ca_path, &status_path),
        auth.clone(),
        clock,
    );

    let err = rotator.rotate_once().await.unwrap_err();
    assert!(matches!(err, SvidError::Io(_)));
    assert_eq!(auth.calls.load(Ordering::SeqCst), 0);
    assert!(
        fs::symlink_metadata(&cert_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&decoy_target).unwrap(), init_cert);
    assert_eq!(fs::read(&key_path).unwrap(), *init_key);
    assert_eq!(fs::read(&ca_path).unwrap(), ca.ca_pem);
    // SvidError::Io is now recorded in renewal_error when status_path itself is healthy.
    let recorded = read_svid_status(&status_path).unwrap();
    assert!(
        recorded
            .renewal_error
            .as_deref()
            .is_some_and(|e| e.contains("symlink"))
    );

    // When status_path itself is a symlink, it must remain untouched.
    let status_decoy = dir.path().join("status-decoy.json");
    fs::write(&status_decoy, &initial_status_bytes).unwrap();
    let sym_status = dir.path().join("run/sym-status.json");
    std::os::unix::fs::symlink(&status_decoy, &sym_status).unwrap();
    let sym_rot = SvidRotator::new(
        SvidRotatorConfig::new(
            SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap(),
            &cert_path,
            &key_path,
            &ca_path,
            &sym_status,
        ),
        auth,
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    assert!(matches!(sym_rot.rotate_once().await, Err(SvidError::Io(_))));
    assert_eq!(fs::read(&status_decoy).unwrap(), initial_status_bytes);

    // Also test symlink on parent directory of key_path.
    let real_certs = dir.path().join("real-certs");
    let link_certs = dir.path().join("link-certs");
    fs::create_dir_all(&real_certs).unwrap();
    std::os::unix::fs::symlink(&real_certs, &link_certs).unwrap();
    assert!(atomic_write_file_nofollow(&link_certs.join("server.key"), b"x", 0o600).is_err());
    assert!(atomic_write_file_nofollow(Path::new(""), b"x", 0o600).is_err());
}

#[tokio::test]
async fn covers_acme_endpoints_http_errors_bundle_validation_and_rotator_branches() {
    let dir = tempdir().unwrap();
    let ca = TestCa::new("ibitus-edge-ca");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = 1_750_000_000u64;

    // 1. AcmeEndpoint::parse coverage.
    assert!(matches!(
        AcmeEndpoint::parse("https://ca.internal/"),
        Ok(AcmeEndpoint::Https { port: 443, ref base_path, .. }) if base_path.is_empty()
    ));
    assert!(matches!(
        AcmeEndpoint::parse("https://[::1]:8443/acme/v1"),
        Ok(AcmeEndpoint::Https { ref host, port: 8443, ref base_path }) if host == "::1" && base_path == "/acme/v1"
    ));
    assert!(matches!(
        AcmeEndpoint::parse("https://[::1]/acme"),
        Ok(AcmeEndpoint::Https { ref host, port: 443, .. }) if host == "::1"
    ));
    assert!(matches!(
        AcmeEndpoint::parse("/run/ibitus/acme.sock"),
        Ok(AcmeEndpoint::Unix { .. })
    ));
    for bad_ep in [
        "",
        "https://ca.internal/../escape",
        "http://127.0.0.1:8080/acme",
        "https:///acme",
        "https://[::1:8443/acme",
        "https://ca.internal:notaport/acme",
        "relative.sock",
    ] {
        assert!(
            AcmeEndpoint::parse(bad_ep).is_err(),
            "expected err for {bad_ep}"
        );
    }

    // 2. AcmeMtlsAuthority constructors & inline TLS errors.
    assert!(
        AcmeMtlsAuthority::new_https_from_paths(
            "unix:///run/acme.sock",
            dir.path().join("ca.pem"),
            dir.path().join("c.pem"),
            dir.path().join("k.pem"),
        )
        .is_err()
    );
    assert!(
        AcmeMtlsAuthority::new(AcmeEndpoint::parse("https://localhost:8443").unwrap(), None)
            .is_err()
    );
    let (cli_cert, cli_key) = ca.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
    let inline_auth = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse("https://localhost:8443").unwrap(),
        Some(AcmeTlsMaterials::Inline {
            ca_pem: ca.ca_pem.clone(),
            cert_pem: cli_cert.clone(),
            key_pem: cli_key.clone(),
        }),
    )
    .unwrap()
    .with_timeout(Duration::from_secs(2))
    .with_require_pq(false);
    assert!(inline_auth.build_client_config(None).is_ok());
    assert!(inline_auth.renew_svid(&[], &spiffe, None).await.is_err());

    for (bad_ca, bad_cert, bad_key) in [
        (Vec::new(), cli_cert.clone(), cli_key.clone()),
        (ca.ca_pem.clone(), Vec::new(), cli_key.clone()),
        (
            ca.ca_pem.clone(),
            cli_cert.clone(),
            Zeroizing::new(b"bad-key".to_vec()),
        ),
    ] {
        let bad_inline = AcmeMtlsAuthority::new(
            AcmeEndpoint::parse("https://localhost:8443").unwrap(),
            Some(AcmeTlsMaterials::Inline {
                ca_pem: bad_ca,
                cert_pem: bad_cert,
                key_pem: bad_key,
            }),
        )
        .unwrap();
        assert!(bad_inline.build_client_config(None).is_err());
    }

    // 3. HTTP/1.1 & chunked parser error branches + normalize_endpoint_path.
    assert!(decode_chunked_body(b"5\r\nhe", 16).await.is_err());
    assert!(decode_chunked_body(b"5", 16).await.is_err());
    assert!(decode_chunked_body(b"zz\r\n", 16).await.is_err());
    assert!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n", 4)
            .await
            .is_err()
    );
    assert!(parse_http_headers("").is_err());
    assert!(parse_http_headers("HTTP/1.1 bad\r\n").is_err());
    assert!(
        normalize_endpoint_path("https://ca.internal/v2/renew", "/acme").unwrap() == "/v2/renew"
    );
    assert!(normalize_endpoint_path("sub/renew", "/acme").unwrap() == "/acme/sub/renew");
    assert!(normalize_endpoint_path("http://evil/renew", "/acme").is_err());
    assert!(normalize_endpoint_path("../escape", "/acme").is_err());

    // 4. UDS ACME error status branches (500 directory, invalid directory JSON, 500 nonce, missing nonce, 500 renew).
    let err_uds = dir.path().join("err-acme.sock");
    let err_listener = UnixListener::bind(&err_uds).unwrap();
    let err_srv = tokio::spawn(async move {
        let responses = [
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnotjson",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "HTTP/1.1 500 Error\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nReplay-Nonce: ok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nReplay-Nonce: ok\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nnotjson",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
        ];
        for resp in responses {
            let Ok((mut sock, _)) = err_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    let err_auth = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse(&format!("unix://{}", err_uds.display())).unwrap(),
        None,
    )
    .unwrap()
    .with_timeout(Duration::from_secs(2));
    for _ in 0..7 {
        assert!(err_auth.renew_svid(b"csr", &spiffe, None).await.is_err());
    }
    err_srv.await.unwrap();

    // 5. validate_renewed_bundle & read_regular_bounded edge cases.
    let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = kp.subject_public_key_info();
    assert!(inspect_leaf_validity(b"").is_err());
    assert!(inspect_leaf_validity(b"not-pem").is_err());
    assert!(
        validate_renewed_bundle(
            &RenewedSvidBundle {
                cert_pem: Vec::new(),
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            &spki,
            &spiffe,
            now_secs
        )
        .is_err()
    );
    assert!(
        validate_renewed_bundle(
            &RenewedSvidBundle {
                cert_pem: cli_cert.clone(),
                ca_pem: Vec::new(),
                expires_unix_ms: 0,
            },
            &spki,
            &spiffe,
            now_secs
        )
        .is_err()
    );
    let expired_bundle = {
        let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        p.not_before = epoch + Duration::from_secs(now_secs - 200);
        p.not_after = epoch + Duration::from_secs(now_secs - 10);
        p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let c = p.signed_by(&kp, &issuer).unwrap();
        RenewedSvidBundle {
            cert_pem: c.pem().into_bytes(),
            ca_pem: ca.ca_pem.clone(),
            expires_unix_ms: 0,
        }
    };
    assert!(validate_renewed_bundle(&expired_bundle, &spki, &spiffe, now_secs).is_err());
    let future_bundle = {
        let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        p.not_before = epoch + Duration::from_secs(now_secs + 600);
        p.not_after = epoch + Duration::from_secs(now_secs + 1200);
        p.subject_alt_names.push(SanType::URI(
            spiffe.to_string().as_str().try_into().unwrap(),
        ));
        let c = p.signed_by(&kp, &issuer).unwrap();
        RenewedSvidBundle {
            cert_pem: c.pem().into_bytes(),
            ca_pem: ca.ca_pem.clone(),
            expires_unix_ms: 0,
        }
    };
    assert!(validate_renewed_bundle(&future_bundle, &spki, &spiffe, now_secs).is_err());
    let no_san_bundle = {
        let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let epoch = date_time_ymd(1970, 1, 1);
        p.not_before = epoch + Duration::from_secs(now_secs - 10);
        p.not_after = epoch + Duration::from_secs(now_secs + 600);
        let c = p.signed_by(&kp, &issuer).unwrap();
        RenewedSvidBundle {
            cert_pem: c.pem().into_bytes(),
            ca_pem: ca.ca_pem.clone(),
            expires_unix_ms: 0,
        }
    };
    assert!(validate_renewed_bundle(&no_san_bundle, &spki, &spiffe, now_secs).is_err());

    assert!(read_regular_bounded(dir.path(), 1024).is_err());
    let big_file = dir.path().join("big.txt");
    fs::write(&big_file, vec![b'a'; 64]).unwrap();
    assert!(read_regular_bounded(&big_file, 16).is_err());

    // 6. SvidRotator needs_renewal on missing/corrupt cert + Authority failure + run() loop.
    let cert_path = dir.path().join("rot/server.pem");
    let key_path = dir.path().join("rot/server.key");
    let ca_path = dir.path().join("rot/ca.pem");
    let status_path = dir.path().join("rot/status.json");
    let fail_auth = Arc::new(StaticAuthority {
        ca: TestCa::new("fail-ca"),
        now_secs,
        ttl_secs: 3600,
        override_spiffe: None,
        extra_uri: None,
        wrong_key: false,
        fail_msg: Some("upstream 503".to_owned()),
        calls: AtomicUsize::new(0),
    });
    let clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 0,
        max_micros: 500_000,
    });
    let cfg = SvidRotatorConfig {
        poll_interval: Duration::from_millis(15),
        ..SvidRotatorConfig::new(
            spiffe.clone(),
            &cert_path,
            &key_path,
            &ca_path,
            &status_path,
        )
    };
    let fail_rot = Arc::new(SvidRotator::new(cfg.clone(), fail_auth, clock.clone()));
    assert_eq!(fail_rot.config().spiffe_id, spiffe);
    assert!(fail_rot.needs_renewal());
    assert!(matches!(
        fail_rot.rotate_once().await,
        Err(SvidError::Authority(_))
    ));
    assert!(
        read_svid_status(&status_path)
            .unwrap()
            .renewal_error
            .unwrap()
            .contains("upstream 503")
    );

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let run_task = tokio::spawn({
        let r = Arc::clone(&fail_rot);
        async move {
            r.run(async move {
                let _ = stop_rx.await;
            })
            .await;
        }
    });
    tokio::time::sleep(Duration::from_millis(45)).await;
    let _ = stop_tx.send(());
    run_task.await.unwrap();
}

#[tokio::test]
async fn enforces_ca_chain_constraints_cross_sign_peercred_key_mode_and_rollback() {
    let dir = tempdir().unwrap();
    let ca1 = TestCa::new("ibitus-root-1");
    let ca2 = TestCa::new("ibitus-root-2");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = 1_750_000_000u64;
    let epoch = date_time_ymd(1970, 1, 1);

    let (leaf1, _) = ca1.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
    let leaf1_der = CertificateDer::pem_slice_iter(&leaf1)
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed_leaf1) = parse_x509_certificate(leaf1_der.as_ref()).unwrap();
    let spki1 = parsed_leaf1.public_key().raw.to_vec();

    // Wrong CA rejected (signature chain verification).
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: leaf1.clone(),
                ca_pem: ca2.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            &spki1,
            &spiffe,
            &[],
            None,
            now_secs,
        )
        .is_err()
    );

    // Unanchored CA replacement rejected when existing_ca_pem differs and is not cross-signed.
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: leaf1.clone(),
                ca_pem: ca1.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            &spki1,
            &spiffe,
            &[],
            Some(&ca2.ca_pem),
            now_secs,
        )
        .is_err()
    );

    // Cross-signed CA rotation accepted.
    let ca_cross_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_cross_params = CertificateParams::default();
    ca_cross_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_cross_params
        .distinguished_name
        .push(DnType::CommonName, "ibitus-root-cross");
    ca_cross_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_cross_params.not_before = epoch + Duration::from_secs(now_secs - 100);
    ca_cross_params.not_after = epoch + Duration::from_secs(now_secs + 3600);
    let issuer1 = Issuer::from_params(&ca1.ca_params, &ca1.ca_key);
    let ca_cross_cert = ca_cross_params.signed_by(&ca_cross_key, &issuer1).unwrap();
    let ca_cross_pem = ca_cross_cert.pem().into_bytes();
    let cross_issuer = Issuer::from_params(&ca_cross_params, &ca_cross_key);
    let leaf_cross_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_cross_p = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf_cross_p.not_before = epoch + Duration::from_secs(now_secs - 10);
    leaf_cross_p.not_after = epoch + Duration::from_secs(now_secs + 600);
    leaf_cross_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_cross_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_cross_p.subject_alt_names.push(SanType::URI(
        spiffe.to_string().as_str().try_into().unwrap(),
    ));
    let leaf_cross = leaf_cross_p
        .signed_by(&leaf_cross_key, &cross_issuer)
        .unwrap();
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: leaf_cross.pem().into_bytes(),
                ca_pem: ca_cross_pem,
                expires_unix_ms: 0,
            },
            &leaf_cross_key.subject_public_key_info(),
            &spiffe,
            &[],
            Some(&ca1.ca_pem),
            now_secs,
        )
        .is_ok()
    );

    // Non-CA in ca_pem rejected; CA=TRUE leaf rejected; missing KU/EKU rejected; unexpected DNS rejected.
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: leaf1.clone(),
                ca_pem: leaf1.clone(),
                expires_unix_ms: 0,
            },
            &spki1,
            &spiffe,
            &[],
            None,
            now_secs,
        )
        .is_err()
    );
    let (dns_leaf, _) = ca1.sign_leaf(
        &spiffe.to_string(),
        now_secs - 10,
        now_secs + 600,
        &["evil.example"],
    );
    let dns_der = CertificateDer::pem_slice_iter(&dns_leaf)
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed_dns_leaf) = parse_x509_certificate(dns_der.as_ref()).unwrap();
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: dns_leaf,
                ca_pem: ca1.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            parsed_dns_leaf.public_key().raw,
            &spiffe,
            &[],
            None,
            now_secs,
        )
        .is_err()
    );
    let ca_leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_leaf_p = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_leaf_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_leaf_p.not_before = epoch + Duration::from_secs(now_secs - 10);
    ca_leaf_p.not_after = epoch + Duration::from_secs(now_secs + 600);
    ca_leaf_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    ca_leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    ca_leaf_p.subject_alt_names.push(SanType::URI(
        spiffe.to_string().as_str().try_into().unwrap(),
    ));
    let ca_leaf = ca_leaf_p.signed_by(&ca_leaf_key, &issuer1).unwrap();
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: ca_leaf.pem().into_bytes(),
                ca_pem: ca1.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            &ca_leaf_key.subject_public_key_info(),
            &spiffe,
            &[],
            None,
            now_secs,
        )
        .is_err()
    );
    let no_ku_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut no_ku_p = CertificateParams::new(Vec::<String>::new()).unwrap();
    no_ku_p.not_before = epoch + Duration::from_secs(now_secs - 10);
    no_ku_p.not_after = epoch + Duration::from_secs(now_secs + 600);
    no_ku_p.subject_alt_names.push(SanType::URI(
        spiffe.to_string().as_str().try_into().unwrap(),
    ));
    let no_ku_cert = no_ku_p.signed_by(&no_ku_key, &issuer1).unwrap();
    assert!(
        validate_renewed_bundle_with_policy(
            &RenewedSvidBundle {
                cert_pem: no_ku_cert.pem().into_bytes(),
                ca_pem: ca1.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            &no_ku_key.subject_public_key_info(),
            &spiffe,
            &[],
            None,
            now_secs,
        )
        .is_err()
    );

    // Overly permissive private key rejected by build_client_config.
    let ca_p = dir.path().join("ca.pem");
    let cert_p = dir.path().join("client.pem");
    let key_p = dir.path().join("client.key");
    let (_, cli_key) = ca1.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
    atomic_write_file_nofollow(&ca_p, &ca1.ca_pem, 0o644).unwrap();
    atomic_write_file_nofollow(&cert_p, &leaf1, 0o644).unwrap();
    atomic_write_file_nofollow(&key_p, &cli_key, 0o644).unwrap();
    let bad_mode_auth =
        AcmeMtlsAuthority::new_https_from_paths("https://localhost:8443", &ca_p, &cert_p, &key_p)
            .unwrap();
    assert!(matches!(
        bad_mode_auth.build_client_config(None),
        Err(SvidError::Io(_))
    ));

    // SO_PEERCRED mismatch on AcmeEndpoint::Unix rejected before sending any HTTP bytes.
    let uds_path = dir.path().join("peercred.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let srv = tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let deny_auth = AcmeMtlsAuthority::new(
        AcmeEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap(),
        None,
    )
    .unwrap()
    .with_allowed_uds_peer_uids(vec![u32::MAX - 1]);
    assert!(matches!(
        deny_auth.renew_svid(b"csr", &spiffe, None).await,
        Err(SvidError::Authority(_))
    ));
    srv.await.unwrap();

    // Mid-rotation rename failure (cert_path is a directory) rolls back ca_path & key_path.
    let rb_dir = dir.path().join("rollback");
    let rb_ca = rb_dir.join("ca.pem");
    let rb_key = rb_dir.join("server.key");
    let rb_cert = rb_dir.join("server.pem");
    fs::create_dir_all(&rb_cert).unwrap();
    atomic_write_file_nofollow(&rb_ca, b"old-ca", 0o644).unwrap();
    atomic_write_file_nofollow(&rb_key, b"old-key", 0o600).unwrap();
    assert!(
        commit_rotated_files_atomic(&[
            (&rb_ca, b"new-ca", 0o644),
            (&rb_key, b"new-key", 0o600),
            (&rb_cert, b"new-cert", 0o644),
        ])
        .is_err()
    );
    assert_eq!(fs::read(&rb_ca).unwrap(), b"old-ca");
    assert_eq!(fs::read(&rb_key).unwrap(), b"old-key");
}

#[tokio::test]
async fn enforces_server_auth_eku_dns_ip_sans_ipv6_framing_and_strict_chunked_http() {
    let dir = tempdir().unwrap();
    let ca = TestCa::new("ibitus-h3-m5-ca");
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let now_secs = 1_750_000_000u64;
    let epoch = date_time_ymd(1970, 1, 1);
    let req_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    // H3: Rotation preserves requested DNS and IP SANs + ServerAuth EKU.
    let cert_path = dir.path().join("h3/server.pem");
    let key_path = dir.path().join("h3/server.key");
    let ca_path = dir.path().join("h3/ca.pem");
    let status_path = dir.path().join("h3/status.json");
    let auth = Arc::new(StaticAuthority {
        ca: TestCa {
            ca_key: KeyPair::from_pem(&ca.ca_key.serialize_pem()).unwrap(),
            ca_params: ca.ca_params.clone(),
            ca_pem: ca.ca_pem.clone(),
        },
        now_secs,
        ttl_secs: 3600,
        override_spiffe: None,
        extra_uri: None,
        wrong_key: false,
        fail_msg: None,
        calls: AtomicUsize::new(0),
    });
    let clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 0,
        max_micros: 500_000,
    });
    let cfg = SvidRotatorConfig {
        dns_names: vec!["oquenad.ibitus.internal".to_owned()],
        ip_sans: vec![req_ip],
        ..SvidRotatorConfig::new(
            spiffe.clone(),
            &cert_path,
            &key_path,
            &ca_path,
            &status_path,
        )
    };
    let rotator = SvidRotator::new(cfg, auth, clock);
    rotator.rotate_once().await.unwrap();
    let rotated_pem = fs::read(&cert_path).unwrap();
    let rotated_der = CertificateDer::pem_slice_iter(&rotated_pem)
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed) = parse_x509_certificate(rotated_der.as_ref()).unwrap();
    let san = parsed.subject_alternative_name().unwrap().unwrap();
    assert!(san.value.general_names.iter().any(
        |gn| matches!(gn, GeneralName::DNSName(d) if d.eq_ignore_ascii_case("oquenad.ibitus.internal"))
    ));
    assert!(
        san.value
            .general_names
            .iter()
            .any(|gn| matches!(gn, GeneralName::IPAddress(b) if *b == [127, 0, 0, 1]))
    );

    // H3: clientAuth-only leaf is rejected when require_server_auth=true, allowed when false.
    let issuer = Issuer::from_params(&ca.ca_params, &ca.ca_key);
    let co_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut co_p = CertificateParams::new(vec!["oquenad.ibitus.internal".to_owned()]).unwrap();
    co_p.not_before = epoch + Duration::from_secs(now_secs - 10);
    co_p.not_after = epoch + Duration::from_secs(now_secs + 600);
    co_p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    co_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    co_p.subject_alt_names.push(SanType::URI(
        spiffe.to_string().as_str().try_into().unwrap(),
    ));
    let co_bundle = RenewedSvidBundle {
        cert_pem: co_p.signed_by(&co_key, &issuer).unwrap().pem().into_bytes(),
        ca_pem: ca.ca_pem.clone(),
        expires_unix_ms: 0,
    };
    let co_spki = co_key.subject_public_key_info();
    assert!(
        validate_renewed_bundle_with_policy(
            &co_bundle,
            &co_spki,
            &spiffe,
            &["oquenad.ibitus.internal".to_owned()],
            None,
            now_secs,
        )
        .is_err()
    );
    assert!(
        validate_renewed_bundle_strict(
            &co_bundle,
            &co_spki,
            &spiffe,
            &["oquenad.ibitus.internal".to_owned()],
            &[],
            false,
            None,
            now_secs,
        )
        .is_ok()
    );

    // H3: Silently stripped DNS or IP SAN and unexpected IP SAN are rejected.
    let (no_san_dns_leaf, _) =
        ca.sign_leaf(&spiffe.to_string(), now_secs - 10, now_secs + 600, &[]);
    let no_san_der = CertificateDer::pem_slice_iter(&no_san_dns_leaf)
        .next()
        .unwrap()
        .unwrap();
    let (_, no_san_parsed) = parse_x509_certificate(no_san_der.as_ref()).unwrap();
    assert!(
        validate_renewed_bundle_strict(
            &RenewedSvidBundle {
                cert_pem: no_san_dns_leaf.clone(),
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            no_san_parsed.public_key().raw,
            &spiffe,
            &["oquenad.ibitus.internal".to_owned()],
            &[],
            true,
            None,
            now_secs,
        )
        .is_err()
    );
    assert!(
        validate_renewed_bundle_strict(
            &RenewedSvidBundle {
                cert_pem: no_san_dns_leaf,
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            no_san_parsed.public_key().raw,
            &spiffe,
            &[],
            &[req_ip],
            true,
            None,
            now_secs,
        )
        .is_err()
    );
    assert!(
        validate_renewed_bundle_strict(
            &RenewedSvidBundle {
                cert_pem: rotated_pem,
                ca_pem: ca.ca_pem.clone(),
                expires_unix_ms: 0,
            },
            parsed.public_key().raw,
            &spiffe,
            &["oquenad.ibitus.internal".to_owned()],
            &[],
            true,
            None,
            now_secs,
        )
        .is_err()
    );

    // M5: IPv6 host/port formatting, invalid endpoints, and whitespace/control rejection.
    assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
    assert_eq!(format_host_port("localhost", 8443), "localhost:8443");
    for bad_ep in [
        "https://[::1]junk/acme",
        "https://[not-ipv6]:8443/acme",
        "https://ca.internal/acme\tbad",
        "https://ca.internal/acme\n",
        "https://ca.internal/acme path",
    ] {
        assert!(
            AcmeEndpoint::parse(bad_ep).is_err(),
            "expected parse error for {bad_ep}"
        );
    }
    for bad_path in ["", "/re new", "/renew\x07", "/renew\r\n"] {
        assert!(
            normalize_endpoint_path(bad_path, "/acme").is_err(),
            "expected path error for {bad_path:?}"
        );
    }

    // M5: Chunked body containing embedded "0\r\n\r\n" + trailers + strict CRLF checks.
    let embedded = b"prefix\r\n0\r\n\r\nsuffix";
    let framed = format!("{:x}\r\n", embedded.len())
        .into_bytes()
        .into_iter()
        .chain(embedded.iter().copied())
        .chain(*b"\r\n0\r\nX-Check: ok\r\n\r\n")
        .collect::<Vec<_>>();
    assert_eq!(decode_chunked_body(&framed, 1024).await.unwrap(), embedded);
    assert!(
        decode_chunked_body(b"5\r\nhelloXX0\r\n\r\n", 1024)
            .await
            .is_err()
    );
    assert!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\n", 1024)
            .await
            .is_err()
    );
    assert!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\nextra", 1024)
            .await
            .is_err()
    );
    assert!(
        decode_chunked_body(b"5\r\nhello\r\n0\r\nX-Bad: 1\n\r\n", 1024)
            .await
            .is_err()
    );

    // exchange_http1 over duplex verifies embedded 0\r\n\r\n, conflicting TE+CL, unsupported TE, and EOF CL check.
    let (mut cli, mut srv) = tokio::io::duplex(4096);
    let framed_clone = framed.clone();
    let srv_task = tokio::spawn(async move {
        let mut req = [0u8; 64];
        let _ = srv.read(&mut req).await;
        let hdr = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        srv.write_all(hdr).await.unwrap();
        srv.write_all(&framed_clone[..15]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        srv.write_all(&framed_clone[15..]).await.unwrap();
        let _ = srv.shutdown().await;
    });
    let resp = exchange_http1_buffered(
        &mut cli,
        b"GET / HTTP/1.1\r\n\r\n",
        false,
        MAX_HTTP_BODY_BYTES,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(resp.body, embedded);
    srv_task.await.unwrap();

    for bad_raw in [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe".as_slice(),
    ] {
        let (mut c, mut s) = tokio::io::duplex(1024);
        let raw_owned = bad_raw.to_vec();
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = s.read(&mut req).await;
            let _ = s.write_all(&raw_owned).await;
            let _ = s.shutdown().await;
        });
        assert!(
            exchange_http1_buffered(
                &mut c,
                b"GET / HTTP/1.1\r\n\r\n",
                false,
                MAX_HTTP_BODY_BYTES,
                Duration::from_secs(2)
            )
            .await
            .is_err()
        );
        t.await.unwrap();
    }

    // Empty-body responses (e.g. HEAD /new-nonce) must reject unexpected buffered body bytes.
    let (mut c, mut s) = tokio::io::duplex(1024);
    let head_srv = tokio::spawn(async move {
        let mut req = [0u8; 64];
        let _ = s.read(&mut req).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nReplay-Nonce: n1\r\n\r\nunexpected")
            .await;
        let _ = s.shutdown().await;
    });
    assert!(
        exchange_http1_buffered(
            &mut c,
            b"HEAD /new-nonce HTTP/1.1\r\n\r\n",
            true,
            MAX_HTTP_BODY_BYTES,
            Duration::from_secs(2)
        )
        .await
        .is_err()
    );
    head_srv.await.unwrap();

    // Endpoint hardening: reject leading/trailing whitespace, Unicode whitespace, port 0, and '@'.
    for bad_ep in [
        " https://ca.internal:8443",
        "https://ca.internal:8443 ",
        "https://ca.internal\u{00a0}:8443",
        "https://ca.internal:0",
        "https://[::1]:0",
        "https://user@ca.internal:8443",
    ] {
        assert!(AcmeEndpoint::parse(bad_ep).is_err(), "accepted {bad_ep:?}");
    }
    assert!(normalize_endpoint_path(" /renew", "/acme").is_err());

    // Versioned generation-dir rotation preserves O_NOFOLLOW leaf reads, prunes stale dirs,
    // and rejects escaping symlinks.
    let gen_dir = tempdir().unwrap();
    let root = gen_dir.path().join("svids");
    let g1 = commit_generation_dir_atomic(
        &root,
        "current",
        &[
            ("ca.pem", b"ca1", 0o644),
            ("server.key", b"k1", 0o600),
            ("server.pem", b"c1", 0o644),
        ],
    )
    .unwrap();
    let g2 = commit_generation_dir_atomic(
        &root,
        "current",
        &[
            ("ca.pem", b"ca2", 0o644),
            ("server.key", b"k2", 0o600),
            ("server.pem", b"c2", 0o644),
        ],
    )
    .unwrap();
    let g3 = commit_generation_dir_atomic(
        &root,
        "current",
        &[
            ("ca.pem", b"ca3", 0o644),
            ("server.key", b"k3", 0o600),
            ("server.pem", b"c3", 0o644),
        ],
    )
    .unwrap();
    assert!(!g1.exists(), "oldest generation should be pruned");
    assert!(g2.exists(), "previous generation retained");
    assert!(g3.exists(), "active generation retained");
    assert_eq!(
        read_regular_bounded(&root.join("current/server.pem"), MAX_PEM_READ_BYTES).unwrap(),
        b"c3"
    );
    assert_eq!(
        read_private_key_bounded(&root.join("current/server.key"), MAX_PEM_READ_BYTES)
            .unwrap()
            .as_slice(),
        b"k3"
    );

    let esc_root = gen_dir.path().join("esc");
    fs::create_dir_all(&esc_root).unwrap();
    std::os::unix::fs::symlink("/etc", esc_root.join("current")).unwrap();
    assert!(
        commit_generation_dir_atomic(&esc_root, "current", &[("ca.pem", b"x", 0o644)]).is_err()
    );
    let spiffe = SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let gen_cfg =
        SvidRotatorConfig::with_generation_root(spiffe, &root, gen_dir.path().join("status.json"));
    assert_eq!(gen_cfg.generation_root.as_deref(), Some(root.as_path()));
}
