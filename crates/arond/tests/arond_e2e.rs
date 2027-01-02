// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS & JWKS HTTP integration tests for `arond` (`AronService`).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use arond::clock::{ClockProbe, FixedClockProbe, SystemClockProbe};
use arond::jwt::{JwtValidationParams, KeyCustodyPolicy, verify_es256_jwt};
use arond::server::{serve_jwks_http, serve_uds_with_shutdown};
use arond::service::{ATTESTED_CALLER_HEADER, AronState, current_euid};
use arond::svid::{
    RenewedSvidBundle, SvidAuthority, SvidError, SvidRotator, SvidRotatorConfig,
    atomic_write_file_nofollow, inspect_leaf_validity, read_svid_status,
};
use arond::tpm::{
    ATTESTATION_SIG_ALG, AttestationQuote, DEFAULT_ATTESTATION_PCR_MASK, TpmBackend, TpmError,
    build_tpms_attest_quote, compute_ak_key_id, pcr_mask_to_indices, verify_attestation_quote,
};
use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use hyper_util::rt::TokioIo;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::{
    GetAttestationQuoteRequest, GetAttestationStatusRequest, GetClockReadinessRequest,
    GetTrustBundleRequest, MintJwtSvidRequest,
};
use rcgen::generate_simple_self_signed;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tonic::transport::Endpoint;
use tonic::{Code, Request};
use tower::service_fn;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

/// Local test TPM backend so `arond` integration tests run standalone without `test-mocks`.
struct TestTpm {
    healthy: bool,
}

impl TpmBackend for TestTpm {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        if self.healthy {
            Ok("SWTP".to_owned())
        } else {
            Err(TpmError::Io("no tpm".to_owned()))
        }
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if self.healthy {
            Ok(vec![0x5a; usize::from(num_bytes)])
        } else {
            Err(TpmError::Io("no tpm".to_owned()))
        }
    }

    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
        if self.healthy {
            Ok(plaintext.iter().map(|b| b ^ 0x5a).collect())
        } else {
            Err(TpmError::Io("no tpm".to_owned()))
        }
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        if self.healthy {
            Ok(Zeroizing::new(sealed.iter().map(|b| b ^ 0x5a).collect()))
        } else {
            Err(TpmError::Io("no tpm".to_owned()))
        }
    }

    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError> {
        if !self.healthy {
            return Err(TpmError::Io("no tpm".to_owned()));
        }
        const P256_SPKI_PREFIX: [u8; 26] = [
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let mut ak_public_der = Vec::with_capacity(91);
        ak_public_der.extend_from_slice(&P256_SPKI_PREFIX);
        ak_public_der.extend_from_slice(kp.public_key().as_ref());
        let ak_key_id = compute_ak_key_id(&ak_public_der);

        let indices = pcr_mask_to_indices(pcr_mask)?;
        let mut pcr_values = BTreeMap::new();
        let mut ctx = digest::Context::new(&digest::SHA256);
        for &idx in &indices {
            let pcr = digest::digest(&digest::SHA256, format!("e2e-pcr-{idx}").as_bytes());
            ctx.update(pcr.as_ref());
            pcr_values.insert(u32::from(idx), pcr.as_ref().to_vec());
        }
        let pcr_digest: [u8; 32] = ctx
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| TpmError::MalformedResponse("unexpected SHA-256 length".to_owned()))?;
        let tpms_attest = build_tpms_attest_quote(nonce, &indices, &pcr_digest)?;
        let sig = kp
            .sign(&rng, &tpms_attest)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        Ok(AttestationQuote {
            ak_public_der,
            ak_key_id,
            tpms_attest,
            signature: sig.as_ref().to_vec(),
            signature_algorithm: ATTESTATION_SIG_ALG.to_owned(),
            pcr_mask,
            pcr_values,
        })
    }
}

async fn connect_uds(path: std::path::PathBuf) -> tonic::transport::Channel {
    Endpoint::from_shared("http://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(&path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .unwrap()
}

fn with_caller(req: MintJwtSvidRequest, caller: &str) -> Request<MintJwtSvidRequest> {
    let mut r = Request::new(req);
    r.metadata_mut()
        .insert(ATTESTED_CALLER_HEADER, caller.parse().unwrap());
    r
}

#[tokio::test]
async fn arond_serves_bundle_tpm_status_jwks_spire_and_attested_jwt_svid() {
    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
    let ca2 = generate_simple_self_signed(["ca2.ibitus.internal".to_owned()]).unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca.cert.pem()).unwrap();

    let svid = generate_simple_self_signed(["node.ibitus.internal".to_owned()]).unwrap();
    let svid_pem = svid.cert.pem();
    let svid_path = dir.path().join("svid.pem");
    fs::write(&svid_path, &svid_pem).unwrap();
    let svid_der = CertificateDer::pem_slice_iter(svid_pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let (_, parsed_svid) = parse_x509_certificate(svid_der.as_ref()).unwrap();
    let expected_not_after_ms = u64::try_from(parsed_svid.validity().not_after.timestamp())
        .unwrap()
        .saturating_mul(1000);

    let live_spire_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_spire_addr = live_spire_listener.local_addr().unwrap().to_string();
    let dead_spire_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_spire_addr = dead_spire_listener.local_addr().unwrap().to_string();
    drop(dead_spire_listener);

    let clock = SystemClockProbe::default();
    let now_secs = clock.now_unix_secs();

    let mut synthetic_tcg_log = vec![0u8; 64];
    synthetic_tcg_log[32..48].copy_from_slice(b"Spec ID Event03\0");
    let tcg_log_path = dir.path().join("binary_bios_measurements");
    fs::write(&tcg_log_path, &synthetic_tcg_log).unwrap();

    let state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec![live_spire_addr.clone(), dead_spire_addr.clone()],
            Arc::new(TestTpm { healthy: true }),
            Arc::new(clock),
        )
        .unwrap()
        .with_svid_cert_path(&svid_path)
        .with_tcg_event_log_path(&tcg_log_path)
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let pubkey = state.signer.public_key_bytes().to_vec();
    let expected_kid = state.signer.kid().unwrap();

    // Key custody invariants: 0700 aron/ dir, 0600 sealed envelope, no plaintext PKCS#8 on disk.
    assert_eq!(
        fs::metadata(dir.path().join("aron"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.path().join("aron/jwt-signer.sealed"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(!dir.path().join("aron/jwt-signer.pkcs8").exists());

    // Dynamic JWKS HTTP server handles split TCP writes, 405 on POST, and 404 on unknown paths.
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let (jwks_tx, jwks_rx) = oneshot::channel::<()>();
    let jwks_task = serve_jwks_http(jwks_listener, Arc::clone(&state), async move {
        let _ = jwks_rx.await;
    });
    let mut http_conn = TcpStream::connect(jwks_addr).await.unwrap();
    http_conn.write_all(b"GET ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    http_conn
        .write_all(b"/.well-known/jwks.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = String::new();
    http_conn.read_to_string(&mut http_resp).await.unwrap();
    assert!(http_resp.contains("HTTP/1.1 200 OK"));
    assert!(http_resp.contains("application/jwk-set+json"));
    assert!(http_resp.contains(&expected_kid));

    let mut post_conn = TcpStream::connect(jwks_addr).await.unwrap();
    post_conn
        .write_all(b"POST /.well-known/jwks.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut post_resp = String::new();
    post_conn.read_to_string(&mut post_resp).await.unwrap();
    assert!(post_resp.contains("405 Method Not Allowed"));

    let mut nf_conn = TcpStream::connect(jwks_addr).await.unwrap();
    nf_conn
        .write_all(b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut nf_resp = String::new();
    nf_conn.read_to_string(&mut nf_resp).await.unwrap();
    assert!(nf_resp.contains("404 Not Found"));

    let _ = jwks_tx.send(());
    jwks_task.await.unwrap();

    let uds = dir.path().join("arond.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let mut client = AronServiceClient::new(connect_uds(uds).await);

    // Trust bundle sequence number is strictly monotonic across CA rotations.
    let bundle1 = client
        .get_trust_bundle(GetTrustBundleRequest {
            trust_domain: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bundle1.x509_authorities_der.len(), 1);
    assert_eq!(bundle1.sequence_number, 1);
    assert_eq!(bundle1.trust_domain, "ibitus.internal");

    let bundle1_again = client
        .get_trust_bundle(GetTrustBundleRequest {
            trust_domain: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bundle1_again.sequence_number, 1);

    fs::write(&ca_path, ca2.cert.pem()).unwrap();
    let bundle2 = client
        .get_trust_bundle(GetTrustBundleRequest {
            trust_domain: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bundle2.sequence_number, 2);

    assert_eq!(
        client
            .get_trust_bundle(GetTrustBundleRequest {
                trust_domain: "evil.example".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let quote_nonce = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
        .unwrap()
        .expose()
        .to_vec();
    let quote_resp = client
        .get_attestation_quote(GetAttestationQuoteRequest {
            nonce: quote_nonce.clone(),
            pcr_mask: 0,
            pcr_hash_alg: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(quote_resp.tcg_event_log, synthetic_tcg_log);
    assert_eq!(quote_resp.pcr_mask, DEFAULT_ATTESTATION_PCR_MASK);
    let parsed_quote = AttestationQuote::from(&quote_resp);
    let pcr_map = parsed_quote.pcr_values.clone();
    verify_attestation_quote(
        &parsed_quote,
        &quote_nonce,
        DEFAULT_ATTESTATION_PCR_MASK,
        Some(&pcr_map),
    )
    .unwrap();

    assert_eq!(
        client
            .get_attestation_quote(GetAttestationQuoteRequest {
                nonce: b"short".to_vec(),
                pcr_mask: 0,
                pcr_hash_alg: "sha256".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let att = client
        .get_attestation_status(GetAttestationStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(att.tpm_resource_manager_ok);
    assert_eq!(att.svid_expires_unix_ms, expected_not_after_ms);
    assert_eq!(att.spire_servers.len(), 2);
    assert_eq!(att.spire_servers[0].server_name, live_spire_addr);
    assert!(att.spire_servers[0].reachable);
    assert!(att.spire_servers[0].last_sync_unix_ms > 0);
    assert_eq!(att.spire_servers[1].server_name, dead_spire_addr);
    assert!(!att.spire_servers[1].reachable);
    assert_eq!(att.spire_servers[1].last_sync_unix_ms, 0);
    drop(live_spire_listener);

    let clock_res = client
        .get_clock_readiness(GetClockReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(clock_res.synchronized);

    // Valid attested mint succeeds and passes strict header/claims/audience/subject verification.
    let req = with_caller(
        MintJwtSvidRequest {
            audience: vec!["https://vault.internal".to_owned()],
            subject_cotis_id: "cotis-api-01".to_owned(),
        },
        "spiffe://ibitus.internal/workload/cotis-api-01",
    );
    let jwt = client.mint_jwt_svid(req).await.unwrap().into_inner();
    let claims = verify_es256_jwt(
        &jwt.token,
        &pubkey,
        &JwtValidationParams {
            now_unix_secs: now_secs,
            expected_audience: Some("https://vault.internal"),
            expected_subject: Some("spiffe://ibitus.internal/workload/cotis-api-01"),
            leeway_secs: 10,
        },
    )
    .unwrap();
    assert_eq!(claims.sub, "spiffe://ibitus.internal/workload/cotis-api-01");
    assert_eq!(claims.kid.as_deref(), Some(expected_kid.as_str()));
    assert_eq!(jwt.spiffe_id.unwrap().path, "/workload/cotis-api-01");

    // Missing, duplicate, non-operator role, reserved System Cotis, and mismatched workload headers fail closed.
    assert_eq!(
        client
            .mint_jwt_svid(MintJwtSvidRequest {
                audience: vec!["https://vault.internal".to_owned()],
                subject_cotis_id: "cotis-api-01".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let mut dup_req = with_caller(
        MintJwtSvidRequest {
            audience: vec!["https://vault.internal".to_owned()],
            subject_cotis_id: "cotis-api-01".to_owned(),
        },
        "spiffe://ibitus.internal/role/operator/alice",
    );
    dup_req.metadata_mut().append(
        ATTESTED_CALLER_HEADER,
        "spiffe://ibitus.internal/role/operator/bob"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        client.mint_jwt_svid(dup_req).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    for bad_caller in [
        "spiffe://ibitus.internal/role/auditor/bob",
        "spiffe://ibitus.internal/system/oquenad",
        "spiffe://ibitus.internal/workload/attacker",
    ] {
        assert_eq!(
            client
                .mint_jwt_svid(with_caller(
                    MintJwtSvidRequest {
                        audience: vec!["https://vault.internal".to_owned()],
                        subject_cotis_id: "victim-workload".to_owned(),
                    },
                    bad_caller,
                ))
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
            "caller {bad_caller} must be denied"
        );
    }
    for sys_sub in ["oquenad", "arond", "ocad", "root", "init.scope", "ntpd-rs"] {
        assert_eq!(
            client
                .mint_jwt_svid(with_caller(
                    MintJwtSvidRequest {
                        audience: vec!["https://vault.internal".to_owned()],
                        subject_cotis_id: sys_sub.to_owned(),
                    },
                    "spiffe://ibitus.internal/role/operator/alice",
                ))
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
    }

    // Control characters in audience and path traversal in subject_cotis_id rejected.
    assert_eq!(
        client
            .mint_jwt_svid(with_caller(
                MintJwtSvidRequest {
                    audience: vec!["aud\x07".to_owned()],
                    subject_cotis_id: "cotis-api-01".to_owned(),
                },
                "spiffe://ibitus.internal/role/operator/alice",
            ))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .mint_jwt_svid(with_caller(
                MintJwtSvidRequest {
                    audience: vec![],
                    subject_cotis_id: "../escape".to_owned(),
                },
                "spiffe://ibitus.internal/role/operator/alice",
            ))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn unattested_peer_tpm_failure_and_clock_skew_block_jwt_minting_fail_closed() {
    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca.cert.pem()).unwrap();

    // Default RequireTpm fails closed on failing TPM and writes zero plaintext PKCS#8.
    let strict_bad_dir = dir.path().join("strict-bad-tpm");
    assert!(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &strict_bad_dir,
            vec![],
            Arc::new(TestTpm { healthy: false }),
            Arc::new(SystemClockProbe::default()),
        )
        .is_err()
    );
    assert!(!strict_bad_dir.join("aron/jwt-signer.pkcs8").exists());

    // 1. Healthy TPM + healthy clock, but NO attested gateway UID and no workload cgroup -> PermissionDenied.
    let unattested_state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("unattested"),
            vec![],
            Arc::new(TestTpm { healthy: true }),
            Arc::new(SystemClockProbe::default()),
        )
        .unwrap(),
    );
    let uds1 = dir.path().join("arond-unattested.sock");
    let h1 = serve_uds_with_shutdown(
        UnixListener::bind(&uds1).unwrap(),
        unattested_state,
        std::future::pending(),
    );
    let mut c1 = AronServiceClient::new(connect_uds(uds1).await);
    assert_eq!(
        c1.mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["https://svc.internal".to_owned()],
                subject_cotis_id: "app-01".to_owned(),
            },
            "spiffe://ibitus.internal/role/operator/alice",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );
    h1.shutdown().await.unwrap();

    // 2. Failing TPM under explicit software custody -> GetAttestationStatus reports false, MintJwtSvid FailedPrecondition.
    let bad_tpm_state = Arc::new(
        AronState::new_with_custody(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("bad-tpm"),
            vec![],
            Arc::new(TestTpm { healthy: false }),
            Arc::new(SystemClockProbe::default()),
            KeyCustodyPolicy::AllowSoftwareFallback,
        )
        .unwrap()
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let uds2 = dir.path().join("arond-bad-tpm.sock");
    let h2 = serve_uds_with_shutdown(
        UnixListener::bind(&uds2).unwrap(),
        bad_tpm_state,
        std::future::pending(),
    );
    let mut c2 = AronServiceClient::new(connect_uds(uds2).await);
    let att = c2
        .get_attestation_status(GetAttestationStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!att.tpm_resource_manager_ok);
    assert_eq!(att.svid_expires_unix_ms, 0);
    assert_eq!(
        c2.mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["https://svc.internal".to_owned()],
                subject_cotis_id: "default".to_owned(),
            },
            "spiffe://ibitus.internal/role/operator/alice",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    let bad_nonce = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
        .unwrap()
        .expose()
        .to_vec();
    assert_eq!(
        c2.get_attestation_quote(GetAttestationQuoteRequest {
            nonce: bad_nonce,
            pcr_mask: 0,
            pcr_hash_alg: "sha256".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::Unavailable
    );
    assert_eq!(
        c2.get_attestation_quote(GetAttestationQuoteRequest {
            nonce: b"tiny".to_vec(),
            pcr_mask: 0,
            pcr_hash_alg: "sha256".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    h2.shutdown().await.unwrap();

    // 3. Skewed clock even with healthy TPM -> FailedPrecondition.
    let skew_state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("skew"),
            vec![],
            Arc::new(TestTpm { healthy: true }),
            Arc::new(SystemClockProbe {
                max_skew_micros: 500_000,
                simulated_offset_micros: 900_000_000,
                source_daemon: "skewed".to_owned(),
                ..SystemClockProbe::default()
            }),
        )
        .unwrap()
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let uds3 = dir.path().join("arond-skew.sock");
    let h3 = serve_uds_with_shutdown(
        UnixListener::bind(&uds3).unwrap(),
        skew_state,
        std::future::pending(),
    );
    let mut c3 = AronServiceClient::new(connect_uds(uds3).await);
    assert_eq!(
        c3.mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["https://svc.internal".to_owned()],
                subject_cotis_id: "default".to_owned(),
            },
            "spiffe://ibitus.internal/role/operator/alice",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    h3.shutdown().await.unwrap();

    // 4. Stale clock before MIN_VALID_UNIX_SECS -> FailedPrecondition.
    let stale_state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("stale"),
            vec![],
            Arc::new(TestTpm { healthy: true }),
            Arc::new(FixedClockProbe {
                now: 1_000,
                offset_micros: 0,
                max_micros: 500_000,
            }),
        )
        .unwrap()
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let uds4 = dir.path().join("arond-stale.sock");
    let h4 = serve_uds_with_shutdown(
        UnixListener::bind(&uds4).unwrap(),
        stale_state,
        std::future::pending(),
    );
    let mut c4 = AronServiceClient::new(connect_uds(uds4).await);
    assert_eq!(
        c4.mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["https://svc.internal".to_owned()],
                subject_cotis_id: "default".to_owned(),
            },
            "spiffe://ibitus.internal/role/operator/alice",
        ))
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    h4.shutdown().await.unwrap();
}

#[tokio::test]
async fn svid_rotator_updates_live_attestation_expiry_and_status_json() {
    struct E2eCaAuthority {
        ca_key: rcgen::KeyPair,
        ca_params: rcgen::CertificateParams,
        ca_pem: Vec<u8>,
        now_secs: u64,
    }

    #[tonic::async_trait]
    impl SvidAuthority for E2eCaAuthority {
        async fn renew_svid(
            &self,
            csr_der: &[u8],
            _node_spiffe: &quatiara::spiffe::SpiffeId,
            _current_cert_pem: Option<&[u8]>,
        ) -> Result<RenewedSvidBundle, SvidError> {
            use x509_parser::prelude::FromDer as _;
            struct CsrPubKey(Vec<u8>);
            impl rcgen::PublicKeyData for CsrPubKey {
                fn der_bytes(&self) -> &[u8] {
                    &self.0
                }
                fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                    &rcgen::PKCS_ECDSA_P256_SHA256
                }
            }
            let issuer = rcgen::Issuer::from_params(&self.ca_params, &self.ca_key);
            let (_, csr) =
                x509_parser::certification_request::X509CertificationRequest::from_der(csr_der)
                    .unwrap();
            let raw_pub = csr
                .certification_request_info
                .subject_pki
                .subject_public_key
                .data
                .as_ref()
                .to_vec();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            let epoch = rcgen::date_time_ymd(1970, 1, 1);
            params.not_before = epoch + Duration::from_secs(self.now_secs - 10);
            params.not_after = epoch + Duration::from_secs(self.now_secs + 7200);
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            if let Some(exts) = csr.requested_extensions() {
                for ext in exts {
                    if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
                        ext
                    {
                        for gn in &san.general_names {
                            if let x509_parser::extensions::GeneralName::URI(uri) = gn {
                                params
                                    .subject_alt_names
                                    .push(rcgen::SanType::URI((*uri).try_into().unwrap()));
                            }
                        }
                    }
                }
            }
            let cert = params.signed_by(&CsrPubKey(raw_pub), &issuer).unwrap();
            let cert_pem = cert.pem().into_bytes();
            let (_, not_after) = inspect_leaf_validity(&cert_pem)?;
            Ok(RenewedSvidBundle {
                cert_pem,
                ca_pem: self.ca_pem.clone(),
                expires_unix_ms: not_after.saturating_mul(1000),
            })
        }
    }

    let dir = tempdir().unwrap();
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "e2e-svid-ca");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let now_secs = SystemClockProbe::default().now_unix_secs();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let spiffe_str = "spiffe://ibitus.internal/system/oquenad";
    let spiffe = quatiara::spiffe::SpiffeId::parse(spiffe_str).unwrap();

    // Seed initial short-lived SVID expiring in 120s.
    let init_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut init_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    init_params.not_before = epoch + Duration::from_secs(now_secs - 600);
    init_params.not_after = epoch + Duration::from_secs(now_secs + 120);
    init_params
        .subject_alt_names
        .push(rcgen::SanType::URI(spiffe_str.try_into().unwrap()));
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let init_cert = init_params.signed_by(&init_key, &issuer).unwrap();

    let cert_path = dir.path().join("certs/server.pem");
    let key_path = dir.path().join("certs/server.key");
    let ca_path = dir.path().join("certs/ca.pem");
    let status_path = dir.path().join("run/arond-svid-status.json");
    atomic_write_file_nofollow(&cert_path, init_cert.pem().as_bytes(), 0o644).unwrap();
    atomic_write_file_nofollow(&key_path, init_key.serialize_pem().as_bytes(), 0o600).unwrap();
    atomic_write_file_nofollow(&ca_path, &ca_pem, 0o644).unwrap();

    let clock = Arc::new(FixedClockProbe {
        now: now_secs,
        offset_micros: 0,
        max_micros: 500_000,
    });
    let state = Arc::new(
        AronState::new(
            "svid-node-01",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec![],
            Arc::new(TestTpm { healthy: true }),
            clock.clone(),
        )
        .unwrap()
        .with_svid_cert_path(&cert_path)
        .with_svid_status_path(&status_path),
    );

    let uds = dir.path().join("arond-svid.sock");
    let handle = serve_uds_with_shutdown(
        UnixListener::bind(&uds).unwrap(),
        state,
        std::future::pending(),
    );
    let mut client = AronServiceClient::new(connect_uds(uds).await);

    let before = client
        .get_attestation_status(GetAttestationStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(before.svid_expires_unix_ms, (now_secs + 120) * 1000);

    let authority = Arc::new(E2eCaAuthority {
        ca_key,
        ca_params,
        ca_pem,
        now_secs,
    });
    let rotator = Arc::new(SvidRotator::new(
        SvidRotatorConfig {
            renew_before_secs: 300,
            poll_interval: Duration::from_millis(25),
            ..SvidRotatorConfig::new(spiffe, &cert_path, &key_path, &ca_path, &status_path)
        },
        authority,
        clock,
    ));

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let rot_task = tokio::spawn({
        let r = Arc::clone(&rotator);
        async move {
            r.run(async move {
                let _ = stop_rx.await;
            })
            .await;
        }
    });

    // Wait briefly for initial background rotation to complete.
    let mut rotated_ok = false;
    for _ in 0..40 {
        if let Some(st) = read_svid_status(&status_path)
            && st.last_rotated_unix_ms.is_some()
        {
            rotated_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(rotated_ok, "SvidRotator background loop should rotate SVID");

    let after = client
        .get_attestation_status(GetAttestationStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(after.svid_expires_unix_ms, (now_secs + 7200) * 1000);

    let _ = stop_tx.send(());
    rot_task.await.unwrap();
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn require_nts_starts_fail_closed_and_transitions_ready_when_status_snapshot_appears() {
    use arond::clock::{NtpdStatusSnapshot, write_ntpd_status_atomic};

    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca.cert.pem()).unwrap();

    let status_path = dir.path().join("ntpd-rs/status.json");
    let now_secs = SystemClockProbe::default().now_unix_secs();
    let clock = Arc::new(SystemClockProbe {
        require_kernel_sync: false,
        ntpd_status_path: status_path.clone(),
        require_nts: true,
        ..SystemClockProbe::default()
    });
    let state = Arc::new(
        AronState::new_with_custody(
            "nts-node",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec![],
            Arc::new(TestTpm { healthy: true }),
            clock,
            KeyCustodyPolicy::RequireTpm,
        )
        .unwrap()
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let uds = dir.path().join("arond.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let mut client = AronServiceClient::new(connect_uds(uds).await);

    // Before status.json exists: clock gate fails closed and JWT minting is rejected.
    let before = client
        .get_clock_readiness(GetClockReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!before.synchronized);
    assert!(!before.nts_verified);
    let mint_err = client
        .mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["nts-test".to_owned()],
                subject_cotis_id: "probe-01".to_owned(),
            },
            "spiffe://ibitus.internal/workload/probe-01",
        ))
        .await
        .unwrap_err();
    assert_eq!(mint_err.code(), Code::FailedPrecondition);

    // Once producer writes a fresh synchronized NTS snapshot, clock gate & minting succeed.
    let snap = NtpdStatusSnapshot {
        updated_unix_secs: now_secs,
        nts_peers_active: 2,
        stratum: 2,
        offset_micros: 1_200,
        synchronized: true,
        monotonic_uptime_secs: None,
    };
    write_ntpd_status_atomic(&status_path, &snap).unwrap();

    let after = client
        .get_clock_readiness(GetClockReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(after.synchronized);
    assert!(after.nts_verified);
    assert_eq!(after.source_daemon, "ntpd-rs");

    let minted = client
        .mint_jwt_svid(with_caller(
            MintJwtSvidRequest {
                audience: vec!["nts-test".to_owned()],
                subject_cotis_id: "probe-01".to_owned(),
            },
            "spiffe://ibitus.internal/workload/probe-01",
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(minted.token.matches('.').count(), 2);

    handle.shutdown().await.unwrap();
}
