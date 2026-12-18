// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS & JWKS HTTP integration tests for `arond` (`AronService`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use arond::clock::{ClockProbe, FixedClockProbe, SystemClockProbe};
use arond::jwt::{JwtValidationParams, verify_es256_jwt};
use arond::server::{serve_jwks_http, serve_uds_with_shutdown};
use arond::service::{ATTESTED_CALLER_HEADER, AronState, current_euid};
use arond::tpm::MockTpmDevice;
use hyper_util::rt::TokioIo;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::{
    GetAttestationStatusRequest, GetClockReadinessRequest, GetTrustBundleRequest,
    MintJwtSvidRequest,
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

#[tokio::test]
async fn arond_serves_bundle_tpm_status_jwks_spire_and_attested_jwt_svid() {
    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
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

    let state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec![live_spire_addr.clone(), dead_spire_addr.clone()],
            Arc::new(MockTpmDevice::healthy()),
            Arc::new(clock),
        )
        .unwrap()
        .with_svid_cert_path(&svid_path)
        .with_attested_gateway_uids(vec![current_euid()]),
    );
    let pubkey = state.signer.public_key_bytes().to_vec();
    let expected_kid = state.signer.kid().unwrap();

    // Key custody invariants: 0700 aron/ dir, 0600 sealed envelope, no plaintext PKCS#8 on disk.
    let aron_mode = fs::metadata(dir.path().join("aron"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(aron_mode, 0o700);
    let sealed_mode = fs::metadata(dir.path().join("aron/jwt-signer.sealed"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sealed_mode, 0o600);
    assert!(!dir.path().join("aron/jwt-signer.pkcs8").exists());

    // Verify optional read-only JWKS HTTP server responds with RFC 7517 public JWK set.
    let jwks_body = Arc::new(fs::read_to_string(&state.jwks_path).unwrap());
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let (jwks_tx, jwks_rx) = oneshot::channel::<()>();
    let jwks_task = serve_jwks_http(jwks_listener, jwks_body, async move {
        let _ = jwks_rx.await;
    });
    let mut http_conn = TcpStream::connect(jwks_addr).await.unwrap();
    http_conn
        .write_all(b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = String::new();
    http_conn.read_to_string(&mut http_resp).await.unwrap();
    assert!(http_resp.contains("HTTP/1.1 200 OK"));
    assert!(http_resp.contains("application/jwk-set+json"));
    assert!(http_resp.contains(&expected_kid));
    let _ = jwks_tx.send(());
    jwks_task.await.unwrap();

    let uds = dir.path().join("arond.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let mut client = AronServiceClient::new(connect_uds(uds).await);

    let bundle = client
        .get_trust_bundle(GetTrustBundleRequest {
            trust_domain: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bundle.x509_authorities_der.len(), 1);
    assert_ne!(bundle.sequence_number, 0);
    assert_eq!(bundle.trust_domain, "ibitus.internal");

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
    let mut req = Request::new(MintJwtSvidRequest {
        audience: vec!["https://vault.internal".to_owned()],
        subject_cotis_id: "cotis-api-01".to_owned(),
    });
    req.metadata_mut().insert(
        ATTESTED_CALLER_HEADER,
        "spiffe://ibitus.internal/workload/cotis-api-01"
            .parse()
            .unwrap(),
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

    // Forgery defenses: reserved System Cotis names and mismatched workload caller header rejected.
    for sys_sub in ["oquenad", "arond", "ocad", "root"] {
        assert_eq!(
            client
                .mint_jwt_svid(MintJwtSvidRequest {
                    audience: vec!["https://vault.internal".to_owned()],
                    subject_cotis_id: sys_sub.to_owned(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
    }
    let mut forged_wl = Request::new(MintJwtSvidRequest {
        audience: vec!["https://vault.internal".to_owned()],
        subject_cotis_id: "victim-workload".to_owned(),
    });
    forged_wl.metadata_mut().insert(
        ATTESTED_CALLER_HEADER,
        "spiffe://ibitus.internal/workload/attacker"
            .parse()
            .unwrap(),
    );
    assert_eq!(
        client.mint_jwt_svid(forged_wl).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    // Control characters in audience and path traversal in subject_cotis_id rejected.
    assert_eq!(
        client
            .mint_jwt_svid(MintJwtSvidRequest {
                audience: vec!["aud\x07".to_owned()],
                subject_cotis_id: "cotis-api-01".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .mint_jwt_svid(MintJwtSvidRequest {
                audience: vec![],
                subject_cotis_id: "../escape".to_owned(),
            })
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

    // 1. Healthy TPM + healthy clock, but NO attested gateway UID and no workload cgroup -> PermissionDenied.
    let unattested_state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("unattested"),
            vec![],
            Arc::new(MockTpmDevice::healthy()),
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
        c1.mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "app-01".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::PermissionDenied
    );
    h1.shutdown().await.unwrap();

    // 2. Failing TPM even with healthy clock + attested UID -> FailedPrecondition; svid_expires_unix_ms == 0.
    let bad_tpm_state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            &dir.path().join("bad-tpm"),
            vec![],
            Arc::new(MockTpmDevice::failing("no tpm")),
            Arc::new(SystemClockProbe::default()),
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
        c2.mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "default".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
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
            Arc::new(MockTpmDevice::healthy()),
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
        c3.mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "default".to_owned(),
        })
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
            Arc::new(MockTpmDevice::healthy()),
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
        c4.mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "default".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
    h4.shutdown().await.unwrap();
}
