// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration test for `arond` (`AronService`).

use std::fs;
use std::sync::Arc;

use arond::clock::SystemClockProbe;
use arond::jwt::verify_es256_jwt;
use arond::server::serve_uds_with_shutdown;
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use hyper_util::rt::TokioIo;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::{
    GetAttestationStatusRequest, GetClockReadinessRequest, GetTrustBundleRequest,
    MintJwtSvidRequest,
};
use rcgen::generate_simple_self_signed;
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::Code;
use tonic::transport::Endpoint;
use tower::service_fn;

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
async fn arond_serves_bundle_tpm_status_clock_and_signed_jwt_svid() {
    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca.cert.pem()).unwrap();

    let state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec!["spire-server-a".to_owned()],
            Arc::new(MockTpmDevice::healthy()),
            Arc::new(SystemClockProbe::default()),
        )
        .unwrap(),
    );
    let pubkey = state.signer.public_key_bytes().to_vec();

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
    assert_eq!(att.spire_servers.len(), 1);
    assert_eq!(att.node_spiffe_id.unwrap().path, "/node/dogfood-node");

    let clock = client
        .get_clock_readiness(GetClockReadinessRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(clock.synchronized);

    let jwt = client
        .mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://vault.internal".to_owned()],
            subject_cotis_id: "cotis-api-01".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let claims = verify_es256_jwt(&jwt.token, &pubkey).unwrap();
    assert!(claims.contains("spiffe://ibitus.internal/workload/cotis-api-01"));
    assert_eq!(jwt.spiffe_id.unwrap().path, "/workload/cotis-api-01");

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
async fn clock_skew_blocks_jwt_minting_fail_closed() {
    let dir = tempdir().unwrap();
    let ca = generate_simple_self_signed(["ca.ibitus.internal".to_owned()]).unwrap();
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca.cert.pem()).unwrap();

    let state = Arc::new(
        AronState::new(
            "dogfood-node",
            "ibitus.internal",
            &ca_path,
            dir.path(),
            vec![],
            Arc::new(MockTpmDevice::failing("no tpm")),
            Arc::new(SystemClockProbe {
                max_skew_micros: 500_000,
                simulated_offset_micros: 900_000_000,
                source_daemon: "skewed".to_owned(),
            }),
        )
        .unwrap(),
    );

    let uds = dir.path().join("arond-skew.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let mut client = AronServiceClient::new(connect_uds(uds).await);

    let att = client
        .get_attestation_status(GetAttestationStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!att.tpm_resource_manager_ok);

    let err = client
        .mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["https://svc.internal".to_owned()],
            subject_cotis_id: "default".to_owned(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    handle.shutdown().await.unwrap();
}
