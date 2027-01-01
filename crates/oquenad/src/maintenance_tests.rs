// SPDX-License-Identifier: Apache-2.0
//! Loopback integration tests for Day-0 Maintenance Mode and clean transition to mandatory PQ-mTLS.

use std::net::TcpListener as StdTcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use clap::Parser;
use quatiara::transport::{
    GatewayEndpoint, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
    connect_mtls_channel, expected_oquenad_spiffe,
};
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::{
    ApplyNodeConfigRequest, DiffNodeConfigRequest, GetDay0SeedStatusRequest, GetHealthRequest,
    GetNodeInfoRequest, GetSlotStatusRequest, ListSystemCotesRequest, NodeConfig, RebootRequest,
    ResetNodeRequest,
};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, SanType};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tempfile::tempdir;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::cli::{OquenadArgs, run_cli_with_shutdown_and_interval};
use crate::maintenance::{
    TPM_EK_URI_PREFIX, format_maintenance_banner, generate_ephemeral_maintenance_cert,
    load_tpm_ek_record,
};

#[derive(Debug)]
struct TestMaintPinVerifier {
    cert_sha256: [u8; 32],
    ek_uri: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for TestMaintPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = digest::digest(&digest::SHA256, end_entity.as_ref());
        verify_slices_are_equal(actual.as_ref(), &self.cert_sha256)
            .map_err(|_| RustlsError::General("cert pin mismatch".to_owned()))?;
        let (_, cert) = parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::General("x509 parse".to_owned()))?;
        let matched = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .is_some_and(|san| {
                san.value.general_names.iter().any(|n| match n {
                    GeneralName::URI(uri) => {
                        verify_slices_are_equal(uri.as_bytes(), self.ek_uri.as_bytes()).is_ok()
                    }
                    _ => false,
                })
            });
        if !matched {
            return Err(RustlsError::General("ek pin mismatch".to_owned()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General("tls12 forbidden".to_owned()))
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

fn maint_client_tls(cert_der: &[u8], ek_hex: &str) -> Arc<ClientConfig> {
    let mut base = rustls::crypto::aws_lc_rs::default_provider();
    base.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(base);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest::digest(&digest::SHA256, cert_der).as_ref());
    let verifier = Arc::new(TestMaintPinVerifier {
        cert_sha256: hash,
        ek_uri: format!("{TPM_EK_URI_PREFIX}{ek_hex}"),
        provider: Arc::clone(&provider),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

fn write_test_spiffe_pki(
    dir: &Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "maint-test-ca");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/oquenad"
            .try_into()
            .unwrap(),
    ));
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let op_key = KeyPair::generate().unwrap();
    let mut op_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    op_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    op_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/alice"
            .try_into()
            .unwrap(),
    ));
    let op_cert = op_params.signed_by(&op_key, &issuer).unwrap();

    let ca_p = dir.join("ca.pem");
    let srv_c = dir.join("srv.pem");
    let srv_k = dir.join("srv.key");
    let op_c = dir.join("op.pem");
    let op_k = dir.join("op.key");
    std::fs::write(&ca_p, ca_cert.pem()).unwrap();
    std::fs::write(&srv_c, srv_cert.pem()).unwrap();
    std::fs::write(&srv_k, srv_key.serialize_pem()).unwrap();
    std::fs::set_permissions(&srv_k, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&op_c, op_cert.pem()).unwrap();
    std::fs::write(&op_k, op_key.serialize_pem()).unwrap();
    std::fs::set_permissions(&op_k, std::fs::Permissions::from_mode(0o600)).unwrap();
    (ca_p, srv_c, srv_k, op_c, op_k)
}

#[test]
fn tpm_ek_loader_and_banner_validate_fields() {
    let dir = tempdir().unwrap();
    let ek_hex = "a1".repeat(32);
    let ek_path = dir.path().join("tpm-ek.json");
    std::fs::write(
        &ek_path,
        serde_json::json!({
            "schema_version": 1,
            "algorithm": "ecc_nist_p256",
            "fingerprint_sha256": ek_hex,
            "tpm_name_hex": "000b",
        })
        .to_string(),
    )
    .unwrap();
    let rec = load_tpm_ek_record(&ek_path).unwrap();
    assert_eq!(rec.fingerprint_sha256, ek_hex);

    let cert = generate_ephemeral_maintenance_cert(&ek_hex, true).unwrap();
    let banner = format_maintenance_banner(&cert, None);
    assert!(banner.contains(&format!("TPM_EK_FINGERPRINT=sha256:{ek_hex}")));
    assert!(banner.contains(&format!(
        "MAINTENANCE_TLS_CERT_SHA256=sha256:{}",
        cert.cert_sha256
    )));
    assert!(banner.contains(&format!(
        "MAINTENANCE_ATTESTATION_FP=sha256:{}",
        cert.attestation_fp
    )));

    assert!(generate_ephemeral_maintenance_cert("short", true).is_err());
    std::fs::write(
        &ek_path,
        r#"{"schema_version":2,"algorithm":"x","fingerprint_sha256":"aa"}"#,
    )
    .unwrap();
    assert!(load_tpm_ek_record(&ek_path).is_err());
}

#[tokio::test]
async fn maintenance_mode_restricts_rpcs_and_transitions_to_mandatory_mtls() {
    let dir = tempdir().unwrap();
    let (ca_p, srv_c, srv_k, op_c, op_k) = write_test_spiffe_pki(dir.path());
    let ek_hex = "be".repeat(32);
    let ek_path = dir.path().join("tpm-ek.json");
    std::fs::write(
        &ek_path,
        serde_json::json!({
            "schema_version": 1,
            "algorithm": "ecc_nist_p256",
            "fingerprint_sha256": ek_hex,
        })
        .to_string(),
    )
    .unwrap();
    let marker = dir.path().join("maintenance.mode");
    std::fs::write(&marker, r#"{"mode":"day0_maintenance"}"#).unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let wal_path = state_dir.join("tecus/oquenad.jsonl");

    let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let args = OquenadArgs::try_parse_from([
        "oquenad",
        "--listen",
        &addr.to_string(),
        "--ca-cert",
        ca_p.to_str().unwrap(),
        "--server-cert",
        srv_c.to_str().unwrap(),
        "--server-key",
        srv_k.to_str().unwrap(),
        "--wal-path",
        wal_path.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--node-id",
        "maint-node-01",
        "--trust-domain",
        "ibitus.internal",
        "--allow-maintenance-mode",
        "--maintenance-marker",
        marker.to_str().unwrap(),
        "--tpm-ek-path",
        ek_path.to_str().unwrap(),
    ])
    .unwrap();

    // Test isolated MaintenanceNodeService + transition via run_cli_with_shutdown_and_interval.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        run_cli_with_shutdown_and_interval(
            args,
            async move {
                let _ = stop_rx.await;
            },
            Duration::from_millis(200),
        )
        .await
    });

    let endpoint = GatewayEndpoint::parse(&format!("https://{addr}")).unwrap();
    let timeouts = TransportTimeouts::default();

    // Wait for TCP listener to accept TLS handshake and fetch leaf DER (via test-only verifier).
    let leaf_der = loop {
        #[derive(Debug)]
        struct CaptureVerifier(Arc<std::sync::Mutex<Vec<u8>>>, Arc<CryptoProvider>);
        impl ServerCertVerifier for CaptureVerifier {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _i: &[CertificateDer<'_>],
                _s: &ServerName<'_>,
                _o: &[u8],
                _n: UnixTime,
            ) -> Result<ServerCertVerified, RustlsError> {
                *self.0.lock().unwrap() = end_entity.as_ref().to_vec();
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _m: &[u8],
                _c: &CertificateDer<'_>,
                _d: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                Err(RustlsError::General("no".to_owned()))
            }
            fn verify_tls13_signature(
                &self,
                m: &[u8],
                c: &CertificateDer<'_>,
                d: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                verify_tls13_signature(m, c, d, &self.1.signature_verification_algorithms)
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.1.signature_verification_algorithms.supported_schemes()
            }
        }
        let slot = Arc::new(std::sync::Mutex::new(Vec::new()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CaptureVerifier(
                Arc::clone(&slot),
                provider,
            )))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        if let Ok(ch) =
            connect_mtls_channel(&endpoint, Arc::new(cfg), Some("localhost"), timeouts).await
        {
            let _ = NodeServiceClient::new(ch)
                .get_health(GetHealthRequest {})
                .await;
            let got = slot.lock().unwrap().clone();
            if !got.is_empty() {
                break got;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // Wrong EK pin fails closed.
    let bad_ek_ch = connect_mtls_channel(
        &endpoint,
        maint_client_tls(&leaf_der, &"00".repeat(32)),
        Some("localhost"),
        timeouts,
    )
    .await;
    assert!(bad_ek_ch.is_err());

    // Valid pin succeeds on GetNodeInfo & GetHealth, fails closed on restricted RPCs.
    let maint_ch = connect_mtls_channel(
        &endpoint,
        maint_client_tls(&leaf_der, &ek_hex),
        Some("localhost"),
        timeouts,
    )
    .await
    .unwrap();
    let mut node = NodeServiceClient::new(maint_ch.clone());
    let info = node
        .get_node_info(GetNodeInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.os_version, "maintenance-day0");
    assert!(node.get_health(GetHealthRequest {}).await.is_ok());
    assert!(
        node.list_system_cotes(ListSystemCotesRequest {})
            .await
            .is_err()
    );
    assert!(node.reboot(RebootRequest::default()).await.is_err());
    assert!(node.reset_node(ResetNodeRequest::default()).await.is_err());
    assert!(
        node.get_day0_seed_status(GetDay0SeedStatusRequest {})
            .await
            .is_err()
    );
    assert!(
        PisasuServiceClient::new(maint_ch)
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .is_err()
    );

    let desired = NodeConfig {
        schema_version: 1,
        node_id: "maint-node-01".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sysctls: Vec::new(),
        ..NodeConfig::default()
    };

    // dry_run apply leaves Maintenance Mode active, and diff_node_config works as read-only preview.
    let pre_diff = node
        .diff_node_config(DiffNodeConfigRequest {
            desired: Some(desired.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(pre_diff.drifts.is_empty());
    let dry = node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(desired.clone()),
            dry_run: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!dry.applied);
    assert!(marker.exists());

    // Real apply persists node-config.json + provisioned.json, removes marker, triggers transition.
    let _ = node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(desired.clone()),
            dry_run: false,
        })
        .await
        .unwrap();

    // Wait for Phase 2 mandatory PQ-mTLS listener on the exact same TCP address.
    let materials = MtlsClientMaterials::from_pem_files(&ca_p, &op_c, &op_k).unwrap();
    let expected = expected_oquenad_spiffe("ibitus.internal").unwrap();
    let mtls_tls = build_mtls_client_config(&materials, &expected).unwrap();
    let mut ready_ch = None;
    for _ in 0..80 {
        if let Ok(ch) = connect_mtls_channel(
            &endpoint,
            Arc::clone(&mtls_tls),
            Some("localhost"),
            timeouts,
        )
        .await
            && NodeServiceClient::new(ch.clone())
                .get_node_info(GetNodeInfoRequest {})
                .await
                .is_ok()
        {
            ready_ch = Some(ch);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mtls_ch = ready_ch.expect("oquenad did not transition to mandatory PQ-mTLS");
    assert!(!marker.exists());
    assert!(state_dir.join("oquenad/provisioned.json").is_file());
    assert!(state_dir.join("oquenad/node-config.json").is_file());

    // Old maintenance client without client cert is rejected after transition.
    assert!(
        connect_mtls_channel(
            &endpoint,
            maint_client_tls(&leaf_der, &ek_hex),
            Some("localhost"),
            timeouts,
        )
        .await
        .is_err()
    );

    // Normal PQ-mTLS operator sees provisioned node with zero drift.
    let mut mtls_node = NodeServiceClient::new(mtls_ch);
    let post_info = mtls_node
        .get_node_info(GetNodeInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_ne!(post_info.os_version, "maintenance-day0");
    let diff = mtls_node
        .diff_node_config(DiffNodeConfigRequest {
            desired: Some(desired),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(diff.drifts.is_empty());

    let _ = stop_tx.send(());
    srv_task.await.unwrap().unwrap();
}
