// SPDX-License-Identifier: Apache-2.0
//! End-to-end mTLS + Cedar PEP + hot TLS reload tests for `oquenad` over UDS and TCP.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use arond::clock::FixedClockProbe;
use arond::svid::{
    RenewedSvidBundle, SvidAuthority, SvidError, SvidRotator, SvidRotatorConfig,
    atomic_write_file_nofollow, inspect_leaf_validity,
};
use clap::Parser as _;
use hyper_util::rt::TokioIo;
use oquenad::cli::{OquenadArgs, run_cli_with_shutdown};
use oquenad::{
    NodeState, ReloadableCertResolver, build_mtls_server_config,
    build_mtls_server_config_reloadable, serve_tcp, serve_uds,
};
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::{
    CommitUpdateRequest, ConfirmBootHealthRequest, GetHealthRequest, GetNodeInfoRequest,
    GetSagaStatusRequest, GetSlotStatusRequest, ListSystemCotesRequest, RebootRequest,
    RollbackUpdateRequest, ShutdownRequest, StageUpdateRequest,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio_rustls::TlsConnector;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

struct TestPki {
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: Vec<u8>,
}

impl TestPki {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "IbitusOS Ephemeral Test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        Self {
            ca_key,
            ca_params,
            ca_pem: ca_cert.pem().into_bytes(),
        }
    }

    fn issue_server(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().unwrap()));
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }

    fn issue_client(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    }
}

fn build_client_tls(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Arc<ClientConfig> {
    oquenad::install_crypto_provider();
    let mut root_store = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        root_store.add(cert.unwrap()).unwrap();
    }
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

async fn connect_uds_mtls(uds_path: PathBuf, client_tls: Arc<ClientConfig>) -> Channel {
    let connector = TlsConnector::from(client_tls);
    Endpoint::from_shared("https://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            let path = uds_path.clone();
            let connector = connector.clone();
            async move {
                let raw = UnixStream::connect(&path).await?;
                let sni = ServerName::try_from("localhost").unwrap().to_owned();
                let tls = connector.connect(sni, raw).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .expect("UDS mTLS connect succeeds")
}

async fn connect_tcp_mtls(addr: SocketAddr, client_tls: Arc<ClientConfig>) -> Channel {
    let connector = TlsConnector::from(client_tls);
    Endpoint::from_shared("https://localhost")
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            let connector = connector.clone();
            async move {
                let raw = TcpStream::connect(addr).await?;
                let sni = ServerName::try_from("localhost").unwrap().to_owned();
                let tls = connector.connect(sni, raw).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .expect("TCP mTLS connect succeeds")
}

fn setup_state() -> (Arc<NodeState>, tempfile::TempDir) {
    let sysroot = tempdir().unwrap();
    std::fs::create_dir_all(sysroot.path().join("proc")).unwrap();
    std::fs::write(
        sysroot.path().join("proc/mounts"),
        "/dev/dm-0 / erofs ro,relatime 0 0\n",
    )
    .unwrap();
    std::fs::create_dir_all(sysroot.path().join("sys/block/dm-0/dm")).unwrap();
    std::fs::write(sysroot.path().join("sys/block/dm-0/ro"), "1\n").unwrap();
    std::fs::write(
        sysroot.path().join("sys/block/dm-0/dm/uuid"),
        "CRYPT-VERITY-test\n",
    )
    .unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let runner = SagaRunner::new(store);
    let state = Arc::new(
        NodeState::new("node-test-01", "ibitus.internal", runner)
            .unwrap()
            .with_sysroot(sysroot.path()),
    );
    (state, sysroot)
}

#[tokio::test]
async fn uds_and_tcp_enforce_mtls_and_cedar_rbac() {
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/oquenad");
    let (op_cert, op_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");
    let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/bob");
    let (stranger_cert, stranger_key) =
        pki.issue_client("spiffe://ibitus.internal/workload/unprivileged");

    let (tls_cfg, _resolver) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let (state, _sysroot) = setup_state();

    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("oquenad.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let uds_handle = serve_uds(uds_listener, tls_cfg.clone(), state.clone());

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_handle = serve_tcp(tcp_listener, tls_cfg, state).unwrap();
    let tcp_addr = tcp_handle.local_addr().unwrap();

    // 1. Plaintext non-TLS probe on UDS and TCP must be rejected.
    let mut raw_uds = UnixStream::connect(&uds_path).await.unwrap();
    raw_uds.write_all(b"PRI * HTTP/2.0\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 64];
    let n = raw_uds.read(&mut buf).await.unwrap_or(0);
    assert!(n == 0 || !buf[..n].starts_with(b"HTTP/2"));

    let mut raw_tcp = TcpStream::connect(tcp_addr).await.unwrap();
    raw_tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let n_tcp = raw_tcp.read(&mut buf).await.unwrap_or(0);
    assert!(n_tcp == 0 || !buf[..n_tcp].starts_with(b"HTTP/1.1 200"));

    // 2. Operator succeeds across NodeService and PisasuService on UDS.
    let op_tls = build_client_tls(&pki.ca_pem, &op_cert, &op_key);
    let op_chan = connect_uds_mtls(uds_path.clone(), op_tls.clone()).await;
    let mut node_op = NodeServiceClient::new(op_chan.clone());
    let info = node_op
        .get_node_info(GetNodeInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.node_id, "node-test-01");

    let health = node_op
        .get_health(GetHealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(health.dm_verity_enforced);
    assert!(!health.clock_synchronized);
    assert_eq!(
        health.overall.unwrap().state,
        quatiara::v0::HealthState::Degraded as i32
    );

    let cotes = node_op
        .list_system_cotes(ListSystemCotesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cotes.system_cotes.len(), 6);

    let mut pisasu_op = PisasuServiceClient::new(op_chan);
    let slot_before = pisasu_op
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!slot_before.boot_confirmed);
    assert_eq!(slot_before.slots.len(), 2);
    let confirm = pisasu_op
        .confirm_boot_health(ConfirmBootHealthRequest {
            notes: "poc1 gate".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(confirm.confirmed);
    let saga = pisasu_op
        .get_saga_status(GetSagaStatusRequest {
            saga_id: confirm.saga_id,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(saga.state, "completed");
    assert_eq!(saga.completed_steps, vec!["mark_slot_boot_confirmed"]);
    let slot_after = pisasu_op
        .get_slot_status(GetSlotStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(slot_after.boot_confirmed);

    // Phase-1-deferred streaming update endpoints return Unimplemented after Cedar and input validation pass.
    assert_eq!(
        pisasu_op
            .stage_update(StageUpdateRequest {
                tuf_target: "https://updates.ibitus.internal/v0.3.0/manifest.json".to_owned(),
                expected_verity_root_hash: String::new(),
                dry_run: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        pisasu_op
            .commit_update(CommitUpdateRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        pisasu_op
            .commit_update(CommitUpdateRequest {
                saga_id: String::new(),
                reboot_immediately: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        pisasu_op
            .rollback_update(RollbackUpdateRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );

    // Updater role can invoke non-rebooting CommitUpdate but is denied reboot_immediately: true.
    let (upd_cert, upd_key) = pki.issue_client("spiffe://ibitus.internal/role/updater/ci-bot");
    let upd_tls = build_client_tls(&pki.ca_pem, &upd_cert, &upd_key);
    let upd_chan = connect_tcp_mtls(tcp_addr, upd_tls).await;
    let mut pisasu_upd = PisasuServiceClient::new(upd_chan);
    assert_eq!(
        pisasu_upd
            .commit_update(CommitUpdateRequest {
                saga_id: String::new(),
                reboot_immediately: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        pisasu_upd
            .commit_update(CommitUpdateRequest {
                saga_id: String::new(),
                reboot_immediately: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        node_op
            .shutdown(ShutdownRequest {
                reason: "planned".to_owned(),
                force: false
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // 3. Cross-trust-domain operator is denied despite valid CA signature and operator path (A2.1 fix).
    let (fed_cert, fed_key) =
        pki.issue_client("spiffe://evil-tenant.attacker/role/operator/mallory");
    let fed_tls = build_client_tls(&pki.ca_pem, &fed_cert, &fed_key);
    let fed_chan = connect_tcp_mtls(tcp_addr, fed_tls).await;
    let mut node_fed = NodeServiceClient::new(fed_chan);
    assert_eq!(
        node_fed
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        node_fed
            .reboot(RebootRequest {
                reason: "xdomain".to_owned(),
                force: false
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Stalled Slowloris handshake must not starve legitimate mTLS handshakes.
    let mut slow_tcp = TcpStream::connect(tcp_addr).await.unwrap();
    slow_tcp.write_all(b"\x16\x03\x01").await.unwrap();
    let healthy_chan = connect_tcp_mtls(tcp_addr, op_tls).await;
    assert!(
        NodeServiceClient::new(healthy_chan)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .is_ok()
    );
    drop(slow_tcp);

    // Cotis target canonicalization normalizes slashes/case/ipisd/reserved/host-root aliases.
    for (raw, exp_sys, exp_root) in [
        ("ipisd", true, false),
        ("AROND", true, false),
        ("HOST", false, true),
        ("host/", false, true),
        ("//host", false, true),
        ("/", false, true),
        ("init.scope", false, true),
        ("system", false, true),
        ("workloads", false, true),
        ("ntpd-rs", true, false),
        ("root", false, true),
        ("admin", false, true),
    ] {
        match oquenad::gateway::canonicalize_cotis_target(raw, "ibitus.internal") {
            quatiara::policy::TargetResource::Cotis {
                is_system_cotis,
                is_host_root,
                ..
            } => {
                assert_eq!(
                    (is_system_cotis, is_host_root),
                    (exp_sys, exp_root),
                    "{raw}"
                );
            }
            other => panic!("unexpected target for {raw}: {other:?}"),
        }
    }

    // 3. Auditor succeeds on read operations over TCP, but receives PermissionDenied on mutations.
    let aud_tls = build_client_tls(&pki.ca_pem, &aud_cert, &aud_key);
    let aud_chan = connect_tcp_mtls(tcp_addr, aud_tls).await;
    let mut node_aud = NodeServiceClient::new(aud_chan.clone());
    assert!(node_aud.get_node_info(GetNodeInfoRequest {}).await.is_ok());
    let reboot_err = node_aud
        .reboot(RebootRequest {
            reason: "unauthorized".to_owned(),
            force: false,
        })
        .await
        .unwrap_err();
    assert_eq!(reboot_err.code(), Code::PermissionDenied);

    let mut pisasu_aud = PisasuServiceClient::new(aud_chan);
    assert!(
        pisasu_aud
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .is_ok()
    );
    let confirm_err = pisasu_aud
        .confirm_boot_health(ConfirmBootHealthRequest {
            notes: "nope".to_owned(),
        })
        .await
        .unwrap_err();
    assert_eq!(confirm_err.code(), Code::PermissionDenied);

    // 4. Stranger (no role) gets PermissionDenied everywhere (default-deny).
    let stranger_tls = build_client_tls(&pki.ca_pem, &stranger_cert, &stranger_key);
    let stranger_chan = connect_uds_mtls(uds_path, stranger_tls).await;
    let mut node_stranger = NodeServiceClient::new(stranger_chan);
    let err = node_stranger
        .get_node_info(GetNodeInfoRequest {})
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    uds_handle.shutdown().await.unwrap();
    tcp_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn survives_100_consecutive_hot_tls_rotations_with_zero_failed_handshakes() {
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/oquenad");
    let (op_cert, op_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");

    let (tls_cfg, resolver): (Arc<_>, Arc<ReloadableCertResolver>) =
        build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let (state, _sysroot) = setup_state();

    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("oquenad-rotate.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let handle = serve_uds(listener, tls_cfg, state);

    let op_tls = build_client_tls(&pki.ca_pem, &op_cert, &op_key);

    for iter in 0..100u32 {
        let (next_cert, next_key) = pki.issue_server("spiffe://ibitus.internal/system/oquenad");
        resolver.reload_pem(&next_cert, &next_key).unwrap();

        let chan = connect_uds_mtls(uds_path.clone(), op_tls.clone()).await;
        let mut client = NodeServiceClient::new(chan);
        let resp = client
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap_or_else(|e| panic!("rotation iteration {iter} failed: {e}"))
            .into_inner();
        assert_eq!(resp.node_id, "node-test-01");
    }

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn hot_rotates_ca_trust_bundle_without_listener_restart() {
    let pki1 = TestPki::new();
    let pki2 = TestPki::new();
    let (srv_cert, srv_key) = pki1.issue_server("spiffe://ibitus.internal/system/oquenad");
    let (op1_cert, op1_key) = pki1.issue_client("spiffe://ibitus.internal/role/operator/alice");
    let (op2_cert, op2_key) = pki2.issue_client("spiffe://ibitus.internal/role/operator/bob");

    let (tls_cfg, handles) =
        build_mtls_server_config_reloadable(&pki1.ca_pem, &srv_cert, &srv_key, true).unwrap();
    let (state, _sysroot) = setup_state();

    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("oquenad-ca-rotate.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let handle = serve_uds(listener, tls_cfg, state);

    let op1_tls = build_client_tls(&pki1.ca_pem, &op1_cert, &op1_key);
    let op2_tls = build_client_tls(&pki1.ca_pem, &op2_cert, &op2_key);

    // Before reload: CA1 client succeeds, CA2 client fails (server sends TLS alert after Finished).
    let ch1 = connect_uds_mtls(uds_path.clone(), op1_tls.clone()).await;
    assert!(
        NodeServiceClient::new(ch1)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .is_ok()
    );
    let connector2 = TlsConnector::from(op2_tls.clone());
    let raw2 = UnixStream::connect(&uds_path).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let rejected2 = match connector2.connect(sni, raw2).await {
        Err(_) => true,
        Ok(mut stream) => {
            let mut buf = [0u8; 64];
            matches!(stream.read(&mut buf).await, Err(_) | Ok(0))
        }
    };
    assert!(rejected2, "CA2 client must be rejected before CA reload");

    // Reload CA trust bundle to CA2 (tickets are disabled so no session resumption bypass).
    handles.ca_verifier.reload_ca_pem(&pki2.ca_pem).unwrap();

    // After reload: CA2 client succeeds, CA1 client is rejected on a fresh handshake.
    let ch2 = connect_uds_mtls(uds_path.clone(), op2_tls).await;
    assert!(
        NodeServiceClient::new(ch2)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .is_ok()
    );
    let connector1 = TlsConnector::from(op1_tls);
    let raw1 = UnixStream::connect(&uds_path).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let rejected1 = match connector1.connect(sni, raw1).await {
        Err(_) => true,
        Ok(mut stream) => {
            let mut buf = [0u8; 64];
            matches!(stream.read(&mut buf).await, Err(_) | Ok(0))
        }
    };
    assert!(rejected1, "CA1 client must be rejected after CA reload");

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn live_svid_rotation_triggers_oquenad_auto_reload_without_dropped_rpcs() {
    struct RotatingCaAuthority {
        ca_key: KeyPair,
        ca_params: CertificateParams,
        ca_pem: Vec<u8>,
        now_secs: u64,
    }

    #[tonic::async_trait]
    impl SvidAuthority for RotatingCaAuthority {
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
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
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
            let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
            let epoch = rcgen::date_time_ymd(1970, 1, 1);
            params.not_before =
                epoch + std::time::Duration::from_secs(self.now_secs.saturating_sub(10));
            params.not_after = epoch + std::time::Duration::from_secs(self.now_secs + 7200);
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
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
                                    .push(SanType::URI((*uri).try_into().unwrap()));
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

    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/oquenad");
    let (op_cert, op_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");

    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("certs/ca.pem");
    let cert_path = dir.path().join("certs/server.pem");
    let key_path = dir.path().join("certs/server.key");
    let status_path = dir.path().join("run/arond-svid-status.json");
    atomic_write_file_nofollow(&ca_path, &pki.ca_pem, 0o644).unwrap();
    atomic_write_file_nofollow(&cert_path, &srv_cert, 0o644).unwrap();
    atomic_write_file_nofollow(&key_path, &srv_key, 0o600).unwrap();

    let uds_path = dir.path().join("run/oquenad-auto-reload.sock");
    let wal_path = dir.path().join("tecus/oquenad.jsonl");
    let args = OquenadArgs::try_parse_from([
        "oquenad",
        "--uds",
        uds_path.to_str().unwrap(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--server-cert",
        cert_path.to_str().unwrap(),
        "--server-key",
        key_path.to_str().unwrap(),
        "--wal-path",
        wal_path.to_str().unwrap(),
    ])
    .unwrap();

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        run_cli_with_shutdown(args, async move {
            let _ = stop_rx.await;
        })
        .await
    });

    for _ in 0..80 {
        if uds_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(uds_path.exists(), "oquenad UDS listener must come up");

    let op_tls = build_client_tls(&pki.ca_pem, &op_cert, &op_key);

    // Keep an active gRPC channel open across the entire live rotation.
    let active_chan = connect_uds_mtls(uds_path.clone(), op_tls.clone()).await;
    let mut active_client = NodeServiceClient::new(active_chan);
    assert_eq!(
        active_client
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap()
            .into_inner()
            .node_id,
        "ibitus-node-01"
    );

    // Helper to fetch the server leaf DER presented on a fresh TLS 1.3 handshake.
    let fetch_peer_leaf = |tls_cfg: Arc<ClientConfig>, path: PathBuf| async move {
        let connector = TlsConnector::from(tls_cfg);
        let raw = UnixStream::connect(&path).await.unwrap();
        let sni = ServerName::try_from("localhost").unwrap().to_owned();
        let tls = connector.connect(sni, raw).await.unwrap();
        tls.get_ref()
            .1
            .peer_certificates()
            .unwrap()
            .first()
            .unwrap()
            .as_ref()
            .to_vec()
    };

    let initial_leaf_der = fetch_peer_leaf(op_tls.clone(), uds_path.clone()).await;

    // Continuously run fresh mTLS handshakes + RPCs and active-channel RPCs during SVID rotation.
    let (first_handshake_tx, first_handshake_rx) = tokio::sync::oneshot::channel::<()>();
    let (probe_stop_tx, mut probe_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let probe_uds = uds_path.clone();
    let probe_tls = op_tls.clone();
    let probe_task = tokio::spawn(async move {
        let mut handshakes = 0u32;
        let mut first_tx = Some(first_handshake_tx);
        loop {
            let ch = connect_uds_mtls(probe_uds.clone(), probe_tls.clone()).await;
            let mut cli = NodeServiceClient::new(ch);
            let info = cli
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner();
            assert_eq!(info.node_id, "ibitus-node-01");
            handshakes += 1;
            if let Some(tx) = first_tx.take() {
                let _ = tx.send(());
            }
            tokio::select! {
                _ = &mut probe_stop_rx => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
        handshakes
    });

    // Perform live atomic rotation via arond::svid::SvidRotator.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let spiffe =
        quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let mut rot_cfg = SvidRotatorConfig::new(spiffe, &cert_path, &key_path, &ca_path, &status_path);
    rot_cfg.dns_names = vec!["localhost".to_owned()];
    let rotator = SvidRotator::new(
        rot_cfg,
        Arc::new(RotatingCaAuthority {
            ca_key: pki.ca_key,
            ca_params: pki.ca_params,
            ca_pem: pki.ca_pem.clone(),
            now_secs,
        }),
        Arc::new(FixedClockProbe {
            now: now_secs,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    rotator.rotate_once().await.unwrap();

    // Poll until oquenad's 1s TLS file watcher picks up the rotated leaf certificate.
    let mut observed_rotated_leaf = false;
    for _ in 0..30 {
        // Active RPC stream must remain healthy with zero dropped requests.
        assert_eq!(
            active_client
                .get_node_info(GetNodeInfoRequest {})
                .await
                .unwrap()
                .into_inner()
                .node_id,
            "ibitus-node-01"
        );
        let current_leaf_der = fetch_peer_leaf(op_tls.clone(), uds_path.clone()).await;
        if current_leaf_der != initial_leaf_der {
            observed_rotated_leaf = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(
        observed_rotated_leaf,
        "oquenad automatic TLS watcher must serve the rotated SVID leaf certificate"
    );

    tokio::time::timeout(std::time::Duration::from_secs(10), first_handshake_rx)
        .await
        .unwrap()
        .unwrap();
    let _ = probe_stop_tx.send(());
    let total_handshakes = probe_task.await.unwrap();
    assert!(total_handshakes > 0);

    let _ = stop_tx.send(());
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn rejects_tls_client_without_h2_alpn() {
    let pki = TestPki::new();
    let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/oquenad");
    let (op_cert, op_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");
    let (tls_cfg, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let (state, _sysroot) = setup_state();

    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("alpn.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let handle = serve_uds(listener, tls_cfg, state);

    // Client offers no h2 ALPN (empty alpn_protocols).
    let mut no_alpn = (*build_client_tls(&pki.ca_pem, &op_cert, &op_key)).clone();
    no_alpn.alpn_protocols.clear();
    let connector = TlsConnector::from(Arc::new(no_alpn));
    let raw = UnixStream::connect(&uds_path).await.unwrap();
    let sni = ServerName::try_from("localhost").unwrap().to_owned();
    let res = connector.connect(sni, raw).await;
    // Server either rejects during TLS handshake (NoApplicationProtocol) or immediately drops connection.
    match res {
        Err(_) => {}
        Ok(mut stream) => {
            stream.write_all(b"PRI * HTTP/2.0\r\n\r\n").await.ok();
            let mut buf = [0u8; 32];
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap_or(0);
            assert_eq!(n, 0, "server must close non-h2 ALPN TLS connections");
        }
    }

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn expired_svid_reenrolls_via_tpm_ak_and_hot_reloads_oquenad() {
    use arond::svid::{
        AcmeEndpoint, AcmeMtlsAuthority, AcmeTlsMaterials, ReenrollAwareAuthority,
        TpmReenrollAttestation, read_svid_status, verify_tpm_reenroll_attestation,
    };
    use arond::tpm::{DEFAULT_ATTESTATION_PCR_MASK, MockTpmDevice, TpmBackend};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use rustls::ServerConfig;
    use x509_parser::prelude::FromDer as _;

    struct CsrKey(Vec<u8>);
    impl rcgen::PublicKeyData for CsrKey {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }
    struct FailingMtlsAuthority;
    #[tonic::async_trait]
    impl SvidAuthority for FailingMtlsAuthority {
        async fn renew_svid(
            &self,
            _csr_der: &[u8],
            _node_spiffe: &quatiara::spiffe::SpiffeId,
            _current_cert_pem: Option<&[u8]>,
        ) -> Result<RenewedSvidBundle, SvidError> {
            Err(SvidError::Authority(
                "expired client mTLS cert rejected".to_owned(),
            ))
        }
    }

    let pki = TestPki::new();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);

    let sign_server_window = |nb: u64, na: u64, dns: &str, spiffe: &str| {
        let issuer = Issuer::from_params(&pki.ca_params, &pki.ca_key);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![dns.to_owned()]).unwrap();
        params.not_before = epoch + std::time::Duration::from_secs(nb);
        params.not_after = epoch + std::time::Duration::from_secs(na);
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
            .push(SanType::URI(spiffe.try_into().unwrap()));
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
    };

    // Issue a short-lived server SVID that expires in ~2 seconds.
    let (short_cert, short_key) = sign_server_window(
        now_secs.saturating_sub(60),
        now_secs + 2,
        "localhost",
        "spiffe://ibitus.internal/system/oquenad",
    );
    let (ca_srv_cert, ca_srv_key) = sign_server_window(
        now_secs.saturating_sub(60),
        now_secs + 3600,
        "localhost",
        "spiffe://ibitus.internal/authority/ca",
    );
    let (op_cert, op_key) = pki.issue_client("spiffe://ibitus.internal/role/operator/alice");

    let dir = tempdir().unwrap();
    let ca_path = dir.path().join("certs/ca.pem");
    let cert_path = dir.path().join("certs/server.pem");
    let key_path = dir.path().join("certs/server.key");
    let status_path = dir.path().join("run/arond-svid-status.json");
    atomic_write_file_nofollow(&ca_path, &pki.ca_pem, 0o644).unwrap();
    atomic_write_file_nofollow(&cert_path, &short_cert, 0o644).unwrap();
    atomic_write_file_nofollow(&key_path, &short_key, 0o600).unwrap();

    let uds_path = dir.path().join("run/oquenad-expired.sock");
    let wal_path = dir.path().join("tecus/oquenad.jsonl");
    let args = OquenadArgs::try_parse_from([
        "oquenad",
        "--uds",
        uds_path.to_str().unwrap(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--server-cert",
        cert_path.to_str().unwrap(),
        "--server-key",
        key_path.to_str().unwrap(),
        "--wal-path",
        wal_path.to_str().unwrap(),
    ])
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        run_cli_with_shutdown(args, async move {
            let _ = stop_rx.await;
        })
        .await
    });
    for _ in 0..80 {
        if uds_path.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(uds_path.exists());

    let op_tls = build_client_tls(&pki.ca_pem, &op_cert, &op_key);
    let initial_chan = connect_uds_mtls(uds_path.clone(), op_tls.clone()).await;
    assert_eq!(
        NodeServiceClient::new(initial_chan)
            .get_node_info(GetNodeInfoRequest {})
            .await
            .unwrap()
            .into_inner()
            .node_id,
        "ibitus-node-01"
    );

    let fetch_leaf = |tls_cfg: Arc<ClientConfig>, path: PathBuf| async move {
        let connector = TlsConnector::from(tls_cfg);
        let raw = UnixStream::connect(&path).await?;
        let sni = ServerName::try_from("localhost").unwrap().to_owned();
        let tls = connector.connect(sni, raw).await?;
        Ok::<Vec<u8>, std::io::Error>(
            tls.get_ref()
                .1
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref()
                .to_vec(),
        )
    };
    let initial_leaf = fetch_leaf(op_tls.clone(), uds_path.clone()).await.unwrap();

    // Wait past leaf notAfter and confirm fresh mTLS handshakes fail closed.
    tokio::time::sleep(std::time::Duration::from_millis(3200)).await;
    assert!(
        fetch_leaf(op_tls.clone(), uds_path.clone()).await.is_err(),
        "expired oquenad SVID must be rejected by mTLS client"
    );

    // Start PQ-TLS 1.3 server-auth-only re-enrollment server verifying TPM-AK attestation.
    let tpm: Arc<dyn TpmBackend> = Arc::new(MockTpmDevice::healthy());
    let probe_nonce = aws_lc_rs::rand::generate::<[u8; 32]>(&aws_lc_rs::rand::SystemRandom::new())
        .unwrap()
        .expose();
    let expected_ak = tpm
        .generate_quote(&probe_nonce, DEFAULT_ATTESTATION_PCR_MASK)
        .unwrap()
        .ak_key_id;
    let ca_srv_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&ca_srv_cert)
        .map(Result::unwrap)
        .collect();
    let ca_srv_priv = PrivateKeyDer::from_pem_slice(&ca_srv_key).unwrap();
    let reenroll_tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(ca_srv_certs, ca_srv_priv)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(reenroll_tls));
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let ca_pem_srv = pki.ca_pem.clone();
    let ca_key_pem = pki.ca_key.serialize_pem();
    let ca_params_srv = pki.ca_params.clone();
    let reenroll_task = tokio::spawn(async move {
        for _ in 0..3 {
            let Ok((raw, _)) = tcp_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let ca_pem_c = ca_pem_srv.clone();
            let ca_key_c = ca_key_pem.clone();
            let ca_params_c = ca_params_srv.clone();
            let ak_pin = expected_ak.clone();
            tokio::spawn(async move {
                let mut tls = acc.accept(raw).await.unwrap();
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                let hdr_end = loop {
                    let n = tls.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hs = std::str::from_utf8(&buf[..pos]).unwrap();
                        let cl: usize = hs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= pos + 4 + cl {
                            break pos;
                        }
                    }
                };
                let hs = std::str::from_utf8(&buf[..hdr_end]).unwrap();
                let mut parts = hs.lines().next().unwrap().split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();
                if method == "GET" && path == "/acme/directory" {
                    let body = br#"{"newNonce":"/acme/new-nonce","reenroll":"/acme/reenroll"}"#;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(hdr.as_bytes()).await;
                    let _ = tls.write_all(body).await;
                } else if method == "HEAD" && path == "/acme/new-nonce" {
                    let _ = tls
                        .write_all(b"HTTP/1.1 204 No Content\r\nReplay-Nonce: e2e-nonce-7\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "POST" && path == "/acme/reenroll" {
                    let req: serde_json::Value =
                        serde_json::from_slice(&buf[hdr_end + 4..total]).unwrap();
                    let csr_der = STANDARD
                        .decode(req["csr_der_b64"].as_str().unwrap())
                        .unwrap();
                    let proof: TpmReenrollAttestation =
                        serde_json::from_value(req["tpm_attestation"].clone()).unwrap();
                    verify_tpm_reenroll_attestation(
                        &proof,
                        "e2e-nonce-7",
                        &csr_der,
                        DEFAULT_ATTESTATION_PCR_MASK,
                        Some(&[ak_pin]),
                    )
                    .unwrap();
                    let (_, csr) =
                        x509_parser::certification_request::X509CertificationRequest::from_der(
                            &csr_der,
                        )
                        .unwrap();
                    let raw_pub = csr
                        .certification_request_info
                        .subject_pki
                        .subject_public_key
                        .data
                        .as_ref()
                        .to_vec();
                    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
                    let t_now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    params.not_before = epoch + std::time::Duration::from_secs(t_now - 10);
                    params.not_after = epoch + std::time::Duration::from_secs(t_now + 3600);
                    params.key_usages = vec![
                        KeyUsagePurpose::DigitalSignature,
                        KeyUsagePurpose::KeyEncipherment,
                    ];
                    params.extended_key_usages = vec![
                        ExtendedKeyUsagePurpose::ServerAuth,
                        ExtendedKeyUsagePurpose::ClientAuth,
                    ];
                    for ext in csr.requested_extensions().into_iter().flatten() {
                        if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(
                            san,
                        ) = ext
                        {
                            for gn in &san.general_names {
                                if let x509_parser::extensions::GeneralName::URI(uri) = gn {
                                    params
                                        .subject_alt_names
                                        .push(SanType::URI((*uri).try_into().unwrap()));
                                }
                            }
                        }
                    }
                    let ca_kp = KeyPair::from_pem(&ca_key_c).unwrap();
                    let issuer = Issuer::from_params(&ca_params_c, &ca_kp);
                    let cert = params.signed_by(&CsrKey(raw_pub), &issuer).unwrap();
                    let resp_body = serde_json::to_vec(&serde_json::json!({
                        "cert_pem": cert.pem(),
                        "ca_pem": String::from_utf8(ca_pem_c).unwrap(),
                    }))
                    .unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = tls.write_all(hdr.as_bytes()).await;
                    let _ = tls.write_all(&resp_body).await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let after_expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let spiffe =
        quatiara::spiffe::SpiffeId::parse("spiffe://ibitus.internal/system/oquenad").unwrap();
    let reenroll_auth = Arc::new(
        AcmeMtlsAuthority::new(
            AcmeEndpoint::parse(&format!("https://localhost:{}/acme", tcp_addr.port())).unwrap(),
            Some(AcmeTlsMaterials::ServerAuthOnlyPath {
                ca_path: ca_path.clone(),
            }),
        )
        .unwrap()
        .with_tpm_reenroll_backend(tpm, DEFAULT_ATTESTATION_PCR_MASK),
    );
    let authority = Arc::new(ReenrollAwareAuthority::new(
        Arc::new(FailingMtlsAuthority),
        reenroll_auth,
        Arc::new(FixedClockProbe {
            now: after_expiry,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    ));
    let mut rot_cfg = SvidRotatorConfig::new(spiffe, &cert_path, &key_path, &ca_path, &status_path);
    rot_cfg.dns_names = vec!["localhost".to_owned()];
    let rotator = SvidRotator::new(
        rot_cfg,
        authority,
        Arc::new(FixedClockProbe {
            now: after_expiry,
            offset_micros: 0,
            max_micros: 500_000,
        }),
    );
    rotator.maybe_rotate().await.unwrap().unwrap();
    assert_eq!(read_svid_status(&status_path).unwrap().renewal_error, None);

    // Wait for oquenad's automatic 1s TLS watcher to pick up the recovered SVID.
    let mut recovered = false;
    for _ in 0..30 {
        if let Ok(leaf) = fetch_leaf(op_tls.clone(), uds_path.clone()).await
            && leaf != initial_leaf
        {
            let ch = connect_uds_mtls(uds_path.clone(), op_tls.clone()).await;
            assert_eq!(
                NodeServiceClient::new(ch)
                    .get_node_info(GetNodeInfoRequest {})
                    .await
                    .unwrap()
                    .into_inner()
                    .node_id,
                "ibitus-node-01"
            );
            recovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(
        recovered,
        "oquenad must recover and hot-reload after expired SVID re-enrollment"
    );

    reenroll_task.abort();
    let _ = stop_tx.send(());
    srv_task.await.unwrap().unwrap();
}
