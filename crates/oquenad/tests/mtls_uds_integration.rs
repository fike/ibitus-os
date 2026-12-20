// SPDX-License-Identifier: Apache-2.0
//! End-to-end mTLS + Cedar PEP + hot TLS reload tests for `oquenad` over UDS and TCP.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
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
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)
        .unwrap();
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

    // Phase-1-deferred streaming update endpoints return Unimplemented after Cedar passes.
    assert_eq!(
        pisasu_op
            .stage_update(StageUpdateRequest::default())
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
