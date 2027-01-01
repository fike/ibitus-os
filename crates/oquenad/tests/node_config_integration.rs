// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `NodeConfig` reconciliation, `SignedPolicyBundle` + `BreakGlassOverride`,
//! crash recovery, and `OquenadCotisService::open_debug_session` gateway enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hyper_util::rt::TokioIo;
use ibitus_cotis_rt::{PeerAuthPolicy, now_unix_ms, serve_router_with_shutdown};
use oquenad::{
    BackendEndpoints, BreakGlassSigningInput, NodeState, PolicyTrustAnchors, TelemetryMode,
    build_mtls_server_config, canonical_break_glass_signing_message,
    canonical_policy_bundle_signing_message, serve_tcp,
};
use pisasud::state::PisasuState;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisan_service_server::{PisanService, PisanServiceServer};
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, ApplyNodeConfigRequest, AttachDebugCotisRequest,
    AttachDebugCotisResponse, BreakGlassApproval, ConfigureInterfaceRequest,
    ConfigureInterfaceResponse, ConfigureWireGuardPeerRequest, ConfigureWireGuardPeerResponse,
    DebugSessionInput, DebugSessionOutput, DebugSessionResize, DiffNodeConfigRequest,
    FreeCotisRequest, FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GetCotisRequest,
    GetCotisResponse, GetDatapathStatsRequest, GetDatapathStatsResponse, GetMeshStatusRequest,
    GetMeshStatusResponse, HotplugResourcesRequest, HotplugResourcesResponse,
    InstallPolicyBundleRequest, ListCotesRequest, ListCotesResponse, ListInterfacesRequest,
    ListInterfacesResponse, NetworkInterface, NodeConfig, NodeConfigInterface, NodeConfigVolume,
    NodeConfigWireGuardPeer, RemoveWireGuardPeerRequest, RemoveWireGuardPeerResponse,
    RestoreCotisRequest, RestoreCotisResponse, SignedPolicyBundle, SnapshotCotisRequest,
    SnapshotCotisResponse, SpiffeId as ProtoSpiffeId, StartCotisRequest, StartCotisResponse,
    StopCotisRequest, StopCotisResponse, SysctlEntry, ThawCotisRequest, ThawCotisResponse,
    debug_session_input, debug_session_output,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use tecus::{
    InMemorySagaStore, JsonlSagaStore, SagaEvent, SagaEventKind, SagaId, SagaRunner, SagaStore,
};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsConnector;
use tokio_stream::Stream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};
use tower::service_fn;

struct TestPki {
    ca_key: KeyPair,
    ca_params: CertificateParams,
    ca_pem: Vec<u8>,
}

impl TestPki {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let ca_key = KeyPair::generate()?;
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "nodeconfig-test-ca");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key)?;
        Ok(Self {
            ca_key,
            ca_params,
            ca_pem: ca_cert.pem().into_bytes(),
        })
    }

    fn issue_server(
        &self,
        spiffe_uri: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into()?));
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into()?));
        let cert = params.signed_by(&key, &issuer)?;
        Ok((cert.pem().into_bytes(), key.serialize_pem().into_bytes()))
    }

    fn issue_client(
        &self,
        spiffe_uri: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into()?));
        let cert = params.signed_by(&key, &issuer)?;
        Ok((cert.pem().into_bytes(), key.serialize_pem().into_bytes()))
    }
}

async fn connect_mtls(
    addr: String,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Channel, Box<dyn std::error::Error>> {
    oquenad::install_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(der?)?;
    }
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)?;
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = Arc::new(client_cfg);
    let connector = TlsConnector::from(cfg);

    let ch = Endpoint::from_shared(format!("https://{addr}"))?
        .connect_with_connector(service_fn(move |_| {
            let addr = addr.clone();
            let connector = connector.clone();
            async move {
                let raw = TcpStream::connect(&addr).await?;
                let server_name = ServerName::try_from("localhost".to_owned())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let tls = connector.connect(server_name, raw).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await?;
    Ok(ch)
}

type WgPeerTuple = (String, String, String, Vec<String>, u32);

#[derive(Default)]
struct MockPisanBackend {
    interfaces: Mutex<Vec<NetworkInterface>>,
    wg_peers: Mutex<Vec<WgPeerTuple>>,
}

#[derive(Clone)]
struct MockPisanSvc(Arc<MockPisanBackend>);

#[tonic::async_trait]
impl PisanService for MockPisanSvc {
    async fn list_interfaces(
        &self,
        _request: Request<ListInterfacesRequest>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        let interfaces = self
            .0
            .interfaces
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?
            .clone();
        Ok(Response::new(ListInterfacesResponse { interfaces }))
    }

    async fn configure_interface(
        &self,
        request: Request<ConfigureInterfaceRequest>,
    ) -> Result<Response<ConfigureInterfaceResponse>, Status> {
        let req = request.into_inner();
        let mut guard = self
            .0
            .interfaces
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let iface = guard
            .iter_mut()
            .find(|i| i.name == req.name)
            .ok_or_else(|| Status::not_found(format!("unknown interface {}", req.name)))?;
        if req.mtu != 0 {
            iface.mtu = req.mtu;
        }
        if !req.cidr_addrs.is_empty() {
            iface.cidr_addrs = req.cidr_addrs;
        }
        Ok(Response::new(ConfigureInterfaceResponse {
            interface: Some(iface.clone()),
        }))
    }

    async fn configure_wire_guard_peer(
        &self,
        request: Request<ConfigureWireGuardPeerRequest>,
    ) -> Result<Response<ConfigureWireGuardPeerResponse>, Status> {
        let req = request.into_inner();
        let mut guard = self
            .0
            .wg_peers
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        if let Some(existing) = guard
            .iter_mut()
            .find(|p| p.0 == req.interface_name && p.1 == req.peer_public_key_b64)
        {
            existing.2 = req.endpoint;
            existing.3 = req.allowed_ips;
            existing.4 = req.persistent_keepalive_secs;
        } else {
            guard.push((
                req.interface_name,
                req.peer_public_key_b64,
                req.endpoint,
                req.allowed_ips,
                req.persistent_keepalive_secs,
            ));
        }
        Ok(Response::new(ConfigureWireGuardPeerResponse {
            configured: true,
        }))
    }

    async fn remove_wire_guard_peer(
        &self,
        request: Request<RemoveWireGuardPeerRequest>,
    ) -> Result<Response<RemoveWireGuardPeerResponse>, Status> {
        let req = request.into_inner();
        let mut guard = self
            .0
            .wg_peers
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let before = guard.len();
        guard.retain(|p| !(p.0 == req.interface_name && p.1 == req.peer_public_key_b64));
        Ok(Response::new(RemoveWireGuardPeerResponse {
            removed: guard.len() < before,
        }))
    }

    async fn get_mesh_status(
        &self,
        _request: Request<GetMeshStatusRequest>,
    ) -> Result<Response<GetMeshStatusResponse>, Status> {
        Ok(Response::new(GetMeshStatusResponse::default()))
    }

    async fn get_datapath_stats(
        &self,
        _request: Request<GetDatapathStatsRequest>,
    ) -> Result<Response<GetDatapathStatsResponse>, Status> {
        Ok(Response::new(GetDatapathStatsResponse::default()))
    }
}

#[derive(Default)]
struct MockCotisBackend {
    stall_seconds: u64,
}

#[derive(Clone)]
struct MockCotisSvc(Arc<MockCotisBackend>);

type MockDebugStream =
    Pin<Box<dyn Stream<Item = Result<DebugSessionOutput, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl CotisService for MockCotisSvc {
    type OpenDebugSessionStream = MockDebugStream;
    type ExecCotisStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::ExecCotisOutput, Status>>;
    type AttachCotisStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::AttachCotisOutput, Status>>;
    type StreamCotisLogsStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::CotisLogEntry, Status>>;
    type PortForwardCotisStream = tokio_stream::wrappers::ReceiverStream<
        Result<quatiara::v0::PortForwardCotisOutput, Status>,
    >;

    async fn allocate_cotis(
        &self,
        _request: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn start_cotis(
        &self,
        _request: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn stop_cotis(
        &self,
        _request: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn freeze_cotis(
        &self,
        _request: Request<FreezeCotisRequest>,
    ) -> Result<Response<FreezeCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn thaw_cotis(
        &self,
        _request: Request<ThawCotisRequest>,
    ) -> Result<Response<ThawCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn free_cotis(
        &self,
        _request: Request<FreeCotisRequest>,
    ) -> Result<Response<FreeCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_cotis(
        &self,
        _request: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn list_cotes(
        &self,
        _request: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn snapshot_cotis(
        &self,
        _request: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn restore_cotis(
        &self,
        _request: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn hotplug_resources(
        &self,
        _request: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn attach_debug_cotis(
        &self,
        _request: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn exec_cotis(
        &self,
        _request: Request<Streaming<quatiara::v0::ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn attach_cotis(
        &self,
        _request: Request<Streaming<quatiara::v0::AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn stream_cotis_logs(
        &self,
        _request: Request<quatiara::v0::StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn port_forward_cotis(
        &self,
        _request: Request<Streaming<quatiara::v0::PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_cotis_stats(
        &self,
        _request: Request<quatiara::v0::GetCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::GetCotisStatsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn list_cotis_stats(
        &self,
        _request: Request<quatiara::v0::ListCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::ListCotisStatsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn open_debug_session(
        &self,
        request: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        let caller = request
            .metadata()
            .get("x-ibitus-attested-caller")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("missing x-ibitus-attested-caller header"))?
            .to_owned();
        if !caller.starts_with("spiffe://ibitus.internal/role/debugger/") {
            return Err(Status::permission_denied(format!(
                "unexpected attested caller '{caller}'"
            )));
        }
        let mut in_stream = request.into_inner();
        let stall = self.0.stall_seconds;
        let (tx, rx) = tokio::sync::mpsc::channel(32);

        tokio::spawn(async move {
            if let Ok(Some(first)) = in_stream.message().await
                && let Some(debug_session_input::Frame::Open(open)) = first.frame
            {
                let _ = tx
                    .send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::AuditEventId(format!(
                            "evt-{}",
                            open.debug_cotis_id
                        ))),
                    }))
                    .await;
                if stall > 0 {
                    tokio::time::sleep(Duration::from_secs(stall)).await;
                }
                while let Ok(Some(frame)) = in_stream.message().await {
                    match frame.frame {
                        Some(debug_session_input::Frame::Stdin(data)) => {
                            let _ = tx
                                .send(Ok(DebugSessionOutput {
                                    frame: Some(debug_session_output::Frame::Stdout(data)),
                                }))
                                .await;
                        }
                        Some(debug_session_input::Frame::Resize(r)) => {
                            let _ = tx
                                .send(Ok(DebugSessionOutput {
                                    frame: Some(debug_session_output::Frame::Stderr(
                                        format!("resized:{}x{}", r.cols, r.rows).into_bytes(),
                                    )),
                                }))
                                .await;
                        }
                        Some(debug_session_input::Frame::Close(true)) => break,
                        _ => {}
                    }
                }
                let _ = tx
                    .send(Ok(DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::ExitCode(0)),
                    }))
                    .await;
            }
        });

        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}

fn gen_ed25519_keypair() -> Result<(Ed25519KeyPair, [u8; 32]), Box<dyn std::error::Error>> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "ed25519 key generation failed")?;
    let kp =
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 pkcs8 parse failed")?;
    let raw: [u8; 32] = kp.public_key().as_ref().try_into()?;
    Ok((kp, raw))
}

fn sign_policy(
    key_id: &str,
    kp: &Ed25519KeyPair,
    node_id: &str,
    revision: u64,
    policy_cedar: &str,
    times: (u64, u64),
    requires_break_glass: bool,
) -> Result<SignedPolicyBundle, String> {
    let msg = canonical_policy_bundle_signing_message(
        "ibitus.internal",
        node_id,
        revision,
        policy_cedar,
        times.0,
        times.1,
        requires_break_glass,
    )?;
    Ok(SignedPolicyBundle {
        revision,
        policy_cedar: policy_cedar.to_owned(),
        signer_key_id: key_id.to_owned(),
        signature_algorithm: "ed25519".to_owned(),
        signature: kp.sign(&msg).as_ref().to_vec(),
        issued_unix_ms: times.0,
        expires_unix_ms: times.1,
        break_glass_approvals: Vec::new(),
    })
}

fn sign_bg_approval(
    bundle: &SignedPolicyBundle,
    node_id: &str,
    path: &str,
    key_id: &str,
    ticket_id: &str,
    approved_unix_ms: u64,
    kp: &Ed25519KeyPair,
) -> Result<BreakGlassApproval, String> {
    let trust_domain = "ibitus.internal";
    let full = format!("spiffe://{trust_domain}{path}");
    let msg = canonical_break_glass_signing_message(&BreakGlassSigningInput {
        trust_domain,
        node_id,
        revision: bundle.revision,
        policy_cedar: &bundle.policy_cedar,
        issued_unix_ms: bundle.issued_unix_ms,
        expires_unix_ms: bundle.expires_unix_ms,
        approver_spiffe: &full,
        key_id,
        ticket_id,
        approved_unix_ms,
    })?;
    Ok(BreakGlassApproval {
        approver: Some(ProtoSpiffeId {
            trust_domain: trust_domain.to_owned(),
            path: path.to_owned(),
        }),
        key_id: key_id.to_owned(),
        ticket_id: ticket_id.to_owned(),
        approved_unix_ms,
        signature: kp.sign(&msg).as_ref().to_vec(),
    })
}

#[tokio::test]
async fn diff_apply_dry_run_convergence_rollback_and_policy_hotswap_work_end_to_end() {
    let dir = tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    fs::create_dir_all(sysroot.join("proc/sys/net/ipv4")).unwrap();
    fs::write(sysroot.join("proc/sys/net/ipv4/ip_forward"), "0\n").unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Start pisasud StorageService with a pre-existing volume that must never be deleted on rollback.
    let pisasu_uds = dir.path().join("pisasud.sock");
    let mut pisasu_state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(
            JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
        )),
        "0.2.0",
        &"1".repeat(64),
    )
    .unwrap();
    pisasu_state.ota_config.slot_targets.esp_linux_dir = dir.path().join("esp/EFI/Linux");
    let pisasu_state = Arc::new(pisasu_state);
    pisasu_state.create_volume("vol-pre", 4096).unwrap();
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        pisasu_state.clone(),
        std::future::pending(),
    );

    // Start mock PisanService supporting RemoveWireGuardPeer.
    let pisan_uds = dir.path().join("pisand.sock");
    let mock_pisan = Arc::new(MockPisanBackend {
        interfaces: Mutex::new(vec![NetworkInterface {
            name: "eth0".to_owned(),
            ifindex: 2,
            up: true,
            mtu: 1500,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
        }]),
        wg_peers: Mutex::new(Vec::new()),
    });
    let pisan_router = ibitus_cotis_rt::grpc_server_builder("mock-pisand")
        .add_service(PisanServiceServer::new(MockPisanSvc(mock_pisan.clone())));
    let h_pisan = serve_router_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        PeerAuthPolicy::allow_current_uid(),
        pisan_router,
        std::future::pending(),
    );

    // PKI & policy trust anchors.
    let pki = TestPki::new().unwrap();
    let (srv_cert, srv_key) = pki
        .issue_server("spiffe://ibitus.internal/system/oquenad")
        .unwrap();
    let (op_cert, op_key) = pki
        .issue_client("spiffe://ibitus.internal/role/operator/alice")
        .unwrap();
    let (aud_cert, aud_key) = pki
        .issue_client("spiffe://ibitus.internal/role/auditor/bob")
        .unwrap();
    let (custom_cert, custom_key) = pki
        .issue_client("spiffe://ibitus.internal/role/netadmin/carol")
        .unwrap();

    let (kp_pol, pub_pol) = gen_ed25519_keypair().unwrap();
    let (kp_bg1, pub_bg1) = gen_ed25519_keypair().unwrap();
    let (kp_bg2, pub_bg2) = gen_ed25519_keypair().unwrap();
    let anchors = PolicyTrustAnchors::from_keyrings(
        BTreeMap::from([("pol-root".to_owned(), pub_pol)]),
        BTreeMap::from([
            (
                "op-alice".to_owned(),
                oquenad::BreakGlassApproverKey {
                    spiffe_id: quatiara::spiffe::SpiffeId::parse(
                        "spiffe://ibitus.internal/role/operator/alice",
                    )
                    .unwrap(),
                    public_key: pub_bg1,
                },
            ),
            (
                "op-bob".to_owned(),
                oquenad::BreakGlassApproverKey {
                    spiffe_id: quatiara::spiffe::SpiffeId::parse(
                        "spiffe://ibitus.internal/role/operator/bob",
                    )
                    .unwrap(),
                    public_key: pub_bg2,
                },
            ),
        ]),
    );

    let wal_path = state_dir.join("tecus/oquenad.jsonl");
    let audit_log = dir.path().join("audit.jsonl");

    let (tls_cfg, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-01",
            "ibitus.internal",
            SagaRunner::new(Arc::new(JsonlSagaStore::open(&wal_path).unwrap())),
            TelemetryMode::Live,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: Some(pisan_uds),
                audit_log: Some(audit_log.clone()),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_sysroot(&sysroot)
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors.clone()),
    );

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state.clone()).unwrap();
    let addr = h_gw.local_addr().unwrap().to_string();

    let op_ch = connect_mtls(addr.clone(), &pki.ca_pem, &op_cert, &op_key)
        .await
        .unwrap();
    let aud_ch = connect_mtls(addr.clone(), &pki.ca_pem, &aud_cert, &aud_key)
        .await
        .unwrap();
    let custom_ch = connect_mtls(addr, &pki.ca_pem, &custom_cert, &custom_key)
        .await
        .unwrap();

    let mut op_node = NodeServiceClient::new(op_ch);
    let mut aud_node = NodeServiceClient::new(aud_ch);
    let mut custom_node = NodeServiceClient::new(custom_ch);

    // Custom role denied before policy bundle installation.
    assert_eq!(
        custom_node
            .get_node_info(quatiara::v0::GetNodeInfoRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    // Auditor denied ApplyNodeConfig.
    assert_eq!(
        aud_node
            .apply_node_config(ApplyNodeConfigRequest {
                desired: None,
                dry_run: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let wg_peer_key = STANDARD.encode([0x42u8; 32]);
    let now = now_unix_ms();
    let extra_cedar = r#"
permit (
    principal,
    action == Ibitus::Action::"NodeRead",
    resource is Ibitus::Node
) when {
    principal.roles.contains("netadmin") && principal.trust_domain == resource.trust_domain
};
"#;
    let bundle_rev1 = sign_policy(
        "pol-root",
        &kp_pol,
        "node-01",
        1,
        extra_cedar,
        (now - 1_000, now + 600_000),
        false,
    )
    .unwrap();

    let desired = NodeConfig {
        schema_version: 1,
        node_id: "node-01".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sysctls: vec![SysctlEntry {
            key: "net.ipv4.ip_forward".to_owned(),
            value: "1".to_owned(),
        }],
        interfaces: vec![NodeConfigInterface {
            name: "eth0".to_owned(),
            mtu: 1400,
            cidr_addrs: vec!["10.0.2.15/24".to_owned()],
            vlan_id: 0,
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: vec![],
        }],
        wireguard_peers: vec![NodeConfigWireGuardPeer {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: wg_peer_key.clone(),
            endpoint: "198.51.100.10:51820".to_owned(),
            allowed_ips: vec!["10.99.0.0/16".to_owned()],
            persistent_keepalive_secs: 25,
        }],
        volumes: vec![NodeConfigVolume {
            volume_id: "vol-new".to_owned(),
            size_bytes: 8192,
        }],
        policy_bundle: Some(bundle_rev1),
    };

    // 1. DiffNodeConfig detects all 5 drifts.
    let diff1 = op_node
        .diff_node_config(DiffNodeConfigRequest {
            desired: Some(desired.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!diff1.in_sync);
    assert!(diff1.drifts.len() >= 5);

    // 2. ApplyNodeConfig dry_run mutates nothing.
    let dry = op_node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(desired.clone()),
            dry_run: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!dry.applied);
    assert!(dry.saga_id.is_empty());
    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/ipv4/ip_forward"))
            .unwrap()
            .trim(),
        "0"
    );

    // 3. ApplyNodeConfig mid-apply failure triggers reverse saga rollback!
    // Cause step 4 (reconcile_volumes) to fail by requesting a volume exceeding partition capacity.
    let mut failing_cfg = desired.clone();
    failing_cfg.volumes.push(NodeConfigVolume {
        volume_id: "vol-too-big".to_owned(),
        size_bytes: u64::MAX / 2,
    });
    let fail_err = op_node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(failing_cfg),
            dry_run: false,
        })
        .await
        .unwrap_err();
    assert_eq!(fail_err.code(), Code::FailedPrecondition);

    // Verify full reverse compensation: sysctl restored to 0, eth0 MTU restored to 1500,
    // WG peer removed, vol-new deleted while vol-pre remains intact, policy revision still 0!
    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/ipv4/ip_forward"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(mock_pisan.interfaces.lock().unwrap()[0].mtu, 1500);
    assert!(mock_pisan.wg_peers.lock().unwrap().is_empty());
    let vols_after_rb = pisasu_state.list_volumes().unwrap();
    assert_eq!(vols_after_rb.len(), 1);
    assert_eq!(vols_after_rb[0].volume_id, "vol-pre");
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 0);

    // 4. Valid ApplyNodeConfig converges all resources and hot-swaps Cedar policy!
    let applied = op_node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(desired.clone()),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(applied.applied);
    assert!(!applied.saga_id.is_empty());

    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/ipv4/ip_forward"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(mock_pisan.interfaces.lock().unwrap()[0].mtu, 1400);
    assert_eq!(mock_pisan.wg_peers.lock().unwrap().len(), 1);
    assert_eq!(pisasu_state.list_volumes().unwrap().len(), 2);
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 1);

    // Custom role "netadmin" is now authorized immediately without restart!
    assert!(
        custom_node
            .get_node_info(quatiara::v0::GetNodeInfoRequest {})
            .await
            .is_ok()
    );

    // Persisted files have strict 0600 permissions.
    let cfg_mode = fs::metadata(state_dir.join("oquenad/node-config.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let pol_mode = fs::metadata(state_dir.join("oquenad/policy-bundle.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(cfg_mode, 0o600);
    assert_eq!(pol_mode, 0o600);

    // Second DiffNodeConfig is now completely in sync!
    let diff2 = op_node
        .diff_node_config(DiffNodeConfigRequest {
            desired: Some(desired.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(diff2.in_sync, "unexpected drifts: {:?}", diff2.drifts);

    // 5. Removing WireGuard peer converges via RemoveWireGuardPeer.
    let mut no_wg_cfg = desired;
    no_wg_cfg.wireguard_peers.clear();
    no_wg_cfg.policy_bundle = None;
    let applied_rm = op_node
        .apply_node_config(ApplyNodeConfigRequest {
            desired: Some(no_wg_cfg),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(applied_rm.applied);
    assert!(mock_pisan.wg_peers.lock().unwrap().is_empty());

    // 6. InstallPolicyBundle with verified 2-of-N BreakGlassOverride succeeds, while forged/1-of-2
    //    and stripped break_glass_approvals fail, and allow-path audit + replay store are recorded.
    let mut bg_bundle = sign_policy(
        "pol-root",
        &kp_pol,
        "node-01",
        2,
        extra_cedar,
        (now - 5_000, now + 300_000),
        true,
    )
    .unwrap();
    let a1 = sign_bg_approval(
        &bg_bundle,
        "node-01",
        "/role/operator/alice",
        "op-alice",
        "INC-777",
        now - 1_000,
        &kp_bg1,
    )
    .unwrap();
    let a2 = sign_bg_approval(
        &bg_bundle,
        "node-01",
        "/role/operator/bob",
        "op-bob",
        "INC-777",
        now - 1_000,
        &kp_bg2,
    )
    .unwrap();

    // Stripping break_glass_approvals fails Ed25519 signature verification.
    assert_eq!(
        op_node
            .install_policy_bundle(InstallPolicyBundleRequest {
                bundle: Some(bg_bundle.clone()),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    bg_bundle.break_glass_approvals = vec![a1.clone()];
    assert_eq!(
        op_node
            .install_policy_bundle(InstallPolicyBundleRequest {
                bundle: Some(bg_bundle.clone()),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    bg_bundle.break_glass_approvals = vec![a1, a2];
    let bg_resp = op_node
        .install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(bg_bundle),
            dry_run: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(bg_resp.installed);
    assert_eq!(bg_resp.active_revision, 2);

    // Allow-path audit entry recorded for BreakGlassOverride.
    let audit_contents = fs::read_to_string(&audit_log).unwrap();
    assert!(
        audit_contents.contains("\"action\":\"BreakGlassOverride\"")
            && audit_contents.contains("\"allowed\":true")
            && audit_contents.contains("INC-777"),
        "expected BreakGlassOverride allow audit record, got: {audit_contents}"
    );

    // Replaying consumed ticket INC-777 on a higher revision fails closed.
    let mut bg_replay = sign_policy(
        "pol-root",
        &kp_pol,
        "node-01",
        3,
        extra_cedar,
        (now - 5_000, now + 300_000),
        true,
    )
    .unwrap();
    bg_replay.break_glass_approvals = vec![
        sign_bg_approval(
            &bg_replay,
            "node-01",
            "/role/operator/alice",
            "op-alice",
            "INC-777",
            now - 1_000,
            &kp_bg1,
        )
        .unwrap(),
        sign_bg_approval(
            &bg_replay,
            "node-01",
            "/role/operator/bob",
            "op-bob",
            "INC-777",
            now - 1_000,
            &kp_bg2,
        )
        .unwrap(),
    ];
    assert_eq!(
        op_node
            .install_policy_bundle(InstallPolicyBundleRequest {
                bundle: Some(bg_replay),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 2);

    // 6b. Break-glass bundle with 900_500 ms duration (> 900s) rounds up to 901s and is denied by Cedar.
    let mut bg_over_ttl = sign_policy(
        "pol-root",
        &kp_pol,
        "node-01",
        3,
        extra_cedar,
        (now - 5_000, now - 5_000 + 900_500),
        true,
    )
    .unwrap();
    bg_over_ttl.break_glass_approvals = vec![
        sign_bg_approval(
            &bg_over_ttl,
            "node-01",
            "/role/operator/alice",
            "op-alice",
            "INC-778",
            now - 1_000,
            &kp_bg1,
        )
        .unwrap(),
        sign_bg_approval(
            &bg_over_ttl,
            "node-01",
            "/role/operator/bob",
            "op-bob",
            "INC-778",
            now - 1_000,
            &kp_bg2,
        )
        .unwrap(),
    ];
    assert_eq!(
        op_node
            .install_policy_bundle(InstallPolicyBundleRequest {
                bundle: Some(bg_over_ttl),
                dry_run: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 2);

    // 7. Simulated restart reloads persisted policy-bundle.json and preserves revision 2 + netadmin policy.
    let restarted = NodeState::new(
        "node-01",
        "ibitus.internal",
        SagaRunner::new(Arc::new(InMemorySagaStore::new())),
    )
    .unwrap()
    .with_state_dir(&state_dir)
    .with_policy_trust_anchors(anchors);
    assert!(restarted.reload_persisted_policy_bundle().unwrap());
    assert_eq!(restarted.active_policy_revision.load(Ordering::SeqCst), 2);

    h_gw.shutdown().await.unwrap();
    h_pisan.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}

#[test]
fn recovers_incomplete_apply_node_config_and_policy_bundle_sagas_on_startup() {
    let dir = tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    fs::create_dir_all(sysroot.join("proc/sys/net/ipv4")).unwrap();
    fs::write(sysroot.join("proc/sys/net/ipv4/ip_forward"), "1\n").unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("oquenad")).unwrap();
    fs::write(
        state_dir.join("oquenad/policy-bundle.json"),
        "{\"dirty\":true}\n",
    )
    .unwrap();
    fs::write(
        state_dir.join("oquenad/node-config.json"),
        "{\"dirty\":true}\n",
    )
    .unwrap();

    let store = Arc::new(InMemorySagaStore::new());
    let state = NodeState::new(
        "node-crash",
        "ibitus.internal",
        SagaRunner::new(store.clone()),
    )
    .unwrap()
    .with_sysroot(&sysroot)
    .with_state_dir(&state_dir);

    let saga_id = SagaId::from_string("APPLY-CRASH-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "apply_node_config".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepSucceeded {
                step: "apply_sysctls".to_owned(),
                context: Some(serde_json::json!({
                    "sysroot": sysroot.display().to_string(),
                    "applied": [{ "key": "net.ipv4.ip_forward", "previous": "0" }]
                })),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            3,
            SagaEventKind::StepSucceeded {
                step: "install_policy_bundle".to_owned(),
                context: Some(serde_json::json!({
                    "bundle_path": state_dir.join("oquenad/policy-bundle.json").display().to_string(),
                    "previous_revision": 0,
                    "previous_json": null
                })),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            4,
            SagaEventKind::StepStarted {
                step: "persist_node_config".to_owned(),
                context: Some(serde_json::json!({
                    "config_path": state_dir.join("oquenad/node-config.json").display().to_string(),
                    "previous_json": null
                })),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/ipv4/ip_forward"))
            .unwrap()
            .trim(),
        "0"
    );
    assert!(!state_dir.join("oquenad/policy-bundle.json").exists());
    assert!(!state_dir.join("oquenad/node-config.json").exists());
}

#[tokio::test]
async fn open_debug_session_enforces_cedar_ulid_ttl_and_bidirectional_proxy() {
    let dir = tempdir().unwrap();
    let pki = TestPki::new().unwrap();
    let (srv_cert, srv_key) = pki
        .issue_server("spiffe://ibitus.internal/system/oquenad")
        .unwrap();
    let (dbg_cert, dbg_key) = pki
        .issue_client("spiffe://ibitus.internal/role/debugger/oncall")
        .unwrap();
    let (aud_cert, aud_key) = pki
        .issue_client("spiffe://ibitus.internal/role/auditor/bob")
        .unwrap();
    let (fed_cert, fed_key) = pki
        .issue_client("spiffe://evil.internal/role/debugger/mallory")
        .unwrap();

    let oca_uds = dir.path().join("ocad.sock");
    let mock_ocad = Arc::new(MockCotisBackend { stall_seconds: 0 });
    let oca_router = ibitus_cotis_rt::grpc_server_builder("mock-ocad")
        .add_service(CotisServiceServer::new(MockCotisSvc(mock_ocad)));
    let h_oca = serve_router_with_shutdown(
        UnixListener::bind(&oca_uds).unwrap(),
        PeerAuthPolicy::allow_current_uid(),
        oca_router,
        std::future::pending(),
    );

    let audit_log = dir.path().join("audit.jsonl");
    let (tls_cfg, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-dbg",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            TelemetryMode::Live,
            BackendEndpoints {
                ocad: Some(oca_uds.clone()),
                audit_log: Some(audit_log.clone()),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap(),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state).unwrap();
    let addr = h_gw.local_addr().unwrap().to_string();

    let dbg_ch = connect_mtls(addr.clone(), &pki.ca_pem, &dbg_cert, &dbg_key)
        .await
        .unwrap();
    let aud_ch = connect_mtls(addr.clone(), &pki.ca_pem, &aud_cert, &aud_key)
        .await
        .unwrap();
    let fed_ch = connect_mtls(addr, &pki.ca_pem, &fed_cert, &fed_key)
        .await
        .unwrap();

    let mut dbg_cotis = CotisServiceClient::new(dbg_ch);
    let mut aud_cotis = CotisServiceClient::new(aud_ch);
    let mut fed_cotis = CotisServiceClient::new(fed_ch);

    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    // 1. Valid hyphenated target `cotis-db-01` succeeds and proxies bidirectionally.
    let (in_tx, in_rx) = tokio::sync::mpsc::channel(8);
    in_tx
        .send(DebugSessionInput {
            frame: Some(debug_session_input::Frame::Open(
                quatiara::v0::DebugSessionOpen {
                    debug_cotis_id: format!("dbg-cotis-db-01-{ulid}"),
                    ttl_seconds: 60,
                    cols: 80,
                    rows: 24,
                },
            )),
        })
        .await
        .unwrap();
    in_tx
        .send(DebugSessionInput {
            frame: Some(debug_session_input::Frame::Resize(DebugSessionResize {
                cols: 120,
                rows: 40,
            })),
        })
        .await
        .unwrap();
    in_tx
        .send(DebugSessionInput {
            frame: Some(debug_session_input::Frame::Stdin(b"status\n".to_vec())),
        })
        .await
        .unwrap();
    in_tx
        .send(DebugSessionInput {
            frame: Some(debug_session_input::Frame::Close(true)),
        })
        .await
        .unwrap();
    drop(in_tx);

    let mut out = dbg_cotis
        .open_debug_session(tokio_stream::wrappers::ReceiverStream::new(in_rx))
        .await
        .unwrap()
        .into_inner();
    let mut frames = Vec::new();
    while let Some(msg) = out.message().await.unwrap() {
        frames.push(msg.frame.unwrap());
    }
    assert!(matches!(
        frames.first(),
        Some(debug_session_output::Frame::AuditEventId(id)) if id.contains("cotis-db-01")
    ));
    assert!(frames.iter().any(|f| matches!(
        f,
        debug_session_output::Frame::Stderr(b) if b == b"resized:120x40"
    )));
    assert!(frames.iter().any(|f| matches!(
        f,
        debug_session_output::Frame::Stdout(b) if b == b"status\n"
    )));
    assert!(matches!(
        frames.last(),
        Some(debug_session_output::Frame::ExitCode(0))
    ));

    // 2. Non-Open first frame, malformed ID, and invalid TTL fail InvalidArgument.
    let bad_first = tokio_stream::iter(vec![DebugSessionInput {
        frame: Some(debug_session_input::Frame::Stdin(b"hi".to_vec())),
    }]);
    assert_eq!(
        dbg_cotis
            .open_debug_session(bad_first)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let bad_ttl = tokio_stream::iter(vec![DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(
            quatiara::v0::DebugSessionOpen {
                debug_cotis_id: format!("dbg-app-{ulid}"),
                ttl_seconds: 901,
                cols: 80,
                rows: 24,
            },
        )),
    }]);
    assert_eq!(
        dbg_cotis
            .open_debug_session(bad_ttl)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // 3. System Cotis target, Auditor role, and Cross-Trust-Domain fail PermissionDenied.
    let sys_target = tokio_stream::iter(vec![DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(
            quatiara::v0::DebugSessionOpen {
                debug_cotis_id: format!("dbg-oquenad-{ulid}"),
                ttl_seconds: 60,
                cols: 80,
                rows: 24,
            },
        )),
    }]);
    assert_eq!(
        dbg_cotis
            .open_debug_session(sys_target)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert!(
        fs::read_to_string(&audit_log)
            .unwrap()
            .contains("CotisDebug")
    );

    let aud_req = tokio_stream::iter(vec![DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(
            quatiara::v0::DebugSessionOpen {
                debug_cotis_id: format!("dbg-app-{ulid}"),
                ttl_seconds: 60,
                cols: 80,
                rows: 24,
            },
        )),
    }]);
    assert_eq!(
        aud_cotis
            .open_debug_session(aud_req)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let fed_req = tokio_stream::iter(vec![DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(
            quatiara::v0::DebugSessionOpen {
                debug_cotis_id: format!("dbg-app-{ulid}"),
                ttl_seconds: 60,
                cols: 80,
                rows: 24,
            },
        )),
    }]);
    assert_eq!(
        fed_cotis
            .open_debug_session(fed_req)
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    h_gw.shutdown().await.unwrap();
    h_oca.shutdown().await.unwrap();

    // 4. Hard TTL stream timeout closes stalled debug session with DeadlineExceeded.
    let stall_uds = dir.path().join("ocad-stall.sock");
    let stall_ocad = Arc::new(MockCotisBackend { stall_seconds: 5 });
    let stall_router = ibitus_cotis_rt::grpc_server_builder("mock-ocad-stall")
        .add_service(CotisServiceServer::new(MockCotisSvc(stall_ocad)));
    let h_stall_oca = serve_router_with_shutdown(
        UnixListener::bind(&stall_uds).unwrap(),
        PeerAuthPolicy::allow_current_uid(),
        stall_router,
        std::future::pending(),
    );
    let (tls_cfg2, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let gw_state2 = Arc::new(
        NodeState::with_backends(
            "node-ttl",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            TelemetryMode::Live,
            BackendEndpoints {
                ocad: Some(stall_uds),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap(),
    );
    let tcp2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw2 = serve_tcp(tcp2, tls_cfg2, gw_state2).unwrap();
    let ch2 = connect_mtls(
        h_gw2.local_addr().unwrap().to_string(),
        &pki.ca_pem,
        &dbg_cert,
        &dbg_key,
    )
    .await
    .unwrap();
    let mut client2 = CotisServiceClient::new(ch2);
    let (_tx2, rx2) = tokio::sync::mpsc::channel(4);
    _tx2.send(DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(
            quatiara::v0::DebugSessionOpen {
                debug_cotis_id: format!("dbg-app-{ulid}"),
                ttl_seconds: 1,
                cols: 80,
                rows: 24,
            },
        )),
    })
    .await
    .unwrap();
    let mut ttl_stream = client2
        .open_debug_session(tokio_stream::wrappers::ReceiverStream::new(rx2))
        .await
        .unwrap()
        .into_inner();
    let first = ttl_stream.message().await.unwrap().unwrap();
    assert!(matches!(
        first.frame,
        Some(debug_session_output::Frame::AuditEventId(_))
    ));
    let expired_err = ttl_stream.message().await.unwrap_err();
    assert_eq!(expired_err.code(), Code::DeadlineExceeded);

    h_gw2.shutdown().await.unwrap();
    h_stall_oca.shutdown().await.unwrap();
}

#[tokio::test]
async fn conditional_nodeconfig_rbac_blocks_unauthorized_diff_and_apply_subdomains() {
    let dir = tempdir().unwrap();
    let sysroot = dir.path().join("sysroot");
    fs::create_dir_all(sysroot.join("proc/sys/net/ipv4")).unwrap();
    fs::write(sysroot.join("proc/sys/net/ipv4/ip_forward"), "0\n").unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("oquenad")).unwrap();

    // Pre-persist a WireGuard peer so empty-WG requests still probe persisted WG state.
    fs::write(
        state_dir.join("oquenad/node-config.json"),
        serde_json::json!({
            "schema_version": 1,
            "node_id": "node-rbac",
            "trust_domain": "ibitus.internal",
            "wireguard_peers": [{
                "interface_name": "wg0",
                "peer_public_key_b64": STANDARD.encode([0x55u8; 32]),
                "endpoint": "198.51.100.1:51820",
                "allowed_ips": ["10.99.0.0/16"],
                "persistent_keepalive_secs": 25
            }]
        })
        .to_string(),
    )
    .unwrap();

    let pki = TestPki::new().unwrap();
    let (srv_cert, srv_key) = pki
        .issue_server("spiffe://ibitus.internal/system/oquenad")
        .unwrap();
    let (dbg_cert, dbg_key) = pki
        .issue_client("spiffe://ibitus.internal/role/debugger/oncall")
        .unwrap();
    let (upd_cert, upd_key) = pki
        .issue_client("spiffe://ibitus.internal/role/updater/ci")
        .unwrap();
    let (cfg_cert, cfg_key) = pki
        .issue_client("spiffe://ibitus.internal/role/cfgonly/bot")
        .unwrap();

    let (kp_pol, pub_pol) = gen_ed25519_keypair().unwrap();
    let anchors =
        PolicyTrustAnchors::from_signers(BTreeMap::from([("pol-k1".to_owned(), pub_pol)]));

    let (tls_cfg, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-rbac",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            TelemetryMode::Live,
            BackendEndpoints::empty(),
        )
        .unwrap()
        .with_sysroot(&sysroot)
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state.clone()).unwrap();
    let addr = h_gw.local_addr().unwrap().to_string();

    let mut dbg_node = NodeServiceClient::new(
        connect_mtls(addr.clone(), &pki.ca_pem, &dbg_cert, &dbg_key)
            .await
            .unwrap(),
    );
    let mut upd_node = NodeServiceClient::new(
        connect_mtls(addr.clone(), &pki.ca_pem, &upd_cert, &upd_key)
            .await
            .unwrap(),
    );
    let mut cfg_node = NodeServiceClient::new(
        connect_mtls(addr, &pki.ca_pem, &cfg_cert, &cfg_key)
            .await
            .unwrap(),
    );

    let base_desired = NodeConfig {
        schema_version: 1,
        node_id: "node-rbac".to_owned(),
        trust_domain: "ibitus.internal".to_owned(),
        sysctls: vec![SysctlEntry {
            key: "net.ipv4.ip_forward".to_owned(),
            value: "1".to_owned(),
        }],
        interfaces: vec![],
        wireguard_peers: vec![],
        volumes: vec![],
        policy_bundle: None,
    };

    // Debugger/updater cannot diff interfaces, WG peers, volumes, OR persisted WG peers.
    for client in [&mut dbg_node, &mut upd_node] {
        let mut with_iface = base_desired.clone();
        with_iface.interfaces.push(NodeConfigInterface {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec![],
            vlan_id: 0,
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: vec![],
        });
        assert_eq!(
            client
                .diff_node_config(DiffNodeConfigRequest {
                    desired: Some(with_iface),
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );

        let mut with_vol = base_desired.clone();
        with_vol.volumes.push(NodeConfigVolume {
            volume_id: "vol-1".to_owned(),
            size_bytes: 4096,
        });
        assert_eq!(
            client
                .diff_node_config(DiffNodeConfigRequest {
                    desired: Some(with_vol),
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );

        // Even with empty wireguard_peers in request, persisted WG peers require PisanRead!
        assert_eq!(
            client
                .diff_node_config(DiffNodeConfigRequest {
                    desired: Some(base_desired.clone()),
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
    }

    // Without persisted WG peers, sysctl-only diff succeeds with NodeRead alone.
    fs::remove_file(state_dir.join("oquenad/node-config.json")).unwrap();
    let ok_diff = dbg_node
        .diff_node_config(DiffNodeConfigRequest {
            desired: Some(base_desired.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!ok_diff.in_sync);

    // Custom role granted ONLY NodeConfigApply (no PisanManage / StorageManage).
    let now = now_unix_ms();
    let cfgonly_bundle = sign_policy(
        "pol-k1",
        &kp_pol,
        "node-rbac",
        1,
        r#"permit(principal, action == Ibitus::Action::"NodeConfigApply", resource is Ibitus::Node) when { principal.roles.contains("cfgonly") && principal.trust_domain == resource.trust_domain };"#,
        (now - 1_000, now + 60_000),
        false,
    )
    .unwrap();
    let eval = oquenad::node_config::validate_and_compile_policy_bundle(
        &cfgonly_bundle,
        &gw_state.policy_trust_anchors,
        "ibitus.internal",
        "node-rbac",
        0,
        now,
    )
    .unwrap();
    {
        let mut guard = gw_state.evaluator.write().unwrap();
        *guard = eval;
    }

    // Re-create persisted WG peer to verify removal requires PisanManage.
    fs::write(
        state_dir.join("oquenad/node-config.json"),
        serde_json::json!({
            "schema_version": 1,
            "node_id": "node-rbac",
            "trust_domain": "ibitus.internal",
            "wireguard_peers": [{
                "interface_name": "wg0",
                "peer_public_key_b64": STANDARD.encode([0x55u8; 32]),
                "endpoint": "198.51.100.1:51820",
                "allowed_ips": ["10.99.0.0/16"],
                "persistent_keepalive_secs": 25
            }]
        })
        .to_string(),
    )
    .unwrap();

    let mut with_iface = base_desired.clone();
    with_iface.interfaces.push(NodeConfigInterface {
        name: "eth0".to_owned(),
        mtu: 1400,
        cidr_addrs: vec![],
        vlan_id: 0,
        dhcp_v4: false,
        slaac_v6: false,
        dns_servers: vec![],
    });
    assert_eq!(
        cfg_node
            .apply_node_config(ApplyNodeConfigRequest {
                desired: Some(with_iface),
                dry_run: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut with_vol = base_desired.clone();
    with_vol.volumes.push(NodeConfigVolume {
        volume_id: "vol-1".to_owned(),
        size_bytes: 4096,
    });
    assert_eq!(
        cfg_node
            .apply_node_config(ApplyNodeConfigRequest {
                desired: Some(with_vol),
                dry_run: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Clearing persisted WG peer via empty wireguard_peers also requires PisanManage.
    assert_eq!(
        cfg_node
            .apply_node_config(ApplyNodeConfigRequest {
                desired: Some(base_desired),
                dry_run: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    h_gw.shutdown().await.unwrap();
}

#[tokio::test]
async fn policy_bundle_runtime_expiry_and_concurrent_install_serialization() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let pki = TestPki::new().unwrap();
    let (srv_cert, srv_key) = pki
        .issue_server("spiffe://ibitus.internal/system/oquenad")
        .unwrap();
    let (op_cert, op_key) = pki
        .issue_client("spiffe://ibitus.internal/role/operator/alice")
        .unwrap();
    let (custom_cert, custom_key) = pki
        .issue_client("spiffe://ibitus.internal/role/shortlived/bob")
        .unwrap();

    let (kp_pol, pub_pol) = gen_ed25519_keypair().unwrap();
    let anchors =
        PolicyTrustAnchors::from_signers(BTreeMap::from([("pol-k1".to_owned(), pub_pol)]));

    let (tls_cfg, _) = build_mtls_server_config(&pki.ca_pem, &srv_cert, &srv_key).unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-conc",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Live,
            BackendEndpoints::empty(),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state.clone()).unwrap();
    let addr = h_gw.local_addr().unwrap().to_string();

    let mut op1 = NodeServiceClient::new(
        connect_mtls(addr.clone(), &pki.ca_pem, &op_cert, &op_key)
            .await
            .unwrap(),
    );
    let mut op2 = NodeServiceClient::new(
        connect_mtls(addr.clone(), &pki.ca_pem, &op_cert, &op_key)
            .await
            .unwrap(),
    );
    let mut custom = NodeServiceClient::new(
        connect_mtls(addr, &pki.ca_pem, &custom_cert, &custom_key)
            .await
            .unwrap(),
    );

    let now = now_unix_ms();
    let short_cedar = r#"permit(principal, action == Ibitus::Action::"NodeRead", resource is Ibitus::Node) when { principal.roles.contains("shortlived") && principal.trust_domain == resource.trust_domain };"#;
    let rev1 = sign_policy(
        "pol-k1",
        &kp_pol,
        "node-conc",
        1,
        short_cedar,
        (now - 1_000, now + 400),
        false,
    )
    .unwrap();

    // Concurrent InstallPolicyBundle with identical revision: exactly one succeeds, one fails!
    let (r1, r2) = tokio::join!(
        op1.install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(rev1.clone()),
            dry_run: false,
        }),
        op2.install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(rev1.clone()),
            dry_run: false,
        }),
    );
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    let err_count = usize::from(r1.is_err()) + usize::from(r2.is_err());
    assert_eq!(ok_count, 1);
    assert_eq!(err_count, 1);
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 1);

    // Wait for runtime expiry -> custom role denied while revision floor remains 1!
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        custom
            .get_node_info(quatiara::v0::GetNodeInfoRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 1);

    // Replaying rev 1 after expiry is still rejected.
    assert_eq!(
        op1.install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(rev1),
            dry_run: false,
        })
        .await
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );

    // Concurrent rev 2 vs rev 3 never downgrades final revision below 3.
    let rev2 = sign_policy(
        "pol-k1",
        &kp_pol,
        "node-conc",
        2,
        short_cedar,
        (now - 500, now + 60_000),
        false,
    )
    .unwrap();
    let rev3 = sign_policy(
        "pol-k1",
        &kp_pol,
        "node-conc",
        3,
        short_cedar,
        (now - 500, now + 60_000),
        false,
    )
    .unwrap();
    let (c2, c3) = tokio::join!(
        op1.install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(rev2),
            dry_run: false,
        }),
        op2.install_policy_bundle(InstallPolicyBundleRequest {
            bundle: Some(rev3),
            dry_run: false,
        }),
    );
    assert!(c2.is_ok() || c3.is_ok());
    if c3.is_ok() {
        assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 3);
    } else {
        assert_eq!(gw_state.active_policy_revision.load(Ordering::SeqCst), 2);
    }

    h_gw.shutdown().await.unwrap();
}

#[test]
fn recovers_step_started_policy_saga_without_losing_prior_signed_bundle() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("oquenad")).unwrap();

    let (kp_pol, pub_pol) = gen_ed25519_keypair().unwrap();
    let anchors =
        PolicyTrustAnchors::from_signers(BTreeMap::from([("pol-k1".to_owned(), pub_pol)]));
    let now = now_unix_ms();
    let rev1 = sign_policy(
        "pol-k1",
        &kp_pol,
        "node-stepstart",
        1,
        "",
        (now - 1_000, now + 60_000),
        false,
    )
    .unwrap();
    let prev_json = serde_json::json!({
        "revision": rev1.revision,
        "policy_cedar": rev1.policy_cedar,
        "signer_key_id": rev1.signer_key_id,
        "signature_algorithm": rev1.signature_algorithm,
        "signature_b64": STANDARD.encode(&rev1.signature),
        "issued_unix_ms": rev1.issued_unix_ms,
        "expires_unix_ms": rev1.expires_unix_ms,
        "break_glass_approvals": []
    })
    .to_string();

    // Simulate a crash mid-step where policy-bundle.json on disk is corrupted/partial
    // and only StepStarted (with pre-mutation context) reached the WAL.
    fs::write(
        state_dir.join("oquenad/policy-bundle.json"),
        "{\"partial\":",
    )
    .unwrap();
    let store = Arc::new(InMemorySagaStore::new());
    let state = NodeState::new(
        "node-stepstart",
        "ibitus.internal",
        SagaRunner::new(store.clone()),
    )
    .unwrap()
    .with_state_dir(&state_dir)
    .with_policy_trust_anchors(anchors);

    let saga_id = SagaId::from_string("POL-STEPSTART-1");
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "install_policy_bundle".to_owned(),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "install_policy_bundle".to_owned(),
                context: Some(serde_json::json!({
                    "bundle_path": state_dir.join("oquenad/policy-bundle.json").display().to_string(),
                    "previous_revision": 1,
                    "previous_revision_floor": 1,
                    "previous_json": prev_json,
                })),
            },
        ))
        .unwrap();

    let report = state.recover_incomplete_sagas().unwrap();
    assert_eq!(report.recovered, vec![saga_id]);
    assert!(report.failed.is_empty());
    assert!(state_dir.join("oquenad/policy-bundle.json").exists());
    assert_eq!(state.active_policy_revision.load(Ordering::SeqCst), 1);
}
