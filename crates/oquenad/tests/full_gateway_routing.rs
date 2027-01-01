// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end 7-service PQ-mTLS gateway integration test wiring `oquenad` to all 5 UDS System Cotes.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arond::clock::SystemClockProbe;
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use hyper_util::rt::TokioIo;
use maiand::service::MaiandConfig;
use ocad::runtime::OcadRuntime;
use oquenad::{BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_tcp};
use pisand::netlink::MockNetlinkDriver;
use pisand::service::PisanState;
use pisasud::state::PisasuState;
use quatiara::v0::aron_service_client::AronServiceClient;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::pisasu_service_client::PisasuServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, AttachDebugCotisRequest, CommitUpdateRequest, CotisSpec, CotisTier,
    CreateVolumeRequest, GenerateSupportBundleRequest, GetCotisRequest, GetDatapathStatsRequest,
    GetHealthRequest, GetMeshStatusRequest, GetSagaStatusRequest, GetSlotStatusRequest,
    GetStatePartitionStatusRequest, ListCotesRequest, ListImagesRequest, ListInterfacesRequest,
    ListVolumesRequest, MintJwtSvidRequest, RebootRequest, ResourceLimits,
    SpiffeId as ProtoSpiffeId, StartPacketCaptureRequest, StreamLsmEventsRequest,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use tecus::{JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::TlsConnector;
use tonic::Code;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

async fn connect_mtls(addr: String, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Channel {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(der.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = Arc::new(client_cfg);
    let connector = TlsConnector::from(cfg);

    Endpoint::from_shared(format!("https://{addr}"))
        .unwrap()
        .connect_with_connector(service_fn(move |_| {
            let addr = addr.clone();
            let connector = connector.clone();
            async move {
                let raw = TcpStream::connect(&addr).await?;
                let tls = connector
                    .connect(ServerName::try_from("localhost".to_owned()).unwrap(), raw)
                    .await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await
        .unwrap()
}

async fn wait_for_power_request(path: &std::path::Path, expected: &str) -> String {
    for _ in 0..80 {
        if let Ok(content) = fs::read_to_string(path)
            && content == expected
        {
            return content;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    fs::read_to_string(path).unwrap_or_default()
}

#[tokio::test]
async fn oquenad_routes_all_seven_services_and_records_cedar_denials_in_maiand() {
    let dir = tempdir().unwrap();
    let pki = dir.path();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "gw-test-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into().unwrap()));
    srv_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/oquenad"
            .try_into()
            .unwrap(),
    ));
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut op_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    op_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    op_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/alice"
            .try_into()
            .unwrap(),
    ));
    let op_key = KeyPair::generate().unwrap();
    let op_cert = op_params.signed_by(&op_key, &issuer).unwrap();

    let mut aud_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    aud_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    aud_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/auditor/bob"
            .try_into()
            .unwrap(),
    ));
    let aud_key = KeyPair::generate().unwrap();
    let aud_cert = aud_params.signed_by(&aud_key, &issuer).unwrap();

    let mut upd_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    upd_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    upd_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/updater/ci"
            .try_into()
            .unwrap(),
    ));
    let upd_key = KeyPair::generate().unwrap();
    let upd_cert = upd_params.signed_by(&upd_key, &issuer).unwrap();

    let ca_path = pki.join("ca.pem");
    fs::write(&ca_path, ca_cert.pem()).unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let audit_log = dir.path().join("audit-events.jsonl");
    let power_req = dir.path().join("power.request");

    // 1. pisasud
    struct GwMockRecoveryEnroller;
    impl pisasud::escrow::RecoveryKeyEnroller for GwMockRecoveryEnroller {
        fn enroll_recovery_key(
            &self,
            _recovery_key: &[u8],
            keyslot: u32,
        ) -> Result<u32, pisasud::state::StateError> {
            Ok(keyslot)
        }
    }
    let pisasu_uds = dir.path().join("pisasud.sock");
    let mut pisasu_state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(
            JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
        )),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap()
    .with_recovery_key_enroller(Arc::new(GwMockRecoveryEnroller));
    pisasu_state.ota_config.slot_targets.esp_linux_dir = dir.path().join("esp/EFI/Linux");
    let pisasu_state = Arc::new(pisasu_state);
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        pisasu_state,
        std::future::pending(),
    );

    // 2. arond
    let aron_uds = dir.path().join("arond.sock");
    let aron_state = Arc::new(
        AronState::new(
            "gw-node",
            "ibitus.internal",
            &ca_path,
            &state_dir,
            vec![],
            Arc::new(MockTpmDevice::healthy()),
            Arc::new(SystemClockProbe::default()),
        )
        .unwrap()
        .with_attested_gateway_uids(vec![arond::service::current_euid()]),
    );
    let h_aron = arond::server::serve_uds_with_shutdown(
        UnixListener::bind(&aron_uds).unwrap(),
        aron_state,
        std::future::pending(),
    );

    // 3. pisand
    let pisan_uds = dir.path().join("pisand.sock");
    let sys_net = dir.path().join("sys_net");
    fs::create_dir_all(sys_net.join("eth0")).unwrap();
    fs::write(sys_net.join("eth0/ifindex"), "2\n").unwrap();
    fs::write(sys_net.join("eth0/mtu"), "1500\n").unwrap();
    fs::write(sys_net.join("eth0/operstate"), "up\n").unwrap();
    let mut pisan_state = PisanState::new(
        &state_dir,
        Arc::new(MockNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            mtus: Mutex::new(HashMap::new()),
            admin_up_calls: Mutex::new(HashMap::new()),
        }),
    )
    .unwrap();
    pisan_state.sys_net_root = sys_net;
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        Arc::new(pisan_state),
        std::future::pending(),
    );

    // 4. ocad
    let oca_uds = dir.path().join("ocad.sock");
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let oca_rt = Arc::new(
        OcadRuntime::new(
            &state_dir,
            &cg_root,
            PathBuf::from("/bin/true"),
            false,
            Some(audit_log.clone()),
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/ocad.jsonl")).unwrap(),
            )),
        )
        .unwrap(),
    );
    let h_oca = ocad::server::serve_uds_with_shutdown(
        UnixListener::bind(&oca_uds).unwrap(),
        oca_rt,
        std::future::pending(),
    );

    // 5. maiand
    let maian_uds = dir.path().join("maiand.sock");
    let kmsg = dir.path().join("kmsg");
    fs::write(&kmsg, "6,1,100,-;Boot ok\n").unwrap();
    let maian_cfg = Arc::new(MaiandConfig {
        proc_root: PathBuf::from("/proc"),
        cgroup_root: cg_root,
        kmsg_path: kmsg,
        audit_log_path: audit_log.clone(),
        ..MaiandConfig::default()
    });
    let h_maian = maiand::server::serve_uds_with_shutdown(
        UnixListener::bind(&maian_uds).unwrap(),
        maian_cfg,
        std::future::pending(),
    );

    // 6. oquenad
    let reset_root = dir.path().join("reset-sandbox");
    let reset_state = reset_root.join("state");
    let reset_luks = reset_root.join("state-luks.img");
    let reset_sealed = reset_root.join("state-luks.sealed");
    let reset_marker = reset_root.join("maintenance.mode");
    fs::create_dir_all(reset_state.join("volumes")).unwrap();
    fs::create_dir_all(reset_state.join("aron")).unwrap();
    fs::write(reset_state.join("volumes/v1.json"), b"{}").unwrap();
    let reset_tpm = arond::tpm::MockTpmDevice::healthy();
    let pre_reset_sealed_signer =
        arond::jwt::FactotumSigner::load_or_generate_with_tpm(&reset_state, &reset_tpm).unwrap();
    let pre_reset_sealed_pub = pre_reset_sealed_signer.public_key_bytes().to_vec();
    assert!(
        reset_state
            .join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL)
            .exists()
    );
    fs::write(
        reset_state.join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL),
        b"legacy-raw-pkcs8",
    )
    .unwrap();
    fs::write(
        reset_state.join(ibitus_cotis_rt::ARON_AK_BLOB_REL),
        b"ak-blob",
    )
    .unwrap();
    fs::write(&reset_sealed, b"sealed").unwrap();
    let mut synthetic_luks = vec![0x22u8; 65_536];
    synthetic_luks[0..6].copy_from_slice(b"LUKS\xba\xbe");
    synthetic_luks[6..8].copy_from_slice(&2u16.to_be_bytes());
    synthetic_luks[8..16].copy_from_slice(&16_384u64.to_be_bytes());
    fs::write(&reset_luks, &synthetic_luks).unwrap();

    let (tls_cfg, _) = build_mtls_server_config(
        ca_cert.pem().as_bytes(),
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "gw-node",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Live,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: Some(pisan_uds),
                arond: Some(aron_uds),
                ocad: Some(oca_uds),
                maiand: Some(maian_uds),
                audit_log: Some(audit_log.clone()),
                power_request_path: power_req.clone(),
                reset_request_path: None,
                allow_host_reboot: true,
            },
        )
        .unwrap()
        .with_reset_config(oquenad::ResetConfig {
            state_dir: reset_state.clone(),
            luks_device: Some(reset_luks.clone()),
            tpm_sealed_blob_path: reset_sealed.clone(),
            maintenance_marker_path: reset_marker.clone(),
            tpm_device: None,
        }),
    );

    let gw_state_ref = Arc::clone(&gw_state);
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state).unwrap();
    let addr = h_gw.local_addr().unwrap().to_string();

    let ch = connect_mtls(
        addr.clone(),
        ca_cert.pem().as_bytes(),
        op_cert.pem().as_bytes(),
        op_key.serialize_pem().as_bytes(),
    )
    .await;
    let aud_ch = connect_mtls(
        addr.clone(),
        ca_cert.pem().as_bytes(),
        aud_cert.pem().as_bytes(),
        aud_key.serialize_pem().as_bytes(),
    )
    .await;
    let upd_ch = connect_mtls(
        addr,
        ca_cert.pem().as_bytes(),
        upd_cert.pem().as_bytes(),
        upd_key.serialize_pem().as_bytes(),
    )
    .await;

    let mut node = NodeServiceClient::new(ch.clone());
    let mut pisasu = PisasuServiceClient::new(ch.clone());
    let mut storage = StorageServiceClient::new(ch.clone());
    let mut aron = AronServiceClient::new(ch.clone());
    let mut pisan = PisanServiceClient::new(ch.clone());
    let mut cotis = CotisServiceClient::new(ch.clone());
    let mut inspect = InspectServiceClient::new(ch);

    assert!(
        node.get_health(GetHealthRequest {})
            .await
            .unwrap()
            .into_inner()
            .clock_synchronized
    );
    assert_eq!(
        pisasu
            .get_slot_status(GetSlotStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .slots
            .len(),
        2
    );
    assert_eq!(
        storage
            .create_volume(CreateVolumeRequest {
                volume_id: "gw-vol".to_owned(),
                size_bytes: 4096
            })
            .await
            .unwrap()
            .into_inner()
            .volume
            .unwrap()
            .volume_id,
        "gw-vol"
    );
    assert!(
        !aron
            .mint_jwt_svid(MintJwtSvidRequest {
                audience: vec!["svc".to_owned()],
                subject_cotis_id: "api".to_owned()
            })
            .await
            .unwrap()
            .into_inner()
            .token
            .is_empty()
    );
    assert_eq!(
        aron.mint_jwt_svid(MintJwtSvidRequest {
            audience: vec!["svc".to_owned()],
            subject_cotis_id: "oquenad".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        pisan
            .list_interfaces(ListInterfacesRequest {})
            .await
            .unwrap()
            .into_inner()
            .interfaces[0]
            .name,
        "eth0"
    );
    assert!(
        cotis
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(CotisSpec {
                    cotis_id: "gw-app".to_owned(),
                    tier: CotisTier::Oci as i32,
                    image_ref: "oci://local/ok".to_owned(),
                    command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                    trusted_workload: true,
                    limits: Some(ResourceLimits {
                        memory_max_bytes: 16 * 1024 * 1024,
                        cpu_quota_micros: 100_000,
                        cpu_period_micros: 100_000,
                        pids_max: 8,
                        io_weight: 100,
                    }),
                    ..Default::default()
                })
            })
            .await
            .is_ok()
    );
    assert_eq!(
        cotis
            .list_cotes(ListCotesRequest {})
            .await
            .unwrap()
            .into_inner()
            .cotes
            .len(),
        1
    );

    // AllocateCotis spec: None returns InvalidArgument (not PermissionDenied).
    assert_eq!(
        cotis
            .allocate_cotis(AllocateCotisRequest { spec: None })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Forged workload_spiffe_id targeting a System Cotis or mismatched workload ID is rejected.
    for forged_path in ["/system/oquenad", "/workload/other-app"] {
        assert_eq!(
            cotis
                .allocate_cotis(AllocateCotisRequest {
                    spec: Some(CotisSpec {
                        cotis_id: "forged-app".to_owned(),
                        tier: CotisTier::Oci as i32,
                        image_ref: "oci://local/ok".to_owned(),
                        command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                        trusted_workload: true,
                        workload_spiffe_id: Some(ProtoSpiffeId {
                            trust_domain: "ibitus.internal".to_owned(),
                            path: forged_path.to_owned(),
                        }),
                        ..Default::default()
                    })
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
            "forged path {forged_path} must be denied"
        );
    }

    // StartPacketCapture and unsanitized GenerateSupportBundle on System/reserved/empty targets are denied.
    for bad_target in ["oquenad", "", "init.scope"] {
        assert_eq!(
            inspect
                .start_packet_capture(StartPacketCaptureRequest {
                    target_cotis_id: bad_target.to_owned(),
                    max_packets: 1,
                    snaplen_bytes: 64,
                })
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied,
            "capture target {bad_target:?} must be denied"
        );
    }
    assert_eq!(
        inspect
            .generate_support_bundle(GenerateSupportBundleRequest {
                cotis_id: "arond".to_owned(),
                sanitize_secrets: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Auditor role succeeds on least-privilege Read RPCs and is denied mutating/privileged RPCs.
    let mut aud_pisan = PisanServiceClient::new(aud_ch.clone());
    let mut aud_storage = StorageServiceClient::new(aud_ch.clone());
    let mut aud_cotis = CotisServiceClient::new(aud_ch.clone());
    let mut aud_aron = AronServiceClient::new(aud_ch.clone());
    let mut aud_inspect = InspectServiceClient::new(aud_ch.clone());

    assert!(
        aud_pisan
            .list_interfaces(ListInterfacesRequest {})
            .await
            .is_ok()
    );
    assert!(
        aud_pisan
            .get_mesh_status(GetMeshStatusRequest {})
            .await
            .is_ok()
    );
    assert!(
        aud_pisan
            .get_datapath_stats(GetDatapathStatsRequest {})
            .await
            .is_ok()
    );
    assert!(
        aud_storage
            .get_state_partition_status(GetStatePartitionStatusRequest {})
            .await
            .is_ok()
    );
    assert!(aud_storage.list_images(ListImagesRequest {}).await.is_ok());
    assert!(
        aud_storage
            .list_volumes(ListVolumesRequest {})
            .await
            .is_ok()
    );
    assert!(aud_cotis.list_cotes(ListCotesRequest {}).await.is_ok());
    assert!(
        aud_cotis
            .get_cotis(GetCotisRequest {
                cotis_id: "gw-app".to_owned()
            })
            .await
            .is_ok()
    );

    assert_eq!(
        aud_storage
            .create_volume(CreateVolumeRequest {
                volume_id: "aud-vol".to_owned(),
                size_bytes: 4096,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_cotis
            .allocate_cotis(AllocateCotisRequest {
                spec: Some(CotisSpec {
                    cotis_id: "aud-app".to_owned(),
                    ..Default::default()
                })
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_aron
            .mint_jwt_svid(MintJwtSvidRequest {
                audience: vec!["svc".to_owned()],
                subject_cotis_id: "api".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    // Cedar Action::AronAttest permits operator and auditor, denies updater, and validates nonce at gateway edge.
    let pid_seed = u8::try_from(std::process::id() & 0xFF).unwrap_or(1);
    let op_nonce: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(11).wrapping_add(pid_seed))
        .collect();
    let op_quote = aron
        .get_attestation_quote(quatiara::v0::GetAttestationQuoteRequest {
            nonce: op_nonce.clone(),
            pcr_mask: 0,
            pcr_hash_alg: "sha256".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let op_parsed = arond::tpm::AttestationQuote::from(&op_quote);
    let op_pcrs = op_parsed.pcr_values.clone();
    arond::tpm::verify_attestation_quote(
        &op_parsed,
        &op_nonce,
        arond::tpm::DEFAULT_ATTESTATION_PCR_MASK,
        Some(&op_pcrs),
    )
    .unwrap();
    let aud_nonce: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(13).wrapping_add(pid_seed))
        .collect();
    let aud_quote = aud_aron
        .get_attestation_quote(quatiara::v0::GetAttestationQuoteRequest {
            nonce: aud_nonce.clone(),
            pcr_mask: 0,
            pcr_hash_alg: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let aud_parsed = arond::tpm::AttestationQuote::from(&aud_quote);
    arond::tpm::verify_attestation_quote(
        &aud_parsed,
        &aud_nonce,
        arond::tpm::DEFAULT_ATTESTATION_PCR_MASK,
        None,
    )
    .unwrap();
    assert_eq!(
        aron.get_attestation_quote(quatiara::v0::GetAttestationQuoteRequest {
            nonce: b"bad".to_vec(),
            pcr_mask: 0,
            pcr_hash_alg: "sha256".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    let mut upd_aron = AronServiceClient::new(upd_ch.clone());
    assert_eq!(
        upd_aron
            .get_attestation_quote(quatiara::v0::GetAttestationQuoteRequest {
                nonce: op_nonce,
                pcr_mask: 0,
                pcr_hash_alg: "sha256".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_inspect
            .start_packet_capture(StartPacketCaptureRequest {
                target_cotis_id: "gw-app".to_owned(),
                max_packets: 1,
                snaplen_bytes: 64,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_inspect
            .generate_support_bundle(GenerateSupportBundleRequest {
                cotis_id: String::new(),
                sanitize_secrets: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Confused deputy check: updater cannot trigger CommitUpdate { reboot_immediately: true }
    // even when pisasud is wired and allow_host_reboot is enabled; operator passes Cedar PEP.
    let mut upd_pisasu = PisasuServiceClient::new(upd_ch.clone());
    assert_eq!(
        upd_pisasu
            .commit_update(CommitUpdateRequest {
                saga_id: "missing-saga".to_owned(),
                reboot_immediately: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let op_commit_res = pisasu
        .commit_update(CommitUpdateRequest {
            saga_id: "missing-saga".to_owned(),
            reboot_immediately: true,
        })
        .await;
    assert_ne!(
        op_commit_res.err().map(|s| s.code()),
        Some(Code::PermissionDenied)
    );

    // Non-negotiable invariant: Cedar MUST block AttachDebugCotis against System Cotis and emit audit log.
    assert_eq!(
        cotis
            .attach_debug_cotis(AttachDebugCotisRequest {
                target_cotis_id: "oquenad".to_owned(),
                debug_image_ref: "oci://dbg".to_owned(),
                ttl_seconds: 60,
                ebpf_profiles: vec![],
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    let mut lsm = inspect
        .stream_lsm_events(StreamLsmEventsRequest {
            cotis_id: String::new(),
            denied_only: true,
        })
        .await
        .unwrap()
        .into_inner();
    let mut saw_mint_denial = false;
    let mut saw_debug_denial = false;
    let mut saw_forged_spiffe_denial = false;
    while let Some(ev) = lsm.message().await.unwrap() {
        assert_eq!(ev.hook, "oquenad.cedar");
        if ev.cotis_id == "oquenad" && ev.action == "AronMintJwt" {
            saw_mint_denial = true;
        }
        if ev.cotis_id == "oquenad" && ev.action == "CotisDebug" {
            saw_debug_denial = true;
        }
        if ev.cotis_id == "forged-app" && ev.action == "CotisManage" {
            saw_forged_spiffe_denial = true;
        }
    }
    assert!(saw_mint_denial, "expected AronMintJwt denial in audit log");
    assert!(saw_debug_denial, "expected CotisDebug denial in audit log");
    assert!(
        saw_forged_spiffe_denial,
        "expected forged workload_spiffe_id denial in audit log"
    );

    let mut bundle = inspect
        .generate_support_bundle(GenerateSupportBundleRequest {
            cotis_id: String::new(),
            sanitize_secrets: true,
        })
        .await
        .unwrap()
        .into_inner();
    let mut tar_bytes = Vec::new();
    while let Some(c) = bundle.message().await.unwrap() {
        tar_bytes.extend_from_slice(&c.data);
    }
    assert_eq!(&tar_bytes[257..262], b"ustar");

    let day0_resp = node
        .get_day0_seed_status(quatiara::v0::GetDay0SeedStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!day0_resp.seed_present);
    assert!(!day0_resp.signature_verified);
    let health_resp = node
        .get_health(GetHealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!health_resp.watchdog_healthy);
    assert_eq!(health_resp.watchdog_last_pet_unix_ms, 0);

    // Verify controlled Reboot RPC writes power.request AND GetSagaStatus resolves oquenad's local saga even with pisasud wired.
    // StorageService.EscrowRecoveryKey Cedar enforcement: operator allowed, auditor/updater denied, empty PEM rejected.
    let wrap_pub_pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .public_key_pem()
        .into_bytes();
    let esc_resp = storage
        .escrow_recovery_key(quatiara::v0::EscrowRecoveryKeyRequest {
            wrapping_public_key_pem: wrap_pub_pem.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(esc_resp.key_fingerprint_sha256.len(), 64);
    assert_eq!(
        storage
            .escrow_recovery_key(quatiara::v0::EscrowRecoveryKeyRequest {
                wrapping_public_key_pem: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let mut aud_storage = StorageServiceClient::new(aud_ch.clone());
    assert_eq!(
        aud_storage
            .escrow_recovery_key(quatiara::v0::EscrowRecoveryKeyRequest {
                wrapping_public_key_pem: wrap_pub_pem.clone(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let mut upd_storage = StorageServiceClient::new(upd_ch.clone());
    assert_eq!(
        upd_storage
            .escrow_recovery_key(quatiara::v0::EscrowRecoveryKeyRequest {
                wrapping_public_key_pem: wrap_pub_pem,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let reboot_resp = node
        .reboot(RebootRequest {
            reason: "e2e".to_owned(),
            force: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reboot_resp.accepted);
    let reboot_saga = pisasu
        .get_saga_status(GetSagaStatusRequest {
            saga_id: reboot_resp.saga_id,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reboot_saga.state, "completed");
    assert_eq!(
        wait_for_power_request(&power_req, "reboot\n").await,
        "reboot\n"
    );

    // PisasuService sysext Cedar enforcement: auditor may list, only operator/updater may mount/unmount.
    let mut aud_pisasu = PisasuServiceClient::new(aud_ch.clone());
    assert!(
        aud_pisasu
            .list_sysexts(quatiara::v0::ListSysextsRequest {})
            .await
            .is_ok()
    );
    assert_eq!(
        aud_pisasu
            .mount_sysext(quatiara::v0::MountSysextRequest {
                name: "ext-denied".to_owned(),
                image_path: "/nonexistent.erofs".to_owned(),
                expected_verity_root_hash: "a".repeat(64),
                signature: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_pisasu
            .unmount_sysext(quatiara::v0::UnmountSysextRequest {
                name: "ext-denied".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let op_mount_err = pisasu
        .mount_sysext(quatiara::v0::MountSysextRequest {
            name: "ext-op".to_owned(),
            image_path: "/nonexistent.erofs".to_owned(),
            expected_verity_root_hash: "a".repeat(64),
            signature: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_ne!(op_mount_err.code(), Code::PermissionDenied);
    let upd_mount_err = upd_pisasu
        .mount_sysext(quatiara::v0::MountSysextRequest {
            name: "ext-upd".to_owned(),
            image_path: "/nonexistent.erofs".to_owned(),
            expected_verity_root_hash: "a".repeat(64),
            signature: Vec::new(),
        })
        .await
        .unwrap_err();
    assert_ne!(upd_mount_err.code(), Code::PermissionDenied);

    // NodeService.ResetNode Cedar enforcement + crypto wipe verification.
    let mut aud_node = NodeServiceClient::new(aud_ch);
    assert_eq!(
        aud_node
            .reset_node(quatiara::v0::ResetNodeRequest {
                wipe_state_partition: true,
                clear_tpm_seal: true,
                reboot_to_maintenance: true,
                confirmation_token: "RESET:gw-node".to_owned(),
                reason: "unauthorized".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let mut upd_node = NodeServiceClient::new(upd_ch);
    assert_eq!(
        upd_node
            .reset_node(quatiara::v0::ResetNodeRequest {
                wipe_state_partition: true,
                clear_tpm_seal: true,
                reboot_to_maintenance: true,
                confirmation_token: "RESET:gw-node".to_owned(),
                reason: "unauthorized".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        node.reset_node(quatiara::v0::ResetNodeRequest {
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: true,
            confirmation_token: "WRONG".to_owned(),
            reason: "bad-token".to_owned(),
        })
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    let reset_ok = node
        .reset_node(quatiara::v0::ResetNodeRequest {
            wipe_state_partition: true,
            clear_tpm_seal: true,
            reboot_to_maintenance: true,
            confirmation_token: "RESET:gw-node".to_owned(),
            reason: "decommission".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reset_ok.accepted);
    assert!(!reset_sealed.exists());
    assert!(
        !reset_state
            .join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL)
            .exists()
    );
    assert!(
        !reset_state
            .join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL)
            .exists()
    );
    assert!(!reset_state.join(ibitus_cotis_rt::ARON_AK_BLOB_REL).exists());
    assert!(!reset_state.join("volumes").exists());
    let post_reset_sealed_signer =
        arond::jwt::FactotumSigner::load_or_generate_with_tpm(&reset_state, &reset_tpm).unwrap();
    assert_ne!(
        post_reset_sealed_signer.public_key_bytes(),
        pre_reset_sealed_pub.as_slice()
    );
    assert_ne!(&fs::read(&reset_luks).unwrap()[0..6], b"LUKS\xba\xbe");
    assert!(reset_marker.exists());
    assert_eq!(
        wait_for_power_request(&power_req, "reboot-maintenance\n").await,
        "reboot-maintenance\n"
    );

    // Wave 5: HardwareInventory & Topology allowed before dynamic HardwareRead revocation.
    node.get_hardware_inventory(quatiara::v0::GetHardwareInventoryRequest {})
        .await
        .unwrap();
    node.get_topology(quatiara::v0::GetTopologyRequest {})
        .await
        .unwrap();
    aud_node
        .get_hardware_inventory(quatiara::v0::GetHardwareInventoryRequest {})
        .await
        .unwrap();
    aud_node
        .get_topology(quatiara::v0::GetTopologyRequest {})
        .await
        .unwrap();

    // Dynamic Cedar revocation of HardwareRead blocks ExportMetricsSnapshot, unfiltered/hardware
    // WatchEvents, and host-wide GenerateSupportBundle fail-closed.
    let revoked_eval = gw_state_ref
        .active_evaluator()
        .with_additional_policies(
            "forbid (principal, action == Ibitus::Action::\"HardwareRead\", resource is Ibitus::Node);",
        )
        .unwrap();
    *gw_state_ref.evaluator.write().unwrap() = Arc::new(revoked_eval);
    assert_eq!(
        inspect
            .export_metrics_snapshot(quatiara::v0::ExportMetricsSnapshotRequest {
                format: quatiara::v0::TelemetryFormat::Openmetrics as i32,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        inspect
            .watch_events(quatiara::v0::WatchEventsRequest {
                kinds: vec![],
                cotis_id: String::new(),
                follow: false,
                tail_events: 1,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        inspect
            .watch_events(quatiara::v0::WatchEventsRequest {
                kinds: vec![quatiara::v0::NodeEventKind::HardwareAlert as i32],
                cotis_id: String::new(),
                follow: false,
                tail_events: 1,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        inspect
            .generate_support_bundle(GenerateSupportBundleRequest {
                cotis_id: String::new(),
                sanitize_secrets: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Wave 5: Dynamic HardwareRead revocation also denies GetHardwareInventory; Topology stays readable,
    // plus StorageDiskUsage, CotisStats, and CotisExec RBAC checks.
    assert_eq!(
        node.get_hardware_inventory(quatiara::v0::GetHardwareInventoryRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_node
            .get_hardware_inventory(quatiara::v0::GetHardwareInventoryRequest {})
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert!(
        aud_storage
            .get_storage_disk_usage(quatiara::v0::GetStorageDiskUsageRequest {})
            .await
            .is_ok()
    );
    assert!(
        aud_cotis
            .list_cotis_stats(quatiara::v0::ListCotisStatsRequest {})
            .await
            .is_ok()
    );
    assert!(
        aud_cotis
            .get_cotis_stats(quatiara::v0::GetCotisStatsRequest {
                cotis_id: "gw-app".to_owned(),
            })
            .await
            .is_ok()
    );
    assert_eq!(
        aud_cotis
            .stream_cotis_logs(quatiara::v0::StreamCotisLogsRequest {
                cotis_id: "gw-app".to_owned(),
                follow: false,
                tail_lines: 5,
                since_unix_ms: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        cotis
            .stream_cotis_logs(quatiara::v0::StreamCotisLogsRequest {
                cotis_id: "oquenad".to_owned(),
                follow: false,
                tail_lines: 5,
                since_unix_ms: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Wave 5 Batch 2: Nested Cotis allocation RBAC through oquenad -> ocad.
    let nested_child_spec = |id: &str, parent: &str| quatiara::v0::CotisSpec {
        cotis_id: id.to_owned(),
        parent_cotis_id: parent.to_owned(),
        tier: quatiara::v0::CotisTier::Oci as i32,
        image_ref: "oci://local/child".to_owned(),
        command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
        trusted_workload: true,
        limits: Some(quatiara::v0::ResourceLimits {
            memory_max_bytes: 8 * 1024 * 1024,
            cpu_quota_micros: 20_000,
            cpu_period_micros: 100_000,
            pids_max: 4,
            io_weight: 50,
        }),
        ..Default::default()
    };
    assert_eq!(
        cotis
            .allocate_cotis(quatiara::v0::AllocateCotisRequest {
                spec: Some(nested_child_spec("gw-child-bad", "oquenad")),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        aud_cotis
            .allocate_cotis(quatiara::v0::AllocateCotisRequest {
                spec: Some(nested_child_spec("gw-child-aud", "gw-app")),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    let nested_resp = cotis
        .allocate_cotis(quatiara::v0::AllocateCotisRequest {
            spec: Some(nested_child_spec("gw-child-ok", "gw-app")),
        })
        .await
        .unwrap()
        .into_inner()
        .cotis
        .unwrap();
    assert_eq!(nested_resp.spec.unwrap().parent_cotis_id, "gw-app");
    cotis
        .free_cotis(quatiara::v0::FreeCotisRequest {
            cotis_id: "gw-child-ok".to_owned(),
        })
        .await
        .unwrap();

    h_gw.shutdown().await.unwrap();
    h_maian.shutdown().await.unwrap();
    h_oca.shutdown().await.unwrap();
    h_pisan.shutdown().await.unwrap();
    h_aron.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}

#[test]
fn reset_node_shreds_factotum_signer_sealed_and_software_keys() {
    let tpm = arond::tpm::MockTpmDevice::healthy();

    // 1. TPM-sealed Factotum key persisted by arond is wiped by clear_tpm_seal_artifacts.
    let sealed_dir = tempfile::tempdir().unwrap();
    let sealed_state = sealed_dir.path().join("state");
    let sealed_luks = sealed_dir.path().join("state-luks.sealed");
    fs::write(&sealed_luks, b"luks-sealed").unwrap();
    let before_sealed =
        arond::jwt::FactotumSigner::load_or_generate_with_tpm(&sealed_state, &tpm).unwrap();
    let before_sealed_pub = before_sealed.public_key_bytes().to_vec();
    let sealed_key_path = sealed_state.join(ibitus_cotis_rt::ARON_JWT_SIGNER_SEALED_REL);
    assert!(sealed_key_path.exists());

    oquenad::reset::clear_tpm_seal_artifacts(&sealed_luks, &sealed_state).unwrap();
    assert!(!sealed_luks.exists());
    assert!(!sealed_key_path.exists());

    let after_sealed =
        arond::jwt::FactotumSigner::load_or_generate_with_tpm(&sealed_state, &tpm).unwrap();
    assert_ne!(
        after_sealed.public_key_bytes(),
        before_sealed_pub.as_slice()
    );

    // 2. Software-custody PKCS#8 Factotum key persisted by arond is wiped without wiping state_dir.
    let sw_dir = tempfile::tempdir().unwrap();
    let sw_state = sw_dir.path().join("state");
    let sw_luks = sw_dir.path().join("state-luks.sealed");
    fs::write(&sw_luks, b"luks-sealed").unwrap();
    let before_sw = arond::jwt::FactotumSigner::load_or_generate(&sw_state).unwrap();
    let before_sw_pub = before_sw.public_key_bytes().to_vec();
    let sw_key_path = sw_state.join(ibitus_cotis_rt::ARON_JWT_SIGNER_PKCS8_REL);
    assert!(sw_key_path.exists());

    oquenad::reset::clear_tpm_seal_artifacts(&sw_luks, &sw_state).unwrap();
    assert!(!sw_luks.exists());
    assert!(!sw_key_path.exists());

    let after_sw = arond::jwt::FactotumSigner::load_or_generate(&sw_state).unwrap();
    assert_ne!(after_sw.public_key_bytes(), before_sw_pub.as_slice());
}
