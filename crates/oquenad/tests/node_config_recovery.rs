// SPDX-License-Identifier: Apache-2.0
//! End-to-end `tecus` WAL backend crash-recovery tests against live `pisand` and `pisasud` UDS servers.

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use oquenad::{BackendEndpoints, NodeState, TelemetryMode};
use pisand::dhcp::MockDhcpTransport;
use pisand::netlink::MockNetlinkDriver;
use pisand::service::PisanState;
use pisand::slaac::MockSlaacTransport;
use pisand::wg_netlink::MockWireGuardDriver;
use pisasud::state::PisasuState;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{CreateVolumeRequest, ListVolumesRequest};
use tecus::{JsonlSagaStore, SagaEvent, SagaEventKind, SagaId, SagaRunner, SagaStore};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::transport::Endpoint;
use tower::service_fn;

async fn connect_uds(
    path: std::path::PathBuf,
) -> Result<tonic::transport::Channel, Box<dyn std::error::Error + Send + Sync>> {
    let channel = Endpoint::from_shared("http://localhost")?
        .connect_with_connector(service_fn(move |_| {
            let p = path.clone();
            async move {
                let s = UnixStream::connect(&p).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }))
        .await?;
    Ok(channel)
}

#[tokio::test]
async fn recovers_crashed_backend_steps_against_live_pisand_and_pisasud_and_reports_unreachable() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Start live pisasud with one created volume and one absent (mid-step crash) volume.
    let pisasu_uds = dir.path().join("pisasud.sock");
    let pisasu_state = Arc::new(
        PisasuState::open(
            &state_dir,
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
            )),
            "0.2.0",
            &"1".repeat(64),
        )
        .unwrap(),
    );
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        pisasu_state,
        std::future::pending(),
    );

    let mut st_client = StorageServiceClient::new(connect_uds(pisasu_uds.clone()).await.unwrap());
    st_client
        .create_volume(CreateVolumeRequest {
            volume_id: "orphan-vol".to_owned(),
            size_bytes: 4_096,
        })
        .await
        .unwrap();
    assert_eq!(
        st_client
            .list_volumes(ListVolumesRequest {})
            .await
            .unwrap()
            .into_inner()
            .volumes
            .len(),
        1
    );

    // Start live pisand with eth0 (mtu 1420) and wg0.
    let pisan_uds = dir.path().join("pisand.sock");
    let sys_net = dir.path().join("sys_net");
    fs::create_dir_all(sys_net.join("eth0")).unwrap();
    fs::write(sys_net.join("eth0/ifindex"), "2\n").unwrap();
    fs::write(sys_net.join("eth0/mtu"), "1500\n").unwrap();
    fs::write(sys_net.join("eth0/operstate"), "up\n").unwrap();
    fs::create_dir_all(sys_net.join("wg0")).unwrap();
    fs::write(sys_net.join("wg0/ifindex"), "3\n").unwrap();
    fs::write(sys_net.join("wg0/mtu"), "1420\n").unwrap();
    fs::write(sys_net.join("wg0/operstate"), "unknown\n").unwrap();
    fs::write(sys_net.join("wg0/flags"), "0x91\n").unwrap();
    fs::write(sys_net.join("wg0/uevent"), "DEVTYPE=wireguard\n").unwrap();
    let nl = Arc::new(MockNetlinkDriver {
        addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
        mtus: Mutex::new(HashMap::from([(2u32, 1420u32)])),
        admin_up_calls: Mutex::new(HashMap::new()),
    });
    let mut ps = PisanState::new(&state_dir, nl.clone()).unwrap();
    ps.sys_net_root = sys_net;
    ps.wg_driver = Arc::new(MockWireGuardDriver::default());
    ps.dhcp_transport = Arc::new(MockDhcpTransport::default());
    ps.slaac_transport = Arc::new(MockSlaacTransport::default());
    ps.set_resolv_conf_path(dir.path().join("resolv.conf"));
    let ps_arc = Arc::new(ps);
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        ps_arc.clone(),
        std::future::pending(),
    );

    // Seed an incomplete `apply_node_config` WAL saga covering interfaces, WG peers, and volumes
    // (including a non-existent `never-created-vol` to verify NotFound idempotency).
    let wal_path = state_dir.join("tecus/oquenad-recover.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).unwrap());
    let saga_id = SagaId::from_string("APPLY-CRASH-BACKEND-1");
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let peer_added = STANDARD.encode(
        aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose(),
    );
    let peer_restored = STANDARD.encode(
        aws_lc_rs::rand::generate::<[u8; 32]>(&rng)
            .unwrap()
            .expose(),
    );
    // Pre-seed wg0 with peer_added so MockWireGuardDriver knows wg0 and recovery removes it.
    let mut pisan_client = quatiara::v0::pisan_service_client::PisanServiceClient::new(
        connect_uds(pisan_uds.clone()).await.unwrap(),
    );
    pisan_client
        .configure_wire_guard_peer(quatiara::v0::ConfigureWireGuardPeerRequest {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: peer_added.clone(),
            endpoint: "198.51.100.20:51820".to_owned(),
            allowed_ips: vec!["10.98.0.0/24".to_owned()],
            persistent_keepalive_secs: 15,
        })
        .await
        .unwrap();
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
            SagaEventKind::StepStarted {
                step: "reconcile_interfaces".to_owned(),
                context: Some(serde_json::json!({
                    "restore_interfaces": [{
                        "name": "eth0",
                        "mtu": 1500,
                        "cidr_addrs": ["10.0.2.15/24"],
                        "vlan_id": 0,
                        "dhcp_v4": false,
                        "slaac_v6": false,
                        "dns_servers": ["1.1.1.1"],
                    }]
                })),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            3,
            SagaEventKind::StepSucceeded {
                step: "reconcile_interfaces".to_owned(),
                context: None,
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            4,
            SagaEventKind::StepStarted {
                step: "reconcile_wireguard_peers".to_owned(),
                context: Some(serde_json::json!({
                    "remove_peers": [{
                        "interface_name": "wg0",
                        "peer_public_key_b64": peer_added,
                    }],
                    "restore_peers": [{
                        "interface_name": "wg0",
                        "peer_public_key_b64": peer_restored,
                        "endpoint": "198.51.100.10:51820",
                        "allowed_ips": ["10.99.0.0/24"],
                        "persistent_keepalive_secs": 25,
                    }]
                })),
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            5,
            SagaEventKind::StepSucceeded {
                step: "reconcile_wireguard_peers".to_owned(),
                context: None,
            },
        ))
        .unwrap();
    store
        .append(SagaEvent::new(
            saga_id.clone(),
            6,
            SagaEventKind::StepStarted {
                step: "reconcile_volumes".to_owned(),
                context: Some(serde_json::json!({
                    "delete_volumes": ["orphan-vol", "never-created-vol"]
                })),
            },
        ))
        .unwrap();

    let node_state = Arc::new(
        NodeState::with_backends(
            "node-rec",
            "ibitus.internal",
            SagaRunner::new(store),
            TelemetryMode::Live,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: Some(pisan_uds),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_state_dir(&state_dir),
    );
    // Run via spawn_blocking (matching `start_listeners`) so in-process server tasks stay polled.
    let node_state_rec = Arc::clone(&node_state);
    let report = tokio::task::spawn_blocking(move || node_state_rec.recover_incomplete_sagas())
        .await
        .unwrap()
        .unwrap();
    assert!(report.failed.is_empty(), "failed={:?}", report.failed);
    assert_eq!(report.recovered, vec![saga_id]);

    // Verify orphan-vol deleted, eth0 MTU restored to 1500, and dns written to resolv.conf.
    assert!(
        st_client
            .list_volumes(ListVolumesRequest {})
            .await
            .unwrap()
            .into_inner()
            .volumes
            .is_empty()
    );
    assert_eq!(*nl.mtus.lock().unwrap().get(&2u32).unwrap(), 1500);
    assert!(
        fs::read_to_string(dir.path().join("resolv.conf"))
            .unwrap()
            .contains("1.1.1.1")
    );

    // Unreachable backend UDS with non-empty undo list MUST report failure in RecoveryReport::failed.
    let bad_wal = state_dir.join("tecus/oquenad-recover-fail.jsonl");
    let bad_store = Arc::new(JsonlSagaStore::open(&bad_wal).unwrap());
    let fail_saga = SagaId::from_string("APPLY-CRASH-FAIL-1");
    bad_store
        .append(SagaEvent::new(
            fail_saga.clone(),
            1,
            SagaEventKind::Started {
                saga_name: "apply_node_config".to_owned(),
            },
        ))
        .unwrap();
    bad_store
        .append(SagaEvent::new(
            fail_saga.clone(),
            2,
            SagaEventKind::StepStarted {
                step: "reconcile_volumes".to_owned(),
                context: Some(serde_json::json!({
                    "delete_volumes": ["orphan-vol"]
                })),
            },
        ))
        .unwrap();
    let bad_state = NodeState::with_backends(
        "node-rec",
        "ibitus.internal",
        SagaRunner::new(bad_store),
        TelemetryMode::Live,
        BackendEndpoints::empty(),
    )
    .unwrap()
    .with_state_dir(&state_dir);
    let fail_report = bad_state.recover_incomplete_sagas().unwrap();
    assert!(fail_report.recovered.is_empty());
    assert_eq!(fail_report.failed.len(), 1);
    assert_eq!(fail_report.failed[0].0, fail_saga);

    h_pisan.shutdown().await.unwrap();
    ps_arc.shutdown_background_tasks().await;
    h_pisasu.shutdown().await.unwrap();
}
