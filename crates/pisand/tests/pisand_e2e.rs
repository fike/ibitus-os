// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration test for `pisand` (`PisanService` + real read-only host netlink).

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hyper_util::rt::TokioIo;
use pisand::netlink::{LinuxNetlinkDriver, MockNetlinkDriver, NetlinkDriver};
use pisand::server::serve_uds_with_shutdown;
use pisand::service::PisanState;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::{
    ConfigureInterfaceRequest, ConfigureWireGuardPeerRequest, GetDatapathStatsRequest,
    GetMeshStatusRequest, ListInterfacesRequest,
};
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
async fn pisand_lists_configures_interfaces_and_persists_wireguard_peers() {
    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys_net");
    let eth0 = sys_net.join("eth0");
    fs::create_dir_all(&eth0).unwrap();
    fs::write(eth0.join("ifindex"), "2\n").unwrap();
    fs::write(eth0.join("mtu"), "1500\n").unwrap();
    fs::write(eth0.join("operstate"), "up\n").unwrap();

    let mock_nl = Arc::new(MockNetlinkDriver {
        addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
        mtus: Mutex::new(HashMap::new()),
    });

    let mut state = PisanState::new(dir.path(), mock_nl).unwrap();
    state.sys_net_root = sys_net;
    state.bpf_root = dir.path().join("bpf");
    let state = Arc::new(state);

    let uds = dir.path().join("pisand.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, state, std::future::pending());
    let mut client = PisanServiceClient::new(connect_uds(uds).await);

    let ifaces = client
        .list_interfaces(ListInterfacesRequest {})
        .await
        .unwrap()
        .into_inner()
        .interfaces;
    assert_eq!(ifaces.len(), 1);
    assert_eq!(ifaces[0].cidr_addrs, vec!["10.0.2.15/24"]);

    let configured = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1420,
            cidr_addrs: vec!["10.42.0.10/24".to_owned()],
            vlan_id: 0,
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(configured.cidr_addrs, vec!["10.42.0.10/24"]);

    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 12,
                cidr_addrs: vec![],
                vlan_id: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth99".to_owned(),
                mtu: 1500,
                cidr_addrs: vec![],
                vlan_id: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let pubkey = STANDARD.encode([9u8; 32]);
    let wg_ok = client
        .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
            interface_name: "wg0".to_owned(),
            peer_public_key_b64: pubkey.clone(),
            endpoint: "198.51.100.10:51820".to_owned(),
            allowed_ips: vec!["10.100.0.2/32".to_owned()],
            persistent_keepalive_secs: 25,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(wg_ok.configured);
    // Update existing peer entry idempotently.
    assert!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: pubkey,
                endpoint: "198.51.100.11:51820".to_owned(),
                allowed_ips: vec!["10.100.0.0/24".to_owned()],
                persistent_keepalive_secs: 15,
            })
            .await
            .unwrap()
            .into_inner()
            .configured
    );

    // Reject malformed WireGuard key, bad endpoint, and bad CIDR.
    assert_eq!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: "invalid-key".to_owned(),
                endpoint: "198.51.100.10:51820".to_owned(),
                allowed_ips: vec![],
                persistent_keepalive_secs: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: STANDARD.encode([8u8; 32]),
                endpoint: "missing-port".to_owned(),
                allowed_ips: vec![],
                persistent_keepalive_secs: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: STANDARD.encode([8u8; 32]),
                endpoint: "198.51.100.12:51820".to_owned(),
                allowed_ips: vec!["not-a-cidr".to_owned()],
                persistent_keepalive_secs: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let mesh = client
        .get_mesh_status(GetMeshStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(mesh.wireguard_active);
    assert_eq!(mesh.active_peers, 1);

    let stats = client
        .get_datapath_stats(GetDatapathStatsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stats.sockmap_bypassed_packets, 0);

    // Smoke-test real host read-only NETLINK_ROUTE RTM_GETADDR dump (unprivileged allowed).
    let live_addrs = LinuxNetlinkDriver.dump_addrs().unwrap();
    assert!(
        live_addrs
            .values()
            .flatten()
            .any(|a| a.starts_with("127.0.0.1/"))
    );

    handle.shutdown().await.unwrap();
}
