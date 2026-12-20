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
    fs::write(eth0.join("operstate"), "down\n").unwrap();
    fs::write(eth0.join("flags"), "0x1003\n").unwrap();

    let mock_nl = Arc::new(MockNetlinkDriver {
        addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
        mtus: Mutex::new(HashMap::new()),
        admin_up_calls: Mutex::new(HashMap::new()),
    });

    let mut state = PisanState::new(dir.path(), mock_nl).unwrap();
    state.sys_net_root = sys_net.clone();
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
            dhcp_v4: false,
            slaac_v6: false,
            dns_servers: Vec::new(),
            static_routes: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(configured.mtu, 1420);
    assert!(configured.up);
    assert_eq!(
        configured.cidr_addrs,
        vec!["10.0.2.15/24".to_owned(), "10.42.0.10/24".to_owned()]
    );

    // IPv6 MTU < 1280 rejected per RFC 8200.
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1200,
                cidr_addrs: vec!["fd00::1/64".to_owned()],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 12,
                cidr_addrs: vec![],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 0,
                cidr_addrs: vec![],
                vlan_id: 5000,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 0,
                cidr_addrs: vec![],
                vlan_id: 100,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth99".to_owned(),
                mtu: 1500,
                cidr_addrs: vec![],
                vlan_id: 0,
                dhcp_v4: false,
                slaac_v6: false,
                dns_servers: Vec::new(),
                static_routes: Vec::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let pubkey = STANDARD.encode([9u8; 32]);
    // Without a kernel WireGuard device in sysfs, `configured` and `wireguard_active` stay false.
    let wg_absent = client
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
    assert!(!wg_absent.configured);
    let mesh_absent = client
        .get_mesh_status(GetMeshStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(!mesh_absent.wireguard_active);
    assert_eq!(mesh_absent.active_peers, 0);

    // Seed synthetic WireGuard sysfs device in down state (`flags=0x80`): still inactive.
    let wg0 = sys_net.join("wg0");
    fs::create_dir_all(&wg0).unwrap();
    fs::write(wg0.join("ifindex"), "3\n").unwrap();
    fs::write(wg0.join("mtu"), "1420\n").unwrap();
    fs::write(wg0.join("operstate"), "unknown\n").unwrap();
    fs::write(wg0.join("flags"), "0x80\n").unwrap();
    fs::write(wg0.join("uevent"), "DEVTYPE=wireguard\n").unwrap();
    assert!(
        !client
            .get_mesh_status(GetMeshStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .wireguard_active
    );

    // Bring wg0 UP (`flags=0x91`) and re-configure peer idempotently; configured stays false
    // until live NETLINK_GENERIC kernel programming lands (#16).
    fs::write(wg0.join("flags"), "0x91\n").unwrap();
    assert!(
        !client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: pubkey.clone(),
                endpoint: "198.51.100.11:51820".to_owned(),
                allowed_ips: vec!["10.100.0.0/24".to_owned()],
                persistent_keepalive_secs: 15,
            })
            .await
            .unwrap()
            .into_inner()
            .configured
    );
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.path().join("pisan/wireguard.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    // persistent_keepalive_secs > u16::MAX rejected.
    assert_eq!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: pubkey,
                endpoint: "198.51.100.11:51820".to_owned(),
                allowed_ips: vec!["10.100.0.0/24".to_owned()],
                persistent_keepalive_secs: u32::from(u16::MAX) + 1,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Reject A2.7 inputs: all-zero key, whitespace-padded key, `..` iface, `:` endpoint, missing port, bad CIDR.
    for (iface, key, endpoint, cidrs) in [
        (
            "wg0",
            STANDARD.encode([0u8; 32]),
            "198.51.100.10:51820",
            vec![],
        ),
        (
            "wg0",
            format!(" {} ", STANDARD.encode([8u8; 32])),
            "198.51.100.10:51820",
            vec![],
        ),
        (
            "..",
            STANDARD.encode([8u8; 32]),
            "198.51.100.10:51820",
            vec![],
        ),
        ("wg0", STANDARD.encode([8u8; 32]), ":", vec![]),
        ("wg0", STANDARD.encode([8u8; 32]), "missing-port", vec![]),
        (
            "wg0",
            STANDARD.encode([8u8; 32]),
            "198.51.100.12:51820",
            vec!["not-a-cidr"],
        ),
    ] {
        assert_eq!(
            client
                .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                    interface_name: iface.to_owned(),
                    peer_public_key_b64: key,
                    endpoint: endpoint.to_owned(),
                    allowed_ips: cidrs.into_iter().map(str::to_owned).collect(),
                    persistent_keepalive_secs: 0,
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }

    let mesh = client
        .get_mesh_status(GetMeshStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(mesh.wireguard_active);
    assert_eq!(mesh.active_peers, 0);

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
