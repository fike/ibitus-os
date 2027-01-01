// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration test for `pisand` (`PisanService` + real read-only host netlink,
//! WireGuard Generic Netlink mock, loopback UDP DHCPv4, SLAAC, VLANs, routes, and DNS).

use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hyper_util::rt::TokioIo;
use pisand::dhcp::{DhcpMessage, DhcpMessageType, UdpDhcpTransport};
use pisand::netlink::{LinuxNetlinkDriver, NetlinkDriver, RecordingNetlinkDriver};
use pisand::server::serve_uds_with_shutdown;
use pisand::service::PisanState;
use pisand::slaac::MockSlaacTransport;
use pisand::wg_netlink::MockWireGuardDriver;
use quatiara::v0::pisan_service_client::PisanServiceClient;
use quatiara::v0::{
    ConfigureInterfaceRequest, ConfigureWireGuardPeerRequest, GetDatapathStatsRequest,
    GetMeshStatusRequest, ListInterfacesRequest, RemoveWireGuardPeerRequest, StaticRoute,
};
use tempfile::tempdir;
use tokio::net::{UdpSocket, UnixListener, UnixStream};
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
async fn pisand_lists_configures_vlans_routes_wg_and_stats() {
    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys_net");
    let eth0 = sys_net.join("eth0");
    fs::create_dir_all(&eth0).unwrap();
    fs::write(eth0.join("ifindex"), "2\n").unwrap();
    fs::write(eth0.join("mtu"), "1500\n").unwrap();
    fs::write(eth0.join("operstate"), "down\n").unwrap();
    fs::write(eth0.join("flags"), "0x1003\n").unwrap();
    fs::write(eth0.join("address"), "52:54:00:12:34:56\n").unwrap();

    let rec_nl = Arc::new(RecordingNetlinkDriver {
        addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
        ..Default::default()
    });
    let mock_wg = Arc::new(MockWireGuardDriver::default());
    let resolv_path = dir.path().join("run/resolv.conf");

    let mut state = PisanState::new(dir.path(), rec_nl.clone()).unwrap();
    state.sys_net_root = sys_net.clone();
    state.bpf_root = dir.path().join("bpf");
    state.wg_driver = mock_wg.clone();
    state.set_resolv_conf_path(&resolv_path);
    let state = Arc::new(state);

    let uds = dir.path().join("pisand.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&state), std::future::pending());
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
            dns_servers: vec!["1.1.1.1".to_owned()],
            static_routes: vec![StaticRoute {
                destination_cidr: "10.20.0.0/16".to_owned(),
                gateway: "10.42.0.1".to_owned(),
                metric: 100,
            }],
            ..Default::default()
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
    assert_eq!(rec_nl.routes.lock().unwrap().len(), 1);
    assert!(
        fs::read_to_string(&resolv_path)
            .unwrap()
            .contains("nameserver 1.1.1.1\n")
    );

    // IPv6 MTU < 1280 rejected per RFC 8200.
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                mtu: 1200,
                cidr_addrs: vec!["fd00::1/64".to_owned()],
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Mismatched route IP family and invalid DNS rejected.
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth0".to_owned(),
                static_routes: vec![StaticRoute {
                    destination_cidr: "10.20.0.0/16".to_owned(),
                    gateway: "fe80::1".to_owned(),
                    metric: 10,
                }],
                ..Default::default()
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
                dns_servers: vec!["not-an-ip".to_owned()],
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Reject invalid route gateways (unspecified, multicast, whitespace, malformed) and
    // VLAN interface names > 15 chars, and IPv6 MTU < 1280 with slaac_v6.
    for bad_gw in ["0.0.0.0", "224.0.0.1", " 10.42.0.1 ", "bad-gw"] {
        assert_eq!(
            client
                .configure_interface(ConfigureInterfaceRequest {
                    name: "eth0".to_owned(),
                    static_routes: vec![StaticRoute {
                        destination_cidr: "10.20.0.0/16".to_owned(),
                        gateway: bad_gw.to_owned(),
                        metric: 10,
                    }],
                    ..Default::default()
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "very_long_nic01".to_owned(),
                vlan_id: 100,
                ..Default::default()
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
                mtu: 1200,
                slaac_v6: true,
                ..Default::default()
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
                ..Default::default()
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
                vlan_id: 5000,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // Live VLAN sub-interface creation (`vlan_id: 100` -> `eth0.100`).
    let vlan_resp = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["172.16.100.2/24".to_owned()],
            vlan_id: 100,
            dns_servers: vec!["172.16.100.1".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(vlan_resp.name, "eth0.100");
    assert!(vlan_resp.up);
    assert_eq!(vlan_resp.cidr_addrs, vec!["172.16.100.2/24".to_owned()]);
    assert_eq!(rec_nl.vlans.lock().unwrap().len(), 1);
    let resolv_after_vlan = fs::read_to_string(&resolv_path).unwrap();
    assert!(resolv_after_vlan.contains("nameserver 1.1.1.1\n"));
    assert!(resolv_after_vlan.contains("nameserver 172.16.100.1\n"));

    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "eth99".to_owned(),
                mtu: 1500,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let pubkey = STANDARD.encode([9u8; 32]);
    // Targeting an existing non-WireGuard interface (`eth0`) MUST fail closed with FailedPrecondition.
    assert_eq!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "eth0".to_owned(),
                peer_public_key_b64: pubkey.clone(),
                endpoint: "198.51.100.10:51820".to_owned(),
                allowed_ips: vec!["10.100.0.2/32".to_owned()],
                persistent_keepalive_secs: 25,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        client
            .remove_wire_guard_peer(RemoveWireGuardPeerRequest {
                interface_name: "eth0".to_owned(),
                peer_public_key_b64: pubkey.clone(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // Configuring peer on absent `wg1` creates the WireGuard link, generates key, and programs peer.
    let wg_created = client
        .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
            interface_name: "wg1".to_owned(),
            peer_public_key_b64: pubkey.clone(),
            endpoint: "198.51.100.10:51820".to_owned(),
            allowed_ips: vec!["10.100.0.2/32".to_owned()],
            persistent_keepalive_secs: 25,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(wg_created.configured);
    assert_eq!(
        fs::metadata(dir.path().join("pisan/wg-wg1.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let mesh_after_add = client
        .get_mesh_status(GetMeshStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(mesh_after_add.wireguard_active);
    assert_eq!(mesh_after_add.active_peers, 1);

    // Remove peer from `wg1` and verify idempotent absent removal.
    let rm = client
        .remove_wire_guard_peer(RemoveWireGuardPeerRequest {
            interface_name: "wg1".to_owned(),
            peer_public_key_b64: pubkey.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rm.removed);
    let rm_again = client
        .remove_wire_guard_peer(RemoveWireGuardPeerRequest {
            interface_name: "wg1".to_owned(),
            peer_public_key_b64: pubkey.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!rm_again.removed);

    // Seed synthetic WireGuard sysfs device `wg0` in down state (`flags=0x80`): wg0 itself is inactive.
    let wg0 = sys_net.join("wg0");
    fs::create_dir_all(&wg0).unwrap();
    fs::write(wg0.join("ifindex"), "3\n").unwrap();
    fs::write(wg0.join("mtu"), "1420\n").unwrap();
    fs::write(wg0.join("operstate"), "unknown\n").unwrap();
    fs::write(wg0.join("flags"), "0x80\n").unwrap();
    fs::write(wg0.join("uevent"), "DEVTYPE=wireguard\n").unwrap();
    assert_eq!(
        client
            .get_mesh_status(GetMeshStatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .active_peers,
        0
    );

    // Bring wg0 UP (`flags=0x91`) and configure peer + update idempotently: `configured: true`, `active_peers: 1`.
    fs::write(wg0.join("flags"), "0x91\n").unwrap();
    assert!(
        client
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
    assert!(
        client
            .configure_wire_guard_peer(ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: pubkey.clone(),
                endpoint: "198.51.100.12:51820".to_owned(),
                allowed_ips: vec!["10.100.1.0/24".to_owned()],
                persistent_keepalive_secs: 30,
            })
            .await
            .unwrap()
            .into_inner()
            .configured
    );
    assert_eq!(
        fs::metadata(dir.path().join("pisan/wireguard.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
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

    state.shutdown_background_tasks().await;
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn pisand_dhcpv4_slaac_and_multi_interface_dns_reconcile_and_cancel() {
    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys_net");
    for (name, idx, mac) in [
        ("eth0", "2", "52:54:00:aa:00:01"),
        ("eth1", "3", "52:54:00:aa:00:02"),
    ] {
        let d = sys_net.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("ifindex"), format!("{idx}\n")).unwrap();
        fs::write(d.join("mtu"), "1500\n").unwrap();
        fs::write(d.join("flags"), "0x1003\n").unwrap();
        fs::write(d.join("address"), format!("{mac}\n")).unwrap();
    }

    // Loopback UDP DHCPv4 server
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                break;
            };
            let Ok(req) = DhcpMessage::decode(&buf[..n]) else {
                continue;
            };
            let reply_type = match req.msg_type {
                DhcpMessageType::Discover => DhcpMessageType::Offer,
                DhcpMessageType::Request => DhcpMessageType::Ack,
                _ => continue,
            };
            let reply = DhcpMessage {
                op: 2,
                xid: req.xid,
                flags: 0,
                ciaddr: Ipv4Addr::UNSPECIFIED,
                yiaddr: Ipv4Addr::new(10, 77, 0, 25),
                mac: req.mac,
                msg_type: reply_type,
                subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                routers: vec![Ipv4Addr::new(10, 77, 0, 1)],
                dns_servers: vec![Ipv4Addr::new(10, 77, 0, 53)],
                requested_ip: None,
                lease_time_secs: Some(60),
                server_id: Some(Ipv4Addr::new(10, 77, 0, 1)),
                t1_secs: Some(30),
                t2_secs: Some(52),
            };
            let _ = srv.send_to(&reply.encode(), peer).await;
        }
    });

    let rec_nl = Arc::new(RecordingNetlinkDriver::default());
    let resolv_path = dir.path().join("run/resolv.conf");
    let mut state = PisanState::new(dir.path(), rec_nl.clone()).unwrap();
    state.sys_net_root = sys_net;
    state.dhcp_transport = Arc::new(UdpDhcpTransport::with_loopback_server(srv_addr));
    state.slaac_transport = Arc::new(MockSlaacTransport::default());
    state.dhcp_initial_timeout = Duration::from_secs(2);
    state.slaac_initial_timeout = Duration::from_millis(200);
    state.set_resolv_conf_path(&resolv_path);
    let state = Arc::new(state);

    let uds = dir.path().join("pisand-dyn.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&state), std::future::pending());
    let mut client = PisanServiceClient::new(connect_uds(uds).await);

    // Enable DHCPv4 + SLAAC on eth0, plus static DNS on eth1.
    let eth0_cfg = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            dhcp_v4: true,
            slaac_v6: true,
            dns_servers: vec!["9.9.9.9".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert!(eth0_cfg.cidr_addrs.iter().any(|c| c == "10.77.0.25/24"));
    let slaac_cidr = eth0_cfg
        .cidr_addrs
        .iter()
        .find(|c| c.starts_with("fd00:10::") && c.ends_with("/64"))
        .cloned()
        .expect("RFC 7217 opaque SLAAC address assigned");
    assert_ne!(
        slaac_cidr, "fd00:10::5054:ff:feaa:1/64",
        "SLAAC must emit opaque IID rather than EUI-64"
    );
    assert_eq!(state.dhcp_manager.active_task_count(), 1);
    assert_eq!(state.slaac_manager.active_task_count(), 1);

    client
        .configure_interface(ConfigureInterfaceRequest {
            name: "eth1".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["192.168.10.2/24".to_owned()],
            dns_servers: vec!["8.8.8.8".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap();

    let resolv_text = fs::read_to_string(&resolv_path).unwrap();
    assert!(resolv_text.contains("nameserver 9.9.9.9\n"));
    assert!(resolv_text.contains("nameserver 10.77.0.53\n"));
    assert!(resolv_text.contains("nameserver fd00:10::53\n"));
    assert!(resolv_text.contains("nameserver 8.8.8.8\n"));

    // Disable DHCPv4 and SLAAC on eth0: cancels background tasks, clears eth0 dynamic DNS,
    // removes eth0 DHCP lease, while preserving eth1's 8.8.8.8!
    client
        .configure_interface(ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(state.dhcp_manager.active_task_count(), 0);
    assert_eq!(state.slaac_manager.active_task_count(), 0);
    assert!(state.dhcp_manager.load_leases().unwrap().is_empty());
    let resolv_after_disable = fs::read_to_string(&resolv_path).unwrap();
    assert!(!resolv_after_disable.contains("10.77.0.53"));
    assert!(!resolv_after_disable.contains("fd00:10::53"));
    assert!(resolv_after_disable.contains("nameserver 8.8.8.8\n"));
    assert!(
        rec_nl
            .dump_addrs()
            .unwrap()
            .get(&2)
            .is_none_or(|list| !list.contains(&slaac_cidr)),
        "disabling slaac_v6 must remove tracked SLAAC address"
    );
    assert!(
        !rec_nl
            .routes
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.ifindex == 2 && matches!(r.dst_ip, std::net::IpAddr::V6(_))),
        "disabling slaac_v6 must remove tracked SLAAC default route"
    );

    state.shutdown_background_tasks().await;
    srv_task.abort();
    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn pisand_datacenter_bond_vlan_vrf_bridge_and_sysctl_e2e() {
    use pisand::datacenter::{
        BondConfig, BondMode, BondXmitHashPolicy, BridgeConfig, DatacenterLinkKind,
        DatacenterLinkSpec, VrfConfig, apply_datacenter_link, load_datacenter_links,
    };
    use pisand::sysctl::{
        PERMANENTLY_DENIED_SECURITY_SYSCTLS, SysctlError, SysctlKey, SysctlValue,
        apply_sysctl_to_root, apply_sysctls_to_root,
    };

    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys_net");
    for (name, idx) in [("eth0", "2"), ("eth1", "3")] {
        let d = sys_net.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("ifindex"), format!("{idx}\n")).unwrap();
    }

    let rec_nl = Arc::new(RecordingNetlinkDriver::default());
    let mut state = PisanState::new(dir.path(), rec_nl.clone()).unwrap();
    state.sys_net_root = sys_net;

    // 1. Create 802.3ad bond0 enslaving eth0 + eth1 (must bring slaves down first).
    let bond0 = apply_datacenter_link(
        &state,
        &DatacenterLinkSpec {
            name: "bond0".to_owned(),
            mtu: 9000,
            admin_up: true,
            kind: DatacenterLinkKind::Bond(BondConfig {
                mode: BondMode::Ieee8023ad,
                miimon_ms: 100,
                xmit_hash_policy: BondXmitHashPolicy::Layer34,
                lacp_rate_fast: true,
                min_links: 1,
            }),
            slaves: vec!["eth0".to_owned(), "eth1".to_owned()],
            master: None,
            cidrs: vec![],
        },
    )
    .unwrap();
    assert_eq!(bond0.kind, "bond");
    assert_eq!(bond0.mtu, 9000);

    // 2. Create VLAN bond0.100 on top of bond0.
    let vlan_ifindex = rec_nl
        .create_vlan_link(bond0.ifindex, 100, "bond0.100")
        .unwrap();
    assert_eq!(
        rec_nl
            .get_link_details("bond0.100")
            .unwrap()
            .unwrap()
            .parent_ifindex,
        Some(bond0.ifindex)
    );

    // 3. Create VRF vrf-prod (table=100) enslaving bond0.100, and VLAN-filtering bridge br0.
    let vrf = apply_datacenter_link(
        &state,
        &DatacenterLinkSpec {
            name: "vrf-prod".to_owned(),
            mtu: 0,
            admin_up: true,
            kind: DatacenterLinkKind::Vrf(VrfConfig { table_id: 100 }),
            slaves: vec!["bond0.100".to_owned()],
            master: None,
            cidrs: vec![("10.100.0.1".parse().unwrap(), 24)],
        },
    )
    .unwrap();
    let br0 = apply_datacenter_link(
        &state,
        &DatacenterLinkSpec {
            name: "br0".to_owned(),
            mtu: 1500,
            admin_up: true,
            kind: DatacenterLinkKind::Bridge(BridgeConfig {
                stp_enabled: false,
                vlan_filtering: true,
            }),
            slaves: vec![],
            master: Some("vrf-prod".to_owned()),
            cidrs: vec![],
        },
    )
    .unwrap();

    let enslavements = rec_nl.enslavements.lock().unwrap().clone();
    assert_eq!(
        enslavements,
        vec![
            (2, bond0.ifindex, true),
            (3, bond0.ifindex, true),
            (vlan_ifindex, vrf.ifindex, false),
            (br0.ifindex, vrf.ifindex, false),
        ]
    );
    assert_eq!(
        fs::metadata(dir.path().join("pisan/datacenter.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let persisted = load_datacenter_links(dir.path()).unwrap();
    assert_eq!(persisted.len(), 3);
    assert!(persisted.iter().any(|l| l.name == "bond0"));
    assert!(persisted.iter().any(|l| l.name == "vrf-prod"));
    assert!(persisted.iter().any(|l| l.name == "br0"));

    rec_nl.delete_link(br0.ifindex).unwrap();
    assert_eq!(rec_nl.get_link_info("br0").unwrap(), None);
    assert_eq!(*rec_nl.deleted_links.lock().unwrap(), vec![br0.ifindex]);

    // 4. Typed sysctl application and permanent security-key denial.
    let sysroot = dir.path().join("sysroot");
    let ip_fwd = sysroot.join("proc/sys/net/ipv4/ip_forward");
    let rp_filter = sysroot.join("proc/sys/net/ipv4/conf/all/rp_filter");
    let br_nf = sysroot.join("proc/sys/net/bridge/bridge-nf-call-iptables");
    for p in [&ip_fwd, &rp_filter, &br_nf] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "0\n").unwrap();
    }
    for denied in PERMANENTLY_DENIED_SECURITY_SYSCTLS {
        let err = apply_sysctls_to_root(
            &sysroot,
            &[
                ("net.ipv4.ip_forward".to_owned(), "1".to_owned()),
                ((*denied).to_owned(), "0".to_owned()),
            ],
        )
        .unwrap_err();
        assert!(matches!(err, SysctlError::SecurityDenied(_)));
        assert_eq!(fs::read_to_string(&ip_fwd).unwrap(), "0\n");
    }
    apply_sysctls_to_root(
        &sysroot,
        &[
            ("net.ipv4.ip_forward".to_owned(), "1".to_owned()),
            ("net.ipv4.conf.all.rp_filter".to_owned(), "1".to_owned()),
            (
                "net.bridge.bridge-nf-call-iptables".to_owned(),
                "1".to_owned(),
            ),
        ],
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&ip_fwd).unwrap(), "1\n");
    assert_eq!(fs::read_to_string(&rp_filter).unwrap(), "1\n");
    assert_eq!(fs::read_to_string(&br_nf).unwrap(), "1\n");
    assert!(
        apply_sysctl_to_root(
            &sysroot,
            SysctlKey::NetBridgeNfCallIptables,
            SysctlValue::U64(1)
        )
        .is_err()
    );
}

#[tokio::test]
async fn configure_interface_rpc_creates_bond_bridge_vrf_and_rejects_mismatches() {
    use quatiara::v0::{
        BondConfig as ProtoBondConfig, BondMode as ProtoBondMode,
        BondXmitHashPolicy as ProtoBondHashPolicy, BridgeConfig as ProtoBridgeConfig,
        LinkKind as ProtoLinkKind, VrfConfig as ProtoVrfConfig,
    };

    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys_net");
    for (name, idx) in [("eth0", "2"), ("eth1", "3")] {
        let d = sys_net.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("ifindex"), format!("{idx}\n")).unwrap();
        fs::write(d.join("mtu"), "1500\n").unwrap();
        fs::write(d.join("operstate"), "up\n").unwrap();
        fs::write(d.join("flags"), "0x1003\n").unwrap();
    }
    let rec_nl = Arc::new(RecordingNetlinkDriver::default());
    let mut state = PisanState::new(dir.path(), rec_nl.clone()).unwrap();
    state.sys_net_root = sys_net;
    state.set_resolv_conf_path(dir.path().join("resolv.conf"));
    let state = Arc::new(state);
    let uds = dir.path().join("pisand-dc.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, Arc::clone(&state), std::future::pending());
    let mut client = PisanServiceClient::new(connect_uds(uds).await);

    let bond = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "bond0".to_owned(),
            mtu: 9000,
            link_kind: ProtoLinkKind::Bond as i32,
            bond: Some(ProtoBondConfig {
                mode: ProtoBondMode::Ieee8023ad as i32,
                miimon_ms: 100,
                xmit_hash_policy: ProtoBondHashPolicy::Layer34 as i32,
                lacp_rate_fast: true,
                min_links: 1,
            }),
            slave_interfaces: vec!["eth0".to_owned(), "eth1".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(bond.name, "bond0");
    assert_eq!(bond.mtu, 9000);

    let vrf = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "vrf-k8s".to_owned(),
            link_kind: ProtoLinkKind::Vrf as i32,
            vrf: Some(ProtoVrfConfig { table_id: 120 }),
            cidr_addrs: vec!["10.120.0.1/24".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(vrf.name, "vrf-k8s");

    let br = client
        .configure_interface(ConfigureInterfaceRequest {
            name: "br-k8s".to_owned(),
            mtu: 1500,
            link_kind: ProtoLinkKind::Bridge as i32,
            bridge: Some(ProtoBridgeConfig {
                stp_enabled: false,
                vlan_filtering: true,
            }),
            master_interface: "vrf-k8s".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .interface
        .unwrap();
    assert_eq!(br.name, "br-k8s");

    // Reject missing VRF config and mismatched link_kind vs config.
    assert_eq!(
        client
            .configure_interface(ConfigureInterfaceRequest {
                name: "vrf-bad".to_owned(),
                link_kind: ProtoLinkKind::Vrf as i32,
                ..Default::default()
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
                link_kind: ProtoLinkKind::Physical as i32,
                bridge: Some(ProtoBridgeConfig {
                    stp_enabled: false,
                    vlan_filtering: true,
                }),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    state.shutdown_background_tasks().await;
    handle.shutdown().await.unwrap();
}
