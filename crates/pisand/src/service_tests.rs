// SPDX-License-Identifier: Apache-2.0
//! Additional unit tests covering `PisanServiceImpl` validation and error paths.

use std::fs;
use std::sync::Arc;

use ibitus_cotis_rt::{PeerAuthPolicy, PeerCredentials};
use quatiara::v0::pisan_service_server::PisanService;
use quatiara::v0::{
    ConfigureInterfaceRequest, ConfigureWireGuardPeerRequest, GetDatapathStatsRequest,
    GetMeshStatusRequest, ListInterfacesRequest, RemoveWireGuardPeerRequest,
};
use tempfile::tempdir;
use tonic::{Code, Request};

use super::{PisanState, PisandServiceImpl};
use crate::netlink::RecordingNetlinkDriver;

fn authed<T>(msg: T, uid: u32) -> Request<T> {
    let mut req = Request::new(msg);
    req.extensions_mut().insert(PeerCredentials {
        uid,
        gid: 0,
        pid: Some(42),
        cgroup_path: None,
    });
    req
}

#[tokio::test]
async fn covers_pisand_service_validation_stats_and_wg_error_branches() {
    let dir = tempdir().unwrap();
    let sys_net = dir.path().join("sys/class/net");
    let eth0 = sys_net.join("eth0");
    fs::create_dir_all(&eth0).unwrap();
    fs::write(eth0.join("ifindex"), "2\n").unwrap();
    fs::write(eth0.join("mtu"), "1500\n").unwrap();
    fs::write(eth0.join("operstate"), "up\n").unwrap();
    fs::write(eth0.join("flags"), "0x1003\n").unwrap();

    let uid = rustix::process::geteuid().as_raw();
    let nl = Arc::new(RecordingNetlinkDriver::default());
    let mut state = PisanState::new(dir.path(), nl).unwrap().with_peer_policies(
        PeerAuthPolicy::allow_uids(vec![uid]),
        PeerAuthPolicy::allow_uids(vec![uid]),
    );
    state.sys_net_root = sys_net;
    state.bpf_root = dir.path().join("bpf");
    state.set_resolv_conf_path(dir.path().join("resolv.conf"));
    let svc = PisandServiceImpl::new(Arc::new(state));

    // Read RPCs succeed for authorized peer.
    assert!(
        !svc.list_interfaces(authed(ListInterfacesRequest {}, uid))
            .await
            .unwrap()
            .into_inner()
            .interfaces
            .is_empty()
    );
    assert!(
        svc.get_mesh_status(authed(GetMeshStatusRequest {}, uid))
            .await
            .is_ok()
    );
    assert!(
        svc.get_datapath_stats(authed(GetDatapathStatsRequest {}, uid))
            .await
            .is_ok()
    );

    // Invalid interface name, invalid MTU, invalid CIDR, invalid DNS.
    for req in [
        ConfigureInterfaceRequest {
            name: "../bad".to_owned(),
            mtu: 1500,
            ..Default::default()
        },
        ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 100,
            ..Default::default()
        },
        ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            cidr_addrs: vec!["not-a-cidr".to_owned()],
            ..Default::default()
        },
        ConfigureInterfaceRequest {
            name: "eth0".to_owned(),
            mtu: 1500,
            dns_servers: vec!["not-an-ip".to_owned()],
            ..Default::default()
        },
    ] {
        assert_eq!(
            svc.configure_interface(authed(req, uid))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }

    // WireGuard peer validation failures & remove non-existent peer.
    assert_eq!(
        svc.configure_wire_guard_peer(authed(
            ConfigureWireGuardPeerRequest {
                interface_name: "../bad".to_owned(),
                ..Default::default()
            },
            uid
        ))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.configure_wire_guard_peer(authed(
            ConfigureWireGuardPeerRequest {
                interface_name: "wg0".to_owned(),
                peer_public_key_b64: "not-a-key".to_owned(),
                ..Default::default()
            },
            uid
        ))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        svc.remove_wire_guard_peer(authed(
            RemoveWireGuardPeerRequest {
                interface_name: "../bad".to_owned(),
                peer_public_key_b64: "bad".to_owned(),
            },
            uid
        ))
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
}
