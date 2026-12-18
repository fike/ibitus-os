// SPDX-License-Identifier: Apache-2.0
//! Integration tests exercising `ibctl` over mTLS UDS against an in-process `oquenad` server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arond::clock::SystemClockProbe;
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::Parser;
use ibctl::{IbctlCli, execute_cli};
use maiand::service::MaiandConfig;
use ocad::runtime::OcadRuntime;
use oquenad::{
    BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_tcp, serve_uds,
};
use pisand::netlink::MockNetlinkDriver;
use pisand::service::PisanState;
use pisasud::state::PisasuState;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use tecus::{InMemorySagaStore, JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{TcpListener, UnixListener};

#[tokio::test]
async fn ibctl_executes_node_and_pisasu_commands_in_table_and_json_over_uds() {
    let dir = tempdir().unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ibctl-test-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate().unwrap();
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
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let cli_key = KeyPair::generate().unwrap();
    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/alice"
            .try_into()
            .unwrap(),
    ));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&cert_path, cli_cert.pem()).unwrap();
    fs::write(&key_path, cli_key.serialize_pem()).unwrap();

    let (tls_cfg, _) = build_mtls_server_config(
        ca_cert.pem().as_bytes(),
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .unwrap();

    let runner = SagaRunner::new(Arc::new(InMemorySagaStore::new()));
    let state = Arc::new(NodeState::new("node-cli-01", "ibitus.internal", runner).unwrap());

    let uds_path = dir.path().join("oquenad.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let handle = serve_uds(listener, tls_cfg.clone(), state.clone());
    let endpoint = format!("unix://{}", uds_path.display());

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_handle = serve_tcp(tcp_listener, tls_cfg, state).unwrap();
    let https_endpoint = format!("https://{}", tcp_handle.local_addr().unwrap());

    let run = |ep: &str, extra: &[&str]| {
        let mut argv = vec![
            "ibctl",
            "--endpoint",
            ep,
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--client-cert",
            cert_path.to_str().unwrap(),
            "--client-key",
            key_path.to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let parsed = IbctlCli::try_parse_from(argv).unwrap();
        execute_cli(parsed)
    };

    let info_json = run(&endpoint, &["--output", "json", "node", "info"])
        .await
        .unwrap();
    assert!(info_json.contains("node-cli-01"));

    let info_tbl = run(&https_endpoint, &["node", "info"]).await.unwrap();
    assert!(info_tbl.contains("NODE_ID\tTRUST_DOMAIN"));

    let health_tbl = run(&endpoint, &["node", "health"]).await.unwrap();
    assert!(health_tbl.contains("CLOCK_SYNC"));
    assert!(health_tbl.contains("IPISD_RSS_BYTES"));
    let health_json = run(&https_endpoint, &["--output", "json", "node", "health"])
        .await
        .unwrap();
    assert!(health_json.contains("\"dm_verity_enforced\": true"));
    assert!(health_json.contains("\"ipisd_rss_bytes\": 0"));

    let cotes_tbl = run(&endpoint, &["node", "system-cotes"]).await.unwrap();
    assert!(cotes_tbl.contains("oquenad"));
    assert!(cotes_tbl.contains("arond"));
    let cotes_json = run(&endpoint, &["--output", "json", "node", "system-cotes"])
        .await
        .unwrap();
    assert!(cotes_json.contains("\"name\": \"oquenad\""));

    let status_json = run(&endpoint, &["--output", "json", "pisasu", "status"])
        .await
        .unwrap();
    assert!(status_json.contains("\"boot_confirmed\": false"));

    let confirm_tbl = run(&endpoint, &["pisasu", "confirm-boot", "--notes", "smoke"])
        .await
        .unwrap();
    assert!(confirm_tbl.contains("CONFIRMED_SLOT\tCONFIRMED\tSAGA_ID"));

    let confirm_json = run(
        &https_endpoint,
        &["--output", "json", "pisasu", "confirm-boot"],
    )
    .await
    .unwrap();
    assert!(confirm_json.contains("\"confirmed\": true"));

    let status_after = run(&endpoint, &["pisasu", "status"]).await.unwrap();
    assert!(status_after.contains("\ttrue\t2"));

    handle.shutdown().await.unwrap();
    tcp_handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn ibctl_drives_all_seven_services_across_table_and_json_formats() {
    let dir = tempdir().unwrap();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ibctl-all7-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate().unwrap();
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
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let cli_key = KeyPair::generate().unwrap();
    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/alice"
            .try_into()
            .unwrap(),
    ));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&cert_path, cli_cert.pem()).unwrap();
    fs::write(&key_path, cli_key.serialize_pem()).unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads")).unwrap();
    let kmsg = dir.path().join("kmsg");
    fs::write(&kmsg, "6,1,100,-;Booted\n").unwrap();
    let audit_log = dir.path().join("audit.jsonl");

    let pisasu_uds = dir.path().join("pisasud.sock");
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        Arc::new(
            PisasuState::open(
                &state_dir,
                SagaRunner::new(Arc::new(
                    JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
                )),
                "0.1.0",
                &"1".repeat(64),
            )
            .unwrap(),
        ),
        std::future::pending(),
    );

    let aron_uds = dir.path().join("arond.sock");
    let h_aron = arond::server::serve_uds_with_shutdown(
        UnixListener::bind(&aron_uds).unwrap(),
        Arc::new(
            AronState::new(
                "node-all7",
                "ibitus.internal",
                &ca_path,
                &state_dir,
                vec![],
                Arc::new(MockTpmDevice::healthy()),
                Arc::new(SystemClockProbe::default()),
            )
            .unwrap()
            .with_attested_gateway_uids(vec![arond::service::current_euid()]),
        ),
        std::future::pending(),
    );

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
    let mut ps = PisanState::new(
        &state_dir,
        Arc::new(MockNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            mtus: Mutex::new(HashMap::new()),
        }),
    )
    .unwrap();
    ps.sys_net_root = sys_net;
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        Arc::new(ps),
        std::future::pending(),
    );

    let oca_uds = dir.path().join("ocad.sock");
    let h_oca = ocad::server::serve_uds_with_shutdown(
        UnixListener::bind(&oca_uds).unwrap(),
        Arc::new(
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
        ),
        std::future::pending(),
    );

    let maian_uds = dir.path().join("maiand.sock");
    let h_maian = maiand::server::serve_uds_with_shutdown(
        UnixListener::bind(&maian_uds).unwrap(),
        Arc::new(MaiandConfig {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: cg_root,
            kmsg_path: kmsg,
            audit_log_path: audit_log.clone(),
        }),
        std::future::pending(),
    );

    let (tls_cfg, _) = build_mtls_server_config(
        ca_cert.pem().as_bytes(),
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-all7",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                pisand: Some(pisan_uds),
                arond: Some(aron_uds),
                ocad: Some(oca_uds),
                maiand: Some(maian_uds),
                audit_log: Some(audit_log),
                power_request_path: dir.path().join("power.req"),
                allow_host_reboot: true,
            },
        )
        .unwrap(),
    );

    let gw_uds = dir.path().join("oquenad.sock");
    let h_gw = serve_uds(UnixListener::bind(&gw_uds).unwrap(), tls_cfg, gw_state);
    let ep = format!("unix://{}", gw_uds.display());

    let run = |extra: &[&str]| {
        let mut argv = vec![
            "ibctl",
            "--endpoint",
            ep.as_str(),
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--client-cert",
            cert_path.to_str().unwrap(),
            "--client-key",
            key_path.to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let parsed = IbctlCli::try_parse_from(argv).unwrap();
        execute_cli(parsed)
    };

    assert!(
        run(&["--output", "json", "storage", "status"])
            .await
            .unwrap()
            .contains("filesystem")
    );
    assert!(
        run(&[
            "storage",
            "create-volume",
            "--name",
            "cli-vol",
            "--size-bytes",
            "4096"
        ])
        .await
        .unwrap()
        .contains("cli-vol")
    );
    assert!(
        run(&["storage", "volumes"])
            .await
            .unwrap()
            .contains("cli-vol")
    );
    let img_digest = format!("sha256:{}", "a".repeat(64));
    assert!(
        run(&[
            "storage",
            "pull-image",
            "--image-ref",
            "oci://img:1",
            "--digest",
            &img_digest,
        ])
        .await
        .unwrap()
        .contains("oci://img:1")
    );
    assert!(
        run(&["storage", "images"])
            .await
            .unwrap()
            .contains("oci://img:1")
    );
    assert!(
        run(&["storage", "prune-images", "--all"])
            .await
            .unwrap()
            .contains("REMOVED")
    );
    assert!(
        run(&["storage", "delete-volume", "--name", "cli-vol"])
            .await
            .unwrap()
            .contains("true")
    );

    assert!(
        run(&["pisan", "interfaces"])
            .await
            .unwrap()
            .contains("eth0")
    );
    assert!(
        run(&[
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--mtu",
            "1420",
            "--cidr",
            "10.0.2.15/24"
        ])
        .await
        .unwrap()
        .contains("1420")
    );
    let wg_key = STANDARD.encode([3u8; 32]);
    assert!(
        run(&[
            "pisan",
            "wireguard-peer",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
            "--endpoint",
            "198.51.100.1:51820"
        ])
        .await
        .unwrap()
        .contains("true")
    );
    assert!(run(&["pisan", "mesh"]).await.unwrap().contains("WIREGUARD"));
    assert!(run(&["pisan", "stats"]).await.unwrap().contains("DROPPED"));

    assert!(
        run(&["aron", "status"])
            .await
            .unwrap()
            .contains("TPM_RM_OK")
    );
    assert!(
        run(&["aron", "bundle"])
            .await
            .unwrap()
            .contains("ibitus.internal")
    );
    assert!(
        run(&["aron", "clock"])
            .await
            .unwrap()
            .contains("SYNCHRONIZED")
    );
    assert!(
        run(&["--output", "json", "aron", "mint-jwt", "--audience", "aud1"])
            .await
            .unwrap()
            .contains("token")
    );

    assert!(
        run(&[
            "cotis",
            "allocate",
            "--id",
            "c1",
            "--tier",
            "oci",
            "--trusted",
            "--image",
            "oci://p",
            "--cmd",
            "/usr/libexec/ibitus/ibitus-cotis-probe"
        ])
        .await
        .unwrap()
        .contains("c1")
    );
    assert!(run(&["cotis", "list"]).await.unwrap().contains("c1"));
    assert!(
        run(&["cotis", "get", "--id", "c1"])
            .await
            .unwrap()
            .contains("c1")
    );
    assert!(
        run(&[
            "cotis",
            "hotplug",
            "--id",
            "c1",
            "--memory-mb",
            "64",
            "--pids-max",
            "40"
        ])
        .await
        .unwrap()
        .contains("c1")
    );
    assert!(
        run(&[
            "cotis",
            "debug",
            "--target",
            "c1",
            "--image",
            "oci://dbg",
            "--ttl",
            "30"
        ])
        .await
        .unwrap()
        .contains("dbg-c1")
    );
    assert!(
        run(&["cotis", "free", "--id", "c1"])
            .await
            .unwrap()
            .contains("true")
    );

    let stage_out = run(&[
        "--output",
        "json",
        "pisasu",
        "stage",
        "--uri",
        "0.2.0",
        "--verity-hash",
        &"a".repeat(64),
    ])
    .await
    .unwrap();
    assert!(stage_out.contains("\"staged\": true"));
    assert!(
        run(&["pisasu", "commit"])
            .await
            .unwrap()
            .contains("COMMITTED")
    );
    assert!(
        run(&["pisasu", "rollback"])
            .await
            .unwrap()
            .contains("ROLLED_BACK")
    );
    assert!(run(&["node", "reboot"]).await.unwrap().contains("ACCEPTED"));
    assert!(
        run(&["node", "shutdown"])
            .await
            .unwrap()
            .contains("ACCEPTED")
    );

    let bundle_path = dir.path().join("out/bundle.tar");
    assert!(
        run(&["inspect", "processes"])
            .await
            .unwrap()
            .contains("PID")
    );
    assert!(
        run(&["inspect", "kmsg", "--tail", "5"])
            .await
            .unwrap()
            .contains("Booted")
    );
    assert!(run(&["inspect", "lsm"]).await.unwrap().contains("COTIS"));
    assert!(
        run(&["inspect", "bundle", "--out", bundle_path.to_str().unwrap()])
            .await
            .unwrap()
            .contains("bundle-")
    );
    assert!(bundle_path.exists());

    h_gw.shutdown().await.unwrap();
    h_maian.shutdown().await.unwrap();
    h_oca.shutdown().await.unwrap();
    h_pisan.shutdown().await.unwrap();
    h_aron.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}
