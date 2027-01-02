// SPDX-License-Identifier: Apache-2.0
//! Integration tests exercising `ibctl` over mTLS UDS/TCP against in-process IbitusOS daemons.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arond::clock::SystemClockProbe;
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::Parser;
use ibctl::{IbctlCli, execute_cli, execute_cli_to_writer};
use maiand::service::MaiandConfig;
use ocad::runtime::OcadRuntime;
use oquenad::{
    BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_tcp, serve_uds,
};
use pisand::dhcp::MockDhcpTransport;
use pisand::netlink::RecordingNetlinkDriver;
use pisand::service::PisanState;
use pisand::slaac::MockSlaacTransport;
use pisand::wg_netlink::MockWireGuardDriver;
use pisasud::state::PisasuState;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use tecus::{InMemorySagaStore, JsonlSagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::{TcpListener, UnixListener};

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn ibctl_binary_exits_zero_on_help_and_version_and_fails_cleanly_on_bad_flags() {
    let bin = env!("CARGO_BIN_EXE_ibctl");

    let help = Command::new(bin).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: ibctl"));
    assert!(help.stderr.is_empty());

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("ibctl "));
    assert!(ver.stderr.is_empty());

    let bad = Command::new(bin).arg("--no-such-flag").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(!bad.stderr.is_empty());

    let bad_json = Command::new(bin)
        .args(["-ojson", "--no-such-flag"])
        .output()
        .unwrap();
    assert_eq!(bad_json.status.code(), Some(2));
    let parsed_bad: serde_json::Value = serde_json::from_slice(&bad_json.stderr).unwrap();
    assert_eq!(parsed_bad["code"], "usage_error");
    assert_eq!(parsed_bad["exit_code"], 2);

    let ansi_err = Command::new(bin)
        .args([
            "--endpoint",
            "http://\x1b[31minjected\x1b[0m:80",
            "--ca-cert",
            "/nonexistent-ca.pem",
            "--client-cert",
            "/nonexistent-cert.pem",
            "--client-key",
            "/nonexistent-key.pem",
            "node",
            "info",
        ])
        .output()
        .unwrap();
    assert_eq!(ansi_err.status.code(), Some(2));
    assert!(!ansi_err.stderr.contains(&0x1b));

    let json_err = Command::new(bin)
        .args([
            "-o",
            "json",
            "--endpoint",
            "http://bad:80",
            "--ca-cert",
            "/nonexistent-ca.pem",
            "--client-cert",
            "/nonexistent-cert.pem",
            "--client-key",
            "/nonexistent-key.pem",
            "node",
            "info",
        ])
        .output()
        .unwrap();
    assert_eq!(json_err.status.code(), Some(2));
    let parsed_err: serde_json::Value = serde_json::from_slice(&json_err.stderr).unwrap();
    assert_eq!(parsed_err["exit_code"], 2);
    assert_eq!(parsed_err["code"], "invalid_argument");
}

#[tokio::test]
async fn ibctl_executes_node_and_pisasu_commands_with_global_flags_and_spiffe_pinning() {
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

    let make_server_cert = |spiffe_uri: &str| {
        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        srv_params
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().unwrap()));
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        srv_params
            .subject_alt_names
            .push(SanType::URI(spiffe_uri.try_into().unwrap()));
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
        (srv_cert.pem(), srv_key.serialize_pem())
    };
    let (srv_pem, srv_key_pem) = make_server_cert("spiffe://ibitus.internal/system/oquenad");
    let (bad_srv_pem, bad_srv_key_pem) =
        make_server_cert("spiffe://ibitus.internal/system/impostor");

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
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (tls_cfg, _) = build_mtls_client_and_server_setup(
        ca_cert.pem().as_bytes(),
        srv_pem.as_bytes(),
        srv_key_pem.as_bytes(),
    );

    let runner = SagaRunner::new(Arc::new(InMemorySagaStore::new()));
    let state =
        Arc::new(NodeState::new_synthetic("node-cli-01", "ibitus.internal", runner).unwrap());

    let uds_path = dir.path().join("oquenad.sock");
    let listener = UnixListener::bind(&uds_path).unwrap();
    let handle = serve_uds(listener, tls_cfg.clone(), state.clone());
    let endpoint = format!("unix://{}", uds_path.display());

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_handle = serve_tcp(tcp_listener, tls_cfg, state.clone()).unwrap();
    let https_endpoint = format!("https://{}", tcp_handle.local_addr().unwrap());

    let run = |ep: &str, after_subcmd: bool, sub: &[&str]| {
        let global = vec![
            "--endpoint",
            ep,
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--client-cert",
            cert_path.to_str().unwrap(),
            "--client-key",
            key_path.to_str().unwrap(),
        ];
        let mut argv = vec!["ibctl"];
        if after_subcmd {
            argv.extend_from_slice(sub);
            argv.extend_from_slice(&global);
        } else {
            argv.extend_from_slice(&global);
            argv.extend_from_slice(sub);
        }
        let parsed = IbctlCli::try_parse_from(argv).unwrap();
        execute_cli(parsed)
    };

    // Global options work BEFORE or AFTER subcommands, and TCP SNI derives from endpoint host (`127.0.0.1`).
    let info_json_str = run(&endpoint, true, &["node", "info", "--output", "json"])
        .await
        .unwrap();
    let info_json: serde_json::Value = serde_json::from_str(&info_json_str).unwrap();
    assert_eq!(info_json["node_id"], "node-cli-01");
    assert_eq!(info_json["active_slot"], "A");

    let info_tbl = run(&https_endpoint, false, &["node", "info"])
        .await
        .unwrap();
    assert!(info_tbl.contains("NODE_ID"));
    assert!(info_tbl.contains("node-cli-01"));
    assert!(!info_tbl.contains("UPTIME_SECS"));
    assert!(!info_tbl.contains('\t'));

    let info_wide = run(&https_endpoint, false, &["-o", "wide", "node", "info"])
        .await
        .unwrap();
    assert!(info_wide.contains("UPTIME_SECS"));
    assert_ne!(info_tbl, info_wide);

    let health_tbl = run(&https_endpoint, false, &["node", "health"])
        .await
        .unwrap();
    let health_wide = run(&https_endpoint, false, &["-o", "wide", "node", "health"])
        .await
        .unwrap();
    assert!(!health_tbl.contains("IPISD_RSS_BYTES"));
    assert!(health_wide.contains("LAST_PET"));
    assert!(health_wide.contains("IPISD_RSS_BYTES"));

    let cotes_tbl = run(&https_endpoint, false, &["node", "system-cotes"])
        .await
        .unwrap();
    let cotes_wide = run(
        &https_endpoint,
        false,
        &["-o", "wide", "node", "system-cotes"],
    )
    .await
    .unwrap();
    assert!(!cotes_tbl.contains("MEMORY_BYTES"));
    assert!(cotes_wide.contains("MEMORY_BYTES"));

    let status_tbl = run(&https_endpoint, false, &["pisasu", "status"])
        .await
        .unwrap();
    let status_wide = run(&https_endpoint, false, &["-o", "wide", "pisasu", "status"])
        .await
        .unwrap();
    assert!(!status_tbl.contains("ACTIVE_SLOT"));
    assert!(status_wide.contains("ACTIVE_SLOT"));

    let health_json: serde_json::Value = serde_json::from_str(
        &run(
            &https_endpoint,
            false,
            &["--output", "json", "node", "health"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(health_json["dm_verity_enforced"], true);
    assert_eq!(health_json["clock_synchronized"], false);
    assert_eq!(health_json["ipisd_rss_bytes"], 0);
    assert_eq!(health_json["state"], "DEGRADED");

    let cotes_json: serde_json::Value = serde_json::from_str(
        &run(
            &endpoint,
            false,
            &["--output", "json", "node", "system-cotes"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let cotes_arr = cotes_json.as_array().unwrap();
    assert!(cotes_arr.iter().any(|c| c["name"] == "oquenad"));
    assert!(cotes_arr.iter().any(|c| c["name"] == "arond"));

    let status_json: serde_json::Value = serde_json::from_str(
        &run(&endpoint, false, &["--output", "json", "pisasu", "status"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status_json["boot_confirmed"], false);
    let slots = status_json["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0]["slot"], "A");
    assert_eq!(slots[1]["slot"], "B");

    let confirm_json: serde_json::Value = serde_json::from_str(
        &run(
            &https_endpoint,
            false,
            &[
                "--output",
                "json",
                "pisasu",
                "confirm-boot",
                "--notes",
                "smoke",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(confirm_json["confirmed"], true);
    assert_eq!(confirm_json["confirmed_slot"], "A");
    assert!(!confirm_json["saga_id"].as_str().unwrap().is_empty());

    let status_after = run(&endpoint, false, &["pisasu", "status"]).await.unwrap();
    assert!(status_after.contains("true"));
    assert!(!status_after.contains('\t'));

    // Wrong trust domain must fail SPIFFE SAN pinning on client handshake.
    let bad_td = run(
        &https_endpoint,
        false,
        &["--trust-domain", "evil.internal", "node", "info"],
    )
    .await;
    assert!(bad_td.is_err());

    // Impostor server SPIFFE identity (`/system/impostor`) must be rejected by client verifier.
    let (bad_tls_cfg, _) = build_mtls_server_config(
        ca_cert.pem().as_bytes(),
        bad_srv_pem.as_bytes(),
        bad_srv_key_pem.as_bytes(),
    )
    .unwrap();
    let bad_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_handle = serve_tcp(bad_tcp, bad_tls_cfg, state).unwrap();
    let bad_ep = format!("https://{}", bad_handle.local_addr().unwrap());
    assert!(run(&bad_ep, false, &["node", "info"]).await.is_err());
    bad_handle.shutdown().await.unwrap();

    handle.shutdown().await.unwrap();
    tcp_handle.shutdown().await.unwrap();
}

fn build_mtls_client_and_server_setup(
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
) -> (Arc<rustls::ServerConfig>, ()) {
    let (cfg, _) = build_mtls_server_config(ca, cert, key).unwrap();
    (cfg, ())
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
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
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
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads/cg-probe")).unwrap();
    fs::write(
        cg_root.join("workloads/cg-probe/memory.current"),
        "1048576\n",
    )
    .unwrap();
    fs::write(cg_root.join("workloads/cg-probe/memory.max"), "67108864\n").unwrap();
    fs::write(cg_root.join("workloads/cg-probe/pids.current"), "3\n").unwrap();
    fs::write(
        cg_root.join("workloads/cg-probe/cpu.stat"),
        "usage_usec 4200\n",
    )
    .unwrap();
    let kmsg = dir.path().join("kmsg");
    fs::write(&kmsg, "6,1,100,-;Booted\n").unwrap();
    let audit_log = dir.path().join("audit.jsonl");
    fs::write(
        &audit_log,
        concat!(
            "{\"timestamp_unix_ms\":10,\"cotis_id\":\"c1\",\"hook\":\"cedar\",\"action\":\"CotisRead\",\"allowed\":true,\"detail\":\"ok-allowed\"}\n",
            "{\"timestamp_unix_ms\":11,\"cotis_id\":\"c1\",\"hook\":\"cedar\",\"action\":\"CotisManage\",\"allowed\":false,\"detail\":\"denied-ev\"}\n",
        ),
    )
    .unwrap();

    let pisasu_uds = dir.path().join("pisasud.sock");
    let sysext_pkcs8 =
        aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .unwrap();
    let sysext_kp =
        aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(sysext_pkcs8.as_ref()).unwrap();
    let mut sysext_signers = std::collections::BTreeMap::new();
    sysext_signers.insert(
        "cli-ext-key".to_owned(),
        STANDARD.encode(aws_lc_rs::signature::KeyPair::public_key(&sysext_kp).as_ref()),
    );
    struct CliMockSysextMounter;
    impl pisasud::sysext::SysextMounter for CliMockSysextMounter {
        fn mount_erofs_ro(
            &self,
            _name: &str,
            _verified_image: &std::path::Path,
            _verity_root_hash: &str,
            mount_path: &std::path::Path,
        ) -> Result<(), pisasud::state::StateError> {
            fs::create_dir_all(mount_path)
                .map_err(|e| pisasud::state::StateError::Io(e.to_string()))
        }
        fn unmount(
            &self,
            _name: &str,
            _mount_path: &std::path::Path,
        ) -> Result<(), pisasud::state::StateError> {
            Ok(())
        }
    }
    struct CliMockRecoveryEnroller;
    impl pisasud::escrow::RecoveryKeyEnroller for CliMockRecoveryEnroller {
        fn enroll_recovery_key(
            &self,
            _recovery_key: &[u8],
            keyslot: u32,
        ) -> Result<u32, pisasud::state::StateError> {
            Ok(keyslot)
        }
    }
    let ota_anchors_path = dir.path().join("ota-anchors.json");
    fs::write(
        &ota_anchors_path,
        serde_json::to_vec(&pisasud::ota::OtaTrustAnchors {
            signers: sysext_signers.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    let ota_src_dir = dir.path().join("ota-src");
    fs::create_dir_all(&ota_src_dir).unwrap();
    let ota_root_src = ota_src_dir.join("root-b.erofs");
    let ota_verity_src = ota_src_dir.join("verity-b.img");
    let ota_uki_src = ota_src_dir.join("slot-b.efi");
    fs::write(&ota_root_src, b"cli-ota-root").unwrap();
    fs::write(&ota_verity_src, b"cli-ota-verity").unwrap();
    fs::write(&ota_uki_src, b"cli-ota-uki").unwrap();
    let cli_ota_manifest = pisasud::ota::OtaTargetManifest {
        schema_version: 1,
        target_version: "0.2.0".to_owned(),
        security_epoch: 1,
        expires_unix_ms: 1_950_000_000_000,
        rootfs_sha256: pisasud::ota::sha256_hex_lower(b"cli-ota-root"),
        verity_sha256: pisasud::ota::sha256_hex_lower(b"cli-ota-verity"),
        uki_sha256: pisasud::ota::sha256_hex_lower(b"cli-ota-uki"),
        verity_root_hash: "a".repeat(64),
        rootfs_uri: format!("file://{}", ota_root_src.display()),
        verity_uri: format!("file://{}", ota_verity_src.display()),
        uki_uri: format!("file://{}", ota_uki_src.display()),
        pcr_policy_entry: None,
    };
    let cli_ota_msg = pisasud::ota::canonical_ota_signing_message(&cli_ota_manifest).unwrap();
    let cli_ota_signed = pisasud::ota::SignedOtaManifest {
        key_id: "cli-ext-key".to_owned(),
        signature_b64: STANDARD.encode(sysext_kp.sign(&cli_ota_msg).as_ref()),
        manifest: cli_ota_manifest,
    };
    let cli_ota_manifest_path = ota_src_dir.join("update.json");
    fs::write(
        &cli_ota_manifest_path,
        serde_json::to_vec(&cli_ota_signed).unwrap(),
    )
    .unwrap();
    let cli_ota_manifest_uri = format!("file://{}", cli_ota_manifest_path.display());

    let mut pisasu_state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(
            JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
        )),
        "0.1.0",
        &"1".repeat(64),
    )
    .unwrap();
    pisasu_state.ota_config = pisasud::ota::OtaConfig {
        trust_anchors_path: Some(ota_anchors_path),
        slot_targets: pisasud::ota::OtaSlotTargets {
            root_a: dir.path().join("cli-slot-a.erofs"),
            verity_a: dir.path().join("cli-slot-a.verity"),
            root_b: dir.path().join("cli-slot-b.erofs"),
            verity_b: dir.path().join("cli-slot-b.verity"),
            esp_linux_dir: dir.path().join("cli-esp/EFI/Linux"),
        },
        allowed_file_root: Some(ota_src_dir),
    };
    pisasu_state.sysext_anchors = pisasud::ota::OtaTrustAnchors {
        signers: sysext_signers,
    };
    pisasu_state.sysext_mounter = Arc::new(CliMockSysextMounter);
    pisasu_state.recovery_key_enroller = Arc::new(CliMockRecoveryEnroller);
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        Arc::new(pisasu_state),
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
    let nl_rec = Arc::new(RecordingNetlinkDriver {
        addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
        ..Default::default()
    });
    let resolv_conf_path = dir.path().join("resolv.conf");
    let mut ps = PisanState::new(&state_dir, nl_rec.clone()).unwrap();
    let proc_net_dev = dir.path().join("proc_net_dev");
    fs::write(
        &proc_net_dev,
        concat!(
            "Inter-|   Receive                                                |  Transmit\n",
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
            "  eth0: 100 2 0 7 0 0 0 0 200 3 0 0 0 0 0 0\n",
        ),
    )
    .unwrap();
    ps.sys_net_root = sys_net;
    ps.proc_net_dev = proc_net_dev;
    ps.wg_driver = Arc::new(MockWireGuardDriver::default());
    ps.dhcp_transport = Arc::new(MockDhcpTransport::default());
    ps.slaac_transport = Arc::new(MockSlaacTransport::default());
    ps.set_resolv_conf_path(&resolv_conf_path);
    let ps_arc = Arc::new(ps);
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        ps_arc.clone(),
        std::future::pending(),
    );

    let mock_tramp = dir.path().join("mock-trampoline");
    fs::write(&mock_tramp, "#!/bin/sh\nexec /bin/sleep 30\n").unwrap();
    fs::set_permissions(&mock_tramp, fs::Permissions::from_mode(0o755)).unwrap();

    let oca_uds = dir.path().join("ocad.sock");
    let h_oca = ocad::server::serve_uds_with_shutdown(
        UnixListener::bind(&oca_uds).unwrap(),
        Arc::new(
            OcadRuntime::new(
                &state_dir,
                &cg_root,
                mock_tramp,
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
            kmsg_path: kmsg.clone(),
            audit_log_path: audit_log.clone(),
            ..MaiandConfig::default()
        }),
        std::future::pending(),
    );

    let (tls_cfg, _) = build_mtls_server_config(
        ca_cert.pem().as_bytes(),
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let reset_sandbox = dir.path().join("reset-sandbox");
    let reset_state = reset_sandbox.join("state");
    fs::create_dir_all(reset_state.join("volumes")).unwrap();
    fs::write(reset_state.join("volumes/demo.json"), b"{}").unwrap();
    let reset_sealed = reset_sandbox.join("state-luks.sealed");
    fs::write(&reset_sealed, b"sealed").unwrap();
    let reset_marker = reset_sandbox.join("maintenance.mode");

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
                reset_request_path: None,
                allow_host_reboot: true,
            },
        )
        .unwrap()
        .with_reset_config(oquenad::ResetConfig {
            state_dir: reset_state.clone(),
            luks_device: None,
            tpm_sealed_blob_path: reset_sealed.clone(),
            maintenance_marker_path: reset_marker.clone(),
            tpm_device: None,
        }),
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

    // Storage checks (real parsed JSON values, zero header-only checks).
    let st_status: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "storage", "status"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!st_status["filesystem"].as_str().unwrap().is_empty());
    assert_eq!(st_status["recovery_key_escrowed"], false);

    let escrow_pub_path = dir.path().join("escrow-wrap.pub.pem");
    let escrow_out_path = dir.path().join("escrow.bin");
    fs::write(
        &escrow_pub_path,
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap()
            .public_key_pem(),
    )
    .unwrap();
    let escrow_json: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "escrow-key",
            "--wrapping-pubkey",
            escrow_pub_path.to_str().unwrap(),
            "--out",
            escrow_out_path.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(escrow_json["luks_keyslot"], 1);
    assert_eq!(
        escrow_json["key_fingerprint_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        fs::metadata(&escrow_out_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(fs::read(&escrow_out_path).unwrap().starts_with(b"IBESC1\0"));
    let st_after_escrow: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "storage", "status"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(st_after_escrow["recovery_key_escrowed"], true);

    let created_vol: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "create-volume",
            "--name",
            "cli-vol",
            "--size-bytes",
            "4096",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(created_vol["volume_id"], "cli-vol");
    assert_eq!(created_vol["size_bytes"], 4096);

    let vols: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "storage", "volumes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vols.as_array().unwrap()[0]["volume_id"], "cli-vol");

    let img_digest = format!("sha256:{}", "a".repeat(64));
    let pulled: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "pull-image",
            "--image-ref",
            "oci://img:1",
            "--digest",
            &img_digest,
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pulled["image_ref"], "oci://img:1");
    assert_eq!(pulled["digest_sha256"], img_digest);

    let imgs: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "storage", "images"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(imgs.as_array().unwrap().len(), 1);

    let pruned: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "prune-images",
            "--all",
            "--yes",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pruned["removed_count"], 1);
    assert_eq!(pruned["reclaimed_bytes"], 0);

    let del_vol: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "delete-volume",
            "--name",
            "cli-vol",
            "--yes",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(del_vol["deleted"], true);

    // Pisan networking checks.
    let ifaces: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisan", "interfaces"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        ifaces
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["name"] == "eth0")
    );

    let cfg_iface: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--mtu",
            "1420",
            "--cidr",
            "10.0.2.15/24",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cfg_iface["mtu"], 1420);

    let cfg_full: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--mtu",
            "1420",
            "--dhcp-v4",
            "--slaac-v6",
            "--dns",
            "1.1.1.1",
            "--dns",
            "2606:4700:4700::1111",
            "--route",
            "10.20.0.0/16@10.0.2.1:50",
            "--route",
            "2001:db8::/32@[fe80::1]:200",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cfg_full["mtu"], 1420);
    let full_cidrs = cfg_full["cidr_addrs"].as_array().unwrap();
    assert!(full_cidrs.iter().any(|c| c == "10.88.0.50/24"));
    assert!(full_cidrs.iter().any(|c| {
        c.as_str()
            .is_some_and(|s| s.starts_with("fd00:10::") && s.ends_with("/64"))
    }));
    let resolv_txt = fs::read_to_string(&resolv_conf_path).unwrap();
    assert!(resolv_txt.contains("nameserver 1.1.1.1"));
    assert!(resolv_txt.contains("nameserver 2606:4700:4700::1111"));
    assert!(resolv_txt.contains("nameserver 10.88.0.2"));
    assert!(resolv_txt.contains("nameserver fd00:10::53"));
    {
        let routes = nl_rec.routes.lock().unwrap();
        assert!(routes.iter().any(|r| {
            r.ifindex == 2
                && r.dst_ip == "10.20.0.0".parse::<IpAddr>().unwrap()
                && r.dst_prefix == 16
                && r.gateway == "10.0.2.1".parse::<IpAddr>().unwrap()
                && r.metric == 50
        }));
        assert!(routes.iter().any(|r| {
            r.ifindex == 2
                && r.dst_ip == "2001:db8::".parse::<IpAddr>().unwrap()
                && r.dst_prefix == 32
                && r.gateway == "fe80::1".parse::<IpAddr>().unwrap()
                && r.metric == 200
        }));
    }

    // Reconfiguring without --dhcp-v4 / --slaac-v6 clears dynamic resolvers and updates static DNS.
    let _cfg_static: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--dns",
            "9.9.9.9",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    let resolv_after = fs::read_to_string(&resolv_conf_path).unwrap();
    assert!(resolv_after.contains("nameserver 9.9.9.9"));
    assert!(!resolv_after.contains("nameserver 10.88.0.2"));
    assert!(!resolv_after.contains("nameserver fd00:10::53"));

    assert!(
        run(&[
            "pisan",
            "configure",
            "--name",
            "eth0",
            "--route",
            "10.0.0.0/8@fe80::1",
        ])
        .await
        .is_err()
    );
    assert!(
        run(&["pisan", "configure", "--name", "eth0", "--dns", "bad-ip"])
            .await
            .is_err()
    );

    let wg_key = STANDARD.encode([3u8; 32]);
    let wg_peer: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "wireguard-peer",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
            "--peer-endpoint",
            "198.51.100.1:51820",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wg_peer["configured"], true);

    // Ensure global `--endpoint` placed AFTER `pisan wireguard-peer --peer-endpoint ...` does not collide.
    let wg_post_global = IbctlCli::try_parse_from([
        "ibctl",
        "pisan",
        "wireguard-peer",
        "--iface",
        "wg0",
        "--pubkey",
        &wg_key,
        "--peer-endpoint",
        "198.51.100.2:51820",
        "--endpoint",
        ep.as_str(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--client-cert",
        cert_path.to_str().unwrap(),
        "--client-key",
        key_path.to_str().unwrap(),
        "--output",
        "json",
    ])
    .unwrap();
    let wg_post_json: serde_json::Value =
        serde_json::from_str(&execute_cli(wg_post_global).await.unwrap()).unwrap();
    assert_eq!(wg_post_json["configured"], true);

    let mesh: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "pisan", "mesh"]).await.unwrap()).unwrap();
    assert_eq!(mesh["wireguard_active"], true);
    assert_eq!(mesh["active_peers"], 1);

    // Missing --yes fails closed; --dry-run previews without removing peer.
    assert!(
        run(&[
            "pisan",
            "wireguard-remove",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
        ])
        .await
        .is_err()
    );
    let wg_rm_dry: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "wireguard-remove",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
            "--dry-run",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wg_rm_dry["dry_run"], true);

    let wg_rm: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "wireguard-remove",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
            "--yes",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wg_rm["interface_name"], "wg0");
    assert_eq!(wg_rm["removed"], true);

    let mesh_after_rm: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "pisan", "mesh"]).await.unwrap()).unwrap();
    assert_eq!(mesh_after_rm["wireguard_active"], true);
    assert_eq!(mesh_after_rm["active_peers"], 0);

    let wg_rm_again: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisan",
            "wireguard-remove",
            "--iface",
            "wg0",
            "--pubkey",
            &wg_key,
            "--yes",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(wg_rm_again["removed"], false);

    assert!(
        run(&[
            "pisan",
            "wireguard-remove",
            "--iface",
            "eth0",
            "--pubkey",
            &wg_key,
            "--yes",
        ])
        .await
        .is_err()
    );

    let stats: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "pisan", "stats"]).await.unwrap()).unwrap();
    assert_eq!(stats["dropped_packets"], 7);

    // Aron checks (including DER trust bundle authorities in JSON and non-colliding global `--trust-domain`).
    let aron_st: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "aron", "status"]).await.unwrap()).unwrap();
    assert_eq!(aron_st["tpm_resource_manager_ok"], true);

    let aron_bundle_cli = IbctlCli::try_parse_from([
        "ibctl",
        "aron",
        "bundle",
        "--bundle-trust-domain",
        "ibitus.internal",
        "--trust-domain",
        "ibitus.internal",
        "--endpoint",
        ep.as_str(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--client-cert",
        cert_path.to_str().unwrap(),
        "--client-key",
        key_path.to_str().unwrap(),
        "--output",
        "json",
    ])
    .unwrap();
    let aron_bundle: serde_json::Value =
        serde_json::from_str(&execute_cli(aron_bundle_cli).await.unwrap()).unwrap();
    assert_eq!(aron_bundle["trust_domain"], "ibitus.internal");
    let der_arr = aron_bundle["x509_authorities_b64"].as_array().unwrap();
    assert!(!der_arr.is_empty());
    assert!(
        !STANDARD
            .decode(der_arr[0].as_str().unwrap())
            .unwrap()
            .is_empty()
    );

    let clock: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "aron", "clock"]).await.unwrap()).unwrap();
    assert_eq!(clock["synchronized"], true);
    assert_eq!(clock["nts_verified"], false);

    let quote_json: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "aron", "quote"]).await.unwrap()).unwrap();
    assert_eq!(quote_json["verified"], true);
    assert_eq!(quote_json["pcr_mask"], "0x001880");
    assert_eq!(quote_json["signature_algorithm"], "ecdsa-p256-sha256");
    assert!(!quote_json["ak_key_id"].as_str().unwrap().is_empty());
    let pcr_vals = quote_json["pcr_values"].as_object().unwrap();
    assert_eq!(pcr_vals.len(), 3);
    let pcr7_hex = pcr_vals["7"].as_str().unwrap().to_owned();

    let quote_tbl = run(&["aron", "quote"]).await.unwrap();
    assert!(quote_tbl.contains("VERIFIED"));
    assert!(quote_tbl.contains("true"));
    assert!(quote_tbl.contains("0x001880"));

    let pin_ok: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "aron",
            "quote",
            "--expected-pcr",
            &format!("7={pcr7_hex}"),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pin_ok["verified"], true);

    let flipped_byte = u8::from_str_radix(&pcr7_hex[..2], 16).unwrap() ^ 0xFF;
    let bad_pcr7 = format!("{flipped_byte:02x}{}", &pcr7_hex[2..]);
    assert!(
        run(&[
            "--output",
            "json",
            "aron",
            "quote",
            "--expected-pcr",
            &format!("7={bad_pcr7}"),
        ])
        .await
        .is_err()
    );

    let health_all7: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "node", "health"]).await.unwrap()).unwrap();
    assert_eq!(health_all7["clock_synchronized"], true);
    assert_eq!(health_all7["state"], "HEALTHY");
    assert_eq!(health_all7["watchdog_healthy"], true);

    let day0_all7: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "node", "day0-status"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(day0_all7["seed_present"], false);
    assert_eq!(day0_all7["signature_verified"], false);
    assert_eq!(day0_all7["source"], "unspecified");

    let jwt_out: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "aron", "mint-jwt", "--audience", "aud1"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(jwt_out["token"].as_str().unwrap().matches('.').count(), 2);

    // Cotis checks: allocate with --env, --mount, --workload-spiffe-id, trailing `-- --arg`,
    // hotplug preserving non-specified limits, snapshot/restore error paths, debug & free.
    let alloc: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "cotis",
            "allocate",
            "--id",
            "c1",
            "--tier",
            "oci",
            "--trusted",
            "--image",
            "oci://p",
            "--env",
            "MODE=prod",
            "--mount",
            "/var/lib/ibitus/volumes/v1:/data:ro",
            "--workload-spiffe-id",
            "spiffe://ibitus.internal/workload/c1",
            "--cpu-quota-micros",
            "150000",
            "--io-weight",
            "250",
            "--cmd",
            "/usr/libexec/ibitus/ibitus-cotis-probe",
            "--",
            "--version",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(alloc["cotis_id"], "c1");
    assert_eq!(alloc["state"], "ALLOCATED");
    assert_eq!(alloc["cpu_quota_micros"], 150_000);
    assert_eq!(alloc["io_weight"], 250);

    // Nested Cotis allocation forwarding --parent-cotis-id reaches ocad cleanly.
    let child_alloc: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "cotis",
            "allocate",
            "--id",
            "c1-child",
            "--parent-cotis-id",
            "c1",
            "--tier",
            "oci",
            "--trusted",
            "--image",
            "oci://p",
            "--memory-mb",
            "8",
            "--cpu-quota-micros",
            "50000",
            "--pids-max",
            "8",
            "--io-weight",
            "100",
            "--cmd",
            "/usr/libexec/ibitus/ibitus-cotis-probe",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(child_alloc["cotis_id"], "c1-child");
    assert_eq!(child_alloc["state"], "ALLOCATED");
    run(&["cotis", "free", "--yes", "--id", "c1-child"])
        .await
        .unwrap();

    let c_list: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "cotis", "list"]).await.unwrap()).unwrap();
    assert_eq!(c_list.as_array().unwrap()[0]["cotis_id"], "c1");
    assert_eq!(c_list.as_array().unwrap()[0]["tier"], "OCI");

    let started: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "cotis", "start", "--id", "c1"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(started["state"], "RUNNING");

    let frozen: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "cotis", "freeze", "--id", "c1"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(frozen["state"], "FROZEN");

    let thawed: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "cotis", "thaw", "--id", "c1"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(thawed["state"], "RUNNING");

    let c_get = run(&["cotis", "get", "--id", "c1"]).await.unwrap();
    assert!(c_get.contains("RUNNING"));
    assert!(!c_get.contains('\t'));

    let hot: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "cotis",
            "hotplug",
            "--id",
            "c1",
            "--memory-mb",
            "64",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(hot["memory_max_bytes"], 64 * 1024 * 1024);
    assert_eq!(hot["cpu_quota_micros"], 150_000);
    assert_eq!(hot["io_weight"], 250);
    assert_eq!(hot["pids_max"], 32);

    assert!(
        run(&["cotis", "hotplug", "--id", "c1", "--memory-mb", "0"])
            .await
            .is_err()
    );

    assert!(
        run(&["cotis", "snapshot", "--id", "c1", "--snapshot-id", "s1"])
            .await
            .is_err()
    );
    let restore_err = run(&[
        "cotis",
        "restore",
        "--id",
        "c1",
        "--snapshot-id",
        "s1",
        "--allow-dirty-disk-restore",
    ])
    .await
    .unwrap_err()
    .to_string();
    assert!(restore_err.contains("ADR-0006"));

    let dbg: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "cotis",
            "debug",
            "--target",
            "c1",
            "--image",
            "oci://dbg",
            "--ttl",
            "30",
            "--ebpf-profile",
            "tcp-drop",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        dbg["debug_cotis_id"]
            .as_str()
            .unwrap()
            .starts_with("dbg-c1-")
    );
    assert!(dbg["expires_unix_ms"].as_u64().unwrap() > 0);

    let stopped: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output", "json", "cotis", "stop", "--id", "c1", "--grace", "1",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(stopped["state"], "STOPPED");

    let freed: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "cotis", "free", "--id", "c1", "--yes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(freed["removed"], true);

    // Pisasu + Node power checks.
    let stage_out: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisasu",
            "stage",
            "--uri",
            &cli_ota_manifest_uri,
            "--verity-hash",
            &"a".repeat(64),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(stage_out["staged"], true);
    assert_eq!(stage_out["target_slot"], "B");

    let saga_id = stage_out["saga_id"].as_str().unwrap();
    let saga_status: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisasu", "saga", "--id", saga_id])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(saga_status["saga_id"], saga_id);
    assert_eq!(saga_status["state"], "completed");

    let committed: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisasu", "commit", "--saga-id", saga_id])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(committed["committed"], true);
    assert_eq!(committed["next_boot_slot"], "B");

    let rolled: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisasu", "rollback", "--yes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rolled["rolled_back"], true);
    assert_eq!(rolled["restored_slot"], "A");

    let rebooted: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "node", "reboot", "--yes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rebooted["accepted"], true);
    assert!(!rebooted["saga_id"].as_str().unwrap().is_empty());

    let shut: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "node", "shutdown", "--yes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(shut["accepted"], true);
    assert!(!shut["saga_id"].as_str().unwrap().is_empty());

    // Inspect checks: processes, capture, --denied-only false & --all, 0600 bundle + symlink refusal.
    let procs: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "inspect", "processes"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!procs.as_array().unwrap().is_empty());

    let cg_stats: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "inspect",
            "cgroup",
            "--cotis-id",
            "cg-probe",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(cg_stats["cotis_id"], "cg-probe");
    assert_eq!(cg_stats["memory_current_bytes"], 1_048_576);
    assert_eq!(cg_stats["cpu_usage_micros"], 4200);

    let kmsg_snap: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "inspect", "kmsg", "--tail", "5"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(kmsg_snap.as_array().unwrap()[0]["message"], "Booted");

    let lsm_denied: serde_json::Value =
        serde_json::from_str(&run(&["--output", "json", "inspect", "lsm"]).await.unwrap()).unwrap();
    assert!(
        lsm_denied
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["allowed"] == false)
    );

    let lsm_false: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "inspect",
            "lsm",
            "--denied-only",
            "false",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        lsm_false
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["allowed"] == true && e["detail"] == "ok-allowed")
    );

    let lsm_all: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "inspect", "lsm", "--all"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        lsm_all
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["allowed"] == true && e["detail"] == "ok-allowed")
    );

    assert!(
        run(&["inspect", "capture", "--target", "c1"])
            .await
            .is_err()
    );
    let sym_pcap = dir.path().join("sym.pcap");
    symlink(dir.path().join("real.pcap"), &sym_pcap).unwrap();
    assert!(
        run(&[
            "inspect",
            "capture",
            "--target",
            "c1",
            "--pcap-out",
            sym_pcap.to_str().unwrap(),
        ])
        .await
        .is_err()
    );
    let escrow_table_err = run(&[
        "--output",
        "table",
        "storage",
        "escrow-key",
        "--wrapping-pubkey",
        escrow_pub_path.to_str().unwrap(),
    ])
    .await
    .unwrap_err();
    assert!(escrow_table_err.to_string().contains("--out"));

    let bundle_path = dir.path().join("out/bundle.tar");
    let bundle_meta: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "inspect",
            "bundle",
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        bundle_meta["bundle_id"]
            .as_str()
            .unwrap()
            .starts_with("bundle-")
    );
    assert_eq!(
        fs::metadata(&bundle_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let sym_bundle = dir.path().join("out/sym-bundle.tar");
    symlink(dir.path().join("victim.tar"), &sym_bundle).unwrap();
    assert!(
        run(&["inspect", "bundle", "--out", sym_bundle.to_str().unwrap(),])
            .await
            .is_err()
    );

    // FIFO targets must be refused before downloading/writing a support bundle.
    let fifo_bundle = dir.path().join("out/fifo-bundle.tar");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo_bundle,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    assert!(
        run(&["inspect", "bundle", "--out", fifo_bundle.to_str().unwrap()])
            .await
            .is_err()
    );

    // Explicit --timeout-secs 1 on kmsg --follow exits cleanly on DeadlineExceeded.
    let mut timed_argv = vec![
        "ibctl",
        "--endpoint",
        ep.as_str(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--client-cert",
        cert_path.to_str().unwrap(),
        "--client-key",
        key_path.to_str().unwrap(),
        "--timeout-secs",
        "1",
        "inspect",
        "kmsg",
        "--tail",
        "1",
        "--follow",
        "--output",
        "json",
    ];
    let timed_cli = IbctlCli::try_parse_from(timed_argv.drain(..)).unwrap();
    let timed_res = tokio::time::timeout(
        Duration::from_secs(5),
        execute_cli_to_writer(timed_cli, &mut SharedWriter::default()),
    )
    .await
    .expect("timed kmsg follow should finish cleanly");
    assert!(
        timed_res.is_ok(),
        "expected clean exit on follow deadline: {timed_res:?}"
    );

    // Incremental kmsg --follow streams newly appended lines immediately before EOF.
    let sink = SharedWriter::default();
    let mut follow_argv = vec![
        "ibctl",
        "--endpoint",
        ep.as_str(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--client-cert",
        cert_path.to_str().unwrap(),
        "--client-key",
        key_path.to_str().unwrap(),
        "inspect",
        "kmsg",
        "--tail",
        "1",
        "--follow",
        "--output",
        "json",
    ];
    let follow_cli = IbctlCli::try_parse_from(follow_argv.drain(..)).unwrap();
    let mut task_sink = sink.clone();
    let follow_task =
        tokio::spawn(async move { execute_cli_to_writer(follow_cli, &mut task_sink).await });

    let mut saw_booted = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if String::from_utf8_lossy(&sink.0.lock().unwrap()).contains("Booted") {
            saw_booted = true;
            break;
        }
    }
    assert!(saw_booted, "follow stream never flushed initial kmsg entry");

    {
        let mut f = OpenOptions::new().append(true).open(&kmsg).unwrap();
        writeln!(f, "6,2,200,-;live-ibctl-follow").unwrap();
    }
    let mut saw_live = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if String::from_utf8_lossy(&sink.0.lock().unwrap()).contains("live-ibctl-follow") {
            saw_live = true;
            break;
        }
    }
    assert!(
        saw_live,
        "follow stream never flushed newly appended kmsg line"
    );
    follow_task.abort();
    let _ = follow_task.await;

    // Exercise `ibctl pisasu sysext` (list/mount/unmount) and `storage pull-image --cosign-*`.
    let sysext_empty: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisasu", "sysext", "list"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sysext_empty.as_array().unwrap().len(), 0);
    let sysext_tbl = run(&["pisasu", "sysext", "list"]).await.unwrap();
    assert!(sysext_tbl.contains("NAME"));
    assert!(!sysext_tbl.contains('\t'));

    let mut cli_erofs = vec![0x01u8; 4_096];
    cli_erofs[pisasud::sysext::EROFS_SUPER_OFFSET..pisasud::sysext::EROFS_SUPER_OFFSET + 4]
        .copy_from_slice(&pisasud::sysext::EROFS_SUPER_MAGIC_LE);
    let cli_sysext_img = state_dir.join("images/cli-ext.erofs");
    fs::write(&cli_sysext_img, &cli_erofs).unwrap();
    let cli_sysext_verity = "e".repeat(64);
    let cli_sysext_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cli_erofs);
    let cli_sysext_msg = pisasud::sysext::canonical_sysext_signing_message(
        "cli-ext",
        &cli_sysext_verity,
        cli_sysext_digest.as_ref(),
    );
    let cli_sysext_sig_path = dir.path().join("cli-ext.sig");
    fs::write(
        &cli_sysext_sig_path,
        sysext_kp.sign(&cli_sysext_msg).as_ref(),
    )
    .unwrap();

    let mounted_ext: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "pisasu",
            "sysext",
            "mount",
            "--name",
            "cli-ext",
            "--image",
            cli_sysext_img.to_str().unwrap(),
            "--verity-hash",
            &cli_sysext_verity,
            "--signature",
            cli_sysext_sig_path.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(mounted_ext["verified"], true);
    assert_eq!(mounted_ext["mounted"], true);

    let sysext_one: serde_json::Value = serde_json::from_str(
        &run(&["--output", "json", "pisasu", "sysext", "list"])
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sysext_one.as_array().unwrap().len(), 1);
    assert_eq!(sysext_one[0]["name"], "cli-ext");

    let unmounted_ext: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output", "json", "pisasu", "sysext", "unmount", "--name", "cli-ext",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unmounted_ext["unmounted"], true);

    let cosign_art = state_dir.join("images/signed.img");
    fs::write(&cosign_art, b"signed-local-artifact").unwrap();
    let cosign_digest = format!(
        "sha256:{}",
        pisasud::ota::sha256_hex_lower(b"signed-local-artifact")
    );
    let cosign_kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cosign_pub_path = dir.path().join("cosign.pub.pem");
    fs::write(&cosign_pub_path, cosign_kp.public_key_pem()).unwrap();
    assert!(
        run(&[
            "--output",
            "json",
            "storage",
            "pull-image",
            "--image-ref",
            &format!("file://{}", cosign_art.display()),
            "--digest",
            &cosign_digest,
            "--cosign-required",
            "--cosign-pubkey",
            cosign_pub_path.to_str().unwrap(),
        ])
        .await
        .is_err()
    );
    let simple_signing = serde_json::to_vec(&serde_json::json!({
        "critical": {
            "identity": { "docker-reference": "local/signed" },
            "image": { "docker-manifest-digest": cosign_digest },
            "type": "cosign container image signature"
        }
    }))
    .unwrap();
    let cosign_sig = rcgen::SigningKey::sign(&cosign_kp, &simple_signing).unwrap();
    let sidecar_path = PathBuf::from(format!("{}.cosign.json", cosign_art.display()));
    fs::write(
        &sidecar_path,
        serde_json::to_vec(&pisasud::oci::CosignSignatureBundle {
            payload_json: simple_signing,
            signature_b64: STANDARD.encode(cosign_sig),
            cert_pem: None,
            rekor_bundle_json: None,
        })
        .unwrap(),
    )
    .unwrap();
    let pulled_signed: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "storage",
            "pull-image",
            "--image-ref",
            &format!("file://{}", cosign_art.display()),
            "--digest",
            &cosign_digest,
            "--cosign-required",
            "--cosign-pubkey",
            cosign_pub_path.to_str().unwrap(),
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pulled_signed["signature_verified"], true);
    assert!(
        pulled_signed["verified_signer"]
            .as_str()
            .unwrap()
            .starts_with("key:sha256:")
    );

    // Exercise both `ibctl node reset` and top-level `ibctl reset` alias parsing.
    let top_alias = IbctlCli::try_parse_from([
        "ibctl",
        "reset",
        "--confirm-token",
        "RESET:node-all7",
        "--reboot-to-maintenance",
    ])
    .unwrap();
    assert!(matches!(
        top_alias.command,
        ibctl::cli::TopCommand::Reset(_)
    ));

    let reset_json: serde_json::Value = serde_json::from_str(
        &run(&[
            "--output",
            "json",
            "node",
            "reset",
            "--confirm-token",
            "RESET:node-all7",
            "--reboot-to-maintenance",
        ])
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(reset_json["accepted"], true);
    assert_eq!(reset_json["reboot_to_maintenance"], true);
    assert!(!reset_sealed.exists());
    assert!(!reset_state.join("volumes").exists());
    assert!(reset_marker.exists());

    h_gw.shutdown().await.unwrap();
    h_maian.shutdown().await.unwrap();
    h_oca.shutdown().await.unwrap();
    h_pisan.shutdown().await.unwrap();
    ps_arc.shutdown_background_tasks().await;
    h_aron.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}
