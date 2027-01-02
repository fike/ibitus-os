// SPDX-License-Identifier: Apache-2.0
//! Integration tests for Milestone 4 (`ibctl` fleet contexts, `--nodes` fan-out, `doctor`,
//! shell completions, declarative `NodeConfig` `apply`/`diff`/`install-policy`, and `debug-session`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use arond::clock::{NtpdStatusSnapshot, SystemClockProbe};
use arond::service::AronState;
use arond::tpm::MockTpmDevice;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::Parser;
use ibctl::{
    IbctlCli, OutputFormat, cli::run_debug_session_interactive, execute_cli, execute_cli_to_writer,
};
use ocad::runtime::OcadRuntime;
use oquenad::{
    BackendEndpoints, NodeState, PolicyTrustAnchors, TelemetryMode, build_mtls_server_config,
    canonical_policy_bundle_signing_message, serve_tcp, serve_uds,
};
use pisand::netlink::MockNetlinkDriver;
use pisand::service::PisanState;
use pisasud::state::PisasuState;
use quatiara::v0::DebugSessionOpen;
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
        self.0
            .lock()
            .map_err(|_| io::Error::other("SharedWriter mutex poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct TestPki {
    ca_pem: String,
    srv_pem: String,
    srv_key_pem: String,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn generate_test_pki(dir: &Path, spiffe_role: &str) -> Result<TestPki, Box<dyn std::error::Error>> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ibctl-fleet-test-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate()?;
    let mut srv_params = CertificateParams::new(Vec::<String>::new())?;
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into()?));
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/oquenad".try_into()?,
    ));
    let srv_cert = srv_params.signed_by(&srv_key, &issuer)?;

    let cli_key = KeyPair::generate()?;
    let mut cli_params = CertificateParams::new(Vec::<String>::new())?;
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params
        .subject_alt_names
        .push(SanType::URI(spiffe_role.try_into()?));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer)?;

    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("client.pem");
    let key_path = dir.join("client.key");
    fs::write(&ca_path, ca_cert.pem())?;
    fs::write(&cert_path, cli_cert.pem())?;
    fs::write(&key_path, cli_key.serialize_pem())?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(TestPki {
        ca_pem: ca_cert.pem(),
        srv_pem: srv_cert.pem(),
        srv_key_pem: srv_key.serialize_pem(),
        ca_path,
        cert_path,
        key_path,
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn ibctl_completions_binary_emits_bash_zsh_fish_cleanly() {
    let bin = env!("CARGO_BIN_EXE_ibctl");
    for (shell, marker) in [
        ("bash", "complete -o default -F _ibctl ibctl"),
        ("zsh", "#compdef ibctl"),
        ("fish", "complete -c ibctl -e"),
    ] {
        let out = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "shell={shell}");
        assert!(out.stderr.is_empty(), "shell={shell} stderr non-empty");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(marker), "shell={shell} missing marker");
        assert!(stdout.contains("doctor"));
        assert!(stdout.contains("install-policy"));
        assert!(stdout.contains("debug-session"));
        let nodes_flag = if shell == "fish" {
            "-l nodes"
        } else {
            "--nodes"
        };
        assert!(
            stdout.contains(nodes_flag),
            "shell={shell} missing {nodes_flag}"
        );
    }
}

#[test]
fn ibctl_exits_cleanly_on_closed_stdout_pipe() {
    let bin = env!("CARGO_BIN_EXE_ibctl");
    for args in [
        vec!["completions", "bash"],
        vec!["completions", "zsh"],
        vec!["completions", "fish"],
        vec!["--help"],
        vec!["--version"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(bin)
            .args(&args)
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        assert!(
            out.stderr.is_empty(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn contexts_precedence_and_bounded_nodes_fanout_with_partial_failure() {
    let dir = tempdir().unwrap();
    let pki =
        generate_test_pki(dir.path(), "spiffe://ibitus.internal/role/operator/alice").unwrap();
    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();

    let contexts_file = dir.path().join("cfg/contexts.toml");

    // Spin up 9 live nodes + 1 dead node (at index 4) to exercise cap-8 JoinSet and ordering.
    let mut handles = Vec::new();
    let mut node_names = Vec::new();
    for idx in 0..10usize {
        let name = if idx == 4 {
            "node-dead-04".to_owned()
        } else {
            format!("node-{idx:02}")
        };
        let ep = if idx == 4 {
            let dead_sock = dir.path().join("missing-node-04.sock");
            format!("unix://{}", dead_sock.display())
        } else {
            let runner = SagaRunner::new(Arc::new(InMemorySagaStore::new()));
            let state =
                Arc::new(NodeState::new_synthetic(&name, "ibitus.internal", runner).unwrap());
            let sock = dir.path().join(format!("gw-{idx}.sock"));
            let listener = UnixListener::bind(&sock).unwrap();
            handles.push(serve_uds(listener, tls_cfg.clone(), state));
            format!("unix://{}", sock.display())
        };

        let parsed = IbctlCli::try_parse_from([
            "ibctl",
            "--contexts-file",
            contexts_file.to_str().unwrap(),
            "--output",
            "json",
            "context",
            "set",
            &name,
            "--endpoint",
            &ep,
            "--trust-domain",
            "ibitus.internal",
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
        ])
        .unwrap();
        execute_cli(parsed).await.unwrap();
        node_names.push(name);
    }

    assert_eq!(
        fs::metadata(&contexts_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Activate node-00 and confirm precedence: active context works without --endpoint/--ca-cert,
    // and explicit --endpoint overrides the active context.
    execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--contexts-file",
            contexts_file.to_str().unwrap(),
            "context",
            "use",
            "node-00",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    let active_info: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--contexts-file",
                contexts_file.to_str().unwrap(),
                "--output",
                "json",
                "node",
                "info",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(active_info["node_id"], "node-00");

    // Override active context (`node-00`) via explicit `--context node-02`.
    let explicit_ctx_info: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--contexts-file",
                contexts_file.to_str().unwrap(),
                "--context",
                "node-02",
                "--output",
                "json",
                "node",
                "info",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(explicit_ctx_info["node_id"], "node-02");

    // Override context endpoint with explicit `--endpoint` pointing to node-01.
    let sock_01 = dir.path().join("gw-1.sock");
    let override_info: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--contexts-file",
                contexts_file.to_str().unwrap(),
                "--endpoint",
                &format!("unix://{}", sock_01.display()),
                "--output",
                "json",
                "node",
                "info",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(override_info["node_id"], "node-01");

    // Multi-target `--nodes` JSON fan-out across all 10 nodes (including dead node-04).
    let mut writer = SharedWriter::default();
    let fanout_cli = IbctlCli::try_parse_from([
        "ibctl",
        "--contexts-file",
        contexts_file.to_str().unwrap(),
        "--nodes",
        &node_names.join(","),
        "--timeout-secs",
        "2",
        "--output",
        "json",
        "node",
        "info",
    ])
    .unwrap();
    let fanout_res = execute_cli_to_writer(fanout_cli, &mut writer).await;
    assert!(
        fanout_res.is_err(),
        "expected non-zero error when 1/10 fan-out targets fails"
    );

    let fanout_json: serde_json::Value = serde_json::from_slice(&writer.0.lock().unwrap()).unwrap();
    let arr = fanout_json.as_array().unwrap();
    assert_eq!(arr.len(), 10);
    for (idx, expected_name) in node_names.iter().enumerate() {
        assert_eq!(arr[idx]["node"], *expected_name);
        if idx == 4 {
            assert_eq!(arr[idx]["ok"], false);
            assert!(!arr[idx]["error"].as_str().unwrap().is_empty());
        } else {
            assert_eq!(arr[idx]["ok"], true);
            assert_eq!(arr[idx]["result"]["node_id"], *expected_name);
        }
    }

    // Healthy `--nodes` table fan-out groups output with `NODE` in deterministic order.
    let tbl_out = execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--contexts-file",
            contexts_file.to_str().unwrap(),
            "--nodes",
            "node-03,node-01",
            "node",
            "info",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(tbl_out.contains("NODE"));
    let pos_03 = tbl_out.find("node-03").unwrap();
    let pos_01 = tbl_out.find("node-01").unwrap();
    assert!(pos_03 < pos_01);

    for h in handles {
        h.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn ibctl_doctor_passes_when_all_seven_healthy_and_prints_report_before_failing() {
    let dir = tempdir().unwrap();
    let pki =
        generate_test_pki(dir.path(), "spiffe://ibitus.internal/role/operator/alice").unwrap();
    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sysroot = dir.path().join("sysroot");
    fs::create_dir_all(sysroot.join("proc")).unwrap();
    fs::write(sysroot.join("proc/mounts"), "/dev/dm-0 / erofs ro 0 0\n").unwrap();
    fs::create_dir_all(sysroot.join("sys/block/dm-0/dm")).unwrap();
    fs::write(sysroot.join("sys/block/dm-0/ro"), "1\n").unwrap();
    fs::write(sysroot.join("sys/block/dm-0/dm/uuid"), "CRYPT-VERITY-doc\n").unwrap();
    fs::create_dir_all(sysroot.join("run/ibitus")).unwrap();
    let now_ms = now_unix_secs() * 1000;
    fs::write(
        sysroot.join("run/ibitus/watchdog-status.json"),
        serde_json::to_vec(&serde_json::json!({
            "healthy": true,
            "last_pet_unix_ms": now_ms,
        }))
        .unwrap(),
    )
    .unwrap();
    for name in ["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"] {
        let cg = sysroot.join("sys/fs/cgroup/system").join(name);
        fs::create_dir_all(&cg).unwrap();
        fs::write(cg.join("cgroup.procs"), "101\n").unwrap();
        fs::write(cg.join("memory.current"), "4096\n").unwrap();
    }

    // Encrypted + TPM PCR sealed state partition fixtures for pisasud.
    let mountinfo = dir.path().join("mountinfo");
    fs::write(
        &mountinfo,
        format!(
            "20 1 253:0 / {} rw,relatime - ext4 /dev/mapper/ibitus-state rw\n",
            state_dir.display()
        ),
    )
    .unwrap();
    let sys_block = dir.path().join("sys_block");
    fs::create_dir_all(sys_block.join("dm-0/dm")).unwrap();
    fs::write(sys_block.join("dm-0/dev"), "253:0\n").unwrap();
    fs::write(sys_block.join("dm-0/dm/uuid"), "CRYPT-LUKS2-1234-state\n").unwrap();
    let fake_tpm = dir.path().join("tpmrm0");
    fs::write(&fake_tpm, b"tpm").unwrap();
    fs::create_dir_all(state_dir.join("pisasu")).unwrap();
    fs::write(
        state_dir.join("pisasu/luks-tpm2.token"),
        serde_json::to_vec(&serde_json::json!({
            "tpm_pcr_indices": [7, 11, 12],
            "luks_uuid": "1234-uuid",
        }))
        .unwrap(),
    )
    .unwrap();

    let mut pisasu_state = PisasuState::open(
        &state_dir,
        SagaRunner::new(Arc::new(
            JsonlSagaStore::open(state_dir.join("tecus/pisasud.jsonl")).unwrap(),
        )),
        "0.2.0",
        &"1".repeat(64),
    )
    .unwrap();
    pisasu_state.mountinfo_path = mountinfo;
    pisasu_state.sys_block_root = sys_block;
    pisasu_state.tpm_device_path = fake_tpm;
    pisasu_state.ota_config.slot_targets.esp_linux_dir = dir.path().join("esp/EFI/Linux");
    let pisasu_uds = dir.path().join("pisasud.sock");
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        Arc::new(pisasu_state),
        std::future::pending(),
    );

    // NTS-verified clock snapshot for arond (0644 non-group/world-writable).
    let ntpd_status = dir.path().join("ntpd-status.json");
    arond::clock::write_ntpd_status_atomic(
        &ntpd_status,
        &NtpdStatusSnapshot {
            updated_unix_secs: now_unix_secs(),
            nts_peers_active: 2,
            stratum: 2,
            offset_micros: 15,
            synchronized: true,
            monotonic_uptime_secs: None,
        },
    )
    .unwrap();
    let clock_probe = SystemClockProbe {
        require_kernel_sync: false,
        require_nts: true,
        ntpd_status_path: ntpd_status,
        ..Default::default()
    };

    let svid_cert_path = dir.path().join("server.pem");
    fs::write(&svid_cert_path, pki.srv_pem.as_bytes()).unwrap();
    let aron_uds = dir.path().join("arond.sock");
    let h_aron = arond::server::serve_uds_with_shutdown(
        UnixListener::bind(&aron_uds).unwrap(),
        Arc::new(
            AronState::new(
                "node-doc",
                "ibitus.internal",
                &pki.ca_path,
                &state_dir,
                vec![],
                Arc::new(MockTpmDevice::healthy()),
                Arc::new(clock_probe),
            )
            .unwrap()
            .with_svid_cert_path(svid_cert_path)
            .with_attested_gateway_uids(vec![arond::service::current_euid()]),
        ),
        std::future::pending(),
    );

    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-doc",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Live,
            BackendEndpoints {
                pisasud: Some(pisasu_uds),
                arond: Some(aron_uds),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_sysroot(&sysroot),
    );

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state).unwrap();
    let ep = format!("https://{}", h_gw.local_addr().unwrap());

    // Confirm slot boot health so all 7 doctor checks pass.
    execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--endpoint",
            &ep,
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
            "pisasu",
            "confirm-boot",
            "--notes",
            "healthy-doctor-boot",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    // Passing `doctor` (JSON & Table).
    let pass_json: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "doctor",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pass_json["healthy"], true);
    assert_eq!(pass_json["passed_checks"], 7);
    assert_eq!(pass_json["total_checks"], 7);

    let pass_tbl = execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--endpoint",
            &ep,
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
            "doctor",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(pass_tbl.contains("PASS"));
    assert!(!pass_tbl.contains("FAIL"));

    // Failing `doctor`: break dm-verity and one system cotis -> verify stdout receives full
    // 7-check JSON report BEFORE returning Err.
    fs::write(sysroot.join("proc/mounts"), "/dev/sda1 / ext4 rw 0 0\n").unwrap();
    fs::write(sysroot.join("sys/fs/cgroup/system/maiand/cgroup.procs"), "").unwrap();

    let mut fail_writer = SharedWriter::default();
    let fail_res = execute_cli_to_writer(
        IbctlCli::try_parse_from([
            "ibctl",
            "--endpoint",
            &ep,
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
            "--output",
            "json",
            "doctor",
        ])
        .unwrap(),
        &mut fail_writer,
    )
    .await;
    assert!(fail_res.is_err());

    let fail_report: serde_json::Value =
        serde_json::from_slice(&fail_writer.0.lock().unwrap()).unwrap();
    assert_eq!(fail_report["healthy"], false);
    assert_eq!(fail_report["passed_checks"], 5);
    assert_eq!(fail_report["total_checks"], 7);
    assert_eq!(fail_report["checks"].as_array().unwrap().len(), 7);

    h_gw.shutdown().await.unwrap();
    h_aron.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}

#[tokio::test]
async fn declarative_diff_apply_and_install_policy_end_to_end() {
    let dir = tempdir().unwrap();
    let pki =
        generate_test_pki(dir.path(), "spiffe://ibitus.internal/role/operator/alice").unwrap();
    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let sysroot = dir.path().join("sysroot");
    fs::create_dir_all(sysroot.join("proc/sys/net/core")).unwrap();
    fs::write(sysroot.join("proc/sys/net/core/somaxconn"), "128\n").unwrap();

    // Policy signing Ed25519 trust anchor.
    let rng = SystemRandom::new();
    let pol_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pol_kp = Ed25519KeyPair::from_pkcs8(pol_pkcs8.as_ref()).unwrap();
    let pol_pub: [u8; 32] = pol_kp.public_key().as_ref().try_into().unwrap();
    let anchors =
        PolicyTrustAnchors::from_signers(BTreeMap::from([("pol-k1".to_owned(), pol_pub)]));

    // Pisan + Pisasu backends so ApplyNodeConfig can reconcile interface/WG-add/volume without
    // assuming PR 2's RemoveWireGuardPeer.
    let pisan_uds = dir.path().join("pisand.sock");
    let sys_net = dir.path().join("sys_net");
    fs::create_dir_all(sys_net.join("eth0")).unwrap();
    fs::write(sys_net.join("eth0/ifindex"), "2\n").unwrap();
    fs::write(sys_net.join("eth0/mtu"), "1500\n").unwrap();
    fs::write(sys_net.join("eth0/operstate"), "up\n").unwrap();
    let mut ps = PisanState::new(
        &state_dir,
        Arc::new(MockNetlinkDriver {
            addrs: Mutex::new(HashMap::from([(2u32, vec!["10.0.2.15/24".to_owned()])])),
            mtus: Mutex::new(HashMap::from([(2u32, 1500u32)])),
            admin_up_calls: Mutex::new(HashMap::new()),
        }),
    )
    .unwrap();
    ps.sys_net_root = sys_net;
    let resolv_conf_path = dir.path().join("resolv.conf");
    ps.set_resolv_conf_path(&resolv_conf_path);
    let h_pisan = pisand::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisan_uds).unwrap(),
        Arc::new(ps),
        std::future::pending(),
    );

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
    let h_pisasu = pisasud::server::serve_uds_with_shutdown(
        UnixListener::bind(&pisasu_uds).unwrap(),
        Arc::new(pisasu_state),
        std::future::pending(),
    );

    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-cfg",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisand: Some(pisan_uds),
                pisasud: Some(pisasu_uds),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap()
        .with_sysroot(&sysroot)
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(anchors),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state).unwrap();
    let ep = format!("https://{}", h_gw.local_addr().unwrap());

    let policy_cedar = "permit(principal, action == Ibitus::Action::\"NodeRead\", resource);";
    let now_ms = now_unix_secs() * 1000;
    let expires_ms = now_ms + 600_000;
    let msg_rev1 = canonical_policy_bundle_signing_message(
        "ibitus.internal",
        "node-cfg",
        1,
        policy_cedar,
        now_ms,
        expires_ms,
        false,
    )
    .unwrap();
    let sig_rev1_b64 = STANDARD.encode(pol_kp.sign(&msg_rev1).as_ref());

    let manifest_toml = dir.path().join("node-config.toml");
    fs::write(
        &manifest_toml,
        format!(
            r#"
schema_version = 1
node_id = "node-cfg"
trust_domain = "ibitus.internal"

[[sysctls]]
key = "net.core.somaxconn"
value = "2048"

[[interfaces]]
name = "eth0"
mtu = 1420
cidr_addrs = ["10.0.2.15/24"]

[[volumes]]
volume_id = "app-vol"
size_bytes = 1048576

[policy_bundle]
revision = 1
policy_cedar = '{policy_cedar}'
signer_key_id = "pol-k1"
signature_algorithm = "ed25519"
signature = "{sig_rev1_b64}"
issued_unix_ms = {now_ms}
expires_unix_ms = {expires_ms}
"#
        ),
    )
    .unwrap();

    // 1. `ibctl diff --file` shows drift before apply.
    let diff_before: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "diff",
                "--file",
                manifest_toml.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(diff_before["in_sync"], false);
    assert!(!diff_before["drifts"].as_array().unwrap().is_empty());

    // 2. `ibctl apply --file ... --diff --dry-run` does not mutate state.
    let apply_dry: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "apply",
                "--file",
                manifest_toml.to_str().unwrap(),
                "--diff",
                "--dry-run",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_dry["applied"], false);
    assert_eq!(apply_dry["dry_run"], true);
    assert!(apply_dry.get("diff_drifts").is_none());
    assert!(apply_dry.get("pre_diff_drifts").is_none());
    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/core/somaxconn"))
            .unwrap()
            .trim(),
        "128"
    );

    // 2b. `ibctl apply --file ... --diff --dry-run` in default table mode prints PRE-APPLY DIFF!
    let apply_dry_tbl = execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--endpoint",
            &ep,
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
            "apply",
            "--file",
            manifest_toml.to_str().unwrap(),
            "--diff",
            "--dry-run",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(apply_dry_tbl.contains("PRE-APPLY DIFF (in_sync=false)"));
    assert!(apply_dry_tbl.contains("somaxconn"));
    assert!(apply_dry_tbl.contains("APPLIED"));

    // 3. Real `ibctl apply --file ... --diff` reconciles sysctl, volume, and policy bundle.
    let apply_ok: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "apply",
                "--file",
                manifest_toml.to_str().unwrap(),
                "--diff",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_ok["applied"], true);
    assert!(apply_ok.get("diff_drifts").is_none());
    assert!(!apply_ok["saga_id"].as_str().unwrap().is_empty());
    assert_eq!(
        fs::read_to_string(sysroot.join("proc/sys/net/core/somaxconn"))
            .unwrap()
            .trim(),
        "2048"
    );

    // 4. `ibctl diff --file` is now in sync!
    let diff_after: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "diff",
                "--file",
                manifest_toml.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(diff_after["in_sync"], true);

    // 5. `ibctl node install-policy --file` (JSON manifest, revision 2).
    let msg_rev2 = canonical_policy_bundle_signing_message(
        "ibitus.internal",
        "node-cfg",
        2,
        policy_cedar,
        now_ms,
        expires_ms,
        false,
    )
    .unwrap();
    let sig_rev2_b64 = STANDARD.encode(pol_kp.sign(&msg_rev2).as_ref());
    let bundle_json = dir.path().join("policy-rev2.json");
    fs::write(
        &bundle_json,
        serde_json::to_vec(&serde_json::json!({
            "revision": 2,
            "policy_cedar": policy_cedar,
            "signer_key_id": "pol-k1",
            "signature_algorithm": "ed25519",
            "signature": sig_rev2_b64,
            "issued_unix_ms": now_ms,
            "expires_unix_ms": expires_ms,
        }))
        .unwrap(),
    )
    .unwrap();

    let pol_dry: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "node",
                "install-policy",
                "--file",
                bundle_json.to_str().unwrap(),
                "--dry-run",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pol_dry["installed"], false);
    assert_eq!(pol_dry["active_revision"], 1);

    let pol_ok: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "node",
                "install-policy",
                "--file",
                bundle_json.to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(pol_ok["installed"], true);
    assert_eq!(pol_ok["active_revision"], 2);

    h_gw.shutdown().await.unwrap();
    h_pisan.shutdown().await.unwrap();
    h_pisasu.shutdown().await.unwrap();
}

#[tokio::test]
async fn interactive_debug_session_streams_commands_and_audit_events() {
    let dir = tempdir().unwrap();
    let pki =
        generate_test_pki(dir.path(), "spiffe://ibitus.internal/role/operator/alice").unwrap();
    let (tls_cfg, _) = build_mtls_server_config(
        pki.ca_pem.as_bytes(),
        pki.srv_pem.as_bytes(),
        pki.srv_key_pem.as_bytes(),
    )
    .unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(&cg_root).unwrap();
    let audit_log = dir.path().join("audit.jsonl");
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

    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-dbg",
            "ibitus.internal",
            SagaRunner::new(Arc::new(
                JsonlSagaStore::open(state_dir.join("tecus/oquenad.jsonl")).unwrap(),
            )),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                ocad: Some(oca_uds),
                audit_log: Some(audit_log),
                ..BackendEndpoints::empty()
            },
        )
        .unwrap(),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h_gw = serve_tcp(tcp, tls_cfg, gw_state).unwrap();
    let ep = format!("https://{}", h_gw.local_addr().unwrap());

    // Allocate a trusted OCI workload Cotis and attach an ephemeral Debug Cotis.
    execute_cli(
        IbctlCli::try_parse_from([
            "ibctl",
            "--endpoint",
            &ep,
            "--ca-cert",
            pki.ca_path.to_str().unwrap(),
            "--client-cert",
            pki.cert_path.to_str().unwrap(),
            "--client-key",
            pki.key_path.to_str().unwrap(),
            "--output",
            "json",
            "cotis",
            "allocate",
            "--id",
            "app-dbg",
            "--tier",
            "oci",
            "--trusted",
            "--image",
            "oci://app",
            "--cmd",
            "/usr/libexec/ibitus/ibitus-cotis-probe",
        ])
        .unwrap(),
    )
    .await
    .unwrap();

    let dbg_resp: serde_json::Value = serde_json::from_str(
        &execute_cli(
            IbctlCli::try_parse_from([
                "ibctl",
                "--endpoint",
                &ep,
                "--ca-cert",
                pki.ca_path.to_str().unwrap(),
                "--client-cert",
                pki.cert_path.to_str().unwrap(),
                "--client-key",
                pki.key_path.to_str().unwrap(),
                "--output",
                "json",
                "cotis",
                "debug",
                "--target",
                "app-dbg",
                "--image",
                "oci://dbg",
                "--ttl",
                "60",
            ])
            .unwrap(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let debug_cotis_id = dbg_resp["debug_cotis_id"].as_str().unwrap().to_owned();
    assert!(debug_cotis_id.starts_with("dbg-app-dbg-"));

    // 1. In-process scripted `run_debug_session_interactive` test.
    let materials =
        ibctl::MtlsClientMaterials::from_pem_files(&pki.ca_path, &pki.cert_path, &pki.key_path)
            .unwrap();
    let tls = ibctl::build_mtls_client_config(&materials, "ibitus.internal").unwrap();
    let target = ibctl::EndpointTarget::parse(&ep).unwrap();
    let client =
        ibctl::IbitusClient::connect(&target, tls, None, ibctl::TransportTimeouts::default())
            .await
            .unwrap();

    let mut out_buf = SharedWriter::default();
    let code = run_debug_session_interactive(
        &client,
        OutputFormat::Json,
        DebugSessionOpen {
            debug_cotis_id: debug_cotis_id.clone(),
            ttl_seconds: 60,
            cols: 80,
            rows: 24,
        },
        &mut out_buf,
        30,
        Some(b"help\nstatus\nexit\n".to_vec()),
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    let stream_text = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
    assert!(stream_text.contains("audit_event_id"));
    assert!(stream_text.contains("exit_code"));
    assert!(stream_text.contains("app-dbg") || stream_text.contains("help"));

    // 2. Real `ibctl` binary invocation (`cotis debug-session`) with piped stdin.
    let bin = env!("CARGO_BIN_EXE_ibctl");
    let ep_clone = ep.clone();
    let ca_clone = pki.ca_path.clone();
    let cert_clone = pki.cert_path.clone();
    let key_clone = pki.key_path.clone();
    let id_clone = debug_cotis_id.clone();
    let bin_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin)
            .args([
                "--endpoint",
                &ep_clone,
                "--ca-cert",
                ca_clone.to_str().unwrap(),
                "--client-cert",
                cert_clone.to_str().unwrap(),
                "--client-key",
                key_clone.to_str().unwrap(),
                "cotis",
                "debug-session",
                "--id",
                &id_clone,
                "--ttl",
                "60",
                "--cols",
                "100",
                "--rows",
                "30",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(b"status\nexit\n").unwrap();
        }
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        bin_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let bin_stdout = String::from_utf8_lossy(&bin_out.stdout);
    assert!(bin_stdout.contains("audit_event_id"));

    // 3. Real `ibctl` binary invocation (`cotis debug --interactive`) with piped stdin.
    let ca_clone2 = pki.ca_path.clone();
    let cert_clone2 = pki.cert_path.clone();
    let key_clone2 = pki.key_path.clone();
    let bin_int_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin)
            .args([
                "--endpoint",
                &ep,
                "--ca-cert",
                ca_clone2.to_str().unwrap(),
                "--client-cert",
                cert_clone2.to_str().unwrap(),
                "--client-key",
                key_clone2.to_str().unwrap(),
                "cotis",
                "debug",
                "--target",
                "app-dbg",
                "--image",
                "oci://dbg",
                "--ttl",
                "60",
                "--interactive",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(b"help\nexit\n").unwrap();
        }
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        bin_int_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bin_int_out.stderr)
    );
    assert!(String::from_utf8_lossy(&bin_int_out.stdout).contains("audit_event_id"));

    // 4. Stream timeout on OpenDebugSession returns typed DebugSessionTimedOut (non-zero), not Ok(0).
    let mut to_out = SharedWriter::default();
    let mut to_err = SharedWriter::default();
    let to_res = ibctl::cli::run_debug_session_interactive_with_stderr(
        &client,
        OutputFormat::Table,
        DebugSessionOpen {
            debug_cotis_id,
            ttl_seconds: 60,
            cols: 80,
            rows: 24,
        },
        &mut to_out,
        &mut to_err,
        0,
        Some(Vec::new()),
    )
    .await;
    assert!(matches!(
        to_res,
        Err(ibctl::IbctlError::DebugSessionTimedOut(0))
    ));

    h_gw.shutdown().await.unwrap();
    h_oca.shutdown().await.unwrap();
}
