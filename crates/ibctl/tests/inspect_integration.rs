// SPDX-License-Identifier: Apache-2.0
//! Integration tests for Milestone 3 `ibctl inspect` observability extensions over mTLS -> `oquenad` -> `maiand`.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use ibctl::{IbctlCli, execute_cli, execute_cli_to_writer};
use maiand::service::MaiandConfig;
use oquenad::{BackendEndpoints, NodeState, TelemetryMode, build_mtls_server_config, serve_uds};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use tecus::{InMemorySagaStore, SagaRunner};
use tempfile::tempdir;
use tokio::net::UnixListener;

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("writer mutex poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn issue_client_cert(
    issuer: &Issuer<'_, &KeyPair>,
    spiffe_uri: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    params
        .subject_alt_names
        .push(SanType::URI(spiffe_uri.try_into()?));
    let cert = params.signed_by(&key, issuer)?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[tokio::test]
async fn ibctl_inspect_hardware_watch_metrics_and_telemetry_config_over_mtls() {
    let dir = tempdir().unwrap();

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ibctl-inspect-test-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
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

    let (op_cert, op_key) =
        issue_client_cert(&issuer, "spiffe://ibitus.internal/role/operator/alice").unwrap();
    let (aud_cert, aud_key) =
        issue_client_cert(&issuer, "spiffe://ibitus.internal/role/auditor/bob").unwrap();
    let (upd_cert, upd_key) =
        issue_client_cert(&issuer, "spiffe://ibitus.internal/role/updater/bot").unwrap();

    let ca_path = dir.path().join("ca.pem");
    let op_cert_path = dir.path().join("operator.pem");
    let op_key_path = dir.path().join("operator.key");
    let aud_cert_path = dir.path().join("auditor.pem");
    let aud_key_path = dir.path().join("auditor.key");
    let upd_cert_path = dir.path().join("updater.pem");
    let upd_key_path = dir.path().join("updater.key");

    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&op_cert_path, op_cert).unwrap();
    fs::write(&op_key_path, op_key).unwrap();
    fs::write(&aud_cert_path, aud_cert).unwrap();
    fs::write(&aud_key_path, aud_key).unwrap();
    fs::write(&upd_cert_path, upd_cert).unwrap();
    fs::write(&upd_key_path, upd_key).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [&op_key_path, &aud_key_path, &upd_key_path] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let cg_root = dir.path().join("cgroup");
    fs::create_dir_all(cg_root.join("workloads/c1")).unwrap();
    fs::write(cg_root.join("workloads/c1/memory.current"), "2097152\n").unwrap();
    fs::write(cg_root.join("workloads/c1/memory.max"), "67108864\n").unwrap();
    fs::write(cg_root.join("workloads/c1/pids.current"), "2\n").unwrap();
    fs::write(cg_root.join("workloads/c1/cpu.stat"), "usage_usec 9000\n").unwrap();

    let kmsg = dir.path().join("kmsg");
    fs::write(&kmsg, "6,1,100,-;Booted\n").unwrap();
    let audit_log = dir.path().join("audit-events.jsonl");
    fs::write(
        &audit_log,
        concat!(
            "{\"timestamp_unix_ms\":1000,\"cotis_id\":\"c1\",\"hook\":\"cedar\",\"action\":\"CotisManage\",\"allowed\":false,\"detail\":\"denied-initial\"}\n",
            "{\"timestamp_unix_ms\":1001,\"cotis_id\":\"c1\",\"hook\":\"oquenad\",\"action\":\"PolicyBundleInstall\",\"allowed\":true,\"detail\":\"policy rev 2\"}\n",
        ),
    )
    .unwrap();

    let sys_root = dir.path().join("sys");
    fs::create_dir_all(sys_root.join("class/nvme/nvme0/hwmon0")).unwrap();
    fs::write(sys_root.join("class/nvme/nvme0/state"), "live\n").unwrap();
    fs::write(
        sys_root.join("class/nvme/nvme0/hwmon0/temp1_input"),
        "41000\n",
    )
    .unwrap();
    fs::create_dir_all(sys_root.join("run/ibitus/nvme-smart")).unwrap();
    fs::write(
        sys_root.join("run/ibitus/nvme-smart/nvme0.json"),
        "{\"device_path\":\"/dev/nvme0n1\",\"percentage_used\":2,\"media_errors\":0,\"available_spare_percent\":100,\"critical_warning\":false}",
    )
    .unwrap();
    fs::create_dir_all(sys_root.join("devices/system/edac/mc/mc0")).unwrap();
    fs::write(
        sys_root.join("devices/system/edac/mc/mc0/mc_name"),
        "imc0\n",
    )
    .unwrap();
    fs::write(sys_root.join("devices/system/edac/mc/mc0/ce_count"), "1\n").unwrap();
    fs::write(sys_root.join("devices/system/edac/mc/mc0/ue_count"), "0\n").unwrap();
    fs::create_dir_all(sys_root.join("class/thermal/thermal_zone0")).unwrap();
    fs::write(
        sys_root.join("class/thermal/thermal_zone0/type"),
        "x86_pkg_temp\n",
    )
    .unwrap();
    fs::write(sys_root.join("class/thermal/thermal_zone0/temp"), "48000\n").unwrap();
    fs::write(
        sys_root.join("class/thermal/thermal_zone0/trip_point_0_type"),
        "critical\n",
    )
    .unwrap();
    fs::write(
        sys_root.join("class/thermal/thermal_zone0/trip_point_0_temp"),
        "105000\n",
    )
    .unwrap();

    let pstore_dir = dir.path().join("pstore");
    fs::create_dir_all(&pstore_dir).unwrap();
    fs::write(
        pstore_dir.join("dmesg-ramoops-0"),
        "Oops: synthetic kernel panic test\n",
    )
    .unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let slots_path = dir.path().join("slots.json");
    let svid_status_path = dir.path().join("arond-svid-status.json");
    let ntpd_status_path = dir.path().join("ntpd-status.json");

    let maian_uds = dir.path().join("maiand.sock");
    let h_maian = maiand::server::serve_uds_with_shutdown(
        UnixListener::bind(&maian_uds).unwrap(),
        Arc::new(MaiandConfig {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: cg_root,
            sys_root,
            pstore_dir,
            state_dir,
            kmsg_path: kmsg,
            audit_log_path: audit_log.clone(),
            slots_path,
            svid_status_path,
            ntpd_status_path,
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

    let gw_state = Arc::new(
        NodeState::with_backends(
            "node-inspect-01",
            "ibitus.internal",
            SagaRunner::new(Arc::new(InMemorySagaStore::new())),
            TelemetryMode::Synthetic,
            BackendEndpoints {
                pisasud: None,
                pisand: None,
                arond: None,
                ocad: None,
                maiand: Some(maian_uds),
                audit_log: Some(audit_log.clone()),
                power_request_path: dir.path().join("power.req"),
                reset_request_path: None,
                allow_host_reboot: false,
            },
        )
        .unwrap(),
    );
    let gw_uds = dir.path().join("oquenad.sock");
    let h_gw = serve_uds(UnixListener::bind(&gw_uds).unwrap(), tls_cfg, gw_state);
    let ep = format!("unix://{}", gw_uds.display());

    let run_as = |cert: &PathBuf, key: &PathBuf, extra: &[&str]| {
        let mut argv = vec![
            "ibctl",
            "--endpoint",
            ep.as_str(),
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--client-cert",
            cert.to_str().unwrap(),
            "--client-key",
            key.to_str().unwrap(),
        ];
        argv.extend_from_slice(extra);
        let parsed = IbctlCli::try_parse_from(argv).unwrap();
        execute_cli(parsed)
    };

    // 1. Hardware health (operator & auditor allowed; updater denied by Cedar HardwareRead).
    let hw_json: serde_json::Value = serde_json::from_str(
        &run_as(
            &op_cert_path,
            &op_key_path,
            &["--output", "json", "inspect", "hardware"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(hw_json["sampled_unix_ms"].as_u64().unwrap() > 0);
    assert_eq!(hw_json["nvme_devices"][0]["device_path"], "/dev/nvme0n1");
    assert_eq!(hw_json["nvme_devices"][0]["temperature_celsius"], 41);
    assert_eq!(
        hw_json["edac_controllers"][0]["controller_name"],
        "mc0:imc0"
    );
    assert_eq!(hw_json["edac_controllers"][0]["corrected_errors"], 1);
    assert_eq!(
        hw_json["thermal_zones"][0]["zone_name"],
        "thermal_zone0:x86_pkg_temp"
    );
    assert_eq!(
        hw_json["pstore_entries"][0]["entry_name"],
        "dmesg-ramoops-0.txt"
    );

    let hw_tbl = run_as(&aud_cert_path, &aud_key_path, &["inspect", "hardware"])
        .await
        .unwrap();
    assert!(hw_tbl.contains("NVME_DEVICE"));
    assert!(hw_tbl.contains("EDAC_CONTROLLER"));
    assert!(hw_tbl.contains("THERMAL_ZONE"));
    assert!(hw_tbl.contains("PSTORE_ENTRY"));
    assert!(!hw_tbl.contains('\t'));

    let hw_denied = run_as(&upd_cert_path, &upd_key_path, &["inspect", "hardware"]).await;
    assert!(hw_denied.is_err(), "updater must be denied HardwareRead");

    // 2. Telemetry export config (operator/auditor allowed; updater denied by Cedar InspectRead).
    let tc_json: serde_json::Value = serde_json::from_str(
        &run_as(
            &op_cert_path,
            &op_key_path,
            &["--output", "json", "inspect", "telemetry-config"],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(tc_json.is_array());

    let tc_tbl = run_as(
        &aud_cert_path,
        &aud_key_path,
        &["inspect", "telemetry-config"],
    )
    .await
    .unwrap();
    assert!(tc_tbl.contains("FORMAT"));
    assert!(!tc_tbl.contains('\t'));

    assert!(
        run_as(
            &upd_cert_path,
            &upd_key_path,
            &["inspect", "telemetry-config"]
        )
        .await
        .is_err()
    );

    // 3. Metrics snapshot (OpenMetrics JSON/Table/--raw and OTLP/gRPC).
    let om_json: serde_json::Value = serde_json::from_str(
        &run_as(
            &op_cert_path,
            &op_key_path,
            &[
                "--output",
                "json",
                "inspect",
                "metrics",
                "--format",
                "openmetrics",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(om_json["format"], "OPENMETRICS");
    assert!(om_json["payload_text"].as_str().unwrap().contains("# EOF"));

    let om_raw = run_as(
        &op_cert_path,
        &op_key_path,
        &["inspect", "metrics", "--format", "openmetrics", "--raw"],
    )
    .await
    .unwrap();
    assert!(om_raw.contains("# EOF"));

    let otlp_json: serde_json::Value = serde_json::from_str(
        &run_as(
            &op_cert_path,
            &op_key_path,
            &[
                "--output",
                "json",
                "inspect",
                "metrics",
                "--format",
                "otlp-grpc",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(otlp_json["format"], "OTLP_GRPC");
    assert_eq!(otlp_json["content_type"], "application/x-protobuf");
    assert!(otlp_json["payload_bytes"].as_u64().unwrap() > 0);

    assert!(
        run_as(&upd_cert_path, &upd_key_path, &["inspect", "metrics"])
            .await
            .is_err()
    );

    // 4. WatchEvents snapshot + bounded --follow stream.
    let watch_snap: serde_json::Value = serde_json::from_str(
        &run_as(
            &op_cert_path,
            &op_key_path,
            &[
                "--output",
                "json",
                "inspect",
                "watch",
                "--kind",
                "cedar-denial",
                "--cotis-id",
                "c1",
                "--tail",
                "10",
            ],
        )
        .await
        .unwrap(),
    )
    .unwrap();
    let watch_arr = watch_snap.as_array().unwrap();
    assert!(watch_arr.iter().any(|ev| ev["kind"] == "CEDAR_DENIAL"
        && ev["summary"].as_str().unwrap().contains("denied-initial")));

    assert!(
        run_as(&upd_cert_path, &upd_key_path, &["inspect", "watch"])
            .await
            .is_err()
    );

    // Incremental watch --follow receives live appended events and honors --timeout-secs 1 cleanly.
    let sink = SharedWriter::default();
    let follow_cli = IbctlCli::try_parse_from([
        "ibctl",
        "--endpoint",
        ep.as_str(),
        "--ca-cert",
        ca_path.to_str().unwrap(),
        "--client-cert",
        op_cert_path.to_str().unwrap(),
        "--client-key",
        op_key_path.to_str().unwrap(),
        "--timeout-secs",
        "2",
        "inspect",
        "watch",
        "--kind",
        "cedar-denial",
        "--follow",
        "--tail",
        "5",
        "--output",
        "json",
    ])
    .unwrap();
    let mut task_sink = sink.clone();
    let follow_task =
        tokio::spawn(async move { execute_cli_to_writer(follow_cli, &mut task_sink).await });

    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let mut f = OpenOptions::new().append(true).open(&audit_log).unwrap();
        writeln!(
            f,
            "{{\"timestamp_unix_ms\":1002,\"cotis_id\":\"c1\",\"hook\":\"cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"live-watch-denial\"}}"
        )
        .unwrap();
    }

    let mut saw_live = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if String::from_utf8_lossy(&sink.0.lock().unwrap()).contains("live-watch-denial") {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live, "watch --follow never flushed live CedarDenial");

    let follow_res = tokio::time::timeout(Duration::from_secs(5), follow_task)
        .await
        .expect("timed watch --follow should finish cleanly")
        .unwrap();
    assert!(
        follow_res.is_ok(),
        "unexpected follow error: {follow_res:?}"
    );

    h_gw.shutdown().await.unwrap();
    h_maian.shutdown().await.unwrap();
}
