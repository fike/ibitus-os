// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS and PQ-TLS integration tests for `maiand` (`InspectService`).

use std::fs;
use std::io::Write;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use hyper_util::rt::TokioIo;
use ibitus_cotis_rt::now_unix_ms;
use maiand::metrics::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse, OPENMETRICS_CONTENT_TYPE,
    OTLP_PROTOBUF_CONTENT_TYPE, TelemetryExportConfig, push_otlp_once,
};
use maiand::pstore::crashes_dir;
use maiand::server::serve_uds_with_shutdown;
use maiand::service::{MAX_CONCURRENT_FOLLOW_STREAMS, MaiandConfig};
use prost::Message;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::{
    ExportMetricsSnapshotRequest, GenerateSupportBundleRequest, GetCgroupStatsRequest,
    GetHardwareHealthRequest, GetTelemetryExportConfigRequest, ListProcessesRequest, NodeEventKind,
    StartPacketCaptureRequest, StreamKernelLogsRequest, StreamLsmEventsRequest, TelemetryFormat,
    WatchEventsRequest,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::version::TLS13;
use rustls::{RootCertStore, ServerConfig};
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::codec::{BufferSettings, Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::transport::server::Connected;
use tonic::transport::{Endpoint, Server};
use tonic::{Code, Request, Response, Status};
use tower::{Service, service_fn};

async fn connect_uds(path: PathBuf) -> tonic::transport::Channel {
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
async fn maiand_streams_kmsg_lsm_events_and_sanitized_tar_bundle() {
    let dir = tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    let cg_root = dir.path().join("cgroup");
    let kmsg_path = dir.path().join("kmsg");
    let audit_log = dir.path().join("audit.jsonl");

    fs::create_dir_all(proc_root.join("7/fd")).unwrap();
    fs::write(
        proc_root.join("7/status"),
        "Name:\toquenad\nPPid:\t1\nVmRSS:\t2048 kB\n",
    )
    .unwrap();
    fs::write(proc_root.join("7/cgroup"), "0::/system/oquenad\n").unwrap();

    fs::create_dir_all(cg_root.join("system/oquenad")).unwrap();
    fs::write(cg_root.join("system/oquenad/memory.current"), "2097152\n").unwrap();
    fs::write(cg_root.join("system/oquenad/memory.max"), "max\n").unwrap();
    fs::write(cg_root.join("system/oquenad/pids.current"), "2\n").unwrap();
    fs::write(cg_root.join("system/oquenad/cpu.stat"), "usage_usec 999\n").unwrap();
    fs::write(cg_root.join("system/oquenad/memory.events"), "oom_kill 0\n").unwrap();

    fs::write(
        &kmsg_path,
        concat!(
            "6,1,1000,-;Booting IbitusOS\n",
            " SUBSYSTEM=pci\n",
            "4,2,2000,-;Bearer \"quoted-secret-leak\" {\"jwt\":\"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.a25sig\"}\n",
            "3,3,3000,-;-----BEGIN PRIVATE KEY-----\n",
            "3,4,4000,-;UNCLOSED_KEY_LEAK\n",
        ),
    )
    .unwrap();
    fs::write(
        &audit_log,
        "{\"timestamp_unix_ms\":99,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"denied\"}\n",
    )
    .unwrap();

    let cfg = Arc::new(MaiandConfig {
        proc_root,
        cgroup_root: cg_root,
        sys_root: dir.path().join("sys"),
        pstore_dir: dir.path().join("pstore"),
        state_dir: dir.path().join("state"),
        slots_path: dir.path().join("slots.json"),
        svid_status_path: dir.path().join("svid.json"),
        ntpd_status_path: dir.path().join("ntpd.json"),
        kmsg_path: kmsg_path.clone(),
        audit_log_path: audit_log,
        trusted_gateway_uids: vec![rustix::process::geteuid().as_raw()],
        ..MaiandConfig::default()
    });

    let uds = dir.path().join("maiand.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, cfg, std::future::pending());
    let mut client = InspectServiceClient::new(connect_uds(uds).await);

    let procs = client
        .list_processes(ListProcessesRequest {
            cotis_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .processes;
    assert_eq!(procs.len(), 1);
    assert_eq!(procs[0].comm, "oquenad");

    let stats = client
        .get_cgroup_stats(GetCgroupStatsRequest {
            cotis_id: "oquenad".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stats.memory_max_bytes, u64::MAX);

    let mut kmsg_stream = client
        .stream_kernel_logs(StreamKernelLogsRequest {
            follow: false,
            tail_lines: 10,
        })
        .await
        .unwrap()
        .into_inner();
    let mut logs = Vec::new();
    while let Some(item) = kmsg_stream.message().await.unwrap() {
        logs.push(item);
    }
    assert_eq!(logs.len(), 4);

    let mut lsm_stream = client
        .stream_lsm_events(StreamLsmEventsRequest {
            cotis_id: String::new(),
            denied_only: true,
        })
        .await
        .unwrap()
        .into_inner();
    let lsm = lsm_stream.message().await.unwrap().unwrap();
    assert_eq!(lsm.hook, "oquenad.cedar");
    assert!(!lsm.allowed);

    assert_eq!(
        client
            .start_packet_capture(StartPacketCaptureRequest {
                target_cotis_id: "app-01".to_owned(),
                max_packets: 1,
                snaplen_bytes: 128,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );

    let mut bundle_stream = client
        .generate_support_bundle(GenerateSupportBundleRequest {
            cotis_id: String::new(),
            sanitize_secrets: true,
        })
        .await
        .unwrap()
        .into_inner();
    let mut archive_bytes = Vec::new();
    let mut saw_eof = false;
    while let Some(chunk) = bundle_stream.message().await.unwrap() {
        archive_bytes.extend_from_slice(&chunk.data);
        saw_eof = chunk.eof;
    }
    assert!(saw_eof);
    assert_eq!(&archive_bytes[257..262], b"ustar");
    let text = String::from_utf8_lossy(&archive_bytes);
    assert!(!text.contains("quoted-secret-leak"));
    assert!(!text.contains("a25sig"));
    assert!(!text.contains("UNCLOSED_KEY_LEAK"));
    assert!(text.contains("Booting IbitusOS"));

    // Fail-closed default: sanitize_secrets=false without x-ibitus-allow-unsanitized STILL sanitizes!
    let mut default_bundle = client
        .generate_support_bundle(GenerateSupportBundleRequest {
            cotis_id: String::new(),
            sanitize_secrets: false,
        })
        .await
        .unwrap()
        .into_inner();
    let mut default_tar = Vec::new();
    while let Some(chunk) = default_bundle.message().await.unwrap() {
        default_tar.extend_from_slice(&chunk.data);
    }
    let default_text = String::from_utf8_lossy(&default_tar);
    assert!(!default_text.contains("quoted-secret-leak"));
    assert!(!default_text.contains("a25sig"));
    assert!(!default_text.contains("UNCLOSED_KEY_LEAK"));

    // Exercise invalid filter error paths, explicit unsanitized header, and live follow streaming.
    assert_eq!(
        client
            .list_processes(ListProcessesRequest {
                cotis_id: "../bad".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .get_cgroup_stats(GetCgroupStatsRequest {
                cotis_id: "absent".to_owned()
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    let mut unsan_req = tonic::Request::new(GenerateSupportBundleRequest {
        cotis_id: String::new(),
        sanitize_secrets: false,
    });
    unsan_req.metadata_mut().insert(
        "x-ibitus-allow-unsanitized",
        tonic::metadata::MetadataValue::from_static("true"),
    );
    let mut unsanitized = client
        .generate_support_bundle(unsan_req)
        .await
        .unwrap()
        .into_inner();
    let mut raw_tar = Vec::new();
    while let Some(chunk) = unsanitized.message().await.unwrap() {
        raw_tar.extend_from_slice(&chunk.data);
    }
    let raw_text = String::from_utf8_lossy(&raw_tar);
    assert!(raw_text.contains("quoted-secret-leak"));
    assert!(raw_text.contains("a25sig"));
    assert!(raw_text.contains("UNCLOSED_KEY_LEAK"));

    let mut follow_stream = client
        .stream_kernel_logs(StreamKernelLogsRequest {
            follow: true,
            tail_lines: 1,
        })
        .await
        .unwrap()
        .into_inner();
    let first = follow_stream.message().await.unwrap().unwrap();
    assert!(first.message.contains("UNCLOSED_KEY_LEAK"));
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&kmsg_path)
            .unwrap();
        writeln!(f, "6,5,5000,-;live-follow-event").unwrap();
    }
    let second = tokio::time::timeout(std::time::Duration::from_secs(2), follow_stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(second.message, "live-follow-event");
    drop(follow_stream);

    // tail_lines=u32::MAX is clamped cleanly without OOM.
    let mut max_tail_stream = client
        .stream_kernel_logs(StreamKernelLogsRequest {
            follow: false,
            tail_lines: u32::MAX,
        })
        .await
        .unwrap()
        .into_inner();
    let mut max_tail_count = 0usize;
    while let Some(_item) = max_tail_stream.message().await.unwrap() {
        max_tail_count += 1;
    }
    assert!(max_tail_count >= 1);

    // Concurrent follow=true stream cap returns ResourceExhausted and releases slots on drop.
    let mut held_streams = Vec::with_capacity(MAX_CONCURRENT_FOLLOW_STREAMS);
    for _ in 0..MAX_CONCURRENT_FOLLOW_STREAMS {
        let s = client
            .stream_kernel_logs(StreamKernelLogsRequest {
                follow: true,
                tail_lines: 1,
            })
            .await
            .unwrap()
            .into_inner();
        held_streams.push(s);
    }
    assert_eq!(
        client
            .stream_kernel_logs(StreamKernelLogsRequest {
                follow: true,
                tail_lines: 1,
            })
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );
    drop(held_streams.pop());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let recovered_follow = client
        .stream_kernel_logs(StreamKernelLogsRequest {
            follow: true,
            tail_lines: 1,
        })
        .await
        .unwrap()
        .into_inner();
    drop(recovered_follow);
    drop(held_streams);

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn maiand_ignores_allow_unsanitized_header_from_untrusted_peer_uid() {
    let dir = tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    let cg_root = dir.path().join("cgroup");
    let kmsg_path = dir.path().join("kmsg");
    let audit_log = dir.path().join("audit.jsonl");
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&cg_root).unwrap();
    fs::write(
        &kmsg_path,
        "6,1,1000,-;Authorization: Bearer top-secret-tok\n",
    )
    .unwrap();
    fs::write(&audit_log, "").unwrap();

    let cfg = Arc::new(MaiandConfig {
        proc_root,
        cgroup_root: cg_root,
        sys_root: dir.path().join("sys"),
        pstore_dir: dir.path().join("pstore"),
        state_dir: dir.path().join("state"),
        slots_path: dir.path().join("slots.json"),
        svid_status_path: dir.path().join("svid.json"),
        ntpd_status_path: dir.path().join("ntpd.json"),
        kmsg_path,
        audit_log_path: audit_log,
        trusted_gateway_uids: vec![u32::MAX - 1],
        trusted_gateway_cgroups: Vec::new(),
        ..MaiandConfig::default()
    });
    let uds = dir.path().join("maiand-untrusted.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, cfg, std::future::pending());
    let mut client = InspectServiceClient::new(connect_uds(uds).await);

    let mut req = tonic::Request::new(GenerateSupportBundleRequest {
        cotis_id: String::new(),
        sanitize_secrets: false,
    });
    req.metadata_mut().insert(
        "x-ibitus-allow-unsanitized",
        tonic::metadata::MetadataValue::from_static("true"),
    );
    let mut stream = client
        .generate_support_bundle(req)
        .await
        .unwrap()
        .into_inner();
    let mut tar = Vec::new();
    while let Some(chunk) = stream.message().await.unwrap() {
        tar.extend_from_slice(&chunk.data);
    }
    let text = String::from_utf8_lossy(&tar);
    assert!(!text.contains("top-secret-tok"));
    assert!(text.contains("[REDACTED]"));

    handle.shutdown().await.unwrap();
}

#[tokio::test]
async fn maiand_collects_pstore_hardware_health_watch_events_and_metrics_snapshots() {
    let dir = tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    let cg_root = dir.path().join("cgroup");
    let sys_root = dir.path().join("sys");
    let pstore_dir = dir.path().join("pstore");
    let state_dir = dir.path().join("state");
    let kmsg_path = dir.path().join("kmsg");
    let audit_log = dir.path().join("audit.jsonl");
    let slots_path = dir.path().join("slots.json");
    let svid_path = dir.path().join("svid.json");
    let ntpd_path = dir.path().join("ntpd.json");

    fs::create_dir_all(proc_root.join("11/fd")).unwrap();
    fs::write(
        proc_root.join("11/status"),
        "Name:\tworkload\nPPid:\t1\nVmRSS:\t1024 kB\n",
    )
    .unwrap();
    fs::write(proc_root.join("11/cgroup"), "0::/workloads/app-01\n").unwrap();
    fs::create_dir_all(cg_root.join("workloads/app-01")).unwrap();
    fs::write(cg_root.join("workloads/app-01/memory.current"), "1048576\n").unwrap();
    fs::write(cg_root.join("workloads/app-01/memory.max"), "4194304\n").unwrap();
    fs::write(cg_root.join("workloads/app-01/pids.current"), "1\n").unwrap();
    fs::write(
        cg_root.join("workloads/app-01/cpu.stat"),
        "usage_usec 2500\n",
    )
    .unwrap();
    fs::write(
        cg_root.join("workloads/app-01/memory.events"),
        "oom_kill 0\n",
    )
    .unwrap();

    fs::write(&kmsg_path, "").unwrap();
    fs::write(
        &audit_log,
        "{\"timestamp_unix_ms\":50,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"initial-deny\"}\n",
    )
    .unwrap();

    // Seed pstore crash dump with secret that must be redacted before archival.
    fs::create_dir_all(&pstore_dir).unwrap();
    fs::write(
        pstore_dir.join("dmesg-ramoops-0"),
        "Kernel panic - not syncing\nAuthorization: Bearer pstore-e2e-secret\n",
    )
    .unwrap();

    // Seed NVMe, EDAC, and thermal sysfs trees.
    let nvme0 = sys_root.join("class/nvme/nvme0");
    fs::create_dir_all(nvme0.join("nvme0n1")).unwrap();
    fs::create_dir_all(nvme0.join("hwmon0")).unwrap();
    fs::write(nvme0.join("state"), "live\n").unwrap();
    fs::write(nvme0.join("hwmon0/temp1_input"), "41000\n").unwrap();
    fs::create_dir_all(sys_root.join("run/ibitus/nvme-smart")).unwrap();
    fs::write(
        sys_root.join("run/ibitus/nvme-smart/nvme0.json"),
        r#"{"percentage_used":4,"media_errors":0,"available_spare_percent":98,"critical_warning":false}"#,
    )
    .unwrap();

    let mc0 = sys_root.join("devices/system/edac/mc/mc0");
    fs::create_dir_all(&mc0).unwrap();
    fs::write(mc0.join("mc_name"), "imc0\n").unwrap();
    fs::write(mc0.join("ce_count"), "3\n").unwrap();
    fs::write(mc0.join("ue_count"), "0\n").unwrap();

    let tz0 = sys_root.join("class/thermal/thermal_zone0");
    fs::create_dir_all(&tz0).unwrap();
    fs::write(tz0.join("type"), "x86_pkg_temp\n").unwrap();
    fs::write(tz0.join("temp"), "51000\n").unwrap();
    fs::write(tz0.join("trip_point_0_type"), "critical\n").unwrap();
    fs::write(tz0.join("trip_point_0_temp"), "105000\n").unwrap();

    fs::write(
        &slots_path,
        r#"{"active_slot":1,"next_boot_slot":null,"boot_confirmed":true,"staged_slot":0}"#,
    )
    .unwrap();

    let cfg = Arc::new(MaiandConfig {
        proc_root,
        cgroup_root: cg_root,
        sys_root: sys_root.clone(),
        pstore_dir: pstore_dir.clone(),
        state_dir: state_dir.clone(),
        clear_pstore_after_archive: true,
        kmsg_path,
        audit_log_path: audit_log.clone(),
        slots_path: slots_path.clone(),
        svid_status_path: svid_path.clone(),
        ntpd_status_path: ntpd_path.clone(),
        telemetry: TelemetryExportConfig {
            otlp_endpoint: Some("https://127.0.0.1:4317".to_owned()),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    });

    let uds = dir.path().join("maiand-m3.sock");
    let listener = UnixListener::bind(&uds).unwrap();
    let handle = serve_uds_with_shutdown(listener, cfg, std::future::pending());
    let mut client = InspectServiceClient::new(connect_uds(uds).await);

    // 1. pstore source cleared on startup and archived under <state_dir>/maiand/crashes.
    assert!(!pstore_dir.join("dmesg-ramoops-0").exists());
    let archived_dump =
        fs::read_to_string(crashes_dir(&state_dir).join("dmesg-ramoops-0.txt")).unwrap();
    assert!(!archived_dump.contains("pstore-e2e-secret"));
    assert!(archived_dump.contains("Kernel panic"));

    // 2. GetHardwareHealth returns NVMe, EDAC, thermal, and pstore entries.
    let hw = client
        .get_hardware_health(GetHardwareHealthRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(hw.sampled_unix_ms > 0);
    assert_eq!(hw.nvme_devices.len(), 1);
    assert_eq!(hw.nvme_devices[0].device_path, "/dev/nvme0n1");
    assert_eq!(hw.nvme_devices[0].temperature_celsius, 41);
    assert_eq!(hw.edac_controllers.len(), 1);
    assert_eq!(hw.edac_controllers[0].corrected_errors, 3);
    assert_eq!(hw.thermal_zones.len(), 1);
    assert_eq!(hw.thermal_zones[0].critical_trip_millicelsius, 105_000);
    assert_eq!(hw.pstore_entries.len(), 1);
    assert_eq!(hw.pstore_entries[0].entry_name, "dmesg-ramoops-0.txt");

    // 3. Support bundle includes ibitus-bundle/pstore/dmesg-ramoops-0.txt.
    let mut bundle_stream = client
        .generate_support_bundle(GenerateSupportBundleRequest {
            cotis_id: String::new(),
            sanitize_secrets: true,
        })
        .await
        .unwrap()
        .into_inner();
    let mut tar = Vec::new();
    while let Some(chunk) = bundle_stream.message().await.unwrap() {
        tar.extend_from_slice(&chunk.data);
    }
    let tar_str = String::from_utf8_lossy(&tar);
    assert!(tar_str.contains("ibitus-bundle/pstore/dmesg-ramoops-0.txt"));
    assert!(!tar_str.contains("pstore-e2e-secret"));

    // 4. WatchEvents tail + kinds filter + live follow stream.
    let mut hist_stream = client
        .watch_events(WatchEventsRequest {
            kinds: vec![NodeEventKind::CrashDumpCollected as i32],
            cotis_id: String::new(),
            follow: false,
            tail_events: 10,
        })
        .await
        .unwrap()
        .into_inner();
    let crash_ev = hist_stream.message().await.unwrap().unwrap();
    assert_eq!(crash_ev.kind, NodeEventKind::CrashDumpCollected as i32);
    assert!(hist_stream.message().await.unwrap().is_none());

    assert_eq!(
        client
            .watch_events(WatchEventsRequest {
                kinds: vec![],
                cotis_id: "../bad".to_owned(),
                follow: false,
                tail_events: 1,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let mut follow_stream = client
        .watch_events(WatchEventsRequest {
            kinds: vec![
                NodeEventKind::SlotChange as i32,
                NodeEventKind::SvidExpiryWarning as i32,
                NodeEventKind::CedarDenial as i32,
            ],
            cotis_id: String::new(),
            follow: true,
            tail_events: 0,
        })
        .await
        .unwrap()
        .into_inner();

    // Trigger live SlotChange, SvidExpiryWarning, and CedarDenial.
    fs::write(
        &slots_path,
        r#"{"active_slot":1,"next_boot_slot":2,"boot_confirmed":false,"staged_slot":2}"#,
    )
    .unwrap();
    fs::write(
        &svid_path,
        format!(
            r#"{{"spiffe_id":"spiffe://ibitus.internal/system/oquenad","not_after_unix_ms":{},"last_rotated_unix_ms":10,"renewal_error":"clock skew"}}"#,
            now_unix_ms().saturating_add(120_000)
        ),
    )
    .unwrap();
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&audit_log)
            .unwrap();
        writeln!(
            f,
            "{{\"timestamp_unix_ms\":999,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"live-watch-denial\"}}"
        )
        .unwrap();
    }

    let mut seen_kinds = Vec::new();
    for _ in 0..3 {
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), follow_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        seen_kinds.push(ev.kind);
    }
    assert!(seen_kinds.contains(&(NodeEventKind::SlotChange as i32)));
    assert!(seen_kinds.contains(&(NodeEventKind::SvidExpiryWarning as i32)));
    assert!(seen_kinds.contains(&(NodeEventKind::CedarDenial as i32)));
    drop(follow_stream);

    // 5. WatchEvents(follow=true) obeys MAX_CONCURRENT_FOLLOW_STREAMS cap.
    let mut held = Vec::with_capacity(MAX_CONCURRENT_FOLLOW_STREAMS);
    for _ in 0..MAX_CONCURRENT_FOLLOW_STREAMS {
        held.push(
            client
                .watch_events(WatchEventsRequest {
                    kinds: vec![],
                    cotis_id: String::new(),
                    follow: true,
                    tail_events: 0,
                })
                .await
                .unwrap()
                .into_inner(),
        );
    }
    assert_eq!(
        client
            .watch_events(WatchEventsRequest {
                kinds: vec![],
                cotis_id: String::new(),
                follow: true,
                tail_events: 0,
            })
            .await
            .unwrap_err()
            .code(),
        Code::ResourceExhausted
    );
    drop(held);

    // 6. GetTelemetryExportConfig and ExportMetricsSnapshot (OpenMetrics + OTLP + Unspecified error).
    let telem_cfg = client
        .get_telemetry_export_config(GetTelemetryExportConfigRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(telem_cfg.exporters.len(), 2);
    assert!(telem_cfg.exporters.iter().all(|e| e.require_pq_mtls));

    assert_eq!(
        client
            .export_metrics_snapshot(ExportMetricsSnapshotRequest {
                format: TelemetryFormat::Unspecified as i32,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let om_snap = client
        .export_metrics_snapshot(ExportMetricsSnapshotRequest {
            format: TelemetryFormat::Openmetrics as i32,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(om_snap.content_type, OPENMETRICS_CONTENT_TYPE);
    let om_text = String::from_utf8(om_snap.payload).unwrap();
    assert!(om_text.ends_with("# EOF\n"));
    assert!(om_text.contains("ibitus_nvme_temperature_celsius"));
    assert!(om_text.contains("ibitus_pstore_crashes_archived"));

    let otlp_snap = client
        .export_metrics_snapshot(ExportMetricsSnapshotRequest {
            format: TelemetryFormat::OtlpGrpc as i32,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(otlp_snap.content_type, OTLP_PROTOBUF_CONTENT_TYPE);
    let decoded = ExportMetricsServiceRequest::decode(otlp_snap.payload.as_slice()).unwrap();
    assert_eq!(decoded.resource_metrics.len(), 1);

    handle.shutdown().await.unwrap();
}

#[derive(Debug, Clone, Default)]
struct TestOtlpCodec<T, U>(PhantomData<(T, U)>);

#[derive(Debug, Clone, Default)]
struct TestOtlpEncoder<T>(PhantomData<T>);

#[derive(Debug, Clone, Default)]
struct TestOtlpDecoder<U>(PhantomData<U>);

impl<T, U> Codec for TestOtlpCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = TestOtlpEncoder<T>;
    type Decoder = TestOtlpDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        TestOtlpEncoder(PhantomData)
    }

    fn decoder(&mut self) -> Self::Decoder {
        TestOtlpDecoder(PhantomData)
    }
}

impl<T: Message> Encoder for TestOtlpEncoder<T> {
    type Item = T;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, buf: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(buf)
            .map_err(|e| Status::internal(e.to_string()))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

impl<U: Message + Default> Decoder for TestOtlpDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        Message::decode(buf)
            .map(Some)
            .map_err(|e| Status::internal(e.to_string()))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

#[derive(Clone)]
struct MockOtlpCollector {
    received: Arc<Mutex<Vec<ExportMetricsServiceRequest>>>,
}

impl NamedService for MockOtlpCollector {
    const NAME: &'static str = "opentelemetry.proto.collector.metrics.v1.MetricsService";
}

impl UnaryService<ExportMetricsServiceRequest> for MockOtlpCollector {
    type Response = ExportMetricsServiceResponse;
    type Future = tonic::codegen::BoxFuture<Response<Self::Response>, Status>;

    fn call(&mut self, request: Request<ExportMetricsServiceRequest>) -> Self::Future {
        let received = Arc::clone(&self.received);
        Box::pin(async move {
            received.lock().unwrap().push(request.into_inner());
            Ok(Response::new(ExportMetricsServiceResponse {
                partial_success: None,
            }))
        })
    }
}

impl Service<tonic::codegen::http::Request<tonic::body::Body>> for MockOtlpCollector {
    type Response = tonic::codegen::http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
        let inner = self.clone();
        Box::pin(async move {
            let mut grpc = Grpc::new(TestOtlpCodec::<
                ExportMetricsServiceResponse,
                ExportMetricsServiceRequest,
            >::default());
            let res = grpc.unary(inner, req).await;
            Ok(res)
        })
    }
}

struct TestTlsStream(TlsStream<TcpStream>);

impl AsyncRead for TestTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connected for TestTlsStream {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

#[tokio::test]
async fn otlp_push_once_delivers_metrics_over_pq_mtls_grpc() {
    let dir = tempdir().unwrap();

    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "OTLP Test CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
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
        "spiffe://ibitus.internal/system/otel-collector"
            .try_into()
            .unwrap(),
    ));
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let cli_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/maiand".try_into().unwrap(),
    ));
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let ca_path = dir.path().join("ca.pem");
    let cli_cert_path = dir.path().join("cli.pem");
    let cli_key_path = dir.path().join("cli.key");
    fs::write(&ca_path, &ca_pem).unwrap();
    fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(provider);
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let srv_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
            .map(|c| c.unwrap())
            .collect();
    let srv_key_der = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();
    let mut tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(srv_certs, srv_key_der)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    tls_cfg.session_storage = Arc::new(NoServerSessionStorage {});
    tls_cfg.send_tls13_tickets = 0;

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let received: Arc<Mutex<Vec<ExportMetricsServiceRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let (conn_tx, conn_rx) = mpsc::channel::<Result<TestTlsStream, std::io::Error>>(8);
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let (done_tx, done_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        while let Ok((stream, _)) = tcp.accept().await {
            if let Ok(tls) = acceptor.accept(stream).await
                && conn_tx.send(Ok(TestTlsStream(tls))).await.is_err()
            {
                break;
            }
        }
    });

    let collector = MockOtlpCollector {
        received: Arc::clone(&received),
    };
    let srv_task = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(collector)
            .serve_with_incoming_shutdown(ReceiverStream::new(conn_rx), async move {
                let _ = done_rx.await;
            })
            .await;
    });

    let cfg = MaiandConfig {
        proc_root: dir.path().join("proc"),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        pstore_dir: dir.path().join("pstore"),
        state_dir: dir.path().join("state"),
        telemetry: TelemetryExportConfig {
            otlp_endpoint: Some(format!("https://127.0.0.1:{}", addr.port())),
            tls_ca_cert: Some(ca_path),
            tls_cert: Some(cli_cert_path),
            tls_key: Some(cli_key_path),
            ..TelemetryExportConfig::default()
        },
        ..MaiandConfig::default()
    };

    let resp = push_otlp_once(&cfg, Instant::now(), None, Some("localhost"))
        .await
        .unwrap();
    assert!(resp.partial_success.is_none());
    {
        let captured = received.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].resource_metrics.len(), 1);
    }

    let _ = done_tx.send(());
    let _ = srv_task.await;
}

#[tokio::test]
async fn maiand_default_config_fails_closed_isolates_scoped_bundles_and_redacts_events() {
    let dir = tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    let pstore_dir = dir.path().join("pstore");
    let state_dir = dir.path().join("state");
    let kmsg_path = dir.path().join("kmsg");
    let audit_log = dir.path().join("audit.jsonl");
    let svid_path = dir.path().join("svid.json");

    fs::create_dir_all(proc_root.join("10/fd")).unwrap();
    fs::write(
        proc_root.join("10/status"),
        "Name:\tapp-one\nPPid:\t1\nVmRSS:\t1024 kB\n",
    )
    .unwrap();
    fs::write(proc_root.join("10/cgroup"), "0::/workloads/app-01\n").unwrap();
    fs::create_dir_all(proc_root.join("20/fd")).unwrap();
    fs::write(
        proc_root.join("20/status"),
        "Name:\tapp-two\nPPid:\t1\nVmRSS:\t1024 kB\n",
    )
    .unwrap();
    fs::write(proc_root.join("20/cgroup"), "0::/workloads/app-02\n").unwrap();

    fs::create_dir_all(&pstore_dir).unwrap();
    fs::write(pstore_dir.join("dmesg-ramoops-0"), "HOST_PSTORE_SECRET\n").unwrap();
    fs::write(&kmsg_path, "6,1,100,-;HOST_KMSG_SECRET\n").unwrap();
    fs::write(
        &audit_log,
        concat!(
            "{\"timestamp_unix_ms\":10,\"cotis_id\":\"app-01\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"Bearer app1-secret\"}\n",
            "{\"timestamp_unix_ms\":11,\"cotis_id\":\"app-02\",\"hook\":\"oquenad.cedar\",\"action\":\"NodeAdmin\",\"allowed\":false,\"detail\":\"app2-private-detail\"}\n",
        ),
    )
    .unwrap();
    fs::write(
        &svid_path,
        format!(
            r#"{{"spiffe_id":"spiffe://ibitus.internal/system/oquenad","not_after_unix_ms":{},"last_rotated_unix_ms":10,"renewal_error":"password=svid-secret"}}"#,
            now_unix_ms().saturating_add(60_000)
        ),
    )
    .unwrap();

    // 1. Default config leaves trusted_gateway_uids empty (fail-closed against unsanitized header).
    let default_cfg = Arc::new(MaiandConfig {
        proc_root: proc_root.clone(),
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        pstore_dir: pstore_dir.clone(),
        state_dir: state_dir.clone(),
        slots_path: dir.path().join("slots.json"),
        svid_status_path: svid_path.clone(),
        ntpd_status_path: dir.path().join("ntpd.json"),
        kmsg_path: kmsg_path.clone(),
        audit_log_path: audit_log.clone(),
        ..MaiandConfig::default()
    });
    assert!(default_cfg.trusted_gateway_uids.is_empty());

    let uds_default = dir.path().join("maiand-default.sock");
    let h_default = serve_uds_with_shutdown(
        UnixListener::bind(&uds_default).unwrap(),
        default_cfg,
        std::future::pending(),
    );
    let mut cli_default = InspectServiceClient::new(connect_uds(uds_default).await);

    let mut req = Request::new(GenerateSupportBundleRequest {
        cotis_id: String::new(),
        sanitize_secrets: false,
    });
    req.metadata_mut().insert(
        "x-ibitus-allow-unsanitized",
        tonic::metadata::MetadataValue::from_static("true"),
    );
    let mut stream = cli_default
        .generate_support_bundle(req)
        .await
        .unwrap()
        .into_inner();
    let mut tar = Vec::new();
    while let Some(c) = stream.message().await.unwrap() {
        tar.extend_from_slice(&c.data);
    }
    let tar_text = String::from_utf8_lossy(&tar);
    assert!(!tar_text.contains("app1-secret"));

    // StreamLsmEvents redacts audit.detail and rejects invalid cotis_id filter.
    let mut lsm = cli_default
        .stream_lsm_events(StreamLsmEventsRequest {
            cotis_id: "app-01".to_owned(),
            denied_only: false,
        })
        .await
        .unwrap()
        .into_inner();
    let ev = lsm.message().await.unwrap().unwrap();
    assert!(!ev.detail.contains("app1-secret"));
    assert!(ev.detail.contains("[REDACTED]"));
    assert_eq!(
        cli_default
            .stream_lsm_events(StreamLsmEventsRequest {
                cotis_id: "../bad".to_owned(),
                denied_only: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    // WatchEvents redacts audit.detail/svid.renewal_error and isolates cotis_id="app-01".
    let mut watch_app1 = cli_default
        .watch_events(WatchEventsRequest {
            kinds: vec![],
            cotis_id: "app-01".to_owned(),
            follow: false,
            tail_events: 100,
        })
        .await
        .unwrap()
        .into_inner();
    let mut app1_events = Vec::new();
    while let Some(item) = watch_app1.message().await.unwrap() {
        app1_events.push(item);
    }
    assert!(!app1_events.is_empty());
    assert!(app1_events.iter().all(|e| e.cotis_id == "app-01"));
    assert!(
        app1_events
            .iter()
            .all(|e| !e.summary.contains("app1-secret"))
    );

    let mut watch_all = cli_default
        .watch_events(WatchEventsRequest {
            kinds: vec![NodeEventKind::SvidExpiryWarning as i32],
            cotis_id: String::new(),
            follow: false,
            tail_events: 10,
        })
        .await
        .unwrap()
        .into_inner();
    let svid_ev = watch_all.message().await.unwrap().unwrap();
    assert!(!svid_ev.summary.contains("svid-secret"));
    assert!(svid_ev.summary.contains("[REDACTED]"));
    h_default.shutdown().await.unwrap();

    // 2. Trusted gateway requesting Cotis-scoped unsanitized bundle omits host-wide kmsg & pstore.
    let trusted_cfg = Arc::new(MaiandConfig {
        proc_root,
        cgroup_root: dir.path().join("cg"),
        sys_root: dir.path().join("sys"),
        pstore_dir,
        state_dir,
        slots_path: dir.path().join("slots.json"),
        svid_status_path: svid_path,
        ntpd_status_path: dir.path().join("ntpd.json"),
        kmsg_path,
        audit_log_path: audit_log,
        trusted_gateway_uids: vec![rustix::process::geteuid().as_raw()],
        ..MaiandConfig::default()
    });
    let uds_trusted = dir.path().join("maiand-trusted.sock");
    let h_trusted = serve_uds_with_shutdown(
        UnixListener::bind(&uds_trusted).unwrap(),
        trusted_cfg,
        std::future::pending(),
    );
    let mut cli_trusted = InspectServiceClient::new(connect_uds(uds_trusted).await);
    let mut scoped_req = Request::new(GenerateSupportBundleRequest {
        cotis_id: "app-01".to_owned(),
        sanitize_secrets: false,
    });
    scoped_req.metadata_mut().insert(
        "x-ibitus-allow-unsanitized",
        tonic::metadata::MetadataValue::from_static("true"),
    );
    let mut scoped_stream = cli_trusted
        .generate_support_bundle(scoped_req)
        .await
        .unwrap()
        .into_inner();
    let mut scoped_tar = Vec::new();
    while let Some(c) = scoped_stream.message().await.unwrap() {
        scoped_tar.extend_from_slice(&c.data);
    }
    let scoped_text = String::from_utf8_lossy(&scoped_tar);
    assert!(scoped_text.contains("ibitus-bundle/processes.json"));
    assert!(scoped_text.contains("ibitus-bundle/lsm-audit.log"));
    assert!(!scoped_text.contains("ibitus-bundle/kernel-kmsg.log"));
    assert!(!scoped_text.contains("ibitus-bundle/pstore/"));
    assert!(!scoped_text.contains("HOST_KMSG_SECRET"));
    assert!(!scoped_text.contains("HOST_PSTORE_SECRET"));
    assert!(!scoped_text.contains("app-two"));
    assert!(!scoped_text.contains("app2-private-detail"));
    assert!(scoped_text.contains("app-one"));
    h_trusted.shutdown().await.unwrap();
}
