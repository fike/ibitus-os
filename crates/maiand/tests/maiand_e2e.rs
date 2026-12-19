// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! End-to-end UDS integration test for `maiand` (`InspectService`).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use maiand::server::serve_uds_with_shutdown;
use maiand::service::MaiandConfig;
use quatiara::v0::inspect_service_client::InspectServiceClient;
use quatiara::v0::{
    GenerateSupportBundleRequest, GetCgroupStatsRequest, ListProcessesRequest,
    StartPacketCaptureRequest, StreamKernelLogsRequest, StreamLsmEventsRequest,
};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tonic::Code;
use tonic::transport::Endpoint;
use tower::service_fn;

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
        kmsg_path: kmsg_path.clone(),
        audit_log_path: audit_log,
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
        use std::io::Write;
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
    let mut held_streams = Vec::with_capacity(maiand::service::MAX_CONCURRENT_FOLLOW_STREAMS);
    for _ in 0..maiand::service::MAX_CONCURRENT_FOLLOW_STREAMS {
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
        kmsg_path,
        audit_log_path: audit_log,
        trusted_gateway_uids: vec![u32::MAX - 1],
        trusted_gateway_cgroups: Vec::new(),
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
