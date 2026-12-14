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
        "6,1,1000,-;Booting IbitusOS\n4,2,2000,-;Bearer topsecret-leak\n",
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
        kmsg_path,
        audit_log_path: audit_log,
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
    assert_eq!(logs.len(), 2);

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
    assert!(!text.contains("topsecret-leak"));
    assert!(text.contains("Booting IbitusOS"));

    // Exercise unsanitized bundle + invalid filter error paths + short follow cancellation.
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
    let mut unsanitized = client
        .generate_support_bundle(GenerateSupportBundleRequest {
            cotis_id: String::new(),
            sanitize_secrets: false,
        })
        .await
        .unwrap()
        .into_inner();
    let mut raw_tar = Vec::new();
    while let Some(chunk) = unsanitized.message().await.unwrap() {
        raw_tar.extend_from_slice(&chunk.data);
    }
    assert!(String::from_utf8_lossy(&raw_tar).contains("topsecret-leak"));

    let mut follow_stream = client
        .stream_kernel_logs(StreamKernelLogsRequest {
            follow: true,
            tail_lines: 1,
        })
        .await
        .unwrap()
        .into_inner();
    let first = follow_stream.message().await.unwrap().unwrap();
    assert!(first.message.contains("topsecret-leak"));
    drop(follow_stream);

    handle.shutdown().await.unwrap();
}
