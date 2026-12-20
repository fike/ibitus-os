// SPDX-License-Identifier: Apache-2.0
//! gRPC `InspectService` implementation backed by live procfs, cgroup v2, `/dev/kmsg`, and audit logs.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ibitus_cotis_rt::{PeerAuthPolicy, PeerCredentials};
use quatiara::v0::inspect_service_server::InspectService;
use quatiara::v0::{
    BundleChunk, ExportMetricsSnapshotRequest, ExportMetricsSnapshotResponse,
    GenerateSupportBundleRequest, GetCgroupStatsRequest, GetCgroupStatsResponse,
    GetHardwareHealthRequest, GetHardwareHealthResponse, GetTelemetryExportConfigRequest,
    GetTelemetryExportConfigResponse, ListProcessesRequest, ListProcessesResponse, LogEntry,
    LsmEvent, NodeEvent, PacketFrame, StartPacketCaptureRequest, StreamKernelLogsRequest,
    StreamLsmEventsRequest, WatchEventsRequest,
};
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::bundle::{CHUNK_SIZE_BYTES, UstarArchiveBuilder, sanitize_text, sha256_prefix};
use crate::kmsg::{KmsgReader, MAX_KMSG_TAIL_LINES, read_audit_events, read_kmsg_tail};
use crate::procfs::{InspectIoError, list_processes, read_cgroup_stats};

/// Maximum concurrent `StreamKernelLogs(follow=true)` sessions permitted by `maiand`.
pub const MAX_CONCURRENT_FOLLOW_STREAMS: usize = 16;

/// Shared host paths and gateway peer trust settings for `maiand`.
#[derive(Debug, Clone)]
pub struct MaiandConfig {
    /// `/proc` root directory.
    pub proc_root: PathBuf,
    /// `/sys/fs/cgroup` root directory.
    pub cgroup_root: PathBuf,
    /// `/dev/kmsg` path (or synthetic file in tests).
    pub kmsg_path: PathBuf,
    /// Audit JSONL file containing Cedar/isolation denials.
    pub audit_log_path: PathBuf,
    /// Kernel-verified `SO_PEERCRED` UID(s) trusted to pass `x-ibitus-allow-unsanitized: true`.
    pub trusted_gateway_uids: Vec<u32>,
    /// Optional cgroup v2 path(s) required alongside `trusted_gateway_uids`.
    pub trusted_gateway_cgroups: Vec<String>,
}

impl Default for MaiandConfig {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            kmsg_path: PathBuf::from("/dev/kmsg"),
            audit_log_path: PathBuf::from("/run/ibitus/audit-events.jsonl"),
            trusted_gateway_uids: vec![rustix::process::geteuid().as_raw()],
            trusted_gateway_cgroups: Vec::new(),
        }
    }
}

/// Returns `true` only when kernel-verified `SO_PEERCRED` credentials match the configured
/// trusted gateway UID(s) (and optional cgroup v2 allowlist). Fails closed on missing credentials.
#[must_use]
pub fn peer_authorized_for_unsanitized(
    cfg: &MaiandConfig,
    creds: Option<&PeerCredentials>,
) -> bool {
    let Some(creds) = creds else {
        return false;
    };
    if cfg.trusted_gateway_uids.is_empty() {
        return false;
    }
    let mut policy = PeerAuthPolicy::allow_uids(cfg.trusted_gateway_uids.clone());
    if !cfg.trusted_gateway_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(cfg.trusted_gateway_cgroups.clone());
    }
    policy.authorize(creds)
}

/// `InspectService` gRPC server handler.
#[derive(Clone)]
pub struct MaiandServiceImpl {
    cfg: Arc<MaiandConfig>,
    follow_slots: Arc<Semaphore>,
}

impl MaiandServiceImpl {
    /// Creates a `MaiandServiceImpl` using `cfg` and `MAX_CONCURRENT_FOLLOW_STREAMS`.
    #[must_use]
    pub fn new(cfg: Arc<MaiandConfig>) -> Self {
        Self::with_follow_limit(cfg, MAX_CONCURRENT_FOLLOW_STREAMS)
    }

    /// Creates a `MaiandServiceImpl` with an explicit concurrent follow-stream cap.
    #[must_use]
    pub fn with_follow_limit(cfg: Arc<MaiandConfig>, max_follow_streams: usize) -> Self {
        Self {
            cfg,
            follow_slots: Arc::new(Semaphore::new(max_follow_streams)),
        }
    }
}

type LogStream = Pin<Box<dyn Stream<Item = Result<LogEntry, Status>> + Send + 'static>>;
type LsmStream = Pin<Box<dyn Stream<Item = Result<LsmEvent, Status>> + Send + 'static>>;
type PacketStream = Pin<Box<dyn Stream<Item = Result<PacketFrame, Status>> + Send + 'static>>;
type BundleStream = Pin<Box<dyn Stream<Item = Result<BundleChunk, Status>> + Send + 'static>>;
type NodeEventStream = Pin<Box<dyn Stream<Item = Result<NodeEvent, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl InspectService for MaiandServiceImpl {
    type StreamKernelLogsStream = LogStream;
    type StreamLsmEventsStream = LsmStream;
    type StartPacketCaptureStream = PacketStream;
    type GenerateSupportBundleStream = BundleStream;
    type WatchEventsStream = NodeEventStream;

    async fn list_processes(
        &self,
        request: Request<ListProcessesRequest>,
    ) -> Result<Response<ListProcessesResponse>, Status> {
        let filter = request.into_inner().cotis_id;
        let proc_root = self.cfg.proc_root.clone();
        let processes = tokio::task::spawn_blocking(move || list_processes(&proc_root, &filter))
            .await
            .map_err(|e| Status::internal(format!("list_processes task failed: {e}")))?
            .map_err(map_io_err)?;
        Ok(Response::new(ListProcessesResponse { processes }))
    }

    async fn get_cgroup_stats(
        &self,
        request: Request<GetCgroupStatsRequest>,
    ) -> Result<Response<GetCgroupStatsResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let cgroup_root = self.cfg.cgroup_root.clone();
        let stats = tokio::task::spawn_blocking(move || read_cgroup_stats(&cgroup_root, &cotis_id))
            .await
            .map_err(|e| Status::internal(format!("get_cgroup_stats task failed: {e}")))?
            .map_err(map_io_err)?;
        Ok(Response::new(stats))
    }

    async fn stream_kernel_logs(
        &self,
        request: Request<StreamKernelLogsRequest>,
    ) -> Result<Response<Self::StreamKernelLogsStream>, Status> {
        let req = request.into_inner();
        let tail = usize::try_from(req.tail_lines)
            .unwrap_or(MAX_KMSG_TAIL_LINES)
            .min(MAX_KMSG_TAIL_LINES);
        let follow = req.follow;
        let follow_permit = if follow {
            Some(
                Arc::clone(&self.follow_slots)
                    .try_acquire_owned()
                    .map_err(|_| {
                        Status::resource_exhausted(format!(
                            "concurrent kmsg follow stream limit ({MAX_CONCURRENT_FOLLOW_STREAMS}) reached"
                        ))
                    })?,
            )
        } else {
            None
        };

        let kmsg_path = self.cfg.kmsg_path.clone();
        let (reader, initial) = tokio::task::spawn_blocking(move || {
            let mut reader = KmsgReader::open(&kmsg_path)?;
            let initial = reader.drain_available(tail)?;
            Ok::<_, String>((reader, initial))
        })
        .await
        .map_err(|e| Status::internal(format!("kmsg open task failed: {e}")))?
        .map_err(Status::internal)?;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let _permit = follow_permit;
            for entry in initial {
                if tx.send(Ok(entry)).await.is_err() {
                    return;
                }
            }
            if follow {
                let mut reader_opt = Some(reader);
                loop {
                    tokio::select! {
                        () = tx.closed() => return,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    let Some(mut r) = reader_opt.take() else {
                        return;
                    };
                    let poll_res = tokio::task::spawn_blocking(move || {
                        let out = r.drain_available(0);
                        (r, out)
                    })
                    .await;
                    match poll_res {
                        Ok((r, Ok(entries))) => {
                            reader_opt = Some(r);
                            for entry in entries {
                                if tx.send(Ok(entry)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Ok((_r, Err(err))) => {
                            let _ = tx.send(Err(Status::internal(err))).await;
                            return;
                        }
                        Err(err) => {
                            let _ = tx
                                .send(Err(Status::internal(format!(
                                    "kmsg poll task failed: {err}"
                                ))))
                                .await;
                            return;
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn stream_lsm_events(
        &self,
        request: Request<StreamLsmEventsRequest>,
    ) -> Result<Response<Self::StreamLsmEventsStream>, Status> {
        let req = request.into_inner();
        let audit_path = self.cfg.audit_log_path.clone();
        let events = tokio::task::spawn_blocking(move || {
            read_audit_events(&audit_path, &req.cotis_id, req.denied_only)
        })
        .await
        .map_err(|e| Status::internal(format!("read_audit_events task failed: {e}")))?;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            for ev in events {
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn start_packet_capture(
        &self,
        _request: Request<StartPacketCaptureRequest>,
    ) -> Result<Response<Self::StartPacketCaptureStream>, Status> {
        Err(Status::unimplemented(
            "StartPacketCapture requires Phase 3 eBPF TC/XDP raicus packet rings",
        ))
    }

    async fn generate_support_bundle(
        &self,
        request: Request<GenerateSupportBundleRequest>,
    ) -> Result<Response<Self::GenerateSupportBundleStream>, Status> {
        let allow_unsanitized_header = request
            .metadata()
            .get("x-ibitus-allow-unsanitized")
            .and_then(|v| v.to_str().ok())
            == Some("true");
        let peer_creds = request.extensions().get::<PeerCredentials>().cloned();
        let allow_unsanitized = if allow_unsanitized_header {
            if peer_authorized_for_unsanitized(&self.cfg, peer_creds.as_ref()) {
                true
            } else {
                tracing::warn!(
                    uid = ?peer_creds.as_ref().map(|c| c.uid),
                    cgroup = ?peer_creds.as_ref().and_then(|c| c.cgroup_path.as_deref()),
                    "ignoring x-ibitus-allow-unsanitized from untrusted UDS peer"
                );
                false
            }
        } else {
            false
        };

        let req = request.into_inner();
        // Fail closed: redact unless a trusted gateway peer explicitly granted `InspectExportUnsanitized`.
        let sanitize = req.sanitize_secrets || !allow_unsanitized;
        let cfg = Arc::clone(&self.cfg);
        let cotis_id = req.cotis_id;

        let (bundle_id, tar_bytes) = tokio::task::spawn_blocking(move || {
            let processes = list_processes(&cfg.proc_root, &cotis_id).map_err(map_io_err)?;
            let kmsg_lines = read_kmsg_tail(&cfg.kmsg_path, 200).unwrap_or_default();
            let lsm_events = read_audit_events(&cfg.audit_log_path, &cotis_id, false);

            let proc_json = serde_json::to_string_pretty(&SerializableProcesses {
                count: processes.len(),
                items: processes
                    .iter()
                    .map(|p| SerializableProc {
                        pid: p.pid,
                        ppid: p.ppid,
                        cotis_id: &p.cotis_id,
                        comm: &p.comm,
                        rss_bytes: p.rss_bytes,
                        open_fds: p.open_fds,
                    })
                    .collect(),
            })
            .map_err(|e| Status::internal(e.to_string()))?;

            let kmsg_text: String = kmsg_lines
                .iter()
                .map(|l| format!("[{}] {}: {}\n", l.severity, l.timestamp_unix_ms, l.message))
                .collect();
            let lsm_text: String = lsm_events
                .iter()
                .map(|e| {
                    format!(
                        "{} {} {} allowed={} {}\n",
                        e.timestamp_unix_ms, e.cotis_id, e.action, e.allowed, e.detail
                    )
                })
                .collect();

            let (proc_out, kmsg_out, lsm_out) = if sanitize {
                (
                    sanitize_text(&proc_json),
                    sanitize_text(&kmsg_text),
                    sanitize_text(&lsm_text),
                )
            } else {
                (proc_json, kmsg_text, lsm_text)
            };

            let mut archive = UstarArchiveBuilder::new();
            archive
                .add_file("ibitus-bundle/processes.json", proc_out.as_bytes())
                .map_err(Status::internal)?;
            archive
                .add_file("ibitus-bundle/kernel-kmsg.log", kmsg_out.as_bytes())
                .map_err(Status::internal)?;
            archive
                .add_file("ibitus-bundle/lsm-audit.log", lsm_out.as_bytes())
                .map_err(Status::internal)?;
            let tar_bytes = archive.finish();
            let bundle_id = format!("bundle-{}", sha256_prefix(&tar_bytes));
            Ok::<_, Status>((bundle_id, tar_bytes))
        })
        .await
        .map_err(|e| Status::internal(format!("bundle builder task failed: {e}")))??;

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            let mut offset = 0usize;
            if tar_bytes.is_empty() {
                let _ = tx
                    .send(Ok(BundleChunk {
                        bundle_id,
                        offset: 0,
                        data: Vec::new(),
                        eof: true,
                    }))
                    .await;
                return;
            }
            for chunk in tar_bytes.chunks(CHUNK_SIZE_BYTES) {
                let next_offset = offset.saturating_add(chunk.len());
                let eof = next_offset >= tar_bytes.len();
                if tx
                    .send(Ok(BundleChunk {
                        bundle_id: bundle_id.clone(),
                        offset: u64::try_from(offset).unwrap_or(u64::MAX),
                        data: chunk.to_vec(),
                        eof,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
                offset = next_offset;
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn watch_events(
        &self,
        _request: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        Err(Status::unimplemented("WatchEvents is not yet implemented"))
    }

    async fn get_hardware_health(
        &self,
        _request: Request<GetHardwareHealthRequest>,
    ) -> Result<Response<GetHardwareHealthResponse>, Status> {
        Err(Status::unimplemented(
            "GetHardwareHealth is not yet implemented",
        ))
    }

    async fn get_telemetry_export_config(
        &self,
        _request: Request<GetTelemetryExportConfigRequest>,
    ) -> Result<Response<GetTelemetryExportConfigResponse>, Status> {
        Err(Status::unimplemented(
            "GetTelemetryExportConfig is not yet implemented",
        ))
    }

    async fn export_metrics_snapshot(
        &self,
        _request: Request<ExportMetricsSnapshotRequest>,
    ) -> Result<Response<ExportMetricsSnapshotResponse>, Status> {
        Err(Status::unimplemented(
            "ExportMetricsSnapshot is not yet implemented",
        ))
    }
}

#[derive(serde::Serialize)]
struct SerializableProcesses<'a> {
    count: usize,
    items: Vec<SerializableProc<'a>>,
}

#[derive(serde::Serialize)]
struct SerializableProc<'a> {
    pid: u32,
    ppid: u32,
    cotis_id: &'a str,
    comm: &'a str,
    rss_bytes: u64,
    open_fds: u32,
}

fn map_io_err(err: InspectIoError) -> Status {
    match err {
        InspectIoError::InvalidCotisId(_) | InspectIoError::UnsafePath(_) => {
            Status::invalid_argument(err.to_string())
        }
        InspectIoError::CgroupNotFound(_) => Status::not_found(err.to_string()),
        InspectIoError::Io(_) => Status::internal(err.to_string()),
    }
}
