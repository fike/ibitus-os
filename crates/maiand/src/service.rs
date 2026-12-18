// SPDX-License-Identifier: Apache-2.0
//! gRPC `InspectService` implementation backed by live procfs, cgroup v2, `/dev/kmsg`, and audit logs.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use quatiara::v0::inspect_service_server::InspectService;
use quatiara::v0::{
    BundleChunk, GenerateSupportBundleRequest, GetCgroupStatsRequest, GetCgroupStatsResponse,
    ListProcessesRequest, ListProcessesResponse, LogEntry, LsmEvent, PacketFrame,
    StartPacketCaptureRequest, StreamKernelLogsRequest, StreamLsmEventsRequest,
};
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::bundle::{CHUNK_SIZE_BYTES, UstarArchiveBuilder, sanitize_text, sha256_prefix};
use crate::kmsg::{KmsgReader, read_audit_events, read_kmsg_tail};
use crate::procfs::{InspectIoError, list_processes, read_cgroup_stats};

/// Shared host paths inspected by `maiand`.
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
}

impl Default for MaiandConfig {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            kmsg_path: PathBuf::from("/dev/kmsg"),
            audit_log_path: PathBuf::from("/run/ibitus/audit-events.jsonl"),
        }
    }
}

/// `InspectService` gRPC server handler.
#[derive(Clone)]
pub struct MaiandServiceImpl {
    cfg: Arc<MaiandConfig>,
}

impl MaiandServiceImpl {
    /// Creates a `MaiandServiceImpl` using `cfg`.
    #[must_use]
    pub fn new(cfg: Arc<MaiandConfig>) -> Self {
        Self { cfg }
    }
}

type LogStream = Pin<Box<dyn Stream<Item = Result<LogEntry, Status>> + Send + 'static>>;
type LsmStream = Pin<Box<dyn Stream<Item = Result<LsmEvent, Status>> + Send + 'static>>;
type PacketStream = Pin<Box<dyn Stream<Item = Result<PacketFrame, Status>> + Send + 'static>>;
type BundleStream = Pin<Box<dyn Stream<Item = Result<BundleChunk, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl InspectService for MaiandServiceImpl {
    type StreamKernelLogsStream = LogStream;
    type StreamLsmEventsStream = LsmStream;
    type StartPacketCaptureStream = PacketStream;
    type GenerateSupportBundleStream = BundleStream;

    async fn list_processes(
        &self,
        request: Request<ListProcessesRequest>,
    ) -> Result<Response<ListProcessesResponse>, Status> {
        let filter = request.into_inner().cotis_id;
        let processes = list_processes(&self.cfg.proc_root, &filter).map_err(map_io_err)?;
        Ok(Response::new(ListProcessesResponse { processes }))
    }

    async fn get_cgroup_stats(
        &self,
        request: Request<GetCgroupStatsRequest>,
    ) -> Result<Response<GetCgroupStatsResponse>, Status> {
        let cotis_id = request.into_inner().cotis_id;
        let stats = read_cgroup_stats(&self.cfg.cgroup_root, &cotis_id).map_err(map_io_err)?;
        Ok(Response::new(stats))
    }

    async fn stream_kernel_logs(
        &self,
        request: Request<StreamKernelLogsRequest>,
    ) -> Result<Response<Self::StreamKernelLogsStream>, Status> {
        let req = request.into_inner();
        let tail = usize::try_from(req.tail_lines).unwrap_or(100);
        let mut reader = KmsgReader::open(&self.cfg.kmsg_path).map_err(Status::internal)?;
        let initial = reader.drain_available(tail).map_err(Status::internal)?;
        let follow = req.follow;

        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            for entry in initial {
                if tx.send(Ok(entry)).await.is_err() {
                    return;
                }
            }
            if follow {
                loop {
                    tokio::select! {
                        () = tx.closed() => return,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    match reader.drain_available(0) {
                        Ok(entries) => {
                            for entry in entries {
                                if tx.send(Ok(entry)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(Err(Status::internal(err))).await;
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
        let events = read_audit_events(&self.cfg.audit_log_path, &req.cotis_id, req.denied_only);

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
        let allow_unsanitized = request
            .metadata()
            .get("x-ibitus-allow-unsanitized")
            .and_then(|v| v.to_str().ok())
            == Some("true");
        let req = request.into_inner();
        // Fail closed: redact unless the gateway explicitly granted `InspectExportUnsanitized`.
        let sanitize = req.sanitize_secrets || !allow_unsanitized;
        let processes = list_processes(&self.cfg.proc_root, &req.cotis_id).map_err(map_io_err)?;
        let kmsg_lines = read_kmsg_tail(&self.cfg.kmsg_path, 200).unwrap_or_default();
        let lsm_events = read_audit_events(&self.cfg.audit_log_path, &req.cotis_id, false);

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
                let next_offset = offset + chunk.len();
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
