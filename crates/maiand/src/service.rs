// SPDX-License-Identifier: Apache-2.0
//! gRPC `InspectService` implementation backed by live procfs, cgroup v2, `/dev/kmsg`,
//! `pstore`, sysfs hardware probes, `EventHub`, and OpenMetrics/OTLP exporters (`maiand`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ibitus_cotis_rt::{PeerAuthPolicy, PeerCredentials, now_unix_ms};
use quatiara::v0::inspect_service_server::InspectService;
use quatiara::v0::{
    BundleChunk, ExportMetricsSnapshotRequest, ExportMetricsSnapshotResponse,
    GenerateSupportBundleRequest, GetCgroupStatsRequest, GetCgroupStatsResponse,
    GetHardwareHealthRequest, GetHardwareHealthResponse, GetTelemetryExportConfigRequest,
    GetTelemetryExportConfigResponse, ListProcessesRequest, ListProcessesResponse, LogEntry,
    LsmEvent, NodeEvent, NodeEventKind, PacketFrame, StartPacketCaptureRequest,
    StreamKernelLogsRequest, StreamLsmEventsRequest, TelemetryFormat, WatchEventsRequest,
};
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::bundle::{UstarStreamWriter, generate_bundle_id, sanitize_text};
use crate::events::{EventHub, EventPoller, MAX_WATCH_RING_EVENTS};
use crate::hardware::{NvmeProbe, collect_hardware_health};
use crate::kmsg::{
    KmsgReader, MAX_KMSG_TAIL_LINES, read_audit_events, read_audit_events_with_redaction,
    read_kmsg_tail,
};
use crate::metrics::{
    OPENMETRICS_CONTENT_TYPE, OTLP_PROTOBUF_CONTENT_TYPE, TelemetryExportConfig,
    collect_metrics_snapshot, encode_openmetrics, encode_otlp_bytes,
};
use crate::procfs::{InspectIoError, list_processes, read_cgroup_stats};
use crate::pstore::{
    MAX_PSTORE_BUNDLE_BYTES, for_each_archived_pstore_dump, list_archived_pstore_crashes,
};

/// Maximum concurrent `StreamKernelLogs(follow=true)` and `WatchEvents(follow=true)` sessions
/// permitted by `maiand`.
pub const MAX_CONCURRENT_FOLLOW_STREAMS: usize = 16;
/// Maximum concurrent `WatchEvents(follow=false)` snapshot streams permitted by `maiand`.
pub const MAX_CONCURRENT_SNAPSHOT_STREAMS: usize = 32;
/// Maximum concurrent `GenerateSupportBundle` streaming builds permitted by `maiand`.
pub const MAX_CONCURRENT_SUPPORT_BUNDLES: usize = 4;

const DEFAULT_SVID_WARNING_WINDOW_MS: u64 = 3_600_000;
const DEFAULT_NTPD_MAX_STALENESS_SECS: u64 = 120;

/// Shared host paths, gateway peer trust settings, and telemetry exporter config for `maiand`.
#[derive(Debug, Clone)]
pub struct MaiandConfig {
    /// `/proc` root directory.
    pub proc_root: PathBuf,
    /// `/sys/fs/cgroup` root directory.
    pub cgroup_root: PathBuf,
    /// `/sys` root directory for NVMe, EDAC ECC, and thermal probes.
    pub sys_root: PathBuf,
    /// Kernel `pstore` / `ramoops` directory (`/sys/fs/pstore`).
    pub pstore_dir: PathBuf,
    /// Persistent state directory storing archived `pstore` crash dumps under `maiand/crashes`.
    pub state_dir: PathBuf,
    /// Whether to remove volatile source files from `pstore_dir` after durable archive + `sync_all()`.
    pub clear_pstore_after_archive: bool,
    /// `/dev/kmsg` path (or synthetic file in tests).
    pub kmsg_path: PathBuf,
    /// Audit JSONL file containing Cedar/isolation denials.
    pub audit_log_path: PathBuf,
    /// `pisasud` A/B slot state JSON path monitored for `SlotChange` events.
    pub slots_path: PathBuf,
    /// `arond` X.509-SVID runtime status JSON path monitored for `SvidExpiryWarning` events.
    pub svid_status_path: PathBuf,
    /// Remaining SVID validity threshold in milliseconds triggering `SvidExpiryWarning`.
    pub svid_warning_window_ms: u64,
    /// `ntpd-rs` NTS clock status JSON path monitored for clock skew/staleness alerts.
    pub ntpd_status_path: PathBuf,
    /// Maximum age in seconds before `ntpd-rs` status is flagged stale.
    pub ntpd_max_staleness_secs: u64,
    /// Sovereign node identifier included in metrics and authorization targets.
    pub node_id: String,
    /// Node SPIFFE trust domain.
    pub trust_domain: String,
    /// Optional override for dynamic Cedar policy bundle path (defaults to `<state_dir>/oquenad/policy-bundle.json`).
    pub policy_bundle_path: Option<PathBuf>,
    /// Optional Ed25519 trust-anchor keyring JSON path verifying dynamic Cedar policy bundles.
    pub policy_trust_anchors_path: Option<PathBuf>,
    /// Telemetry exporter configuration (OpenMetrics HTTPS scrape and OTLP/gRPC push).
    pub telemetry: TelemetryExportConfig,
    /// Kernel-verified `SO_PEERCRED` UID(s) trusted to pass `x-ibitus-allow-unsanitized: true`
    /// (defaults empty / fail-closed).
    pub trusted_gateway_uids: Vec<u32>,
    /// Optional cgroup v2 path(s) required alongside `trusted_gateway_uids`.
    pub trusted_gateway_cgroups: Vec<String>,
}

impl Default for MaiandConfig {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            sys_root: PathBuf::from("/sys"),
            pstore_dir: PathBuf::from("/sys/fs/pstore"),
            state_dir: PathBuf::from("/var/lib/ibitus"),
            clear_pstore_after_archive: true,
            kmsg_path: PathBuf::from("/dev/kmsg"),
            audit_log_path: PathBuf::from("/run/ibitus/audit-events.jsonl"),
            slots_path: PathBuf::from("/var/lib/ibitus/pisasu/slots.json"),
            svid_status_path: PathBuf::from("/run/ibitus/arond-svid-status.json"),
            svid_warning_window_ms: DEFAULT_SVID_WARNING_WINDOW_MS,
            ntpd_status_path: PathBuf::from("/run/ibitus/ntpd-rs/status.json"),
            ntpd_max_staleness_secs: DEFAULT_NTPD_MAX_STALENESS_SECS,
            node_id: "ibitus-node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            policy_bundle_path: None,
            policy_trust_anchors_path: None,
            telemetry: TelemetryExportConfig::default(),
            trusted_gateway_uids: Vec::new(),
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

/// Shared runtime state backing `maiand` gRPC handlers, event hub, and telemetry exporters.
pub struct MaiandState {
    /// Immutable daemon configuration.
    pub cfg: Arc<MaiandConfig>,
    /// Unified `WatchEvents` ring buffer and live broadcast hub.
    pub events: Arc<EventHub>,
    /// Incremental source poller feeding `events`.
    pub poller: Arc<EventPoller>,
    /// Shared semaphore capping concurrent follow streams.
    pub follow_slots: Arc<Semaphore>,
    /// Shared semaphore capping concurrent `WatchEvents(follow=false)` snapshot streams.
    pub watch_snapshot_slots: Arc<Semaphore>,
    /// Shared semaphore capping concurrent `GenerateSupportBundle` builds.
    pub bundle_slots: Arc<Semaphore>,
    /// Daemon start instant used for uptime metrics.
    pub started_at: Instant,
    /// Optional pluggable NVMe SMART probe.
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
}

impl MaiandState {
    /// Constructs a [`MaiandState`] using `cfg` and `MAX_CONCURRENT_FOLLOW_STREAMS`.
    #[must_use]
    pub fn new(cfg: Arc<MaiandConfig>) -> Self {
        Self::with_follow_limit(cfg, MAX_CONCURRENT_FOLLOW_STREAMS)
    }

    /// Constructs a [`MaiandState`] with an explicit concurrent follow-stream limit.
    #[must_use]
    pub fn with_follow_limit(cfg: Arc<MaiandConfig>, max_follow_streams: usize) -> Self {
        Self {
            cfg,
            events: Arc::new(EventHub::new()),
            poller: Arc::new(EventPoller::new()),
            follow_slots: Arc::new(Semaphore::new(max_follow_streams)),
            watch_snapshot_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SNAPSHOT_STREAMS)),
            bundle_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_SUPPORT_BUNDLES)),
            started_at: Instant::now(),
            nvme_probe: None,
        }
    }

    /// Attaches a custom [`NvmeProbe`] implementation to this state.
    #[must_use]
    pub fn with_nvme_probe(mut self, probe: Arc<dyn NvmeProbe>) -> Self {
        self.nvme_probe = Some(probe);
        self
    }

    /// Runs one synchronous source polling pass (audit logs, `pstore`, slots, SVID, `ntpd-rs`,
    /// and hardware alerts), emitting any new events into [`Self::events`].
    pub fn poll_events_once(&self, force: bool) {
        self.poller
            .poll(&self.cfg, &self.events, self.nvme_probe.as_deref(), force);
    }

    /// Returns the optional pluggable NVMe probe reference.
    #[must_use]
    pub fn nvme_probe(&self) -> Option<Arc<dyn NvmeProbe>> {
        self.nvme_probe.clone()
    }
}

/// `InspectService` gRPC server handler.
#[derive(Clone)]
pub struct MaiandServiceImpl {
    state: Arc<MaiandState>,
}

impl MaiandServiceImpl {
    /// Creates a `MaiandServiceImpl` using `cfg` and `MAX_CONCURRENT_FOLLOW_STREAMS`.
    #[must_use]
    pub fn new(cfg: Arc<MaiandConfig>) -> Self {
        Self::from_state(Arc::new(MaiandState::new(cfg)))
    }

    /// Creates a `MaiandServiceImpl` with an explicit concurrent follow-stream cap.
    #[must_use]
    pub fn with_follow_limit(cfg: Arc<MaiandConfig>, max_follow_streams: usize) -> Self {
        Self::from_state(Arc::new(MaiandState::with_follow_limit(
            cfg,
            max_follow_streams,
        )))
    }

    /// Creates a `MaiandServiceImpl` backed by an existing shared [`MaiandState`].
    #[must_use]
    pub fn from_state(state: Arc<MaiandState>) -> Self {
        Self { state }
    }

    /// Returns the shared [`MaiandState`].
    #[must_use]
    pub fn state(&self) -> &Arc<MaiandState> {
        &self.state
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
        let proc_root = self.state.cfg.proc_root.clone();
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
        let cgroup_root = self.state.cfg.cgroup_root.clone();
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
                Arc::clone(&self.state.follow_slots)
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

        let kmsg_path = self.state.cfg.kmsg_path.clone();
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
        if !req.cotis_id.is_empty() && !is_valid_cotis_filter(&req.cotis_id) {
            return Err(Status::invalid_argument(format!(
                "invalid cotis_id filter '{}'",
                req.cotis_id
            )));
        }
        let audit_path = self.state.cfg.audit_log_path.clone();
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
            if peer_authorized_for_unsanitized(&self.state.cfg, peer_creds.as_ref()) {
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
        if !req.cotis_id.is_empty() && !is_valid_cotis_filter(&req.cotis_id) {
            return Err(Status::invalid_argument(format!(
                "invalid cotis_id filter '{}'",
                req.cotis_id
            )));
        }
        let bundle_permit = Arc::clone(&self.state.bundle_slots)
            .try_acquire_owned()
            .map_err(|_| {
                Status::resource_exhausted(format!(
                    "concurrent support bundle limit ({MAX_CONCURRENT_SUPPORT_BUNDLES}) reached"
                ))
            })?;
        let bundle_id = generate_bundle_id().map_err(Status::internal)?;
        // Fail closed: redact unless a trusted gateway peer explicitly granted `InspectExportUnsanitized`.
        let sanitize = req.sanitize_secrets || !allow_unsanitized;
        let state = Arc::clone(&self.state);
        let cfg = Arc::clone(&self.state.cfg);
        let cotis_id = req.cotis_id;
        let host_wide = cotis_id.is_empty();

        let (tx, rx) = mpsc::channel(16);
        let tx_err = tx.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = bundle_permit;
            if host_wide {
                state.poll_events_once(false);
            }
            let processes = match list_processes(&cfg.proc_root, &cotis_id) {
                Ok(p) => p,
                Err(err) => {
                    let _ = tx_err.blocking_send(Err(map_io_err(err)));
                    return;
                }
            };
            let lsm_events =
                read_audit_events_with_redaction(&cfg.audit_log_path, &cotis_id, false, sanitize);

            let proc_json = match serde_json::to_string_pretty(&SerializableProcesses {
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
            }) {
                Ok(j) => j,
                Err(err) => {
                    let _ = tx_err.blocking_send(Err(Status::internal(err.to_string())));
                    return;
                }
            };

            let lsm_text: String = lsm_events
                .iter()
                .map(|e| {
                    format!(
                        "{} {} {} allowed={} {}\n",
                        e.timestamp_unix_ms, e.cotis_id, e.action, e.allowed, e.detail
                    )
                })
                .collect();

            let (proc_out, lsm_out) = if sanitize {
                (sanitize_text(&proc_json), sanitize_text(&lsm_text))
            } else {
                (proc_json, lsm_text)
            };

            let mut writer = UstarStreamWriter::new(tx, bundle_id);
            if let Err(err) = writer.add_file("ibitus-bundle/processes.json", proc_out.as_bytes()) {
                let _ = tx_err.blocking_send(Err(Status::internal(err)));
                return;
            }
            if let Err(err) = writer.add_file("ibitus-bundle/lsm-audit.log", lsm_out.as_bytes()) {
                let _ = tx_err.blocking_send(Err(Status::internal(err)));
                return;
            }

            // Host-wide kernel ring buffer and pstore crash dumps are omitted from Cotis-scoped bundles.
            if host_wide && !writer.is_closed() {
                let kmsg_lines = read_kmsg_tail(&cfg.kmsg_path, 200).unwrap_or_default();
                let kmsg_text: String = kmsg_lines
                    .iter()
                    .map(|l| format!("[{}] {}: {}\n", l.severity, l.timestamp_unix_ms, l.message))
                    .collect();
                let kmsg_out = if sanitize {
                    sanitize_text(&kmsg_text)
                } else {
                    kmsg_text
                };
                if let Err(err) =
                    writer.add_file("ibitus-bundle/kernel-kmsg.log", kmsg_out.as_bytes())
                {
                    let _ = tx_err.blocking_send(Err(Status::internal(err)));
                    return;
                }

                let pstore_budget = writer.remaining_file_budget().min(MAX_PSTORE_BUNDLE_BYTES);
                let mut capped = false;
                if let Err(err) =
                    for_each_archived_pstore_dump(&cfg.state_dir, pstore_budget, |name, raw| {
                        if capped || writer.is_closed() {
                            return Ok(());
                        }
                        let archive_path = format!("ibitus-bundle/pstore/{name}");
                        let dump_payload = if sanitize {
                            sanitize_text(&String::from_utf8_lossy(raw)).into_bytes()
                        } else {
                            raw.to_vec()
                        };
                        if let Err(err) = writer.add_file(&archive_path, &dump_payload) {
                            tracing::warn!(
                                entry = %archive_path,
                                error = %err,
                                "skipping pstore entry that exceeds support bundle archive limits"
                            );
                            capped = true;
                        }
                        Ok(())
                    })
                {
                    tracing::warn!(
                        state_dir = %cfg.state_dir.display(),
                        error = %err,
                        "failed streaming archived pstore crash dumps into support bundle"
                    );
                }
            }
            writer.finish();
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn watch_events(
        &self,
        request: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        let req = request.into_inner();
        if !req.cotis_id.is_empty() && !is_valid_cotis_filter(&req.cotis_id) {
            return Err(Status::invalid_argument(format!(
                "invalid cotis_id filter '{}'",
                req.cotis_id
            )));
        }

        let stream_permit = if req.follow {
            Arc::clone(&self.state.follow_slots)
                .try_acquire_owned()
                .map_err(|_| {
                    Status::resource_exhausted(format!(
                        "concurrent follow stream limit ({MAX_CONCURRENT_FOLLOW_STREAMS}) reached"
                    ))
                })?
        } else {
            Arc::clone(&self.state.watch_snapshot_slots)
                .try_acquire_owned()
                .map_err(|_| {
                    Status::resource_exhausted(format!(
                        "concurrent snapshot stream limit ({MAX_CONCURRENT_SNAPSHOT_STREAMS}) reached"
                    ))
                })?
        };

        let force_poll = req.follow;
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || state.poll_events_once(force_poll))
            .await
            .map_err(|e| Status::internal(format!("watch_events poll failed: {e}")))?;

        let (snapshot, mut rx) = self.state.events.subscribe();
        let kinds = req.kinds;
        let cotis_id = req.cotis_id;
        let tail_limit = usize::try_from(req.tail_events)
            .unwrap_or(MAX_WATCH_RING_EVENTS)
            .min(MAX_WATCH_RING_EVENTS);

        let matching_hist: Vec<NodeEvent> = snapshot
            .into_iter()
            .filter(|ev| event_matches(ev, &kinds, &cotis_id))
            .collect();
        let start_idx = matching_hist.len().saturating_sub(tail_limit);
        let initial: Vec<NodeEvent> = matching_hist.into_iter().skip(start_idx).collect();

        let (tx, rx_out) = mpsc::channel(64);
        let follow = req.follow;
        let bg_state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let _permit = stream_permit;
            let mut last_sent_seq = 0u64;
            for ev in initial {
                last_sent_seq = last_sent_seq.max(ev.sequence);
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
            if !follow {
                return;
            }

            let mut poll_tick = tokio::time::interval(Duration::from_millis(100));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = tx.closed() => return,
                    _ = poll_tick.tick() => {
                        let st = Arc::clone(&bg_state);
                        let _ = tokio::task::spawn_blocking(move || st.poll_events_once(false)).await;
                    }
                    recv = rx.recv() => {
                        match recv {
                            Ok(ev) => {
                                if ev.sequence <= last_sent_seq {
                                    continue;
                                }
                                last_sent_seq = ev.sequence;
                                if event_matches(&ev, &kinds, &cotis_id)
                                    && tx.send(Ok(ev)).await.is_err()
                                {
                                    return;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                let dropped_total = bg_state.events.record_dropped(skipped);
                                tracing::warn!(
                                    skipped,
                                    dropped_total,
                                    "WatchEvents subscriber lagged behind EventHub"
                                );
                                let lag_ev = lag_gap_event(last_sent_seq, skipped, dropped_total);
                                if tx.send(Ok(lag_ev)).await.is_err() {
                                    return;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx_out))))
    }

    async fn get_hardware_health(
        &self,
        _request: Request<GetHardwareHealthRequest>,
    ) -> Result<Response<GetHardwareHealthResponse>, Status> {
        let state = Arc::clone(&self.state);
        let resp = tokio::task::spawn_blocking(move || {
            state.poll_events_once(false);
            let mut resp = if let Some(snap) = state.poller.last_hardware_snapshot() {
                GetHardwareHealthResponse {
                    nvme_devices: snap.nvme_devices,
                    edac_controllers: snap.edac_controllers,
                    thermal_zones: snap.thermal_zones,
                    pstore_entries: Vec::new(),
                    sampled_unix_ms: now_unix_ms(),
                }
            } else {
                collect_hardware_health(
                    &state.cfg.sys_root,
                    &state.cfg.state_dir,
                    state.nvme_probe().as_deref(),
                )
            };
            resp.pstore_entries = list_archived_pstore_crashes(&state.cfg.state_dir)
                .unwrap_or_else(|err| {
                    tracing::warn!(
                        state_dir = %state.cfg.state_dir.display(),
                        error = %err,
                        "failed listing archived pstore crashes"
                    );
                    Vec::new()
                });
            resp
        })
        .await
        .map_err(|e| Status::internal(format!("get_hardware_health task failed: {e}")))?;
        Ok(Response::new(resp))
    }

    async fn get_telemetry_export_config(
        &self,
        _request: Request<GetTelemetryExportConfigRequest>,
    ) -> Result<Response<GetTelemetryExportConfigResponse>, Status> {
        Ok(Response::new(GetTelemetryExportConfigResponse {
            exporters: self.state.cfg.telemetry.descriptors(),
        }))
    }

    async fn export_metrics_snapshot(
        &self,
        request: Request<ExportMetricsSnapshotRequest>,
    ) -> Result<Response<ExportMetricsSnapshotResponse>, Status> {
        let raw_format = request.into_inner().format;
        let format = TelemetryFormat::try_from(raw_format).map_err(|_| {
            Status::invalid_argument(format!("unsupported telemetry format {raw_format}"))
        })?;
        if format == TelemetryFormat::Unspecified {
            return Err(Status::invalid_argument(
                "telemetry format must be OPENMETRICS or OTLP_GRPC",
            ));
        }

        let state = Arc::clone(&self.state);
        let (content_type, payload, sampled_unix_ms) = tokio::task::spawn_blocking(move || {
            let snap = collect_metrics_snapshot(
                &state.cfg,
                state.started_at,
                state.nvme_probe().as_deref(),
            );
            let ts = snap.sampled_unix_ms.max(now_unix_ms());
            match format {
                TelemetryFormat::Openmetrics => (
                    OPENMETRICS_CONTENT_TYPE.to_owned(),
                    encode_openmetrics(&snap).into_bytes(),
                    ts,
                ),
                TelemetryFormat::OtlpGrpc => (
                    OTLP_PROTOBUF_CONTENT_TYPE.to_owned(),
                    encode_otlp_bytes(&snap),
                    ts,
                ),
                TelemetryFormat::Unspecified => (String::new(), Vec::new(), ts),
            }
        })
        .await
        .map_err(|e| Status::internal(format!("export_metrics_snapshot task failed: {e}")))?;

        Ok(Response::new(ExportMetricsSnapshotResponse {
            format: format as i32,
            content_type,
            payload,
            sampled_unix_ms,
        }))
    }
}

fn lag_gap_event(last_sent_seq: u64, skipped: u64, dropped_total: u64) -> NodeEvent {
    let mut attributes = HashMap::with_capacity(3);
    attributes.insert("event_type".to_owned(), "lag_gap".to_owned());
    attributes.insert("skipped_events".to_owned(), skipped.to_string());
    attributes.insert("dropped_total".to_owned(), dropped_total.to_string());
    NodeEvent {
        sequence: last_sent_seq,
        timestamp_unix_ms: now_unix_ms(),
        kind: NodeEventKind::Unspecified as i32,
        severity: "warn".to_owned(),
        cotis_id: "maiand".to_owned(),
        summary: format!("WatchEvents subscriber lagged; skipped {skipped} events"),
        attributes,
    }
}

fn event_matches(ev: &NodeEvent, kinds: &[i32], cotis_id: &str) -> bool {
    (kinds.is_empty() || kinds.contains(&ev.kind))
        && (cotis_id.is_empty() || ev.cotis_id == cotis_id)
}

fn is_valid_cotis_filter(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && !s.contains("..")
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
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

#[cfg(test)]
mod tests {
    use quatiara::v0::NodeEventKind;
    use tempfile::tempdir;

    use crate::hardware::NvmeSmartTelemetry;

    use super::*;

    struct TestProbe;
    impl NvmeProbe for TestProbe {
        fn probe_smart(&self, _controller_name: &str) -> Option<NvmeSmartTelemetry> {
            Some(NvmeSmartTelemetry {
                device_path: Some("/dev/nvme9n1".to_owned()),
                percentage_used: 15,
                media_errors: 0,
                temperature_celsius: Some(36),
                available_spare_percent: 95,
                critical_warning: false,
            })
        }
    }

    #[tokio::test]
    async fn service_state_builders_and_error_paths() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sys/class/nvme/nvme9")).unwrap();
        let cfg = Arc::new(MaiandConfig {
            proc_root: dir.path().join("proc"),
            cgroup_root: dir.path().join("cg"),
            sys_root: dir.path().join("sys"),
            pstore_dir: dir.path().join("pstore"),
            state_dir: dir.path().join("state"),
            slots_path: dir.path().join("slots.json"),
            svid_status_path: dir.path().join("svid.json"),
            ntpd_status_path: dir.path().join("ntpd.json"),
            audit_log_path: dir.path().join("audit.jsonl"),
            kmsg_path: dir.path().join("kmsg"),
            ..MaiandConfig::default()
        });
        let state =
            Arc::new(MaiandState::new(Arc::clone(&cfg)).with_nvme_probe(Arc::new(TestProbe)));
        let svc = MaiandServiceImpl::from_state(state);
        assert!(svc.state().nvme_probe().is_some());

        let hw = svc
            .get_hardware_health(Request::new(GetHardwareHealthRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(hw.nvme_devices.len(), 1);
        assert_eq!(hw.nvme_devices[0].device_path, "/dev/nvme9n1");

        let limited = MaiandServiceImpl::with_follow_limit(cfg, 1);
        let s1 = limited
            .watch_events(Request::new(WatchEventsRequest {
                kinds: vec![NodeEventKind::HardwareAlert as i32],
                cotis_id: String::new(),
                follow: true,
                tail_events: 0,
            }))
            .await
            .unwrap();
        assert!(
            limited
                .watch_events(Request::new(WatchEventsRequest {
                    kinds: vec![],
                    cotis_id: String::new(),
                    follow: true,
                    tail_events: 0,
                }))
                .await
                .is_err()
        );
        drop(s1);

        assert!(
            limited
                .export_metrics_snapshot(Request::new(ExportMetricsSnapshotRequest { format: 99 }))
                .await
                .is_err()
        );

        let mut ev_stream = limited
            .watch_events(Request::new(WatchEventsRequest {
                kinds: vec![],
                cotis_id: "host".to_owned(),
                follow: false,
                tail_events: 5,
            }))
            .await
            .unwrap()
            .into_inner();
        let _ = tokio_stream::StreamExt::next(&mut ev_stream).await;
    }

    #[tokio::test]
    async fn generate_support_bundle_redacts_planted_secrets_unless_trusted_gateway_authorized() {
        let dir = tempdir().unwrap();
        let proc_root = dir.path().join("proc");
        let state_dir = dir.path().join("state");
        let pstore_archive = state_dir.join("maiand/crashes");
        std::fs::create_dir_all(&proc_root).unwrap();
        std::fs::create_dir_all(&pstore_archive).unwrap();

        let pem_body = [
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w",
            "ggE7AgEAAkEAsupersecretpembody",
        ]
        .concat();
        let bearer_secret = ["tok-super-secret", "bearer-9876543210"].join("-");
        let jwt_secret = [
            "eyJhbGciOiJFZERTQSJ9",
            "eyJzdWIiOiJzZWNyZXQtdXNlci10ZXN0In0",
            "dGhpc2lzYXJlYWxzaWd0ZXN0MTIzNDU",
        ]
        .join(".");
        let password_secret = ["hunter2", "planted", "password"].join("-");
        let api_key_secret = ["sk", "planted", "api", "key", "abcdef"].join("-");

        let audit_path = dir.path().join("audit-events.jsonl");
        let audit_line = serde_json::json!({
            "timestamp_unix_ms": 1_700_000_000_000u64,
            "cotis_id": "app-1",
            "hook": "cedar",
            "action": "test",
            "allowed": false,
            "detail": format!(
                "Authorization: Bearer {bearer_secret} password={password_secret} api_key={api_key_secret}"
            )
        });
        std::fs::write(&audit_path, format!("{audit_line}\n")).unwrap();

        let pem_begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let pem_end = ["-----END ", "PRIVATE KEY-----"].concat();
        let kmsg_path = dir.path().join("kmsg");
        std::fs::write(
            &kmsg_path,
            format!(
                "6,1,1000,-;jwt={jwt_secret}\n6,2,2000,-;{pem_begin}\n6,3,3000,-;{pem_body}\n6,4,4000,-;{pem_end}\n"
            ),
        )
        .unwrap();

        std::fs::write(
            pstore_archive.join("crash-0.log"),
            format!("dmesg password={password_secret}\nAuthorization: Bearer {bearer_secret}\n"),
        )
        .unwrap();

        let cfg = Arc::new(MaiandConfig {
            proc_root,
            cgroup_root: dir.path().join("cg"),
            sys_root: dir.path().join("sys"),
            pstore_dir: dir.path().join("pstore-src"),
            state_dir,
            clear_pstore_after_archive: false,
            kmsg_path,
            audit_log_path: audit_path,
            slots_path: dir.path().join("slots.json"),
            svid_status_path: dir.path().join("svid.json"),
            ntpd_status_path: dir.path().join("ntpd.json"),
            trusted_gateway_uids: vec![1001],
            trusted_gateway_cgroups: vec!["/system/oquenad".to_owned()],
            ..MaiandConfig::default()
        });
        let svc = MaiandServiceImpl::new(cfg);

        async fn collect_tar(
            svc: &MaiandServiceImpl,
            sanitize_secrets: bool,
            allow_header: bool,
            creds: Option<PeerCredentials>,
        ) -> String {
            let mut req = Request::new(GenerateSupportBundleRequest {
                cotis_id: String::new(),
                sanitize_secrets,
            });
            if allow_header {
                req.metadata_mut()
                    .insert("x-ibitus-allow-unsanitized", "true".parse().unwrap());
            }
            if let Some(c) = creds {
                req.extensions_mut().insert(c);
            }
            let mut stream = svc.generate_support_bundle(req).await.unwrap().into_inner();
            let mut raw = Vec::new();
            while let Some(chunk) = tokio_stream::StreamExt::next(&mut stream).await {
                raw.extend_from_slice(&chunk.unwrap().data);
            }
            String::from_utf8_lossy(&raw).into_owned()
        }

        let planted = [
            ("pem_body", pem_body.as_str()),
            ("bearer", bearer_secret.as_str()),
            ("jwt", jwt_secret.as_str()),
            ("password", password_secret.as_str()),
            ("api_key", api_key_secret.as_str()),
        ];

        // 1. Default sanitized request strips all planted secrets.
        let tar_default = collect_tar(&svc, true, false, None).await;
        assert!(tar_default.contains("ibitus-bundle/processes.json"));
        for (label, value) in planted {
            assert!(
                !tar_default.contains(value),
                "default support bundle leaked secret field: {label}"
            );
        }

        // 2. Untrusted/missing peer passing x-ibitus-allow-unsanitized fails closed.
        let tar_no_creds = collect_tar(&svc, false, true, None).await;
        for (label, value) in planted {
            assert!(
                !tar_no_creds.contains(value),
                "unauthenticated unsanitized request leaked secret field: {label}"
            );
        }
        let wrong_peer = PeerCredentials {
            pid: Some(42),
            uid: 1002,
            gid: 1002,
            cgroup_path: Some("/system/oquenad".to_owned()),
        };
        let tar_wrong_uid = collect_tar(&svc, false, true, Some(wrong_peer)).await;
        for (label, value) in planted {
            assert!(
                !tar_wrong_uid.contains(value),
                "wrong-UID unsanitized request leaked secret field: {label}"
            );
        }
        let wrong_cgroup = PeerCredentials {
            pid: Some(43),
            uid: 1001,
            gid: 1001,
            cgroup_path: Some("/workloads/evil".to_owned()),
        };
        let tar_wrong_cg = collect_tar(&svc, false, true, Some(wrong_cgroup)).await;
        for (label, value) in planted {
            assert!(
                !tar_wrong_cg.contains(value),
                "wrong-cgroup unsanitized request leaked secret field: {label}"
            );
        }

        // 3. Authorized gateway peer with explicit header receives unsanitized diagnostic payload.
        let trusted_peer = PeerCredentials {
            pid: Some(99),
            uid: 1001,
            gid: 1001,
            cgroup_path: Some("/system/oquenad".to_owned()),
        };
        let tar_unsanitized = collect_tar(&svc, false, true, Some(trusted_peer)).await;
        for (label, value) in planted {
            assert!(
                tar_unsanitized.contains(value),
                "authorized unsanitized bundle missing expected raw field: {label}"
            );
        }
    }

    #[tokio::test]
    async fn enforces_snapshot_and_bundle_caps_emits_lag_gap_and_refreshes_pstore() {
        let dir = tempdir().unwrap();
        let pstore_dir = dir.path().join("pstore");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&pstore_dir).unwrap();
        std::fs::create_dir_all(dir.path().join("proc")).unwrap();
        let cfg = Arc::new(MaiandConfig {
            proc_root: dir.path().join("proc"),
            cgroup_root: dir.path().join("cg"),
            sys_root: dir.path().join("sys"),
            pstore_dir: pstore_dir.clone(),
            state_dir: state_dir.clone(),
            clear_pstore_after_archive: false,
            kmsg_path: dir.path().join("kmsg"),
            audit_log_path: dir.path().join("audit.jsonl"),
            slots_path: dir.path().join("slots.json"),
            svid_status_path: dir.path().join("svid.json"),
            ntpd_status_path: dir.path().join("ntpd.json"),
            ..MaiandConfig::default()
        });
        let svc = MaiandServiceImpl::new(cfg);

        // 1. Snapshot WatchEvents(follow=false) enforces MAX_CONCURRENT_SNAPSHOT_STREAMS.
        let mut snap_permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_SNAPSHOT_STREAMS {
            snap_permits.push(
                Arc::clone(&svc.state().watch_snapshot_slots)
                    .try_acquire_owned()
                    .unwrap(),
            );
        }
        let err = svc
            .watch_events(Request::new(WatchEventsRequest {
                kinds: vec![],
                cotis_id: String::new(),
                follow: false,
                tail_events: 1,
            }))
            .await
            .err()
            .expect("snapshot cap should reject");
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        drop(snap_permits);

        // 2. GenerateSupportBundle enforces MAX_CONCURRENT_SUPPORT_BUNDLES.
        let mut bundle_permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_SUPPORT_BUNDLES {
            bundle_permits.push(
                Arc::clone(&svc.state().bundle_slots)
                    .try_acquire_owned()
                    .unwrap(),
            );
        }
        let err = svc
            .generate_support_bundle(Request::new(GenerateSupportBundleRequest {
                cotis_id: String::new(),
                sanitize_secrets: true,
            }))
            .await
            .err()
            .expect("bundle cap should reject");
        assert_eq!(err.code(), tonic::Code::ResourceExhausted);
        drop(bundle_permits);

        // 3. RecvError::Lagged emits unfiltered lag_gap event and increments dropped_events().
        let mut follow_stream = svc
            .watch_events(Request::new(WatchEventsRequest {
                kinds: vec![NodeEventKind::SlotChange as i32],
                cotis_id: "only-this".to_owned(),
                follow: true,
                tail_events: 0,
            }))
            .await
            .unwrap()
            .into_inner();
        let before_dropped = svc.state().events.dropped_events();
        for i in 0..(MAX_WATCH_RING_EVENTS + 200) {
            svc.state().events.emit(
                NodeEventKind::CedarDenial,
                "info",
                "other",
                format!("burst-{i}"),
                HashMap::new(),
                None,
            );
        }
        let lag_ev = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let ev = tokio_stream::StreamExt::next(&mut follow_stream)
                    .await
                    .unwrap()
                    .unwrap();
                if ev.attributes.get("event_type").map(String::as_str) == Some("lag_gap") {
                    break ev;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(lag_ev.kind, NodeEventKind::Unspecified as i32);
        assert_eq!(lag_ev.severity, "warn");
        assert_eq!(lag_ev.cotis_id, "maiand");
        assert!(svc.state().events.dropped_events() > before_dropped);
        drop(follow_stream);

        // 4. get_hardware_health refreshes pstore_entries even when cached snapshot is reused.
        let hw_before = svc
            .get_hardware_health(Request::new(GetHardwareHealthRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(hw_before.pstore_entries.is_empty());
        std::fs::write(pstore_dir.join("dmesg-ramoops-0"), b"oops\n").unwrap();
        crate::pstore::collect_pstore_crashes(&pstore_dir, &state_dir, false).unwrap();
        let hw_after = svc
            .get_hardware_health(Request::new(GetHardwareHealthRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(hw_after.pstore_entries.len(), 1);
    }
}
