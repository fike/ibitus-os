// SPDX-License-Identifier: Apache-2.0
//! OpenMetrics 1.0 and OTLP/gRPC (`ExportMetricsServiceRequest`) telemetry encoders,
//! PQ-TLS 1.3 mTLS + Cedar scrape listener, and OTLP push client (`maiand`).

mod openmetrics;
mod otlp;
mod server;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Read as _;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use ibitus_cotis_rt::now_unix_ms;
use prost::Message;
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::spiffe::SpiffeId;
use quatiara::transport::{
    GatewayEndpoint, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
    connect_mtls_channel, extract_single_spiffe_san,
};
use quatiara::v0::{
    EdacEccHealth, NvmeHealth, TelemetryExportDescriptor, TelemetryFormat, ThermalZoneReading,
};
use rustix::fs::{Mode, OFlags, open};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{RootCertStore, ServerConfig};
use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tonic::Status;
use tonic::codec::{BufferSettings, Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::bundle::{sanitize_single_line, truncate_utf8};
use crate::hardware::{NvmeProbe, collect_hardware_health};
use crate::procfs::{list_processes, read_cgroup_stats};
use crate::service::MaiandConfig;

/// Standard OpenMetrics 1.0 content-type header value.
pub use openmetrics::encode_openmetrics;
pub use otlp::{
    AnyValue, ExportMetricsPartialSuccess, ExportMetricsServiceRequest,
    ExportMetricsServiceResponse, Gauge, InstrumentationScope, KeyValue, NumberDataPoint,
    OtlpMetric, OtlpResource, ResourceMetrics, ScopeMetrics, Sum, encode_otlp_bytes,
    encode_otlp_request, push_otlp_once, spawn_otlp_push_loop,
};
pub use server::{OpenMetricsServerHandle, spawn_openmetrics_https_server};

/// Standard OpenMetrics 1.0 content-type header value.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Standard OTLP protobuf payload content-type returned by `ExportMetricsSnapshot`.
pub const OTLP_PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";

/// Maximum Cotis metric series emitted per telemetry snapshot.
pub const MAX_METRICS_COTES: usize = 256;
/// Maximum NVMe devices emitted per telemetry snapshot.
pub const MAX_METRICS_NVME_DEVICES: usize = 64;
/// Maximum EDAC controllers emitted per telemetry snapshot.
pub const MAX_METRICS_EDAC_CONTROLLERS: usize = 64;
/// Maximum thermal zones emitted per telemetry snapshot.
pub const MAX_METRICS_THERMAL_ZONES: usize = 128;
/// Maximum OpenMetrics exposition payload size in bytes (`2 MiB`).
pub const MAX_OPENMETRICS_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Maximum OTLP protobuf payload size in bytes (`2 MiB`).
pub const MAX_OTLP_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

pub(super) const MAX_METRIC_LABEL_BYTES: usize = 256;
pub(super) const MAX_POLICY_BUNDLE_BYTES: u64 = 512 * 1024;
pub(super) const MAX_PEM_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_OPENMETRICS_HANDSHAKES: usize = 32;
pub(super) const MAX_OPENMETRICS_CONNECTIONS: usize = 64;
pub(super) const OPENMETRICS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const OPENMETRICS_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const OPENMETRICS_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024;

/// Configuration for OpenMetrics HTTPS scrape and OTLP/gRPC mTLS push exporters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryExportConfig {
    /// Optional PQ-TLS 1.3 mTLS OpenMetrics HTTPS listen socket address.
    pub openmetrics_listen: Option<SocketAddr>,
    /// Scrape/evaluation interval advertised for OpenMetrics in seconds.
    pub openmetrics_interval_seconds: u32,
    /// Optional OTLP/gRPC collector endpoint (`https://host:port` or `unix:///abs/path`).
    pub otlp_endpoint: Option<String>,
    /// Push cadence in seconds for the OTLP/gRPC exporter loop.
    pub otlp_interval_seconds: u32,
    /// Expected SPIFFE ID of the remote OTLP/gRPC collector (`spiffe://<td >/system/otel-collector` when unset).
    pub otlp_expected_spiffe: Option<String>,
    /// PEM CA bundle path for OpenMetrics server and OTLP client mTLS verification.
    pub tls_ca_cert: Option<PathBuf>,
    /// PEM X.509-SVID certificate path for OpenMetrics server / OTLP client mTLS identity.
    pub tls_cert: Option<PathBuf>,
    /// PEM private key path for OpenMetrics server / OTLP client mTLS identity.
    pub tls_key: Option<PathBuf>,
}

impl Default for TelemetryExportConfig {
    fn default() -> Self {
        Self {
            openmetrics_listen: None,
            openmetrics_interval_seconds: 15,
            otlp_endpoint: None,
            otlp_interval_seconds: 30,
            otlp_expected_spiffe: None,
            tls_ca_cert: None,
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl TelemetryExportConfig {
    /// Returns [`TelemetryExportDescriptor`] entries describing OpenMetrics and OTLP/gRPC configuration.
    #[must_use]
    pub fn descriptors(&self) -> Vec<TelemetryExportDescriptor> {
        let openmetrics_ep = self
            .openmetrics_listen
            .map_or_else(String::new, |addr| format!("https://{addr}/metrics"));
        let otlp_ep = self.otlp_endpoint.clone().unwrap_or_default();
        vec![
            TelemetryExportDescriptor {
                format: TelemetryFormat::Openmetrics as i32,
                endpoint: openmetrics_ep,
                interval_seconds: self.openmetrics_interval_seconds,
                require_pq_mtls: true,
                enabled: self.openmetrics_listen.is_some(),
            },
            TelemetryExportDescriptor {
                format: TelemetryFormat::OtlpGrpc as i32,
                endpoint: otlp_ep,
                interval_seconds: self.otlp_interval_seconds,
                require_pq_mtls: true,
                enabled: self.otlp_endpoint.is_some(),
            },
        ]
    }
}

/// Errors produced by OpenMetrics TLS server or OTLP/gRPC mTLS export.
#[derive(Debug, Error)]
pub enum MetricsError {
    /// Missing or invalid TLS credentials or configuration.
    #[error("telemetry TLS configuration error: {0}")]
    Tls(String),
    /// Cedar policy initialization error.
    #[error("Cedar policy error: {0}")]
    Policy(String),
    /// Transport or I/O error.
    #[error("telemetry transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// OTLP/gRPC client error.
    #[error("OTLP export error: {0}")]
    Otlp(String),
}

/// Per-Cotis process and cgroup resource snapshot included in telemetry exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CotisMetrics {
    /// Cotis identifier (or `"host"`).
    pub cotis_id: String,
    /// Number of processes observed in `/proc` belonging to this Cotis.
    pub process_count: u64,
    /// Summed resident set size across Cotis processes in bytes.
    pub rss_bytes: u64,
    /// Summed open file descriptors across Cotis processes.
    pub open_fds: u64,
    /// Cgroup v2 `memory.current` bytes when present.
    pub memory_current_bytes: Option<u64>,
    /// Cgroup v2 `cpu.stat` `usage_usec` when present.
    pub cpu_usage_micros: Option<u64>,
    /// Cgroup v2 `pids.current` when present.
    pub pids_current: Option<u32>,
    /// Cgroup v2 `memory.events` `oom_kill` count when present.
    pub oom_kills: Option<u64>,
}

/// Point-in-time node telemetry snapshot used to render OpenMetrics 1.0 or OTLP payloads.
#[derive(Debug, Clone)]
pub struct MetricsSnapshot {
    /// Sovereign node identifier.
    pub node_id: String,
    /// Node SPIFFE trust domain.
    pub trust_domain: String,
    /// Sample timestamp in Unix milliseconds.
    pub sampled_unix_ms: u64,
    /// `maiand` process uptime in seconds.
    pub uptime_seconds: f64,
    /// Per-Cotis process and cgroup metrics.
    pub cotes: Vec<CotisMetrics>,
    /// NVMe health readings.
    pub nvme_devices: Vec<NvmeHealth>,
    /// EDAC ECC controller readings.
    pub edac_controllers: Vec<EdacEccHealth>,
    /// Thermal zone readings.
    pub thermal_zones: Vec<ThermalZoneReading>,
    /// Count of archived `pstore` crash entries.
    pub pstore_crash_count: u64,
}

/// Collects a point-in-time [`MetricsSnapshot`] from `/proc`, cgroup v2, sysfs hardware probes,
/// and archived `pstore` crash metadata.
#[must_use]
pub fn collect_metrics_snapshot(
    cfg: &MaiandConfig,
    started_at: Instant,
    nvme_probe: Option<&dyn NvmeProbe>,
) -> MetricsSnapshot {
    let procs = list_processes(&cfg.proc_root, "").unwrap_or_default();
    let mut by_cotis: BTreeMap<String, CotisMetrics> = BTreeMap::new();
    for p in procs {
        let entry = by_cotis
            .entry(p.cotis_id.clone())
            .or_insert_with(|| CotisMetrics {
                cotis_id: p.cotis_id,
                process_count: 0,
                rss_bytes: 0,
                open_fds: 0,
                memory_current_bytes: None,
                cpu_usage_micros: None,
                pids_current: None,
                oom_kills: None,
            });
        entry.process_count = entry.process_count.saturating_add(1);
        entry.rss_bytes = entry.rss_bytes.saturating_add(p.rss_bytes);
        entry.open_fds = entry.open_fds.saturating_add(u64::from(p.open_fds));
    }
    for (cotis_id, item) in &mut by_cotis {
        if let Ok(cg) = read_cgroup_stats(&cfg.cgroup_root, cotis_id) {
            item.memory_current_bytes = Some(cg.memory_current_bytes);
            item.cpu_usage_micros = Some(cg.cpu_usage_micros);
            item.pids_current = Some(cg.pids_current);
            item.oom_kills = Some(cg.oom_kills);
        }
    }

    let hw = collect_hardware_health(&cfg.sys_root, &cfg.state_dir, nvme_probe);
    let pstore_crash_count = u64::try_from(hw.pstore_entries.len()).unwrap_or(u64::MAX);
    let mut cotes: Vec<CotisMetrics> = by_cotis.into_values().collect();
    cotes.truncate(MAX_METRICS_COTES);
    let mut nvme_devices = hw.nvme_devices;
    nvme_devices.truncate(MAX_METRICS_NVME_DEVICES);
    let mut edac_controllers = hw.edac_controllers;
    edac_controllers.truncate(MAX_METRICS_EDAC_CONTROLLERS);
    let mut thermal_zones = hw.thermal_zones;
    thermal_zones.truncate(MAX_METRICS_THERMAL_ZONES);

    MetricsSnapshot {
        node_id: cfg.node_id.clone(),
        trust_domain: cfg.trust_domain.clone(),
        sampled_unix_ms: hw.sampled_unix_ms,
        uptime_seconds: started_at.elapsed().as_secs_f64(),
        cotes,
        nvme_devices,
        edac_controllers,
        thermal_zones,
        pstore_crash_count,
    }
}
