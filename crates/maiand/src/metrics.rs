// SPDX-License-Identifier: Apache-2.0
//! OpenMetrics 1.0 and OTLP/gRPC (`ExportMetricsServiceRequest`) telemetry encoders,
//! PQ-TLS 1.3 mTLS + Cedar scrape listener, and OTLP push client (`maiand`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Read as _;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ibitus_cotis_rt::now_unix_ms;
use prost::Message;
use quatiara::policy::{Action, PolicyEvaluator, RequestContext, TargetResource};
use quatiara::spiffe::SpiffeId;
use quatiara::transport::{
    GatewayEndpoint, MtlsClientMaterials, TransportTimeouts, build_mtls_client_config,
    connect_mtls_channel,
};
use quatiara::v0::{
    EdacEccHealth, NvmeHealth, TelemetryExportDescriptor, TelemetryFormat, ThermalZoneReading,
};
use rustix::fs::{Mode, OFlags, open};
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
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
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::bundle::truncate_utf8;
use crate::hardware::{NvmeProbe, collect_hardware_health};
use crate::procfs::{list_processes, read_cgroup_stats};
use crate::service::MaiandConfig;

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

const MAX_METRIC_LABEL_BYTES: usize = 256;
const MAX_POLICY_BUNDLE_BYTES: u64 = 512 * 1024;
const MAX_PEM_BYTES: u64 = 1024 * 1024;
const MAX_OPENMETRICS_HANDSHAKES: usize = 32;
const MAX_OPENMETRICS_CONNECTIONS: usize = 64;
const OPENMETRICS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const OPENMETRICS_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const OPENMETRICS_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024;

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

fn push_bounded_line(out: &mut String, line: &str) -> bool {
    const EOF_LEN: usize = 6; // "# EOF\n"
    let budget = MAX_OPENMETRICS_PAYLOAD_BYTES.saturating_sub(EOF_LEN);
    if out.len().saturating_add(line.len()) > budget {
        return false;
    }
    out.push_str(line);
    true
}

/// Encodes `snapshot` into an OpenMetrics 1.0 text exposition bounded by
/// `MAX_OPENMETRICS_PAYLOAD_BYTES` and terminated by `# EOF\n`.
#[must_use]
pub fn encode_openmetrics(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    let node_lbl = escape_om_label(&snapshot.node_id);
    let td_lbl = escape_om_label(&snapshot.trust_domain);
    let cotes: &[CotisMetrics] = &snapshot.cotes[..snapshot.cotes.len().min(MAX_METRICS_COTES)];
    let nvme_devices: &[NvmeHealth] =
        &snapshot.nvme_devices[..snapshot.nvme_devices.len().min(MAX_METRICS_NVME_DEVICES)];
    let edac_controllers: &[EdacEccHealth] = &snapshot.edac_controllers[..snapshot
        .edac_controllers
        .len()
        .min(MAX_METRICS_EDAC_CONTROLLERS)];
    let thermal_zones: &[ThermalZoneReading] =
        &snapshot.thermal_zones[..snapshot.thermal_zones.len().min(MAX_METRICS_THERMAL_ZONES)];

    let mut line = String::new();
    let _ = writeln!(
        line,
        "# HELP ibitus_node_uptime_seconds Uptime of maiand observability daemon in seconds.\n# TYPE ibitus_node_uptime_seconds gauge\nibitus_node_uptime_seconds{{node_id=\"{node_lbl}\",trust_domain=\"{td_lbl}\"}} {:.3}",
        snapshot.uptime_seconds
    );
    let _ = push_bounded_line(&mut out, &line);

    line.clear();
    let _ = writeln!(
        line,
        "# HELP ibitus_pstore_crashes_archived Archived redacted kernel pstore crash entries.\n# TYPE ibitus_pstore_crashes_archived gauge\nibitus_pstore_crashes_archived{{node_id=\"{node_lbl}\"}} {}",
        snapshot.pstore_crash_count
    );
    let _ = push_bounded_line(&mut out, &line);

    let mut full = true;
    if !cotes.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_cotis_processes Running process count per Cotis.\n# TYPE ibitus_cotis_processes gauge\n",
        );
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_processes{{cotis_id=\"{lbl}\"}} {}",
                c.process_count
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_rss_bytes Summed resident memory (RSS) in bytes per Cotis.\n# TYPE ibitus_cotis_rss_bytes gauge\n",
            );
        }
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_rss_bytes{{cotis_id=\"{lbl}\"}} {}",
                c.rss_bytes
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_open_fds Summed open file descriptors per Cotis.\n# TYPE ibitus_cotis_open_fds gauge\n",
            );
        }
        for c in cotes {
            if !full {
                break;
            }
            let lbl = escape_om_label(&c.cotis_id);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_cotis_open_fds{{cotis_id=\"{lbl}\"}} {}",
                c.open_fds
            );
            full = push_bounded_line(&mut out, &line);
        }

        let cgroup_cotes: Vec<&CotisMetrics> = cotes
            .iter()
            .filter(|c| c.memory_current_bytes.is_some())
            .collect();
        if !cgroup_cotes.is_empty() && full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_cotis_memory_current_bytes Cgroup v2 memory.current in bytes.\n# TYPE ibitus_cotis_memory_current_bytes gauge\n",
            );
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(mem) = c.memory_current_bytes {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_memory_current_bytes{{cotis_id=\"{lbl}\"}} {mem}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_cpu_usage_seconds Cgroup v2 cumulative CPU time in seconds.\n# TYPE ibitus_cotis_cpu_usage_seconds counter\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(us) = c.cpu_usage_micros {
                    let lbl = escape_om_label(&c.cotis_id);
                    let secs = (us as f64) / 1_000_000.0;
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_cpu_usage_seconds_total{{cotis_id=\"{lbl}\"}} {secs:.6}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_pids_current Cgroup v2 active PIDs per Cotis.\n# TYPE ibitus_cotis_pids_current gauge\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(pids) = c.pids_current {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_pids_current{{cotis_id=\"{lbl}\"}} {pids}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }

            if full {
                full &= push_bounded_line(
                    &mut out,
                    "# HELP ibitus_cotis_oom_kills Cgroup v2 cumulative OOM kill count.\n# TYPE ibitus_cotis_oom_kills counter\n",
                );
            }
            for c in &cgroup_cotes {
                if !full {
                    break;
                }
                if let Some(oom) = c.oom_kills {
                    let lbl = escape_om_label(&c.cotis_id);
                    line.clear();
                    let _ = writeln!(
                        line,
                        "ibitus_cotis_oom_kills_total{{cotis_id=\"{lbl}\"}} {oom}"
                    );
                    full = push_bounded_line(&mut out, &line);
                }
            }
        }
    }

    if !nvme_devices.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_nvme_temperature_celsius NVMe controller composite temperature in Celsius.\n# TYPE ibitus_nvme_temperature_celsius gauge\n",
        );
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_temperature_celsius{{device=\"{lbl}\"}} {}",
                d.temperature_celsius
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_percentage_used NVMe SMART percentage used.\n# TYPE ibitus_nvme_percentage_used gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_percentage_used{{device=\"{lbl}\"}} {}",
                d.percentage_used
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_available_spare_percent NVMe SMART available spare percentage.\n# TYPE ibitus_nvme_available_spare_percent gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_available_spare_percent{{device=\"{lbl}\"}} {}",
                d.available_spare_percent
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_media_errors NVMe cumulative media/data integrity errors.\n# TYPE ibitus_nvme_media_errors counter\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_media_errors_total{{device=\"{lbl}\"}} {}",
                d.media_errors
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_nvme_critical_warning NVMe critical health warning flag (1=active).\n# TYPE ibitus_nvme_critical_warning gauge\n",
            );
        }
        for d in nvme_devices {
            if !full {
                break;
            }
            let lbl = escape_om_label(&d.device_path);
            let val = u8::from(d.critical_warning);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_nvme_critical_warning{{device=\"{lbl}\"}} {val}"
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    if !edac_controllers.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_edac_corrected_errors EDAC corrected ECC memory errors.\n# TYPE ibitus_edac_corrected_errors counter\n",
        );
        for mc in edac_controllers {
            if !full {
                break;
            }
            let lbl = escape_om_label(&mc.controller_name);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_edac_corrected_errors_total{{controller=\"{lbl}\"}} {}",
                mc.corrected_errors
            );
            full = push_bounded_line(&mut out, &line);
        }

        if full {
            full &= push_bounded_line(
                &mut out,
                "# HELP ibitus_edac_uncorrected_errors EDAC uncorrected ECC memory errors.\n# TYPE ibitus_edac_uncorrected_errors counter\n",
            );
        }
        for mc in edac_controllers {
            if !full {
                break;
            }
            let lbl = escape_om_label(&mc.controller_name);
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_edac_uncorrected_errors_total{{controller=\"{lbl}\"}} {}",
                mc.uncorrected_errors
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    if !thermal_zones.is_empty() && full {
        full &= push_bounded_line(
            &mut out,
            "# HELP ibitus_thermal_zone_temperature_celsius Thermal zone temperature in Celsius.\n# TYPE ibitus_thermal_zone_temperature_celsius gauge\n",
        );
        for z in thermal_zones {
            if !full {
                break;
            }
            let lbl = escape_om_label(&z.zone_name);
            let deg_c = f64::from(z.temperature_millicelsius) / 1000.0;
            line.clear();
            let _ = writeln!(
                line,
                "ibitus_thermal_zone_temperature_celsius{{zone=\"{lbl}\"}} {deg_c:.3}"
            );
            full = push_bounded_line(&mut out, &line);
        }
    }

    out.push_str("# EOF\n");
    out
}

fn escape_om_label(raw: &str) -> String {
    let clipped = truncate_utf8(raw, MAX_METRIC_LABEL_BYTES);
    let mut out = String::with_capacity(clipped.len());
    for ch in clipped.chars() {
        let escaped = match ch {
            '\\' => "\\\\",
            '"' => "\\\"",
            '\n' => "\\n",
            c if c.is_control() => " ",
            c => {
                if out.len().saturating_add(c.len_utf8()) > MAX_METRIC_LABEL_BYTES {
                    break;
                }
                out.push(c);
                continue;
            }
        };
        if out.len().saturating_add(escaped.len()) > MAX_METRIC_LABEL_BYTES {
            break;
        }
        out.push_str(escaped);
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust OTLP/gRPC (`opentelemetry.proto.collector.metrics.v1`) prost AST
// ---------------------------------------------------------------------------

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsServiceRequest {
    /// Resource-scoped metric batches.
    #[prost(message, repeated, tag = "1")]
    pub resource_metrics: Vec<ResourceMetrics>,
}

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsServiceResponse {
    /// Optional partial rejection summary.
    #[prost(message, optional, tag = "1")]
    pub partial_success: Option<ExportMetricsPartialSuccess>,
}

/// `opentelemetry.proto.collector.metrics.v1.ExportMetricsPartialSuccess`.
#[derive(Clone, PartialEq, Message)]
pub struct ExportMetricsPartialSuccess {
    /// Count of rejected metric data points.
    #[prost(int64, tag = "1")]
    pub rejected_data_points: i64,
    /// Diagnostic error message.
    #[prost(string, tag = "2")]
    pub error_message: String,
}

/// `opentelemetry.proto.metrics.v1.ResourceMetrics`.
#[derive(Clone, PartialEq, Message)]
pub struct ResourceMetrics {
    /// Resource attributes identifying the node.
    #[prost(message, optional, tag = "1")]
    pub resource: Option<OtlpResource>,
    /// Instrumentation-scope metric groups.
    #[prost(message, repeated, tag = "2")]
    pub scope_metrics: Vec<ScopeMetrics>,
    /// Optional OpenTelemetry schema URL.
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

/// `opentelemetry.proto.resource.v1.Resource`.
#[derive(Clone, PartialEq, Message)]
pub struct OtlpResource {
    /// Key-value resource attributes.
    #[prost(message, repeated, tag = "1")]
    pub attributes: Vec<KeyValue>,
}

/// `opentelemetry.proto.metrics.v1.ScopeMetrics`.
#[derive(Clone, PartialEq, Message)]
pub struct ScopeMetrics {
    /// Emitting instrumentation scope (`maiand`).
    #[prost(message, optional, tag = "1")]
    pub scope: Option<InstrumentationScope>,
    /// Emitted metric definitions and data points.
    #[prost(message, repeated, tag = "2")]
    pub metrics: Vec<OtlpMetric>,
    /// Optional schema URL.
    #[prost(string, tag = "3")]
    pub schema_url: String,
}

/// `opentelemetry.proto.common.v1.InstrumentationScope`.
#[derive(Clone, PartialEq, Message)]
pub struct InstrumentationScope {
    /// Scope name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Scope version.
    #[prost(string, tag = "2")]
    pub version: String,
}

/// `opentelemetry.proto.metrics.v1.Metric`.
#[derive(Clone, PartialEq, Message)]
pub struct OtlpMetric {
    /// Metric name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Human-readable description.
    #[prost(string, tag = "2")]
    pub description: String,
    /// UCUM unit string.
    #[prost(string, tag = "3")]
    pub unit: String,
    /// Metric payload (`Gauge` or `Sum`).
    #[prost(oneof = "metric_data::Data", tags = "5, 7")]
    pub data: Option<metric_data::Data>,
}

/// Nested `oneof` types for [`OtlpMetric::data`].
pub mod metric_data {
    /// Metric payload kind.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Data {
        /// Instantaneous gauge series.
        #[prost(message, tag = "5")]
        Gauge(super::Gauge),
        /// Monotonic or non-monotonic sum series.
        #[prost(message, tag = "7")]
        Sum(super::Sum),
    }
}

/// `opentelemetry.proto.metrics.v1.Gauge`.
#[derive(Clone, PartialEq, Message)]
pub struct Gauge {
    /// Data points in the gauge series.
    #[prost(message, repeated, tag = "1")]
    pub data_points: Vec<NumberDataPoint>,
}

/// `opentelemetry.proto.metrics.v1.Sum`.
#[derive(Clone, PartialEq, Message)]
pub struct Sum {
    /// Data points in the sum series.
    #[prost(message, repeated, tag = "1")]
    pub data_points: Vec<NumberDataPoint>,
    /// Aggregation temporality (`2` = cumulative).
    #[prost(int32, tag = "2")]
    pub aggregation_temporality: i32,
    /// True when the sum is monotonically non-decreasing.
    #[prost(bool, tag = "3")]
    pub is_monotonic: bool,
}

/// `opentelemetry.proto.metrics.v1.NumberDataPoint`.
#[derive(Clone, PartialEq, Message)]
pub struct NumberDataPoint {
    /// Series attributes.
    #[prost(message, repeated, tag = "7")]
    pub attributes: Vec<KeyValue>,
    /// Optional start timestamp in nanoseconds.
    #[prost(fixed64, tag = "2")]
    pub start_time_unix_nano: u64,
    /// Sample timestamp in nanoseconds.
    #[prost(fixed64, tag = "3")]
    pub time_unix_nano: u64,
    /// Numeric sample value.
    #[prost(oneof = "number_value::Value", tags = "4, 6")]
    pub value: Option<number_value::Value>,
}

/// Nested `oneof` types for [`NumberDataPoint::value`].
pub mod number_value {
    /// Numeric sample value (`double` or `sfixed64`).
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        /// Floating-point sample.
        #[prost(double, tag = "4")]
        AsDouble(f64),
        /// Signed 64-bit integer sample.
        #[prost(sfixed64, tag = "6")]
        AsInt(i64),
    }
}

/// `opentelemetry.proto.common.v1.KeyValue`.
#[derive(Clone, PartialEq, Message)]
pub struct KeyValue {
    /// Attribute key.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Attribute value.
    #[prost(message, optional, tag = "2")]
    pub value: Option<AnyValue>,
}

/// `opentelemetry.proto.common.v1.AnyValue`.
#[derive(Clone, PartialEq, Message)]
pub struct AnyValue {
    /// Typed attribute value.
    #[prost(oneof = "any_value::Value", tags = "1")]
    pub value: Option<any_value::Value>,
}

/// Nested `oneof` types for [`AnyValue::value`].
pub mod any_value {
    /// Attribute value variants.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Value {
        /// UTF-8 string value.
        #[prost(string, tag = "1")]
        StringValue(String),
    }
}

fn str_kv(key: &str, val: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(truncate_utf8(
                val,
                MAX_METRIC_LABEL_BYTES,
            ))),
        }),
    }
}

fn gauge_metric(
    name: &str,
    description: &str,
    unit: &str,
    points: Vec<NumberDataPoint>,
) -> OtlpMetric {
    OtlpMetric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric_data::Data::Gauge(Gauge {
            data_points: points,
        })),
    }
}

fn sum_metric(
    name: &str,
    description: &str,
    unit: &str,
    points: Vec<NumberDataPoint>,
) -> OtlpMetric {
    OtlpMetric {
        name: name.to_owned(),
        description: description.to_owned(),
        unit: unit.to_owned(),
        data: Some(metric_data::Data::Sum(Sum {
            data_points: points,
            aggregation_temporality: 2, // CUMULATIVE
            is_monotonic: true,
        })),
    }
}

fn dp_double(time_ns: u64, attrs: Vec<KeyValue>, val: f64) -> NumberDataPoint {
    NumberDataPoint {
        attributes: attrs,
        start_time_unix_nano: 0,
        time_unix_nano: time_ns,
        value: Some(number_value::Value::AsDouble(val)),
    }
}

fn dp_int(time_ns: u64, attrs: Vec<KeyValue>, val: u64) -> NumberDataPoint {
    NumberDataPoint {
        attributes: attrs,
        start_time_unix_nano: 0,
        time_unix_nano: time_ns,
        value: Some(number_value::Value::AsInt(
            i64::try_from(val).unwrap_or(i64::MAX),
        )),
    }
}

/// Encodes `snapshot` into an OTLP [`ExportMetricsServiceRequest`] with bounded cardinality.
#[must_use]
pub fn encode_otlp_request(snapshot: &MetricsSnapshot) -> ExportMetricsServiceRequest {
    let time_ns = snapshot.sampled_unix_ms.saturating_mul(1_000_000);
    let mut metrics = Vec::new();
    let cotes: &[CotisMetrics] = &snapshot.cotes[..snapshot.cotes.len().min(MAX_METRICS_COTES)];
    let nvme_devices: &[NvmeHealth] =
        &snapshot.nvme_devices[..snapshot.nvme_devices.len().min(MAX_METRICS_NVME_DEVICES)];
    let edac_controllers: &[EdacEccHealth] = &snapshot.edac_controllers[..snapshot
        .edac_controllers
        .len()
        .min(MAX_METRICS_EDAC_CONTROLLERS)];
    let thermal_zones: &[ThermalZoneReading] =
        &snapshot.thermal_zones[..snapshot.thermal_zones.len().min(MAX_METRICS_THERMAL_ZONES)];

    metrics.push(gauge_metric(
        "ibitus.node.uptime",
        "Uptime of maiand observability daemon in seconds",
        "s",
        vec![dp_double(time_ns, Vec::new(), snapshot.uptime_seconds)],
    ));
    metrics.push(gauge_metric(
        "ibitus.pstore.crashes_archived",
        "Archived redacted kernel pstore crash entries",
        "1",
        vec![dp_int(time_ns, Vec::new(), snapshot.pstore_crash_count)],
    ));

    if !cotes.is_empty() {
        let mut proc_pts = Vec::with_capacity(cotes.len());
        let mut rss_pts = Vec::with_capacity(cotes.len());
        let mut fd_pts = Vec::with_capacity(cotes.len());
        let mut mem_pts = Vec::new();
        let mut cpu_pts = Vec::new();
        let mut pids_pts = Vec::new();
        let mut oom_pts = Vec::new();

        for c in cotes {
            let attrs = vec![str_kv("cotis.id", &c.cotis_id)];
            proc_pts.push(dp_int(time_ns, attrs.clone(), c.process_count));
            rss_pts.push(dp_int(time_ns, attrs.clone(), c.rss_bytes));
            fd_pts.push(dp_int(time_ns, attrs.clone(), c.open_fds));
            if let Some(m) = c.memory_current_bytes {
                mem_pts.push(dp_int(time_ns, attrs.clone(), m));
            }
            if let Some(us) = c.cpu_usage_micros {
                cpu_pts.push(dp_double(time_ns, attrs.clone(), (us as f64) / 1_000_000.0));
            }
            if let Some(p) = c.pids_current {
                pids_pts.push(dp_int(time_ns, attrs.clone(), u64::from(p)));
            }
            if let Some(oom) = c.oom_kills {
                oom_pts.push(dp_int(time_ns, attrs, oom));
            }
        }

        metrics.push(gauge_metric(
            "ibitus.cotis.processes",
            "Running process count per Cotis",
            "1",
            proc_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.cotis.rss",
            "Summed resident memory (RSS) per Cotis",
            "By",
            rss_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.cotis.open_fds",
            "Summed open file descriptors per Cotis",
            "1",
            fd_pts,
        ));
        if !mem_pts.is_empty() {
            metrics.push(gauge_metric(
                "ibitus.cotis.memory.current",
                "Cgroup v2 memory.current",
                "By",
                mem_pts,
            ));
        }
        if !cpu_pts.is_empty() {
            metrics.push(sum_metric(
                "ibitus.cotis.cpu.usage",
                "Cgroup v2 cumulative CPU time",
                "s",
                cpu_pts,
            ));
        }
        if !pids_pts.is_empty() {
            metrics.push(gauge_metric(
                "ibitus.cotis.pids.current",
                "Cgroup v2 active PIDs",
                "1",
                pids_pts,
            ));
        }
        if !oom_pts.is_empty() {
            metrics.push(sum_metric(
                "ibitus.cotis.oom_kills",
                "Cgroup v2 cumulative OOM kill count",
                "1",
                oom_pts,
            ));
        }
    }

    if !nvme_devices.is_empty() {
        let mut temp_pts = Vec::with_capacity(nvme_devices.len());
        let mut used_pts = Vec::with_capacity(nvme_devices.len());
        let mut spare_pts = Vec::with_capacity(nvme_devices.len());
        let mut err_pts = Vec::with_capacity(nvme_devices.len());
        let mut warn_pts = Vec::with_capacity(nvme_devices.len());

        for d in nvme_devices {
            let attrs = vec![str_kv("device.path", &d.device_path)];
            temp_pts.push(dp_double(
                time_ns,
                attrs.clone(),
                f64::from(d.temperature_celsius),
            ));
            used_pts.push(dp_int(time_ns, attrs.clone(), u64::from(d.percentage_used)));
            spare_pts.push(dp_int(time_ns, attrs.clone(), d.available_spare_percent));
            err_pts.push(dp_int(time_ns, attrs.clone(), d.media_errors));
            warn_pts.push(dp_int(time_ns, attrs, u64::from(d.critical_warning)));
        }

        metrics.push(gauge_metric(
            "ibitus.nvme.temperature",
            "NVMe controller temperature",
            "Cel",
            temp_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.percentage_used",
            "NVMe SMART percentage used",
            "%",
            used_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.available_spare",
            "NVMe SMART available spare percentage",
            "%",
            spare_pts,
        ));
        metrics.push(sum_metric(
            "ibitus.nvme.media_errors",
            "NVMe cumulative media errors",
            "1",
            err_pts,
        ));
        metrics.push(gauge_metric(
            "ibitus.nvme.critical_warning",
            "NVMe critical warning flag",
            "1",
            warn_pts,
        ));
    }

    if !edac_controllers.is_empty() {
        let mut ce_pts = Vec::with_capacity(edac_controllers.len());
        let mut ue_pts = Vec::with_capacity(edac_controllers.len());
        for mc in edac_controllers {
            let attrs = vec![str_kv("edac.controller", &mc.controller_name)];
            ce_pts.push(dp_int(time_ns, attrs.clone(), mc.corrected_errors));
            ue_pts.push(dp_int(time_ns, attrs, mc.uncorrected_errors));
        }
        metrics.push(sum_metric(
            "ibitus.edac.corrected_errors",
            "EDAC corrected ECC errors",
            "1",
            ce_pts,
        ));
        metrics.push(sum_metric(
            "ibitus.edac.uncorrected_errors",
            "EDAC uncorrected ECC errors",
            "1",
            ue_pts,
        ));
    }

    if !thermal_zones.is_empty() {
        let mut tz_pts = Vec::with_capacity(thermal_zones.len());
        for z in thermal_zones {
            tz_pts.push(dp_double(
                time_ns,
                vec![str_kv("thermal.zone", &z.zone_name)],
                f64::from(z.temperature_millicelsius) / 1000.0,
            ));
        }
        metrics.push(gauge_metric(
            "ibitus.thermal.temperature",
            "Thermal zone temperature",
            "Cel",
            tz_pts,
        ));
    }

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(OtlpResource {
                attributes: vec![
                    str_kv("service.name", "maiand"),
                    str_kv("host.name", &snapshot.node_id),
                    str_kv("ibitus.trust_domain", &snapshot.trust_domain),
                ],
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: "ibitus.maiand".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                }),
                metrics,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// Encodes `snapshot` into OTLP protobuf wire bytes (`application/x-protobuf`) bounded by
/// `MAX_OTLP_PAYLOAD_BYTES`.
#[must_use]
pub fn encode_otlp_bytes(snapshot: &MetricsSnapshot) -> Vec<u8> {
    let mut req = encode_otlp_request(snapshot);
    while req.encoded_len() > MAX_OTLP_PAYLOAD_BYTES {
        let Some(scope) = req
            .resource_metrics
            .first_mut()
            .and_then(|rm| rm.scope_metrics.first_mut())
        else {
            break;
        };
        if scope.metrics.len() <= 2 {
            break;
        }
        scope.metrics.pop();
    }
    req.encode_to_vec()
}

// ---------------------------------------------------------------------------
// Authenticated OpenMetrics HTTPS scrape listener (PQ-TLS 1.3 mTLS + Cedar)
// ---------------------------------------------------------------------------

/// Handle controlling a background OpenMetrics PQ-TLS 1.3 mTLS HTTPS scrape listener.
#[derive(Debug)]
pub struct OpenMetricsServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<()>,
}

impl OpenMetricsServerHandle {
    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals graceful shutdown and waits for the scrape listener task to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.join_handle.await;
    }
}

/// Starts the OpenMetrics `/metrics` HTTPS listener enforcing mandatory PQ-TLS 1.3 mTLS,
/// single `spiffe://` SAN validation, and Cedar `Action::InspectRead` authorization.
pub fn spawn_openmetrics_https_server<F>(
    listener: TcpListener,
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
    shutdown: F,
) -> Result<OpenMetricsServerHandle, MetricsError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let addr = listener.local_addr()?;
    let ca_path = cfg
        .telemetry
        .tls_ca_cert
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-ca-cert".to_owned()))?;
    let cert_path = cfg
        .telemetry
        .tls_cert
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-cert".to_owned()))?;
    let key_path = cfg
        .telemetry
        .tls_key
        .as_deref()
        .ok_or_else(|| MetricsError::Tls("openmetrics requires --tls-key".to_owned()))?;

    let ca_pem = read_bounded_pem(ca_path, "CA cert")?;
    let cert_pem = read_bounded_pem(cert_path, "server cert")?;
    let key_pem = Zeroizing::new(read_bounded_pem(key_path, "server key")?);

    let tls_cfg = build_pq_mtls_server_config(&ca_pem, &cert_pem, &key_pem)?;
    let baseline = Arc::new(
        PolicyEvaluator::for_trust_domain(&cfg.trust_domain)
            .map_err(|e| MetricsError::Policy(e.to_string()))?,
    );
    let policy_bundle_path = cfg
        .policy_bundle_path
        .clone()
        .unwrap_or_else(|| cfg.state_dir.join("oquenad/policy-bundle.json"));
    let policy = Arc::new(DynamicPolicyCache {
        baseline,
        bundle_path: policy_bundle_path,
        cached: Mutex::new(None),
    });

    let acceptor = TlsAcceptor::from(tls_cfg);
    let handshake_sem = Arc::new(Semaphore::new(MAX_OPENMETRICS_HANDSHAKES));
    let active_sem = Arc::new(Semaphore::new(MAX_OPENMETRICS_CONNECTIONS));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let ctx = Arc::new(OpenMetricsConnCtx {
        acceptor,
        policy,
        cfg,
        started_at,
        nvme_probe,
    });

    let join_handle = tokio::spawn(async move {
        tokio::pin!(shutdown);
        tokio::pin!(shutdown_rx);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _peer)) => {
                            let Ok(conn_permit) = Arc::clone(&active_sem).try_acquire_owned() else {
                                continue;
                            };
                            let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                                continue;
                            };
                            let ctx = Arc::clone(&ctx);
                            tokio::spawn(async move {
                                handle_openmetrics_conn(stream, ctx, hs_permit, conn_permit).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "OpenMetrics HTTPS accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(OpenMetricsServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        join_handle,
    })
}

#[derive(Deserialize)]
struct PersistedDynamicPolicy {
    policy_cedar: String,
    #[serde(default)]
    expires_unix_ms: u64,
}

type PolicyFileSig = (u64, u64, u64, i64, i64);

struct CachedPolicyBundle {
    sig: PolicyFileSig,
    expires_unix_ms: u64,
    evaluator: Arc<PolicyEvaluator>,
}

struct DynamicPolicyCache {
    baseline: Arc<PolicyEvaluator>,
    bundle_path: PathBuf,
    cached: Mutex<Option<CachedPolicyBundle>>,
}

impl DynamicPolicyCache {
    fn active_evaluator(&self) -> Result<Arc<PolicyEvaluator>, MetricsError> {
        let fd = match open(
            &self.bundle_path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(err) if err == rustix::io::Errno::NOENT => {
                let mut guard = match self.cached.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                *guard = None;
                return Ok(Arc::clone(&self.baseline));
            }
            Err(err) => {
                return Err(MetricsError::Policy(format!(
                    "open dynamic policy bundle '{}': {err}",
                    self.bundle_path.display()
                )));
            }
        };

        let file = std::fs::File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| MetricsError::Policy(format!("stat dynamic policy bundle: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' is not a regular file",
                self.bundle_path.display()
            )));
        }
        if meta.len() > MAX_POLICY_BUNDLE_BYTES {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' exceeds {MAX_POLICY_BUNDLE_BYTES} bytes",
                self.bundle_path.display()
            )));
        }
        let sig: PolicyFileSig = (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        );
        let now_ms = now_unix_ms();

        {
            let guard = match self.cached.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(entry) = guard.as_ref()
                && entry.sig == sig
            {
                if entry.expires_unix_ms != 0 && now_ms >= entry.expires_unix_ms {
                    return Ok(Arc::clone(&self.baseline));
                }
                return Ok(Arc::clone(&entry.evaluator));
            }
        }

        let mut buf = Vec::new();
        file.take(MAX_POLICY_BUNDLE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| MetricsError::Policy(format!("read dynamic policy bundle: {e}")))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_POLICY_BUNDLE_BYTES {
            return Err(MetricsError::Policy(format!(
                "dynamic policy bundle '{}' exceeds {MAX_POLICY_BUNDLE_BYTES} bytes",
                self.bundle_path.display()
            )));
        }
        let doc: PersistedDynamicPolicy = serde_json::from_slice(&buf)
            .map_err(|e| MetricsError::Policy(format!("parse dynamic policy bundle: {e}")))?;

        let eval = if doc.expires_unix_ms != 0 && now_ms >= doc.expires_unix_ms {
            Arc::clone(&self.baseline)
        } else {
            Arc::new(
                self.baseline
                    .with_additional_policies(&doc.policy_cedar)
                    .map_err(|e| MetricsError::Policy(e.to_string()))?,
            )
        };
        let mut guard = match self.cached.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(CachedPolicyBundle {
            sig,
            expires_unix_ms: doc.expires_unix_ms,
            evaluator: Arc::clone(&eval),
        });
        Ok(eval)
    }
}

struct OpenMetricsConnCtx {
    acceptor: TlsAcceptor,
    policy: Arc<DynamicPolicyCache>,
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
}

async fn handle_openmetrics_conn(
    stream: tokio::net::TcpStream,
    ctx: Arc<OpenMetricsConnCtx>,
    hs_permit: OwnedSemaphorePermit,
    _conn_permit: OwnedSemaphorePermit,
) {
    let tls_res =
        tokio::time::timeout(OPENMETRICS_HANDSHAKE_TIMEOUT, ctx.acceptor.accept(stream)).await;
    drop(hs_permit);
    let Ok(Ok(mut tls_stream)) = tls_res else {
        return;
    };

    let peer_spiffe = match tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|leaf| extract_single_spiffe_id(leaf.as_ref()))
    {
        Some(Ok(id)) => id,
        _ => return,
    };

    let target = TargetResource::node(&ctx.cfg.node_id, &ctx.cfg.trust_domain);
    let authorized = if peer_spiffe.trust_domain() == ctx.cfg.trust_domain {
        let policy = Arc::clone(&ctx.policy);
        let peer_for_eval = peer_spiffe.clone();
        let target_for_eval = target.clone();
        match tokio::task::spawn_blocking(move || -> Result<bool, MetricsError> {
            let evaluator = policy.active_evaluator()?;
            let inspect_ok = evaluator
                .authorize_spiffe_principal(
                    &peer_for_eval,
                    Action::InspectRead,
                    &target_for_eval,
                    RequestContext::none(),
                )
                .is_ok_and(|d| d.allowed);
            let hw_ok = evaluator
                .authorize_spiffe_principal(
                    &peer_for_eval,
                    Action::HardwareRead,
                    &target_for_eval,
                    RequestContext::none(),
                )
                .is_ok_and(|d| d.allowed);
            Ok(inspect_ok && hw_ok)
        })
        .await
        {
            Ok(Ok(allowed)) => allowed,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "failing closed on OpenMetrics dynamic Cedar reload error");
                false
            }
            Err(err) => {
                tracing::warn!(error = %err, "failing closed on OpenMetrics Cedar task join error");
                false
            }
        }
    } else {
        false
    };

    let mut req_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let max_read = MAX_HTTP_REQUEST_BYTES.saturating_add(1);
    let read_res = tokio::time::timeout(OPENMETRICS_HTTP_READ_TIMEOUT, async {
        while req_buf.len() < max_read {
            let n = tls_stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let take_len = n.min(max_read.saturating_sub(req_buf.len()));
            req_buf.extend_from_slice(&chunk[..take_len]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;

    if !matches!(read_res, Ok(Ok(()))) || req_buf.is_empty() {
        return;
    }

    let header_end = req_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4));
    if req_buf.len() > MAX_HTTP_REQUEST_BYTES
        && header_end.is_none_or(|end| end > MAX_HTTP_REQUEST_BYTES)
    {
        let _ = write_http_response(
            &mut tls_stream,
            "431 Request Header Fields Too Large",
            "text/plain; charset=utf-8",
            b"request header fields too large\n",
        )
        .await;
        return;
    }
    let Some(end) = header_end else {
        let _ = write_http_response(
            &mut tls_stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"incomplete HTTP request\n",
        )
        .await;
        return;
    };

    if !authorized {
        let body = b"forbidden: Cedar InspectRead denied\n";
        let _ = write_http_response(
            &mut tls_stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            body,
        )
        .await;
        return;
    }

    let req_text = String::from_utf8_lossy(&req_buf[..end]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    if method != "GET" {
        let _ = write_http_response(
            &mut tls_stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
        )
        .await;
        return;
    }
    if path != "/metrics" {
        let _ = write_http_response(
            &mut tls_stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found\n",
        )
        .await;
        return;
    }

    let cfg_clone = Arc::clone(&ctx.cfg);
    let started_at = ctx.started_at;
    let probe_clone = ctx.nvme_probe.clone();
    let body = match tokio::task::spawn_blocking(move || {
        let snap = collect_metrics_snapshot(&cfg_clone, started_at, probe_clone.as_deref());
        encode_openmetrics(&snap)
    })
    .await
    {
        Ok(rendered) => rendered,
        Err(err) => {
            tracing::error!(error = %err, "OpenMetrics snapshot task failed");
            let _ = write_http_response(
                &mut tls_stream,
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                b"internal metrics collection error\n",
            )
            .await;
            return;
        }
    };

    let _ = write_http_response(
        &mut tls_stream,
        "200 OK",
        OPENMETRICS_CONTENT_TYPE,
        body.as_bytes(),
    )
    .await;
}

async fn write_http_response_with_timeout<IO: tokio::io::AsyncWrite + Unpin>(
    io: &mut IO,
    status: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(timeout, async {
        io.write_all(header.as_bytes()).await?;
        io.write_all(body).await?;
        io.flush().await?;
        io.shutdown().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP response write timed out",
        )
    })?
}

async fn write_http_response<IO: tokio::io::AsyncWrite + Unpin>(
    io: &mut IO,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_http_response_with_timeout(
        io,
        status,
        content_type,
        body,
        OPENMETRICS_HTTP_WRITE_TIMEOUT,
    )
    .await
}

fn build_pq_mtls_server_config(
    ca_pem: &[u8],
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
) -> Result<Arc<ServerConfig>, MetricsError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
    ];
    let provider = Arc::new(provider);

    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| MetricsError::Tls(format!("invalid CA PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(MetricsError::Tls(
            "CA PEM contains no certificates".to_owned(),
        ));
    }
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| MetricsError::Tls(e.to_string()))?;
    }
    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .build()
            .map_err(|e| MetricsError::Tls(e.to_string()))?;

    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MetricsError::Tls(format!("invalid server cert PEM: {e}")))?;
    let leaf = server_certs
        .first()
        .ok_or_else(|| MetricsError::Tls("server cert PEM is empty".to_owned()))?;
    validate_server_leaf_eku(leaf.as_ref())?;
    let key_der = PrivateKeyDer::from_pem_slice(server_key_pem)
        .map_err(|e| MetricsError::Tls(format!("invalid server key PEM: {e}")))?;
    let signing_key = any_supported_type(&key_der).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let certified = CertifiedKey::new(server_certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| MetricsError::Tls(format!("server cert/key mismatch: {e}")))?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| MetricsError::Tls(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certified.cert, key_der_reparse(server_key_pem)?)
        .map_err(|e| MetricsError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

fn key_der_reparse(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, MetricsError> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| MetricsError::Tls(format!("invalid server key PEM: {e}")))
}

fn validate_server_leaf_eku(cert_der: &[u8]) -> Result<(), MetricsError> {
    let (_, cert) =
        parse_x509_certificate(cert_der).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let eku = cert
        .extended_key_usage()
        .map_err(|e| MetricsError::Tls(e.to_string()))?
        .ok_or_else(|| MetricsError::Tls("server certificate missing ServerAuth EKU".to_owned()))?;
    if !eku.value.server_auth {
        return Err(MetricsError::Tls(
            "server certificate missing ServerAuth EKU".to_owned(),
        ));
    }
    Ok(())
}

fn extract_single_spiffe_id(cert_der: &[u8]) -> Result<SpiffeId, MetricsError> {
    let (_, cert) =
        parse_x509_certificate(cert_der).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let san = cert
        .subject_alternative_name()
        .map_err(|e| MetricsError::Tls(e.to_string()))?
        .ok_or_else(|| MetricsError::Tls("client cert missing SAN".to_owned()))?;
    let mut uris = san.value.general_names.iter().filter_map(|gn| match gn {
        GeneralName::URI(uri) => Some(*uri),
        _ => None,
    });
    let first = uris
        .next()
        .ok_or_else(|| MetricsError::Tls("client cert missing SPIFFE URI SAN".to_owned()))?;
    if uris.next().is_some() {
        return Err(MetricsError::Tls(
            "client cert contains multiple URI SAN entries".to_owned(),
        ));
    }
    if !first.starts_with("spiffe://") {
        return Err(MetricsError::Tls(
            "client cert URI SAN must use spiffe:// scheme".to_owned(),
        ));
    }
    SpiffeId::parse(first).map_err(|e| MetricsError::Tls(e.to_string()))
}

fn read_bounded_pem(path: &Path, label: &str) -> Result<Vec<u8>, MetricsError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| MetricsError::Tls(format!("open {label} '{}': {e}", path.display())))?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' is not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PEM_BYTES {
        return Err(MetricsError::Tls(format!(
            "{label} '{}' exceeds {MAX_PEM_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// OTLP/gRPC PQ-TLS 1.3 mTLS push client (`quatiara::transport::connect_mtls_channel`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ProstOtlpCodec<T, U>(PhantomData<(T, U)>);

#[derive(Debug, Clone, Default)]
struct ProstOtlpEncoder<T>(PhantomData<T>);

#[derive(Debug, Clone, Default)]
struct ProstOtlpDecoder<U>(PhantomData<U>);

impl<T, U> Codec for ProstOtlpCodec<T, U>
where
    T: Message + Send + 'static,
    U: Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = ProstOtlpEncoder<T>;
    type Decoder = ProstOtlpDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        ProstOtlpEncoder(PhantomData)
    }

    fn decoder(&mut self) -> Self::Decoder {
        ProstOtlpDecoder(PhantomData)
    }
}

impl<T: Message> Encoder for ProstOtlpEncoder<T> {
    type Item = T;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, buf: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(buf)
            .map_err(|e| Status::internal(format!("OTLP encode error: {e}")))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

impl<U: Message + Default> Decoder for ProstOtlpDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, buf: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        Message::decode(buf)
            .map(Some)
            .map_err(|e| Status::internal(format!("OTLP decode error: {e}")))
    }

    fn buffer_settings(&self) -> BufferSettings {
        BufferSettings::default()
    }
}

/// Pushes one [`ExportMetricsServiceRequest`] to an OTLP/gRPC collector over mandatory PQ-TLS 1.3
/// mTLS via [`quatiara::transport::connect_mtls_channel`].
pub async fn push_otlp_once(
    cfg: &MaiandConfig,
    started_at: Instant,
    nvme_probe: Option<&dyn NvmeProbe>,
    sni_override: Option<&str>,
) -> Result<ExportMetricsServiceResponse, MetricsError> {
    let raw_ep = cfg
        .telemetry
        .otlp_endpoint
        .as_deref()
        .ok_or_else(|| MetricsError::Otlp("OTLP endpoint is not configured".to_owned()))?;
    let endpoint = GatewayEndpoint::parse(raw_ep).map_err(|e| MetricsError::Otlp(e.to_string()))?;

    let ca_path = cfg
        .telemetry
        .tls_ca_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-ca-cert".to_owned()))?;
    let cert_path = cfg
        .telemetry
        .tls_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-cert".to_owned()))?;
    let key_path = cfg
        .telemetry
        .tls_key
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-key".to_owned()))?;

    let expected_spiffe_str = cfg
        .telemetry
        .otlp_expected_spiffe
        .clone()
        .unwrap_or_else(|| format!("spiffe://{}/system/otel-collector", cfg.trust_domain));
    let expected_spiffe =
        SpiffeId::parse(&expected_spiffe_str).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let client_tls = tokio::task::spawn_blocking(move || -> Result<_, MetricsError> {
        let materials = MtlsClientMaterials::from_pem_files(&ca_path, &cert_path, &key_path)
            .map_err(|e| MetricsError::Tls(e.to_string()))?;
        build_mtls_client_config(&materials, &expected_spiffe)
            .map_err(|e| MetricsError::Tls(e.to_string()))
    })
    .await
    .map_err(|e| MetricsError::Tls(format!("OTLP TLS task join error: {e}")))??;

    let channel = connect_mtls_channel(
        &endpoint,
        client_tls,
        sni_override,
        TransportTimeouts::default(),
    )
    .await
    .map_err(|e| MetricsError::Otlp(e.to_string()))?;

    let snap = collect_metrics_snapshot(cfg, started_at, nvme_probe);
    let req_msg = encode_otlp_request(&snap);

    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| MetricsError::Otlp(format!("OTLP channel not ready: {e}")))?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );
    let resp = grpc
        .unary(
            tonic::Request::new(req_msg),
            path,
            ProstOtlpCodec::<ExportMetricsServiceRequest, ExportMetricsServiceResponse>::default(),
        )
        .await
        .map_err(|e| MetricsError::Otlp(e.to_string()))?;
    Ok(resp.into_inner())
}

async fn push_otlp_once_arc(
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
    sni_override: Option<String>,
) -> Result<ExportMetricsServiceResponse, MetricsError> {
    let raw_ep = cfg
        .telemetry
        .otlp_endpoint
        .as_deref()
        .ok_or_else(|| MetricsError::Otlp("OTLP endpoint is not configured".to_owned()))?;
    let endpoint = GatewayEndpoint::parse(raw_ep).map_err(|e| MetricsError::Otlp(e.to_string()))?;

    let ca_path = cfg
        .telemetry
        .tls_ca_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-ca-cert".to_owned()))?;
    let cert_path = cfg
        .telemetry
        .tls_cert
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-cert".to_owned()))?;
    let key_path = cfg
        .telemetry
        .tls_key
        .clone()
        .ok_or_else(|| MetricsError::Tls("OTLP push requires --tls-key".to_owned()))?;

    let expected_spiffe_str = cfg
        .telemetry
        .otlp_expected_spiffe
        .clone()
        .unwrap_or_else(|| format!("spiffe://{}/system/otel-collector", cfg.trust_domain));
    let expected_spiffe =
        SpiffeId::parse(&expected_spiffe_str).map_err(|e| MetricsError::Tls(e.to_string()))?;
    let client_tls = tokio::task::spawn_blocking(move || -> Result<_, MetricsError> {
        let materials = MtlsClientMaterials::from_pem_files(&ca_path, &cert_path, &key_path)
            .map_err(|e| MetricsError::Tls(e.to_string()))?;
        build_mtls_client_config(&materials, &expected_spiffe)
            .map_err(|e| MetricsError::Tls(e.to_string()))
    })
    .await
    .map_err(|e| MetricsError::Tls(format!("OTLP TLS task join error: {e}")))??;

    let channel = connect_mtls_channel(
        &endpoint,
        client_tls,
        sni_override.as_deref(),
        TransportTimeouts::default(),
    )
    .await
    .map_err(|e| MetricsError::Otlp(e.to_string()))?;

    let req_msg = tokio::task::spawn_blocking(move || {
        let snap = collect_metrics_snapshot(&cfg, started_at, nvme_probe.as_deref());
        encode_otlp_request(&snap)
    })
    .await
    .map_err(|e| MetricsError::Otlp(format!("OTLP snapshot task join error: {e}")))?;

    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| MetricsError::Otlp(format!("OTLP channel not ready: {e}")))?;
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(
        "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
    );
    let resp = grpc
        .unary(
            tonic::Request::new(req_msg),
            path,
            ProstOtlpCodec::<ExportMetricsServiceRequest, ExportMetricsServiceResponse>::default(),
        )
        .await
        .map_err(|e| MetricsError::Otlp(e.to_string()))?;
    Ok(resp.into_inner())
}

/// Spawns a background periodic OTLP/gRPC PQ-TLS 1.3 mTLS push loop until `shutdown` resolves.
pub fn spawn_otlp_push_loop<F>(
    cfg: Arc<MaiandConfig>,
    started_at: Instant,
    nvme_probe: Option<Arc<dyn NvmeProbe>>,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let interval_secs = u64::from(cfg.telemetry.otlp_interval_seconds.max(1));
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = ticker.tick() => {
                    if let Err(err) = push_otlp_once_arc(Arc::clone(&cfg), started_at, nvme_probe.clone(), None).await {
                        tracing::warn!(error = %err, "OTLP metrics push failed");
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::ClientConfig;
    use tempfile::tempdir;
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    use super::*;

    struct TestPki {
        ca_key: KeyPair,
        ca_params: CertificateParams,
        ca_pem: Vec<u8>,
    }

    impl TestPki {
        fn new() -> Self {
            let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "Ibitus Test CA");
            ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            Self {
                ca_key,
                ca_params,
                ca_pem: ca_cert.pem().into_bytes(),
            }
        }

        fn issue_server(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
            params
                .subject_alt_names
                .push(SanType::DnsName("localhost".try_into().unwrap()));
            params
                .subject_alt_names
                .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            params
                .subject_alt_names
                .push(SanType::URI(spiffe_uri.try_into().unwrap()));
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        }

        fn issue_client(&self, spiffe_uri: &str) -> (Vec<u8>, Vec<u8>) {
            let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
            params
                .subject_alt_names
                .push(SanType::URI(spiffe_uri.try_into().unwrap()));
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        }
    }

    fn build_http_client_tls(
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
        require_pq: bool,
    ) -> Arc<ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if require_pq {
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
            ];
        } else {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        }
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem) {
            roots.add(c.unwrap()).unwrap();
        }
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .map(|c| c.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    #[test]
    fn encodes_valid_openmetrics_and_otlp_protobuf_payloads() {
        let snap = MetricsSnapshot {
            node_id: "node-01".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            sampled_unix_ms: 1_700_000_000_000,
            uptime_seconds: 12.5,
            cotes: vec![CotisMetrics {
                cotis_id: "app\"01\\x\ny".to_owned(),
                process_count: 2,
                rss_bytes: 4096,
                open_fds: 10,
                memory_current_bytes: Some(8192),
                cpu_usage_micros: Some(2_500_000),
                pids_current: Some(2),
                oom_kills: Some(1),
            }],
            nvme_devices: vec![NvmeHealth {
                device_path: "/dev/nvme0n1".to_owned(),
                percentage_used: 3,
                media_errors: 0,
                temperature_celsius: 40,
                available_spare_percent: 100,
                critical_warning: false,
            }],
            edac_controllers: vec![EdacEccHealth {
                controller_name: "mc0".to_owned(),
                corrected_errors: 2,
                uncorrected_errors: 0,
            }],
            thermal_zones: vec![ThermalZoneReading {
                zone_name: "cpu0".to_owned(),
                temperature_millicelsius: 55_000,
                critical_trip_millicelsius: 100_000,
            }],
            pstore_crash_count: 1,
        };

        let om = encode_openmetrics(&snap);
        assert!(om.ends_with("# EOF\n"));
        assert!(om.contains("ibitus_node_uptime_seconds{node_id=\"node-01\",trust_domain=\"ibitus.internal\"} 12.500"));
        assert!(om.contains("app\\\"01\\\\x\\ny"));
        assert!(om.contains("ibitus_cotis_cpu_usage_seconds_total"));
        assert!(om.contains("ibitus_nvme_temperature_celsius{device=\"/dev/nvme0n1\"} 40"));
        assert!(om.contains("ibitus_edac_corrected_errors_total{controller=\"mc0\"} 2"));
        assert!(om.contains("ibitus_thermal_zone_temperature_celsius{zone=\"cpu0\"} 55.000"));
        assert!(om.contains("ibitus_pstore_crashes_archived{node_id=\"node-01\"} 1"));

        let bytes = encode_otlp_bytes(&snap);
        let decoded = ExportMetricsServiceRequest::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded.resource_metrics.len(), 1);
        let scope_metrics = &decoded.resource_metrics[0].scope_metrics[0];
        assert!(
            scope_metrics
                .metrics
                .iter()
                .any(|m| m.name == "ibitus.node.uptime")
        );
        assert!(
            scope_metrics
                .metrics
                .iter()
                .any(|m| m.name == "ibitus.nvme.temperature")
        );
    }

    #[tokio::test]
    async fn openmetrics_https_requires_pq_mtls_and_enforces_cedar_inspect_read() {
        let dir = tempdir().unwrap();
        let pki = TestPki::new();
        let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
        let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/alice");
        let (foreign_cert, foreign_key) =
            pki.issue_client("spiffe://evil.example/role/operator/bob");

        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("srv.pem");
        let key_path = dir.path().join("srv.key");
        fs::write(&ca_path, &pki.ca_pem).unwrap();
        fs::write(&cert_path, &srv_cert).unwrap();
        fs::write(&key_path, &srv_key).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let cfg = Arc::new(MaiandConfig {
            proc_root: dir.path().join("proc"),
            cgroup_root: dir.path().join("cg"),
            sys_root: dir.path().join("sys"),
            state_dir: dir.path().join("state"),
            telemetry: TelemetryExportConfig {
                openmetrics_listen: Some(addr),
                tls_ca_cert: Some(ca_path),
                tls_cert: Some(cert_path),
                tls_key: Some(key_path),
                ..TelemetryExportConfig::default()
            },
            ..MaiandConfig::default()
        });

        let handle = spawn_openmetrics_https_server(
            listener,
            cfg,
            Instant::now(),
            None,
            std::future::pending(),
        )
        .unwrap();

        // 1. Classical-only client (non-PQ X25519) must fail handshake.
        let non_pq_tls = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, false);
        let non_pq_conn = TlsConnector::from(non_pq_tls)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await;
        assert!(non_pq_conn.is_err());

        // 2. Cross-trust-domain client gets 403 Forbidden.
        let foreign_tls = build_http_client_tls(&pki.ca_pem, &foreign_cert, &foreign_key, true);
        let mut foreign_stream = TlsConnector::from(foreign_tls)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        foreign_stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        foreign_stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 3. Valid PQ-TLS 1.3 auditor gets 200 OK OpenMetrics payload ending in # EOF.
        let aud_tls = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
        let mut aud_stream = TlsConnector::from(aud_tls)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        aud_stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut ok_resp = String::new();
        aud_stream.read_to_string(&mut ok_resp).await.unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(ok_resp.contains(OPENMETRICS_CONTENT_TYPE));
        assert!(ok_resp.ends_with("# EOF\n"));

        // 4. 404 Not Found and 405 Method Not Allowed on authenticated endpoint.
        let aud_tls_404 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
        let mut s404 = TlsConnector::from(aud_tls_404)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        s404.write_all(b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r404 = String::new();
        s404.read_to_string(&mut r404).await.unwrap();
        assert!(r404.starts_with("HTTP/1.1 404 Not Found"));

        let aud_tls_405 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
        let mut s405 = TlsConnector::from(aud_tls_405)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        s405.write_all(b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r405 = String::new();
        s405.read_to_string(&mut r405).await.unwrap();
        assert!(r405.starts_with("HTTP/1.1 405 Method Not Allowed"));

        // 5. Oversized (> 8192 B) HTTP header gets 431, incomplete request without \r\n\r\n gets 400.
        let aud_tls_431 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
        let mut s431 = TlsConnector::from(aud_tls_431)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let huge_req = format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "A".repeat(MAX_HTTP_REQUEST_BYTES + 128)
        );
        s431.write_all(huge_req.as_bytes()).await.unwrap();
        let mut r431 = String::new();
        s431.read_to_string(&mut r431).await.unwrap();
        assert!(r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large"));

        let aud_tls_400 = build_http_client_tls(&pki.ca_pem, &aud_cert, &aud_key, true);
        let mut s400 = TlsConnector::from(aud_tls_400)
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        s400.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        s400.shutdown().await.unwrap();
        let mut r400 = String::new();
        s400.read_to_string(&mut r400).await.unwrap();
        assert!(r400.starts_with("HTTP/1.1 400 Bad Request"));

        handle.shutdown().await;
    }

    struct PanickingProbe;
    impl NvmeProbe for PanickingProbe {
        fn probe_smart(
            &self,
            _controller_name: &str,
        ) -> Option<crate::hardware::NvmeSmartTelemetry> {
            panic!("synthetic NVMe probe panic");
        }
    }

    struct StalledWriter;
    impl tokio::io::AsyncWrite for StalledWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn openmetrics_enforces_dynamic_cedar_500_on_panic_write_timeout_and_cardinality_caps() {
        let dir = tempdir().unwrap();
        let pki = TestPki::new();
        let (srv_cert, srv_key) = pki.issue_server("spiffe://ibitus.internal/system/maiand");
        let (aud_cert, aud_key) = pki.issue_client("spiffe://ibitus.internal/role/auditor/alice");

        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("srv.pem");
        let key_path = dir.path().join("srv.key");
        let state_dir = dir.path().join("state");
        let bundle_dir = state_dir.join("oquenad");
        let bundle_path = bundle_dir.join("policy-bundle.json");
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::write(&ca_path, &pki.ca_pem).unwrap();
        fs::write(&cert_path, &srv_cert).unwrap();
        fs::write(&key_path, &srv_key).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(MaiandConfig {
            proc_root: dir.path().join("proc"),
            cgroup_root: dir.path().join("cg"),
            sys_root: dir.path().join("sys"),
            state_dir: state_dir.clone(),
            telemetry: TelemetryExportConfig {
                openmetrics_listen: Some(addr),
                tls_ca_cert: Some(ca_path.clone()),
                tls_cert: Some(cert_path.clone()),
                tls_key: Some(key_path.clone()),
                ..TelemetryExportConfig::default()
            },
            ..MaiandConfig::default()
        });
        let handle = spawn_openmetrics_https_server(
            listener,
            cfg,
            Instant::now(),
            None,
            std::future::pending(),
        )
        .unwrap();

        let scrape = |addr: SocketAddr| {
            let ca = pki.ca_pem.clone();
            let cert = aud_cert.clone();
            let key = aud_key.clone();
            async move {
                let tls = build_http_client_tls(&ca, &cert, &key, true);
                let mut stream = TlsConnector::from(tls)
                    .connect(
                        "localhost".try_into().unwrap(),
                        TcpStream::connect(addr).await.unwrap(),
                    )
                    .await
                    .unwrap();
                stream
                    .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                let mut resp = String::new();
                stream.read_to_string(&mut resp).await.unwrap();
                resp
            }
        };

        // 1. Dynamic forbid revoking HardwareRead flips auditor from 200 -> 403.
        assert!(scrape(addr).await.starts_with("HTTP/1.1 200 OK"));
        let revoke_json = serde_json::json!({
            "policy_cedar": "forbid (principal, action == Ibitus::Action::\"HardwareRead\", resource is Ibitus::Node);",
            "expires_unix_ms": now_unix_ms().saturating_add(60_000)
        });
        fs::write(&bundle_path, serde_json::to_vec(&revoke_json).unwrap()).unwrap();
        assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));

        // 2. Expired dynamic bundle reverts to baseline (200 OK).
        let expired_json = serde_json::json!({
            "policy_cedar": "forbid (principal, action == Ibitus::Action::\"HardwareRead\", resource is Ibitus::Node);",
            "expires_unix_ms": 1u64
        });
        fs::write(&bundle_path, serde_json::to_vec(&expired_json).unwrap()).unwrap();
        assert!(scrape(addr).await.starts_with("HTTP/1.1 200 OK"));

        // 3. Corrupted and symlinked policy-bundle.json both fail closed (403 Forbidden).
        fs::write(&bundle_path, b"{not-json").unwrap();
        assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));
        fs::remove_file(&bundle_path).unwrap();
        let outside = dir.path().join("outside-policy.json");
        fs::write(&outside, serde_json::to_vec(&expired_json).unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &bundle_path).unwrap();
        assert!(scrape(addr).await.starts_with("HTTP/1.1 403 Forbidden"));

        handle.shutdown().await;

        // 4. Panicking probe yields 500 Internal Server Error (never 200 OK # EOF).
        let sys_root = dir.path().join("sys-panic");
        fs::create_dir_all(sys_root.join("class/nvme/nvme0")).unwrap();
        let panic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panic_addr = panic_listener.local_addr().unwrap();
        let panic_cfg = Arc::new(MaiandConfig {
            proc_root: dir.path().join("proc-empty"),
            cgroup_root: dir.path().join("cg-empty"),
            sys_root,
            state_dir: dir.path().join("state-empty"),
            telemetry: TelemetryExportConfig {
                openmetrics_listen: Some(panic_addr),
                tls_ca_cert: Some(ca_path),
                tls_cert: Some(cert_path),
                tls_key: Some(key_path),
                ..TelemetryExportConfig::default()
            },
            ..MaiandConfig::default()
        });
        let panic_handle = spawn_openmetrics_https_server(
            panic_listener,
            panic_cfg,
            Instant::now(),
            Some(Arc::new(PanickingProbe)),
            std::future::pending(),
        )
        .unwrap();
        let panic_resp = scrape(panic_addr).await;
        assert!(
            panic_resp.starts_with("HTTP/1.1 500 Internal Server Error"),
            "unexpected response: {panic_resp}"
        );
        panic_handle.shutdown().await;

        // 5. write_http_response_with_timeout rejects stalled writers.
        let mut stalled = StalledWriter;
        let write_err = write_http_response_with_timeout(
            &mut stalled,
            "200 OK",
            OPENMETRICS_CONTENT_TYPE,
            b"# EOF\n",
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(write_err.kind(), std::io::ErrorKind::TimedOut);

        // 6. Cardinality and label caps keep payloads bounded under MAX_*_PAYLOAD_BYTES.
        let huge_label = "a".repeat(2048);
        let cotes: Vec<CotisMetrics> = (0..(MAX_METRICS_COTES + 40))
            .map(|i| CotisMetrics {
                cotis_id: format!("c{i:04}-{huge_label}"),
                process_count: 1,
                rss_bytes: 1024,
                open_fds: 2,
                memory_current_bytes: Some(2048),
                cpu_usage_micros: Some(10),
                pids_current: Some(1),
                oom_kills: Some(0),
            })
            .collect();
        let snap = MetricsSnapshot {
            node_id: "node-cap".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            sampled_unix_ms: 1_700_000_000_000,
            uptime_seconds: 1.0,
            cotes,
            nvme_devices: Vec::new(),
            edac_controllers: Vec::new(),
            thermal_zones: Vec::new(),
            pstore_crash_count: 0,
        };
        let om = encode_openmetrics(&snap);
        assert!(om.len() <= MAX_OPENMETRICS_PAYLOAD_BYTES);
        assert!(om.ends_with("# EOF\n"));
        assert_eq!(
            om.matches("ibitus_cotis_processes{").count(),
            MAX_METRICS_COTES
        );
        let otlp = encode_otlp_bytes(&snap);
        assert!(otlp.len() <= MAX_OTLP_PAYLOAD_BYTES);
    }
}
