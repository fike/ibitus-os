// SPDX-License-Identifier: Apache-2.0
//! Zero-SSH observability, live streaming, packet capture, and 0600 bundle download (`ibctl`).

use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SystemRandom, generate};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::{
    ExportMetricsSnapshotResponse, GetHardwareHealthResponse, GetTelemetryExportConfigResponse,
    LogEntry, NodeEvent, NodeEventKind, PacketFrame, TelemetryFormat,
};
use rustix::fs::{Mode, OFlags, open};

use super::InspectSubcommand;
use crate::client::{ClientError, IbitusClient};
use crate::error::IbctlError;
use crate::format::{OutputFormat, format_output, render_table, sanitize_cell};

const MAX_WATCH_COLLECT_EVENTS: usize = 4_096;
const MAX_CAPTURE_TABLE_PREVIEW_BYTES: usize = 32;
// Standard IEEE 802.3 Ethernet linktype for generic L2 PacketFrame payloads.
const PCAP_LINKTYPE_ETHERNET: u32 = 1;
const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;

pub(super) async fn exec_inspect_to_writer(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: InspectSubcommand,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
) -> Result<(), IbctlError> {
    match cmd {
        InspectSubcommand::Processes { cotis_id } => {
            let r = client.list_processes(cotis_id).await?;
            let items: Vec<serde_json::Value> = r
                .processes
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "pid": p.pid,
                        "ppid": p.ppid,
                        "cotis_id": p.cotis_id,
                        "comm": p.comm,
                        "rss_bytes": p.rss_bytes,
                        "open_fds": p.open_fds,
                    })
                })
                .collect();
            let rendered = format_output(out, &items, || {
                let rows: Vec<Vec<String>> = r
                    .processes
                    .iter()
                    .map(|p| {
                        vec![
                            p.pid.to_string(),
                            p.ppid.to_string(),
                            p.cotis_id.clone(),
                            p.comm.clone(),
                            p.rss_bytes.to_string(),
                            p.open_fds.to_string(),
                        ]
                    })
                    .collect();
                render_table(&["PID", "PPID", "COTIS", "COMM", "RSS_BYTES", "FDS"], &rows)
            })?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Cgroup { cotis_id } => {
            let r = client.cgroup_stats(cotis_id).await?;
            let view = serde_json::json!({
                "cotis_id": r.cotis_id,
                "memory_current_bytes": r.memory_current_bytes,
                "memory_max_bytes": r.memory_max_bytes,
                "cpu_usage_micros": r.cpu_usage_micros,
                "pids_current": r.pids_current,
                "oom_kills": r.oom_kills,
            });
            let rendered = format_output(out, &view, || {
                render_table(
                    &[
                        "COTIS_ID",
                        "MEM_CURRENT",
                        "MEM_MAX",
                        "CPU_USEC",
                        "PIDS",
                        "OOM_KILLS",
                    ],
                    &[vec![
                        r.cotis_id,
                        r.memory_current_bytes.to_string(),
                        r.memory_max_bytes.to_string(),
                        r.cpu_usage_micros.to_string(),
                        r.pids_current.to_string(),
                        r.oom_kills.to_string(),
                    ]],
                )
            })?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Kmsg {
            tail,
            follow: false,
        } => {
            let entries = client.kmsg_logs(tail, false).await?;
            let items: Vec<serde_json::Value> = entries
                .iter()
                .map(|l| {
                    serde_json::json!({
                        "timestamp_unix_ms": l.timestamp_unix_ms,
                        "severity": l.severity,
                        "facility": l.facility,
                        "message": l.message,
                    })
                })
                .collect();
            let rendered = format_output(out, &items, || {
                let rows: Vec<Vec<String>> = entries
                    .iter()
                    .map(|l| {
                        vec![
                            l.timestamp_unix_ms.to_string(),
                            l.severity.clone(),
                            l.message.clone(),
                        ]
                    })
                    .collect();
                render_table(&["TIME_MS", "SEVERITY", "MESSAGE"], &rows)
            })?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Kmsg { tail, follow: true } => {
            let mut stream = client.stream_kmsg(tail, true).await?;
            let deadline = tokio::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(stream_timeout_secs));
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    res = async {
                        match deadline {
                            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                            None => Ok(stream.message().await),
                        }
                    } => {
                        match res {
                            Ok(Ok(Some(entry))) => {
                                write_kmsg_stream_frame(out, &entry, writer)?;
                                writer.flush()?;
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                                eprintln!(
                                    "ibctl: kmsg follow stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                            Ok(Err(status)) => {
                                return Err(crate::client::ClientError::from(status).into());
                            }
                            Err(_elapsed) => {
                                eprintln!(
                                    "ibctl: kmsg follow stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
        InspectSubcommand::Lsm {
            cotis_id,
            denied_only,
            all,
        } => {
            let effective_denied_only = !all && denied_only;
            let events = client.lsm_events(cotis_id, effective_denied_only).await?;
            let items: Vec<serde_json::Value> = events
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "timestamp_unix_ms": e.timestamp_unix_ms,
                        "cotis_id": e.cotis_id,
                        "hook": e.hook,
                        "action": e.action,
                        "allowed": e.allowed,
                        "detail": e.detail,
                    })
                })
                .collect();
            let rendered = format_output(out, &items, || {
                let rows: Vec<Vec<String>> = events
                    .iter()
                    .map(|e| {
                        vec![
                            e.cotis_id.clone(),
                            e.hook.clone(),
                            e.action.clone(),
                            e.allowed.to_string(),
                            e.detail.clone(),
                        ]
                    })
                    .collect();
                render_table(&["COTIS", "HOOK", "ACTION", "ALLOWED", "DETAIL"], &rows)
            })?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Capture {
            target,
            max_packets,
            snaplen,
            pcap_out,
        } => {
            if let Some(ref dest) = pcap_out {
                validate_bundle_output_path(dest)?;
            }
            let mut stream = client
                .stream_packet_capture(target, max_packets, snaplen)
                .await?;
            let mut pcap_writer = match pcap_out {
                Some(ref dest) => Some(PcapWriter::create(dest, snaplen)?),
                None => None,
            };
            let deadline = tokio::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(stream_timeout_secs));
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    res = async {
                        match deadline {
                            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                            None => Ok(stream.message().await),
                        }
                    } => {
                        match res {
                            Ok(Ok(Some(pkt))) => {
                                if let Some(ref mut pw) = pcap_writer {
                                    pw.write_packet(&pkt)?;
                                }
                                write_capture_stream_frame(out, &pkt, writer)?;
                                writer.flush()?;
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                                eprintln!(
                                    "ibctl: packet capture stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                            Ok(Err(status)) => {
                                return Err(crate::client::ClientError::from(status).into());
                            }
                            Err(_elapsed) => {
                                eprintln!(
                                    "ibctl: packet capture stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(pw) = pcap_writer {
                pw.commit()?;
            }
        }
        InspectSubcommand::Bundle {
            out: path,
            cotis_id,
            no_sanitize,
        } => {
            validate_bundle_output_path(&path)?;
            let (bundle_id, data) = client
                .generate_support_bundle(cotis_id, !no_sanitize)
                .await?;
            write_secure_bundle_file(&path, &data)?;
            let view = serde_json::json!({
                "bundle_id": bundle_id,
                "bytes": data.len(),
                "output_path": path.display().to_string(),
            });
            let rendered = format_output(out, &view, || {
                render_table(
                    &["BUNDLE_ID", "BYTES", "OUTPUT"],
                    &[vec![
                        bundle_id.clone(),
                        data.len().to_string(),
                        path.display().to_string(),
                    ]],
                )
            })?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Hardware => {
            let r = client.hardware_health().await?;
            let rendered = format_hardware_health(out, &r)?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Watch {
            kinds,
            cotis_id,
            follow: false,
            tail,
        } => {
            let proto_kinds: Vec<NodeEventKind> = kinds.into_iter().map(Into::into).collect();
            let mut stream = client
                .watch_events(proto_kinds, cotis_id, false, tail)
                .await?;
            let mut events = Vec::new();
            while let Some(ev) = stream.message().await.map_err(ClientError::from)? {
                if events.len() >= MAX_WATCH_COLLECT_EVENTS {
                    return Err(ClientError::StreamLimitExceeded(format!(
                        "watch event snapshot exceeded {MAX_WATCH_COLLECT_EVENTS} events; use --follow"
                    ))
                    .into());
                }
                events.push(ev);
            }
            let rendered = format_watch_events(out, &events)?;
            writeln!(writer, "{rendered}")?;
        }
        InspectSubcommand::Watch {
            kinds,
            cotis_id,
            follow: true,
            tail,
        } => {
            let proto_kinds: Vec<NodeEventKind> = kinds.into_iter().map(Into::into).collect();
            let mut stream = client
                .watch_events(proto_kinds, cotis_id, true, tail)
                .await?;
            let deadline = tokio::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(stream_timeout_secs));
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    res = async {
                        match deadline {
                            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                            None => Ok(stream.message().await),
                        }
                    } => {
                        match res {
                            Ok(Ok(Some(ev))) => {
                                write_watch_event_frame(out, &ev, writer)?;
                                writer.flush()?;
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                                eprintln!(
                                    "ibctl: watch follow stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                            Ok(Err(status)) => {
                                return Err(ClientError::from(status).into());
                            }
                            Err(_elapsed) => {
                                eprintln!(
                                    "ibctl: watch follow stream reached configured {stream_timeout_secs}s timeout; reconnect to continue"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
        InspectSubcommand::Metrics { format, raw } => {
            let r = client.export_metrics_snapshot(format.into()).await?;
            write_metrics_snapshot(out, raw, &r, writer)?;
        }
        InspectSubcommand::TelemetryConfig => {
            let r = client.telemetry_export_config().await?;
            let rendered = format_telemetry_export_config(out, &r)?;
            writeln!(writer, "{rendered}")?;
        }
    }
    Ok(())
}

/// Converts a raw `NodeEventKind` protobuf enum value into a human-readable label.
pub(crate) fn format_node_event_kind(raw: i32) -> &'static str {
    match NodeEventKind::try_from(raw).unwrap_or(NodeEventKind::Unspecified) {
        NodeEventKind::CotisRestart => "COTIS_RESTART",
        NodeEventKind::CedarDenial => "CEDAR_DENIAL",
        NodeEventKind::SlotChange => "SLOT_CHANGE",
        NodeEventKind::SvidExpiryWarning => "SVID_EXPIRY_WARNING",
        NodeEventKind::HardwareAlert => "HARDWARE_ALERT",
        NodeEventKind::CrashDumpCollected => "CRASH_DUMP_COLLECTED",
        NodeEventKind::PolicyUpdated => "POLICY_UPDATED",
        NodeEventKind::Unspecified => "UNSPECIFIED",
    }
}

/// Converts a raw `TelemetryFormat` protobuf enum value into a human-readable label.
pub(crate) fn format_telemetry_format(raw: i32) -> &'static str {
    match TelemetryFormat::try_from(raw).unwrap_or(TelemetryFormat::Unspecified) {
        TelemetryFormat::Openmetrics => "OPENMETRICS",
        TelemetryFormat::OtlpGrpc => "OTLP_GRPC",
        TelemetryFormat::Unspecified => "UNSPECIFIED",
    }
}

pub(crate) fn format_hardware_health(
    out: OutputFormat,
    r: &GetHardwareHealthResponse,
) -> Result<String, IbctlError> {
    let nvme_json: Vec<serde_json::Value> = r
        .nvme_devices
        .iter()
        .map(|d| {
            serde_json::json!({
                "device_path": d.device_path,
                "percentage_used": d.percentage_used,
                "media_errors": d.media_errors,
                "temperature_celsius": d.temperature_celsius,
                "available_spare_percent": d.available_spare_percent,
                "critical_warning": d.critical_warning,
            })
        })
        .collect();
    let edac_json: Vec<serde_json::Value> = r
        .edac_controllers
        .iter()
        .map(|e| {
            serde_json::json!({
                "controller_name": e.controller_name,
                "corrected_errors": e.corrected_errors,
                "uncorrected_errors": e.uncorrected_errors,
            })
        })
        .collect();
    let thermal_json: Vec<serde_json::Value> = r
        .thermal_zones
        .iter()
        .map(|t| {
            serde_json::json!({
                "zone_name": t.zone_name,
                "temperature_millicelsius": t.temperature_millicelsius,
                "critical_trip_millicelsius": t.critical_trip_millicelsius,
            })
        })
        .collect();
    let pstore_json: Vec<serde_json::Value> = r
        .pstore_entries
        .iter()
        .map(|p| {
            serde_json::json!({
                "entry_name": p.entry_name,
                "collected_unix_ms": p.collected_unix_ms,
                "size_bytes": p.size_bytes,
                "sha256_digest": p.sha256_digest,
            })
        })
        .collect();
    let view = serde_json::json!({
        "sampled_unix_ms": r.sampled_unix_ms,
        "nvme_devices": nvme_json,
        "edac_controllers": edac_json,
        "thermal_zones": thermal_json,
        "pstore_entries": pstore_json,
    });
    format_output(out, &view, || {
        let nvme_rows: Vec<Vec<String>> = r
            .nvme_devices
            .iter()
            .map(|d| {
                vec![
                    d.device_path.clone(),
                    d.percentage_used.to_string(),
                    d.media_errors.to_string(),
                    d.temperature_celsius.to_string(),
                    d.available_spare_percent.to_string(),
                    d.critical_warning.to_string(),
                ]
            })
            .collect();
        let edac_rows: Vec<Vec<String>> = r
            .edac_controllers
            .iter()
            .map(|e| {
                vec![
                    e.controller_name.clone(),
                    e.corrected_errors.to_string(),
                    e.uncorrected_errors.to_string(),
                ]
            })
            .collect();
        let thermal_rows: Vec<Vec<String>> = r
            .thermal_zones
            .iter()
            .map(|t| {
                vec![
                    t.zone_name.clone(),
                    t.temperature_millicelsius.to_string(),
                    t.critical_trip_millicelsius.to_string(),
                ]
            })
            .collect();
        let pstore_rows: Vec<Vec<String>> = r
            .pstore_entries
            .iter()
            .map(|p| {
                vec![
                    p.entry_name.clone(),
                    p.collected_unix_ms.to_string(),
                    p.size_bytes.to_string(),
                    p.sha256_digest.clone(),
                ]
            })
            .collect();

        [
            render_table(
                &[
                    "NVME_DEVICE",
                    "USED_PCT",
                    "MEDIA_ERR",
                    "TEMP_C",
                    "SPARE_PCT",
                    "CRITICAL",
                ],
                &nvme_rows,
            ),
            render_table(
                &["EDAC_CONTROLLER", "CORRECTED_ERR", "UNCORRECTED_ERR"],
                &edac_rows,
            ),
            render_table(&["THERMAL_ZONE", "TEMP_MC", "CRIT_TRIP_MC"], &thermal_rows),
            render_table(
                &["PSTORE_ENTRY", "COLLECTED_MS", "SIZE_BYTES", "SHA256"],
                &pstore_rows,
            ),
        ]
        .join("\n\n")
    })
}

pub(crate) fn format_watch_events(
    out: OutputFormat,
    events: &[NodeEvent],
) -> Result<String, IbctlError> {
    let items: Vec<serde_json::Value> = events
        .iter()
        .map(|ev| {
            serde_json::json!({
                "sequence": ev.sequence,
                "timestamp_unix_ms": ev.timestamp_unix_ms,
                "kind": format_node_event_kind(ev.kind),
                "severity": ev.severity,
                "cotis_id": ev.cotis_id,
                "summary": ev.summary,
                "attributes": ev.attributes,
            })
        })
        .collect();
    format_output(out, &items, || {
        let rows: Vec<Vec<String>> = events
            .iter()
            .map(|ev| {
                vec![
                    ev.sequence.to_string(),
                    ev.timestamp_unix_ms.to_string(),
                    format_node_event_kind(ev.kind).to_owned(),
                    ev.severity.clone(),
                    ev.cotis_id.clone(),
                    ev.summary.clone(),
                ]
            })
            .collect();
        render_table(
            &["SEQ", "TIME_MS", "KIND", "SEVERITY", "COTIS", "SUMMARY"],
            &rows,
        )
    })
}

pub(crate) fn write_watch_event_frame(
    out: OutputFormat,
    ev: &NodeEvent,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    match out {
        OutputFormat::Json => {
            let line = serde_json::to_string(&serde_json::json!({
                "sequence": ev.sequence,
                "timestamp_unix_ms": ev.timestamp_unix_ms,
                "kind": format_node_event_kind(ev.kind),
                "severity": ev.severity,
                "cotis_id": ev.cotis_id,
                "summary": ev.summary,
                "attributes": ev.attributes,
            }))?;
            writeln!(writer, "{line}")?;
        }
        OutputFormat::Table => {
            writeln!(
                writer,
                "{}  {}  {:<20}  {:<8}  {}  {}",
                ev.sequence,
                ev.timestamp_unix_ms,
                format_node_event_kind(ev.kind),
                sanitize_cell(&ev.severity),
                sanitize_cell(&ev.cotis_id),
                sanitize_cell(&ev.summary),
            )?;
        }
    }
    Ok(())
}

pub(crate) fn write_metrics_snapshot(
    out: OutputFormat,
    raw: bool,
    r: &ExportMetricsSnapshotResponse,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    if raw {
        writer.write_all(&r.payload)?;
        return Ok(());
    }
    let fmt_enum = TelemetryFormat::try_from(r.format).unwrap_or(TelemetryFormat::Unspecified);
    let payload_text = if matches!(fmt_enum, TelemetryFormat::Openmetrics) {
        std::str::from_utf8(&r.payload).ok().map(str::to_owned)
    } else {
        None
    };
    let view = serde_json::json!({
        "format": format_telemetry_format(r.format),
        "content_type": r.content_type,
        "sampled_unix_ms": r.sampled_unix_ms,
        "payload_bytes": r.payload.len(),
        "payload_b64": STANDARD.encode(&r.payload),
        "payload_text": payload_text,
    });
    let rendered = format_output(out, &view, || {
        let header_tbl = render_table(
            &["FORMAT", "CONTENT_TYPE", "BYTES", "SAMPLED_MS"],
            &[vec![
                format_telemetry_format(r.format).to_owned(),
                r.content_type.clone(),
                r.payload.len().to_string(),
                r.sampled_unix_ms.to_string(),
            ]],
        );
        if let Some(text) = &payload_text {
            let safe_lines: Vec<String> = text.lines().map(sanitize_cell).collect();
            format!("{header_tbl}\n\n{}", safe_lines.join("\n"))
        } else {
            header_tbl
        }
    })?;
    writeln!(writer, "{rendered}")?;
    Ok(())
}

pub(crate) fn format_telemetry_export_config(
    out: OutputFormat,
    r: &GetTelemetryExportConfigResponse,
) -> Result<String, IbctlError> {
    let items: Vec<serde_json::Value> = r
        .exporters
        .iter()
        .map(|e| {
            serde_json::json!({
                "format": format_telemetry_format(e.format),
                "endpoint": e.endpoint,
                "interval_seconds": e.interval_seconds,
                "require_pq_mtls": e.require_pq_mtls,
                "enabled": e.enabled,
            })
        })
        .collect();
    format_output(out, &items, || {
        let rows: Vec<Vec<String>> = r
            .exporters
            .iter()
            .map(|e| {
                vec![
                    format_telemetry_format(e.format).to_owned(),
                    e.enabled.to_string(),
                    e.interval_seconds.to_string(),
                    e.require_pq_mtls.to_string(),
                    e.endpoint.clone(),
                ]
            })
            .collect();
        render_table(
            &["FORMAT", "ENABLED", "INTERVAL_S", "PQ_MTLS", "ENDPOINT"],
            &rows,
        )
    })
}

fn write_kmsg_stream_frame(
    out: OutputFormat,
    entry: &LogEntry,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    match out {
        OutputFormat::Json => {
            let line = serde_json::to_string(&serde_json::json!({
                "timestamp_unix_ms": entry.timestamp_unix_ms,
                "severity": entry.severity,
                "facility": entry.facility,
                "message": entry.message,
            }))?;
            writeln!(writer, "{line}")?;
        }
        OutputFormat::Table => {
            writeln!(
                writer,
                "{:<8}  {}  {}",
                sanitize_cell(&entry.severity),
                entry.timestamp_unix_ms,
                sanitize_cell(&entry.message)
            )?;
        }
    }
    Ok(())
}

struct PcapWriter {
    dest: PathBuf,
    tmp: PathBuf,
    parent: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl PcapWriter {
    fn create(dest: &Path, snaplen: u32) -> Result<Self, IbctlError> {
        validate_bundle_output_path(dest)?;
        let parent = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        if !parent.exists() {
            fs::create_dir_all(&parent)?;
        }
        let rng = SystemRandom::new();
        for _attempt in 0..16u32 {
            let rand_bytes = generate::<[u8; 12]>(&rng).map_err(|_| {
                IbctlError::InvalidArgument("CSPRNG failure generating pcap temp name".to_owned())
            })?;
            let mut suffix = String::with_capacity(24);
            for b in rand_bytes.expose() {
                suffix.push_str(&format!("{b:02x}"));
            }
            let tmp = parent.join(format!(".ibctl-pcap-{suffix}.tmp"));
            match open(
                &tmp,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(fd) => {
                    let mut file = File::from(fd);
                    let init_res = (|| -> Result<(), IbctlError> {
                        file.set_permissions(Permissions::from_mode(0o600))?;
                        let mut hdr = [0u8; 24];
                        hdr[0..4].copy_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
                        hdr[4..6].copy_from_slice(&2u16.to_le_bytes());
                        hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
                        hdr[8..12].copy_from_slice(&0i32.to_le_bytes());
                        hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
                        hdr[16..20].copy_from_slice(&snaplen.max(1).to_le_bytes());
                        hdr[20..24].copy_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());
                        file.write_all(&hdr)?;
                        Ok(())
                    })();
                    if let Err(err) = init_res {
                        drop(file);
                        let _ = fs::remove_file(&tmp);
                        return Err(err);
                    }
                    return Ok(Self {
                        dest: dest.to_path_buf(),
                        tmp,
                        parent,
                        file: Some(file),
                        committed: false,
                    });
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
            }
        }
        Err(IbctlError::InvalidArgument(format!(
            "exhausted temporary filenames writing pcap '{}'",
            dest.display()
        )))
    }

    fn write_packet(&mut self, pkt: &PacketFrame) -> Result<(), IbctlError> {
        let Some(ref mut file) = self.file else {
            return Err(IbctlError::InvalidArgument(
                "pcap writer already finalized".to_owned(),
            ));
        };
        let ts_sec = u32::try_from(pkt.timestamp_unix_ms / 1_000).unwrap_or(u32::MAX);
        let ts_usec = u32::try_from((pkt.timestamp_unix_ms % 1_000) * 1_000).unwrap_or(0);
        let incl_len = u32::try_from(pkt.payload.len()).map_err(|_| {
            IbctlError::InvalidArgument("captured packet payload exceeds pcap u32 limit".to_owned())
        })?;
        let mut rec_hdr = [0u8; 16];
        rec_hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec_hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec_hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&incl_len.to_le_bytes());
        file.write_all(&rec_hdr)?;
        file.write_all(&pkt.payload)?;
        Ok(())
    }

    fn commit(mut self) -> Result<(), IbctlError> {
        if let Some(file) = self.file.take() {
            file.sync_all()?;
        }
        validate_bundle_output_path(&self.dest)?;
        fs::rename(&self.tmp, &self.dest)?;
        self.committed = true;
        if let Ok(dir) = File::open(&self.parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Drop for PcapWriter {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

fn format_capture_preview(payload: &[u8]) -> (String, String) {
    if payload.is_empty() {
        return ("-".to_owned(), "-".to_owned());
    }
    let slice = &payload[..payload.len().min(MAX_CAPTURE_TABLE_PREVIEW_BYTES)];
    let mut hex = String::with_capacity(slice.len() * 2 + 3);
    let mut ascii = String::with_capacity(slice.len() + 3);
    for &b in slice {
        hex.push_str(&format!("{b:02x}"));
        if (0x20..=0x7e).contains(&b) {
            ascii.push(char::from(b));
        } else {
            ascii.push('.');
        }
    }
    if payload.len() > MAX_CAPTURE_TABLE_PREVIEW_BYTES {
        hex.push_str("...");
        ascii.push_str("...");
    }
    (hex, ascii)
}

fn write_capture_stream_frame(
    out: OutputFormat,
    pkt: &PacketFrame,
    writer: &mut (dyn Write + Send),
) -> Result<(), IbctlError> {
    match out {
        OutputFormat::Json => {
            let line = serde_json::to_string(&serde_json::json!({
                "timestamp_unix_ms": pkt.timestamp_unix_ms,
                "bytes": pkt.payload.len(),
                "truncated": pkt.truncated,
                "payload_b64": STANDARD.encode(&pkt.payload),
            }))?;
            writeln!(writer, "{line}")?;
        }
        OutputFormat::Table => {
            let (hex_preview, ascii_preview) = format_capture_preview(&pkt.payload);
            writeln!(
                writer,
                "{}  {}B  truncated={}  hex={}  ascii={}",
                pkt.timestamp_unix_ms,
                pkt.payload.len(),
                pkt.truncated,
                hex_preview,
                sanitize_cell(&ascii_preview),
            )?;
        }
    }
    Ok(())
}

/// Validates that a bundle `--out` path is non-empty, has a regular filename, does not traverse
/// symlinked parent directories, and does not target a symlink, directory, FIFO, socket, or device.
pub(crate) fn validate_bundle_output_path(path: &Path) -> Result<(), IbctlError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(IbctlError::InvalidArgument(
            "bundle output path must name a regular file".to_owned(),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(IbctlError::InvalidArgument(format!(
                        "refusing symlink or non-directory parent '{}'",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(IbctlError::Io(err)),
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(IbctlError::InvalidArgument(format!(
                    "refusing symlink or non-regular target '{}'",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(IbctlError::Io(err)),
    }
    Ok(())
}

/// Refuses symlinks/non-regular targets, writes bundle atomically to a randomly named `0600` temp
/// file (`O_CREAT|O_EXCL|O_NOFOLLOW`), fsyncs file and parent dir, and renames into `path`.
pub(crate) fn write_secure_bundle_file(path: &Path, data: &[u8]) -> Result<(), IbctlError> {
    validate_bundle_output_path(path)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let rng = SystemRandom::new();
    for _attempt in 0..16u32 {
        let rand_bytes = generate::<[u8; 12]>(&rng).map_err(|_| {
            IbctlError::InvalidArgument("CSPRNG failure generating temp name".to_owned())
        })?;
        let mut suffix = String::with_capacity(24);
        for b in rand_bytes.expose() {
            suffix.push_str(&format!("{b:02x}"));
        }
        let tmp = parent.join(format!(".ibctl-bundle-{suffix}.tmp"));
        match open(
            &tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                let res = (|| -> Result<(), IbctlError> {
                    file.set_permissions(Permissions::from_mode(0o600))?;
                    file.write_all(data)?;
                    file.sync_all()?;
                    drop(file);
                    validate_bundle_output_path(path)?;
                    fs::rename(&tmp, path)?;
                    if let Ok(dir) = File::open(parent) {
                        let _ = dir.sync_all();
                    }
                    Ok(())
                })();
                if let Err(err) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(err) => return Err(IbctlError::Io(std::io::Error::from(err))),
        }
    }

    Err(IbctlError::InvalidArgument(format!(
        "exhausted temporary filenames writing bundle '{}'",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;

    use clap::Parser;
    use quatiara::v0::{
        EdacEccHealth, NvmeHealth, PstoreCrashEntry, TelemetryExportDescriptor, ThermalZoneReading,
    };
    use tempfile::tempdir;

    use super::*;
    use crate::cli::{IbctlCli, InspectArgs, NodeEventKindArg, TelemetryFormatArg, TopCommand};

    #[test]
    fn parses_new_inspect_subcommands_and_enums() {
        let hw = IbctlCli::try_parse_from(["ibctl", "inspect", "hardware"]).unwrap();
        assert!(matches!(
            hw.command,
            TopCommand::Inspect(InspectArgs {
                command: InspectSubcommand::Hardware
            })
        ));

        let watch = IbctlCli::try_parse_from([
            "ibctl",
            "inspect",
            "watch",
            "--kind",
            "cedar-denial",
            "--kind",
            "hardware-alert",
            "--cotis-id",
            "c1",
            "--follow",
            "--tail",
            "10",
        ])
        .unwrap();
        match watch.command {
            TopCommand::Inspect(InspectArgs {
                command:
                    InspectSubcommand::Watch {
                        kinds,
                        cotis_id,
                        follow,
                        tail,
                    },
            }) => {
                assert_eq!(
                    kinds,
                    vec![
                        NodeEventKindArg::CedarDenial,
                        NodeEventKindArg::HardwareAlert
                    ]
                );
                assert_eq!(cotis_id, "c1");
                assert!(follow);
                assert_eq!(tail, 10);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let metrics = IbctlCli::try_parse_from([
            "ibctl",
            "inspect",
            "metrics",
            "--format",
            "otlp-grpc",
            "--raw",
        ])
        .unwrap();
        assert!(matches!(
            metrics.command,
            TopCommand::Inspect(InspectArgs {
                command: InspectSubcommand::Metrics {
                    format: TelemetryFormatArg::OtlpGrpc,
                    raw: true,
                }
            })
        ));

        let tc = IbctlCli::try_parse_from(["ibctl", "inspect", "telemetry-config"]).unwrap();
        assert!(matches!(
            tc.command,
            TopCommand::Inspect(InspectArgs {
                command: InspectSubcommand::TelemetryConfig
            })
        ));

        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::CotisRestart),
            NodeEventKind::CotisRestart
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::CedarDenial),
            NodeEventKind::CedarDenial
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::SlotChange),
            NodeEventKind::SlotChange
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::SvidExpiryWarning),
            NodeEventKind::SvidExpiryWarning
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::HardwareAlert),
            NodeEventKind::HardwareAlert
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::CrashDumpCollected),
            NodeEventKind::CrashDumpCollected
        );
        assert_eq!(
            NodeEventKind::from(NodeEventKindArg::PolicyUpdated),
            NodeEventKind::PolicyUpdated
        );
        assert_eq!(
            TelemetryFormat::from(TelemetryFormatArg::Openmetrics),
            TelemetryFormat::Openmetrics
        );
        assert_eq!(
            TelemetryFormat::from(TelemetryFormatArg::OtlpGrpc),
            TelemetryFormat::OtlpGrpc
        );
    }

    #[test]
    fn formats_hardware_health_in_json_and_sanitized_table() {
        let resp = GetHardwareHealthResponse {
            nvme_devices: vec![NvmeHealth {
                device_path: "/dev/nvme0n1".to_owned(),
                percentage_used: 4,
                media_errors: 1,
                temperature_celsius: 42,
                available_spare_percent: 98,
                critical_warning: true,
            }],
            edac_controllers: vec![EdacEccHealth {
                controller_name: "mc0".to_owned(),
                corrected_errors: 3,
                uncorrected_errors: 0,
            }],
            thermal_zones: vec![ThermalZoneReading {
                zone_name: "x86_pkg_temp\x1b[31m".to_owned(),
                temperature_millicelsius: 55_000,
                critical_trip_millicelsius: 105_000,
            }],
            pstore_entries: vec![PstoreCrashEntry {
                entry_name: "dmesg-ramoops-0".to_owned(),
                collected_unix_ms: 1_700_000_000_000,
                size_bytes: 2048,
                sha256_digest: "a".repeat(64),
            }],
            sampled_unix_ms: 1_700_000_000_123,
        };

        let json_str = format_hardware_health(OutputFormat::Json, &resp).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["sampled_unix_ms"], 1_700_000_000_123u64);
        assert_eq!(parsed["nvme_devices"][0]["device_path"], "/dev/nvme0n1");
        assert_eq!(parsed["nvme_devices"][0]["critical_warning"], true);
        assert_eq!(parsed["edac_controllers"][0]["controller_name"], "mc0");
        assert_eq!(
            parsed["thermal_zones"][0]["temperature_millicelsius"],
            55_000
        );
        assert_eq!(parsed["pstore_entries"][0]["entry_name"], "dmesg-ramoops-0");

        let tbl = format_hardware_health(OutputFormat::Table, &resp).unwrap();
        assert!(tbl.contains("NVME_DEVICE"));
        assert!(tbl.contains("/dev/nvme0n1"));
        assert!(tbl.contains("EDAC_CONTROLLER"));
        assert!(tbl.contains("mc0"));
        assert!(tbl.contains("THERMAL_ZONE"));
        assert!(tbl.contains("x86_pkg_temp"));
        assert!(!tbl.contains('\x1b'));
        assert!(!tbl.contains('\t'));
        assert!(tbl.contains("PSTORE_ENTRY"));
        assert!(tbl.contains("dmesg-ramoops-0"));
    }

    #[test]
    fn formats_watch_events_and_streaming_frames() {
        assert_eq!(format_node_event_kind(0), "UNSPECIFIED");
        assert_eq!(
            format_node_event_kind(NodeEventKind::CotisRestart as i32),
            "COTIS_RESTART"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::CedarDenial as i32),
            "CEDAR_DENIAL"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::SlotChange as i32),
            "SLOT_CHANGE"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::SvidExpiryWarning as i32),
            "SVID_EXPIRY_WARNING"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::HardwareAlert as i32),
            "HARDWARE_ALERT"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::CrashDumpCollected as i32),
            "CRASH_DUMP_COLLECTED"
        );
        assert_eq!(
            format_node_event_kind(NodeEventKind::PolicyUpdated as i32),
            "POLICY_UPDATED"
        );
        assert_eq!(format_node_event_kind(99), "UNSPECIFIED");

        let ev = NodeEvent {
            sequence: 7,
            timestamp_unix_ms: 1_700_000_000_555,
            kind: NodeEventKind::CedarDenial as i32,
            severity: "WARN".to_owned(),
            cotis_id: "c1".to_owned(),
            summary: "denied\x1b[31m\taction".to_owned(),
            attributes: HashMap::from([("hook".to_owned(), "cedar".to_owned())]),
        };

        let json_str = format_watch_events(OutputFormat::Json, std::slice::from_ref(&ev)).unwrap();
        let arr: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(arr[0]["sequence"], 7);
        assert_eq!(arr[0]["kind"], "CEDAR_DENIAL");
        assert_eq!(arr[0]["attributes"]["hook"], "cedar");

        let tbl = format_watch_events(OutputFormat::Table, std::slice::from_ref(&ev)).unwrap();
        assert!(tbl.contains("CEDAR_DENIAL"));
        assert!(tbl.contains("denied action"));
        assert!(!tbl.contains('\x1b'));
        assert!(!tbl.contains('\t'));

        let mut json_buf = Vec::new();
        write_watch_event_frame(OutputFormat::Json, &ev, &mut json_buf).unwrap();
        let line: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(line["kind"], "CEDAR_DENIAL");

        let mut tbl_buf = Vec::new();
        write_watch_event_frame(OutputFormat::Table, &ev, &mut tbl_buf).unwrap();
        let tbl_line = String::from_utf8(tbl_buf).unwrap();
        assert!(tbl_line.contains("CEDAR_DENIAL"));
        assert!(!tbl_line.contains('\x1b'));
        assert!(!tbl_line.contains('\t'));
    }

    #[test]
    fn formats_metrics_snapshots_and_telemetry_export_config() {
        assert_eq!(format_telemetry_format(0), "UNSPECIFIED");
        assert_eq!(
            format_telemetry_format(TelemetryFormat::Openmetrics as i32),
            "OPENMETRICS"
        );
        assert_eq!(
            format_telemetry_format(TelemetryFormat::OtlpGrpc as i32),
            "OTLP_GRPC"
        );
        assert_eq!(format_telemetry_format(42), "UNSPECIFIED");

        let om_payload =
            b"# TYPE ibitus_uptime_seconds counter\nibitus_uptime_seconds 42\t\x1b[31m\n# EOF\n"
                .to_vec();
        let om_resp = ExportMetricsSnapshotResponse {
            format: TelemetryFormat::Openmetrics as i32,
            content_type: "application/openmetrics-text; version=1.0.0; charset=utf-8".to_owned(),
            payload: om_payload.clone(),
            sampled_unix_ms: 1_700_000_001_000,
        };

        let mut raw_buf = Vec::new();
        write_metrics_snapshot(OutputFormat::Table, true, &om_resp, &mut raw_buf).unwrap();
        assert_eq!(raw_buf, om_payload);

        let mut json_buf = Vec::new();
        write_metrics_snapshot(OutputFormat::Json, false, &om_resp, &mut json_buf).unwrap();
        let om_json: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(om_json["format"], "OPENMETRICS");
        assert_eq!(om_json["payload_bytes"], om_payload.len());
        assert!(
            om_json["payload_text"]
                .as_str()
                .unwrap()
                .contains("ibitus_uptime_seconds 42")
        );

        let mut tbl_buf = Vec::new();
        write_metrics_snapshot(OutputFormat::Table, false, &om_resp, &mut tbl_buf).unwrap();
        let om_tbl = String::from_utf8(tbl_buf).unwrap();
        assert!(om_tbl.contains("OPENMETRICS"));
        assert!(om_tbl.contains("ibitus_uptime_seconds 42"));
        assert!(!om_tbl.contains('\x1b'));
        assert!(!om_tbl.contains('\t'));

        let otlp_resp = ExportMetricsSnapshotResponse {
            format: TelemetryFormat::OtlpGrpc as i32,
            content_type: "application/x-protobuf".to_owned(),
            payload: vec![0x0a, 0x02, 0x08, 0x01],
            sampled_unix_ms: 1_700_000_001_500,
        };
        let mut otlp_json_buf = Vec::new();
        write_metrics_snapshot(OutputFormat::Json, false, &otlp_resp, &mut otlp_json_buf).unwrap();
        let otlp_json: serde_json::Value = serde_json::from_slice(&otlp_json_buf).unwrap();
        assert_eq!(otlp_json["format"], "OTLP_GRPC");
        assert_eq!(otlp_json["payload_bytes"], 4);
        assert!(otlp_json["payload_text"].is_null());

        let mut otlp_tbl_buf = Vec::new();
        write_metrics_snapshot(OutputFormat::Table, false, &otlp_resp, &mut otlp_tbl_buf).unwrap();
        let otlp_tbl = String::from_utf8(otlp_tbl_buf).unwrap();
        assert!(otlp_tbl.contains("OTLP_GRPC"));
        assert!(otlp_tbl.contains("application/x-protobuf"));

        let cfg_resp = GetTelemetryExportConfigResponse {
            exporters: vec![
                TelemetryExportDescriptor {
                    format: TelemetryFormat::Openmetrics as i32,
                    endpoint: "https://0.0.0.0:9100/metrics".to_owned(),
                    interval_seconds: 0,
                    require_pq_mtls: true,
                    enabled: true,
                },
                TelemetryExportDescriptor {
                    format: TelemetryFormat::OtlpGrpc as i32,
                    endpoint: "https://collector.ibitus.internal:4317".to_owned(),
                    interval_seconds: 15,
                    require_pq_mtls: true,
                    enabled: true,
                },
            ],
        };
        let cfg_json: serde_json::Value = serde_json::from_str(
            &format_telemetry_export_config(OutputFormat::Json, &cfg_resp).unwrap(),
        )
        .unwrap();
        assert_eq!(cfg_json.as_array().unwrap().len(), 2);
        assert_eq!(cfg_json[1]["format"], "OTLP_GRPC");
        assert_eq!(cfg_json[1]["interval_seconds"], 15);

        let cfg_tbl = format_telemetry_export_config(OutputFormat::Table, &cfg_resp).unwrap();
        assert!(cfg_tbl.contains("OPENMETRICS"));
        assert!(cfg_tbl.contains("OTLP_GRPC"));
        assert!(cfg_tbl.contains("PQ_MTLS"));
        assert!(!cfg_tbl.contains('\t'));
    }

    #[test]
    fn validates_bundle_paths_and_writes_0600_files() {
        let dir = tempdir().unwrap();
        assert!(validate_bundle_output_path(Path::new("")).is_err());

        let sym = dir.path().join("sym.tar");
        symlink(dir.path().join("target.tar"), &sym).unwrap();
        assert!(validate_bundle_output_path(&sym).is_err());

        let out = dir.path().join("nested/bundle.tar");
        write_secure_bundle_file(&out, b"ustar-data").unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"ustar-data");
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn preserves_capture_payload_sanitizes_table_and_writes_0600_pcap() {
        let mut payload = b"\x1b[31mHELLO\n\t\r".to_vec();
        payload.extend(0..40u8);
        let pkt = PacketFrame {
            timestamp_unix_ms: 1_700_000_002_250,
            payload: payload.clone(),
            truncated: true,
        };

        let mut json_buf = Vec::new();
        write_capture_stream_frame(OutputFormat::Json, &pkt, &mut json_buf).unwrap();
        let line: serde_json::Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(line["timestamp_unix_ms"], 1_700_000_002_250u64);
        assert_eq!(line["bytes"], payload.len());
        assert_eq!(line["truncated"], true);
        assert_eq!(
            STANDARD
                .decode(line["payload_b64"].as_str().unwrap())
                .unwrap(),
            payload
        );

        let mut tbl_buf = Vec::new();
        write_capture_stream_frame(OutputFormat::Table, &pkt, &mut tbl_buf).unwrap();
        let tbl = String::from_utf8(tbl_buf).unwrap();
        assert!(tbl.contains("hex=1b5b33316d48454c4c4f0a090d"));
        assert!(tbl.contains("..."));
        assert!(tbl.contains("ascii=.[31mHELLO..."));
        assert!(!tbl.contains('\x1b'));
        assert!(!tbl.contains('\t'));

        let empty_pkt = PacketFrame {
            timestamp_unix_ms: 1_000,
            payload: Vec::new(),
            truncated: false,
        };
        let mut empty_tbl = Vec::new();
        write_capture_stream_frame(OutputFormat::Table, &empty_pkt, &mut empty_tbl).unwrap();
        assert!(String::from_utf8(empty_tbl).unwrap().contains("hex=-"));

        let parsed = IbctlCli::try_parse_from([
            "ibctl",
            "inspect",
            "capture",
            "--target",
            "c1",
            "--pcap-out",
            "/tmp/cap.pcap",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            TopCommand::Inspect(InspectArgs {
                command: InspectSubcommand::Capture {
                    pcap_out: Some(ref p),
                    ..
                },
            }) if p == Path::new("/tmp/cap.pcap")
        ));

        let dir = tempdir().unwrap();
        let sym = dir.path().join("sym.pcap");
        symlink(dir.path().join("real.pcap"), &sym).unwrap();
        assert!(PcapWriter::create(&sym, 256).is_err());

        let pcap_path = dir.path().join("nested/capture.pcap");
        let mut writer = PcapWriter::create(&pcap_path, 256).unwrap();
        writer.write_packet(&pkt).unwrap();
        writer.commit().unwrap();
        assert_eq!(
            fs::metadata(&pcap_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let raw = fs::read(&pcap_path).unwrap();
        assert_eq!(raw.len(), 24 + 16 + payload.len());
        assert_eq!(
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            0xa1b2_c3d4
        );
        assert_eq!(u16::from_le_bytes(raw[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(raw[6..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 256);
        assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(raw[24..28].try_into().unwrap()),
            1_700_000_002
        );
        assert_eq!(u32::from_le_bytes(raw[28..32].try_into().unwrap()), 250_000);
        assert_eq!(
            u32::from_le_bytes(raw[32..36].try_into().unwrap()),
            u32::try_from(payload.len()).unwrap()
        );
        assert_eq!(
            u32::from_le_bytes(raw[36..40].try_into().unwrap()),
            u32::try_from(payload.len()).unwrap()
        );
        assert_eq!(&raw[40..], payload.as_slice());

        // Dropping an uncommitted writer removes the temporary file.
        let abort_path = dir.path().join("abort.pcap");
        let abort_tmp = {
            let mut w = PcapWriter::create(&abort_path, 128).unwrap();
            w.write_packet(&empty_pkt).unwrap();
            w.tmp.clone()
        };
        assert!(!abort_path.exists());
        assert!(!abort_tmp.exists());
    }
}
