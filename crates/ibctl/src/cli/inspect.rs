// SPDX-License-Identifier: Apache-2.0
//! Zero-SSH observability, live streaming, packet capture, and 0600 bundle download (`ibctl`).

use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use quatiara::v0::{LogEntry, PacketFrame};

use super::InspectSubcommand;
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{OutputFormat, format_output, render_table, sanitize_cell};

pub(super) async fn exec_inspect_to_writer(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: InspectSubcommand,
    writer: &mut (dyn Write + Send),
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
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    frame = stream.message() => {
                        let Some(entry) = frame.map_err(crate::client::ClientError::from)? else {
                            break;
                        };
                        write_kmsg_stream_frame(out, &entry, writer)?;
                        writer.flush()?;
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
        } => {
            let mut stream = client
                .stream_packet_capture(target, max_packets, snaplen)
                .await?;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    frame = stream.message() => {
                        let Some(pkt) = frame.map_err(crate::client::ClientError::from)? else {
                            break;
                        };
                        write_capture_stream_frame(out, &pkt, writer)?;
                        writer.flush()?;
                    }
                }
            }
        }
        InspectSubcommand::Bundle {
            out: path,
            cotis_id,
            no_sanitize,
        } => {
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
    }
    Ok(())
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
            }))?;
            writeln!(writer, "{line}")?;
        }
        OutputFormat::Table => {
            writeln!(
                writer,
                "{}  {}B  truncated={}",
                pkt.timestamp_unix_ms,
                pkt.payload.len(),
                pkt.truncated
            )?;
        }
    }
    Ok(())
}

/// Refuses symlinks/directories, writes bundle atomically to a `0600` temp file (`O_CREAT|O_EXCL`),
/// fsyncs, and atomically renames into `path` so support archives are never world-readable.
pub(crate) fn write_secure_bundle_file(path: &Path, data: &[u8]) -> Result<(), IbctlError> {
    if path.as_os_str().is_empty() {
        return Err(IbctlError::InvalidArgument(
            "bundle output path must not be empty".to_owned(),
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(IbctlError::InvalidArgument(format!(
                    "refusing symlink or directory target '{}'",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(IbctlError::Io(err)),
    }

    let pid = std::process::id();
    for attempt in 0..16u32 {
        let tmp = path.with_file_name(format!(".ibctl-bundle-{pid}-{attempt}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(mut file) => {
                let res = (|| -> Result<(), std::io::Error> {
                    file.set_permissions(Permissions::from_mode(0o600))?;
                    file.write_all(data)?;
                    file.sync_all()?;
                    fs::rename(&tmp, path)?;
                    Ok(())
                })();
                if let Err(err) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(IbctlError::Io(err));
                }
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(IbctlError::Io(err)),
        }
    }

    Err(IbctlError::InvalidArgument(format!(
        "exhausted temporary filenames writing bundle '{}'",
        path.display()
    )))
}
