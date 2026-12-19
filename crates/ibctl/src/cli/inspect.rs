// SPDX-License-Identifier: Apache-2.0
//! Zero-SSH observability, live streaming, packet capture, and 0600 bundle download (`ibctl`).

use std::fs::{self, File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use aws_lc_rs::rand::{SystemRandom, generate};
use quatiara::v0::{LogEntry, PacketFrame};
use rustix::fs::{Mode, OFlags, open};

use super::InspectSubcommand;
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{OutputFormat, format_output, render_table, sanitize_cell};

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
        } => {
            let mut stream = client
                .stream_packet_capture(target, max_packets, snaplen)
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
                            Ok(Ok(Some(pkt))) => {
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
