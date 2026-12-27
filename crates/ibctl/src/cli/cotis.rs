// SPDX-License-Identifier: Apache-2.0
//! Workload Cotis lifecycle, snapshot/restore, hotplug, and Debug Cotis command handlers (`ibctl`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Duration;

use quatiara::spiffe::SpiffeId as ValidatedSpiffeId;
use quatiara::v0::{
    CotisRecord, CotisSpec, CotisTier, DebugSessionInput, DebugSessionOpen, DebugSessionOutput,
    DiskCacheMode, PrivateMount, ResourceLimits, SpiffeId, debug_session_input,
    debug_session_output,
};
use quatiara::validation::validate_debug_ttl_seconds;

use super::CotisSubcommand;
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    OutputFormat, format_cotis_state, format_cotis_tier, format_disk_cache_mode, format_output,
    render_table, sanitize_cell,
};

const DEFAULT_DEBUG_COLS: u32 = 80;
const DEFAULT_DEBUG_ROWS: u32 = 24;
const MAX_DEBUG_DIM: u32 = 1000;

pub(super) fn parse_env_var(raw: &str) -> Result<(String, String), IbctlError> {
    let Some((key, val)) = raw.split_once('=') else {
        return Err(IbctlError::InvalidArgument(
            "invalid --env entry (expected KEY=VALUE)".to_owned(),
        ));
    };
    if key.is_empty() || key.trim() != key || key.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
    {
        return Err(IbctlError::InvalidArgument(
            "invalid --env key (must be non-empty without whitespace or NUL bytes)".to_owned(),
        ));
    }
    if val.contains('\0') {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --env value for key '{}' (contains NUL byte)",
            sanitize_cell(key)
        )));
    }
    Ok((key.to_owned(), val.to_owned()))
}

pub(super) fn parse_mount_spec(raw: &str) -> Result<PrivateMount, IbctlError> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 || parts.len() > 4 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(IbctlError::InvalidArgument(format!(
            "invalid --mount '{raw}' (expected SRC:DST[:ro|:rw[:dax]])"
        )));
    }
    let mut access_mode: Option<bool> = None;
    let mut virtio_fs_dax = false;
    for opt_group in &parts[2..] {
        for flag in opt_group.split(',') {
            match flag {
                "ro" => {
                    if access_mode == Some(false) {
                        return Err(IbctlError::InvalidArgument(format!(
                            "contradictory --mount access flags in '{raw}'"
                        )));
                    }
                    access_mode = Some(true);
                }
                "rw" => {
                    if access_mode == Some(true) {
                        return Err(IbctlError::InvalidArgument(format!(
                            "contradictory --mount access flags in '{raw}'"
                        )));
                    }
                    access_mode = Some(false);
                }
                "dax" => virtio_fs_dax = true,
                _ => {
                    return Err(IbctlError::InvalidArgument(format!(
                        "unknown --mount option '{flag}' in '{raw}'"
                    )));
                }
            }
        }
    }
    let read_only = access_mode.unwrap_or(false);
    Ok(PrivateMount {
        source: parts[0].to_owned(),
        destination: parts[1].to_owned(),
        read_only,
        virtio_fs_dax,
    })
}

pub(super) fn validate_debug_session_open(
    debug_cotis_id: String,
    ttl_seconds: u32,
    cols: Option<u32>,
    rows: Option<u32>,
) -> Result<DebugSessionOpen, IbctlError> {
    if debug_cotis_id.trim().is_empty() {
        return Err(IbctlError::InvalidArgument(
            "debug_cotis_id must not be empty".to_owned(),
        ));
    }
    validate_debug_ttl_seconds(ttl_seconds)
        .map_err(|e| IbctlError::InvalidArgument(e.to_string()))?;
    let cols = cols.unwrap_or(DEFAULT_DEBUG_COLS);
    let rows = rows.unwrap_or(DEFAULT_DEBUG_ROWS);
    if !(1..=MAX_DEBUG_DIM).contains(&cols) || !(1..=MAX_DEBUG_DIM).contains(&rows) {
        return Err(IbctlError::InvalidArgument(format!(
            "terminal dimensions cols={cols} rows={rows} must be in 1..={MAX_DEBUG_DIM}"
        )));
    }
    Ok(DebugSessionOpen {
        debug_cotis_id,
        ttl_seconds,
        cols,
        rows,
    })
}

fn spawn_blocking_stdin_forwarder(tx: tokio::sync::mpsc::Sender<DebugSessionInput>) {
    let _ = std::thread::Builder::new()
        .name("ibctl-debug-stdin".to_owned())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx
                            .blocking_send(DebugSessionInput {
                                frame: Some(debug_session_input::Frame::Stdin(buf[..n].to_vec())),
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
}

pub(super) async fn exec_cotis_to_writer(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: CotisSubcommand,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
) -> Result<(), IbctlError> {
    match cmd {
        CotisSubcommand::DebugSession {
            id,
            ttl,
            cols,
            rows,
        } => {
            let open = validate_debug_session_open(id, ttl, cols, rows)?;
            let code =
                run_debug_session_interactive(client, out, open, writer, stream_timeout_secs, None)
                    .await?;
            if code != 0 {
                return Err(IbctlError::Io(std::io::Error::other(format!(
                    "debug session exited with code {code}"
                ))));
            }
            Ok(())
        }
        CotisSubcommand::Debug {
            target,
            image,
            ttl,
            ebpf_profiles,
            interactive: true,
            cols,
            rows,
        } => {
            let _ = validate_debug_session_open("placeholder".to_owned(), ttl, cols, rows)?;
            let r = client
                .attach_debug_cotis(target, image, ttl, ebpf_profiles)
                .await?;
            let open = validate_debug_session_open(r.debug_cotis_id, ttl, cols, rows)?;
            let code =
                run_debug_session_interactive(client, out, open, writer, stream_timeout_secs, None)
                    .await?;
            if code != 0 {
                return Err(IbctlError::Io(std::io::Error::other(format!(
                    "debug session exited with code {code}"
                ))));
            }
            Ok(())
        }
        other => {
            let rendered = exec_cotis(client, out, other).await?;
            writeln!(writer, "{rendered}")?;
            Ok(())
        }
    }
}

/// Runs `OpenDebugSession` streaming `scripted_stdin` (or `std::io::stdin()` when `None`)
/// into `DebugSessionInput` frames and writing decoded output frames to `writer`.
pub async fn run_debug_session_interactive(
    client: &IbitusClient,
    out: OutputFormat,
    open: DebugSessionOpen,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
    scripted_stdin: Option<Vec<u8>>,
) -> Result<i32, IbctlError> {
    let effective_secs = stream_timeout_secs.min(u64::from(open.ttl_seconds).saturating_add(5));
    let (tx, rx) = tokio::sync::mpsc::channel::<DebugSessionInput>(64);
    tx.send(DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(open)),
    })
    .await
    .map_err(|_| IbctlError::InvalidArgument("debug session input channel closed".to_owned()))?;

    let mut stream = client.open_debug_session(rx).await?;
    if let Some(bytes) = scripted_stdin {
        if !bytes.is_empty() {
            let _ = tx
                .send(DebugSessionInput {
                    frame: Some(debug_session_input::Frame::Stdin(bytes)),
                })
                .await;
        }
        drop(tx);
    } else {
        spawn_blocking_stdin_forwarder(tx);
    }

    let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(effective_secs));
    let mut exit_code: i32 = 0;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            res = async {
                match deadline {
                    Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                    None => Ok(stream.message().await),
                }
            } => {
                match res {
                    Ok(Ok(Some(msg))) => {
                        if let Some(code) = write_debug_output_frame(out, &msg, writer)? {
                            exit_code = code;
                        }
                        writer.flush()?;
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                        break;
                    }
                    Ok(Err(status)) => {
                        return Err(crate::client::ClientError::from(status).into());
                    }
                    Err(_elapsed) => {
                        break;
                    }
                }
            }
        }
    }

    writer.flush()?;
    Ok(exit_code)
}

fn write_debug_output_frame(
    out: OutputFormat,
    msg: &DebugSessionOutput,
    writer: &mut (dyn Write + Send),
) -> Result<Option<i32>, IbctlError> {
    let mut seen_exit = None;
    match msg.frame.as_ref() {
        Some(debug_session_output::Frame::AuditEventId(id)) => match out {
            OutputFormat::Json => {
                let line = serde_json::to_string(&serde_json::json!({
                    "type": "audit_event_id",
                    "audit_event_id": id,
                }))?;
                writeln!(writer, "{line}")?;
            }
            OutputFormat::Table => {
                writeln!(writer, "[audit_event_id: {}]", sanitize_cell(id))?;
            }
        },
        Some(debug_session_output::Frame::Stdout(bytes)) => {
            let text = String::from_utf8_lossy(bytes);
            match out {
                OutputFormat::Json => {
                    let line = serde_json::to_string(&serde_json::json!({
                        "type": "stdout",
                        "data": text,
                    }))?;
                    writeln!(writer, "{line}")?;
                }
                OutputFormat::Table => {
                    writer.write_all(bytes)?;
                }
            }
        }
        Some(debug_session_output::Frame::Stderr(bytes)) => {
            let text = String::from_utf8_lossy(bytes);
            match out {
                OutputFormat::Json => {
                    let line = serde_json::to_string(&serde_json::json!({
                        "type": "stderr",
                        "data": text,
                    }))?;
                    writeln!(writer, "{line}")?;
                }
                OutputFormat::Table => {
                    writer.write_all(bytes)?;
                }
            }
        }
        Some(debug_session_output::Frame::ExitCode(code)) => {
            seen_exit = Some(*code);
            match out {
                OutputFormat::Json => {
                    let line = serde_json::to_string(&serde_json::json!({
                        "type": "exit_code",
                        "exit_code": code,
                    }))?;
                    writeln!(writer, "{line}")?;
                }
                OutputFormat::Table => {
                    writeln!(writer, "[exit_code: {code}]")?;
                }
            }
        }
        None => {}
    }
    Ok(seen_exit)
}

pub(super) async fn exec_cotis(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: CotisSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        CotisSubcommand::Allocate {
            id,
            tier,
            image,
            mut command,
            command_args,
            env,
            mounts,
            disk_cache_mode,
            workload_spiffe_id,
            trusted,
            io_uring,
            memory_mb,
            cpu_quota_micros,
            cpu_period_micros,
            pids_max,
            io_weight,
        } => {
            command.extend(command_args);
            let mut env_map = HashMap::with_capacity(env.len());
            for item in &env {
                let (k, v) = parse_env_var(item)?;
                env_map.insert(k, v);
            }
            let mut parsed_mounts = Vec::with_capacity(mounts.len());
            for m in &mounts {
                parsed_mounts.push(parse_mount_spec(m)?);
            }
            let spiffe = match workload_spiffe_id {
                Some(raw) => {
                    let parsed = ValidatedSpiffeId::parse(&raw).map_err(|e| {
                        IbctlError::InvalidArgument(format!("invalid --workload-spiffe-id: {e}"))
                    })?;
                    Some(SpiffeId {
                        trust_domain: parsed.trust_domain().to_owned(),
                        path: parsed.path().to_owned(),
                    })
                }
                None => None,
            };

            let tier_proto: CotisTier = tier.into();
            let resolved_cache_mode = match disk_cache_mode {
                Some(explicit) => DiskCacheMode::from(explicit) as i32,
                None => match tier_proto {
                    CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful => {
                        DiskCacheMode::Writeback as i32
                    }
                    _ => DiskCacheMode::Unspecified as i32,
                },
            };

            let r = client
                .allocate_cotis(CotisSpec {
                    cotis_id: id,
                    tier: tier_proto as i32,
                    image_ref: image,
                    command,
                    env: env_map,
                    limits: Some(ResourceLimits {
                        memory_max_bytes: memory_mb.saturating_mul(1024 * 1024),
                        cpu_quota_micros,
                        cpu_period_micros,
                        pids_max,
                        io_weight,
                    }),
                    mounts: parsed_mounts,
                    trusted_workload: trusted,
                    requires_io_uring: io_uring,
                    disk_cache_mode: resolved_cache_mode,
                    workload_spiffe_id: spiffe,
                    trust_attestation: Vec::new(),
                })
                .await?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Start { id } => {
            let r = client.start_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Stop { id, grace } => {
            let r = client
                .stop_cotis(id, grace)
                .await?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Freeze { id } => {
            let r = client.freeze_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Thaw { id } => {
            let r = client.thaw_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Free { id } => {
            let r = client.free_cotis(id.clone()).await?;
            let view = serde_json::json!({ "cotis_id": id, "removed": r.removed });
            format_output(out, &view, || {
                render_table(&["COTIS_ID", "REMOVED"], &[vec![id, r.removed.to_string()]])
            })
        }
        CotisSubcommand::Get { id } => {
            let r = client.get_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::List => {
            let r = client.list_cotes().await?;
            let items: Vec<serde_json::Value> = r
                .cotes
                .iter()
                .map(|c| {
                    let id = c.spec.as_ref().map_or("", |s| s.cotis_id.as_str());
                    let tier = c
                        .spec
                        .as_ref()
                        .map_or("UNSPECIFIED", |s| format_cotis_tier(s.tier));
                    let pids_max = c
                        .spec
                        .as_ref()
                        .and_then(|s| s.limits.as_ref())
                        .map_or(0, |l| l.pids_max);
                    serde_json::json!({
                        "cotis_id": id,
                        "tier": tier,
                        "state": format_cotis_state(c.state),
                        "pid": c.pid,
                        "pids_max": pids_max,
                    })
                })
                .collect();
            format_output(out, &items, || {
                let rows: Vec<Vec<String>> = r
                    .cotes
                    .iter()
                    .map(|c| {
                        let id = c.spec.as_ref().map_or("", |s| s.cotis_id.as_str());
                        let tier = c
                            .spec
                            .as_ref()
                            .map_or("UNSPECIFIED", |s| format_cotis_tier(s.tier));
                        vec![
                            id.to_owned(),
                            tier.to_owned(),
                            format_cotis_state(c.state).to_owned(),
                            c.pid.to_string(),
                        ]
                    })
                    .collect();
                render_table(&["COTIS_ID", "TIER", "STATE", "PID"], &rows)
            })
        }
        CotisSubcommand::Snapshot { id, snapshot_id } => {
            let r = client.snapshot_cotis(id.clone(), snapshot_id).await?;
            let view = serde_json::json!({
                "cotis_id": id,
                "snapshot_id": r.snapshot_id,
                "digest_sha256": r.digest_sha256,
            });
            format_output(out, &view, || {
                render_table(
                    &["COTIS_ID", "SNAPSHOT_ID", "DIGEST_SHA256"],
                    &[vec![id, r.snapshot_id, r.digest_sha256]],
                )
            })
        }
        CotisSubcommand::Restore {
            id,
            snapshot_id,
            allow_dirty_disk_restore,
        } => {
            let r = client
                .restore_cotis(id, snapshot_id, allow_dirty_disk_restore)
                .await?;
            let rec = r.cotis.unwrap_or_default();
            format_cotis_record(out, &rec)
        }
        CotisSubcommand::Hotplug {
            id,
            memory_mb,
            pids_max,
            cpu_quota_micros,
            cpu_period_micros,
            io_weight,
        } => {
            if memory_mb.is_none()
                && pids_max.is_none()
                && cpu_quota_micros.is_none()
                && cpu_period_micros.is_none()
                && io_weight.is_none()
            {
                return Err(IbctlError::InvalidArgument(
                    "cotis hotplug requires at least one updated resource flag".to_owned(),
                ));
            }
            if memory_mb == Some(0)
                || pids_max == Some(0)
                || cpu_quota_micros == Some(0)
                || cpu_period_micros == Some(0)
                || io_weight == Some(0)
            {
                return Err(IbctlError::InvalidArgument(
                    "cotis hotplug resource flag values must be positive".to_owned(),
                ));
            }
            // Send a single atomic partial patch; `ocad` merges positive fields under its lock.
            let patch = ResourceLimits {
                memory_max_bytes: memory_mb.unwrap_or(0).saturating_mul(1024 * 1024),
                cpu_quota_micros: cpu_quota_micros.unwrap_or(0),
                cpu_period_micros: cpu_period_micros.unwrap_or(0),
                pids_max: pids_max.unwrap_or(0),
                io_weight: io_weight.unwrap_or(0),
            };
            let r = client
                .hotplug_resources(id, patch)
                .await?
                .cotis
                .unwrap_or_default();
            format_cotis_record(out, &r)
        }
        CotisSubcommand::Debug {
            target,
            image,
            ttl,
            ebpf_profiles,
            interactive: false,
            ..
        } => {
            let r = client
                .attach_debug_cotis(target, image, ttl, ebpf_profiles)
                .await?;
            let view = serde_json::json!({
                "debug_cotis_id": r.debug_cotis_id,
                "expires_unix_ms": r.expires_unix_ms,
            });
            format_output(out, &view, || {
                render_table(
                    &["DEBUG_COTIS_ID", "EXPIRES_UNIX_MS"],
                    &[vec![r.debug_cotis_id, r.expires_unix_ms.to_string()]],
                )
            })
        }
        CotisSubcommand::DebugSession { .. }
        | CotisSubcommand::Debug {
            interactive: true, ..
        } => Err(IbctlError::InvalidArgument(
            "interactive debug session is not supported in buffered/fan-out mode".to_owned(),
        )),
    }
}

fn format_cotis_record(out: OutputFormat, rec: &CotisRecord) -> Result<String, IbctlError> {
    let spec = rec.spec.as_ref();
    let cotis_id = spec.map_or("", |s| s.cotis_id.as_str());
    let tier = spec.map_or("UNSPECIFIED", |s| format_cotis_tier(s.tier));
    let state = format_cotis_state(rec.state);
    let disk_cache_mode = spec.map_or("UNSPECIFIED", |s| format_disk_cache_mode(s.disk_cache_mode));
    let limits = spec.and_then(|s| s.limits.as_ref());
    let memory_max_bytes = limits.map_or(0, |l| l.memory_max_bytes);
    let pids_max = limits.map_or(0, |l| l.pids_max);
    let cpu_quota_micros = limits.map_or(0, |l| l.cpu_quota_micros);
    let cpu_period_micros = limits.map_or(0, |l| l.cpu_period_micros);
    let io_weight = limits.map_or(0, |l| l.io_weight);

    let view = serde_json::json!({
        "cotis_id": cotis_id,
        "tier": tier,
        "state": state,
        "pid": rec.pid,
        "memory_max_bytes": memory_max_bytes,
        "pids_max": pids_max,
        "cpu_quota_micros": cpu_quota_micros,
        "cpu_period_micros": cpu_period_micros,
        "io_weight": io_weight,
        "disk_cache_mode": disk_cache_mode,
        "created_unix_ms": rec.created_unix_ms,
    });
    format_output(out, &view, || {
        render_table(
            &["COTIS_ID", "TIER", "STATE", "PID", "MEM_BYTES", "PIDS_MAX"],
            &[vec![
                cotis_id.to_owned(),
                tier.to_owned(),
                state.to_owned(),
                rec.pid.to_string(),
                memory_max_bytes.to_string(),
                pids_max.to_string(),
            ]],
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_and_mount_flags_strictly() {
        assert_eq!(
            parse_env_var("FOO=bar=baz").unwrap(),
            ("FOO".to_owned(), "bar=baz".to_owned())
        );
        assert!(parse_env_var("MISSING_EQ").is_err());
        assert!(parse_env_var("=emptykey").is_err());
        assert!(parse_env_var(" FOO=1").is_err());
        assert!(parse_env_var("FOO =1").is_err());
        assert!(parse_env_var("FOO\tBAR=1").is_err());

        let err_missing = parse_env_var("my-raw-secret-no-eq")
            .unwrap_err()
            .to_string();
        assert!(!err_missing.contains("my-raw-secret-no-eq"));
        let err_nul = parse_env_var("API_SECRET=super-secret\0")
            .unwrap_err()
            .to_string();
        assert!(err_nul.contains("API_SECRET"));
        assert!(!err_nul.contains("super-secret"));

        let m_ro_dax = parse_mount_spec("/var/lib/ibitus/images/x:/data:ro:dax").unwrap();
        assert!(m_ro_dax.read_only);
        assert!(m_ro_dax.virtio_fs_dax);

        let m_rw = parse_mount_spec("/var/lib/ibitus/volumes/v1:/mnt:rw").unwrap();
        assert!(!m_rw.read_only);
        assert!(!m_rw.virtio_fs_dax);

        assert!(parse_mount_spec("/a:/b:ro:rw").is_err());
        assert!(parse_mount_spec("/a:/b:rw:ro").is_err());
        assert!(parse_mount_spec("/a:/b:ro,rw").is_err());
        assert!(parse_mount_spec("/only-one").is_err());
        assert!(parse_mount_spec("/a:/b:badopt").is_err());
    }

    #[test]
    fn validates_debug_session_open_bounds() {
        let ok = validate_debug_session_open("dbg-app-01".to_owned(), 60, None, None).unwrap();
        assert_eq!(ok.cols, DEFAULT_DEBUG_COLS);
        assert_eq!(ok.rows, DEFAULT_DEBUG_ROWS);
        assert_eq!(ok.ttl_seconds, 60);

        assert!(validate_debug_session_open("".to_owned(), 60, None, None).is_err());
        assert!(validate_debug_session_open("dbg-1".to_owned(), 0, None, None).is_err());
        assert!(validate_debug_session_open("dbg-1".to_owned(), 901, None, None).is_err());
        assert!(validate_debug_session_open("dbg-1".to_owned(), 60, Some(0), None).is_err());
        assert!(validate_debug_session_open("dbg-1".to_owned(), 60, None, Some(0)).is_err());
        assert!(validate_debug_session_open("dbg-1".to_owned(), 60, Some(1001), None).is_err());
    }
}
