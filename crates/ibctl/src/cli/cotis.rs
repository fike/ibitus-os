// SPDX-License-Identifier: Apache-2.0
//! Workload Cotis lifecycle, snapshot/restore, hotplug, and Debug Cotis command handlers (`ibctl`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::Duration;

use quatiara::spiffe::SpiffeId as ValidatedSpiffeId;
use quatiara::v0::{
    AttachCotisInput, AttachCotisOpen, CotisLogStream, CotisRecord, CotisSpec, CotisStats,
    CotisTier, DebugSessionInput, DebugSessionOpen, DebugSessionOutput, DebugSessionResize,
    DiskCacheMode, ExecCotisInput, ExecCotisOpen, ExecCotisResize, PortForwardCotisInput,
    PortForwardCotisOpen, PrivateMount, ResourceLimits, SpiffeId, attach_cotis_input,
    attach_cotis_output, debug_session_input, debug_session_output, exec_cotis_input,
    exec_cotis_output, port_forward_cotis_input, port_forward_cotis_output,
};
use quatiara::validation::validate_debug_ttl_seconds;
use rustix::termios::{self, OptionalActions, Termios};

use super::{
    CotisAllocateArgs, CotisAttachArgs, CotisExecArgs, CotisPortForwardArgs, CotisSubcommand,
};
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{
    OutputFormat, RenderOptions, format_bytes_human, format_cotis_state, format_cotis_tier,
    format_disk_cache_mode, format_output, format_output_with_wide, format_unix_ms_rfc3339,
    render_table_with_options, sanitize_cell,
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
        ..Default::default()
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

struct RawTerminalGuard(Termios);

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(std::io::stdin(), OptionalActions::Now, &self.0);
    }
}

fn detect_terminal_size() -> Option<(u32, u32)> {
    let ws = if termios::isatty(std::io::stdin()) {
        termios::tcgetwinsize(std::io::stdin()).ok()
    } else if termios::isatty(std::io::stdout()) {
        termios::tcgetwinsize(std::io::stdout()).ok()
    } else {
        None
    }?;
    if ws.ws_col == 0 || ws.ws_row == 0 {
        return None;
    }
    Some((
        u32::from(ws.ws_col).clamp(1, MAX_DEBUG_DIM),
        u32::from(ws.ws_row).clamp(1, MAX_DEBUG_DIM),
    ))
}

fn enter_raw_mode_if_tty() -> Option<RawTerminalGuard> {
    if !termios::isatty(std::io::stdin()) {
        return None;
    }
    let orig = termios::tcgetattr(std::io::stdin()).ok()?;
    let mut raw = orig.clone();
    raw.make_raw();
    termios::tcsetattr(std::io::stdin(), OptionalActions::Now, &raw).ok()?;
    Some(RawTerminalGuard(orig))
}

fn spawn_blocking_stdin_forwarder(
    tx: tokio::sync::mpsc::Sender<DebugSessionInput>,
    send_close_on_eof: bool,
) {
    let _ = std::thread::Builder::new()
        .name("ibctl-debug-stdin".to_owned())
        .spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; 4096];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        if send_close_on_eof {
                            let _ = tx.blocking_send(DebugSessionInput {
                                frame: Some(debug_session_input::Frame::Close(true)),
                            });
                        }
                        break;
                    }
                    Err(_) => break,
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

fn resolve_debug_dims(cols: Option<u32>, rows: Option<u32>) -> (Option<u32>, Option<u32>) {
    if cols.is_some() && rows.is_some() {
        return (cols, rows);
    }
    let detected = detect_terminal_size();
    (
        cols.or_else(|| detected.map(|(c, _)| c)),
        rows.or_else(|| detected.map(|(_, r)| r)),
    )
}

pub(super) async fn exec_cotis_to_writer(
    client: &IbitusClient,
    opts: RenderOptions,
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
            let (cols, rows) = resolve_debug_dims(cols, rows);
            let open = validate_debug_session_open(id, ttl, cols, rows)?;
            let code = run_debug_session_interactive_with_stderr(
                client,
                opts.format,
                open,
                writer,
                &mut std::io::stderr(),
                stream_timeout_secs,
                None,
            )
            .await?;
            if code != 0 {
                return Err(IbctlError::DebugSessionExited(code));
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
            let (cols, rows) = resolve_debug_dims(cols, rows);
            let _ = validate_debug_session_open("placeholder".to_owned(), ttl, cols, rows)?;
            let r = client
                .attach_debug_cotis(target, image, ttl, ebpf_profiles)
                .await?;
            let _ = writeln!(
                std::io::stderr(),
                "ibctl: attached debug cotis {}",
                sanitize_cell(&r.debug_cotis_id)
            );
            let open = validate_debug_session_open(r.debug_cotis_id, ttl, cols, rows)?;
            let code = run_debug_session_interactive_with_stderr(
                client,
                opts.format,
                open,
                writer,
                &mut std::io::stderr(),
                stream_timeout_secs,
                None,
            )
            .await?;
            if code != 0 {
                return Err(IbctlError::DebugSessionExited(code));
            }
            Ok(())
        }
        CotisSubcommand::Logs {
            id,
            follow,
            tail,
            since_unix_ms,
        } => {
            let mut stream = client
                .stream_cotis_logs(id, follow, tail, since_unix_ms)
                .await?;
            let deadline =
                tokio::time::Instant::now().checked_add(Duration::from_secs(stream_timeout_secs));
            loop {
                tokio::select! {
                    _ = async {
                        if follow {
                            let _ = tokio::signal::ctrl_c().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => break,
                    res = async {
                        match deadline {
                            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                            None => Ok(stream.message().await),
                        }
                    } => {
                        match res {
                            Ok(Ok(Some(entry))) => {
                                let stream_name = match CotisLogStream::try_from(entry.stream) {
                                    Ok(CotisLogStream::Stdout) => "stdout",
                                    Ok(CotisLogStream::Stderr) => "stderr",
                                    _ => "unknown",
                                };
                                let text = String::from_utf8_lossy(&entry.message);
                                match opts.format {
                                    OutputFormat::Json => {
                                        let line = serde_json::to_string(&serde_json::json!({
                                            "timestamp_unix_ms": entry.timestamp_unix_ms,
                                            "stream": stream_name,
                                            "message": text,
                                            "partial": entry.partial,
                                        }))?;
                                        writeln!(writer, "{line}")?;
                                    }
                                    OutputFormat::Table | OutputFormat::Wide => {
                                        let ts = format_unix_ms_rfc3339(entry.timestamp_unix_ms);
                                        let clean = sanitize_cell(&text);
                                        writeln!(writer, "{ts}  {stream_name}  {clean}")?;
                                    }
                                }
                                writer.flush()?;
                            }
                            Ok(Ok(None)) => break,
                            Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => break,
                            Ok(Err(status)) => {
                                return Err(crate::client::ClientError::from(status).into());
                            }
                            Err(_elapsed) => break,
                        }
                    }
                }
            }
            Ok(())
        }
        CotisSubcommand::Exec(exec_args) => {
            let code = run_cotis_exec(client, opts.format, *exec_args, writer, stream_timeout_secs)
                .await?;
            if code != 0 {
                return Err(IbctlError::DebugSessionExited(code));
            }
            Ok(())
        }
        CotisSubcommand::Attach(attach_args) => {
            let code = run_cotis_attach(
                client,
                opts.format,
                *attach_args,
                writer,
                stream_timeout_secs,
            )
            .await?;
            if code != 0 {
                return Err(IbctlError::DebugSessionExited(code));
            }
            Ok(())
        }
        CotisSubcommand::PortForward(pf_args) => {
            run_cotis_port_forward(client, *pf_args, writer, stream_timeout_secs).await
        }
        other => {
            let rendered = exec_cotis(client, opts, other).await?;
            writeln!(writer, "{rendered}")?;
            Ok(())
        }
    }
}

/// Runs `OpenDebugSession` streaming `scripted_stdin` (or `std::io::stdin()` when `None`)
/// into `DebugSessionInput` frames, writing stdout frames to `writer` and remote stderr
/// frames (in `table` mode) to `std::io::stderr()`.
pub async fn run_debug_session_interactive(
    client: &IbitusClient,
    out: OutputFormat,
    open: DebugSessionOpen,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
    scripted_stdin: Option<Vec<u8>>,
) -> Result<i32, IbctlError> {
    run_debug_session_interactive_with_stderr(
        client,
        out,
        open,
        writer,
        &mut std::io::stderr(),
        stream_timeout_secs,
        scripted_stdin,
    )
    .await
}

/// Runs `OpenDebugSession` with explicit `stdout_writer` and `stderr_writer` sinks, RAII raw
/// `termios` mode + `Ctrl+C` passthrough on TTYs, `SIGWINCH` resize events, explicit `Close(true)`
/// shutdown frames, and non-zero timeout error reporting.
pub async fn run_debug_session_interactive_with_stderr(
    client: &IbitusClient,
    out: OutputFormat,
    open: DebugSessionOpen,
    stdout_writer: &mut (dyn Write + Send),
    stderr_writer: &mut (dyn Write + Send),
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
    let mut _raw_guard: Option<RawTerminalGuard> = None;
    let is_interactive_tty = if let Some(bytes) = scripted_stdin {
        if !bytes.is_empty() {
            let _ = tx
                .send(DebugSessionInput {
                    frame: Some(debug_session_input::Frame::Stdin(bytes)),
                })
                .await;
        }
        false
    } else {
        _raw_guard = enter_raw_mode_if_tty();
        let is_tty = _raw_guard.is_some();
        spawn_blocking_stdin_forwarder(tx.clone(), is_tty);
        is_tty
    };

    let mut sigwinch = if is_interactive_tty {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok()
    } else {
        None
    };

    let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(effective_secs));
    let mut exit_code: i32 = 0;
    let mut timed_out = false;
    let mut stdout_san = DebugStreamSanitizer::default();
    let mut stderr_san = DebugStreamSanitizer::default();

    loop {
        tokio::select! {
            _ = async {
                if is_interactive_tty {
                    std::future::pending::<()>().await;
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            } => {
                let _ = tx.send(DebugSessionInput {
                    frame: Some(debug_session_input::Frame::Close(true)),
                }).await;
                break;
            }
            sig = async {
                match sigwinch.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            } => {
                if sig.is_some()
                    && let Some((cols, rows)) = detect_terminal_size()
                {
                    let _ = tx.send(DebugSessionInput {
                        frame: Some(debug_session_input::Frame::Resize(DebugSessionResize {
                            cols,
                            rows,
                        })),
                    }).await;
                }
            }
            res = async {
                match deadline {
                    Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
                    None => Ok(stream.message().await),
                }
            } => {
                match res {
                    Ok(Ok(Some(msg))) => {
                        if let Some(code) = write_debug_output_frame_sanitized(
                            out,
                            &msg,
                            stdout_writer,
                            stderr_writer,
                            &mut stdout_san,
                            &mut stderr_san,
                        )? {
                            exit_code = code;
                        }
                        stdout_writer.flush()?;
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(status)) if status.code() == tonic::Code::DeadlineExceeded => {
                        timed_out = true;
                        let _ = tx.send(DebugSessionInput {
                            frame: Some(debug_session_input::Frame::Close(true)),
                        }).await;
                        break;
                    }
                    Ok(Err(status)) => {
                        return Err(crate::client::ClientError::from(status).into());
                    }
                    Err(_elapsed) => {
                        timed_out = true;
                        let _ = tx.send(DebugSessionInput {
                            frame: Some(debug_session_input::Frame::Close(true)),
                        }).await;
                        break;
                    }
                }
            }
        }
    }

    stdout_writer.flush()?;
    stderr_writer.flush()?;
    if timed_out {
        return Err(IbctlError::DebugSessionTimedOut(effective_secs));
    }
    Ok(exit_code)
}

#[derive(Default)]
enum SanState {
    #[default]
    Normal,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Dcs,
    DcsEsc,
}

/// Stateful stream sanitizer stripping ANSI CSI/OSC/DCS/C0/C1/bidi sequences across chunk
/// boundaries while preserving `\n`, `\r`, and `\t` (`#97.4`).
#[derive(Default)]
struct DebugStreamSanitizer {
    state: SanState,
}

impl DebugStreamSanitizer {
    fn sanitize(&mut self, bytes: &[u8]) -> Vec<u8> {
        let text = String::from_utf8_lossy(bytes);
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            match self.state {
                SanState::Normal => {
                    if ch == '\x1b' {
                        self.state = SanState::Esc;
                    } else if matches!(ch, '\n' | '\r' | '\t') {
                        out.push(ch);
                    } else {
                        let code = ch as u32;
                        if code < 0x20
                            || code == 0x7f
                            || (0x80..=0x9f).contains(&code)
                            || code == 0x061c
                            || code == 0x200e
                            || code == 0x200f
                            || (0x202a..=0x202e).contains(&code)
                            || (0x2066..=0x2069).contains(&code)
                        {
                            continue;
                        }
                        out.push(ch);
                    }
                }
                SanState::Esc => {
                    self.state = match ch {
                        '[' => SanState::Csi,
                        ']' => SanState::Osc,
                        'P' | '_' | '^' | 'X' => SanState::Dcs,
                        _ => SanState::Normal,
                    };
                }
                SanState::Csi => {
                    if ('@'..='~').contains(&ch) {
                        self.state = SanState::Normal;
                    }
                }
                SanState::Osc => {
                    if ch == '\x07' {
                        self.state = SanState::Normal;
                    } else if ch == '\x1b' {
                        self.state = SanState::OscEsc;
                    }
                }
                SanState::OscEsc => {
                    if ch == '\\' {
                        self.state = SanState::Normal;
                    } else if ch != '\x1b' {
                        self.state = SanState::Osc;
                    }
                }
                SanState::Dcs => {
                    if ch == '\x1b' {
                        self.state = SanState::DcsEsc;
                    }
                }
                SanState::DcsEsc => {
                    if ch == '\\' {
                        self.state = SanState::Normal;
                    } else if ch != '\x1b' {
                        self.state = SanState::Dcs;
                    }
                }
            }
        }
        out.into_bytes()
    }
}

#[cfg(test)]
fn write_debug_output_frame(
    out: OutputFormat,
    msg: &DebugSessionOutput,
    stdout_writer: &mut (dyn Write + Send),
    stderr_writer: &mut (dyn Write + Send),
) -> Result<Option<i32>, IbctlError> {
    let mut out_san = DebugStreamSanitizer::default();
    let mut err_san = DebugStreamSanitizer::default();
    write_debug_output_frame_sanitized(
        out,
        msg,
        stdout_writer,
        stderr_writer,
        &mut out_san,
        &mut err_san,
    )
}

fn write_debug_output_frame_sanitized(
    out: OutputFormat,
    msg: &DebugSessionOutput,
    stdout_writer: &mut (dyn Write + Send),
    stderr_writer: &mut (dyn Write + Send),
    stdout_san: &mut DebugStreamSanitizer,
    stderr_san: &mut DebugStreamSanitizer,
) -> Result<Option<i32>, IbctlError> {
    let mut seen_exit = None;
    match msg.frame.as_ref() {
        Some(debug_session_output::Frame::AuditEventId(id)) => match out {
            OutputFormat::Json => {
                let line = serde_json::to_string(&serde_json::json!({
                    "type": "audit_event_id",
                    "audit_event_id": id,
                }))?;
                writeln!(stdout_writer, "{line}")?;
            }
            OutputFormat::Table | OutputFormat::Wide => {
                writeln!(stdout_writer, "[audit_event_id: {}]", sanitize_cell(id))?;
            }
        },
        Some(debug_session_output::Frame::Stdout(bytes)) => match out {
            OutputFormat::Json => {
                let text = String::from_utf8_lossy(bytes);
                let line = serde_json::to_string(&serde_json::json!({
                    "type": "stdout",
                    "data": text,
                }))?;
                writeln!(stdout_writer, "{line}")?;
            }
            OutputFormat::Table | OutputFormat::Wide => {
                let clean = stdout_san.sanitize(bytes);
                stdout_writer.write_all(&clean)?;
            }
        },
        Some(debug_session_output::Frame::Stderr(bytes)) => match out {
            OutputFormat::Json => {
                let text = String::from_utf8_lossy(bytes);
                let line = serde_json::to_string(&serde_json::json!({
                    "type": "stderr",
                    "data": text,
                }))?;
                writeln!(stdout_writer, "{line}")?;
            }
            OutputFormat::Table | OutputFormat::Wide => {
                let clean = stderr_san.sanitize(bytes);
                stderr_writer.write_all(&clean)?;
                stderr_writer.flush()?;
            }
        },
        Some(debug_session_output::Frame::ExitCode(code)) => {
            seen_exit = Some(*code);
            match out {
                OutputFormat::Json => {
                    let line = serde_json::to_string(&serde_json::json!({
                        "type": "exit_code",
                        "exit_code": code,
                    }))?;
                    writeln!(stdout_writer, "{line}")?;
                }
                OutputFormat::Table | OutputFormat::Wide => {
                    writeln!(stdout_writer, "[exit_code: {code}]")?;
                }
            }
        }
        None => {}
    }
    Ok(seen_exit)
}

pub(super) async fn exec_cotis(
    client: &IbitusClient,
    opts: RenderOptions,
    cmd: CotisSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        CotisSubcommand::Allocate(alloc) => {
            let CotisAllocateArgs {
                id,
                tier,
                image,
                mut command,
                command_args,
                env,
                mounts,
                disk_cache_mode,
                workload_spiffe_id,
                parent_cotis_id,
                trusted,
                io_uring,
                memory_mb,
                cpu_quota_micros,
                cpu_period_micros,
                pids_max,
                io_weight,
            } = *alloc;
            super::validate_allocate_command_tokens(&command)?;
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
                    parent_cotis_id: parent_cotis_id.unwrap_or_default(),
                })
                .await?
                .cotis
                .unwrap_or_default();
            format_cotis_record(opts, &r)
        }
        CotisSubcommand::Start { id } => {
            let r = client.start_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(opts, &r)
        }
        CotisSubcommand::Stop { id, grace } => {
            let r = client
                .stop_cotis(id, grace)
                .await?
                .cotis
                .unwrap_or_default();
            format_cotis_record(opts, &r)
        }
        CotisSubcommand::Freeze { id } => {
            let r = client.freeze_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(opts, &r)
        }
        CotisSubcommand::Thaw { id } => {
            let r = client.thaw_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(opts, &r)
        }
        CotisSubcommand::Free {
            id,
            yes: _,
            dry_run: _,
        } => {
            let r = client.free_cotis(id.clone()).await?;
            let view = serde_json::json!({ "cotis_id": id, "removed": r.removed });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["COTIS_ID", "REMOVED"],
                    &[vec![id, r.removed.to_string()]],
                    opts,
                )
            })
        }
        CotisSubcommand::Get { id } => {
            let r = client.get_cotis(id).await?.cotis.unwrap_or_default();
            format_cotis_record(opts, &r)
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
                    let limits = c.spec.as_ref().and_then(|s| s.limits.as_ref());
                    let pids_max = limits.map_or(0, |l| l.pids_max);
                    let memory_max_bytes = limits.map_or(0, |l| l.memory_max_bytes);
                    let parent_id = c.spec.as_ref().map_or("", |s| s.parent_cotis_id.as_str());
                    serde_json::json!({
                        "cotis_id": id,
                        "tier": tier,
                        "state": format_cotis_state(c.state),
                        "pid": c.pid,
                        "pids_max": pids_max,
                        "memory_max_bytes": memory_max_bytes,
                        "created_unix_ms": c.created_unix_ms,
                        "parent_cotis_id": parent_id,
                    })
                })
                .collect();
            format_output_with_wide(
                opts,
                &items,
                || {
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
                    render_table_with_options(&["COTIS_ID", "TIER", "STATE", "PID"], &rows, opts)
                },
                || {
                    let rows: Vec<Vec<String>> = r
                        .cotes
                        .iter()
                        .map(|c| {
                            let spec = c.spec.as_ref();
                            let id = spec.map_or("", |s| s.cotis_id.as_str());
                            let tier = spec.map_or("UNSPECIFIED", |s| format_cotis_tier(s.tier));
                            let limits = spec.and_then(|s| s.limits.as_ref());
                            let pids_max = limits.map_or(0, |l| l.pids_max);
                            let mem_max = limits.map_or(0, |l| l.memory_max_bytes);
                            let parent = spec
                                .map(|s| s.parent_cotis_id.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("-");
                            vec![
                                id.to_owned(),
                                tier.to_owned(),
                                format_cotis_state(c.state).to_owned(),
                                c.pid.to_string(),
                                pids_max.to_string(),
                                format_bytes_human(mem_max),
                                format_unix_ms_rfc3339(c.created_unix_ms),
                                parent.to_owned(),
                            ]
                        })
                        .collect();
                    render_table_with_options(
                        &[
                            "COTIS_ID",
                            "TIER",
                            "STATE",
                            "PID",
                            "PIDS_MAX",
                            "MEMORY_MAX",
                            "CREATED",
                            "PARENT_ID",
                        ],
                        &rows,
                        opts,
                    )
                },
            )
        }
        CotisSubcommand::Stats { id } => {
            let stats_list: Vec<CotisStats> = match id {
                Some(cotis_id) => client
                    .cotis_stats(cotis_id)
                    .await?
                    .stats
                    .into_iter()
                    .collect(),
                None => client.list_cotis_stats().await?.stats,
            };
            format_cotis_stats_list(opts, &stats_list)
        }
        CotisSubcommand::Snapshot { id, snapshot_id } => {
            let r = client.snapshot_cotis(id.clone(), snapshot_id).await?;
            let view = serde_json::json!({
                "cotis_id": id,
                "snapshot_id": r.snapshot_id,
                "digest_sha256": r.digest_sha256,
            });
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["COTIS_ID", "SNAPSHOT_ID", "DIGEST_SHA256"],
                    &[vec![id, r.snapshot_id, r.digest_sha256]],
                    opts,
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
            format_cotis_record(opts, &rec)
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
            format_cotis_record(opts, &r)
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
            format_output(opts.format, &view, || {
                render_table_with_options(
                    &["DEBUG_COTIS_ID", "EXPIRES_UNIX_MS"],
                    &[vec![r.debug_cotis_id, r.expires_unix_ms.to_string()]],
                    opts,
                )
            })
        }
        CotisSubcommand::DebugSession { .. }
        | CotisSubcommand::Debug {
            interactive: true, ..
        }
        | CotisSubcommand::Logs { .. }
        | CotisSubcommand::Exec(_)
        | CotisSubcommand::Attach(_)
        | CotisSubcommand::PortForward(_) => Err(IbctlError::InvalidArgument(
            "interactive/streaming cotis command is not supported in buffered/fan-out mode"
                .to_owned(),
        )),
    }
}

fn format_cotis_stats_list(
    opts: RenderOptions,
    stats_list: &[CotisStats],
) -> Result<String, IbctlError> {
    let items: Vec<serde_json::Value> = stats_list
        .iter()
        .map(|s| {
            let cpu = s.cpu.as_ref();
            let mem = s.memory.as_ref();
            let blk = s.blkio.as_ref();
            let net = s.network.as_ref();
            serde_json::json!({
                "cotis_id": s.cotis_id,
                "timestamp_unix_ms": s.timestamp_unix_ms,
                "pids_current": s.pids_current,
                "cpu_usage_nanos": cpu.map_or(0, |c| c.usage_nanos),
                "cpu_throttled_periods": cpu.map_or(0, |c| c.throttled_periods),
                "memory_current_bytes": mem.map_or(0, |m| m.current_bytes),
                "memory_rss_bytes": mem.map_or(0, |m| m.rss_bytes),
                "memory_oom_kills": mem.map_or(0, |m| m.oom_kills),
                "blkio_read_bytes": blk.map_or(0, |b| b.read_bytes),
                "blkio_write_bytes": blk.map_or(0, |b| b.write_bytes),
                "net_rx_bytes": net.map_or(0, |n| n.rx_bytes),
                "net_tx_bytes": net.map_or(0, |n| n.tx_bytes),
            })
        })
        .collect();
    format_output_with_wide(
        opts,
        &items,
        || {
            let rows: Vec<Vec<String>> = stats_list
                .iter()
                .map(|s| {
                    let cpu_ns = s.cpu.as_ref().map_or(0, |c| c.usage_nanos);
                    let mem_cur = s.memory.as_ref().map_or(0, |m| m.current_bytes);
                    vec![
                        s.cotis_id.clone(),
                        s.pids_current.to_string(),
                        cpu_ns.to_string(),
                        format_bytes_human(mem_cur),
                    ]
                })
                .collect();
            render_table_with_options(
                &["COTIS_ID", "PIDS", "CPU_NANOS", "MEM_CURRENT"],
                &rows,
                opts,
            )
        },
        || {
            let rows: Vec<Vec<String>> = stats_list
                .iter()
                .map(|s| {
                    let cpu = s.cpu.as_ref();
                    let mem = s.memory.as_ref();
                    let blk = s.blkio.as_ref();
                    let net = s.network.as_ref();
                    vec![
                        s.cotis_id.clone(),
                        s.pids_current.to_string(),
                        cpu.map_or(0, |c| c.usage_nanos).to_string(),
                        cpu.map_or(0, |c| c.throttled_periods).to_string(),
                        format_bytes_human(mem.map_or(0, |m| m.current_bytes)),
                        format_bytes_human(mem.map_or(0, |m| m.rss_bytes)),
                        mem.map_or(0, |m| m.oom_kills).to_string(),
                        format_bytes_human(blk.map_or(0, |b| b.read_bytes)),
                        format_bytes_human(blk.map_or(0, |b| b.write_bytes)),
                        format_bytes_human(net.map_or(0, |n| n.rx_bytes)),
                        format_bytes_human(net.map_or(0, |n| n.tx_bytes)),
                    ]
                })
                .collect();
            render_table_with_options(
                &[
                    "COTIS_ID",
                    "PIDS",
                    "CPU_NANOS",
                    "THROTTLED",
                    "MEM_CUR",
                    "MEM_RSS",
                    "OOM",
                    "BLK_RD",
                    "BLK_WR",
                    "NET_RX",
                    "NET_TX",
                ],
                &rows,
                opts,
            )
        },
    )
}

async fn run_cotis_exec(
    client: &IbitusClient,
    out: OutputFormat,
    args: CotisExecArgs,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
) -> Result<i32, IbctlError> {
    let CotisExecArgs {
        id,
        mut command,
        command_args,
        tty,
        stdin,
        exec_timeout_secs,
        cols,
        rows,
    } = args;
    super::validate_allocate_command_tokens(&command)?;
    command.extend(command_args);
    let (cols, rows) = resolve_debug_dims(cols, rows);
    let cols = cols.unwrap_or(DEFAULT_DEBUG_COLS).clamp(1, MAX_DEBUG_DIM);
    let rows = rows.unwrap_or(DEFAULT_DEBUG_ROWS).clamp(1, MAX_DEBUG_DIM);
    let (tx, rx) = tokio::sync::mpsc::channel::<ExecCotisInput>(64);
    tx.send(ExecCotisInput {
        frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
            cotis_id: id,
            command,
            tty,
            stdin,
            stdout: true,
            stderr: true,
            timeout_seconds: exec_timeout_secs,
            cols,
            rows,
        })),
    })
    .await
    .map_err(|_| IbctlError::InvalidArgument("exec input channel closed".to_owned()))?;
    let mut stream = client.exec_cotis(rx).await?;
    let mut _raw_guard = if tty && stdin {
        enter_raw_mode_if_tty()
    } else {
        None
    };
    if stdin {
        let tx_stdin = tx.clone();
        let _ = std::thread::Builder::new()
            .name("ibctl-exec-stdin".to_owned())
            .spawn(move || {
                let mut reader = std::io::stdin().lock();
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx_stdin.blocking_send(ExecCotisInput {
                                frame: Some(exec_cotis_input::Frame::Close(true)),
                            });
                            break;
                        }
                        Err(_) => break,
                        Ok(n) => {
                            if tx_stdin
                                .blocking_send(ExecCotisInput {
                                    frame: Some(exec_cotis_input::Frame::Stdin(buf[..n].to_vec())),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
    } else {
        let _ = tx
            .send(ExecCotisInput {
                frame: Some(exec_cotis_input::Frame::Resize(ExecCotisResize {
                    cols,
                    rows,
                })),
            })
            .await;
    }
    let deadline =
        tokio::time::Instant::now().checked_add(Duration::from_secs(stream_timeout_secs));
    let mut exit_code = 0i32;
    let mut stdout_san = DebugStreamSanitizer::default();
    let mut stderr_san = DebugStreamSanitizer::default();
    loop {
        let res = match deadline {
            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
            None => Ok(stream.message().await),
        };
        match res {
            Ok(Ok(Some(msg))) => match msg.frame {
                Some(exec_cotis_output::Frame::Stdout(bytes)) => match out {
                    OutputFormat::Json => {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "stdout",
                                "data": String::from_utf8_lossy(&bytes),
                            }))?
                        )?;
                    }
                    OutputFormat::Table | OutputFormat::Wide => {
                        writer.write_all(&stdout_san.sanitize(&bytes))?;
                    }
                },
                Some(exec_cotis_output::Frame::Stderr(bytes)) => match out {
                    OutputFormat::Json => {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "stderr",
                                "data": String::from_utf8_lossy(&bytes),
                            }))?
                        )?;
                    }
                    OutputFormat::Table | OutputFormat::Wide => {
                        let clean = stderr_san.sanitize(&bytes);
                        let _ = std::io::stderr().write_all(&clean);
                    }
                },
                Some(exec_cotis_output::Frame::ExitCode(code)) => {
                    exit_code = code;
                    if matches!(out, OutputFormat::Json) {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "exit_code",
                                "exit_code": code,
                            }))?
                        )?;
                    }
                }
                Some(exec_cotis_output::Frame::AuditEventId(aid)) => {
                    if matches!(out, OutputFormat::Json) {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "audit_event_id",
                                "audit_event_id": aid,
                            }))?
                        )?;
                    }
                }
                None => {}
            },
            Ok(Ok(None)) => break,
            Ok(Err(status)) => return Err(crate::client::ClientError::from(status).into()),
            Err(_) => return Err(IbctlError::DebugSessionTimedOut(stream_timeout_secs)),
        }
        writer.flush()?;
    }
    Ok(exit_code)
}

async fn run_cotis_attach(
    client: &IbitusClient,
    out: OutputFormat,
    args: CotisAttachArgs,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
) -> Result<i32, IbctlError> {
    let CotisAttachArgs {
        id,
        tty,
        stdin,
        cols,
        rows,
    } = args;
    let (cols, rows) = resolve_debug_dims(cols, rows);
    let cols = cols.unwrap_or(DEFAULT_DEBUG_COLS).clamp(1, MAX_DEBUG_DIM);
    let rows = rows.unwrap_or(DEFAULT_DEBUG_ROWS).clamp(1, MAX_DEBUG_DIM);
    let (tx, rx) = tokio::sync::mpsc::channel::<AttachCotisInput>(64);
    tx.send(AttachCotisInput {
        frame: Some(attach_cotis_input::Frame::Open(AttachCotisOpen {
            cotis_id: id,
            tty,
            stdin,
            stdout: true,
            stderr: true,
            cols,
            rows,
        })),
    })
    .await
    .map_err(|_| IbctlError::InvalidArgument("attach input channel closed".to_owned()))?;
    let mut stream = client.attach_cotis(rx).await?;
    let mut _raw_guard = if tty && stdin {
        enter_raw_mode_if_tty()
    } else {
        None
    };
    if stdin {
        let tx_stdin = tx.clone();
        let _ = std::thread::Builder::new()
            .name("ibctl-attach-stdin".to_owned())
            .spawn(move || {
                let mut reader = std::io::stdin().lock();
                let mut buf = [0u8; 4096];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx_stdin.blocking_send(AttachCotisInput {
                                frame: Some(attach_cotis_input::Frame::Close(true)),
                            });
                            break;
                        }
                        Err(_) => break,
                        Ok(n) => {
                            if tx_stdin
                                .blocking_send(AttachCotisInput {
                                    frame: Some(attach_cotis_input::Frame::Stdin(
                                        buf[..n].to_vec(),
                                    )),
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
    let deadline =
        tokio::time::Instant::now().checked_add(Duration::from_secs(stream_timeout_secs));
    let mut exit_code = 0i32;
    let mut stdout_san = DebugStreamSanitizer::default();
    let mut stderr_san = DebugStreamSanitizer::default();
    loop {
        let res = match deadline {
            Some(dl) => tokio::time::timeout_at(dl, stream.message()).await,
            None => Ok(stream.message().await),
        };
        match res {
            Ok(Ok(Some(msg))) => match msg.frame {
                Some(attach_cotis_output::Frame::Stdout(bytes)) => match out {
                    OutputFormat::Json => {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "stdout",
                                "data": String::from_utf8_lossy(&bytes),
                            }))?
                        )?;
                    }
                    OutputFormat::Table | OutputFormat::Wide => {
                        writer.write_all(&stdout_san.sanitize(&bytes))?;
                    }
                },
                Some(attach_cotis_output::Frame::Stderr(bytes)) => match out {
                    OutputFormat::Json => {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "stderr",
                                "data": String::from_utf8_lossy(&bytes),
                            }))?
                        )?;
                    }
                    OutputFormat::Table | OutputFormat::Wide => {
                        let clean = stderr_san.sanitize(&bytes);
                        let _ = std::io::stderr().write_all(&clean);
                    }
                },
                Some(attach_cotis_output::Frame::ExitCode(code)) => {
                    exit_code = code;
                    if matches!(out, OutputFormat::Json) {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "exit_code",
                                "exit_code": code,
                            }))?
                        )?;
                    }
                }
                Some(attach_cotis_output::Frame::AuditEventId(aid)) => {
                    if matches!(out, OutputFormat::Json) {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "type": "audit_event_id",
                                "audit_event_id": aid,
                            }))?
                        )?;
                    }
                }
                None => {}
            },
            Ok(Ok(None)) => break,
            Ok(Err(status)) => return Err(crate::client::ClientError::from(status).into()),
            Err(_) => return Err(IbctlError::DebugSessionTimedOut(stream_timeout_secs)),
        }
        writer.flush()?;
    }
    Ok(exit_code)
}

async fn run_cotis_port_forward(
    client: &IbitusClient,
    args: CotisPortForwardArgs,
    writer: &mut (dyn Write + Send),
    stream_timeout_secs: u64,
) -> Result<(), IbctlError> {
    if let Some(ref listen_addr) = args.listen {
        let addr: std::net::SocketAddr = listen_addr.parse().map_err(|e| {
            IbctlError::InvalidArgument(format!("invalid --listen address '{listen_addr}': {e}"))
        })?;
        if !addr.ip().is_loopback() {
            return Err(IbctlError::InvalidArgument(format!(
                "--listen address '{listen_addr}' must be a loopback address"
            )));
        }
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let (mut tcp, _) =
            tokio::time::timeout(Duration::from_secs(stream_timeout_secs), listener.accept())
                .await
                .map_err(|_| IbctlError::DebugSessionTimedOut(stream_timeout_secs))??;
        let (tx, rx) = tokio::sync::mpsc::channel::<PortForwardCotisInput>(64);
        tx.send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: args.id,
                    target_port: u32::from(args.port),
                },
            )),
        })
        .await
        .map_err(|_| IbctlError::InvalidArgument("port-forward channel closed".to_owned()))?;
        let mut stream = client.port_forward_cotis(rx).await?;
        let (mut rd, mut wr) = tcp.split();
        let mut buf = [0u8; 4096];
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        loop {
            tokio::select! {
                n = rd.read(&mut buf) => match n {
                    Ok(0) | Err(_) => {
                        let _ = tx.send(PortForwardCotisInput {
                            frame: Some(port_forward_cotis_input::Frame::Close(true)),
                        }).await;
                        break;
                    }
                    Ok(len) => {
                        if tx.send(PortForwardCotisInput {
                            frame: Some(port_forward_cotis_input::Frame::Data(buf[..len].to_vec())),
                        }).await.is_err() {
                            break;
                        }
                    }
                },
                msg = stream.message() => match msg {
                    Ok(Some(out)) => match out.frame {
                        Some(port_forward_cotis_output::Frame::Data(data)) => {
                            if wr.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Some(port_forward_cotis_output::Frame::Closed(true)) => break,
                        _ => {}
                    },
                    Ok(None) => break,
                    Err(status) => return Err(crate::client::ClientError::from(status).into()),
                }
            }
        }
        return Ok(());
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<PortForwardCotisInput>(64);
    tx.send(PortForwardCotisInput {
        frame: Some(port_forward_cotis_input::Frame::Open(
            PortForwardCotisOpen {
                cotis_id: args.id,
                target_port: u32::from(args.port),
            },
        )),
    })
    .await
    .map_err(|_| IbctlError::InvalidArgument("port-forward channel closed".to_owned()))?;
    let mut stream = client.port_forward_cotis(rx).await?;
    let tx_stdin = tx.clone();
    let _ = std::thread::Builder::new()
        .name("ibctl-pf-stdin".to_owned())
        .spawn(move || {
            let mut reader = std::io::stdin().lock();
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx_stdin.blocking_send(PortForwardCotisInput {
                            frame: Some(port_forward_cotis_input::Frame::Close(true)),
                        });
                        break;
                    }
                    Err(_) => break,
                    Ok(n) => {
                        if tx_stdin
                            .blocking_send(PortForwardCotisInput {
                                frame: Some(port_forward_cotis_input::Frame::Data(
                                    buf[..n].to_vec(),
                                )),
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    while let Some(msg) = stream
        .message()
        .await
        .map_err(crate::client::ClientError::from)?
    {
        match msg.frame {
            Some(port_forward_cotis_output::Frame::Data(data)) => {
                writer.write_all(&data)?;
                writer.flush()?;
            }
            Some(port_forward_cotis_output::Frame::Closed(true)) => break,
            _ => {}
        }
    }
    Ok(())
}

fn format_cotis_record(opts: RenderOptions, rec: &CotisRecord) -> Result<String, IbctlError> {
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

    let parent_cotis_id = spec.map_or("", |s| s.parent_cotis_id.as_str());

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
        "parent_cotis_id": parent_cotis_id,
    });
    format_output_with_wide(
        opts,
        &view,
        || {
            render_table_with_options(
                &["COTIS_ID", "TIER", "STATE", "PID", "MEMORY", "PIDS_MAX"],
                &[vec![
                    cotis_id.to_owned(),
                    tier.to_owned(),
                    state.to_owned(),
                    rec.pid.to_string(),
                    format_bytes_human(memory_max_bytes),
                    pids_max.to_string(),
                ]],
                opts,
            )
        },
        || {
            render_table_with_options(
                &[
                    "COTIS_ID",
                    "TIER",
                    "STATE",
                    "PID",
                    "MEMORY",
                    "PIDS_MAX",
                    "CPU_QUOTA",
                    "CPU_PERIOD",
                    "IO_WEIGHT",
                    "CACHE_MODE",
                    "CREATED",
                    "PARENT_ID",
                ],
                &[vec![
                    cotis_id.to_owned(),
                    tier.to_owned(),
                    state.to_owned(),
                    rec.pid.to_string(),
                    format_bytes_human(memory_max_bytes),
                    pids_max.to_string(),
                    cpu_quota_micros.to_string(),
                    cpu_period_micros.to_string(),
                    io_weight.to_string(),
                    disk_cache_mode.to_owned(),
                    format_unix_ms_rfc3339(rec.created_unix_ms),
                    if parent_cotis_id.is_empty() {
                        "-".to_owned()
                    } else {
                        parent_cotis_id.to_owned()
                    },
                ]],
                opts,
            )
        },
    )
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

        // Remote Stderr frames route to stderr_writer in Table mode, never stdout_writer.
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let stderr_frame = DebugSessionOutput {
            frame: Some(debug_session_output::Frame::Stderr(b"boom\n".to_vec())),
        };
        let exit = write_debug_output_frame(
            OutputFormat::Table,
            &stderr_frame,
            &mut out_buf,
            &mut err_buf,
        )
        .unwrap();
        assert_eq!(exit, None);
        assert!(out_buf.is_empty());
        assert_eq!(err_buf, b"boom\n");

        // In Json mode, Stderr frames stay on stdout_writer as structured NDJSON.
        let mut json_out = Vec::new();
        let mut json_err = Vec::new();
        write_debug_output_frame(
            OutputFormat::Json,
            &stderr_frame,
            &mut json_out,
            &mut json_err,
        )
        .unwrap();
        assert!(json_err.is_empty());
        let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
        assert_eq!(parsed["type"], "stderr");
        assert_eq!(parsed["data"], "boom\n");
    }

    #[test]
    fn stream_sanitizer_strips_split_ansi_osc_dcs_while_preserving_newlines_and_tabs() {
        let mut san = DebugStreamSanitizer::default();
        let p1 = san.sanitize(b"hi\x1b[31");
        let p2 = san.sanitize(b"m\t\r\nworld\x1b]0;title");
        let p3 = san.sanitize(b"\x07ok\x1bPignored\x1b");
        let p4 = san.sanitize("\\done\x00\u{202E}!".as_bytes());
        let combined = [p1, p2, p3, p4].concat();
        assert_eq!(String::from_utf8(combined).unwrap(), "hi\t\r\nworldokdone!");
    }
}
