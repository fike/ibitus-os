// SPDX-License-Identifier: Apache-2.0
//! `OpenDebugSession` validation, attach guards, audit recording, and async supervisor.

use super::*;

pub(crate) fn record_debug_audit(
    audit_log_path: Option<&Path>,
    cotis_id: &str,
    caller_spiffe: Option<&str>,
    action: &str,
    allowed: bool,
    detail: &str,
) -> String {
    let event_id = format!("dbg-evt-{}", ulid::Ulid::generate());
    let caller = caller_spiffe.unwrap_or("local-uds");
    let sanitized_detail = sanitize_diag_text(detail.as_bytes(), 384);
    append_audit_event(
        audit_log_path,
        cotis_id,
        DEBUG_SESSION_AUDIT_HOOK,
        action,
        allowed,
        &format!("event_id={event_id} caller={caller} {sanitized_detail}"),
    );
    event_id
}

pub(super) struct DebugSessionAttachGuard {
    runtime: Arc<OcadRuntime>,
    debug_cotis_id: String,
}

impl Drop for DebugSessionAttachGuard {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.runtime.debug_sessions.lock()
            && let Some(s) = sessions.get_mut(&self.debug_cotis_id)
        {
            s.attached = false;
        }
        if let Ok(mut cancels) = self.runtime.active_debug_cancels.lock() {
            cancels.remove(&self.debug_cotis_id);
        }
    }
}

pub(super) struct ValidatedDebugOpen {
    open: DebugSessionOpen,
    target_cotis_id: String,
    debug_image_ref: String,
    expires_unix_ms: u64,
    effective_ttl: Duration,
    entrypoint: DebugEntrypoint,
    attach_guard: DebugSessionAttachGuard,
    cancel_rx: watch::Receiver<bool>,
}

pub(super) fn validate_debug_open(
    runtime: &Arc<OcadRuntime>,
    caller_spiffe: Option<&str>,
    open: DebugSessionOpen,
) -> Result<ValidatedDebugOpen, Status> {
    if open.debug_cotis_id.is_empty()
        || open.debug_cotis_id.len() > 128
        || open.debug_cotis_id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Status::invalid_argument("invalid debug_cotis_id"));
    }

    if let Err(err) = validate_debug_ttl_seconds(open.ttl_seconds) {
        record_debug_audit(
            runtime.audit_log_path.as_deref(),
            &open.debug_cotis_id,
            caller_spiffe,
            "OpenDebugSession",
            false,
            &err.to_string(),
        );
        return Err(Status::invalid_argument(err.to_string()));
    }

    let (session, cancel_rx) = {
        let mut sessions = runtime
            .debug_sessions
            .lock()
            .map_err(|e| Status::internal(e.to_string()))?;
        let Some(existing) = sessions.get_mut(&open.debug_cotis_id) else {
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &open.debug_cotis_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                "unknown debug_cotis_id",
            );
            return Err(Status::not_found(format!(
                "unknown debug session '{}'",
                open.debug_cotis_id
            )));
        };
        let now_mono = tokio::time::Instant::now();
        if now_mono >= existing.expires_monotonic {
            let target_id = existing.target_cotis_id.clone();
            sessions.remove(&open.debug_cotis_id);
            if let Ok(mut reapers) = runtime.debug_reapers.lock()
                && let Some(handle) = reapers.remove(&open.debug_cotis_id)
            {
                handle.abort();
            }
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                &format!("debug session '{}' expired", open.debug_cotis_id),
            );
            return Err(Status::failed_precondition(format!(
                "debug session '{}' has expired",
                open.debug_cotis_id
            )));
        }
        if let Some(ref creator) = existing.creator_spiffe_id
            && caller_spiffe != Some(creator.as_str())
        {
            let target_id = existing.target_cotis_id.clone();
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                "caller SPIFFE ID does not match session creator",
            );
            return Err(Status::permission_denied(
                "debug session belongs to a different principal",
            ));
        }
        if existing.attached {
            let target_id = existing.target_cotis_id.clone();
            drop(sessions);
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &target_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                "debug session already has an active attached stream",
            );
            return Err(Status::failed_precondition(
                "debug session already has an active attached stream",
            ));
        }
        existing.attached = true;
        let snapshot = existing.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if let Ok(mut cancels) = runtime.active_debug_cancels.lock() {
            cancels.insert(open.debug_cotis_id.clone(), cancel_tx);
        }
        (snapshot, cancel_rx)
    };

    let attach_guard = DebugSessionAttachGuard {
        runtime: Arc::clone(runtime),
        debug_cotis_id: open.debug_cotis_id.clone(),
    };

    let normalized_target = session.target_cotis_id.to_ascii_lowercase();
    if SYSTEM_COTIS_NAMES.contains(&normalized_target.as_str()) {
        record_debug_audit(
            runtime.audit_log_path.as_deref(),
            &session.target_cotis_id,
            caller_spiffe,
            "OpenDebugSession",
            false,
            "refused debug session against reserved system Cotis",
        );
        return Err(Status::permission_denied(format!(
            "cannot debug reserved system Cotis '{}'",
            session.target_cotis_id
        )));
    }

    let entrypoint = match resolve_debug_entrypoint_with_policy(
        &session.debug_image_ref,
        runtime.isolate_namespaces,
    ) {
        Ok(ep) => ep,
        Err(err) => {
            record_debug_audit(
                runtime.audit_log_path.as_deref(),
                &session.target_cotis_id,
                caller_spiffe,
                "OpenDebugSession",
                false,
                &err.to_string(),
            );
            return Err(Status::invalid_argument(err.to_string()));
        }
    };

    let remaining_ms = u64::try_from(
        session
            .expires_monotonic
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let requested_ms = u64::from(open.ttl_seconds.min(900)).saturating_mul(1000);
    let effective_ms = requested_ms.min(remaining_ms).max(1);

    Ok(ValidatedDebugOpen {
        open,
        target_cotis_id: session.target_cotis_id,
        debug_image_ref: session.debug_image_ref,
        expires_unix_ms: session.expires_unix_ms,
        effective_ttl: Duration::from_millis(effective_ms),
        entrypoint,
        attach_guard,
        cancel_rx,
    })
}

/// Output stream type returned by `OcadServiceImpl::open_debug_session`.
pub type DebugSessionOutputStream =
    Pin<Box<dyn Stream<Item = Result<DebugSessionOutput, Status>> + Send + 'static>>;

/// Opens a bidirectional interactive non-shell Debug Cotis stream backed by a Linux PTY
/// (or pipe fallback), binding creator identity, enforcing single attach, bounded stdout,
/// non-blocking cancelable I/O, and live `FreeCotis` revocation.
pub async fn handle_open_debug_session(
    runtime: Arc<OcadRuntime>,
    caller_spiffe: Option<String>,
    mut in_stream: Streaming<DebugSessionInput>,
) -> Result<DebugSessionOutputStream, Status> {
    let first_frame = in_stream.message().await?;
    let Some(DebugSessionInput {
        frame: Some(debug_session_input::Frame::Open(open)),
    }) = first_frame
    else {
        return Err(Status::invalid_argument(
            "first DebugSessionInput frame must be 'open'",
        ));
    };

    let validated = validate_debug_open(&runtime, caller_spiffe.as_deref(), open)?;
    let io_pair = allocate_pty_or_fallback(validated.open.cols, validated.open.rows)
        .map_err(Status::internal)?;
    let terminal = io_pair.terminal;
    let (init_cols, init_rows) = terminal.dimensions();

    let (stdin_eof_read_pipe, stdin_eof_write_pipe) =
        std::io::pipe().map_err(|e| Status::internal(format!("create stdin eof pipe: {e}")))?;
    let mut stdin_eof_read = Some(File::from(OwnedFd::from(stdin_eof_read_pipe)));
    let (cancel_read_pipe, cancel_write_pipe) =
        std::io::pipe().map_err(|e| Status::internal(format!("create cancel pipe: {e}")))?;
    let cancel_read = File::from(OwnedFd::from(cancel_read_pipe));

    let flags = SessionControlFlags {
        ttl_expired: Arc::new(AtomicBool::new(false)),
        close_requested: Arc::new(AtomicBool::new(false)),
        disconnected: Arc::new(AtomicBool::new(false)),
        revoked: Arc::new(AtomicBool::new(false)),
        stdout_capped: Arc::new(AtomicBool::new(false)),
    };

    let (out_tx, out_rx) = mpsc::channel::<Result<DebugSessionOutput, Status>>(64);

    let peer_read = io_pair.peer_read;
    let peer_write = io_pair.peer_write;
    let host_read = io_pair.host_read;
    let host_write = io_pair.host_write;

    // Prepare/spawn worker BEFORE emitting `allowed: true` audit so spawn failures never log a
    // false success event.
    enum PreparedWorker {
        BuiltIn {
            diag: BuiltInDiagSession,
            peer_read: File,
            peer_write: File,
        },
        Child {
            child: Child,
            rootfs_dir: Option<PathBuf>,
        },
    }
    let prepared_worker = match &validated.entrypoint {
        DebugEntrypoint::BuiltInProcessor => PreparedWorker::BuiltIn {
            diag: BuiltInDiagSession {
                runtime: Arc::clone(&runtime),
                debug_cotis_id: validated.open.debug_cotis_id.clone(),
                target_cotis_id: validated.target_cotis_id.clone(),
                debug_image_ref: validated.debug_image_ref.clone(),
                expires_unix_ms: validated.expires_unix_ms,
                terminal: terminal.clone(),
            },
            peer_read,
            peer_write,
        },
        DebugEntrypoint::ApprovedBinary(bin_path) => {
            drop(stdin_eof_read.take());
            let cg_dir = runtime.workload_cgroup_dir(&validated.target_cotis_id);
            let rootfs_dir = if runtime.isolate_namespaces {
                let dir = runtime
                    .state_dir
                    .join("debug-roots")
                    .join(ulid::Ulid::generate().to_string());
                if let Err(e) = fs::create_dir_all(&dir) {
                    let msg = format!("create debug rootfs dir: {e}");
                    record_debug_audit(
                        runtime.audit_log_path.as_deref(),
                        &validated.target_cotis_id,
                        caller_spiffe.as_deref(),
                        "OpenDebugSession",
                        false,
                        &msg,
                    );
                    return Err(Status::internal(msg));
                }
                Some(dir)
            } else {
                None
            };
            let child = match spawn_approved_diagnostic_binary(
                &runtime.trampoline_bin,
                bin_path,
                peer_read,
                peer_write,
                cg_dir.exists().then_some(cg_dir.as_path()),
                rootfs_dir.as_deref(),
                runtime.isolate_namespaces,
            ) {
                Ok(child) => child,
                Err(err) => {
                    if let Some(dir) = &rootfs_dir {
                        let _ = fs::remove_dir_all(dir);
                    }
                    record_debug_audit(
                        runtime.audit_log_path.as_deref(),
                        &validated.target_cotis_id,
                        caller_spiffe.as_deref(),
                        "OpenDebugSession",
                        false,
                        &err,
                    );
                    return Err(Status::invalid_argument(err));
                }
            };
            PreparedWorker::Child { child, rootfs_dir }
        }
    };

    let open_event_id = record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &validated.target_cotis_id,
        caller_spiffe.as_deref(),
        "OpenDebugSession",
        true,
        &format!(
            "debug_cotis_id={} image={} backend={} size={}x{} effective_ttl_ms={}",
            validated.open.debug_cotis_id,
            validated.debug_image_ref,
            terminal.kind().as_str(),
            init_cols,
            init_rows,
            validated.effective_ttl.as_millis()
        ),
    );
    // Fresh 64-slot channel: `try_send` guarantees zero `.await` points after spawning `child`
    // and keeps `AuditEventId` strictly as the first frame on `out_stream`.
    let _ = out_tx.try_send(Ok(DebugSessionOutput {
        frame: Some(debug_session_output::Frame::AuditEventId(open_event_id)),
    }));

    let worker_handle = match prepared_worker {
        PreparedWorker::BuiltIn {
            diag,
            peer_read,
            peer_write,
        } => {
            let w_flags = flags.clone();
            let eof_rd = stdin_eof_read.take().ok_or_else(|| {
                Status::internal("missing stdin EOF pipe for built-in debug session")
            })?;
            tokio::task::spawn_blocking(move || {
                run_builtin_diag_loop(diag, peer_read, peer_write, eof_rd, cancel_read, w_flags)
            })
        }
        PreparedWorker::Child { child, rootfs_dir } => {
            let w_flags = flags.clone();
            tokio::task::spawn_blocking(move || {
                let code = wait_or_kill_approved_child(child, cancel_read, &w_flags);
                if let Some(dir) = rootfs_dir {
                    let _ = fs::remove_dir_all(dir);
                }
                code
            })
        }
    };

    let stdout_tx = out_tx.clone();
    let stdout_flags = flags.clone();
    let stdout_handle = tokio::task::spawn_blocking(move || {
        pump_host_stdout(host_read, &stdout_tx, &stdout_flags);
    });

    tokio::spawn(run_session_supervisor(SessionSupervisorArgs {
        runtime,
        target_cotis_id: validated.target_cotis_id,
        debug_cotis_id: validated.open.debug_cotis_id,
        caller_spiffe,
        effective_ttl: validated.effective_ttl,
        terminal,
        in_stream,
        out_tx,
        host_write: Some(host_write),
        stdin_eof_write: Some(stdin_eof_write_pipe),
        cancel_write: Some(cancel_write_pipe),
        flags,
        cancel_rx: validated.cancel_rx,
        _attach_guard: validated.attach_guard,
        worker_handle,
        stdout_handle,
    }));

    Ok(Box::pin(ReceiverStream::new(out_rx)))
}

pub(super) struct SessionSupervisorArgs {
    runtime: Arc<OcadRuntime>,
    target_cotis_id: String,
    debug_cotis_id: String,
    caller_spiffe: Option<String>,
    effective_ttl: Duration,
    terminal: TerminalHandle,
    in_stream: Streaming<DebugSessionInput>,
    out_tx: mpsc::Sender<Result<DebugSessionOutput, Status>>,
    host_write: Option<File>,
    stdin_eof_write: Option<std::io::PipeWriter>,
    cancel_write: Option<std::io::PipeWriter>,
    flags: SessionControlFlags,
    cancel_rx: watch::Receiver<bool>,
    _attach_guard: DebugSessionAttachGuard,
    worker_handle: tokio::task::JoinHandle<i32>,
    stdout_handle: tokio::task::JoinHandle<()>,
}

pub(super) async fn write_stdin_chunk_bounded(
    host_write: &File,
    bytes: Vec<u8>,
    deadline: Instant,
    flags: SessionControlFlags,
) -> Result<(), ()> {
    let Ok(cloned) = host_write.try_clone() else {
        return Err(());
    };
    tokio::task::spawn_blocking(move || {
        set_nonblocking(&cloned);
        let mut f = cloned;
        let mut offset = 0usize;
        let tick = Timespec {
            tv_sec: 0,
            tv_nsec: 25_000_000,
        };
        while offset < bytes.len() {
            if flags.is_cancelled() || Instant::now() >= deadline {
                return Err(());
            }
            let Some(remaining) = bytes.get(offset..) else {
                return Ok(());
            };
            match f.write(remaining) {
                Ok(0) => return Err(()),
                Ok(n) => {
                    offset = offset.saturating_add(n);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    let mut pfd = [PollFd::new(&f, PollFlags::OUT)];
                    match poll(&mut pfd, Some(&tick)) {
                        Ok(_) => {
                            if pfd.first().is_some_and(|p| {
                                p.revents().intersects(PollFlags::ERR | PollFlags::HUP)
                            }) {
                                return Err(());
                            }
                        }
                        Err(Errno::INTR) => continue,
                        Err(_) => return Err(()),
                    }
                }
                Err(_) => return Err(()),
            }
        }
        let _ = f.flush();
        Ok(())
    })
    .await
    .unwrap_or(Err(()))
}

pub(super) async fn send_supervisor_frame(
    out_tx: &mpsc::Sender<Result<DebugSessionOutput, Status>>,
    frame: DebugSessionOutput,
) {
    let _ = tokio::time::timeout(Duration::from_millis(250), out_tx.send(Ok(frame))).await;
}

pub(super) async fn run_session_supervisor(args: SessionSupervisorArgs) {
    let SessionSupervisorArgs {
        runtime,
        target_cotis_id,
        debug_cotis_id,
        caller_spiffe,
        effective_ttl,
        terminal,
        mut in_stream,
        out_tx,
        mut host_write,
        mut stdin_eof_write,
        mut cancel_write,
        flags,
        mut cancel_rx,
        _attach_guard,
        mut worker_handle,
        mut stdout_handle,
    } = args;
    let mut terminal = Some(terminal);

    let std_deadline = Instant::now()
        .checked_add(effective_ttl)
        .unwrap_or_else(Instant::now);
    let deadline = tokio::time::Instant::now()
        .checked_add(effective_ttl)
        .unwrap_or_else(tokio::time::Instant::now);
    let sleep_fut = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep_fut);

    let mut worker_done = false;
    let mut worker_exit_code: Option<i32> = None;
    let mut stdin_audit_count = 0usize;
    let mut stdin_rate_limit_logged = false;

    loop {
        tokio::select! {
            _ = &mut sleep_fut => {
                flags.ttl_expired.store(true, Ordering::Release);
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                record_debug_audit(
                    runtime.audit_log_path.as_deref(),
                    &target_cotis_id,
                    caller_spiffe.as_deref(),
                    "DebugSessionTimeout",
                    false,
                    &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                );
                send_supervisor_frame(
                    &out_tx,
                    DebugSessionOutput {
                        frame: Some(debug_session_output::Frame::Stderr(
                            b"debug session TTL expired\n".to_vec(),
                        )),
                    },
                )
                .await;
                break;
            }
            changed = cancel_rx.changed() => {
                if changed.is_ok() && *cancel_rx.borrow() {
                    flags.revoked.store(true, Ordering::Release);
                    drop(host_write.take());
                    drop(stdin_eof_write.take());
                    drop(cancel_write.take());
                    record_debug_audit(
                        runtime.audit_log_path.as_deref(),
                        &target_cotis_id,
                        caller_spiffe.as_deref(),
                        "DebugSessionRevoked",
                        false,
                        &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                    );
                    send_supervisor_frame(
                        &out_tx,
                        DebugSessionOutput {
                            frame: Some(debug_session_output::Frame::Stderr(
                                b"debug session revoked\n".to_vec(),
                            )),
                        },
                    )
                    .await;
                    break;
                }
            }
            _ = out_tx.closed() => {
                flags.disconnected.store(true, Ordering::Release);
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                break;
            }
            res = &mut worker_handle, if !worker_done => {
                worker_done = true;
                worker_exit_code = Some(res.unwrap_or(1));
                drop(host_write.take());
                drop(stdin_eof_write.take());
                drop(cancel_write.take());
                break;
            }
            msg = in_stream.message() => {
                match msg {
                    Ok(Some(input)) => {
                        match input.frame {
                            Some(debug_session_input::Frame::Stdin(bytes)) => {
                                let bounded_len = bytes.len().min(MAX_STDIN_FRAME_BYTES);
                                let slice = bytes.get(..bounded_len).unwrap_or(&[]);
                                let sanitized = redact_sensitive_text(&sanitize_diag_text(slice, 256));
                                if !sanitized.is_empty() {
                                    if stdin_audit_count < MAX_STDIN_AUDIT_EVENTS_PER_SESSION {
                                        stdin_audit_count += 1;
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionStdin",
                                            true,
                                            &format!("debug_cotis_id={debug_cotis_id} cmd={sanitized}"),
                                        );
                                    } else if !stdin_rate_limit_logged {
                                        stdin_rate_limit_logged = true;
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionStdin",
                                            true,
                                            &format!("debug_cotis_id={debug_cotis_id} stdin_audit_rate_limited=true"),
                                        );
                                    }
                                }
                                if let Some(ref writer) = host_write {
                                    let write_fut = write_stdin_chunk_bounded(
                                        writer,
                                        slice.to_vec(),
                                        std_deadline,
                                        flags.clone(),
                                    );
                                    let mut write_failed = false;
                                    let mut break_outer = false;
                                    tokio::select! {
                                        res = write_fut => {
                                            if res.is_err() {
                                                write_failed = true;
                                            }
                                        }
                                        _ = &mut sleep_fut => {
                                            flags.ttl_expired.store(true, Ordering::Release);
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionTimeout",
                                                false,
                                                &format!("debug_cotis_id={debug_cotis_id} ttl expired during stdin write"),
                                            );
                                            send_supervisor_frame(
                                                &out_tx,
                                                DebugSessionOutput {
                                                    frame: Some(debug_session_output::Frame::Stderr(
                                                        b"debug session TTL expired\n".to_vec(),
                                                    )),
                                                },
                                            )
                                            .await;
                                            break_outer = true;
                                        }
                                        changed = cancel_rx.changed() => {
                                            if changed.is_ok() && *cancel_rx.borrow() {
                                                flags.revoked.store(true, Ordering::Release);
                                                record_debug_audit(
                                                    runtime.audit_log_path.as_deref(),
                                                    &target_cotis_id,
                                                    caller_spiffe.as_deref(),
                                                    "DebugSessionRevoked",
                                                    false,
                                                    &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                                                );
                                                break_outer = true;
                                            }
                                        }
                                        _ = out_tx.closed() => {
                                            flags.disconnected.store(true, Ordering::Release);
                                            break_outer = true;
                                        }
                                    }
                                    if write_failed || break_outer {
                                        drop(host_write.take());
                                        drop(stdin_eof_write.take());
                                        drop(cancel_write.take());
                                        break;
                                    }
                                }
                            }
                                    Some(debug_session_input::Frame::Resize(DebugSessionResize { cols, rows })) => {
                                if let Some(ref term) = terminal {
                                    match term.resize(cols, rows) {
                                        Ok((new_cols, new_rows)) => {
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionResize",
                                                true,
                                                &format!("debug_cotis_id={debug_cotis_id} cols={new_cols} rows={new_rows}"),
                                            );
                                        }
                                        Err(err) => {
                                            record_debug_audit(
                                                runtime.audit_log_path.as_deref(),
                                                &target_cotis_id,
                                                caller_spiffe.as_deref(),
                                                "DebugSessionResize",
                                                false,
                                                &format!("debug_cotis_id={debug_cotis_id} error={err}"),
                                            );
                                        }
                                    }
                                }
                            }
                            Some(debug_session_input::Frame::Close(true)) => {
                                flags.close_requested.store(true, Ordering::Release);
                                drop(host_write.take());
                                drop(stdin_eof_write.take());
                                drop(cancel_write.take());
                                break;
                            }
                            Some(debug_session_input::Frame::Close(false)) | None => {}
                            Some(debug_session_input::Frame::Open(_)) => {
                                send_supervisor_frame(
                                    &out_tx,
                                    DebugSessionOutput {
                                        frame: Some(debug_session_output::Frame::Stderr(
                                            b"unexpected duplicate open frame\n".to_vec(),
                                        )),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    Ok(None) => {
                        // Client half-closed input stream: close stdin and signal builtin stdin EOF,
                        // while keeping `cancel_write` open so approved binaries do not busy-spin.
                        drop(host_write.take());
                        drop(stdin_eof_write.take());
                        if !worker_done {
                            tokio::select! {
                                _ = &mut sleep_fut => {
                                    flags.ttl_expired.store(true, Ordering::Release);
                                    drop(cancel_write.take());
                                    record_debug_audit(
                                        runtime.audit_log_path.as_deref(),
                                        &target_cotis_id,
                                        caller_spiffe.as_deref(),
                                        "DebugSessionTimeout",
                                        false,
                                        &format!("debug_cotis_id={debug_cotis_id} ttl expired"),
                                    );
                                    send_supervisor_frame(
                                        &out_tx,
                                        DebugSessionOutput {
                                            frame: Some(debug_session_output::Frame::Stderr(
                                                b"debug session TTL expired\n".to_vec(),
                                            )),
                                        },
                                    )
                                    .await;
                                }
                                changed = cancel_rx.changed() => {
                                    if changed.is_ok() && *cancel_rx.borrow() {
                                        flags.revoked.store(true, Ordering::Release);
                                        drop(cancel_write.take());
                                        record_debug_audit(
                                            runtime.audit_log_path.as_deref(),
                                            &target_cotis_id,
                                            caller_spiffe.as_deref(),
                                            "DebugSessionRevoked",
                                            false,
                                            &format!("debug_cotis_id={debug_cotis_id} session revoked"),
                                        );
                                        send_supervisor_frame(
                                            &out_tx,
                                            DebugSessionOutput {
                                                frame: Some(debug_session_output::Frame::Stderr(
                                                    b"debug session revoked\n".to_vec(),
                                                )),
                                            },
                                        )
                                        .await;
                                    }
                                }
                                _ = out_tx.closed() => {
                                    flags.disconnected.store(true, Ordering::Release);
                                    drop(cancel_write.take());
                                }
                                res = &mut worker_handle => {
                                    worker_done = true;
                                    worker_exit_code = Some(res.unwrap_or(1));
                                    drop(cancel_write.take());
                                }
                            }
                        }
                        break;
                    }
                    Err(_) => {
                        flags.disconnected.store(true, Ordering::Release);
                        drop(host_write.take());
                        drop(stdin_eof_write.take());
                        drop(cancel_write.take());
                        break;
                    }
                }
            }
        }
    }

    // Always release host PTY/pipe descriptors before waiting so master_ctl never leaks
    // if the worker or stdout drain exceeds the 2s bound.
    drop(host_write.take());
    drop(stdin_eof_write.take());
    drop(cancel_write.take());
    drop(terminal.take());

    if !worker_done {
        match tokio::time::timeout(Duration::from_secs(2), &mut worker_handle).await {
            Ok(res) => {
                worker_exit_code = res.ok();
            }
            Err(_) => {
                worker_handle.abort();
            }
        }
    }
    if tokio::time::timeout(Duration::from_secs(2), &mut stdout_handle)
        .await
        .is_err()
    {
        stdout_handle.abort();
    }

    let final_code = if flags.ttl_expired.load(Ordering::Acquire) {
        DEBUG_TTL_EXIT_CODE
    } else if flags.stdout_capped.load(Ordering::Acquire) || flags.revoked.load(Ordering::Acquire) {
        1
    } else {
        worker_exit_code.unwrap_or(0)
    };

    record_debug_audit(
        runtime.audit_log_path.as_deref(),
        &target_cotis_id,
        caller_spiffe.as_deref(),
        "DebugSessionClose",
        true,
        &format!(
            "debug_cotis_id={debug_cotis_id} exit_code={final_code} ttl_expired={} disconnected={} revoked={} stdout_capped={}",
            flags.ttl_expired.load(Ordering::Acquire),
            flags.disconnected.load(Ordering::Acquire),
            flags.revoked.load(Ordering::Acquire),
            flags.stdout_capped.load(Ordering::Acquire)
        ),
    );

    if !flags.disconnected.load(Ordering::Acquire) {
        send_supervisor_frame(
            &out_tx,
            DebugSessionOutput {
                frame: Some(debug_session_output::Frame::ExitCode(final_code)),
            },
        )
        .await;
    }
}
