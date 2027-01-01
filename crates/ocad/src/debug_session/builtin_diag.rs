// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust built-in non-shell diagnostic session processor and event loop.

use super::*;

/// Pure-Rust built-in diagnostic command processor bound to a Debug Cotis session.
pub(super) struct BuiltInDiagSession {
    pub(super) runtime: Arc<OcadRuntime>,
    pub(super) debug_cotis_id: String,
    pub(super) target_cotis_id: String,
    pub(super) debug_image_ref: String,
    pub(super) expires_unix_ms: u64,
    pub(super) terminal: TerminalHandle,
}

impl BuiltInDiagSession {
    pub(super) fn banner(&self) -> String {
        let (cols, rows) = self.terminal.dimensions();
        let rem = self.remaining_ttl_secs();
        format!(
            "ibitus-debug session={} target={} backend={} size={}x{} ttl={}s (non-shell diagnostic mode; type 'help')\n",
            self.debug_cotis_id,
            self.target_cotis_id,
            self.terminal.kind().as_str(),
            cols,
            rows,
            rem
        )
    }

    fn remaining_ttl_secs(&self) -> u64 {
        self.expires_unix_ms
            .saturating_sub(now_unix_ms())
            .div_ceil(1000)
    }

    /// Processes a single command line; returns `(output_text, should_exit)`.
    pub(super) fn handle_line(&self, raw_line: &str) -> (String, bool) {
        let clean = sanitize_diag_text(raw_line.as_bytes(), MAX_LINE_BUFFER_BYTES);
        if clean.is_empty() {
            return (String::new(), false);
        }

        let (cmd, rest) = match clean.split_once(char::is_whitespace) {
            Some((c, r)) => (c, r.trim()),
            None => (clean.as_str(), ""),
        };

        match cmd {
            "help" => (
                "available commands: help, status, env, cgroup, mounts, fds, echo <text>, exit\n"
                    .to_owned(),
                false,
            ),
            "exit" | "quit" => ("closing debug session\n".to_owned(), true),
            "echo" => (format!("{rest}\n"), false),
            "status" => (self.cmd_status(), false),
            "env" => (self.cmd_env(), false),
            "cgroup" => (self.cmd_cgroup(), false),
            "mounts" => (self.cmd_mounts(), false),
            "fds" => (self.cmd_fds(), false),
            other => (
                format!("diag: unknown command '{other}' (type 'help' for commands)\n"),
                false,
            ),
        }
    }

    fn cmd_status(&self) -> String {
        let (cols, rows) = self.terminal.dimensions();
        let rem = self.remaining_ttl_secs();
        let (state_str, tier_str, pid_str) = match self.runtime.workloads.lock() {
            Ok(mut guard) => {
                if let Some(entry) = guard.get_mut(&self.target_cotis_id) {
                    OcadRuntime::refresh_liveness(entry);
                    let st = CotisState::try_from(entry.state as i32)
                        .map(|s| format!("{s:?}"))
                        .unwrap_or_else(|_| "Unknown".to_owned());
                    let tier = CotisTier::try_from(entry.spec.tier)
                        .map(|t| format!("{t:?}"))
                        .unwrap_or_else(|_| "Unspecified".to_owned());
                    let pid = entry
                        .pid
                        .map_or_else(|| "none".to_owned(), |p| p.to_string());
                    (st, tier, pid)
                } else {
                    (
                        "NotFound".to_owned(),
                        "Unknown".to_owned(),
                        "none".to_owned(),
                    )
                }
            }
            Err(_) => (
                "Unavailable".to_owned(),
                "Unknown".to_owned(),
                "none".to_owned(),
            ),
        };

        format!(
            "debug_cotis_id: {}\ntarget_cotis_id: {}\ndebug_image_ref: {}\nstate: {}\ntier: {}\npid: {}\nbackend: {}\nwinsize: {}x{}\nremaining_ttl_secs: {}\n",
            self.debug_cotis_id,
            self.target_cotis_id,
            self.debug_image_ref,
            state_str,
            tier_str,
            pid_str,
            self.terminal.kind().as_str(),
            cols,
            rows,
            rem
        )
    }

    fn cmd_env(&self) -> String {
        let env_map: BTreeMap<String, String> = match self.runtime.workloads.lock() {
            Ok(guard) => guard
                .get(&self.target_cotis_id)
                .map(|w| {
                    w.spec
                        .env
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            Err(_) => return "env: workload registry lock unavailable\n".to_owned(),
        };

        if env_map.is_empty() {
            return "env: (empty)\n".to_owned();
        }
        let mut out = String::new();
        for (k, v) in env_map {
            let safe_k = sanitize_diag_text(k.as_bytes(), 128);
            let safe_v = if is_sensitive_env_key(&safe_k) {
                "[REDACTED]".to_owned()
            } else {
                redact_url_and_secrets(&sanitize_diag_text(v.as_bytes(), 256))
            };
            out.push_str(&format!("{safe_k}={safe_v}\n"));
        }
        out
    }

    fn cmd_cgroup(&self) -> String {
        let cg_dir = self.runtime.workload_cgroup_dir(&self.target_cotis_id);
        let mut out = format!("cgroup_dir: {}\n", cg_dir.display());
        for file_name in [
            "memory.current",
            "memory.max",
            "pids.current",
            "pids.max",
            "cpu.stat",
            "cgroup.procs",
        ] {
            let path = cg_dir.join(file_name);
            match read_bounded_regular_file(&path, MAX_CGROUP_STAT_BYTES) {
                Some(content) => {
                    let trimmed = content.trim();
                    if trimmed.contains('\n') {
                        out.push_str(&format!("{file_name}:\n"));
                        for line in trimmed.lines().take(16) {
                            out.push_str(&format!(
                                "  {}\n",
                                sanitize_diag_text(line.as_bytes(), 128)
                            ));
                        }
                    } else {
                        out.push_str(&format!(
                            "{file_name}: {}\n",
                            sanitize_diag_text(trimmed.as_bytes(), 128)
                        ));
                    }
                }
                None => {
                    out.push_str(&format!("{file_name}: (unavailable)\n"));
                }
            }
        }
        out
    }

    fn cmd_mounts(&self) -> String {
        let mounts = match self.runtime.workloads.lock() {
            Ok(guard) => guard
                .get(&self.target_cotis_id)
                .map(|w| w.spec.mounts.clone())
                .unwrap_or_default(),
            Err(_) => return "mounts: workload registry lock unavailable\n".to_owned(),
        };

        if mounts.is_empty() {
            return "mounts: (none)\n".to_owned();
        }
        let mut out = String::new();
        for m in mounts {
            let mode = if m.read_only { "ro" } else { "rw" };
            let dax = if m.virtio_fs_dax { ",dax" } else { "" };
            out.push_str(&format!(
                "{} -> {} ({}{})\n",
                sanitize_diag_text(m.source.as_bytes(), 256),
                sanitize_diag_text(m.destination.as_bytes(), 256),
                mode,
                dax
            ));
        }
        out
    }

    fn cmd_fds(&self) -> String {
        let pid = match self.runtime.workloads.lock() {
            Ok(mut guard) => guard.get_mut(&self.target_cotis_id).and_then(|w| {
                OcadRuntime::refresh_liveness(w);
                w.pid
            }),
            Err(_) => None,
        };
        let Some(pid) = pid else {
            return "fds: target Cotis has no active PID\n".to_owned();
        };

        let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            return format!("fds: /proc/{pid}/fd unavailable\n");
        };

        let mut items: Vec<(u32, String)> = Vec::new();
        for entry_res in entries.take(MAX_PROC_FD_ENTRIES) {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(fd_num) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let target = fs::read_link(entry.path())
                .map(|p| sanitize_diag_text(p.to_string_lossy().as_bytes(), 256))
                .unwrap_or_else(|_| "(unreadable)".to_owned());
            items.push((fd_num, target));
        }
        items.sort_by_key(|(fd, _)| *fd);

        let mut out = format!("fds (pid={pid}, count={}):\n", items.len());
        for (fd, target) in items {
            out.push_str(&format!("  {fd} -> {target}\n"));
        }
        out
    }
}

#[derive(Clone)]
pub(super) struct SessionControlFlags {
    pub(super) ttl_expired: Arc<AtomicBool>,
    pub(super) close_requested: Arc<AtomicBool>,
    pub(super) disconnected: Arc<AtomicBool>,
    pub(super) revoked: Arc<AtomicBool>,
    pub(super) stdout_capped: Arc<AtomicBool>,
}

impl SessionControlFlags {
    pub(super) fn is_cancelled(&self) -> bool {
        self.ttl_expired.load(Ordering::Acquire)
            || self.close_requested.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
            || self.revoked.load(Ordering::Acquire)
            || self.stdout_capped.load(Ordering::Acquire)
    }

    pub(super) fn is_reader_gone(&self) -> bool {
        self.ttl_expired.load(Ordering::Acquire)
            || self.disconnected.load(Ordering::Acquire)
            || self.revoked.load(Ordering::Acquire)
    }
}

pub(super) fn write_nonblocking_cancelable(
    writer: &mut File,
    bytes: &[u8],
    cancel_read: &File,
    flags: &SessionControlFlags,
) -> bool {
    let mut offset = 0usize;
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 25_000_000,
    };
    while offset < bytes.len() {
        if flags.is_cancelled() {
            return false;
        }
        let Some(remaining) = bytes.get(offset..) else {
            return true;
        };
        match writer.write(remaining) {
            Ok(0) => return false,
            Ok(n) => {
                offset = offset.saturating_add(n);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let mut fds = [
                    PollFd::new(&*writer, PollFlags::OUT),
                    PollFd::new(cancel_read, PollFlags::IN),
                ];
                match poll(&mut fds, Some(&tick)) {
                    Ok(_) => {
                        if fds.get(1).is_some_and(|p| {
                            p.revents()
                                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                        }) {
                            return false;
                        }
                        if fds.first().is_some_and(|p| {
                            p.revents().intersects(PollFlags::ERR | PollFlags::HUP)
                        }) {
                            return false;
                        }
                    }
                    Err(Errno::INTR) => continue,
                    Err(_) => return false,
                }
            }
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn run_builtin_diag_loop(
    session: BuiltInDiagSession,
    peer_read: File,
    mut peer_write: File,
    stdin_eof_read: File,
    cancel_read: File,
    flags: SessionControlFlags,
) -> i32 {
    set_nonblocking(&peer_read);
    set_nonblocking(&peer_write);
    set_nonblocking(&stdin_eof_read);
    set_nonblocking(&cancel_read);

    if !write_nonblocking_cancelable(
        &mut peer_write,
        session.banner().as_bytes(),
        &cancel_read,
        &flags,
    ) || !write_nonblocking_cancelable(&mut peer_write, b"dbg> ", &cancel_read, &flags)
    {
        return if flags.ttl_expired.load(Ordering::Acquire) {
            DEBUG_TTL_EXIT_CODE
        } else {
            0
        };
    }

    let mut line_buf: Vec<u8> = Vec::new();
    let mut read_buf = [0u8; 4096];
    let mut exit_code = 0i32;

    loop {
        if flags.ttl_expired.load(Ordering::Acquire) {
            exit_code = DEBUG_TTL_EXIT_CODE;
            break;
        }
        if flags.disconnected.load(Ordering::Acquire)
            || flags.revoked.load(Ordering::Acquire)
            || flags.stdout_capped.load(Ordering::Acquire)
        {
            break;
        }

        let mut fds = [
            PollFd::new(&peer_read, PollFlags::IN),
            PollFd::new(&stdin_eof_read, PollFlags::IN),
            PollFd::new(&cancel_read, PollFlags::IN),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }

        let peer_ready = fds
            .first()
            .is_some_and(|p| p.revents().intersects(PollFlags::IN | PollFlags::HUP));
        let stdin_eof_ready = fds.get(1).is_some_and(|p| {
            p.revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        });
        let cancel_ready = fds.get(2).is_some_and(|p| {
            p.revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
        });

        if peer_ready {
            let mut should_exit = false;
            let mut peer_closed = false;
            loop {
                match (&peer_read).read(&mut read_buf) {
                    Ok(0) => {
                        peer_closed = true;
                        break;
                    }
                    Ok(n) => {
                        if let Some(chunk) = read_buf.get(..n) {
                            for &b in chunk {
                                if b == b'\n' || b == b'\r' {
                                    let line = String::from_utf8_lossy(&line_buf).into_owned();
                                    line_buf.clear();
                                    let (reply, exit_now) = session.handle_line(&line);
                                    if !reply.is_empty()
                                        && !write_nonblocking_cancelable(
                                            &mut peer_write,
                                            reply.as_bytes(),
                                            &cancel_read,
                                            &flags,
                                        )
                                    {
                                        should_exit = true;
                                        break;
                                    }
                                    if exit_now {
                                        should_exit = true;
                                        break;
                                    }
                                    if !write_nonblocking_cancelable(
                                        &mut peer_write,
                                        b"dbg> ",
                                        &cancel_read,
                                        &flags,
                                    ) {
                                        should_exit = true;
                                        break;
                                    }
                                } else if line_buf.len() < MAX_LINE_BUFFER_BYTES {
                                    line_buf.push(b);
                                }
                            }
                            if should_exit {
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        peer_closed = true;
                        break;
                    }
                }
            }
            if should_exit {
                break;
            }
            if peer_closed {
                if !line_buf.is_empty() {
                    let line = String::from_utf8_lossy(&line_buf).into_owned();
                    line_buf.clear();
                    let (reply, _) = session.handle_line(&line);
                    if !reply.is_empty() {
                        let _ = write_nonblocking_cancelable(
                            &mut peer_write,
                            reply.as_bytes(),
                            &cancel_read,
                            &flags,
                        );
                    }
                }
                break;
            }
        }

        if cancel_ready {
            if flags.ttl_expired.load(Ordering::Acquire) {
                exit_code = DEBUG_TTL_EXIT_CODE;
            }
            break;
        }

        if stdin_eof_ready {
            if !line_buf.is_empty() && !flags.close_requested.load(Ordering::Acquire) {
                let line = String::from_utf8_lossy(&line_buf).into_owned();
                line_buf.clear();
                let (reply, _) = session.handle_line(&line);
                if !reply.is_empty() {
                    let _ = write_nonblocking_cancelable(
                        &mut peer_write,
                        reply.as_bytes(),
                        &cancel_read,
                        &flags,
                    );
                }
            }
            break;
        }
    }

    if flags.ttl_expired.load(Ordering::Acquire) {
        exit_code = DEBUG_TTL_EXIT_CODE;
    }
    exit_code
}
