// SPDX-License-Identifier: Apache-2.0
//! PTY / pipe-fallback allocation and bounded terminal window resizing.

use super::*;

/// Transport backing an interactive debug session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyKind {
    /// Genuine Linux pseudoterminal allocated via `openpt` + `ioctl_tiocgptpeer`.
    Pty,
    /// Bounded pipe pair fallback when `/dev/ptmx` is unavailable.
    PipeFallback,
}

impl PtyKind {
    /// Returns a human-readable backend label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pty => "pty",
            Self::PipeFallback => "pipe",
        }
    }
}

/// Clamps gRPC `cols`/`rows` into safe `rustix::termios::Winsize` bounds.
#[must_use]
pub fn clamp_winsize(cols: u32, rows: u32) -> Winsize {
    let ws_col = if cols == 0 {
        DEFAULT_TERM_COLS
    } else {
        u16::try_from(cols.min(u32::from(MAX_TERM_COLS))).unwrap_or(MAX_TERM_COLS)
    };
    let ws_row = if rows == 0 {
        DEFAULT_TERM_ROWS
    } else {
        u16::try_from(rows.min(u32::from(MAX_TERM_ROWS))).unwrap_or(MAX_TERM_ROWS)
    };
    Winsize {
        ws_row,
        ws_col,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Resize-capable terminal handle shared with the input loop.
#[derive(Clone)]
pub struct TerminalHandle {
    pub(super) kind: PtyKind,
    pub(super) master_ctl: Option<Arc<OwnedFd>>,
    pub(super) winsize: Arc<Mutex<(u16, u16)>>,
}

impl TerminalHandle {
    /// Returns the transport kind (`Pty` or `PipeFallback`).
    #[must_use]
    pub fn kind(&self) -> PtyKind {
        self.kind
    }

    /// Returns the current `(cols, rows)` dimensions.
    #[must_use]
    pub fn dimensions(&self) -> (u16, u16) {
        self.winsize
            .lock()
            .map(|g| *g)
            .unwrap_or((DEFAULT_TERM_COLS, DEFAULT_TERM_ROWS))
    }

    /// Applies `TIOCSWINSZ` via `rustix::termios::tcsetwinsize` when backed by a PTY.
    pub fn resize(&self, cols: u32, rows: u32) -> Result<(u16, u16), String> {
        let ws = clamp_winsize(cols, rows);
        if let Some(master) = &self.master_ctl {
            tcsetwinsize(master.as_fd(), ws).map_err(|e| format!("tcsetwinsize: {e}"))?;
        }
        if let Ok(mut guard) = self.winsize.lock() {
            *guard = (ws.ws_col, ws.ws_row);
        }
        Ok((ws.ws_col, ws.ws_row))
    }
}

/// Allocated PTY or pipe-fallback endpoints for a debug session.
pub struct DebugIoPair {
    /// Terminal resize/metadata handle.
    pub terminal: TerminalHandle,
    /// Host-side stdout reader.
    pub host_read: File,
    /// Host-side stdin writer.
    pub host_write: File,
    /// Peer/diagnostic-side stdin reader.
    pub peer_read: File,
    /// Peer/diagnostic-side stdout writer.
    pub peer_write: File,
}

/// Allocates a real Linux PTY (`openpt`, `grantpt`, `unlockpt`, `ioctl_tiocgptpeer`, `tcsetwinsize`),
/// falling back cleanly to bounded pipes when PTY allocation is unavailable.
pub fn allocate_pty_or_fallback(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    match try_allocate_pty(cols, rows) {
        Ok(pair) => Ok(pair),
        Err(_) => allocate_pipe_fallback(cols, rows),
    }
}

/// Allocates a real Linux PTY pair with `O_NOCTTY | O_CLOEXEC` and configured `Winsize`.
pub fn try_allocate_pty(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).map_err(|e| format!("openpt: {e}"))?;
    grantpt(&master).map_err(|e| format!("grantpt: {e}"))?;
    unlockpt(&master).map_err(|e| format!("unlockpt: {e}"))?;
    let slave = ioctl_tiocgptpeer(&master, flags).map_err(|e| format!("ioctl_tiocgptpeer: {e}"))?;

    let ws = clamp_winsize(cols, rows);
    tcsetwinsize(&master, ws).map_err(|e| format!("tcsetwinsize: {e}"))?;

    // Configure clean non-canonical, non-echo PTY discipline so partial lines before EOF are
    // delivered immediately and control characters never generate host signals.
    if let Ok(mut term) = tcgetattr(&slave) {
        term.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        term.output_modes.remove(OutputModes::ONLCR);
        let _ = tcsetattr(&slave, OptionalActions::Now, &term);
    }

    let master_read_fd = master
        .try_clone()
        .map_err(|e| format!("clone pty master read fd: {e}"))?;
    let master_write_fd = master
        .try_clone()
        .map_err(|e| format!("clone pty master write fd: {e}"))?;
    let slave_read_fd = slave
        .try_clone()
        .map_err(|e| format!("clone pty slave read fd: {e}"))?;

    Ok(DebugIoPair {
        terminal: TerminalHandle {
            kind: PtyKind::Pty,
            master_ctl: Some(Arc::new(master)),
            winsize: Arc::new(Mutex::new((ws.ws_col, ws.ws_row))),
        },
        host_read: File::from(master_read_fd),
        host_write: File::from(master_write_fd),
        peer_read: File::from(slave_read_fd),
        peer_write: File::from(slave),
    })
}

/// Allocates a two-pipe fallback pair when `/dev/ptmx` cannot be opened.
pub fn allocate_pipe_fallback(cols: u32, rows: u32) -> Result<DebugIoPair, String> {
    let ws = clamp_winsize(cols, rows);
    let (peer_read_pipe, host_write_pipe) =
        std::io::pipe().map_err(|e| format!("create debug stdin pipe: {e}"))?;
    let (host_read_pipe, peer_write_pipe) =
        std::io::pipe().map_err(|e| format!("create debug stdout pipe: {e}"))?;

    Ok(DebugIoPair {
        terminal: TerminalHandle {
            kind: PtyKind::PipeFallback,
            master_ctl: None,
            winsize: Arc::new(Mutex::new((ws.ws_col, ws.ws_row))),
        },
        host_read: File::from(OwnedFd::from(host_read_pipe)),
        host_write: File::from(OwnedFd::from(host_write_pipe)),
        peer_read: File::from(OwnedFd::from(peer_read_pipe)),
        peer_write: File::from(OwnedFd::from(peer_write_pipe)),
    })
}
