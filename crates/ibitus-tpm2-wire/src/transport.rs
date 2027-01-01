// SPDX-License-Identifier: Apache-2.0
//! Synchronous TPM 2.0 wire transports for Linux `/dev/tpmrm0` and `swtpm` UnixIO sockets.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use zeroize::Zeroizing;

use crate::{
    MAX_TPM_RESPONSE_BYTES, SWTPM_CMD_SEND_COMMAND, TPM_IO_TIMEOUT, TPM_RC_INITIALIZE,
    TPM_ST_NO_SESSIONS, TpmWireError, build_flush_context_cmd, read_u32_be,
};

/// Low-level synchronous TPM 2.0 command/response wire transport.
pub trait TpmWireTransport {
    /// Writes a TPM 2.0 command frame and reads the bounded response frame into zeroizing memory.
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError>;
}

/// Linux `/dev/tpmrm0` character-device transport opened with
/// `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub struct FileTpmTransport {
    file: File,
    path: PathBuf,
}

impl FileTpmTransport {
    /// Opens character device `path` read/write without following symlinks and verifies it is a
    /// character device node.
    pub fn open(path: &Path) -> Result<Self, TpmWireError> {
        let fd = open(
            path,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            TpmWireError::Io(format!(
                "open {}: {}",
                path.display(),
                io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        let st = fstat(&fd).map_err(|e| {
            TpmWireError::Io(format!(
                "fstat {}: {}",
                path.display(),
                io::Error::from_raw_os_error(e.raw_os_error())
            ))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
            return Err(TpmWireError::Io(format!(
                "TPM device {} is not a character device",
                path.display()
            )));
        }
        Ok(Self {
            file: File::from(fd),
            path: path.to_path_buf(),
        })
    }
}

/// Polls `file` until `flags` becomes ready before `deadline`, failing closed on errors/timeout.
pub fn wait_fd_ready(
    file: &File,
    flags: PollFlags,
    deadline: Instant,
    path: &Path,
) -> Result<(), TpmWireError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TpmWireError::Io(format!(
                "TPM device {} poll timed out",
                path.display()
            )));
        }
        let ts = Timespec {
            tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(5),
            tv_nsec: i64::from(remaining.subsec_nanos()),
        };
        let mut pfd = [PollFd::new(file, flags)];
        match poll(&mut pfd, Some(&ts)) {
            Ok(0) => {
                return Err(TpmWireError::Io(format!(
                    "TPM device {} poll timed out",
                    path.display()
                )));
            }
            Ok(_) => {
                let rev = pfd
                    .first()
                    .map(PollFd::revents)
                    .unwrap_or_else(PollFlags::empty);
                if rev.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
                    return Err(TpmWireError::Io(format!(
                        "TPM device {} poll error ({rev:?})",
                        path.display()
                    )));
                }
                if !rev.intersects(flags) {
                    continue;
                }
                return Ok(());
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                return Err(TpmWireError::Io(format!(
                    "poll {}: {}",
                    path.display(),
                    io::Error::from_raw_os_error(e.raw_os_error())
                )));
            }
        }
    }
}

/// Reassembles a complete TPM 2.0 response frame across short non-blocking reads, waiting for
/// readability before the initial read (required by Linux `tpm_common_read()`).
pub fn read_exact_tpm_response<R: Read, F>(
    reader: &mut R,
    mut wait_readable: F,
    path: &Path,
) -> Result<Zeroizing<Vec<u8>>, TpmWireError>
where
    F: FnMut() -> Result<(), TpmWireError>,
{
    let mut buf = Zeroizing::new(Vec::with_capacity(64));
    let mut scratch = Zeroizing::new([0u8; 512]);
    let mut expected_len: Option<usize> = None;

    wait_readable()?;

    loop {
        let remaining = match expected_len {
            Some(total) => {
                if buf.len() >= total {
                    break;
                }
                total - buf.len()
            }
            None => 10usize.saturating_sub(buf.len()),
        };
        let max_chunk = remaining.min(scratch.len());
        let dst = scratch
            .get_mut(..max_chunk)
            .ok_or_else(|| TpmWireError::MalformedResponse("TPM read slice overflow".to_owned()))?;
        let n = match reader.read(dst) {
            Ok(0) => {
                return Err(TpmWireError::MalformedResponse(format!(
                    "premature EOF reading TPM response from {} ({} bytes received)",
                    path.display(),
                    buf.len()
                )));
            }
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                wait_readable()?;
                continue;
            }
            Err(err) => {
                return Err(TpmWireError::Io(format!("read {}: {err}", path.display())));
            }
        };
        if let Some(chunk) = scratch.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if expected_len.is_none() && buf.len() >= 10 {
            let total = usize::try_from(read_u32_be(&buf, 2, "responseSize")?)
                .map_err(|_| TpmWireError::MalformedResponse("responseSize overflow".to_owned()))?;
            if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&total) {
                return Err(TpmWireError::MalformedResponse(format!(
                    "declared TPM responseSize {total} outside 10..={MAX_TPM_RESPONSE_BYTES}"
                )));
            }
            expected_len = Some(total);
            if total > buf.capacity() {
                let extra = total - buf.len();
                buf.reserve(extra);
            }
            if buf.len() == total {
                break;
            }
        }
    }
    Ok(buf)
}

impl TpmWireTransport for FileTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        let deadline = Instant::now() + TPM_IO_TIMEOUT;
        let mut written = 0usize;
        while written < cmd.len() {
            let slice = cmd.get(written..).ok_or_else(|| {
                TpmWireError::MalformedResponse("TPM write slice error".to_owned())
            })?;
            match self.file.write(slice) {
                Ok(0) => {
                    return Err(TpmWireError::Io(format!(
                        "write {}: short write (0 bytes)",
                        self.path.display()
                    )));
                }
                Ok(n) => written = written.saturating_add(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    wait_fd_ready(&self.file, PollFlags::OUT, deadline, &self.path)?;
                }
                Err(err) => {
                    return Err(TpmWireError::Io(format!(
                        "write {}: {err}",
                        self.path.display()
                    )));
                }
            }
        }
        let mut reader = self
            .file
            .try_clone()
            .map_err(|e| TpmWireError::Io(format!("clone {}: {e}", self.path.display())))?;
        let poll_file = &self.file;
        let path = &self.path;
        read_exact_tpm_response(
            &mut reader,
            || wait_fd_ready(poll_file, PollFlags::IN, deadline, path),
            path,
        )
    }
}

/// `swtpm` UnixIO (`--server type=unixio`) transport using MSSIM command framing.
pub struct UnixSocketTpmTransport {
    stream: UnixStream,
    path: PathBuf,
}

impl UnixSocketTpmTransport {
    /// Connects to an `swtpm` data Unix domain socket with bounded read/write timeouts.
    pub fn connect(path: &Path) -> Result<Self, TpmWireError> {
        let stream = UnixStream::connect(path)
            .map_err(|err| TpmWireError::Io(format!("connect {}: {err}", path.display())))?;
        let _ = stream.set_read_timeout(Some(TPM_IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(TPM_IO_TIMEOUT));
        Ok(Self {
            stream,
            path: path.to_path_buf(),
        })
    }
}

impl TpmWireTransport for UnixSocketTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        let cmd_len = u32::try_from(cmd.len()).map_err(|_| {
            TpmWireError::MalformedResponse("TPM command length overflow".to_owned())
        })?;
        let mut frame = Vec::with_capacity(9usize.saturating_add(cmd.len()));
        frame.extend_from_slice(&SWTPM_CMD_SEND_COMMAND.to_be_bytes());
        frame.push(0); // locality 0
        frame.extend_from_slice(&cmd_len.to_be_bytes());
        frame.extend_from_slice(cmd);
        self.stream
            .write_all(&frame)
            .map_err(|err| TpmWireError::Io(format!("write {}: {err}", self.path.display())))?;
        self.stream
            .flush()
            .map_err(|err| TpmWireError::Io(format!("flush {}: {err}", self.path.display())))?;

        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|err| TpmWireError::Io(format!("read {}: {err}", self.path.display())))?;
        let resp_len = usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| {
            TpmWireError::MalformedResponse("swtpm response length overflow".to_owned())
        })?;
        if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&resp_len) {
            return Err(TpmWireError::MalformedResponse(format!(
                "swtpm response length {resp_len} out of bounds"
            )));
        }
        let mut resp = Zeroizing::new(vec![0u8; resp_len]);
        self.stream
            .read_exact(resp.as_mut_slice())
            .map_err(|err| TpmWireError::Io(format!("read {}: {err}", self.path.display())))?;
        let mut ack = [0u8; 4];
        self.stream
            .read_exact(&mut ack)
            .map_err(|err| TpmWireError::Io(format!("read {}: {err}", self.path.display())))?;
        Ok(resp)
    }
}

/// Issues `TPM2_FlushContext(handle)` ignoring transport errors during cleanup paths.
pub fn flush_best_effort(transport: &mut dyn TpmWireTransport, handle: u32) {
    let _ = transport.transact(&build_flush_context_cmd(handle));
}

/// Sends `TPM2_Startup(TPM_SU_CLEAR)` on `transport`, accepting success or `TPM_RC_INITIALIZE`.
pub fn send_tpm2_startup_clear(transport: &mut dyn TpmWireTransport) -> Result<(), TpmWireError> {
    let cmd = crate::commands::build_startup_cmd();
    let resp = transport.transact(&cmd)?;
    if resp.len() < 10 {
        return Err(TpmWireError::MalformedResponse(
            "short TPM2_Startup response".to_owned(),
        ));
    }
    let tag = crate::read_u16_be(&resp, 0, "TPM2_Startup tag")?;
    if tag != TPM_ST_NO_SESSIONS {
        return Err(TpmWireError::MalformedResponse(format!(
            "unexpected TPM2_Startup tag 0x{tag:04x}"
        )));
    }
    let rc = read_u32_be(&resp, 6, "TPM2_Startup rc")?;
    if rc == 0 || rc == TPM_RC_INITIALIZE {
        return Ok(());
    }
    Err(TpmWireError::ResponseCode(rc))
}
