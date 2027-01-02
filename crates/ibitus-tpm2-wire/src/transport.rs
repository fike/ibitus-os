// SPDX-License-Identifier: Apache-2.0
//! Synchronous TPM 2.0 wire transports for Linux `/dev/tpmrm0` and `swtpm` UnixIO sockets.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use zeroize::Zeroizing;

use crate::{
    MAX_TPM_RESPONSE_BYTES, SWTPM_CMD_SEND_COMMAND, TPM_IO_TIMEOUT, TPM_RC_INITIALIZE,
    TPM_ST_NO_SESSIONS, TpmWireError, build_flush_context_cmd, is_retryable_tpm_rc, read_u32_be,
};

/// Exponential backoff schedule applied to transient TPM 2.0 warning codes (`TPM_RC_RETRY`, etc.).
const TPM_RETRY_DELAYS: [Duration; 5] = [
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(160),
    Duration::from_millis(320),
];

/// Retries `op` up to [`TPM_RETRY_DELAYS`].len() times when the TPM returns a retryable warning
/// code (`TPM_RC_RETRY`, `TPM_RC_YIELDED`, `TPM_RC_TESTING`, `TPM_RC_OBJECT_MEMORY`,
/// `TPM_RC_SESSION_MEMORY`).
fn retry_tpm_transact_with_delays<F>(
    delays: &[Duration],
    mut op: F,
) -> Result<Zeroizing<Vec<u8>>, TpmWireError>
where
    F: FnMut() -> Result<Zeroizing<Vec<u8>>, TpmWireError>,
{
    let mut last_resp = op()?;
    for delay in delays {
        if last_resp.len() < 10 {
            return Ok(last_resp);
        }
        let rc = read_u32_be(&last_resp, 6, "responseCode")?;
        if !is_retryable_tpm_rc(rc) {
            return Ok(last_resp);
        }
        if !delay.is_zero() {
            std::thread::sleep(*delay);
        }
        last_resp = op()?;
    }
    Ok(last_resp)
}

/// Executes `cmd` on `transport`, retrying transient TPM 2.0 warning codes with bounded
/// exponential backoff (`20ms -> 40ms -> 80ms -> 160ms -> 320ms`).
pub fn transact_with_retry<T: TpmWireTransport + ?Sized>(
    transport: &mut T,
    cmd: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
    retry_tpm_transact_with_delays(&TPM_RETRY_DELAYS, || transport.transact(cmd))
}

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

impl FileTpmTransport {
    fn transact_once(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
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

impl TpmWireTransport for FileTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        retry_tpm_transact_with_delays(&TPM_RETRY_DELAYS, || self.transact_once(cmd))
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

impl UnixSocketTpmTransport {
    fn transact_once(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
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

impl TpmWireTransport for UnixSocketTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        retry_tpm_transact_with_delays(&TPM_RETRY_DELAYS, || self.transact_once(cmd))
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use tempfile::tempdir;

    use super::*;

    struct FlakyReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        injected_intr: bool,
        injected_wouldblock: bool,
    }

    impl Read for FlakyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.injected_intr {
                self.injected_intr = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "intr"));
            }
            if !self.injected_wouldblock && self.pos >= 4 {
                self.injected_wouldblock = true;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "retry"));
            }
            let end = self.pos.saturating_add(self.step).min(self.data.len());
            let take = (end - self.pos).min(buf.len());
            if let (Some(dst), Some(src)) = (
                buf.get_mut(..take),
                self.data.get(self.pos..self.pos + take),
            ) {
                dst.copy_from_slice(src);
            }
            self.pos += take;
            Ok(take)
        }
    }

    fn make_resp(tag: u16, rc: u32, payload: &[u8]) -> Vec<u8> {
        let total = u32::try_from(10 + payload.len()).unwrap();
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&rc.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn file_transport_and_wait_fd_ready_enforce_device_and_timeout_guards() {
        let dir = tempdir().unwrap();
        let reg = dir.path().join("not-a-chardev");
        std::fs::write(&reg, b"x").unwrap();
        assert!(FileTpmTransport::open(&reg).is_err());

        let lnk = dir.path().join("sym-tpm");
        symlink(&reg, &lnk).unwrap();
        assert!(FileTpmTransport::open(&lnk).is_err());
        assert!(FileTpmTransport::open(&dir.path().join("missing")).is_err());

        // Pipe readiness succeeds immediately when written and times out cleanly when empty.
        let (r, mut w) = io::pipe().unwrap();
        let r_file = File::from(std::os::fd::OwnedFd::from(r));
        w.write_all(b"ok").unwrap();
        wait_fd_ready(
            &r_file,
            PollFlags::IN,
            Instant::now() + Duration::from_secs(1),
            Path::new("/dev/tpmrm0"),
        )
        .unwrap();
        let mut tmp = [0u8; 2];
        let mut reader = r_file.try_clone().unwrap();
        reader.read_exact(&mut tmp).unwrap();
        assert!(
            wait_fd_ready(
                &r_file,
                PollFlags::IN,
                Instant::now() + Duration::from_millis(10),
                Path::new("/dev/tpmrm0"),
            )
            .is_err()
        );
        assert!(
            wait_fd_ready(
                &r_file,
                PollFlags::IN,
                Instant::now(),
                Path::new("/dev/tpmrm0"),
            )
            .is_err()
        );
        drop(w);
    }

    #[test]
    fn read_exact_tpm_response_reassembles_and_rejects_bad_frames() {
        let frame = make_resp(TPM_ST_NO_SESSIONS, 0, &[1u8; 80]);
        let mut reader = FlakyReader {
            data: &frame,
            pos: 0,
            step: 3,
            injected_intr: false,
            injected_wouldblock: false,
        };
        let mut waits = 0usize;
        let got = read_exact_tpm_response(
            &mut reader,
            || {
                waits += 1;
                Ok(())
            },
            Path::new("/dev/tpmrm0"),
        )
        .unwrap();
        assert_eq!(got.as_slice(), frame.as_slice());
        assert!(waits >= 2);

        // Premature EOF, too small, and oversized responseSize.
        assert!(
            read_exact_tpm_response(&mut Cursor::new(&frame[..5]), || Ok(()), Path::new("t"))
                .is_err()
        );
        let too_small = [0x80u8, 0x01, 0, 0, 0, 9, 0, 0, 0, 0];
        assert!(
            read_exact_tpm_response(&mut Cursor::new(too_small), || Ok(()), Path::new("t"))
                .is_err()
        );
        let too_big = [0x80u8, 0x01, 0, 0, 0x20, 0x00, 0, 0, 0, 0];
        assert!(
            read_exact_tpm_response(&mut Cursor::new(too_big), || Ok(()), Path::new("t")).is_err()
        );
    }

    #[test]
    fn unix_socket_transport_and_startup_clear_work_over_loopback_mssim() {
        let dir = tempdir().unwrap();
        let sock = dir.path().join("mock-swtpm.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            for idx in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut hdr = [0u8; 9];
                stream.read_exact(&mut hdr).unwrap();
                assert_eq!(
                    u32::from_be_bytes(hdr[0..4].try_into().unwrap()),
                    SWTPM_CMD_SEND_COMMAND
                );
                let cmd_len = u32::from_be_bytes(hdr[5..9].try_into().unwrap()) as usize;
                let mut cmd = vec![0u8; cmd_len];
                stream.read_exact(&mut cmd).unwrap();
                let resp = match idx {
                    0 => make_resp(TPM_ST_NO_SESSIONS, 0, &[]),
                    1 => make_resp(TPM_ST_NO_SESSIONS, TPM_RC_INITIALIZE, &[]),
                    2 => make_resp(TPM_ST_NO_SESSIONS, 0x0000_0101, &[]),
                    _ => {
                        stream.write_all(&4u32.to_be_bytes()).unwrap();
                        continue;
                    }
                };
                stream
                    .write_all(&(u32::try_from(resp.len()).unwrap()).to_be_bytes())
                    .unwrap();
                stream.write_all(&resp).unwrap();
                stream.write_all(&0u32.to_be_bytes()).unwrap();
            }
        });

        let mut t0 = UnixSocketTpmTransport::connect(&sock).unwrap();
        send_tpm2_startup_clear(&mut t0).unwrap();
        drop(t0);

        let mut t1 = UnixSocketTpmTransport::connect(&sock).unwrap();
        send_tpm2_startup_clear(&mut t1).unwrap();
        drop(t1);

        let mut t2 = UnixSocketTpmTransport::connect(&sock).unwrap();
        assert_eq!(
            send_tpm2_startup_clear(&mut t2).unwrap_err(),
            TpmWireError::ResponseCode(0x0000_0101)
        );
        flush_best_effort(&mut t2, 0x8000_0001);
        drop(t2);

        let mut t3 = UnixSocketTpmTransport::connect(&sock).unwrap();
        assert!(t3.transact(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]).is_err());
        drop(t3);
        srv.join().unwrap();

        // Direct short/bad-tag startup responses.
        struct FixedTransport(Vec<u8>);
        impl TpmWireTransport for FixedTransport {
            fn transact(&mut self, _cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
                Ok(Zeroizing::new(self.0.clone()))
            }
        }
        assert!(send_tpm2_startup_clear(&mut FixedTransport(vec![0x80, 0x01])).is_err());
        assert!(send_tpm2_startup_clear(&mut FixedTransport(make_resp(0x8002, 0, &[]))).is_err());
        assert!(UnixSocketTpmTransport::connect(&dir.path().join("missing.sock")).is_err());
    }

    #[test]
    fn retry_tpm_transact_handles_transient_and_permanent_codes() {
        use std::collections::VecDeque;
        let zero_delays = [Duration::ZERO; 5];

        // Two TPM_RC_RETRY + one TPM_RC_OBJECT_MEMORY then success on attempt 4.
        let mut seq = VecDeque::from([
            make_resp(TPM_ST_NO_SESSIONS, crate::TPM_RC_RETRY, &[]),
            make_resp(TPM_ST_NO_SESSIONS, crate::TPM_RC_RETRY, &[]),
            make_resp(TPM_ST_NO_SESSIONS, crate::TPM_RC_OBJECT_MEMORY, &[]),
            make_resp(TPM_ST_NO_SESSIONS, 0, &[0xAB]),
        ]);
        let mut attempts = 0usize;
        let resp = retry_tpm_transact_with_delays(&zero_delays, || {
            attempts += 1;
            Ok(Zeroizing::new(seq.pop_front().unwrap()))
        })
        .unwrap();
        assert_eq!(attempts, 4);
        assert_eq!(read_u32_be(&resp, 6, "rc").unwrap(), 0);

        // Non-retryable TPM_RC_POLICY_FAIL returns immediately on attempt 1.
        let mut perm_attempts = 0usize;
        let perm = retry_tpm_transact_with_delays(&zero_delays, || {
            perm_attempts += 1;
            Ok(Zeroizing::new(make_resp(
                TPM_ST_NO_SESSIONS,
                crate::TPM_RC_POLICY_FAIL,
                &[],
            )))
        })
        .unwrap();
        assert_eq!(perm_attempts, 1);
        assert_eq!(
            read_u32_be(&perm, 6, "rc").unwrap(),
            crate::TPM_RC_POLICY_FAIL
        );

        // Exhausting all 5 retries returns final transient response cleanly (6 total attempts).
        let mut ex_attempts = 0usize;
        let ex = retry_tpm_transact_with_delays(&zero_delays, || {
            ex_attempts += 1;
            Ok(Zeroizing::new(make_resp(
                TPM_ST_NO_SESSIONS,
                crate::TPM_RC_YIELDED,
                &[],
            )))
        })
        .unwrap();
        assert_eq!(ex_attempts, 6);
        assert_eq!(read_u32_be(&ex, 6, "rc").unwrap(), crate::TPM_RC_YIELDED);

        assert!(is_retryable_tpm_rc(crate::TPM_RC_TESTING));
        assert!(is_retryable_tpm_rc(crate::TPM_RC_SESSION_MEMORY));
        assert!(!is_retryable_tpm_rc(0));
    }
}
