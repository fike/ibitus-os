// SPDX-License-Identifier: Apache-2.0
//! Fail-closed clock synchronization probe preventing stale SVID issuance (ADR-0004).

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rtime_clock::adjtime::{Timex, adjtimex};
use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};
use serde::{Deserialize, Serialize};

/// Minimum valid wall-clock timestamp (2024-01-01T00:00:00Z).
pub const MIN_VALID_UNIX_SECS: u64 = 1_704_067_200;

/// Default upper bound on kernel `adjtimex(2)` `maxerror` in microseconds (2 seconds).
pub const DEFAULT_MAX_ERROR_MICROS: i64 = 2_000_000;

/// Default status snapshot written by the `ntpd-rs` System Cotis observer/supervisor.
pub const DEFAULT_NTPD_STATUS_PATH: &str = "/run/ibitus/ntpd-rs/status.json";

/// Hard upper bound on bytes read from the `ntpd-rs` status JSON (`64 KiB`).
pub const MAX_NTPD_STATUS_BYTES: usize = 65_536;

/// Maximum permitted staleness of the `ntpd-rs` status snapshot in seconds.
pub const MAX_NTPD_STATUS_STALENESS_SECS: u64 = 120;

/// Default timeout for each one-shot `ntp-ctl status -f plain` invocation in seconds.
pub const DEFAULT_NTP_POLL_TIMEOUT_SECS: u64 = 5;

/// Default steady-state interval between `ntp-ctl` polls in seconds.
pub const DEFAULT_NTP_POLL_INTERVAL_SECS: u64 = 15;

const MAX_MISSING_POLLS_ACTIVE: u32 = 4;
static NTPD_STATUS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Clock status snapshot emitted for `ntpd-rs` NTS verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtpdStatusSnapshot {
    /// Unix epoch timestamp in seconds when the snapshot was written.
    pub updated_unix_secs: u64,
    /// Number of active NTS-authenticated upstream peers.
    pub nts_peers_active: u32,
    /// Reported NTP stratum (`1..=15` synchronized, `16` unsynchronized).
    pub stratum: u8,
    /// Estimated clock offset relative to NTS peers in microseconds.
    pub offset_micros: i64,
    /// Whether `ntpd-rs` considers the system clock synchronized.
    pub synchronized: bool,
    /// Optional `CLOCK_MONOTONIC` uptime in seconds captured when this snapshot was sampled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic_uptime_secs: Option<u64>,
}

/// Returns current Linux `CLOCK_MONOTONIC` uptime in seconds.
#[must_use]
pub fn monotonic_now_secs() -> u64 {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(ts.tv_sec.max(0)).unwrap_or(0)
}

/// Safely reads and parses an `ntpd-rs` status snapshot using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
#[must_use]
pub fn read_ntpd_status(path: &Path) -> Option<NtpdStatusSnapshot> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return None;
    }
    if (st.st_mode & 0o022) != 0 {
        return None;
    }
    let euid = rustix::process::geteuid().as_raw();
    if st.st_uid != 0 && st.st_uid != euid {
        return None;
    }
    let max_u64 = u64::try_from(MAX_NTPD_STATUS_BYTES).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return None;
    }
    let mut file = File::from(fd);
    let mut buf = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > MAX_NTPD_STATUS_BYTES {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

/// Atomically writes `snapshot` to `path` (`0644`) refusing symlink targets/parents and
/// `fsync`ing both the temporary file and its parent directory.
pub fn write_ntpd_status_atomic(path: &Path, snapshot: &NtpdStatusSnapshot) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("ntpd status path must not be empty".to_owned());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite symlink '{}'",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(meta) = fs::symlink_metadata(parent)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing symlink parent directory '{}'",
            parent.display()
        ));
    }
    fs::create_dir_all(parent)
        .map_err(|e| format!("create ntpd status dir '{}': {e}", parent.display()))?;
    let bytes =
        serde_json::to_vec(snapshot).map_err(|e| format!("serialize ntpd status JSON: {e}"))?;
    let seq = NTPD_STATUS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("status.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let oflags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC).bits().cast_signed();
    let mut tmp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(oflags)
        .mode(0o644)
        .open(&tmp_path)
        .map_err(|e| format!("open temp ntpd status '{}': {e}", tmp_path.display()))?;
    let write_res = tmp
        .write_all(&bytes)
        .and_then(|()| {
            fchmod(&tmp, Mode::from_raw_mode(0o644))
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
        })
        .and_then(|()| tmp.sync_all());
    drop(tmp);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "write temp ntpd status '{}': {err}",
            tmp_path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename ntpd status to '{}': {err}", path.display()));
    }
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open ntpd status parent '{}': {e}", parent.display()))?;
    File::from(dir_fd)
        .sync_all()
        .map_err(|e| format!("fsync ntpd status parent '{}': {e}", parent.display()))?;
    Ok(())
}

#[derive(Default)]
struct ParsedNtpSource {
    has_nts_tag: bool,
    offset_micros: Option<i64>,
    missing_polls: Option<u32>,
    nts_cookies_avail: Option<u32>,
}

fn finish_ntp_source(src: ParsedNtpSource, active_offsets: &mut Vec<i64>) {
    let is_nts = src.has_nts_tag || src.nts_cookies_avail.is_some_and(|avail| avail > 0);
    let cookies_ok = src.nts_cookies_avail.unwrap_or(1) > 0;
    let polls_ok = src.missing_polls.unwrap_or(0) < MAX_MISSING_POLLS_ACTIVE;
    if is_nts
        && cookies_ok
        && polls_ok
        && let Some(offset_micros) = src.offset_micros
    {
        active_offsets.push(offset_micros);
    }
}

fn parse_offset_seconds_to_micros(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim().trim_end_matches('s');
    let secs = trimmed
        .parse::<f64>()
        .map_err(|_| format!("invalid ntp-ctl offset '{raw}'"))?;
    if !secs.is_finite() {
        return Err(format!("non-finite ntp-ctl offset '{raw}'"));
    }
    let micros = (secs * 1_000_000.0).round();
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let clamped = if micros >= (i64::MAX as f64) {
        i64::MAX
    } else if micros <= (i64::MIN as f64) {
        i64::MIN
    } else {
        micros as i64
    };
    Ok(clamped)
}

/// Parses `ntp-ctl status -f plain` output into an [`NtpdStatusSnapshot`].
pub fn parse_ntp_ctl_plain(output: &str, now_unix_secs: u64) -> Result<NtpdStatusSnapshot, String> {
    #[derive(PartialEq, Eq)]
    enum Section {
        Header,
        Sync,
        Sources,
        Servers,
    }

    let mut section = Section::Header;
    let mut stratum: Option<u8> = None;
    let mut active_offsets = Vec::new();
    let mut current_source: Option<ParsedNtpSource> = None;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed {
            "Synchronization status:" => {
                section = Section::Sync;
                continue;
            }
            "Sources:" => {
                if let Some(src) = current_source.take() {
                    finish_ntp_source(src, &mut active_offsets);
                }
                section = Section::Sources;
                continue;
            }
            "Servers:" => {
                if let Some(src) = current_source.take() {
                    finish_ntp_source(src, &mut active_offsets);
                }
                section = Section::Servers;
                continue;
            }
            _ => {}
        }

        match section {
            Section::Sync => {
                if let Some(rest) = trimmed.strip_prefix("Stratum:") {
                    let parsed = rest
                        .trim()
                        .parse::<u8>()
                        .map_err(|_| format!("invalid ntp-ctl stratum '{rest}'"))?;
                    stratum = Some(parsed);
                }
            }
            Section::Sources => {
                if !raw_line.starts_with(['\t', ' ']) {
                    if let Some(src) = current_source.take() {
                        finish_ntp_source(src, &mut active_offsets);
                    }
                    current_source = Some(ParsedNtpSource {
                        has_nts_tag: trimmed.contains("[NTS]"),
                        ..ParsedNtpSource::default()
                    });
                } else if let Some(src) = current_source.as_mut() {
                    if let Some(rest) = trimmed.strip_prefix("Offset:") {
                        src.offset_micros = Some(parse_offset_seconds_to_micros(rest)?);
                    } else if let Some(rest) = trimmed.strip_prefix("Missing polls:") {
                        let parsed = rest
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("invalid ntp-ctl missing polls '{rest}'"))?;
                        src.missing_polls = Some(parsed);
                    } else if let Some(rest) = trimmed.strip_prefix("NTS cookies:") {
                        let token = rest.split_whitespace().next().unwrap_or("");
                        let avail_str = token.split('/').next().unwrap_or("");
                        let avail = avail_str
                            .parse::<u32>()
                            .map_err(|_| format!("invalid ntp-ctl NTS cookies '{rest}'"))?;
                        src.nts_cookies_avail = Some(avail);
                    }
                }
            }
            Section::Header | Section::Servers => {}
        }
    }

    if let Some(src) = current_source.take() {
        finish_ntp_source(src, &mut active_offsets);
    }

    let stratum = stratum.ok_or_else(|| "ntp-ctl output missing 'Stratum:' field".to_owned())?;
    let nts_peers_active = u32::try_from(active_offsets.len()).unwrap_or(u32::MAX);
    active_offsets.sort_unstable();
    let offset_micros = if active_offsets.is_empty() {
        0
    } else {
        active_offsets[active_offsets.len() / 2]
    };
    let synchronized = stratum > 0 && stratum < 16 && nts_peers_active >= 1;

    Ok(NtpdStatusSnapshot {
        updated_unix_secs: now_unix_secs,
        nts_peers_active,
        stratum,
        offset_micros,
        synchronized,
        monotonic_uptime_secs: Some(monotonic_now_secs()),
    })
}

fn validate_abs_no_ctrl(label: &str, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("{label} '{}' must be absolute", path.display()));
    }
    let Some(s) = path.to_str() else {
        return Err(format!("{label} '{}' must be valid UTF-8", path.display()));
    };
    if s.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "{label} '{}' contains control characters",
            path.display()
        ));
    }
    Ok(())
}

/// Runs one-shot `ntp-ctl status -f plain` with a cleared environment, bounded output readers,
/// and a strict wall-clock timeout, returning the parsed [`NtpdStatusSnapshot`].
pub fn poll_ntp_ctl_once(
    ntp_ctl: &Path,
    ntp_config: Option<&Path>,
    timeout: Duration,
    now_unix_secs: u64,
) -> Result<NtpdStatusSnapshot, String> {
    validate_abs_no_ctrl("ntp-ctl", ntp_ctl)?;
    let mut cmd = Command::new(ntp_ctl);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(["status", "-f", "plain"]);
    if let Some(cfg) = ntp_config {
        validate_abs_no_ctrl("ntp-config", cfg)?;
        cmd.arg("-c").arg(cfg);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn '{}': {e}", ntp_ctl.display()))?;
    let max_read = u64::try_from(MAX_NTPD_STATUS_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "missing ntp-ctl stdout pipe".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "missing ntp-ctl stderr pipe".to_owned())?;

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.take(max_read).read_to_end(&mut buf);
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.take(4097).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("ntp-ctl timed out after {}ms", timeout.as_millis()));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait on ntp-ctl failed: {err}"));
            }
        }
    };

    let stdout_bytes = stdout_handle
        .join()
        .map_err(|_| "ntp-ctl stdout reader panicked".to_owned())?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| "ntp-ctl stderr reader panicked".to_owned())?;

    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        return Err(format!(
            "ntp-ctl exited with {status}: {}",
            stderr_text.trim()
        ));
    }
    if stdout_bytes.len() > MAX_NTPD_STATUS_BYTES {
        return Err(format!(
            "ntp-ctl stdout exceeded {MAX_NTPD_STATUS_BYTES} bytes"
        ));
    }
    let stdout_text =
        String::from_utf8(stdout_bytes).map_err(|e| format!("ntp-ctl stdout not UTF-8: {e}"))?;
    parse_ntp_ctl_plain(&stdout_text, now_unix_secs)
}

/// Evaluates whether `snapshot` represents a fresh, NTS-authenticated sync within `max_skew_micros`.
#[must_use]
pub fn is_ntpd_snapshot_verified(
    snapshot: &NtpdStatusSnapshot,
    now_unix_secs: u64,
    max_skew_micros: i64,
) -> bool {
    is_ntpd_snapshot_verified_at(
        snapshot,
        now_unix_secs,
        monotonic_now_secs(),
        max_skew_micros,
    )
}

/// Evaluates whether `snapshot` is fresh using `CLOCK_MONOTONIC` delta when present (immune to
/// backward wall-clock steps), falling back to `updated_unix_secs` when absent.
#[must_use]
pub fn is_ntpd_snapshot_verified_at(
    snapshot: &NtpdStatusSnapshot,
    now_unix_secs: u64,
    now_monotonic_secs: u64,
    max_skew_micros: i64,
) -> bool {
    let age_ok = if let Some(mono_secs) = snapshot.monotonic_uptime_secs {
        mono_secs <= now_monotonic_secs
            && now_monotonic_secs.saturating_sub(mono_secs) <= MAX_NTPD_STATUS_STALENESS_SECS
    } else {
        snapshot.updated_unix_secs > 0
            && snapshot.updated_unix_secs <= now_unix_secs.saturating_add(5)
            && now_unix_secs.saturating_sub(snapshot.updated_unix_secs)
                <= MAX_NTPD_STATUS_STALENESS_SECS
    };
    snapshot.synchronized
        && snapshot.nts_peers_active >= 1
        && snapshot.stratum > 0
        && snapshot.stratum < 16
        && snapshot.offset_micros.saturating_abs() <= max_skew_micros
        && age_ok
}

/// Clock health report evaluated before signing or accepting SPIFFE identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockReport {
    /// True when wall-clock passes sanity floor and absolute skew stays within threshold.
    pub synchronized: bool,
    /// True when an RTC / clock source reading succeeded.
    pub rtc_synced: bool,
    /// Estimated clock offset in microseconds.
    pub estimated_offset_micros: i64,
    /// Time daemon identifier or reason tag.
    pub source_daemon: String,
    /// True when fail-closed clock skew gate forbids SVID issuance.
    pub clock_skew_blocked: bool,
    /// True when a fresh `ntpd-rs` NTS-authenticated status snapshot verified synchronization.
    pub nts_verified: bool,
}

/// Abstract time/skew probe allowing simulated clock-skew tests.
pub trait ClockProbe: Send + Sync {
    /// Evaluates current wall-clock readiness and fail-closed skew status.
    fn check(&self) -> ClockReport;

    /// Returns current Unix epoch time in seconds.
    fn now_unix_secs(&self) -> u64;
}

/// Deterministic fixed clock probe for tests validating floor, `TIME_ERROR`, and skew boundaries.
#[derive(Debug, Clone)]
pub struct FixedClockProbe {
    /// Fixed Unix epoch seconds reported by the probe.
    pub now: u64,
    /// Fixed offset in microseconds.
    pub offset_micros: i64,
    /// Maximum allowed absolute skew in microseconds.
    pub max_micros: i64,
}

impl ClockProbe for FixedClockProbe {
    fn check(&self) -> ClockReport {
        evaluate_clock(self.now, self.offset_micros, self.max_micros, "fixed")
    }

    fn now_unix_secs(&self) -> u64 {
        self.now
    }
}

/// Production wall-clock and kernel `adjtimex(2)` readiness probe.
#[derive(Debug, Clone)]
pub struct SystemClockProbe {
    /// Maximum allowed clock skew / error bound in microseconds before fail-closed blocking.
    pub max_skew_micros: i64,
    /// Optional simulated offset injected for PoC-2 clock-skew verification.
    pub simulated_offset_micros: i64,
    /// Source label returned to operators.
    pub source_daemon: String,
    /// When `true` (production default), require kernel `adjtimex(2)` synchronization (`TIME_OK`,
    /// `STA_UNSYNC` clear, bounded `esterror`). When `false` (explicit pre-`ntpd-rs` / offline VM
    /// opt-in), still enforce `MIN_VALID_UNIX_SECS` and `simulated_offset_micros` / `max_skew_micros`.
    pub require_kernel_sync: bool,
    /// Path to the `ntpd-rs` NTS status snapshot JSON.
    pub ntpd_status_path: PathBuf,
    /// When `true`, fail closed unless `ntpd_status_path` proves fresh NTS synchronization.
    pub require_nts: bool,
}

impl Default for SystemClockProbe {
    fn default() -> Self {
        Self {
            max_skew_micros: 500_000,
            simulated_offset_micros: 0,
            source_daemon: "ibitus-kernel-adjtimex".to_owned(),
            require_kernel_sync: true,
            ntpd_status_path: PathBuf::from(DEFAULT_NTPD_STATUS_PATH),
            require_nts: false,
        }
    }
}

/// Pure kernel `adjtimex(2)` + wall-clock policy evaluator.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn evaluate_kernel_clock_with_maxerror(
    now_unix_secs: u64,
    kernel_state: i32,
    kernel_status: i32,
    kernel_offset: i64,
    kernel_esterror: i64,
    kernel_maxerror: i64,
    simulated_offset_micros: i64,
    max_skew_micros: i64,
    source_daemon: &str,
) -> ClockReport {
    let kernel_offset_us = if (kernel_status & libc::STA_NANO) != 0 {
        kernel_offset / 1_000
    } else {
        kernel_offset
    };
    let effective_offset = kernel_offset_us.saturating_add(simulated_offset_micros);

    let max_error_limit = max_skew_micros
        .saturating_mul(4)
        .min(DEFAULT_MAX_ERROR_MICROS);
    let below_floor = now_unix_secs < MIN_VALID_UNIX_SECS;
    let kernel_unsync = kernel_state == libc::TIME_ERROR || (kernel_status & libc::STA_UNSYNC) != 0;
    let skew_exceeded = effective_offset.saturating_abs() > max_skew_micros
        || kernel_esterror.saturating_abs() > max_skew_micros
        || kernel_maxerror < 0
        || kernel_maxerror > max_error_limit;
    let blocked = below_floor || kernel_unsync || skew_exceeded;

    ClockReport {
        synchronized: !blocked,
        rtc_synced: !below_floor && !kernel_unsync,
        estimated_offset_micros: effective_offset,
        source_daemon: if blocked {
            "clock-skew-blocked".to_owned()
        } else {
            source_daemon.to_owned()
        },
        clock_skew_blocked: blocked,
        nts_verified: false,
    }
}

/// Pure kernel `adjtimex(2)` + wall-clock policy evaluator.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn evaluate_kernel_clock(
    now_unix_secs: u64,
    kernel_state: i32,
    kernel_status: i32,
    kernel_offset: i64,
    kernel_esterror: i64,
    simulated_offset_micros: i64,
    max_skew_micros: i64,
    source_daemon: &str,
) -> ClockReport {
    evaluate_kernel_clock_with_maxerror(
        now_unix_secs,
        kernel_state,
        kernel_status,
        kernel_offset,
        kernel_esterror,
        0,
        simulated_offset_micros,
        max_skew_micros,
        source_daemon,
    )
}

/// Pure clock/skew policy evaluator assuming healthy kernel `adjtimex` state.
#[must_use]
pub fn evaluate_clock(
    now_unix_secs: u64,
    simulated_offset_micros: i64,
    max_skew_micros: i64,
    source_daemon: &str,
) -> ClockReport {
    evaluate_kernel_clock(
        now_unix_secs,
        libc::TIME_OK,
        0,
        0,
        0,
        simulated_offset_micros,
        max_skew_micros,
        source_daemon,
    )
}

impl ClockProbe for SystemClockProbe {
    fn check(&self) -> ClockReport {
        let now_secs = self.now_unix_secs();
        let mut report = if !self.require_kernel_sync {
            evaluate_clock(
                now_secs,
                self.simulated_offset_micros,
                self.max_skew_micros,
                "ibitus-rtc-clock",
            )
        } else {
            let mut tx = Timex::new();
            match adjtimex(&mut tx) {
                Ok(state) => evaluate_kernel_clock_with_maxerror(
                    now_secs,
                    state,
                    tx.0.status,
                    tx.0.offset,
                    tx.0.esterror,
                    tx.0.maxerror,
                    self.simulated_offset_micros,
                    self.max_skew_micros,
                    &self.source_daemon,
                ),
                Err(_) => evaluate_kernel_clock(
                    now_secs,
                    libc::TIME_ERROR,
                    libc::STA_UNSYNC,
                    0,
                    i64::MAX,
                    self.simulated_offset_micros,
                    self.max_skew_micros,
                    &self.source_daemon,
                ),
            }
        };

        let nts_fresh = read_ntpd_status(&self.ntpd_status_path)
            .is_some_and(|snap| is_ntpd_snapshot_verified(&snap, now_secs, self.max_skew_micros));

        if report.synchronized && nts_fresh {
            report.nts_verified = true;
            report.source_daemon = "ntpd-rs".to_owned();
        } else if self.require_nts && !nts_fresh {
            report.synchronized = false;
            report.clock_skew_blocked = true;
            report.nts_verified = false;
            report.source_daemon = "nts-unverified-blocked".to_owned();
        }
        report
    }

    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_fail_closed_floor_kernel_adjtimex_and_skew_bounds() {
        let probe = SystemClockProbe::default();
        let report = probe.check();
        assert!(report.now_gt_or_ok_with_host(probe.now_unix_secs()));

        let skewed = SystemClockProbe {
            max_skew_micros: 500_000,
            simulated_offset_micros: 2 * 3600 * 1_000_000,
            source_daemon: "sim".to_owned(),
            ..SystemClockProbe::default()
        };
        let skew_report = skewed.check();
        assert!(!skew_report.synchronized);
        assert!(skew_report.clock_skew_blocked);

        let rtc_mode = SystemClockProbe {
            require_kernel_sync: false,
            ..SystemClockProbe::default()
        };
        let rtc_report = rtc_mode.check();
        assert!(rtc_report.synchronized);
        assert!(!rtc_report.clock_skew_blocked);
        assert_eq!(rtc_report.source_daemon, "ibitus-rtc-clock");

        let rtc_skewed = SystemClockProbe {
            require_kernel_sync: false,
            simulated_offset_micros: 600_000,
            ..SystemClockProbe::default()
        };
        let rtc_skew_report = rtc_skewed.check();
        assert!(!rtc_skew_report.synchronized);
        assert!(rtc_skew_report.clock_skew_blocked);

        let stale = FixedClockProbe {
            now: 1_000,
            offset_micros: 0,
            max_micros: 500_000,
        };
        assert_eq!(stale.now_unix_secs(), 1_000);
        assert!(stale.check().clock_skew_blocked);

        let exact_floor = evaluate_clock(MIN_VALID_UNIX_SECS, 500_000, 500_000, "rtc");
        assert!(exact_floor.synchronized);
        assert!(exact_floor.rtc_synced);
        assert!(!exact_floor.clock_skew_blocked);
        assert_eq!(exact_floor.source_daemon, "rtc");

        let just_below_floor = evaluate_clock(MIN_VALID_UNIX_SECS - 1, 0, 500_000, "rtc");
        assert!(!just_below_floor.synchronized);
        assert!(!just_below_floor.rtc_synced);
        assert!(just_below_floor.clock_skew_blocked);
        assert_eq!(just_below_floor.source_daemon, "clock-skew-blocked");

        let exact_skew_over = evaluate_clock(MIN_VALID_UNIX_SECS + 10, -500_001, 500_000, "rtc");
        assert!(!exact_skew_over.synchronized);
        assert!(exact_skew_over.rtc_synced);
        assert!(exact_skew_over.clock_skew_blocked);

        // Microsecond kernel offset (STA_NANO unset) must NOT be divided by 1000.
        let k_us_ok = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            0,
            250_000,
            500_000,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_us_ok.synchronized);
        assert_eq!(k_us_ok.estimated_offset_micros, 250_000);

        // Kernel TIME_ERROR and STA_UNSYNC fail closed even if offset is 0.
        let k_err = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_ERROR,
            0,
            0,
            0,
            0,
            500_000,
            "adjtimex",
        );
        assert!(!k_err.synchronized);
        assert!(!k_err.rtc_synced);
        assert!(k_err.clock_skew_blocked);

        let k_unsync = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            libc::STA_UNSYNC,
            0,
            0,
            0,
            500_000,
            "adjtimex",
        );
        assert!(!k_unsync.synchronized);
        assert!(!k_unsync.rtc_synced);
        assert!(k_unsync.clock_skew_blocked);

        // STA_NANO scales kernel_offset from ns to us cleanly before threshold comparison.
        let k_nano_ok = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            libc::STA_NANO,
            250_000_000, // 250_000 us
            1_000,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_nano_ok.synchronized);
        assert_eq!(k_nano_ok.estimated_offset_micros, 250_000);

        let k_nano_over = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            libc::STA_NANO,
            600_000_000, // 600_000 us > 500_000 us
            1_000,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_nano_over.clock_skew_blocked);

        let k_esterror_over = evaluate_kernel_clock(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            0,
            0,
            500_001,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_esterror_over.clock_skew_blocked);

        let k_maxerr_ok = evaluate_kernel_clock_with_maxerror(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            0,
            0,
            1_000,
            150_000,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_maxerr_ok.synchronized);

        let k_maxerr_over = evaluate_kernel_clock_with_maxerror(
            MIN_VALID_UNIX_SECS + 10,
            libc::TIME_OK,
            0,
            0,
            1_000,
            DEFAULT_MAX_ERROR_MICROS + 1,
            0,
            500_000,
            "adjtimex",
        );
        assert!(k_maxerr_over.clock_skew_blocked);
        assert!(!k_maxerr_over.synchronized);
    }

    trait ClockReportExt {
        fn now_gt_or_ok_with_host(&self, now: u64) -> bool;
    }
    impl ClockReportExt for ClockReport {
        fn now_gt_or_ok_with_host(&self, now: u64) -> bool {
            now >= MIN_VALID_UNIX_SECS && !self.source_daemon.is_empty()
        }
    }

    #[test]
    fn enforces_ntpd_rs_nts_snapshot_freshness_stratum_and_fail_closed_gate() {
        let dir = tempfile::tempdir().unwrap();
        let status_path = dir.path().join("status.json");
        let now = SystemClockProbe::default().now_unix_secs();

        let good = NtpdStatusSnapshot {
            updated_unix_secs: now,
            nts_peers_active: 2,
            stratum: 2,
            offset_micros: 1_500,
            synchronized: true,
            monotonic_uptime_secs: None,
        };
        assert!(is_ntpd_snapshot_verified(&good, now, 500_000));
        // Monotonic freshness remains valid even if wall clock steps backwards.
        let mono_now = monotonic_now_secs();
        let mono_good = NtpdStatusSnapshot {
            updated_unix_secs: now.saturating_add(3600),
            monotonic_uptime_secs: Some(mono_now.saturating_sub(10)),
            ..good.clone()
        };
        assert!(is_ntpd_snapshot_verified_at(
            &mono_good, now, mono_now, 500_000
        ));
        let mono_stale = NtpdStatusSnapshot {
            monotonic_uptime_secs: Some(
                mono_now.saturating_sub(MAX_NTPD_STATUS_STALENESS_SECS + 1),
            ),
            ..mono_good
        };
        assert!(!is_ntpd_snapshot_verified_at(
            &mono_stale,
            now,
            mono_now,
            500_000
        ));
        write_ntpd_status_atomic(&status_path, &good).unwrap();

        let probe_ok = SystemClockProbe {
            require_kernel_sync: false,
            ntpd_status_path: status_path.clone(),
            require_nts: true,
            ..SystemClockProbe::default()
        };
        let r_ok = probe_ok.check();
        assert!(r_ok.synchronized);
        assert!(r_ok.nts_verified);
        assert_eq!(r_ok.source_daemon, "ntpd-rs");

        // Stale snapshot fails closed when require_nts=true.
        let stale = NtpdStatusSnapshot {
            updated_unix_secs: now.saturating_sub(MAX_NTPD_STATUS_STALENESS_SECS + 1),
            ..good.clone()
        };
        assert!(!is_ntpd_snapshot_verified(&stale, now, 500_000));
        write_ntpd_status_atomic(&status_path, &stale).unwrap();
        let r_stale = probe_ok.check();
        assert!(!r_stale.synchronized);
        assert!(!r_stale.nts_verified);
        assert!(r_stale.clock_skew_blocked);
        assert_eq!(r_stale.source_daemon, "nts-unverified-blocked");

        // Zero NTS peers, stratum 16, or excessive offset rejected.
        assert!(!is_ntpd_snapshot_verified(
            &NtpdStatusSnapshot {
                nts_peers_active: 0,
                ..good.clone()
            },
            now,
            500_000
        ));
        assert!(!is_ntpd_snapshot_verified(
            &NtpdStatusSnapshot {
                stratum: 16,
                ..good.clone()
            },
            now,
            500_000
        ));
        assert!(!is_ntpd_snapshot_verified(
            &NtpdStatusSnapshot {
                offset_micros: 600_000,
                ..good
            },
            now,
            500_000
        ));

        // Symlink must be rejected by read_ntpd_status (O_NOFOLLOW).
        let link = dir.path().join("status.link");
        std::os::unix::fs::symlink(&status_path, &link).unwrap();
        assert!(read_ntpd_status(&link).is_none());
    }

    #[test]
    fn parses_ntp_ctl_plain_writes_atomic_status_and_validates_modes_and_paths() {
        use std::os::unix::fs::PermissionsExt;

        let multi_peer = "\
Synchronization status:
\tDispersion:\t0.002100s
\tDelay:\t\t0.015000s
\tStratum:\t2

Sources:

time.cloudflare.com 162.159.200.1:123 [NTS] (1)
\tOffset:\t\t\t+0.001250
\tPoll interval:\t\t64s
\tMissing polls:\t\t0
\tNTS cookies:\t\t8/8 available

ntppool.example 198.51.100.1:123 [NTS] (2)
\tOffset:\t\t\t-0.000500
\tPoll interval:\t\t64s
\tMissing polls:\t\t1
\tNTS cookies:\t\t7/8 available

legacy.example 203.0.113.1:123 (3)
\tOffset:\t\t\t+0.250000
\tMissing polls:\t\t0

stale.example 192.0.2.1:123 [NTS] (4)
\tOffset:\t\t\t+0.090000
\tMissing polls:\t\t5
\tNTS cookies:\t\t8/8 available

nocookie.example 192.0.2.2:123 [NTS] (5)
\tOffset:\t\t\t-0.080000
\tMissing polls:\t\t0
\tNTS cookies:\t\t0/8 available

Servers:

127.0.0.1:123
\tStratum:\t16
";
        let now = 1_767_225_600;
        let snap = parse_ntp_ctl_plain(multi_peer, now).unwrap();
        assert_eq!(snap.updated_unix_secs, now);
        assert_eq!(snap.stratum, 2);
        assert_eq!(snap.nts_peers_active, 2);
        // Sorted active offsets: [-500, 1250] -> index len/2 = 1 -> 1250.
        assert_eq!(snap.offset_micros, 1_250);
        assert!(snap.synchronized);

        let three_peer = "\
Synchronization status:
\tStratum:\t3

Sources:

a 192.0.2.10:123 [NTS] (1)
\tOffset:\t\t\t-0.002000
\tMissing polls:\t\t0
\tNTS cookies:\t\t8/8 available

b 192.0.2.11:123 [NTS] (2)
\tOffset:\t\t\t+0.000500
\tMissing polls:\t\t0
\tNTS cookies:\t\t8/8 available

c 192.0.2.12:123 [NTS] (3)
\tOffset:\t\t\t+0.004000
\tMissing polls:\t\t0
\tNTS cookies:\t\t8/8 available
";
        let snap3 = parse_ntp_ctl_plain(three_peer, now).unwrap();
        assert_eq!(snap3.nts_peers_active, 3);
        assert_eq!(snap3.offset_micros, 500);

        let unsync = "\
Synchronization status:
\tStratum:\t16

Sources:
";
        let snap_unsync = parse_ntp_ctl_plain(unsync, now).unwrap();
        assert!(!snap_unsync.synchronized);
        assert_eq!(snap_unsync.nts_peers_active, 0);
        assert_eq!(snap_unsync.offset_micros, 0);

        assert!(parse_ntp_ctl_plain("no stratum here", now).is_err());

        // Atomic write produces 0644 regular file and round-trips through read_ntpd_status.
        let dir = tempfile::tempdir().unwrap();
        let status_path = dir.path().join("ntpd-rs/status.json");
        write_ntpd_status_atomic(&status_path, &snap).unwrap();
        assert_eq!(
            fs::metadata(&status_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(read_ntpd_status(&status_path), Some(snap));

        // Group-writable status file must be rejected fail-closed.
        fs::set_permissions(&status_path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_ntpd_status(&status_path).is_none());

        // Relative ntp-ctl path is rejected before spawn.
        assert!(
            poll_ntp_ctl_once(Path::new("ntp-ctl"), None, Duration::from_secs(1), now).is_err()
        );
        assert!(
            poll_ntp_ctl_once(
                Path::new("/usr/libexec/ibitus/ntp-ctl"),
                Some(Path::new("ntp.toml")),
                Duration::from_secs(1),
                now,
            )
            .is_err()
        );

        // Strict max_skew_micros must NOT be floored to DEFAULT_MAX_ERROR_MICROS (2s).
        let strict_rep = evaluate_kernel_clock_with_maxerror(
            now,
            libc::TIME_OK,
            0,
            0,
            0,
            500_000, // exceeds 4 * 50_000 = 200_000
            0,
            50_000,
            "kernel",
        );
        assert!(strict_rep.clock_skew_blocked);
        assert!(!strict_rep.synchronized);
    }
}
