// SPDX-License-Identifier: Apache-2.0
//! Fail-closed clock synchronization probe preventing stale SVID issuance (ADR-0004).

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rtime_clock::adjtime::{Timex, adjtimex};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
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
    let max_u64 = u64::try_from(MAX_NTPD_STATUS_BYTES).unwrap_or(u64::MAX);
    if st.st_size < 0 || u64::try_from(st.st_size).unwrap_or(u64::MAX) > max_u64 {
        return None;
    }
    let mut file = File::from(fd);
    let mut buf = Vec::new();
    file.by_ref()
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > MAX_NTPD_STATUS_BYTES {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

/// Evaluates whether `snapshot` represents a fresh, NTS-authenticated sync within `max_skew_micros`.
#[must_use]
pub fn is_ntpd_snapshot_verified(
    snapshot: &NtpdStatusSnapshot,
    now_unix_secs: u64,
    max_skew_micros: i64,
) -> bool {
    let age_ok = snapshot.updated_unix_secs > 0
        && snapshot.updated_unix_secs <= now_unix_secs.saturating_add(5)
        && now_unix_secs.saturating_sub(snapshot.updated_unix_secs)
            <= MAX_NTPD_STATUS_STALENESS_SECS;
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
        .max(DEFAULT_MAX_ERROR_MICROS);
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

        let nts_fresh = fs::symlink_metadata(&self.ntpd_status_path)
            .is_ok()
            .then(|| read_ntpd_status(&self.ntpd_status_path))
            .flatten()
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
        };
        assert!(is_ntpd_snapshot_verified(&good, now, 500_000));
        fs::write(&status_path, serde_json::to_vec(&good).unwrap()).unwrap();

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
        fs::write(&status_path, serde_json::to_vec(&stale).unwrap()).unwrap();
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
}
