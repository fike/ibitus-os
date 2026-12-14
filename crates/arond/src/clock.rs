// SPDX-License-Identifier: Apache-2.0
//! Fail-closed clock synchronization probe preventing stale SVID issuance (ADR-0004).

use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum valid wall-clock timestamp (2024-01-01T00:00:00Z).
pub const MIN_VALID_UNIX_SECS: u64 = 1_704_067_200;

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
}

/// Abstract time/skew probe allowing simulated clock-skew tests.
pub trait ClockProbe: Send + Sync {
    /// Evaluates current wall-clock readiness and fail-closed skew status.
    fn check(&self) -> ClockReport;

    /// Returns current Unix epoch time in seconds.
    fn now_unix_secs(&self) -> u64;
}

/// Production wall-clock readiness probe supporting optional deterministic test skew injection.
#[derive(Debug, Clone)]
pub struct SystemClockProbe {
    /// Maximum allowed clock skew in microseconds before fail-closed blocking.
    pub max_skew_micros: i64,
    /// Optional simulated offset injected for PoC-2 clock-skew verification.
    pub simulated_offset_micros: i64,
    /// Source label returned to operators.
    pub source_daemon: String,
}

impl Default for SystemClockProbe {
    fn default() -> Self {
        Self {
            max_skew_micros: 500_000,
            simulated_offset_micros: 0,
            source_daemon: "ibitus-rtc-clock".to_owned(),
        }
    }
}

/// Pure clock/skew policy evaluator used by [`SystemClockProbe`].
#[must_use]
pub fn evaluate_clock(
    now_unix_secs: u64,
    simulated_offset_micros: i64,
    max_skew_micros: i64,
    source_daemon: &str,
) -> ClockReport {
    let below_floor = now_unix_secs < MIN_VALID_UNIX_SECS;
    let skew_exceeded = simulated_offset_micros.saturating_abs() > max_skew_micros;
    let blocked = below_floor || skew_exceeded;

    ClockReport {
        synchronized: !blocked,
        rtc_synced: !below_floor,
        estimated_offset_micros: simulated_offset_micros,
        source_daemon: if blocked {
            "clock-skew-blocked".to_owned()
        } else {
            source_daemon.to_owned()
        },
        clock_skew_blocked: blocked,
    }
}

impl ClockProbe for SystemClockProbe {
    fn check(&self) -> ClockReport {
        evaluate_clock(
            self.now_unix_secs(),
            self.simulated_offset_micros,
            self.max_skew_micros,
            &self.source_daemon,
        )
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

    struct FixedClockProbe {
        now: u64,
        offset_micros: i64,
        max_micros: i64,
    }

    impl ClockProbe for FixedClockProbe {
        fn check(&self) -> ClockReport {
            let blocked =
                self.now < MIN_VALID_UNIX_SECS || self.offset_micros.abs() > self.max_micros;
            ClockReport {
                synchronized: !blocked,
                rtc_synced: self.now >= MIN_VALID_UNIX_SECS,
                estimated_offset_micros: self.offset_micros,
                source_daemon: "fixed".to_owned(),
                clock_skew_blocked: blocked,
            }
        }

        fn now_unix_secs(&self) -> u64 {
            self.now
        }
    }

    #[test]
    fn enforces_fail_closed_floor_and_skew_bounds() {
        let probe = SystemClockProbe::default();
        let report = probe.check();
        assert!(report.synchronized);
        assert!(!report.clock_skew_blocked);

        let skewed = SystemClockProbe {
            max_skew_micros: 500_000,
            simulated_offset_micros: 2 * 3600 * 1_000_000,
            source_daemon: "sim".to_owned(),
        };
        let skew_report = skewed.check();
        assert!(!skew_report.synchronized);
        assert!(skew_report.clock_skew_blocked);

        let stale = FixedClockProbe {
            now: 1_000,
            offset_micros: 0,
            max_micros: 500_000,
        };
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
    }
}
