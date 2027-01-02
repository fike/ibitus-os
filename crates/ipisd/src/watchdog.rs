// SPDX-License-Identifier: Apache-2.0
//! Synchronous hardware/kernel `/dev/watchdog` feeder for PID 1 (`ipisd`).
//!
//! By design, dropping [`LinuxWatchdog`] or [`WatchdogFeeder`] never writes the magic-close
//! byte (`'V'`). Magic close is emitted exclusively by [`WatchdogFeeder::disarm_for_shutdown`]
//! during an intentional graceful reboot or poweroff so an unexpected PID 1 exit triggers a
//! hardware/kernel watchdog reset.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use serde::{Deserialize, Serialize};

use crate::day0::{now_unix_ms, write_atomic_file};

/// Default Linux kernel watchdog character device node.
pub const DEFAULT_WATCHDOG_DEVICE: &str = "/dev/watchdog";
/// Default runtime status JSON path read by `oquenad` (`GetHealth`).
pub const DEFAULT_WATCHDOG_STATUS_PATH: &str = "/run/ibitus/watchdog-status.json";
/// Default keepalive interval in milliseconds between `/dev/watchdog` pets.
pub const DEFAULT_WATCHDOG_PET_INTERVAL_MS: u64 = 5_000;

/// Runtime status snapshot persisted to `/run/ibitus/watchdog-status.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogStatus {
    /// True when the watchdog device is open and the last pet succeeded.
    pub healthy: bool,
    /// Configured watchdog device path (or empty when disabled).
    pub device: String,
    /// Unix epoch timestamp in milliseconds of the most recent successful pet.
    pub last_pet_unix_ms: u64,
    /// True once magic-close (`'V'`) was intentionally emitted for graceful shutdown.
    pub disarmed: bool,
    /// Concise diagnostic note on open/write failure, if any.
    pub detail: String,
}

/// Abstract hardware/kernel watchdog sink enabling deterministic unit tests.
pub trait WatchdogDevice {
    /// Emits a keepalive ping (`"1"`).
    fn pet(&mut self) -> io::Result<()>;

    /// Emits magic-close (`"V"`) and closes the device fd strictly before an intentional shutdown.
    fn disarm_magic_close(&mut self) -> io::Result<()>;

    /// Reopens and pets the watchdog device if a graceful shutdown action failed and services restart.
    fn rearm(&mut self) -> io::Result<()>;

    /// Human-readable device label recorded in [`WatchdogStatus`].
    fn device_label(&self) -> &str;
}

/// Linux `/dev/watchdog` character-device writer opened with
/// `O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Intentionally does **not** implement magic-close on `Drop`.
pub struct LinuxWatchdog {
    file: Option<File>,
    path: PathBuf,
    label: String,
    #[cfg(test)]
    allow_regular: bool,
}

impl LinuxWatchdog {
    /// Opens character device `path` strictly without following symlinks.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open_watchdog_fd(path, false)?;
        Ok(Self {
            file: Some(file),
            path: path.to_path_buf(),
            label: path.display().to_string(),
            #[cfg(test)]
            allow_regular: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn open_regular_for_test(path: &Path) -> io::Result<Self> {
        let file = open_watchdog_fd(path, true)?;
        Ok(Self {
            file: Some(file),
            path: path.to_path_buf(),
            label: path.display().to_string(),
            allow_regular: true,
        })
    }
}

fn open_watchdog_fd(path: &Path, allow_regular: bool) -> io::Result<File> {
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let st = fstat(&fd).map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
    let ft = FileType::from_raw_mode(st.st_mode);
    let ok = ft == FileType::CharacterDevice || (allow_regular && ft == FileType::RegularFile);
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("watchdog '{}' is not a character device", path.display()),
        ));
    }
    Ok(File::from(fd))
}

impl WatchdogDevice for LinuxWatchdog {
    fn pet(&mut self) -> io::Result<()> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "watchdog fd is closed"))?;
        file.write_all(b"1")?;
        file.flush()
    }

    fn disarm_magic_close(&mut self) -> io::Result<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "watchdog fd is closed"))?;
        if let Err(err) = file.write_all(b"V").and_then(|()| file.flush()) {
            // Retain handle so caller can retry or observe failure.
            self.file = Some(file);
            return Err(err);
        }
        // Dropping `file` closes the fd immediately after `'V'`, activating Linux magic-close.
        drop(file);
        Ok(())
    }

    fn rearm(&mut self) -> io::Result<()> {
        if self.file.is_none() {
            #[cfg(test)]
            let allow_regular = self.allow_regular;
            #[cfg(not(test))]
            let allow_regular = false;
            self.file = Some(open_watchdog_fd(&self.path, allow_regular)?);
        }
        self.pet()
    }

    fn device_label(&self) -> &str {
        &self.label
    }
}

/// Periodic watchdog keepalive driver and status snapshot publisher.
pub struct WatchdogFeeder<W: WatchdogDevice> {
    device: W,
    status_path: PathBuf,
    interval: Duration,
    last_pet_instant: Option<Instant>,
    last_error_persist: Option<Instant>,
    last_error_detail: Option<String>,
    consecutive_errors: u32,
    next_retry_instant: Option<Instant>,
    status: WatchdogStatus,
}

impl<W: WatchdogDevice> WatchdogFeeder<W> {
    /// Constructs a new feeder writing status JSON to `status_path` (`0o644`).
    #[must_use]
    pub fn new(device: W, status_path: PathBuf, interval: Duration) -> Self {
        let label = device.device_label().to_owned();
        Self {
            device,
            status_path,
            interval,
            last_pet_instant: None,
            last_error_persist: None,
            last_error_detail: None,
            consecutive_errors: 0,
            next_retry_instant: None,
            status: WatchdogStatus {
                healthy: false,
                device: label,
                last_pet_unix_ms: 0,
                disarmed: false,
                detail: "initialized".to_owned(),
            },
        }
    }

    /// Returns the most recently recorded [`WatchdogStatus`].
    #[must_use]
    pub fn status(&self) -> &WatchdogStatus {
        &self.status
    }

    /// Returns the duration until the next watchdog pet is due, or `None` when disarmed.
    #[must_use]
    pub fn next_pet_in(&self, now: Instant) -> Option<Duration> {
        if self.status.disarmed {
            return None;
        }
        if let Some(retry_at) = self.next_retry_instant {
            return Some(retry_at.saturating_duration_since(now));
        }
        let Some(prev) = self.last_pet_instant else {
            return Some(Duration::ZERO);
        };
        let elapsed = now.saturating_duration_since(prev);
        Some(self.interval.saturating_sub(elapsed))
    }

    /// Pets the watchdog immediately when never pet before or once `interval` has elapsed.
    /// Returns `Ok(true)` if a pet was performed, `Ok(false)` if not yet due.
    pub fn pet_if_due(&mut self, now: Instant, unix_ms: u64) -> io::Result<bool> {
        if self.status.disarmed {
            return Ok(false);
        }
        if self.next_retry_instant.is_some_and(|t| now < t) {
            return Ok(false);
        }
        let due = self.next_retry_instant.is_some()
            || self
                .last_pet_instant
                .is_none_or(|prev| now.saturating_duration_since(prev) >= self.interval);
        if !due {
            return Ok(false);
        }
        match self.device.pet() {
            Ok(()) => {
                self.last_pet_instant = Some(now);
                self.last_error_persist = None;
                self.last_error_detail = None;
                self.consecutive_errors = 0;
                self.next_retry_instant = None;
                self.status.healthy = true;
                self.status.last_pet_unix_ms = unix_ms;
                self.status.detail = "ok".to_owned();
                self.persist_status();
                Ok(true)
            }
            Err(err) => {
                self.consecutive_errors = self.consecutive_errors.saturating_add(1);
                let shift = self.consecutive_errors.saturating_sub(1).min(6);
                let backoff = Duration::from_millis(100)
                    .saturating_mul(1u32 << shift)
                    .min(self.interval.max(Duration::from_secs(1)))
                    .min(Duration::from_secs(5));
                self.next_retry_instant = Some(now + backoff);
                let detail = format!("pet failed: {err}");
                let changed = self.last_error_detail.as_deref() != Some(detail.as_str());
                let due_persist = self
                    .last_error_persist
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= self.interval);
                self.status.healthy = false;
                self.status.detail = detail.clone();
                if changed || due_persist {
                    self.last_error_persist = Some(now);
                    self.last_error_detail = Some(detail);
                    self.persist_status();
                }
                Err(err)
            }
        }
    }

    /// Writes magic-close (`'V'`) and closes the fd for an intentional reboot or poweroff.
    pub fn disarm_for_shutdown(&mut self) -> io::Result<()> {
        match self.device.disarm_magic_close() {
            Ok(()) => {
                self.status.disarmed = true;
                self.status.healthy = false;
                self.status.last_pet_unix_ms = now_unix_ms();
                self.status.detail = "disarmed for graceful shutdown".to_owned();
                self.persist_status();
                Ok(())
            }
            Err(err) => {
                self.status.healthy = false;
                self.status.detail = format!("magic-close failed: {err}");
                self.persist_status();
                Err(err)
            }
        }
    }

    /// Reopens and re-arms the watchdog when a graceful shutdown action fails and System Cotes restart.
    pub fn rearm_after_failed_shutdown(&mut self, now: Instant, unix_ms: u64) -> io::Result<()> {
        match self.device.rearm() {
            Ok(()) => {
                self.status.disarmed = false;
                self.status.healthy = true;
                self.status.last_pet_unix_ms = unix_ms;
                self.status.detail = "re-armed after failed shutdown".to_owned();
                self.last_pet_instant = Some(now);
                self.last_error_persist = None;
                self.last_error_detail = None;
                self.persist_status();
                Ok(())
            }
            Err(err) => {
                self.status.healthy = false;
                self.status.detail = format!("re-arm failed: {err}");
                self.persist_status();
                Err(err)
            }
        }
    }

    fn persist_status(&self) {
        if let Ok(bytes) = serde_json::to_vec(&self.status) {
            let _ = write_atomic_file(&self.status_path, &bytes, 0o644);
        }
    }
}

/// Writes an explicit unavailable watchdog status JSON (`healthy: false`) when `/dev/watchdog`
/// is absent and `--require-watchdog` is disabled.
pub fn write_unavailable_watchdog_status(status_path: &Path, device_path: &Path, reason: &str) {
    let status = WatchdogStatus {
        healthy: false,
        device: device_path.display().to_string(),
        last_pet_unix_ms: 0,
        disarmed: false,
        detail: reason.to_owned(),
    };
    if let Ok(bytes) = serde_json::to_vec(&status) {
        let _ = write_atomic_file(status_path, &bytes, 0o644);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::tempdir;

    use super::*;

    struct MockWatchdog {
        pets: u32,
        disarms: u32,
        rearms: u32,
        fail_next: bool,
    }

    impl WatchdogDevice for MockWatchdog {
        fn pet(&mut self) -> io::Result<()> {
            if self.fail_next {
                return Err(io::Error::other("injected watchdog fault"));
            }
            self.pets = self.pets.saturating_add(1);
            Ok(())
        }

        fn disarm_magic_close(&mut self) -> io::Result<()> {
            if self.fail_next {
                return Err(io::Error::other("injected disarm fault"));
            }
            self.disarms = self.disarms.saturating_add(1);
            Ok(())
        }

        fn rearm(&mut self) -> io::Result<()> {
            if self.fail_next {
                return Err(io::Error::other("injected rearm fault"));
            }
            self.rearms = self.rearms.saturating_add(1);
            Ok(())
        }

        fn device_label(&self) -> &str {
            "/dev/watchdog-mock"
        }
    }

    #[test]
    fn feeder_pets_on_schedule_persists_status_and_disarms_only_explicitly() {
        let dir = tempdir().unwrap();
        let status_path = dir.path().join("watchdog-status.json");
        let mock = MockWatchdog {
            pets: 0,
            disarms: 0,
            rearms: 0,
            fail_next: false,
        };
        let mut feeder = WatchdogFeeder::new(mock, status_path.clone(), Duration::from_secs(5));
        let t0 = Instant::now();
        assert_eq!(feeder.next_pet_in(t0), Some(Duration::ZERO));

        assert!(feeder.pet_if_due(t0, 1_750_000_000_000).unwrap());
        assert_eq!(
            feeder.next_pet_in(t0 + Duration::from_secs(2)),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            feeder.next_pet_in(t0 + Duration::from_secs(6)),
            Some(Duration::ZERO)
        );
        assert!(
            !feeder
                .pet_if_due(t0 + Duration::from_secs(4), 1_750_000_004_000)
                .unwrap()
        );
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(5), 1_750_000_005_000)
                .unwrap()
        );
        assert_eq!(feeder.device.pets, 2);
        assert_eq!(feeder.device.disarms, 0);

        let disk: WatchdogStatus =
            serde_json::from_slice(&fs::read(&status_path).unwrap()).unwrap();
        assert!(disk.healthy);
        assert_eq!(disk.last_pet_unix_ms, 1_750_000_005_000);
        assert!(!disk.disarmed);

        // Persistent pet failures rate-limit status persistence writes to once per interval.
        feeder.device.fail_next = true;
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(10), 1_750_000_010_000)
                .is_err()
        );
        let first_err_mtime = fs::metadata(&status_path).unwrap().modified().unwrap();
        assert!(!feeder.status().healthy);
        fs::remove_file(&status_path).unwrap();
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(11), 1_750_000_011_000)
                .is_err()
        );
        assert!(
            !status_path.exists(),
            "repeated pet error inside interval must not storm status file"
        );
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(15), 1_750_000_015_000)
                .is_err()
        );
        assert!(status_path.exists());
        assert!(fs::metadata(&status_path).unwrap().modified().unwrap() >= first_err_mtime);

        feeder.device.fail_next = false;
        feeder.disarm_for_shutdown().unwrap();
        assert_eq!(feeder.device.disarms, 1);
        assert!(feeder.status().disarmed);
        assert_eq!(feeder.next_pet_in(t0 + Duration::from_secs(20)), None);
        assert!(
            !feeder
                .pet_if_due(t0 + Duration::from_secs(20), 1_750_000_020_000)
                .unwrap()
        );

        // Re-arm after failed shutdown restores active petting.
        feeder
            .rearm_after_failed_shutdown(t0 + Duration::from_secs(21), 1_750_000_021_000)
            .unwrap();
        assert_eq!(feeder.device.rearms, 1);
        assert!(!feeder.status().disarmed);
        assert!(feeder.status().healthy);
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(26), 1_750_000_026_000)
                .unwrap()
        );
    }

    #[test]
    fn linux_watchdog_writes_one_on_pet_v_on_disarm_closes_fd_and_rearms() {
        let dir = tempdir().unwrap();
        let dev = dir.path().join("watchdog-file");
        fs::write(&dev, b"").unwrap();
        // Production open() strictly rejects non-character devices (regular files and symlinks).
        assert!(LinuxWatchdog::open(&dev).is_err());

        {
            let mut wd = LinuxWatchdog::open_regular_for_test(&dev).unwrap();
            wd.pet().unwrap();
            assert_eq!(wd.device_label(), dev.display().to_string());
        }
        // Drop must NOT emit magic-close 'V'.
        assert_eq!(fs::read(&dev).unwrap(), b"1");

        let mut wd = LinuxWatchdog::open_regular_for_test(&dev).unwrap();
        wd.disarm_magic_close().unwrap();
        assert_eq!(fs::read(&dev).unwrap(), b"V");
        // fd was closed on magic-close, so subsequent pet() fails until rearm().
        assert!(wd.pet().is_err());
        wd.rearm().unwrap();
        assert!(fs::read(&dev).unwrap().ends_with(b"1"));

        let link = dir.path().join("watchdog-link");
        std::os::unix::fs::symlink(&dev, &link).unwrap();
        assert!(LinuxWatchdog::open(&link).is_err());

        let unavail = dir.path().join("unavail.json");
        write_unavailable_watchdog_status(&unavail, Path::new("/dev/watchdog"), "missing");
        let parsed: WatchdogStatus = serde_json::from_slice(&fs::read(&unavail).unwrap()).unwrap();
        assert!(!parsed.healthy);
        assert_eq!(parsed.detail, "missing");
    }

    #[test]
    fn feeder_backs_off_on_consecutive_pet_errors_and_resets_on_recovery() {
        let dir = tempdir().unwrap();
        let status_path = dir.path().join("wd-backoff.json");
        let mock = MockWatchdog {
            pets: 0,
            disarms: 0,
            rearms: 0,
            fail_next: true,
        };
        let mut feeder = WatchdogFeeder::new(mock, status_path, Duration::from_secs(5));
        let t0 = Instant::now();

        assert!(feeder.pet_if_due(t0, 1).is_err());
        assert_eq!(feeder.next_pet_in(t0), Some(Duration::from_millis(100)));
        assert!(
            !feeder
                .pet_if_due(t0 + Duration::from_millis(50), 2)
                .unwrap()
        );

        let t1 = t0 + Duration::from_millis(100);
        assert!(feeder.pet_if_due(t1, 3).is_err());
        assert_eq!(feeder.next_pet_in(t1), Some(Duration::from_millis(200)));

        let t2 = t1 + Duration::from_millis(200);
        assert!(feeder.pet_if_due(t2, 4).is_err());
        assert_eq!(feeder.next_pet_in(t2), Some(Duration::from_millis(400)));

        let mut cursor = t2 + Duration::from_millis(400);
        for _ in 0..5 {
            assert!(feeder.pet_if_due(cursor, 5).is_err());
            let next = feeder.next_pet_in(cursor).unwrap();
            assert!(next > Duration::ZERO);
            assert!(next <= Duration::from_secs(5));
            cursor += next;
        }
        assert_eq!(feeder.next_pet_in(cursor), Some(Duration::ZERO));

        feeder.device.fail_next = false;
        assert!(feeder.pet_if_due(cursor, 6).unwrap());
        assert!(feeder.status().healthy);
        assert_eq!(feeder.next_pet_in(cursor), Some(Duration::from_secs(5)));
    }
}
