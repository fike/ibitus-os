// SPDX-License-Identifier: Apache-2.0
//! Synchronous hardware/kernel `/dev/watchdog` feeder for PID 1 (`ipisd`).
//!
//! By design, dropping [`LinuxWatchdog`] or [`WatchdogFeeder`] never writes the magic-close
//! byte (`'V'`). Magic close is emitted exclusively by [`WatchdogFeeder::disarm_for_shutdown`]
//! during an intentional graceful reboot or poweroff so an unexpected PID 1 exit triggers a
//! hardware/kernel watchdog reset.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::OFlags;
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

    /// Emits magic-close (`"V"`) strictly before an intentional graceful shutdown.
    fn disarm_magic_close(&mut self) -> io::Result<()>;

    /// Human-readable device label recorded in [`WatchdogStatus`].
    fn device_label(&self) -> &str;
}

/// Linux `/dev/watchdog` writer opened with `O_WRONLY | O_NOFOLLOW | O_CLOEXEC`.
///
/// Intentionally does **not** implement magic-close on `Drop`.
pub struct LinuxWatchdog {
    file: File,
    label: String,
}

impl LinuxWatchdog {
    /// Opens `path` strictly without following symlinks.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlags::NOFOLLOW.union(OFlags::CLOEXEC).bits().cast_signed();
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(flags)
            .open(path)?;
        Ok(Self {
            file,
            label: path.display().to_string(),
        })
    }
}

impl WatchdogDevice for LinuxWatchdog {
    fn pet(&mut self) -> io::Result<()> {
        self.file.write_all(b"1")?;
        self.file.flush()
    }

    fn disarm_magic_close(&mut self) -> io::Result<()> {
        self.file.write_all(b"V")?;
        self.file.flush()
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

    /// Pets the watchdog immediately when never pet before or once `interval` has elapsed.
    /// Returns `Ok(true)` if a pet was performed, `Ok(false)` if not yet due.
    pub fn pet_if_due(&mut self, now: Instant, unix_ms: u64) -> io::Result<bool> {
        if self.status.disarmed {
            return Ok(false);
        }
        let due = self
            .last_pet_instant
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.interval);
        if !due {
            return Ok(false);
        }
        match self.device.pet() {
            Ok(()) => {
                self.last_pet_instant = Some(now);
                self.status.healthy = true;
                self.status.last_pet_unix_ms = unix_ms;
                self.status.detail = "ok".to_owned();
                self.persist_status();
                Ok(true)
            }
            Err(err) => {
                self.status.healthy = false;
                self.status.detail = format!("pet failed: {err}");
                self.persist_status();
                Err(err)
            }
        }
    }

    /// Writes magic-close (`'V'`) for an intentional reboot or poweroff and persists status.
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
            fail_next: false,
        };
        let mut feeder = WatchdogFeeder::new(mock, status_path.clone(), Duration::from_secs(5));
        let t0 = Instant::now();

        assert!(feeder.pet_if_due(t0, 1_750_000_000_000).unwrap());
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

        feeder.device.fail_next = true;
        assert!(
            feeder
                .pet_if_due(t0 + Duration::from_secs(10), 1_750_000_010_000)
                .is_err()
        );
        assert!(!feeder.status().healthy);

        feeder.device.fail_next = false;
        feeder.disarm_for_shutdown().unwrap();
        assert_eq!(feeder.device.disarms, 1);
        assert!(feeder.status().disarmed);
        assert!(
            !feeder
                .pet_if_due(t0 + Duration::from_secs(20), 1_750_000_020_000)
                .unwrap()
        );
    }

    #[test]
    fn linux_watchdog_writes_one_on_pet_v_on_disarm_and_nothing_on_drop() {
        let dir = tempdir().unwrap();
        let dev = dir.path().join("watchdog-file");
        fs::write(&dev, b"").unwrap();
        {
            let mut wd = LinuxWatchdog::open(&dev).unwrap();
            wd.pet().unwrap();
            assert_eq!(wd.device_label(), dev.display().to_string());
        }
        // Drop must NOT emit magic-close 'V'.
        assert_eq!(fs::read(&dev).unwrap(), b"1");

        let mut wd = LinuxWatchdog::open(&dev).unwrap();
        wd.disarm_magic_close().unwrap();
        assert_eq!(fs::read(&dev).unwrap(), b"V");

        let link = dir.path().join("watchdog-link");
        std::os::unix::fs::symlink(&dev, &link).unwrap();
        assert!(LinuxWatchdog::open(&link).is_err());

        let unavail = dir.path().join("unavail.json");
        write_unavailable_watchdog_status(&unavail, Path::new("/dev/watchdog"), "missing");
        let parsed: WatchdogStatus = serde_json::from_slice(&fs::read(&unavail).unwrap()).unwrap();
        assert!(!parsed.healthy);
        assert_eq!(parsed.detail, "missing");
    }
}
