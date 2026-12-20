// SPDX-License-Identifier: Apache-2.0
//! Minimalist synchronous PID 1 supervisor (`ipisd`, Old Tupi *ypy*).
//!
//! By design (ADR-0003), `ipisd` embeds zero async runtimes, TLS stacks, or
//! Protobuf parsers, preventing control-plane bugs from risking PID 1 panics.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod cgroup;
pub mod cli;
pub mod day0;
pub mod manifest;
pub mod supervisor;
pub mod watchdog;

pub use bootstrap::{
    BootPlan, EfivarMountOutcome, MountSpec, SysctlEntry, SysctlPlan, mount_efivarfs_readonly,
};
pub use cgroup::{CgroupError, CgroupV2Manager};
pub use day0::{
    DAY0_SIGNING_DOMAIN, DEFAULT_DAY0_BOOTSTRAP_PATH, DEFAULT_DAY0_STATUS_PATH,
    DEFAULT_DAY0_TRUST_ANCHORS_PATH, DEFAULT_EFI_DAY0_SEED_PATH, DEFAULT_SMBIOS_OEM_DIR, Day0Error,
    Day0NetworkDefaults, Day0OperatorBinding, Day0SeedPayload, Day0SeedSource, Day0SeedStatus,
    Day0TrustAnchors, MAX_DAY0_SEED_BYTES, SignedDay0SeedEnvelope, discover_and_verify_day0_seed,
    verify_signed_day0_seed,
};
pub use manifest::{ManifestError, SystemCotisSpec, SystemManifest};
pub use supervisor::{
    CotisEvent, EventKind, MAX_EVENTS, ProcessDriver, RustixProcessDriver, Supervisor,
    SupervisorConfig, exponential_backoff_ms,
};
pub use watchdog::{
    DEFAULT_WATCHDOG_DEVICE, DEFAULT_WATCHDOG_PET_INTERVAL_MS, DEFAULT_WATCHDOG_STATUS_PATH,
    LinuxWatchdog, WatchdogDevice, WatchdogFeeder, WatchdogStatus,
};
