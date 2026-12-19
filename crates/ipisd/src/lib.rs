// SPDX-License-Identifier: Apache-2.0
//! Minimalist synchronous PID 1 supervisor (`ipisd`, Old Tupi *ypy*).
//!
//! By design (ADR-0003), `ipisd` embeds zero async runtimes, TLS stacks, or
//! Protobuf parsers, preventing control-plane bugs from risking PID 1 panics.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod cgroup;
pub mod cli;
pub mod manifest;
pub mod supervisor;

pub use bootstrap::{
    BootPlan, EfivarMountOutcome, MountSpec, SysctlEntry, SysctlPlan, mount_efivarfs_readonly,
};
pub use cgroup::{CgroupError, CgroupV2Manager};
pub use manifest::{ManifestError, SystemCotisSpec, SystemManifest};
pub use supervisor::{
    CotisEvent, EventKind, MAX_EVENTS, ProcessDriver, RustixProcessDriver, Supervisor,
    SupervisorConfig, exponential_backoff_ms,
};
