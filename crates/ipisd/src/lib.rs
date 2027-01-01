// SPDX-License-Identifier: Apache-2.0
//! Minimalist synchronous PID 1 supervisor (`ipisd`, Old Tupi *ypy*).
//!
//! By design (ADR-0003), `ipisd` embeds zero async runtimes, TLS stacks, or
//! Protobuf parsers, preventing control-plane bugs from risking PID 1 panics.

#![forbid(unsafe_code)]

#[cfg(test)]
pub(crate) static SUBPROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub mod bootstrap;
pub mod cgroup;
pub mod cli;
pub mod confinement;
pub mod day0;
pub mod event_loop;
pub mod gpt;
pub mod luks;
pub mod luks2_crypto;
pub mod luks2_format;
pub mod manifest;
pub mod reset;
pub mod runtime_mounts;
pub mod supervisor;
pub mod watchdog;

pub use bootstrap::{
    BootPlan, EfivarMountOutcome, LuksMountOptions, MountSpec, StateMountOutcome, SysctlEntry,
    SysctlPlan, disable_ctrl_alt_del, mount_efivarfs_readonly, mount_state_partition_with_luks,
};
pub use cgroup::{CgroupError, CgroupV2Manager};
pub use confinement::{
    CotisLandlockProfile, LandlockMode, LandlockOutcome, apply_cotis_landlock, apply_cotis_seccomp,
    apply_cotis_seccomp_for_cotis, blocked_cotis_syscalls, blocked_cotis_syscalls_for_cotis,
    build_cotis_seccomp_filter, build_cotis_seccomp_filter_for_cotis,
    derive_cotis_landlock_profile, infer_cotis_name,
};
pub use day0::{
    DAY0_SIGNING_DOMAIN, DEFAULT_DAY0_BOOTSTRAP_PATH, DEFAULT_DAY0_CONSUMED_MARKER_PATH,
    DEFAULT_DAY0_STATUS_PATH, DEFAULT_DAY0_TRUST_ANCHORS_PATH, DEFAULT_EFI_DAY0_SEED_PATH,
    DEFAULT_SMBIOS_OEM_DIR, Day0Error, Day0NetworkDefaults, Day0OperatorBinding, Day0SeedPayload,
    Day0SeedSource, Day0SeedStatus, Day0TrustAnchors, MAX_DAY0_SEED_BYTES, MIN_VALID_DAY0_UNIX_MS,
    SignedDay0SeedEnvelope, discover_and_verify_day0_seed,
    discover_and_verify_day0_seed_with_replay_guard, verify_signed_day0_seed,
};
pub use event_loop::{Pid1EventLoop, SignalAction, WaitOutcome, compute_next_timer};
pub use luks::{
    CryptsetupActivator, DEFAULT_CRYPTSETUP_BIN, DEFAULT_LUKS_PCRS, DEFAULT_LUKS_SEALED_BLOB_PATH,
    DEFAULT_LUKS_STATUS_PATH, DEFAULT_STATE_MAPPER_NAME, DEFAULT_TPM_DEVICE, EXPECTED_LUKS2_CIPHER,
    LUKS2_BINARY_HEADER_LEN, LUKS2_MAGIC, LinuxTpmrmUnsealer, Luks2HeaderInfo, Luks2TokenMetadata,
    LuksActivator, LuksError, LuksUnlockConfig, StateLuksStatus, TpmUnsealBackend,
    TpmWireTransport, UnixSocketTpmTransport, decode_sealed_blob_v2, is_luks2_device,
    parse_luks2_header, read_luks2_header_from_path, seal_pcr_bound_v2, send_tpm2_startup_clear,
    unlock_luks2_state_device, write_luks_token_metadata,
};
pub use manifest::{ManifestError, SystemCotisSpec, SystemManifest};
pub use runtime_mounts::{CniKubeletMountReport, provision_cni_kubelet_runtime_mounts};
pub use supervisor::{
    CotisEvent, EventKind, MAX_EVENTS, ProcessDriver, RustixProcessDriver, Supervisor,
    SupervisorConfig, exponential_backoff_ms,
};
pub use watchdog::{
    DEFAULT_WATCHDOG_DEVICE, DEFAULT_WATCHDOG_PET_INTERVAL_MS, DEFAULT_WATCHDOG_STATUS_PATH,
    LinuxWatchdog, WatchdogDevice, WatchdogFeeder, WatchdogStatus,
};
