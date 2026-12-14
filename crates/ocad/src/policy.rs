// SPDX-License-Identifier: Apache-2.0
//! Fail-closed `CotisSpec` validation and LSM/policy denial audit logging (`ocad`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use quatiara::v0::{CotisSpec, CotisTier, DiskCacheMode};
use serde::Serialize;
use thiserror::Error;

/// System Cotis names reserved by `ipisd` (never allocatable or debuggable as workloads).
pub const SYSTEM_COTIS_NAMES: &[&str] =
    &["arond", "oquenad", "ocad", "pisand", "maiand", "pisasud"];

/// Shell, privilege-escalation, and SSH binaries prohibited in Cotis commands.
pub const FORBIDDEN_EXECUTABLES: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/bin/sudo",
    "/usr/bin/su",
];

/// Hard upper bound on `AttachDebugCotis` TTL (matches Cedar policy `<= 900s`).
pub const MAX_DEBUG_TTL_SECS: u32 = 900;

/// Fail-closed validation errors returned by `validate_cotis_spec`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyValidationError {
    /// Invalid or reserved Cotis identifier.
    #[error("invalid or reserved cotis_id '{0}'")]
    InvalidCotisId(String),
    /// Tier was left unspecified or invalid.
    #[error("invalid or unspecified CotisTier value {0}")]
    InvalidTier(i32),
    /// Untrusted workload requested Tier 1 OCI container execution.
    #[error("untrusted workloads cannot run in Tier 1 OCI (shared host kernel)")]
    UntrustedTier1Oci,
    /// Workload requesting `io_uring` must run in a Tier 2 MicroVM, never Tier 1 or Tier 3.
    #[error("io_uring is prohibited in Tier 1 OCI and Tier 3 WASI (ADR-0006)")]
    IoUringForbidden,
    /// MicroVM workloads must specify a durable non-unspecified `DiskCacheMode`.
    #[error(
        "MicroVM Cotes require explicit durable disk_cache_mode (Writeback/Writethrough/DirectSync)"
    )]
    MissingDiskCacheMode,
    /// Missing or invalid resource cap values.
    #[error("resource limits must specify positive memory_max_bytes and pids_max")]
    InvalidLimits,
    /// Command empty, relative, contains traversal, or names a prohibited shell/SSH binary.
    #[error("invalid or forbidden executable command '{0}'")]
    InvalidCommand(String),
    /// Private mount specification contains traversal, empty paths, or invalid DAX mode.
    #[error("invalid private mount '{0}'")]
    InvalidMount(String),
    /// Invalid debug TTL or target.
    #[error("invalid debug request: {0}")]
    InvalidDebug(String),
}

/// JSONL audit event appended for `maiand::StreamLsmEvents` whenever `ocad` or `oquenad` denies an action.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEventRecord {
    /// Unix timestamp in milliseconds.
    pub timestamp_unix_ms: u64,
    /// Target Cotis ID or `host`.
    pub cotis_id: String,
    /// Security enforcement hook (`ocad.policy` / `oquenad.cedar`).
    pub hook: String,
    /// Requested action/operation name.
    pub action: String,
    /// False for denied attempts.
    pub allowed: bool,
    /// Diagnostic explanation.
    pub detail: String,
}

/// Appends one JSONL audit event to `audit_log_path` (best-effort).
pub fn append_audit_event(
    audit_log_path: Option<&Path>,
    cotis_id: &str,
    hook: &str,
    action: &str,
    allowed: bool,
    detail: &str,
) {
    let Some(path) = audit_log_path else {
        return;
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let rec = AuditEventRecord {
        timestamp_unix_ms: now_unix_ms(),
        cotis_id: cotis_id.to_owned(),
        hook: hook.to_owned(),
        action: action.to_owned(),
        allowed,
        detail: detail.to_owned(),
    };
    if let Ok(line) = serde_json::to_string(&rec)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Validates a workload `CotisSpec` enforcing ADR-0005/ADR-0006 invariants fail-closed.
pub fn validate_cotis_spec(spec: &CotisSpec) -> Result<(), PolicyValidationError> {
    if !is_valid_cotis_id(&spec.cotis_id) || SYSTEM_COTIS_NAMES.contains(&spec.cotis_id.as_str()) {
        return Err(PolicyValidationError::InvalidCotisId(spec.cotis_id.clone()));
    }

    let tier = CotisTier::try_from(spec.tier)
        .map_err(|_| PolicyValidationError::InvalidTier(spec.tier))?;
    if tier == CotisTier::Unspecified {
        return Err(PolicyValidationError::InvalidTier(spec.tier));
    }

    if tier == CotisTier::Oci && !spec.trusted_workload {
        return Err(PolicyValidationError::UntrustedTier1Oci);
    }

    if spec.requires_io_uring && matches!(tier, CotisTier::Oci | CotisTier::WasiCapability) {
        return Err(PolicyValidationError::IoUringForbidden);
    }

    if matches!(
        tier,
        CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful
    ) {
        let mode = DiskCacheMode::try_from(spec.disk_cache_mode)
            .map_err(|_| PolicyValidationError::MissingDiskCacheMode)?;
        if mode == DiskCacheMode::Unspecified {
            return Err(PolicyValidationError::MissingDiskCacheMode);
        }
    }

    let Some(limits) = spec.limits.as_ref() else {
        return Err(PolicyValidationError::InvalidLimits);
    };
    if limits.memory_max_bytes == 0 || limits.pids_max == 0 {
        return Err(PolicyValidationError::InvalidLimits);
    }

    let Some(bin) = spec.command.first() else {
        return Err(PolicyValidationError::InvalidCommand("<empty>".to_owned()));
    };
    if bin.is_empty()
        || !Path::new(bin).is_absolute()
        || bin.contains("..")
        || FORBIDDEN_EXECUTABLES.contains(&bin.as_str())
    {
        return Err(PolicyValidationError::InvalidCommand(bin.clone()));
    }

    for mount in &spec.mounts {
        if !Path::new(&mount.source).is_absolute()
            || !Path::new(&mount.destination).is_absolute()
            || mount.source.contains("..")
            || mount.destination.contains("..")
            || (mount.virtio_fs_dax && !mount.read_only)
        {
            return Err(PolicyValidationError::InvalidMount(format!(
                "{}:{}",
                mount.source, mount.destination
            )));
        }
    }

    Ok(())
}

/// Validates parameters for `AttachDebugCotis`.
pub fn validate_debug_request(
    target_cotis_id: &str,
    debug_image_ref: &str,
    ttl_seconds: u32,
) -> Result<(), PolicyValidationError> {
    if !is_valid_cotis_id(target_cotis_id) || SYSTEM_COTIS_NAMES.contains(&target_cotis_id) {
        return Err(PolicyValidationError::InvalidDebug(format!(
            "cannot attach debug cotis to '{target_cotis_id}'"
        )));
    }
    if debug_image_ref.trim().is_empty() {
        return Err(PolicyValidationError::InvalidDebug(
            "debug_image_ref must not be empty".to_owned(),
        ));
    }
    if ttl_seconds == 0 || ttl_seconds > MAX_DEBUG_TTL_SECS {
        return Err(PolicyValidationError::InvalidDebug(format!(
            "ttl_seconds={ttl_seconds} outside allowed 1..={MAX_DEBUG_TTL_SECS}s range"
        )));
    }
    Ok(())
}

/// Validates a Cotis identifier (`[a-z0-9_-]{1,64}`).
#[must_use]
pub fn is_valid_cotis_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

#[must_use]
fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{PrivateMount, ResourceLimits};
    use tempfile::tempdir;

    use super::*;

    fn valid_oci_spec() -> CotisSpec {
        CotisSpec {
            cotis_id: "app-01".to_owned(),
            tier: CotisTier::Oci as i32,
            image_ref: "oci://local/probe".to_owned(),
            command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
            trusted_workload: true,
            requires_io_uring: false,
            limits: Some(ResourceLimits {
                memory_max_bytes: 32 * 1024 * 1024,
                cpu_quota_micros: 100_000,
                cpu_period_micros: 100_000,
                pids_max: 16,
                io_weight: 100,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn rejects_untrusted_oci_io_uring_shells_and_bad_debug_ttl() {
        assert!(validate_cotis_spec(&valid_oci_spec()).is_ok());

        let mut sys_name = valid_oci_spec();
        sys_name.cotis_id = "oquenad".to_owned();
        assert!(matches!(
            validate_cotis_spec(&sys_name),
            Err(PolicyValidationError::InvalidCotisId(_))
        ));

        let mut untrusted = valid_oci_spec();
        untrusted.trusted_workload = false;
        assert_eq!(
            validate_cotis_spec(&untrusted),
            Err(PolicyValidationError::UntrustedTier1Oci)
        );

        let mut io_uring = valid_oci_spec();
        io_uring.requires_io_uring = true;
        assert_eq!(
            validate_cotis_spec(&io_uring),
            Err(PolicyValidationError::IoUringForbidden)
        );

        let mut shell = valid_oci_spec();
        shell.command = vec!["/bin/sh".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&shell),
            Err(PolicyValidationError::InvalidCommand(_))
        ));

        let mut rw_dax = valid_oci_spec();
        rw_dax.mounts.push(PrivateMount {
            source: "/var/lib/ibitus/volumes/v1".to_owned(),
            destination: "/data".to_owned(),
            read_only: false,
            virtio_fs_dax: true,
        });
        assert!(matches!(
            validate_cotis_spec(&rw_dax),
            Err(PolicyValidationError::InvalidMount(_))
        ));

        let mut microvm_no_cache = valid_oci_spec();
        microvm_no_cache.tier = CotisTier::MicrovmStateful as i32;
        microvm_no_cache.disk_cache_mode = DiskCacheMode::Unspecified as i32;
        assert_eq!(
            validate_cotis_spec(&microvm_no_cache),
            Err(PolicyValidationError::MissingDiskCacheMode)
        );

        assert!(is_valid_cotis_id("valid_id-01"));
        assert!(is_valid_cotis_id(&"a".repeat(64)));
        assert!(!is_valid_cotis_id(""));
        assert!(!is_valid_cotis_id(&"a".repeat(65)));
        assert!(!is_valid_cotis_id("bad/id"));

        let mut zero_mem = valid_oci_spec();
        zero_mem.limits.as_mut().unwrap().memory_max_bytes = 0;
        assert_eq!(
            validate_cotis_spec(&zero_mem),
            Err(PolicyValidationError::InvalidLimits)
        );
        let mut zero_pids = valid_oci_spec();
        zero_pids.limits.as_mut().unwrap().pids_max = 0;
        assert_eq!(
            validate_cotis_spec(&zero_pids),
            Err(PolicyValidationError::InvalidLimits)
        );

        let mut rel_cmd = valid_oci_spec();
        rel_cmd.command = vec!["relative/bin".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&rel_cmd),
            Err(PolicyValidationError::InvalidCommand(_))
        ));
        let mut trav_cmd = valid_oci_spec();
        trav_cmd.command = vec!["/usr/bin/../bin/probe".to_owned()];
        assert!(matches!(
            validate_cotis_spec(&trav_cmd),
            Err(PolicyValidationError::InvalidCommand(_))
        ));

        for (src, dst, ro, dax, expect_ok) in [
            ("/ro/src", "/ro/dst", true, true, true),
            ("/rw/src", "/rw/dst", false, false, true),
            ("", "/dst", true, false, false),
            ("/ro/src", "", true, false, false),
            ("rel/src", "/dst", true, false, false),
            ("/src", "rel/dst", true, false, false),
            ("/src/../x", "/dst", true, false, false),
            ("/src", "/dst/../x", true, false, false),
            ("/rw/src", "/rw/dst", false, true, false),
        ] {
            let mut spec = valid_oci_spec();
            spec.mounts.push(PrivateMount {
                source: src.to_owned(),
                destination: dst.to_owned(),
                read_only: ro,
                virtio_fs_dax: dax,
            });
            assert_eq!(validate_cotis_spec(&spec).is_ok(), expect_ok, "{src}:{dst}");
        }

        assert!(validate_debug_request("app-01", "oci://dbg", 300).is_ok());
        assert!(validate_debug_request("app-01", "oci://dbg", 900).is_ok());
        assert!(validate_debug_request("arond", "oci://dbg", 300).is_err());
        assert!(validate_debug_request("app-01", "oci://dbg", 901).is_err());

        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("nested/dir/audit.jsonl");
        append_audit_event(
            Some(&audit_path),
            "app-01",
            "ocad.policy",
            "AllocateCotis",
            false,
            "untrusted tier 1",
        );
        let content = fs::read_to_string(&audit_path).unwrap();
        assert!(content.contains("AllocateCotis"));
        let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert!(parsed["timestamp_unix_ms"].as_u64().unwrap() > 1_700_000_000_000);
    }
}
