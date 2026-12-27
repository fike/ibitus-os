// SPDX-License-Identifier: Apache-2.0
//! Fail-closed `CotisSpec` validation and LSM/policy denial audit logging (`ocad`).

#[cfg(test)]
use std::fs;
use std::path::Path;

use ibitus_cotis_rt::{DEFAULT_AUDIT_LOG_MAX_BYTES, append_bounded_jsonl, now_unix_ms};
use quatiara::v0::{CotisSpec, CotisTier, DiskCacheMode, ResourceLimits};
use serde::Serialize;
use thiserror::Error;

/// System and host Cotis names reserved by `quatiara`/`ipisd` (never allocatable or debuggable as workloads).
pub const SYSTEM_COTIS_NAMES: &[&str] = quatiara::spiffe::RESERVED_COTIS_NAMES;

/// Shell, privilege-escalation, and SSH binaries prohibited in Cotis commands.
pub const FORBIDDEN_EXECUTABLES: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/ash",
    "/usr/bin/dash",
    "/usr/bin/env",
    "/bin/busybox",
    "/usr/bin/busybox",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/usr/bin/sudo",
    "/usr/bin/su",
];

/// Immutable host prefixes allowed for Cotis workload and approved debug executables.
pub const ALLOWED_EXECUTABLE_PREFIXES: &[&str] = &[
    "/usr/libexec/ibitus/",
    "/usr/lib/ibitus/bin/",
    "/var/lib/ibitus/images/",
];

/// Executable basenames unconditionally prohibited inside Cotis commands regardless of path prefix.
pub const FORBIDDEN_BASENAMES: &[&str] = &[
    "sh", "bash", "ash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "toybox", "env",
    "ssh", "sshd", "sudo", "su", "doas", "pkexec", "chroot", "unshare", "nsenter", "setpriv",
    "mount", "umount", "kmod", "insmod", "modprobe", "kexec", "python", "python3", "perl", "ruby",
    "lua", "node", "nodejs", "php", "pwsh", "awk", "gawk", "mawk", "nawk", "sed", "tclsh", "wish",
    "expect", "gdb", "lldb", "strace", "ltrace", "ld.so", "ld-linux", "nc", "ncat", "socat",
];

const VERSIONED_FORBIDDEN_PREFIXES: &[&str] = &[
    "python", "perl", "ruby", "lua", "node", "php", "bash", "zsh", "ksh", "csh", "tcsh", "dash",
    "ash", "fish", "busybox", "toybox", "ld-linux", "ld.so", "awk", "gawk", "mawk", "nawk", "pwsh",
    "tclsh",
];

/// Returns `true` if `basename` matches a forbidden shell, interpreter, escalation tool, or a
/// versioned/suffixed interpreter binary (e.g. `python3.12`, `perl5.38`, `sh.distrib`).
#[must_use]
pub(crate) fn is_forbidden_executable_basename(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    if FORBIDDEN_BASENAMES.contains(&lower.as_str()) {
        return true;
    }
    if lower.starts_with("sh.") || lower.starts_with("sh-") {
        return true;
    }
    VERSIONED_FORBIDDEN_PREFIXES.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .and_then(|rest| rest.bytes().next())
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    })
}

/// Host source directory prefixes allowed for Tier 1 private bind mounts.
pub const ALLOWED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/var/lib/ibitus/volumes/",
    "/var/lib/ibitus/images/",
    "/var/lib/ibitus/shared/",
];

/// Sensitive host source path prefixes unconditionally prohibited for workload bind mounts.
pub const PROHIBITED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run/ibitus",
    "/var/lib/ibitus/aron",
    "/var/lib/ibitus/tecus",
    "/etc",
    "/boot",
    "/root",
    "/usr/lib/ibitus/certs",
];

/// Sensitive container destination path prefixes managed internally by the Tier 1 trampoline.
pub const PROHIBITED_MOUNT_DEST_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/.old_root"];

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
    let rec = AuditEventRecord {
        timestamp_unix_ms: now_unix_ms(),
        cotis_id: cotis_id.to_owned(),
        hook: hook.to_owned(),
        action: action.to_owned(),
        allowed,
        detail: detail.to_owned(),
    };
    if let Ok(line) = serde_json::to_string(&rec) {
        let _ = append_bounded_jsonl(path, &line, DEFAULT_AUDIT_LOG_MAX_BYTES);
    }
}

/// Validates cgroup v2 workload resource limits fail-closed.
pub fn validate_resource_limits(limits: &ResourceLimits) -> Result<(), PolicyValidationError> {
    if limits.memory_max_bytes == 0 || limits.pids_max == 0 {
        return Err(PolicyValidationError::InvalidLimits);
    }
    if (limits.cpu_quota_micros > 0 || limits.cpu_period_micros > 0)
        && (limits.cpu_quota_micros < 1_000
            || !(1_000..=1_000_000).contains(&limits.cpu_period_micros))
    {
        return Err(PolicyValidationError::InvalidLimits);
    }
    if limits.io_weight > 0 && !(1..=10_000).contains(&limits.io_weight) {
        return Err(PolicyValidationError::InvalidLimits);
    }
    Ok(())
}

/// Validates a workload `CotisSpec` enforcing ADR-0005/ADR-0006 invariants and strict immutable
/// executable prefixes fail-closed.
pub fn validate_cotis_spec(spec: &CotisSpec) -> Result<(), PolicyValidationError> {
    validate_cotis_spec_with_policy(spec, true)
}

/// Validates a workload `CotisSpec`, requiring [`ALLOWED_EXECUTABLE_PREFIXES`] when
/// `require_allowlisted_exec_prefix` is `true` (always `true` in production isolated mode).
pub fn validate_cotis_spec_with_policy(
    spec: &CotisSpec,
    require_allowlisted_exec_prefix: bool,
) -> Result<(), PolicyValidationError> {
    let normalized_id = spec.cotis_id.to_ascii_lowercase();
    if !is_valid_cotis_id(&spec.cotis_id) || SYSTEM_COTIS_NAMES.contains(&normalized_id.as_str()) {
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
    validate_resource_limits(limits)?;

    let Some(bin) = spec.command.first() else {
        return Err(PolicyValidationError::InvalidCommand("<empty>".to_owned()));
    };
    validate_executable_path_with_policy(bin, require_allowlisted_exec_prefix)?;

    for mount in &spec.mounts {
        validate_private_mount(
            &mount.source,
            &mount.destination,
            mount.read_only,
            mount.virtio_fs_dax,
        )?;
    }

    Ok(())
}

fn is_invalid_nonroot_path(raw: &str) -> bool {
    if raw.is_empty() || !raw.starts_with('/') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    raw.split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

/// Validates a Cotis entrypoint executable path under strict immutable prefix enforcement,
/// blocking canonicalization bypasses, forbidden shells/interpreters, and versioned interpreters.
pub fn validate_executable_path(bin: &str) -> Result<(), PolicyValidationError> {
    validate_executable_path_with_policy(bin, true)
}

/// Validates a Cotis entrypoint executable path, requiring [`ALLOWED_EXECUTABLE_PREFIXES`] when
/// `require_allowlisted_prefix` is `true`.
pub fn validate_executable_path_with_policy(
    bin: &str,
    require_allowlisted_prefix: bool,
) -> Result<(), PolicyValidationError> {
    if is_invalid_nonroot_path(bin) || FORBIDDEN_EXECUTABLES.contains(&bin) {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    let Some(basename) = Path::new(bin).file_name().and_then(|s| s.to_str()) else {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    };
    if is_forbidden_executable_basename(basename) {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    if require_allowlisted_prefix
        && !ALLOWED_EXECUTABLE_PREFIXES
            .iter()
            .any(|prefix| bin.starts_with(prefix))
    {
        return Err(PolicyValidationError::InvalidCommand(bin.to_owned()));
    }
    Ok(())
}

/// Validates a workload private bind mount against traversal, prohibited host paths, and allowlisted prefixes.
pub fn validate_private_mount(
    source: &str,
    destination: &str,
    read_only: bool,
    virtio_fs_dax: bool,
) -> Result<(), PolicyValidationError> {
    let err = || PolicyValidationError::InvalidMount(format!("{source}:{destination}"));
    if is_invalid_nonroot_path(source)
        || is_invalid_nonroot_path(destination)
        || (virtio_fs_dax && !read_only)
    {
        return Err(err());
    }
    if PROHIBITED_MOUNT_SOURCE_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(source, prefix))
        || !ALLOWED_MOUNT_SOURCE_PREFIXES
            .iter()
            .any(|prefix| source.starts_with(prefix))
    {
        return Err(err());
    }
    if PROHIBITED_MOUNT_DEST_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(destination, prefix))
    {
        return Err(err());
    }
    Ok(())
}

/// Validates parameters for `AttachDebugCotis`.
pub fn validate_debug_request(
    target_cotis_id: &str,
    debug_image_ref: &str,
    ttl_seconds: u32,
) -> Result<(), PolicyValidationError> {
    let normalized_target = target_cotis_id.to_ascii_lowercase();
    if !is_valid_cotis_id(target_cotis_id)
        || SYSTEM_COTIS_NAMES.contains(&normalized_target.as_str())
    {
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

        for bad_exec in [
            "/tmp/probe",
            "/usr/bin/cat",
            "/usr/libexec/ibitus/python3.12",
            "/usr/libexec/ibitus/python3.11-dbg",
            "/usr/libexec/ibitus/perl5.38",
            "/usr/libexec/ibitus/ruby3.2",
            "/usr/libexec/ibitus/bash5",
            "/usr/libexec/ibitus/lua5.4",
            "/usr/libexec/ibitus/node20",
            "/usr/libexec/ibitus/php8.3",
            "/usr/libexec/ibitus/sh.distrib",
            "/usr/libexec/ibitus/ld-linux-x86-64.so.2",
        ] {
            assert!(
                validate_executable_path(bad_exec).is_err(),
                "strict executable policy must reject {bad_exec}"
            );
        }
        assert!(validate_executable_path("/usr/libexec/ibitus/ibitus-cotis-probe").is_ok());
        assert!(validate_executable_path("/usr/lib/ibitus/bin/custom-tool").is_ok());
        assert!(validate_executable_path("/var/lib/ibitus/images/app/bin/server").is_ok());
        assert!(validate_executable_path_with_policy("/tmp/probe", false).is_ok());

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
        for bypass in [
            "//bin/sh",
            "/usr/bin/./sh",
            "/usr/bin/env",
            "/bin/busybox",
            "/bin/dash",
            "/opt/tools/SH",
            "/usr/bin/python",
            "/usr/bin/python3",
            "/usr/bin/perl",
            "/usr/bin/ruby",
            "/usr/bin/nc",
            "/usr/bin/ncat",
            "/usr/bin/socat",
            "/usr/libexec/ibitus/",
            "/usr/libexec/ibitus/app\n",
            "/usr/libexec/ibitus/app\x1f",
        ] {
            let mut bad_cmd = valid_oci_spec();
            bad_cmd.command = vec![bypass.to_owned()];
            assert!(
                matches!(
                    validate_cotis_spec(&bad_cmd),
                    Err(PolicyValidationError::InvalidCommand(_))
                ),
                "command '{bypass}' must be rejected"
            );
        }

        for (src, dst, ro, dax, expect_ok) in [
            ("/var/lib/ibitus/volumes/v1", "/data", true, true, true),
            ("/var/lib/ibitus/volumes/v 1", "/data", true, false, true),
            ("/var/lib/ibitus/shared/rw", "/rw/dst", false, false, true),
            ("/var/lib/ibitus/images/img1", "/app", true, false, true),
            ("", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "", true, false, false),
            ("rel/src", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "rel/dst", true, false, false),
            (
                "/var/lib/ibitus/volumes/../aron",
                "/dst",
                true,
                false,
                false,
            ),
            (
                "/var/lib/ibitus/volumes/v1",
                "/dst/../x",
                true,
                false,
                false,
            ),
            ("/var/lib/ibitus/volumes/./v1", "/dst", true, false, false),
            ("/var/lib/ibitus//volumes/v1", "/dst", true, false, false),
            ("/var/lib/ibitus/shared/rw", "/rw/dst", false, true, false),
            ("/var/lib/ibitus/aron", "/secrets", true, false, false),
            ("/var/lib/ibitus/aron/jwt", "/secrets", true, false, false),
            ("/run/ibitus", "/sock", true, false, false),
            ("/sys/fs/cgroup", "/cg", true, false, false),
            ("/", "/host", true, false, false),
            ("/tmp/evil", "/dst", true, false, false),
            ("/var/lib/ibitus/volumes/v1", "/proc", true, false, false),
            (
                "/var/lib/ibitus/volumes/v1",
                "/.old_root",
                true,
                false,
                false,
            ),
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
        for reserved in ["arond", "ipisd", "root", "system", "ntpd-rs", "init.scope"] {
            let mut rspec = valid_oci_spec();
            rspec.cotis_id = reserved.to_owned();
            assert!(
                matches!(
                    validate_cotis_spec(&rspec),
                    Err(PolicyValidationError::InvalidCotisId(_))
                ),
                "reserved name '{reserved}' must be rejected in validate_cotis_spec"
            );
            assert!(
                validate_debug_request(reserved, "oci://dbg", 300).is_err(),
                "reserved name '{reserved}' must be rejected in validate_debug_request"
            );
        }
        assert!(validate_debug_request("app-01", "oci://dbg", 901).is_err());

        // validate_resource_limits bounds checks.
        assert!(
            validate_resource_limits(&ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 0,
                cpu_period_micros: 0,
                pids_max: 1,
                io_weight: 0,
            })
            .is_ok()
        );
        assert!(
            validate_resource_limits(&ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 1_000,
                cpu_period_micros: 1_000_000,
                pids_max: 1,
                io_weight: 10_000,
            })
            .is_ok()
        );
        for bad_limits in [
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 0,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 0,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 999,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 999,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 1_000_001,
                pids_max: 4,
                io_weight: 100,
            },
            ResourceLimits {
                memory_max_bytes: 1024,
                cpu_quota_micros: 50_000,
                cpu_period_micros: 100_000,
                pids_max: 4,
                io_weight: 10_001,
            },
        ] {
            assert_eq!(
                validate_resource_limits(&bad_limits),
                Err(PolicyValidationError::InvalidLimits),
                "expected InvalidLimits for {bad_limits:?}"
            );
        }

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
