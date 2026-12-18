// SPDX-License-Identifier: Apache-2.0
//! Signed System Cotis manifest schema and fail-closed validation for `ipisd`.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported `SystemManifest` schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Binaries strictly prohibited in System Cotis manifests (zero-shell / zero-SSH invariant).
pub const FORBIDDEN_BINARIES: &[&str] = &[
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

/// Prohibited shell, interpreter, and privilege-escalation basenames.
pub const FORBIDDEN_BASENAMES: &[&str] = &[
    "sh", "bash", "ash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "toybox", "env",
    "sshd", "ssh", "sudo", "su", "doas", "python", "python3", "perl", "ruby", "nc", "ncat",
    "socat",
];

/// Explicit allowlist of Linux capabilities permitted on confined System Cotes.
pub const ALLOWED_CAPABILITIES: &[&str] = &[
    "CAP_NET_ADMIN",
    "CAP_NET_BIND_SERVICE",
    "CAP_SYS_ADMIN",
    "CAP_DAC_READ_SEARCH",
    "CAP_SYSLOG",
    "CAP_KILL",
    "CAP_SETUID",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_CHOWN",
    "CAP_FOWNER",
];

/// Errors produced when loading or validating a `SystemManifest`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    /// Failed to parse TOML or JSON manifest input.
    #[error("manifest parse error: {0}")]
    Parse(String),
    /// Manifest specifies an unsupported `schema_version`.
    #[error("unsupported manifest schema_version {0} (expected {SUPPORTED_SCHEMA_VERSION})")]
    UnsupportedSchemaVersion(u32),
    /// Manifest defines zero System Cotes.
    #[error("system manifest must define at least one System Cotis")]
    EmptyManifest,
    /// Cotis name is empty or contains illegal characters.
    #[error("invalid System Cotis name '{0}'")]
    InvalidName(String),
    /// Duplicate System Cotis name.
    #[error("duplicate System Cotis '{0}'")]
    DuplicateName(String),
    /// Executable path is empty, relative, non-canonical, or references a forbidden shell/SSH binary.
    #[error("invalid or forbidden executable path '{0}'")]
    InvalidExecutable(String),
    /// Memory or PID cgroup limit must be strictly positive.
    #[error("System Cotis '{0}' must specify positive memory_max_bytes and pids_max")]
    InvalidLimits(String),
    /// Unknown or disallowed Linux capability name requested for a System Cotis.
    #[error("invalid or disallowed Linux capability '{0}'")]
    InvalidCapability(String),
}

/// Static supervision specification for a single unprivileged System Cotis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCotisSpec {
    /// Unique compartment identifier (e.g. `arond`, `oquenad`, `ocad`).
    pub name: String,
    /// Absolute path to the immutable executable inside the EROFS rootfs.
    pub exec_path: String,
    /// Static command-line arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Hard cgroup v2 `memory.max` cap in bytes.
    pub memory_max_bytes: u64,
    /// Hard cgroup v2 `pids.max` cap.
    pub pids_max: u32,
    /// Whether this System Cotis is restarted automatically on abnormal exit.
    #[serde(default = "default_true")]
    pub restart_on_failure: bool,
    /// Optional non-root UID to drop to before exec'ing the System Cotis.
    #[serde(default)]
    pub uid: Option<u32>,
    /// Optional non-root GID to drop to before exec'ing the System Cotis.
    #[serde(default)]
    pub gid: Option<u32>,
    /// Optional supplementary GIDs retained for group-scoped UDS IPC.
    #[serde(default)]
    pub supplementary_gids: Vec<u32>,
    /// Allowlisted Linux capabilities preserved across privilege drop (ambient/bounding).
    #[serde(default)]
    pub capabilities: Vec<String>,
}

const fn default_true() -> bool {
    true
}

/// Static manifest of System Cotes supervised by `ipisd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemManifest {
    /// Target manifest schema version.
    pub schema_version: u32,
    /// Ordered list of System Cotes to start after early boot.
    pub cotes: Vec<SystemCotisSpec>,
}

impl SystemManifest {
    /// Parses a TOML manifest and enforces all security invariants.
    pub fn from_toml_str(input: &str) -> Result<Self, ManifestError> {
        let parsed: Self =
            toml::from_str(input).map_err(|e| ManifestError::Parse(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parses a JSON manifest and enforces all security invariants.
    pub fn from_json_str(input: &str) -> Result<Self, ManifestError> {
        let parsed: Self =
            serde_json::from_str(input).map_err(|e| ManifestError::Parse(e.to_string()))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates all System Cotis definitions against schema version, zero-shell, capability, and cgroup invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchemaVersion(self.schema_version));
        }
        if self.cotes.is_empty() {
            return Err(ManifestError::EmptyManifest);
        }

        let mut seen = HashSet::with_capacity(self.cotes.len());
        for spec in &self.cotes {
            if !is_valid_cotis_name(&spec.name) {
                return Err(ManifestError::InvalidName(spec.name.clone()));
            }
            if !seen.insert(spec.name.as_str()) {
                return Err(ManifestError::DuplicateName(spec.name.clone()));
            }
            validate_exec_path(&spec.exec_path)?;
            if spec.memory_max_bytes == 0 || spec.pids_max == 0 {
                return Err(ManifestError::InvalidLimits(spec.name.clone()));
            }
            for cap in &spec.capabilities {
                if !ALLOWED_CAPABILITIES.contains(&cap.as_str()) {
                    return Err(ManifestError::InvalidCapability(cap.clone()));
                }
            }
        }

        Ok(())
    }
}

fn is_valid_cotis_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn validate_exec_path(path: &str) -> Result<(), ManifestError> {
    if !path.starts_with('/')
        || path.ends_with('/')
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || path[1..]
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ManifestError::InvalidExecutable(path.to_owned()));
    }
    let Some(basename) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return Err(ManifestError::InvalidExecutable(path.to_owned()));
    };
    if FORBIDDEN_BASENAMES.contains(&basename) {
        return Err(ManifestError::InvalidExecutable(path.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_TOML: &str = r#"
schema_version = 1

[[cotes]]
name = "arond"
exec_path = "/usr/libexec/ibitus/arond"
args = ["--tpmrm", "/dev/tpmrm0"]
memory_max_bytes = 67108864
pids_max = 64

[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
args = ["--uds", "/run/ibitus/oquenad.sock"]
memory_max_bytes = 134217728
pids_max = 128
"#;

    #[test]
    fn parses_valid_toml_and_json_manifests() {
        let m = SystemManifest::from_toml_str(VALID_TOML).expect("valid TOML manifest");
        assert_eq!(m.cotes.len(), 2);
        assert!(m.cotes[0].restart_on_failure);

        let json = serde_json::to_string(&m).unwrap();
        let m2 = SystemManifest::from_json_str(&json).expect("valid JSON manifest");
        assert_eq!(m, m2);
    }

    #[test]
    fn rejects_shells_relative_paths_duplicates_and_zero_limits() {
        let shell_manifest = r#"
schema_version = 1
[[cotes]]
name = "evil"
exec_path = "/bin/sh"
memory_max_bytes = 1024
pids_max = 8
"#;
        assert!(matches!(
            SystemManifest::from_toml_str(shell_manifest),
            Err(ManifestError::InvalidExecutable(_))
        ));

        let rel_manifest = r#"
schema_version = 1
[[cotes]]
name = "rel"
exec_path = "usr/bin/oquenad"
memory_max_bytes = 1024
pids_max = 8
"#;
        assert!(matches!(
            SystemManifest::from_toml_str(rel_manifest),
            Err(ManifestError::InvalidExecutable(_))
        ));

        let zero_mem = r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 0
pids_max = 8
"#;
        assert!(matches!(
            SystemManifest::from_toml_str(zero_mem),
            Err(ManifestError::InvalidLimits(_))
        ));

        let dup = r#"
schema_version = 1
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 1024
pids_max = 8
[[cotes]]
name = "oquenad"
exec_path = "/usr/libexec/ibitus/oquenad"
memory_max_bytes = 1024
pids_max = 8
"#;
        assert!(matches!(
            SystemManifest::from_toml_str(dup),
            Err(ManifestError::DuplicateName(_))
        ));

        let valid_chars = SystemManifest::from_toml_str(&format!(
            "schema_version = 1\n[[cotes]]\nname = \"sys_cotis-1\"\nexec_path = \"/usr/libexec/ibitus/oquenad\"\nmemory_max_bytes = 1024\npids_max = 8\n[[cotes]]\nname = \"{}\"\nexec_path = \"/usr/libexec/ibitus/arond\"\nmemory_max_bytes = 1024\npids_max = 8\n",
            "a".repeat(64)
        ));
        assert!(valid_chars.is_ok());

        for bad_name in ["", "Upper", "bad/name", &"a".repeat(65)] {
            let bad_manifest = format!(
                "schema_version = 1\n[[cotes]]\nname = \"{bad_name}\"\nexec_path = \"/usr/libexec/ibitus/oquenad\"\nmemory_max_bytes = 1024\npids_max = 8\n"
            );
            assert!(matches!(
                SystemManifest::from_toml_str(&bad_manifest),
                Err(ManifestError::InvalidName(_))
            ));
        }

        let empty = r#"
schema_version = 1
cotes = []
"#;
        assert_eq!(
            SystemManifest::from_toml_str(empty),
            Err(ManifestError::EmptyManifest)
        );

        for bad_ver in [0, 2] {
            let bad_schema = format!(
                "schema_version = {bad_ver}\n[[cotes]]\nname = \"oquenad\"\nexec_path = \"/usr/libexec/ibitus/oquenad\"\nmemory_max_bytes = 1024\npids_max = 8\n"
            );
            assert_eq!(
                SystemManifest::from_toml_str(&bad_schema),
                Err(ManifestError::UnsupportedSchemaVersion(bad_ver))
            );
        }

        for bad_exec in [
            "",
            "/usr/libexec/ibitus/",
            "//bin/sh",
            "//usr/libexec/ibitus/oquenad",
            "/usr/libexec/./ibitus/oquenad",
            "/usr/libexec/../ibitus/oquenad",
            "/usr/libexec/ibitus/oquenad arg",
            "/usr/bin/env",
            "/bin/busybox",
            "/bin/bash",
        ] {
            let bad_manifest = format!(
                "schema_version = 1\n[[cotes]]\nname = \"oquenad\"\nexec_path = \"{bad_exec}\"\nmemory_max_bytes = 1024\npids_max = 8\n"
            );
            assert!(
                matches!(
                    SystemManifest::from_toml_str(&bad_manifest),
                    Err(ManifestError::InvalidExecutable(_))
                ),
                "expected InvalidExecutable for {bad_exec:?}"
            );
        }

        // Control byte tested directly via `validate()` (TOML parser rejects raw control chars).
        let ctrl_manifest = SystemManifest {
            schema_version: 1,
            cotes: vec![SystemCotisSpec {
                name: "oquenad".to_owned(),
                exec_path: "/usr/libexec/ibitus/oquenad\x07".to_owned(),
                args: vec![],
                memory_max_bytes: 1024,
                pids_max: 8,
                restart_on_failure: true,
                uid: None,
                gid: None,
                supplementary_gids: vec![],
                capabilities: vec![],
            }],
        };
        assert!(matches!(
            ctrl_manifest.validate(),
            Err(ManifestError::InvalidExecutable(_))
        ));

        let bad_cap = r#"
schema_version = 1
[[cotes]]
name = "pisand"
exec_path = "/usr/libexec/ibitus/pisand"
memory_max_bytes = 1024
pids_max = 8
capabilities = ["CAP_SYS_PTRACE"]
"#;
        assert_eq!(
            SystemManifest::from_toml_str(bad_cap),
            Err(ManifestError::InvalidCapability(
                "CAP_SYS_PTRACE".to_owned()
            ))
        );

        let confined = r#"
schema_version = 1
[[cotes]]
name = "pisand"
exec_path = "/usr/libexec/ibitus/pisand"
memory_max_bytes = 67108864
pids_max = 64
uid = 1004
gid = 1004
supplementary_gids = [1000]
capabilities = ["CAP_NET_ADMIN"]
"#;
        let parsed_confined = SystemManifest::from_toml_str(confined).expect("valid confined spec");
        assert_eq!(parsed_confined.cotes[0].uid, Some(1004));
        assert_eq!(parsed_confined.cotes[0].gid, Some(1004));
        assert_eq!(parsed_confined.cotes[0].supplementary_gids, vec![1000]);
        assert_eq!(
            parsed_confined.cotes[0].capabilities,
            vec!["CAP_NET_ADMIN".to_owned()]
        );
    }
}
