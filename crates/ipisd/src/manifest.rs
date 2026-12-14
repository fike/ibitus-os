// SPDX-License-Identifier: Apache-2.0
//! Signed System Cotis manifest schema and fail-closed validation for `ipisd`.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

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

/// Errors produced when loading or validating a `SystemManifest`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    /// Failed to parse TOML or JSON manifest input.
    #[error("manifest parse error: {0}")]
    Parse(String),
    /// Manifest defines zero System Cotes.
    #[error("system manifest must define at least one System Cotis")]
    EmptyManifest,
    /// Cotis name is empty or contains illegal characters.
    #[error("invalid System Cotis name '{0}'")]
    InvalidName(String),
    /// Duplicate System Cotis name.
    #[error("duplicate System Cotis '{0}'")]
    DuplicateName(String),
    /// Executable path is empty, relative, or references a forbidden shell/SSH binary.
    #[error("invalid or forbidden executable path '{0}'")]
    InvalidExecutable(String),
    /// Memory or PID cgroup limit must be strictly positive.
    #[error("System Cotis '{0}' must specify positive memory_max_bytes and pids_max")]
    InvalidLimits(String),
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

    /// Validates all System Cotis definitions against zero-shell and cgroup invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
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

fn validate_exec_path(path: &str) -> Result<(), ManifestError> {
    if path.is_empty() || !Path::new(path).is_absolute() || path.contains("..") {
        return Err(ManifestError::InvalidExecutable(path.to_owned()));
    }
    if FORBIDDEN_BINARIES.contains(&path) {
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
    }
}
