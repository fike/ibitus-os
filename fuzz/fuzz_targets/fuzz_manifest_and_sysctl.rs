// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::{Component, Path};

use ipisd::SystemManifest;
use ipisd::bootstrap::sysctl_path;
use libfuzzer_sys::fuzz_target;

fn check_manifest(manifest: &SystemManifest) {
    assert!(!manifest.cotes.is_empty(), "parsed manifest must declare cotes");
    for cote in &manifest.cotes {
        assert!(!cote.name.is_empty(), "parsed cote must have non-empty name");
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(manifest) = SystemManifest::from_toml_str(text) {
            check_manifest(&manifest);
        }
        if let Ok(manifest) = SystemManifest::from_json_str(text) {
            check_manifest(&manifest);
        }
        if let Ok(path) = sysctl_path(Path::new("/proc/sys"), text) {
            assert!(
                path.starts_with("/proc/sys"),
                "sysctl path escaped /proc/sys: {}",
                path.display()
            );
            assert!(
                !path.components().any(|c| matches!(c, Component::ParentDir)),
                "sysctl path contains parent traversal: {}",
                path.display()
            );
        }
    }
});
