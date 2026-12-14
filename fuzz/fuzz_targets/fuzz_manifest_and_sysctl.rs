// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::Path;

use ipisd::SystemManifest;
use ipisd::bootstrap::sysctl_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SystemManifest::from_toml_str(text);
        let _ = SystemManifest::from_json_str(text);
        let _ = sysctl_path(Path::new("/proc/sys"), text);
    }
});
