// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use pisasud::sysext::{canonical_sysext_signing_message, confine_sysext_image_path};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let root = Path::new("/tmp");
    if let Ok(confined) = confine_sysext_image_path(Path::new(text), root) {
        assert!(
            confined.starts_with(root),
            "confined sysext path escaped root: {}",
            confined.display()
        );
        assert!(
            !confined
                .components()
                .any(|c| matches!(c, Component::ParentDir)),
            "confined sysext path contains traversal: {}",
            confined.display()
        );
    }
    let msg = canonical_sysext_signing_message(text, &"a".repeat(64), data);
    assert!(msg.starts_with(b"ibitus-sysext-v1\0"));
});
