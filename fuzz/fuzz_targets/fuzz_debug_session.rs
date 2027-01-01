// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use ocad::debug_session::{
    redact_sensitive_text, redact_url_userinfo, resolve_debug_entrypoint_with_policy,
    sanitize_diag_text,
};

fuzz_target!(|data: &[u8]| {
    let max_len = 256usize;
    let sanitized = sanitize_diag_text(data, max_len);
    assert!(
        sanitized.len() <= max_len,
        "sanitize_diag_text exceeded max_len: {}",
        sanitized.len()
    );
    assert!(
        !sanitized.contains('\x1b') && !sanitized.contains('\0'),
        "sanitize_diag_text leaked ESC or NUL"
    );

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = redact_url_userinfo(text);
        let _ = redact_sensitive_text(text);
        if let Ok(entry) = resolve_debug_entrypoint_with_policy(text, true) {
            let rendered = format!("{entry:?}");
            assert!(
                !rendered.contains("/bin/sh") && !rendered.contains("/bin/bash"),
                "forbidden shell admitted by strict debug entrypoint resolver: {rendered}"
            );
        }
    }
});
