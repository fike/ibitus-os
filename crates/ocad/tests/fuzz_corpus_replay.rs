// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay test for `ocad` fuzz seed corpus (`#121`).

use std::fs;
use std::path::Path;

use ocad::debug_session::{
    redact_sensitive_text, redact_url_userinfo, resolve_debug_entrypoint_with_policy,
    sanitize_diag_text,
};

#[test]
fn replays_debug_session_fuzz_corpus() {
    let mut seeds: Vec<Vec<u8>> = vec![
        b"ibitus-diag://net".to_vec(),
        b"/bin/sh".to_vec(),
        b"https://user:secret@host/path?token=abc\x1b[31mred\x1b[0m".to_vec(),
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_debug_session");
    if dir.is_dir() {
        let mut disk = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("seed_"))
            {
                disk.push(fs::read(entry.path()).unwrap());
            }
        }
        assert!(disk.len() >= 2);
        seeds.extend(disk);
    }
    for data in seeds {
        let sanitized = sanitize_diag_text(&data, 256);
        assert!(sanitized.len() <= 256);
        assert!(!sanitized.contains('\x1b') && !sanitized.contains('\0'));
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = redact_url_userinfo(text);
            let _ = redact_sensitive_text(text);
            if let Ok(entry) = resolve_debug_entrypoint_with_policy(text, true) {
                let dbg = format!("{entry:?}");
                assert!(!dbg.contains("/bin/sh") && !dbg.contains("/bin/bash"));
            }
        }
    }
}
