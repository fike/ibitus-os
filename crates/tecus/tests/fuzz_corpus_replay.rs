// SPDX-License-Identifier: Apache-2.0
//! Deterministic non-nightly replay test for `tecus` fuzz seed corpus (`#121`).

use std::fs;
use std::path::Path;

use tecus::migration::wal_metadata_registry;
use tecus::store::{SagaEvent, reconstruct_records};

#[test]
fn replays_tecus_wal_fuzz_corpus() {
    let mut seeds: Vec<Vec<u8>> = vec![
        br#"{"schema_version":1,"saga_id":"S1","seq":1,"event":{"kind":"started","saga_name":"ota"}}
"#
        .to_vec(),
        br#"{"schema_version":99,"event":{"kind":"future"}}
"#
        .to_vec(),
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fuzz_tecus_wal");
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
    let reg = wal_metadata_registry();
    for data in seeds {
        if let Ok(text) = std::str::from_utf8(&data) {
            let mut events = Vec::new();
            for line in text.lines() {
                if let Ok(ev) = serde_json::from_str::<SagaEvent>(line) {
                    events.push(ev);
                }
            }
            for (k, rec) in reconstruct_records(&events) {
                assert_eq!(k, rec.saga_id);
            }
            if let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(text) {
                let _ = reg.read_schema_version(&doc);
                let _ = reg.migrate_to(&mut doc, reg.current_version());
            }
        }
    }
}
