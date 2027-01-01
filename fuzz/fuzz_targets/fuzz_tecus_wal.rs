// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use tecus::migration::wal_metadata_registry;
use tecus::store::{SagaEvent, reconstruct_records};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut events = Vec::new();
        for line in text.lines() {
            if let Ok(ev) = serde_json::from_str::<SagaEvent>(line) {
                events.push(ev);
            }
        }
        let records = reconstruct_records(&events);
        for (key, rec) in &records {
            assert_eq!(key, &rec.saga_id, "reconstructed map key must match record saga_id");
        }
        if let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(text) {
            let reg = wal_metadata_registry();
            let _ = reg.read_schema_version(&doc);
            let _ = reg.migrate_to(&mut doc, reg.current_version());
        }
    }
});
