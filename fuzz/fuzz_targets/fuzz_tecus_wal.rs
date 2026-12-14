// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use tecus::store::{SagaEvent, reconstruct_records};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut events = Vec::new();
        for line in text.lines() {
            if let Ok(ev) = serde_json::from_str::<SagaEvent>(line) {
                events.push(ev);
            }
        }
        let _ = reconstruct_records(&events);
    }
});
