// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use oquenad::extract_spiffe_id;

fuzz_target!(|data: &[u8]| {
    if let Ok(id) = extract_spiffe_id(data) {
        let rendered = id.to_string();
        assert!(
            rendered.starts_with("spiffe://"),
            "extracted SPIFFE ID missing scheme: {rendered}"
        );
        assert!(
            !id.trust_domain().is_empty() && !id.path().is_empty(),
            "extracted SPIFFE ID missing trust domain or path: {rendered}"
        );
    }
});
