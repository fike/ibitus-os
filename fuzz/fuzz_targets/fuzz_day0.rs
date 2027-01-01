// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ipisd::day0::{
    Day0TrustAnchors, extract_smbios_day0_json, parse_smbios_type11_strings,
    verify_signed_day0_seed,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let strings = parse_smbios_type11_strings(data);
    let _ = extract_smbios_day0_json(&strings);

    let anchors = Day0TrustAnchors {
        signers: BTreeMap::from([(
            "pin".to_owned(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        )]),
    };
    // Arbitrary untrusted bytes must never verify against a pinned zero Ed25519 key.
    assert!(verify_signed_day0_seed(data, &anchors, 1_700_000_000_000).is_err());
});
