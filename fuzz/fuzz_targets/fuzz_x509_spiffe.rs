// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use oquenad::extract_spiffe_id;

fuzz_target!(|data: &[u8]| {
    let _ = extract_spiffe_id(data);
});
