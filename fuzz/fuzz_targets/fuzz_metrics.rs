// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use maiand::kmsg::{parse_kmsg_line, parse_kmsg_record};
use maiand::procfs::parse_cotis_from_cgroup;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for line in text.lines() {
        let _ = parse_kmsg_record(line, 1_700_000_000_000);
        let _ = parse_kmsg_line(line, 1_700_000_000_000);
    }
    let cotis = parse_cotis_from_cgroup(text);
    assert!(
        !cotis.contains('\0') && !cotis.contains('\n'),
        "parsed cotis name contains control char"
    );
});
