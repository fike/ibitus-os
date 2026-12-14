// SPDX-License-Identifier: Apache-2.0
//! Tiny static probe binary used inside QEMU dogfood tests to verify Tier 1 `NoNewPrivs` isolation.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

fn main() {
    let pid = std::process::id();
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let no_new_privs = status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .map(str::trim)
        .unwrap_or("unknown");

    println!("ibitus-cotis-probe: pid={pid} no_new_privs={no_new_privs} ready");
    let _ = io::stdout().flush();

    loop {
        thread::sleep(Duration::from_millis(200));
    }
}
