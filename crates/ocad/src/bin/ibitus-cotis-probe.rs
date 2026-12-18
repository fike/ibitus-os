// SPDX-License-Identifier: Apache-2.0
//! Tiny static probe binary used inside QEMU dogfood tests to verify Tier 1 isolation invariants.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{getegid, geteuid};
#[allow(deprecated)]
use rustix::thread::{UnshareFlags, unshare};

fn status_field(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .map(str::trim)
        .unwrap_or("unknown")
        .to_owned()
}

fn main() {
    let pid = std::process::id();
    let uid = geteuid().as_raw();
    let gid = getegid().as_raw();
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let no_new_privs = status_field(&status, "NoNewPrivs:");
    let seccomp = status_field(&status, "Seccomp:");
    let seccomp_filters = status_field(&status, "Seccomp_filters:");
    let cap_eff = status_field(&status, "CapEff:");
    #[allow(deprecated)]
    let unshare_blocked = matches!(unshare(UnshareFlags::NEWUTS), Err(Errno::PERM));
    let sentinel = env::var("IBITUS_SENTINEL").unwrap_or_else(|_| "unset".to_owned());

    println!(
        "ibitus-cotis-probe: pid={pid} uid={uid} gid={gid} no_new_privs={no_new_privs} seccomp={seccomp} seccomp_filters={seccomp_filters} cap_eff={cap_eff} unshare_blocked={unshare_blocked} env_sentinel={sentinel} ready"
    );
    let _ = io::stdout().flush();

    loop {
        thread::sleep(Duration::from_millis(200));
    }
}
