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
    let ignore_sigterm = env::args().any(|a| a == "--ignore-sigterm");
    let pid = std::process::id();
    let non_root = geteuid().as_raw() != 0 && getegid().as_raw() != 0;
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let no_new_privs = status_field(&status, "NoNewPrivs:");
    let seccomp = status_field(&status, "Seccomp:");
    let seccomp_filters = status_field(&status, "Seccomp_filters:");
    let cap_eff = status_field(&status, "CapEff:");
    #[allow(deprecated)]
    let unshare_blocked = matches!(unshare(UnshareFlags::NEWUTS), Err(Errno::PERM));
    let landlock_ro_denied = matches!(
        fs::write("/etc/.ibitus-landlock-probe", b"x"),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ReadOnlyFilesystem
                    | io::ErrorKind::NotFound
            )
    );
    let seccomp_default_deny = matches!(rustix::system::sethostname(b"escape"), Err(Errno::PERM));
    let sentinel = env::var("IBITUS_SENTINEL").unwrap_or_else(|_| "unset".to_owned());

    if ignore_sigterm {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            std::process::exit(1);
        };
        rt.block_on(async move {
            let Ok(mut sigterm) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            else {
                std::process::exit(1);
            };
            println!(
                "ibitus-cotis-probe: pid={pid} no_new_privs={no_new_privs} seccomp={seccomp} seccomp_filters={seccomp_filters} cap_eff={cap_eff} unshare_blocked={unshare_blocked} landlock_ro_denied={landlock_ro_denied} seccomp_default_deny={seccomp_default_deny} env_sentinel={sentinel} ignore_sigterm=true ready"
            );
            let _ = io::stdout().flush();
            loop {
                tokio::select! {
                    _ = sigterm.recv() => {}
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
        });
        return;
    }

    println!(
        "ibitus-cotis-probe: pid={pid} non_root={non_root} no_new_privs={no_new_privs} seccomp={seccomp} seccomp_filters={seccomp_filters} cap_eff={cap_eff} unshare_blocked={unshare_blocked} landlock_ro_denied={landlock_ro_denied} seccomp_default_deny={seccomp_default_deny} env_sentinel={sentinel} ready"
    );
    let _ = io::stdout().flush();

    loop {
        thread::sleep(Duration::from_millis(200));
    }
}
