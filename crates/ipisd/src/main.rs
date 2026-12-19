// SPDX-License-Identifier: Apache-2.0
//! Thin PID 1 entrypoint for `ipisd`.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{WaitOptions, wait};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if let Err(err) = ipisd::cli::run_from_args(&args) {
        eprintln!("ipisd error: {err}");
        if ipisd::bootstrap::is_pid_one() {
            eprintln!("ipisd fatal: refusing to exit PID 1 to avoid kernel panic; reaping orphans");
            loop {
                while let Ok(Some(_)) | Err(Errno::INTR) = wait(WaitOptions::NOHANG) {}
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
