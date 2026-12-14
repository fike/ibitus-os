// SPDX-License-Identifier: Apache-2.0
//! Thin PID 1 entrypoint for `ipisd`.

#![deny(unsafe_code)]

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if let Err(err) = ipisd::cli::run_from_args(&args) {
        eprintln!("ipisd error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
