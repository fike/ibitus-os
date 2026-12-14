// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `ibctl` remote operator CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(err) = ibctl::cli::run_from_args(std::env::args_os()).await {
        eprintln!("ibctl error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
