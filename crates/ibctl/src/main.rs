// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `ibctl` remote operator CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match ibctl::cli::run_from_args(std::env::args_os()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(ibctl::IbctlError::Clap(err)) => {
            let _ = err.print();
            ExitCode::from(2)
        }
        Err(ibctl::IbctlError::DebugSessionExited(code)) => {
            eprintln!("ibctl error: debug session exited with code {code}");
            ExitCode::from(u8::try_from(code).ok().filter(|&c| c != 0).unwrap_or(1))
        }
        Err(err) => {
            eprintln!(
                "ibctl error: {}",
                ibctl::format::sanitize_cell(&err.to_string())
            );
            ExitCode::FAILURE
        }
    }
}
