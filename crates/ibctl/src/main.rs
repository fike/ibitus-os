// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `ibctl` remote operator CLI.

#![forbid(unsafe_code)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let json_mode = ibctl::error::args_request_json_output(&raw_args);
    match ibctl::cli::run_from_args(raw_args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(ibctl::IbctlError::Clap(err)) => {
            if json_mode {
                eprintln!("{}", ibctl::IbctlError::Clap(err).format_error_output(true));
            } else {
                let _ = err.print();
            }
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("{}", err.format_error_output(json_mode));
            ExitCode::from(err.exit_code())
        }
    }
}
