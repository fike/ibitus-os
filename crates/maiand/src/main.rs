// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `maiand` observability System Cotis.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use maiand::server::{MaiandArgs, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    ibitus_cotis_rt::init_json_tracing("maiand");
    let args = MaiandArgs::parse();
    if let Err(err) = run_cli(args).await {
        eprintln!("maiand fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
