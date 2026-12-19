// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `arond` Factotum identity System Cotis.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use arond::server::{ArondArgs, run_cli};
use clap::Parser;

#[tokio::main]
async fn main() -> ExitCode {
    ibitus_cotis_rt::init_json_tracing("arond");
    let args = ArondArgs::parse();
    if let Err(err) = run_cli(args).await {
        eprintln!("arond fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
