// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `pisand` networking System Cotis.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use pisand::server::{PisandArgs, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    ibitus_cotis_rt::init_json_tracing("pisand");
    let args = PisandArgs::parse();
    if let Err(err) = run_cli(args).await {
        eprintln!("pisand fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
