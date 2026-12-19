// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `pisasud` A/B update and storage System Cotis.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use pisasud::server::{PisasudArgs, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    ibitus_cotis_rt::init_json_tracing("pisasud");
    let args = PisasudArgs::parse();
    if let Err(err) = run_cli(args).await {
        eprintln!("pisasud fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
