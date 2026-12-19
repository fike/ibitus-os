// SPDX-License-Identifier: Apache-2.0
//! Thin entrypoint for the `oquenad` System Cotis binary.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use oquenad::cli::{OquenadArgs, run_cli};

#[tokio::main]
async fn main() -> ExitCode {
    ibitus_cotis_rt::init_json_tracing("oquenad");
    let args = OquenadArgs::parse();
    if let Err(err) = run_cli(args).await {
        eprintln!("oquenad fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
