// SPDX-License-Identifier: Apache-2.0
//! Entrypoint for `ocad` System Cotis and its self-re-exec Tier 1 isolation trampoline.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use clap::Parser;
use ocad::cri_streaming::{run_exec_trampoline_main, run_portforward_trampoline_main};
use ocad::debug_session::{run_debug_exec_trampoline_main, run_debug_exec_trampoline_stage2_main};
use ocad::server::{OcadArgs, run_cli};
use ocad::trampoline::{run_trampoline_main, run_trampoline_stage2_main};

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("--cotis-trampoline") {
        if let Err(err) = run_trampoline_main(raw_args.get(2..).unwrap_or(&[])) {
            eprintln!("ocad trampoline error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.get(1).map(String::as_str) == Some("--cotis-trampoline-stage2") {
        if let Err(err) = run_trampoline_stage2_main(raw_args.get(2..).unwrap_or(&[])) {
            eprintln!("ocad trampoline stage2 error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.get(1).map(String::as_str) == Some("--debug-exec-trampoline") {
        if let Err(err) = run_debug_exec_trampoline_main(raw_args.get(2..).unwrap_or(&[])) {
            eprintln!("ocad debug exec trampoline error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.get(1).map(String::as_str) == Some("--debug-exec-trampoline-stage2") {
        if let Err(err) = run_debug_exec_trampoline_stage2_main(raw_args.get(2..).unwrap_or(&[])) {
            eprintln!("ocad debug exec trampoline stage2 error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.get(1).map(String::as_str) == Some("--cotis-portforward-trampoline") {
        if let Err(err) = run_portforward_trampoline_main(raw_args.get(2..).unwrap_or(&[])) {
            eprintln!("ocad portforward trampoline error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    if raw_args.get(1).map(String::as_str) == Some("--cotis-exec-trampoline") {
        return match run_exec_trampoline_main(raw_args.get(2..).unwrap_or(&[])) {
            Ok(code) => ExitCode::from(u8::try_from(code & 0xFF).unwrap_or(1)),
            Err(err) => {
                eprintln!("ocad exec trampoline error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    ibitus_cotis_rt::init_json_tracing("ocad");
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("ocad runtime error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let args = OcadArgs::parse_from(raw_args);
    if let Err(err) = rt.block_on(run_cli(args)) {
        eprintln!("ocad fatal error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
