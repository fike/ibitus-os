// SPDX-License-Identifier: Apache-2.0
//! Remote TLS 1.3 mTLS operator CLI (`ibctl`) replacing SSH and interactive host shells.

#![forbid(unsafe_code)]

pub mod cli;
pub mod client;

pub use cli::{IbctlCli, OutputFormat, execute_cli, run_from_args};
pub use client::{ClientError, EndpointTarget, IbitusClient, build_mtls_client_config};
