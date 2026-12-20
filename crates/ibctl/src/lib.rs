// SPDX-License-Identifier: Apache-2.0
//! Remote TLS 1.3 mTLS operator CLI (`ibctl`) replacing SSH and interactive host shells.

#![forbid(unsafe_code)]

pub mod attest;
pub mod cli;
pub mod client;
pub mod error;
pub mod format;

pub use cli::{IbctlCli, OutputFormat, execute_cli, execute_cli_to_writer, run_from_args};
pub use client::{
    ClientError, EndpointTarget, IbitusClient, MtlsClientMaterials, TransportTimeouts,
    build_mtls_client_config,
};
pub use error::IbctlError;
