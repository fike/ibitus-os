// SPDX-License-Identifier: Apache-2.0
//! Typed error hierarchy for `ibctl` CLI parsing, client transport, formatting, and file I/O.

use thiserror::Error;

use crate::client::ClientError;

/// Structured errors returned by `ibctl` operations instead of stringly-typed errors.
#[derive(Debug, Error)]
pub enum IbctlError {
    /// Command-line argument parsing failed.
    #[error("{0}")]
    Clap(#[from] clap::Error),
    /// Remote mTLS transport or gRPC RPC failed.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// Local filesystem read/write or stdout flush failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failed.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Caller supplied an invalid CLI flag value or combination.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}
