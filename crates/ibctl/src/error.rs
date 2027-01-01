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
    /// One or more `ibctl doctor` readiness checks failed.
    #[error("doctor readiness check failed: {passed}/{total} checks passed")]
    DoctorUnhealthy {
        /// Count of passing readiness checks.
        passed: usize,
        /// Total count of readiness checks executed.
        total: usize,
    },
    /// One or more nodes failed during `--nodes` fan-out execution.
    #[error("multi-node fan-out failed on {failed}/{total} node(s)")]
    FanoutFailed {
        /// Count of nodes that failed.
        failed: usize,
        /// Total count of target nodes.
        total: usize,
    },
    /// Remote interactive debug session exited with a non-zero exit code.
    #[error("debug session exited with code {0}")]
    DebugSessionExited(i32),
    /// Remote interactive debug session hit its stream deadline.
    #[error("debug session timed out after {0}s")]
    DebugSessionTimedOut(u64),
    /// Operator declined confirmation for a destructive command.
    #[error("{0}")]
    Aborted(String),
    /// Concurrent background task panicked or was cancelled.
    #[error("internal task error: {0}")]
    TaskJoin(String),
}
