// SPDX-License-Identifier: Apache-2.0
//! Error types for the `tecus` transactional saga engine.

use thiserror::Error;

/// Errors returned by `tecus` WAL storage and saga execution.
#[derive(Debug, Error)]
pub enum SagaError {
    /// Failed to read or durably flush the saga WAL.
    #[error("saga storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Failed to serialize or deserialize a WAL event.
    #[error("saga WAL serialization error at line {line}: {message}")]
    WalCorruption {
        /// 1-based line number in the JSONL WAL.
        line: usize,
        /// Underlying parser or schema diagnostic.
        message: String,
    },
    /// Attempted to execute a saga with zero steps.
    #[error("saga '{0}' cannot execute with zero steps")]
    EmptySteps(String),
    /// Forward step failed and compensation also failed.
    #[error("saga '{saga_id}' step '{step}' failed ({cause}); compensation failed: {comp_err}")]
    CompensationFailed {
        /// Identifier of the failed saga.
        saga_id: String,
        /// Forward step that failed.
        step: String,
        /// Original forward error.
        cause: String,
        /// Compensation error.
        comp_err: String,
    },
    /// A step referenced in an incomplete WAL is missing from the recovery step map.
    #[error("recovery step '{0}' missing from registered compensation handlers")]
    MissingRecoveryStep(String),
    /// A bidirectional state schema migration or snapshot integrity check failed.
    #[error("state migration error for store '{store}' ({from} -> {to}): {message}")]
    Migration {
        /// Logical store name (for example `slots`, `images`, `volume`, `node_config`).
        store: String,
        /// Source schema version observed or expected.
        from: u32,
        /// Target schema version requested or validated.
        to: u32,
        /// Diagnostic explaining why the migration or snapshot failed.
        message: String,
    },
}
