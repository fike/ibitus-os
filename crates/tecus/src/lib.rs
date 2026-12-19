// SPDX-License-Identifier: Apache-2.0
//! Transactional saga execution and crash-recovery engine (`tecus`, Old Tupi *teko*).

#![forbid(unsafe_code)]

pub mod error;
pub mod runner;
pub mod store;

pub use error::SagaError;
pub use runner::{RecoveryReport, SagaOutcome, SagaRunner, SagaStep};
pub use store::{
    DEFAULT_AUTO_COMPACT_EVENTS, DEFAULT_MAX_TERMINAL_SAGAS, InMemorySagaStore, JsonlSagaStore,
    SCHEMA_VERSION, SagaEvent, SagaEventKind, SagaId, SagaRecord, SagaState, SagaStore, crc32c,
};
