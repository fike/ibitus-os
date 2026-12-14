// SPDX-License-Identifier: Apache-2.0
//! Transactional saga execution and crash-recovery engine (`tecus`, Old Tupi *teko*).

#![forbid(unsafe_code)]

pub mod error;
pub mod runner;
pub mod store;

pub use error::SagaError;
pub use runner::{SagaOutcome, SagaRunner, SagaStep};
pub use store::{
    InMemorySagaStore, JsonlSagaStore, SCHEMA_VERSION, SagaEvent, SagaEventKind, SagaId,
    SagaRecord, SagaState, SagaStore,
};
