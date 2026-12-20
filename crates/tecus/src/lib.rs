// SPDX-License-Identifier: Apache-2.0
//! Transactional saga execution and crash-recovery engine (`tecus`, Old Tupi *teko*).

#![forbid(unsafe_code)]

pub mod error;
pub mod migration;
pub mod runner;
pub mod store;

pub use error::SagaError;
pub use migration::{
    FORWARD_EXTENSIONS_KEY, MigrationOutcome, MigrationRegistry, SNAPSHOT_MANIFEST_SCHEMA_VERSION,
    SchemaMigrationStep, SnapshotFileEntry, StateSnapshotManifest, compute_json_crc32c,
    load_snapshot, save_snapshot_atomic, stash_forward_extension, take_forward_extension,
    wal_metadata_registry,
};
pub use runner::{RecoveryReport, SagaOutcome, SagaRunner, SagaStep};
pub use store::{
    DEFAULT_AUTO_COMPACT_EVENTS, DEFAULT_MAX_TERMINAL_SAGAS, InMemorySagaStore, JsonlSagaStore,
    SCHEMA_VERSION, SagaEvent, SagaEventKind, SagaId, SagaRecord, SagaState, SagaStore, crc32c,
};
