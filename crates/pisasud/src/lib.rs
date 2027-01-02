// SPDX-License-Identifier: Apache-2.0
//! Atomic A/B slot state, `tecus` saga execution, and persistent volume/image storage (`pisasud`).

#![forbid(unsafe_code)]

pub mod escrow;
pub mod migrations;
pub mod oci;
pub mod ota;
pub mod server;
pub mod service;
pub mod state;
pub mod sysext;

/// Coordinates subprocess spawning around `escrow.rs`'s temporary `FD_CLOEXEC` clear window.
pub(crate) static SUBPROCESS_SPAWN_GUARD: std::sync::RwLock<()> = std::sync::RwLock::new(());
