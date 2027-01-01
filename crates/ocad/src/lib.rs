// SPDX-License-Identifier: Apache-2.0
//! Multi-tier Cotis lifecycle supervisor, fail-closed security policy, and Tier 1 trampoline (`ocad`).

#![forbid(unsafe_code)]

pub mod cri_streaming;
pub mod debug_session;
pub mod nested;
pub mod policy;
pub mod runtime;
pub mod server;
pub mod service;
pub mod stats;
pub mod trampoline;
