// SPDX-License-Identifier: Apache-2.0
//! Factotum TPM 2.0 attestation, fail-closed clock readiness gate, and ES256 JWT-SVID minting (`arond`).

#![forbid(unsafe_code)]

pub mod clock;
pub mod jwt;
pub mod server;
pub mod service;
pub mod svid;
pub mod tpm;
