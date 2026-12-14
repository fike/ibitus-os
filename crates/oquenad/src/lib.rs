// SPDX-License-Identifier: Apache-2.0
//! API Gateway System Cotis (`oquenad`, Old Tupi *okena*).
//!
//! Enforces TLS 1.3 mutual TLS with SPIFFE X.509-SVID peer extraction and
//! default-deny Cedar authorization via `quatiara`.

#![forbid(unsafe_code)]

pub mod auth;
pub mod backend;
pub mod cli;
pub mod gateway;
pub mod server;
pub mod service;
pub mod tls;

pub use auth::{authorize_request, authorize_request_with_context};
pub use backend::BackendEndpoints;
pub use server::{OquenadHandle, serve_tcp, serve_uds};
pub use service::{NodeState, OquenadNodeService, OquenadPisasuService, TelemetryMode};
pub use tls::{
    PeerIdentity, ReloadableCertResolver, TlsError, build_mtls_server_config, extract_spiffe_id,
    install_crypto_provider,
};
