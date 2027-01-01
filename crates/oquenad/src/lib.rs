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
pub mod gateway_streaming;
pub mod hardware;
pub mod maintenance;
#[cfg(test)]
mod maintenance_tests;
pub mod node_config;
pub mod reset;
pub mod server;
pub mod service;
pub mod tls;

pub use auth::{authorize_request, authorize_request_with_context};
pub use backend::BackendEndpoints;
pub use node_config::{
    BreakGlassApproverKey, BreakGlassSigningInput, PolicyTrustAnchors,
    canonical_break_glass_signing_message, canonical_policy_bundle_signing_message,
    validate_sysctl_entry,
};
pub use reset::{
    DEFAULT_MAINTENANCE_MARKER_PATH, DEFAULT_STATE_DIR, DEFAULT_TPM_SEALED_BLOB_PATH, ResetConfig,
    clear_tpm_seal_artifacts, crypto_erase_luks2_header, validate_reset_confirmation,
    wipe_state_directory, write_maintenance_marker,
};
pub use server::{OquenadHandle, ServerShutdownError, serve_tcp, serve_uds};
pub use service::{NodeState, OquenadNodeService, OquenadPisasuService, TelemetryMode};
pub use tls::{
    PeerIdentity, ReloadableCertResolver, ReloadableClientCertVerifier, ReloadableTlsHandles,
    TlsError, build_mtls_server_config, build_mtls_server_config_reloadable,
    build_mtls_server_config_with_options, extract_spiffe_id, install_crypto_provider,
};
