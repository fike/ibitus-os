// SPDX-License-Identifier: Apache-2.0
//! Automatic X.509-SVID rotation (`SvidAuthority`, bounded HTTP/1.1 PQ-TLS 1.3 mTLS
//! `AcmeMtlsAuthority`, `SvidRotator`, and `/run/ibitus/arond-svid-status.json` persistence).

mod acme;
mod reenroll;
#[cfg(test)]
mod reenroll_tests;
mod rotator;
mod storage;
#[cfg(test)]
mod tests;
mod validation;

use std::fs::{self, File};
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SystemRandom, generate};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ibitus_cotis_rt::dirfs::{
    fsync_dir, open_dir_nofollow, openat_dir_nofollow, read_dir_names, statat_nofollow,
    unlinkat_in_dir,
};
#[cfg(test)]
use ibitus_cotis_rt::http1::find_header_end;
use ibitus_cotis_rt::http1::{Http1Response, exchange_http1_buffered};
use quatiara::spiffe::SpiffeId;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType,
};
use rustix::fs::{
    FileType, Mode, OFlags, fchmod, fstat, mkdirat, open, openat, readlinkat, renameat, symlinkat,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use serde::{Deserialize, Serialize};
use thiserror::Error;
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::clock::ClockProbe;

pub use acme::{AcmeEndpoint, AcmeMtlsAuthority, AcmeTlsMaterials};
pub use reenroll::{
    DEFAULT_REENROLL_EXPIRY_GRACE_SECS, REENROLL_QUALIFYING_DOMAIN, ReenrollAwareAuthority,
    TpmReenrollAttestation, build_tpm_reenroll_attestation, compute_reenroll_qualifying_data,
    leaf_is_missing_or_expired, verify_tpm_reenroll_attestation,
};
pub use rotator::{SvidRotator, SvidRotatorConfig, compute_renewal_deadline_secs};
pub use storage::{
    atomic_write_file_nofollow, commit_generation_dir_atomic, read_private_key_bounded,
    read_regular_bounded, read_svid_status, write_svid_status,
};
pub use validation::{
    inspect_leaf_validity, validate_renewed_bundle, validate_renewed_bundle_strict,
    validate_renewed_bundle_with_policy,
};

use storage::*;

/// Default runtime status JSON path observed by `arond` and `maiand` `WatchEvents`.
pub const DEFAULT_SVID_STATUS_PATH: &str = "/run/ibitus/arond-svid-status.json";

/// Minimum renewal lead time in seconds prior to `notAfter`.
pub const DEFAULT_RENEW_BEFORE_SECS: u64 = 300;

/// Default background SVID expiration check interval.
pub const DEFAULT_SVID_POLL_INTERVAL: Duration = Duration::from_secs(30);

pub(super) const MAX_PEM_READ_BYTES: usize = 512 * 1024;
pub(super) const MAX_STATUS_READ_BYTES: usize = 64 * 1024;
pub(super) const MAX_HTTP_BODY_BYTES: u64 = 1024 * 1024;
pub(super) const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const LEAF_NOT_BEFORE_SKEW_TOLERANCE_SECS: u64 = 60;

/// Errors produced during SVID inspection, CSR generation, authority exchange, or atomic persistence.
#[derive(Debug, Error)]
pub enum SvidError {
    /// Fail-closed clock readiness gate blocked SVID renewal.
    #[error("clock skew gate blocked SVID renewal: {0}")]
    ClockSkewBlocked(String),
    /// Invalid endpoint, SPIFFE ID, or filesystem path configuration.
    #[error("invalid SVID configuration: {0}")]
    InvalidConfig(String),
    /// Key generation, CSR construction, or PEM/DER parsing error.
    #[error("SVID cryptographic error: {0}")]
    Crypto(String),
    /// Authority HTTP/TLS transport or protocol error.
    #[error("SVID authority error: {0}")]
    Authority(String),
    /// Returned certificate failed SPIFFE SAN, SPKI, or validity checks.
    #[error("renewed SVID validation failed: {0}")]
    Validation(String),
    /// Bounded atomic filesystem read/write failure.
    #[error("SVID I/O error: {0}")]
    Io(String),
}

/// Renewed X.509-SVID certificate chain and CA trust bundle returned by [`SvidAuthority`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewedSvidBundle {
    /// PEM-encoded leaf certificate (optionally followed by intermediates).
    pub cert_pem: Vec<u8>,
    /// PEM-encoded SPIFFE trust bundle CA certificate(s).
    pub ca_pem: Vec<u8>,
    /// Leaf certificate `notAfter` timestamp in Unix epoch milliseconds.
    pub expires_unix_ms: u64,
}

/// Standardized runtime SVID status JSON written atomically (`0644`) to `svid_status_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvidRuntimeStatus {
    /// Active node or gateway SPIFFE URI.
    pub spiffe_id: String,
    /// Active leaf X.509 `notAfter` timestamp in Unix epoch milliseconds (`0` if absent).
    pub not_after_unix_ms: u64,
    /// Timestamp in Unix epoch milliseconds of the most recent successful rotation (`null` if never rotated).
    pub last_rotated_unix_ms: Option<u64>,
    /// Most recent rotation error (`null` when healthy).
    pub renewal_error: Option<String>,
}

/// Abstract X.509-SVID renewal authority (ACME-mTLS, SPIRE Workload API, or test mock).
#[tonic::async_trait]
pub trait SvidAuthority: Send + Sync {
    /// Submits a PKCS#10 DER CSR for `node_spiffe` and returns a renewed leaf chain + CA bundle.
    async fn renew_svid(
        &self,
        csr_der: &[u8],
        node_spiffe: &SpiffeId,
        current_cert_pem: Option<&[u8]>,
    ) -> Result<RenewedSvidBundle, SvidError>;
}

/// Optional callback invoked with the ACME `Replay-Nonce` string, returning
/// `Some((quote_b64, quote_nonce_hex))` to attach `X-Ibitus-Tpm-Quote` and `X-Ibitus-Nonce`.
pub type TpmQuoteHeaderProvider = Arc<dyn Fn(&str) -> Option<(String, String)> + Send + Sync>;
