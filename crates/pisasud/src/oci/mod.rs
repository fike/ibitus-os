// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust OCI Distribution Spec v2 puller, bounded TLS 1.3 HTTP/1.1 client, and
//! Cosign/Sigstore signature verifier (`#15`, `#85`).

mod client;
mod cosign;
mod pull;
#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ibitus_cotis_rt::http1::{Http1ChunkSink, Http1Error, exchange_http1_to_sink};
use quatiara::v0::CosignVerificationPolicy;
use rustix::fs::{Mode, OFlags, fchmod, fsync, open};
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use ulid::Ulid;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

use crate::ota::{sha256_hex_lower, strip_sha256_prefix};
use crate::state::{StateError, validate_prefixed_digest};

pub use client::{HttpGetTarget, OciHttpClient, looks_like_remote_registry, parse_oci_reference};
pub use cosign::{resolve_effective_cosign_policy, verify_cosign_policy};
pub use pull::pull_oci_distribution_v2;

pub(super) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
pub(super) const MAX_MANIFEST_LAYERS: usize = 64;
pub(super) const MAX_REKOR_BUNDLE_BYTES: usize = 256 * 1024;
pub(super) const MAX_REKOR_BODY_BYTES: usize = 64 * 1024;
pub(super) const MAX_FULCIO_CHAIN_CERTS: usize = 8;
pub(super) const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const DEFAULT_HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const DEFAULT_HTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(1_800);
pub(super) const FILE_STREAM_CHANNEL_CAPACITY: usize = 8;
pub(super) const P256_SPKI_PREFIX: &[u8; 26] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
pub(super) const ED25519_SPKI_PREFIX: &[u8; 12] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
pub(super) const FULCIO_OID_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
pub(super) const FULCIO_OID_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

/// Daemon-pinned Fulcio root CA bundle, Rekor log public keys, and minimum Cosign policy.
#[derive(Debug, Clone, Default)]
pub struct CosignTrustConfig {
    /// PEM-encoded pinned Fulcio root CA certificate(s) for keyless verification.
    pub fulcio_ca_pem: Vec<u8>,
    /// PEM-encoded pinned Rekor transparency log SPKI public key(s).
    pub rekor_pubkeys_pem: Vec<Vec<u8>>,
    /// Optional minimum Cosign policy enforced by `pisasud` that callers cannot weaken.
    pub min_policy: Option<CosignVerificationPolicy>,
}

/// Parsed OCI image reference (`oci://host[:port]/repo[:tag|@sha256:...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    /// Registry hostname or IP literal (IPv6 without brackets).
    pub host: String,
    /// Registry TCP port (`443` default for TLS, `80` for loopback HTTP).
    pub port: u16,
    /// Whether TLS 1.3 HTTPS is required.
    pub use_tls: bool,
    /// Repository path (e.g. `org/app`).
    pub repo: String,
    /// Tag or digest reference (defaults to `latest`).
    pub reference: String,
}

/// Cosign Simple Signing payload + signature + optional Fulcio certificate & Rekor entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignSignatureBundle {
    /// Raw Simple Signing JSON payload bytes.
    pub payload_json: Vec<u8>,
    /// Base64-encoded ASN.1 ECDSA-P256 or raw Ed25519 signature over `payload_json`.
    pub signature_b64: String,
    /// Optional Fulcio signing certificate PEM chain for keyless verification.
    #[serde(default)]
    pub cert_pem: Option<String>,
    /// Optional Rekor transparency log bundle JSON string.
    #[serde(default)]
    pub rekor_bundle_json: Option<String>,
}

/// Result returned by [`pull_oci_distribution_v2`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciPullResult {
    /// Verified manifest digest (`sha256:<hex>`).
    pub digest_sha256: String,
    /// Total bytes across manifest, config, and layers.
    pub total_bytes: u64,
    /// Whether Cosign verification succeeded.
    pub signature_verified: bool,
    /// Verified signer identity or static-key fingerprint label.
    pub verified_signer: String,
    /// Ordered lowercase `sha256:<hex>` layer digests referenced by the manifest.
    pub layer_digests: Vec<String>,
}
