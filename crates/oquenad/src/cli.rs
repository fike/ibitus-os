// SPDX-License-Identifier: Apache-2.0
//! CLI configuration parsing, `SIGHUP` certificate/CA reload, and startup orchestration for `oquenad`.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use clap::Parser;
use ibitus_cotis_rt::{bind_secure_uds, parse_socket_mode, shutdown_signal};
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Default polling interval for automatic TLS credential (`ca_cert`, `server_cert`, `server_key`) hot-reload.
pub const DEFAULT_TLS_WATCH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_TLS_CERT_BYTES: usize = 256 * 1024;
const MAX_TLS_KEY_BYTES: usize = 64 * 1024;

use crate::backend::BackendEndpoints;
use crate::node_config::PolicyTrustAnchors;
use crate::server::{OquenadHandle, serve_tcp, serve_uds};
use crate::service::{NodeState, TelemetryMode};
use crate::tls::{ReloadableTlsHandles, build_mtls_server_config_reloadable};

/// Command-line flags for the `oquenad` API gateway System Cotis.
#[derive(Debug, Parser)]
#[command(name = "oquenad", about = "IbitusOS mTLS gRPC API gateway")]
pub struct OquenadArgs {
    /// Unix Domain Socket path for local System/Workload Cotis access.
    #[arg(long)]
    pub uds: Option<PathBuf>,

    /// Optional TCP bind address for remote mTLS administration (e.g. `127.0.0.1:7443`).
    #[arg(long)]
    pub listen: Option<SocketAddr>,

    /// PEM-encoded SPIFFE trust bundle CA certificate(s).
    #[arg(long)]
    pub ca_cert: PathBuf,

    /// PEM-encoded server X.509-SVID certificate chain.
    #[arg(long)]
    pub server_cert: PathBuf,

    /// PEM-encoded server X.509-SVID private key.
    #[arg(long)]
    pub server_key: PathBuf,

    /// Node SPIFFE trust domain.
    #[arg(long, default_value = "ibitus.internal")]
    pub trust_domain: String,

    /// Sovereign node identifier.
    #[arg(long, default_value = "ibitus-node-01")]
    pub node_id: String,

    /// Path to persistent `tecus` JSONL WAL file.
    #[arg(long, default_value = "/var/lib/ibitus/tecus/oquenad.jsonl")]
    pub wal_path: PathBuf,

    /// Persistent node state directory root (default `/var/lib/ibitus`).
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Optional JSON keyring file mapping `key_id` to Ed25519 verifying keys for policy bundles.
    #[arg(long)]
    pub policy_trust_anchors: Option<PathBuf>,

    /// Optional dedicated JSON keyring file mapping `key_id` to Ed25519 verifying keys
    /// exclusively for M-of-N `BreakGlassOverride` operator approvals.
    #[arg(long)]
    pub break_glass_trust_anchors: Option<PathBuf>,

    /// Optional raw LUKS2 state partition device or image erased during `ResetNode`.
    #[arg(long)]
    pub luks_device: Option<PathBuf>,

    /// TPM 2.0 PCR-sealed LUKS2 blob path removed during `ResetNode`.
    #[arg(long, default_value = crate::reset::DEFAULT_TPM_SEALED_BLOB_PATH)]
    pub tpm_sealed_blob: PathBuf,

    /// Maintenance-mode marker JSON path written before destructive `ResetNode` steps.
    #[arg(long, default_value = crate::reset::DEFAULT_MAINTENANCE_MARKER_PATH)]
    pub maintenance_marker: PathBuf,

    /// Optional TPM 2.0 resource manager device node (e.g. `/dev/tpmrm0`) cleared during `ResetNode`.
    #[arg(long)]
    pub tpm_device: Option<PathBuf>,

    /// Optional `pisasud` UDS backend socket.
    #[arg(long)]
    pub pisasud_uds: Option<PathBuf>,

    /// Optional `pisand` UDS backend socket.
    #[arg(long)]
    pub pisand_uds: Option<PathBuf>,

    /// Optional `arond` UDS backend socket.
    #[arg(long)]
    pub arond_uds: Option<PathBuf>,

    /// Optional `ocad` UDS backend socket.
    #[arg(long)]
    pub ocad_uds: Option<PathBuf>,

    /// Optional `maiand` UDS backend socket.
    #[arg(long)]
    pub maiand_uds: Option<PathBuf>,

    /// Optional JSONL audit log path recording Cedar denials for `maiand`.
    #[arg(long)]
    pub audit_log: Option<PathBuf>,

    /// Path monitored by `ipisd` (PID 1) for controlled host reboot/poweroff transitions.
    #[arg(long, default_value = "/run/ibitus/power.request")]
    pub power_request_path: PathBuf,

    /// Optional path monitored by `ipisd` (PID 1) for delegated privileged `ResetNode` execution.
    #[arg(long)]
    pub reset_request_path: Option<PathBuf>,

    /// Enable triggering host reboot/shutdown via `power_request_path`.
    #[arg(long, default_value_t = false)]
    pub allow_host_reboot: bool,

    /// Enter isolated Day-0 Maintenance Mode PQ-TLS 1.3 server when `--maintenance-marker` exists.
    #[arg(long, default_value_t = false)]
    pub allow_maintenance_mode: bool,

    /// Path to public TPM 2.0 Endorsement Key JSON exported by `ipisd` (`0644`).
    #[arg(long, default_value = crate::maintenance::DEFAULT_TPM_EK_PATH)]
    pub tpm_ek_path: PathBuf,

    /// Restrict TLS 1.3 key exchange strictly to hybrid Post-Quantum ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`).
    #[arg(
        long,
        default_value_t = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    pub require_pq: bool,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TlsWatchSnapshot {
    ca: FileFingerprint,
    cert: FileFingerprint,
    key: FileFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TlsContentHashes {
    pub(crate) ca: [u8; 32],
    pub(crate) cert: [u8; 32],
    pub(crate) key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoadedTlsState {
    pub(crate) snapshot: TlsWatchSnapshot,
    pub(crate) hashes: TlsContentHashes,
}

fn open_regular_tls_file(
    path: &Path,
    max_bytes: usize,
    enforce_private_mode: bool,
) -> Result<(fs::File, fs::Metadata), String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "TLS file '{}' must be a regular file",
            path.display()
        ));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(format!(
            "TLS file '{}' ({} bytes) exceeds maximum {max_bytes} bytes",
            path.display(),
            meta.len()
        ));
    }
    if enforce_private_mode && (meta.mode() & 0o027) != 0 {
        return Err(format!(
            "TLS private key '{}' must not be group-writable or world accessible (mode {:04o}; require 0600, 0400, 0640, or 0440)",
            path.display(),
            meta.mode() & 0o777
        ));
    }
    Ok((file, meta))
}

fn fingerprint_from_metadata(meta: &fs::Metadata) -> FileFingerprint {
    FileFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
        mode: meta.mode() & 0o7777,
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

struct BoundedTlsRead {
    bytes: Zeroizing<Vec<u8>>,
    fingerprint: FileFingerprint,
    sha256: [u8; 32],
}

fn read_bounded_tls_file(
    path: &Path,
    max_bytes: usize,
    enforce_private_mode: bool,
) -> Result<BoundedTlsRead, String> {
    let (file, meta) = open_regular_tls_file(path, max_bytes, enforce_private_mode)?;
    let fingerprint = fingerprint_from_metadata(&meta);
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_u64.saturating_add(1))
        .read_to_end(bytes.as_mut())
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "TLS file '{}' exceeded maximum {max_bytes} bytes while reading",
            path.display()
        ));
    }
    let sha256 = sha256_bytes(bytes.as_slice());
    Ok(BoundedTlsRead {
        bytes,
        fingerprint,
        sha256,
    })
}

fn read_file_fingerprint(
    path: &Path,
    max_bytes: usize,
    enforce_private_mode: bool,
) -> Result<FileFingerprint, String> {
    // Metadata-only check via O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC: never reads private key bytes during polling.
    let (_file, meta) = open_regular_tls_file(path, max_bytes, enforce_private_mode)?;
    Ok(fingerprint_from_metadata(&meta))
}

async fn snapshot_tls_files(
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
) -> Result<TlsWatchSnapshot, String> {
    tokio::task::spawn_blocking(move || {
        Ok(TlsWatchSnapshot {
            ca: read_file_fingerprint(&ca_path, MAX_TLS_CERT_BYTES, false)?,
            cert: read_file_fingerprint(&cert_path, MAX_TLS_CERT_BYTES, false)?,
            key: read_file_fingerprint(&key_path, MAX_TLS_KEY_BYTES, true)?,
        })
    })
    .await
    .map_err(|e| format!("TLS file fingerprint task failed: {e}"))?
}

async fn read_tls_materials(
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
) -> Result<(Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>, LoadedTlsState), String> {
    tokio::task::spawn_blocking(move || {
        let ca = read_bounded_tls_file(&ca_path, MAX_TLS_CERT_BYTES, false)
            .map_err(|e| format!("read ca_cert: {e}"))?;
        let cert = read_bounded_tls_file(&cert_path, MAX_TLS_CERT_BYTES, false)
            .map_err(|e| format!("read server_cert: {e}"))?;
        let key = read_bounded_tls_file(&key_path, MAX_TLS_KEY_BYTES, true)
            .map_err(|e| format!("read server_key: {e}"))?;
        let loaded = LoadedTlsState {
            snapshot: TlsWatchSnapshot {
                ca: ca.fingerprint,
                cert: cert.fingerprint,
                key: key.fingerprint,
            },
            hashes: TlsContentHashes {
                ca: ca.sha256,
                cert: cert.sha256,
                key: key.sha256,
            },
        };
        Ok((ca.bytes.to_vec(), cert.bytes.to_vec(), key.bytes, loaded))
    })
    .await
    .map_err(|e| format!("TLS file read task failed: {e}"))?
}

pub(crate) async fn reload_tls_from_paths_if_changed(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
    active_hashes: Option<&TlsContentHashes>,
    handles: &ReloadableTlsHandles,
) -> Result<(LoadedTlsState, bool), String> {
    let (ca_pem, cert_pem, key_pem, loaded) = read_tls_materials(
        ca_path.to_path_buf(),
        cert_path.to_path_buf(),
        key_path.to_path_buf(),
    )
    .await?;

    if active_hashes == Some(&loaded.hashes) {
        return Ok((loaded, false));
    }
    handles
        .reload_atomic(&ca_pem, &cert_pem, &key_pem)
        .map_err(|e| e.to_string())?;
    Ok((loaded, true))
}

#[cfg(test)]
pub(crate) async fn reload_tls_from_paths(
    ca_path: &Path,
    cert_path: &Path,
    key_path: &Path,
    handles: &ReloadableTlsHandles,
) -> Result<(), String> {
    reload_tls_from_paths_if_changed(ca_path, cert_path, key_path, None, handles)
        .await
        .map(|_| ())
}

async fn build_node_state(
    args: &OquenadArgs,
    ca_epoch: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Result<Arc<NodeState>, String> {
    let store = Arc::new(JsonlSagaStore::open(&args.wal_path).map_err(|e| e.to_string())?);
    let runner = SagaRunner::new(store);
    let backends = BackendEndpoints {
        pisasud: args.pisasud_uds.clone(),
        pisand: args.pisand_uds.clone(),
        arond: args.arond_uds.clone(),
        ocad: args.ocad_uds.clone(),
        maiand: args.maiand_uds.clone(),
        audit_log: args.audit_log.clone(),
        power_request_path: args.power_request_path.clone(),
        reset_request_path: args.reset_request_path.clone(),
        allow_host_reboot: args.allow_host_reboot,
    };
    let mut node_state = NodeState::with_backends(
        &args.node_id,
        &args.trust_domain,
        runner,
        TelemetryMode::Live,
        backends,
    )
    .map_err(|e| e.to_string())?
    .with_state_dir(&args.state_dir)
    .with_reset_config(crate::reset::ResetConfig {
        state_dir: args.state_dir.clone(),
        luks_device: args.luks_device.clone(),
        tpm_sealed_blob_path: args.tpm_sealed_blob.clone(),
        maintenance_marker_path: args.maintenance_marker.clone(),
        tpm_device: args.tpm_device.clone(),
    });
    if let Some(epoch) = ca_epoch {
        node_state.set_ca_epoch(epoch);
    }

    if let Some(anchors_path) = &args.policy_trust_anchors {
        let anchors = PolicyTrustAnchors::load_from_path(anchors_path)?;
        node_state = node_state.with_policy_trust_anchors(anchors);
    }
    if let Some(bg_path) = &args.break_glass_trust_anchors {
        let bg_approvers = PolicyTrustAnchors::load_break_glass_from_path(bg_path)?;
        let merged = node_state
            .policy_trust_anchors
            .clone()
            .with_break_glass_approvers(bg_approvers);
        node_state = node_state.with_policy_trust_anchors(merged);
    }
    let state = Arc::new(node_state);
    if let Err(err) = state.sync_policy_revision_floor() {
        tracing::warn!(error = %err, "failed loading persisted policy revision floor on startup");
    }
    let state_rec = Arc::clone(&state);
    match tokio::task::spawn_blocking(move || state_rec.recover_incomplete_sagas()).await {
        Ok(Ok(report)) => {
            if !report.recovered.is_empty() || !report.failed.is_empty() {
                tracing::info!(
                    recovered = report.recovered.len(),
                    failed = report.failed.len(),
                    "oquenad completed startup tecus saga recovery"
                );
            }
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "oquenad startup tecus saga recovery failed");
        }
        Err(err) => {
            tracing::warn!(error = %err, "oquenad startup tecus saga recovery task panicked");
        }
    }
    match state.reload_persisted_policy_bundle() {
        Ok(true) => {
            tracing::info!(
                revision = state
                    .active_policy_revision
                    .load(std::sync::atomic::Ordering::SeqCst),
                "reloaded persisted Cedar policy bundle on startup"
            );
        }
        Ok(false) => {}
        Err(err) => {
            return Err(format!(
                "failed reloading persisted Cedar policy bundle on startup (fail-closed): {err}"
            ));
        }
    }
    Ok(state)
}

async fn start_listeners(
    args: &OquenadArgs,
) -> Result<(Vec<OquenadHandle>, ReloadableTlsHandles, LoadedTlsState), String> {
    if args.uds.is_none() && args.listen.is_none() {
        return Err("at least one of --uds or --listen must be provided".to_owned());
    }

    let (ca_pem, cert_pem, key_pem, initial_tls_state) = read_tls_materials(
        args.ca_cert.clone(),
        args.server_cert.clone(),
        args.server_key.clone(),
    )
    .await?;

    let (tls_config, tls_handles) =
        build_mtls_server_config_reloadable(&ca_pem, &cert_pem, &key_pem, args.require_pq)
            .map_err(|e| e.to_string())?;
    drop(key_pem);

    let state = build_node_state(args, Some(tls_handles.ca_epoch())).await?;

    let mut handles = Vec::new();
    if let Some(uds_path) = &args.uds {
        let (sock_mode, parent_mode) =
            parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
        let listener =
            bind_secure_uds(uds_path, sock_mode, parent_mode).map_err(|e| e.to_string())?;
        handles.push(serve_uds(
            listener,
            Arc::clone(&tls_config),
            Arc::clone(&state),
        ));
    }

    if let Some(addr) = args.listen {
        let listener = TcpListener::bind(addr).await.map_err(|e| e.to_string())?;
        handles.push(serve_tcp(listener, tls_config, state).map_err(|e| e.to_string())?);
    }

    Ok((handles, tls_handles, initial_tls_state))
}

/// Validates and starts `oquenad` listeners until `SIGTERM` or `SIGINT`, hot-reloading TLS
/// certificates and the CA trust bundle on `SIGHUP` and on automatic file-change detection.
pub async fn run_cli(args: OquenadArgs) -> Result<(), String> {
    run_cli_with_shutdown(args, shutdown_signal()).await
}

/// Validates and starts `oquenad` listeners until `shutdown` resolves, hot-reloading TLS
/// certificates and the CA trust bundle on `SIGHUP` and on automatic 1s file-change polling.
pub async fn run_cli_with_shutdown<F>(args: OquenadArgs, shutdown: F) -> Result<(), String>
where
    F: std::future::Future<Output = ()>,
{
    run_cli_with_shutdown_and_interval(args, shutdown, DEFAULT_TLS_WATCH_INTERVAL).await
}

pub(crate) async fn run_cli_with_shutdown_and_interval<F>(
    args: OquenadArgs,
    shutdown: F,
    watch_interval: Duration,
) -> Result<(), String>
where
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let enter_maintenance = if args.allow_maintenance_mode {
        match fs::symlink_metadata(&args.maintenance_marker) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing symlink maintenance marker '{}'",
                    args.maintenance_marker.display()
                ));
            }
            Ok(meta) => meta.file_type().is_file(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(format!(
                    "stat maintenance marker '{}': {err}",
                    args.maintenance_marker.display()
                ));
            }
        }
    } else {
        false
    };
    if enter_maintenance {
        let maint_state = build_node_state(&args, None).await?;
        let outcome =
            crate::maintenance::serve_maintenance_phase(&args, maint_state, &mut shutdown).await?;
        if outcome == crate::maintenance::MaintenanceOutcome::Shutdown {
            return Ok(());
        }
        println!(
            "oquenad: maintenance provisioning complete; transitioning to mandatory PQ-mTLS runtime"
        );
    }

    let (handles, tls_handles, initial_tls_state) = start_listeners(&args).await?;
    let watch_state = Arc::new(Mutex::new(Some(initial_tls_state)));

    let ca_path = args.ca_cert.clone();
    let cert_path = args.server_cert.clone();
    let key_path = args.server_key.clone();
    let sighup_handles = tls_handles.clone();
    let sighup_state = Arc::clone(&watch_state);
    let sighup_task = tokio::spawn(async move {
        let Ok(mut sig) = signal(SignalKind::hangup()) else {
            return;
        };
        while sig.recv().await.is_some() {
            let mut guard = sighup_state.lock().await;
            match reload_tls_from_paths_if_changed(
                &ca_path,
                &cert_path,
                &key_path,
                None,
                &sighup_handles,
            )
            .await
            {
                Ok((loaded, _)) => {
                    *guard = Some(loaded);
                    tracing::info!("reloaded oquenad TLS certificate and CA bundle on SIGHUP");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "rejected invalid SIGHUP TLS reload");
                }
            }
        }
    });

    let watch_ca = args.ca_cert;
    let watch_cert = args.server_cert;
    let watch_key = args.server_key;
    let watch_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(watch_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let current =
                match snapshot_tls_files(watch_ca.clone(), watch_cert.clone(), watch_key.clone())
                    .await
                {
                    Ok(snap) => snap,
                    Err(err) => {
                        tracing::warn!(error = %err, "TLS file-watcher stat failed");
                        continue;
                    }
                };
            let mut guard = watch_state.lock().await;
            if guard.as_ref().map(|s| &s.snapshot) == Some(&current) {
                continue;
            }
            let active_hashes = guard.as_ref().map(|s| &s.hashes);
            match reload_tls_from_paths_if_changed(
                &watch_ca,
                &watch_cert,
                &watch_key,
                active_hashes,
                &tls_handles,
            )
            .await
            {
                Ok((loaded, reloaded)) => {
                    *guard = Some(loaded);
                    if reloaded {
                        tracing::info!(
                            "hot-reloaded oquenad TLS certificate and CA bundle after file change"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "rejected invalid TLS file-watcher reload; retaining active credentials"
                    );
                }
            }
        }
    });

    tracing::info!(
        node_id = %args.node_id,
        trust_domain = %args.trust_domain,
        require_pq = args.require_pq,
        "oquenad ready"
    );
    println!(
        "oquenad: ready (node_id={}, trust_domain={})",
        args.node_id, args.trust_domain
    );

    shutdown.await;
    sighup_task.abort();
    watch_task.abort();
    for handle in handles {
        handle.shutdown().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::server::danger::ClientCertVerifier;
    use tempfile::tempdir;

    use super::*;

    fn write_test_pki(dir: &Path, cn: &str) -> (PathBuf, PathBuf, PathBuf, rcgen::Certificate) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, cn);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let mut cli_params = CertificateParams::new(vec!["client".to_owned()]).unwrap();
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let ca_path = dir.join(format!("{cn}-ca.pem"));
        let cert_path = dir.join(format!("{cn}-srv.pem"));
        let key_path = dir.join(format!("{cn}-srv.key"));
        fs::write(&ca_path, ca_cert.pem()).unwrap();
        fs::write(&cert_path, srv_cert.pem()).unwrap();
        fs::write(&key_path, srv_key.serialize_pem()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        (ca_path, cert_path, key_path, cli_cert)
    }

    #[test]
    fn require_pq_defaults_true_and_accepts_explicit_values() {
        let default_args = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
        ])
        .unwrap();
        assert!(default_args.require_pq);
        assert_eq!(default_args.state_dir, PathBuf::from("/var/lib/ibitus"));
        assert!(default_args.policy_trust_anchors.is_none());

        let with_policy = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
            "--state-dir",
            "/tmp/state",
            "--policy-trust-anchors",
            "/tmp/anchors.json",
        ])
        .unwrap();
        assert_eq!(with_policy.state_dir, PathBuf::from("/tmp/state"));
        assert_eq!(
            with_policy.policy_trust_anchors,
            Some(PathBuf::from("/tmp/anchors.json"))
        );

        let with_reset = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
            "--luks-device",
            "/dev/vda6",
            "--tpm-sealed-blob",
            "/boot/efi/sealed",
            "--maintenance-marker",
            "/run/ibitus/maint.mode",
            "--tpm-device",
            "/dev/tpmrm0",
        ])
        .unwrap();
        assert_eq!(with_reset.luks_device, Some(PathBuf::from("/dev/vda6")));
        assert_eq!(
            with_reset.tpm_sealed_blob,
            PathBuf::from("/boot/efi/sealed")
        );
        assert_eq!(
            with_reset.maintenance_marker,
            PathBuf::from("/run/ibitus/maint.mode")
        );
        assert_eq!(with_reset.tpm_device, Some(PathBuf::from("/dev/tpmrm0")));

        let bare_flag = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
            "--require-pq",
        ])
        .unwrap();
        assert!(bare_flag.require_pq);

        let disabled = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
            "--require-pq=false",
        ])
        .unwrap();
        assert!(!disabled.require_pq);
    }

    #[tokio::test]
    async fn rejects_missing_listeners_missing_files_and_invalid_socket_mode() {
        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
            "--socket-mode",
            "0660",
        ])
        .unwrap();
        let err = run_cli(args).await.unwrap_err();
        assert!(err.contains("at least one of --uds or --listen"));

        let dir = tempdir().unwrap();
        let missing = OquenadArgs::try_parse_from([
            "oquenad",
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            dir.path().join("nope-ca.pem").to_str().unwrap(),
            "--server-cert",
            dir.path().join("nope-srv.pem").to_str().unwrap(),
            "--server-key",
            dir.path().join("nope-srv.key").to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            start_listeners(&missing)
                .await
                .unwrap_err()
                .contains("read ca_cert")
        );

        let (ca, cert, key, _) = write_test_pki(dir.path(), "badmode");
        let bad_mode = OquenadArgs::try_parse_from([
            "oquenad",
            "--uds",
            dir.path().join("oquenad.sock").to_str().unwrap(),
            "--ca-cert",
            ca.to_str().unwrap(),
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--wal-path",
            dir.path().join("wal.jsonl").to_str().unwrap(),
            "--socket-mode",
            "0777",
        ])
        .unwrap();
        assert!(start_listeners(&bad_mode).await.is_err());
    }

    #[tokio::test]
    async fn starts_dual_listeners_and_atomically_reloads_cert_and_ca() {
        let dir = tempdir().unwrap();
        let (ca1, cert1, key1, cli1) = write_test_pki(dir.path(), "ca1");
        let (ca2, cert2, key2, cli2) = write_test_pki(dir.path(), "ca2");
        let uds = dir.path().join("run/oquenad.sock");
        let wal = dir.path().join("tecus/oquenad.jsonl");

        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--uds",
            uds.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            ca1.to_str().unwrap(),
            "--server-cert",
            cert1.to_str().unwrap(),
            "--server-key",
            key1.to_str().unwrap(),
            "--wal-path",
            wal.to_str().unwrap(),
        ])
        .unwrap();

        let (handles, tls_handles, _) = start_listeners(&args).await.unwrap();
        assert_eq!(handles.len(), 2);

        let cli1_der = CertificateDer::from(cli1.der().to_vec());
        let cli2_der = CertificateDer::from(cli2.der().to_vec());
        let now = UnixTime::now();
        assert!(
            tls_handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_ok()
        );

        // Mismatched cert/key fails reload without changing active CA verifier.
        assert!(
            reload_tls_from_paths(&ca2, &cert2, &key1, &tls_handles)
                .await
                .unwrap_err()
                .contains("invalid server cert/key")
        );
        assert!(
            tls_handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_ok()
        );

        // Invalid CA bundle fails reload without swapping server certificate or CA verifier.
        let bad_ca = dir.path().join("empty-ca.pem");
        fs::write(&bad_ca, b"").unwrap();
        assert!(
            reload_tls_from_paths(&bad_ca, &cert2, &key2, &tls_handles)
                .await
                .unwrap_err()
                .contains("invalid CA bundle")
        );
        assert!(
            tls_handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_ok()
        );

        // Valid reload rotates both server certificate and CA bundle atomically.
        reload_tls_from_paths(&ca2, &cert2, &key2, &tls_handles)
            .await
            .unwrap();
        assert!(
            tls_handles
                .ca_verifier
                .verify_client_cert(&cli1_der, &[], now)
                .is_err()
        );
        assert!(
            tls_handles
                .ca_verifier
                .verify_client_cert(&cli2_der, &[], now)
                .is_ok()
        );

        for handle in handles {
            handle.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn run_cli_with_shutdown_starts_and_exits_cleanly() {
        let dir = tempdir().unwrap();
        let (ca, cert, key, _) = write_test_pki(dir.path(), "runcli");
        let wal = dir.path().join("tecus/runcli.jsonl");
        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            ca.to_str().unwrap(),
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--wal-path",
            wal.to_str().unwrap(),
        ])
        .unwrap();

        run_cli_with_shutdown(args, async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn tls_file_watcher_hot_reloads_on_atomic_swap_and_ignores_invalid_updates() {
        let dir = tempdir().unwrap();
        let (ca1, cert1, key1, _cli1) = write_test_pki(dir.path(), "watch1");
        let (ca2, cert2, key2, _cli2) = write_test_pki(dir.path(), "watch2");
        let active_ca = dir.path().join("active-ca.pem");
        let active_cert = dir.path().join("active-srv.pem");
        let active_key = dir.path().join("active-srv.key");
        fs::copy(&ca1, &active_ca).unwrap();
        fs::copy(&cert1, &active_cert).unwrap();
        fs::copy(&key1, &active_key).unwrap();
        fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).unwrap();

        let uds = dir.path().join("watch-oquenad.sock");
        let wal = dir.path().join("tecus/watch.jsonl");
        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--uds",
            uds.to_str().unwrap(),
            "--ca-cert",
            active_ca.to_str().unwrap(),
            "--server-cert",
            active_cert.to_str().unwrap(),
            "--server-key",
            active_key.to_str().unwrap(),
            "--wal-path",
            wal.to_str().unwrap(),
        ])
        .unwrap();

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            run_cli_with_shutdown_and_interval(
                args,
                async move {
                    let _ = stop_rx.await;
                },
                Duration::from_millis(25),
            )
            .await
        });

        for _ in 0..40 {
            if uds.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(uds.exists());

        // Write mismatched cert without updating key -> watcher rejects and keeps running.
        fs::copy(&cert2, &active_cert).unwrap();
        tokio::time::sleep(Duration::from_millis(75)).await;

        // Now write matching key and CA -> watcher automatically reloads cleanly.
        fs::copy(&ca2, &active_ca).unwrap();
        fs::copy(&key2, &active_key).unwrap();
        fs::set_permissions(&active_key, fs::Permissions::from_mode(0o600)).unwrap();
        tokio::time::sleep(Duration::from_millis(75)).await;

        let _ = stop_tx.send(());
        srv_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn single_read_tls_hash_skips_unchanged_content_and_reloads_on_change() {
        let dir = tempdir().unwrap();
        let (ca1, cert1, key1, _) = write_test_pki(dir.path(), "hash1");
        let (ca2, cert2, key2, _) = write_test_pki(dir.path(), "hash2");
        fs::set_permissions(&key1, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&key2, fs::Permissions::from_mode(0o600)).unwrap();

        let read1 = read_bounded_tls_file(&cert1, MAX_TLS_CERT_BYTES, false).unwrap();
        assert_eq!(read1.sha256, sha256_bytes(read1.bytes.as_slice()));

        let ca_bytes = fs::read(&ca1).unwrap();
        let cert_bytes = fs::read(&cert1).unwrap();
        let key_bytes = Zeroizing::new(fs::read(&key1).unwrap());
        let (_cfg, handles) =
            build_mtls_server_config_reloadable(&ca_bytes, &cert_bytes, &key_bytes, true).unwrap();

        let (loaded1, reloaded1) =
            reload_tls_from_paths_if_changed(&ca1, &cert1, &key1, None, &handles)
                .await
                .unwrap();
        assert!(reloaded1);

        let (loaded_same, reloaded_same) =
            reload_tls_from_paths_if_changed(&ca1, &cert1, &key1, Some(&loaded1.hashes), &handles)
                .await
                .unwrap();
        assert!(!reloaded_same);
        assert_eq!(loaded_same.hashes, loaded1.hashes);

        let (loaded2, reloaded2) =
            reload_tls_from_paths_if_changed(&ca2, &cert2, &key2, Some(&loaded1.hashes), &handles)
                .await
                .unwrap();
        assert!(reloaded2);
        assert_ne!(loaded2.hashes, loaded1.hashes);
    }

    #[tokio::test]
    async fn loads_separate_break_glass_trust_anchors_and_preserves_revision_floor_on_startup() {
        let dir = tempdir().unwrap();
        let (ca, cert, key, _) = write_test_pki(dir.path(), "bgcli");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(state_dir.join("oquenad")).unwrap();
        fs::write(
            state_dir.join("oquenad/policy-revision.json"),
            r#"{"min_revision":7}"#,
        )
        .unwrap();
        fs::write(
            state_dir.join("oquenad/policy-bundle.json"),
            r#"{"corrupt":true}"#,
        )
        .unwrap();

        let pol_anchors = dir.path().join("policy-anchors.json");
        let bg_anchors = dir.path().join("bg-anchors.json");
        let pol_key_b64 = crate::node_config::encode_base64_standard(&[0x11u8; 32]);
        let bg_key_b64 = crate::node_config::encode_base64_standard(&[0x22u8; 32]);
        fs::write(
            &pol_anchors,
            serde_json::json!({ "signers": { "pol-1": pol_key_b64 } }).to_string(),
        )
        .unwrap();
        fs::write(
            &bg_anchors,
            serde_json::json!({
                "break_glass_approvers": {
                    "op-1": {
                        "spiffe_id": "spiffe://ibitus.internal/role/operator/alice",
                        "public_key": bg_key_b64
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let wal = state_dir.join("tecus/oquenad.jsonl");
        let args = OquenadArgs::try_parse_from([
            "oquenad",
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            ca.to_str().unwrap(),
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--wal-path",
            wal.to_str().unwrap(),
            "--policy-trust-anchors",
            pol_anchors.to_str().unwrap(),
            "--break-glass-trust-anchors",
            bg_anchors.to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(
            args.break_glass_trust_anchors.as_deref(),
            Some(bg_anchors.as_path())
        );

        // Fail-closed startup: corrupt persisted policy-bundle.json must abort start_listeners().
        assert!(start_listeners(&args).await.is_err());

        // Remove corrupt bundle and verify startup succeeds while preserving revision floor 7.
        fs::remove_file(state_dir.join("oquenad/policy-bundle.json")).unwrap();
        let (handles, _tls, _) = start_listeners(&args).await.unwrap();
        for handle in handles {
            handle.shutdown().await.unwrap();
        }
        fs::write(
            state_dir.join("oquenad/policy-bundle.json"),
            r#"{"corrupt":true}"#,
        )
        .unwrap();

        // Confirm CLI-loaded keyrings and floor preservation directly on NodeState.
        let mut st = NodeState::new_synthetic(
            "node-cli",
            "ibitus.internal",
            SagaRunner::new(Arc::new(tecus::InMemorySagaStore::new())),
        )
        .unwrap()
        .with_state_dir(&state_dir)
        .with_policy_trust_anchors(
            PolicyTrustAnchors::load_from_path(&pol_anchors)
                .unwrap()
                .with_break_glass_approvers(
                    PolicyTrustAnchors::load_break_glass_from_path(&bg_anchors).unwrap(),
                ),
        );
        assert_eq!(st.policy_trust_anchors.signers.len(), 1);
        assert_eq!(st.policy_trust_anchors.break_glass_approvers.len(), 1);
        assert!(st.reload_persisted_policy_bundle().is_err());
        assert_eq!(
            st.active_policy_revision
                .load(std::sync::atomic::Ordering::SeqCst),
            7
        );
        st.policy_trust_anchors = PolicyTrustAnchors::default();
        assert_eq!(st.sync_policy_revision_floor().unwrap(), 7);
    }

    #[test]
    fn allow_host_reboot_defaults_false_and_rejects_dev_escape_hatches() {
        let base = [
            "oquenad",
            "--ca-cert",
            "/tmp/ca.pem",
            "--server-cert",
            "/tmp/srv.pem",
            "--server-key",
            "/tmp/srv.key",
        ];
        let default_args = OquenadArgs::try_parse_from(base).unwrap();
        assert!(!default_args.allow_host_reboot);

        let mut opt_in = base.to_vec();
        opt_in.push("--allow-host-reboot");
        let enabled_args = OquenadArgs::try_parse_from(opt_in).unwrap();
        assert!(enabled_args.allow_host_reboot);

        for forbidden_dev_flag in [
            "--allow-ephemeral-state",
            "--allow-unsynced-rtc",
            "--allow-software-key-custody",
        ] {
            let mut bad = base.to_vec();
            bad.push(forbidden_dev_flag);
            assert!(
                OquenadArgs::try_parse_from(bad).is_err(),
                "oquenad must never accept dev escape hatch {forbidden_dev_flag}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_insecure_mode_symlinked_and_oversized_tls_key_files() {
        let dir = tempdir().unwrap();
        let (ca, cert, key, _) = write_test_pki(dir.path(), "tlsguard");

        // 0644 private key rejected (M1).
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        let bad_mode = OquenadArgs::try_parse_from([
            "oquenad",
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            ca.to_str().unwrap(),
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--wal-path",
            dir.path().join("wal1.jsonl").to_str().unwrap(),
        ])
        .unwrap();
        assert!(start_listeners(&bad_mode).await.is_err());
        assert!(
            snapshot_tls_files(ca.clone(), cert.clone(), key.clone())
                .await
                .is_err()
        );
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        // 0640 group-read-only key permitted for UID 1001/1002 SVID rotation; 0660 rejected.
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_file_fingerprint(&key, MAX_TLS_KEY_BYTES, true).is_ok());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(read_file_fingerprint(&key, MAX_TLS_KEY_BYTES, true).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

        // Symlinked maintenance marker rejected fail-closed.
        let real_marker = dir.path().join("real.maint");
        fs::write(&real_marker, b"maint").unwrap();
        let sym_marker = dir.path().join("sym.maint");
        std::os::unix::fs::symlink(&real_marker, &sym_marker).unwrap();
        let maint_args = OquenadArgs::try_parse_from([
            "oquenad",
            "--listen",
            "127.0.0.1:0",
            "--ca-cert",
            ca.to_str().unwrap(),
            "--server-cert",
            cert.to_str().unwrap(),
            "--server-key",
            key.to_str().unwrap(),
            "--allow-maintenance-mode",
            "--maintenance-marker",
            sym_marker.to_str().unwrap(),
            "--wal-path",
            dir.path().join("wal-maint.jsonl").to_str().unwrap(),
        ])
        .unwrap();
        assert!(
            run_cli_with_shutdown(maint_args, std::future::pending())
                .await
                .unwrap_err()
                .contains("symlink maintenance marker")
        );

        // Symlinked key rejected (O_NOFOLLOW).
        let sym_key = dir.path().join("sym.key");
        std::os::unix::fs::symlink(&key, &sym_key).unwrap();
        assert!(read_file_fingerprint(&sym_key, MAX_TLS_KEY_BYTES, true).is_err());

        // Oversized key rejected (> 64 KiB).
        let huge_key = dir.path().join("huge.key");
        fs::write(&huge_key, vec![b'A'; MAX_TLS_KEY_BYTES + 1]).unwrap();
        fs::set_permissions(&huge_key, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_file_fingerprint(&huge_key, MAX_TLS_KEY_BYTES, true).is_err());
    }
}
