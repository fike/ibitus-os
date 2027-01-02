// SPDX-License-Identifier: Apache-2.0
//! UDS listener wiring and CLI startup for `pisasud`.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use ibitus_cotis_rt::{
    CotisServerHandle, PeerAuthPolicy, bind_secure_uds, grpc_server_builder, parse_socket_mode,
    serve_router_with_shutdown, shutdown_signal,
};
use quatiara::v0::pisasu_service_server::PisasuServiceServer;
use quatiara::v0::storage_service_server::StorageServiceServer;
use tecus::{JsonlSagaStore, SagaRunner};
use tokio::net::UnixListener;

use crate::service::{PisasudStorageService, PisasudUpdateService};
use crate::state::PisasuState;

const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Command-line flags for the `pisasud` System Cotis.
#[derive(Debug, Parser)]
#[command(
    name = "pisasud",
    about = "IbitusOS A/B update and persistent storage daemon"
)]
pub struct PisasudArgs {
    /// Unix Domain Socket path exposed to `oquenad`.
    #[arg(long, default_value = "/run/ibitus/pisasud.sock")]
    pub uds: PathBuf,

    /// Persistent node state root directory (normally `/var/lib/ibitus`).
    #[arg(long, default_value = "/var/lib/ibitus")]
    pub state_dir: PathBuf,

    /// Immutable OS release string reported by active slot.
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub os_version: String,

    /// Active rootfs `dm-verity` hash recorded for Slot A (`auto` reads `/proc/cmdline`).
    #[arg(long, default_value = "auto")]
    pub verity_root_hash: String,

    /// Allowed `SO_PEERCRED` peer UID(s) permitted to connect (defaults to current UID when empty).
    #[arg(long = "allowed-peer-uid")]
    pub allowed_peer_uids: Vec<u32>,

    /// Optional allowed cgroup v2 path(s) enforced on accepted UDS peers.
    #[arg(long = "allowed-peer-cgroup")]
    pub allowed_peer_cgroups: Vec<String>,

    /// Hardened UDS permissions (`0600` or `0660`).
    #[arg(long, default_value = "0600")]
    pub socket_mode: String,

    /// Optional confinement root directory for caller-supplied `sysext` EROFS images.
    #[arg(long)]
    pub sysext_root: Option<PathBuf>,

    /// Optional raw LUKS2 state partition device used to enroll recovery keyslot 1.
    #[arg(long)]
    pub luks_device: Option<PathBuf>,

    /// Optional existing LUKS2 unlock keyfile used by `cryptsetup luksAddKey` for keyslot 1.
    #[arg(long)]
    pub luks_unlock_keyfile: Option<PathBuf>,

    /// Optional PEM-encoded Fulcio root CA bundle for keyless Cosign verification.
    #[arg(long)]
    pub fulcio_ca_bundle: Option<PathBuf>,

    /// Optional PEM-encoded Rekor transparency log SPKI public key(s) (repeatable).
    #[arg(long = "rekor-pubkey")]
    pub rekor_pubkeys: Vec<PathBuf>,

    /// Require Cosign signature verification on all pulled images.
    #[arg(long, default_value_t = false)]
    pub require_cosign: bool,

    /// Optional PEM-encoded pinned static Cosign SPKI public key for minimum policy enforcement.
    #[arg(long)]
    pub cosign_pubkey: Option<PathBuf>,

    /// Optional pinned Fulcio certificate identity pattern for minimum Cosign policy.
    #[arg(long, default_value = "")]
    pub cosign_identity_regexp: String,

    /// Optional pinned Fulcio OIDC issuer URL for minimum Cosign policy.
    #[arg(long, default_value = "")]
    pub cosign_oidc_issuer: String,

    /// Require Rekor transparency log verification in the daemon minimum Cosign policy.
    #[arg(long, default_value_t = false)]
    pub cosign_require_rekor: bool,

    /// Optional JSON keyring of trusted Ed25519 OTA manifest signing public keys.
    #[arg(long)]
    pub ota_trust_anchors: Option<PathBuf>,

    /// Optional confinement root directory for `file://` OTA manifests and artifacts.
    #[arg(long)]
    pub ota_file_root: Option<PathBuf>,

    /// Optional override for Slot A rootfs EROFS device/image path.
    #[arg(long)]
    pub slot_a_root: Option<PathBuf>,

    /// Optional override for Slot A `dm-verity` hash tree device/image path.
    #[arg(long)]
    pub slot_a_verity: Option<PathBuf>,

    /// Optional override for Slot B rootfs EROFS device/image path.
    #[arg(long)]
    pub slot_b_root: Option<PathBuf>,

    /// Optional override for Slot B `dm-verity` hash tree device/image path.
    #[arg(long)]
    pub slot_b_verity: Option<PathBuf>,

    /// Optional override for ESP `EFI/Linux` directory storing signed UKIs.
    #[arg(long)]
    pub esp_linux_dir: Option<PathBuf>,

    /// Optional PEM-encoded CA bundle for HTTPS OCI registry and OTA artifact pulls.
    #[arg(long)]
    pub oci_tls_ca: Option<PathBuf>,

    /// Optional PEM-encoded client certificate for mTLS OCI/OTA pulls.
    #[arg(long)]
    pub oci_tls_cert: Option<PathBuf>,

    /// Optional PEM-encoded client private key for mTLS OCI/OTA pulls.
    #[arg(long)]
    pub oci_tls_key: Option<PathBuf>,

    /// Optional JSON keyring of trusted Ed25519 `sysext` signing public keys.
    #[arg(long)]
    pub sysext_trust_anchors: Option<PathBuf>,

    /// Optional host power request path written when `CommitUpdate { reboot_immediately: true }`.
    #[arg(long)]
    pub power_request_path: Option<PathBuf>,

    /// Booted A/B slot (`auto`, `a`, or `b`) reconciled against `slots.json` on startup.
    #[arg(long, default_value = "auto")]
    pub booted_slot: String,
}

/// Handle controlling a background `pisasud` UDS server.
pub type PisasudHandle = CotisServerHandle;

/// Resolves `dm-verity` root hash from `cmdline_path` when `configured` is `"auto"` or
/// `"live-dm-verity"`, returning the lowercase 64-hex digest if found or falling back to `configured`.
#[must_use]
pub fn resolve_verity_root_hash(configured: &str, cmdline_path: &Path) -> String {
    if !matches!(configured, "auto" | "live-dm-verity") {
        return configured.to_owned();
    }
    let Ok(cmdline) = fs::read_to_string(cmdline_path) else {
        return configured.to_owned();
    };
    let table = if let Some(idx) = cmdline.find("dm-mod.create=\"") {
        let rest = cmdline.get(idx.saturating_add(15)..).unwrap_or("");
        rest.split('"').next().unwrap_or("")
    } else {
        cmdline.as_str()
    };
    let mut tokens = table.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "sha256"
            && let Some(hash) = tokens.next()
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return hash.to_ascii_lowercase();
        }
    }
    configured.to_owned()
}

/// Starts `pisasud` gRPC servers on `listener` enforcing `policy` until `shutdown` resolves.
pub fn serve_uds_with_policy<F>(
    listener: UnixListener,
    state: Arc<PisasuState>,
    policy: PeerAuthPolicy,
    shutdown: F,
) -> PisasudHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    let update_svc = PisasudUpdateService::new(state.clone());
    let storage_svc = PisasudStorageService::new(state);
    let router = grpc_server_builder("pisasud")
        .add_service(
            PisasuServiceServer::new(update_svc).max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
        .add_service(
            StorageServiceServer::new(storage_svc)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        );
    serve_router_with_shutdown(listener, policy, router, shutdown)
}

/// Starts `pisasud` gRPC servers on `listener` allowing the current UID until `shutdown` resolves.
pub fn serve_uds_with_shutdown<F>(
    listener: UnixListener,
    state: Arc<PisasuState>,
    shutdown: F,
) -> PisasudHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_uds_with_policy(
        listener,
        state,
        PeerAuthPolicy::allow_current_uid(),
        shutdown,
    )
}

/// Builds and validates daemon-pinned Cosign verification trust configuration from CLI flags.
///
/// Fails closed when `--require-cosign` is enabled without either a non-empty `--cosign-pubkey`
/// or the complete Fulcio keyless trio (`--fulcio-ca-bundle`, `--cosign-oidc-issuer`,
/// `--cosign-identity-regexp`).
pub(crate) fn build_cosign_trust_config(
    args: &PisasudArgs,
) -> Result<crate::oci::CosignTrustConfig, String> {
    let mut cosign_trust = crate::oci::CosignTrustConfig::default();
    if let Some(ca_path) = &args.fulcio_ca_bundle {
        cosign_trust.fulcio_ca_pem =
            crate::ota::read_regular_bounded(ca_path, 256 * 1024).map_err(|e| e.to_string())?;
    }
    for rk_path in &args.rekor_pubkeys {
        cosign_trust
            .rekor_pubkeys_pem
            .push(crate::ota::read_regular_bounded(rk_path, 64 * 1024).map_err(|e| e.to_string())?);
    }
    if args.require_cosign {
        let trusted_public_key_pem = match &args.cosign_pubkey {
            Some(p) => {
                let pem =
                    crate::ota::read_regular_bounded(p, 64 * 1024).map_err(|e| e.to_string())?;
                if pem.iter().all(u8::is_ascii_whitespace) {
                    return Err("--cosign-pubkey file is empty or whitespace-only".to_owned());
                }
                pem
            }
            None => {
                if args.fulcio_ca_bundle.is_none()
                    || args.cosign_oidc_issuer.trim().is_empty()
                    || args.cosign_identity_regexp.trim().is_empty()
                {
                    return Err(
                        "--require-cosign requires either --cosign-pubkey or all three keyless flags (--fulcio-ca-bundle, --cosign-oidc-issuer, --cosign-identity-regexp)"
                            .to_owned(),
                    );
                }
                Vec::new()
            }
        };
        cosign_trust.min_policy = Some(quatiara::v0::CosignVerificationPolicy {
            required: true,
            certificate_identity_regexp: args.cosign_identity_regexp.clone(),
            certificate_oidc_issuer: args.cosign_oidc_issuer.clone(),
            trusted_public_key_pem,
            require_rekor_tlog: args.cosign_require_rekor,
        });
    }
    Ok(cosign_trust)
}

/// Builds `OtaConfig` from CLI flags, falling back to `OtaSlotTargets::default()`.
pub(crate) fn build_ota_config(args: &PisasudArgs) -> crate::ota::OtaConfig {
    let mut slot_targets = crate::ota::OtaSlotTargets::default();
    if let Some(p) = &args.slot_a_root {
        slot_targets.root_a = p.clone();
    }
    if let Some(p) = &args.slot_a_verity {
        slot_targets.verity_a = p.clone();
    }
    if let Some(p) = &args.slot_b_root {
        slot_targets.root_b = p.clone();
    }
    if let Some(p) = &args.slot_b_verity {
        slot_targets.verity_b = p.clone();
    }
    if let Some(p) = &args.esp_linux_dir {
        slot_targets.esp_linux_dir = p.clone();
    }
    crate::ota::OtaConfig {
        trust_anchors_path: args.ota_trust_anchors.clone(),
        slot_targets,
        allowed_file_root: args.ota_file_root.clone(),
    }
}

/// Builds `OciHttpClient` from optional TLS/mTLS CLI flags, failing closed on partial mTLS.
pub(crate) fn build_oci_http_client(
    args: &PisasudArgs,
) -> Result<crate::oci::OciHttpClient, String> {
    match (&args.oci_tls_ca, &args.oci_tls_cert, &args.oci_tls_key) {
        (None, None, None) => Ok(crate::oci::OciHttpClient::default()),
        (None, _, _) => Err(
            "--oci-tls-cert/--oci-tls-key require --oci-tls-ca for TLS 1.3 registry verification"
                .to_owned(),
        ),
        (Some(ca_path), cert_opt, key_opt) => {
            let ca_pem =
                crate::ota::read_regular_bounded(ca_path, 256 * 1024).map_err(|e| e.to_string())?;
            let (cert_pem, key_pem) = match (cert_opt, key_opt) {
                (Some(cp), Some(kp)) => (
                    Some(
                        crate::ota::read_regular_bounded(cp, 256 * 1024)
                            .map_err(|e| e.to_string())?,
                    ),
                    Some(
                        crate::ota::read_regular_bounded(kp, 64 * 1024)
                            .map_err(|e| e.to_string())?,
                    ),
                ),
                (None, None) => (None, None),
                _ => {
                    return Err(
                        "mTLS OCI/OTA configuration requires both --oci-tls-cert and --oci-tls-key"
                            .to_owned(),
                    );
                }
            };
            crate::oci::OciHttpClient::with_tls_pem(
                &ca_pem,
                cert_pem.as_deref(),
                key_pem.as_deref(),
            )
            .map_err(|e| e.to_string())
        }
    }
}

/// Detects the booted A/B slot from `--booted-slot` (`auto`, `a`, or `b`) and kernel cmdline.
pub(crate) fn detect_booted_slot(
    configured: &str,
    cmdline_path: &Path,
) -> Result<Option<i32>, String> {
    match configured.trim().to_ascii_lowercase().as_str() {
        "a" => Ok(Some(quatiara::v0::SlotId::A as i32)),
        "b" => Ok(Some(quatiara::v0::SlotId::B as i32)),
        "auto" => {
            let Ok(raw) = fs::read_to_string(cmdline_path) else {
                return Ok(None);
            };
            for tok in raw.split_whitespace() {
                if let Some(slot) = tok.strip_prefix("ibitus.slot=") {
                    return match slot.to_ascii_lowercase().as_str() {
                        "a" => Ok(Some(quatiara::v0::SlotId::A as i32)),
                        "b" => Ok(Some(quatiara::v0::SlotId::B as i32)),
                        _ => Err(format!("invalid ibitus.slot value '{slot}' in cmdline")),
                    };
                }
            }
            if raw.contains("/dev/vda2") {
                Ok(Some(quatiara::v0::SlotId::A as i32))
            } else if raw.contains("/dev/vda4") {
                Ok(Some(quatiara::v0::SlotId::B as i32))
            } else {
                Ok(None)
            }
        }
        other => Err(format!(
            "invalid --booted-slot '{other}' (expected 'auto', 'a', or 'b')"
        )),
    }
}

/// Initializes state directories and runs `pisasud` until `SIGTERM` or `SIGINT`.
pub async fn run_cli(args: PisasudArgs) -> Result<(), String> {
    let (sock_mode, parent_mode) =
        parse_socket_mode(&args.socket_mode).map_err(|e| e.to_string())?;
    let mut policy = PeerAuthPolicy::from_allowed_or_current(&args.allowed_peer_uids);
    if !args.allowed_peer_cgroups.is_empty() {
        policy = policy.with_cgroup_allowlist(args.allowed_peer_cgroups.clone());
    }
    let listener = bind_secure_uds(&args.uds, sock_mode, parent_mode).map_err(|e| e.to_string())?;
    let verity_root_hash =
        resolve_verity_root_hash(&args.verity_root_hash, Path::new("/proc/cmdline"));

    let cosign_trust = build_cosign_trust_config(&args)?;
    let ota_cfg = build_ota_config(&args);
    let http_client = build_oci_http_client(&args)?;
    let sysext_anchors = match &args.sysext_trust_anchors {
        Some(p) => {
            let p = p.clone();
            tokio::task::spawn_blocking(move || crate::ota::load_ota_trust_anchors(&p))
                .await
                .map_err(|e| format!("sysext trust anchors task join error: {e}"))?
                .map_err(|e| e.to_string())?
        }
        None => crate::ota::OtaTrustAnchors::default(),
    };
    let booted_slot = detect_booted_slot(&args.booted_slot, Path::new("/proc/cmdline"))?;

    let wal_path = args.state_dir.join("tecus/pisasud.jsonl");
    let store = Arc::new(JsonlSagaStore::open(&wal_path).map_err(|e| e.to_string())?);
    let mut pisasu_state = PisasuState::open(
        &args.state_dir,
        SagaRunner::new(store),
        &args.os_version,
        &verity_root_hash,
    )
    .map_err(|e| e.to_string())?
    .with_ota_config(ota_cfg)
    .with_http_client(http_client)
    .with_sysext_anchors(sysext_anchors)
    .with_cosign_trust(cosign_trust);
    if let Some(sysext_root) = &args.sysext_root {
        pisasu_state = pisasu_state.with_sysext_allowed_root(sysext_root);
    }
    if let Some(power_path) = &args.power_request_path {
        pisasu_state = pisasu_state.with_power_request_path(power_path);
    }
    if let (Some(luks_dev), Some(keyfile)) = (&args.luks_device, &args.luks_unlock_keyfile) {
        pisasu_state = pisasu_state.with_recovery_key_enroller(Arc::new(
            crate::escrow::LinuxLuksKeyslotEnroller::new(luks_dev.clone(), keyfile.clone()),
        ));
    }
    if let Some(slot) = booted_slot {
        pisasu_state = pisasu_state.with_booted_slot(slot);
    }
    let state = Arc::new(pisasu_state);
    match state.recover_incomplete_sagas() {
        Ok(report) => {
            if !report.recovered.is_empty() || !report.failed.is_empty() {
                tracing::info!(
                    recovered = report.recovered.len(),
                    failed = report.failed.len(),
                    "pisasud completed startup tecus saga recovery"
                );
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "pisasud startup tecus saga recovery failed");
        }
    }
    if let Some(slot) = booted_slot {
        match state.reconcile_booted_slot(slot) {
            Ok(Some(report)) => {
                tracing::warn!(
                    booted_slot = slot,
                    downgraded = report.downgraded_files.len(),
                    "pisasud reconciled fallback boot and downgraded state schemas"
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(booted_slot = slot, error = %err, "pisasud reconcile_booted_slot failed");
                return Err(format!(
                    "pisasud reconcile_booted_slot({slot}) failed: {err}"
                ));
            }
        }
    }

    let handle = serve_uds_with_policy(listener, state, policy, shutdown_signal());
    tracing::info!(uds = %args.uds.display(), socket_mode = %args.socket_mode, "pisasud ready");
    println!("pisasud: ready (uds={})", args.uds.display());
    handle.wait().await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use hyper_util::rt::TokioIo;
    use quatiara::v0::GetSlotStatusRequest;
    use quatiara::v0::pisasu_service_client::PisasuServiceClient;
    use tecus::InMemorySagaStore;
    use tempfile::tempdir;
    use tokio::net::UnixStream;
    use tonic::transport::Endpoint;
    use tower::service_fn;

    use super::*;

    #[tokio::test]
    async fn rejects_empty_uds_bad_mode_and_unauthorized_peercred() {
        let parsed =
            PisasudArgs::try_parse_from(["pisasud", "--allowed-peer-cgroup", "/system/oquenad"])
                .unwrap();
        assert_eq!(parsed.uds, PathBuf::from("/run/ibitus/pisasud.sock"));
        assert_eq!(parsed.socket_mode, "0600");
        assert_eq!(parsed.verity_root_hash, "auto");
        assert_eq!(parsed.allowed_peer_cgroups, vec!["/system/oquenad"]);

        let dir = tempdir().unwrap();
        let expected_hash = "ab".repeat(32);
        let cmdline = dir.path().join("cmdline");
        fs::write(
            &cmdline,
            format!(
                "quiet dm-mod.create=\"verity-root,,,ro, 0 100 verity 1 /dev/vda2 /dev/vda3 4096 4096 12 1 sha256 {} {} 1 restart_on_corruption\" root=/dev/dm-0\n",
                expected_hash.to_ascii_uppercase(),
                "cd".repeat(32)
            ),
        )
        .unwrap();
        assert_eq!(resolve_verity_root_hash("auto", &cmdline), expected_hash);
        assert_eq!(
            resolve_verity_root_hash("live-dm-verity", &cmdline),
            expected_hash
        );
        assert_eq!(resolve_verity_root_hash("explicit", &cmdline), "explicit");

        let bad = PisasudArgs {
            uds: PathBuf::new(),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
            allowed_peer_uids: Vec::new(),
            allowed_peer_cgroups: Vec::new(),
            socket_mode: "0600".to_owned(),
            sysext_root: None,
            luks_device: None,
            luks_unlock_keyfile: None,
            fulcio_ca_bundle: None,
            rekor_pubkeys: Vec::new(),
            require_cosign: false,
            cosign_pubkey: None,
            cosign_identity_regexp: String::new(),
            cosign_oidc_issuer: String::new(),
            cosign_require_rekor: false,
            ota_trust_anchors: None,
            ota_file_root: None,
            slot_a_root: None,
            slot_a_verity: None,
            slot_b_root: None,
            slot_b_verity: None,
            esp_linux_dir: None,
            oci_tls_ca: None,
            oci_tls_cert: None,
            oci_tls_key: None,
            sysext_trust_anchors: None,
            power_request_path: None,
            booted_slot: "auto".to_owned(),
        };
        let err = run_cli(bad).await.unwrap_err();
        assert!(err.contains("--uds"));

        let bad_mode = PisasudArgs {
            uds: dir.path().join("bad.sock"),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
            allowed_peer_uids: Vec::new(),
            allowed_peer_cgroups: Vec::new(),
            socket_mode: "0775".to_owned(),
            sysext_root: None,
            luks_device: None,
            luks_unlock_keyfile: None,
            fulcio_ca_bundle: None,
            rekor_pubkeys: Vec::new(),
            require_cosign: false,
            cosign_pubkey: None,
            cosign_identity_regexp: String::new(),
            cosign_oidc_issuer: String::new(),
            cosign_require_rekor: false,
            ota_trust_anchors: None,
            ota_file_root: None,
            slot_a_root: None,
            slot_a_verity: None,
            slot_b_root: None,
            slot_b_verity: None,
            esp_linux_dir: None,
            oci_tls_ca: None,
            oci_tls_cert: None,
            oci_tls_key: None,
            sysext_trust_anchors: None,
            power_request_path: None,
            booted_slot: "auto".to_owned(),
        };
        assert!(run_cli(bad_mode).await.is_err());

        let sock = dir.path().join("sec/pisasud.sock");
        let listener = bind_secure_uds(&sock, 0o600, 0o700).unwrap();
        let state = Arc::new(
            PisasuState::open(
                dir.path(),
                SagaRunner::new(Arc::new(InMemorySagaStore::new())),
                "0.1.0",
                &"0".repeat(64),
            )
            .unwrap(),
        );
        let handle = serve_uds_with_policy(
            listener,
            state,
            PeerAuthPolicy::allow_uids(vec![u32::MAX - 1]),
            std::future::pending(),
        );
        if let Ok(ch) = Endpoint::from_shared("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn(move |_| {
                let p = sock.clone();
                async move {
                    let s = UnixStream::connect(&p).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(s))
                }
            }))
            .await
        {
            assert!(
                PisasuServiceClient::new(ch)
                    .get_slot_status(GetSlotStatusRequest {})
                    .await
                    .is_err()
            );
        }
        handle.shutdown().await.unwrap();
    }

    #[test]
    fn build_cosign_trust_config_validates_static_and_keyless_modes() {
        let dir = tempdir().unwrap();
        let ca_path = dir.path().join("fulcio.pem");
        let pub_path = dir.path().join("cosign.pub");
        let empty_pub_path = dir.path().join("empty.pub");
        fs::write(&ca_path, b"DUMMY-CA-PEM\n").unwrap();
        fs::write(&pub_path, b"DUMMY-PUBKEY-PEM\n").unwrap();
        fs::write(&empty_pub_path, b"   \n").unwrap();

        let base = || PisasudArgs {
            uds: dir.path().join("pisasud.sock"),
            state_dir: dir.path().to_path_buf(),
            os_version: "0.1.0".to_owned(),
            verity_root_hash: "0".repeat(64),
            allowed_peer_uids: Vec::new(),
            allowed_peer_cgroups: Vec::new(),
            socket_mode: "0600".to_owned(),
            sysext_root: None,
            luks_device: None,
            luks_unlock_keyfile: None,
            fulcio_ca_bundle: None,
            rekor_pubkeys: Vec::new(),
            require_cosign: true,
            cosign_pubkey: None,
            cosign_identity_regexp: String::new(),
            cosign_oidc_issuer: String::new(),
            cosign_require_rekor: false,
            ota_trust_anchors: None,
            ota_file_root: None,
            slot_a_root: None,
            slot_a_verity: None,
            slot_b_root: None,
            slot_b_verity: None,
            esp_linux_dir: None,
            oci_tls_ca: None,
            oci_tls_cert: None,
            oci_tls_key: None,
            sysext_trust_anchors: None,
            power_request_path: None,
            booted_slot: "auto".to_owned(),
        };

        // Bare --require-cosign rejected.
        assert!(build_cosign_trust_config(&base()).is_err());

        // Partial keyless flags rejected.
        assert!(
            build_cosign_trust_config(&PisasudArgs {
                fulcio_ca_bundle: Some(ca_path.clone()),
                cosign_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
                ..base()
            })
            .is_err()
        );
        assert!(
            build_cosign_trust_config(&PisasudArgs {
                fulcio_ca_bundle: Some(ca_path.clone()),
                cosign_identity_regexp: "^https://github\\.com/fike/.*".to_owned(),
                ..base()
            })
            .is_err()
        );
        assert!(
            build_cosign_trust_config(&PisasudArgs {
                cosign_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
                cosign_identity_regexp: "^https://github\\.com/fike/.*".to_owned(),
                ..base()
            })
            .is_err()
        );

        // Empty --cosign-pubkey rejected.
        assert!(
            build_cosign_trust_config(&PisasudArgs {
                cosign_pubkey: Some(empty_pub_path),
                ..base()
            })
            .is_err()
        );

        // Valid static-key config accepted.
        let static_cfg = build_cosign_trust_config(&PisasudArgs {
            cosign_pubkey: Some(pub_path),
            ..base()
        })
        .unwrap();
        assert_eq!(
            static_cfg.min_policy.unwrap().trusted_public_key_pem,
            b"DUMMY-PUBKEY-PEM\n"
        );

        // Valid keyless Fulcio trio accepted with empty trusted_public_key_pem.
        let keyless_cfg = build_cosign_trust_config(&PisasudArgs {
            fulcio_ca_bundle: Some(ca_path),
            cosign_oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
            cosign_identity_regexp: "^https://github\\.com/fike/.*".to_owned(),
            cosign_require_rekor: true,
            ..base()
        })
        .unwrap();
        let min = keyless_cfg.min_policy.unwrap();
        assert!(min.required);
        assert!(min.trusted_public_key_pem.is_empty());
        assert!(min.require_rekor_tlog);
    }

    #[test]
    fn builds_ota_config_http_tls_client_and_detects_booted_slot() {
        let dir = tempdir().unwrap();
        let parsed = PisasudArgs::try_parse_from([
            "pisasud",
            "--ota-trust-anchors",
            "/etc/ibitus/ota.json",
            "--ota-file-root",
            "/var/lib/ibitus/ota",
            "--slot-a-root",
            "/dev/sda2",
            "--slot-a-verity",
            "/dev/sda3",
            "--slot-b-root",
            "/dev/sda4",
            "--slot-b-verity",
            "/dev/sda5",
            "--esp-linux-dir",
            "/efi/EFI/Linux",
            "--sysext-trust-anchors",
            "/etc/ibitus/sysext.json",
            "--power-request-path",
            "/run/ibitus/power/power.request",
            "--booted-slot",
            "b",
        ])
        .unwrap();
        let ota_cfg = build_ota_config(&parsed);
        assert_eq!(
            ota_cfg.trust_anchors_path,
            Some(PathBuf::from("/etc/ibitus/ota.json"))
        );
        assert_eq!(
            ota_cfg.allowed_file_root,
            Some(PathBuf::from("/var/lib/ibitus/ota"))
        );
        assert_eq!(ota_cfg.slot_targets.root_a, PathBuf::from("/dev/sda2"));
        assert_eq!(ota_cfg.slot_targets.verity_a, PathBuf::from("/dev/sda3"));
        assert_eq!(ota_cfg.slot_targets.root_b, PathBuf::from("/dev/sda4"));
        assert_eq!(ota_cfg.slot_targets.verity_b, PathBuf::from("/dev/sda5"));
        assert_eq!(
            ota_cfg.slot_targets.esp_linux_dir,
            PathBuf::from("/efi/EFI/Linux")
        );
        assert!(build_oci_http_client(&parsed).is_ok());

        let ca_path = dir.path().join("ca.pem");
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        fs::write(&ca_path, ca_cert.pem()).unwrap();

        let with_ca =
            PisasudArgs::try_parse_from(["pisasud", "--oci-tls-ca", ca_path.to_str().unwrap()])
                .unwrap();
        assert!(build_oci_http_client(&with_ca).is_ok());

        let orphan_cert =
            PisasudArgs::try_parse_from(["pisasud", "--oci-tls-cert", ca_path.to_str().unwrap()])
                .unwrap();
        assert!(build_oci_http_client(&orphan_cert).is_err());

        let partial_mtls = PisasudArgs::try_parse_from([
            "pisasud",
            "--oci-tls-ca",
            ca_path.to_str().unwrap(),
            "--oci-tls-cert",
            ca_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(build_oci_http_client(&partial_mtls).is_err());

        let cmdline_a = dir.path().join("cmdline-a");
        fs::write(&cmdline_a, "dm-mod.create=\"root,/dev/vda2,/dev/vda3\"").unwrap();
        let cmdline_b = dir.path().join("cmdline-b");
        fs::write(&cmdline_b, "ibitus.slot=b quiet").unwrap();
        let cmdline_bad = dir.path().join("cmdline-bad");
        fs::write(&cmdline_bad, "ibitus.slot=z").unwrap();
        let cmdline_empty = dir.path().join("cmdline-empty");
        fs::write(&cmdline_empty, "quiet").unwrap();

        assert_eq!(
            detect_booted_slot("a", &cmdline_empty).unwrap(),
            Some(quatiara::v0::SlotId::A as i32)
        );
        assert_eq!(
            detect_booted_slot("b", &cmdline_empty).unwrap(),
            Some(quatiara::v0::SlotId::B as i32)
        );
        assert_eq!(
            detect_booted_slot("auto", &cmdline_a).unwrap(),
            Some(quatiara::v0::SlotId::A as i32)
        );
        assert_eq!(
            detect_booted_slot("auto", &cmdline_b).unwrap(),
            Some(quatiara::v0::SlotId::B as i32)
        );
        assert_eq!(detect_booted_slot("auto", &cmdline_empty).unwrap(), None);
        assert!(detect_booted_slot("auto", &cmdline_bad).is_err());
        assert!(detect_booted_slot("c", &cmdline_empty).is_err());
    }
}
