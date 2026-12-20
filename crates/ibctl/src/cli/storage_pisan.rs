// SPDX-License-Identifier: Apache-2.0
//! Storage and Pisan networking command handlers (`ibctl`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::v0::ConfigureWireGuardPeerRequest;
use serde::Serialize;

use super::{PisanSubcommand, StorageSubcommand};
use crate::client::IbitusClient;
use crate::error::IbctlError;
use crate::format::{OutputFormat, format_output, render_table};

const MAX_WRAPPING_PUBKEY_BYTES: u64 = 16_384;

#[derive(Serialize)]
struct StorageStatusView {
    encrypted: bool,
    tpm_pcr_sealed: bool,
    total_bytes: u64,
    free_bytes: u64,
    filesystem: String,
    tpm_pcr_indices: Vec<u32>,
    recovery_key_escrowed: bool,
    luks_uuid: String,
}

#[derive(Serialize)]
struct VolumeView {
    volume_id: String,
    size_bytes: u64,
    mount_path: String,
    encrypted: bool,
}

#[derive(Serialize)]
struct ImageView {
    image_ref: String,
    digest_sha256: String,
    size_bytes: u64,
    pulled_unix_ms: u64,
    signature_verified: bool,
    verified_signer: String,
}

#[derive(Serialize)]
struct InterfaceView {
    name: String,
    ifindex: u32,
    up: bool,
    mtu: u32,
    cidr_addrs: Vec<String>,
}

pub(super) async fn exec_storage(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: StorageSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        StorageSubcommand::Status => {
            let r = client.storage_status().await?;
            let view = StorageStatusView {
                encrypted: r.encrypted,
                tpm_pcr_sealed: r.tpm_pcr_sealed,
                total_bytes: r.total_bytes,
                free_bytes: r.free_bytes,
                filesystem: r.filesystem,
                tpm_pcr_indices: r.tpm_pcr_indices,
                recovery_key_escrowed: r.recovery_key_escrowed,
                luks_uuid: r.luks_uuid,
            };
            format_output(out, &view, || {
                render_table(
                    &[
                        "FILESYSTEM",
                        "ENCRYPTED",
                        "TPM_SEALED",
                        "ESCROWED",
                        "LUKS_UUID",
                        "TOTAL_BYTES",
                        "FREE_BYTES",
                    ],
                    &[vec![
                        view.filesystem.clone(),
                        view.encrypted.to_string(),
                        view.tpm_pcr_sealed.to_string(),
                        view.recovery_key_escrowed.to_string(),
                        if view.luks_uuid.is_empty() {
                            "-".to_owned()
                        } else {
                            view.luks_uuid.clone()
                        },
                        view.total_bytes.to_string(),
                        view.free_bytes.to_string(),
                    ]],
                )
            })
        }
        StorageSubcommand::Volumes => {
            let r = client.list_volumes().await?;
            let views: Vec<VolumeView> = r
                .volumes
                .into_iter()
                .map(|v| VolumeView {
                    volume_id: v.volume_id,
                    size_bytes: v.size_bytes,
                    mount_path: v.mount_path,
                    encrypted: v.encrypted,
                })
                .collect();
            format_output(out, &views, || {
                let rows: Vec<Vec<String>> = views
                    .iter()
                    .map(|v| {
                        vec![
                            v.volume_id.clone(),
                            v.size_bytes.to_string(),
                            v.encrypted.to_string(),
                            v.mount_path.clone(),
                        ]
                    })
                    .collect();
                render_table(
                    &["VOLUME_ID", "SIZE_BYTES", "ENCRYPTED", "MOUNT_PATH"],
                    &rows,
                )
            })
        }
        StorageSubcommand::CreateVolume { name, size_bytes } => {
            let v = client
                .create_volume(name, size_bytes)
                .await?
                .volume
                .unwrap_or_default();
            let view = VolumeView {
                volume_id: v.volume_id,
                size_bytes: v.size_bytes,
                mount_path: v.mount_path,
                encrypted: v.encrypted,
            };
            format_output(out, &view, || {
                render_table(
                    &["VOLUME_ID", "SIZE_BYTES", "MOUNT_PATH"],
                    &[vec![
                        view.volume_id.clone(),
                        view.size_bytes.to_string(),
                        view.mount_path.clone(),
                    ]],
                )
            })
        }
        StorageSubcommand::DeleteVolume { name } => {
            let r = client.delete_volume(name.clone()).await?;
            let view = serde_json::json!({ "volume_id": name, "deleted": r.deleted });
            format_output(out, &view, || {
                render_table(
                    &["VOLUME_ID", "DELETED"],
                    &[vec![name, r.deleted.to_string()]],
                )
            })
        }
        StorageSubcommand::Images => {
            let r = client.list_images().await?;
            let views: Vec<ImageView> = r
                .images
                .into_iter()
                .map(|i| ImageView {
                    image_ref: i.image_ref,
                    digest_sha256: i.digest_sha256,
                    size_bytes: i.size_bytes,
                    pulled_unix_ms: i.pulled_unix_ms,
                    signature_verified: i.signature_verified,
                    verified_signer: i.verified_signer,
                })
                .collect();
            format_output(out, &views, || {
                let rows: Vec<Vec<String>> = views
                    .iter()
                    .map(|i| {
                        vec![
                            i.image_ref.clone(),
                            i.digest_sha256.clone(),
                            i.size_bytes.to_string(),
                        ]
                    })
                    .collect();
                render_table(&["IMAGE_REF", "DIGEST", "SIZE_BYTES"], &rows)
            })
        }
        StorageSubcommand::PullImage {
            image_ref,
            digest,
            cosign_required,
            cosign_pubkey,
            cosign_identity,
            cosign_issuer,
            cosign_rekor,
        } => {
            let trusted_public_key_pem = match cosign_pubkey {
                Some(path) => fs::read(&path).map_err(|e| {
                    IbctlError::InvalidArgument(format!(
                        "read cosign pubkey '{}': {e}",
                        path.display()
                    ))
                })?,
                None => Vec::new(),
            };
            let need_policy = cosign_required
                || !trusted_public_key_pem.is_empty()
                || !cosign_identity.is_empty()
                || !cosign_issuer.is_empty()
                || cosign_rekor;
            let cosign_policy = need_policy.then_some(quatiara::v0::CosignVerificationPolicy {
                required: true,
                certificate_identity_regexp: cosign_identity,
                certificate_oidc_issuer: cosign_issuer,
                trusted_public_key_pem,
                require_rekor_tlog: cosign_rekor,
            });
            let img = client
                .pull_image_with_cosign(image_ref, digest, cosign_policy)
                .await?
                .image
                .unwrap_or_default();
            let view = ImageView {
                image_ref: img.image_ref,
                digest_sha256: img.digest_sha256,
                size_bytes: img.size_bytes,
                pulled_unix_ms: img.pulled_unix_ms,
                signature_verified: img.signature_verified,
                verified_signer: img.verified_signer,
            };
            format_output(out, &view, || {
                render_table(
                    &["IMAGE_REF", "DIGEST", "VERIFIED", "SIGNER"],
                    &[vec![
                        view.image_ref.clone(),
                        view.digest_sha256.clone(),
                        view.signature_verified.to_string(),
                        view.verified_signer.clone(),
                    ]],
                )
            })
        }
        StorageSubcommand::PruneImages { all } => {
            let r = client.prune_images(!all).await?;
            let view = serde_json::json!({
                "removed_count": r.removed_count,
                "reclaimed_bytes": r.reclaimed_bytes,
            });
            format_output(out, &view, || {
                render_table(
                    &["REMOVED", "RECLAIMED_BYTES"],
                    &[vec![
                        r.removed_count.to_string(),
                        r.reclaimed_bytes.to_string(),
                    ]],
                )
            })
        }
        StorageSubcommand::EscrowKey {
            wrapping_pubkey,
            out: out_path,
        } => {
            let meta = fs::symlink_metadata(&wrapping_pubkey).map_err(|e| {
                IbctlError::InvalidArgument(format!(
                    "read wrapping pubkey '{}': {e}",
                    wrapping_pubkey.display()
                ))
            })?;
            if !meta.file_type().is_file()
                || meta.len() == 0
                || meta.len() > MAX_WRAPPING_PUBKEY_BYTES
            {
                return Err(IbctlError::InvalidArgument(format!(
                    "wrapping pubkey '{}' must be a regular file of 1..={MAX_WRAPPING_PUBKEY_BYTES} bytes",
                    wrapping_pubkey.display()
                )));
            }
            let pem_bytes = fs::read(&wrapping_pubkey).map_err(|e| {
                IbctlError::InvalidArgument(format!(
                    "read wrapping pubkey '{}': {e}",
                    wrapping_pubkey.display()
                ))
            })?;
            let r = client.escrow_recovery_key(pem_bytes).await?;
            let wrapped_len = r.wrapped_recovery_key.len();
            let written_path = if let Some(ref dest) = out_path {
                if let Some(parent) = dest.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(dest)?;
                f.write_all(&r.wrapped_recovery_key)?;
                f.sync_all()?;
                Some(dest.display().to_string())
            } else {
                None
            };
            let view = if let Some(ref path_str) = written_path {
                serde_json::json!({
                    "key_fingerprint_sha256": r.key_fingerprint_sha256,
                    "luks_keyslot": r.luks_keyslot,
                    "created_unix_ms": r.created_unix_ms,
                    "wrapped_bytes_len": wrapped_len,
                    "out_path": path_str,
                })
            } else {
                serde_json::json!({
                    "key_fingerprint_sha256": r.key_fingerprint_sha256,
                    "luks_keyslot": r.luks_keyslot,
                    "created_unix_ms": r.created_unix_ms,
                    "wrapped_bytes_len": wrapped_len,
                    "wrapped_recovery_key_b64": STANDARD.encode(&r.wrapped_recovery_key),
                })
            };
            format_output(out, &view, || {
                render_table(
                    &[
                        "FINGERPRINT_SHA256",
                        "KEYSLOT",
                        "WRAPPED_BYTES",
                        "CREATED_MS",
                    ],
                    &[vec![
                        r.key_fingerprint_sha256,
                        r.luks_keyslot.to_string(),
                        wrapped_len.to_string(),
                        r.created_unix_ms.to_string(),
                    ]],
                )
            })
        }
    }
}

pub(super) async fn exec_pisan(
    client: &IbitusClient,
    out: OutputFormat,
    cmd: PisanSubcommand,
) -> Result<String, IbctlError> {
    match cmd {
        PisanSubcommand::Interfaces => {
            let r = client.list_interfaces().await?;
            let views: Vec<InterfaceView> = r
                .interfaces
                .into_iter()
                .map(|i| InterfaceView {
                    name: i.name,
                    ifindex: i.ifindex,
                    up: i.up,
                    mtu: i.mtu,
                    cidr_addrs: i.cidr_addrs,
                })
                .collect();
            format_output(out, &views, || {
                let rows: Vec<Vec<String>> = views
                    .iter()
                    .map(|i| {
                        vec![
                            i.ifindex.to_string(),
                            i.name.clone(),
                            i.up.to_string(),
                            i.mtu.to_string(),
                            i.cidr_addrs.join(","),
                        ]
                    })
                    .collect();
                render_table(&["IFINDEX", "NAME", "UP", "MTU", "CIDRS"], &rows)
            })
        }
        PisanSubcommand::Configure {
            name,
            mtu,
            cidrs,
            vlan_id,
        } => {
            let iface = client
                .configure_interface(name, mtu, cidrs, vlan_id)
                .await?
                .interface
                .unwrap_or_default();
            let view = InterfaceView {
                name: iface.name,
                ifindex: iface.ifindex,
                up: iface.up,
                mtu: iface.mtu,
                cidr_addrs: iface.cidr_addrs,
            };
            format_output(out, &view, || {
                render_table(
                    &["NAME", "UP", "MTU", "CIDRS"],
                    &[vec![
                        view.name.clone(),
                        view.up.to_string(),
                        view.mtu.to_string(),
                        view.cidr_addrs.join(","),
                    ]],
                )
            })
        }
        PisanSubcommand::WireguardPeer {
            iface,
            pubkey,
            peer_endpoint,
            allowed_ips,
            keepalive,
        } => {
            let r = client
                .configure_wireguard_peer(ConfigureWireGuardPeerRequest {
                    interface_name: iface.clone(),
                    peer_public_key_b64: pubkey,
                    endpoint: peer_endpoint,
                    allowed_ips,
                    persistent_keepalive_secs: keepalive,
                })
                .await?;
            let view = serde_json::json!({
                "interface_name": iface,
                "configured": r.configured,
            });
            format_output(out, &view, || {
                render_table(
                    &["INTERFACE", "CONFIGURED"],
                    &[vec![iface, r.configured.to_string()]],
                )
            })
        }
        PisanSubcommand::Mesh => {
            let r = client.mesh_status().await?;
            let view = serde_json::json!({
                "wireguard_active": r.wireguard_active,
                "asoium_l4_mtls_active": r.asoium_l4_mtls_active,
                "raicus_sockmap_loaded": r.raicus_sockmap_loaded,
                "active_peers": r.active_peers,
            });
            format_output(out, &view, || {
                render_table(
                    &["WIREGUARD", "ASOIUM", "RAICUS_SOCKMAP", "PEERS"],
                    &[vec![
                        r.wireguard_active.to_string(),
                        r.asoium_l4_mtls_active.to_string(),
                        r.raicus_sockmap_loaded.to_string(),
                        r.active_peers.to_string(),
                    ]],
                )
            })
        }
        PisanSubcommand::Stats => {
            let r = client.datapath_stats().await?;
            let view = serde_json::json!({
                "sockmap_bypassed_packets": r.sockmap_bypassed_packets,
                "asoium_mtls_connections": r.asoium_mtls_connections,
                "lsm_denied_connects": r.lsm_denied_connects,
                "dropped_packets": r.dropped_packets,
            });
            format_output(out, &view, || {
                render_table(
                    &["SOCKMAP_PKTS", "ASOIUM_CONNS", "LSM_DENIED", "DROPPED"],
                    &[vec![
                        r.sockmap_bypassed_packets.to_string(),
                        r.asoium_mtls_connections.to_string(),
                        r.lsm_denied_connects.to_string(),
                        r.dropped_packets.to_string(),
                    ]],
                )
            })
        }
    }
}
