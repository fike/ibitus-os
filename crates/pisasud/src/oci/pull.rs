// SPDX-License-Identifier: Apache-2.0
//! Streaming OCI Distribution v2 manifest/blob pulls and read-only blob persistence.

use super::client::encode_hex_lower;
use super::*;

/// Pulls an OCI Distribution v2 manifest, verifies its SHA-256 digest and optional Cosign
/// signature, and streams config/layer blobs directly to read-only (`0o444`) files under
/// `blobs_dir/sha256/` (`fchmod` before `rename` + parent `fsync`).
pub async fn pull_oci_distribution_v2(
    oci_ref: &OciReference,
    expected_digest_sha256: &str,
    cosign_policy: Option<&CosignVerificationPolicy>,
    trust: &CosignTrustConfig,
    blobs_dir: &Path,
    client: &OciHttpClient,
) -> Result<OciPullResult, StateError> {
    validate_prefixed_digest(expected_digest_sha256)?;
    let want_hex = strip_sha256_prefix(expected_digest_sha256).to_ascii_lowercase();
    let want_prefixed = format!("sha256:{want_hex}");

    let manifest_path = format!("/v2/{}/manifests/{}", oci_ref.repo, oci_ref.reference);
    let manifest_bytes = client
        .get_parts(
            &oci_ref.host,
            oci_ref.port,
            oci_ref.use_tls,
            &manifest_path,
            MAX_MANIFEST_BYTES,
            &[
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ],
        )
        .await?;

    let got_hex = sha256_hex_lower(&manifest_bytes);
    if got_hex != want_hex {
        return Err(StateError::InvalidDigest(format!(
            "OCI manifest digest mismatch: expected {want_prefixed}, got sha256:{got_hex}"
        )));
    }

    let (signature_verified, verified_signer) = if let Some(policy) = cosign_policy
        && policy.required
    {
        let sig_tag = format!("sha256-{want_hex}.sig");
        let sig_manifest_path = format!("/v2/{}/manifests/{sig_tag}", oci_ref.repo);
        let sig_manifest_raw = client
            .get_parts(
                &oci_ref.host,
                oci_ref.port,
                oci_ref.use_tls,
                &sig_manifest_path,
                MAX_MANIFEST_BYTES,
                &["application/vnd.oci.image.manifest.v1+json"],
            )
            .await?;
        let bundle = fetch_cosign_bundle(oci_ref, &sig_manifest_raw, client).await?;
        let signer = verify_cosign_policy(&want_prefixed, &bundle, policy, trust)?;
        (true, signer)
    } else {
        (false, String::new())
    };

    let manifest_doc: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| StateError::PreconditionFailed(format!("invalid OCI manifest JSON: {e}")))?;

    let mut blob_digests = Vec::new();
    let mut layer_digests = Vec::new();
    if let Some(cfg_digest) = manifest_doc
        .pointer("/config/digest")
        .and_then(serde_json::Value::as_str)
    {
        blob_digests.push(cfg_digest.to_owned());
    }
    if let Some(layers) = manifest_doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
    {
        if layers.len() > MAX_MANIFEST_LAYERS {
            return Err(StateError::PreconditionFailed(format!(
                "OCI manifest exceeds {MAX_MANIFEST_LAYERS} layer cap ({})",
                layers.len()
            )));
        }
        for layer in layers {
            if let Some(d) = layer.get("digest").and_then(serde_json::Value::as_str) {
                validate_prefixed_digest(d)?;
                let norm = format!("sha256:{}", strip_sha256_prefix(d).to_ascii_lowercase());
                layer_digests.push(norm);
                blob_digests.push(d.to_owned());
            }
        }
    }

    let mut total_bytes = u64::try_from(manifest_bytes.len()).unwrap_or(0);
    let store_dir = blobs_dir.join("sha256");
    let store_dir_init = store_dir.clone();
    let manifest_hex_init = want_hex.clone();
    let manifest_bytes_init = manifest_bytes.clone();
    tokio::task::spawn_blocking(move || -> Result<(), StateError> {
        fs::create_dir_all(&store_dir_init).map_err(|e| StateError::Io(e.to_string()))?;
        persist_blob_readonly(
            &store_dir_init.join(&manifest_hex_init),
            &manifest_bytes_init,
        )
    })
    .await
    .map_err(|e| StateError::Io(e.to_string()))??;

    for bd in blob_digests {
        validate_prefixed_digest(&bd)?;
        let hex = strip_sha256_prefix(&bd).to_ascii_lowercase();
        let blob_path = format!("/v2/{}/blobs/sha256:{hex}", oci_ref.repo);
        let written = stream_blob_readonly(
            client,
            oci_ref,
            &blob_path,
            &store_dir,
            &hex,
            MAX_BLOB_BYTES,
        )
        .await?;
        total_bytes = total_bytes.saturating_add(written);
    }

    Ok(OciPullResult {
        digest_sha256: want_prefixed,
        total_bytes,
        signature_verified,
        verified_signer,
        layer_digests,
    })
}

pub(super) async fn fetch_cosign_bundle(
    oci_ref: &OciReference,
    sig_manifest_raw: &[u8],
    client: &OciHttpClient,
) -> Result<CosignSignatureBundle, StateError> {
    let doc: serde_json::Value = serde_json::from_slice(sig_manifest_raw).map_err(|e| {
        StateError::PreconditionFailed(format!("invalid Cosign .sig manifest: {e}"))
    })?;
    let layers = doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Cosign .sig manifest has no layers".into())
        })?;
    if layers.len() > MAX_MANIFEST_LAYERS {
        return Err(StateError::PreconditionFailed(format!(
            "Cosign .sig manifest exceeds {MAX_MANIFEST_LAYERS} layer cap"
        )));
    }
    let layer = layers.first().ok_or_else(|| {
        StateError::PreconditionFailed("Cosign .sig manifest has no layers".into())
    })?;
    let digest = layer
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| StateError::PreconditionFailed("Cosign .sig layer missing digest".into()))?;
    validate_prefixed_digest(digest)?;
    let hex = strip_sha256_prefix(digest).to_ascii_lowercase();
    let ann = layer
        .get("annotations")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            StateError::PreconditionFailed("Cosign .sig layer missing annotations".into())
        })?;
    let signature_b64 = ann
        .get("dev.cosignproject.cosign/signature")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            StateError::PreconditionFailed(
                "missing dev.cosignproject.cosign/signature annotation".to_owned(),
            )
        })?
        .to_owned();
    let cert_pem = ann
        .get("dev.sigstore.cosign/certificate")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let rekor_bundle_json = ann
        .get("dev.sigstore.cosign/bundle")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let payload_path = format!("/v2/{}/blobs/sha256:{hex}", oci_ref.repo);
    let payload_json = client
        .get_parts(
            &oci_ref.host,
            oci_ref.port,
            oci_ref.use_tls,
            &payload_path,
            MAX_MANIFEST_BYTES,
            &[],
        )
        .await?;
    if sha256_hex_lower(&payload_json) != hex {
        return Err(StateError::InvalidDigest(
            "Cosign payload blob digest mismatch".to_owned(),
        ));
    }
    Ok(CosignSignatureBundle {
        payload_json,
        signature_b64,
        cert_pem,
        rekor_bundle_json,
    })
}

pub(super) fn create_temp_blob_file(
    store_dir: &Path,
    target_name: &str,
) -> Result<(PathBuf, File), StateError> {
    let tmp = store_dir.join(format!(
        ".{target_name}.{}.{}.tmp",
        std::process::id(),
        Ulid::generate()
    ));
    let fd = open(
        &tmp,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string()))?;
    Ok((tmp, File::from(fd)))
}

pub(super) fn finalize_blob_readonly(
    tmp: &Path,
    file: File,
    dst: &Path,
    store_dir: &Path,
) -> Result<(), StateError> {
    let finalize_res = (|| -> Result<(), StateError> {
        fchmod(&file, Mode::from_raw_mode(0o444)).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        file.sync_all().map_err(|e| StateError::Io(e.to_string()))?;
        drop(file);
        fs::rename(tmp, dst).map_err(|e| StateError::Io(e.to_string()))?;
        let dir_fd = open(
            store_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        fsync(&dir_fd).map_err(|e| {
            StateError::Io(std::io::Error::from_raw_os_error(e.raw_os_error()).to_string())
        })?;
        Ok(())
    })();
    if finalize_res.is_err() {
        let _ = fs::remove_file(tmp);
    }
    finalize_res
}

pub(super) fn persist_blob_readonly(path: &Path, bytes: &[u8]) -> Result<(), StateError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("blob");
    let (tmp, mut file) = create_temp_blob_file(parent, fname)?;
    if let Err(err) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(StateError::Io(err.to_string()));
    }
    finalize_blob_readonly(&tmp, file, path, parent)
}

pub(super) async fn stream_blob_readonly(
    client: &OciHttpClient,
    oci_ref: &OciReference,
    blob_path: &str,
    store_dir: &Path,
    hex: &str,
    max_bytes: u64,
) -> Result<u64, StateError> {
    let store_owned = store_dir.to_path_buf();
    let hex_owned = hex.to_owned();
    let (tmp, init_res) =
        tokio::task::spawn_blocking(move || create_temp_blob_file(&store_owned, &hex_owned))
            .await
            .map_err(|e| StateError::Io(e.to_string()))??;
    let dst = store_dir.join(hex);
    let tmp_clone = tmp.clone();
    let store_clone = store_dir.to_path_buf();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(FILE_STREAM_CHANNEL_CAPACITY);
    let writer_task =
        tokio::task::spawn_blocking(move || -> Result<(u64, String, File), StateError> {
            let mut file = init_res;
            let mut ctx = digest::Context::new(&digest::SHA256);
            let mut written = 0u64;
            while let Some(chunk) = rx.blocking_recv() {
                if let Err(err) = file.write_all(&chunk) {
                    drop(file);
                    let _ = fs::remove_file(&tmp_clone);
                    return Err(StateError::Io(err.to_string()));
                }
                ctx.update(&chunk);
                written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(0));
            }
            let got_hex = encode_hex_lower(ctx.finish().as_ref());
            Ok((written, got_hex, file))
        });

    let _drop_guard = (tmp.clone(), store_clone.clone());
    let fetch_res = client
        .get_parts_to_channel(
            &HttpGetTarget {
                host: &oci_ref.host,
                port: oci_ref.port,
                use_tls: oci_ref.use_tls,
                path: blob_path,
                max_bytes,
                accept: &[],
            },
            &tx,
        )
        .await;
    drop(tx);
    let writer_res = writer_task
        .await
        .map_err(|e| StateError::Io(e.to_string()))?;
    // Prefer writer disk errors over "streaming file writer terminated early".
    let (written, got_hex, file) = match writer_res {
        Ok(val) => val,
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    };
    if let Err(err) = fetch_res {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if got_hex != hex {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(StateError::InvalidDigest(format!(
            "OCI blob digest mismatch: expected sha256:{hex}, got sha256:{got_hex}"
        )));
    }
    let tmp_fin = tmp.clone();
    let fin_res = tokio::task::spawn_blocking(move || {
        finalize_blob_readonly(&tmp_fin, file, &dst, &store_clone)
    })
    .await;
    match fin_res {
        Ok(Ok(())) => Ok(written),
        Ok(Err(err)) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
        Err(join_err) => {
            let _ = fs::remove_file(&tmp);
            Err(StateError::Io(join_err.to_string()))
        }
    }
}
