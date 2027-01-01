// SPDX-License-Identifier: Apache-2.0
//! Synchronous TPM 2.0 PCR-bound (`IBTPMv2\0`) sealing/unsealing adapters over `ibitus_tpm2_wire`.

use super::*;

/// Decoded PCR-bound `IBTPMv2\0` components: `(pcr_indices, pub_blob, priv_blob)`.
pub type DecodedSealedBlobV2 = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Decodes a strictly PCR-bound `IBTPMv2\0` sealed blob returning `(pcrs, pub_blob, priv_blob)`.
/// Rejects `IBTPMv1\0` and any malformed, duplicate, unsorted, empty, or trailing-byte input.
pub fn decode_sealed_blob_v2(blob: &[u8]) -> Result<DecodedSealedBlobV2, LuksError> {
    tpm2::decode_sealed_blob_v2(blob).map_err(|e| map_wire_err(e, None))
}

/// Low-level synchronous TPM 2.0 command/response wire transport.
pub trait TpmWireTransport {
    /// Writes a TPM 2.0 command frame and reads the bounded response frame into zeroizing memory.
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError>;
}

/// Real `/dev/tpmrm0` character-device transport opened with
/// `O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
pub struct FileTpmTransport {
    inner: WireFileTpmTransport,
    path: PathBuf,
}

impl FileTpmTransport {
    /// Opens character device `path` read/write without following symlinks.
    pub fn open(path: &Path) -> Result<Self, LuksError> {
        let inner = WireFileTpmTransport::open(path).map_err(|e| map_wire_err(e, Some(path)))?;
        Ok(Self {
            inner,
            path: path.to_path_buf(),
        })
    }
}

impl TpmWireTransport for FileTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        tpm2::TpmWireTransport::transact(&mut self.inner, cmd)
            .map_err(|e| map_wire_err(e, Some(&self.path)))
    }
}

/// `swtpm` UnixIO (`--server type=unixio`) transport using MSSIM command framing for offline
/// PCR-policy sealing.
pub struct UnixSocketTpmTransport {
    inner: WireUnixSocketTpmTransport,
    path: PathBuf,
}

impl UnixSocketTpmTransport {
    /// Connects to an `swtpm` data Unix domain socket with bounded read/write timeouts.
    pub fn connect(path: &Path) -> Result<Self, LuksError> {
        let inner =
            WireUnixSocketTpmTransport::connect(path).map_err(|e| map_wire_err(e, Some(path)))?;
        Ok(Self {
            inner,
            path: path.to_path_buf(),
        })
    }
}

impl TpmWireTransport for UnixSocketTpmTransport {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        tpm2::TpmWireTransport::transact(&mut self.inner, cmd)
            .map_err(|e| map_wire_err(e, Some(&self.path)))
    }
}

/// Sends `TPM2_Startup(TPM_SU_CLEAR)` on `transport`, accepting success or `TPM_RC_INITIALIZE`
/// (already initialized).
pub fn send_tpm2_startup_clear(transport: &mut dyn TpmWireTransport) -> Result<(), LuksError> {
    let mut adapter = WireTransportAdapter(transport);
    tpm2::send_tpm2_startup_clear(&mut adapter).map_err(|e| map_wire_err(e, None))
}

/// Seals `secret` under the ECC P-256 Storage Root Key bound to explicit SHA-256 `pcr_values`
/// (`PolicyPCR` via trial session), returning an `IBTPMv2\0` blob accepted by
/// [`LinuxTpmrmUnsealer::unseal_with_transport`].
pub fn seal_pcr_bound_v2(
    transport: &mut dyn TpmWireTransport,
    secret: &[u8],
    pcr_values: &[(u8, [u8; 32])],
) -> Result<Vec<u8>, LuksError> {
    if secret.is_empty() || secret.len() > MAX_SEAL_SECRET_BYTES {
        return Err(LuksError::InvalidSealedBlob(format!(
            "seal secret length must be 1..={MAX_SEAL_SECRET_BYTES} bytes"
        )));
    }
    if pcr_values.is_empty() {
        return Err(LuksError::InvalidSealedBlob(
            "at least one PCR value is required".to_owned(),
        ));
    }
    let mut sorted = pcr_values.to_vec();
    sorted.sort_unstable_by_key(|(idx, _)| *idx);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "duplicate PCR index {}",
                pair[0].0
            )));
        }
    }
    for (idx, _) in &sorted {
        if *idx >= 24 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "PCR index {idx} out of range (0..24)"
            )));
        }
    }
    let pcr_indices: Vec<u8> = sorted.iter().map(|(idx, _)| *idx).collect();
    let mut dig_ctx = digest::Context::new(&digest::SHA256);
    for (_, val) in &sorted {
        dig_ctx.update(val);
    }
    let expected_pcr_digest: [u8; 32] = dig_ctx
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| LuksError::MalformedTpmResponse("PCR digest length".to_owned()))?;

    let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
    parse_tpm_header(&srk_resp, TPM_ST_SESSIONS)?;
    let srk_handle = read_u32_be(&srk_resp, 10)
        .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK handle".to_owned()))?;

    let seal_res = (|| -> Result<Vec<u8>, LuksError> {
        let rng = SystemRandom::new();
        let trial_nonce = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
            .map_err(|e| LuksError::MalformedTpmResponse(format!("trial nonce RNG: {e}")))?
            .expose();
        let mut trial_cmd = Vec::with_capacity(48);
        trial_cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        trial_cmd.extend_from_slice(&0u32.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_CC_START_AUTH_SESSION.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&16u16.to_be_bytes());
        trial_cmd.extend_from_slice(&trial_nonce);
        trial_cmd.extend_from_slice(&0u16.to_be_bytes());
        trial_cmd.push(TPM_SE_TRIAL);
        trial_cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        trial_cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        write_cmd_len(&mut trial_cmd)?;
        let trial_resp = transport.transact(&trial_cmd)?;
        parse_tpm_header(&trial_resp, TPM_ST_NO_SESSIONS)?;
        let trial_sess = read_u32_be(&trial_resp, 10).ok_or_else(|| {
            LuksError::MalformedTpmResponse("missing trial session handle".to_owned())
        })?;

        let policy_digest = (|| -> Result<Vec<u8>, LuksError> {
            let pol_cmd =
                build_policy_pcr_with_digest_cmd(trial_sess, &expected_pcr_digest, &pcr_indices)
                    .map_err(|e| map_wire_err(e, None))?;
            let pol_resp = transport.transact(&pol_cmd)?;
            parse_tpm_header(&pol_resp, TPM_ST_NO_SESSIONS)?;

            let mut get_dig = Vec::with_capacity(14);
            get_dig.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
            get_dig.extend_from_slice(&0u32.to_be_bytes());
            get_dig.extend_from_slice(&TPM_CC_POLICY_GET_DIGEST.to_be_bytes());
            get_dig.extend_from_slice(&trial_sess.to_be_bytes());
            write_cmd_len(&mut get_dig)?;
            let dig_resp = transport.transact(&get_dig)?;
            parse_tpm_header(&dig_resp, TPM_ST_NO_SESSIONS)?;
            let mut doff = 10usize;
            Ok(read_tpm2b(&dig_resp, &mut doff)?.to_vec())
        })();
        let _ = transport.transact(&build_flush_context_cmd(trial_sess));
        let policy_digest = policy_digest?;

        let mut create_cmd = Zeroizing::new(Vec::with_capacity(128 + secret.len()));
        create_cmd.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        create_cmd.extend_from_slice(&0u32.to_be_bytes());
        create_cmd.extend_from_slice(&TPM_CC_CREATE.to_be_bytes());
        create_cmd.extend_from_slice(&srk_handle.to_be_bytes());
        push_auth_session(create_cmd.as_mut(), TPM_RH_PW);
        let sens_len = u16::try_from(4 + secret.len())
            .map_err(|_| LuksError::InvalidSealedBlob("secret overflow".to_owned()))?;
        let data_len = u16::try_from(secret.len())
            .map_err(|_| LuksError::InvalidSealedBlob("secret overflow".to_owned()))?;
        create_cmd.extend_from_slice(&sens_len.to_be_bytes());
        create_cmd.extend_from_slice(&0u16.to_be_bytes()); // userAuth
        create_cmd.extend_from_slice(&data_len.to_be_bytes());
        create_cmd.extend_from_slice(secret);

        let pol_len = u16::try_from(policy_digest.len())
            .map_err(|_| LuksError::MalformedTpmResponse("policy digest overflow".to_owned()))?;
        let mut pub_area = Vec::with_capacity(16 + policy_digest.len());
        pub_area.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        // fixedTPM | fixedParent | adminWithPolicy (strictly NO userWithAuth).
        pub_area.extend_from_slice(&0x0000_0092u32.to_be_bytes());
        pub_area.extend_from_slice(&pol_len.to_be_bytes());
        pub_area.extend_from_slice(&policy_digest);
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes());
        let pub_area_len = u16::try_from(pub_area.len())
            .map_err(|_| LuksError::MalformedTpmResponse("pub area overflow".to_owned()))?;
        create_cmd.extend_from_slice(&pub_area_len.to_be_bytes());
        create_cmd.extend_from_slice(&pub_area);
        create_cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
        create_cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR
        write_cmd_len(create_cmd.as_mut_slice())?;

        let create_resp = transport.transact(create_cmd.as_slice())?;
        parse_tpm_header(&create_resp, TPM_ST_SESSIONS)?;
        let mut coff = 14usize;
        let priv_blob = read_tpm2b(&create_resp, &mut coff)?;
        let pub_blob = read_tpm2b(&create_resp, &mut coff)?;
        let pcr_count = u8::try_from(pcr_indices.len())
            .map_err(|_| LuksError::InvalidSealedBlob("PCR count overflow".to_owned()))?;
        let pub_blob_len = u16::try_from(pub_blob.len())
            .map_err(|_| LuksError::MalformedTpmResponse("pub_blob overflow".to_owned()))?;
        let priv_blob_len = u16::try_from(priv_blob.len())
            .map_err(|_| LuksError::MalformedTpmResponse("priv_blob overflow".to_owned()))?;

        let mut blob = Vec::with_capacity(
            SEALED_BLOB_V2_MAGIC.len()
                + 1
                + pcr_indices.len()
                + 4
                + pub_blob.len()
                + priv_blob.len(),
        );
        blob.extend_from_slice(SEALED_BLOB_V2_MAGIC);
        blob.push(pcr_count);
        blob.extend_from_slice(&pcr_indices);
        blob.extend_from_slice(&pub_blob_len.to_be_bytes());
        blob.extend_from_slice(pub_blob);
        blob.extend_from_slice(&priv_blob_len.to_be_bytes());
        blob.extend_from_slice(priv_blob);
        Ok(blob)
    })();
    let _ = transport.transact(&build_flush_context_cmd(srk_handle));
    seal_res
}

/// Seals `secret` under an `IBTPMv3\0` `TPM2_PolicyAuthorize` policy covering `bundle`'s
/// authorized PCRs plus optional `pinned_pcr_values` (e.g. `[7, 12]`).
pub fn seal_pcr_authorized_v3(
    transport: &mut dyn TpmWireTransport,
    secret: &[u8],
    pinned_pcr_values: &[(u8, [u8; 32])],
    bundle: &tpm2::PcrPolicyBundle,
) -> Result<Vec<u8>, LuksError> {
    let auth_pcrs = bundle
        .authorized_pcrs()
        .map_err(|e| map_wire_err(e, None))?;
    let policy_ref = bundle.policy_ref().map_err(|e| map_wire_err(e, None))?;
    let key_sign = bundle.key_sign().map_err(|e| map_wire_err(e, None))?;

    let mut sorted = pinned_pcr_values.to_vec();
    sorted.sort_unstable_by_key(|(idx, _)| *idx);
    for pair in sorted.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "duplicate pinned PCR index {}",
                pair[0].0
            )));
        }
    }
    for (idx, _) in &sorted {
        if *idx >= 24 {
            return Err(LuksError::InvalidSealedBlob(format!(
                "pinned PCR index {idx} out of range (0..24)"
            )));
        }
    }
    let pinned_pcrs: Vec<u8> = sorted.iter().map(|(idx, _)| *idx).collect();
    let pinned_digest: Option<[u8; 32]> = if sorted.is_empty() {
        None
    } else {
        let mut ctx = digest::Context::new(&digest::SHA256);
        for (_, val) in &sorted {
            ctx.update(val);
        }
        Some(
            ctx.finish()
                .as_ref()
                .try_into()
                .map_err(|_| LuksError::MalformedTpmResponse("pinned PCR digest".to_owned()))?,
        )
    };
    let mut adapter = WireTransportAdapter(transport);
    tpm2::seal_policy_authorized_v3(
        &mut adapter,
        secret,
        &tpm2::PolicyAuthorizeSealParams {
            authorized_pcrs: &auth_pcrs,
            pinned_pcrs: &pinned_pcrs,
            pinned_pcr_digest: pinned_digest.as_ref(),
            key_sign: &key_sign,
            policy_ref: &policy_ref,
        },
    )
    .map_err(|e| map_wire_err(e, None))
}

/// Copies and validates `esp_policy_path` into `dst_path` so non-root `arond` can read the
/// signed `PcrPolicyBundle` without needing direct access to `/boot/efi`.
pub fn stage_arond_pcr_policy_bundle(
    esp_policy_path: &Path,
    dst_path: &Path,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
) -> Result<bool, String> {
    match fs::symlink_metadata(esp_policy_path) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(format!(
                "stat PCR policy '{}': {err}",
                esp_policy_path.display()
            ));
        }
    }
    let bundle = tpm2::PcrPolicyBundle::load_from_path(esp_policy_path)
        .map_err(|e| format!("invalid PCR policy '{}': {e}", esp_policy_path.display()))?;
    let mut encoded = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
    encoded.push(b'\n');
    let mode = if owner_uid.is_some() { 0o600 } else { 0o640 };
    write_atomic_file(dst_path, &encoded, mode).map_err(|e| e.to_string())?;
    if rustix::process::geteuid().as_raw() == 0
        && let Some(uid) = owner_uid
    {
        let gid = owner_gid.unwrap_or(uid);
        rustix::fs::chown(
            dst_path,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid)),
        )
        .map_err(|e| format!("chown '{}': {e}", dst_path.display()))?;
    }
    Ok(true)
}

/// Abstract TPM 2.0 PCR-policy unsealing backend.
pub trait TpmUnsealBackend {
    /// Unseals an `IBTPMv2\0` blob enforcing `expected_pcrs`.
    fn unseal_pcr_bound(
        &self,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError>;
}

/// Synchronous Linux `/dev/tpmrm0` unsealer executing the full PCR-policy session sequence
/// on a single open resource-manager file descriptor.
pub struct LinuxTpmrmUnsealer {
    /// Path to `/dev/tpmrm0`.
    pub tpm_path: PathBuf,
    /// Optional path to `pcr-policy.json` required when unsealing `IBTPMv3\0` blobs.
    pub pcr_policy_path: Option<PathBuf>,
}

impl LinuxTpmrmUnsealer {
    /// Creates a new unsealer targeting `tpm_path`.
    #[must_use]
    pub fn new(tpm_path: impl Into<PathBuf>) -> Self {
        Self {
            tpm_path: tpm_path.into(),
            pcr_policy_path: None,
        }
    }

    /// Configures the signed `PcrPolicyBundle` path used for `IBTPMv3\0` `TPM2_PolicyAuthorize`
    /// unsealing.
    #[must_use]
    pub fn with_pcr_policy_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.pcr_policy_path = Some(path.into());
        self
    }

    /// Executes `CreatePrimary(SRK) -> Load -> StartAuthSession(salted, AES-128-CFB, POLICY) ->
    /// PolicyPCR (or PolicyAuthorize for `IBTPMv3\0`) -> Unseal(encrypted response + HMAC)`
    /// with best-effort `FlushContext` cleanup on every exit path.
    pub fn unseal_with_transport(
        &self,
        transport: &mut dyn TpmWireTransport,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let wanted = canonical_pcr_list(expected_pcrs)?;
        if tpm2::is_sealed_blob_v3(sealed_blob) {
            let policy_path = self.pcr_policy_path.as_deref().ok_or_else(|| {
                LuksError::InvalidSealedBlob(
                    "IBTPMv3 sealed blob requires configured pcr_policy_path".to_owned(),
                )
            })?;
            let bundle = tpm2::PcrPolicyBundle::load_from_path(policy_path)
                .map_err(|e| map_wire_err(e, Some(policy_path)))?;
            let mut adapter = WireTransportAdapter(transport);
            return tpm2::unseal_policy_authorized_v3(&mut adapter, sealed_blob, &wanted, &bundle)
                .map_err(|e| map_wire_err(e, None));
        }
        let (blob_pcrs, pub_blob, priv_blob) = decode_sealed_blob_v2(sealed_blob)?;
        if blob_pcrs != wanted {
            return Err(LuksError::InvalidSealedBlob(format!(
                "sealed blob PCR list {blob_pcrs:?} does not match expected {wanted:?}"
            )));
        }

        let rng = SystemRandom::new();
        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        parse_tpm_header(&srk_resp, TPM_ST_SESSIONS)?;
        let srk_handle = read_u32_be(&srk_resp, 10)
            .ok_or_else(|| LuksError::MalformedTpmResponse("missing SRK handle".to_owned()))?;
        let (srk_pub_x, srk_pub_y) =
            parse_create_primary_ecc_point(&srk_resp).map_err(|e| map_wire_err(e, None))?;

        let result = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)
                .map_err(|e| map_wire_err(e, None))?;
            let load_resp = transport.transact(&load_cmd)?;
            parse_tpm_header(&load_resp, TPM_ST_SESSIONS)?;
            let item_handle = read_u32_be(&load_resp, 10)
                .ok_or_else(|| LuksError::MalformedTpmResponse("missing Load handle".to_owned()))?;
            let item_name = parse_load_item_name(&load_resp).map_err(|e| map_wire_err(e, None))?;

            let inner = (|| {
                let (eph_x, eph_y, salt) = derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y)
                    .map_err(|e| map_wire_err(e, None))?;
                let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| {
                        LuksError::MalformedTpmResponse(format!("session entropy RNG: {e}"))
                    })?
                    .expose();
                let start_cmd = build_start_auth_session_salted_cmd(
                    srk_handle,
                    TPM_SE_POLICY,
                    &caller_entropy,
                    &eph_x,
                    &eph_y,
                );
                let start_resp = transport.transact(&start_cmd)?;
                let (session_handle, start_nonce_tpm) =
                    parse_start_auth_session_salted_response(&start_resp)
                        .map_err(|e| map_wire_err(e, None))?;
                let session_key =
                    kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)
                        .map_err(|e| map_wire_err(e, None))?;

                let sess_res = (|| {
                    let pol_cmd = build_policy_pcr_cmd(session_handle, None, &blob_pcrs)
                        .map_err(|e| map_wire_err(e, None))?;
                    let pol_resp = transport.transact(&pol_cmd)?;
                    parse_tpm_header(&pol_resp, TPM_ST_NO_SESSIONS)?;

                    let unseal_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .map_err(|e| {
                            LuksError::MalformedTpmResponse(format!("unseal nonce RNG: {e}"))
                        })?
                        .expose();
                    let session_attrs = TPMA_SESSION_CONTINUE | TPMA_SESSION_ENCRYPT;
                    let cp_hash =
                        compute_unseal_cp_hash(&item_name).map_err(|e| map_wire_err(e, None))?;
                    let cmd_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &cp_hash,
                        &unseal_nonce_caller,
                        &start_nonce_tpm,
                        session_attrs,
                    )
                    .map_err(|e| map_wire_err(e, None))?;
                    let unseal_cmd = build_unseal_encrypted_cmd(
                        item_handle,
                        session_handle,
                        &unseal_nonce_caller,
                        session_attrs,
                        &cmd_hmac,
                    );
                    let unseal_resp = transport.transact(&unseal_cmd)?;
                    parse_unseal_encrypted_response(
                        &unseal_resp,
                        &session_key,
                        &unseal_nonce_caller,
                    )
                    .map_err(|e| map_wire_err(e, None))
                })();
                let _ = transport.transact(&build_flush_context_cmd(session_handle));
                sess_res
            })();
            let _ = transport.transact(&build_flush_context_cmd(item_handle));
            inner
        })();
        let _ = transport.transact(&build_flush_context_cmd(srk_handle));
        result
    }
}

impl TpmUnsealBackend for LinuxTpmrmUnsealer {
    fn unseal_pcr_bound(
        &self,
        sealed_blob: &[u8],
        expected_pcrs: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, LuksError> {
        let mut transport = FileTpmTransport::open(&self.tpm_path)?;
        self.unseal_with_transport(&mut transport, sealed_blob, expected_pcrs)
    }
}

pub(super) fn write_cmd_len(cmd: &mut [u8]) -> Result<(), LuksError> {
    tpm2::write_cmd_len(cmd).map_err(|e| map_wire_err(e, None))
}

pub(super) fn parse_tpm_header(resp: &[u8], expected_tag: u16) -> Result<(), LuksError> {
    let _ = tpm2::parse_tpm_header(resp, expected_tag).map_err(|e| map_wire_err(e, None))?;
    Ok(())
}

pub(super) fn read_tpm2b<'a>(buf: &'a [u8], offset: &mut usize) -> Result<&'a [u8], LuksError> {
    tpm2::read_tpm2b(buf, offset, "TPM2B").map_err(|e| map_wire_err(e, None))
}

#[cfg(test)]
pub(super) fn copy_ecc_coord_32(coord: &[u8]) -> Result<[u8; 32], LuksError> {
    tpm2::copy_ecc_coord_32(coord).map_err(|e| map_wire_err(e, None))
}
