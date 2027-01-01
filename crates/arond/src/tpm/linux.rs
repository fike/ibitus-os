// SPDX-License-Identifier: Apache-2.0
//! Real Linux `/dev/tpmrm0` TPM 2.0 resource manager backend.

use super::*;

/// Live Linux `/dev/tpmrm0` resource-manager backend (`#![forbid(unsafe_code)]`).
///
/// Opens a single `/dev/tpmrm0` file descriptor per multi-command operation so the Linux kernel
/// TPM Resource Manager preserves transient `srk_handle`, session, and `item_handle` contexts
/// across `CreatePrimary` -> `PolicyPCR` -> `Create`/`Load` -> `Unseal` -> `FlushContext`.
#[derive(Debug, Clone)]
pub struct LinuxTpmrmDevice {
    /// Device node path (typically `/dev/tpmrm0`).
    pub path: PathBuf,
    /// SHA-256 PCR indices bound into sealed blobs via `TPM2_PolicyPCR` (defaults to `[7, 11, 12]`).
    pub pcr_indices: Vec<u8>,
    /// Optional path persisting the restricted ECC P-256 Attestation Key blob (`0o600`).
    pub ak_blob_path: Option<PathBuf>,
    /// Optional path to the signed `PcrPolicyBundle` JSON enabling `IBTPMv3\0` `PolicyAuthorize`.
    pub pcr_policy_path: Option<PathBuf>,
    ak_lock: Arc<Mutex<()>>,
}

struct TransportAdapter<'a>(&'a mut dyn TpmTransport);

impl tpm2::TpmWireTransport for TransportAdapter<'_> {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        self.0
            .transact(cmd)
            .map_err(|e| TpmWireError::Io(e.to_string()))
    }
}

impl LinuxTpmrmDevice {
    /// Constructs a live TPM backend pointing to `path`, binding sealed blobs to [`DEFAULT_SEAL_PCRS`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            pcr_indices: DEFAULT_SEAL_PCRS.to_vec(),
            ak_blob_path: None,
            pcr_policy_path: None,
            ak_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Overrides the SHA-256 PCR indices bound into `TPM2_PolicyPCR` sealing policies.
    #[must_use]
    pub fn with_pcr_indices(mut self, pcrs: Vec<u8>) -> Self {
        self.pcr_indices = canonical_pcr_indices(&pcrs).unwrap_or(pcrs);
        self
    }

    /// Configures the atomic `0o600` file path storing the persistent TPM Attestation Key blob.
    #[must_use]
    pub fn with_ak_blob_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ak_blob_path = Some(path.into());
        self
    }

    /// Configures the signed `PcrPolicyBundle` JSON path used for `IBTPMv3\0` `PolicyAuthorize`.
    #[must_use]
    pub fn with_pcr_policy_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.pcr_policy_path = Some(path.into());
        self
    }

    pub(super) fn generate_quote_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        nonce: &[u8],
        pcr_mask: u32,
    ) -> Result<AttestationQuote, TpmError> {
        validate_attestation_nonce(nonce)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let pcr_indices = pcr_mask_to_indices(pcr_mask)?;

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let quote_res = (|| {
            let (ak_pub, ak_priv) = {
                let _ak_guard = self
                    .ak_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let loaded = match &self.ak_blob_path {
                    Some(path) => load_ak_blob_if_present(path)?,
                    None => None,
                };
                match loaded {
                    Some(pair) => pair,
                    None => {
                        let create_cmd = build_create_ak_cmd(srk_handle)?;
                        let create_resp = transport.transact(&create_cmd)?;
                        let (priv_blob, pub_blob) = parse_create_response(&create_resp)?;
                        validate_ak_object_attributes(&pub_blob)?;
                        if let Some(path) = &self.ak_blob_path {
                            save_ak_blob_atomic(path, &pub_blob, &priv_blob)?;
                        }
                        (pub_blob, priv_blob)
                    }
                }
            };
            validate_ak_object_attributes(&ak_pub)?;
            let ak_public_der = extract_ecc_p256_spki_from_tpm2b_public(&ak_pub)?;
            let ak_key_id = compute_ak_key_id(&ak_public_der);

            let load_cmd = build_load_cmd(srk_handle, &ak_priv, &ak_pub)?;
            let load_resp = transport.transact(&load_cmd)?;
            let ak_handle = parse_load_response(&load_resp)?;
            let inner = (|| {
                for _attempt in 0..2 {
                    let quote_cmd = build_quote_cmd(ak_handle, nonce, &pcr_indices)?;
                    let quote_resp = transport.transact(&quote_cmd)?;
                    let (tpms_attest, signature) = parse_quote_response(&quote_resp)?;
                    let quoted_digest = extract_tpms_attest_pcr_digest(&tpms_attest)?;
                    let pcr_values = read_pcrs_chunked(transport, &pcr_indices)?;
                    let mut ctx = digest::Context::new(&digest::SHA256);
                    for idx in &pcr_indices {
                        let val = pcr_values.get(&u32::from(*idx)).ok_or_else(|| {
                            TpmError::MalformedResponse(format!("missing PCR {idx} after quote"))
                        })?;
                        ctx.update(val);
                    }
                    if ctx.finish().as_ref() == quoted_digest.as_slice() {
                        return Ok(AttestationQuote {
                            ak_public_der,
                            ak_key_id,
                            tpms_attest,
                            signature,
                            signature_algorithm: ATTESTATION_SIG_ALG.to_owned(),
                            pcr_mask,
                            pcr_values,
                        });
                    }
                }
                Err(TpmError::MalformedResponse(
                    "PCR values changed relative to TPM2_Quote pcrDigest".to_owned(),
                ))
            })();
            flush_best_effort(transport, ak_handle);
            inner
        })();
        flush_best_effort(transport, srk_handle);
        quote_res
    }

    pub(super) fn seal_secret_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TpmError> {
        if plaintext.is_empty() || plaintext.len() > MAX_SEALED_SECRET_LEN {
            return Err(TpmError::MalformedResponse(
                "sealed secret length outside 1..=128 byte bound".to_owned(),
            ));
        }
        let pcrs = canonical_pcr_indices(&self.pcr_indices)?;
        if !pcrs.is_empty()
            && let Some(policy_path) = &self.pcr_policy_path
            && fs::symlink_metadata(policy_path).is_ok()
        {
            let bundle =
                tpm2::PcrPolicyBundle::load_from_path(policy_path).map_err(map_wire_err)?;
            let auth_pcrs = bundle.authorized_pcrs().map_err(map_wire_err)?;
            if !auth_pcrs.iter().all(|p| pcrs.contains(p)) {
                return Err(TpmError::MalformedResponse(
                    "PCR policy authorized_pcrs is not a subset of configured seal PCRs".to_owned(),
                ));
            }
            let pinned_pcrs: Vec<u8> = pcrs
                .iter()
                .copied()
                .filter(|p| !auth_pcrs.contains(p))
                .collect();
            let policy_ref = bundle.policy_ref().map_err(map_wire_err)?;
            let key_sign = bundle.key_sign().map_err(map_wire_err)?;

            let auth_read = transport.transact(&build_pcr_read_cmd(&auth_pcrs)?)?;
            let live_auth_digest = parse_pcr_read_digest_for_indices(&auth_read, &auth_pcrs)?;
            let _ = bundle
                .select_matching_entry(&auth_pcrs, &live_auth_digest, &policy_ref)
                .map_err(map_wire_err)?;

            let pinned_digest = if pinned_pcrs.is_empty() {
                None
            } else {
                let pin_read = transport.transact(&build_pcr_read_cmd(&pinned_pcrs)?)?;
                Some(parse_pcr_read_digest_for_indices(&pin_read, &pinned_pcrs)?)
            };
            let mut adapter = TransportAdapter(transport);
            return tpm2::seal_policy_authorized_v3(
                &mut adapter,
                plaintext,
                &tpm2::PolicyAuthorizeSealParams {
                    authorized_pcrs: &auth_pcrs,
                    pinned_pcrs: &pinned_pcrs,
                    pinned_pcr_digest: pinned_digest.as_ref(),
                    key_sign: &key_sign,
                    policy_ref: &policy_ref,
                },
            )
            .map_err(map_wire_err);
        }
        let rng = SystemRandom::new();
        let auth_policy = if pcrs.is_empty() {
            Vec::new()
        } else {
            let pcr_read_cmd = build_pcr_read_cmd(&pcrs)?;
            let pcr_read_resp = transport.transact(&pcr_read_cmd)?;
            let pcr_digest = parse_pcr_read_digest_for_indices(&pcr_read_resp, &pcrs)?;

            let mut nonce = [0u8; 16];
            rng.fill(&mut nonce)
                .map_err(|e| TpmError::MalformedResponse(format!("session nonce RNG: {e}")))?;
            let start_resp =
                transport.transact(&build_start_auth_session_cmd(TPM_SE_TRIAL, &nonce))?;
            let trial_session = parse_start_auth_session_response(&start_resp)?;
            let policy_res = (|| {
                let policy_cmd = build_policy_pcr_cmd(trial_session, Some(&pcr_digest), &pcrs)?;
                let policy_resp = transport.transact(&policy_cmd)?;
                parse_tpm_header(&policy_resp, TPM_ST_NO_SESSIONS)?;
                let digest_resp =
                    transport.transact(&build_policy_get_digest_cmd(trial_session))?;
                parse_policy_get_digest_response(&digest_resp)
            })();
            flush_best_effort(transport, trial_session);
            policy_res?
        };

        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let (srk_pub_x, srk_pub_y, srk_name) =
            parse_create_primary_ecc_and_name(&srk_resp).map_err(map_wire_err)?;
        let create_res = (|| {
            let (eph_x, eph_y, salt) =
                derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y).map_err(map_wire_err)?;
            let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                .map_err(|e| TpmError::MalformedResponse(format!("session entropy RNG: {e}")))?
                .expose();
            let start_cmd = build_start_auth_session_salted_cmd(
                srk_handle,
                TPM_SE_HMAC,
                &caller_entropy,
                &eph_x,
                &eph_y,
            );
            let start_resp = transport.transact(&start_cmd)?;
            let (session_handle, start_nonce_tpm) =
                parse_start_auth_session_salted_response(&start_resp).map_err(map_wire_err)?;
            let session_key =
                kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)
                    .map_err(map_wire_err)?;

            let sess_res = (|| {
                let create_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| TpmError::MalformedResponse(format!("create nonce RNG: {e}")))?
                    .expose();
                let cmd = build_create_sealed_encrypted_cmd(&tpm2::EncryptedCreateParams {
                    srk_handle,
                    srk_name: &srk_name,
                    session_handle,
                    session_key: &session_key,
                    nonce_caller: &create_nonce_caller,
                    nonce_tpm: &start_nonce_tpm,
                    plaintext,
                    auth_policy: &auth_policy,
                })
                .map_err(map_wire_err)?;
                let resp = transport.transact(&cmd)?;
                let (priv_blob, pub_blob) =
                    parse_create_encrypted_response(&resp, &session_key, &create_nonce_caller)
                        .map_err(map_wire_err)?;
                if pcrs.is_empty() {
                    encode_sealed_blob(&pub_blob, &priv_blob)
                } else {
                    encode_sealed_blob_v2(&pcrs, &pub_blob, &priv_blob)
                }
            })();
            flush_best_effort(transport, session_handle);
            sess_res
        })();
        flush_best_effort(transport, srk_handle);
        create_res
    }

    pub(super) fn unseal_secret_with_transport(
        &self,
        transport: &mut dyn TpmTransport,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let expected_pcrs = canonical_pcr_indices(&self.pcr_indices)?;
        if tpm2::is_sealed_blob_v3(sealed) {
            if expected_pcrs.is_empty() {
                return Err(TpmError::MalformedResponse(
                    "IBTPMv3 sealed blob requires non-empty TPM PCR policy".to_owned(),
                ));
            }
            let policy_path = self.pcr_policy_path.as_deref().ok_or_else(|| {
                TpmError::MalformedResponse(
                    "IBTPMv3 sealed blob requires configured pcr_policy_path".to_owned(),
                )
            })?;
            let bundle =
                tpm2::PcrPolicyBundle::load_from_path(policy_path).map_err(map_wire_err)?;
            let mut adapter = TransportAdapter(transport);
            return tpm2::unseal_policy_authorized_v3(
                &mut adapter,
                sealed,
                &expected_pcrs,
                &bundle,
            )
            .map_err(map_wire_err);
        }
        let (blob_pcrs, pub_blob, priv_blob) = decode_sealed_blob(sealed)?;
        if !expected_pcrs.is_empty() && blob_pcrs != expected_pcrs {
            return Err(TpmError::MalformedResponse(
                "sealed blob PCR policy mismatch".to_owned(),
            ));
        }
        if expected_pcrs.is_empty() && !blob_pcrs.is_empty() {
            return Err(TpmError::MalformedResponse(
                "PCR-bound sealed blob requires non-empty TPM PCR policy".to_owned(),
            ));
        }

        let rng = SystemRandom::new();
        let srk_resp = transport.transact(&build_create_primary_srk_cmd())?;
        let srk_handle = parse_create_primary_response(&srk_resp)?;
        let (srk_pub_x, srk_pub_y) =
            parse_create_primary_ecc_point(&srk_resp).map_err(map_wire_err)?;
        let unseal_res = (|| {
            let load_cmd = build_load_cmd(srk_handle, &priv_blob, &pub_blob)?;
            let load_resp = transport.transact(&load_cmd)?;
            let item_handle = parse_load_response(&load_resp)?;
            let item_name = parse_load_item_name(&load_resp).map_err(map_wire_err)?;
            let inner = (|| {
                let (eph_x, eph_y, salt) =
                    derive_ecc_session_salt(&rng, &srk_pub_x, &srk_pub_y).map_err(map_wire_err)?;
                let caller_entropy = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                    .map_err(|e| TpmError::MalformedResponse(format!("session entropy RNG: {e}")))?
                    .expose();
                let session_type = if blob_pcrs.is_empty() {
                    TPM_SE_HMAC
                } else {
                    TPM_SE_POLICY
                };
                let start_cmd = build_start_auth_session_salted_cmd(
                    srk_handle,
                    session_type,
                    &caller_entropy,
                    &eph_x,
                    &eph_y,
                );
                let start_resp = transport.transact(&start_cmd)?;
                let (session_handle, start_nonce_tpm) =
                    parse_start_auth_session_salted_response(&start_resp).map_err(map_wire_err)?;
                let session_key =
                    kdfa_sha256(salt.as_slice(), b"ATH\0", &start_nonce_tpm, &caller_entropy)
                        .map_err(map_wire_err)?;

                let sess_res = (|| {
                    if !blob_pcrs.is_empty() {
                        let policy_cmd = build_policy_pcr_cmd(session_handle, None, &blob_pcrs)?;
                        let policy_resp = transport.transact(&policy_cmd)?;
                        parse_tpm_header(&policy_resp, TPM_ST_NO_SESSIONS)?;
                    }
                    let unseal_nonce_caller = aws_lc_rs::rand::generate::<[u8; 16]>(&rng)
                        .map_err(|e| TpmError::MalformedResponse(format!("unseal nonce RNG: {e}")))?
                        .expose();
                    let session_attrs = TPMA_SESSION_CONTINUE | TPMA_SESSION_ENCRYPT;
                    let cp_hash = compute_unseal_cp_hash(&item_name).map_err(map_wire_err)?;
                    let cmd_hmac = compute_session_hmac(
                        session_key.as_slice(),
                        &cp_hash,
                        &unseal_nonce_caller,
                        &start_nonce_tpm,
                        session_attrs,
                    )
                    .map_err(map_wire_err)?;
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
                    .map_err(map_wire_err)
                })();
                flush_best_effort(transport, session_handle);
                sess_res
            })();
            flush_best_effort(transport, item_handle);
            inner
        })();
        flush_best_effort(transport, srk_handle);
        unseal_res
    }
}

impl TpmBackend for LinuxTpmrmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        let cmd = build_get_capability_cmd();
        let resp = transport.transact(&cmd)?;
        parse_get_capability_manufacturer(&resp)
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if num_bytes == 0 {
            return Err(TpmError::MalformedResponse(
                "get_random num_bytes must be positive".to_owned(),
            ));
        }
        let mut transport = FileTransport::open(&self.path)?;
        let target = usize::from(num_bytes);
        let mut out = Vec::with_capacity(target);
        for _ in 0..4 {
            let needed = target.saturating_sub(out.len());
            let remaining = u16::try_from(needed).unwrap_or(u16::MAX);
            let cmd = build_get_random_cmd(remaining);
            let resp = transport.transact(&cmd)?;
            let chunk = parse_get_random_response(&resp)?;
            if chunk.is_empty() {
                return Err(TpmError::MalformedResponse(
                    "TPM2_GetRandom returned 0 bytes".to_owned(),
                ));
            }
            let take = chunk.len().min(needed);
            let slice = chunk.get(..take).ok_or_else(|| {
                TpmError::MalformedResponse("GetRandom slice overflow".to_owned())
            })?;
            out.extend_from_slice(slice);
            if out.len() == target {
                return Ok(out);
            }
        }
        Err(TpmError::MalformedResponse(format!(
            "TPM2_GetRandom returned {} of {target} requested bytes",
            out.len()
        )))
    }

    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
        if plaintext.is_empty() || plaintext.len() > MAX_SEALED_SECRET_LEN {
            return Err(TpmError::MalformedResponse(
                "sealed secret length outside 1..=128 byte bound".to_owned(),
            ));
        }
        let mut transport = FileTransport::open(&self.path)?;
        self.seal_secret_with_transport(&mut transport, plaintext)
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        self.unseal_secret_with_transport(&mut transport, sealed)
    }

    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError> {
        let mut transport = FileTransport::open(&self.path)?;
        self.generate_quote_with_transport(&mut transport, nonce, pcr_mask)
    }
}
