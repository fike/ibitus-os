// SPDX-License-Identifier: Apache-2.0
//! Deterministic in-memory mock TPM backend gated to tests and `test-mocks`.

use super::*;

pub(super) const MOCK_SEALED_MAGIC: &[u8; 8] = b"MOCKTPM1";

pub(super) struct MockAk {
    pub(super) key_pair: EcdsaKeyPair,
    pub(super) spki_der: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for MockAk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockAk")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

pub(super) fn generate_mock_ak() -> Result<Arc<MockAk>, TpmError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|e| TpmError::MalformedResponse(format!("generate mock AK: {e}")))?;
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .map_err(|e| TpmError::MalformedResponse(format!("parse mock AK: {e}")))?;
    let pub_sec1 = key_pair.public_key().as_ref();
    let mut spki_der = Vec::with_capacity(P256_SPKI_PREFIX.len().saturating_add(pub_sec1.len()));
    spki_der.extend_from_slice(&P256_SPKI_PREFIX);
    spki_der.extend_from_slice(pub_sec1);
    let key_id = compute_ak_key_id(&spki_der);
    Ok(Arc::new(MockAk {
        key_pair,
        spki_der,
        key_id,
    }))
}

pub(super) fn derive_mock_pcrs(seed: u8) -> BTreeMap<u8, [u8; 32]> {
    let mut map = BTreeMap::new();
    for idx in 0..=MAX_PCR_INDEX {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"ibitus-mock-pcr|");
        ctx.update(&[seed, idx]);
        let sum = ctx.finish();
        if let Ok(arr) = sum.as_ref().try_into() {
            map.insert(idx, arr);
        }
    }
    map
}

/// Deterministic in-memory TPM backend gated strictly to unit/integration tests (`test-mocks`).
#[derive(Debug, Clone)]
pub struct MockTpmDevice {
    /// Fixed manufacturer string or simulated error.
    pub manufacturer: Result<String, String>,
    /// Fixed entropy byte returned by `get_random` and used to key mock SRK wrapping.
    pub random_seed: u8,
    ak: Option<Arc<MockAk>>,
    pcr_values: BTreeMap<u8, [u8; 32]>,
}

impl MockTpmDevice {
    /// Returns a healthy mock TPM reporting manufacturer `"SWTP"` with an ECDSA P-256 AK.
    #[must_use]
    pub fn healthy() -> Self {
        let seed = 0x5au8;
        Self {
            manufacturer: Ok("SWTP".to_owned()),
            random_seed: seed,
            ak: generate_mock_ak().ok(),
            pcr_values: derive_mock_pcrs(seed),
        }
    }

    /// Returns a failing mock TPM simulating missing or locked `/dev/tpmrm0`.
    #[must_use]
    pub fn failing(msg: &str) -> Self {
        Self {
            manufacturer: Err(msg.to_owned()),
            random_seed: 0,
            ak: None,
            pcr_values: BTreeMap::new(),
        }
    }

    /// Overrides the simulated manufacturer string returned by `probe_manufacturer`.
    #[must_use]
    pub fn with_manufacturer(mut self, manufacturer: Result<String, String>) -> Self {
        self.manufacturer = manufacturer;
        self
    }

    /// Overrides the simulated SHA-256 digest of PCR `index` (`0..=23`).
    #[must_use]
    pub fn with_pcr_value(mut self, index: u8, value: [u8; 32]) -> Self {
        if index <= MAX_PCR_INDEX {
            self.pcr_values.insert(index, value);
        }
        self
    }

    fn derive_mock_srk(&self) -> Result<LessSafeKey, TpmError> {
        let mfg = self
            .manufacturer
            .as_ref()
            .map_err(|e| TpmError::Io(e.clone()))?;
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"ibitus-mock-tpm-srk|");
        ctx.update(mfg.as_bytes());
        ctx.update(&[self.random_seed]);
        let key_bytes = ctx.finish();
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes.as_ref())
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        Ok(LessSafeKey::new(unbound))
    }
}

impl TpmBackend for MockTpmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        self.manufacturer
            .as_ref()
            .cloned()
            .map_err(|e| TpmError::Io(e.clone()))
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if let Err(err) = &self.manufacturer {
            return Err(TpmError::Io(err.clone()));
        }
        Ok(vec![self.random_seed; usize::from(num_bytes)])
    }

    fn seal_secret(&self, plaintext: &[u8]) -> Result<Vec<u8>, TpmError> {
        let key = self.derive_mock_srk()?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let mut buf = Zeroizing::new(Vec::with_capacity(
            plaintext.len().saturating_add(AES_256_GCM.tag_len()),
        ));
        buf.extend_from_slice(plaintext);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(MOCK_SEALED_MAGIC),
            &mut *buf,
        )
        .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;

        let cap = MOCK_SEALED_MAGIC
            .len()
            .saturating_add(nonce_bytes.len())
            .saturating_add(buf.len());
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(MOCK_SEALED_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn unseal_secret(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        let key = self.derive_mock_srk()?;
        let header_len = MOCK_SEALED_MAGIC.len().saturating_add(12);
        let magic = sealed.get(..MOCK_SEALED_MAGIC.len());
        let nonce_slice = sealed.get(MOCK_SEALED_MAGIC.len()..header_len);
        let ct_slice = sealed.get(header_len..);
        let (Some(magic), Some(nonce_slice), Some(ct_slice)) = (magic, nonce_slice, ct_slice)
        else {
            return Err(TpmError::MalformedResponse(
                "invalid mock TPM sealed blob header".to_owned(),
            ));
        };
        if magic != MOCK_SEALED_MAGIC {
            return Err(TpmError::MalformedResponse(
                "invalid mock TPM sealed blob header".to_owned(),
            ));
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(nonce_slice);
        let mut ciphertext = Zeroizing::new(ct_slice.to_vec());
        let plain_len = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(MOCK_SEALED_MAGIC),
                &mut ciphertext,
            )
            .map_err(|_| TpmError::ResponseCode(0x0000_01DF))?
            .len();
        ciphertext.truncate(plain_len);
        Ok(ciphertext)
    }

    fn generate_quote(&self, nonce: &[u8], pcr_mask: u32) -> Result<AttestationQuote, TpmError> {
        if let Err(err) = &self.manufacturer {
            return Err(TpmError::Io(err.clone()));
        }
        validate_attestation_nonce(nonce)
            .map_err(|e| TpmError::MalformedResponse(e.to_string()))?;
        let indices = pcr_mask_to_indices(pcr_mask)?;
        let ak = self
            .ak
            .as_ref()
            .ok_or_else(|| TpmError::Io("mock AK unavailable".to_owned()))?;

        let mut pcr_values = BTreeMap::new();
        let mut digest_ctx = digest::Context::new(&digest::SHA256);
        for idx in &indices {
            let val = self.pcr_values.get(idx).copied().ok_or_else(|| {
                TpmError::MalformedResponse(format!("missing mock PCR index {idx}"))
            })?;
            digest_ctx.update(&val);
            pcr_values.insert(u32::from(*idx), val.to_vec());
        }
        let pcr_digest: [u8; 32] = digest_ctx
            .finish()
            .as_ref()
            .try_into()
            .map_err(|_| TpmError::MalformedResponse("unexpected SHA-256 length".to_owned()))?;

        let tpms_attest = build_tpms_attest_quote(nonce, &indices, &pcr_digest)?;
        let rng = SystemRandom::new();
        let sig = ak
            .key_pair
            .sign(&rng, &tpms_attest)
            .map_err(|e| TpmError::MalformedResponse(format!("sign mock quote: {e}")))?;

        Ok(AttestationQuote {
            ak_public_der: ak.spki_der.clone(),
            ak_key_id: ak.key_id.clone(),
            tpms_attest,
            signature: sig.as_ref().to_vec(),
            signature_algorithm: ATTESTATION_SIG_ALG.to_owned(),
            pcr_mask,
            pcr_values,
        })
    }
}
