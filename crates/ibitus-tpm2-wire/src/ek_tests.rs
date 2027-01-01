// SPDX-License-Identifier: Apache-2.0
//! Unit tests for TCG ECC P-256 EK reading, fingerprint normalization, and raw PCR reading.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use tempfile::tempdir;
use zeroize::Zeroizing;

use crate::{
    TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_CC_CREATE_PRIMARY,
    TPM_CC_FLUSH_CONTEXT, TPM_CC_PCR_READ, TPM_ECC_NIST_P256, TPM_EK_ALG_ECC_P256,
    TPM_EK_SCHEMA_VERSION, TPM_RH_ENDORSEMENT, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TpmWireError,
    TpmWireTransport, UnixSocketTpmTransport, build_create_primary_ek_ecc_p256_cmd,
    compute_ek_ecc_p256_fingerprint, normalize_sha256_fingerprint,
    parse_create_primary_ek_response, parse_pcr_read_values_for_indices, push_pcr_selection_list,
    read_pcr_values, read_tpm2_ek_fingerprint, read_u32_be, send_tpm2_startup_clear, write_cmd_len,
};

struct MockEkTpm {
    commands: Vec<u32>,
    ek_x: [u8; 32],
    ek_y: [u8; 32],
    curve: u16,
    pcr_7: [u8; 32],
    pcr_12: [u8; 32],
    fail_create_primary: bool,
}

impl MockEkTpm {
    fn new_random() -> Self {
        let rng = SystemRandom::new();
        let mut ek_x = [0u8; 32];
        let mut ek_y = [0u8; 32];
        let mut pcr_7 = [0u8; 32];
        let mut pcr_12 = [0u8; 32];
        let _ = rng.fill(&mut ek_x);
        let _ = rng.fill(&mut ek_y);
        let _ = rng.fill(&mut pcr_7);
        let _ = rng.fill(&mut pcr_12);
        Self {
            commands: Vec::new(),
            ek_x,
            ek_y,
            curve: TPM_ECC_NIST_P256,
            pcr_7,
            pcr_12,
            fail_create_primary: false,
        }
    }

    fn build_ek_reply(&self) -> Zeroizing<Vec<u8>> {
        let mut public = Vec::with_capacity(128);
        public.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        public.extend_from_slice(&0x0003_00B2u32.to_be_bytes());
        public.extend_from_slice(&0u16.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
        public.extend_from_slice(&128u16.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        public.extend_from_slice(&self.curve.to_be_bytes());
        public.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        public.extend_from_slice(&32u16.to_be_bytes());
        public.extend_from_slice(&self.ek_x);
        public.extend_from_slice(&32u16.to_be_bytes());
        public.extend_from_slice(&self.ek_y);

        let mut params = Vec::with_capacity(2 + public.len());
        params.extend_from_slice(&u16::try_from(public.len()).unwrap_or(0).to_be_bytes());
        params.extend_from_slice(&public);

        let mut resp = Vec::with_capacity(24 + params.len());
        resp.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&0x8000_0001u32.to_be_bytes());
        resp.extend_from_slice(&u32::try_from(params.len()).unwrap_or(0).to_be_bytes());
        resp.extend_from_slice(&params);
        let _ = write_cmd_len(&mut resp);
        Zeroizing::new(resp)
    }

    fn build_pcr_read_reply(&self) -> Zeroizing<Vec<u8>> {
        let mut resp = Vec::with_capacity(128);
        resp.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&1u32.to_be_bytes()); // pcrUpdateCounter
        let _ = push_pcr_selection_list(&mut resp, &[7, 12]);
        resp.extend_from_slice(&2u32.to_be_bytes());
        resp.extend_from_slice(&32u16.to_be_bytes());
        resp.extend_from_slice(&self.pcr_7);
        resp.extend_from_slice(&32u16.to_be_bytes());
        resp.extend_from_slice(&self.pcr_12);
        let _ = write_cmd_len(&mut resp);
        Zeroizing::new(resp)
    }
}

impl TpmWireTransport for MockEkTpm {
    fn transact(&mut self, cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>, TpmWireError> {
        let cc = read_u32_be(cmd, 6, "mock cc")?;
        self.commands.push(cc);
        match cc {
            TPM_CC_CREATE_PRIMARY => {
                let hierarchy = read_u32_be(cmd, 10, "hierarchy")?;
                if hierarchy != TPM_RH_ENDORSEMENT {
                    return Err(TpmWireError::InvalidInput(
                        "expected endorsement".to_owned(),
                    ));
                }
                if self.fail_create_primary {
                    let mut err = Vec::with_capacity(10);
                    err.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                    err.extend_from_slice(&10u32.to_be_bytes());
                    err.extend_from_slice(&0x0000_0123u32.to_be_bytes());
                    return Ok(Zeroizing::new(err));
                }
                Ok(self.build_ek_reply())
            }
            TPM_CC_FLUSH_CONTEXT => {
                let mut ok = Vec::with_capacity(10);
                ok.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                ok.extend_from_slice(&10u32.to_be_bytes());
                ok.extend_from_slice(&0u32.to_be_bytes());
                Ok(Zeroizing::new(ok))
            }
            TPM_CC_PCR_READ => Ok(self.build_pcr_read_reply()),
            other => Err(TpmWireError::InvalidInput(format!(
                "unexpected cc 0x{other:x}"
            ))),
        }
    }
}

#[test]
fn ek_command_uses_endorsement_hierarchy_and_reads_fingerprint_with_flush() {
    let cmd = build_create_primary_ek_ecc_p256_cmd();
    assert_eq!(read_u32_be(&cmd, 6, "cc").unwrap(), TPM_CC_CREATE_PRIMARY);
    assert_eq!(
        read_u32_be(&cmd, 10, "hierarchy").unwrap(),
        TPM_RH_ENDORSEMENT
    );
    assert_eq!(read_u32_be(&cmd, 2, "len").unwrap() as usize, cmd.len());

    let mut mock = MockEkTpm::new_random();
    let ek = read_tpm2_ek_fingerprint(&mut mock).unwrap();
    assert_eq!(ek.schema_version, TPM_EK_SCHEMA_VERSION);
    assert_eq!(ek.algorithm, TPM_EK_ALG_ECC_P256);
    assert_eq!(
        ek.fingerprint_sha256,
        compute_ek_ecc_p256_fingerprint(&mock.ek_x, &mock.ek_y)
    );
    assert_eq!(ek.fingerprint_sha256.len(), 64);
    assert_eq!(ek.tpm_name_hex.len(), 68);
    assert!(ek.tpm_name_hex.starts_with("000b"));
    assert_eq!(
        mock.commands,
        vec![TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT]
    );

    let (handle, parsed) = parse_create_primary_ek_response(&mock.build_ek_reply()).unwrap();
    assert_eq!(handle, 0x8000_0001);
    assert_eq!(parsed, ek);
}

#[test]
fn ek_reader_rejects_tpm_error_and_wrong_curve_still_flushing_handle() {
    let mut mock_err = MockEkTpm::new_random();
    mock_err.fail_create_primary = true;
    let err = read_tpm2_ek_fingerprint(&mut mock_err).unwrap_err();
    assert!(matches!(err, TpmWireError::ResponseCode(0x0000_0123)));
    assert_eq!(mock_err.commands, vec![TPM_CC_CREATE_PRIMARY]);

    let mut mock_curve = MockEkTpm::new_random();
    mock_curve.curve = 0x0004; // P-384 instead of P-256
    assert!(read_tpm2_ek_fingerprint(&mut mock_curve).is_err());
    assert_eq!(
        mock_curve.commands,
        vec![TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT]
    );
}

#[test]
fn normalize_sha256_fingerprint_validates_format() {
    let raw = "AB".repeat(32);
    let expected = "ab".repeat(32);
    assert_eq!(normalize_sha256_fingerprint(&raw).unwrap(), expected);
    assert_eq!(
        normalize_sha256_fingerprint(&format!("SHA256:{raw}")).unwrap(),
        expected
    );
    assert_eq!(
        normalize_sha256_fingerprint(&format!("  sha256:{expected}  ")).unwrap(),
        expected
    );
    assert!(normalize_sha256_fingerprint("sha512:abc").is_err());
    assert!(normalize_sha256_fingerprint("abcd").is_err());
    assert!(normalize_sha256_fingerprint(&"zz".repeat(32)).is_err());
}

#[test]
fn read_pcr_values_returns_sorted_pairs_and_rejects_empty_or_mismatch() {
    let mut mock = MockEkTpm::new_random();
    let vals = read_pcr_values(&mut mock, &[12, 7, 7]).unwrap();
    assert_eq!(vals, vec![(7, mock.pcr_7), (12, mock.pcr_12)]);
    assert_eq!(mock.commands, vec![TPM_CC_PCR_READ]);

    assert!(read_pcr_values(&mut mock, &[]).is_err());
    let reply = mock.build_pcr_read_reply();
    assert!(parse_pcr_read_values_for_indices(&reply, &[7, 11]).is_err());
}

struct SwtpmGuard {
    child: Child,
}

impl Drop for SwtpmGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn live_swtpm_reads_deterministic_ek_fingerprint() {
    if !Path::new("/usr/bin/swtpm").exists() {
        return;
    }
    let dir = tempdir().unwrap();
    let data_sock = dir.path().join("tpm-data.sock");
    let ctrl_sock = dir.path().join("tpm-ctrl.sock");
    let child = Command::new("/usr/bin/swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", dir.path().display()),
            "--server",
            &format!("type=unixio,path={}", data_sock.display()),
            "--ctrl",
            &format!("type=unixio,path={}", ctrl_sock.display()),
            "--flags",
            "not-need-init,startup-clear",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = SwtpmGuard { child };
    for _ in 0..100 {
        if data_sock.exists() && ctrl_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = Command::new("swtpm_ioctl")
        .args(["--unix", &ctrl_sock.display().to_string(), "-i"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let mut transport = UnixSocketTpmTransport::connect(&data_sock).unwrap();
    send_tpm2_startup_clear(&mut transport).unwrap();
    let ek1 = read_tpm2_ek_fingerprint(&mut transport).unwrap();
    let ek2 = read_tpm2_ek_fingerprint(&mut transport).unwrap();
    assert_eq!(ek1, ek2);
    assert_eq!(ek1.fingerprint_sha256.len(), 64);
    assert_eq!(ek1.tpm_name_hex.len(), 68);
}
