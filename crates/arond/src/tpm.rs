// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust TPM 2.0 CRB client operating directly against `/dev/tpmrm0` (ADR-0004).

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::PathBuf;

use thiserror::Error;

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
const TPM_CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
const TPM_PT_MANUFACTURER: u32 = 0x0000_0105;

/// Errors returned while talking to a TPM 2.0 device node or decoding CRB responses.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TpmError {
    /// Device node missing or I/O failed.
    #[error("TPM resource manager I/O error: {0}")]
    Io(String),
    /// Malformed or truncated TPM response buffer.
    #[error("malformed TPM response: {0}")]
    MalformedResponse(String),
    /// TPM returned non-zero response code (`TPM_RC`).
    #[error("TPM returned failure code 0x{0:08x}")]
    ResponseCode(u32),
}

/// Abstract TPM 2.0 device interface enabling mockable unit tests.
pub trait TpmBackend: Send + Sync {
    /// Probes `TPM2_GetCapability(TPM_PT_MANUFACTURER)` to prove live resource-manager access.
    fn probe_manufacturer(&self) -> Result<String, TpmError>;

    /// Requests `num_bytes` hardware random bytes from `TPM2_GetRandom`.
    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError>;
}

/// Live Linux `/dev/tpmrm0` resource-manager backend (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct LinuxTpmrmDevice {
    /// Device node path (typically `/dev/tpmrm0`).
    pub path: PathBuf,
}

impl LinuxTpmrmDevice {
    /// Constructs a live TPM backend pointing to `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn transact(&self, cmd: &[u8]) -> Result<Vec<u8>, TpmError> {
        let mut dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| TpmError::Io(format!("open {}: {e}", self.path.display())))?;
        dev.write_all(cmd)
            .map_err(|e| TpmError::Io(format!("write {}: {e}", self.path.display())))?;
        let mut buf = vec![0u8; 4096];
        let n = dev
            .read(&mut buf)
            .map_err(|e| TpmError::Io(format!("read {}: {e}", self.path.display())))?;
        buf.truncate(n);
        Ok(buf)
    }
}

impl TpmBackend for LinuxTpmrmDevice {
    fn probe_manufacturer(&self) -> Result<String, TpmError> {
        let cmd = build_get_capability_cmd();
        let resp = self.transact(&cmd)?;
        parse_get_capability_manufacturer(&resp)
    }

    fn get_random(&self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        let cmd = build_get_random_cmd(num_bytes);
        let resp = self.transact(&cmd)?;
        parse_get_random_response(&resp)
    }
}

/// Deterministic in-memory TPM backend for offline unit tests and CI.
#[derive(Debug, Clone)]
pub struct MockTpmDevice {
    /// Fixed manufacturer string or simulated error.
    pub manufacturer: Result<String, String>,
    /// Fixed entropy bytes returned by `get_random`.
    pub random_seed: u8,
}

impl MockTpmDevice {
    /// Returns a healthy mock TPM reporting manufacturer `"SWTP"`.
    #[must_use]
    pub fn healthy() -> Self {
        Self {
            manufacturer: Ok("SWTP".to_owned()),
            random_seed: 0x5a,
        }
    }

    /// Returns a failing mock TPM simulating missing or locked `/dev/tpmrm0`.
    #[must_use]
    pub fn failing(msg: &str) -> Self {
        Self {
            manufacturer: Err(msg.to_owned()),
            random_seed: 0,
        }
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
}

/// Encodes a `TPM2_GetCapability` CRB command querying `TPM_PT_MANUFACTURER`.
#[must_use]
pub fn build_get_capability_cmd() -> [u8; 22] {
    let mut cmd = [0u8; 22];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&22u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_GET_CAPABILITY.to_be_bytes());
    cmd[10..14].copy_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    cmd[14..18].copy_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
    cmd[18..22].copy_from_slice(&1u32.to_be_bytes());
    cmd
}

/// Encodes a `TPM2_GetRandom` CRB command requesting `num_bytes`.
#[must_use]
pub fn build_get_random_cmd(num_bytes: u16) -> [u8; 12] {
    let mut cmd = [0u8; 12];
    cmd[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd[2..6].copy_from_slice(&12u32.to_be_bytes());
    cmd[6..10].copy_from_slice(&TPM_CC_GET_RANDOM.to_be_bytes());
    cmd[10..12].copy_from_slice(&num_bytes.to_be_bytes());
    cmd
}

/// Parses a `TPM2_GetCapability(TPM_PT_MANUFACTURER)` response and returns the 4-char vendor tag.
pub fn parse_get_capability_manufacturer(resp: &[u8]) -> Result<String, TpmError> {
    if resp.len() < 10 {
        return Err(TpmError::MalformedResponse(
            "response shorter than 10-byte header".to_owned(),
        ));
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(TpmError::ResponseCode(rc));
    }
    // 10-byte header + 1 moreData + 4 cap + 4 count + 4 prop + 4 value = 27 bytes
    if resp.len() < 27 {
        return Err(TpmError::MalformedResponse(
            "capability response truncated".to_owned(),
        ));
    }
    let count = u32::from_be_bytes([resp[15], resp[16], resp[17], resp[18]]);
    if count == 0 {
        return Err(TpmError::MalformedResponse(
            "empty capability property list".to_owned(),
        ));
    }
    let val_bytes = &resp[23..27];
    if val_bytes.iter().all(|b| b.is_ascii_graphic()) {
        Ok(String::from_utf8_lossy(val_bytes).into_owned())
    } else {
        let raw = u32::from_be_bytes([val_bytes[0], val_bytes[1], val_bytes[2], val_bytes[3]]);
        Ok(format!("0x{raw:08x}"))
    }
}

/// Parses a `TPM2_GetRandom` response packet and extracts returned entropy bytes.
pub fn parse_get_random_response(resp: &[u8]) -> Result<Vec<u8>, TpmError> {
    if resp.len() < 12 {
        return Err(TpmError::MalformedResponse(
            "GetRandom response shorter than 12 bytes".to_owned(),
        ));
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(TpmError::ResponseCode(rc));
    }
    let len = usize::from(u16::from_be_bytes([resp[10], resp[11]]));
    if resp.len() < 12 + len {
        return Err(TpmError::MalformedResponse(
            "GetRandom payload truncated".to_owned(),
        ));
    }
    Ok(resp[12..12 + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_parses_tpm_capability_and_random_frames() {
        let cap = build_get_capability_cmd();
        assert_eq!(cap.len(), 22);
        assert_eq!(&cap[0..2], &0x8001u16.to_be_bytes());
        assert_eq!(&cap[6..10], &TPM_CC_GET_CAPABILITY.to_be_bytes());

        let mut resp = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        resp.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        resp.extend_from_slice(&1u32.to_be_bytes());
        resp.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        resp.extend_from_slice(b"SWTP");
        assert_eq!(parse_get_capability_manufacturer(&resp).unwrap(), "SWTP");

        // Error response code triggers ResponseCode error.
        let mut err_resp = resp.clone();
        err_resp[9] = 0x1e;
        assert_eq!(
            parse_get_capability_manufacturer(&err_resp),
            Err(TpmError::ResponseCode(0x1e))
        );
        assert_eq!(
            parse_get_capability_manufacturer(&[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0x1e]),
            Err(TpmError::ResponseCode(0x1e))
        );
        assert!(matches!(
            parse_get_capability_manufacturer(&[0u8; 4]),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut trunc_cap = resp[..26].to_vec();
        trunc_cap[5] = 26;
        assert!(matches!(
            parse_get_capability_manufacturer(&trunc_cap),
            Err(TpmError::MalformedResponse(_))
        ));
        let mut padded_cap = resp.clone();
        padded_cap.push(0);
        assert_eq!(
            parse_get_capability_manufacturer(&padded_cap).unwrap(),
            "SWTP"
        );

        let rng_cmd = build_get_random_cmd(8);
        assert_eq!(&rng_cmd[6..10], &TPM_CC_GET_RANDOM.to_be_bytes());
        let mut rng_resp = vec![0x80, 0x01, 0, 0, 0, 16, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4];
        assert_eq!(
            parse_get_random_response(&rng_resp).unwrap(),
            vec![1, 2, 3, 4]
        );
        assert!(
            parse_get_random_response(&[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            parse_get_random_response(&[0u8; 10]),
            Err(TpmError::MalformedResponse(_))
        ));
        rng_resp.pop();
        assert!(matches!(
            parse_get_random_response(&rng_resp),
            Err(TpmError::MalformedResponse(_))
        ));
    }

    #[test]
    fn mock_tpm_and_missing_device_behave_cleanly() {
        let ok = MockTpmDevice::healthy();
        assert_eq!(ok.probe_manufacturer().unwrap(), "SWTP");
        assert_eq!(ok.get_random(16).unwrap().len(), 16);

        let fail = MockTpmDevice::failing("no tpm");
        assert!(fail.probe_manufacturer().is_err());
        assert!(fail.get_random(4).is_err());

        let missing = LinuxTpmrmDevice::new("/dev/does-not-exist-tpmrm0");
        assert!(matches!(missing.probe_manufacturer(), Err(TpmError::Io(_))));
        assert!(matches!(missing.get_random(4), Err(TpmError::Io(_))));

        // Exercise zero property count & non-ASCII raw manufacturer tag branches.
        let mut zero_count = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        zero_count.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        zero_count.extend_from_slice(&0u32.to_be_bytes());
        zero_count.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        zero_count.extend_from_slice(&[0u8; 4]);
        assert!(matches!(
            parse_get_capability_manufacturer(&zero_count),
            Err(TpmError::MalformedResponse(_))
        ));

        let mut raw_vendor = vec![0x80, 0x01, 0, 0, 0, 27, 0, 0, 0, 0, 0];
        raw_vendor.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
        raw_vendor.extend_from_slice(&1u32.to_be_bytes());
        raw_vendor.extend_from_slice(&TPM_PT_MANUFACTURER.to_be_bytes());
        raw_vendor.extend_from_slice(&[0x00, 0x10, 0x20, 0x30]);
        assert_eq!(
            parse_get_capability_manufacturer(&raw_vendor).unwrap(),
            "0x00102030"
        );
    }
}
