// SPDX-License-Identifier: Apache-2.0
//! Detached-verity `sysext` lifecycle persistence and mount/unmount orchestration.

use super::*;

impl PisasuState {
    /// Lists persisted `sysext` entries from `<state_dir>/pisasu/sysexts.json`.
    pub fn list_sysexts(&self) -> Result<Vec<crate::sysext::SysextEntry>, StateError> {
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        Ok(read_bounded_json::<Vec<crate::sysext::SysextEntry>>(
            &self.state_dir.join("pisasu/sysexts.json"),
        )
        .unwrap_or_default())
    }

    /// Confines, verifies, seals, mounts, and persists a signed immutable EROFS `sysext` extension.
    pub fn mount_sysext_verified(
        &self,
        name: &str,
        image_path: &Path,
        expected_verity_root_hash: &str,
        signature: &[u8],
    ) -> Result<crate::sysext::SysextEntry, StateError> {
        validate_identifier(name)?;
        // Lock order: sysext_name_lock -> storage_lock (prevents concurrent mount/unmount races).
        let name_lock = self.lock_sysext_name(name)?;
        let _name_guard = name_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        {
            let _guard = self
                .storage_lock
                .lock()
                .map_err(|e| StateError::Io(e.to_string()))?;
            let list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if list.iter().any(|e| e.name == name && e.mounted) {
                return Err(StateError::AlreadyExists(format!(
                    "sysext '{name}' is already mounted"
                )));
            }
        }

        let staged_dir = self.state_dir.join("pisasu/sysexts-verified");
        let verified =
            crate::sysext::verify_and_seal_sysext_artifact(&crate::sysext::SysextVerifyRequest {
                name,
                image_path,
                allowed_root: &self.sysext_allowed_root,
                staged_dir: &staged_dir,
                expected_verity_root_hash,
                signature,
                anchors: &self.sysext_anchors,
            })?;
        let mount_path = crate::sysext::sysext_mount_path(&self.state_dir, name);
        if let Err(err) = self.sysext_mounter.mount_erofs_ro(
            name,
            &verified.staged_image_path,
            expected_verity_root_hash,
            &mount_path,
        ) {
            if let Some(ref vp) = verified.staged_verity_path {
                let _ = fs::remove_file(vp);
            }
            let _ = fs::remove_file(&verified.staged_image_path);
            return Err(err);
        }

        let entry = crate::sysext::SysextEntry {
            name: name.to_owned(),
            version: "v1".to_owned(),
            verity_root_hash: expected_verity_root_hash.to_ascii_lowercase(),
            image_path: image_path.display().to_string(),
            staged_image_path: verified.staged_image_path.display().to_string(),
            staged_verity_path: verified
                .staged_verity_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            mount_path: mount_path.display().to_string(),
            verified: true,
            mounted: true,
        };
        let persist_res = (|| -> Result<(), StateError> {
            let _guard = self
                .storage_lock
                .lock()
                .map_err(|e| StateError::Io(e.to_string()))?;
            let mut list =
                read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
            if list.iter().any(|e| e.name == name && e.mounted) {
                return Err(StateError::AlreadyExists(format!(
                    "sysext '{name}' is already mounted"
                )));
            }
            if let Some(existing) = list.iter_mut().find(|e| e.name == name) {
                *existing = entry.clone();
            } else {
                list.push(entry.clone());
            }
            atomic_write_json(&reg_path, &list)
        })();
        if let Err(err) = persist_res {
            let _ = self.sysext_mounter.unmount(name, &mount_path);
            if let Some(ref vp) = verified.staged_verity_path {
                let _ = fs::remove_file(vp);
            }
            let _ = fs::remove_file(&verified.staged_image_path);
            return Err(err);
        }
        Ok(entry)
    }

    /// Unmounts a previously mounted `sysext` extension using the canonical recomputed mountpoint
    /// and cleans up its sealed staging copy.
    pub fn unmount_sysext_entry(&self, name: &str) -> Result<bool, StateError> {
        validate_identifier(name)?;
        // Lock order: sysext_name_lock -> storage_lock.
        let name_lock = self.lock_sysext_name(name)?;
        let _name_guard = name_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let _guard = self
            .storage_lock
            .lock()
            .map_err(|e| StateError::Io(e.to_string()))?;
        let reg_path = self.state_dir.join("pisasu/sysexts.json");
        let mut list =
            read_bounded_json::<Vec<crate::sysext::SysextEntry>>(&reg_path).unwrap_or_default();
        let Some(entry) = list.iter_mut().find(|e| e.name == name) else {
            return Err(StateError::NotFound(name.to_owned()));
        };
        if entry.mounted {
            let canonical_mount = crate::sysext::sysext_mount_path(&self.state_dir, name);
            self.sysext_mounter.unmount(name, &canonical_mount)?;
            entry.mounted = false;
        }
        if !entry.staged_verity_path.is_empty() {
            let _ = fs::remove_file(&entry.staged_verity_path);
            entry.staged_verity_path.clear();
        }
        if !entry.staged_image_path.is_empty() {
            let fallback_verity = format!("{}.verity", entry.staged_image_path);
            let _ = fs::remove_file(&fallback_verity);
            let _ = fs::remove_file(&entry.staged_image_path);
            entry.staged_image_path.clear();
        }
        atomic_write_json(&reg_path, &list)?;
        Ok(true)
    }
}
