# Day-0, A/B Rollback, LUKS2 Escrow DR & `ResetNode` Runbooks

<!-- SPDX-License-Identifier: Apache-2.0 -->

These operational runbooks cover the full reliability and recovery lifecycle of an IbitusOS `v0.3.0` node: initial Day-0 provisioning and Maintenance Mode bootstrap, cross-version `v0.2.0 <-> v0.3.0` A/B rollbacks with `tecus` schema migrations, offline LUKS2 state unlock via `IBESC1\0` escrow envelopes, and cryptographic decommissioning via `ResetNode`.

For routine day-to-day commands (`context`, `doctor`, `diff`/`apply`, OTA staging, and `sysext`), see [Day-2 Node Operations](./day2-node-operations.md). For expired X.509-SVID re-enrollment, see [Production PKI Bootstrap & Offline-Expired X.509-SVID Recovery](./pki-bootstrap-and-svid-recovery.md).

---

## 1. Day-0 Provisioning & Maintenance Mode Bootstrap

IbitusOS provisions bare-metal and VM nodes with zero interactive shells, zero SSH, and zero private keys baked into the EROFS rootfs. Two supported paths bring a new disk online:

1. **Ed25519-signed Day-0 seed (`day0-seed.json`):** `ipisd` inspects `/boot/efi/EFI/ibitus/day0-seed.json` or SMBIOS Type 11 OEM strings (`MAX_DAY0_SEED_BYTES = 64 KiB`, domain prefix `ibitus-day0-seed-v1\0`, `expires_unix_ms > 0`) against `/usr/lib/ibitus/certs/day0-signers.json`. Once consumed, `ipisd` persists a one-shot replay marker at `/var/lib/ibitus/ipis/day0-consumed.json`.
2. **Unattended NVMe install + isolated Maintenance Mode:** The installer media (`ibitus-install`) partitions GPT, formats LUKS2 v1.1.1 (`AES-256-XTS-plain64`, `PBKDF2-SHA256`), writes immutable Slot A + `dm-verity` rootfs, and leaves `/run/ibitus/maintenance.mode` active so `oquenad` launches in isolated Day-0 Maintenance Mode PQ-TLS 1.3 (`--allow-maintenance-mode`).

### Bootstrap Procedure

```bash
# 1. Pin BOTH the ephemeral Maintenance Mode TLS leaf fingerprint and TPM 2.0 EK URI SAN
#    (urn:ibitus:tpm-ek:sha256:<HEX>) before pushing the initial NodeConfig.
ibctl apply \
  --endpoint https://<NODE_IP>:7443 \
  --maintenance-fingerprint <LEAF_CERT_SHA256_HEX> \
  --tpm-ek-fingerprint <TPM_EK_SHA256_HEX> \
  --file node-config.toml \
  --diff

# 2. After oquenad transitions to mandatory PQ-mTLS, verify all 7 strict prod gates.
ibctl doctor --profile prod

# 3. Confirm Day-0 seed verification and System Cotis supervision.
ibctl node day0-status
ibctl node system-cotes
```

> **Invariants:**
> - `ibctl apply --maintenance-fingerprint ...` refuses `--nodes` fleet fan-out so operators never pin a single node's ephemeral identity across a fleet.
> - `/etc` stays immutable on the read-only rootfs; `/usr/lib/ibitus/system-cotes.toml` (`schema_version = 1`) defines supervised System Cotes and preserves backward compatibility with `v0.2.0` PID 1 during rollback.

---

## 2. Day-2 A/B OTA Rollback & Cross-Version (`v0.2.0 <-> v0.3.0`) Operations

Every `v0.3.0` upgrade preserves persistent `/var/lib/ibitus` across immutable rootfs slots A and B using CRC32C-sealed pre-upgrade snapshots and contiguous `N <-> N + 1` bidirectional migrations in `tecus::MigrationRegistry`.

### Persisted State Schemas & Forward Extensions

| Store Path | Current Schema | Forward Extensions Preserved in `_ibitus_forward_extensions` |
| :--- | :---: | :--- |
| `pisasu/slots.json` | `v2` | `state_snapshot_id`, `rollback_schema_target` |
| `images/registry.json` | `v3` | `policy_revision`, `entry_signatures` (`v2`), `entry_gc_metadata` (`layer_digests`, `last_used_unix_ms` in `v3`) |
| `volumes/<id>.json` | `v2` | `key_slot_id`, `migration_notes` |
| `oquenad/node-config.json` | `v2` | `policy_bundle_revision`, `migration_metadata` |
| `tecus/*.jsonl` WAL | `v1` | Additive metadata fields validated by `tecus::wal_metadata_registry()` |

When rolling back to a `v0.2.0` slot (`rollback_schema_target = 2` for `images/registry.json`, or `1` for earlier slots), `pisasud` verifies the CRC32C snapshot manifest, runs reverse migrations atomically, and stashes newer fields inside `_ibitus_forward_extensions`. Older daemons ignore that wrapper object cleanly, and re-upgrading to `v0.3.0` restores every field losslessly and removes the empty wrapper object.

### `v0.2.0 <-> v0.3.0` Protocol Skew Behavior

- `ibitus.v0` uses additive proto3 evolution (`quatiara#7` / `#9`). `v0.2.0` clients communicating with `oquenad v0.3.0` continue working unchanged because new request fields default to zero/empty and old decoders ignore unknown response tags (`layer_digests`, `unique_size_bytes`, `last_used_unix_ms`, `removed_digests`, `parent_cotis_id`).
- `ibctl v0.3.0` calling new `v0.3.0` RPCs (`GetHardwareInventory`, `GetTopology`, `GetStorageDiskUsage`, `GetCotisStats`, `ListCotisStats`, `ExecCotis`, `AttachCotis`, `StreamCotisLogs`, `PortForwardCotis`) against an `oquenad v0.2.0` node (or `oquenad v0.3.0` backed by `v0.2.0` `pisasud`/`ocad`) returns gRPC `UNIMPLEMENTED` (`code = "unimplemented"`, exit code `1`) with remediation hint: `"this RPC is not yet implemented by the target daemon version"`.

### Manual & Automatic Rollback Verification

```bash
# Check active slot, boot confirmation, and IBTPMv3 (pcr-policy.json) upgrade state
ibctl pisasu status

# Trigger manual rollback non-interactively (prompts on TTY unless --yes is passed)
ibctl pisasu rollback --reason "canary-regression" --yes

# After returning to Slot A (either manually or after 3 failed UEFI boots), verify health
ibctl node health
ibctl storage images
ibctl storage volumes
ibctl doctor --profile prod
```

---

## 3. Disaster Recovery — Offline LUKS2 Unlock via `IBESC1\0` Escrow Envelope

When hardware TPM 2.0 sealing (`PCR 7, 11, 12`) becomes unavailable—for example after motherboard replacement or unrecoverable PCR drift—operators unlock `/var/lib/ibitus` offline using the EC P-256 wrapped recovery key enrolled during commissioning.

### Envelope Structure (`IBESC1\0`)

```text
Offset  Size    Field
0       7       Magic header: "IBESC1\0"
7       65      Ephemeral uncompressed EC P-256 public point (0x04 || X || Y)
72      32      HKDF-SHA256 salt (info = "ibitus-luks-recovery-escrow-v1\0" || ephem || recipient)
104     12      AES-256-GCM nonce/IV
116     N+16    AES-256-GCM ciphertext (32-byte recovery key) + 16-byte authentication tag (AAD = bytes 0..116)
```

### Pre-Incident Escrow Enrollment

```bash
# Export an EC P-256 wrapped recovery key into a mode-0600 file (never printed to TTY)
ibctl storage escrow-key \
  --wrapping-pubkey operator-escrow.pub.pem \
  --out recovery-escrow.bin

# Verify non-secret escrow metadata recorded on the node
ibctl storage status -o json
# Confirm "recovery_key_escrowed": true and archive recovery-escrow.bin offline
# alongside the operator's air-gapped EC P-256 wrapping private key.
```

### Offline Recovery Procedure (TPM / Motherboard Loss)

1. Boot recovery media (or offline workstation) with physical/block access to the encrypted state partition (`<STATE_DEV>`, default GPT label `state`).
2. On the **air-gapped key custody station**, unwrap `recovery-escrow.bin` (`IBESC1\0`) using the operator's EC P-256 wrapping private key (`pisasud::escrow::unwrap_recovery_key_from_escrow`) into a `0600` tmpfs file (`recovery.key`). Confirm its SHA-256 digest matches `key_fingerprint_sha256` recorded in `/var/lib/ibitus/pisasu/recovery-escrow.json`.
3. Test and open **LUKS2 keyslot 1** offline without touching keyslot 0:
   ```bash
   # Verify slot 1 passphrase before unlocking
   cryptsetup open --type luks2 --test-passphrase --key-slot 1 --key-file recovery.key <STATE_DEV>

   # Open the encrypted state partition read-only first to extract backups
   cryptsetup open --type luks2 --readonly --key-slot 1 --key-file recovery.key <STATE_DEV> ibitus-state-dr
   mount -o ro /dev/mapper/ibitus-state-dr /mnt/ibitus-state-dr
   ```
4. Archive `/mnt/ibitus-state-dr/{pisasu,images,volumes,oquenad,tecus,aron}` off-box (preserving `0600` modes and never logging key material), then unmount and close `ibitus-state-dr`.
5. If replacing the TPM/motherboard permanently, boot the replacement hardware, re-seal **keyslot 0** to the new TPM's PCR policy (`7, 11, 12`), enroll a fresh `IBESC1\0` escrow envelope (`ibctl storage escrow-key`), and shred the temporary `recovery.key` file from tmpfs.
6. If the node remained powered off past its X.509-SVID `notAfter`, complete [Production PKI Bootstrap & Offline-Expired X.509-SVID Recovery](./pki-bootstrap-and-svid-recovery.md) before resuming traffic.

---

## 4. Cryptographic Decommissioning & Factory Reset (`ResetNode`)

`ResetNode` performs an audited, irreversible cryptographic wipe of node identity and encrypted state, guarded by Cedar `NodeReset` authorization and an exact confirmation token matching `RESET:<NODE_ID>`.

### Pre-Flight Checklist

- Confirm workload draining and off-box backups (or LUKS2 escrow archive if forensic recovery may be needed).
- Verify target node identity with `ibctl node info` so you never wipe the wrong host.
- Note that `ibctl node reset` (and alias `ibctl reset`) is **excluded** from `--nodes` fleet fan-out.

### Execute Wipe

```bash
# Full cryptographic wipe and automatic reboot back into Day-0 Maintenance Mode
ibctl node reset \
  --confirm-token RESET:<NODE_ID> \
  --wipe-state \
  --clear-tpm-seal \
  --reboot-to-maintenance \
  --reason "hardware-decommission"

# Equivalent top-level alias (explicit false overrides are also supported):
ibctl reset \
  --confirm-token RESET:<NODE_ID> \
  --wipe-state true \
  --clear-tpm-seal true
```

### Wipe Sequence Guarantees

1. **LUKS2 headers & keyslots:** Wipes LUKS2 header/keyslot material on `--luks-device` so ciphertext becomes permanently unrecoverable.
2. **State & identity erasure:** Removes persistent volumes, `oquenad` config/audit data, and Factotum/SVID private signing keys under `--state-dir`.
3. **TPM seal removal:** Deletes `--tpm-sealed-blob` (`/boot/efi/EFI/ibitus/state-luks.sealed`) and clears TPM-sealed state metadata when `--clear-tpm-seal` is `true`.
4. **Maintenance Mode handoff:** When `--reboot-to-maintenance` is set, writes `--maintenance-marker` (`/run/ibitus/maintenance.mode`) and signals PID 1 (`ipisd`) via `/run/ibitus/power.request` so the next boot starts cleanly in isolated Day-0 Maintenance Mode ready for re-commissioning (Section 1).
