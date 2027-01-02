# Lifecycle, Cryptographic Trust Chain & Operations Model

<!-- SPDX-License-Identifier: Apache-2.0 -->

This guide ties together six cross-cutting concepts that span all four IbitusOS repositories (`quatiara`, `ibitus-os`, `monangar`, and `boasaba`): who signs and verifies each artifact, where state lives (and how to recover it), how a node moves from Day-0 to decommissioning, how networking works across tiers, when to use `sysext`, and how API versioning and continuous docs publishing behave.

> **Implementation honesty (`v0.3.0` verified on `main`, pre-tag):** Controls marked **`v0.2.0`** or **`v0.3.0` (pre-tag)** are verified in code and live QEMU/KVM suites (`10/10` E2Es + Release ISO Boot 1/2). Items labeled **Planned (`v0.4.0+` / `v1.0.0`)** link directly to [Phased Engineering Roadmap](./roadmap.md).

---

## 1. End-to-End Cryptographic Trust Chain ("Who Signs What?")

Instead of one monolithic root key, IbitusOS separates signing authority by layer so compromising a single workload or extension key cannot bypass firmware, kernel, or control-plane policy checks.

| Layer / Artifact | Signature or Integrity Mechanism | Trust Anchor | Verifier | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`systemd-boot` & Slot A/B UKIs** | PE/COFF Authenticode (`sbsign` / `sbverify`) | UEFI Secure Boot `db` certificate | OVMF / platform UEFI firmware | `v0.2.0` |
| **Immutable rootfs (`root-a`/`root-b`) & detached `sysext`** | SHA-256 `dm-verity` Merkle tree (`restart_on_corruption`) | Root hash pinned in signed UKI `.cmdline` (or signed `sysext` manifest) | Linux kernel `dm-mod.create` / `pisasud` | `v0.2.0` |
| **OCI v2 workload images** | Sigstore Cosign keyless (Fulcio CA + Rekor SET) or pinned static pubkey | `--fulcio-ca-bundle` + `--rekor-pubkey` (or `--cosign-pubkey`) | `pisasud::oci` (`PullImage`) | `v0.2.0` |
| **Day-0 seed (`day0-seed.json`)** | Ed25519 envelope (`SMBIOS_OEM`, `EFI_COMPANION`, `NOCLOUD_VERIFIED`) | `ipisd --day0-anchors` | `ipisd` early boot | `v0.2.0` |
| **System extensions (`sysext`)** | Ed25519 canonical `ibitus-sysext-v1` signature | `pisasud --sysext-trust-anchors` | `pisasud::sysext` + `monangar/scripts/build-sysext.sh` | `v0.2.0` |
| **LUKS2 A/B auto-unlock (`IBTPMv3`)** | `TPM2_PolicyAuthorize` over ECDH-salted AES-128-CFB session (`pcr-policy.json`, RFC 6979) | PCR policy EC P-256 signing key | `ipisd` + `ibitus-tpm2-wire` | `v0.3.0` (pre-tag) |
| **Dynamic Cedar policy & break-glass** | Ed25519 `SignedPolicyBundle` & M-of-N `BreakGlassOverride` (`quorum >= 2`) | `oquenad --policy-trust-anchors` & `--break-glass-trust-anchors` | `oquenad` + `maiand` (`policy-bundle.json`) | `v0.2.0` / `v0.3.0` |
| **Release artifacts (2 planes)** | Plane 1 keyed `COSIGN_KEY`; Plane 2 keyless Sigstore OIDC + SLSA `gh attestation verify` | Institutional `UEFI`/`PCR` keys (`--require-release-keys`) + GitHub OIDC | `package-release.sh` / operators | `v0.3.0` (pre-tag) |
| **Trusted Tier 1 workload admission** | Ed25519 `CotisSpec.trust_attestation` v2 (`TRUST_ATTESTATION_DOMAIN_V2`) | `ocad --trust-attestation-anchors` | `boasaba::cri` + `ocad` | `v0.2.0` |
| **Kernel modules (`.ko` / `.ko.zst`)** | CMS / PKCS#7 signature | `--kernel-cert` at pack time + kernel module sig check | `monangar/scripts/build-sysext.sh` + Linux kernel | `v0.2.0` |
| **Control-plane RPCs & local IPC** | PQ-TLS 1.3 mTLS (`X25519MLKEM768` / `SECP256R1MLKEM768`) + single `spiffe://` SAN; `SO_PEERCRED` on UDS | SPIFFE CA bundle (`ca.pem`) + kernel peer UID/cgroup | `oquenad` + `ibitus-cotis-rt` (`arond` Factotum custody) | `v0.2.0` |

---

## 2. Storage, Ephemerality & Disaster Recovery (DR)

IbitusOS divides the node filesystem into three strict durability classes so configuration drift cannot leak into OS binaries and crashes cannot wedge updates:

| Path / Partition | Filesystem & Mode | Survives Reboot? | Survives A/B Upgrade? | What Lives Here |
| :--- | :--- | :--- | :--- | :--- |
| **`/run`** | `tmpfs` (RAM) | No | No | Runtime socket nodes (`/run/ibitus/*.sock`), rotating audit log (`/run/ibitus/audit-events.jsonl`), `/run/ibitus/power.request` |
| **`/` incl. `/etc` (`p2 root-a`, `p4 root-b`)** | `zstd` EROFS + `dm-verity` (`RO`) | Yes (immutable) | Replaced per slot | Kernel-verified OS binaries, immutable `/etc`, `/usr/lib/ibitus/system-cotes.toml`, `ntpd-rs`, hardened `storage-utils` (zero private keys, zero `ibitus-cotis-probe` in prod) |
| **`/var/lib/ibitus` (`p6 state`)** | `ext4` or TPM2-sealed **LUKS2** (`NOSUID|NODEV`) | Yes | Yes | `tecus` CRC32C WAL logs, `pisasu/slots.json`, `StateSnapshotManifest`, Factotum `jwt-signer.sealed`, volumes, WireGuard peers, OCI records, `pstore` archives |

*(Note: `--allow-ephemeral-state` exists strictly for lab/VM harnesses and mounts `tmpfs` at `/var/lib/ibitus`.)*

### Upgrade & Rollback State Safety (`tecus::migration`)

Before destructive A/B upgrades, `tecus` writes a CRC32C-verified `StateSnapshotManifest`. Adjacent bidirectional `SchemaMigrationStep` handlers (`N <-> N + 1`) preserve unknown forward-version keys under `_ibitus_forward_extensions`, preventing data loss if `systemd-boot` triggers a 3-fail fallback from Slot B back to Slot A.

### Recovering Encrypted State After TPM or Motherboard Replacement

1. During healthy provisioning, export an EC P-256 wrapped offline recovery key (`IBESC1\0`) with `ibctl storage escrow-key --wrapping-pubkey <PEM> --out <FILE>` and store it in offline secret custody (never on the node).
2. If the TPM 2.0 chip is cleared or the motherboard is replaced, `ipisd --require-luks2` fails closed at boot because the TPM SRK can no longer unseal keyslot 0.
3. Unwrap the `IBESC1\0` envelope offline using the corresponding operator EC P-256 private key to recover the LUKS2 recovery passphrase for keyslot 1, unlock `p6 state` from recovery/maintenance media, back up persistent volumes, and re-enroll a fresh TPM-sealed slot. *(Day-0 Maintenance Mode with TPM-EK-attested TLS and unattended bare-metal ISO/UKI/iPXE installation are verified on `main` for `v0.3.0`, `monangar#12`.)*

---

## 3. Node Lifecycle: Day-0 Bootstrap to Decommissioning

1. **Day-0 Bootstrap (`v0.3.0` pre-tag):** Unattended `ibitus-installer.{iso,efi,ipxe}` partitions blank NVMe into 6-partition GPT A/B with `IBTPMv3` LUKS2, and `ipisd` enters TPM-EK-attested **Day-0 Maintenance Mode** (or verifies an Ed25519-signed seed via `SMBIOS_OEM`, `EFI_COMPANION`, or `NOCLOUD_VERIFIED`). Check live status via `ibctl node day0-status`.
2. **Time & Identity Readiness (`v0.3.0` pre-tag):** Static `musl` `ntp-daemon` (`ntpd-rs v1.9.0`, 7th System Cotis) syncs wall-clock via NTS while `arond` polls `ntp-ctl` to lift its fail-closed `adjtimex(2)` gate (`--require-nts`) before minting JWT-SVIDs or renewing X.509-SVIDs (with offline-expired SVID re-enrollment via UDS or PQ-TLS 1.3 + TPM-AK `TPM2_Quote`).
3. **Zero-Downtime Certificate & Anchor Rotation (`v0.2.0`):**
   - **Leaf X.509-SVIDs:** `arond` polls `--acme-endpoint` at 1/3 lifetime, verifies the new CA chain atomically with rollback on failure, and `oquenad` reloads server certs cleanly on `SIGHUP` (verified across `100` consecutive rotations with `0` dropped handshakes).
   - **Policy & break-glass anchors:** Stage new Ed25519 verifying keys in overlapping bundles before retiring old `key_id` values so operators never lock themselves out. Always keep at least two distinct break-glass approver keys active.
   - **Dual-SPIRE HA (Planned `v0.4.0`):** Client-side fusion of `a.pem` and `b.pem` eliminates single-CA failover outages.
4. **Cryptographic Decommissioning (`v0.2.0`):** Run `ibctl node reset --confirm-token RESET:<NODE_ID> --wipe-state true --clear-tpm-seal true` (guarded by Cedar `NodeReset`) to wipe LUKS2 headers/keyslots, shred Factotum signer keys, remove TPM-sealed blobs, and optionally pass `--reboot-to-maintenance`.

---

## 4. Networking & Per-Cotis Isolation Model

- **Early Network Bring-Up (Before `NodeConfig`):** `pisand` speaks `NETLINK_ROUTE`, DHCPv4, RFC 4861 IPv6 SLAAC, and DNS directly inside Rust without shelling out to `ip` or `dhclient`. Declarative `NodeConfig` (`ibctl apply --file ...`) then reconciles static routes, VLANs, MTU, and WireGuard peers atomically.
- **WireGuard & SPIFFE Trust Domains:** WireGuard Generic Netlink encrypts node-to-node transport, while SPIFFE X.509-SVIDs authenticate identities at the application/RPC layer (`oquenad`). Transport reachability alone never grants Cedar permissions.
- **Workload Networking (`v0.3.0` pre-tag) vs. Planned (`v0.4.0`):**
  - **Verified on `main` (`v0.3.0` pre-tag):** Tier 1 workloads enter a private network namespace (`CLONE_NEWNET`, shared across children in **Nested Cotes**); `pisand` manages datacenter **LACP `802.3ad` bonding, VLAN trunking, bridges, and VRF** with netlink rollback; kernel `6.12.121` enables `/sys/fs/bpf` and CNI/kubelet runtime mounts for Cilium/CSI.
  - **Planned `v0.4.0`:** `raicus` (`aya` eBPF `sockmap`/`connect*`) and `asoium` transparent per-node L4 TLS 1.3 mTLS proxy (`ibitus-os#24`).
- **Choosing `ibctl --nodes` vs. `boasaba`:** Use `ibctl --nodes a,b,c` for direct human/operator Day-2 commands across a small fleet of sovereign nodes (no cluster scheduler required). Use `boasaba` when integrating an external cluster orchestrator (Kubernetes CRI / Nomad) so scheduler schemas never enter `quatiara` or `ibitus-os`.

---

## 5. Immutable Extensibility (`sysext`) & Kernel Modules

Because `/` is a read-only `dm-verity`-protected EROFS image, you cannot install packages at runtime. **`sysext`** solves the narrow case where a host needs extra read-only binaries, firmware, or signed kernel modules (for example, vendor NIC drivers or specialized Debug Cotis tools) without rebuilding the base OS slot:

1. Build the extension deterministically with `monangar/scripts/build-sysext.sh`. Pre-pack audits reject shells, SUID/SGID files, private keys, executable firmware, escaping symlinks, and unsigned `.ko`/`.ko.zst` modules (every kernel module must carry a valid CMS signature verified against `--kernel-cert`).
2. Distribute the `.erofs`, detached `.verity` v1 Merkle tree, manifest, and Ed25519 `ibitus-sysext-v1` signature.
3. Activate via `ibctl pisasu sysext mount --name <ID> --image <PATH> --verity-hash <HEX> --signature <PATH>`. `pisasud` verifies both the signature and `dm-verity` root hash before exposing the read-only mount.

---

## 6. API Versioning (`ibitus.v0` to `ibitus.v1`) & Continuous Docs Policy

- **Pre-1.0 Contract Status (`ibitus.v0`):** Wire contracts in `quatiara` are currently `ibitus.v0`. Additive changes land across `v0.x`, while breaking hardening changes (such as flipping fail-open `proto3` boolean defaults and replacing raw host mount paths with opaque `Volume ID`s in `quatiara#20`) wait for the stable **`ibitus.v1`** freeze in **`v1.0.0`** (`quatiara#8`), accompanied by a formal deprecation and backwards-compatibility policy.
- **State Compatibility Across A/B Slots:** `tecus` schema migrations (`N <-> N + 1`) ensure adjacent releases stay safely reversible when `systemd-boot` rolls back automatically.
- **Continuous Documentation Publishing (No Version Cut Needed):** Merges to `ibitus-os` `main` automatically trigger Sumex `post_merge` (`publish-gh-pages`) to rebuild and publish `https://fike.github.io/ibitus-os/` on the `gh-pages` branch without cutting a SemVer tag. Release tags (`v0.2.0`, etc.) strictly freeze signed binary tarballs, SBOMs, `SHA256SUMS.txt`, Cosign bundles, and SLSA attestations.

---

## Next Steps

- Track upcoming deliverables in [Phased Engineering Roadmap](./roadmap.md).
- Run real Day-2 commands in [Day-2 Node Operations (`v0.2.0`)](../how-to/day2-node-operations.md).
- Look up individual terms in [Core Concepts & Systems Glossary](./concepts-and-glossary.md).
