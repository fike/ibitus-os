# How to Perform Day-2 Node Operations (`v0.2.0`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Once an IbitusOS node is booted and answering PQ-TLS 1.3 mTLS calls on `:7443`, every routine Day-2 task runs remotely via `ibctl`—never over SSH. New to IbitusOS terminology? Skim [IbitusOS in 5 Minutes](../tutorials/ibitusos-in-5-minutes.md) first.

---

## 1. Manage Contexts, Fleet Fan-Out & Health Checks (`ibctl doctor`)

Save named endpoint/certificate profiles locally (`0600`, atomic writes) so you do not have to pass five TLS flags on every invocation:

```bash
# Save and activate a context (pinned context/nodes: CLI flags > context > defaults; IBITUS_* env ignored.
# Without any context: CLI flags > IBITUS_* env > defaults)
ibctl context set lab \
  --endpoint https://127.0.0.1:17443 \
  --server-name localhost \
  --ca-cert out/poc1-pki/ca.pem \
  --client-cert out/poc1-pki/operator.pem \
  --client-key out/poc1-pki/operator.key \
  --use

ibctl context use lab        # Switch active context later
ibctl doctor                 # 7 strict prod gates: mtls_node_info, node_health, clock_readiness (NTS), aron_attestation, state_partition (LUKS2+PCR), pisasu_slot, system_cotes (6/6)
ibctl completions zsh        # Prints shell completions (bash | zsh | fish)
```

To run a command across multiple nodes in deterministic order with bounded fan-out and partial-failure reporting, pass `--nodes`:

```bash
ibctl --nodes node-a,node-b,node-c node info --output json
```

---

## 2. Apply Declarative `NodeConfig` Changes (`diff` & `apply`)

Preview drift before mutating a node, then apply declaratively via `oquenad` + `tecus` sagas:

```bash
ibctl diff --file node-config.toml
ibctl apply --file node-config.toml --diff
```

If any step fails mid-apply, `tecus` executes registered reverse compensation steps automatically so the node does not get stranded with half-applied networking or sysctl state.

---

## 3. Hot-Swap Policy Bundles & Break-Glass Overrides

`oquenad` pins `quatiara`'s `immutable-forbid.cedar` unconditionally so no bundle can disable host-root protection, System Cotis debug denial, or cross-trust-domain checks. Push Ed25519-signed policy updates without restarting `oquenad`:

```bash
ibctl node install-policy --file signed-policy-bundle.json
```

When an emergency requires a temporary override, **`BreakGlassOverride`** requires **M-of-N approvals** (`quorum >= 2`, `approvals >= quorum`) and a strict TTL (`1..=900 s`). Every attempt is written to the rotating `audit-events.jsonl` log.

---

## 4. Verify Remote Attestation Quotes (TPM 2.0)

Request a nonce-fresh TPM 2.0 quote from `arond` and verify the signature and PCR values offline by default:

```bash
ibctl aron quote \
  --nonce <64_HEX_CHARS> \
  --pcr-mask 0x1880 \
  --expected-pcr 7=<EXPECTED_HEX> \
  --expected-pcr 11=<EXPECTED_HEX> \
  --expected-pcr 12=<EXPECTED_HEX>
```

Pair this with `ibctl aron clock` to confirm the `ntpd-rs` NTS clock gate (`--require-nts`) is synchronized before issuing workload credentials.

---

## 5. Escrow LUKS2 Recovery Keys & Remote Cryptographic Wipe

When running with TPM 2.0-sealed LUKS2 state (`ipisd --require-luks2`), enroll and export a wrapped recovery key (`IBESC1\0` envelope encrypted to an operator wrapping key):

```bash
ibctl storage escrow-key --wrapping-pubkey operator-wrap.pub --out recovery-escrow.bin
```

> **Note:** `--out` writes raw `0600` `IBESC1\0` wrapped bytes (or pass `-o json` without `--out` to emit `wrapped_recovery_key_b64`). `escrow-key` refuses default `table` output mode so key material is never printed accidentally to terminal logs.

To decommission a node cryptographically (`ResetNode`, which wipes LUKS2 headers/keyslots, shreds Factotum signer keys, and removes TPM-sealed blobs; top-level alias `ibctl reset`):

```bash
ibctl node reset --confirm-token RESET:<NODE_ID> --wipe-state true --clear-tpm-seal true
# Optional: append --reboot-to-maintenance to restart into Maintenance Mode
```

---

## 6. Perform Streaming A/B OTA Updates & Mount Signed `sysext` Extensions

`pisasud` streams HTTP/OCI updates straight to the inactive slot while verifying SHA-256 hashes and Cosign keyless signatures (Fulcio CA + Rekor SET) with bounded timeouts:

```bash
ibctl pisasu stage --uri https://updates.example/update.json --verity-hash <64_HEX_CHARS>
ibctl pisasu commit --reboot
# After reboot succeeds and probes pass:
ibctl pisasu confirm-boot --notes "v0.2.0 upgrade verified"
```

If Slot B fails to boot 3 times, `systemd-boot` automatically falls back to Slot A (`ibitus-slot-b+0-3.efi`) and `tecus::migration` executes reverse schema migrations against pre-upgrade CRC32C snapshots.

To extend `/usr` safely without modifying the immutable base image, mount signed EROFS + detached `dm-verity` v1 `sysext` images:

```bash
ibctl pisasu sysext list
ibctl pisasu sysext mount \
  --name net-tools \
  --image /var/lib/ibitus/sysext/net-tools.erofs \
  --verity-hash <64_HEX_CHARS> \
  --signature /var/lib/ibitus/sysext/net-tools.sig
ibctl pisasu sysext unmount --name net-tools
```

---

## 7. Zero-SSH Diagnostics: `WatchEvents`, Metrics, Bundles & Debug PTY

Stream live lifecycle, Cedar denial, slot transition, SVID rotation, and hardware health (`pstore`, NVMe, EDAC, thermal) events:

```bash
ibctl inspect hardware
ibctl inspect watch --tail 50 --follow
ibctl inspect metrics --format openmetrics    # or --format otlp-grpc
ibctl inspect bundle --out support-bundle.tar # 0600 redacted POSIX ustar archive
```

To troubleshoot a **single** Workload Cotis interactively (never System Cotes or host root), attach an ephemeral Debug Cotis and open a `pivot_root`-isolated PTY session bounded to `1..=900 s` (choose **one** of the two alternative workflows below):

```bash
# Option A (1-step): attach and open the interactive Debug PTY immediately
ibctl cotis debug --target <WORKLOAD_ID> --image local://diag --ttl 300 --interactive

# Option B (2-step): attach first, then connect separately with the returned ID
ibctl cotis debug-session --id <DEBUG_COTIS_ID> --ttl 300
```

See [CLI, PID 1 & All 6 System Cotes](../reference/cli-and-daemons.md) for every flag and default value.
