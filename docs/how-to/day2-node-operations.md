# How to Perform Day-2 Node Operations (`v0.3.0`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Once an IbitusOS node is booted and answering PQ-TLS 1.3 mTLS calls on `:7443`, every routine Day-2 task runs remotely via `ibctl`—never over SSH. New to IbitusOS terminology? Skim [IbitusOS in 5 Minutes](../tutorials/ibitusos-in-5-minutes.md) or [Lifecycle, Trust Chain & Operations Model](../explanation/lifecycle-trust-and-operations-model.md) first. For Day-0 provisioning, cross-version `v0.2.0 <-> v0.3.0` A/B rollback, offline LUKS2 `IBESC1\0` disaster recovery, and `ResetNode` procedures, see [Day-0, A/B Rollback, LUKS2 Escrow DR & ResetNode Runbooks](./day0-dr-and-reset-runbooks.md) and [Production PKI Bootstrap & Offline-Expired X.509-SVID Recovery](./pki-bootstrap-and-svid-recovery.md).

---

## 1. Manage Contexts, Fleet Fan-Out & Health Checks (`ibctl doctor`)

Save named endpoint/certificate profiles locally (`0600`, `0700` parent dir, `O_NOFOLLOW`, atomic writes, `64 KiB` cap) so you do not have to pass five TLS flags on every invocation. By default `ibctl` reads `--contexts-file` > `$XDG_CONFIG_HOME/ibitus/contexts.toml` > `$HOME/.config/ibitus/contexts.toml`:

```toml
# ~/.config/ibitus/contexts.toml (example)
active_context = "lab"

[contexts.lab]
endpoint = "https://127.0.0.1:17443" # required: unix:///abs/path or https://host:port
trust_domain = "ibitus.internal"     # optional (default: ibitus.internal)
ca_cert = "/path/to/ca.pem"          # optional
client_cert = "/path/to/operator.pem" # optional
client_key = "/path/to/operator.key"  # optional
server_name = "localhost"            # optional TLS SNI override
```

![ibctl Connection Precedence, Fleet Fan-Out and 7 Doctor Gates](../assets/day2-operator-flows-and-precedence.svg)

```bash
# Save and activate a context
ibctl context set lab \
  --endpoint https://127.0.0.1:17443 \
  --server-name localhost \
  --ca-cert out/poc1-pki/ca.pem \
  --client-cert out/poc1-pki/operator.pem \
  --client-key out/poc1-pki/operator.key \
  --use

ibctl context use lab        # Switch active context later
ibctl doctor                 # 7 strict prod gates run in parallel via tokio::join!
ibctl completions zsh        # Prints shell completions (bash | zsh | fish)
```

> **Exit codes (`crates/ibctl/src/error.rs`):** `0` = success (all targets passed), `1` = runtime/I/O/JSON error, `2` = CLI usage, invalid argument, or bad endpoint, `3` = auth/TLS/SPIFFE/Cedar denial, `4` = daemon unreachable or deadline exceeded, `5` = `ibctl doctor` unhealthy or failed local preflight, `6` = partial `--nodes` fan-out failure after printing every node's result.

> **Strict production profile (`v0.3.0` pre-tag):** On production nodes booted with custom non-snakeoil Secure Boot, `IBTPMv3` LUKS2 TPM2 unseal, `ntp-daemon` NTS sync, and active X.509-SVIDs, `ibctl doctor --profile prod` returns **`7/7 PASS (0 WAIVED)`** (exit code `0`). New `v0.3.0` CLI ergonomics include distinct **`-o wide`** columns, structured JSON errors for attached **`-ojson`** flags, completion aliases (`bash`/`zsh`/`fish`), **`node {inventory,topology}`**, **`storage {usage,remove-image}`**, **`cotis {stats,logs,exec,attach,port-forward}`**, and datacenter bonding/bridge/VRF flags on **`pisan configure`**.

Example `ibctl doctor` output on the Dogfood lab VM (`4/7 PASS`, exit code `5` under default `--profile prod`; pass `--profile dogfood` to waive `#3`, `#4`, and `#5` on lab VMs):

```text
CHECK  NAME              STATUS  DETAIL                                                                                 HINT
1      mtls_node_info    PASS    node_id=ibitus-dogfood-vm trust_domain=ibitus.internal slot=A os_version=0.2.0 secure_boot=true tpm_ready=true  -
2      node_health       PASS    overall=HEALTHY dm_verity_enforced=true watchdog_healthy=true clock_synchronized=true  -
3      clock_readiness   FAIL    synchronized=true nts_verified=false rtc_synced=true offset_micros=0 source=ibitus-rtc-clock  confirm ntpd-rs is synced via NTS or use --profile dogfood on lab VMs
4      aron_attestation  FAIL    tpm_resource_manager_ok=true svid_expires_unix_ms=0 svid_unexpired=false               check /dev/tpmrm0 availability and arond X.509-SVID rotation status
5      state_partition   FAIL    encrypted=false tpm_pcr_sealed=false filesystem=ext4 free_bytes=3287445504             provision LUKS2 state partition sealed to TPM2 PCRs 7, 11, 12
6      pisasu_slot       PASS    active_slot=A boot_confirmed=true                                                      -
7      system_cotes      PASS    6/6 system cotes running and HEALTHY                                                   -
```

To run a command across multiple nodes in deterministic input order with bounded fan-out (`<= 64` unique nodes, concurrency `8`, excluding streaming/`--follow`/capture/bundle/`escrow --out`/debug PTY), pass `--nodes`:

```bash
ibctl --nodes node-a,node-b,node-c node info --output json
```

---

## 2. Apply Declarative `NodeConfig` Changes (`diff` & `apply`)

Preview drift before mutating a node, then apply declaratively via `oquenad` + `tecus` sagas:

```toml
# node-config.toml (minimal example; schema_version = 1)
schema_version = 1
node_id = "ibitus-node-01"
trust_domain = "ibitus.internal"

[sysctls]
"net.core.somaxconn" = "4096"
"vm.swappiness" = "10"
```

```bash
# Before -> after preview, then atomic apply with diff output
ibctl diff --file node-config.toml
# Illustrative drift:
#   sysctl net.core.somaxconn: "128" -> "4096"
#   sysctl vm.swappiness:      "60"  -> "10"

ibctl apply --file node-config.toml --diff
```

Only the **11 allowlisted runtime sysctl keys** (`crates/oquenad/src/node_config/sysctl.rs`) are accepted (non-negative integers within exact bounds; any other key fails closed):

| Sysctl Key | Allowed Range | Sysctl Key | Allowed Range |
| :--- | :--- | :--- | :--- |
| `net.ipv4.ip_forward` | `0..=1` | `net.ipv4.tcp_keepalive_probes` | `1..=100` |
| `net.ipv6.conf.all.forwarding` | `0..=1` | `vm.swappiness` | `0..=100` |
| `net.core.somaxconn` | `1..=1048576` | `vm.max_map_count` | `65530..=2147483647` |
| `net.core.netdev_max_backlog` | `1..=1048576` | `fs.inotify.max_user_watches` | `1024..=1048576` |
| `net.ipv4.tcp_keepalive_time` | `1..=86400` | `fs.inotify.max_user_instances` | `64..=65536` |
| `net.ipv4.tcp_keepalive_intvl` | `1..=3600` | | |

If any step fails mid-apply, `tecus` executes registered reverse compensation steps automatically so the node does not get stranded with half-applied networking or sysctl state.

---

## 3. Day-0 Seed, Hot-Swap Policy Bundles & Break-Glass Overrides

### Day-0 Bootstrap Seed (`SignedDay0SeedEnvelope`)

Before first-boot attestation, `ipisd` checks `/boot/efi/EFI/ibitus/day0-seed.json` or SMBIOS Type 11 OEM strings against `/usr/lib/ibitus/certs/day0-signers.json` (`MAX_DAY0_SEED_BYTES = 64 KiB`, domain prefix `ibitus-day0-seed-v1\0`, `expires_unix_ms = 0` rejected fail-closed). Consumed seeds write a one-shot marker at `/var/lib/ibitus/ipis/day0-consumed.json` to block replay:

```json
{
  "schema_version": 1,
  "key_id": "fleet-day0-2026",
  "signature_b64": "<BASE64_ED25519_SIG_OVER_DOMAIN_PREFIXED_CANONICAL_PAYLOAD>",
  "payload": {
    "node_id": "ibitus-node-01",
    "trust_domain": "ibitus.internal",
    "issued_unix_ms": 1765641600000,
    "expires_unix_ms": 1765728000000,
    "nts_servers": ["time.example:4460"],
    "operator_bindings": [
      { "spiffe_id": "spiffe://ibitus.internal/role/operator/alice" }
    ]
  }
}
```

Inspect verification status anytime via `ibctl node day0-status`.

### Dynamic Policy Bundles & M-of-N Break-Glass

`oquenad` pins `quatiara`'s `immutable-forbid.cedar` unconditionally so no bundle can disable host-root protection, System Cotis debug denial, or cross-trust-domain checks. Push Ed25519-signed policy updates without restarting `oquenad`:

```bash
ibctl node install-policy --file signed-policy-bundle.json
```

`oquenad` enforces strict separation between the **policy bundle signer keyring** (`--policy-trust-anchors`) and the **break-glass approver keyring** (`--break-glass-trust-anchors`) — policy signer keys cannot be reused as `break_glass_approvers`:

- **Signing domains:** `ibitus-policy-bundle-v2\0` (bundles) and `ibitus-break-glass-v2\0` (emergency approvals).
- **Bundle bounds:** `policy_cedar <= 256 KiB`, strictly monotonic `revision`, forward clock skew `<= 30 s`.
- **Break-glass bounds:** `BreakGlassOverride` requires `quorum >= 2`, distinct operator SPIFFE IDs & keys (`<= 16` entries checked per bundle), approval age `<= 15 min`, and TTL `1..=900 s`.
- **Replay protection:** Each `ticket_id` is single-use, retained for `max(expires, now + 24 h)` up to `1,024` entries, and logged to `audit-events.jsonl`.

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
ibctl node reset --confirm-token RESET:<NODE_ID> --wipe-state --clear-tpm-seal
# Optional: append --reboot-to-maintenance to restart into Maintenance Mode
# Explicit --wipe-state false / --clear-tpm-seal false values are also accepted.
```

> **Non-interactive destructive operations:** `ibctl node reboot`, `ibctl node shutdown`, `ibctl pisasu rollback`, `ibctl storage delete-volume`, `ibctl storage prune-images --all`, and `ibctl cotis free` prompt on TTYs and fail closed in non-interactive shells unless you pass `--yes` (`-y`).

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

### When to Pick Which Diagnostic Tool

| Goal | Command | Output / Boundary |
| :--- | :--- | :--- |
| Check production node readiness fast | `ibctl doctor` | 7 parallel PASS/FAIL checks (`exit 1` on any failure) |
| Inspect NVMe, EDAC, thermal, `pstore` dumps | `ibctl inspect hardware` | Read-only sysfs + archived crash telemetry |
| Watch live restarts, Cedar denials, slot/SVID events | `ibctl inspect watch --tail 50 --follow` | Typed event stream from `maiand` |
| Scrape/export counters to monitoring | `ibctl inspect metrics --format openmetrics` | Also supports `--format otlp-grpc` (PQ-mTLS) |
| Hand logs + metadata to another engineer | `ibctl inspect bundle --out support-bundle.tar` | `0600` redacted POSIX `ustar` archive (`<= 32 MiB`) |
| Debug **one** Workload Cotis interactively | `ibctl cotis debug --target <ID> --interactive` | Isolated `pivot_root` PTY (`1..=900 s`; never host/System Cotis) |

![Network Exposure and Air-Gapped Offline Boundary](../assets/node-network-and-offline-boundary.svg)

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

### Zero-SSH < 5 Minute Incident Triage Runbook

When a production node alerts without SSH, execute this fixed sequence from an operator workstation:

| Time | Command | Goal / Exit Signal |
| :--- | :--- | :--- |
| `0:00` | `ibctl doctor` | Confirm PQ-mTLS, node health, NTS clock, `arond` SVID, LUKS2 state, A/B slot, and System Cotes (`exit 0` = all 7 green; pinpoint failing gate immediately). |
| `0:30` | `ibctl inspect hardware` | Check NVMe SMART wear/critical warnings, EDAC ECC errors, thermal sensors, and archived `pstore` crash dumps. |
| `1:00` | `ibctl inspect watch --tail 100` | Identify recent restarts, Cedar denials, `SlotChange`, `SvidExpiryWarning`, or clock-skew events. |
| `2:00` | `ibctl inspect bundle --out incident.tar` | Capture a `0600` redacted POSIX `ustar` archive (`<= 32 MiB`) safe to attach to incident tickets (private keys, JWTs, Bearer tokens, and secret key-value fields are stripped fail-closed unless an authorized gateway peer passes `x-ibitus-allow-unsanitized: true`). |
| `3:00` | `ibctl cotis debug --target <ID> --ttl 300 --interactive` | Attach an isolated ephemeral Debug Cotis to inspect a single failing **Workload Cotis** (never host root or System Cotes), or trigger `ibctl pisasu` rollback / `ibctl node reset` if node-wide recovery is required. |

See [CLI, PID 1 & All 7 System Cotes](../reference/cli-and-daemons.md) for every flag and default value.
