# IbitusOS in 5 Minutes: Start Here

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS** is an **immutable, zero-SSH, zero-root Linux server operating system** written in Rust. There is no `/bin/sh`, no `sshd`, no `sudo`, and no mutable package manager on a running machine. Instead, every node boots a cryptographically verified read-only image and is managed entirely through an encrypted remote API (`ibctl`).

If you have never read about Aurae, Plan 9, SPIFFE, or Old Tupi component names before, start on this page: everything is explained in plain English first.

---

## 1. Why Build Another Server OS?

Traditional servers accumulate configuration drift, interactive shells, privileged daemons, and fragile recovery scripts. Even modern immutable OSes can suffer from a **monolithic PID 1**: if a network client, TLS reloader, or allocator leaks memory inside PID 1, the entire host panics.

IbitusOS fixes both problems by keeping its host image tiny, read-only, and split into small, restartable Rust compartments (**Cotes**):

| System | Interactive Shell / SSH | Rootfs & Updates | PID 1 Design | Workload Isolation |
| :--- | :--- | :--- | :--- | :--- |
| **Hardened Debian / Ubuntu** | Usually enabled (SSH + `sudo` + Ansible) | Mutable `apt` packages; drift possible | Large (`systemd` + hundreds of units) | Containers / VMs bolted on top |
| **Talos Linux** | Removed (API-only) | Immutable squashfs A/B | `machined` holds API, TLS, networking & reconciliation | Kubernetes-only control plane |
| **AWS Bottlerocket** | Disabled by default (optional admin container) | Immutable `dm-verity` A/B | `systemd` + host API | Container-optimized (K8s / ECS) |
| **IncusOS** | Removed (API-only) | Immutable A/B image | `systemd`-based host | System containers & VMs |
| **IbitusOS (`v0.2.0`)** | **Zero shells, zero SSH, zero SUID** | **Signed UKI + `zstd` EROFS + `dm-verity` A/B (`systemd-boot` 3-fail rollback)** | **Minimal synchronous `ipisd` (`1.28–1.39 MiB` RSS; zero async/TLS/RPC)** | **6 System Cotes + Tier 1 OCI (Tiers 2–3 MicroVM/WASI Planned Ph. 3)** |

> **When NOT to adopt IbitusOS yet (honest `v0.2.0` status):**
> - **Ready today:** Immutable boot, 6 System Cotes, mTLS + Cedar authz, LUKS2 TPM unseal, streaming OTA, `sysext`, WireGuard netlink, `ntpd-rs` NTS clock gate, and zero-SSH observability.
> - **Still Planned (Phases 2–3):** Firecracker / Cloud Hypervisor MicroVMs, Wasmtime WASI 0.3, dual-SPIRE HA server clusters, `raicus` kernel eBPF, `asoium` L4 proxy, and full remote TUF metadata orchestration.
> - **Bottom line:** Use `v0.2.0` to evaluate, contribute, or test sovereign Linux control planes — not yet for untrusted multi-tenant VMM production.

---

## 2. Old Tupi Names → Plain English (1-Minute Cheat Sheet)

Every first-party component uses an Old Tupi root naming its systems role. You never need to memorize the etymology; keep this table handy:

| Name | Plain-English Role | Status in `v0.2.0` |
| :--- | :--- | :--- |
| **Cotis** *(pl. Cotes)* | Isolated compartment (cgroup v2 + private view + identity) | Shipped (6 System + Tier 1 + Debug) |
| **`ipisd`** | Minimal PID 1 supervisor (boots, mounts, restarts Cotes) | Shipped (`1.28–1.39 MiB` RSS) |
| **`oquenad`** | API gateway & Cedar policy gate (PQ-TLS 1.3 mTLS) | Shipped (all 7 `ibitus.v0` services) |
| **`arond`** | Identity, TPM 2.0 custody, attestation quotes & clock gate | Shipped (local; dual-SPIRE HA Ph. 2) |
| **`pisasud`** | Atomic A/B updates, `sysext`, volumes & LUKS2 escrow | Shipped (remote TUF repo Ph. 2) |
| **`pisand`** | Networking, `NETLINK_ROUTE`, WireGuard & DHCPv4/SLAAC/DNS | Shipped (`raicus` eBPF Ph. 2–3) |
| **`ocad`** | Workload & ephemeral Debug Cotis runtime | Shipped (Tier 1; VMMs/WASI Ph. 3) |
| **`maiand`** | Zero-SSH observability, hardware health & redacted bundles | Shipped (`raicus` KRSI/USDT Ph. 3) |
| **`tecus`** | Crash-safe saga WAL & bidirectional schema migrations | Shipped |
| **`ibitus-cotis-rt`** | Shared local UDS socket & `SO_PEERCRED` auth layer | Shipped |
| **`ibctl`** | Remote operator CLI replacing SSH | Shipped |
| **`quatiara`** | Repo: API contracts (`.proto`, WIT), Cedar policies & ADRs | Shipped (`v0.2.0`) |
| **`boasaba`** | Repo: Optional Kubernetes / Nomad orchestrator bridge | Shipped (`v0.2.0`) |
| **`monangar`** | Repo: Kernel, signed UKI, EROFS + `dm-verity` image factory | Shipped (`v0.2.0`) |
| **`raicus` / `asoium`** | eBPF datapath probes / transparent L4 mTLS proxy | Planned (Phases 2–3) |

---

## 3. The 5-Minute Mental Model

![IbitusOS Control Plane & Two-Horizon Architecture](../assets/architecture-control-plane.svg)

Follow the lifecycle of a single IbitusOS server from power-on to live debugging (notice there is no SSH step anywhere):

1. **Boot (Verified From Firmware Up):** `monangar` builds an **8 GiB GPT A/B disk**. UEFI Secure Boot verifies `systemd-boot` and a signed Unified Kernel Image (Linux `6.12.121`), which mounts a read-only `zstd` EROFS root via `dm-verity` (no initramfs). Kernel hands PID 1 straight to `ipisd`, which verifies an optional Day-0 seed, unlocks TPM2-sealed LUKS2 state (or mounts `ext4`), arms `/dev/watchdog`, and launches all 6 System Cotes in under **`0.2 s`** (`~2.3 s` warm reboot on an idle host). The full automated cold-boot test reports **`~5.5 s`** (`< 10 s` target) because it includes virtual firmware startup plus the test client's initial 5-second connection retry while the virtual network wakes up—see [PoC Gates & Measured Status](../reference/poc-gates-and-status.md#understanding-boot-time-actual-vm-startup-vs-automated-test-timer).
2. **Authenticate (Identity ≠ Permission):** Every client presents a **SPIFFE X.509 certificate** over post-quantum TLS 1.3 (`oquenad`). Knowing *who* you are grants zero access: a **Cedar default-deny policy** (plus pinned `immutable-forbid.cedar` rules) checks your role, trust domain, and action before dispatching over local `SO_PEERCRED`-checked Unix sockets.
   ```bash
   ibctl node info      # Proves PQ-mTLS + Cedar works and prints kernel, TPM & Secure Boot status
   ibctl doctor         # Runs 7 end-to-end health checks across the node
   ```
3. **Operate (Declarative & Crash-Safe):** Apply declarative node configs, manage WireGuard peers, inspect volumes, or mint TPM attestation quotes remotely. Multi-step mutations run through **`tecus`**, an append-only WAL saga engine that rolls back partial changes cleanly on crashes.
   ```bash
   ibctl diff --file node.toml && ibctl apply --file node.toml
   ibctl aron quote --nonce <HEX>    # Fetches & verifies a TPM 2.0 remote attestation quote offline
   ```
4. **Update (Atomic A/B with Automatic Rollback):** `pisasud` streams a verified OS update into the inactive slot (`root-b`), snapshots state with CRC32C checksums, sets 3 boot tries in `systemd-boot` (`ibitus-slot-b+3.efi`), and reboots. If the new slot fails to boot healthy 3 times, firmware falls back to Slot A automatically and rolls back state migrations cleanly.
   ```bash
   ibctl pisasu stage --uri <MANIFEST_URI> --verity-hash <HEX>
   ibctl pisasu commit --reboot
   ibctl pisasu confirm-boot --notes "post-upgrade healthy"
   ```
5. **Debug (Zero SSH, Bounded Blast Radius):** Pull redacted support bundles, stream structured events (`WatchEvents`), export OpenMetrics/OTLP over PQ-mTLS, or attach a short-lived (`1..=900 s`) **Debug Cotis** strictly to one workload (never to System Cotes or the host root).
   ```bash
   ibctl inspect bundle --out support.tar
   ibctl cotis debug-session --id <DEBUG_COTIS_ID> --ttl 300
   ```

---

## 4. Choose Your Reading Path

- **Evaluating the architecture & design lineage (Plan 9, Aurae, Oxide, Talos, Bottlerocket, Asterinas):** Read [Architecture & Two-Horizon Evolution](../explanation/architecture-and-two-horizons.md) and [Component Architecture](../explanation/components-deep-dive.md).
- **Booting a real VM today:** Follow [Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM](./quickstart-poc1.md).
- **Operating a `v0.2.0` node day to day:** Jump to [Day-2 Node Operations (`v0.2.0`)](../how-to/day2-node-operations.md) and the [CLI & Daemons Reference](../reference/cli-and-daemons.md).
- **Building custom images & signed extensions (`sysext`):** Read [Reproducible UKI, EROFS & `dm-verity` Images](../how-to/reproducible-uki-erofs-images.md).
- **Connecting Kubernetes or Nomad:** Read [External Orchestrators via Boasaba](../how-to/external-orchestrators-boasaba.md).
- **Auditing security or contributing Rust:** Read [Security Assurance Case](../security/assurance-case.md), [STRIDE Threat Model](../security/threat-model.md), and [Mutation Testing, Fuzzing & Quality Gates](../how-to/verification-mutation-and-fuzzing.md).
