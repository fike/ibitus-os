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
| **IbitusOS (`v0.3.0` pre-tag)** | **Zero shells, zero SSH, zero SUID** | **Signed UKI + `zstd` EROFS + `dm-verity` A/B (`IBTPMv3` + 3-fail rollback + ISO/PXE)** | **Event-driven `ipisd` (`epoll`/`pidfd`, `2.00–2.83 MiB` RSS; zero async/TLS/RPC)** | **7 System Cotes + Tier 1 W^X (`openat2`/Landlock/allowlist seccomp) + Nested Cotes + `boasaba-cri` (Tiers 2–3 `v0.4.0`)** |

> **When NOT to adopt IbitusOS yet (honest status — `v0.3.0` verified on `main`, pre-tag):**
> - **Verified on `main` today:** Immutable boot, event-driven `ipisd` + 7 System Cotes (incl. `ntp-daemon`), PQ-mTLS + Cedar authz (5 roles incl. `orchestrator`), `IBTPMv3` `PolicyAuthorize` LUKS2 TPM unseal + `IBESC1\0` DR, Day-0 Maintenance Mode + unattended NVMe ISO/PXE installer, W^X Tier 1 + Nested Cotes, `boasaba-cri` CRI v1 daemon, datacenter LACP/VLAN/bridge/VRF, streaming OTA + snapshot rollback, `sysext`, and `ibctl doctor --profile prod 7/7 PASS (0 WAIVED)`.
> - **Still Planned (`v0.4.0+` / Phases 2–4):** Firecracker / Cloud Hypervisor MicroVMs, Wasmtime WASI 0.3, dual-SPIRE HA server clusters, `raicus` kernel eBPF, `asoium` L4 proxy, remote TUF metadata orchestration, and literal 24-hour burn-in (`monangar#45`).
> - **Bottom line:** Ready to evaluate sovereign bare-metal servers, immutable control planes, and single-tenant Kubernetes alpha via `boasaba-cri` — not yet for untrusted multi-tenant VMM production.

### The Four-Repository Layout (ADR-0001)

```text
quatiara   -> contracts (71 RPCs, WIT, Cedar 25 Actions / 5 roles, PQ-TLS)
  ├── ibitus-os  -> 11 crates (ipisd PID 1, 7 System Cotes incl. ntp-daemon, tecus, ibctl)
  │     └── monangar  -> Linux 6.12.121 KSPP, EROFS/dm-verity, UKI A/B, ISO/PXE, 10 KVM E2Es
  └── boasaba    -> orchestrator library + boasaba-cri CRI v1 daemon (zero ibitus-os deps)
```

---

## 2. Old Tupi Names → Plain English (1-Minute Cheat Sheet)

Every first-party component uses an Old Tupi root naming its systems role. You never need to memorize the etymology; keep this table handy:

| Name | Plain-English Role | Status (`v0.3.0` pre-tag) |
| :--- | :--- | :--- |
| **Cotis** *(pl. Cotes)* | Isolated compartment (cgroup v2 + private view + identity) | Verified (7 System + Tier 1 + Nested + Debug) |
| **`ipisd`** | Event-driven PID 1 supervisor (`epoll`/`pidfd`, mounts, DAG, watchdog) | Verified (`2.00–2.83 MiB` RSS) |
| **`oquenad`** | API gateway & Cedar policy gate (PQ-TLS 1.3 mTLS, 5 roles) | Verified (all 7 `ibitus.v0` services, 71 RPCs) |
| **`arond`** | Identity, TPM 2.0 custody, quotes, `ntp-ctl` producer & SVID re-enroll | Verified (local; dual-SPIRE HA `v0.4.0`) |
| **`pisasud`** | Atomic A/B updates, rollback snapshots, `ImageGC`, `sysext` & `IBESC1\0` DR | Verified (remote TUF repo `v0.4.0`) |
| **`pisand`** | `NETLINK_ROUTE`, LACP/VLAN/bridge/VRF, WireGuard & DHCPv4/SLAAC/DNS | Verified (`raicus` eBPF `v0.4.0`) |
| **`ocad`** | Workload, Nested & Debug Cotis runtime (default-deny seccomp + Landlock W^X) | Verified (Tier 1 + `overlayfs`; VMMs/WASI `v0.4.0`) |
| **`maiand`** | Zero-SSH observability, `pstore`, hardware health & redacted bundles | Verified (`raicus` KRSI/USDT `v0.4.0`) |
| **`ntp-daemon`** | Static `musl` `ntpd-rs 1.9.0` NTS daemon (7th supervised System Cotis) | Verified |
| **`tecus`** | Crash-safe CRC32C saga WAL & bidirectional schema migrations | Verified |
| **`ibitus-cotis-rt`** | Shared local UDS socket, `SO_PEERCRED` auth & bounded HTTP/1.1 | Verified |
| **`ibitus-tpm2-wire`** | Shared sync TPM 2.0 wire codec, ECDH sessions & `IBTPMv3` | Verified |
| **`ibctl`** | Remote operator CLI replacing SSH (`doctor 7/7`, `-o wide`, `-ojson`) | Verified |
| **`quatiara`** | Repo: API contracts (`.proto`, WIT), Cedar policies & ADRs | Verified (`main`, pre-tag) |
| **`boasaba` / `boasaba-cri`** | Repo: Optional Kubernetes CRI v1 daemon & orchestrator library | Verified (`main`, pre-tag) |
| **`monangar`** | Repo: Kernel, signed UKI, EROFS + `dm-verity`, ISO/PXE & 10 KVM E2Es | Verified (`main`, pre-tag) |
| **`raicus` / `asoium`** | eBPF datapath probes / transparent L4 mTLS proxy | Planned (`v0.4.0+`) |

---

## 3. The 5-Minute Mental Model

![IbitusOS Control Plane & Two-Horizon Architecture](../assets/architecture-control-plane.svg)

Follow the lifecycle of a single IbitusOS server from power-on to live debugging (notice there is no SSH step anywhere):

1. **Boot (Bare-Metal ISO/PXE & Verified Firmware Up):** On blank hardware, `ibitus-installer.iso` writes an **8 GiB GPT A/B disk** and seals `/var/lib/ibitus` under **LUKS2 + `IBTPMv3` `PolicyAuthorize`** (so signed A/B updates continue unlocking automatically even when PCR 11 changes). Custom non-snakeoil UEFI Secure Boot verifies `systemd-boot` and the signed UKI (Linux `6.12.121`), which mounts read-only `zstd` EROFS via `dm-verity` (no initramfs). `ipisd` (PID 1) unlocks LUKS2, arms `/dev/watchdog` after slow mount/TPM steps finish, and starts all **7 System Cotes** via its `epoll`/`pidfd` readiness DAG—booting the strict production profile in **`3.042 s`** on bare-metal KVM.
2. **Authenticate (Identity ≠ Permission):** Every client presents a **SPIFFE X.509 certificate** over post-quantum TLS 1.3 (`oquenad`). Knowing *who* you are grants zero access: a **Cedar default-deny policy** (5 roles including `orchestrator`, plus pinned `immutable-forbid.cedar`) checks every RPC before forwarding over local `SO_PEERCRED`-checked Unix sockets.
   ```bash
   ibctl node info             # Proves PQ-mTLS + Cedar works and prints kernel, TPM & Secure Boot status
   ibctl doctor --profile prod # Runs 7 strict production readiness gates (7/7 PASS, 0 WAIVED)
   ```
3. **Operate (Declarative & Crash-Safe):** Apply declarative node configs, configure LACP/VLAN/bridge/VRF networking, inspect hardware inventory/NUMA topology, or mint TPM attestation quotes remotely. Multi-step mutations run through **`tecus`**, a CRC32C WAL saga engine that rolls back partial changes cleanly on crashes.
   ```bash
   ibctl diff --file node.toml && ibctl apply --file node.toml
   ibctl aron quote --nonce <HEX>    # Fetches & verifies a TPM 2.0 remote attestation quote offline
   ```
4. **Update & Survive Failures (Atomic A/B, Rollback & DR):** `pisasud` stages a verified update into `root-b`, snapshots state with CRC32C checksums, sets 3 boot tries in `systemd-boot` (`ibitus-slot-b+3.efi`), and reboots. On 3 failures, firmware falls back to Slot A automatically and restores the pre-upgrade snapshot (even across `v0.3.0 -> v0.2.0` schema changes). If a TPM chip is replaced, unwrap your offline **`IBESC1\0`** escrow key; if a node's SVID expires offline, re-enroll via `arond` UDS/TPM-AK.
   ```bash
   ibctl pisasu stage --uri <MANIFEST_URI> --verity-hash <HEX>
   ibctl pisasu commit --reboot
   ibctl pisasu confirm-boot --notes "post-upgrade healthy"
   ```
5. **Debug & Run Kubernetes (Zero SSH, Bounded Blast Radius):** Pull redacted support bundles, stream `WatchEvents`, export OpenMetrics/OTLP, attach a short-lived (`1..=900 s`) **Debug Cotis** strictly to one workload, or connect Kubernetes kubelet via **`boasaba-cri`** (using **Nested Cotes** and fail-closed SHA-256 `PullImage`).
   ```bash
   ibctl inspect bundle --out support.tar
   ibctl cotis debug-session --id <DEBUG_COTIS_ID> --ttl 300
   ```

---

## 4. Choose Your Reading Path

- **Evaluating the architecture & design lineage (Plan 9, Aurae, Oxide, Talos, Bottlerocket, Asterinas):** Read [Architecture & Two-Horizon Evolution](../explanation/architecture-and-two-horizons.md), [Core Concepts & Glossary](../explanation/concepts-and-glossary.md), and [Component Architecture](../explanation/components-deep-dive.md).
- **Booting a real VM today:** Follow [Quickstart: Boot IbitusOS PoC-1 in QEMU/KVM](./quickstart-poc1.md).
- **Operating a node day to day:** Jump to [Day-2 Node Operations (`v0.3.0`)](../how-to/day2-node-operations.md), [Day-0, A/B Rollback, LUKS2 DR & ResetNode Runbooks](../how-to/day0-dr-and-reset-runbooks.md), and the [CLI & Daemons Reference](../reference/cli-and-daemons.md).
- **Building custom images & signed extensions (`sysext`):** Read [Reproducible UKI, EROFS & `dm-verity` Images](../how-to/reproducible-uki-erofs-images.md).
- **Connecting Kubernetes or Nomad:** Read [External Orchestrators via Boasaba](../how-to/external-orchestrators-boasaba.md).
- **Auditing security or contributing Rust:** Read [Security Assurance Case](../security/assurance-case.md), [STRIDE Threat Model](../security/threat-model.md), and [Mutation Testing, Fuzzing & Quality Gates](../how-to/verification-mutation-and-fuzzing.md).
