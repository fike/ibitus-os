# Empirical Precedents, Failure Modes & Benchmark Protocol

<!-- SPDX-License-Identifier: Apache-2.0 -->

Rather than layering hardening scripts onto a general-purpose POSIX Linux distribution, IbitusOS removes entire attack surfaces at origin (`/bin/sh`, `sshd`, `sudo`, mutable package managers, DRM/sound/Bluetooth subsystems) while explicitly engineering around documented failure modes from modern cloud operating systems and 2025–2026 benchmarks.

## Precedent Matrix

For the full concept-by-concept mapping (Plan 9, Aurae, Oxide `steno`, Talos, Bottlerocket, IncusOS, `systemd-boot`/`sysext`, *Bottom Turtle*, Cedar, and Asterinas), see [Architectural Lineage: Concepts Borrowed & Reshaped](./architecture-and-two-horizons.md#architectural-lineage-concepts-borrowed--reshaped).

| Reference System | Key Strength Adopted | Real Limitation / Failure Explicitly Avoided |
| :--- | :--- | :--- |
| **Hardened Debian / Ubuntu** *(Baseline)* | Broad hardware/driver compatibility & familiar tooling | Mutable packages, interactive SSH/`sudo` attack surface, configuration drift, large `systemd` PID 1. |
| **Aurae** | Rust control plane, `.proto` contracts, SPIFFE mTLS over UDS, *Principle of Least Awareness*, Cotes | Embedding Deno JavaScript runtime directly on the host raises attack surface; keep interpreters off host. |
| **Plan 9** | Private per-process namespaces (`rfork`, `bind`), `factotum(4)` key separation, no distributed `root` | Synchronous lockstep `9P2000.L` (217.4 s vs 4.83 s `virtio-fs` in 1,500-file SQLite/WAL benchmarks) and untyped `/dev/ctl` files. |
| **Talos Linux** | Deterministic UKI + A/B boot, zero-SSH API diagnostics (`talosctl`) | Kubernetes coupling; reconciliation memory/goroutine leaks inside PID 1 (`machined` `#12822`). |
| **AWS Bottlerocket** | EROFS/`dm-verity` root integrity and verified A/B updates (TUF/Cosign) | Admin container (`sheltie`) reintroducing root shells, and writable `tmpfs /etc` (IbitusOS keeps `/etc` immutable on EROFS). |
| **`systemd-boot` / `systemd-sysext`** | UEFI `+3` boot-attempt auto-rollback and read-only `/usr` overlay extension format | Monolithic `systemd` PID 1 init (replaced completely by synchronous `1.28–1.39 MiB` `ipisd`). |
| **IncusOS** | UEFI Secure Boot, TPM 2.0 automated state encryption, VLAN/OVS/NVMe server focus | Heavy `systemd` + Debian userland coupling and single hypervisor lock-in. |
| **Oxide Helios / Omicron** | Hardware RoT integration, structured Sagas (`steno`), typed observability & `usdt` probes | Proprietary rack hardware (`Gimlet`/`Tofino`) and `illumos` kernel coupling. |

## Empirical Data Grounding Multi-Tier Isolation (`ocad` Design)

Engineering data published across 2025–2026 demonstrates why no single isolation mechanism dominates boot latency, memory footprint, syscall breadth, and `p99` tail latency:

- **Shared-Kernel Containers vs. MicroVMs:** Layerbase (November 2026) measured native container PostgreSQL host cost at `0.79 ms/tx` vs. `4.15–5.68 ms/tx` in MicroVMs, making `youki` ideal for trusted first-party code while barring untrusted or `io_uring` code (`kernel.io_uring_disabled=2`, since `io_uring` accounted for recent kernel UAF/LPE CVE chains).
- **Firecracker vs. Cloud Hypervisor Tail Latency:** Firecracker restores snapshots in `49–97 ms` at `< 5 MiB` overhead (ideal for ephemeral sandboxes and CI runners), yet degraded under sustained concurrency to `490–754 ms` p99 (Next.js) and `1,026–1,367 ms` p99 (PostgreSQL) where **Cloud Hypervisor** maintained **`11.9–12.3 ms`** and **`69–83 ms`** p99 alongside zero-drop live vCPU/RAM hotplug.
- **Four Documented MicroVM Snapshot Pitfalls Enforced by Contract (`ADR-0006`):**
  1. Monotonic/wall clock freeze upon snapshot resume -> guest init resynchronizes clock before serving.
  2. Cloud Hypervisor `--landlock` + `--restore` + `--kernel` silent fallback to cold boot -> validated explicitly in PoC-3.
  3. Firecracker `cache_type = Unsafe` silent committed-write loss -> strictly forbidden in `quatiara` (`Writeback` minimum).
  4. Reusing a memory snapshot across a post-crash dirty block device -> strictly forbidden.

## Benchmark Rigor Protocol

All IbitusOS system benchmarks (`monangar/benchmarks/README.md`) enforce four mandatory rules:
1. Pin CPU `scaling_governor=performance`, disable turbo variance in sub-microsecond IPC tests, run `>= 1,000 ms` warmup, and record physical/SMT core affinity.
2. Report *(a)* cold start, *(b)* snapshot restore, and *(c)* steady-state saturation (`40–100` concurrent Cotes) separately across `p50`, `p95`, `p99`, `p99.9`, and `max`.
3. Compare equivalent distroless roots including setup, networking, and steady/peak RSS (`EROFS` vs `SquashFS` including Merkle trees).
4. Execute abrupt `SIGKILL` crash-consistency checks (`0` lost commits) before publishing any stateful throughput metric.

### Why Phase Separation Matters: Cold-Boot Polling Case Study

Real `v0.2.0` smoke runs illustrate why Rules #1 and #2 exist. The automated QEMU scripts (`run-poc1-functional.sh` and `run-dogfood-e2e.sh`) launch a VM and poll `ibctl node info` from `t = 0`. Because QEMU's virtual port forwarder (`hostfwd`) accepts TCP immediately before the guest OS finishes booting, the first `ibctl` attempt waits out its default **`5.0 s` TLS handshake timeout** before retrying.

- On an **idle host** (`load ~0.23`), the VM boots and answers well inside that first window (`5.488–5.723 s` reported; warm reboot to `6/6` Cotes in **`~2.3 s`**; `ipisd` → `6/6` Cotes in **`0.18 s`**).
- On a **busy CI host** (`load 6.0–7.4`), actual guest readiness shifted to **`7.238 s`** (`7.502 s` first API reply — still comfortably under `< 10.0 s`), yet the polled harness jumped in a discrete **+5 s step** to **`10.710–10.793 s`** and tripped the gate. Even under a **`10.80` load burst**, the VM itself completed full cold boot (OVMF Secure Boot, kernel, `dm-verity`, EROFS, `ext4` recovery, and all 6 System Cotes) in **`9.147 s`**.

Separating *firmware/kernel startup*, *PID 1 service launch*, and *client retry timeout* prevents mistaking a test-harness artifact for an operating-system regression. See the full table in [PoC Gates & Measured Status](../reference/poc-gates-and-status.md#understanding-boot-time-actual-vm-startup-vs-automated-test-timer).

## Next Steps

- [PoC Gates & Measured Status](../reference/poc-gates-and-status.md)
- [Architecture Synthesis & Two-Horizon Evolution](./architecture-and-two-horizons.md)
- [Horizon 2: Rust Framekernel Evolution](./horizon-2-framekernel.md)
