# `raicus` eBPF Suite (Isolated Boundary)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**`raicus`** (from Old Tupi *raíka*, meaning "nerve / vein") implements the kernel-space eBPF datapath and LSM telemetry suite for IbitusOS (Phases 2–3).

## Why `ebpf/raicus` Is Excluded from Default Workspace Members

- `aya-ebpf` kernels compile with `bpfel-unknown-none` / nightly Rust and `bpf-linker`, whereas the 10-crate host control-plane workspace (`tecus`, `ibitus-cotis-rt`, `ipisd`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `oquenad`, `ibctl`) builds strictly with stable Rust (`>= 1.98`) and `--locked`.
- Isolating `ebpf/raicus` prevents nightly or LLVM linker dependencies from blocking control-plane TDD loops and `cargo deny` checks.

## Planned Phase 2–3 eBPF Modules

1. **`sockops` + `sk_msg` (`BPF_MAP_TYPE_SOCKHASH`):** Intra-node TCP socket short-circuiting for same-tenant authorized Cotes (PoC-4).
2. **`cgroup/connect4` & `cgroup/connect6`:** Transparent redirection into `asoium` L4 mTLS proxy without workload sidecars.
3. **`TC` / `XDP`:** Per-Cotis scoped packet capture controlled by `maiand` (`InspectService.StartPacketCapture`).
4. **`LSM` / KRSI:** Kernel security enforcement & denial telemetry streamed to `maiand` (`InspectService.StreamLsmEvents`), auditing `io_uring_setup` -> `EPERM` blocks.

## Next Steps

- [Component Architecture](https://fike.github.io/ibitus-os/docs/explanation/components-deep-dive.html)
- [Horizon 2: Rust Framekernel Evolution](https://fike.github.io/ibitus-os/docs/explanation/horizon-2-framekernel.html)
- [Phased Engineering Roadmap](https://fike.github.io/ibitus-os/docs/explanation/roadmap.html)
