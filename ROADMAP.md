# IbitusOS Engineering Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Phase 1 — Immutable Substrate & Compartmentalized PID 1 (Current Foundation)
- [x] `tecus` transactional saga engine with versioned WAL & recovery
- [x] `ipisd` synchronous `rustix` PID 1 supervisor, cgroup v2 `init.scope`, bounded event loop
- [x] `oquenad` TLS 1.3 mTLS gateway (UDS + TCP), hot cert reload, Cedar PEP, `NodeService` / `PisasuService`
- [x] `ibctl` mTLS CLI over `unix://` and `https://`
- [ ] Full PoC-1 QEMU UKI boot loop + `pisasud` A/B slot switching & 24h TLS rotation soak

## Phase 2 — Zero-Root Identity (`arond`) & L4 Datapath (`pisand`, `raicus`, `asoium`)
- `arond`: `/dev/tpmrm0` Bottom Turtle dual-SPIRE HA attestation + `ntpd-rs` clock gate + JWT-SVID minting
- `pisand` & `raicus`: `rtnetlink`, WireGuard mesh, `sockmap`/`sk_msg` and `cgroup/connect*` eBPF
- `asoium`: Transparent per-node L4 TLS 1.3 mTLS proxy

## Phase 3 — Multi-Tier Execution (`ocad`) & Zero-SSH Observability (`maiand`)
- `ocad` + `ocad-guest`: Tier 1 (`youki`/Landlock/seccomp), Tier 2A (Firecracker Writeback + clock resync), Tier 2B (Cloud Hypervisor hotplug/VFIO/`virtio-fs` DAX), Tier 3 (Wasmtime WASI 0.3)
- `maiand`: eBPF KRSI/LSM telemetry, USDT probes, packet captures, support bundles, TTL-bounded Debug Cotes

## Phase 4 — Fleet Hardening & Horizon 2 Rust Framekernel
- AMD SEV-SNP / Intel TDX attestation integration
- Experimental Horizon 2 validation of `ipisd` + `oquenad` + Tier 1 on Asterinas/OSTD Framekernel
