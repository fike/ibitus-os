# IbitusOS Engineering Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Phase 1 — Immutable Substrate & Compartmentalized PID 1 (`v0.2.0` Foundation)
- [x] `tecus` transactional saga engine with versioned WAL & recovery
- [x] `ipisd` synchronous `rustix` PID 1 supervisor, cgroup v2 `init.scope`, bounded event loop
- [x] `oquenad` PQ-TLS 1.3 mTLS gateway (UDS + TCP), hot cert reload, Cedar PEP, all 7 `ibitus.v0` services
- [x] `ibctl` mTLS CLI over `unix://` and `https://` (contexts, fleet fan-out, `apply`/`diff`, `doctor`, `completions`, `escrow-key`, `sysext`, `capture --pcap-out`)
- [x] PoC-1 (`5.723 s` boot, `1.28 MiB` `ipisd` RSS) & 6-Cotis Dogfood E2E (`5.475 s` boot, `1.39 MiB` `ipisd` RSS), `pisasud` streaming OTA, signed detached-verity `sysext` & automated 3-failure UEFI A/B rollback (`run-v020-substrate-e2e.sh`)
- [x] Day-0 Ed25519 seed, `ntpd-rs 1.9.0` NTS clock gate, TPM2 LUKS2 unseal & recovery escrow, live WireGuard Generic Netlink & DHCPv4/SLAAC/DNS
- [ ] Full 24h TLS rotation soak and full remote TUF repository metadata orchestration

## Phase 2 — Dual-SPIRE HA Identity (`arond`) & eBPF/L4 Datapath (`raicus`, `asoium`)
- `arond`: Bottom Turtle dual-SPIRE HA server cluster (local TPM 2.0 quotes, `ntpd-rs` NTS gate & auto SVID rotation shipped in `v0.2.0`)
- `raicus` & `asoium`: `sockmap`/`sk_msg` and `cgroup/connect*` eBPF plus transparent per-node L4 TLS 1.3 mTLS proxy (live `pisand` WireGuard netlink shipped in `v0.2.0`)

## Phase 3 — Multi-Tier Execution (`ocad`) & Zero-SSH Observability (`maiand`)
- `ocad` + `ocad-guest`: Tier 1 `youki`/Landlock userspace rulesets (2-stage trampoline, 51-syscall seccomp & Debug PTY shipped in `v0.2.0`), Tier 2A (Firecracker Writeback + clock resync), Tier 2B (Cloud Hypervisor hotplug/VFIO/`virtio-fs` DAX), Tier 3 (Wasmtime WASI 0.3)
- `maiand`: eBPF KRSI/LSM telemetry, USDT probes, and live eBPF packet capture ring (`InspectService`, `pstore`/hardware/`WatchEvents`, OpenMetrics/OTLP, `ustar` bundles, and Debug Cotes shipped in `v0.2.0`)

## Phase 4 — Fleet Hardening & Horizon 2 Rust Framekernel
- AMD SEV-SNP / Intel TDX attestation integration
- Experimental Horizon 2 validation of `ipisd` + `oquenad` + Tier 1 on Asterinas/OSTD Framekernel
