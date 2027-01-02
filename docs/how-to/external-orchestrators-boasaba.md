# How to Connect External Orchestrators via Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

If you run Kubernetes or Nomad, **Boasaba** translates your cluster's pod/sandbox specs into IbitusOS **Cotis** (isolated compartment) RPC calls sent over PQ-mTLS to `oquenad` (API gateway) → `ocad` (workload runtime). In strict compliance with the **Principle of Least Awareness** (ADR-0001), `ibitus-os` and `quatiara` know nothing about cluster schedulers. Orchestrator integration lives solely in the sibling repository [`boasaba`](https://github.com/fike/boasaba), which depends on **zero `ibitus-os` crates** (using `quatiara` plus TLS/gRPC/crypto crates under `#![forbid(unsafe_code)]`).

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](../assets/multi-tier-cotis-isolation.svg)

## Fail-Closed `RuntimeClass` Mapping (`TierMapper::map` vs. `map_verified`)

`boasaba::TierMapper::map_verified(&RuntimeClassRequest, Option<&VerifiedTrustProof>)` enforces strict trust, `io_uring`, and storage durability boundaries before emitting a `quatiara::v0::AllocateCotisRequest` (wire package `ibitus.v0.CotisService`):

- **`TierMapper::map(req)`** calls `map_verified(req, None)` and therefore **unconditionally rejects** Tier 1 OCI (`"ibitus-oci"` / `"youki"`) with `MapperError::UnverifiedTrustedWorkload`—even when `trusted_workload == true`. Callers must verify an Ed25519 envelope via `TrustedWorkloadVerifier` (or `DefaultCriTranslator::with_trust_verifier(...)`) to mint a `VerifiedTrustProof`.

| External `runtime_class` | `WorkloadClass` | Target `quatiara::v0::CotisTier` | Enforced Security Rules |
| :--- | :--- | :--- | :--- |
| `"ibitus-oci"` / `"youki"` | `TrustedFirstParty` | `CotisTier::Oci` (`Oci`) | Requires verified `VerifiedTrustProof` (`map_verified`); rejected if `trusted_workload == false` (`UntrustedWorkloadInOci`), `requires_io_uring == true` (`IoUringRequiresMicrovm`), or any `disk_cache_mode` is set. |
| `"ibitus-firecracker"` / `"firecracker"` | `UntrustedEphemeral` | `CotisTier::MicrovmEphemeral` (`MicrovmEphemeral`) | Rejects `DiskCacheMode::Unspecified`; defaults `None` to `DiskCacheMode::Writeback`. |
| `"ibitus-ch"` / `"cloud-hypervisor"` | `StatefulMultiTenant` | `CotisTier::MicrovmStateful` (`MicrovmStateful`) | Same strict MicroVM `Writeback` / `Writethrough` / `DirectSync` durability invariant. |
| `"ibitus-wasi"` / `"wasi-0.3"` | `WasiCapability` | `CotisTier::WasiCapability` (`WasiCapability`) | Zero ambient authority; rejected if `requires_io_uring == true` or any `disk_cache_mode` is set. |
| Any unrecognized string | — | **Rejected** | `MapperError::UnknownRuntimeClass` — never falls back to shared-kernel containers. |

## Eliminating 9P at the Translation Boundary

`boasaba::cri::DefaultCriTranslator::translate_allocate` validates `sandbox_id`, `image_ref`, bounded resource caps (`memory_max_bytes` in `4 MiB..=1 TiB`, `pids_max` in `1..=65_536`, `cpu_period_micros` in `1_000..=1_000_000`, `cpu_quota_micros` in `1_000..=256_000_000`, `io_weight` in `1..=10_000`), shared `quatiara::validation` command/env/mount rules, optional workload SPIFFE URIs (`SpiffeId::parse`), and Ed25519 **`CotisSpec.trust_attestation` v2** envelopes (`TRUST_ATTESTATION_DOMAIN_V2`, byte-for-byte parity with `ibitus-os/crates/ocad`), and translates `ExternalMount` requests into private-namespace `quatiara::v0::PrivateMount` entries:

- `virtio_fs_dax = true` **fails closed** (`BridgeError::InvalidMount`) unless **both** `m.read_only == true` and the target tier is a MicroVM (`MicrovmEphemeral` / `MicrovmStateful`). It never silently clears `virtio_fs_dax`.
- Legacy 9P transport is never selected.

## Running the `boasaba-cri` Daemon (Kubernetes CRI v1, `v0.3.0` pre-tag)

Alongside the Rust library crate, `boasaba` ships the standalone **`boasaba-cri`** daemon (`src/bin/boasaba-cri.rs`) exposing Kubernetes CRI v1 `RuntimeService` and `ImageService` over a hardened `SO_PEERCRED`-checked UNIX Domain Socket (`--listen /run/boasaba/cri.sock`) using the least-privilege Cedar role **`orchestrator`**:

- **Core flags:** `--endpoint <URL>`, `--ca-cert`, `--client-cert`, `--client-key`, `--trust-domain`, `--sni`, `--spiffe-only`, `--trust-anchor <KID=BASE64_32B_KEY>`, `--default-runtime-handler` (default `ibitus-firecracker`), `--streaming-addr <LOOPBACK:PORT>` (`exec`/`attach`/`port-forward`), `--state-dir <DIR>` (`cri-state.json` restart persistence), and `--allowed-peer-uid <UID>`.
- **Fail-closed image & stream rules:** `PullImage` requires an explicit SHA-256 digest (`@sha256:...`), `RemoveImage` calls dedicated `StorageService.RemoveImage` (never destructive global prune), SVID/CA files hot-reload automatically across rotations, `oquenad` restarts trigger reconnect, and streaming errors propagate cleanly (never silent `200 OK`).
- **Protocol skew (`v0.2.0 <-> v0.3.0`):** Optional `v0.3.0` RPCs (`ListCotisStats`, etc.) return actionable `Unimplemented` diagnostics when talking to an `oquenad v0.2.0` node.
- **Live `critest v1.32.0` status:** `2/2` non-pull `Runtime info` conformance specs PASS against live `oquenad`/`ocad`/`pisasud`; unpinned `Image Manager` pulls are intentionally refused by the mandatory SHA-256 digest invariant.

> **Current scope note (`v0.3.0` verified on `main`, pre-tag):** `boasaba` provides the `#![forbid(unsafe_code)]` library crate (`TierMapper`, `DefaultCriTranslator`, LibFuzzer target, `BoasabaClient`) and the `boasaba-cri` daemon (`87.59%` line coverage, `31/0` `tier_mapper.rs`/`skew.rs` mutants caught). Tier 2 Firecracker/Cloud Hypervisor VMMs and Tier 3 WASI 0.3 execution inside `ocad` remain scheduled for `v0.4.0+`.
