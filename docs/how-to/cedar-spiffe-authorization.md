# How to Authorize Calls with PQ-mTLS and Cedar

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS enforces **zero unauthenticated endpoints**. Every gRPC call to `oquenad` (whether over Unix Domain Socket `--uds` or TCP `--listen`) passes through two sequential gates before reaching any service handler:

1. **Transport Authentication (`oquenad::tls`):** Mandatory TLS 1.3 backed by `rustls` with the `aws_lc_rs` post-quantum key-exchange provider and strict client certificate verification (`WebPkiClientVerifier`). Passing `--require-pq` restricts key exchange strictly to hybrid ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`).
2. **Authorization (`oquenad::auth` + `quatiara::policy`):** Extracts the peer's single `spiffe://` Uniform Resource Identifier (URI) SAN via `x509-parser`, derives role attributes from the SPIFFE path, and evaluates Cedar default-deny policies (`default-deny.cedar`).
3. **Internal UDS Peer Attestation (`ibitus-cotis-rt`):** After Cedar permits an RPC, `oquenad` forwards it over hardened `0600`/`0660` Unix Domain Sockets (`0700`/`0750` parent dirs, symlink refusal) to backend System Cotes, which verify kernel `SO_PEERCRED` effective UID (and optional `/proc/<pid>/cgroup` substrings) via `PeerAuthPolicy` *before* accepting gRPC frames. Delegated `arond` `MintJwtSvid` calls additionally require matching `--gateway-peer-uid`.

![IbitusOS PQ-mTLS Gateway, Cedar Default-Deny Engine, and arond Factotum Custody](../assets/authz-mtls-cedar-arond.svg)

## How SPIFFE Role Mapping Works

In `quatiara/src/spiffe.rs`, `SpiffeId::parse` rejects malformed trust domains (`> 255` bytes, empty, or non-lowercase characters), userinfo (`@`), query/fragment components, empty or `.`/`..` path segments, trailing slashes, and URIs exceeding `2048` bytes (while allowing bare trust-domain URIs with empty paths per the SPIFFE ID specification). Separately, `oquenad::tls::extract_spiffe_id` rejects client certificates with zero or multiple `spiffe://` URI SANs:

| Client SPIFFE URI Pattern | Extracted Role (`roles`) | Allowed Baseline Actions (`default-deny.cedar`) |
| :--- | :--- | :--- |
| `spiffe://<td>/role/operator/<name>` | `"operator"` | `NodeRead`, `NodeAdmin`, `CotisManage`, `AronRead`, `AronMintJwt`, `PisanManage`, `InspectRead`, `PisasuRead`, `PisasuUpdate`, `StorageManage`, `CotisDebug` (`1..=900 s` TTL forbid) |
| `spiffe://<td>/role/auditor/<name>` | `"auditor"` | `NodeRead`, `AronRead`, `InspectRead`, `PisasuRead` |
| `spiffe://<td>/role/updater/<name>` | `"updater"` | `NodeRead`, `PisasuRead`, `PisasuUpdate` |
| `spiffe://<td>/role/debugger/<name>` | `"debugger"` | `NodeRead`, `InspectRead`, `CotisDebug` (`1..=900 s` TTL forbid) |
| Any other valid URI (e.g. `spiffe://<td>/workload/web`) | `[]` | **Denied everywhere** (`Code::PermissionDenied`) |

## Non-Negotiable Cedar `forbid` Guardrail

Even when a principal holds `operator` or `debugger` roles, `quatiara/policy/cedar/default-deny.cedar` contains a hard `forbid` rule guarding `CotisDebug`:

```cedar
forbid (
    principal,
    action == Ibitus::Action::"CotisDebug",
    resource
) when {
    resource.is_system_cotis || resource.is_host_root || context.ttl_seconds > 900 || context.ttl_seconds <= 0
};
```

An ephemeral Debug Cotis can never attach to `ipisd` or any System Cotis, can never target the host root namespace, and must keep `ttl_seconds` strictly within `1..=900` seconds (`<= 0` or `> 900` is forbidden).

## Hot Certificate Rotation Without Restarting `oquenad`

`oquenad` wraps `rustls::server::ResolvesServerCert` in `ReloadableCertResolver` (protected by `Arc<RwLock<Arc<CertifiedKey>>>`). Sending **`SIGHUP`** to `oquenad` re-reads `--server-cert` and `--server-key` and atomically swaps the leaf chain for subsequent handshakes without draining listeners or restarting the process (rejecting invalid reloads safely while preserving the active key). In `crates/oquenad/tests/mtls_uds_integration.rs`, 100 consecutive PEM rotations complete with zero failed handshakes.

> **Testing rule:** Never commit static PEM certificates or private keys in source or fixtures. All integration tests generate ephemeral certificates at runtime with `rcgen`.
