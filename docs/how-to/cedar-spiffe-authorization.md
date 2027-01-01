# How to Authorize Calls with PQ-mTLS and Cedar

<!-- SPDX-License-Identifier: Apache-2.0 -->

IbitusOS enforces **zero unauthenticated endpoints**. Every gRPC call entering `oquenad` (the API gateway, over Unix Domain Socket `--uds` or TCP `--listen`) passes through three sequential gates before reaching any service handler (`arond` = identity & TPM daemon; `ibitus-cotis-rt` = shared local UDS auth runtime; `quatiara` = API contracts & Cedar policies):

1. **Transport Authentication (`oquenad::tls`):** Mandatory TLS 1.3 backed by `rustls` with the `aws_lc_rs` post-quantum key-exchange provider and strict client certificate verification (`WebPkiClientVerifier`). By default (`--require-pq true`), key exchange is restricted strictly to hybrid ML-KEM groups (`X25519MLKEM768`, `SECP256R1MLKEM768`); pass `--require-pq false` only if an older peer lacks ML-KEM.
2. **Authorization (`oquenad::auth` + `quatiara::policy`):** Extracts the peer's single `spiffe://` Uniform Resource Identifier (URI) SAN via `x509-parser`, validates `principal.trust_domain == resource.trust_domain`, derives role attributes from the SPIFFE path, and evaluates Cedar default-deny policies (`default-deny.cedar`) merged unconditionally with `immutable-forbid.cedar` (or hot-swapped via an Ed25519-signed `SignedPolicyBundle`).
3. **Internal UDS Peer Attestation (`ibitus-cotis-rt`):** After Cedar permits an RPC, `oquenad` forwards it over hardened `0600`/`0660` Unix Domain Sockets (`0700`/`0750` parent dirs, symlink refusal) to backend System Cotes, which verify kernel `SO_PEERCRED` effective UID (and optional exact or hierarchical `/proc/<pid>/cgroup` path-component boundaries, never raw substrings) via `PeerAuthPolicy` *before* accepting gRPC frames. Delegated `arond` `MintJwtSvid` calls additionally require matching `--gateway-peer-uid`.

> **Concrete walkthrough:**
> 1. An operator with `spiffe://ibitus.internal/role/operator/alice` runs `ibctl cotis debug --target web-01 --image local://diag --ttl 300`.
> 2. `oquenad` verifies PQ-TLS 1.3, extracts `roles = ["operator"]` and `trust_domain = "ibitus.internal"`, and confirms `default-deny.cedar` permits `CotisDebug`.
> 3. `immutable-forbid.cedar` checks `web-01` is not a System Cotis or host root and `1 <= 300 <= 900`, then dispatches to `ocad`.
> 4. Targeting `oquenad` or passing `--ttl 1200` triggers `immutable-forbid.cedar` and returns `PermissionDenied`.

![IbitusOS PQ-mTLS Gateway, Cedar Default-Deny Engine, and arond Factotum Custody](../assets/authz-mtls-cedar-arond.svg)

## How SPIFFE Role Mapping Works

In `quatiara/src/spiffe.rs`, `SpiffeId::parse` rejects malformed trust domains (`> 255` bytes, empty, or non-lowercase characters), userinfo (`@`), query/fragment components, empty or `.`/`..` path segments, trailing slashes, and URIs exceeding `2048` bytes (while allowing bare trust-domain URIs with empty paths per the SPIFFE ID specification). Separately, `oquenad::tls::extract_spiffe_id` rejects client certificates with zero or multiple `spiffe://` URI SANs:

| Client SPIFFE URI Pattern | Extracted Role (`roles`) | Allowed Baseline Actions (`default-deny.cedar`) |
| :--- | :--- | :--- |
| `spiffe://<td>/role/operator/<name>` | `"operator"` | Baseline `v0.1.0` actions (`NodeRead`, `NodeAdmin`, `CotisManage`, `AronRead`, `AronMintJwt`, `PisanManage`, `InspectRead`, `PisasuRead`, `PisasuUpdate`, `StorageManage`, `CotisDebug`) plus `v0.2.0`: `NodeReset`, `NodeConfigApply`, `PolicyBundleInstall`, `BreakGlassOverride`, `HardwareRead`, `AronAttest`, `PisanRead`, `PisasuSysextManage`, `StorageRead`, `StorageRecoveryEscrow`, `CotisRead`, `InspectExportUnsanitized`, `InspectCapture` |
| `spiffe://<td>/role/auditor/<name>` | `"auditor"` | `NodeRead`, `AronRead`, `AronAttest`, `InspectRead`, `HardwareRead`, `PisasuRead`, `PisanRead`, `StorageRead`, `CotisRead` |
| `spiffe://<td>/role/updater/<name>` | `"updater"` | `NodeRead`, `PisasuRead`, `PisasuUpdate`, `PisasuSysextManage` |
| `spiffe://<td>/role/debugger/<name>` | `"debugger"` | `NodeRead`, `InspectRead`, `HardwareRead`, `CotisRead`, `CotisDebug` (`1..=900 s` TTL forbid) |
| Any other valid URI (e.g. `spiffe://<td>/workload/web`) | `[]` | **Denied everywhere** (`Code::PermissionDenied`) |

## Non-Negotiable Pinned `forbid` Guardrails (`immutable-forbid.cedar`)

Even if an Ed25519-signed `SignedPolicyBundle` is hot-swapped via `ibctl node install-policy`, `quatiara/policy/cedar/immutable-forbid.cedar` is compiled in and merged unconditionally into every `PolicyEvaluator`. IbitusOS chose **AWS Cedar** for strict schema validation, fast non-Turing-complete evaluation, and formal semantics where **`forbid` always overrides `permit`** (unlike ad-hoc RBAC or general-purpose scripting engines):

- **Cross-trust-domain deny:** Rejects any request where `principal.trust_domain != resource.trust_domain`.
- **Host-root protection (all actions):** Rejects **every** action targeting `resource.is_host_root` on both `Ibitus::Node` and `Ibitus::Cotis`.
- **System Cotis protection (all Cotis-scoped actions):** Rejects **every** `Ibitus::Cotis` action (`CotisRead`, `CotisManage`, `CotisDebug`, `AronMintJwt`, `InspectCapture`, `InspectExportUnsanitized`) when `resource.is_system_cotis == true`.
- **Debug Cotis TTL bound:** Rejects `CotisDebug` when `context.ttl_seconds <= 0 || context.ttl_seconds > 900`.
- **M-of-N `BreakGlassOverride`:** Rejects emergency overrides unless `context.break_glass_quorum >= 2`, `context.break_glass_approvals >= context.break_glass_quorum`, and `1 <= context.ttl_seconds <= 900`.

## Hot Certificate & Policy Rotation Without Restarting `oquenad`

![IbitusOS Trust Chain, Separate Keyrings and Key Custody Boundaries](../assets/trust-chain-and-key-custody.svg)

- **Manual `SIGHUP` reload (`oquenad`):** Wraps `rustls::server::ResolvesServerCert` in `ReloadableCertResolver`. Sending **`SIGHUP`** re-reads `--server-cert` and `--server-key` and swaps the leaf chain atomically without dropping listeners (`100` consecutive rotations verified with zero failed handshakes).
- **Automatic X.509-SVID rotation (`arond`, `v0.2.0`):** With `--acme-endpoint`, `--svid-cert`, and `--svid-key`, `arond` renews leaf certificates at `1/3` lifetime remaining, validates the CA chain, writes atomically with rollback on failure, and `oquenad` hot-reloads via its TLS file watcher (or `SIGHUP`).
- **Offline-expired X.509-SVID recovery (`v0.3.0`, `#163`):** Configure `--acme-reenroll-endpoint` (`unix://` or server-auth PQ-TLS 1.3 `https://` + live TPM-AK `TPM2_Quote`) so nodes offline past leaf `notAfter` recover without disabling `--require-nts` or TPM custody. See [Production PKI Bootstrap & Offline SVID Recovery](pki-bootstrap-and-svid-recovery.md).
- **Dynamic Policy Bundles (`v0.2.0`):** `ibctl node install-policy --file <PATH>` verifies monotonic `revision` and Ed25519 signatures before swapping active `permit` rules live while keeping `immutable-forbid.cedar` pinned.

## Authoring Custom Cedar Policies & `SignedPolicyBundle`s

Use Cedar `permit` rules scoped to `Ibitus::Principal`, `Ibitus::Action`, and `Ibitus::Node`/`Ibitus::Cotis` from `ibitus.cedarschema`. Every custom policy set passes `ValidationMode::Strict`, rejects Cedar policy templates (`?principal` / `?resource`), and is always merged with `immutable-forbid.cedar`:

```cedar
// Allow read-only hardware inventory for a dedicated "sre-ro" role in the same trust domain
permit (
    principal,
    action in [Ibitus::Action::"NodeRead", Ibitus::Action::"HardwareRead"],
    resource is Ibitus::Node
) when {
    principal.roles.contains("sre-ro") && principal.trust_domain == resource.trust_domain
};
```

| Rust Loader (`quatiara::policy`) | Behavior on `default-deny.cedar` | Behavior on `immutable-forbid.cedar` |
| :--- | :--- | :--- |
| `PolicyEvaluator::from_sources(...)` | **Replaces** baseline `permit` rules with your custom Cedar text | **Always pinned** (cannot be removed) |
| `PolicyEvaluator::with_additional_policies(...)` | **Additive** — keeps baseline `permit` rules and adds yours | **Always pinned** (cannot be removed) |

When shipping a dynamic update to `oquenad`:

1. Keep policy source `<= 256 KiB` and strictly valid against `ibitus.cedarschema` (no `?principal` templates).
2. Sign the canonical payload prefixed with **`ibitus-policy-bundle-v2\0`** using a key registered in `--policy-trust-anchors` (never reuse a key from `--break-glass-trust-anchors`).
3. Increment `revision` monotonically and verify offline before applying:

```bash
ibctl node install-policy --file signed-policy-bundle.json --dry-run
ibctl node install-policy --file signed-policy-bundle.json
```

> **Testing rule:** Never commit static PEM certificates or private keys in source or fixtures. All integration tests generate ephemeral certificates at runtime with `rcgen`.
