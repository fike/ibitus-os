# `arond` — Factotum Identity & TPM 2.0 System Cotis

<!-- SPDX-License-Identifier: Apache-2.0 -->

`arond` (*arõ* — "watch, guard") confines private signing keys and direct `/dev/tpmrm0` CRB access inside a single `#![forbid(unsafe_code)]` System Cotis.

- **Key entrypoints:** `src/server.rs`, `src/tpm.rs`, `src/jwt.rs`, `src/clock.rs`
- **Capabilities (`v0.2.0`):** Encrypted HMAC `TPM2_Unseal`, signed `GetAttestationQuote`, `tpm2-srk-aead` ES256 JWT-SVID minting, `ntpd-rs` NTS clock gate (`--require-nts`), auto X.509-SVID renewal, and optional `GET /.well-known/jwks.json`.
- **Docs:** [Component Architecture](../../docs/explanation/components-deep-dive.md) · [CLI & Daemons Reference](../../docs/reference/cli-and-daemons.md)

```bash
cargo test -p arond --locked
```
