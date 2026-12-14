---
name: mtls-cedar-and-saga-patterns
description: "Guide for implementing TLS 1.3 PQ mTLS handlers in oquenad/ibctl, Cedar default-deny PEP checks, and durable tecus WAL sagas."
license: Apache-2.0
---

# mTLS, Cedar PEP & Durable Sagas (`oquenad`, `ibctl`, `tecus`)

Follow these rules when updating RPC handlers, TLS transport code, or transactional sagas:

1. **TLS 1.3 PQ Only (`aws-lc-rs`):** Configure `ServerConfig` and `ClientConfig` with `builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))` and `&[&TLS13]`. Parse PEMs via `rustls_pki_types::pem::PemObject` (never `rustls-pemfile`).
2. **SPIFFE & Cedar PEP:** Reject peer certificates missing or duplicating `spiffe://` SAN URIs (`x509-parser`). Gate every RPC through `authorize_request` before mutating state.
3. **Dynamic Ephemeral PKI in Tests:** Generate CA, server, and client certificates at test runtime with `rcgen`. Never commit PEM literals.
4. **Durable Sagas (`tecus`):** Assign explicit `SagaStep` `execute` + `compensate` actions, flush WAL events with `sync_data()`, and verify crash/torn-tail recovery tests remain green.
