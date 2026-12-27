# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

**IbitusOS (`ibitus-os`)** implements PID 1 supervision, TLS 1.3 mTLS termination, Cedar policy enforcement, transactional update sagas, and workload isolation primitives. Security vulnerabilities in any workspace crate are **P0 priorities**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` / `main` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/ibitus-os/security/advisories/new)**, including:
1. Affected crate (`tecus`, `ibitus-cotis-rt`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`, or `ebpf/raicus`).
2. Minimal reproduction payload or configuration.
3. Impact assessment (PID 1 crash/leak, mTLS verification bypass, Cedar authorization bypass, cgroup v2 escape, or WAL tampering).

### Response Targets (OpenSSF Best Practices)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days**.

## In-Scope Security Invariants

- **Bounded PID 1 (`ipisd`):** Synchronous `rustix` supervision without `tokio`, TLS, or unbounded event queues; `init.scope` leaf enforcement for cgroup v2 and `forbidden_paths` rejection of shell/SSH binaries.
- **Mandatory TLS 1.3 mTLS (`oquenad`):** Rejects unencrypted and unauthenticated client streams on both UDS and TCP; extracts and validates a single SPIFFE SAN URI before invoking `quatiara` Cedar PEP.
- **Zero Embedded Secrets:** All test certificates are synthesized ephemerally at runtime via `rcgen`; no private keys or static tokens exist in source control.
- **Durable Transactional Sagas (`tecus`):** Schema-versioned append-only JSONL WAL flushed via `sync_data()` with deterministic reverse-order compensation.
