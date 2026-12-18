---
name: uirapia-smart-triage
description: "Prioritizes SAST and SCA backlogs using Workspace Import Reachability, EPSS probability/percentile, and CISA KEV, recording audited decisions in OpenVEX or .uirapia-baseline.json."
license: Apache-2.0
---

# Risk-Based Vulnerability Triage (Reachability + EPSS + KEV)

## Prioritization Matrix

1. **Tier 1 — Immediate Blockers:** `reachable: true` in workspace source **AND** (`kev == true` OR `epss >= 0.10` / high `epss_percentile` OR high-confidence SAST injection, auth bypass, or live secret).
2. **Tier 2 — Scheduled Remediation:** `reachable: true` with `kev == false` and `epss < 0.10`, or high-severity IaC/CI/OCI container misconfigurations (`K8S-*`, `TF-*`, `IMG-*`, `GHA-*`).
3. **Tier 3 — Low Noise / Candidate VEX Suppression:** Transitive dependency marked `reachable: false` (not imported anywhere in the workspace across 16 lockfile formats including `pnpm-lock.yaml`, `yarn.lock`, and `bun.lock`), or strictly isolated non-production test fixtures. Note: `reachable` measures **Workspace Import Reachability**, so verify no dynamic/reflective load before marking `not_affected`.

## Checking Advisory Telemetry (Offline First)

- Always run `uirapia_advisories_status` (MCP) or `uirapia advisories status . --format json` (CLI) before making SCA triage claims. Check `cache_valid` and `sync_recommended`.
- `uirapia mcp` is strictly offline. If live `OSV.dev`, `FIRST.org` EPSS (`epss` + `epss_percentile`), and `CISA KEV` data is missing or stale, ask the operator to run `uirapia advisories sync .` (or `--no-enrich` for OSV-only) out-of-band.

## Recording Audited Triage Decisions (`uirapia_triage_vex`)

- Retrieve the canonical **64-character `SHA-256` hex `fingerprint`** (and optional `pkg:` `purl` for SCA findings) from `uirapia_scan` or `uirapia scan . --format json`.
- Call **`uirapia_triage_vex`** with:
  - `fingerprint` (required, 64-hex), `rule_id` (required), `status` (`not_affected` | `under_investigation` | `fixed` | `affected`), and `justification` (required, `>= 8` chars of technical rationale).
  - `vex_justification` (**only valid when `status == "not_affected"`**): one of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, or `inline_mitigations_already_exist`.
  - Optional `purl` (for SCA), `format` (`"baseline"` for auto-discovered `.uirapia-baseline.json`, or `"openvex"` for standards-interoperable `OpenVEX v0.2.0` JSON-LD), and `baseline_path` (workspace-confined `.json`; `uirapia_triage_vex` refuses overwriting an existing `baseline`-schema file as `openvex`).
- Note that `not_affected` and `fixed` (plus external OpenVEX aliases `false_positive` and `resolved_with_pedigree`) suppress matching findings under `--baseline` (with last-matching-statement precedence for repeated statement IDs/product rules, and full `(type, namespace, name, version)` `pkg:` PURL coordinate matching in `OpenVEX`); `under_investigation` and `affected` remain active and blocking with `vex_status` annotations.
