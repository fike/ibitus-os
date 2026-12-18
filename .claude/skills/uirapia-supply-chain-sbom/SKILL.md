---
name: uirapia-supply-chain-sbom
description: "Generates CycloneDX 1.6 SBOMs and OpenVEX v0.2.0 triage documents, inspects zero-Docker OCI container archives, and audits container/cloud supply-chain posture with Uirapia."
license: Apache-2.0
---

# Supply Chain, SBOM (`CycloneDX 1.6`), `OpenVEX v0.2.0` & Zero-Docker OCI Audits

Activate this skill when generating software inventories, auditing container image tarballs, preparing VEX compliance artifacts, or reviewing Kubernetes/Terraform supply-chain posture.

## 1. Software Bill of Materials (`CycloneDX 1.6`) & `OpenVEX v0.2.0`

- **MCP (`uirapia_sbom`):**
  - Fast lockfile-only inventory: `{"path": ".", "format": "cyclonedx", "with_vex": false}`.
  - Inventory + Workspace Import Reachability VEX: `{"path": ".", "format": "cyclonedx", "with_vex": true}`.
  - Standalone `OpenVEX v0.2.0` JSON-LD triage document: `{"path": ".", "format": "openvex"}`.
- **CLI equivalents:**
  - `uirapia sbom . --output bom.cdx.json` (fast lockfile-only path, exits `0`).
  - `uirapia sbom . --with-vex --output bom-vex.cdx.json` (embeds reachable vs. unreachable VEX).
  - `uirapia sbom . --with-vex --baseline .uirapia-baseline.json --output bom-filtered.cdx.json` (applies baseline/OpenVEX filtering across both `--format openvex` and `--format cyclonedx --with-vex`).
  - `uirapia scan . --format openvex > triage.openvex.json` (or `uirapia sbom . --format openvex -o triage.openvex.json`), reusable directly in `uirapia scan . --baseline triage.openvex.json`.
- Before exporting VEX statements, check `uirapia_advisories_status` (MCP) or `uirapia advisories status .` (CLI) so you know whether `.uirapia-advisories.json` contains fresh `OSV.dev` + `EPSS` + `CISA KEV` telemetry.

## 2. Zero-Docker Container Image Inspection (`uirapia image` / `uirapia_image_scan`)

Uirapia streams `.tar`, `.tar.gz`, and `.tar.zst` archives exported by `docker save` or `podman save` strictly in RAM (no Docker daemon, no disk extraction), folding OCI `.wh.*` whiteouts while auditing `apk`/`dpkg` OS packages, container app lockfiles, multi-layer deleted secrets, and `UIRAPIA-IMG-001..003` runtime/build posture:

- **MCP:** Call `uirapia_image_scan` with `{"path": "artifacts/app.tar.zst"}` (path must remain inside workspace root without symlinks).
- **CLI:**
  - Scan archive: `uirapia image app.tar.zst --fail-on high --format sarif -o image.sarif` (honors `[scan].fail_on` from workspace `uirapia.toml` when `--fail-on` is omitted).
  - Combined OS + app SBOM: `uirapia sbom --image app.tar.zst --with-vex --output image.cdx.json`.
  - Out-of-band live advisory sync (CLI-only): `uirapia advisories sync --image app.tar.zst`.
- Prioritize `UIRAPIA-IMG-002` (baked secrets in `config.Env` or build `history`), `UIRAPIA-IMG-003` (exposed admin ports `22`/`23`/`2375`, `LD_PRELOAD`, insecure build steps), `UIRAPIA-IMG-001` (root `User`), and `kev: true` OS/app CVEs.

## 3. Infrastructure Supply-Chain Posture

- Pair image inspection with `uirapia_scan` on deployment manifests to catch unpinned `:latest` Kubernetes images (`UIRAPIA-K8S-005`), privileged pods (`UIRAPIA-K8S-001..003`), wildcard RBAC (`UIRAPIA-K8S-004`), and public/unencrypted Terraform cloud resources (`UIRAPIA-TF-001..005`).
