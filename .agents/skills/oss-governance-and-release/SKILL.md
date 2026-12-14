---
name: oss-governance-and-release
description: "Audits Apache-2.0/OpenSSF posture, enforces DCO/deny/SBOM gates, runs bootstrap-github-repos.sh safely (--dry-run -> --execute), and cuts verifiable SemVer releases."
license: Apache-2.0
---

# Open-Source Governance & Verifiable Release Workflow (`ibitus-os`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Steps

1. **Pre-Publish OpenSSF & Apache-2.0 Audit:**
   - Verify `LICENSE`, `NOTICE`, `SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `.github/CODEOWNERS`, `deny.toml`, and `uirapia.toml`.
   - Confirm zero hardcoded secrets or private keys, valid DCO `Signed-off-by` trailers on recent commits (`git log -n 10 --format="%h %s%n%b"`), and run the unified pre-PR gate:
     ```bash
     ./scripts/verify.sh --strict
     ```

2. **Ordered Public Repository Creation & GitHub Hardening (`quatiara` -> `ibitus-os` -> `monangar` -> `boasaba`):**
   - Because `ibitus-os` and `boasaba` CI workflows check out `fike/quatiara`, **always publish `quatiara` first**.
   - Inspect the exact launch and branch-protection plan without modifying GitHub first:
     ```bash
     ./scripts/bootstrap-github-repos.sh --dry-run
     ```
   - Execute only after all four repositories pass clean-tree and gate checks:
     ```bash
     ./scripts/bootstrap-github-repos.sh --execute
     ```

3. **Confirm GitHub Repository Security Posture:**
   - Default branch `main` with branch protection requiring PR review (`CODEOWNERS`), linear history, `Verify DCO Signed-off-by`, repo CI status checks, and blocking force-pushes/deletions.
   - Enabled **Private Vulnerability Reporting**, **Dependabot alerts + security updates**, **Secret Scanning + Push Protection**, CodeQL, OpenSSF Scorecard, and GitHub Pages (`gh-pages`) on `ibitus-os`.

4. **Cut a Verifiable SemVer Release (`vX.Y.Z`):**
   - Update `CHANGELOG.md` (`## [X.Y.Z]`), run the unified pre-release gate `./scripts/release-check.sh --tag vX.Y.Z` (which validates SARIF 2.1.0 via `uirapia scan . --format sarif` and CycloneDX 1.6 SBOM via `uirapia sbom` when `uirapia >= 0.2.0` is installed), push an annotated SemVer tag `vX.Y.Z`, and verify `.github/workflows/release.yml` produces `SHA256SUMS.txt`, SLSA Build Provenance (`gh attestation verify`), and `SHA256SUMS.txt.sigstore.json` (`cosign verify-blob`).
