# How to Prepare OSS Governance & Launch the Public Repositories

<!-- SPDX-License-Identifier: Apache-2.0 -->

Every IbitusOS repository follows **OpenSSF Best Practices**, **Apache License 2.0**, and **Developer Certificate of Origin (DCO)** sign-off (`git commit -s`). This guide covers pre-publish verification, the mandatory creation order across the four sibling repositories, GitHub security hardening, and cutting verifiable SemVer releases.

## 1. Pre-Publish Governance Checklist (All Four Repositories)

Before publishing or tagging any repository (`quatiara`, `ibitus-os`, `monangar`, `boasaba`), verify that all baseline governance artifacts and automated checks pass locally:

- **Legal & Governance Files:** `LICENSE` (`Apache-2.0`), `NOTICE`, `SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `.github/CODEOWNERS`.
- **Supply-Chain & Policy Manifests:** `deny.toml` (Rust license/advisory allowlists in `quatiara`, `ibitus-os`, `boasaba`), `uirapia.toml` (`fail_on = "medium"`, `git_history = "auto"`, and `[advisories]` across all four repositories), and `.uirapia-baseline.json` (OpenVEX v0.2.0 audited triage for transitive advisories in the three Rust repositories).
- **Automated Steward & Harness:** Every repository includes `.agents/subagents/release-governance-steward.md`, `.agents/subagents/uirapia-appsec-reviewer.md`, `.agents/skills/oss-governance-and-release/SKILL.md`, and the Uirapia v0.3.0 AppSec skills pack, projected cleanly via `./scripts/test-sync-agents.sh`.
- **Two-Plane Hybrid CI/CD (Sumex Primary + Minimal GitHub Actions OIDC):** All four repositories run their primary verification, AppSec SARIF (`uirapia scan . --format sarif` with `distiller: "sarif"`), local OpenSSF Scorecard (`scripts/run-scorecard.sh`), offline deterministic release packaging / CycloneDX 1.6 SBOM (`scripts/package-release.sh --offline`), optional `post_merge` Code Scanning SARIF upload (`scripts/upload-sarif.sh`), and `gh-pages` publishing (`ibitus-os/scripts/publish-gh-pages.sh`) from `.sumex/pipeline.ts` (`pre_pr` -> `post_merge` -> `release` -> `scheduled`). GitHub Actions retains `.github/workflows/dco.yml`, `.github/workflows/scorecard.yml` (official OIDC publication to `api.securityscorecards.dev`), `.github/workflows/codeql.yml` (`SAST`), and `.github/workflows/release.yml` (keyless Cosign OIDC + GitHub SLSA Attestations), with actions pinned to 40-character commit SHAs and minimal `permissions`.

Run the unified pre-PR and pre-release gates per repository:

```bash
# In quatiara, ibitus-os, monangar, and boasaba:
./scripts/verify.sh --strict
./scripts/release-check.sh --tag v0.2.0
```

Look up per-check details in `AGENTS.md` and `.sumex/pipeline.ts` (`pre_pr` -> `post_merge` -> `release` -> `scheduled` stages).

## 2. Mandatory Public Launch Order (`quatiara` First)

`ibitus-os` and `boasaba` consume `fike/quatiara` via a pinned `git` dependency + `rev` commit SHA in `Cargo.toml` (declared under `allow-git` in `deny.toml`), so CI and Sumex `VirtualWorkspace` runs do not require a sibling `../quatiara` checkout. Still, create and push repositories in dependency order so the pinned upstream repository exists first:

1. `fike/quatiara`
2. `fike/ibitus-os`
3. `fike/monangar`
4. `fike/boasaba`

## 3. Running `bootstrap-github-repos.sh` Safely

`ibitus-os/scripts/bootstrap-github-repos.sh` automates ordered creation, branch protection, and GitHub security posture setup. It defaults to `--dry-run` (making zero GitHub API calls or git remote mutations) and refuses `--execute` if any repository has uncommitted changes or lacks a `Signed-off-by:` trailer on `HEAD`.

1. **Inspect the full pre-flight audit and launch plan (`--dry-run`):**

   ```bash
   cd ibitus-os
   ./scripts/bootstrap-github-repos.sh --dry-run
   ```

2. **Execute creation and hardening when ready to publish (`--execute`):**

   ```bash
   cd ibitus-os
   ./scripts/bootstrap-github-repos.sh --execute
   ```

## 4. Applied GitHub Security & Repository Hardening

When executed, `./scripts/bootstrap-github-repos.sh --execute` configures the following controls idempotently across all four repositories:

- **Repository Policy:** Public visibility, wikis/projects disabled, automatic branch deletion on merge, squash/rebase merges allowed (merge commits disabled), and curated discovery topics.
- **`main` Branch Protection:** Requires pull requests with `CODEOWNERS` approval, dismissed stale reviews, conversation resolution, linear history, `Verify DCO Signed-off-by`, the repository's primary CI status check, and blocks force-pushes and deletions.
- **Security Alerts & Disclosures:** Enables Dependabot vulnerability alerts, Dependabot automated security updates, Private Vulnerability Reporting (matching `SECURITY.md`), and secret scanning with push protection.
- **GitHub Pages (`ibitus-os`):** Serves GitHub Pages from the `gh-pages` branch published idempotently by Sumex `post_merge` (`scripts/publish-gh-pages.sh`).

## 5. Cutting a Verifiable SemVer Release (`vX.Y.Z`)

1. Move validated `[Unreleased]` items into `## [X.Y.Z] - YYYY-MM-DD` in `CHANGELOG.md` and commit with `git commit -s`.
2. Run the unified pre-release parity gate (validates `verify.sh --strict`, OpenSSF files, workflow pinning/injection, DCO commit history, relative links, SemVer/tag parity, coverage `>= 80%`, `uirapia >= 0.3.0` SARIF 2.1.0 via `uirapia scan . --git-history=auto --format sarif`, `uirapia advisories status`, CycloneDX 1.6 `--with-vex` SBOM, and OpenVEX v0.2.0 triage):

   ```bash
   ./scripts/release-check.sh --tag v0.2.0
   ```

   To sync live OSV/EPSS/KEV advisories and inspect a standalone CycloneDX 1.6 SBOM with VEX directly (requires `uirapia >= 0.3.0`):

   ```bash
   mkdir -p .site-dist
   uirapia advisories sync .
   uirapia sbom . --format cyclonedx --with-vex --baseline .uirapia-baseline.json --output .site-dist/sbom.cdx.json
   ```

3. Tag and push the SemVer release (`vX.Y.Z`) in dependency order (`quatiara` first when bumping contracts):

   ```bash
   git tag -a v0.2.0 -m "IbitusOS v0.2.0"
   git push origin v0.2.0
   ```

4. Wait for `.github/workflows/release.yml` to publish the deterministic release archive (`ibitus-os-v0.2.0-x86_64-linux.tar.gz`), CycloneDX 1.6 SBOM (`ibitus-os-v0.2.0.cdx.json`), `SHA256SUMS.txt`, GitHub **SLSA Build Provenance** attestations (for the archive and SBOM subjects inside `SHA256SUMS.txt`), and keyless **Sigstore Cosign** bundle (`SHA256SUMS.txt.sigstore.json`, with automatic failover to Sigstore Rekor v2 + TSA). Note that `scripts/package-release.sh --publish` (Sumex/local plane) signs with keyed `COSIGN_KEY` and does **not** emit GitHub SLSA Build Provenance. Verify GitHub Actions release artifacts locally:

   ```bash
   sha256sum -c SHA256SUMS.txt
   gh attestation verify ibitus-os-v0.2.0-x86_64-linux.tar.gz --repo fike/ibitus-os
   gh attestation verify ibitus-os-v0.2.0.cdx.json --repo fike/ibitus-os
   cosign verify-blob \
     --bundle SHA256SUMS.txt.sigstore.json \
     --certificate-identity-regexp '^https://github\.com/fike/ibitus-os/\.github/workflows/release\.yml@refs/tags/v0\.2\.0$' \
     --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
     SHA256SUMS.txt
   ```
