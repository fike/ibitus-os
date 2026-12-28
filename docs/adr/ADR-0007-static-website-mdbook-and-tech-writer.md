# ADR-0007: Static Website, Zero-Duplication `mdBook` Portal, and Tech Writer Agent Harness

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-13
- **License:** Apache-2.0

## Context

IbitusOS spans four coordinated repositories (`quatiara`, `ibitus-os`, `monangar`, and `boasaba`) with strict zero-shell, Rust memory-safety (`#![forbid(unsafe_code)]`), and supply-chain verification rules (`uirapia`, `cargo-deny`, `cargo-mutants`, OpenSSF Scorecard). Publishing project documentation requires both:

1. **Dual-Mode Experience (`Persuade` + `Read`):** Visitors evaluating IbitusOS need an immediate architectural landing bench showing verified latency and memory numbers (historical `v0.1.0` baseline: `6.211 s` PoC-1 / `6.163 s` Dogfood cold boot, `0.75–0.79 MiB` PID 1 RSS; current `v0.2.0`: `5.723 s` PoC-1 / `5.475 s` Dogfood cold boot, `1.28–1.39 MiB` PID 1 RSS, PQ-TLS 1.3 mTLS + Cedar PEP), while engineers adopting or contributing need a searchable **Diátaxis** portal (`tutorials/`, `how-to/`, `reference/`, `explanation/`, `security/`, `adr/`).
2. **Supply-Chain & Zero-Duplication Discipline:** Introducing Node.js documentation frameworks (`Docusaurus`, `VitePress`, `Astro`) or external runtime CDNs would add hundreds of transitive dependencies and conflict with the minimal zero-bloat engineering philosophy of IbitusOS.

## Considered Alternatives

1. **Node.js Static Site Generator + SPA Docs:** Large `node_modules` dependency footprint and build churn unrelated to a Rust/Linux OS workspace. **Rejected.**
2. **Stock `mdBook` Alone at `/`:** Good reference manual, but lacks a high-clarity first-viewport architectural summary, interactive PoC workflow switcher, and brand identity (`ybytu` atmospheric basalt calibration palette). **Rejected.**
3. **Hybrid Zero-Dependency HTML/CSS/JS Landing Site (`site/`) + Custom-Themed `mdBook` (`site/mdbook/` -> `/docs/`) + `scripts/build-site.sh` + Cross-Repo `tech-writer` Harness:** Uses pure standards-based web platform primitives, compiles `docs/` directly with zero Markdown duplication, self-hosts fonts cleanly, and automates synchronization via `tech-writer` subagent/skill rules across all four repositories. **Selected.**

## Decision

1. **Flagship Landing Portal in `ibitus-os` (`site/`):**
   - `site/index.html`, `site/404.html`, `site/styles/main.css`, `site/scripts/main.js`, `site/assets/favicon.svg`, `site/assets/fonts/*.woff2`, `site/.well-known/security.txt`, and `site/.nojekyll` provide a pure zero-CDN static website under the *Atmospheric Wind & Basalt Bedrock* palette.
   - Companion repositories (`quatiara`, `monangar`, `boasaba`) maintain concise README/doc hubs linking back to the unified documentation portal (`https://fike.github.io/ibitus-os/docs/`) alongside repository-scoped `tech-writer` harnesses.
2. **Zero-Duplication `mdBook` Documentation (`docs/SUMMARY.md` + `site/mdbook/`):**
   - `site/mdbook/book.toml` sets `src = "../../docs"` so `docs/` serves both GitHub browsing and the compiled `/docs/` portal using shared theme overrides (`ibitus-book.{css,js}`).
3. **Deterministic Assembly & GitHub Pages Workflow (`scripts/build-site.sh` + Sumex CI):**
   - `scripts/build-site.sh` cleans `.site-dist/`, copies static assets, builds `mdbook`, stamps deterministic content hashes onto CSS/JS links across HTML files, validates required outputs, and verifies every local link across `docs/` and `.site-dist/`.
   - Sumex CI (`.sumex/pipeline.ts`) runs `verify-site` on pull requests and `publish-gh-pages` to publish to `gh-pages` automatically on `main` `post_merge` (without requiring a release tag) or manual dispatch.
4. **Cross-Repo Tech Writer Harness & Empirical Truth Rules (`PRODUCT.md`, `DESIGN.md`, `.agents/`):**
   - Repository-tailored `tech-writer` subagents and `tech-writer-docs` skills across `ibitus-os`, `quatiara`, `monangar`, and `boasaba` enforce factual separation between implemented `v0.2.0` capabilities (`ipisd`, `ibitus-cotis-rt`, `oquenad`, `pisasud` streaming OTA/Cosign/detached-verity `sysext`/3-fail UEFI rollback, `arond` TPM2 HMAC unseal/quotes/`ntpd-rs` NTS/auto SVID, `pisand` WireGuard netlink/DHCPv4/SLAAC/DNS, `ocad` Tier 1 + Debug PTY, `maiand` `pstore`/hardware/`WatchEvents`/OpenMetrics/OTLP/`ustar`, `tecus` migrations, `ibctl`, `quatiara`, `monangar` UKI/`dm-verity`/`ext4`/LUKS2/`sysext`, `boasaba` mTLS bridge) and remaining Phase 2–4 capabilities (Firecracker/Cloud Hypervisor VMMs, WASI 0.3 runtime, `raicus` eBPF `sockmap`/LSM, `asoium` L4 proxy, dual-SPIRE HA servers, full remote TUF metadata repo, and Horizon 2 Asterinas).

## Consequences

- **Positive:** Zero `npm` or extra `Cargo.toml` dependencies; zero Markdown duplication; clean Uirapia SAST/Secrets compliance (zero `.innerHTML`, `eval`, or external URLs); deterministic asset cache busting.
- **Trade-offs:** Local full-site assembly requires `mdbook` (`0.5.x`) on `PATH`, while `docs/` remains natively browseable directly in Git without extra tools.
