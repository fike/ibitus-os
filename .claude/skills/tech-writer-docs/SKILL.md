---
name: tech-writer-docs
description: "Authors, reviews, and synchronizes IbitusOS Diataxis docs (docs/), mdBook navigation (docs/SUMMARY.md), cross-repo READMEs, and the static portal (site/). Use when editing guides, diagrams, or site HTML/CSS/JS."
license: Apache-2.0
---

# Technical Writing & Site Synchronization

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Workflow

1. **Select Target Surface & Mode:**
   - **Documentation (`Read` mode):** Place learning guides in `docs/tutorials/`, task recipes in `docs/how-to/`, exact specs in `docs/reference/`, conceptual/benchmark rationale in `docs/explanation/`, security cases in `docs/security/`, and ADRs in `docs/adr/`.
   - **Website (`Persuade` mode):** Edit `site/index.html`, `site/404.html`, `site/styles/main.css`, `site/scripts/main.js`, or `site/mdbook/theme/` while honoring `PRODUCT.md` and `DESIGN.md`.

2. **Audit Ground Truth Before Writing:**
   - Verify CLI flags directly in `crates/ibctl/src/main.rs`, `crates/{oquenad,ipisd}/src/cli.rs`, and `crates/{arond,pisasud,pisand,ocad,maiand}/src/server.rs`, and RPC/policy contracts in `https://github.com/fike/quatiara` (`proto/`, `wit/`, `policy/`).
   - Cross-check PoC-1 & Dogfood measurements against `../monangar/benchmarks/poc1-gate.toml` and verified test outputs (`5.723 s` PoC-1 / `5.475 s` 6-Cotis Dogfood cold boot, `1.28–1.39 MiB` `ipisd` RSS, Linux `6.12.121` KSPP). Always label Phase 2–4 capabilities explicitly as planned.

3. **Keep Navigation & Cross-Links Synchronized:**
   - Register every added or renamed page in both `docs/README.md` and `docs/SUMMARY.md`.
   - Ensure no broken relative links exist across `docs/` or `.site-dist/`.

4. **Enforce Web Accessibility, Craft Floor & Zero-CDN JS (`site/`):**
   - Preserve `<meta name="color-scheme" content="light dark">`, single-row scrollable `focusgroup` tabs, `hidden="until-found"` panels with padding inside `.panel-inner`, `<caption>` inside every `.data-table`, `<h2>` inside `<dialog>`, runnable-only `command="--copy"` targets, root-scoped `/ibitus-os/...` paths in `site/404.html`, and `--mono-font` override in `site/mdbook/theme/ibitus-book.css`.
   - Never use `.innerHTML`, `.outerHTML`, `eval()`, `new Function()`, external font/script CDNs, gradient text, eyebrow kickers, or unpinned workflow actions.
   - Keep `PRODUCT.md`, `DESIGN.md`, and `.impeccable/surfaces/site-index-html.md` synchronized with any visual or metric update.

5. **Build & Verify Before Finishing:**
   ```bash
   ./scripts/build-site.sh
   ./scripts/test-sync-agents.sh
   shellcheck scripts/build-site.sh scripts/sync-agents.sh scripts/test-sync-agents.sh
   uirapia scan .
   ```
   When `impeccable` is installed locally, also run `impeccable detect --json site/`.
