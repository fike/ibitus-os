---
version: 1
slug: "site-index-html"
primary_target: "site/index.html"
related_targets:
  - "site/404.html"
  - "site/styles/main.css"
  - "site/scripts/main.js"
  - "site/mdbook/theme/ibitus-book.css"
  - "site/mdbook/theme/ibitus-book.js"
---

# Surface Brief: `site/index.html`

- **Scope & Mode:** Root landing page (`/`) — `Persuade`
- **Audience & Job:** Server OS engineers, security architects, and cluster platform builders evaluating IbitusOS in seconds and navigating into the Diátaxis documentation (`/docs/`).
- **Primary Action:** Run or copy the local verification / PoC-1 reproducible QEMU boot workflow or open Quickstart & Architecture Docs (`/docs/`).
- **Signature Interaction:** Live interactive systems bench (`PoC-1 Boot & ibctl`, `PQ-mTLS & Cedar PEP`, `tecus Durable WAL`, `UKI & EROFS Factory`) with single-row keyboard-accessible `focusgroup` tabs, `hidden="until-found"` panels, declarative `command="--copy"` clipboard actions, and zoomable benchmark telemetry dialogs.

## Direction Contract

- **Visual Palette:** Adaptive `light-dark` *Atmospheric Wind & Basalt Bedrock* (`#f4f3ef` / `#0c0f14` grounds, `#0d5c75` / `#48c6e8` cerulean accent, `#a63a14` / `#f59669` signal terracotta, `#c8c6bd` / `#273142` hairline rules, `#18202c` / `#ced6e2` strong bezels, `0px` radii).
- **Typography:** Self-hosted `Bricolage Grotesque` (display/headings), `Work Sans` (body), and `JetBrains Mono` (`tabular-nums` telemetry & CLI).
- **Empirical Honesty:** Every number displayed traces directly to verified workspace artifacts and measured QEMU runs for `v0.2.0` (PoC-1: `5.723 s` boot / `1.28 MiB` `ipisd` RSS, idle rerun `5.488 s` / `1.38 MiB`; Dogfood: `5.475 s` boot / `1.39 MiB` `ipisd` RSS, idle rerun `5.555 s` / `1.38 MiB`; phase-separated startup: `0.18 s` `ipisd` → 6 Cotes, `~2.3 s` idle warm reboot, `5.593–9.147 s` unquantized cold boot across light-to-burst host load vs. `+5 s` `hostfwd` retry step; 3-fail UEFI rollback `21.448–28.662 s`; 10/10 live Day-2 smoke checks; Linux `6.12.121` KSPP, `dm_verity_enforced = true`, `tpm_ready = true`; `ibitus-os` `82.71%`, `boasaba` `93.43%`, and `quatiara` `96.16%` statement coverage; `cargo-mutants`: `ocad/src/policy.rs` `86/86`, `quatiara` `161/172`, `boasaba` `181/221`, `tecus` `123/179`; `0` Uirapia findings). Phase 2–4 components are explicitly badged as planned rather than shipped.
