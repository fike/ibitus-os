---
name: IbitusOS
description: Immutable, zero-root, API-first distributed server OS presented as an Atmospheric Wind & Basalt Bedrock telemetry and systems dossier.
colors:
  accent-cerulean-light: "#0d5c75"
  accent-cerulean-dark: "#48c6e8"
  accent-ink-light: "#ffffff"
  accent-ink-dark: "#06161d"
  cerulean-wash-light: "#dff1f7"
  cerulean-wash-dark: "#0e2a36"
  signal-terracotta-light: "#a63a14"
  signal-terracotta-dark: "#f59669"
  breach-wash-light: "#f8e5dc"
  breach-wash-dark: "#2e1912"
  limestone-rag-bg: "#f4f3ef"
  basalt-slate-bg: "#0c0f14"
  bright-rag-surface: "#fcfbf8"
  raised-basalt-surface: "#141922"
  pressed-rag-surface: "#e8e6df"
  recessed-basalt-surface: "#1b2230"
  basalt-ink: "#14181f"
  chalk-ink: "#edf0f5"
  slate-muted-light: "#3f4956"
  slate-muted-dark: "#9aa7b8"
  hairline-light: "#c8c6bd"
  hairline-dark: "#273142"
  control-border-light: "#646f7e"
  control-border-dark: "#63738a"
  bezel-strong-light: "#18202c"
  bezel-strong-dark: "#ced6e2"
typography:
  display:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(1.95rem, 4.3vw, 3.55rem)"
    fontWeight: 800
    lineHeight: 1.05
    letterSpacing: "-0.035em"
  headline:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "clamp(1.7rem, 3vw, 2.4rem)"
    fontWeight: 700
    lineHeight: 1.12
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Bricolage Grotesque, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1.35rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  body:
    fontFamily: "Work Sans, ui-sans-serif, system-ui, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.6
  label:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.76rem"
    fontWeight: 600
    lineHeight: 1.45
    letterSpacing: "0.04em"
    fontFeature: "tnum"
rounded:
  none: "0px"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "1rem"
  lg: "1.5rem"
  xl: "2rem"
  section: "clamp(3rem, 6vw, 4.75rem)"
---

# Design System — IbitusOS Portal & Docs

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Visual World: Atmospheric Wind (*ybytu*) & Basalt Bedrock

IbitusOS merges lightweight compositional isolation (**Plan 9** *wind*) with cryptographically verified immutable infrastructure (**EROFS + `dm-verity` + TPM 2.0** *basalt bedrock*). The portal uses an adaptive `light-dark` systems-bench aesthetic built strictly on unblended flat planes, `1px` crisp architectural borders (`0px` radius), and tabular-numeral telemetry.

## Non-Negotiable Craft Floor

1. **Zero CDN Runtime Assets:** Fonts (`Bricolage Grotesque`, `Work Sans`, `JetBrains Mono`) are self-hosted in `site/assets/fonts/`. Client scripts perform zero third-party requests.
2. **Adaptive Color Scheme Without FOUC:** `<meta name="color-scheme" content="light dark">` plus inline early-restore script and `:root:has(> head > meta[name="color-scheme"][content="dark|light"])` CSS mapping keep `/` and `mdBook` `/docs/` synchronized via `localStorage`.
3. **Accessible Interactive Controls:**
   - Single-row scrollable `role="tablist"` with `focusgroup="tablist nomemory"` workflow tabs, `aria-selected`, `focusgroupstart`, and `hidden="until-found"` panels (`beforematch` listener + padding inside `.panel-inner` only).
   - Declarative Invoker Commands (`command="--copy"`) targeting runnable CLI/build blocks only, with `CommandEvent` fallback and external `role="status"` feedback.
   - Semantic `.data-table` with `<caption>`, `role="region"`, sticky headers, and `@container` responsive stacked cards (`tabindex="0"` attached dynamically only when overflowed).
   - Native `<dialog closedby="any">` benchmark lightbox with `<h2>` heading, `showModal()`, and pointer outside-click fallback for Safari.
4. **No Decorative Clutter:** No eyebrow kickers above headings, no gradient text, no `4px 4px 0` block shadows, and zero `.innerHTML`/`.outerHTML`/`eval()`/`new Function()` in JS.
