// SPDX-License-Identifier: Apache-2.0

"use strict";

(function syncLandingTheme() {
  const html = document.documentElement;
  const darkThemes = new Set(["coal", "navy", "ayu"]);

  function applyMdbookTheme(theme) {
    for (const cls of ["light", "rust", "coal", "navy", "ayu"]) {
      html.classList.remove(cls);
    }
    html.classList.add(theme);
    try {
      localStorage.setItem("mdbook-theme", theme);
    } catch {
      // Ignore restricted storage contexts.
    }
  }

  const themeList =
    document.getElementById("mdbook-theme-list") ||
    document.getElementById("theme-list");

  // Migrate removed mdBook stock theme IDs (`rust`, `navy`, `ayu`) before pruning their controls
  // so `#mdbook-theme-toggle` never queries a removed element and crashes on `.focus()`.
  try {
    const storedTheme = localStorage.getItem("mdbook-theme");
    if (storedTheme === "rust" || html.classList.contains("rust")) {
      applyMdbookTheme("light");
      const lightBtn =
        document.getElementById("mdbook-theme-light") ||
        document.getElementById("light");
      if (lightBtn instanceof HTMLElement) lightBtn.click();
    } else if (
      storedTheme === "navy" ||
      storedTheme === "ayu" ||
      html.classList.contains("navy") ||
      html.classList.contains("ayu")
    ) {
      applyMdbookTheme("coal");
      const coalBtn =
        document.getElementById("mdbook-theme-coal") ||
        document.getElementById("coal");
      if (coalBtn instanceof HTMLElement) coalBtn.click();
    }
  } catch {
    // Ignore restricted storage contexts.
  }

  try {
    const landingScheme = localStorage.getItem("color-scheme");
    if (landingScheme === "light" || landingScheme === "dark") {
      const target = landingScheme === "dark" ? "coal" : "light";
      const targetBtn =
        document.getElementById(`mdbook-theme-${target}`) ||
        document.getElementById(target);
      if (targetBtn instanceof HTMLElement) {
        if (!html.classList.contains(target) || localStorage.getItem("mdbook-theme") !== target) {
          targetBtn.click();
        }
      } else if (!html.classList.contains(target)) {
        applyMdbookTheme(target);
      }
    }
  } catch {
    // Ignore restricted storage contexts.
  }

  // Remove unused themes so ArrowUp/ArrowDown navigation in the menu skips hidden entries cleanly.
  for (const obsolete of ["rust", "navy", "ayu"]) {
    const btn =
      document.getElementById(`mdbook-theme-${obsolete}`) ||
      document.getElementById(obsolete);
    const item = btn ? btn.closest("li") : null;
    if (item) {
      item.remove();
    }
  }

  if (themeList) {
    themeList.addEventListener("click", (event) => {
      const btn = event.target instanceof Element ? event.target.closest("button.theme") : null;
      if (!btn || !btn.id) return;
      const themeName = btn.id.replace(/^mdbook-theme-/, "");
      try {
        if (themeName === "default_theme") {
          localStorage.removeItem("color-scheme");
        } else {
          localStorage.setItem("color-scheme", darkThemes.has(themeName) ? "dark" : "light");
        }
      } catch {
        // Ignore restricted storage contexts.
      }
    });
  }
})();

(function attachIbitusHomeLink() {
  const rightButtons = document.querySelector(".right-buttons");
  if (!rightButtons) return;

  const rootPrefix = typeof path_to_root === "string" ? path_to_root : "";
  const link = document.createElement("a");
  link.className = "ibitus-home-link";
  link.href = `${rootPrefix}../`;
  link.setAttribute("aria-label", "Return to IbitusOS landing page");
  link.setAttribute("title", "Return to IbitusOS landing page");

  const arrow = document.createTextNode("\u2190");
  const full = document.createElement("span");
  full.className = "ibitus-home-full";
  full.textContent = "IbitusOS";
  const tail = document.createTextNode("Home");
  link.append(arrow, full, tail);
  rightButtons.prepend(link);
})();

(function initDocChartZoomAndThemeSync() {
  const html = document.documentElement;
  const rawImages = document.querySelectorAll(
    '#mdbook-content main img[src*=".svg"], #content main img[src*=".svg"]',
  );
  const allSvgImages = Array.from(rawImages);
  const images = allSvgImages.filter((img) => !img.closest(".img-wrapper"));

  let activeImage = null;
  let dialog = null;
  let zoomImg = null;
  let rawLink = null;

  function themedVariantUrl(rawSrc, isDark) {
    const base = rawSrc.replace(/\.(?:dark|light)\.svg(?=[?#]|$)/, ".svg");
    const suffix = isDark ? ".dark.svg" : ".light.svg";
    return base.replace(/\.svg(?=[?#]|$)/, suffix);
  }

  function syncThemedDiagrams() {
    const isDark =
      html.classList.contains("coal") ||
      html.classList.contains("navy") ||
      html.classList.contains("ayu");
    for (const img of allSvgImages) {
      const currentAttr = img.getAttribute("src") || "";
      if (!img.dataset.baseSvg) {
        img.dataset.baseSvg = currentAttr.replace(/\.(?:dark|light)\.svg(?=[?#]|$)/, ".svg");
      }
      const nextSrc = themedVariantUrl(img.dataset.baseSvg, isDark);
      if (currentAttr !== nextSrc) {
        img.setAttribute("src", nextSrc);
      }
    }
    if (dialog && dialog.open && activeImage && zoomImg && rawLink) {
      zoomImg.src = activeImage.currentSrc || activeImage.src;
      rawLink.href = activeImage.getAttribute("src") || activeImage.src;
    }
  }

  syncThemedDiagrams();
  if (typeof MutationObserver === "function") {
    new MutationObserver(() => syncThemedDiagrams()).observe(html, {
      attributes: true,
      attributeFilter: ["class"],
    });
  }

  if (images.length === 0) return;

  dialog = document.createElement("dialog");
  dialog.className = "ibitus-zoom-dialog";
  dialog.setAttribute("closedby", "any");
  dialog.setAttribute("aria-labelledby", "ibitus-zoom-title");

  const header = document.createElement("div");
  header.className = "ibitus-zoom-header";

  const titleEl = document.createElement("h2");
  titleEl.id = "ibitus-zoom-title";
  titleEl.className = "ibitus-zoom-title";
  titleEl.textContent = "Architecture Diagram";

  const actions = document.createElement("div");
  actions.className = "ibitus-zoom-actions";

  const scaleBtn = document.createElement("button");
  scaleBtn.type = "button";
  scaleBtn.className = "ibitus-zoom-btn";
  scaleBtn.setAttribute("aria-pressed", "false");
  scaleBtn.textContent = "150% Detail";

  rawLink = document.createElement("a");
  rawLink.className = "ibitus-zoom-btn";
  rawLink.target = "_blank";
  rawLink.rel = "noopener noreferrer";
  rawLink.textContent = "Open SVG";

  const closeForm = document.createElement("form");
  closeForm.method = "dialog";
  closeForm.className = "ibitus-zoom-close-form";

  const closeBtn = document.createElement("button");
  closeBtn.type = "submit";
  closeBtn.className = "ibitus-zoom-btn";
  closeBtn.autofocus = true;
  closeBtn.textContent = "Close [Esc]";

  closeForm.append(closeBtn);
  actions.append(scaleBtn, rawLink, closeForm);
  header.append(titleEl, actions);

  const stage = document.createElement("div");
  stage.className = "ibitus-zoom-stage";
  stage.tabIndex = 0;
  stage.setAttribute("role", "region");
  stage.setAttribute("aria-labelledby", "ibitus-zoom-title");

  zoomImg = document.createElement("img");
  zoomImg.className = "ibitus-zoom-img";
  zoomImg.alt = "";
  stage.append(zoomImg);

  dialog.append(header, stage);
  document.body.append(dialog);

  if (typeof dialog.showModal !== "function") return;

  function setMagnified(magnified) {
    if (magnified) {
      stage.setAttribute("data-magnified", "true");
      scaleBtn.setAttribute("aria-pressed", "true");
      scaleBtn.textContent = "100% Fit";
    } else {
      stage.removeAttribute("data-magnified");
      scaleBtn.setAttribute("aria-pressed", "false");
      scaleBtn.textContent = "150% Detail";
      stage.scrollLeft = 0;
      stage.scrollTop = 0;
    }
  }

  function openImage(img, invoker) {
    activeImage = img;
    const label = (img.getAttribute("alt") || "Architecture Diagram").trim();
    titleEl.textContent = label;
    zoomImg.src = img.currentSrc || img.src;
    zoomImg.alt = label;
    rawLink.href = img.getAttribute("src") || img.src;
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  for (const img of images) {
    if (img.closest("a, button, .ibitus-chart-figure")) continue;

    const label = (img.getAttribute("alt") || "Architecture Diagram").trim();
    const figure = document.createElement("figure");
    figure.className = "ibitus-chart-figure";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "ibitus-chart-trigger";
    trigger.setAttribute("aria-label", `Zoom diagram: ${label}`);

    const caption = document.createElement("figcaption");
    caption.className = "ibitus-chart-bar";

    const capText = document.createElement("span");
    capText.textContent = label;

    const hint = document.createElement("span");
    hint.className = "ibitus-chart-hint";
    hint.textContent = "+ Click to zoom";

    caption.append(capText, hint);

    const checkboxWrapper = img.closest("label.checkbox-label");
    const anchorNode = checkboxWrapper || img;
    const parent = anchorNode.parentNode;
    if (!parent) continue;

    if (parent.tagName === "P") {
      const hasOtherContent = Array.from(parent.childNodes).some((node) => {
        if (node === anchorNode) return false;
        if (node.nodeType === Node.TEXT_NODE) {
          return (node.textContent || "").trim().length > 0;
        }
        return true;
      });
      const pParent = parent.parentNode;
      if (!pParent) continue;
      if (!hasOtherContent) {
        pParent.insertBefore(figure, parent);
        trigger.append(img);
        figure.append(trigger, caption);
        parent.remove();
      } else {
        pParent.insertBefore(figure, parent.nextSibling);
        trigger.append(img);
        figure.append(trigger, caption);
        if (checkboxWrapper) {
          checkboxWrapper.remove();
        }
      }
    } else {
      parent.insertBefore(figure, anchorNode);
      trigger.append(img);
      figure.append(trigger, caption);
      if (checkboxWrapper) {
        checkboxWrapper.remove();
      }
    }

    trigger.addEventListener("click", () => openImage(img, trigger));
  }

  scaleBtn.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  stage.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  closeForm.addEventListener("submit", (event) => {
    event.stopPropagation();
  });

  dialog.addEventListener("keydown", (event) => {
    if (!dialog.open) return;
    event.stopPropagation();
  });

  document.addEventListener(
    "keydown",
    (event) => {
      if (!dialog.open) return;
      if (event.target instanceof Node && dialog.contains(event.target)) return;
      event.stopPropagation();
    },
    true,
  );

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
    activeImage = null;
    setMagnified(false);
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (event) => {
      const rect = dialog.getBoundingClientRect();
      return (
        event.clientX < rect.left ||
        event.clientX > rect.right ||
        event.clientY < rect.top ||
        event.clientY > rect.bottom
      );
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (event) => {
      pressedOutside = isOutside(event);
    });
    dialog.addEventListener("pointercancel", () => {
      pressedOutside = false;
    });
    dialog.addEventListener("pointerup", (event) => {
      if (pressedOutside && isOutside(event)) {
        dialog.close();
      }
      pressedOutside = false;
    });
  }
})();
