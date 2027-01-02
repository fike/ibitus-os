// SPDX-License-Identifier: Apache-2.0

"use strict";

(function initDocsThemeToggle() {
  const html = document.documentElement;
  const themeClasses = ["light", "rust", "coal", "navy", "ayu"];
  const darkThemes = new Set(["coal", "navy", "ayu"]);
  const media = window.matchMedia("(prefers-color-scheme: dark)");

  function systemScheme() {
    return media.matches ? "dark" : "light";
  }

  function resolvedScheme(override) {
    return override === "light" || override === "dark" ? override : systemScheme();
  }

  function readStoredOverride() {
    try {
      const landingScheme = localStorage.getItem("color-scheme");
      if (landingScheme === "light" || landingScheme === "dark") {
        return landingScheme;
      }
      const storedTheme = localStorage.getItem("mdbook-theme");
      if (storedTheme === "light" || storedTheme === "rust") {
        return "light";
      }
      if (storedTheme === "coal" || storedTheme === "navy" || storedTheme === "ayu") {
        return "dark";
      }
    } catch {
      // Ignore restricted storage contexts.
    }
    return null;
  }

  function persistOverride(override) {
    try {
      if (override === "light" || override === "dark") {
        localStorage.setItem("color-scheme", override);
        localStorage.setItem("mdbook-theme", override === "dark" ? "coal" : "light");
      } else {
        localStorage.removeItem("color-scheme");
        localStorage.removeItem("mdbook-theme");
      }
    } catch {
      // Ignore restricted storage contexts.
    }
  }

  function ensureColorSchemeMeta() {
    let meta = document.querySelector('meta[name="color-scheme"]');
    if (!meta && document.head) {
      meta = document.createElement("meta");
      meta.setAttribute("name", "color-scheme");
      meta.setAttribute("content", "light dark");
      document.head.append(meta);
    }
    return meta;
  }

  function findSheet(ids) {
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el instanceof HTMLLinkElement) return el;
    }
    return null;
  }

  function applyDocsVisualState(override) {
    const scheme = resolvedScheme(override);
    const bookTheme = scheme === "dark" ? "coal" : "light";
    for (const cls of themeClasses) {
      if (cls !== bookTheme) {
        html.classList.remove(cls);
      }
    }
    if (!html.classList.contains(bookTheme)) {
      html.classList.add(bookTheme);
    }

    const meta = ensureColorSchemeMeta();
    if (meta) {
      meta.setAttribute(
        "content",
        override === "light" || override === "dark" ? override : "light dark",
      );
    }

    const ayuSheet = findSheet(["mdbook-ayu-highlight-css", "ayu-highlight-css"]);
    const darkSheet = findSheet(["mdbook-tomorrow-night-css", "tomorrow-night-css"]);
    const lightSheet = findSheet(["mdbook-highlight-css", "highlight-css"]);
    if (ayuSheet) ayuSheet.disabled = true;
    if (darkSheet) darkSheet.disabled = bookTheme !== "coal";
    if (lightSheet) lightSheet.disabled = bookTheme === "coal";

    if (window.ace && Array.isArray(window.editors)) {
      const aceTheme = bookTheme === "coal" ? "ace/theme/tomorrow_night" : "ace/theme/dawn";
      for (const editor of window.editors) {
        if (editor && typeof editor.setTheme === "function") {
          editor.setTheme(aceTheme);
        }
      }
    }

    setTimeout(() => {
      const themeColorMeta = document.querySelector('meta[name="theme-color"]');
      if (themeColorMeta) {
        themeColorMeta.setAttribute("content", getComputedStyle(html).backgroundColor);
      }
    }, 0);
  }

  function createSvgIcon(isSun) {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", "17");
    svg.setAttribute("height", "17");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (isSun) {
      const circle = document.createElementNS(svgNS, "circle");
      circle.setAttribute("cx", "12");
      circle.setAttribute("cy", "12");
      circle.setAttribute("r", "4");
      svg.append(circle);
      const rays = document.createElementNS(svgNS, "path");
      rays.setAttribute(
        "d",
        "M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41",
      );
      svg.append(rays);
    } else {
      const moon = document.createElementNS(svgNS, "path");
      moon.setAttribute("d", "M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z");
      svg.append(moon);
    }
    return svg;
  }

  function createThemeToggleButton() {
    const btn = document.createElement("button");
    btn.id = "ibitus-theme-toggle";
    btn.className = "icon-button ibitus-theme-toggle";
    btn.type = "button";

    const toDark = document.createElement("span");
    toDark.className = "icon-to-dark";
    toDark.append(createSvgIcon(false));
    const toDarkText = document.createElement("span");
    toDarkText.className = "ibitus-sr-only";
    toDarkText.textContent = "Switch to dark color scheme";
    toDark.append(toDarkText);

    const toLight = document.createElement("span");
    toLight.className = "icon-to-light";
    toLight.append(createSvgIcon(true));
    const toLightText = document.createElement("span");
    toLightText.className = "ibitus-sr-only";
    toLightText.textContent = "Switch to light color scheme";
    toLight.append(toLightText);

    btn.append(toDark, toLight);
    return btn;
  }

  const oldToggle =
    document.getElementById("mdbook-theme-toggle") ||
    document.getElementById("theme-toggle");
  const oldList =
    document.getElementById("mdbook-theme-list") ||
    document.getElementById("theme-list");

  let button = document.getElementById("ibitus-theme-toggle");
  if (!button) {
    const leftButtons = document.querySelector(".left-buttons");
    if (oldToggle || leftButtons) {
      button = createThemeToggleButton();
      if (oldToggle && oldToggle.parentNode) {
        oldToggle.parentNode.insertBefore(button, oldToggle);
      } else if (leftButtons) {
        leftButtons.append(button);
      }
    }
  }

  // Detach stock controls intact so mdBook's internal themePopup closure never throws on OS change.
  if (oldToggle) oldToggle.remove();
  if (oldList) oldList.remove();

  let currentOverride = readStoredOverride();
  if (currentOverride !== null) {
    persistOverride(currentOverride);
  }
  applyDocsVisualState(currentOverride);

  if (button) {
    button.addEventListener("click", () => {
      const target = resolvedScheme(currentOverride) === "dark" ? "light" : "dark";
      currentOverride = target === systemScheme() ? null : target;
      persistOverride(currentOverride);
      applyDocsVisualState(currentOverride);
    });
  }

  const handleMediaChange = () => {
    // Never clear or mutate localStorage here: pinned overrides survive OS scheme switches.
    queueMicrotask(() => applyDocsVisualState(currentOverride));
  };
  if (typeof media.addEventListener === "function") {
    media.addEventListener("change", handleMediaChange);
  } else if (typeof media.addListener === "function") {
    media.addListener(handleMediaChange);
  }

  window.addEventListener("storage", (event) => {
    if (event.key === "color-scheme") {
      currentOverride =
        event.newValue === "light" || event.newValue === "dark" ? event.newValue : null;
      applyDocsVisualState(currentOverride);
    } else if (event.key === "mdbook-theme") {
      if (event.newValue === null) {
        currentOverride = null;
      } else if (themeClasses.includes(event.newValue)) {
        currentOverride = darkThemes.has(event.newValue) ? "dark" : "light";
      }
      applyDocsVisualState(currentOverride);
    } else if (event.key === null) {
      currentOverride = null;
      applyDocsVisualState(null);
    }
  });
})();

(function initAccessibleSidebarToggle() {
  const toggleLabel = document.getElementById("mdbook-sidebar-toggle");
  const toggleAnchor = document.getElementById("mdbook-sidebar-toggle-anchor");
  if (!toggleLabel || !toggleAnchor) return;

  function syncExpanded() {
    toggleLabel.setAttribute("aria-expanded", String(toggleAnchor.checked));
  }

  toggleAnchor.addEventListener("change", syncExpanded);
  toggleLabel.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggleAnchor.checked = !toggleAnchor.checked;
      toggleAnchor.dispatchEvent(new Event("change", { bubbles: true }));
      syncExpanded();
    }
  });
  syncExpanded();
})();

(function attachIbitusHomeLink() {
  const rightButtons = document.querySelector(".right-buttons");
  if (rightButtons && !rightButtons.querySelector(".ibitus-home-link")) {
    const rootPrefix = typeof path_to_root === "string" ? path_to_root : "";
    const link = document.createElement("a");
    link.className = "ibitus-home-link";
    link.href = `${rootPrefix}../`;

    const label = document.createElement("span");
    label.className = "ibitus-home-label";

    const arrow = document.createElement("span");
    arrow.setAttribute("aria-hidden", "true");
    arrow.textContent = "\u2190 ";

    const full = document.createElement("span");
    full.className = "ibitus-home-full";
    full.textContent = "IbitusOS ";

    const tail = document.createTextNode("Home");
    label.append(arrow, full, tail);
    link.append(label);
    rightButtons.prepend(link);
  }

  const menuTitle = document.querySelector(".menu-title");
  if (
    menuTitle &&
    !menuTitle.querySelector(".ibitus-title-suffix") &&
    menuTitle.textContent.trim() === "IbitusOS Documentation"
  ) {
    const brand = document.createTextNode("IbitusOS");
    const suffix = document.createElement("span");
    suffix.className = "ibitus-title-suffix";
    suffix.textContent = " Documentation";
    menuTitle.replaceChildren(brand, suffix);
  }
})();

(function initDocChartZoomAndThemeSync() {
  const html = document.documentElement;
  const rawImages = document.querySelectorAll(
    '#mdbook-content main img[src*=".svg"], #content main img[src*=".svg"]',
  );
  const images = Array.from(rawImages).filter((img) => !img.closest(".img-wrapper"));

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
    const meta = document.querySelector('meta[name="color-scheme"]');
    const metaContent = meta ? meta.getAttribute("content") : "light dark";
    const hasExplicitOverride = metaContent === "light" || metaContent === "dark";
    const isDark =
      metaContent === "dark" ||
      (!hasExplicitOverride &&
        (html.classList.contains("coal") ||
          html.classList.contains("navy") ||
          html.classList.contains("ayu")));
    for (let i = images.length - 1; i >= 0; i -= 1) {
      const img = images[i];
      if (!img.isConnected) {
        images.splice(i, 1);
        continue;
      }
      const currentAttr = img.getAttribute("src") || "";
      if (!img.dataset.baseSvg) {
        img.dataset.baseSvg = currentAttr.replace(/\.(?:dark|light)\.svg(?=[?#]|$)/, ".svg");
      }
      const nextSrc = hasExplicitOverride
        ? themedVariantUrl(img.dataset.baseSvg, isDark)
        : img.dataset.baseSvg;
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
    const observer = new MutationObserver(() => syncThemedDiagrams());
    observer.observe(html, {
      attributes: true,
      attributeFilter: ["class"],
    });
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      observer.observe(meta, {
        attributes: true,
        attributeFilter: ["content"],
      });
    }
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
    if (!zoomImg) {
      zoomImg = document.createElement("img");
      zoomImg.className = "ibitus-zoom-img";
    }
    const w = img.getAttribute("width");
    const h = img.getAttribute("height");
    if (w) zoomImg.setAttribute("width", w);
    if (h) zoomImg.setAttribute("height", h);
    zoomImg.src = img.currentSrc || img.src;
    zoomImg.alt = label;
    stage.replaceChildren(zoomImg);
    rawLink.href = img.getAttribute("src") || img.src;
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  for (const img of images) {
    const existingFigure = img.closest(".ibitus-chart-figure");
    if (existingFigure) {
      const existingTrigger = existingFigure.querySelector(".ibitus-chart-trigger");
      if (existingTrigger) {
        existingTrigger.addEventListener("click", () => openImage(img, existingTrigger));
      }
      continue;
    }
    if (img.closest("a, button")) continue;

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
    if (zoomImg) {
      zoomImg.remove();
      zoomImg = null;
    }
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

(function initDocResponsiveTables() {
  const main = document.querySelector("#mdbook-content main, #content main");
  if (!main) return;

  for (const table of main.querySelectorAll("table")) {
    if (!table.closest(".table-wrapper")) {
      const wrapper = document.createElement("div");
      wrapper.className = "table-wrapper";
      table.before(wrapper);
      wrapper.append(table);
    }

    const headerCells = table.querySelectorAll("thead tr:last-child th");
    const headers = Array.from(headerCells, (th) => (th.textContent || "").trim());
    if (headers.length === 0) continue;

    table.setAttribute("data-cols", String(headers.length));
    const hasSpans =
      table.querySelector(
        "tbody td[colspan], tbody td[rowspan], tbody th[colspan], tbody th[rowspan]",
      ) !== null;

    for (const row of table.querySelectorAll("tbody tr")) {
      const cells = row.children;
      for (let i = 0; i < cells.length; i += 1) {
        const cell = cells[i];
        const colSpan = Number.parseInt(cell.getAttribute("colspan") || "1", 10);
        if (headers[i] && (!Number.isFinite(colSpan) || colSpan <= 1)) {
          cell.setAttribute("data-label", headers[i]);
        }
      }
    }

    if (!hasSpans) {
      table.setAttribute("data-responsive-cards", "true");
    }
  }

  const wrappers = Array.from(main.querySelectorAll(".table-wrapper"));
  if (wrappers.length === 0) return;

  function labelForWrapper(wrapper) {
    let cur = wrapper;
    while (cur && cur !== main) {
      let prev = cur.previousElementSibling;
      while (prev) {
        if (/^H[2-4]$/.test(prev.tagName)) {
          const text = (prev.textContent || "").trim();
          if (text) return text;
        }
        prev = prev.previousElementSibling;
      }
      cur = cur.parentElement;
    }
    return "Data table";
  }

  function syncWrapper(wrapper) {
    const scrollable = wrapper.scrollWidth > wrapper.clientWidth + 1;
    if (scrollable) {
      wrapper.setAttribute("tabindex", "0");
    } else {
      wrapper.removeAttribute("tabindex");
    }

    if (scrollable && wrapper.scrollLeft > 2) {
      wrapper.setAttribute("data-overflow-start", "true");
    } else {
      wrapper.removeAttribute("data-overflow-start");
    }

    if (scrollable && wrapper.scrollWidth - wrapper.clientWidth - wrapper.scrollLeft > 2) {
      wrapper.setAttribute("data-overflow-end", "true");
    } else {
      wrapper.removeAttribute("data-overflow-end");
    }
  }

  for (const wrapper of wrappers) {
    if (!wrapper.hasAttribute("role")) {
      wrapper.setAttribute("role", "region");
    }
    if (!wrapper.hasAttribute("aria-label") && !wrapper.hasAttribute("aria-labelledby")) {
      wrapper.setAttribute("aria-label", labelForWrapper(wrapper));
    }
    wrapper.addEventListener("scroll", () => syncWrapper(wrapper), { passive: true });
    syncWrapper(wrapper);
  }

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.target instanceof HTMLElement) {
          syncWrapper(entry.target);
        }
      }
    });
    for (const wrapper of wrappers) {
      ro.observe(wrapper);
    }
  }

  if (document.fonts && typeof document.fonts.ready?.then === "function") {
    document.fonts.ready
      .then(() => {
        for (const wrapper of wrappers) {
          syncWrapper(wrapper);
        }
      })
      .catch(() => {});
  }
})();
