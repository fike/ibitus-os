// SPDX-License-Identifier: Apache-2.0

"use strict";

/* 1. Responsive Site Navigation (inline vs. native popover + local zero-CDN fallback) */
function initSiteNav() {
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");
  const menuBtn = header?.querySelector(".menu-button");
  if (!header || !inner || !menu) return;

  const hasNativePopover = Object.hasOwn(HTMLElement.prototype, "popover");
  let lastMeasuredWidth = 0;
  let isMeasuring = false;

  function isMenuOpen() {
    if (hasNativePopover && typeof menu.matches === "function") {
      try {
        if (menu.matches(":popover-open")) return true;
      } catch {
        // Fallback below.
      }
    }
    return menu.classList.contains(":popover-open");
  }

  function closeMenu() {
    if (hasNativePopover && typeof menu.hidePopover === "function" && isMenuOpen()) {
      try {
        menu.hidePopover();
      } catch {
        // Ignore concurrent state transition.
      }
    }
    menu.classList.remove(":popover-open");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
  }

  function openMenu() {
    if (hasNativePopover && typeof menu.showPopover === "function") {
      try {
        menu.showPopover();
      } catch {
        // Ignore concurrent state transition.
      }
    } else {
      menu.classList.add(":popover-open");
    }
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "true");
  }

  function syncLayout(force = false) {
    if (isMeasuring) return;
    const isCurrentlyWide = header.classList.contains("is-wide");
    const currentWidth = header.getBoundingClientRect().width;
    if (!force && !isCurrentlyWide && currentWidth <= lastMeasuredWidth && lastMeasuredWidth > 0) {
      return;
    }

    isMeasuring = true;
    const wasOpen = !isCurrentlyWide && isMenuOpen();
    if (wasOpen) closeMenu();
    menu.removeAttribute("popover");

    header.classList.add("is-measuring", "is-wide");
    header.classList.remove("is-narrow");
    const fits = inner.scrollWidth <= inner.clientWidth;
    lastMeasuredWidth = currentWidth;

    if (fits) {
      menu.classList.remove(":popover-open");
      if (menuBtn) menuBtn.setAttribute("aria-expanded", "false");
    } else {
      header.classList.remove("is-wide");
      header.classList.add("is-narrow");
      menu.setAttribute("popover", "auto");
      if (wasOpen) {
        openMenu();
      } else if (menuBtn) {
        menuBtn.setAttribute("aria-expanded", "false");
      }
    }
    isMeasuring = false;

    requestAnimationFrame(() => {
      header.classList.remove("is-measuring");
    });
  }

  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver((entries) => {
      const menuChanged = entries.some((entry) => entry.target === menu);
      syncLayout(menuChanged);
    });
    observer.observe(header);
    observer.observe(menu);
  }
  syncLayout(true);
  if (document.fonts && typeof document.fonts.ready?.then === "function") {
    document.fonts.ready.then(() => syncLayout(true)).catch(() => {});
  }

  menu.addEventListener("click", (event) => {
    const anchor = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null;
    if (anchor && !header.classList.contains("is-wide")) {
      closeMenu();
    }
  });

  if (hasNativePopover && menuBtn) {
    menu.addEventListener("toggle", (event) => {
      menuBtn.setAttribute("aria-expanded", String(event.newState === "open"));
    });
  }

  if (!hasNativePopover && menuBtn) {
    menuBtn.setAttribute("aria-expanded", "false");
    menuBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      if (isMenuOpen()) closeMenu();
      else openMenu();
    });
    document.addEventListener("click", (event) => {
      if (!isMenuOpen()) return;
      if (event.target instanceof Node && !menu.contains(event.target) && !menuBtn.contains(event.target)) {
        closeMenu();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && isMenuOpen()) {
        closeMenu();
        menuBtn.focus();
      }
    });
  }

  const sectionLinks = Array.from(menu.querySelectorAll('a[href^="#"]'));
  if (sectionLinks.length > 0 && typeof IntersectionObserver === "function") {
    const sectionMap = new Map();
    for (const link of sectionLinks) {
      const id = link.getAttribute("href")?.slice(1);
      const sec = id ? document.getElementById(id) : null;
      if (sec) sectionMap.set(sec, link);
    }
    if (sectionMap.size > 0) {
      const visibleSections = new Set();
      const orderedSections = Array.from(sectionMap.keys());
      const updateScrollSpy = () => {
        if (window.scrollY < 80 && visibleSections.size === 0) {
          for (const link of sectionLinks) link.removeAttribute("aria-current");
          return;
        }
        const activeSec = orderedSections.find((sec) => visibleSections.has(sec));
        const activeLink = activeSec ? sectionMap.get(activeSec) : null;
        for (const link of sectionLinks) {
          if (link === activeLink) link.setAttribute("aria-current", "location");
          else link.removeAttribute("aria-current");
        }
      };

      const secObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) visibleSections.add(entry.target);
            else visibleSections.delete(entry.target);
          }
          updateScrollSpy();
        },
        { rootMargin: "-25% 0px -65% 0px", threshold: 0 },
      );
      for (const sec of orderedSections) {
        secObserver.observe(sec);
      }
      window.addEventListener(
        "scroll",
        () => {
          if (window.scrollY < 80) {
            visibleSections.clear();
            updateScrollSpy();
          }
        },
        { passive: true },
      );
    }
  }
}

/* 2. Two-State Color Scheme Override (light / dark / system sync + mdBook sync) */
function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const button = document.getElementById("theme-toggle");
  if (!meta || !button) return;

  const media = window.matchMedia("(prefers-color-scheme: dark)");

  function systemScheme() {
    return media.matches ? "dark" : "light";
  }

  function renderedScheme() {
    const content = meta.getAttribute("content");
    return content === "light" || content === "dark" ? content : systemScheme();
  }

  function syncMdbookStorage(scheme) {
    try {
      if (scheme === "light" || scheme === "dark") {
        localStorage.setItem("mdbook-theme", scheme === "dark" ? "coal" : "light");
      } else {
        localStorage.removeItem("mdbook-theme");
      }
    } catch {
      // Ignore storage errors in restricted contexts.
    }
  }

  button.addEventListener("click", () => {
    const target = renderedScheme() === "dark" ? "light" : "dark";
    if (target === systemScheme()) {
      try {
        localStorage.removeItem("color-scheme");
      } catch {
        // Ignore storage errors in restricted contexts.
      }
      meta.setAttribute("content", "light dark");
      syncMdbookStorage(null);
    } else {
      try {
        localStorage.setItem("color-scheme", target);
      } catch {
        // Ignore storage errors in restricted contexts.
      }
      meta.setAttribute("content", target);
      syncMdbookStorage(target);
    }
  });

  window.addEventListener("storage", (event) => {
    if (event.key === "color-scheme") {
      const val = event.newValue;
      meta.setAttribute("content", val === "light" || val === "dark" ? val : "light dark");
    } else if (event.key === null) {
      meta.setAttribute("content", "light dark");
    }
  });
}

/* 3. Workflow Tabs (selection follows focus + hidden="until-found" + scroll-fade fallback) */
function initWorkflowTabs() {
  const tablist = document.querySelector('.tabs [role="tablist"], .tabs [focusgroup]');
  if (!tablist) return;

  const tabs = Array.from(tablist.querySelectorAll('button[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.tabs [role="tabpanel"]'));
  if (tabs.length === 0 || panels.length === 0) return;

  function scrollTabIntoView(tab) {
    try {
      tab.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
    } catch {
      tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }

  function selectTab(selectedTab, shouldFocus = false) {
    for (const tab of tabs) {
      const active = tab === selectedTab;
      tab.setAttribute("aria-selected", String(active));
      tab.setAttribute("role", "tab");
      tab.toggleAttribute("focusgroupstart", active);
      tab.tabIndex = active ? 0 : -1;
    }

    for (const panel of panels) {
      const ownerId = panel.getAttribute("aria-labelledby");
      const active = ownerId === selectedTab.id;
      if (active) {
        panel.removeAttribute("hidden");
        panel.tabIndex = 0;
      } else {
        panel.hidden = "until-found";
        panel.removeAttribute("tabindex");
      }
    }

    if (shouldFocus) {
      selectedTab.focus({ preventScroll: true });
      scrollTabIntoView(selectedTab);
    }
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("focus", () => {
      if (tab.getAttribute("aria-selected") !== "true") {
        selectTab(tab);
        scrollTabIntoView(tab);
      }
    });
    tab.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(tab);
      if (idx === -1) return;
      let nextIdx = -1;
      if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIdx = 0;
      else if (event.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx !== -1) {
        event.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });
  }

  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const ownerId = panel.getAttribute("aria-labelledby");
      const matchingTab = tabs.find((t) => t.id === ownerId);
      if (matchingTab) selectTab(matchingTab);
    });
  }

  const supportsScrollTimeline =
    typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("animation-timeline", "scroll()");
  if (!supportsScrollTimeline) {
    const syncFades = () => {
      const maxScroll = Math.max(0, tablist.scrollWidth - tablist.clientWidth);
      tablist.toggleAttribute("data-fade-start", tablist.scrollLeft > 4);
      tablist.toggleAttribute("data-fade-end", maxScroll - tablist.scrollLeft > 4);
    };
    tablist.addEventListener("scroll", syncFades, { passive: true });
    if (typeof ResizeObserver === "function") {
      new ResizeObserver(syncFades).observe(tablist);
    }
    if (document.fonts && typeof document.fonts.ready?.then === "function") {
      document.fonts.ready.then(syncFades).catch(() => {});
    }
    syncFades();
  }

  const initialTab = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
  selectTab(initialTab);
}

/* 4. Declarative Copy Buttons (Invoker Commands + Async Clipboard + Selection Recovery) */
function initCopyButtons() {
  const timers = new WeakMap();
  let lastMessage = "";

  function report(button, ok, customMessage) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    clearTimeout(timers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");

    let message = customMessage || (ok ? "Copied" : "Copy failed");
    if (message === lastMessage) {
      message += "\u00A0";
    }
    lastMessage = message;

    tip.textContent = "";
    void button.offsetWidth;
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    requestAnimationFrame(() => {
      tip.textContent = message;
    });

    timers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        tip.textContent = "";
      }, ok ? 2000 : 3500),
    );
  }

  function selectTargetText(target) {
    try {
      const selection = window.getSelection();
      if (!selection) return false;
      const range = document.createRange();
      range.selectNodeContents(target);
      selection.removeAllRanges();
      selection.addRange(range);
      return true;
    } catch {
      return false;
    }
  }

  async function copyFromTarget(button, target) {
    if (!target) return;
    const text = target.matches("input, textarea")
      ? target.value.trim()
      : (target.innerText || target.textContent || "").trim();
    if (!text) return;

    try {
      await navigator.clipboard.writeText(text);
      report(button, true, "Copied");
    } catch {
      const selected = selectTargetText(target);
      report(button, false, selected ? "Selected — press Ctrl/Cmd+C" : "Copy unavailable");
    }
  }

  document.addEventListener(
    "command",
    (event) => {
      if (typeof event.command === "string" && event.command.startsWith("--copy")) {
        copyFromTarget(event.source, event.target);
      }
    },
    true,
  );

  if (!("CommandEvent" in window)) {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target instanceof Element ? event.target.closest('button[command^="--copy"]') : null;
      if (!button) return;
      const targetId = button.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) copyFromTarget(button, target);
    });
  }
}

/* 5. Dynamic Scrollable Table Focusability (only keyboard-focusable when scrollable) */
function initScrollableTables() {
  const wrappers = Array.from(document.querySelectorAll(".table-wrapper"));
  if (wrappers.length === 0) return;

  function syncWrapper(wrapper) {
    const scrollable =
      wrapper.scrollWidth > wrapper.clientWidth + 1 || wrapper.scrollHeight > wrapper.clientHeight + 1;
    if (scrollable) {
      wrapper.setAttribute("tabindex", "0");
    } else {
      wrapper.removeAttribute("tabindex");
    }
  }

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.target instanceof HTMLElement) syncWrapper(entry.target);
      }
    });
    for (const w of wrappers) {
      ro.observe(w);
      syncWrapper(w);
    }
  } else {
    for (const w of wrappers) syncWrapper(w);
  }
}

/* 6. Chart Zoom Lightbox (Native <dialog> + Cloned Telemetry List) */
function initChartZoom() {
  const dialog = document.getElementById("chart-zoom-dialog");
  const titleEl = document.getElementById("chart-zoom-title");
  const statusEl = document.getElementById("chart-zoom-status");
  const stageEl = document.getElementById("chart-zoom-stage");
  const scaleBtn = document.getElementById("chart-zoom-scale");
  if (!dialog || !titleEl || !statusEl || !stageEl || !scaleBtn) return;
  if (typeof dialog.showModal !== "function") return;

  function setMagnified(magnified) {
    if (magnified) {
      dialog.setAttribute("data-magnified", "true");
      stageEl.setAttribute("data-magnified", "true");
      scaleBtn.setAttribute("aria-pressed", "true");
      scaleBtn.textContent = "Standard Width";
    } else {
      dialog.removeAttribute("data-magnified");
      stageEl.removeAttribute("data-magnified");
      scaleBtn.setAttribute("aria-pressed", "false");
      scaleBtn.textContent = "Full Width";
      stageEl.scrollLeft = 0;
      stageEl.scrollTop = 0;
    }
  }

  function openChart(plate, invoker) {
    const title = plate.querySelector(".plate-title");
    const status = plate.querySelector(".plate-status");
    const legend = plate.querySelector(".chart-legend");
    const list = plate.querySelector(".chart-list");
    const footer = plate.querySelector(".plate-footer");
    if (!list) return;

    titleEl.textContent = title ? title.textContent : "MEASURED TELEMETRY";
    statusEl.textContent = status ? status.textContent : "";
    statusEl.hidden = !statusEl.textContent;

    const canvas = document.createElement("div");
    canvas.className = "chart-zoom-canvas";
    if (legend) canvas.append(legend.cloneNode(true));
    canvas.append(list.cloneNode(true));
    if (footer) canvas.append(footer.cloneNode(true));

    stageEl.replaceChildren(canvas);
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  for (const btn of document.querySelectorAll(".chart-zoom-btn[data-zoom-target]")) {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-zoom-target");
      const plate = targetId ? document.getElementById(targetId) : null;
      if (plate) openChart(plate, btn);
    });
  }

  for (const plate of document.querySelectorAll(".chart-plate[data-zoomable-chart]")) {
    plate.addEventListener("click", (event) => {
      if (event.target instanceof Element && event.target.closest("a, button")) return;
      const selection = window.getSelection();
      if (selection && selection.toString().trim().length > 0) return;
      const btn = plate.querySelector(".chart-zoom-btn[data-zoom-target]");
      openChart(plate, btn);
    });
  }

  scaleBtn.addEventListener("click", () => {
    setMagnified(stageEl.getAttribute("data-magnified") !== "true");
  });

  stageEl.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("a, button")) return;
    const selection = window.getSelection();
    if (selection && selection.toString().trim().length > 0) return;
    setMagnified(stageEl.getAttribute("data-magnified") !== "true");
  });

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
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
}

initSiteNav();
initThemeToggle();
initWorkflowTabs();
initCopyButtons();
initScrollableTables();
initChartZoom();
