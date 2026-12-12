/* Lucian UX/UI Prompt #001 (Liquid glass button) & #039 (Sliding pill tabs) · MIT License (c) 2026 Seokwoooo · https://lucianlabs.dev/uxui-prompt/ */
/**
 * Micro-interactions & tactile polish cho bảng điều khiển AI Defense & Anti-Scam (:3000):
 *  - Specular cursor-tracking highlight (--mx, --my) trên nút bấm & chip (tự tắt khi prefers-reduced-motion)
 *  - Sliding pill indicator mượt cho thanh chuyển chế độ Người dân / Doanh nghiệp
 *  - Không thay đổi DOM ID hay làm giật bố cục.
 */
(() => {
  "use strict";

  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Specular cursor tracking (Lucian #001) cho các nút hành động chính & thẻ chọn
  if (!reducedMotion) {
    document.addEventListener(
      "pointermove",
      (e) => {
        const el = e.target instanceof Element
          ? e.target.closest(".btn, .chip, .senior-btn, .landing-link, .graph-camp-btn")
          : null;
        if (!el) return;
        const rect = el.getBoundingClientRect();
        el.style.setProperty("--mx", `${Math.round(e.clientX - rect.left)}px`);
        el.style.setProperty("--my", `${Math.round(e.clientY - rect.top)}px`);
      },
      { passive: true },
    );
  }

  // 2. Sliding pill indicator (Lucian #039) cho thanh .mode-switch
  function initSlidingModeSwitch() {
    const switcher = document.querySelector(".mode-switch");
    if (!switcher) return;

    let pill = switcher.querySelector(".mode-pill-indicator");
    if (!pill) {
      pill = document.createElement("span");
      pill.className = "mode-pill-indicator";
      pill.setAttribute("aria-hidden", "true");
      switcher.prepend(pill);
    }

    const syncPill = (animate) => {
      const active = switcher.querySelector(".mode-btn.active");
      if (!active || !pill) return;
      if (!animate || reducedMotion) pill.style.transition = "none";
      pill.style.setProperty("--pill-x", `${active.offsetLeft}px`);
      pill.style.setProperty("--pill-w", `${active.offsetWidth}px`);
      pill.style.opacity = active.offsetWidth > 0 ? "1" : "0";
      if (!animate || reducedMotion) {
        void pill.offsetWidth;
        pill.style.transition = "";
      }
    };

    requestAnimationFrame(() => syncPill(false));
    document.addEventListener("tool:open", () => requestAnimationFrame(() => syncPill(true)));
    window.addEventListener("resize", () => syncPill(false), { passive: true });
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => syncPill(false)).catch(() => {});
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSlidingModeSwitch);
  } else {
    initSlidingModeSwitch();
  }
})();
