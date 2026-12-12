/**
 * Hợp nhất liền mạch toàn bộ 11 sản phẩm vào đúng 1 Web App duy nhất (/):
 * - Lazy-mount mỗi ứng dụng con lần đầu khi người dùng bấm trên sidebar (không tải nặng lúc mở trang).
 * - Giữ nguyên trạng thái (bản đồ ESA, đơn POS, diễn tập Academy, SOC...) khi chuyển qua lại giữa các mục.
 * - Đồng bộ giao diện Sáng / Tối từ thanh trên cùng vào mọi module đang mở.
 */
(() => {
  const mountedFrames = new Set();

  function syncThemeToFrame(frame) {
    try {
      const theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
      frame.contentWindow?.postMessage({ type: "trustshield-theme", theme }, window.location.origin);
    } catch {
      // Bỏ qua nếu iframe chưa tải xong.
    }
  }

  function mountEmbedForTool(toolName) {
    const tool = document.querySelector(`.tool[data-tool="${CSS.escape(toolName)}"]`);
    if (!tool) return;
    const shell = tool.querySelector(".embed-shell[data-embed-src]");
    if (!shell) return;

    let frame = shell.querySelector("iframe.embed-frame");
    if (!frame) {
      const src = shell.getAttribute("data-embed-src");
      const title = shell.getAttribute("data-embed-title") || "TrustShield Module";
      if (!src) return;
      frame = document.createElement("iframe");
      frame.className = "embed-frame";
      frame.src = src;
      frame.title = title;
      frame.loading = "eager";
      frame.addEventListener("load", () => {
        shell.classList.add("is-loaded");
        syncThemeToFrame(frame);
      });
      shell.appendChild(frame);
      mountedFrames.add(frame);
    } else {
      syncThemeToFrame(frame);
    }
  }

  document.addEventListener("tool:open", (e) => {
    const tool = e.detail?.tool;
    if (typeof tool === "string" && tool.startsWith("app-")) {
      mountEmbedForTool(tool);
    }
  });

  // Đồng bộ sáng/tối tức thì khi người dùng bấm nút chuyển giao diện trên topbar
  const themeObserver = new MutationObserver(() => {
    for (const frame of mountedFrames) {
      syncThemeToFrame(frame);
    }
  });
  themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  // Nếu người dùng mở thẳng link có hash (vd /#app-sandbox hoặc /#app-pos)
  const initialHash = decodeURIComponent(location.hash.slice(1));
  if (initialHash.startsWith("app-")) {
    mountEmbedForTool(initialHash);
  }
})();
