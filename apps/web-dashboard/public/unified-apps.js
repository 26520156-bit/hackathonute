/**
 * Hợp nhất liền mạch toàn bộ 11 sản phẩm + TrustPay AI (nguyên bản) vào đúng 1 Web App duy nhất (/):
 * - Lazy-mount mỗi ứng dụng con lần đầu khi người dùng bấm trên sidebar (không tải nặng lúc mở trang).
 * - Giữ nguyên trạng thái (bản đồ ESA, đơn POS, diễn tập Academy, SOC, TrustPay AI...) khi chuyển qua lại.
 * - Đồng bộ giao diện Sáng / Tối từ thanh trên cùng vào mọi module cùng nguồn đang mở.
 */
(() => {
  const mountedFrames = new Set();
  let trustpayConfigPromise = null;

  function syncThemeToFrame(frame) {
    try {
      const theme = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
      frame.contentWindow?.postMessage({ type: "trustshield-theme", theme }, window.location.origin);
    } catch {
      // Bỏ qua nếu iframe chưa tải xong hoặc khác origin (như TrustPay AI deploy riêng).
    }
  }

  function loadTrustPayConfig() {
    if (!trustpayConfigPromise) {
      trustpayConfigPromise = fetch("/api/config/integrations")
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null);
    }
    return trustpayConfigPromise;
  }

  let trustpayMounting = false;
  async function mountTrustPay() {
    const shell = document.getElementById("trustpayEmbedShell");
    const loading = document.getElementById("trustpayEmbedLoading");
    const externalLink = document.getElementById("linkTrustPayExternal");
    if (!shell || trustpayMounting) return;
    if (shell.querySelector("iframe.embed-frame")) return;
    trustpayMounting = true;

    try {
      const cfg = (await loadTrustPayConfig()) || {
        trustpayUrl: "https://trustpay-ai-tau.vercel.app",
        trustpayEmbedUrl: "https://trustpay-ai-tau.vercel.app/?embed=1",
        trustpayConfigured: true,
        trustpayRepoUrl: "https://github.com/bao2904thcsnvt-droid/trustpay-ai",
      };
      if (shell.querySelector("iframe.embed-frame")) return;

      if (externalLink && cfg.trustpayUrl) {
        externalLink.href = cfg.trustpayUrl;
      }

      const isHttpsHost = window.location.protocol === "https:";
      const isLocalTarget = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(cfg.trustpayUrl || "");

      // Tránh lỗi Mixed-Content khi web đang chạy trên HTTPS (Vercel) mà chưa gắn biến TRUSTPAY_URL
      if (isHttpsHost && isLocalTarget) {
        if (loading) {
          loading.style.pointerEvents = "auto";
          loading.innerHTML =
            '<div style="max-width:560px;padding:28px;text-align:center;line-height:1.6">' +
            '<p style="font-size:16px;font-weight:600;margin-bottom:8px">Sẵn sàng kết nối TrustPay AI (Nguyên Bản)</p>' +
            '<p style="font-size:13.5px;opacity:.85;margin-bottom:16px">Deploy repo <code>bao2904thcsnvt-droid/trustpay-ai</code> lên Vercel, rồi thêm biến môi trường <code>TRUSTPAY_URL=https://&lt;link-trustpay&gt;.vercel.app</code> vào project Vercel này là giao diện nguyên bản của TrustPay AI sẽ hiện trực tiếp tại đây.</p>' +
            '<a href="' +
            (cfg.trustpayRepoUrl || "https://github.com/bao2904thcsnvt-droid/trustpay-ai") +
            '" target="_blank" rel="noopener noreferrer" class="btn btn-primary" style="display:inline-flex;width:auto">Mở repo TrustPay AI trên GitHub</a>' +
            "</div>";
        }
        return;
      }

      const frame = document.createElement("iframe");
      frame.className = "embed-frame";
      frame.src = cfg.trustpayEmbedUrl || `${cfg.trustpayUrl}/?embed=1`;
      frame.title = shell.getAttribute("data-embed-title") || "TrustPay AI (Nguyên Bản)";
      frame.loading = "eager";
      frame.allow = "camera; geolocation; clipboard-write";
      frame.addEventListener("load", () => {
        shell.classList.add("is-loaded");
      });
      shell.appendChild(frame);
    } finally {
      trustpayMounting = false;
    }
  }

  function mountEmbedForTool(toolName) {
    if (toolName === "app-trustpay") {
      void mountTrustPay();
      return;
    }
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
      frame.allow = "microphone; camera; display-capture; geolocation; clipboard-write";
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

  // Cập nhật sớm link mở ngoài TrustPay AI ngay khi tải trang
  void loadTrustPayConfig().then((cfg) => {
    const externalLink = document.getElementById("linkTrustPayExternal");
    if (externalLink && cfg?.trustpayUrl) {
      externalLink.href = cfg.trustpayUrl;
    }
  });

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

  const initialHash = decodeURIComponent(location.hash.slice(1));
  if (initialHash.startsWith("app-")) {
    mountEmbedForTool(initialHash);
  }
})();
