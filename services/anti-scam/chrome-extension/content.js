/**
 * VN AI Shield — Content Script
 * 1. Tự động kiểm tra URL hiện tại -> Bật thanh cảnh báo ĐỎ toàn màn hình nếu phát hiện Phishing/Giả mạo VNeID/Ngân hàng.
 * 2. Nhận kết quả quét tin nhắn chuột phải -> Bật thẻ nổi góc phải màn hình.
 */

(() => {
  if (window.__vnAiShieldLoaded) return;
  window.__vnAiShieldLoaded = true;

  const BANNER_ID = "vn-ai-shield-phishing-banner";
  const TOAST_ID = "vn-ai-shield-selection-toast";

  function renderPhishingBanner(data) {
    if (document.getElementById(BANNER_ID)) return;

    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.className = "vn-ai-shield-banner";

    const left = document.createElement("div");
    left.className = "vn-ai-shield-banner-body";

    const title = document.createElement("strong");
    const brandText = data.impersonatedBrand ? ` GIẢ MẠO ${data.impersonatedBrand}` : "";
    title.textContent = `🚨 CẢNH BÁO ĐỎ — TRANG WEB PHISHING${brandText} (Điểm rủi ro: ${data.riskScore}/100)`;

    const detail = document.createElement("p");
    detail.textContent =
      (Array.isArray(data.flags) && data.flags[0]) ||
      "Tên miền có dấu hiệu giả mạo tổ chức tài chính/Chính phủ Việt Nam. Tuyệt đối KHÔNG đăng nhập, KHÔNG nhập OTP và KHÔNG tải tệp .APK!";

    left.appendChild(title);
    left.appendChild(detail);

    const actions = document.createElement("div");
    actions.className = "vn-ai-shield-banner-actions";

    const leaveBtn = document.createElement("button");
    leaveBtn.className = "vn-ai-shield-btn-safe";
    leaveBtn.textContent = "Rời trang an toàn";
    leaveBtn.addEventListener("click", () => {
      window.location.href = "https://canhbao.khonggianmang.vn/";
    });

    const closeBtn = document.createElement("button");
    closeBtn.className = "vn-ai-shield-btn-dismiss";
    closeBtn.textContent = "Đóng";
    closeBtn.addEventListener("click", () => banner.remove());

    actions.appendChild(leaveBtn);
    actions.appendChild(closeBtn);
    banner.appendChild(left);
    banner.appendChild(actions);

    document.documentElement.prepend(banner);
  }

  function renderSelectionToast(selectionPreview, data) {
    const existing = document.getElementById(TOAST_ID);
    if (existing) existing.remove();

    const toast = document.createElement("aside");
    toast.id = TOAST_ID;
    const isDanger = data.riskScore >= 60;
    const isWarn = data.riskScore >= 28 && data.riskScore < 60;
    toast.className = `vn-ai-shield-toast ${isDanger ? "danger" : isWarn ? "warn" : "safe"}`;

    const header = document.createElement("div");
    header.className = "vn-ai-shield-toast-header";

    const badge = document.createElement("span");
    badge.className = "vn-ai-shield-badge";
    badge.textContent = isDanger
      ? `🚨 NGUY HIỂM (${data.riskScore}/100)`
      : isWarn
        ? `⚠️ NGHI VẤN (${data.riskScore}/100)`
        : `✅ AN TOÀN (${data.riskScore}/100)`;

    const closeBtn = document.createElement("button");
    closeBtn.className = "vn-ai-shield-toast-close";
    closeBtn.textContent = "✕";
    closeBtn.addEventListener("click", () => toast.remove());

    header.appendChild(badge);
    header.appendChild(closeBtn);

    const meta = document.createElement("div");
    meta.className = "vn-ai-shield-toast-meta";
    meta.textContent = `Phân loại: ${data.category || "NONE"} • Verdict: ${data.verdict || "ALLOW"}`;

    const quote = document.createElement("div");
    quote.className = "vn-ai-shield-toast-quote";
    quote.textContent = `"${selectionPreview}${selectionPreview.length >= 120 ? "..." : ""}"`;

    const list = document.createElement("ul");
    list.className = "vn-ai-shield-toast-flags";
    for (const flag of (data.redFlags || []).slice(0, 3)) {
      const li = document.createElement("li");
      li.textContent = flag;
      list.appendChild(li);
    }

    const advice = document.createElement("p");
    advice.className = "vn-ai-shield-toast-advice";
    advice.textContent = data.urgentAdvice || "";

    toast.appendChild(header);
    toast.appendChild(meta);
    toast.appendChild(quote);
    if (list.children.length > 0) toast.appendChild(list);
    toast.appendChild(advice);

    document.body.appendChild(toast);
  }

  // 1. Tự động kiểm tra URL trang hiện tại khi tải xong
  if (/^https?:\/\//i.test(window.location.href)) {
    chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: window.location.href }, (resp) => {
      if (chrome.runtime.lastError || !resp?.ok || !resp.data) return;
      if (resp.data.riskScore >= 60 || resp.data.verdict === "DANGEROUS_PHISHING") {
        renderPhishingBanner(resp.data);
      }
    });
  }

  // 2. Nhận kết quả quét chuột phải từ Background Service Worker
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "SCAM_SELECTION_RESULT" && msg.result) {
      renderSelectionToast(msg.selectionPreview || "", msg.result);
    }
  });
})();
