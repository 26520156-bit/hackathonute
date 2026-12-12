/**
 * VN AI Shield v2.0 — Content Script
 * 1. Tự động kiểm tra URL hiện tại -> Bật thanh cảnh báo ĐỎ toàn màn hình nếu phát hiện Phishing/Giả mạo VNeID/Ngân hàng.
 * 2. Nhận kết quả quét tin nhắn chuột phải -> Bật thẻ nổi góc phải màn hình.
 * 3. v2.0 AI Paste PII Guard: Tự động bắt sự kiện Paste (Ctrl+V) trên chatgpt.com, claude.ai, gemini.google.com
 *    -> Nếu sắp dán CCCD 12 số, SĐT VN, API Key (sk-*, AIza*, AKIA*), bật thẻ nổi nút "1-Click Dán Bản Đã Che PII (Nghị định 13)".
 */

(() => {
  if (window.__vnAiShieldLoaded) return;
  window.__vnAiShieldLoaded = true;

  const TOAST_ID = "vn-ai-shield-selection-toast";
  const PASTE_GUARD_ID = "vn-ai-shield-paste-guard";

  const AI_CHAT_HOSTS = new Set([
    "chatgpt.com",
    "chat.openai.com",
    "claude.ai",
    "gemini.google.com",
  ]);

  const QUICK_PII_RE =
    /(?:\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b|\b\d{12}\b|\b0\d{9}\b)/;

  let phishingBanner = null;

  /**
   * Trang lừa đảo muốn giấu thanh cảnh báo: đặt sẵn phần tử trùng id, viết CSS ẩn nó, hoặc xóa nó khỏi trang.
   * Vì vậy không tìm theo id, đặt thuộc tính hiển thị bằng style !important ngay trên phần tử, và gắn lại khi bị gỡ.
   */
  function keepVisible(banner) {
    const pin = () => {
      for (const [name, value] of [
        ["display", "flex"], ["visibility", "visible"], ["opacity", "1"], ["position", "fixed"], ["top", "0"], ["left", "0"], ["right", "0"],
        ["z-index", "2147483647"], ["transform", "none"], ["clip-path", "none"], ["filter", "none"], ["pointer-events", "auto"],
        ["height", "auto"], ["max-height", "none"], ["width", "auto"],
      ]) {
        banner.style.setProperty(name, value, "important");
      }
    };
    pin();
    let restores = 0;
    const observer = new MutationObserver(() => {
      if (phishingBanner !== banner) return observer.disconnect();
      if (banner.isConnected) return;
      // Có trần để không giằng co vô hạn với mã của trang.
      if (++restores > 50) return observer.disconnect();
      pin();
      document.documentElement.prepend(banner);
    });
    observer.observe(document.documentElement, { childList: true });
  }

  function renderPhishingBanner(data) {
    phishingBanner?.remove();

    const banner = document.createElement("div");
    phishingBanner = banner;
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
    closeBtn.addEventListener("click", (event) => {
      if (!event.isTrusted) return; // mã của trang không tự bấm nút Đóng được
      phishingBanner = null;
      banner.remove();
    });

    actions.appendChild(leaveBtn);
    actions.appendChild(closeBtn);
    banner.appendChild(left);
    banner.appendChild(actions);

    document.documentElement.prepend(banner);
    keepVisible(banner);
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

  function insertTextIntoTarget(target, text) {
    if (!target) return;
    if (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) {
      const start = target.selectionStart ?? target.value.length;
      const end = target.selectionEnd ?? target.value.length;
      target.value = target.value.slice(0, start) + text + target.value.slice(end);
      target.selectionStart = target.selectionEnd = start + text.length;
      target.dispatchEvent(new Event("input", { bubbles: true }));
      target.focus();
      return;
    }
    if (target.isContentEditable) {
      target.focus();
      const sel = window.getSelection();
      if (sel && sel.rangeCount > 0) {
        const range = sel.getRangeAt(0);
        range.deleteContents();
        range.insertNode(document.createTextNode(text));
        range.collapse(false);
      } else {
        target.textContent = (target.textContent || "") + text;
      }
      target.dispatchEvent(new Event("input", { bubbles: true }));
    }
  }

  function localFallbackSanitizePii(rawText) {
    const kinds = new Set();
    let out = rawText
      .replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g, (m) => {
        kinds.add("API_KEY");
        return `${m.slice(0, 4)}***REDACTED_KEY***`;
      })
      .replace(/\b\d{12}\b/g, (m) => {
        kinds.add("CCCD");
        return `${m.slice(0, 3)}******${m.slice(9)}`;
      })
      .replace(/\b0\d{9}\b/g, (m) => {
        kinds.add("PHONE");
        return `${m.slice(0, 3)}***${m.slice(7)}`;
      });
    return { sanitizedPrompt: out, piiKinds: Array.from(kinds) };
  }

  function renderPastePiiGuard(targetEl, rawText, sanitizedText, piiKinds) {
    const existing = document.getElementById(PASTE_GUARD_ID);
    if (existing) existing.remove();

    const card = document.createElement("div");
    card.id = PASTE_GUARD_ID;
    card.className = "vn-ai-shield-paste-guard";

    const title = document.createElement("div");
    title.className = "vn-ai-shield-paste-title";
    title.textContent = `🛡️ CHẶN LỘ DỮ LIỆU NHẠY CẢM (${piiKinds.join(", ")}) TRƯỚC KHI DÁN VÀO AI`;

    const desc = document.createElement("p");
    desc.className = "vn-ai-shield-paste-desc";
    desc.textContent =
      "Phát hiện CCCD/SĐT/API Key trong clipboard. Theo Nghị định 13/2023/NĐ-CP, không nên dán trực tiếp vào LLM công cộng.";

    const preview = document.createElement("pre");
    preview.className = "vn-ai-shield-paste-preview";
    preview.textContent = sanitizedText.slice(0, 220) + (sanitizedText.length > 220 ? "..." : "");

    const actions = document.createElement("div");
    actions.className = "vn-ai-shield-paste-actions";

    const safePasteBtn = document.createElement("button");
    safePasteBtn.className = "vn-ai-shield-btn-redact-paste";
    safePasteBtn.textContent = "🛡️ 1-Click Dán Bản Đã Che PII (Nghị định 13)";
    safePasteBtn.addEventListener("click", () => {
      insertTextIntoTarget(targetEl, sanitizedText);
      card.remove();
    });

    const cancelBtn = document.createElement("button");
    cancelBtn.className = "vn-ai-shield-btn-dismiss";
    cancelBtn.textContent = "Hủy dán";
    cancelBtn.addEventListener("click", () => card.remove());

    actions.appendChild(safePasteBtn);
    actions.appendChild(cancelBtn);

    card.appendChild(title);
    card.appendChild(desc);
    card.appendChild(preview);
    card.appendChild(actions);

    document.body.appendChild(card);
  }

  // 1. Tự động kiểm tra URL trang hiện tại + quét mã nguồn DOM Phishing Kit (v2.1)
  // Thẻ demo chỉ có hiệu lực trên trang thử nghiệm ở máy này: nếu tin nó ở mọi nơi, trang lừa đảo chỉ cần khai
  // <meta name="ai-shield-demo-url" content="https://vietcombank.com.vn"> là được coi như trang ngân hàng thật.
  const isLocalDemo = window.location.protocol === "file:" || ["localhost", "127.0.0.1"].includes(window.location.hostname);
  const demoUrlMeta = isLocalDemo ? document.querySelector('meta[name="ai-shield-demo-url"]') : null;
  const urlToCheck = demoUrlMeta?.getAttribute("content") || window.location.href;

  function checkDomForPhishingKit() {
    const hasPasswordOrOtp = Boolean(
      document.querySelector('input[type="password"], input[name*="otp" i], input[placeholder*="OTP" i], script[data-demo-phishing-kit]'),
    );
    // Biểu mẫu và script đi trước: trang lừa đảo hay chèn hàng trăm KB chữ rác ở đầu để đẩy phần độc ra ngoài mức cắt.
    const suspicious = [...document.querySelectorAll("title, h1, form, input, script, iframe")].map((el) => el.outerHTML.slice(0, 20_000)).join("\n");
    const htmlSnapshot = `${suspicious.slice(0, 80_000)}\n${document.documentElement?.outerHTML ?? ""}`.slice(0, 120_000);
    const hasTelegramHint = /api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks|eval\s*\(\s*atob/i.test(htmlSnapshot);
    if (!hasPasswordOrOtp && !hasTelegramHint) return;

    chrome.runtime.sendMessage(
      { type: "ANALYZE_HTML_DOM", url: urlToCheck, htmlSnapshot },
      (domResp) => {
        if (chrome.runtime.lastError || !domResp?.ok || !domResp.data) return;
        const d = domResp.data;
        if (d.riskScore >= 60 || d.indicators?.telegramExfilDetected) {
          renderPhishingBanner({
            riskScore: d.riskScore,
            impersonatedBrand: d.impersonatedBrand || (d.indicators?.telegramExfilDetected ? "PHISHING KIT (TELEGRAM BOT EXFIL)" : null),
            flags: d.redFlags || [],
          });
        }
      },
    );
  }

  if (/^https?:\/\//i.test(urlToCheck)) {
    chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: urlToCheck }, (resp) => {
      if (!chrome.runtime.lastError && resp?.ok && resp.data) {
        if (resp.data.riskScore >= 60 || resp.data.verdict === "DANGEROUS_PHISHING") {
          renderPhishingBanner(resp.data);
        }
      }
      checkDomForPhishingKit();
    });
  } else {
    checkDomForPhishingKit();
  }

  // 2. Nhận kết quả quét chuột phải (tin nhắn & hình ảnh biên lai/QR v3.0) từ Background Service Worker
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "SCAM_SELECTION_RESULT" && msg.result) {
      renderSelectionToast(msg.selectionPreview || "", msg.result);
    }
    if (msg?.type === "IMAGE_FORENSICS_RESULT" && msg.result) {
      const r = msg.result;
      renderSelectionToast(`Ảnh: ${msg.srcUrl || "receipt"}`, {
        riskScore: r.suspicionScore ?? r.riskScore ?? 0,
        category: r.matchedBankTemplate?.bankName ? `RECEIPT (${r.matchedBankTemplate.bankName})` : "IMAGE_FORENSICS",
        verdict: r.verdict || "AUTHENTIC_LIKELY",
        redFlags: r.forensicSignals || [],
        urgentAdvice:
          (r.suspicionScore ?? 0) >= 55
            ? "🚨 NGHI ẢNH BIÊN LAI GIẢ MẠO! Kiểm tra trực tiếp số dư trên ứng dụng ngân hàng trước khi giao hàng/hoàn tiền."
            : "Đã hoàn tất giám định nhị phân ảnh — luôn đối chiếu biến động số dư chính thức.",
      });
    }
  });

  // 3. v2.0 AI Paste PII Guard trên ChatGPT, Claude, Gemini (và ô demo data-ai-paste-demo="true")
  document.addEventListener(
    "paste",
    (event) => {
      const target = event.target;
      const host = window.location.hostname.toLowerCase();
      const isAiHost = AI_CHAT_HOSTS.has(host);
      const isDemoInput =
        target instanceof Element && Boolean(target.closest('[data-ai-paste-demo="true"]'));

      if (!isAiHost && !isDemoInput) return;

      const pastedText = event.clipboardData?.getData("text/plain") || "";
      if (!pastedText || !QUICK_PII_RE.test(pastedText)) return;

      // Chặn dán thô ngay lập tức để không lộ PII lên LLM
      event.preventDefault();
      const fallback = localFallbackSanitizePii(pastedText);

      chrome.runtime.sendMessage({ type: "INSPECT_PII", prompt: pastedText }, (resp) => {
        if (!chrome.runtime.lastError && resp?.ok && resp.data?.sanitizedPrompt) {
          const kinds = Array.isArray(resp.data.piiDetected) && resp.data.piiDetected.length > 0
            ? resp.data.piiDetected.map((e) => e.kind)
            : fallback.piiKinds;
          renderPastePiiGuard(target, pastedText, resp.data.sanitizedPrompt, kinds);
        } else {
          renderPastePiiGuard(target, pastedText, fallback.sanitizedPrompt, fallback.piiKinds);
        }
      });
    },
    true,
  );
})();
