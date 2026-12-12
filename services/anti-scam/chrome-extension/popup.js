/**
 * VN AI Shield v3.0 — Extension Popup Controller
 */

const currentUrlEl = document.getElementById("current-url");
const urlResultEl = document.getElementById("url-result");
const tlsResultEl = document.getElementById("tls-result");
const engineStatusEl = document.getElementById("engine-status");
const piiInputEl = document.getElementById("pii-input");
const piiSummaryEl = document.getElementById("pii-summary");
const piiOutputEl = document.getElementById("pii-output");
const msgInputEl = document.getElementById("msg-input");
const msgResultEl = document.getElementById("msg-result");
const codTrackingEl = document.getElementById("cod-tracking");
const codMsgEl = document.getElementById("cod-msg");
const codResultEl = document.getElementById("cod-result");

let activeTabUrl = "";
let latestSanitizedText = "";

function setStatusPill(online) {
  engineStatusEl.textContent = online ? "● Engine Online" : "● Offline Fallback";
  engineStatusEl.className = `pill ${online ? "pill-safe" : "pill-warn"}`;
}

// 0. Công tắc canh ô nhập. Chưa từng chọn thì coi là DENY.
const piiAllowEl = document.getElementById("btn-pii-allow");
const piiDenyEl = document.getElementById("btn-pii-deny");
const piiStateEl = document.getElementById("pii-consent-state");
const piiStrictEl = document.getElementById("chk-pii-strict");
const piiTrustedEl = document.getElementById("btn-pii-clear-trusted");

function renderPiiConsent() {
  chrome.storage.local.get({ piiShield: "DENY", piiTrustedHosts: [], piiStrictForms: true }, ({ piiShield, piiTrustedHosts, piiStrictForms }) => {
    const on = piiShield === "ALLOW";
    piiAllowEl.setAttribute("aria-pressed", String(on));
    piiDenyEl.setAttribute("aria-pressed", String(!on));
    piiStateEl.textContent = on ? "Đang canh trên mọi trang. Trang lạ thì giữ nút gửi lại để hỏi." : "Đang tắt. Tiện ích không xem ô nhập nào.";
    piiStrictEl.checked = piiStrictForms;
    piiStrictEl.disabled = !on;
    piiTrustedEl.hidden = piiTrustedHosts.length === 0;
    piiTrustedEl.textContent = `Hỏi lại ở ${piiTrustedHosts.length} trang đã bỏ qua`;
  });
}
piiAllowEl.addEventListener("click", () => chrome.storage.local.set({ piiShield: "ALLOW" }, renderPiiConsent));
piiDenyEl.addEventListener("click", () => chrome.storage.local.set({ piiShield: "DENY" }, renderPiiConsent));
piiStrictEl.addEventListener("change", () => chrome.storage.local.set({ piiStrictForms: piiStrictEl.checked }, renderPiiConsent));
piiTrustedEl.addEventListener("click", () => chrome.storage.local.set({ piiTrustedHosts: [] }, renderPiiConsent));
renderPiiConsent();

// 1. Quét URL tab hiện tại khi mở popup
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const url = tabs?.[0]?.url || "";
  activeTabUrl = url;
  currentUrlEl.textContent = url || "(Không có URL)";
  if (!/^https?:\/\//i.test(url)) {
    urlResultEl.textContent = "Trang nội bộ trình duyệt (an toàn).";
    setStatusPill(true);
    return;
  }

  chrome.runtime.sendMessage({ type: "ANALYZE_URL", url }, (resp) => {
    if (!resp?.ok || !resp.data) {
      urlResultEl.textContent = "Không thể phân tích URL hiện tại.";
      setStatusPill(false);
      return;
    }
    const d = resp.data;
    setStatusPill(!d.offlineFallback);
    const badge =
      d.riskScore >= 60 ? "🚨 NGUY HIỂM PHISHING" : d.riskScore >= 28 ? "⚠️ NGHI VẤN" : "✅ AN TOÀN";
    const reason = Array.isArray(d.flags) && d.flags.length > 0 ? d.flags[0] : "Không có cờ rủi ro.";
    urlResultEl.textContent = `${badge} (${d.riskScore}/100 - ${d.verdict})\n${reason}`;
    urlResultEl.className = `result-box ${d.riskScore >= 60 ? "box-danger" : d.riskScore >= 28 ? "box-warn" : "box-safe"}`;
  });
});

// 1b. Kiểm tra DNS & Chứng chỉ TLS sống (:4002/api/v1/scam/prod/inspect-domain-live)
document.getElementById("btn-check-tls").addEventListener("click", () => {
  if (!activeTabUrl) return;
  tlsResultEl.hidden = false;
  tlsResultEl.textContent = "⏳ Đang kiểm định DNS (A/MX/SPF/DMARC) & Chứng chỉ TLS X.509...";
  chrome.runtime.sendMessage(
    { type: "INSPECT_DOMAIN_LIVE", urlOrDomain: activeTabUrl, liveNetworkCheck: true },
    (resp) => {
      if (!resp?.ok || !resp.data) {
        tlsResultEl.textContent = "Không kiểm tra được TLS/DNS.";
        return;
      }
      const d = resp.data;
      const lines = [`Verdict: ${d.verdict} (${d.riskScore}/100) • Mode: ${d.networkMode || "OFFLINE"}`];
      if (d.tlsCertificate) {
        lines.push(`SSL Issuer: ${d.tlsCertificate.issuer || "N/A"} | Tuổi SSL: ${d.tlsCertificate.certAgeDays ?? "?"} ngày`);
      }
      if (d.dns) {
        lines.push(`SPF: ${d.dns.hasSpf ? "Có" : "Không"} | DMARC: ${d.dns.hasDmarc ? "Có" : "Không"} | A: ${(d.dns.aRecords || []).join(", ") || "N/A"}`);
      }
      if (Array.isArray(d.flags) && d.flags[0]) lines.push(d.flags[0]);
      tlsResultEl.textContent = lines.join("\n");
      tlsResultEl.className = `result-box ${d.riskScore >= 60 ? "box-danger" : d.riskScore >= 28 ? "box-warn" : "box-safe"}`;
    },
  );
});

// 2. Kiểm tra Shopee / Shipper COD (:4002/api/v1/scam/prod/verify-ecommerce)
document.getElementById("btn-check-cod").addEventListener("click", () => {
  const trackingCode = (codTrackingEl.value || "").trim();
  const messageText = (codMsgEl.value || "").trim();
  if (!trackingCode && !messageText) return;
  codResultEl.hidden = false;
  codResultEl.textContent = "⏳ Đang kiểm định mã vận đơn & kịch bản Shipper COD...";
  chrome.runtime.sendMessage(
    { type: "VERIFY_ECOMMERCE", payload: { trackingCode, messageText, carrier: "AUTO" } },
    (resp) => {
      if (!resp?.ok || !resp.data) {
        codResultEl.textContent = "Lỗi kiểm tra đơn hàng.";
        return;
      }
      const d = resp.data;
      const badge = d.riskScore >= 60 ? "🚨 LỪA ĐẢO COD/TMĐT" : d.riskScore >= 28 ? "⚠️ NGHI VẤN" : "✅ HỢP LỆ";
      const carrierInfo = d.trackingVerification?.matchedCarrier
        ? `Hãng: ${d.trackingVerification.matchedCarrier} (${d.trackingVerification.formatValid ? "Chuẩn" : "Sai mã"})`
        : "";
      codResultEl.textContent = `${badge} (${d.riskScore}/100) ${carrierInfo}\n${(d.redFlags && d.redFlags[0]) || d.urgentAdvice || ""}`;
      codResultEl.className = `result-box ${d.riskScore >= 60 ? "box-danger" : d.riskScore >= 28 ? "box-warn" : "box-safe"}`;
    },
  );
});

// 3. PII Guard (:4001/api/v1/defense/inspect-prompt)
document.getElementById("btn-redact-pii").addEventListener("click", () => {
  const prompt = (piiInputEl.value || "").trim();
  if (!prompt) {
    piiSummaryEl.textContent = "Hãy nhập văn bản cần kiểm tra PII trước khi dán vào AI.";
    return;
  }
  piiSummaryEl.textContent = "Đang quét PII & Prompt Injection qua :4001...";
  chrome.runtime.sendMessage({ type: "INSPECT_PII", prompt }, (resp) => {
    if (!resp?.ok || !resp.data) {
      piiSummaryEl.textContent = "Lỗi kết nối bộ quét PII.";
      return;
    }
    const d = resp.data;
    latestSanitizedText = d.sanitizedPrompt || prompt;
    const count = Array.isArray(d.piiDetected) ? d.piiDetected.length : 0;
    const modeLabel = d.offlineFallback ? "chế độ offline" : "AI Defense :4001";
    piiSummaryEl.textContent =
      count > 0
        ? `🛡️ Đã che ${count} nhóm dữ liệu nhạy cảm (${modeLabel}) — Verdict: ${d.verdict}`
        : `✅ Không phát hiện CCCD/SĐT/API Key lộ lọt (${modeLabel}).`;
    piiOutputEl.textContent = latestSanitizedText;
    piiOutputEl.hidden = false;
  });
});

document.getElementById("btn-copy-clean").addEventListener("click", async () => {
  if (!latestSanitizedText) return;
  try {
    await navigator.clipboard.writeText(latestSanitizedText);
    piiSummaryEl.textContent = "📋 Đã sao chép văn bản sạch (đã che PII) vào Clipboard!";
  } catch {
    piiSummaryEl.textContent = "Không thể tự động sao chép, vui lòng bôi đen vùng kết quả bên dưới.";
  }
});

// 4. Quét nhanh tin nhắn lừa đảo (:4002/api/v1/scam/analyze-message)
document.getElementById("btn-scan-msg").addEventListener("click", () => {
  const text = (msgInputEl.value || "").trim();
  if (!text) return;
  msgResultEl.hidden = false;
  msgResultEl.textContent = "Đang phân tích kịch bản lừa đảo...";
  chrome.runtime.sendMessage({ type: "ANALYZE_MESSAGE", text, channel: "WEB" }, (resp) => {
    if (!resp?.ok || !resp.data) {
      msgResultEl.textContent = "Không thể phân tích tin nhắn.";
      return;
    }
    const d = resp.data;
    const badge = d.riskScore >= 60 ? "🚨 LỪA ĐẢO" : d.riskScore >= 28 ? "⚠️ NGHI VẤN" : "✅ AN TOÀN";
    msgResultEl.textContent = `${badge} (${d.riskScore}/100 | ${d.category})\n${d.urgentAdvice || ""}`;
    msgResultEl.className = `result-box ${d.riskScore >= 60 ? "box-danger" : d.riskScore >= 28 ? "box-warn" : "box-safe"}`;
  });
});
