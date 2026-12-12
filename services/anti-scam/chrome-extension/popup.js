/**
 * VN AI Shield — Extension Popup Controller
 */

const currentUrlEl = document.getElementById("current-url");
const urlResultEl = document.getElementById("url-result");
const engineStatusEl = document.getElementById("engine-status");
const piiInputEl = document.getElementById("pii-input");
const piiSummaryEl = document.getElementById("pii-summary");
const piiOutputEl = document.getElementById("pii-output");
const msgInputEl = document.getElementById("msg-input");
const msgResultEl = document.getElementById("msg-result");

let latestSanitizedText = "";

function setStatusPill(online) {
  engineStatusEl.textContent = online ? "● Engine Online" : "● Offline Fallback";
  engineStatusEl.className = `pill ${online ? "pill-safe" : "pill-warn"}`;
}

// 1. Quét URL tab hiện tại khi mở popup
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const url = tabs?.[0]?.url || "";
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

// 2. PII Guard (:4001/api/v1/defense/inspect-prompt)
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

// 3. Quét nhanh tin nhắn lừa đảo (:4002/api/v1/scam/analyze-message)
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
