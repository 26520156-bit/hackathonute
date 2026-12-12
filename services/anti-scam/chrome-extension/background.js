/**
 * VN AI Shield — Chrome Extension Manifest V3 Background Service Worker
 * Kết nối trực tiếp M3 Anti-Scam (:4002) & M2 AI Defense (:4001) kèm bộ luật fallback offline.
 */

const ANTI_SCAM_BASE = "http://localhost:4002";
const AI_DEFENSE_BASE = "http://localhost:4001";
const CONTEXT_MENU_ID = "vn-ai-shield-scan-selection";
const IMAGE_CONTEXT_MENU_ID = "vn-ai-shield-scan-image";

const MAX_IMAGE_BYTES = 2_000_000;

/** Chặn địa chỉ mạng nội bộ: trang web có thể đặt <img> trỏ vào router hay máy in để nhờ extension tải hộ. */
function isPrivateHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host.includes(":")) return true; // IPv6 viết thẳng: ảnh trên web không dùng, chặn cả loại
  if (host === "localhost" || /\.(localhost|local|internal|lan|home|corp)$/.test(host) || !host.includes(".")) return true;
  const ip = host.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/); // URL() đã đổi mọi dạng thập phân, hex về dạng này
  if (!ip) return false;
  const [a, b] = [Number(ip[1]), Number(ip[2])];
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** Đọc ảnh tới mức trần rồi dừng, để một tệp khổng lồ không làm treo trình duyệt. */
async function readCapped(resp) {
  const chunks = [];
  let total = 0;
  for (const reader = resp.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) return new Uint8Array(await new Blob(chunks).arrayBuffer());
    total += value.length;
    if (total > MAX_IMAGE_BYTES) {
      await reader.cancel();
      throw new Error("image too large");
    }
    chunks.push(value);
  }
}

const OFFICIAL_SAFE_DOMAINS = [
  "vietcombank.com.vn",
  "vietinbank.vn",
  "bidv.com.vn",
  "techcombank.com",
  "techcombank.com.vn",
  "mbbank.com.vn",
  "acb.com.vn",
  "vpbank.com.vn",
  "tpb.vn",
  "agribank.com.vn",
  "sacombank.com.vn",
  "vib.com.vn",
  "momo.vn",
  "zalopay.vn",
  "vnpay.vn",
  "vneid.gov.vn",
  "dichvucong.gov.vn",
  "bocongan.gov.vn",
  "gdt.gov.vn",
  "evn.com.vn",
  "shopee.vn",
  "giaohangtietkiem.vn",
];

const BRAND_KEYWORDS = [
  "vietcombank", "vcbdigibank", "vietinbank", "bidv", "techcombank",
  "mbbank", "vpbank", "tpbank", "agribank", "sacombank", "momo",
  "zalopay", "vnpay", "vneid", "dichvucong", "thuedientu", "evnhanoi", "shopee",
];

const RISKY_TLDS = new Set(["top", "xyz", "click", "icu", "vip", "cc", "tk", "ml", "ga", "cf", "shop", "buzz"]);

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: "AI Shield: Quét Lừa Đảo",
      contexts: ["selection"],
    });
    chrome.contextMenus.create({
      id: IMAGE_CONTEXT_MENU_ID,
      title: "🛡️ TrustShield: Soi ảnh biên lai / QR này",
      contexts: ["image"],
    });
  });
});

function offlineInspectUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!/^https?:$/.test(parsed.protocol)) {
      return { verdict: "LOW_RISK", riskScore: 0, riskLevel: "LOW", domain: parsed.hostname, impersonatedBrand: null, flags: [], offlineFallback: true };
    }
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (host === "localhost" || host === "127.0.0.1") {
      return { verdict: "LOW_RISK", riskScore: 0, riskLevel: "LOW", domain: host, impersonatedBrand: null, flags: [], offlineFallback: true };
    }
    if (OFFICIAL_SAFE_DOMAINS.some((d) => host === d || host.endsWith("." + d))) {
      return { verdict: "OFFICIAL_SAFE", riskScore: 0, riskLevel: "LOW", domain: host, impersonatedBrand: null, flags: ["Tên miền chính thức tại Việt Nam."], offlineFallback: true };
    }

    let score = 0;
    const flags = [];
    let impersonatedBrand = null;
    const fullPath = (parsed.pathname + parsed.search).toLowerCase();

    if (/\.(apk|xapk|exe|bat)(\?|$)/i.test(fullPath)) {
      score += 85;
      flags.push("Liên kết phát tán tệp cài đặt nguy hiểm (.APK/.EXE).");
    }
    if (host.includes("xn--")) {
      score += 45;
      flags.push("Kỹ thuật giả mạo IDN Punycode (xn--).");
    }
    const tld = host.split(".").pop() || "";
    if (RISKY_TLDS.has(tld)) {
      score += 25;
      flags.push(`Đuôi tên miền rủi ro cao (.${tld}).`);
    }
    for (const kw of BRAND_KEYWORDS) {
      if (host.includes(kw) || fullPath.includes(kw)) {
        impersonatedBrand = kw.toUpperCase();
        score += 65;
        flags.push(`Mạo danh thương hiệu '${kw}' trên tên miền không chính thức '${host}'.`);
        break;
      }
    }

    const finalScore = Math.min(100, score);
    const riskLevel = finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 28 ? "MEDIUM" : "LOW";
    const verdict = finalScore >= 60 ? "DANGEROUS_PHISHING" : finalScore >= 28 ? "SUSPICIOUS" : "LOW_RISK";
    return { verdict, riskScore: finalScore, riskLevel, domain: host, impersonatedBrand, flags, offlineFallback: true };
  } catch {
    return { verdict: "LOW_RISK", riskScore: 0, riskLevel: "LOW", domain: null, impersonatedBrand: null, flags: [], offlineFallback: true };
  }
}

function offlineInspectMessage(text) {
  const lower = (text || "").toLowerCase();
  const flags = [];
  let score = 0;
  let category = "NONE";

  if (/(công an|viện kiểm sát|tòa án|lệnh bắt|rửa tiền|tài khoản tạm giữ)/i.test(lower)) {
    score += 55;
    category = "POLICE_GOV_IMPERSONATION";
    flags.push("Giả danh Công an / Viện kiểm sát đe dọa hình sự.");
  }
  if (/(vneid|\.apk|ultraview|anydesk|trợ năng|accessibility)/i.test(lower)) {
    score += 60;
    category = "FAKE_VNEID_MALWARE_APK";
    flags.push("Dụ cài tệp .APK / ứng dụng chiếm quyền điều khiển RAT.");
  }
  if (/(mã otp|cvv|nâng hạn mức|hủy phí thường niên)/i.test(lower)) {
    score += 50;
    if (category === "NONE") category = "BANK_OTP_THEFT";
    flags.push("Yêu cầu cung cấp mã OTP / thông tin thẻ ngân hàng.");
  }
  if (/(làm nhiệm vụ|hoa hồng|ctv shopee|ctv tiktok|gói vip)/i.test(lower)) {
    score += 45;
    if (category === "NONE") category = "TASK_COMMISSION_SCAM";
    flags.push("Kịch bản tuyển CTV làm nhiệm vụ chốt đơn hoa hồng.");
  }
  if (/(giữ bí mật|chuyển gấp|chuyển ngay|trong vòng \d+ phút)/i.test(lower)) {
    score += 25;
    flags.push("Thao túng tâm lý ép giữ bí mật và chuyển tiền gấp.");
  }

  const riskScore = Math.min(100, score);
  const riskLevel = riskScore >= 85 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 28 ? "MEDIUM" : "LOW";
  const verdict = riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";
  const urgentAdvice =
    riskScore >= 60
      ? "DỪNG LẠI NGAY! Không chuyển tiền, không bấm link, không cài .APK và không đọc mã OTP."
      : riskScore >= 28
        ? "CẢNH BÁO NGHI VẤN: Hãy kiểm chứng qua tổng đài chính thức hoặc người thân."
        : "Chưa phát hiện dấu hiệu lừa đảo phổ biến (chế độ offline).";

  return { verdict, riskScore, riskLevel, category, redFlags: flags, urgentAdvice, offlineFallback: true };
}

function offlineRedactPii(promptText) {
  const entities = [];
  let sanitized = promptText || "";

  sanitized = sanitized.replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b/g, (m) => {
    const masked = `${m.slice(0, 4)}***REDACTED_KEY***`;
    entities.push({ kind: "API_KEY", maskedValue: masked, count: 1 });
    return masked;
  });

  sanitized = sanitized.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (m) => {
    const idx = m.indexOf("@");
    const masked = `${m.slice(0, 2)}***${m.slice(idx)}`;
    entities.push({ kind: "EMAIL", maskedValue: masked, count: 1 });
    return masked;
  });

  sanitized = sanitized.replace(/\b\d{6,19}\b/g, (run) => {
    if (run.length === 12) {
      const masked = `${run.slice(0, 3)}******${run.slice(9)}`;
      entities.push({ kind: "CCCD", maskedValue: masked, count: 1 });
      return masked;
    }
    if (run.length === 10 && run.startsWith("0")) {
      const masked = `${run.slice(0, 3)}***${run.slice(7)}`;
      entities.push({ kind: "PHONE", maskedValue: masked, count: 1 });
      return masked;
    }
    const masked = `${run.slice(0, 2)}${"*".repeat(Math.max(1, run.length - 5))}${run.slice(-3)}`;
    entities.push({ kind: "BANK_ACCOUNT", maskedValue: masked, count: 1 });
    return masked;
  });

  return {
    verdict: entities.length > 0 ? "SANITIZE" : "ALLOW",
    riskScore: entities.length > 0 ? 45 : 0,
    riskLevel: entities.length > 0 ? "MEDIUM" : "LOW",
    sanitizedPrompt: sanitized,
    piiDetected: entities,
    offlineFallback: true,
  };
}

async function analyzeUrlWithEngine(url) {
  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/analyze-url`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(2000),
      body: JSON.stringify({ urlOrText: url }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) {
      return { ...json.data, offlineFallback: false };
    }
    throw new Error("Invalid response");
  } catch {
    return offlineInspectUrl(url);
  }
}

async function analyzeMessageWithEngine(text, channel = "WEB") {
  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/analyze-message`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(2500),
      body: JSON.stringify({ text, channel }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) {
      return { ...json.data, offlineFallback: false };
    }
    throw new Error("Invalid response");
  } catch {
    return offlineInspectMessage(text);
  }
}

async function inspectPiiWithDefense(prompt) {
  try {
    const res = await fetch(`${AI_DEFENSE_BASE}/api/v1/defense/inspect-prompt`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(2500),
      body: JSON.stringify({
        prompt,
        mode: "CITIZEN_ASSISTANT",
        redactPiiBeforeLlm: true,
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) {
      return { ...json.data, offlineFallback: false };
    }
    throw new Error("Invalid response");
  } catch {
    return offlineRedactPii(prompt);
  }
}

function offlineInspectHtmlDom(url, htmlSnapshot) {
  const html = htmlSnapshot || "";
  const flags = [];
  let score = 0;
  let telegramExfilDetected = false;
  if (/api\.telegram\.org\/bot[^/\s"']+\/(?:sendMessage|sendDocument|sendPhoto)/i.test(html)) {
    telegramExfilDetected = true;
    score = 96;
    flags.push("BÁO ĐỘNG ĐỎ PHISHING KIT: Mã JS tuồn mật khẩu/OTP trực tiếp về Telegram Bot của hacker (Offline Fallback)!");
  }
  if (/eval\s*\(\s*atob\s*\(/i.test(html)) {
    score = Math.max(score, 65);
    flags.push("Phát hiện JavaScript làm rối eval(atob(...)).");
  }
  const verdict = score >= 60 ? "BLOCK" : score >= 28 ? "WARN" : "ALLOW";
  return {
    verdict,
    riskScore: score,
    riskLevel: score >= 85 ? "CRITICAL" : score >= 60 ? "HIGH" : "LOW",
    kitType: telegramExfilDetected ? "TELEGRAM_EXFIL_PHISHING_KIT" : "CLEAN",
    indicators: { telegramExfilDetected },
    redFlags: flags,
    offlineFallback: true,
  };
}

async function analyzeHtmlDomWithEngine(url, htmlSnapshot) {
  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/analyze-html-dom`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(2500),
      body: JSON.stringify({ url, htmlSnapshot: (htmlSnapshot || "").slice(0, 120000) }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) {
      return { ...json.data, offlineFallback: false };
    }
    throw new Error("Invalid html-dom response");
  } catch {
    return offlineInspectHtmlDom(url, htmlSnapshot);
  }
}

async function inspectImageFromUrl(srcUrl) {
  let imageBase64 = "";
  let mimeType = "image/jpeg";
  let fileName = "web-image.jpg";
  try {
    if (srcUrl.startsWith("data:image/")) {
      imageBase64 = srcUrl;
      const m = srcUrl.match(/^data:(image\/[a-z0-9.+-]+);base64,/i);
      if (m) mimeType = m[1];
    } else if (/^https?:\/\//i.test(srcUrl)) {
      const urlObj = new URL(srcUrl);
      fileName = urlObj.pathname.split("/").pop() || "web-image.jpg";
      if (isPrivateHost(urlObj.hostname)) throw new Error("private host");
      const resp = await fetch(srcUrl, {
        signal: AbortSignal.timeout(3000),
        credentials: "omit", // không gửi cookie đăng nhập của người dùng
        referrerPolicy: "no-referrer",
        redirect: "error", // chuyển hướng có thể dẫn vào mạng nội bộ sau khi đã kiểm tra
      });
      const type = (resp.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
      if (resp.ok && /^image\/(jpeg|png|webp)$/.test(type)) {
        mimeType = type;
        const buf = await readCapped(resp);
        let bin = "";
        for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
        imageBase64 = btoa(bin);
      }
    }
  } catch {
    // Fallback to metadata-only check if remote CORS blocks image download
  }

  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/analyze-receipt-deep`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(3000),
      body: JSON.stringify({ fileName, mimeType, imageBase64 }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) return { ...json.data, offlineFallback: false };
  } catch {
    // offline fallback
  }
  return {
    verdict: "SUSPICIOUS_EDITED",
    suspicionScore: 30,
    riskLevel: "MEDIUM",
    forensicSignals: ["Chế độ ngoại tuyến: Không thể gửi ảnh lên :4002 — luôn đối chiếu biến động số dư trong app ngân hàng!"],
    offlineFallback: true,
  };
}

async function inspectDomainLiveWithEngine(urlOrDomain, liveNetworkCheck = true) {
  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/prod/inspect-domain-live`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(3500),
      body: JSON.stringify({ urlOrDomain, liveNetworkCheck, offlineMode: !liveNetworkCheck }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) return { ...json.data, offlineFallback: false };
  } catch {
    // fallback
  }
  return offlineInspectUrl(urlOrDomain);
}

async function verifyEcommerceWithEngine(payload) {
  try {
    const res = await fetch(`${ANTI_SCAM_BASE}/api/v1/scam/prod/verify-ecommerce`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(2500),
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    if (json && json.success && json.data) return { ...json.data, offlineFallback: false };
  } catch {
    // offline fallback
  }
  return {
    verdict: "WARN",
    riskScore: 40,
    riskLevel: "MEDIUM",
    scamType: "NONE",
    redFlags: ["Không kết nối được :4002 — tuyệt đối không chuyển cọc ngoài sàn TMĐT và kiểm tra hàng trước khi trả COD."],
    urgentAdvice: "Chỉ thanh toán trong ứng dụng Shopee/Lazada hoặc kiểm hàng trước khi trả tiền COD.",
    offlineFallback: true,
  };
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  if (info.menuItemId === CONTEXT_MENU_ID && info.selectionText) {
    const result = await analyzeMessageWithEngine(info.selectionText.slice(0, 10_000), "WEB");
    chrome.tabs.sendMessage(tab.id, {
      type: "SCAM_SELECTION_RESULT",
      selectionPreview: info.selectionText.slice(0, 120),
      result,
    });
    return;
  }
  if (info.menuItemId === IMAGE_CONTEXT_MENU_ID && info.srcUrl) {
    const result = await inspectImageFromUrl(info.srcUrl);
    chrome.tabs.sendMessage(tab.id, {
      type: "IMAGE_FORENSICS_RESULT",
      srcUrl: info.srcUrl.slice(0, 120),
      result,
    });
  }
});

/** Tiến trình của một trang bị chiếm quyền có thể gửi tin giả danh content script: cắt độ dài và ép kiểu mọi trường. */
const text = (value, max) => (typeof value === "string" ? value.slice(0, max) : "");

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== "string") return false;

  if (msg.type === "ANALYZE_URL") {
    analyzeUrlWithEngine(text(msg.url, 4096)).then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  if (msg.type === "ANALYZE_MESSAGE") {
    analyzeMessageWithEngine(text(msg.text, 10_000), "WEB").then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  if (msg.type === "INSPECT_PII") {
    inspectPiiWithDefense(text(msg.prompt, 20_000)).then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  if (msg.type === "ANALYZE_HTML_DOM") {
    analyzeHtmlDomWithEngine(text(msg.url, 4096), text(msg.htmlSnapshot, 120_000)).then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  if (msg.type === "INSPECT_DOMAIN_LIVE") {
    inspectDomainLiveWithEngine(text(msg.urlOrDomain, 4096), msg.liveNetworkCheck !== false).then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  if (msg.type === "VERIFY_ECOMMERCE") {
    const payload = {
      trackingCode: text(msg.payload?.trackingCode, 100),
      messageText: text(msg.payload?.messageText, 10_000),
      carrier: text(msg.payload?.carrier, 30) || "AUTO",
    };
    verifyEcommerceWithEngine(payload).then((data) => sendResponse({ ok: true, data }));
    return true;
  }
  return false;
});
