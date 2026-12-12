/**
 * TrustShield VN Mobile Super-App PWA Controller (/mobile)
 * 5 màn hình tương tác thật dùng đường dẫn cùng nguồn (/api/v1/scam/*),
 * hỗ trợ phím Enter trực tiếp, timeout chống kẹt spinner, tự phục hồi SSE
 * an toàn trên Vercel Serverless & đồng bộ giao diện Sáng/Tối từ Dashboard cha.
 */

const VN_BANK_HOTLINES_15 = [
  ["Vietcombank", "1900 545413"],
  ["VietinBank", "1900 558868"],
  ["BIDV", "1900 9247"],
  ["Techcombank", "1800 588822"],
  ["MBBank", "1900 545426"],
  ["ACB", "1900 545486"],
  ["VPBank", "1900 545415"],
  ["TPBank", "1900 585885"],
  ["Agribank", "1900 558818"],
  ["Sacombank", "1800 585888"],
  ["VIB", "1800 8180"],
  ["HDBank", "1900 6060"],
  ["SHB", "*6688"],
  ["MoMo", "1900 545441"],
  ["ZaloPay", "1900 545436"],
];

function safeNum(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function safeStr(value, fallback) {
  if (value === null || value === undefined) return fallback;
  const s = String(value).trim();
  return s.length > 0 && s !== "undefined" && s !== "NaN" ? s : fallback;
}

function fetchWithTimeout(url, options, timeoutMs) {
  const ms = safeNum(timeoutMs, 10000);
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    return fetch(url, Object.assign({}, options || {}, { signal: AbortSignal.timeout(ms) }));
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  return fetch(url, Object.assign({}, options || {}, { signal: ctrl.signal })).finally(() => clearTimeout(timer));
}

async function withBtnBusy(btn, fn) {
  if (btn) {
    if (btn.disabled) return;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  try {
    return await fn();
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }
}

function bindEnterTrigger(inputEl, buttonEl, allowShiftNewline) {
  if (!inputEl || !buttonEl) return;
  inputEl.addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" || ev.isComposing) return;
    if (allowShiftNewline && ev.shiftKey) return;
    ev.preventDefault();
    if (!buttonEl.disabled) buttonEl.click();
  });
}

// 0. Embedded detection (iframe / ?embed=1)
const isEmbedded = (() => {
  try {
    return (
      window.self !== window.top ||
      new URLSearchParams(window.location.search).get("embed") === "1"
    );
  } catch {
    return true;
  }
})();
if (isEmbedded) {
  document.body.classList.add("is-embedded");
}

// 1. Theme Sync (Light / Dark / Senior) + Parent Dashboard postMessage
function applyTheme(theme) {
  const normalized = theme === "dark" || theme === "senior" ? theme : "light";
  document.body.classList.remove("theme-light", "theme-dark", "theme-senior", "dark");
  document.body.classList.add(`theme-${normalized}`);
  if (normalized === "dark") {
    document.body.classList.add("dark");
  }
  document.documentElement.setAttribute("data-theme", normalized === "dark" ? "dark" : "light");

  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) {
    metaTheme.setAttribute("content", normalized === "dark" ? "#0b1120" : "#059669");
  }

  document.querySelectorAll(".mode-btn").forEach((btn) => {
    const on = btn.getAttribute("data-theme") === normalized;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", String(on));
  });
}

document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    applyTheme(btn.getAttribute("data-theme") || "light");
  });
});

window.addEventListener("message", (ev) => {
  if (ev.origin !== window.location.origin) return;
  if (ev.data && ev.data.type === "trustshield-theme") {
    applyTheme(ev.data.theme === "dark" ? "dark" : "light");
  }
});

// Navigation between 5 real screens
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const targetId = btn.getAttribute("data-screen");
    const targetScreen = targetId ? document.getElementById(targetId) : null;
    if (!targetScreen) return;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.remove("active");
      b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    btn.setAttribute("aria-current", "page");
    targetScreen.classList.add("active");
    const contentEl = document.querySelector(".content");
    if (contentEl) contentEl.scrollTop = 0;
  });
});

// 2. Render 15 Bank Hotlines + Smart Live SSE / Quiet Polling Fallback
const hotlineRoot = document.getElementById("bank-hotlines");
if (hotlineRoot) {
  for (const [bank, tel] of VN_BANK_HOTLINES_15) {
    const div = document.createElement("div");
    div.className = "bank-item";
    const name = document.createElement("span");
    name.textContent = bank;
    const link = document.createElement("a");
    link.href = `tel:${tel.replace(/\s+/g, "")}`;
    link.textContent = tel;
    div.append(name, link);
    hotlineRoot.appendChild(div);
  }
}

const sseFeed = document.getElementById("sse-feed");
const sseStatus = document.getElementById("sse-status");

function prependSseEvent(evt) {
  if (!sseFeed || !evt) return;
  if (sseFeed.querySelector("p")) sseFeed.innerHTML = "";
  const item = document.createElement("div");
  item.className = "sse-item";
  const category = safeStr(evt.category, "SCAM_ALERT");
  const score = safeNum(evt.riskScore, 0);
  const summary = safeStr(evt.summary, "Phát hiện dấu hiệu lừa đảo.");
  item.textContent = `🚨 [${category}] Risk ${score}/100 — ${summary}`;
  sseFeed.prepend(item);
  while (sseFeed.children.length > 8) sseFeed.lastChild.remove();
}

let liveEventSource = null;
let pollTimerId = null;
let sseErrorCount = 0;

async function pollMetricsSnapshot() {
  try {
    const res = await fetchWithTimeout(
      "/api/v1/scam/metrics",
      { headers: { accept: "application/json" } },
      6000,
    );
    if (!res.ok) {
      if (sseStatus) {
        sseStatus.textContent = "● Chế độ ngoại tuyến (Danh bạ SOS 15 ngân hàng & NLP dự phòng sẵn sàng)";
      }
      return;
    }
    const json = await res.json();
    const d = json && json.data ? json.data : null;
    if (sseStatus && d) {
      const total = safeNum(d.totalScans ?? d.totalRequests, 0);
      const blocked = safeNum(d.blockedCount ?? d.scamsBlocked, 0);
      sseStatus.textContent = `● Chế độ đồng bộ dự phòng (Polling nhẹ · Đã quét ${total} · Chặn ${blocked})`;
    }
  } catch {
    if (sseStatus) {
      sseStatus.textContent = "● Chế độ ngoại tuyến (Danh bạ SOS 15 ngân hàng & NLP dự phòng sẵn sàng)";
    }
  }
}

function switchToQuietPolling() {
  if (liveEventSource) {
    try {
      liveEventSource.close();
    } catch {
      // ignore close errors
    }
    liveEventSource = null;
  }
  if (pollTimerId) return;
  if (sseStatus) {
    sseStatus.textContent = "● Đã chuyển sang chế độ đồng bộ dự phòng nhẹ (ổn định Serverless)";
  }
  void pollMetricsSnapshot();
  pollTimerId = setInterval(() => {
    if (document.visibilityState === "hidden") return;
    void pollMetricsSnapshot();
  }, 25_000);
}

function startLiveAlertFeed() {
  if (typeof EventSource === "undefined") {
    switchToQuietPolling();
    return;
  }
  try {
    const es = new EventSource("/api/v1/scam/stream");
    liveEventSource = es;

    es.addEventListener("connected", () => {
      sseErrorCount = 0;
      if (sseStatus) {
        sseStatus.textContent = "● Đã kết nối luồng cảnh báo sống (SSE Real-Time)";
      }
    });

    es.addEventListener("snapshot", (e) => {
      try {
        const parsed = JSON.parse(e.data);
        (parsed.events || []).slice(-5).forEach(prependSseEvent);
      } catch {
        // ignore malformed event
      }
    });

    es.addEventListener("scam_blocked", (e) => {
      try {
        prependSseEvent(JSON.parse(e.data));
      } catch {
        // ignore malformed event
      }
    });

    es.onerror = () => {
      sseErrorCount += 1;
      if (sseErrorCount >= 1 || es.readyState === EventSource.CLOSED) {
        switchToQuietPolling();
      }
    };
  } catch {
    switchToQuietPolling();
  }
}

window.addEventListener("pagehide", () => {
  if (liveEventSource) {
    try {
      liveEventSource.close();
    } catch {
      // ignore
    }
    liveEventSource = null;
  }
  if (pollTimerId) {
    clearInterval(pollTimerId);
    pollTimerId = null;
  }
});

startLiveAlertFeed();

// 3. Screen 2: Vietnamese Teencode & 10-Layer NLP Deobfuscator (with Offline Fallback + Enter Key)
const NLP_PRESETS = {
  obf: "c.0.n.g a.n d13u tr4 yeu cau giu bi mat, tai v n e i d . a p k va chuy3n t13n g4p vao tai khoan tam giu!",
  emoji: "n.g.a.n h.a.n.g bao huy phi thuong nien, doc ma o⚡t⚡p 6 so ngay keo bi khoa the!",
  benign: "Chuyển 2 triệu tiền học phí tháng 12 cho cô giáo giúp mẹ nhé con",
};

function offlineNlpFallback(rawText) {
  const input = String(rawText || "");
  const decodedTokens = [];
  const leet = input
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/([a-z0-9])[.\-_⚡🔥⭐•]+(?=[a-z0-9])/gi, "$1")
    .replace(/\b([a-z])\s+(?=[a-z]\b)/gi, "$1")
    .replace(/0/g, "o")
    .replace(/1/g, "i")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  let score = 5;
  let label = "BENIGN_NORMAL";
  const checks = [
    { re: /cong\s*an|dieu\s*tra|tam\s*giu/, pts: 42, token: "cong an / tam giu", lbl: "IMPERSONATION_POLICE" },
    { re: /vneid|apk/, pts: 35, token: "vneid.apk", lbl: "MALWARE_APK" },
    { re: /otp|ma\s*6\s*so|ma\s*xac\s*thuc/, pts: 48, token: "otp / ma xac thuc", lbl: "OTP_THEFT" },
    { re: /chuyen\s*tien\s*gap|chuyen\s*gap|giu\s*bi\s*mat|khoa\s*the/, pts: 32, token: "ep chuyen tien gap", lbl: "URGENT_COERCION" },
  ];
  for (const c of checks) {
    if (c.re.test(leet)) {
      score += c.pts;
      label = c.lbl;
      decodedTokens.push({ original: "teencode/lách luật", decoded: c.token });
    }
  }
  const riskScore = Math.min(98, score);
  const isScam = riskScore >= 55;
  return {
    isScam,
    riskScore,
    predictedLabel: label,
    confidencePct: isScam ? 88 : 85,
    deobfuscation: { decodedTokens },
    urgentAdvice: isScam
      ? "(Chế độ dự phòng ngoại tuyến) Phát hiện dấu hiệu lừa đảo lách luật tiếng Việt — KHÔNG bấm link .apk, KHÔNG đọc OTP, KHÔNG chuyển tiền!"
      : "(Chế độ dự phòng ngoại tuyến) Chưa phát hiện mẫu lách luật lừa đảo rõ rệt.",
  };
}

function renderNlpResult(d) {
  const out = document.getElementById("nlp-output");
  if (!out || !d) return;
  const riskScore = safeNum(d.riskScore, 0);
  const predictedLabel = safeStr(d.predictedLabel, riskScore >= 55 ? "SCAM_SUSPECTED" : "BENIGN");
  const confidencePct = safeNum(d.confidencePct, 85);
  const isScam = typeof d.isScam === "boolean" ? d.isScam : riskScore >= 55;
  const cls = riskScore >= 60 ? "danger" : riskScore >= 28 ? "warn" : "safe";
  out.innerHTML = "";
  const box = document.createElement("div");
  box.className = `result-panel ${cls}`;

  const head = document.createElement("strong");
  head.textContent = `${isScam ? "🚨 LỪA ĐẢO" : "✅ AN TOÀN"} (${riskScore}/100 • ${predictedLabel} • Tin cậy ${confidencePct}%)`;
  box.appendChild(head);

  if (d.deobfuscation?.decodedTokens?.length) {
    const decWrap = document.createElement("div");
    decWrap.style.marginTop = "6px";
    const lbl = document.createElement("div");
    lbl.textContent = "🔓 Cụm từ bị giải mã lách luật:";
    decWrap.appendChild(lbl);
    d.deobfuscation.decodedTokens.slice(0, 6).forEach((t) => {
      const span = document.createElement("span");
      span.className = "decode-pill";
      span.textContent = `${safeStr(t.original, "?")} → ${safeStr(t.decoded, "?")}`;
      decWrap.appendChild(span);
    });
    box.appendChild(decWrap);
  }

  const adv = document.createElement("p");
  adv.style.marginTop = "8px";
  adv.style.marginBottom = "0";
  adv.textContent = safeStr(d.urgentAdvice, "Đã hoàn tất kiểm tra nội dung.");
  box.appendChild(adv);
  out.appendChild(box);
}

const nlpInputEl = document.getElementById("nlp-input");
const nlpScanBtn = document.getElementById("btn-nlp-scan");

document.querySelectorAll("[data-nlp-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (nlpInputEl) nlpInputEl.value = NLP_PRESETS[btn.getAttribute("data-nlp-sample")] || "";
  });
});

bindEnterTrigger(nlpInputEl, nlpScanBtn, true);

nlpScanBtn?.addEventListener("click", () => {
  void withBtnBusy(nlpScanBtn, async () => {
    const text = (nlpInputEl?.value || "").trim();
    const out = document.getElementById("nlp-output");
    if (!out) return;
    if (!text) {
      out.textContent = "⚠️ Vui lòng nhập nội dung tin nhắn cần kiểm tra.";
      return;
    }
    out.textContent = "⏳ Đang phá mã 10 tầng & phân loại NLP...";
    try {
      const res = await fetchWithTimeout(
        "/api/v1/scam/omega/nlp-classify",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ text }),
        },
        10000,
      );
      if (!res.ok) throw new Error(`HTTP_${res.status}`);
      const json = await res.json();
      if (!json || !json.data) throw new Error("EMPTY_DATA");
      renderNlpResult(json.data);
    } catch {
      renderNlpResult(offlineNlpFallback(text));
    }
  });
});

// 4. Screen 3: Receipt Binary Forensics (6 Built-in Samples + File Upload + Heatmap Canvas)
function drawForensicsHeatmap(suspicionScore, highlightClone) {
  const canvas = document.getElementById("ela-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const score = safeNum(suspicionScore, 0);
  ctx.fillStyle = "#020617";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  for (let y = 0; y < canvas.height; y += 8) {
    for (let x = 0; x < canvas.width; x += 8) {
      const hotZone = score >= 55 && x >= 112 && x <= 208 && y >= 40 && y <= 76;
      const intensity = hotZone ? 0.88 : score >= 55 ? 0.14 : 0.06;
      ctx.fillStyle = hotZone
        ? `rgba(239, 68, 68, ${intensity})`
        : `rgba(16, 185, 129, ${intensity + 0.08})`;
      ctx.fillRect(x, y, 7, 7);
    }
  }
  ctx.fillStyle = "#f8fafc";
  ctx.font = "bold 10.5px monospace";
  ctx.fillText(
    highlightClone
      ? "COPY-MOVE / ELA: PHÁT HIỆN NHÂN BẢN SỐ '0'"
      : score >= 55
        ? `FORENSIC HEATMAP: RỦI RO GIẢ MẠO ${score}/100`
        : `FORENSIC HEATMAP: ĐỒNG NHẤT NỀN (${score}/100)`,
    8,
    18,
  );
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function makeSamplePhotoshopJpegB64() {
  const psDqt = [
    2,2,2,2,2,2,3,2, 2,3,4,3,3,3,4,5, 4,4,4,4,4,7,5,5, 4,5,8,7,9,9,8,7,
    8,8,9,10,13,11,9,10, 12,10,8,8,12,16,12,12, 13,14,15,15,15,9,11,16, 17,16,14,17,13,15,15,14,
  ];
  const out = [0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43, 0x00, ...psDqt, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x03, 0xc0, 0x01, 0xc2, 0x01, 0x01, 0x11, 0x00, 0xff, 0xd9];
  return bytesToBase64(new Uint8Array(out));
}

function makeSamplePngWithTrailingB64(withTrailing) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const ihdr = [0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 1, 0xc2, 0, 0, 3, 0xc0, 8, 2, 0, 0, 0, 0, 0, 0, 0];
  const iend = [0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
  const trailing = withTrailing ? Array.from(new TextEncoder().encode("HIDDEN_FAKEBILL_PAYLOAD_2026")) : [];
  return bytesToBase64(new Uint8Array([...sig, ...ihdr, ...iend, ...trailing]));
}

function makeSampleCopyMoveRgba() {
  const w = 64, h = 48;
  const rgba = new Uint8Array(w * h * 4);
  rgba.fill(245);
  for (let dy = 0; dy < 16; dy++) {
    for (let dx = 0; dx < 16; dx++) {
      const border = dy < 3 || dy > 12 || dx < 3 || dx > 12;
      const val = border ? ((dx * 17 + dy * 29) & 0x7f) : 240;
      for (const sx of [8, 36]) {
        const o = ((12 + dy) * w + (sx + dx)) * 4;
        rgba[o] = val; rgba[o + 1] = val; rgba[o + 2] = val; rgba[o + 3] = 255;
      }
    }
  }
  return { width: w, height: h, rgbaBase64: bytesToBase64(rgba) };
}

function renderForensicsResult(title, score, verdict, signals, isCopyMove) {
  const out = document.getElementById("forensics-output");
  if (!out) return;
  const numScore = safeNum(score, 0);
  const cls = numScore >= 55 ? "danger" : numScore >= 25 ? "warn" : "safe";
  out.innerHTML = "";
  const box = document.createElement("div");
  box.className = `result-panel ${cls}`;
  const h = document.createElement("strong");
  h.textContent = `${safeStr(title, "Giám định")} → ${safeStr(verdict, "CHECKED")} (${numScore}/100)`;
  box.appendChild(h);
  const ul = document.createElement("ul");
  ul.style.margin = "6px 0 0 16px";
  ul.style.padding = "0";
  const items = Array.isArray(signals) && signals.length ? signals : ["Không phát hiện bất thường nhị phân."];
  items.slice(0, 4).forEach((s) => {
    const li = document.createElement("li");
    li.textContent = safeStr(s, "Đã hoàn tất phân tích.");
    ul.appendChild(li);
  });
  box.appendChild(ul);
  out.appendChild(box);
  drawForensicsHeatmap(numScore, Boolean(isCopyMove));
}

document.querySelectorAll("[data-bill-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    void withBtnBusy(btn, async () => {
      const kind = btn.getAttribute("data-bill-sample");
      const out = document.getElementById("forensics-output");
      if (out) out.textContent = "⏳ Đang phân tích cấu trúc nhị phân & ELA...";
      try {
        if (kind === "quishing") {
          const r = await fetchWithTimeout(
            "/api/v1/scam/inspect-vietqr",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ qrPayload: "https://vneid.login-verify.top/nhan-hoan-thue.apk" }),
            },
            10000,
          );
          if (!r.ok) throw new Error(`HTTP_${r.status}`);
          const d = (await r.json()).data || {};
          renderForensicsResult(
            "VietQR Quishing",
            d.riskScore,
            d.isValidVietQr ? "VALID" : "BLOCK_QUISHING",
            d.warnings,
            false,
          );
          return;
        }
        if (kind === "zalo_tcb") {
          const r = await fetchWithTimeout(
            "/api/v1/scam/analyze-receipt-deep",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                fileName: "zalo-tcb.png",
                mimeType: "image/png",
                imageBase64: makeSamplePngWithTrailingB64(false),
                bankNameHint: "Techcombank",
                transactionRef: "TCB-FAKE-999",
                formattedAmountText: "5.000.000 VNĐ",
                claimedAmountVnd: 5000000,
                amountInWords: "năm trăm nghìn đồng",
              }),
            },
            10000,
          );
          if (!r.ok) throw new Error(`HTTP_${r.status}`);
          const d = (await r.json()).data || {};
          renderForensicsResult("Bill Zalo Mất EXIF (12 Bank Template)", d.suspicionScore, d.verdict, d.forensicSignals, false);
          return;
        }

        const body =
          kind === "ps_dqt"
            ? { fileName: "photoshop-no-exif.jpg", imageBase64: makeSamplePhotoshopJpegB64() }
            : kind === "png_iend"
              ? { fileName: "hidden-iend.png", imageBase64: makeSamplePngWithTrailingB64(true) }
              : kind === "copymove"
                ? { fileName: "cloned-zeros.rgba", rgbaProbe: makeSampleCopyMoveRgba() }
                : { fileName: "clean-ios.png", imageBase64: makeSamplePngWithTrailingB64(false) };

        const r = await fetchWithTimeout(
          "/api/v1/scam/omega/binary-forensics",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(body),
          },
          10000,
        );
        if (!r.ok) throw new Error(`HTTP_${r.status}`);
        const d = (await r.json()).data || {};
        renderForensicsResult(
          `Binary Forensics (${safeStr(d.format, "IMAGE")})`,
          d.suspicionScore,
          d.verdict,
          d.forensicSignals,
          Boolean(d.copyMove?.copyMoveDetected),
        );
      } catch {
        renderForensicsResult(
          "Giám định tạm gián đoạn",
          0,
          "RETRY",
          ["Không thể kết nối máy chủ giám định. Hãy thử lại sau vài giây."],
          false,
        );
      }
    });
  });
});

document.getElementById("receipt-file")?.addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  if (file.size > 4.5 * 1024 * 1024) {
    renderForensicsResult("Ảnh quá lớn", 0, "REJECTED", ["Vui lòng chọn ảnh PNG/JPEG/WebP nhỏ hơn 4.5MB."], false);
    return;
  }
  const reader = new FileReader();
  reader.onload = async () => {
    try {
      const r = await fetchWithTimeout(
        "/api/v1/scam/omega/binary-forensics",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ fileName: file.name, imageBase64: String(reader.result || "") }),
        },
        12000,
      );
      const json = await r.json();
      if (!r.ok || !json.success || !json.data) {
        renderForensicsResult(
          "Tệp không hợp lệ",
          0,
          "REJECTED",
          [safeStr(json?.error?.message, "Chỉ chấp nhận ảnh JPEG/PNG/WebP hợp lệ.")],
          false,
        );
        return;
      }
      const d = json.data;
      renderForensicsResult(
        `File tải lên (${safeStr(d.format, "IMAGE")})`,
        d.suspicionScore,
        d.verdict,
        d.forensicSignals,
        Boolean(d.copyMove?.copyMoveDetected),
      );
    } catch {
      renderForensicsResult("Lỗi tải lên", 0, "RETRY", ["Không gửi được ảnh tới máy chủ giám định. Hãy kiểm tra kết nối."], false);
    }
  };
  reader.readAsDataURL(file);
});

// 5. Screen 4: Deepfake Incoming Call Simulation + Vietnamese TTS
const CALL_LINES = [
  "Giây 1: \"Alo, tôi là cán bộ điều tra Cục Cảnh sát Hình sự...\"",
  "Giây 3: \"Anh liên quan đường dây rửa tiền, yêu cầu giữ bí mật tuyệt đối!\"",
  "Giây 6: \"Mạng yếu quá tôi tắt video đây, chuyển gấp 25 triệu vào STK tạm giữ!\"",
  "🚨 HỆ THỐNG PHÁT HIỆN DEEPFAKE (Lệch khẩu hình 280ms + Khung hình cứng + Đầu số +855)!",
];

const FALLBACK_CHALLENGES = [
  { title: "1. Vẫy tay ngang qua mũi", instruction: "Yêu cầu người gọi đưa bàn tay quét chậm qua vùng mũi — bộ lọc Deepfake sẽ vỡ hình ngay lập tức." },
  { title: "2. Xoay nghiêng khuôn mặt 90°", instruction: "AI ghép mặt thường bị méo viền tai và cằm khi quay nghiêng đột ngột." },
  { title: "3. Cúp máy gọi lại số chính chủ", instruction: "Tắt video call và tự bấm gọi lại số điện thoại quen thuộc hoặc liên hệ Công an địa phương." },
];

let callTimer = null;

function stopDeepfakeSim() {
  if (callTimer) clearInterval(callTimer);
  callTimer = null;
  document.getElementById("call-card")?.classList.remove("ringing");
  try {
    if ("speechSynthesis" in window) window.speechSynthesis.cancel();
  } catch {
    // ignore speechSynthesis restrictions
  }
}

function renderDeepfakeChallenges(riskScore, probability, challenges) {
  const chRoot = document.getElementById("deepfake-challenges");
  if (!chRoot) return;
  chRoot.innerHTML = "";
  const h = document.createElement("h2");
  h.textContent = `🛡️ 3 Thử Thách Phá Deepfake (Risk ${safeNum(riskScore, 94)}/100 • Xác suất AI ${safeNum(probability, 92)}%)`;
  chRoot.appendChild(h);
  (Array.isArray(challenges) && challenges.length ? challenges : FALLBACK_CHALLENGES).forEach((c) => {
    const p = document.createElement("p");
    const st = document.createElement("strong");
    st.textContent = safeStr(c.title, "Thử thách xác minh");
    p.appendChild(st);
    p.appendChild(document.createElement("br"));
    p.appendChild(document.createTextNode(safeStr(c.instruction, "")));
    chRoot.appendChild(p);
  });
}

document.getElementById("btn-stop-call")?.addEventListener("click", stopDeepfakeSim);
const startCallBtn = document.getElementById("btn-start-call");
startCallBtn?.addEventListener("click", () => {
  void withBtnBusy(startCallBtn, async () => {
    stopDeepfakeSim();
    const card = document.getElementById("call-card");
    const tr = document.getElementById("call-transcript");
    if (!card || !tr) return;
    card.classList.add("ringing");
    try {
      if (
        typeof navigator.vibrate === "function" &&
        navigator.userActivation &&
        navigator.userActivation.hasBeenActive
      ) {
        navigator.vibrate([250, 150, 250]);
      }
    } catch {
      // ignore
    }

    let step = 0;
    tr.textContent = CALL_LINES[0];
    callTimer = setInterval(() => {
      step += 1;
      if (step >= CALL_LINES.length) {
        clearInterval(callTimer);
        callTimer = null;
        return;
      }
      tr.textContent += "\n" + CALL_LINES[step];
    }, 1100);

    try {
      if ("speechSynthesis" in window) {
        const utter = new SpeechSynthesisUtterance(
          "Cảnh báo đỏ! Phát hiện cuộc gọi nghi vấn Deepfake giả danh công an. Tuyệt đối không chuyển tiền và hãy yêu cầu người gọi vẫy tay ngang mũi!",
        );
        utter.lang = "vi-VN";
        window.speechSynthesis.speak(utter);
      }
    } catch {
      // ignore speechSynthesis autoplay restriction
    }

    try {
      const r = await fetchWithTimeout(
        "/api/v1/scam/analyze-deepfake-call",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            claimedIdentity: "POLICE_GOV",
            callerNumber: "+85598765432",
            callDurationSec: 9,
            lipSyncLagMs: 280,
            rigidFrame: true,
            abnormalBlink: true,
            requestedAmountVnd: 25000000,
            recipientNameMatchesCaller: false,
            transcript: "Cán bộ công an gọi video lệnh bắt rửa tiền, mạng yếu tắt máy chuyển gấp vào STK bạn!",
          }),
        },
        10000,
      );
      if (!r.ok) throw new Error(`HTTP_${r.status}`);
      const d = (await r.json()).data || {};
      renderDeepfakeChallenges(d.riskScore, d.deepfakeProbability, d.livenessChallenges);
    } catch {
      renderDeepfakeChallenges(94, 92, FALLBACK_CHALLENGES);
    }
  });
});

// 6. Screen 5: Anti-Scam Dojo (20 Scenarios + SHA-256 Certificate + Enter Key)
const dojoAnswers = new Map();
async function loadDojo() {
  const container = document.getElementById("dojo-container");
  const prog = document.getElementById("dojo-progress");
  if (!container || !prog) return;
  try {
    const r = await fetchWithTimeout("/api/v1/scam/omega/dojo/scenarios", {}, 10000);
    if (!r.ok) throw new Error(`HTTP_${r.status}`);
    const data = (await r.json()).data || {};
    const scenarios = Array.isArray(data.scenarios) ? data.scenarios : [];
    const totalCount = safeNum(data.count, scenarios.length);
    prog.textContent = `Đã nạp ${totalCount} tình huống thực chiến VN 2026 — Chọn đáp án rồi bấm Chấm Điểm!`;
    container.innerHTML = "";
    scenarios.forEach((s, idx) => {
      const box = document.createElement("div");
      box.style.marginBottom = "12px";
      const q = document.createElement("div");
      q.style.fontWeight = "700";
      q.style.marginBottom = "6px";
      q.textContent = `Câu ${idx + 1}/${totalCount} [${safeStr(s.difficulty, "NORMAL")}]: ${safeStr(s.prompt, "")}`;
      box.appendChild(q);
      (Array.isArray(s.options) ? s.options : []).forEach((optText, oIdx) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "dojo-opt";
        b.textContent = `${String.fromCharCode(65 + oIdx)}. ${safeStr(optText, "")}`;
        b.addEventListener("click", () => {
          dojoAnswers.set(s.id, oIdx);
          box.querySelectorAll(".dojo-opt").forEach((x) => x.classList.remove("selected"));
          b.classList.add("selected");
          prog.textContent = `Đã trả lời ${dojoAnswers.size}/${totalCount} câu`;
        });
        box.appendChild(b);
      });
      container.appendChild(box);
    });
  } catch {
    prog.textContent = "Không tải được danh sách tình huống Dojo — bấm tải lại khi có kết nối.";
  }
}

const dojoPlayerEl = document.getElementById("dojo-player");
const gradeDojoBtn = document.getElementById("btn-grade-dojo");
bindEnterTrigger(dojoPlayerEl, gradeDojoBtn, false);

gradeDojoBtn?.addEventListener("click", () => {
  void withBtnBusy(gradeDojoBtn, async () => {
    const root = document.getElementById("dojo-result");
    if (!root) return;
    const answers = Array.from(dojoAnswers.entries()).map(([scenarioId, selectedIndex]) => ({
      scenarioId,
      selectedIndex,
    }));
    const playerName = safeStr(dojoPlayerEl?.value, "Công dân Việt Nam");
    root.textContent = "⏳ Đang chấm điểm & ký Chứng nhận SHA-256...";
    try {
      const r = await fetchWithTimeout(
        "/api/v1/scam/omega/dojo/grade",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ playerName, answers }),
        },
        10000,
      );
      if (!r.ok) throw new Error(`HTTP_${r.status}`);
      const d = (await r.json()).data || {};
      const immunityScore = safeNum(d.immunityScore, 0);
      const correctCount = safeNum(d.correctCount, 0);
      const totalAnswered = safeNum(d.totalAnswered, answers.length);
      root.innerHTML = "";
      const panel = document.createElement("div");
      panel.className = `result-panel ${immunityScore >= 75 ? "safe" : "warn"}`;

      const title = document.createElement("strong");
      title.textContent = safeStr(d.rankTitle, "Hoàn thành diễn tập");
      panel.appendChild(title);
      panel.appendChild(document.createElement("br"));

      panel.appendChild(
        document.createTextNode(
          `Điểm Miễn Dịch Lừa Đảo: ${immunityScore}/100 (${correctCount}/${totalAnswered} câu đúng)`,
        ),
      );

      const cert = document.createElement("small");
      cert.className = "cert-meta";
      cert.textContent = `Chứng nhận số: ${safeStr(d.certificate?.certificateId, "N/A")}\nSHA-256: ${safeStr(d.certificate?.certificateSha256, "N/A")}`;
      panel.appendChild(cert);
      root.appendChild(panel);
    } catch {
      root.textContent = "⚠️ Chưa chấm điểm được — hãy kiểm tra kết nối mạng rồi bấm lại.";
    }
  });
});

// 7. v2.0 E-Commerce & Shipper COD Shield (+ Enter Key)
const COD_PRESETS = {
  fake_shipper: {
    trackingCode: "FAKE-GHTK-999",
    carrier: "GHTK",
    messageText: "Shipper GHTK báo chuyển nhầm sang gói hội viên trừ 3.5 triệu/tháng, bấm https://ghtk-giaohang.xyz hủy gấp!",
  },
  cheap_iphone: {
    productName: "iPhone 16 Pro Max",
    listedPriceVnd: 12000000,
    depositRequiredOffPlatform: true,
    messageText: "Thanh lý iPhone 16 Pro Max mới nguyên seal 12 triệu, chuyển cọc trước 2 triệu ngoài sàn để giữ suất!",
  },
  legit_spx: {
    trackingCode: "SPXVN049821736451",
    carrier: "SPX",
    trackingUrl: "https://spx.vn/track/SPXVN049821736451",
    messageText: "Đơn hàng Shopee chính hãng thanh toán COD sau khi kiểm tra hàng.",
  },
};

const codCodeEl = document.getElementById("pwa-cod-code");
const codMsgEl = document.getElementById("pwa-cod-msg");
const codBtn = document.getElementById("btn-pwa-cod");

let pendingCodExtra = {};
document.querySelectorAll("[data-cod-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const p = COD_PRESETS[btn.getAttribute("data-cod-sample")];
    if (!p) return;
    if (codCodeEl) codCodeEl.value = p.trackingCode || "";
    if (codMsgEl) codMsgEl.value = p.messageText || "";
    pendingCodExtra = p;
  });
});

bindEnterTrigger(codCodeEl, codBtn, false);
bindEnterTrigger(codMsgEl, codBtn, false);

codBtn?.addEventListener("click", () => {
  void withBtnBusy(codBtn, async () => {
    const trackingCode = (codCodeEl?.value || "").trim();
    const messageText = (codMsgEl?.value || "").trim();
    const out = document.getElementById("pwa-cod-output");
    if (!out) return;
    if (!trackingCode && !messageText) {
      out.textContent = "⚠️ Vui lòng nhập mã vận đơn hoặc tin nhắn shipper cần kiểm tra.";
      return;
    }
    out.textContent = "⏳ Đang kiểm tra Shipper COD & Mã vận đơn...";
    const payload = Object.assign({}, pendingCodExtra, { trackingCode: trackingCode || undefined, messageText });
    try {
      const r = await fetchWithTimeout(
        "/api/v1/scam/prod/verify-ecommerce",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        },
        10000,
      );
      if (!r.ok) throw new Error(`HTTP_${r.status}`);
      const d = (await r.json()).data || {};
      const riskScore = safeNum(d.riskScore, 0);
      const cls = riskScore >= 60 ? "danger" : riskScore >= 28 ? "warn" : "safe";
      out.innerHTML = "";
      const box = document.createElement("div");
      box.className = `result-panel ${cls}`;
      const head = document.createElement("strong");
      head.textContent = `${safeStr(d.verdict, "CHECKED")} (${riskScore}/100 • ${safeStr(d.scamType, "ECOMMERCE_CHECK")})`;
      box.appendChild(head);
      box.appendChild(document.createElement("br"));
      box.appendChild(
        document.createTextNode(
          safeStr((d.redFlags && d.redFlags[0]) || d.urgentAdvice, "Đã hoàn tất đối chiếu vận đơn."),
        ),
      );
      out.appendChild(box);
    } catch {
      out.textContent = "⚠️ Không thể kiểm tra mã vận đơn lúc này — vui lòng thử lại.";
    }
  });
});

// 8. v2.0 Audio Deepfake .WAV FFT DSP Analyzer & 16-Band Spectrum Canvas
function drawFftSpectrum(bands, prob) {
  const canvas = document.getElementById("fft-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const safeProb = safeNum(prob, 0);
  ctx.fillStyle = "#0f172a";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  const count = bands && bands.length ? bands.length : 16;
  const barW = Math.floor((canvas.width - 24) / count) - 3;
  for (let i = 0; i < count; i++) {
    const val = bands && bands[i] ? safeNum(bands[i].energyNorm, 12) : 12;
    const h = Math.max(4, Math.round((val / 100) * (canvas.height - 34)));
    const x = 12 + i * (barW + 3);
    const y = canvas.height - 14 - h;
    ctx.fillStyle = safeProb >= 65 ? (i >= 11 ? "#ef4444" : "#f59e0b") : "#10b981";
    ctx.fillRect(x, y, barW, h);
  }
  ctx.fillStyle = "#e2e8f0";
  ctx.font = "bold 10px monospace";
  ctx.fillText(
    bands && bands.length
      ? `FFT 16-BAND (AI Prob: ${safeProb}% | Band 12-16 >7.5kHz)`
      : "FFT 16-BAND: Tải file .wav hoặc chọn mẫu để soi phổ",
    8,
    14,
  );
}

function buildDemoWavBase64(mode) {
  const sr = 22050;
  const n = 16384;
  const buf = new ArrayBuffer(44 + n * 2);
  const v = new DataView(buf);
  const wr = (o, s) => { for (let i = 0; i < s.length; i++) v.setUint8(o + i, s.charCodeAt(i)); };
  wr(0, "RIFF"); v.setUint32(4, 36 + n * 2, true); wr(8, "WAVE");
  wr(12, "fmt "); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
  v.setUint32(24, sr, true); v.setUint32(28, sr * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true);
  wr(36, "data"); v.setUint32(40, n * 2, true);

  let phase = 0;
  for (let i = 0; i < n; i++) {
    let s = 0;
    if (mode === "ai_clone") {
      const isPause = (i % 4096) > 3000;
      s = isPause ? 0 : 0.45 * Math.sin((2 * Math.PI * 180 * i) / sr) + 0.2 * Math.sin((2 * Math.PI * 360 * i) / sr);
    } else {
      const f0 = 155 + 18 * Math.sin(i / 420) + 6 * Math.sin(i / 97);
      phase += (2 * Math.PI * f0) / sr;
      const noise = ((Math.sin(i * 12.9898) * 43758.5453) % 1) * 0.03;
      const hi = 0.08 * Math.sin((2 * Math.PI * 8400 * i) / sr) * Math.abs(Math.sin(i / 310));
      const env = (i % 4096) > 3300 ? 0.05 : 1;
      s = env * (0.35 * Math.sin(phase) + 0.16 * Math.sin(2 * phase) + hi) + noise;
    }
    v.setInt16(44 + i * 2, Math.max(-32767, Math.min(32767, Math.round(s * 32767))), true);
  }
  return bytesToBase64(new Uint8Array(buf));
}

async function runWavDspAnalysis(fileName, wavBase64) {
  const out = document.getElementById("wav-output");
  if (!out) return;
  out.textContent = "⏳ Đang giải mã PCM & chạy Radix-2 FFT DSP...";
  try {
    const r = await fetchWithTimeout(
      "/api/v1/scam/prod/analyze-audio-wav",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fileName, wavBase64 }),
      },
      12000,
    );
    const j = await r.json();
    if (!r.ok || !j.success || !j.data) {
      out.textContent = `❌ ${safeStr(j?.error?.message, "Tệp WAV không hợp lệ.")}`;
      return;
    }
    const d = j.data;
    const prob = safeNum(d.syntheticProbability, 0);
    const metrics = d.acousticMetrics || {};
    const hfDrop = metrics.hfCutoffDropDb !== undefined && metrics.hfCutoffDropDb !== null ? metrics.hfCutoffDropDb : "N/A";
    const zeroSilence = Math.round(safeNum(metrics.zeroNoiseSilenceRatio, 0) * 100);
    const jitter = metrics.pitchJitterPct !== undefined && metrics.pitchJitterPct !== null ? metrics.pitchJitterPct : "N/A";
    const cls = prob >= 65 ? "danger" : prob >= 35 ? "warn" : "safe";
    out.innerHTML = "";
    const box = document.createElement("div");
    box.className = `result-panel ${cls}`;

    const head = document.createElement("strong");
    head.textContent = `${safeStr(d.verdict, "ANALYZED")} (AI Clone: ${prob}%)`;
    box.appendChild(head);
    box.appendChild(document.createElement("br"));

    const metricsLine = `HF Drop: ${hfDrop} dB | Zero-Silence: ${zeroSilence}% | Jitter: ${jitter}%`;
    box.appendChild(document.createTextNode(metricsLine));
    box.appendChild(document.createElement("br"));
    box.appendChild(document.createTextNode(safeStr(d.urgentAdvice, "Đã hoàn tất phân tích phổ âm thanh.")));

    out.appendChild(box);
    drawFftSpectrum(d.spectrumBands, prob);
  } catch {
    out.textContent = "⚠️ Không thể phân tích tệp WAV lúc này — vui lòng thử lại.";
  }
}

document.querySelectorAll("[data-wav-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    void withBtnBusy(btn, async () => {
      const mode = btn.getAttribute("data-wav-sample");
      await runWavDspAnalysis(`demo-${mode}.wav`, buildDemoWavBase64(mode));
    });
  });
});

document.getElementById("wav-file")?.addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  if (file.size > 4.5 * 1024 * 1024) {
    const out = document.getElementById("wav-output");
    if (out) out.textContent = "❌ Tệp WAV quá lớn (tối đa 4.5MB).";
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    void runWavDspAnalysis(file.name, String(reader.result || ""));
  };
  reader.readAsDataURL(file);
});

drawForensicsHeatmap(0, false);
drawFftSpectrum([], 0);
void loadDojo();
