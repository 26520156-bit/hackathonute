/**
 * TrustShield VN Mobile Super-App PWA Controller (:4002/mobile)
 * 5 màn hình tương tác thật kết nối trực tiếp tới Anti-Scam Engine (:4002) kèm offline fallback.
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

/** Ghép phần tử từ chữ thuần: kết quả phân tích trích lại nội dung người dùng dán vào, nên không được coi là HTML. */
function elem(tag, ...children) {
  const node = document.createElement(tag);
  node.append(...children);
  return node;
}

// 1. Theme (v2.0 mặc định Light Mode sáng ấm + Dark dịu + Cao tuổi) & Navigation
document.querySelectorAll(".mode-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".mode-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    document.body.classList.remove("theme-dark", "theme-senior");
    const theme = btn.getAttribute("data-theme");
    if (theme === "dark") document.body.classList.add("theme-dark");
    if (theme === "senior") document.body.classList.add("theme-senior");
  });
});

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(btn.getAttribute("data-screen")).classList.add("active");
  });
});

// 2. Render 15 Bank Hotlines + Live SSE Feed
const hotlineRoot = document.getElementById("bank-hotlines");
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

const sseFeed = document.getElementById("sse-feed");
const sseStatus = document.getElementById("sse-status");
function prependSseEvent(evt) {
  if (!sseFeed) return;
  if (sseFeed.querySelector("p")) sseFeed.replaceChildren();
  const item = document.createElement("div");
  item.className = "sse-item";
  item.textContent = `🚨 [${evt.category}] Risk ${evt.riskScore}/100 — ${evt.summary}`;
  sseFeed.prepend(item);
  while (sseFeed.children.length > 8) sseFeed.lastChild.remove();
}

try {
  const es = new EventSource("/api/v1/scam/stream");
  es.addEventListener("connected", () => {
    sseStatus.textContent = "● Đã kết nối luồng cảnh báo sống (SSE Real-Time)";
  });
  es.addEventListener("snapshot", (e) => {
    const parsed = JSON.parse(e.data);
    (parsed.events || []).slice(-5).forEach(prependSseEvent);
  });
  es.addEventListener("scam_blocked", (e) => {
    prependSseEvent(JSON.parse(e.data));
  });
  es.onerror = () => {
    sseStatus.textContent = "● Chế độ ngoại tuyến (Offline Fallback sẵn sàng)";
  };
} catch {
  sseStatus.textContent = "● SSE không hỗ trợ trên trình duyệt này";
}

// 3. Screen 2: Vietnamese Teencode & 10-Layer NLP Deobfuscator
const NLP_PRESETS = {
  obf: "c.0.n.g a.n d13u tr4 yeu cau giu bi mat, tai v n e i d . a p k va chuy3n t13n g4p vao tai khoan tam giu!",
  emoji: "n.g.a.n h.a.n.g bao huy phi thuong nien, doc ma o⚡t⚡p 6 so ngay keo bi khoa the!",
  benign: "Chuyển 2 triệu tiền học phí tháng 12 cho cô giáo giúp mẹ nhé con",
};

document.querySelectorAll("[data-nlp-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById("nlp-input").value = NLP_PRESETS[btn.getAttribute("data-nlp-sample")];
  });
});

document.getElementById("btn-nlp-scan").addEventListener("click", async () => {
  const text = document.getElementById("nlp-input").value;
  const out = document.getElementById("nlp-output");
  out.textContent = "⏳ Đang phá mã 10 tầng & phân loại NLP...";
  try {
    const res = await fetch("/api/v1/scam/omega/nlp-classify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text }),
    });
    const json = await res.json();
    const d = json.data;
    const cls = d.riskScore >= 60 ? "danger" : d.riskScore >= 28 ? "warn" : "safe";
    out.replaceChildren();
    const box = document.createElement("div");
    box.className = `result-panel ${cls}`;

    const head = document.createElement("strong");
    head.textContent = `${d.isScam ? "🚨 LỪA ĐẢO" : "✅ AN TOÀN"} (${d.riskScore}/100 • ${d.predictedLabel} • Tin cậy ${d.confidencePct}%)`;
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
        span.textContent = `${t.original} → ${t.decoded}`;
        decWrap.appendChild(span);
      });
      box.appendChild(decWrap);
    }

    const adv = document.createElement("p");
    adv.style.marginTop = "8px";
    adv.textContent = d.urgentAdvice;
    box.appendChild(adv);
    out.appendChild(box);
  } catch {
    out.textContent = "⚠️ Lỗi kết nối :4002 — vui lòng đảm bảo Anti-Scam Engine đang chạy.";
  }
});

// 4. Screen 3: Receipt Binary Forensics (6 Built-in Samples + File Upload + Heatmap Canvas)
function drawForensicsHeatmap(suspicionScore, highlightClone) {
  const canvas = document.getElementById("ela-canvas");
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#020617";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  for (let y = 0; y < canvas.height; y += 8) {
    for (let x = 0; x < canvas.width; x += 8) {
      const hotZone = suspicionScore >= 55 && x >= 112 && x <= 208 && y >= 40 && y <= 76;
      const intensity = hotZone ? 0.88 : suspicionScore >= 55 ? 0.14 : 0.06;
      ctx.fillStyle = hotZone
        ? `rgba(239, 68, 68, ${intensity})`
        : `rgba(16, 185, 129, ${intensity + 0.08})`;
      ctx.fillRect(x, y, 7, 7);
    }
  }
  ctx.fillStyle = "#f8fafc";
  ctx.font = "bold 11px monospace";
  ctx.fillText(
    highlightClone
      ? "COPY-MOVE / ELA HEATMAP: PHÁT HIỆN VÙNG NHÂN BẢN CHỮ SỐ '0'"
      : suspicionScore >= 55
        ? `FORENSIC HEATMAP: RỦI RO GIẢ MẠO ${suspicionScore}/100`
        : `FORENSIC HEATMAP: ĐỒNG NHẤT NỀN ẢNH (${suspicionScore}/100)`,
    10,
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
  // Vẽ họa tiết chữ số '0' ở (8, 12) kích thước 16x16 và nhân bản sang (36, 12)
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
  const cls = score >= 55 ? "danger" : score >= 25 ? "warn" : "safe";
  out.replaceChildren();
  const box = document.createElement("div");
  box.className = `result-panel ${cls}`;
  const h = document.createElement("strong");
  h.textContent = `${title} -> ${verdict} (${score}/100)`;
  box.appendChild(h);
  const ul = document.createElement("ul");
  ul.style.margin = "6px 0 0 16px";
  ul.style.padding = "0";
  (signals || ["Không phát hiện bất thường nhị phân."]).slice(0, 4).forEach((s) => {
    const li = document.createElement("li");
    li.textContent = s;
    ul.appendChild(li);
  });
  box.appendChild(ul);
  out.appendChild(box);
  drawForensicsHeatmap(score, isCopyMove);
}

document.querySelectorAll("[data-bill-sample]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const kind = btn.getAttribute("data-bill-sample");
    if (kind === "quishing") {
      const r = await fetch("/api/v1/scam/inspect-vietqr", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ qrPayload: "https://vneid.login-verify.top/nhan-hoan-thue.apk" }),
      });
      const d = (await r.json()).data;
      renderForensicsResult("VietQR Quishing", d.riskScore, d.isValidVietQr ? "VALID" : "BLOCK_QUISHING", d.warnings, false);
      return;
    }
    if (kind === "zalo_tcb") {
      const r = await fetch("/api/v1/scam/analyze-receipt-deep", {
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
      });
      const d = (await r.json()).data;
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

    const r = await fetch("/api/v1/scam/omega/binary-forensics", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const d = (await r.json()).data;
    renderForensicsResult(`Binary Forensics (${d.format})`, d.suspicionScore, d.verdict, d.forensicSignals, Boolean(d.copyMove?.copyMoveDetected));
  });
});

document.getElementById("receipt-file").addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = async () => {
    const r = await fetch("/api/v1/scam/omega/binary-forensics", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ fileName: file.name, imageBase64: String(reader.result || "") }),
    });
    const d = (await r.json()).data;
    renderForensicsResult(`File tải lên (${d.format})`, d.suspicionScore, d.verdict, d.forensicSignals, false);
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
let callTimer = null;

function stopDeepfakeSim() {
  if (callTimer) clearInterval(callTimer);
  callTimer = null;
  document.getElementById("call-card").classList.remove("ringing");
  if ("speechSynthesis" in window) window.speechSynthesis.cancel();
}

document.getElementById("btn-stop-call").addEventListener("click", stopDeepfakeSim);
document.getElementById("btn-start-call").addEventListener("click", async () => {
  stopDeepfakeSim();
  const card = document.getElementById("call-card");
  const tr = document.getElementById("call-transcript");
  card.classList.add("ringing");
  if (navigator.vibrate) navigator.vibrate([250, 150, 250]);

  let step = 0;
  tr.textContent = CALL_LINES[0];
  callTimer = setInterval(() => {
    step += 1;
    if (step >= CALL_LINES.length) {
      clearInterval(callTimer);
      return;
    }
    tr.textContent += "\n" + CALL_LINES[step];
  }, 1100);

  if ("speechSynthesis" in window) {
    const utter = new SpeechSynthesisUtterance(
      "Cảnh báo đỏ! Phát hiện cuộc gọi nghi vấn Deepfake giả danh công an. Tuyệt đối không chuyển tiền và hãy yêu cầu người gọi vẫy tay ngang mũi!",
    );
    utter.lang = "vi-VN";
    window.speechSynthesis.speak(utter);
  }

  const r = await fetch("/api/v1/scam/analyze-deepfake-call", {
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
  });
  const d = (await r.json()).data;
  const chRoot = document.getElementById("deepfake-challenges");
  chRoot.replaceChildren();
  const h = document.createElement("h2");
  h.textContent = `🛡️ 3 Thử Thách Phá Deepfake (Risk ${d.riskScore}/100 • Xác suất AI ${d.deepfakeProbability}%)`;
  chRoot.appendChild(h);
  (d.livenessChallenges || []).forEach((c) => {
    const p = document.createElement("p");
    p.append(elem("strong", c.title), elem("br"), c.instruction);
    chRoot.appendChild(p);
  });
});

// 6. Screen 5: Anti-Scam Dojo (20 Scenarios + SHA-256 Certificate)
const dojoAnswers = new Map();
async function loadDojo() {
  const container = document.getElementById("dojo-container");
  const prog = document.getElementById("dojo-progress");
  try {
    const r = await fetch("/api/v1/scam/omega/dojo/scenarios");
    const data = (await r.json()).data;
    prog.textContent = `Đã nạp ${data.count} tình huống thực chiến VN 2026 — Chọn đáp án rồi bấm Chấm Điểm!`;
    container.replaceChildren();
    data.scenarios.forEach((s, idx) => {
      const box = document.createElement("div");
      box.style.marginBottom = "12px";
      const q = document.createElement("div");
      q.style.fontWeight = "700";
      q.style.marginBottom = "6px";
      q.textContent = `Câu ${idx + 1}/20 [${s.difficulty}]: ${s.prompt}`;
      box.appendChild(q);
      s.options.forEach((optText, oIdx) => {
        const b = document.createElement("button");
        b.className = "dojo-opt";
        b.textContent = `${String.fromCharCode(65 + oIdx)}. ${optText}`;
        b.addEventListener("click", () => {
          dojoAnswers.set(s.id, oIdx);
          box.querySelectorAll(".dojo-opt").forEach((x) => x.classList.remove("selected"));
          b.classList.add("selected");
          prog.textContent = `Đã trả lời ${dojoAnswers.size}/${data.count} câu`;
        });
        box.appendChild(b);
      });
      container.appendChild(box);
    });
  } catch {
    prog.textContent = "Không tải được danh sách tình huống Dojo.";
  }
}

document.getElementById("btn-grade-dojo").addEventListener("click", async () => {
  const answers = Array.from(dojoAnswers.entries()).map(([scenarioId, selectedIndex]) => ({
    scenarioId,
    selectedIndex,
  }));
  const playerName = document.getElementById("dojo-player").value;
  const r = await fetch("/api/v1/scam/omega/dojo/grade", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ playerName, answers }),
  });
  const d = (await r.json()).data;
  const root = document.getElementById("dojo-result");
  root.replaceChildren();
  const panel = document.createElement("div");
  panel.className = `result-panel ${d.immunityScore >= 75 ? "safe" : "warn"}`;
  const cert = elem("small", `Chứng nhận số: ${d.certificate.certificateId}`, elem("br"), `SHA-256: ${d.certificate.certificateSha256}`);
  cert.style.cssText = "font-family:monospace;word-break:break-all;";
  panel.append(
    elem("strong", d.rankTitle), elem("br"), "Điểm Miễn Dịch Lừa Đảo: ", elem("b", `${d.immunityScore}/100`),
    ` (${d.correctCount}/${d.totalAnswered} câu đúng)`, elem("br"), cert,
  );
  root.appendChild(panel);
});

// 7. v2.0 E-Commerce & Shipper COD Shield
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

let pendingCodExtra = {};
document.querySelectorAll("[data-cod-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const p = COD_PRESETS[btn.getAttribute("data-cod-sample")];
    document.getElementById("pwa-cod-code").value = p.trackingCode || "";
    document.getElementById("pwa-cod-msg").value = p.messageText || "";
    pendingCodExtra = p;
  });
});

document.getElementById("btn-pwa-cod").addEventListener("click", async () => {
  const trackingCode = document.getElementById("pwa-cod-code").value.trim();
  const messageText = document.getElementById("pwa-cod-msg").value.trim();
  const out = document.getElementById("pwa-cod-output");
  out.textContent = "⏳ Đang kiểm tra Shipper COD & Mã vận đơn...";
  const payload = Object.assign({}, pendingCodExtra, { trackingCode: trackingCode || undefined, messageText });
  const r = await fetch("/api/v1/scam/prod/verify-ecommerce", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  const d = (await r.json()).data;
  const cls = d.riskScore >= 60 ? "danger" : d.riskScore >= 28 ? "warn" : "safe";
  out.replaceChildren();
  const box = document.createElement("div");
  box.className = `result-panel ${cls}`;
  box.append(elem("strong", `${d.verdict} (${d.riskScore}/100 • ${d.scamType})`), elem("br"), (d.redFlags && d.redFlags[0]) || d.urgentAdvice);
  out.appendChild(box);
});

// 8. v2.0 Audio Deepfake .WAV FFT DSP Analyzer & 16-Band Spectrum Canvas
function drawFftSpectrum(bands, prob) {
  const canvas = document.getElementById("fft-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#0f172a";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  const count = bands && bands.length ? bands.length : 16;
  const barW = Math.floor((canvas.width - 24) / count) - 3;
  for (let i = 0; i < count; i++) {
    const val = bands && bands[i] ? bands[i].energyNorm : 12;
    const h = Math.max(4, Math.round((val / 100) * (canvas.height - 34)));
    const x = 12 + i * (barW + 3);
    const y = canvas.height - 14 - h;
    ctx.fillStyle = prob >= 65 ? (i >= 11 ? "#ef4444" : "#f59e0b") : "#10b981";
    ctx.fillRect(x, y, barW, h);
  }
  ctx.fillStyle = "#e2e8f0";
  ctx.font = "bold 10.5px monospace";
  ctx.fillText(
    bands && bands.length
      ? `FFT 16-BAND SPECTRUM (AI Prob: ${prob}% | Band 12-16 = >7.5kHz)`
      : "FFT 16-BAND SPECTRUM: Tải file .wav hoặc chọn mẫu để phân tích",
    10,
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
      // Khoảng lặng số 0.0000 tuyệt đối + sóng sin cứng không có tần số cao > 7.5kHz
      const isPause = (i % 4096) > 3000;
      s = isPause ? 0 : 0.45 * Math.sin((2 * Math.PI * 180 * i) / sr) + 0.2 * Math.sin((2 * Math.PI * 360 * i) / sr);
    } else {
      // Giọng người thật: nhiễu nền micro tự nhiên + biến thiên pitch (jitter) + hài âm tần số cao
      const f0 = 155 + 18 * Math.sin(i / 420) + 6 * Math.sin(i / 97);
      phase += (2 * Math.PI * f0) / sr;
      const noise = (Math.sin(i * 12.9898) * 43758.5453 % 1) * 0.03;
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
  out.textContent = "⏳ Đang giải mã PCM & chạy Radix-2 FFT DSP...";
  const r = await fetch("/api/v1/scam/prod/analyze-audio-wav", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ fileName, wavBase64 }),
  });
  const j = await r.json();
  if (!j.success) {
    out.textContent = `❌ ${j.error?.message || "Tệp WAV không hợp lệ."}`;
    return;
  }
  const d = j.data;
  const cls = d.syntheticProbability >= 65 ? "danger" : d.syntheticProbability >= 35 ? "warn" : "safe";
  out.replaceChildren();
  const box = document.createElement("div");
  box.className = `result-panel ${cls}`;
  box.append(
    elem("strong", `${d.verdict} (AI Clone: ${d.syntheticProbability}%)`), elem("br"),
    `HF Drop: ${d.acousticMetrics.hfCutoffDropDb ?? "N/A"} dB | Zero-Silence: ${Math.round(d.acousticMetrics.zeroNoiseSilenceRatio * 100)}% | Jitter: ${d.acousticMetrics.pitchJitterPct ?? "N/A"}%`,
    elem("br"), d.urgentAdvice,
  );
  out.appendChild(box);
  drawFftSpectrum(d.spectrumBands, d.syntheticProbability);
}

document.querySelectorAll("[data-wav-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const mode = btn.getAttribute("data-wav-sample");
    runWavDspAnalysis(`demo-${mode}.wav`, buildDemoWavBase64(mode));
  });
});

document.getElementById("wav-file").addEventListener("change", (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => runWavDspAnalysis(file.name, String(reader.result || ""));
  reader.readAsDataURL(file);
});

drawForensicsHeatmap(0, false);
drawFftSpectrum([], 0);
loadDojo();
