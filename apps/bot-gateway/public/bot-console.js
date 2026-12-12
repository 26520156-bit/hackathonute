(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    elderChannel: "ZALO",
    entPlatform: "SLACK",
    groupId: "",
    pairCode: "",
    ttsEnabled: true,
    elderChatId: "demo-elder-phone-01",
    guardianChatId: "demo-guardian-phone-01",
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function speakAlert(text) {
    if (!state.ttsEnabled || !("speechSynthesis" in window)) return;
    try {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = "vi-VN";
      u.rate = 0.96;
      window.speechSynthesis.speak(u);
    } catch {
      // ignore speech restrictions
    }
  }

  const BOT_MOUNT_PREFIX = window.location.pathname.startsWith("/bot") ? "/bot" : "";
  function resolveBotUrl(path) {
    if (!BOT_MOUNT_PREFIX) return path;
    if (path.startsWith("/webhooks/") || path === "/metrics" || path === "/health") {
      return `${BOT_MOUNT_PREFIX}${path}`;
    }
    return path;
  }

  async function postJson(url, body) {
    const res = await fetch(resolveBotUrl(url), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  function appendElderBubble(role, meta, text, isDanger = false) {
    const log = $("elderChatLog");
    if (!log) return;
    const div = document.createElement("div");
    div.className = `bubble ${role}${isDanger ? " danger" : ""}`;
    div.innerHTML = `<div class="bubble-meta">${escapeHtml(meta)}</div>${escapeHtml(text)}`;
    log.appendChild(div);
    log.scrollTop = log.scrollHeight;
  }

  function showGuardianEmergency(alert) {
    const frame = $("guardianPhoneFrame");
    if (frame) {
      frame.classList.remove("ringing");
      void frame.offsetWidth;
      frame.classList.add("ringing");
    }
    $("guardianAlertHero")?.classList.add("hidden");
    $("guardianEmergencyCard")?.classList.remove("hidden");
    if ($("gAlertScore")) $("gAlertScore").textContent = `${alert.riskScore ?? 95}/100`;
    if ($("gAlertDetail")) $("gAlertDetail").textContent = alert.detail || alert.summaryMasked || "Phát hiện lừa đảo trên máy Ba/Mẹ!";
    if ($("gAlertHash")) $("gAlertHash").textContent = alert.incidentSha256 || "—";

    const list = $("guardianAlertList");
    if (list) {
      const row = document.createElement("div");
      row.className = "alert-row";
      row.innerHTML = `<strong>${escapeHtml(alert.title || alert.category || "CẢNH BÁO")}</strong><div>${escapeHtml(alert.detail || alert.summaryMasked || "")}</div>`;
      list.prepend(row);
    }
  }

  // Build minimal valid JPEG Magic Bytes (FF D8 FF E1) containing Photoshop XMP signature for realistic demo
  function buildDemoPhotoshopJpegBase64() {
    const raw =
      "\xFF\xD8\xFF\xE1\x00\x68Exif\x00\x00Adobe Photoshop 2026 8BIM adobe_xmp FakeBillGenerator_50000000VND\xFF\xD9";
    return btoa(raw);
  }

  // Build valid RIFF....WAVE 16kHz mono PCM audio buffer with AI vocoder cue for Deepfake .wav demo
  function buildDemoDeepfakeWavBase64() {
    const sampleCount = 160;
    const dataLen = sampleCount * 2;
    const note = "ElevenLabs_VoiceClone_CongAn_VNeID";
    const totalLen = 44 + dataLen + note.length;
    const buf = new Uint8Array(totalLen);
    const dv = new DataView(buf.buffer);
    const writeAscii = (off, str) => {
      for (let i = 0; i < str.length; i++) buf[off + i] = str.charCodeAt(i);
    };
    writeAscii(0, "RIFF");
    dv.setUint32(4, totalLen - 8, true);
    writeAscii(8, "WAVE");
    writeAscii(12, "fmt ");
    dv.setUint32(16, 16, true);
    dv.setUint16(20, 1, true); // PCM
    dv.setUint16(22, 1, true); // Mono
    dv.setUint32(24, 16000, true); // 16kHz TTS sample rate
    dv.setUint32(28, 32000, true);
    dv.setUint16(32, 2, true);
    dv.setUint16(34, 16, true);
    writeAscii(36, "data");
    dv.setUint32(40, dataLen, true);
    // Flat synthetic waveform
    for (let i = 0; i < sampleCount; i++) dv.setInt16(44 + i * 2, 1200, true);
    writeAscii(44 + dataLen, note);
    let bin = "";
    for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
    return btoa(bin);
  }

  // ========================================================================
  // TAB 1: DUAL-PHONE FAMILY GUARDIAN PAIRING & LIVE MESSAGES
  // ========================================================================
  async function quickPairFamily() {
    const pairRes = await postJson("/api/bot/family/create-pair", {
      guardianChatId: state.guardianChatId,
      guardianName: "Con (Người Giám Hộ)",
      platform: state.elderChannel,
      familyName: "Vòng Tay Gia Đình Demo",
    });
    if (!pairRes.success || !pairRes.data) return;

    state.pairCode = pairRes.data.code;
    state.groupId = pairRes.data.groupId;

    const joinRes = await postJson("/api/bot/family/join", {
      code: state.pairCode,
      elderChatId: state.elderChatId,
      elderName: "Ba/Mẹ (060***0101)",
      platform: state.elderChannel,
    });

    if (joinRes.success) {
      $("pairStatusBanner").className = "info-banner";
      $("pairStatusBanner").textContent = `✅ Đã ghép nối thành công nhóm '${pairRes.data.familyName}' (Mã 6 số: ${state.pairCode} · Nhóm: ${state.groupId}). Mọi tin lừa đảo trên máy Ba/Mẹ sẽ báo động tức thì sang máy Con!`;
      if ($("guardianGroupTag")) $("guardianGroupTag").textContent = `${state.groupId} · Đã ghép`;
    }
  }

  async function sendElderText(text) {
    const trimmed = text.trim();
    if (!trimmed) return;
    if (!state.groupId) await quickPairFamily();

    appendElderBubble("user", `Ba/Mẹ (${state.elderChannel})`, trimmed);
    if ($("elderMessageInput")) $("elderMessageInput").value = "";

    const isTg = state.elderChannel === "TELEGRAM";
    const endpoint = isTg ? "/webhooks/telegram" : "/webhooks/zalo";
    const payload = isTg
      ? {
          message: { chat: { id: state.elderChatId }, from: { first_name: "Ba/Mẹ" }, text: trimmed },
          familyGroupId: state.groupId,
        }
      : {
          event_name: "user_send_text",
          sender: { id: state.elderChatId },
          message: { text: trimmed },
          familyGroupId: state.groupId,
        };

    const res = await postJson(endpoint, payload);
    const isDanger = Number(res.riskScore ?? 0) >= 60;
    appendElderBubble("bot", `Bot ${state.elderChannel} (${res.viaLiveBackend ? "LIVE :4002" : "FALLBACK"})`, res.replyText || "Đã kiểm tra.", isDanger);

    if (isDanger) {
      speakAlert("Cảnh báo nguy hiểm! Phát hiện dấu hiệu lừa đảo, bác tuyệt đối không chuyển tiền và gọi ngay cho con!");
      if (res.familyCascadeAlert) {
        showGuardianEmergency({
          title: `🚨 CẢNH BÁO TỪ MÁY BA/MẸ (${res.familyCascadeAlert.platform})`,
          detail: `${res.familyCascadeAlert.elderMaskedLabel} vừa nhận dấu hiệu ${res.familyCascadeAlert.category} (${res.familyCascadeAlert.riskScore}/100)!`,
          riskScore: res.familyCascadeAlert.riskScore,
          incidentSha256: res.familyCascadeAlert.incidentSha256,
        });
      }
    }
  }

  async function sendElderFakeReceipt() {
    if (!state.groupId) await quickPairFamily();
    appendElderBubble("user", `Ba/Mẹ (${state.elderChannel})`, "🖼️ [Đã gửi ảnh: vcb_bill-gia_photoshop_50tr.jpg]");

    const b64 = buildDemoPhotoshopJpegBase64();
    const isTg = state.elderChannel === "TELEGRAM";
    const endpoint = isTg ? "/webhooks/telegram" : "/webhooks/zalo";
    const payload = isTg
      ? {
          message: {
            chat: { id: state.elderChatId },
            from: { first_name: "Ba/Mẹ" },
            caption: "Khách giục chuyển hàng gấp, đã chuyển nhầm 50 triệu!",
            demoPhotoBase64: b64,
            fileName: "vcb_bill-gia_photoshop_50tr.jpg",
            mimeType: "image/jpeg",
          },
          familyGroupId: state.groupId,
        }
      : {
          event_name: "user_send_image",
          sender: { id: state.elderChatId },
          demoImageBase64: b64,
          fileName: "vcb_bill-gia_photoshop_50tr.jpg",
          mimeType: "image/jpeg",
          noteText: "Chuyển nhầm 50 triệu hoàn lại gấp",
          familyGroupId: state.groupId,
        };

    const res = await postJson(endpoint, payload);
    appendElderBubble("bot", `Bot ${state.elderChannel} · Forensics`, res.replyText || "Đã kiểm định ảnh.", true);
    speakAlert("Cảnh báo biên lai chuyển khoản có dấu hiệu chỉnh sửa Photoshop! Tuyệt đối không hoàn tiền!");
  }

  async function sendElderDeepfakeWav() {
    if (!state.groupId) await quickPairFamily();
    appendElderBubble("user", "Ba/Mẹ (TELEGRAM · Voice .wav)", "🎙️ [Đã chuyển tiếp ghi âm: ghi_am_cong_an_deepfake.wav]");

    const res = await postJson("/webhooks/telegram", {
      message: {
        chat: { id: state.elderChatId },
        from: { first_name: "Ba/Mẹ" },
        caption: "Có người xưng Công an gọi giọng rất giống người thật yêu cầu chuyển tiền gấp",
        demoAudioWavBase64: buildDemoDeepfakeWavBase64(),
        fileName: "ghi_am_cong_an_deepfake.wav",
      },
      familyGroupId: state.groupId,
    });
    appendElderBubble("bot", "Bot TELEGRAM · WAV Deepfake", res.replyText || "Đã giám định tệp ghi âm.", true);
    speakAlert("Cảnh báo nguy cơ giọng nói giả mạo Deepfake AI! Bác hãy cúp máy ngay và gọi lại bằng số điện thoại thường cho con!");
  }

  async function runTelcoSmsTest() {
    const res = await postJson("/webhooks/sms-telco", {
      carrier: $("telcoCarrier").value,
      senderBrandname: $("telcoBrandname").value.trim(),
      networkTech: $("telcoNetworkTech").value,
      btsCellMismatch: $("telcoBtsMismatch").checked,
      senderRouteUnverified: $("telcoRouteUnverified").checked,
      smsBody: $("telcoSmsBody").value.trim(),
    });
    if (!res.ok) return;
    $("telcoLatencyBadge").className = `status-chip ${res.spoofDetected ? "" : "online"}`;
    $("telcoLatencyBadge").textContent = `${res.action} · ${res.latencyMs}ms`;

    const box = $("telcoResultBox");
    box.classList.remove("hidden");
    box.className = `info-banner ${res.spoofDetected ? "danger" : ""}`;
    box.textContent = `${res.recommendedCarrierBanner} | Risk: ${res.riskScore}/100 | Lý do: ${(res.reasons || []).join(" · ")} | SHA-256: ${res.auditHash}`;
  }

  async function runMessengerTest(asReceipt = false) {
    if (!state.groupId) await quickPairFamily();
    const payload = asReceipt
      ? {
          senderId: state.elderChatId,
          text: "Gửi biên lai chuyển nhầm 50 triệu",
          demoPhotoBase64: buildDemoPhotoshopJpegBase64(),
          fileName: "messenger_bill_photoshop.jpg",
          mimeType: "image/jpeg",
          familyGroupId: state.groupId,
        }
      : {
          senderId: state.elderChatId,
          text: $("messengerTextInput").value.trim(),
          familyGroupId: state.groupId,
        };

    const res = await postJson("/webhooks/messenger", payload);
    const badge = $("messengerStatusBadge");
    badge.className = `status-chip ${res.riskScore >= 60 ? "" : "online"}`;
    badge.textContent = `${res.verdict} (${res.riskScore}/100 · ${res.latencyMs}ms)`;

    const out = $("messengerOutputBox");
    out.classList.remove("hidden");
    out.textContent = `${res.replyText}\n\n• Audit SHA-256: ${res.auditHash}\n• Family Cascade: ${res.familyCascadeAlert ? `ĐÃ BÁO ĐỘNG ĐỎ TỚI MÁY CON (${res.familyCascadeAlert.groupId})` : "Chưa kích hoạt"}`;
  }

  async function fetchPrometheusMetrics() {
    const res = await fetch(resolveBotUrl("/metrics"));
    const txt = await res.text();
    if ($("metricsPreviewBox")) $("metricsPreviewBox").textContent = txt;
  }

  async function triggerGuardianPanicLock() {
    const res = await postJson("/api/bot/family/panic-lock", {
      account: "990000000101",
      groupId: state.groupId,
      reason: "Con kích hoạt đóng băng khẩn cấp 24h từ Vòng Tay Gia Đình",
    });
    if (res.success && res.data) {
      const box = $("panicLockResult");
      box.classList.remove("hidden");
      box.textContent = `🔒 ĐÃ ĐÓNG BĂNG TÀI KHOẢN ${res.data.accountMasked} TRONG 24H! Mã niêm phong: ${res.data.freezeCode} (${res.data.viaLiveBackend ? "LIVE M3 :4002" : "LOCAL FALLBACK"})`;
    }
  }

  // ========================================================================
  // TAB 2: ENTERPRISE SLACK / DISCORD AI-DLP GUARD
  // ========================================================================
  async function runEnterpriseScan() {
    const text = $("enterpriseChatInput").value.trim();
    if (!text) return;

    const isSlack = state.entPlatform === "SLACK";
    const endpoint = isSlack ? "/webhooks/slack" : "/webhooks/discord";
    const payload = isSlack
      ? { type: "event_callback", event: { channel: "engineering-prod", user: "dev.an", text } }
      : { type: 2, data: { name: "code-audit", options: [{ name: "content", value: text }] } };

    const res = await postJson(endpoint, payload);
    const badge = $("entSourceBadge");
    if (badge) {
      badge.className = `status-chip ${res.viaLiveBackend ? "online" : ""}`;
      badge.textContent = res.viaLiveBackend ? "● LIVE M2 :4001" : "⚡ LOCAL FALLBACK";
    }

    $("enterpriseResultCard").classList.remove("hidden");
    $("entResultTitle").textContent = `${state.entPlatform} Guard Verdict: ${res.verdict} (Risk ${res.riskScore}/100 · DLP=${res.dlpCount} · CodeSAST=${res.codeCount})`;
    $("entResultMeta").textContent = `Audit SHA-256: ${res.auditHash || "—"}`;
    $("entResultBlocks").textContent = JSON.stringify(isSlack ? res.blocks : res.data?.embeds, null, 2);
  }

  // ========================================================================
  // TAB 3: LIVE STATUS MONITOR & HMAC SIGNATURE TESTER
  // ========================================================================
  async function refreshLiveStatus() {
    try {
      const res = await fetch("/api/bot/status");
      const json = await res.json();
      if (!json.success) return;

      const m2On = Boolean(json.backends?.m2?.online);
      const m3On = Boolean(json.backends?.m3?.online);

      $("badgeM2").className = `status-chip ${m2On ? "online" : ""}`;
      $("badgeM2").innerHTML = `<i class="dot"></i> M2 :4001 ${m2On ? "LIVE" : "Fallback"}`;
      $("badgeM3").className = `status-chip ${m3On ? "online" : ""}`;
      $("badgeM3").innerHTML = `<i class="dot"></i> M3 :4002 ${m3On ? "LIVE" : "Fallback"}`;

      const grid = $("liveStatusGrid");
      if (grid) {
        const ch = json.channels;
        grid.innerHTML = [
          `<div class="status-box"><strong>M2 AI-Defense (:4001)</strong><span>${m2On ? `🟢 ONLINE (${json.backends.m2.latencyMs}ms)` : "🟡 Local Fallback (<5ms)"}</span></div>`,
          `<div class="status-box"><strong>M3 Anti-Scam (:4002)</strong><span>${m3On ? `🟢 ONLINE (${json.backends.m3.latencyMs}ms)` : "🟡 Local Fallback (<5ms)"}</span></div>`,
          `<div class="status-box"><strong>Telegram Bot (.wav)</strong><span>Webhook: /webhooks/telegram · Polling: ${ch.telegram.livePollingActive ? "ON" : "Ready"}</span></div>`,
          `<div class="status-box"><strong>Zalo OA v3</strong><span>Webhook: /webhooks/zalo · Secret: ${ch.zalo.oaSecretEnforced ? "Enforced" : "Dev Open"}</span></div>`,
          `<div class="status-box"><strong>Meta Messenger</strong><span>Webhook: /webhooks/messenger · X-Hub-Signature-256</span></div>`,
          `<div class="status-box"><strong>Telco BTS SMS Guard</strong><span>/webhooks/sms-telco · Viettel/VNPT/MobiFone (&lt;5ms)</span></div>`,
          `<div class="status-box"><strong>Slack AI-DLP</strong><span>Webhook: /webhooks/slack · HMAC + 5m Anti-Replay</span></div>`,
          `<div class="status-box"><strong>Family Hub &amp; /metrics</strong><span>${json.familyHub.groupsCount} nhóm · ${json.familyHub.alertsCount} cảnh báo · Prometheus ON</span></div>`,
        ].join("");
      }
    } catch {
      // ignore
    }
  }

  async function runHmacTest(forceTamper = false) {
    const candidate = forceTamper ? "v0=0000000000000000deadbeef_forged_signature" : $("hmacCandidate").value.trim();
    if (forceTamper) $("hmacCandidate").value = candidate;

    const res = await postJson("/api/bot/verify-hmac-demo", {
      protocol: $("hmacProtocol").value,
      secret: $("hmacSecret").value,
      payload: $("hmacPayload").value,
      candidateSignature: candidate,
    });
    const out = $("hmacOutputBox");
    if (!out) return;
    out.classList.remove("hidden");
    out.className = `info-banner ${res.valid ? "" : "danger"}`;
    out.textContent = `${res.valid ? "✅ CHỮ KÝ HỢP LỆ (PASS)" : "🚨 CHỮ KÝ GIẢ MẠO BỊ TỪ CHỐI (401 FAIL)"} · Protocol: ${res.protocol} · Expected: ${res.expectedSignature}`;
  }

  function connectSse() {
    if (typeof EventSource === "undefined") return;
    const es = new EventSource("/api/bot/stream");
    es.addEventListener("hello", () => {
      $("badgeSse").className = "status-chip online";
      $("badgeSse").innerHTML = `<i class="dot"></i> SSE Live`;
    });
    es.addEventListener("family_alert", (e) => {
      try {
        showGuardianEmergency(JSON.parse(e.data));
      } catch {
        // ignore
      }
    });
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tabName;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("panelFamily").classList.toggle("active", tabName === "family");
    $("panelEnterprise").classList.toggle("active", tabName === "enterprise");
    $("panelConfig").classList.toggle("active", tabName === "config");
    $("panelMessengerTelco").classList.toggle("active", tabName === "messengerTelco");
  }

  function init() {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.addEventListener("click", () => switchTab(b.dataset.tab));
    });

    const applyTheme = (theme) => {
      const next = theme === "dark" ? "dark" : "light";
      document.body.dataset.theme = next;
      $("btnToggleTheme").textContent = next === "dark" ? "☀️ Chế độ sáng ấm" : "🌙 Chế độ tối dịu";
    };

    $("btnToggleTheme").addEventListener("click", () => {
      applyTheme(document.body.dataset.theme === "dark" ? "light" : "dark");
    });

    window.addEventListener("message", (event) => {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === "trustshield-theme") {
        applyTheme(event.data.theme);
      }
    });

    $("btnToggleTts").addEventListener("click", () => {
      state.ttsEnabled = !state.ttsEnabled;
      $("btnToggleTts").classList.toggle("active", state.ttsEnabled);
      $("btnToggleTts").textContent = state.ttsEnabled ? "🔊 Đọc to tiếng Việt: BẬT" : "🔇 Đọc to tiếng Việt: TẮT";
    });

    document.querySelectorAll("[data-channel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.elderChannel = btn.dataset.channel;
        document.querySelectorAll("[data-channel]").forEach((b) => b.classList.toggle("active", b === btn));
        quickPairFamily();
      });
    });

    $("btnQuickPair").addEventListener("click", quickPairFamily);
    $("btnDemoPoliceApk").addEventListener("click", () =>
      sendElderText("Tôi là cán bộ Công an kinh tế, lệnh bắt tạm giam đã ký. Giữ bí mật tuyệt đối, tải https://vneid-capnhat.example/VNeID.apk và chuyển gấp 15 triệu!"),
    );
    $("btnDemoDeepfakeWav").addEventListener("click", sendElderDeepfakeWav);
    $("btnDemoFakeBill").addEventListener("click", sendElderFakeReceipt);
    $("btnDemoPhishLink").addEventListener("click", () => sendElderText("/url https://vietcombamk-verify.top/login"));
    $("btnDemoDojo").addEventListener("click", () => sendElderText("/dojo"));
    $("btnDemoSos").addEventListener("click", () => sendElderText("/sos"));

    $("formElderSend").addEventListener("submit", (e) => {
      e.preventDefault();
      sendElderText($("elderMessageInput").value);
    });

    $("btnGuardianPanicLock").addEventListener("click", triggerGuardianPanicLock);

    // Tab 2 Enterprise
    document.querySelectorAll("[data-ent-platform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.entPlatform = btn.dataset.entPlatform;
        document.querySelectorAll("[data-ent-platform]").forEach((b) => b.classList.toggle("active", b === btn));
      });
    });

    $("btnEntSampleDlp").addEventListener("click", () => {
      $("enterpriseChatInput").value =
        "Hồ sơ mô phỏng NĐ 13: CCCD 079000000101, SĐT 0600000101, OpenAI sk-proj-DemoSecretKey99887766554433, AWS AKIAIOSFODNN7EXAMPLE, DB postgres://admin:pass@10.0.0.2/core";
      runEnterpriseScan();
    });
    $("btnEntSampleCode").addEventListener("click", () => {
      $("enterpriseChatInput").value =
        'import axois from "axois";\nconst q = `SELECT * FROM users WHERE id = \'${req.query.id}\'`;\neval(req.body.expr);';
      runEnterpriseScan();
    });
    $("btnEntSampleSafe").addEventListener("click", () => {
      $("enterpriseChatInput").value = "Cuộc họp review kiến trúc bảo mật diễn ra lúc 14:00 hôm nay.";
      runEnterpriseScan();
    });
    $("formEnterpriseScan").addEventListener("submit", (e) => {
      e.preventDefault();
      runEnterpriseScan();
    });

    // Tab 3 Status, HMAC & Prometheus
    $("btnRefreshStatus").addEventListener("click", refreshLiveStatus);
    $("btnFetchMetrics").addEventListener("click", fetchPrometheusMetrics);
    $("formHmacTester").addEventListener("submit", (e) => {
      e.preventDefault();
      runHmacTest(false);
    });
    $("btnHmacTamper").addEventListener("click", () => runHmacTest(true));

    // Tab 4 Meta Messenger & Telco BTS SMS Guard
    $("btnTelcoPresetVcb").addEventListener("click", () => {
      $("telcoCarrier").value = "VIETTEL";
      $("telcoBrandname").value = "Vietcombank";
      $("telcoNetworkTech").value = "2G_GSM";
      $("telcoBtsMismatch").checked = true;
      $("telcoRouteUnverified").checked = true;
      $("telcoSmsBody").value = "[Vietcombank] Tai khoan sap bi khoa do chua cap nhat sinh trac hoc. Truy cap https://vietcombamk-verify.top ngay!";
      runTelcoSmsTest();
    });
    $("btnTelcoPresetVneid").addEventListener("click", () => {
      $("telcoCarrier").value = "VNPT";
      $("telcoBrandname").value = "VNeID";
      $("telcoNetworkTech").value = "2G_GSM";
      $("telcoBtsMismatch").checked = true;
      $("telcoRouteUnverified").checked = true;
      $("telcoSmsBody").value = "[VNeID] Yeu cau nang cap dinh danh muc 2 khan cap, tai file https://vneid-capnhat.example/VNeID.apk";
      runTelcoSmsTest();
    });
    $("btnTelcoPresetClean").addEventListener("click", () => {
      $("telcoCarrier").value = "VIETTEL";
      $("telcoBrandname").value = "Vietcombank";
      $("telcoNetworkTech").value = "4G_LTE";
      $("telcoBtsMismatch").checked = false;
      $("telcoRouteUnverified").checked = false;
      $("telcoSmsBody").value = "SD TK 102***889 +2,500,000 VND luc 09:15. So du kha dung 18,400,000 VND. Cam on quy khach.";
      runTelcoSmsTest();
    });
    $("formTelcoSms").addEventListener("submit", (e) => {
      e.preventDefault();
      runTelcoSmsTest();
    });

    $("btnMsgPresetPhish").addEventListener("click", () => {
      $("messengerTextInput").value = "Nhan vien MBBank thong bao tai khoan sap bi khoa, bam https://mbbamk-login.top va doc ma OTP de huy phi thuong nien!";
      runMessengerTest(false);
    });
    $("btnMsgPresetBill").addEventListener("click", () => runMessengerTest(true));
    $("btnMsgPresetSafe").addEventListener("click", () => {
      $("messengerTextInput").value = "Chao ban, cuoi tuan nay gia dinh minh an com luc may gio?";
      runMessengerTest(false);
    });
    $("formMessengerTest").addEventListener("submit", (e) => {
      e.preventDefault();
      runMessengerTest(false);
    });

    connectSse();
    refreshLiveStatus();
    quickPairFamily();
    setInterval(refreshLiveStatus, 12000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
