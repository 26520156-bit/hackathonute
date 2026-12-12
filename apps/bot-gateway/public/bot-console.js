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

  function safeStr(value, fallback = "—") {
    if (value === null || value === undefined) return fallback;
    if (typeof value === "object") {
      try {
        return JSON.stringify(value);
      } catch {
        return fallback;
      }
    }
    const text = String(value).trim();
    if (!text || text === "undefined" || text === "NaN" || text === "[object Object]") {
      return fallback;
    }
    return text;
  }

  function safeNum(value, fallback = 0) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function escapeHtml(s) {
    return safeStr(s, "")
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

  async function withButtonBusy(btn, busyLabel, fn) {
    if (!btn) return fn();
    if (btn.dataset.busy === "1") return;
    const origText = btn.textContent || "";
    btn.dataset.busy = "1";
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.setAttribute("aria-busy", "true");
    btn.textContent = busyLabel;
    try {
      return await fn();
    } finally {
      btn.textContent = origText;
      btn.classList.remove("is-loading");
      btn.removeAttribute("aria-busy");
      delete btn.dataset.busy;
      btn.disabled = false;
    }
  }

  function extractErrorMessage(data, status) {
    if (data && typeof data === "object") {
      if (data.error && typeof data.error === "object" && typeof data.error.message === "string" && data.error.message.trim()) {
        return data.error.message.trim();
      }
      if (typeof data.message === "string" && data.message.trim()) {
        return data.message.trim();
      }
      if (typeof data.error === "string" && data.error.trim()) {
        return data.error.trim();
      }
    }
    if (status === 401) return "Phiên webhook yêu cầu chữ ký bảo mật (401).";
    if (status === 413) return "Dữ liệu gửi lên vượt quá giới hạn dung lượng (413).";
    if (status === 415) return "Định dạng tệp tải lên không hợp lệ hoặc có dấu hiệu giả mạo (415).";
    if (status === 429) return "Bạn thao tác quá nhanh, vui lòng thử lại sau vài giây (429).";
    if (status >= 500) return `Máy chủ Bot Gateway đang bận (HTTP ${status}). Vui lòng thử lại.`;
    return `Yêu cầu không thành công (HTTP ${status || "NETWORK"}).`;
  }

  async function postJsonOnce(url, body, timeoutMs = 12000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(resolveBotUrl(url), {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const rawText = await res.text();
      let parsed = null;
      if (rawText) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          parsed = null;
        }
      }
      if (!res.ok) {
        return {
          ok: false,
          status: res.status,
          data: parsed && typeof parsed === "object" ? parsed : null,
          errorMessage: extractErrorMessage(parsed, res.status),
        };
      }
      if (!parsed || typeof parsed !== "object") {
        return {
          ok: false,
          status: res.status,
          data: null,
          errorMessage: "Phản hồi từ máy chủ không đúng định dạng JSON hợp lệ.",
        };
      }
      return { ok: true, status: res.status, data: parsed, errorMessage: "" };
    } catch (err) {
      const isTimeout = err && err.name === "AbortError";
      return {
        ok: false,
        status: 0,
        data: null,
        errorMessage: isTimeout
          ? "Kết nối tới máy chủ quá thời gian chờ (12 giây). Vui lòng thử lại."
          : "Không thể kết nối tới Bot Gateway. Vui lòng kiểm tra mạng hoặc thử lại.",
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async function postJsonSafe(url, body, options = {}) {
    const first = await postJsonOnce(url, body, options.timeoutMs || 12000);
    if (!first.ok && first.status === 401 && options.fallbackUrl) {
      return postJsonOnce(options.fallbackUrl, body, options.timeoutMs || 12000);
    }
    return first;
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
    if (!alert || typeof alert !== "object") return;
    const frame = $("guardianPhoneFrame");
    if (frame) {
      frame.classList.remove("ringing");
      void frame.offsetWidth;
      frame.classList.add("ringing");
    }
    $("guardianAlertHero")?.classList.add("hidden");
    $("guardianEmergencyCard")?.classList.remove("hidden");
    const score = safeNum(alert.riskScore, 95);
    const detail = safeStr(alert.detail || alert.summaryMasked, "Phát hiện lừa đảo trên máy Ba/Mẹ!");
    const hash = safeStr(alert.incidentSha256, "—");
    if ($("gAlertScore")) $("gAlertScore").textContent = `${score}/100`;
    if ($("gAlertDetail")) $("gAlertDetail").textContent = detail;
    if ($("gAlertHash")) $("gAlertHash").textContent = hash;

    const list = $("guardianAlertList");
    if (list) {
      const row = document.createElement("div");
      row.className = "alert-row";
      row.innerHTML = `<strong>${escapeHtml(safeStr(alert.title || alert.category, "CẢNH BÁO"))}</strong><div>${escapeHtml(detail)}</div>`;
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
    for (let i = 0; i < sampleCount; i++) dv.setInt16(44 + i * 2, 1200, true);
    writeAscii(44 + dataLen, note);
    let bin = "";
    for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
    return btoa(bin);
  }

  // ========================================================================
  // TAB 1: DUAL-PHONE FAMILY GUARDIAN PAIRING & LIVE MESSAGES
  // ========================================================================
  async function quickPairFamily(triggerBtn = null) {
    return withButtonBusy(triggerBtn, "Đang ghép nối...", async () => {
      const banner = $("pairStatusBanner");
      try {
        const pairResp = await postJsonSafe("/api/bot/family/create-pair", {
          guardianChatId: state.guardianChatId,
          guardianName: "Con (Người Giám Hộ)",
          platform: state.elderChannel,
          familyName: "Vòng Tay Gia Đình Demo",
        });
        if (!pairResp.ok || !pairResp.data?.success || !pairResp.data?.data) {
          if (banner) {
            banner.className = "info-banner danger";
            banner.textContent = `⚠️ Không thể tạo mã ghép nối: ${pairResp.errorMessage || "Vui lòng thử lại."}`;
          }
          return false;
        }

        const pairData = pairResp.data.data;
        state.pairCode = safeStr(pairData.code, "");
        state.groupId = safeStr(pairData.groupId, "");

        const joinResp = await postJsonSafe("/api/bot/family/join", {
          code: state.pairCode,
          elderChatId: state.elderChatId,
          elderName: "Ba/Mẹ (060***0101)",
          platform: state.elderChannel,
        });

        if (joinResp.ok && joinResp.data?.success) {
          if (banner) {
            banner.className = "info-banner";
            banner.textContent = `✅ Đã ghép nối thành công nhóm '${safeStr(pairData.familyName, "Vòng Tay Gia Đình")}' (Mã 6 số: ${state.pairCode} · Nhóm: ${state.groupId}). Mọi tin lừa đảo trên máy Ba/Mẹ sẽ báo động tức thì sang máy Con!`;
          }
          if ($("guardianGroupTag")) $("guardianGroupTag").textContent = `${state.groupId} · Đã ghép`;
          return true;
        }
        if (banner) {
          banner.className = "info-banner danger";
          banner.textContent = `⚠️ Ghép nối chưa hoàn tất: ${joinResp.errorMessage || "Mã ghép nối không hợp lệ."}`;
        }
        return false;
      } catch {
        if (banner) {
          banner.className = "info-banner danger";
          banner.textContent = "⚠️ Lỗi không mong muốn khi ghép nối Vòng Tay Gia Đình. Vui lòng thử lại.";
        }
        return false;
      }
    });
  }

  async function sendElderText(text, triggerBtn = null) {
    const trimmed = String(text ?? "").trim();
    if (!trimmed) {
      appendElderBubble("bot", "Lá Chắn AI", "Vui lòng nhập nội dung tin nhắn hoặc lệnh (/check, /url, /lookup, /guard, /sos) trước khi gửi.", false);
      return;
    }

    return withButtonBusy(triggerBtn, "Đang gửi...", async () => {
      try {
        if (!state.groupId) await quickPairFamily();

        appendElderBubble("user", `Ba/Mẹ (${state.elderChannel})`, trimmed);
        if ($("elderMessageInput")) $("elderMessageInput").value = "";

        const isTg = state.elderChannel === "TELEGRAM";
        const endpoint = isTg ? "/api/bot/simulate/telegram" : "/api/bot/simulate/zalo";
        const fallbackUrl = isTg ? "/webhooks/telegram" : "/webhooks/zalo";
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

        const resp = await postJsonSafe(endpoint, payload, { fallbackUrl });
        if (!resp.ok || !resp.data) {
          appendElderBubble("bot", `Bot ${state.elderChannel} · Lỗi`, `⚠️ ${resp.errorMessage}`, true);
          return;
        }

        const res = resp.data;
        const score = safeNum(res.riskScore, 0);
        const isDanger = score >= 60;
        const reply = safeStr(res.replyText, "Đã hoàn tất kiểm tra tin nhắn.");
        appendElderBubble(
          "bot",
          `Bot ${state.elderChannel} (${res.viaLiveBackend ? "LIVE :4002" : "LOCAL SHIELD"})`,
          reply,
          isDanger,
        );

        if (isDanger) {
          speakAlert("Cảnh báo nguy hiểm! Phát hiện dấu hiệu lừa đảo, bác tuyệt đối không chuyển tiền và gọi ngay cho con!");
          if (res.familyCascadeAlert && typeof res.familyCascadeAlert === "object") {
            const fc = res.familyCascadeAlert;
            showGuardianEmergency({
              title: `🚨 CẢNH BÁO TỪ MÁY BA/MẸ (${safeStr(fc.platform, state.elderChannel)})`,
              detail: `${safeStr(fc.elderMaskedLabel, "Ba/Mẹ")} vừa nhận dấu hiệu ${safeStr(fc.category, "LỪA ĐẢO")} (${safeNum(fc.riskScore, score)}/100)!`,
              riskScore: safeNum(fc.riskScore, score),
              incidentSha256: safeStr(fc.incidentSha256, safeStr(res.auditHash, "—")),
            });
          }
        }
      } catch {
        appendElderBubble("bot", `Bot ${state.elderChannel} · Lỗi`, "⚠️ Không thể phân tích tin nhắn lúc này. Vui lòng thử lại.", true);
      }
    });
  }

  async function sendElderFakeReceipt(triggerBtn = null) {
    return withButtonBusy(triggerBtn, "Đang giám định...", async () => {
      try {
        if (!state.groupId) await quickPairFamily();
        appendElderBubble("user", `Ba/Mẹ (${state.elderChannel})`, "🖼️ [Đã gửi ảnh: vcb_bill-gia_photoshop_50tr.jpg]");

        const b64 = buildDemoPhotoshopJpegBase64();
        const isTg = state.elderChannel === "TELEGRAM";
        const endpoint = isTg ? "/api/bot/simulate/telegram" : "/api/bot/simulate/zalo";
        const fallbackUrl = isTg ? "/webhooks/telegram" : "/webhooks/zalo";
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

        const resp = await postJsonSafe(endpoint, payload, { fallbackUrl });
        if (!resp.ok || !resp.data) {
          appendElderBubble("bot", `Bot ${state.elderChannel} · Lỗi`, `⚠️ ${resp.errorMessage}`, true);
          return;
        }
        appendElderBubble(
          "bot",
          `Bot ${state.elderChannel} · Forensics`,
          safeStr(resp.data.replyText, "Đã hoàn tất giám định biên lai."),
          true,
        );
        speakAlert("Cảnh báo biên lai chuyển khoản có dấu hiệu chỉnh sửa Photoshop! Tuyệt đối không hoàn tiền!");
      } catch {
        appendElderBubble("bot", `Bot ${state.elderChannel} · Lỗi`, "⚠️ Lỗi khi gửi ảnh biên lai đi giám định.", true);
      }
    });
  }

  async function sendElderDeepfakeWav(triggerBtn = null) {
    return withButtonBusy(triggerBtn, "Đang phân tích .wav...", async () => {
      try {
        if (!state.groupId) await quickPairFamily();
        appendElderBubble("user", "Ba/Mẹ (TELEGRAM · Voice .wav)", "🎙️ [Đã chuyển tiếp ghi âm: ghi_am_cong_an_deepfake.wav]");

        const resp = await postJsonSafe(
          "/api/bot/simulate/telegram",
          {
            message: {
              chat: { id: state.elderChatId },
              from: { first_name: "Ba/Mẹ" },
              caption: "Có người xưng Công an gọi giọng rất giống người thật yêu cầu chuyển tiền gấp",
              demoAudioWavBase64: buildDemoDeepfakeWavBase64(),
              fileName: "ghi_am_cong_an_deepfake.wav",
            },
            familyGroupId: state.groupId,
          },
          { fallbackUrl: "/webhooks/telegram" },
        );

        if (!resp.ok || !resp.data) {
          appendElderBubble("bot", "Bot TELEGRAM · Lỗi", `⚠️ ${resp.errorMessage}`, true);
          return;
        }
        appendElderBubble(
          "bot",
          "Bot TELEGRAM · WAV Deepfake",
          safeStr(resp.data.replyText, "Đã giám định tệp ghi âm."),
          true,
        );
        speakAlert("Cảnh báo nguy cơ giọng nói giả mạo Deepfake AI! Bác hãy cúp máy ngay và gọi lại bằng số điện thoại thường cho con!");
      } catch {
        appendElderBubble("bot", "Bot TELEGRAM · Lỗi", "⚠️ Lỗi khi phân tích tệp ghi âm .wav.", true);
      }
    });
  }

  // ========================================================================
  // TAB 4: TELCO FAKE BTS SMS GUARD & META MESSENGER WEBHOOK
  // ========================================================================
  async function runTelcoSmsTest(triggerBtn = null) {
    const submitBtn = triggerBtn || $("btnTelcoSubmit");
    const box = $("telcoResultBox");
    const badge = $("telcoLatencyBadge");

    const smsBody = String($("telcoSmsBody")?.value ?? "").trim();
    const senderBrandname = String($("telcoBrandname")?.value ?? "").trim() || "UNKNOWN";

    if (!smsBody) {
      if (badge) {
        badge.className = "status-chip warn";
        badge.textContent = "Thiếu nội dung SMS";
      }
      if (box) {
        box.classList.remove("hidden");
        box.className = "info-banner danger";
        box.textContent = "⚠️ Vui lòng nhập nội dung tin nhắn SMS cần kiểm tra trước khi quét.";
      }
      return;
    }

    return withButtonBusy(submitBtn, "Đang quét SMS...", async () => {
      try {
        const resp = await postJsonSafe("/webhooks/sms-telco", {
          carrier: $("telcoCarrier")?.value || "VIETTEL",
          senderBrandname,
          networkTech: $("telcoNetworkTech")?.value || "2G_GSM",
          btsCellMismatch: Boolean($("telcoBtsMismatch")?.checked),
          senderRouteUnverified: Boolean($("telcoRouteUnverified")?.checked),
          smsBody,
        });

        if (!resp.ok || !resp.data || resp.data.ok === false) {
          if (badge) {
            badge.className = "status-chip danger";
            badge.textContent = "Lỗi quét SMS";
          }
          if (box) {
            box.classList.remove("hidden");
            box.className = "info-banner danger";
            box.textContent = `⚠️ Không thể quét SMS: ${resp.errorMessage || "Máy chủ trả về phản hồi không hợp lệ."}`;
          }
          return;
        }

        const res = resp.data;
        const action = safeStr(res.action, "DELIVER_WITH_WARNING");
        const latencyMs = safeNum(res.latencyMs, 1);
        const riskScore = safeNum(res.riskScore, 0);
        const spoofDetected = Boolean(res.spoofDetected);
        const isWarn = !spoofDetected && riskScore >= 28;
        const bannerText = safeStr(res.recommendedCarrierBanner, "Đã hoàn tất quét tin nhắn SMS tại tầng nhà mạng.");
        const reasons = Array.isArray(res.reasons) && res.reasons.length > 0
          ? res.reasons.map((r) => safeStr(r, "")).filter(Boolean).join(" · ")
          : "Không phát hiện bất thường.";
        const auditHash = safeStr(res.auditHash, "—");

        if (badge) {
          badge.className = `status-chip ${spoofDetected ? "danger" : isWarn ? "warn" : "online"}`;
          badge.textContent = `${action} · ${latencyMs}ms`;
        }
        if (box) {
          box.classList.remove("hidden");
          box.className = `info-banner ${spoofDetected || isWarn ? "danger" : ""}`;
          box.textContent = `${bannerText} | Risk: ${riskScore}/100 | Brandname: ${safeStr(res.senderBrandname, senderBrandname)} | Lý do: ${reasons} | SHA-256: ${auditHash}`;
        }
      } catch {
        if (badge) {
          badge.className = "status-chip danger";
          badge.textContent = "Lỗi kết nối";
        }
        if (box) {
          box.classList.remove("hidden");
          box.className = "info-banner danger";
          box.textContent = "⚠️ Có lỗi ngoài dự kiến khi quét SMS nhà mạng. Vui lòng thử lại.";
        }
      }
    });
  }

  async function runMessengerTest(asReceipt = false, triggerBtn = null) {
    const submitBtn = triggerBtn || $("btnMessengerSubmit");
    const badge = $("messengerStatusBadge");
    const out = $("messengerOutputBox");

    const textInput = String($("messengerTextInput")?.value ?? "").trim();
    if (!asReceipt && !textInput) {
      if (badge) {
        badge.className = "status-chip warn";
        badge.textContent = "Thiếu nội dung";
      }
      if (out) {
        out.classList.remove("hidden");
        out.textContent = "⚠️ Vui lòng nhập nội dung tin nhắn Messenger cần kiểm tra trước khi gửi.";
      }
      return;
    }

    return withButtonBusy(submitBtn, asReceipt ? "Đang giám định bill..." : "Đang phân tích Messenger...", async () => {
      try {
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
              text: textInput,
              familyGroupId: state.groupId,
            };

        const resp = await postJsonSafe("/api/bot/simulate/messenger", payload, {
          fallbackUrl: "/webhooks/messenger",
        });

        if (!resp.ok || !resp.data || resp.data.ok === false || !resp.data.verdict) {
          if (badge) {
            badge.className = "status-chip danger";
            badge.textContent = `LỖI (${resp.status || "NETWORK"})`;
          }
          if (out) {
            out.classList.remove("hidden");
            out.textContent = `⚠️ Không thể xử lý tin nhắn Meta Messenger.\n• Chi tiết: ${resp.errorMessage || "Phản hồi từ webhook không hợp lệ."}\n• Gợi ý: Kiểm tra lại nội dung hoặc thử bấm lại nút gửi.`;
          }
          return;
        }

        const res = resp.data;
        const verdict = safeStr(res.verdict, "ALLOW");
        const riskScore = safeNum(res.riskScore, 0);
        const latencyMs = safeNum(res.latencyMs, 1);
        const replyText = safeStr(res.replyText, "Đã hoàn tất phân tích tin nhắn Messenger.");
        const auditHash = safeStr(res.auditHash, "—");
        const cascadeLabel = res.familyCascadeAlert && typeof res.familyCascadeAlert === "object"
          ? `ĐÃ BÁO ĐỘNG ĐỎ TỚI MÁY CON (${safeStr(res.familyCascadeAlert.groupId, state.groupId || "Vòng Tay Gia Đình")})`
          : "Chưa kích hoạt";

        if (badge) {
          badge.className = `status-chip ${riskScore >= 60 ? "danger" : riskScore >= 28 ? "warn" : "online"}`;
          badge.textContent = `${verdict} (${riskScore}/100 · ${latencyMs}ms)`;
        }
        if (out) {
          out.classList.remove("hidden");
          out.textContent = `${replyText}\n\n• Audit SHA-256: ${auditHash}\n• Family Cascade: ${cascadeLabel}`;
        }
      } catch {
        if (badge) {
          badge.className = "status-chip danger";
          badge.textContent = "Lỗi xử lý";
        }
        if (out) {
          out.classList.remove("hidden");
          out.textContent = "⚠️ Lỗi không mong muốn khi gọi Meta Messenger Guard. Vui lòng thử lại.";
        }
      }
    });
  }

  async function fetchPrometheusMetrics(triggerBtn = null) {
    const btn = triggerBtn || $("btnFetchMetrics");
    const box = $("metricsPreviewBox");
    return withButtonBusy(btn, "Đang tải /metrics...", async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10000);
      try {
        const res = await fetch(resolveBotUrl("/metrics"), { signal: controller.signal });
        const txt = await res.text();
        if (!res.ok) {
          if (box) box.textContent = `⚠️ Không thể tải /metrics (HTTP ${res.status}).`;
          return;
        }
        if (box) box.textContent = safeStr(txt, "Chưa có dữ liệu Prometheus metrics.");
      } catch {
        if (box) box.textContent = "⚠️ Không thể kết nối tới endpoint /metrics. Vui lòng thử lại.";
      } finally {
        clearTimeout(timer);
      }
    });
  }

  async function triggerGuardianPanicLock(triggerBtn = null) {
    const btn = triggerBtn || $("btnGuardianPanicLock");
    const box = $("panicLockResult");
    return withButtonBusy(btn, "Đang khóa khẩn cấp...", async () => {
      try {
        const resp = await postJsonSafe("/api/bot/family/panic-lock", {
          account: "990000000101",
          groupId: state.groupId,
          reason: "Con kích hoạt đóng băng khẩn cấp 24h từ Vòng Tay Gia Đình",
        });
        if (box) box.classList.remove("hidden");
        if (!resp.ok || !resp.data?.success || !resp.data?.data) {
          if (box) {
            box.className = "info-banner danger";
            box.textContent = `⚠️ Không thể kích hoạt Panic Lock: ${resp.errorMessage || "Vui lòng thử lại."}`;
          }
          return;
        }
        const d = resp.data.data;
        if (box) {
          box.className = "info-banner danger";
          box.textContent = `🔒 ĐÃ ĐÓNG BĂNG TÀI KHOẢN ${safeStr(d.accountMasked, "9900***0101")} TRONG 24H! Mã niêm phong: ${safeStr(d.freezeCode, "PANIC-24H")} (${d.viaLiveBackend ? "LIVE M3 :4002" : "LOCAL FALLBACK"})`;
        }
      } catch {
        if (box) {
          box.classList.remove("hidden");
          box.className = "info-banner danger";
          box.textContent = "⚠️ Lỗi khi kích hoạt đóng băng khẩn cấp 24h. Vui lòng thử lại.";
        }
      }
    });
  }

  // ========================================================================
  // TAB 2: ENTERPRISE SLACK / DISCORD AI-DLP GUARD
  // ========================================================================
  async function runEnterpriseScan(triggerBtn = null) {
    const submitBtn = triggerBtn || $("btnEnterpriseSubmit");
    const text = String($("enterpriseChatInput")?.value ?? "").trim();
    const card = $("enterpriseResultCard");
    const badge = $("entSourceBadge");

    if (!text) {
      if (card) card.classList.remove("hidden");
      if ($("entResultTitle")) $("entResultTitle").textContent = "⚠️ Thiếu nội dung kiểm duyệt";
      if ($("entResultMeta")) $("entResultMeta").textContent = "Vui lòng nhập tin nhắn Slack/Discord hoặc đoạn mã nguồn cần quét.";
      if ($("entResultBlocks")) $("entResultBlocks").textContent = "";
      return;
    }

    return withButtonBusy(submitBtn, "Đang quét AI-DLP...", async () => {
      try {
        const isSlack = state.entPlatform === "SLACK";
        const endpoint = isSlack ? "/api/bot/simulate/slack" : "/webhooks/discord";
        const payload = isSlack
          ? { type: "event_callback", event: { channel: "engineering-prod", user: "dev.an", text } }
          : { type: 2, data: { name: "code-audit", options: [{ name: "content", value: text }] } };

        const resp = await postJsonSafe(endpoint, payload, {
          fallbackUrl: isSlack ? "/webhooks/slack" : undefined,
        });

        if (!resp.ok || !resp.data) {
          if (badge) {
            badge.className = "status-chip danger";
            badge.textContent = `Lỗi (${resp.status || "NETWORK"})`;
          }
          if (card) card.classList.remove("hidden");
          if ($("entResultTitle")) $("entResultTitle").textContent = `⚠️ Không thể quét ${state.entPlatform}`;
          if ($("entResultMeta")) $("entResultMeta").textContent = resp.errorMessage;
          if ($("entResultBlocks")) $("entResultBlocks").textContent = "";
          return;
        }

        const res = resp.data;
        if (badge) {
          badge.className = `status-chip ${res.viaLiveBackend ? "online" : ""}`;
          badge.textContent = res.viaLiveBackend ? "● LIVE M2 :4001" : "⚡ LOCAL SHIELD";
        }

        if (card) card.classList.remove("hidden");
        const verdict = safeStr(res.verdict, "ALLOW");
        const riskScore = safeNum(res.riskScore, 0);
        const dlpCount = safeNum(res.dlpCount, 0);
        const codeCount = safeNum(res.codeCount, 0);
        const auditHash = safeStr(res.auditHash, "—");

        if ($("entResultTitle")) {
          $("entResultTitle").textContent = `${state.entPlatform} Guard Verdict: ${verdict} (Risk ${riskScore}/100 · DLP=${dlpCount} · CodeSAST=${codeCount})`;
        }
        if ($("entResultMeta")) $("entResultMeta").textContent = `Audit SHA-256: ${auditHash}`;
        if ($("entResultBlocks")) {
          const blocksPayload = isSlack ? (res.blocks ?? res) : (res.data?.embeds ?? res);
          $("entResultBlocks").textContent = JSON.stringify(blocksPayload, null, 2);
        }
      } catch {
        if (card) card.classList.remove("hidden");
        if ($("entResultTitle")) $("entResultTitle").textContent = "⚠️ Lỗi khi quét AI-DLP & Code SAST";
        if ($("entResultMeta")) $("entResultMeta").textContent = "Vui lòng thử lại sau giây lát.";
        if ($("entResultBlocks")) $("entResultBlocks").textContent = "";
      }
    });
  }

  // ========================================================================
  // TAB 3: LIVE STATUS MONITOR & HMAC SIGNATURE TESTER
  // ========================================================================
  async function refreshLiveStatus(triggerBtn = null) {
    return withButtonBusy(triggerBtn, "Đang làm mới...", async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);
      try {
        const res = await fetch("/api/bot/status", { signal: controller.signal });
        if (!res.ok) return;
        const json = await res.json();
        if (!json || !json.success) return;

        const m2On = Boolean(json.backends?.m2?.online);
        const m3On = Boolean(json.backends?.m3?.online);
        const m2Ms = safeNum(json.backends?.m2?.latencyMs, 0);
        const m3Ms = safeNum(json.backends?.m3?.latencyMs, 0);

        if ($("badgeM2")) {
          $("badgeM2").className = `status-chip ${m2On ? "online" : ""}`;
          $("badgeM2").innerHTML = `<i class="dot"></i> M2 :4001 ${m2On ? "LIVE" : "Fallback"}`;
        }
        if ($("badgeM3")) {
          $("badgeM3").className = `status-chip ${m3On ? "online" : ""}`;
          $("badgeM3").innerHTML = `<i class="dot"></i> M3 :4002 ${m3On ? "LIVE" : "Fallback"}`;
        }

        const grid = $("liveStatusGrid");
        if (grid && json.channels) {
          const ch = json.channels;
          const groupsCount = safeNum(json.familyHub?.groupsCount, 0);
          const alertsCount = safeNum(json.familyHub?.alertsCount, 0);
          grid.innerHTML = [
            `<div class="status-box"><strong>M2 AI-Defense (:4001)</strong><span>${m2On ? `🟢 ONLINE (${m2Ms}ms)` : "🟡 Local Fallback (<5ms)"}</span></div>`,
            `<div class="status-box"><strong>M3 Anti-Scam (:4002)</strong><span>${m3On ? `🟢 ONLINE (${m3Ms}ms)` : "🟡 Local Fallback (<5ms)"}</span></div>`,
            `<div class="status-box"><strong>Telegram Bot (.wav)</strong><span>Webhook: /webhooks/telegram · Polling: ${ch.telegram?.livePollingActive ? "ON" : "Ready"}</span></div>`,
            `<div class="status-box"><strong>Zalo OA v3</strong><span>Webhook: /webhooks/zalo · Secret: ${ch.zalo?.oaSecretEnforced ? "Enforced" : "Dev Open"}</span></div>`,
            `<div class="status-box"><strong>Meta Messenger</strong><span>Webhook: /webhooks/messenger · X-Hub-Signature-256</span></div>`,
            `<div class="status-box"><strong>Telco BTS SMS Guard</strong><span>/webhooks/sms-telco · Viettel/VNPT/MobiFone (&lt;5ms)</span></div>`,
            `<div class="status-box"><strong>Slack AI-DLP</strong><span>Webhook: /webhooks/slack · HMAC + 5m Anti-Replay</span></div>`,
            `<div class="status-box"><strong>Family Hub &amp; /metrics</strong><span>${groupsCount} nhóm · ${alertsCount} cảnh báo · Prometheus ON</span></div>`,
          ].join("");
        }
      } catch {
        // ignore transient polling failure
      } finally {
        clearTimeout(timer);
      }
    });
  }

  async function runHmacTest(forceTamper = false, triggerBtn = null) {
    const btn = triggerBtn || (forceTamper ? $("btnHmacTamper") : $("btnHmacSubmit"));
    const out = $("hmacOutputBox");

    return withButtonBusy(btn, "Đang kiểm định...", async () => {
      try {
        const candidateInput = $("hmacCandidate");
        const candidate = forceTamper
          ? "v0=0000000000000000deadbeef_forged_signature"
          : String(candidateInput?.value ?? "").trim();
        if (forceTamper && candidateInput) candidateInput.value = candidate;

        const resp = await postJsonSafe("/api/bot/verify-hmac-demo", {
          protocol: $("hmacProtocol")?.value || "SLACK",
          secret: $("hmacSecret")?.value || "hackathon-2026-secret",
          payload: $("hmacPayload")?.value || '{"text":"test"}',
          candidateSignature: candidate,
        });

        if (!out) return;
        out.classList.remove("hidden");
        if (!resp.ok || !resp.data || !resp.data.success) {
          out.className = "info-banner danger";
          out.textContent = `⚠️ Không thể kiểm định chữ ký HMAC: ${resp.errorMessage || "Vui lòng thử lại."}`;
          return;
        }
        const res = resp.data;
        const isValid = Boolean(res.valid);
        out.className = `info-banner ${isValid ? "" : "danger"}`;
        out.textContent = `${isValid ? "✅ CHỮ KÝ HỢP LỆ (PASS)" : "🚨 CHỮ KÝ GIẢ MẠO BỊ TỪ CHỐI (401 FAIL)"} · Protocol: ${safeStr(res.protocol, "SLACK")} · Expected: ${safeStr(res.expectedSignature, "—")}`;
      } catch {
        if (out) {
          out.classList.remove("hidden");
          out.className = "info-banner danger";
          out.textContent = "⚠️ Lỗi khi kiểm định chữ ký HMAC. Vui lòng thử lại.";
        }
      }
    });
  }

  function connectSse() {
    if (typeof EventSource === "undefined") return;
    try {
      const es = new EventSource("/api/bot/stream");
      es.addEventListener("hello", () => {
        if ($("badgeSse")) {
          $("badgeSse").className = "status-chip online";
          $("badgeSse").innerHTML = `<i class="dot"></i> SSE Live`;
        }
      });
      es.addEventListener("family_alert", (e) => {
        try {
          showGuardianEmergency(JSON.parse(e.data));
        } catch {
          // ignore malformed SSE event
        }
      });
    } catch {
      // ignore SSE error in restricted contexts
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tabName;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("panelFamily")?.classList.toggle("active", tabName === "family");
    $("panelEnterprise")?.classList.toggle("active", tabName === "enterprise");
    $("panelConfig")?.classList.toggle("active", tabName === "config");
    $("panelMessengerTelco")?.classList.toggle("active", tabName === "messengerTelco");
  }

  function bindEnterSubmit(inputEl, formEl, isTextarea = false) {
    if (!inputEl || !formEl) return;
    inputEl.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key !== "Enter") return;
      if (isTextarea && (e.shiftKey || e.ctrlKey || e.metaKey || e.altKey)) return;
      e.preventDefault();
      if (typeof formEl.requestSubmit === "function") {
        formEl.requestSubmit();
      } else {
        formEl.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
      }
    });
  }

  function init() {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.addEventListener("click", () => switchTab(b.dataset.tab));
    });

    const applyTheme = (theme) => {
      const next = theme === "dark" ? "dark" : "light";
      document.body.dataset.theme = next;
      if ($("btnToggleTheme")) {
        $("btnToggleTheme").textContent = next === "dark" ? "☀️ Chế độ sáng ấm" : "🌙 Chế độ tối dịu";
      }
    };

    $("btnToggleTheme")?.addEventListener("click", () => {
      applyTheme(document.body.dataset.theme === "dark" ? "light" : "dark");
    });

    window.addEventListener("message", (event) => {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === "trustshield-theme") {
        applyTheme(event.data.theme);
      }
    });

    $("btnToggleTts")?.addEventListener("click", () => {
      state.ttsEnabled = !state.ttsEnabled;
      $("btnToggleTts")?.classList.toggle("active", state.ttsEnabled);
      if ($("btnToggleTts")) {
        $("btnToggleTts").textContent = state.ttsEnabled ? "🔊 Đọc to tiếng Việt: BẬT" : "🔇 Đọc to tiếng Việt: TẮT";
      }
    });

    document.querySelectorAll("[data-channel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.elderChannel = btn.dataset.channel;
        document.querySelectorAll("[data-channel]").forEach((b) => b.classList.toggle("active", b === btn));
        quickPairFamily();
      });
    });

    $("btnQuickPair")?.addEventListener("click", () => quickPairFamily($("btnQuickPair")));
    $("btnDemoPoliceApk")?.addEventListener("click", () =>
      sendElderText(
        "Tôi là cán bộ Công an kinh tế, lệnh bắt tạm giam đã ký. Giữ bí mật tuyệt đối, tải https://vneid-capnhat.example/VNeID.apk và chuyển gấp 15 triệu!",
        $("btnDemoPoliceApk"),
      ),
    );
    $("btnDemoDeepfakeWav")?.addEventListener("click", () => sendElderDeepfakeWav($("btnDemoDeepfakeWav")));
    $("btnDemoFakeBill")?.addEventListener("click", () => sendElderFakeReceipt($("btnDemoFakeBill")));
    $("btnDemoPhishLink")?.addEventListener("click", () =>
      sendElderText("/url https://vietcombamk-verify.top/login", $("btnDemoPhishLink")),
    );
    $("btnDemoDojo")?.addEventListener("click", () => sendElderText("/dojo", $("btnDemoDojo")));
    $("btnDemoSos")?.addEventListener("click", () => sendElderText("/sos", $("btnDemoSos")));

    $("formElderSend")?.addEventListener("submit", (e) => {
      e.preventDefault();
      sendElderText($("elderMessageInput")?.value || "", $("btnElderSend"));
    });
    bindEnterSubmit($("elderMessageInput"), $("formElderSend"), false);

    $("btnGuardianPanicLock")?.addEventListener("click", () => triggerGuardianPanicLock($("btnGuardianPanicLock")));

    // Tab 2 Enterprise
    document.querySelectorAll("[data-ent-platform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.entPlatform = btn.dataset.entPlatform;
        document.querySelectorAll("[data-ent-platform]").forEach((b) => b.classList.toggle("active", b === btn));
      });
    });

    $("btnEntSampleDlp")?.addEventListener("click", () => {
      if ($("enterpriseChatInput")) {
        $("enterpriseChatInput").value =
          "Hồ sơ mô phỏng NĐ 13: CCCD 079000000101, SĐT 0600000101, OpenAI sk-proj-DemoSecretKey99887766554433, AWS AKIAIOSFODNN7EXAMPLE, DB postgres://admin:pass@10.0.0.2/core";
      }
      runEnterpriseScan($("btnEntSampleDlp"));
    });
    $("btnEntSampleCode")?.addEventListener("click", () => {
      if ($("enterpriseChatInput")) {
        $("enterpriseChatInput").value =
          'import axois from "axois";\nconst q = `SELECT * FROM users WHERE id = \'${req.query.id}\'`;\neval(req.body.expr);';
      }
      runEnterpriseScan($("btnEntSampleCode"));
    });
    $("btnEntSampleSafe")?.addEventListener("click", () => {
      if ($("enterpriseChatInput")) {
        $("enterpriseChatInput").value = "Cuộc họp review kiến trúc bảo mật diễn ra lúc 14:00 hôm nay.";
      }
      runEnterpriseScan($("btnEntSampleSafe"));
    });
    $("formEnterpriseScan")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runEnterpriseScan($("btnEnterpriseSubmit"));
    });
    bindEnterSubmit($("enterpriseChatInput"), $("formEnterpriseScan"), true);

    // Tab 3 Status, HMAC & Prometheus
    $("btnRefreshStatus")?.addEventListener("click", () => refreshLiveStatus($("btnRefreshStatus")));
    $("btnFetchMetrics")?.addEventListener("click", () => fetchPrometheusMetrics($("btnFetchMetrics")));
    $("formHmacTester")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runHmacTest(false, $("btnHmacSubmit"));
    });
    $("btnHmacTamper")?.addEventListener("click", () => runHmacTest(true, $("btnHmacTamper")));
    bindEnterSubmit($("hmacSecret"), $("formHmacTester"), false);
    bindEnterSubmit($("hmacCandidate"), $("formHmacTester"), false);
    bindEnterSubmit($("hmacPayload"), $("formHmacTester"), true);

    // Tab 4 Meta Messenger & Telco BTS SMS Guard
    $("btnTelcoPresetVcb")?.addEventListener("click", () => {
      if ($("telcoCarrier")) $("telcoCarrier").value = "VIETTEL";
      if ($("telcoBrandname")) $("telcoBrandname").value = "Vietcombank";
      if ($("telcoNetworkTech")) $("telcoNetworkTech").value = "2G_GSM";
      if ($("telcoBtsMismatch")) $("telcoBtsMismatch").checked = true;
      if ($("telcoRouteUnverified")) $("telcoRouteUnverified").checked = true;
      if ($("telcoSmsBody")) {
        $("telcoSmsBody").value = "[Vietcombank] Tai khoan sap bi khoa do chua cap nhat sinh trac hoc. Truy cap https://vietcombamk-verify.top ngay!";
      }
      runTelcoSmsTest($("btnTelcoPresetVcb"));
    });
    $("btnTelcoPresetVneid")?.addEventListener("click", () => {
      if ($("telcoCarrier")) $("telcoCarrier").value = "VNPT";
      if ($("telcoBrandname")) $("telcoBrandname").value = "VNeID";
      if ($("telcoNetworkTech")) $("telcoNetworkTech").value = "2G_GSM";
      if ($("telcoBtsMismatch")) $("telcoBtsMismatch").checked = true;
      if ($("telcoRouteUnverified")) $("telcoRouteUnverified").checked = true;
      if ($("telcoSmsBody")) {
        $("telcoSmsBody").value = "[VNeID] Yeu cau nang cap dinh danh muc 2 khan cap, tai file https://vneid-capnhat.example/VNeID.apk";
      }
      runTelcoSmsTest($("btnTelcoPresetVneid"));
    });
    $("btnTelcoPresetUnknown")?.addEventListener("click", () => {
      if ($("telcoCarrier")) $("telcoCarrier").value = "VIETTEL";
      if ($("telcoBrandname")) $("telcoBrandname").value = "VCB-Verify";
      if ($("telcoNetworkTech")) $("telcoNetworkTech").value = "2G_GSM";
      if ($("telcoBtsMismatch")) $("telcoBtsMismatch").checked = false;
      if ($("telcoRouteUnverified")) $("telcoRouteUnverified").checked = false;
      if ($("telcoSmsBody")) {
        $("telcoSmsBody").value = "TÀI KHOẢN QUÝ KHÁCH ĐÃ BỊ KHÓA. Xác minh ngay để không bị phong tỏa!";
      }
      runTelcoSmsTest($("btnTelcoPresetUnknown"));
    });
    $("btnTelcoPresetClean")?.addEventListener("click", () => {
      if ($("telcoCarrier")) $("telcoCarrier").value = "VIETTEL";
      if ($("telcoBrandname")) $("telcoBrandname").value = "Vietcombank";
      if ($("telcoNetworkTech")) $("telcoNetworkTech").value = "4G_LTE";
      if ($("telcoBtsMismatch")) $("telcoBtsMismatch").checked = false;
      if ($("telcoRouteUnverified")) $("telcoRouteUnverified").checked = false;
      if ($("telcoSmsBody")) {
        $("telcoSmsBody").value = "SD TK 102***889 +2,500,000 VND luc 09:15. So du kha dung 18,400,000 VND. Cam on quy khach.";
      }
      runTelcoSmsTest($("btnTelcoPresetClean"));
    });
    $("formTelcoSms")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runTelcoSmsTest($("btnTelcoSubmit"));
    });
    bindEnterSubmit($("telcoBrandname"), $("formTelcoSms"), false);
    bindEnterSubmit($("telcoSmsBody"), $("formTelcoSms"), true);

    $("btnMsgPresetPhish")?.addEventListener("click", () => {
      if ($("messengerTextInput")) {
        $("messengerTextInput").value = "Nhan vien MBBank thong bao tai khoan sap bi khoa, bam https://mbbamk-login.top va doc ma OTP de huy phi thuong nien!";
      }
      runMessengerTest(false, $("btnMsgPresetPhish"));
    });
    $("btnMsgPresetBill")?.addEventListener("click", () => runMessengerTest(true, $("btnMsgPresetBill")));
    $("btnMsgPresetSafe")?.addEventListener("click", () => {
      if ($("messengerTextInput")) {
        $("messengerTextInput").value = "Chao ban, cuoi tuan nay gia dinh minh an com luc may gio?";
      }
      runMessengerTest(false, $("btnMsgPresetSafe"));
    });
    $("formMessengerTest")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runMessengerTest(false, $("btnMessengerSubmit"));
    });
    bindEnterSubmit($("messengerTextInput"), $("formMessengerTest"), true);

    connectSse();
    refreshLiveStatus();
    quickPairFamily();
    setInterval(() => refreshLiveStatus(null), 12000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
