/**
 * TrustShield.ai — Main UI Wiring for Live Voice & Job Scam Guard (:4011)
 * - 100% DOM ID đồng bộ với index.html, không innerHTML không kiểm soát, không lưu API Key xuống storage.
 */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  // Trạng thái phiên làm việc (chỉ giữ trong RAM)
  const state = {
    sessionId: "call-" + Date.now().toString(36),
    captureMode: "EXTERNAL_MIC",
    voiceAlarmEnabled: true,
    darkTheme: false,
    jobSamples: [],
    turnHistory: [],
  };

  function showToast(msg) {
    const el = $("toastBox");
    if (!el) return;
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add("hidden"), 3800);
  }

  function buildAiHeaders() {
    const headers = { "Content-Type": "application/json" };
    const keyInput = $("byokApiKeyInput");
    const keyVal = keyInput ? keyInput.value.trim() : "";
    if (keyVal.length >= 10) {
      headers["X-AI-Api-Key"] = keyVal;
    }
    return headers;
  }

  function getSelectedAiProvider() {
    const sel = $("aiProviderSelect");
    return sel ? sel.value : "auto";
  }

  function formatVndMillions(vnd) {
    if (typeof vnd !== "number" || !Number.isFinite(vnd)) return "—";
    return (vnd / 1000000).toFixed(1) + " triệu/tháng";
  }

  // --- Tabs Navigation ---
  const tabButtons = [$("tabBtnLiveCall"), $("tabBtnJobScam"), $("tabBtnLogsApi"), $("tabBtnMeet")];
  const panels = [$("panelLiveCall"), $("panelJobScam"), $("panelLogsApi"), $("panelMeet")];

  function switchTab(targetPanelId) {
    for (let i = 0; i < tabButtons.length; i++) {
      const btn = tabButtons[i];
      if (!btn) continue;
      const active = btn.getAttribute("data-tab") === targetPanelId;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (let i = 0; i < panels.length; i++) {
      const p = panels[i];
      if (!p) continue;
      p.classList.toggle("hidden", p.id !== targetPanelId);
    }
    if (targetPanelId === "panelLogsApi") {
      loadLogsAndSessions();
    }
  }

  tabButtons.forEach((btn) => {
    if (!btn) return;
    btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
  });

  // --- Theme & Voice Alarm Toggles ---
  $("btnToggleTheme")?.addEventListener("click", () => {
    state.darkTheme = !state.darkTheme;
    document.documentElement.setAttribute("data-theme", state.darkTheme ? "dark" : "light");
    $("btnToggleTheme").textContent = state.darkTheme ? "Chế độ sáng ấm" : "Chế độ tối dịu";
  });

  $("btnToggleVoiceAlarm")?.addEventListener("click", () => {
    state.voiceAlarmEnabled = !state.voiceAlarmEnabled;
    const btn = $("btnToggleVoiceAlarm");
    btn.setAttribute("aria-pressed", state.voiceAlarmEnabled ? "true" : "false");
    btn.textContent = state.voiceAlarmEnabled ? "Cảnh báo giọng nói: Bật" : "Cảnh báo giọng nói: Tắt";
  });

  // Khóa AI dùng chung: lưu và đồng bộ ở ai-key-sync.js, ở đây chỉ hiện lên ô nhập.
  const sharedAi = window.TrustShieldAiKey;

  function syncAiKeyFromSession() {
    const config = sharedAi.get();
    const keyInp = $("byokApiKeyInput");
    const provSel = $("aiProviderSelect");
    if (keyInp && keyInp.value.trim() !== (config?.key ?? "")) keyInp.value = config?.key ?? "";
    if (provSel && provSel.value !== "offline") provSel.value = config?.provider ?? "auto";
  }

  function saveAiKeyToSession() {
    const key = $("byokApiKeyInput")?.value.trim() || "";
    if (!key) return sharedAi.clear();
    // Đang gõ dở thì chưa lưu: save() tự bỏ qua khóa chưa đúng dạng.
    sharedAi.save({ key, provider: $("aiProviderSelect")?.value ?? "" });
  }

  sharedAi.subscribe(syncAiKeyFromSession);
  $("byokApiKeyInput")?.addEventListener("change", saveAiKeyToSession);
  $("byokApiKeyInput")?.addEventListener("input", (event) => {
    if (sharedAi.detect(event.target.value.trim())) saveAiKeyToSession();
  });
  $("aiProviderSelect")?.addEventListener("change", () => {
    if ($("aiProviderSelect").value !== "offline" && $("byokApiKeyInput")?.value.trim()) saveAiKeyToSession();
  });

  $("btnClearApiKey")?.addEventListener("click", () => {
    sharedAi.clear();
    syncAiKeyFromSession();
    if ($("aiTestResultText")) $("aiTestResultText").textContent = "Đã xóa khóa khỏi phiên, ở mọi ứng dụng đang mở.";
    showToast("Đã xóa khóa khỏi phiên.");
  });

  $("btnTestAiKey")?.addEventListener("click", async () => {
    const statusEl = $("aiTestResultText");
    if (statusEl) statusEl.textContent = "Đang kiểm tra kết nối AI...";
    saveAiKeyToSession();
    try {
      const res = await fetch("./api/v1/voice-job/ai/test-key", {
        method: "POST",
        headers: buildAiHeaders(),
        body: JSON.stringify({ provider: getSelectedAiProvider() }),
      });
      const data = await res.json();
      if (statusEl) {
        statusEl.textContent = data.ok
          ? "Kết nối thành công: " + data.provider + " (" + data.model + ") · " + data.latencyMs + " ms"
          : (data.message || "Chưa kết nối được AI ngoài — đang dùng lõi nội bộ.");
      }
      showToast(data.ok ? "Kết nối AI thành công (" + data.latencyMs + " ms)" : (data.message || "Dùng lõi nội bộ"));
    } catch {
      if (statusEl) statusEl.textContent = "Lỗi mạng khi kiểm tra kết nối AI.";
    }
  });

  $("btnEmergencyHangupBank")?.addEventListener("click", () => {
    audioCtrl.stopCapture();
    updateCaptureUi(false);
    const msg =
      "Đã dừng thu âm an toàn. Hãy cúp máy cuộc gọi nghi ngờ ngay lập tức và tự bấm gọi tổng đài in sau thẻ ngân hàng hoặc 113 / Cục A05 (069.219.4053).";
    showToast(msg);
    if (state.voiceAlarmEnabled) {
      window.TrustShieldLiveCall.speakVietnameseAlert(
        "Vui lòng cúp máy ngay lập tức, không chuyển tiền, không đọc mã ô tê pê và gọi số tổng đài in sau thẻ ngân hàng hoặc 113.",
      );
    }
  });

  syncAiKeyFromSession();

  // --- Load Initial AI Status & Job Samples ---
  async function loadInitialStatus() {
    try {
      const res = await fetch("./api/v1/voice-job/ai-status");
      const data = await res.json();
      const badge = $("aiEnvStatusBadge");
      if (badge && data.providers) {
        const activeEnv = Object.keys(data.providers).filter((k) => data.providers[k].envConfigured);
        badge.textContent =
          activeEnv.length > 0
            ? "AI API sẵn sàng (" + activeEnv.join(", ") + ")"
            : "Sẵn sàng (Nội bộ DSP+ML · hỗ trợ BYOK)";
        badge.className = "badge safe";
      }
    } catch {
      const badge = $("aiEnvStatusBadge");
      if (badge) badge.textContent = "Đang kết nối cổng :4011";
    }

    try {
      const res = await fetch("./api/v1/voice-job/job-scam/samples");
      const data = await res.json();
      if (Array.isArray(data.samples)) state.jobSamples = data.samples;
    } catch {
      // Fallback handled on click
    }
  }

  // ========================================================================
  // TAB 1: LIVE CALL CONTROLLER & RENDERING
  // ========================================================================

  const audioCtrl = new window.TrustShieldLiveCall.LiveCallAudioController($("audioSpectrumCanvas"), {
    onInterimTranscript: (txt) => {
      const ta = $("manualTranscriptInput");
      if (ta && txt) ta.value = txt;
    },
    onChunkReady: (chunkPayload) => {
      // Canh cuộc gọi dài: đoạn im lặng chỉ phân tích giọng tại chỗ, không tốn lượt AI.
      submitCallChunk({ ...chunkPayload, skipAi: state.meetActive && !chunkPayload.transcriptChunk });
    },
    onStopped: (reason) => {
      updateCaptureUi(false);
      showToast(reason || "Đã dừng thu âm.");
    },
  });

  function updateSessionLabel() {
    const el = $("currentSessionLabel");
    if (el) el.textContent = "Phiên: " + state.sessionId;
  }
  updateSessionLabel();

  function setCaptureModeUi(mode) {
    const displaySupported = window.TrustShieldLiveCall.supportsDisplayAudio();
    const fallbackNote = $("mobileAudioFallbackNote");
    if (mode === "INTERNAL_SYSTEM_AUDIO" && !displaySupported) {
      if (fallbackNote) fallbackNote.classList.remove("hidden");
      showToast("Điện thoại không hỗ trợ getDisplayMedia — tự động gợi ý Chế độ A (Micro loa ngoài) hoặc tải .wav/.m4a.");
      mode = "EXTERNAL_MIC";
    } else if (fallbackNote) {
      fallbackNote.classList.add("hidden");
    }

    state.captureMode = mode;
    audioCtrl.setCaptureMode(mode);
    const btnA = $("btnModeExternalMic");
    const btnB = $("btnModeSystemAudio");
    if (btnA) {
      btnA.classList.toggle("active", mode === "EXTERNAL_MIC");
      btnA.setAttribute("aria-pressed", mode === "EXTERNAL_MIC" ? "true" : "false");
    }
    if (btnB) {
      btnB.classList.toggle("active", mode === "INTERNAL_SYSTEM_AUDIO");
      btnB.setAttribute("aria-pressed", mode === "INTERNAL_SYSTEM_AUDIO" ? "true" : "false");
    }
    updateCaptureUi(audioCtrl.isRunning);
  }

  function updateCaptureUi(running) {
    const dot = $("captureRecDot");
    const status = $("captureStatusText");
    const startBtn = $("btnStartLiveCapture");
    const stopBtn = $("btnStopLiveCapture");
    const modeLabel =
      state.captureMode === "INTERNAL_SYSTEM_AUDIO"
        ? "Chế độ B (Âm thanh cuộc gọi trên máy)"
        : "Chế độ A (Micro ngoài)";
    if (dot) dot.classList.toggle("live", running);
    if (status) {
      status.textContent = running ? "Đang thu âm trực tiếp · " + modeLabel : "Chưa thu âm · " + modeLabel;
    }
    if (startBtn) startBtn.disabled = running;
    if (stopBtn) stopBtn.disabled = !running;
  }

  $("btnModeExternalMic")?.addEventListener("click", () => setCaptureModeUi("EXTERNAL_MIC"));
  $("btnModeSystemAudio")?.addEventListener("click", () => setCaptureModeUi("INTERNAL_SYSTEM_AUDIO"));

  async function beginLiveCapture() {
    try {
      await audioCtrl.startCapture();
      updateCaptureUi(true);
      showToast("Đã bật thu âm bảo vệ thời gian thực.");
    } catch (err) {
      updateCaptureUi(false);
      showToast("Không thể bắt đầu thu âm: " + (err && err.message ? err.message : String(err)));
    }
  }

  $("btnStartLiveCapture")?.addEventListener("click", () => {
    if (state.captureMode === "INTERNAL_SYSTEM_AUDIO") {
      $("modalSystemAudioConsent")?.classList.remove("hidden");
    } else {
      beginLiveCapture();
    }
  });

  $("btnConsentDeny")?.addEventListener("click", () => {
    $("modalSystemAudioConsent")?.classList.add("hidden");
    showToast("Bạn đã từ chối cấp phép thu âm tab/hệ thống.");
  });

  $("btnConsentAllow")?.addEventListener("click", () => {
    $("modalSystemAudioConsent")?.classList.add("hidden");
    beginLiveCapture();
  });

  $("btnStopLiveCapture")?.addEventListener("click", () => {
    audioCtrl.stopCapture();
    updateCaptureUi(false);
    showToast("Đã dừng thu âm cuộc gọi.");
  });

  $("btnNewCallSession")?.addEventListener("click", () => {
    state.sessionId = "call-" + Date.now().toString(36);
    state.turnHistory = [];
    updateSessionLabel();
    const feed = $("callTranscriptFeed");
    if (feed) {
      feed.textContent = "";
      const d = document.createElement("div");
      d.className = "hint";
      d.textContent = "Đã tạo phiên gọi mới. Sẵn sàng lắng nghe.";
      feed.appendChild(d);
    }
    showToast("Đã khởi tạo phiên gọi mới: " + state.sessionId);
  });

  function renderList(ulEl, items, fallbackText) {
    if (!ulEl) return;
    ulEl.textContent = "";
    const list = Array.isArray(items) && items.length > 0 ? items : [fallbackText];
    for (let i = 0; i < list.length; i++) {
      const li = document.createElement("li");
      li.textContent = String(list[i]);
      ulEl.appendChild(li);
    }
  }

  function renderCallResult(data) {
    if (!data) return;
    const score = Number(data.safetyMeterScore || 0);
    const token = data.safetyColorToken || "safe";

    const rightPane = $("liveCallRightPane");
    if (rightPane) {
      rightPane.className = "bench-right state-" + token;
    }

    const banner = $("safetyVerdictBanner");
    if (banner) banner.className = "verdict-banner " + token;
    if ($("safetyHeadline")) $("safetyHeadline").textContent = data.safetyHeadlineVi || "Chưa ghi nhận nguy hiểm";
    if ($("safetySubtext")) {
      $("safetySubtext").textContent =
        "Mức: " +
        data.safetyLevel +
        " · Lượt #" +
        data.turnIndex +
        " · Chế độ: " +
        (data.captureMode === "INTERNAL_SYSTEM_AUDIO" ? "Âm thanh trên máy" : "Micro ngoài");
    }

    if ($("safetyMeterNumber")) $("safetyMeterNumber").textContent = score + " / 100";
    const fill = $("safetyMeterFill");
    if (fill) {
      fill.style.width = Math.max(0, Math.min(100, score)) + "%";
      fill.className = "meter-fill " + token;
    }

    const dfProb = data.audioDeepfake ? data.audioDeepfake.syntheticVoiceProbability : 0;
    if ($("metricDeepfakeProb")) $("metricDeepfakeProb").textContent = dfProb + "%";
    if ($("metricEscalationCount")) {
      $("metricEscalationCount").textContent =
        (data.nlpAnalysis ? data.nlpAnalysis.escalationStageCount : 0) + " / 5";
    }
    if ($("metricCallProvider")) {
      $("metricCallProvider").textContent = data.aiReasoning ? data.aiReasoning.providerUsed : "offline";
    }

    if (data.audioDeepfake && Array.isArray(data.audioDeepfake.spectrumBands) && !audioCtrl.isRunning) {
      audioCtrl.drawIdleSpectrum(data.audioDeepfake.spectrumBands);
    }

    renderList($("callActionList"), data.threeStepSelfDefense, "Tiếp tục giữ cảnh giác.");
    if ($("callAiSummary")) {
      $("callAiSummary").textContent = data.aiReasoning ? data.aiReasoning.summaryVi : "";
    }
    const combinedFlags = [].concat(
      (data.nlpAnalysis && data.nlpAnalysis.redFlags) || [],
      (data.audioDeepfake && data.audioDeepfake.findings) || [],
    );
    renderList($("callRedFlagsList"), combinedFlags, "Chưa phát hiện dấu hiệu lừa đảo hoặc giọng giả.");
    renderList($("callChallengesList"), data.antiDeepfakeChallenges, "Hỏi câu hỏi bí mật gia đình.");

    // Cập nhật luồng hội thoại phiên
    const transcriptLine = data.nlpAnalysis ? data.nlpAnalysis.redactedTranscript : "";
    if (transcriptLine) {
      state.turnHistory.push({
        turn: data.turnIndex,
        score,
        level: data.safetyLevel,
        text: transcriptLine,
      });
      const feed = $("callTranscriptFeed");
      if (feed) {
        feed.textContent = "";
        for (let i = state.turnHistory.length - 1; i >= 0; i--) {
          const item = state.turnHistory[i];
          const div = document.createElement("div");
          div.className = "turn-item";
          const head = document.createElement("strong");
          head.textContent = "Lượt #" + item.turn + " (" + item.score + "/100 · " + item.level + "): ";
          const body = document.createElement("span");
          body.textContent = item.text;
          div.appendChild(head);
          div.appendChild(body);
          feed.appendChild(div);
        }
      }
    }

    if ($("callTechJson")) {
      $("callTechJson").textContent = JSON.stringify(data, null, 2);
    }

    document.dispatchEvent(new CustomEvent("call-safety", { detail: data }));
    // Đang canh cuộc gọi video thì meet-guard.js lo cảnh báo xuyên thẻ, khỏi kêu hai lần.
    if (state.voiceAlarmEnabled && data.shouldTriggerAlarm && !state.meetActive) {
      window.TrustShieldLiveCall.playEmergencySiren();
      window.TrustShieldLiveCall.speakVietnameseAlert(data.speechAlertText);
    }
  }

  window.VoiceJobApp = { state, audioCtrl, buildAiHeaders, updateCaptureUi, setCaptureMode: setCaptureModeUi };

  async function submitCallChunk(extra) {
    const provider = getSelectedAiProvider();
    const payload = {
      sessionId: state.sessionId,
      captureMode: extra.captureMode || state.captureMode,
      transcriptChunk: extra.transcriptChunk || "",
      pcmBase64: extra.pcmBase64 || undefined,
      audioMetrics: extra.audioMetrics || undefined,
      aiProvider: provider,
      offlineMode: provider === "offline" || extra.skipAi === true,
      privateCall: state.meetActive === true,
    };

    try {
      const res = await fetch("./api/v1/voice-job/live-call/analyze-chunk", {
        method: "POST",
        headers: buildAiHeaders(),
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        showToast(data.message || "Không thể phân tích đoạn cuộc gọi.");
        return;
      }
      renderCallResult(data);
    } catch {
      showToast("Mất kết nối tới cổng :4011.");
    }
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || "");
        const idx = res.indexOf(",");
        resolve(idx >= 0 ? res.slice(idx + 1) : res);
      };
      reader.onerror = () => reject(new Error("Không đọc được tệp .wav."));
      reader.readAsDataURL(file);
    });
  }

  $("btnSendManualChunk")?.addEventListener("click", async () => {
    const ta = $("manualTranscriptInput");
    const fileInp = $("wavFileInput");
    const transcriptChunk = ta ? ta.value.trim() : "";
    let pcmBase64 = "";

    if (fileInp && fileInp.files && fileInp.files[0]) {
      const f = fileInp.files[0];
      if (/\.m4a$/i.test(f.name) && !transcriptChunk) {
        showToast("Đã nhận tệp .m4a trên di động — hãy gõ nhanh tóm tắt lời thoại bên trên hoặc xuất .wav để chạy phân tích phổ FFT.");
      } else if (/\.wav$/i.test(f.name) || f.type === "audio/wav" || f.type === "audio/x-wav") {
        try {
          pcmBase64 = await readFileAsBase64(f);
        } catch (e) {
          showToast(e.message);
          return;
        }
      }
    }

    if (!transcriptChunk && !pcmBase64) {
      showToast("Hãy nhập lời thoại cuộc gọi hoặc chọn tệp .wav trước khi phân tích.");
      return;
    }

    await submitCallChunk({ transcriptChunk, pcmBase64 });
  });

  async function runDemoCall(scenarioId) {
    showToast("Đang chạy mô phỏng cuộc gọi (kèm sóng .WAV thật)...");
    state.turnHistory = [];
    try {
      const provider = getSelectedAiProvider();
      const res = await fetch("./api/v1/voice-job/live-call/simulate-demo", {
        method: "POST",
        headers: buildAiHeaders(),
        body: JSON.stringify({
          scenarioId,
          aiProvider: provider,
          offlineMode: provider === "offline",
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        showToast(data.message || "Lỗi mô phỏng cuộc gọi.");
        return;
      }
      state.sessionId = data.sessionId;
      setCaptureModeUi(data.scenario.captureMode);
      updateSessionLabel();

      const turns = data.turnResults || [];
      for (let i = 0; i < turns.length; i++) {
        renderCallResult(turns[i]);
        if (i < turns.length - 1) {
          await new Promise((r) => setTimeout(r, 420));
        }
      }
    } catch {
      showToast("Không thể kết nối máy chủ :4011.");
    }
  }

  $("btnDemoCallPolice")?.addEventListener("click", () => runDemoCall("fake-police-vneid-escalation"));
  $("btnDemoCallDeepfake")?.addEventListener("click", () => runDemoCall("deepfake-relative-emergency"));
  $("btnDemoCallBankOtp")?.addEventListener("click", () => runDemoCall("bank-otp-card-upgrade"));
  $("btnDemoCallBenign")?.addEventListener("click", () => runDemoCall("benign-family-call"));

  // ========================================================================
  // TAB 2: JOB SCAM RADAR
  // ========================================================================

  function fillJobFormFromSample(sampleId) {
    const sample = state.jobSamples.find((s) => s.id === sampleId);
    if (!sample) return;
    const p = sample.payload;
    if ($("jobTitle")) $("jobTitle").value = p.jobTitle || "";
    if ($("jobCompany")) $("jobCompany").value = p.companyName || "";
    if ($("jobTaxCode")) $("jobTaxCode").value = p.taxCode || "";
    if ($("jobSalary")) $("jobSalary").value = p.salaryText || "";
    if ($("jobChannel")) $("jobChannel").value = p.contactChannel || "COMPANY_EMAIL";
    if ($("jobContact")) $("jobContact").value = p.contactEmailOrLink || "";
    if ($("jobRequirements")) $("jobRequirements").value = p.requirementsSummary || "";
    if ($("jobDescription")) $("jobDescription").value = p.description || "";
  }

  [
    "btnJobSampleShopee",
    "btnJobSampleCambodia",
    "btnJobSampleFakeFpt",
    "btnJobSampleUniform",
    "btnJobSampleLegitIt",
    "btnJobSampleLegitAcc",
  ].forEach((btnId) => {
    const btn = $(btnId);
    if (!btn) return;
    btn.addEventListener("click", async () => {
      if (state.jobSamples.length === 0) await loadInitialStatus();
      fillJobFormFromSample(btn.getAttribute("data-sample-id"));
      await analyzeJobForm();
    });
  });

  $("btnClearJob")?.addEventListener("click", () => {
    $("formJobScam")?.reset();
    showToast("Đã xóa nội dung biểu mẫu tuyển dụng.");
  });

  function renderJobResult(data) {
    const pane = $("jobRightPane");
    const banner = $("jobVerdictBanner");
    let tone = "safe";
    if (data.verdict === "CRITICAL_TRAFFICKING_OR_FRAUD") tone = "critical";
    else if (data.verdict === "HIGH_JOB_SCAM_RISK") tone = "danger";
    else if (data.verdict === "SUSPICIOUS_VERIFY") tone = "caution";

    if (pane) pane.className = "bench-right state-" + tone;
    if (banner) banner.className = "verdict-banner " + tone;
    if ($("jobHeadline")) $("jobHeadline").textContent = data.headlineVi || "Hoàn tất kiểm tra";
    if ($("jobSubtext")) {
      $("jobSubtext").textContent =
        "Kết luận: " + data.verdict + " · Bộ não AI: " + (data.aiReasoning ? data.aiReasoning.providerUsed : "offline");
    }

    if ($("jobRiskScoreVal")) $("jobRiskScoreVal").textContent = data.riskScore + " / 100";
    if ($("jobMlProbVal")) {
      $("jobMlProbVal").textContent = (data.mlClassifier ? data.mlClassifier.scamProbability : 0) + "%";
    }
    if ($("jobPatternCountVal")) {
      $("jobPatternCountVal").textContent = (data.triggeredPatterns ? data.triggeredPatterns.length : 0) + " / 12";
    }

    // Biểu đồ lương dị thường
    const sal = data.salaryAnomaly || {};
    const offered = sal.offeredMonthlyVnd || 0;
    const median = sal.marketMedianVnd || 0;
    const maxVal = Math.max(offered, median, 1);
    if ($("salaryOfferedLabel")) $("salaryOfferedLabel").textContent = formatVndMillions(sal.offeredMonthlyVnd);
    if ($("salaryMedianLabel")) $("salaryMedianLabel").textContent = formatVndMillions(sal.marketMedianVnd);
    if ($("salaryRoleLabel")) $("salaryRoleLabel").textContent = sal.matchedRoleLabelVi || "chưa xác định";
    const offBar = $("salaryOfferedBar");
    if (offBar) {
      offBar.style.width = offered > 0 ? Math.round((offered / maxVal) * 100) + "%" : "0%";
      offBar.classList.toggle("anomaly", Boolean(sal.isAnomalous));
    }
    const medBar = $("salaryMedianBar");
    if (medBar) {
      medBar.style.width = median > 0 ? Math.round((median / maxVal) * 100) + "%" : "0%";
    }
    if ($("salaryExplanation")) $("salaryExplanation").textContent = sal.explanationVi || "";

    // MST & Domain Trust
    const mst = data.taxCodeCheck || {};
    const mstBadge = $("mstStatusBadge");
    if (mstBadge) {
      mstBadge.textContent = "MST: " + (mst.status || "NOT_PROVIDED");
      mstBadge.className =
        "badge " +
        (mst.status === "VALID_STRUCTURE" ? "safe" : mst.status === "NOT_PROVIDED" ? "warn" : "danger");
    }
    if ($("mstDetailText")) $("mstDetailText").textContent = mst.detailVi || "";

    const dom = data.domainTrustCheck || {};
    const domBadge = $("domainStatusBadge");
    if (domBadge) {
      domBadge.textContent = dom.impersonationDetected
        ? "Tên miền HR: Giả mạo"
        : dom.riskyApkOrShortener
          ? "Link: Có .APK / Rút gọn"
          : "Tên miền HR: Chưa thấy giả mạo";
      domBadge.className =
        "badge " + (dom.impersonationDetected || dom.riskyApkOrShortener ? "danger" : "safe");
    }
    if ($("domainDetailText")) $("domainDetailText").textContent = dom.detailVi || "";

    const patterns = (data.triggeredPatterns || []).map((p) => "[" + p.severity + "] " + p.titleVi + " — " + p.evidenceVi);
    renderList($("jobTriggeredList"), patterns, "Không khớp dấu hiệu nào trong 12 nhóm thủ đoạn lừa đảo việc làm VN.");

    if ($("jobLegalWarning")) $("jobLegalWarning").textContent = data.legalWarningVi || "";
    renderList($("jobChecklistList"), data.fiveStepVerificationChecklist, "");

    if ($("jobTechJson")) $("jobTechJson").textContent = JSON.stringify(data, null, 2);
  }

  async function analyzeJobForm() {
    const provider = getSelectedAiProvider();
    const payload = {
      jobTitle: $("jobTitle")?.value || "",
      companyName: $("jobCompany")?.value || "",
      taxCode: $("jobTaxCode")?.value || "",
      salaryText: $("jobSalary")?.value || "",
      contactChannel: $("jobChannel")?.value || "",
      contactEmailOrLink: $("jobContact")?.value || "",
      requirementsSummary: $("jobRequirements")?.value || "",
      description: $("jobDescription")?.value || "",
      aiProvider: provider,
      offlineMode: provider === "offline",
    };

    try {
      const res = await fetch("./api/v1/voice-job/job-scam/analyze", {
        method: "POST",
        headers: buildAiHeaders(),
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        showToast(data.message || "Vui lòng nhập nội dung tin tuyển dụng.");
        return;
      }
      renderJobResult(data);
    } catch {
      showToast("Không thể kết nối máy chủ :4011.");
    }
  }

  $("formJobScam")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    await analyzeJobForm();
  });

  // ========================================================================
  // TAB 3: WAL LOGS & SESSIONS
  // ========================================================================

  async function loadLogsAndSessions() {
    try {
      const res = await fetch("./api/v1/voice-job/live-call/sessions");
      const data = await res.json();
      if (!data.success) return;

      const integ = data.walIntegrity || {};
      const badge = $("walIntegrityBadge");
      if (badge) {
        badge.textContent = integ.ok ? "Chuỗi SHA-256 WAL: Nguyên vẹn 100%" : "Cảnh báo: Chuỗi WAL bị thay đổi!";
        badge.className = "badge " + (integ.ok ? "safe" : "danger");
      }
      if ($("walCountText")) {
        $("walCountText").textContent = (integ.totalAuditEntries || 0) + " bản ghi kiểm toán";
      }

      const callBody = $("callSessionsBody");
      if (callBody) {
        callBody.textContent = "";
        const sessions = data.sessions || [];
        if (sessions.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "hint";
          td.textContent = "Chưa có phiên gọi nào được ghi nhận.";
          tr.appendChild(td);
          callBody.appendChild(tr);
        } else {
          sessions.forEach((s) => {
            const tr = document.createElement("tr");
            [
              s.sessionId,
              s.captureMode,
              String((s.turns || []).length),
              s.peakScore + " / 100",
              s.peakDeepfakeScore + "%",
              s.peakSafetyLevel,
            ].forEach((val) => {
              const td = document.createElement("td");
              td.textContent = val;
              tr.appendChild(td);
            });
            callBody.appendChild(tr);
          });
        }
      }

      const jobBody = $("jobScansBody");
      if (jobBody) {
        jobBody.textContent = "";
        const scans = data.recentJobScans || [];
        if (scans.length === 0) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 5;
          td.className = "hint";
          td.textContent = "Chưa có lượt soi tin tuyển dụng nào.";
          tr.appendChild(td);
          jobBody.appendChild(tr);
        } else {
          scans.forEach((j) => {
            const tr = document.createElement("tr");
            [j.scanId, j.titleRedacted, j.riskScore + " / 100", String(j.triggeredCount), j.verdict].forEach(
              (val) => {
                const td = document.createElement("td");
                td.textContent = val;
                tr.appendChild(td);
              },
            );
            jobBody.appendChild(tr);
          });
        }
      }
    } catch {
      showToast("Không tải được nhật ký WAL.");
    }
  }

  $("btnRefreshLogs")?.addEventListener("click", loadLogsAndSessions);

  loadInitialStatus();
})();
