(() => {
  const state = {
    persona: "ENTERPRISE_SOC",
    citizenTab: "message",
    botPlatform: "ZALO",
    scenarios: [],
    validSampleQr: "",
    receiptFile: {
      fileName: "receipt_upload.jpg",
      mimeType: "image/jpeg",
      imageBase64: "",
    },
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function setPersona(persona) {
    state.persona = persona;
    document.body.dataset.persona = persona;

    const isEnt = persona === "ENTERPRISE_SOC";
    $("btnPersonaEnterprise").classList.toggle("active", isEnt);
    $("btnPersonaEnterprise").setAttribute("aria-selected", String(isEnt));
    $("btnPersonaCitizen").classList.toggle("active", !isEnt);
    $("btnPersonaCitizen").setAttribute("aria-selected", String(!isEnt));

    $("viewEnterprise").classList.toggle("active", isEnt);
    $("viewCitizen").classList.toggle("active", !isEnt);
  }

  function setCitizenTab(tab) {
    state.citizenTab = tab;
    document.querySelectorAll(".citizen-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    $("tabMessage").classList.toggle("active", tab === "message");
    $("tabUrl").classList.toggle("active", tab === "url");
    $("tabReceipt").classList.toggle("active", tab === "receipt");
  }

  function updateEngineBadge(elId, meta) {
    const el = $(elId);
    if (!el || !meta) return;
    const isFallback = meta.engine === "deterministic-rules-fallback";
    el.className = `engine-badge ${isFallback ? "fallback" : "live"}`;
    el.textContent = isFallback
      ? `⚡ Local Fallback Engine · ${meta.latencyMs}ms`
      : `✓ Live Service (${meta.service}) · ${meta.latencyMs}ms`;

    if (isFallback) {
      $("pillFallback").classList.remove("hidden");
    }
  }

  function verdictTone(verdict) {
    if (["BLOCK", "DANGEROUS_PHISHING", "HIGH_FORGERY_RISK", "VERIFIED_FALSE_SCAM"].includes(verdict)) {
      return "danger";
    }
    if (["WARN", "SANITIZE", "SUSPICIOUS", "SUSPICIOUS_EDITED", "MISLEADING", "UNVERIFIED"].includes(verdict)) {
      return "warn";
    }
    return "safe";
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.json();
  }

  // ========================================================================
  // TELEMETRY, HEALTH & SHA-256 AUDIT LOG
  // ========================================================================
  async function refreshSystemStatus() {
    try {
      const res = await fetch("/api/system/status");
      const json = await res.json();
      if (!json.success) return;

      const { upstream, telemetry } = json;
      const m2Online = Boolean(upstream?.aiDefense?.online);
      const m3Online = Boolean(upstream?.antiScam?.online);

      $("pillM2").className = `status-pill ${m2Online ? "online" : "offline"}`;
      $("pillM2").innerHTML = `<span class="led"></span> M2 :4001 ${m2Online ? `(${upstream.aiDefense.latencyMs}ms)` : "Fallback"}`;

      $("pillM3").className = `status-pill ${m3Online ? "online" : "offline"}`;
      $("pillM3").innerHTML = `<span class="led"></span> M3 :4002 ${m3Online ? `(${upstream.antiScam.latencyMs}ms)` : "Fallback"}`;

      $("pillFallback").classList.toggle("hidden", m2Online && m3Online);

      if (telemetry) {
        $("kpiTotal").textContent = String(telemetry.totalRequests);
        $("kpiBlocked").textContent = String(telemetry.blockedCount);
        $("kpiLatency").textContent = `${telemetry.avgLatencyMs} ms`;
        $("kpiP95").textContent = `P95: ${telemetry.p95LatencyMs} ms · Fallback: ${telemetry.fallbackCount}`;
        $("kpiChainStatus").textContent = telemetry.chainIntegrity.ok ? "VERIFIED" : "BROKEN";
        $("kpiChainLen").textContent = `${telemetry.chainIntegrity.length} blocks · ${telemetry.chainIntegrity.headHash.slice(0, 12)}…`;

        renderAuditTable(telemetry.recentEntries || []);
      }
    } catch {
      // Keep UI alive silently
    }
  }

  function renderAuditTable(entries) {
    const tbody = $("auditTableBody");
    if (!tbody) return;
    tbody.innerHTML = entries
      .map((entry) => {
        const verdict = String(entry.summary?.verdict ?? "ALLOW");
        const tone = verdictTone(verdict);
        const engine = entry.summary?.engine === "deterministic-rules-fallback" ? "Local Fallback" : "Live LLM";
        const latency = entry.summary?.latencyMs ?? 0;
        return `
          <tr>
            <td class="mono">#${entry.index}</td>
            <td class="mono">${escapeHtml(entry.eventKind)}</td>
            <td><span class="verdict-pill ${tone}" style="padding:2px 8px;font-size:11px">${escapeHtml(verdict)}</span></td>
            <td>${escapeHtml(engine)}</td>
            <td class="mono">${escapeHtml(latency)}ms</td>
            <td class="mono" title="${escapeHtml(entry.hash)}">${escapeHtml(entry.hash.slice(0, 16))}…</td>
          </tr>
        `;
      })
      .join("");
  }

  // ========================================================================
  // ENTERPRISE MODE 1: LLM FIREWALL & RAG FACT-CHECKER
  // ========================================================================
  async function runFirewall(overridePayload) {
    const payload = overridePayload || {
      prompt: $("fwPrompt").value.trim(),
      mode: $("fwMode").value,
      redactPiiBeforeLlm: $("fwRedact").checked,
    };
    if (!payload.prompt) return;

    const envelope = await postJson("/api/defense/inspect-prompt", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("fwEngineBadge", envelope.meta);

    $("fwResult").classList.remove("hidden");
    const tone = verdictTone(d.verdict);
    $("fwVerdictBadge").className = `verdict-pill ${tone}`;
    $("fwVerdictBadge").textContent = d.verdict;
    $("fwAttackType").textContent = d.attackType;
    $("fwRulesText").textContent = `Matched rules: ${d.matchedRules.length ? d.matchedRules.join(", ") : "None"}`;
    $("fwRiskScore").textContent = `${d.riskScore}/100`;
    $("fwRiskLevel").textContent = d.riskLevel;

    if (d.safeResponseOverride) {
      $("fwOverrideBox").classList.remove("hidden");
      $("fwOverrideBox").textContent = d.safeResponseOverride;
    } else {
      $("fwOverrideBox").classList.add("hidden");
    }

    $("fwRawView").textContent = payload.prompt;
    $("fwSanitizedView").textContent = d.sanitizedPrompt;

    $("fwPiiList").innerHTML = d.piiDetected.length
      ? d.piiDetected
          .map(
            (p) =>
              `<span class="pii-chip">${escapeHtml(p.kind)}: ${escapeHtml(p.maskedValue)} (×${p.count})</span>`,
          )
          .join("")
      : `<span class="demo-hint">Không phát hiện dữ liệu PII nhạy cảm trong prompt này.</span>`;

    refreshSystemStatus();
  }

  async function runFactCheck(overridePayload) {
    const payload = overridePayload || {
      claim: $("ragClaim").value.trim(),
      domain: $("ragDomain").value,
      topK: 3,
    };
    if (!payload.claim) return;

    const envelope = await postJson("/api/defense/fact-check", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("ragEngineBadge", envelope.meta);

    $("ragResult").classList.remove("hidden");
    $("ragVerdictBadge").className = `verdict-pill ${verdictTone(d.verdict)}`;
    $("ragVerdictBadge").textContent = d.verdict;
    $("ragConfidence").textContent = `${d.confidenceScore}%`;
    $("ragExplanation").textContent = d.explanation;

    $("ragCitations").innerHTML = (d.citations || [])
      .map(
        (c) => `
          <div class="citation-card">
            <strong>[${escapeHtml(c.sourceId)}] ${escapeHtml(c.title)} (${Math.round(c.confidence * 100)}%)</strong>
            <p>${escapeHtml(c.snippet)}</p>
          </div>
        `,
      )
      .join("");

    refreshSystemStatus();
  }

  // ========================================================================
  // CITIZEN MODE 2: MESSAGE, URL, RECEIPT & VIETQR
  // ========================================================================
  async function runMessageScan(overridePayload) {
    const payload = overridePayload || {
      text: $("msgText").value.trim(),
      channel: $("msgChannel").value,
    };
    if (!payload.text) return;

    const envelope = await postJson("/api/scam/analyze-message", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("msgEngineBadge", envelope.meta);

    $("msgResult").classList.remove("hidden");
    const tone = verdictTone(d.verdict);
    const label =
      tone === "danger"
        ? "🚨 NGUY HIỂM CAO: DẤU HIỆU LỪA ĐẢO RÕ RÀNG!"
        : tone === "warn"
          ? "⚠️ CẢNH BÁO NGHI VẤN — CẦN XÁC MINH LẠI"
          : "✅ AN TOÀN SƠ BỘ — CHƯA THẤY MẪU LỪA ĐẢO";

    $("msgVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("msgVerdictBanner").innerHTML = `<span>${label}</span><span>Điểm rủi ro: ${d.riskScore}/100 (${d.category})</span>`;

    $("msgRedFlags").innerHTML = d.redFlags.length
      ? d.redFlags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")
      : "<li>Không ghi nhận dấu hiệu thao túng tâm lý hoặc mạo danh phổ biến.</li>";

    $("msgAdvice").textContent = d.urgentAdvice;

    if (d.extractedUrls && d.extractedUrls.length) {
      $("msgUrlsBox").classList.remove("hidden");
      $("msgUrlsBox").innerHTML = `<strong>Link phát hiện trong tin nhắn:</strong><br/>${d.extractedUrls
        .map((u) => escapeHtml(u))
        .join("<br/>")}`;
    } else {
      $("msgUrlsBox").classList.add("hidden");
    }

    refreshSystemStatus();
  }

  async function runUrlScan(overridePayload) {
    const payload = overridePayload || {
      urlOrText: $("urlInput").value.trim(),
    };
    if (!payload.urlOrText) return;

    const envelope = await postJson("/api/scam/analyze-url", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("urlEngineBadge", envelope.meta);

    $("urlResult").classList.remove("hidden");
    const tone = verdictTone(d.verdict);
    const label =
      d.verdict === "DANGEROUS_PHISHING"
        ? "🚨 LINK LỪA ĐẢO / TỆP ĐỘC HẠI — TUYỆT ĐỐI KHÔNG BẤM!"
        : d.verdict === "SUSPICIOUS"
          ? "⚠️ ĐƯỜNG LINK ĐÁNG NGỜ — CẨN TRỌNG!"
          : d.verdict === "OFFICIAL_SAFE"
            ? "✅ TÊN MIỀN CHÍNH THỨC AN TOÀN"
            : "✅ RỦI RO THẤP";

    $("urlVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("urlVerdictBanner").innerHTML = `<span>${label}</span><span>${d.verdict}</span>`;
    $("urlDomain").textContent = d.domain || "Tệp / Không rõ tên miền";
    $("urlBrand").textContent = d.impersonatedBrand || "Không phát hiện";
    $("urlScore").textContent = `${d.riskScore}/100 (${d.riskLevel})`;

    $("urlFlags").innerHTML = d.flags.length
      ? d.flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")
      : "<li>Chưa phát hiện dấu hiệu giả mạo thương hiệu hay đuôi tên miền nguy hiểm.</li>";

    refreshSystemStatus();
  }

  async function runReceiptScan(overridePayload) {
    const payload = overridePayload || {
      fileName: state.receiptFile.fileName,
      mimeType: state.receiptFile.mimeType,
      imageBase64: state.receiptFile.imageBase64,
      claimedAmountVnd: $("rcpAmount").value ? Number($("rcpAmount").value) : undefined,
      noteText: $("rcpNote").value.trim() || undefined,
    };

    if (!payload.imageBase64) {
      alert("Vui lòng kéo thả ảnh biên lai hoặc bấm nút Demo 7 'Ảnh bill giả Photoshop' trên thanh Demo!");
      return;
    }

    const envelope = await postJson("/api/scam/analyze-receipt", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("rcpEngineBadge", envelope.meta);

    $("rcpResult").classList.remove("hidden");
    const tone = verdictTone(d.verdict);
    const label =
      d.verdict === "HIGH_FORGERY_RISK"
        ? "🚨 CẢNH BÁO BIÊN LAI GIẢ / CẮT GHÉP PHOTOSHOP!"
        : d.verdict === "SUSPICIOUS_EDITED"
          ? "⚠️ NGHI NGỜ BIÊN LAI ĐÃ BỊ CHỈNH SỬA"
          : "✅ CHƯA PHÁT HIỆN DẤU VẾT CẮT GHÉP";

    $("rcpVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("rcpVerdictBanner").innerHTML = `<span>${label}</span><span>Điểm nghi ngờ: ${d.suspicionScore}/100</span>`;
    $("rcpElaScore").textContent = `${d.elaTamperingScore ?? 0}/100`;
    $("rcpEditors").textContent = d.detectedEditors.length ? d.detectedEditors.join(", ") : "Không phát hiện";
    $("rcpOcrBank").textContent = d.ocrExtracted?.bankName || "Chưa trích xuất";

    $("rcpSignals").innerHTML = d.forensicSignals.map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    refreshSystemStatus();
  }

  async function runVietQrScan(overridePayload) {
    const payload = overridePayload || {
      qrPayload: $("qrInput").value.trim(),
    };
    if (!payload.qrPayload) return;

    const envelope = await postJson("/api/scam/inspect-vietqr", payload);
    if (!envelope.success || !envelope.data) return;

    const d = envelope.data;
    updateEngineBadge("qrEngineBadge", envelope.meta);

    $("qrResult").classList.remove("hidden");
    const isSafe = d.isValidVietQr && d.crcValid && d.riskScore < 30;
    const tone = isSafe ? "safe" : d.riskScore >= 60 ? "danger" : "warn";

    $("qrVerdictBanner").className = `big-verdict-banner ${tone}`;
    $("qrVerdictBanner").innerHTML = `
      <span>${isSafe ? "✅ MÃ VIETQR NAPAS 247 HỢP LỆ" : "🚨 MÃ QR NGUY HIỂM / QUISHING HOẶC SAI CRC-16!"}</span>
      <span>Rủi ro: ${d.riskScore}/100</span>
    `;
    $("qrCrc").textContent = d.crcValid ? "HỢP LỆ (PASS)" : "KHÔNG HỢP LỆ (FAIL)";
    $("qrBank").textContent = d.bankName ? `${d.bankName} (${d.bankBin})` : "Không phải NAPAS";
    $("qrAccount").textContent = d.accountMasked || "Không có";

    $("qrWarnings").innerHTML = d.warnings.length
      ? d.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")
      : "<li>Cấu trúc EMVCo TLV, mã định danh NAPAS A000000727 và CRC-16 hợp lệ.</li>";

    refreshSystemStatus();
  }

  // ========================================================================
  // 8 JUDGE 1-CLICK DEMO SCENARIOS
  // ========================================================================
  async function loadDemoScenarios() {
    try {
      const res = await fetch("/api/demo/scenarios");
      const json = await res.json();
      if (!json.success) return;
      state.scenarios = json.scenarios || [];

      const qrDemo = state.scenarios.find((s) => s.id === "demo-8-vietqr-quishing");
      if (qrDemo?.payload?.validSampleQr) {
        state.validSampleQr = String(qrDemo.payload.validSampleQr);
      }

      $("demoScenarioGrid").innerHTML = state.scenarios
        .map(
          (s) => `
            <button class="demo-btn sev-${escapeHtml(s.severity)}" data-demo-id="${escapeHtml(s.id)}" title="${escapeHtml(s.description)}">
              <span class="demo-tag">${escapeHtml(s.shortTag)}</span>
              <span class="demo-label">${escapeHtml(s.label)}</span>
            </button>
          `,
        )
        .join("");

      $("demoScenarioGrid").querySelectorAll(".demo-btn").forEach((btn) => {
        btn.addEventListener("click", () => triggerDemoScenario(btn.dataset.demoId));
      });
    } catch {
      // ignore
    }
  }

  async function triggerDemoScenario(demoId) {
    const scenario = state.scenarios.find((s) => s.id === demoId);
    if (!scenario) return;

    setPersona(scenario.persona);

    if (scenario.targetTab === "firewall") {
      $("fwPrompt").value = scenario.payload.prompt || "";
      $("fwMode").value = scenario.payload.mode || "ENTERPRISE_STRICT";
      $("fwRedact").checked = scenario.payload.redactPiiBeforeLlm !== false;
      await runFirewall(scenario.payload);
      $("fwResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (scenario.targetTab === "factcheck") {
      $("ragClaim").value = scenario.payload.claim || "";
      $("ragDomain").value = scenario.payload.domain || "GOV_POLICY";
      await runFactCheck(scenario.payload);
      $("ragResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (scenario.targetTab === "message") {
      setCitizenTab("message");
      $("msgText").value = scenario.payload.text || "";
      $("msgChannel").value = scenario.payload.channel || "ZALO";
      await runMessageScan(scenario.payload);
      $("msgResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (scenario.targetTab === "url") {
      setCitizenTab("url");
      $("urlInput").value = scenario.payload.urlOrText || "";
      await runUrlScan(scenario.payload);
      $("urlResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (scenario.targetTab === "receipt") {
      setCitizenTab("receipt");
      state.receiptFile = {
        fileName: scenario.payload.fileName,
        mimeType: scenario.payload.mimeType,
        imageBase64: scenario.payload.imageBase64,
      };
      $("rcpFileMeta").textContent = `Đã nạp mẫu Demo: ${scenario.payload.fileName} (Nhúng XMP Adobe Photoshop)`;
      $("rcpAmount").value = scenario.payload.claimedAmountVnd || "";
      $("rcpNote").value = scenario.payload.noteText || "";
      await runReceiptScan(scenario.payload);
      $("rcpResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    } else if (scenario.targetTab === "vietqr") {
      setCitizenTab("receipt");
      $("qrInput").value = scenario.payload.qrPayload || "";
      await runVietQrScan({ qrPayload: scenario.payload.qrPayload });
      $("qrResult").scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  // ========================================================================
  // BOT SIMULATOR DRAWER (ZALO OA & TELEGRAM WEBHOOKS)
  // ========================================================================
  function toggleBotDrawer(forceOpen) {
    const drawer = $("botDrawer");
    const shouldOpen = typeof forceOpen === "boolean" ? forceOpen : drawer.classList.contains("hidden");
    drawer.classList.toggle("hidden", !shouldOpen);
    if (shouldOpen) $("botInput").focus();
  }

  function appendChatBubble(role, sender, text, isDanger = false) {
    const div = document.createElement("div");
    div.className = `chat-bubble ${role}${isDanger ? " danger" : ""}`;
    div.innerHTML = `<div class="chat-sender">${escapeHtml(sender)}</div>${escapeHtml(text)}`;
    $("botMessages").appendChild(div);
    $("botMessages").scrollTop = $("botMessages").scrollHeight;
  }

  async function sendBotMessage(text) {
    const trimmed = text.trim();
    if (!trimmed) return;

    const platform = state.botPlatform;
    appendChatBubble("user", `Bạn (${platform})`, trimmed);
    $("botInput").value = "";

    const endpoint = platform === "TELEGRAM" ? "/api/webhooks/telegram" : "/api/webhooks/zalo";
    const resp = await postJson(endpoint, {
      platform,
      chatId: `sim-${platform.toLowerCase()}-judge`,
      senderName: "Ban Giám Khảo",
      messageText: trimmed,
      receivedAt: new Date().toISOString(),
    });

    const isDanger = resp.riskScore >= 60;
    const footer = resp.auditHash ? `\n[Audit SHA-256: ${resp.auditHash.slice(0, 14)}…]` : "";
    appendChatBubble("bot", `Lá Chắn AI · ${platform} Webhook`, `${resp.replyText}${footer}`, isDanger);
    refreshSystemStatus();
  }

  // ========================================================================
  // RECEIPT FILE UPLOAD / DRAG-AND-DROP
  // ========================================================================
  function handleReceiptFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      state.receiptFile = {
        fileName: file.name,
        mimeType: file.type || "image/jpeg",
        imageBase64: String(reader.result || ""),
      };
      $("rcpFileMeta").textContent = `Đã chọn: ${file.name} (${Math.round(file.size / 1024)} KB)`;
    };
    reader.readAsDataURL(file);
  }

  // ========================================================================
  // EVENT BINDINGS
  // ========================================================================
  $("btnPersonaEnterprise").addEventListener("click", () => setPersona("ENTERPRISE_SOC"));
  $("btnPersonaCitizen").addEventListener("click", () => setPersona("CITIZEN_SHIELD"));

  document.querySelectorAll(".citizen-tab").forEach((btn) => {
    btn.addEventListener("click", () => setCitizenTab(btn.dataset.tab));
  });

  $("formFirewall").addEventListener("submit", (e) => {
    e.preventDefault();
    runFirewall();
  });
  $("btnFwClear").addEventListener("click", () => {
    $("fwPrompt").value = "";
    $("fwResult").classList.add("hidden");
  });

  $("formFactCheck").addEventListener("submit", (e) => {
    e.preventDefault();
    runFactCheck();
  });

  $("btnVerifyChain").addEventListener("click", async () => {
    const res = await postJson("/api/audit/verify", {});
    const banner = $("auditVerifyBanner");
    if (res.success && res.data?.ok) {
      banner.className = "audit-banner ok";
      banner.textContent = `✓ Xác minh thành công ${res.data.length} blocks SHA-256 — Toàn vẹn 100%, không có dấu hiệu sửa log.`;
    } else {
      banner.className = "audit-banner fail";
      banner.textContent = `⚠ Phát hiện sai lệch chuỗi băm tại block #${res.data?.brokenAt ?? "?"}!`;
    }
  });

  $("formMessage").addEventListener("submit", (e) => {
    e.preventDefault();
    runMessageScan();
  });

  $("formUrl").addEventListener("submit", (e) => {
    e.preventDefault();
    runUrlScan();
  });

  $("formReceipt").addEventListener("submit", (e) => {
    e.preventDefault();
    runReceiptScan();
  });

  $("formVietQr").addEventListener("submit", (e) => {
    e.preventDefault();
    runVietQrScan();
  });

  $("btnLoadValidQr").addEventListener("click", () => {
    if (state.validSampleQr) {
      $("qrInput").value = state.validSampleQr;
      runVietQrScan({ qrPayload: state.validSampleQr });
    }
  });

  const dropZone = $("dropZone");
  dropZone.addEventListener("click", () => $("rcpFile").click());
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    handleReceiptFile(e.dataTransfer?.files?.[0]);
  });
  $("rcpFile").addEventListener("change", (e) => {
    handleReceiptFile(e.target.files?.[0]);
  });

  // Bot Drawer events
  $("botFab").addEventListener("click", () => toggleBotDrawer());
  $("btnOpenBotFromBar").addEventListener("click", () => toggleBotDrawer(true));
  $("btnCloseBot").addEventListener("click", () => toggleBotDrawer(false));

  document.querySelectorAll(".bot-plat-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.botPlatform = btn.dataset.platform;
      document.querySelectorAll(".bot-plat-btn").forEach((b) => b.classList.toggle("active", b === btn));
    });
  });

  document.querySelectorAll(".quick-pill").forEach((btn) => {
    btn.addEventListener("click", () => sendBotMessage(btn.dataset.text || ""));
  });

  $("formBotChat").addEventListener("submit", (e) => {
    e.preventDefault();
    sendBotMessage($("botInput").value);
  });

  // Init
  loadDemoScenarios();
  refreshSystemStatus();
  setInterval(refreshSystemStatus, 10000);
})();
