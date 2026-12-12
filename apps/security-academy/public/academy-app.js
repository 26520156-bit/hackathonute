(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    track: "citizen",
    scenarios: [],
    activeScenario: null,
    turnIndex: 0,
    pickedChoices: [],
    turnStartedAt: Date.now(),
    lastScore: 95,
    lastIssuedCert: null,
  };

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function postJson(url, body) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const json = await res.json().catch(() => ({}));
      return { status: res.status, json };
    } catch {
      return { status: 0, json: { message: "Không kết nối được máy chủ Học viện. Vui lòng thử lại." } };
    }
  }

  async function withLock(btnOrId, fn) {
    const btn = typeof btnOrId === "string" ? $(btnOrId) : btnOrId;
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      return await fn();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function speakVietnamese(text) {
    if (!("speechSynthesis" in window) || !text) return;
    try {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = "vi-VN";
      u.rate = document.body.dataset.senior === "true" ? 0.9 : 1.0;
      window.speechSynthesis.speak(u);
    } catch {
      // ignore
    }
  }

  // ========================================================================
  // TAB 1: 60-SCENARIO INTERACTIVE 3-TURN DRILL ENGINE
  // ========================================================================
  async function loadTrackScenarios(track) {
    state.track = track;
    document.querySelectorAll(".track-pill").forEach((b) => b.classList.toggle("active", b.dataset.track === track));
    const res = await fetch(`/api/v1/academy/scenarios?track=${encodeURIComponent(track)}`);
    const json = await res.json();
    state.scenarios = json.scenarios || [];
    $("scenarioTrackCount").textContent = String(state.scenarios.length);
    renderScenarioList();
    if (state.scenarios.length > 0) selectScenario(state.scenarios[0]);
  }

  function renderScenarioList() {
    const q = ($("scenarioSearchInput").value || "").trim().toLowerCase();
    const filtered = q
      ? state.scenarios.filter(
          (s) => s.title.toLowerCase().includes(q) || s.id.toLowerCase().includes(q) || s.context.toLowerCase().includes(q),
        )
      : state.scenarios;
    $("scenarioTrackCount").textContent = String(filtered.length);
    const mount = $("scenarioListMount");
    mount.innerHTML = filtered
      .map(
        (s) => `
      <button type="button" class="sc-item${state.activeScenario && state.activeScenario.id === s.id ? " active" : ""}" data-sc-id="${esc(s.id)}">
        <div class="sc-item-id">${esc(s.id)} · ${esc(s.difficulty)}</div>
        <div>${esc(s.title)}</div>
      </button>
    `,
      )
      .join("");
    mount.querySelectorAll("[data-sc-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const found = state.scenarios.find((x) => x.id === btn.dataset.scId);
        if (found) selectScenario(found);
      });
    });
  }

  function selectScenario(sc) {
    state.activeScenario = sc;
    state.turnIndex = 0;
    state.pickedChoices = [];
    state.turnStartedAt = Date.now();
    renderScenarioList();

    $("stageScenarioId").textContent = sc.id;
    $("stageChannel").textContent = sc.channel;
    $("stageDifficulty").textContent = sc.difficulty;
    $("stageTitle").textContent = sc.title;
    $("stageContext").textContent = sc.context;
    $("stageArtifact").textContent = sc.simulatedArtifact;
    $("stageTurnFeedback").classList.add("hidden");
    $("stageFinalReport").classList.add("hidden");
    renderCurrentTurn();
  }

  function renderCurrentTurn() {
    const sc = state.activeScenario;
    if (!sc) return;
    const turn = sc.turns[state.turnIndex];
    if (!turn) return;

    $("stageTurnIndicator").textContent = `Lượt ${state.turnIndex + 1} / ${sc.turns.length}`;
    $("stageSpeaker").textContent = turn.speaker;
    $("stagePromptText").textContent = turn.message;

    const mount = $("stageChoicesMount");
    mount.classList.remove("hidden");
    mount.innerHTML = turn.choices
      .map(
        (ch) => `
      <button type="button" class="choice-btn" data-choice-id="${esc(ch.id)}">
        <strong>Phương án ${esc(ch.id)}:</strong> ${esc(ch.label)}
      </button>
    `,
      )
      .join("");

    mount.querySelectorAll("[data-choice-id]").forEach((btn) => {
      btn.addEventListener("click", () => handleChoiceClick(btn.dataset.choiceId));
    });

    if (document.body.dataset.senior === "true") {
      speakVietnamese(`${sc.title}. ${turn.message}`);
    }
  }

  async function handleChoiceClick(choiceId) {
    const sc = state.activeScenario;
    if (!sc) return;
    const turn = sc.turns[state.turnIndex];
    const picked = turn.choices.find((c) => c.id === choiceId);
    if (!picked) return;

    state.pickedChoices.push(choiceId);
    const fb = $("stageTurnFeedback");
    fb.classList.remove("hidden");
    fb.className = `result-panel ${picked.isSafe ? "safe" : picked.points > 0 ? "warn" : "danger"}`;
    fb.innerHTML = `<strong>${picked.isSafe ? "Lựa chọn an toàn" : picked.points > 0 ? "Cần cẩn thận hơn" : "Cảnh báo sập bẫy"} (+${picked.points} điểm)</strong><div>${esc(picked.consequence)}</div>`;

    if (state.turnIndex < sc.turns.length - 1) {
      state.turnIndex += 1;
      renderCurrentTurn();
      return;
    }

    // Completed all 3 turns -> submit attempt to backend
    $("stageChoicesMount").classList.add("hidden");
    const elapsedSec = Math.max(4, Math.round((Date.now() - state.turnStartedAt) / 1000));
    const { json } = await postJson("/api/v1/academy/attempts", {
      learnerName: $("learnerNameInput").value.trim() || "Học viên TrustShield",
      department: $("learnerDeptSelect").value,
      scenarioId: sc.id,
      choices: state.pickedChoices,
      detectSeconds: elapsedSec,
    });

    const score = Number(json.attempt?.scorePercent ?? 0);
    state.lastScore = score;
    $("stageFinalReport").classList.remove("hidden");
    const tone = score >= 80 ? "safe" : score >= 50 ? "warn" : "danger";
    $("finalScoreBanner").className = `verdict-banner ${tone}`;
    $("finalHeadline").textContent = score >= 80 ? "Đạt chuẩn phòng thủ an toàn" : score >= 50 ? "Cẩn thận — Còn điểm dễ bị khai thác" : "Dừng lại — Cần rèn luyện lại tình huống này";
    $("finalSub").textContent = json.message || "";
    $("finalScorePill").textContent = `${score}/100`;
    $("finalRedFlags").innerHTML = (json.redFlags || sc.redFlags).map((f) => `<li>${esc(f)}</li>`).join("");
    $("finalLegalProc").textContent = json.legalProcedure || sc.legalProcedure;
    $("finalLegalRef").textContent = `Căn cứ pháp lý / chuẩn: ${json.legalRef || sc.legalRef}`;

    if (document.body.dataset.senior === "true") {
      speakVietnamese(`Kết quả ${score} trên 100 điểm. ${json.legalProcedure || sc.legalProcedure}`);
    }
  }

  // ========================================================================
  // TAB 2: CISO / HR READINESS MATRIX
  // ========================================================================
  async function loadReadinessMatrix() {
    const res = await fetch("/api/v1/academy/campaigns");
    const json = await res.json();
    const d = json.data;
    if (!d) return;

    $("kpiOverallScore").textContent = `${d.overallResilienceScore}/100`;
    $("kpiTrapRate").textContent = `${d.overallTrapRatePercent}%`;
    $("kpiReportRate").textContent = `${d.overallReportRatePercent}%`;
    $("kpiMttd").textContent = `${d.overallMttdSeconds} giây`;

    $("deptMatrixMount").innerHTML = (d.departments || [])
      .map((dep) => {
        const cls = dep.resilienceScore >= 80 ? "safe" : dep.resilienceScore < 60 ? "danger" : "";
        return `
        <div class="bar-row">
          <div class="bar-head">
            <strong>${esc(dep.department)} (${dep.attempts} lượt · ${esc(dep.readinessLevel)})</strong>
            <span class="mono">${dep.resilienceScore}/100 · MTTD ${dep.mttdSeconds}s</span>
          </div>
          <div class="bar-track"><div class="bar-fill ${cls}" style="width:${dep.resilienceScore}%"></div></div>
        </div>
      `;
      })
      .join("");

    $("skillRadarMount").innerHTML = (d.skillRadar6Axes || [])
      .map(
        (ax) => `
      <div class="bar-row">
        <div class="bar-head">
          <span>${esc(ax.label)}</span>
          <strong class="mono">${ax.score}/100</strong>
        </div>
        <div class="bar-track"><div class="bar-fill ${ax.score >= 80 ? "safe" : ax.score < 60 ? "danger" : ""}" style="width:${ax.score}%"></div></div>
      </div>
    `,
      )
      .join("");

    $("campaignListMount").innerHTML = (d.campaigns || [])
      .map(
        (c) => `
      <div class="camp-item">
        <strong>${esc(c.title)}</strong>
        <div class="small-note">Mã: <span class="mono">${esc(c.campaignId)}</span> · Phòng: ${esc(c.targetDepartment)} · ${c.scenarioIds.length} kịch bản</div>
      </div>
    `,
      )
      .join("");
  }

  // ========================================================================
  // TAB 3: LIVE AI COACH (M2 DLP & M3 SCAM DISSECTION)
  // ========================================================================
  async function runCoachDlp() {
    const submitBtn = $("formCoachDlp")?.querySelector('button[type="submit"]');
    return withLock(submitBtn, async () => {
      const { json } = await postJson("/api/v1/academy/coach/practice-dlp", {
        originalDirtyPrompt: "Soạn hợp đồng cho anh Trần Văn A, CCCD 079000000101, SĐT 0600000101, key sk-proj-DemoSecretKey99887766554433.",
        learnerCleanPrompt: $("coachDlpInput").value.trim(),
      });
      const box = $("coachDlpResult");
      box.classList.remove("hidden");
      box.className = `result-panel ${json.passed ? "safe" : "danger"}`;
      box.innerHTML = `<strong>${esc(json.grade || (json.passed ? "ĐẠT 100/100" : "CẦN CHỈNH SỬA"))}</strong> (${json.viaLiveBackend ? "LIVE M2 :4001" : "Local Fallback"})<div>${esc(json.feedback || json.message || "Đã kiểm tra dữ liệu PII.")}</div><div class="mono small-note" style="margin-top:6px">Gợi ý bản sạch: ${esc(json.sanitizedSuggestion || "Đã ẩn danh toàn bộ CCCD/SĐT/API Key")}</div>`;
    });
  }

  async function runCoachScam() {
    const submitBtn = $("formCoachScam")?.querySelector('button[type="submit"]');
    return withLock(submitBtn, async () => {
      const { json } = await postJson("/api/v1/academy/coach/dissect-scam", {
        sampleMessage: $("coachScamText").value.trim(),
        selectedCategory: $("coachScamCategory").value,
      });
      const box = $("coachScamResult");
      box.classList.remove("hidden");
      box.className = `result-panel ${json.matched ? "safe" : "warn"}`;
      const score = Number.isFinite(Number(json.score)) ? Number(json.score) : 0;
      const radarScore = Number.isFinite(Number(json.radarRiskScore)) ? Number(json.radarRiskScore) : 0;
      box.innerHTML = `<strong>Điểm phân tích: ${score}/100</strong> (${json.viaLiveBackend ? "LIVE M3 :4002" : "Local Fallback"})<div>Phân loại Radar: <span class="mono">${esc(json.expectedCategory || "CHƯA PHÂN LOẠI")}</span> (Rủi ro ${radarScore}/100)</div><div class="small-note" style="margin-top:6px">${esc(json.urgentAdvice || json.message || "")}</div>`;
    });
  }

  // ========================================================================
  // TAB 4: ED25519 DIGITAL CERTIFICATES
  // ========================================================================
  async function loadRecentCertificates() {
    const res = await fetch("/api/v1/academy/certificates");
    const json = await res.json();
    const list = json.certificates || [];
    const mount = $("certRecentList");
    if (!list.length) {
      mount.innerHTML = `<div class="muted">Chưa có chứng chỉ nào được cấp. Hãy bấm "Ký & Cấp Chứng chỉ Ed25519" bên trái.</div>`;
      return;
    }
    mount.innerHTML = list
      .map(
        (c) => `
      <div class="camp-item">
        <strong>${esc(c.payload.certId)} — ${esc(c.payload.learnerName)}</strong>
        <div class="small-note">${esc(c.payload.trackTitle)} · ${c.payload.scorePercent}% · <a href="/api/v1/academy/certificates/${encodeURIComponent(c.payload.certId)}/card" target="_blank" rel="noopener">Mở thẻ in PDF</a></div>
      </div>
    `,
      )
      .join("");
  }

  async function issueCertificate() {
    const { status, json } = await postJson("/api/v1/academy/certificates/issue", {
      learnerName: $("certLearnerName").value.trim(),
      department: $("certDepartment").value.trim(),
      track: $("certTrack").value,
      scorePercent: Number($("certScorePercent").value || 0),
      completedScenarios: 5,
    });
    const box = $("certIssueResult");
    box.classList.remove("hidden");
    if (status !== 201 || !json.certificate) {
      box.className = "result-panel danger";
      box.textContent = json.message || "Không đủ điểm tối thiểu 80%.";
      return;
    }
    const cert = json.certificate;
    state.lastIssuedCert = cert;
    $("certVerifyIdInput").value = cert.payload.certId;
    box.className = "result-panel safe";
    box.innerHTML = `<strong>Đã ký Chứng chỉ số Ed25519: ${esc(cert.payload.certId)}</strong><div class="mono small-note" style="margin-top:6px;word-break:break-all">SHA-256: ${esc(cert.payloadSha256)}<br/>Ed25519 Sig: ${esc(cert.signatureBase64Url.slice(0, 48))}...</div>`;
    loadRecentCertificates();
    verifyCertificate(cert.payload.certId, false);
  }

  async function verifyCertificate(certId, tamperTest) {
    const id = (certId || $("certVerifyIdInput").value || "").trim().toUpperCase();
    if (!id) return;
    let json;
    if (tamperTest && state.lastIssuedCert && state.lastIssuedCert.payload.certId === id) {
      const sig = state.lastIssuedCert.signatureBase64Url;
      const forged = (sig.startsWith("A") ? "B" : "A") + sig.slice(1);
      const r = await postJson(`/api/v1/academy/certificates/${encodeURIComponent(id)}/verify`, {
        signatureOverride: forged,
      });
      json = r.json;
    } else if (tamperTest) {
      const r = await postJson(`/api/v1/academy/certificates/${encodeURIComponent(id)}/verify`, {
        signatureOverride: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      });
      json = r.json;
    } else {
      const r = await fetch(`/api/v1/academy/certificates/${encodeURIComponent(id)}/verify`);
      json = await r.json();
    }

    const box = $("certVerifyResult");
    box.classList.remove("hidden");
    box.className = `result-panel ${json.valid ? "safe" : "danger"}`;
    box.innerHTML = `<strong>${json.valid ? "HỢP LỆ 100% — CHỮ KÝ ED25519 NGUYÊN VẸN" : "GIẢ MẠO / KHÔNG HỢP LỆ"}</strong><div>${esc(json.reason || "")}</div>`;

    const printLink = $("linkPrintCertCard");
    if (json.found) {
      printLink.href = `/api/v1/academy/certificates/${encodeURIComponent(id)}/card`;
      printLink.classList.remove("hidden");
    } else {
      printLink.classList.add("hidden");
    }
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("panelDrill").classList.toggle("active", tab === "drill");
    $("panelMatrix").classList.toggle("active", tab === "matrix");
    $("panelCoach").classList.toggle("active", tab === "coach");
    $("panelCert").classList.toggle("active", tab === "cert");
    if (tab === "matrix") loadReadinessMatrix();
    if (tab === "cert") loadRecentCertificates();
  }

  function init() {
    document.querySelectorAll(".tab-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));

    const applyTheme = (theme) => {
      const next = theme === "dark" ? "dark" : "light";
      document.body.dataset.theme = next;
      $("btnToggleTheme").textContent = next === "dark" ? "Chế độ sáng ấm" : "Chế độ tối dịu";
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

    $("btnToggleSenior").addEventListener("click", () => {
      const on = document.body.dataset.senior !== "true";
      document.body.dataset.senior = String(on);
      $("btnToggleSenior").classList.toggle("active", on);
      $("btnToggleSenior").textContent = on ? "Chế độ Người Cao Tuổi: ĐANG BẬT" : "Chế độ Người Cao Tuổi (Cỡ chữ lớn + Đọc to)";
      if (on && state.activeScenario) {
        speakVietnamese(`Đã bật chế độ Người cao tuổi cỡ chữ lớn. Tình huống hiện tại: ${state.activeScenario.title}`);
      }
    });

    ["btnTrackCitizen", "btnTrackEnterprise", "btnTrackDeveloper", "btnTrackMerchant"].forEach((id) => {
      $(id).addEventListener("click", () => loadTrackScenarios($(id).dataset.track));
    });
    $("scenarioSearchInput").addEventListener("input", renderScenarioList);
    $("scenarioSearchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault();
        renderScenarioList();
        const firstBtn = $("scenarioListMount")?.querySelector("[data-sc-id]");
        if (firstBtn) firstBtn.click();
      } else if (e.key === "Escape" && $("scenarioSearchInput").value) {
        $("scenarioSearchInput").value = "";
        renderScenarioList();
      }
    });
    $("learnerNameInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault();
        $("stageChoicesMount")?.querySelector(".choice-btn")?.focus();
      }
    });

    $("btnReadScenarioAloud").addEventListener("click", () => {
      if (!state.activeScenario) return;
      const t = state.activeScenario.turns[state.turnIndex];
      speakVietnamese(`${state.activeScenario.title}. ${state.activeScenario.context}. ${t ? t.message : ""}`);
    });

    $("btnReplayScenario").addEventListener("click", () => {
      if (state.activeScenario) selectScenario(state.activeScenario);
    });
    $("btnNextScenario").addEventListener("click", () => {
      if (!state.scenarios.length || !state.activeScenario) return;
      const idx = state.scenarios.findIndex((s) => s.id === state.activeScenario.id);
      selectScenario(state.scenarios[(idx + 1) % state.scenarios.length]);
    });
    $("btnIssueCertFromDrill").addEventListener("click", () => {
      $("certLearnerName").value = $("learnerNameInput").value.trim() || "Nguyễn Minh Anh";
      $("certDepartment").value = $("learnerDeptSelect").value;
      $("certTrack").value = state.track;
      $("certScorePercent").value = String(Math.max(80, state.lastScore));
      switchTab("cert");
      issueCertificate();
    });

    // Tab 2 Matrix
    $("btnRefreshMatrix").addEventListener("click", loadReadinessMatrix);
    $("formCreateCampaign").addEventListener("submit", async (e) => {
      e.preventDefault();
      const { status, json } = await postJson("/api/v1/academy/campaigns", {
        title: $("campTitleInput").value.trim(),
        targetDepartment: $("campDeptSelect").value,
        track: $("campTrackSelect").value,
      });
      const box = $("campCreateStatus");
      box.classList.remove("hidden");
      box.className = `result-panel ${status === 201 ? "safe" : "danger"}`;
      box.textContent = status === 201 ? `Đã tạo chiến dịch ${json.campaign.campaignId} thành công.` : "Không tạo được chiến dịch.";
      loadReadinessMatrix();
    });

    // Tab 3 Coach
    $("formCoachDlp").addEventListener("submit", (e) => {
      e.preventDefault();
      runCoachDlp();
    });
    $("btnCoachDlpCleanSample").addEventListener("click", () => {
      $("coachDlpInput").value = "Soạn mẫu hợp đồng tiêu chuẩn cho [KHACH_HANG_A] (đã ẩn danh CCCD và SĐT theo Nghị định 13/2023) sử dụng cấu hình bảo mật từ máy chủ nội bộ.";
      runCoachDlp();
    });
    $("formCoachScam").addEventListener("submit", (e) => {
      e.preventDefault();
      runCoachScam();
    });

    // Tab 4 Certs & Enter key shortcuts
    $("formIssueCert").addEventListener("submit", (e) => {
      e.preventDefault();
      withLock($("formIssueCert").querySelector('button[type="submit"]'), issueCertificate);
    });
    $("formVerifyCert").addEventListener("submit", (e) => {
      e.preventDefault();
      withLock($("formVerifyCert").querySelector('button[type="submit"]'), () => verifyCertificate($("certVerifyIdInput").value, false));
    });
    $("btnVerifyCertTamper").addEventListener("click", () => withLock("btnVerifyCertTamper", () => verifyCertificate($("certVerifyIdInput").value, true)));

    [
      ["campTitleInput", "formCreateCampaign"],
      ["certLearnerName", "formIssueCert"],
      ["certDepartment", "formIssueCert"],
      ["certScorePercent", "formIssueCert"],
      ["certVerifyIdInput", "formVerifyCert"],
    ].forEach(([inputId, formId]) => {
      $(inputId)?.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.isComposing) {
          e.preventDefault();
          $(formId)?.requestSubmit();
        }
      });
    });
    [
      ["coachDlpInput", "formCoachDlp"],
      ["coachScamText", "formCoachScam"],
    ].forEach(([taId, formId]) => {
      $(taId)?.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
          e.preventDefault();
          $(formId)?.requestSubmit();
        }
      });
    });

    loadTrackScenarios("citizen");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
