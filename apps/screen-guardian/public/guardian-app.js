(() => {
  const $ = (id) => document.getElementById(id);

  /** Mỗi trình duyệt một hồ sơ PIN và khuôn mặt riêng, dùng chung với dashboard qua cùng khóa này. */
  function guardianUserId() {
    try {
      const saved = localStorage.getItem("ts_guardian_user");
      if (saved) return saved;
      const id = `u-${crypto.randomUUID()}`;
      localStorage.setItem("ts_guardian_user", id);
      return id;
    } catch {
      return "demo-citizen-vn";
    }
  }

  const state = {
    userId: guardianUserId(),
    sessionId: `sg-web-${Math.random().toString(36).slice(2, 10)}`,
    deviceType: "DESKTOP_LAPTOP",
    consentToken: null,
    allowedScopes: [],
    activeChallenge: null,
    sse: null,
    lastPairingCode: null,
    lastAgentId: null,
    lastAgentToken: null,
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.consentToken && !headers["x-consent-token"]) {
      headers["x-consent-token"] = state.consentToken;
    }
    if (state.authProofToken) headers["x-auth-proof"] ??= state.authProofToken;
    let body = opts.body;
    if (body && typeof body === "object") {
      headers["content-type"] = "application/json";
      body = JSON.stringify(body);
    }
    const res = await fetch(path, {
      method: opts.method || (body ? "POST" : "GET"),
      headers,
      body,
    });
    const json = await res.json().catch(() => ({}));
    // Giữ bằng chứng vừa xác thực để chủ máy đăng ký lại khuôn mặt mà không phải quét hai lần.
    if (json.authProofToken) state.authProofToken = json.authProofToken;
    return { status: res.status, ok: res.ok, json };
  }

  /** Lệnh chạy agent, trỏ đúng máy chủ đang mở. Bản gộp cổng và bản chạy riêng đều nhận cùng đường dẫn API. */
  function agentCommand(code) {
    return `npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=${code} --server=${window.location.origin}`;
  }

  function showStrip(elId, message, tone = "safe") {
    const el = $(elId);
    if (!el) return;
    el.className = `feedback-strip ${tone}`;
    el.textContent = message;
    el.classList.remove("hidden");
  }

  function switchTab(panelId) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === panelId);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === panelId);
    });
    if (panelId === "panelHostAudit") {
      refreshAuditLedger();
      refreshHostAgents();
    }
  }

  function setDeviceMode(deviceType) {
    state.deviceType = deviceType === "MOBILE_PHONE" ? "MOBILE_PHONE" : "DESKTOP_LAPTOP";
    $("btnModeDesktop").classList.toggle("active", state.deviceType === "DESKTOP_LAPTOP");
    $("btnModeMobile").classList.toggle("active", state.deviceType === "MOBILE_PHONE");
    const badge = $("devicePolicyBadge");
    if (state.deviceType === "MOBILE_PHONE") {
      badge.className = "status-chip safe";
      badge.textContent = "Điện thoại · Yêu cầu Quét Khuôn Mặt + Liveness";
    } else {
      badge.className = "status-chip";
      badge.textContent = "Máy tính · Yêu cầu Mã PIN 6 số scrypt";
    }
  }

  function readSelectedScopes() {
    const scopes = [];
    if ($("chkScopeScreen").checked) scopes.push("SCREEN_CAPTURE");
    if ($("chkScopeFace").checked) scopes.push("FACE_CAMERA");
    if ($("chkScopePii").checked) scopes.push("PII_FORM_GUARD");
    if ($("chkScopeHost").checked) scopes.push("LOCAL_HOST_AGENT");
    return scopes;
  }

  function updateConsentBadges() {
    const hdr = $("hdrConsentPill");
    const formBadge = $("demoFormGuardBadge");
    if (state.consentToken && state.allowedScopes.length > 0) {
      hdr.className = "status-chip safe";
      hdr.textContent = `ALLOW (${state.allowedScopes.length}/4 quyền)`;
      formBadge.className = "status-chip safe";
      formBadge.textContent = "Lá chắn PII đang bật";
    } else {
      hdr.className = "status-chip danger";
      hdr.textContent = "DENY / Chưa cấp phép";
      formBadge.className = "status-chip warn";
      formBadge.textContent = "Cần cấp phép ALLOW";
    }
  }

  // ========================================================================
  // 1. CONSENT PORTAL (ALLOW / DENY / INSTANT REVOKE)
  // ========================================================================
  async function handleConsentDecision(decision) {
    const scopes = readSelectedScopes();
    if (scopes.length === 0) {
      showStrip("consentFeedbackBox", "Vui lòng chọn ít nhất 1 phạm vi quyền trước khi xác nhận.", "warn");
      return;
    }
    const r = await api("/api/v1/guardian/consent/decide", {
      body: {
        sessionId: state.sessionId,
        userId: state.userId,
        deviceType: state.deviceType,
        decision,
        scopes,
      },
    });
    if (!r.ok) {
      showStrip("consentFeedbackBox", r.json?.error?.message || "Không thể ghi nhận quyết định cấp phép.", "danger");
      return;
    }
    state.consentToken = r.json.consentToken || null;
    state.allowedScopes = Array.isArray(r.json.allowedScopes) ? r.json.allowedScopes : [];
    if (decision === "DENY" && !state.allowedScopes.includes("SCREEN_CAPTURE")) {
      window.ScreenGuardianScreen?.stopDisplayCapture();
    }
    $("consentTokenMeta").textContent = state.consentToken
      ? `Token hiệu lực đến ${new Date(r.json.tokenExpiresAt).toLocaleTimeString("vi-VN")} · SHA-256: ${String(r.json.auditHash).slice(0, 14)}…`
      : `Không cấp token (DENY) · SHA-256: ${String(r.json.auditHash).slice(0, 14)}…`;
    updateConsentBadges();
    showStrip("consentFeedbackBox", r.json.messageVi, decision === "ALLOW" ? "safe" : "warn");
  }

  async function handleEmergencyRevoke() {
    window.ScreenGuardianScreen?.stopDisplayCapture();
    window.ScreenGuardianAlerts.reset();
    window.ScreenGuardianFace?.stopCamera();
    const r = await api("/api/v1/guardian/consent/revoke", {
      body: {
        sessionId: state.sessionId,
        consentToken: state.consentToken || undefined,
        reason: "Người dùng bấm Tắt & thu hồi quyền khẩn cấp",
      },
    });
    state.consentToken = null;
    state.allowedScopes = [];
    closePiiModal();
    updateConsentBadges();
    $("consentTokenMeta").textContent = "Đã thu hồi toàn bộ quyền truy cập";
    showStrip(
      "consentFeedbackBox",
      r.json?.messageVi || "Đã TẮT & thu hồi toàn bộ quyền truy cập ngay lập tức.",
      "danger",
    );
  }

  // ========================================================================
  // 2. SCREEN CAPTURE + CV/AI VISION ANALYSIS + 2-STEP PII GUARD MODAL
  // ========================================================================
  function renderScreenAnalysis(data) {
    const panel = $("screenVerdictBox");
    const head = $("screenVerdictHeadline");
    const sub = $("screenVerdictSub");
    const list = $("screenSignalsList");

    const tone =
      data.status === "PHISHING_CRITICAL"
        ? "danger"
        : data.status === "PII_INPUT_DETECTED" || data.status === "SUSPICIOUS_LOGIN_FORM"
          ? "warn"
          : data.inconclusive
            ? "warn"
            : "safe";
    panel.className = `verdict-panel ${tone}`;
    head.textContent = data.headlineVi || data.status;
    const reader = data.aiVision?.used ? `AI Vision ${data.aiVision.model}, ${data.aiVision.latencyMs} ms` : data.aiVision?.error ? `AI lỗi: ${data.aiVision.error.code}${data.aiVision.error.httpStatus ? ` HTTP ${data.aiVision.error.httpStatus}` : ""}` : "Bộ nhận diện trong máy";
    sub.textContent = `${data.inconclusive ? "Chưa chấm được điểm" : `Điểm rủi ro: ${data.riskScore}/100`} · ${reader} · SHA-256: ${String(data.auditHash || "").slice(0, 16)}…`;

    const signals = Array.isArray(data.signals) ? data.signals : [];
    list.innerHTML = signals.length
      ? signals.map((s) => `<li>${esc(s)}</li>`).join("")
      : data.inconclusive
        ? "<li>Chưa ai đọc được chữ trong khung hình này. Nhập khóa AI ở trên để canh thật.</li>"
        : "<li>Không phát hiện biểu mẫu nhạy cảm hoặc tên miền giả mạo trên khung hình.</li>";

    // Khung hình trực tiếp tới mỗi vài giây: chỉ mở hộp thoại khi có cảnh báo mới, không mở lại liên tục.
    const isNews = data.live ? window.ScreenGuardianAlerts.update(data) : true;
    if (isNews && !state.activeChallenge && data.requiresTwoStepConfirmation && data.challengeId) {
      openPiiModal(data);
    }
  }

  // Khóa AI dùng chung: lưu và đồng bộ ở ai-key-sync.js, ở đây chỉ hiện lên ô nhập.
  const sharedAi = window.TrustShieldAiKey;

  function syncSharedAiKeyFromSession() {
    const config = sharedAi.get();
    const input = $("visionByokKey");
    if (input.value.trim() !== (config?.key ?? "")) input.value = config?.key ?? "";
    // Có khóa mới thì quay về tự động, để không còn kẹt ở lựa chọn cũ.
    $("visionProviderSelect").value = "auto";
  }

  function persistSharedAiKeyToSession() {
    const key = $("visionByokKey").value.trim();
    const provider = $("visionProviderSelect").value;
    if (!key) return sharedAi.clear();
    sharedAi.save({ key, provider: provider === "auto" || provider === "local" ? "" : provider });
  }

  async function sendFrameForAnalysis(payload) {
    // Khóa AI đi kèm qua header do ai-key-sync.js gắn. Có khóa là đọc ảnh bằng AI, trừ khi người dùng tự chọn chỉ dùng bộ nhận diện trong máy.
    const { live = false, ...frame } = payload;
    const r = await api("/api/v1/guardian/screen/analyze-frame", {
      body: { ...frame, deviceTypeOverride: state.deviceType, useAiVision: $("visionProviderSelect").value !== "local" },
    });
    if (!r.ok) {
      const panel = $("screenVerdictBox");
      panel.className = "verdict-panel danger";
      $("screenVerdictHeadline").textContent = `Bị chặn (${r.status} · ${r.json?.error?.code || "ERROR"})`;
      $("screenVerdictSub").textContent =
        r.json?.error?.message || "Bạn cần bấm Cho phép (ALLOW) trước khi phân tích màn hình.";
      $("screenSignalsList").innerHTML = "";
      return null;
    }
    renderScreenAnalysis({ ...r.json, live });
    return r.json;
  }

  function openPiiModal(challengeData) {
    state.activeChallenge = challengeData;
    $("modalPiiTitle").textContent = challengeData.headlineVi || "Dừng lại — Phát hiện thao tác nhập thông tin cá nhân";
    $("modalPiiQuestion").textContent =
      challengeData.confirmationPromptVi ||
      "Hệ thống phát hiện thao tác nhập thông tin cá nhân nhạy cảm (CCCD / Mật khẩu / Ngân hàng / OTP). Bạn có THỰC SỰ đồng ý chia sẻ thông tin này cho trang này không?";

    const tags = Array.isArray(challengeData.detectedPiiTypes) ? challengeData.detectedPiiTypes : [];
    $("modalPiiTags").innerHTML = tags.length
      ? tags.map((t) => `<span class="pii-tag">${esc(t)}</span>`).join("")
      : `<span class="pii-tag">SENSITIVE_FORM</span>`;

    $("modalPiiRedacted").textContent = challengeData.redactedSnippet
      ? `Đã che: ${challengeData.redactedSnippet}`
      : "Biểu mẫu nhập liệu nhạy cảm đang kích hoạt bảo vệ 2 bước.";

    $("modalStep1Actions").classList.remove("hidden");
    $("modalStep2Face").classList.add("hidden");
    $("modalStep2Pin").classList.add("hidden");
    $("modalAuthFeedback").classList.add("hidden");
    $("modalPinInput").value = "";
    $("piiGuardModal").classList.remove("hidden");
  }

  function closePiiModal() {
    $("piiGuardModal").classList.add("hidden");
    state.activeChallenge = null;
  }

  async function finalizePiiAction(userConfirmedShare, authProofToken = null) {
    if (!state.activeChallenge?.challengeId) return;
    const r = await api("/api/v1/guardian/action/authorize", {
      body: {
        challengeId: state.activeChallenge.challengeId,
        userConfirmedShare,
        authProofToken,
      },
    });
    if (!r.ok) {
      showStrip("modalAuthFeedback", r.json?.error?.message || "Chưa đủ điều kiện mở khóa.", "danger");
      return;
    }

    const box = $("demoFormResultBox");
    if (r.json.unlocked) {
      box.className = "verdict-panel safe";
      $("demoFormVerdictTitle").textContent = "Đã xác thực danh tính — Cho phép tiếp tục phiên";
      $("demoFormVerdictDesc").textContent = `${r.json.messageVi} · SHA-256: ${String(r.json.auditHash).slice(0, 18)}…`;
      showStrip("modalAuthFeedback", r.json.messageVi, "safe");
      setTimeout(closePiiModal, 900);
    } else {
      box.className = "verdict-panel danger";
      $("demoFormVerdictTitle").textContent = "Đã khóa chia sẻ thông tin cá nhân";
      $("demoFormVerdictDesc").textContent = `${r.json.messageVi} · SHA-256: ${String(r.json.auditHash).slice(0, 18)}…`;
      closePiiModal();
    }
  }

  // ========================================================================
  // 3. FACE BIOMETRICS (MOBILE)
  // ========================================================================
  function updateFacePanel(r, fallbackHeadline) {
    const data = r.json || {};
    const panel = $("faceResultPanel");
    const ok = r.ok && (data.verified === true || data.enrolled === true);
    panel.className = `verdict-panel ${ok ? "safe" : "danger"}`;
    $("faceVerdictHeadline").textContent = ok
      ? fallbackHeadline
      : `Bị từ chối (${data.code || data.error?.code || r.status})`;
    $("faceVerdictMessage").textContent = data.messageVi || data.error?.message || "Không thể xác thực khuôn mặt.";

    if (data.similarityPercent !== undefined) {
      $("faceStatSimilarity").textContent = `${data.similarityPercent}% (ngưỡng ≥ 86%)`;
    }
    if (data.liveness?.status) {
      $("faceStatLiveness").textContent =
        data.liveness.status === "LIVE_HUMAN_VERIFIED"
          ? `NGƯỜI THẬT (delta=${data.liveness.maxDelta})`
          : `ẢNH TĨNH GIẢ MẠO (delta=${data.liveness.maxDelta})`;
    }
    if (data.templateHash) {
      $("faceStatHash").textContent = `${String(data.templateHash).slice(0, 24)}…`;
    }
    refreshFaceStatus();
  }

  async function refreshFaceStatus() {
    const r = await api(`/api/v1/guardian/face/status?userId=${encodeURIComponent(state.userId)}`);
    if (!r.ok) return;
    const enrolled = Boolean(r.json.enrolled);
    $("faceEnrollBadge").className = `status-chip ${enrolled ? "safe" : ""}`;
    $("faceEnrollBadge").textContent = enrolled ? "Đã cài đặt mẫu 64D" : "Chưa cài đặt";
    $("faceStatEnrolled").textContent = enrolled ? "Đã đăng ký (WAL SHA-256)" : "Chưa đăng ký";
    if (r.json.templateHash) {
      $("faceStatHash").textContent = `${String(r.json.templateHash).slice(0, 24)}…`;
    }
  }

  // ========================================================================
  // 4. DESKTOP SCRYPT PIN + RECOVERY
  // ========================================================================
  async function refreshPinStatus() {
    const r = await api(`/api/v1/guardian/pin/status?userId=${encodeURIComponent(state.userId)}`);
    if (!r.ok) return;
    const badge = $("pinStatusBadge");
    if (r.json.locked) {
      badge.className = "status-chip danger";
      badge.textContent = `Đang khóa (${r.json.retryAfterSec}s)`;
    } else if (r.json.configured) {
      badge.className = "status-chip safe";
      badge.textContent = "Đã cài đặt (scrypt)";
    } else {
      badge.className = "status-chip";
      badge.textContent = "Chưa cài đặt";
    }
    if (r.json.securityQuestion && $("pinRecoveryQuestionLabel")) {
      $("pinRecoveryQuestionLabel").textContent = r.json.securityQuestion;
    }
  }

  // ========================================================================
  // 5. HOST COMPANION AGENT, SSE & AUDIT LEDGER
  // ========================================================================
  function pushSseRow(label, detail, tone = "") {
    const feed = $("liveSseFeed");
    if (!feed) return;
    const row = document.createElement("div");
    row.className = `event-row ${tone}`;
    row.innerHTML = `<strong>${esc(label)}</strong> · <span class="mono small-note">${new Date().toLocaleTimeString("vi-VN")}</span><div>${esc(detail)}</div>`;
    feed.prepend(row);
    while (feed.children.length > 25) feed.lastElementChild.remove();
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const es = new EventSource("/api/v1/guardian/events");
    state.sse = es;
    es.addEventListener("connected", () => {
      pushSseRow("SSE Kết nối", "Luồng sự kiện thời gian thực Screen Guardian (:4012) đã sẵn sàng.", "safe");
    });
    es.addEventListener("consent_updated", (e) => {
      const d = JSON.parse(e.data);
      pushSseRow(`Consent ${d.decision}`, `Phạm vi: ${(d.allowedScopes || []).join(", ") || "Không có"}`, d.decision === "ALLOW" ? "safe" : "");
    });
    es.addEventListener("consent_revoked", () => {
      pushSseRow("THU HỒI QUYỀN KHẨN CẤP", "Toàn bộ Consent Token & Agent đã bị ngắt ngay lập tức.", "danger");
    });
    es.addEventListener("pii_alert", (e) => {
      const d = JSON.parse(e.data);
      pushSseRow(`Cảnh báo PII (${d.status})`, `${d.headlineVi} · Yêu cầu: ${d.requiredAuthMethod}`, "danger");
    });
    es.addEventListener("host_agent_connected", (e) => {
      const d = JSON.parse(e.data);
      pushSseRow("Host Agent đã kết nối", `${d.hostName} (${d.platform}) · agentId=${d.agentId}`, "safe");
      refreshHostAgents();
    });
    es.addEventListener("host_alert", (e) => {
      const d = JSON.parse(e.data);
      pushSseRow(`Host Alert [${d.severity}]`, `${d.adviceVi} · ${d.redactedPreview || ""}`, d.severity === "CRITICAL" || d.severity === "HIGH" ? "danger" : "");
    });
    es.addEventListener("host_agent_disconnected", () => {
      pushSseRow("Host Agent đã ngắt kết nối", "Token của Agent đã bị thu hồi.", "danger");
      refreshHostAgents();
    });
  }

  async function refreshHostAgents() {
    const r = await api(`/api/v1/guardian/host/status?sessionId=${encodeURIComponent(state.sessionId)}`);
    if (!r.ok) return;
    const chip = $("hostAgentCountChip");
    const active = Number(r.json.activeAgents || 0);
    chip.className = `status-chip ${active > 0 ? "safe" : ""}`;
    chip.textContent = `${active} Agent đang kết nối`;
  }

  async function refreshAuditLedger() {
    const r = await api("/api/v1/guardian/audit/ledger?limit=25");
    if (!r.ok) return;
    const integ = r.json.integrity || {};
    const chip = $("auditIntegrityChip");
    chip.className = `status-chip ${integ.valid ? "safe" : "danger"}`;
    chip.textContent = integ.valid ? `Chuỗi SHA-256 hợp lệ (${integ.totalEntries} bản ghi)` : "PHÁT HIỆN SỬA ĐỔI CHUỖI!";
    $("auditHeadHashBar").textContent = `Head SHA-256: ${integ.headHash || "—"}`;

    const entries = Array.isArray(r.json.entries) ? r.json.entries : [];
    const list = $("auditLedgerList");
    list.innerHTML = entries.length
      ? entries
          .map(
            (e) =>
              `<div class="event-row"><strong>#${e.seq} · ${esc(e.kind)}</strong> <span class="mono small-note">${esc(e.timestamp)}</span><div class="mono small-note">hash: ${esc(String(e.entryHash).slice(0, 32))}…</div></div>`,
          )
          .join("")
      : `<div class="event-row">Chưa có bản ghi kiểm toán nào. Hãy cấp phép ALLOW hoặc thử tính năng ở Tab 1–3.</div>`;
  }

  // ========================================================================
  // WIRE ALL EVENTS ON DOMContentLoaded
  // ========================================================================
  function bindEvents() {
    // Theme toggle
    $("btnToggleTheme").addEventListener("click", () => {
      const next = document.body.dataset.theme === "dark" ? "light" : "dark";
      document.body.dataset.theme = next;
      $("btnToggleTheme").textContent = next === "dark" ? "Sáng ấm" : "Tối dịu";
    });

    // Device mode buttons
    $("btnModeDesktop").addEventListener("click", () => setDeviceMode("DESKTOP_LAPTOP"));
    $("btnModeMobile").addEventListener("click", () => setDeviceMode("MOBILE_PHONE"));

    // Main tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Consent controls
    $("btnConsentAllow").addEventListener("click", async () => {
      window.ScreenGuardianAlerts.unlockSound();
      await handleConsentDecision("ALLOW");
      if (!state.consentToken || !state.allowedScopes.includes("SCREEN_CAPTURE")) return;
      if (window.ScreenGuardianScreen.supportsDisplayMedia()) await startLiveCapture();
      else useMobileMode();
    });
    $("btnConsentDeny").addEventListener("click", () => handleConsentDecision("DENY"));
    $("btnConsentRevoke").addEventListener("click", handleEmergencyRevoke);
    $("btnEmergencyRevokeTop").addEventListener("click", handleEmergencyRevoke);

    // Live screen capture buttons
    $("btnStartScreenShare").addEventListener("click", startLiveCapture);

    async function startLiveCapture() {
      if (!state.consentToken || !state.allowedScopes.includes("SCREEN_CAPTURE")) {
        showStrip("consentFeedbackBox", "Cần bấm Cho phép (ALLOW) quyền SCREEN_CAPTURE trước khi quay màn hình.", "danger");
        return;
      }
      if (!window.ScreenGuardianScreen.supportsDisplayMedia()) {
        useMobileMode();
        return;
      }
      const alerts = window.ScreenGuardianAlerts;
      alerts.unlockSound();
      // Hỏi quyền thông báo trước, vì sau khi chọn thẻ thì người dùng đã rời trang này.
      const permission = await alerts.askPermission();
      try {
        await window.ScreenGuardianScreen.startDisplayCapture(
          (snap) => snap && sendFrameForAnalysis({ live: true, frameBase64: snap.frameBase64, mimeType: "image/jpeg", fileName: "live-screen.jpg", pageTitle: "Khung hình trực tiếp", clientMetrics: snap.cvMetrics }),
          { stayHere: alerts.supportsPip() && !alerts.isPipOpen(), onEnded: alerts.reset },
        );
        const reach = [
          permission === "granted" ? "thông báo của máy" : "",
          alerts.isPipOpen() ? "cửa sổ nổi" : "",
          alerts.isSoundOn() ? "chuông và giọng đọc" : "",
        ].filter(Boolean);
        const hint = alerts.supportsPip() && !alerts.isPipOpen() ? " Bấm Mở cửa sổ nổi rồi hãy chuyển sang trang cần dùng." : "";
        const aiNote = sharedAi.get() || (await hasServerAi()) ? "" : " Chưa có khóa AI nên chưa đọc được chữ trên màn hình.";
        showStrip("consentFeedbackBox", `Đang canh. Bạn sẽ được báo bằng ${reach.join(", ") || "tên thẻ"}.${hint}${aiNote}`, aiNote ? "warn" : "safe");
      } catch (err) {
        if (err?.name === "InvalidStateError") {
          showStrip("consentFeedbackBox", "Đã nhận quyền thông báo. Bấm Bắt đầu quay màn hình để chọn thẻ cần canh.", "warn");
          return;
        }
        const cancelled = err?.name === "NotAllowedError" || err?.name === "AbortError";
        showStrip("consentFeedbackBox", cancelled ? "Bạn chưa chọn màn hình nào. Ô nhập trên trang này vẫn được canh." : err.message || "Không quay được màn hình.", "warn");
      }
    }

    async function hasServerAi() {
      const r = await api("/api/v1/guardian/ai/status");
      return Boolean(r.json?.active);
    }

    /** iPhone và nhiều máy Android không cho web quay màn hình: đổi sang quét ảnh chụp và canh ô nhập. */
    function useMobileMode() {
      showStrip("consentFeedbackBox", "Điện thoại này không cho trang web quay màn hình, đó là quy định của hệ điều hành chứ không phải lỗi. Đã bật canh ô nhập trên trang này. Muốn quét màn hình thì chụp lại rồi chọn ảnh bên dưới.", "safe");
      $("mobileScreenFallbackBox")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    // Canh ngay lúc gõ hoặc dán. Chỉ gửi loại dữ liệu và bản đã che, không gửi nội dung ô nhập.
    let typingTimer = 0;
    let warned = "";
    $("protectedDemoForm").addEventListener("input", (event) => {
      const field = event.target;
      if (!(field instanceof HTMLInputElement) || field.id === "demoFormUrl" || !state.consentToken || !state.allowedScopes.includes("PII_FORM_GUARD")) return;
      clearTimeout(typingTimer);
      typingTimer = setTimeout(() => {
        const label = field.closest("label")?.textContent?.trim() ?? "";
        const hits = window.PiiDetector.detectSensitive(field.value, label, field.type === "password");
        const key = hits.map((h) => h.kind + h.masked).join();
        if (!hits.length || key === warned || state.activeChallenge) return;
        warned = key;
        void sendFrameForAnalysis({ pageUrl: $("demoFormUrl").value.trim(), pageTitle: "Đang gõ vào biểu mẫu", focusedFieldName: hits.map((h) => window.PiiDetector.SENSITIVE_LABEL_VI[h.kind]).join(", "), visibleText: hits.map((h) => h.masked).join(" ") });
      }, 500);
    });

    $("btnUploadMobileScreenshot")?.addEventListener("click", async () => {
      if (!state.consentToken || !state.allowedScopes.includes("SCREEN_CAPTURE")) {
        showStrip("consentFeedbackBox", "Cần bấm Cho phép (ALLOW) quyền SCREEN_CAPTURE trước khi quét ảnh màn hình di động.", "danger");
        return;
      }
      const fileInp = $("mobileScreenshotInput");
      const file = fileInp?.files?.[0];
      if (!file) {
        showStrip("consentFeedbackBox", "Hãy chọn 1 ảnh chụp màn hình (JPEG/PNG/WebP) trước khi quét.", "warn");
        return;
      }
      try {
        const snap = await window.ScreenGuardianScreen.loadImageFileToCanvas(file);
        await sendFrameForAnalysis({
          frameBase64: snap.frameBase64,
          mimeType: snap.mimeType,
          fileName: snap.fileName,
          pageTitle: "Ảnh chụp màn hình",
          clientMetrics: snap.cvMetrics,
        });
      } catch (err) {
        showStrip("consentFeedbackBox", err.message || "Không thể xử lý ảnh chụp màn hình.", "danger");
      }
    });

    sharedAi.subscribe(syncSharedAiKeyFromSession);
    $("visionByokKey").addEventListener("change", persistSharedAiKeyToSession);
    $("visionByokKey").addEventListener("input", () => {
      if (sharedAi.detect($("visionByokKey").value.trim())) persistSharedAiKeyToSession();
    });

    $("btnVisionClearKey").addEventListener("click", () => {
      sharedAi.clear();
      syncSharedAiKeyFromSession();
      $("visionAiTestStatus").textContent = "Đã xóa khóa khỏi phiên, ở mọi ứng dụng đang mở.";
    });

    $("btnVisionTestKey").addEventListener("click", async () => {
      persistSharedAiKeyToSession();
      $("visionAiTestStatus").textContent = "Đang gọi thử hãng AI.";
      const r = await api("/api/v1/guardian/ai/test-key", { body: {} });
      if (!r.json?.ok) {
        $("visionAiTestStatus").textContent = r.json?.message || "Chưa kết nối được hãng AI.";
        return;
      }
      const config = sharedAi.get();
      if (config) sharedAi.save({ key: config.key, provider: r.json.detectedProvider, model: r.json.model, verified: true });
      $("visionProviderSelect").value = "auto";
      $("visionAiTestStatus").textContent = `Kết nối thành công: ${r.json.model} · ${r.json.latencyMs} ms. Từ giờ mọi khung hình được đọc bằng AI Vision.`;
    });

    const alerts = window.ScreenGuardianAlerts;
    const renderSound = () => {
      $("btnToggleSound").textContent = alerts.isSoundOn() ? "Âm thanh cảnh báo: Bật" : "Âm thanh cảnh báo: Tắt";
      $("btnToggleSound").setAttribute("aria-pressed", String(alerts.isSoundOn()));
    };
    renderSound();
    $("btnToggleSound").addEventListener("click", () => {
      alerts.toggleSound();
      renderSound();
    });
    $("btnOpenPip").addEventListener("click", async () => {
      if (!alerts.supportsPip()) {
        showStrip("consentFeedbackBox", "Trình duyệt này chưa có cửa sổ nổi. Dùng Chrome hoặc Edge trên máy tính. Ở đây bạn vẫn được báo bằng thông báo, âm thanh và tên thẻ.", "warn");
        return;
      }
      try {
        await alerts.openPip({ onStop: () => window.ScreenGuardianScreen.stopDisplayCapture() });
      } catch {
        showStrip("consentFeedbackBox", "Chưa mở được cửa sổ nổi. Bấm lại lần nữa.", "warn");
      }
    });

    $("btnScanFrameNow").addEventListener("click", async () => {
      const snap = window.ScreenGuardianScreen.snapshotLiveVideoToCanvas();
      if (!snap) {
        showStrip("consentFeedbackBox", "Chưa quay màn hình nên chưa có khung hình thật để quét. Bấm Bắt đầu quay, hoặc dùng nút Thử khung hình mô phỏng.", "warn");
        return;
      }
      await sendFrameForAnalysis({
        frameBase64: snap.frameBase64,
        mimeType: "image/jpeg",
        fileName: "manual-frame.jpg",
        pageTitle: "Khung hình trực tiếp",
        clientMetrics: snap.cvMetrics,
      });
    });

    $("btnStopScreenShare").addEventListener("click", () => {
      window.ScreenGuardianScreen.stopDisplayCapture();
      alerts.reset();
    });

    $("btnDemoPhishFrame").addEventListener("click", async () => {
      const snap = window.ScreenGuardianScreen.renderSyntheticScreen("phishing");
      await sendFrameForAnalysis({
        frameBase64: snap.frameBase64,
        mimeType: "image/jpeg",
        fileName: "phish-demo.jpg",
        pageUrl: "http://vietcombamk-verify.top/cap-nhat-sinh-trac-hoc",
        pageTitle: "Xác thực sinh trắc học khẩn cấp (Mô phỏng)",
        visibleText: "Nhập CCCD 079000000101, Mật khẩu Internet Banking và mã SmartOTP 849201",
        focusedFieldName: "password_otp",
        clientMetrics: { ...snap.cvMetrics, formInputCount: 3, passwordFieldCount: 1 },
      });
    });

    $("btnDemoSafeFrame").addEventListener("click", async () => {
      const snap = window.ScreenGuardianScreen.renderSyntheticScreen("safe");
      await sendFrameForAnalysis({
        frameBase64: snap.frameBase64,
        mimeType: "image/jpeg",
        fileName: "safe-news.jpg",
        pageUrl: "https://baochinhphu.vn/tin-tuc-an-toan-thong-tin",
        pageTitle: "Bản tin An toàn thông tin (Mô phỏng)",
        visibleText: "Bài viết hướng dẫn kỹ năng phòng tránh lừa đảo trực tuyến.",
        clientMetrics: { ...snap.cvMetrics, formInputCount: 0, passwordFieldCount: 0 },
      });
    });

    // Protected Demo Form
    $("btnFillDemoFormPii").addEventListener("click", () => {
      $("demoFormCccd").value = "079000000101";
      $("demoFormPassword").value = "MatKhauDemo2026!";
      $("demoFormOtp").value = "849201";
    });

    $("protectedDemoForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cccd = $("demoFormCccd").value.trim();
      const pwd = $("demoFormPassword").value;
      const otp = $("demoFormOtp").value.trim();
      await sendFrameForAnalysis({
        pageUrl: $("demoFormUrl").value.trim(),
        pageTitle: "Biểu mẫu đăng ký / xác thực ngân hàng (Mô phỏng)",
        visibleText: window.PiiDetector.maskSensitive(`CCCD: ${cccd} | OTP: ${otp}`),
        focusedFieldName: pwd ? "password_cccd_otp" : "cccd_form",
        typedPreview: window.PiiDetector.maskSensitive(`${cccd} ${otp}`, "cccd otp"),
        clientMetrics: { formInputCount: 4, passwordFieldCount: pwd ? 1 : 0 },
      });
    });

    // 2-Step PII Modal buttons
    $("btnModalDeclineShare").addEventListener("click", () => finalizePiiAction(false, null));
    $("btnModalProceedAuth").addEventListener("click", () => {
      $("modalStep1Actions").classList.add("hidden");
      $("modalAuthFeedback").classList.add("hidden");
      if (state.deviceType === "MOBILE_PHONE") {
        $("modalStep2Face").classList.remove("hidden");
      } else {
        $("modalStep2Pin").classList.remove("hidden");
        $("modalPinInput").focus();
      }
    });

    $("btnModalCancelAuth").addEventListener("click", () => finalizePiiAction(false, null));
    $("btnModalFallbackPin")?.addEventListener("click", () => {
      $("modalStep2Face").classList.add("hidden");
      $("modalStep2Pin").classList.remove("hidden");
      $("modalAuthFeedback").classList.add("hidden");
      $("modalPinInput").focus();
    });
    $("btnModalCancelPin").addEventListener("click", () => finalizePiiAction(false, null));
    $("btnModalGoRecoverPin").addEventListener("click", () => {
      closePiiModal();
      switchTab("panelPcPin");
      $("pinRecoveryBox").classList.remove("hidden");
    });

    $("btnModalVerifyFaceCam").addEventListener("click", async () => {
      try {
        // Không có camera thì không được qua bằng khuôn mặt mẫu: mở camera, hoặc dùng PIN.
        if (!window.ScreenGuardianFace.isCameraActive()) {
          await window.ScreenGuardianFace.startCamera();
          showStrip("modalAuthFeedback", "Camera đã mở. Nhìn thẳng, chớp mắt rồi bấm quét lần nữa.", "safe");
          return;
        }
        const frames = await window.ScreenGuardianFace.captureLiveThreeFrames();
        const r = await api("/api/v1/guardian/face/verify", {
          body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
        });
        if (!r.ok || !r.json.authProofToken) {
          showStrip(
            "modalAuthFeedback",
            r.json?.messageVi || r.json?.error?.message || "Khuôn mặt chưa đăng ký hoặc không khớp. Hãy vào Tab 2 đăng ký khuôn mặt trước.",
            "danger",
          );
          return;
        }
        await finalizePiiAction(true, r.json.authProofToken);
      } catch (err) {
        showStrip("modalAuthFeedback", err.message || "Lỗi quét khuôn mặt.", "danger");
      }
    });

    $("btnModalVerifyPin").addEventListener("click", async () => {
      const pin = $("modalPinInput").value.trim();
      const r = await api("/api/v1/guardian/pin/verify", {
        body: { userId: state.userId, pin },
      });
      refreshPinStatus();
      if (!r.ok || !r.json.authProofToken) {
        showStrip(
          "modalAuthFeedback",
          r.json?.messageVi || r.json?.error?.message || "Mã PIN không chính xác hoặc chưa cài đặt ở Tab 3.",
          "danger",
        );
        return;
      }
      await finalizePiiAction(true, r.json.authProofToken);
    });

    // Tab 2: Face Biometric buttons
    $("btnStartFaceCam").addEventListener("click", async () => {
      try {
        await window.ScreenGuardianFace.startCamera();
      } catch (err) {
        $("faceResultPanel").className = "verdict-panel warn";
        $("faceVerdictHeadline").textContent = "Không mở được Camera trực tiếp";
        $("faceVerdictMessage").textContent = err.message;
      }
    });
    $("btnStopFaceCam").addEventListener("click", () => window.ScreenGuardianFace.stopCamera());
    $("btnFaceFallbackPin")?.addEventListener("click", () => {
      window.ScreenGuardianFace.stopCamera();
      switchTab("panelPcPin");
      showStrip("pinSetupResult", "Đã chuyển sang xác thực dự phòng bằng Mã PIN 6 số & Khôi phục cá nhân.", "safe");
    });

    $("btnEnrollFaceLive").addEventListener("click", async () => {
      try {
        const frames = await window.ScreenGuardianFace.captureLiveThreeFrames();
        const r = await api("/api/v1/guardian/face/enroll", {
          body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
        });
        updateFacePanel(r, "Đã cài đặt khuôn mặt từ Camera thành công");
      } catch (err) {
        $("faceResultPanel").className = "verdict-panel warn";
        $("faceVerdictHeadline").textContent = "Cần bật Camera trước";
        $("faceVerdictMessage").textContent = err.message;
      }
    });

    $("btnVerifyFaceLive").addEventListener("click", async () => {
      try {
        const frames = await window.ScreenGuardianFace.captureLiveThreeFrames();
        const r = await api("/api/v1/guardian/face/verify", {
          body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
        });
        updateFacePanel(r, "Xác thực khuôn mặt Camera THÀNH CÔNG");
      } catch (err) {
        $("faceResultPanel").className = "verdict-panel warn";
        $("faceVerdictHeadline").textContent = "Cần bật Camera trước";
        $("faceVerdictMessage").textContent = err.message;
      }
    });

    $("btnDemoFaceEnroll").addEventListener("click", async () => {
      const frames = window.ScreenGuardianFace.buildSyntheticFaceFrames("ownerLive");
      const r = await api("/api/v1/guardian/face/enroll", {
        body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
      });
      updateFacePanel(r, "Đã đăng ký mẫu khuôn mặt chủ máy (64 chiều · 0% ảnh thô)");
    });

    $("btnDemoFaceVerifyPass").addEventListener("click", async () => {
      const frames = window.ScreenGuardianFace.buildSyntheticFaceFrames("ownerLive");
      const r = await api("/api/v1/guardian/face/verify", {
        body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
      });
      updateFacePanel(r, "MỞ KHÓA — Khớp khuôn mặt chủ máy + Liveness thật");
    });

    $("btnDemoFaceSpoofStatic").addEventListener("click", async () => {
      const frames = window.ScreenGuardianFace.buildSyntheticFaceFrames("staticPhoto");
      const r = await api("/api/v1/guardian/face/verify", {
        body: { userId: state.userId, frameVectors: frames, blinkDetected: false },
      });
      updateFacePanel(r, "Đã chặn giả mạo ảnh tĩnh");
    });

    $("btnDemoFaceStranger").addEventListener("click", async () => {
      const frames = window.ScreenGuardianFace.buildSyntheticFaceFrames("strangerLive");
      const r = await api("/api/v1/guardian/face/verify", {
        body: { userId: state.userId, frameVectors: frames, blinkDetected: true },
      });
      updateFacePanel(r, "Đã chặn khuôn mặt người lạ");
    });

    // Tab 3: PC PIN Setup, Verify & Recovery
    $("formPinSetup").addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await api("/api/v1/guardian/pin/setup", {
        body: {
          userId: state.userId,
          pin: $("pinSetupInput").value.trim(),
          fullName: $("pinSetupFullName").value,
          dateOfBirth: $("pinSetupDob").value,
          phoneOrCccdLast4: $("pinSetupPhoneCccd").value,
          email: $("pinSetupEmail").value,
          securityQuestion: $("pinSetupQuestion").value,
          securityAnswer: $("pinSetupAnswer").value,
        },
      });
      if (!r.ok) {
        showStrip("pinSetupResult", r.json?.error?.message || "Không thể lưu Mã PIN.", "danger");
        return;
      }
      showStrip("pinSetupResult", `${r.json.messageVi} · SHA-256: ${String(r.json.auditHash).slice(0, 16)}…`, "safe");
      refreshPinStatus();
    });

    $("formPinVerify").addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await api("/api/v1/guardian/pin/verify", {
        body: { userId: state.userId, pin: $("pinVerifyInput").value.trim() },
      });
      const ok = r.ok && r.json.verified === true;
      $("pinVerifyResult").className = `verdict-panel ${ok ? "safe" : "danger"}`;
      $("pinVerifyHeadline").textContent = ok
        ? "MỞ KHÓA — Xác thực Mã PIN 6 số thành công"
        : `Từ chối (${r.status} · ${r.json?.code || r.json?.error?.code || "ERROR"})`;
      $("pinVerifyMessage").textContent = r.json?.messageVi || r.json?.error?.message || "Lỗi xác thực PIN.";
      refreshPinStatus();
    });

    $("btnDemoPinBruteForce").addEventListener("click", async () => {
      let last = null;
      for (let i = 0; i < 3; i++) {
        last = await api("/api/v1/guardian/pin/verify", {
          body: { userId: state.userId, pin: "000000" },
        });
      }
      if (last) {
        $("pinVerifyResult").className = "verdict-panel danger";
        $("pinVerifyHeadline").textContent = `Đã khóa chống dò PIN (${last.status} · ${last.json?.code || "LOCKED"})`;
        $("pinVerifyMessage").textContent = last.json?.messageVi || last.json?.error?.message || "";
      }
      refreshPinStatus();
    });

    $("btnTogglePinRecovery").addEventListener("click", () => {
      $("pinRecoveryBox").classList.toggle("hidden");
    });

    $("formPinRecover").addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await api("/api/v1/guardian/pin/recover", {
        body: {
          userId: state.userId,
          fullName: $("recFullName").value,
          dateOfBirth: $("recDob").value,
          phoneOrCccdLast4: $("recPhoneCccd").value,
          email: $("recEmail").value,
          securityAnswer: $("recAnswer").value,
          newPin: $("recNewPin").value.trim(),
        },
      });
      showStrip(
        "pinRecoverResult",
        r.json?.messageVi || r.json?.error?.message || "Không thể khôi phục PIN.",
        r.ok ? "safe" : "danger",
      );
      refreshPinStatus();
    });

    $("btnDemoRecoverWrongField").addEventListener("click", async () => {
      const r = await api("/api/v1/guardian/pin/recover", {
        body: {
          userId: state.userId,
          fullName: $("recFullName").value,
          dateOfBirth: $("recDob").value,
          phoneOrCccdLast4: "9999999999", // deliberately wrong
          email: $("recEmail").value,
          securityAnswer: $("recAnswer").value,
          newPin: $("recNewPin").value.trim(),
        },
      });
      showStrip(
        "pinRecoverResult",
        `HTTP ${r.status} (${r.json?.code || "DENIED"}): ${r.json?.messageVi || r.json?.error?.message || ""}`,
        "danger",
      );
    });

    // Tab 4: Host Companion Agent & Audit Ledger
    $("btnGenPairingCode").addEventListener("click", async () => {
      const r = await api("/api/v1/guardian/host/pairing-code", { body: {} });
      if (!r.ok) {
        pushSseRow("Cần cấp phép ALLOW", r.json?.error?.message || "Hãy cấp phép LOCAL_HOST_AGENT ở Tab 1.", "danger");
        return;
      }
      state.lastPairingCode = r.json.pairingCode;
      $("pairingCodeBox").classList.remove("hidden");
      $("pairingCodeDisplay").textContent = r.json.pairingCode;
      $("pairingCliCommand").textContent = agentCommand(r.json.pairingCode);
    });

    $("btnSimHostAgentFlow").addEventListener("click", async () => {
      let code = state.lastPairingCode;
      if (!code) {
        const gen = await api("/api/v1/guardian/host/pairing-code", { body: {} });
        if (!gen.ok) {
          pushSseRow("Cần cấp phép ALLOW", gen.json?.error?.message || "Hãy bấm ALLOW ở Tab 1 trước.", "danger");
          return;
        }
        code = gen.json.pairingCode;
        $("pairingCodeBox").classList.remove("hidden");
        $("pairingCodeDisplay").textContent = code;
        $("pairingCliCommand").textContent = agentCommand(gen.json.pairingCode);
      }
      state.lastPairingCode = null;

      const pair = await api("/api/v1/guardian/host/pair", {
        body: { pairingCode: code, hostName: "PC-GiamKhao-Demo", platform: "win32-demo" },
      });
      if (!pair.ok) {
        pushSseRow("Ghép nối thất bại", pair.json?.error?.message || "Mã đã dùng hoặc hết hạn.", "danger");
        return;
      }
      state.lastAgentId = pair.json.agentId;
      state.lastAgentToken = pair.json.agentToken;

      await api("/api/v1/guardian/host/telemetry", {
        headers: { "x-agent-token": state.lastAgentToken },
        body: {
          category: "CLIPBOARD_PII_GUARD",
          windowTitle: "Đăng nhập Vietcombamk Xác Thực (Mô phỏng)",
          url: "https://vietcombamk-verify.top/login",
          clipboardSample: "CCCD 079000000101 SĐT 0600000101",
          cpuLoadPercent: 18,
        },
      });
      refreshHostAgents();
      refreshAuditLedger();
    });

    $("btnDisconnectHostAgents").addEventListener("click", async () => {
      await api("/api/v1/guardian/host/disconnect", {
        body: { sessionId: state.sessionId, reason: "Người dùng bấm Ngắt kết nối khẩn cấp" },
      });
      state.lastAgentToken = null;
      refreshHostAgents();
      refreshAuditLedger();
    });

    $("btnRefreshAudit").addEventListener("click", refreshAuditLedger);
  }

  async function bootstrap() {
    bindEvents();
    syncSharedAiKeyFromSession();
    const prof = await api("/api/v1/guardian/device-profile");
    if (prof.ok && prof.json.deviceType) {
      setDeviceMode(prof.json.deviceType);
    } else {
      setDeviceMode("DESKTOP_LAPTOP");
    }
    updateConsentBadges();
    connectSse();
    refreshFaceStatus();
    refreshPinStatus();
    refreshAuditLedger();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
  } else {
    bootstrap();
  }
})();
