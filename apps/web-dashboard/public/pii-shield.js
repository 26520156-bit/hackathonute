/**
 * Khiên nhập liệu cá nhân: hỏi lại hai lớp khi bạn gõ hoặc dán CCCD, hộ chiếu, thẻ, OTP, mật khẩu.
 *
 * Mặc định tắt. Chưa bấm ALLOW thì không đọc ô nào.
 * Nội dung gốc không rời khỏi trang: máy chủ chỉ nhận loại thông tin và bản đã che.
 * Lớp hai dùng hồ sơ khuôn mặt và PIN của Screen Guardian (cổng 4012). Không xác thực được thì giữ lại, không cho qua.
 */
(() => {
  const $ = (id) => document.getElementById(id);
  const { detectSensitive, maskSensitive, SENSITIVE_LABEL_VI } = window.PiiDetector;
  const face = window.ScreenGuardianFace;
  const dialog = $("piiShield");
  const BASE = "/api/v1/guardian";

  const store = {
    get(key) {
      try {
        return localStorage.getItem(key);
      } catch {
        return null;
      }
    },
    set(key, value) {
      try {
        localStorage.setItem(key, value);
      } catch {
        // Trình duyệt chặn lưu trữ: lựa chọn chỉ giữ trong phiên này.
      }
    },
  };
  /** Trùng khóa với ứng dụng Screen Guardian nên PIN và khuôn mặt tạo ở đâu cũng dùng được. */
  let userId = store.get("ts_guardian_user");
  function guardianUser() {
    if (!userId) {
      userId = `u-${crypto.randomUUID()}`;
      store.set("ts_guardian_user", userId);
    }
    return userId;
  }

  let enabled = store.get("ts_pii_shield") === "ALLOW";
  let consentToken = "";
  /** Thông tin đã xác thực để chia sẻ trong lần mở trang này. */
  const approved = new Set();

  async function call(path, body) {
    const res = await fetch(`${BASE}${path}`, {
      method: body ? "POST" : "GET",
      headers: { ...(body ? { "content-type": "application/json" } : {}), ...(consentToken ? { "x-consent-token": consentToken } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    }).catch(() => null);
    const json = await res?.json().catch(() => null);
    if (!json) return { ok: false, status: 503, json: {}, message: "Chưa kết nối được dịch vụ xác thực. Thông tin vẫn được giữ lại, chưa gửi đi đâu." };
    return { ok: res.ok, status: res.status, json, message: window.ui.clean(json.messageVi ?? json.error?.message ?? json.error ?? "Chưa xác thực được. Thử lại.") };
  }

  // ------------------------------------------------------------------ Hộp thoại & iOS Safari Mobile Fix
  function injectMobileShieldStyles() {
    if (document.head.querySelector("style[data-pii-shield-fix]")) return;
    const style = document.createElement("style");
    style.setAttribute("data-pii-shield-fix", "1");
    style.textContent = [
      "@media (max-width: 900px) {",
      "  dialog#piiShield.guide.shield {",
      "    position: fixed !important;",
      "    inset: auto 0 0 0 !important;",
      "    left: 0 !important;",
      "    right: 0 !important;",
      "    bottom: var(--pii-vv-bottom, 0px) !important;",
      "    top: auto !important;",
      "    width: 100vw !important;",
      "    max-width: 100vw !important;",
      "    height: auto !important;",
      "    max-height: var(--pii-vv-max-h, calc(100dvh - var(--safe-top, 54px) - 20px)) !important;",
      "    margin: 0 !important;",
      "    overflow: hidden !important;",
      "    border-radius: 16px 16px 0 0 !important;",
      "    box-sizing: border-box !important;",
      "  }",
      "  dialog#piiShield.guide.shield:not([open]) { display: none !important; }",
      "  dialog#piiShield.guide.shield[open] { display: flex !important; flex-direction: column !important; }",
      "  dialog#piiShield.guide.shield .guide-head { flex: 0 0 auto !important; }",
      "  dialog#piiShield.guide.shield .guide-body {",
      "    flex: 1 1 auto !important;",
      "    min-height: 0 !important;",
      "    overflow-y: auto !important;",
      "    -webkit-overflow-scrolling: touch !important;",
      "    overscroll-behavior: contain !important;",
      "    padding-bottom: calc(28px + env(safe-area-inset-bottom, 0px)) !important;",
      "  }",
      "  dialog#piiShield.guide.shield .actions {",
      "    position: sticky !important;",
      "    bottom: 0 !important;",
      "    display: flex !important;",
      "    flex-wrap: wrap !important;",
      "    gap: 10px !important;",
      "    margin-top: 16px !important;",
      "    padding: 12px 0 calc(4px + env(safe-area-inset-bottom, 0px)) !important;",
      "    background: var(--surface, #ffffff) !important;",
      "    border-top: 1px solid var(--line, #e6e4df) !important;",
      "  }",
      "  dialog#piiShield.guide.shield .actions .btn,",
      "  dialog#piiShield.guide.shield .actions .quiet-btn {",
      "    min-height: 44px !important;",
      "    flex: 1 1 140px !important;",
      "    justify-content: center !important;",
      "  }",
      "  dialog#piiShield.guide.shield input {",
      "    font-size: 16px !important;",
      "    min-height: 44px !important;",
      "  }",
      "}",
    ].join("\n");
    document.head.appendChild(style);
  }

  function closeMobileSidebar() {
    document.body.dataset.nav = "closed";
    const btnOpenNav = $("btnOpenNav");
    if (btnOpenNav) btnOpenNav.setAttribute("aria-expanded", "false");
    const btnMobAll = $("btnMobileNavAll");
    if (btnMobAll) btnMobAll.setAttribute("aria-expanded", "false");
  }

  function syncShieldViewport() {
    if (!dialog) return;
    if (window.innerWidth > 900) {
      dialog.style.removeProperty("--pii-vv-max-h");
      dialog.style.removeProperty("--pii-vv-bottom");
      return;
    }
    const vv = window.visualViewport;
    const vh = vv ? vv.height : window.innerHeight;
    const offsetBottom = vv ? Math.max(0, Math.round(window.innerHeight - (vv.height + vv.offsetTop))) : 0;
    const safeCap = Math.max(240, Math.floor(vh - 24));
    dialog.style.setProperty("--pii-vv-max-h", `${safeCap}px`);
    dialog.style.setProperty("--pii-vv-bottom", `${offsetBottom}px`);
  }

  injectMobileShieldStyles();
  window.addEventListener("resize", syncShieldViewport, { passive: true });
  window.addEventListener("orientationchange", syncShieldViewport, { passive: true });
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", syncShieldViewport, { passive: true });
    window.visualViewport.addEventListener("scroll", syncShieldViewport, { passive: true });
  }

  const say = (text, info = false) => {
    $("piiShieldMessage").textContent = text;
    $("piiShieldMessage").classList.toggle("is-info", info);
  };
  const TITLES = { consent: "Khiên nhập liệu cá nhân", confirm: "Dừng lại một chút", pin: "Nhập mã PIN", profile: "Tạo mã PIN", face: "Quét khuôn mặt" };
  function show(step, title = TITLES[step]) {
    closeMobileSidebar();
    syncShieldViewport();
    for (const section of dialog.querySelectorAll("[data-shield-step]")) section.hidden = section.dataset.shieldStep !== step;
    $("piiShieldTitle").textContent = title;
    if (step !== "face") face.stopCamera();
    say("");
    if (!dialog.open) dialog.showModal();
    const bodyEl = dialog.querySelector(".guide-body");
    if (bodyEl) bodyEl.scrollTop = 0;
    syncShieldViewport();
    const focusTarget = dialog.querySelector(`[data-shield-step="${step}"] input`) ?? $("piiShieldTitle");
    if (focusTarget && typeof focusTarget.focus === "function") {
      try {
        focusTarget.focus({ preventScroll: true });
      } catch {
        focusTarget.focus();
      }
    }
  }

  function renderState() {
    $("piiShieldState").textContent = enabled ? "Bật" : "Tắt";
    $("btnPiiShield").dataset.on = String(enabled);
    document.body.dataset.piiShield = enabled ? "on" : "off";
    $("piiShieldStatus").textContent = enabled ? "Khiên đang bật trên trang này." : "Khiên đang tắt. Trang không xem ô nhập nào.";
    $("btnPiiDeny").textContent = enabled ? "Tắt khiên và thu hồi quyền" : "Từ chối (DENY)";
    $("btnPiiAllow").hidden = enabled;
  }

  async function requestConsent() {
    const r = await call("/consent/decide", { userId: guardianUser(), decision: "ALLOW", scopes: ["PII_FORM_GUARD"] });
    consentToken = r.json.consentToken ?? "";
    return r;
  }

  $("btnPiiShield").addEventListener("click", () => {
    closeMobileSidebar();
    renderState();
    show("consent");
  });
  $("btnPiiAllow").addEventListener("click", () => {
    enabled = true;
    store.set("ts_pii_shield", "ALLOW");
    renderState();
    dialog.close();
    window.ui.toast("Khiên đã bật. Bấm lại mục này trong danh mục để tắt.");
    void requestConsent();
  });
  $("btnPiiDeny").addEventListener("click", () => {
    if (consentToken) void call("/consent/revoke", { consentToken });
    enabled = false;
    consentToken = "";
    approved.clear();
    store.set("ts_pii_shield", "DENY");
    renderState();
    dialog.close();
  });

  // ------------------------------------------------------------------ Lớp 1: hỏi lại. Lớp 2: khuôn mặt hoặc PIN
  let pending = null;

  function ask(hits) {
    if (pending) return Promise.resolve(false);
    return new Promise((resolve) => {
      pending = { hits, resolve, challengeId: null };
      $("piiShieldHits").replaceChildren(
        ...hits.map((hit) => {
          const li = document.createElement("li");
          li.textContent = `${SENSITIVE_LABEL_VI[hit.kind]}: ${hit.masked}`;
          return li;
        }),
      );
      show("confirm");
    });
  }
  function settle(shared) {
    const current = pending;
    pending = null;
    if (current && shared) approved.add(keyOf(current.hits));
    if (current && !shared && current.challengeId) void call("/action/authorize", { challengeId: current.challengeId, userConfirmedShare: false });
    if (dialog.open) dialog.close();
    current?.resolve(shared);
  }
  // Đóng bằng Escape, bấm nền mờ hay nút đóng đều tính là không chia sẻ.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener("close", () => {
    face.stopCamera();
    $("formPiiPin").reset();
    $("formPiiProfile").reset();
    dialog.style.removeProperty("--pii-vv-bottom");
    settle(false);
  });
  $("btnPiiShieldClose").addEventListener("click", () => dialog.close());
  $("btnPiiRefuse").addEventListener("click", () => dialog.close());

  async function createChallenge() {
    const { hits } = pending;
    const frame = {
      pageTitle: "Bảng điều khiển",
      focusedFieldName: hits.map((hit) => SENSITIVE_LABEL_VI[hit.kind]).join(", "),
      visibleText: hits.map((hit) => hit.masked).join(" "),
      useAiVision: false,
    };
    if (!consentToken) await requestConsent();
    let r = await call("/screen/analyze-frame", frame);
    if (r.status === 401 || r.status === 403) {
      // Quyền hết hạn hoặc dịch vụ khởi động lại. Bạn vẫn đang để ALLOW nên xin lại một lần.
      await requestConsent();
      r = await call("/screen/analyze-frame", frame);
    }
    return r;
  }
  $("btnPiiConfirm").addEventListener("click", async () => {
    const r = await createChallenge();
    if (!pending) return;
    if (!r.ok || !r.json.challengeId) return say(r.ok ? "Dịch vụ xác thực chưa nhận yêu cầu này. Thông tin vẫn được giữ lại." : r.message);
    pending.challengeId = r.json.challengeId;
    if (r.json.requiredAuthMethod === "FACE_BIOMETRIC") await openFace();
    else await openPin();
  });

  async function authorize(proof) {
    if (!pending) return;
    const r = await call("/action/authorize", { challengeId: pending.challengeId, userConfirmedShare: true, authProofToken: proof });
    if (r.ok && r.json.unlocked) settle(true);
    else say(r.message);
  }

  async function openPin() {
    const r = await call(`/pin/status?userId=${encodeURIComponent(guardianUser())}`);
    if (!r.ok) return say(r.message);
    if (r.json.configured) show("pin");
    else openProfile(false);
  }
  let recovering = false;
  function openProfile(recover) {
    recovering = recover;
    show("profile", recover ? "Đặt lại mã PIN" : "Tạo mã PIN");
    $("piiProfileLead").textContent = recover
      ? "Nhập đúng thông tin bạn đã khai lúc tạo mã PIN."
      : "Máy này chưa có mã PIN. Thông tin dưới đây chỉ dùng khi bạn quên mã, và được lưu ở dạng băm, không đọc ngược lại được.";
    $("btnPiiHavePin").hidden = !recover;
  }
  $("btnPiiForgot").addEventListener("click", () => openProfile(true));
  $("btnPiiHavePin").addEventListener("click", () => show("pin"));
  $("btnPiiUsePin").addEventListener("click", openPin);

  let pinBusy = false;
  async function verifyPin(pin) {
    if (pinBusy) return;
    pinBusy = true;
    try {
      const r = await call("/pin/verify", { userId: guardianUser(), pin });
      if (r.ok && r.json.authProofToken) await authorize(r.json.authProofToken);
      else say(r.message);
    } finally {
      pinBusy = false;
    }
  }
  $("formPiiPin").addEventListener("submit", (event) => {
    event.preventDefault();
    const pin = $("piiPin").value.trim();
    if (!pin) return say("Vui lòng nhập mã PIN 6 số.");
    $("piiPin").value = "";
    void verifyPin(pin);
  });
  $("piiPin")?.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      $("formPiiPin")?.requestSubmit();
    }
  });
  let profileBusy = false;
  $("formPiiProfile").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (profileBusy) return;
    profileBusy = true;
    try {
      const { pin, ...profile } = Object.fromEntries(new FormData(event.target));
      const r = recovering
        ? await call("/pin/recover", { userId: guardianUser(), ...profile, newPin: pin })
        : await call("/pin/setup", { userId: guardianUser(), ...profile, pin });
      if (r.ok) await verifyPin(pin);
      else say(r.message);
    } finally {
      profileBusy = false;
    }
  });
  for (const field of $("formPiiProfile")?.querySelectorAll("input") ?? []) {
    field.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.isComposing) {
        event.preventDefault();
        $("formPiiProfile")?.requestSubmit();
      }
    });
  }

  let faceEnrolled = false;
  async function openFace() {
    const r = await call(`/face/status?userId=${encodeURIComponent(guardianUser())}`);
    if (!r.ok) return say(r.message);
    faceEnrolled = r.json.enrolled === true;
    show("face", faceEnrolled ? "Quét khuôn mặt" : "Đăng ký khuôn mặt");
    $("piiFaceLead").textContent = faceEnrolled
      ? "Nhìn thẳng, chớp mắt nhẹ rồi bấm Quét."
      : "Lần đầu dùng cần đăng ký. Trang chỉ lưu 64 con số mô tả khuôn mặt, không lưu ảnh.";
    try {
      await face.startCamera();
    } catch {
      say("Không mở được camera. Cho phép camera trong cài đặt trình duyệt, hoặc dùng mã PIN.");
    }
  }
  $("btnPiiScanFace").addEventListener("click", async () => {
    try {
      if (!face.isCameraActive()) await face.startCamera();
      const scan = async () => ({ userId: guardianUser(), frameVectors: await face.captureLiveThreeFrames() });
      if (!faceEnrolled) {
        const enrolled = await call("/face/enroll", await scan());
        if (!enrolled.ok) return say(enrolled.message);
        faceEnrolled = true;
        say("Đã đăng ký. Đang quét lại để xác thực.", true);
      }
      const r = await call("/face/verify", await scan());
      if (r.ok && r.json.authProofToken) await authorize(r.json.authProofToken);
      else say(r.message);
    } catch {
      say("Camera chưa sẵn sàng. Thử lại, hoặc dùng mã PIN.");
    }
  });

  // ------------------------------------------------------------------ Canh ô nhập trên trang này
  const isField = (el) => (el instanceof HTMLTextAreaElement || (el instanceof HTMLInputElement && !["checkbox", "radio", "range", "file", "search", "button", "submit", "hidden", "color"].includes(el.type))) && !dialog.contains(el);
  const contextOf = (el) => [...(el.labels ?? [])].map((label) => label.textContent).concat(el.name, el.placeholder, el.getAttribute("aria-label")).filter(Boolean).join(" ");
  const findHits = (el, text = el.value) => detectSensitive(text, contextOf(el), el.type === "password");
  const keyOf = (hits) => hits.map((hit) => `${hit.kind}:${hit.masked}`).sort().join("|");
  const needsAsking = (hits) => hits.length > 0 && !approved.has(keyOf(hits));

  /** Chỉ xét ô người dùng tự gõ hoặc dán, không xét dữ liệu mẫu do nút Thử nhanh điền. */
  const touched = new WeakSet();
  const replaceWithMasked = (el) => {
    el.value = maskSensitive(el.value, contextOf(el));
    if (needsAsking(findHits(el))) el.value = "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
  };

  document.addEventListener("paste", async (event) => {
    const el = event.target;
    if (!enabled || !isField(el)) return;
    const text = event.clipboardData?.getData("text/plain") ?? "";
    const hits = findHits(el, text);
    if (!needsAsking(hits)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const shared = await ask(hits);
    el.focus();
    const pasted = shared ? text : maskSensitive(text, contextOf(el));
    // Ô email và số không có vị trí con trỏ nên phải thay cả ô.
    if (el.selectionStart === null) el.value = pasted;
    else el.setRangeText(pasted, el.selectionStart, el.selectionEnd, "end");
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }, true);

  let typingTimer = 0;
  document.addEventListener("input", (event) => {
    const el = event.target;
    if (!enabled || !event.isTrusted || !isField(el)) return;
    touched.add(el);
    clearTimeout(typingTimer);
    typingTimer = setTimeout(async () => {
      const hits = findHits(el);
      if (!enabled || pending || !needsAsking(hits)) return;
      if (!(await ask(hits))) replaceWithMasked(el);
    }, 900);
  }, true);

  // Bấm nút trước khi kịp hỏi lúc gõ thì giữ lại ở đây.
  document.addEventListener("submit", async (event) => {
    const form = event.target;
    if (!enabled || dialog.contains(form)) return;
    const risky = [...form.elements].filter((el) => isField(el) && touched.has(el) && needsAsking(findHits(el)));
    if (!risky.length) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    clearTimeout(typingTimer);
    const hits = [...new Map(risky.flatMap((el) => findHits(el)).map((hit) => [keyOf([hit]), hit])).values()];
    const shared = await ask(hits);
    for (const el of risky) {
      if (shared) approved.add(keyOf(findHits(el)));
      else replaceWithMasked(el);
    }
    if (shared) form.requestSubmit(event.submitter ?? undefined);
  }, true);

  renderState();
})();
