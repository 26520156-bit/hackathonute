/**
 * Phần dùng chung của mọi màn hình: điều hướng, câu trả lời, gọi API, màu cho biểu đồ.
 * Nạp trước các file khác; các file khác chỉ gọi qua window.ui.
 */
(() => {
  const $ = (id) => document.getElementById(id);
  const root = document.documentElement;
  const toolEl = (tool) => document.querySelector(`.tool[data-tool="${CSS.escape(tool)}"]`);

  // ------------------------------------------------------------------ Điều hướng
  const lastTool = {};
  let currentTool = "";

  function openTool(tool, { focus = false } = {}) {
    const section = toolEl(tool);
    if (!section) return;
    const page = section.closest(".page");
    const persona = page.dataset.persona;
    if (tool !== currentTool) window.scrollTo({ top: 0 });
    currentTool = tool;
    lastTool[page.dataset.page] = tool;
    lastTool[persona] = tool;

    document.body.dataset.persona = persona;
    document.body.dataset.nav = "closed";
    $("btnOpenNav").setAttribute("aria-expanded", "false");
    if ($("btnMobileNavAll")) {
      $("btnMobileNavAll").setAttribute("aria-expanded", "false");
      $("btnMobileNavAll").removeAttribute("aria-current");
    }
    for (const btn of document.querySelectorAll(".mode-btn")) {
      const on = btn.dataset.persona === persona;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", String(on));
    }
    for (const el of document.querySelectorAll(".page")) el.classList.toggle("is-open", el === page);
    for (const el of document.querySelectorAll(".tool")) el.classList.toggle("is-open", el === section);
    for (const btn of document.querySelectorAll("[data-open-page]")) {
      if (btn.dataset.openPage === page.dataset.page) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    }
    for (const btn of page.querySelectorAll(".tool-tab")) {
      btn.setAttribute("aria-selected", String(btn.dataset.openTool === tool));
    }

    const quickBar = $("quickBar");
    let examples = 0;
    for (const btn of quickBar.querySelectorAll("[data-for-page]")) {
      const match = btn.dataset.forTool ? btn.dataset.forTool === tool : btn.dataset.forPage === page.dataset.page;
      btn.hidden = !match;
      if (match) examples += 1;
    }
    // Công cụ có hàng mẫu riêng thì không hiện thêm hàng mẫu chung của trang.
    quickBar.classList.toggle("hidden", examples === 0 || section.querySelector(":scope > .quick") !== null);
    page.querySelector(".quick-slot").append(quickBar);

    if (location.hash !== `#${tool}`) history[location.hash ? "pushState" : "replaceState"](null, "", `#${tool}`);
    if (focus) {
      page.querySelector("h1").focus({ preventScroll: true });
    }
    document.dispatchEvent(new CustomEvent("tool:open", { detail: { tool } }));
  }

  /** Chỉ tải dữ liệu khi công cụ được mở lần đầu; tải hết lúc vào trang tốn 12 yêu cầu trong hạn mức 120 mỗi phút. */
  function onFirstOpen(tool, load) {
    if (toolEl(tool).classList.contains("is-open")) return load();
    document.addEventListener("tool:open", function opened(e) {
      if (e.detail.tool !== tool) return;
      document.removeEventListener("tool:open", opened);
      load();
    });
  }

  const firstTool = (scope) => scope.querySelector(".tool").dataset.tool;
  function openPage(pageId, options) {
    const page = document.querySelector(`.page[data-page="${CSS.escape(pageId)}"]`);
    if (page) openTool(lastTool[pageId] ?? firstTool(page), options);
  }
  function openPersona(persona, options) {
    if (document.body.dataset.persona === persona && currentTool) return;
    openTool(lastTool[persona] ?? firstTool(document.querySelector(`.view[data-persona="${persona}"]`)), options);
  }

  document.addEventListener("click", (e) => {
    const target = e.target.closest("[data-open-tool], [data-open-page], [data-click], .mode-btn");
    if (target?.dataset.openTool) openTool(target.dataset.openTool);
    else if (target?.dataset.openPage) openPage(target.dataset.openPage, { focus: true });
    else if (target?.dataset.click) $(target.dataset.click).click();
    else if (target) openPersona(target.dataset.persona, { focus: true });

    for (const menu of document.querySelectorAll("details.menu[open]")) {
      if (!menu.contains(e.target) || e.target.closest(".menu-item")) menu.open = false;
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      const menu = document.querySelector("details.menu[open]");
      if (menu) {
        menu.open = false;
        menu.querySelector("summary").focus();
      }
      document.body.dataset.nav = "closed";
    }
    // Mũi tên trái, phải đi giữa các công cụ trong trang.
    if ((e.key === "ArrowRight" || e.key === "ArrowLeft") && e.target.matches?.(".tool-tab")) {
      const tabs = [...e.target.parentElement.children];
      const next = tabs[(tabs.indexOf(e.target) + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
      next.focus();
      next.click();
    }
  });
  const setNav = (open) => {
    document.body.dataset.nav = open ? "open" : "closed";
    $("btnOpenNav").setAttribute("aria-expanded", String(open));
    if ($("btnMobileNavAll")) {
      $("btnMobileNavAll").setAttribute("aria-expanded", String(open));
      $("btnMobileNavAll").classList.toggle("is-drawer-open", open);
    }
  };
  $("btnOpenNav").addEventListener("click", () => setNav(document.body.dataset.nav !== "open"));
  if ($("btnMobileNavAll")) {
    $("btnMobileNavAll").addEventListener("click", () => setNav(document.body.dataset.nav !== "open"));
  }
  $("navScrim").addEventListener("click", () => setNav(false));

  // Ẩn thanh điều hướng đáy trên điện thoại khi bàn phím ảo đang mở cho ô nhập liệu
  const mobileMq = matchMedia("(max-width: 900px)");
  document.addEventListener("focusin", (e) => {
    if (mobileMq.matches && e.target.matches?.("input:not([type=checkbox]):not([type=range]):not([type=file]), textarea, select")) {
      document.body.dataset.kb = "open";
    }
  });
  document.addEventListener("focusout", () => {
    setTimeout(() => {
      const a = document.activeElement;
      if (!a || !a.matches?.("input:not([type=checkbox]):not([type=range]):not([type=file]), textarea, select")) {
        delete document.body.dataset.kb;
      }
    }, 120);
  });
  const toolFromHash = () => decodeURIComponent(location.hash.slice(1));
  window.addEventListener("popstate", () => openTool(toolEl(toolFromHash()) ? toolFromHash() : "message"));

  // ------------------------------------------------------------------ Giao diện sáng, tối
  const themeListeners = [];
  let palette = {};
  const color = (token) => (palette[token] ??= getComputedStyle(root).getPropertyValue(`--${token}`).trim());

  function setTheme(theme) {
    root.dataset.theme = theme;
    palette = {};
    $("btnToggleProjector").setAttribute("aria-label", theme === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối");
    document.querySelector('meta[name="theme-color"]').content = color("canvas");
    try {
      localStorage.setItem("ui_theme", theme);
    } catch {
      // Trình duyệt chặn lưu trữ: lựa chọn chỉ giữ trong phiên này.
    }
    themeListeners.forEach((fn) => fn());
  }
  $("btnToggleProjector").addEventListener("click", () => setTheme(root.dataset.theme === "dark" ? "light" : "dark"));

  // ------------------------------------------------------------------ Câu trả lời
  const narrow = matchMedia("(max-width: 1000px)");
  const isVisible = (el) => el.offsetParent !== null;
  const ANSWERS = {
    CITIZEN_SHIELD: { danger: "Dừng lại", warn: "Cẩn thận", safe: "Chưa thấy nguy hiểm" },
    ENTERPRISE_SOC: { danger: "Đã chặn", warn: "Cần xem lại", safe: "Cho qua" },
  };
  const ANSWERS_EN = {
    CITIZEN_SHIELD: { danger: "Stop", warn: "Be careful", safe: "No danger found" },
    ENTERPRISE_SOC: { danger: "Blocked", warn: "Needs review", safe: "Allowed" },
  };
  const ANSWER_ICON = { danger: "i-stop", warn: "i-alert", safe: "i-check" };

  const ACRONYMS = new Set("OTP APK RAT STK SĐT CCCD QR URL AI PIN MCP RAG SQL VNĐ NĐ EXIF XMP ELA SMS USDT BEC SPF DKIM LLM PII SIM NHNN SOC".split(" "));
  const HAS_VIETNAMESE_VOWEL = /[À-ÃÈ-ÊÌÍÒ-ÕÙÚÝĂĨŨƠƯẠ-ỹ]/u;
  /** "Tuyệt đối KHÔNG chuyển" thành "Tuyệt đối không chuyển"; từ viết tắt giữ nguyên. */
  const unshout = (text) =>
    text.replace(/(?<![\p{L}\d])\p{Lu}{2,}(?:\s+\p{Lu}{2,})*(?![\p{L}\d])/gu, (run, index) => {
      if (!HAS_VIETNAMESE_VOWEL.test(run)) return run;
      const words = run.split(/\s+/).map((w) => (ACRONYMS.has(w) ? w : w.toLowerCase()));
      const startsSentence = index === 0 || /[.:]\s*$/.test(text.slice(0, index));
      const joined = words.join(" ");
      return startsSentence ? joined[0].toUpperCase() + joined.slice(1) : joined;
    });

  /** Dịch vụ trả về câu chữ có emoji, chấm than và chữ in hoa; giao diện chỉ dùng phần lời. */
  const clean = (text) =>
    unshout(
      String(text ?? "")
        .normalize("NFC")
        .replace(/\s*\([A-Z]+(?:_[A-Z]+)+\)/g, "")
        .replace(/[\p{Extended_Pictographic}\u{FE0F}\u{20E3}\u{200D}]/gu, "")
        .trim(),
    )
      .replace(/!+/g, ".")
      .replace(/\.{2,}/g, (dots) => (dots.length === 3 ? dots : "."))
      .replace(/\s{2,}/g, " ")
      .trim();

  const EVENT_NAME = {
    LLM_FIREWALL_INSPECT: "Kiểm tra câu lệnh gửi AI", DEEP_INSPECT_XRAY: "Bóc lệnh ngụy trang", LLM_OUTPUT_GUARD: "Kiểm tra câu trả lời của AI",
    RAG_FACT_CHECK: "Kiểm chứng tin", RAG_POISON_GUARD: "Lọc tài liệu cài cắm", LLM09_GROUNDING_CHECK: "So với văn bản gốc", MERKLE_RAG_AUDIT: "Kiểm tra kho tài liệu",
    AGENT_TOOL_FIREWALL: "Agent gọi công cụ", MCP_MANIFEST_GUARD: "Kiểm tra công cụ MCP", MULTI_AGENT_HANDOFF: "Bàn giao giữa các agent", AI_CODE_SAST_SCAN: "Soi mã nguồn",
    ENTERPRISE_DLP_SCAN: "Quét tài liệu", AES256_PII_TOKENIZE: "Mã hóa thông tin cá nhân", AES256_PII_DETOKENIZE: "Giải mã thông tin cá nhân", POLICY_UPDATED: "Đổi chính sách",
    HONEYPOT_DECEPTION_ENGAGED: "Giăng bẫy kẻ tấn công", OPENAI_PROXY_CHAT: "Trò chuyện qua cổng AI",
    SCAM_MESSAGE_SCAN: "Kiểm tra tin nhắn", PHISHING_URL_SCAN: "Kiểm tra đường link", VIETQR_CRC16_INSPECT: "Kiểm tra mã QR", RECEIPT_DEEP_XRAY: "Soi ảnh biên lai",
    RECEIPT_FORENSICS: "Kiểm tra biên lai", DEEPFAKE_CALL_SCAN: "Kiểm tra cuộc gọi", APK_MALWARE_SCAN: "Kiểm tra ứng dụng", EMAIL_BEC_INSPECT: "Kiểm tra email",
    HTML_PHISHING_KIT_SCAN: "Kiểm tra mã nguồn web", CRYPTO_WEB3_SCAM_SCAN: "Kiểm tra lời mời tiền số", INTEL_COMMUNITY_LOOKUP: "Tra cứu số bị báo cáo",
    SMURFING_TRANSFER_EVAL: "Kiểm tra chia nhỏ lệnh", XAI_7FACTOR_FUSION: "Chấm điểm giao dịch", A05_DOSSIER_EXPORT: "Soạn hồ sơ tố giác", MULE_GRAPH_INVESTIGATE: "Xem đồ thị lừa đảo",
    MULE_GRAPH_CAMPAIGNS: "Tải đồ thị lừa đảo", MULE_RING_QUARANTINED: "Cô lập nhóm lừa đảo", LEDGER_FLOW_ANALYSIS: "Phân tích dòng tiền",
    RFC6962_MERKLE_PROOF: "Kiểm tra cây chứng cứ", CROSS_BANK_BLOOM_PSI: "Đối chiếu ngân hàng", KEYSTROKE_BIOMETRICS: "Chấm nhịp gõ",
    GUARDIAN_ESCROW_CHALLENGE: "Giữ lệnh chuyển", GUARDIAN_PANIC_LOCK_24H: "Khóa khẩn cấp", GUARDIAN_PIN_INVALID: "Sai PIN giám hộ", GUARDIAN_PIN_LOCKOUT: "Khóa do sai PIN",
    OMEGA_10LAYER_NLP: "Giải mã chữ viết lách", OMEGA_BINARY_DQT: "Soi bảng nén JPEG", OMEGA_STIX_BUNDLE: "Xuất tệp STIX", OMEGA_DOJO_LOAD: "Mở bài luyện Dojo", OMEGA_DOJO_SUBMIT: "Nộp bài luyện Dojo",
    PROMPT_SAST_HARDEN: "Gia cố system prompt", OWASP_COMPLIANCE_MATRIX: "Xem danh mục OWASP", ATTACKER_PROFILES_READ: "Xem kẻ tấn công", POLICY_READ: "Xem chính sách", SYSTEM_BOOT: "Khởi động hệ thống",
    // Tên nguồn do AI Defense phát trực tiếp
    PROMPT_FIREWALL: "Kiểm tra câu lệnh gửi AI", DEEP_DEOBFUSCATOR: "Bóc lệnh ngụy trang", OPENAI_PROXY: "Trò chuyện qua cổng AI", OUTPUT_GUARD: "Kiểm tra câu trả lời của AI",
    TOOL_CALL_GUARD: "Agent gọi công cụ", DLP_SCANNER: "Quét tài liệu", HALLUCINATION_VERIFIER: "So với văn bản gốc", FINOPS_SHADOW_AI: "Dùng AI ngoài kiểm soát",
    PROMPT_SAST_HARDENER: "Gia cố system prompt", AI_HONEYPOT: "Giăng bẫy kẻ tấn công", RAG_CORPUS_GUARD: "Kiểm tra kho tài liệu",
    MULTI_AGENT_FIREWALL: "Bàn giao giữa các agent", AI_CODE_GUARD: "Soi mã nguồn", PII_VAULT: "Mã hóa thông tin cá nhân", OMEGA_ML_CLASSIFIER: "Phân loại câu lệnh",
    MODEL_SUPPLY_CHAIN: "Kiểm tra nguồn mô hình", SIMHASH_ADAPTIVE_WAF: "Chặn câu lệnh lặp lại", EDGE_RATE_LIMIT: "Giới hạn lượt gọi",
  };
  /** Tên việc cho luồng sự kiện và nhật ký; luồng của M3 không có mã sự kiện nên dùng câu tóm tắt. */
  const eventName = ({ eventKind, summary }) => EVENT_NAME[eventKind] ?? eventKind ?? (clean(summary) || "Kiểm tra");

  /** answer: thay câu mặc định khi công cụ cần câu riêng, ví dụ "Hồ sơ còn nguyên". */
  function verdict(id, tone, reason, score = "", answer = "") {
    const el = $(id);
    const persona = el.closest(".page").dataset.persona;
    const answers = document.body.dataset.lang === "en" ? ANSWERS_EN : ANSWERS;
    const line = (className, text) => {
      const p = document.createElement("p");
      p.className = className;
      p.textContent = text;
      return p;
    };
    const head = line("verdict-answer", "");
    head.innerHTML = `<svg class="icon" aria-hidden="true"><use href="#${ANSWER_ICON[tone]}" /></svg>`;
    head.append(answer || answers[persona][tone]);
    el.className = `big-verdict-banner ${tone} verdict-reveal`;
    const benchOut = el.closest(".bench-out");
    if (benchOut) benchOut.dataset.tone = tone;
    // Màn hình hẹp xếp dọc, câu trả lời nằm dưới ô nhập nên phải đưa người dùng tới đó.
    if (narrow.matches) requestAnimationFrame(() => isVisible(el) && el.scrollIntoView({ block: "center" }));
    el.replaceChildren(head, line("verdict-reason", clean(reason)), ...(score ? [line("verdict-score", score)] : []));
  }

  const list = (id, items, whenEmpty) => {
    $(id).replaceChildren(
      ...(items?.length ? items : whenEmpty ? [whenEmpty] : []).map((item) => {
        const li = document.createElement("li");
        li.textContent = clean(item);
        return li;
      }),
    );
  };

  // ------------------------------------------------------------------ Gọi API
  let toastTimer = 0;
  function toast(message) {
    $("toast").textContent = message;
    $("toast").classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $("toast").classList.add("hidden"), 6000);
  }

  // Nút vừa bấm là nút phải hiện trạng thái đang chạy.
  let trigger = null;
  const remember = (button) => {
    trigger = button;
    setTimeout(() => {
      if (trigger === button) trigger = null;
    }, 50);
  };
  document.addEventListener("click", (e) => remember(e.target.closest("button")), true);
  document.addEventListener("submit", (e) => remember(e.submitter ?? e.target.querySelector("[type=submit]")), true);

  function showRaw(section, url, envelope) {
    const pre = section?.querySelector(".tech-json");
    if (!pre) return;
    const text = JSON.stringify(envelope, null, 2);
    pre.textContent = `${url}\n\n${text.length > 12_000 ? `${text.slice(0, 12_000)}\n(đã cắt bớt)` : text}`;
  }

  /** Kết luận cũ không được đứng lại sau một lần gọi hỏng: người dùng sẽ tưởng đó là câu trả lời mới. */
  function failed(section, message) {
    section?.querySelector(".big-verdict-banner")?.closest(".result")?.classList.add("hidden");
    toast(message);
  }

  async function ensureAdminSession() {
    try {
      const r = await fetch("/api/auth/session", { method: "POST", credentials: "same-origin" });
      return r.ok;
    } catch {
      return false;
    }
  }

  async function request(url, { method = "POST", body, _retriedAuth = false } = {}) {
    const button = trigger;
    const section = button?.closest(".tool") ?? null;
    button?.setAttribute("aria-busy", "true");
    try {
      const res = await fetch(url, {
        method,
        credentials: "same-origin",
        ...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
      });
      if (res.status === 401 && !_retriedAuth && (await ensureAdminSession())) {
        return request(url, { method, body, _retriedAuth: true });
      }
      const envelope = await res.json();
      showRaw(section, `${method} ${url}`, envelope);
      if (envelope.success === false && button) failed(section, envelope.error?.message ?? "Máy chủ từ chối yêu cầu này.");
      return envelope;
    } catch {
      if (button) failed(section, "Không gọi được máy chủ. Kiểm tra dashboard ở cổng 3000 còn chạy rồi thử lại.");
      return { success: false };
    } finally {
      button?.removeAttribute("aria-busy");
    }
  }

  // Trình duyệt chỉ cho 6 kết nối tới một cổng, nên mọi màn hình dùng chung một kết nối cho mỗi luồng.
  const streams = {};
  const stream = (url) => (streams[url] ??= new EventSource(url));

  window.ui = {
    stream,
    ensureAdminSession,
    openTool, onFirstOpen, openPage, openPersona, color, verdict, list, clean, eventName, toast, request,
    postJson: (url, body) => request(url, { body }),
    onTheme: (fn) => themeListeners.push(fn),
    isVisible,
    reducedMotion: matchMedia("(prefers-reduced-motion: reduce)"),
  };

  setTheme(root.dataset.theme === "dark" ? "dark" : "light");

  // Hỗ trợ mở thẳng chế độ Doanh nghiệp / Người dân từ Trang Giới Thiệu (/landing -> /?mode=enterprise | /?mode=citizen)
  const modeParam = new URLSearchParams(location.search).get("mode")?.toLowerCase();
  const hashTool = toolFromHash();
  if (hashTool && toolEl(hashTool)) {
    openTool(hashTool);
  } else if (modeParam === "enterprise") {
    openPersona("ENTERPRISE_SOC");
  } else if (modeParam === "citizen") {
    openPersona("CITIZEN_SHIELD");
  } else {
    openTool("message");
  }
})();
