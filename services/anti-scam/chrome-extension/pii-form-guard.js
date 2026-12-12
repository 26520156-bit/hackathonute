/**
 * Canh ô nhập thông tin cá nhân trên mọi trang web, chỉ khi người dùng đã bấm ALLOW trong popup.
 *
 * Mọi việc diễn ra trong trang: không gửi nội dung ô nhập đi đâu, không lưu. Bộ nhận diện ở pii-detector.js.
 * Trang chính thức trong danh sách dưới đây không bị giữ nút gửi, nhưng ô định danh vẫn có dòng nhắc cạnh ô:
 * kẻ gian hay điều khiển máy từ xa rồi bảo nạn nhân gõ vào đúng trang thật.
 */
(() => {
  if (window.__vnAiShieldFormGuard) return;
  window.__vnAiShieldFormGuard = true;

  const DIALOG_ID = "vn-ai-shield-pii-dialog";
  const BANNER_ID = "vn-ai-shield-pii-banner";
  const { detectSensitive, maskSensitive, SENSITIVE_LABEL_VI } = PiiDetector;

  // Giữ giống OFFICIAL_VN_DOMAINS trong shared/security-core. Kiểm thử so hai danh sách.
  const VERIFIED_DOMAINS = [
    "vietcombank.com.vn", "vietinbank.vn", "bidv.com.vn", "techcombank.com", "techcombank.com.vn", "mbbank.com.vn", "acb.com.vn", "tpb.vn", "vpbank.com.vn",
    "agribank.com.vn", "momo.vn", "vneid.gov.vn", "dichvucong.gov.vn", "bocongan.gov.vn", "gdt.gov.vn", "thuedientu.gdt.gov.vn",
  ];
  const AI_CHAT_HOSTS = ["chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com"];
  const host = window.location.hostname.toLowerCase();
  const isVerifiedPage = window.location.protocol === "https:" && VERIFIED_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));

  let enabled = false;
  let trustedHosts = [];
  /** Nhắc cả trên trang chính thức. Bật sẵn khi ALLOW, tắt được trong popup. */
  let strictForms = true;
  /** Nội dung người dùng đã đồng ý chia sẻ trong lần mở trang này, để không hỏi lại cùng một thứ. */
  const approved = new Set();

  const applySettings = (items) => {
    enabled = items.piiShield === "ALLOW";
    trustedHosts = Array.isArray(items.piiTrustedHosts) ? items.piiTrustedHosts : [];
    strictForms = items.piiStrictForms !== false;
    if (!enabled) document.getElementById(DIALOG_ID)?.remove();
    if (!enabled || !strictForms) document.getElementById(BANNER_ID)?.remove();
  };
  const SETTINGS = { piiShield: "DENY", piiTrustedHosts: [], piiStrictForms: true };
  chrome.storage.local.get(SETTINGS, applySettings);
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && Object.keys(SETTINGS).some((key) => changes[key])) chrome.storage.local.get(SETTINGS, applySettings);
  });

  const active = () => enabled && !isVerifiedPage && !trustedHosts.includes(host);

  const isField = (el) =>
    el instanceof HTMLTextAreaElement ||
    (el instanceof HTMLInputElement && !["checkbox", "radio", "button", "submit", "file", "range", "color", "image", "reset", "hidden"].includes(el.type)) ||
    (el instanceof HTMLElement && el.isContentEditable);

  /** Nhãn quanh ô nhập cho biết dãy 6 số là OTP hay chỉ là mã đơn hàng. */
  function contextOf(el) {
    const labels = el.labels ? [...el.labels].map((l) => l.textContent) : [];
    const describedBy = el.getAttribute?.("aria-labelledby")?.split(/\s+/).map((id) => document.getElementById(id)?.textContent) ?? [];
    return [...labels, ...describedBy, el.name, el.id, el.placeholder, el.getAttribute?.("aria-label"), el.autocomplete].filter(Boolean).join(" ").slice(0, 400);
  }
  /** Loại thông tin mà ô này đang hỏi, đoán từ nhãn. Đúng cả khi người dùng mới gõ được vài số. */
  const FIELD_KINDS = [
    [/dinh danh|cccd|can cuoc|citizen id|national id/, "CCCD", "Số định danh cá nhân"],
    [/cmnd|chung minh/, "CMND", "Số chứng minh nhân dân"],
    [/ho chieu|passport/, "PASSPORT", "Số hộ chiếu"],
    [/\botp\b|ma xac thuc|one time/, "OTP", "Mã OTP"],
    [/cvv|cvc/, "CVV", "Mã bảo mật thẻ"],
    [/so the|card number|cardnumber|cc number/, "CARD_NUMBER", "Số thẻ ngân hàng"],
    [/mat khau|password|passwd/, "PASSWORD", "Mật khẩu"],
  ];
  function askedKind(el) {
    if (el.type === "password") return FIELD_KINDS.at(-1);
    const label = contextOf(el).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/gi, "d").toLowerCase().replace(/[^a-z0-9]+/g, " ");
    return FIELD_KINDS.find(([pattern]) => pattern.test(label)) ?? null;
  }

  const valueOf = (el) => (el.isContentEditable ? el.textContent : el.value) ?? "";
  const findHits = (el, text = valueOf(el)) => detectSensitive(text, contextOf(el), el.type === "password");
  const keyOf = (hits) => hits.map((h) => `${h.kind}:${h.masked}`).sort().join("|");

  function fieldsNear(origin) {
    const root = origin.closest?.("form") ?? document;
    return [...root.querySelectorAll("input, textarea, [contenteditable]")].filter(isField);
  }
  function pendingHits(origin) {
    // Ô hỏi CCCD, hộ chiếu, OTP mà đã có chữ thì giữ lại, kể cả khi dãy số chưa đúng dạng để nhận ra.
    const hits = fieldsNear(origin).flatMap((el) => {
      const found = findHits(el);
      const kind = askedKind(el)?.[1];
      const typed = valueOf(el).trim().length;
      return found.length || !kind || !typed ? found : [{ kind, masked: `đã nhập ${typed} ký tự` }];
    });
    const unique = [...new Map(hits.map((h) => [`${h.kind}:${h.masked}`, h])).values()];
    return approved.has(keyOf(unique)) ? [] : unique;
  }

  function ask(hits, { title, actions }) {
    document.getElementById(DIALOG_ID)?.remove();
    const before = document.activeElement;
    const box = document.createElement("div");
    box.id = DIALOG_ID;
    box.className = "vn-ai-shield-pii-dialog";
    box.setAttribute("role", "alertdialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-label", title);
    const add = (tag, text, className) => {
      const el = document.createElement(tag);
      el.textContent = text;
      if (className) el.className = className;
      box.appendChild(el);
      return el;
    };
    add("strong", title);
    const list = add("ul", "");
    for (const h of hits) {
      const li = document.createElement("li");
      li.textContent = `${SENSITIVE_LABEL_VI[h.kind]}: ${h.masked}`;
      list.appendChild(li);
    }
    add("p", `Trang ${host || "này"} không có trong danh sách đã xác thực. Bạn có chắc chắn muốn chia sẻ thông tin cá nhân này không?`);
    const trustLabel = add("label", "");
    const trust = document.createElement("input");
    trust.type = "checkbox";
    trustLabel.append(trust, " Không hỏi lại ở trang này");
    const row = add("div", "", "vn-ai-shield-pii-actions");
    const close = () => {
      box.remove();
      document.removeEventListener("keydown", onKey, true);
      before?.focus?.();
    };
    const onKey = (event) => {
      if (event.key !== "Escape") return;
      event.stopImmediatePropagation();
      close();
    };
    actions.forEach(({ label, primary, share, run }, i) => {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      if (primary) button.className = "primary";
      button.addEventListener("click", () => {
        close();
        if (share && trust.checked && host) chrome.storage.local.set({ piiTrustedHosts: [...new Set([...trustedHosts, host])] });
        run?.();
      });
      row.appendChild(button);
      if (i === 0) setTimeout(() => button.focus(), 0);
    });
    document.addEventListener("keydown", onKey, true);
    document.documentElement.appendChild(box);
  }

  // Phần tử trong hộp thoại của chính tiện ích không được bị canh.
  const inOwnUi = (target) => target instanceof Element && Boolean(target.closest(`#${DIALOG_ID}, #${BANNER_ID}, #vn-ai-shield-paste-guard`));

  function insertText(target, text) {
    target.focus();
    if (document.execCommand("insertText", false, text)) return;
    target.value = valueOf(target) + text;
    target.dispatchEvent(new Event("input", { bubbles: true }));
  }

  // 1. Dán: giữ lại trước khi chữ vào ô nhập.
  document.addEventListener("paste", (event) => {
    const target = event.target instanceof Element ? event.target.closest("input, textarea, [contenteditable]") : null;
    if (!active() || !target || !isField(target) || inOwnUi(target)) return;
    // Trang chat AI đã có lớp riêng trong content.js.
    if (AI_CHAT_HOSTS.includes(host) || target.closest('[data-ai-paste-demo="true"]')) return;
    const text = event.clipboardData?.getData("text/plain") ?? "";
    const hits = findHits(target, text);
    if (!hits.length || approved.has(keyOf(hits))) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(hits, {
      title: "Bạn sắp dán thông tin cá nhân",
      actions: [
        { label: "Không dán" },
        { label: "Dán bản đã che", run: () => insertText(target, maskSensitive(text, contextOf(target))) },
        { label: "Vẫn dán", primary: true, share: true, run: () => { approved.add(keyOf(hits)); insertText(target, text); } },
      ],
    });
  }, true);

  // 2. Gửi: chặn một lần, đồng ý thì gửi tiếp đúng nút người dùng đã bấm.
  function holdSubmit(event, origin, resume) {
    if (!active() || inOwnUi(origin)) return;
    const hits = pendingHits(origin);
    if (!hits.length) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(hits, {
      title: "Dừng lại. Trang này sắp nhận thông tin cá nhân của bạn",
      actions: [
        { label: "Không gửi" },
        { label: "Đồng ý, gửi đi", primary: true, share: true, run: () => { approved.add(keyOf(hits)); resume(); } },
      ],
    });
  }
  document.addEventListener("submit", (event) => {
    const form = event.target;
    holdSubmit(event, form, () => (form.requestSubmit ? form.requestSubmit(event.submitter ?? undefined) : form.submit()));
  }, true);

  // Nhiều trang gửi bằng JavaScript, không có sự kiện submit.
  const SEND_WORDS = /^(?:gửi|xác nhận|tiếp tục|tiếp theo|đăng nhập|đăng ký|hoàn tất|thanh toán|chuyển|nộp|submit|send|log ?in|sign|next|continue|confirm|pay|verify)/i;
  document.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest('button, input[type="button"], [role="button"]') : null;
    if (!button || button.type === "submit" && button.form) return;
    if (!SEND_WORDS.test((button.textContent || button.value || "").trim())) return;
    holdSubmit(event, button, () => button.click());
  }, true);

  // 3. Dòng nhắc ngay dưới ô định danh, trên mọi trang kể cả trang chính thức. Mỗi ô một lần trong một lượt mở trang.
  const reminded = new WeakSet();
  function remind(el, name) {
    reminded.add(el);
    document.getElementById(BANNER_ID)?.remove();
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.className = `vn-ai-shield-pii-banner${isVerifiedPage ? "" : " is-risky"}`;
    banner.setAttribute("role", "status");
    const text = document.createElement("span");
    text.textContent = isVerifiedPage
      ? `Bạn đang nhập ${name} vào ${host}, là trang chính thức. Chỉ nhập khi bạn tự mở trang, không ai bảo bạn qua điện thoại hay điều khiển máy từ xa.`
      : `Bạn đang nhập ${name} vào ${host || "trang này"}, chưa có trong danh sách chính thức. Kiểm tra lại địa chỉ, đừng làm theo lời người lạ gọi điện.`;
    const close = document.createElement("button");
    close.type = "button";
    close.textContent = "Đã kiểm tra";
    close.addEventListener("click", () => {
      banner.remove();
      el.focus();
    });
    banner.append(text, close);
    const place = () => {
      const box = el.getBoundingClientRect();
      banner.style.top = `${Math.min(box.bottom + 8, window.innerHeight - banner.offsetHeight - 8)}px`;
      banner.style.left = `${Math.max(8, Math.min(box.left, window.innerWidth - banner.offsetWidth - 8))}px`;
    };
    document.documentElement.appendChild(banner);
    place();
    const follow = new AbortController();
    for (const type of ["scroll", "resize"]) window.addEventListener(type, () => (banner.isConnected ? place() : follow.abort()), { capture: true, passive: true, signal: follow.signal });
  }
  document.addEventListener("input", (event) => {
    const el = event.target;
    if (!enabled || !strictForms || !isField(el) || inOwnUi(el) || reminded.has(el) || trustedHosts.includes(host)) return;
    const asked = askedKind(el);
    if (asked && valueOf(el)) remind(el, asked[2]);
  }, true);

  // 4. Đang gõ ở ô không có nhãn rõ ràng: nhắc nhẹ ở góc, không chặn tay người dùng.
  let typingTimer = 0;
  document.addEventListener("input", (event) => {
    const el = event.target;
    if (!active() || !isField(el) || inOwnUi(el) || (strictForms && askedKind(el))) return;
    clearTimeout(typingTimer);
    typingTimer = setTimeout(() => {
      const hits = findHits(el).filter((h) => h.kind !== "PASSWORD");
      const id = "vn-ai-shield-pii-hint";
      document.getElementById(id)?.remove();
      if (!hits.length || approved.has(keyOf(hits))) return;
      const hint = document.createElement("div");
      hint.id = id;
      hint.className = "vn-ai-shield-pii-hint";
      hint.setAttribute("role", "status");
      hint.textContent = `Bạn đang nhập ${hits.map((h) => SENSITIVE_LABEL_VI[h.kind].replace(/^./, (c) => c.toLowerCase())).join(", ")} vào ${host || "trang này"}. Tiện ích sẽ hỏi lại trước khi gửi.`;
      document.documentElement.appendChild(hint);
      setTimeout(() => hint.remove(), 6000);
    }, 500);
  }, true);
})();
