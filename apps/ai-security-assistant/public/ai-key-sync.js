/**
 * Khóa AI dùng chung của phiên. Nhập một lần ở đâu cũng được, mọi trang cùng địa chỉ nhận ngay.
 *
 * Bản gốc: apps/web-dashboard/public/ai-key-sync.js. Các app con giữ bản chép, dựng lại bằng:
 *   npm --workspace=@hackathon/screen-guardian run build:detector
 *
 * Khóa chỉ nằm trong sessionStorage nên đóng thẻ là mất. Không localStorage, không log, không đưa vào địa chỉ.
 * Khóa gửi đi bằng header, và chỉ gửi cho chính máy chủ của trang này.
 */
(() => {
  if (window.TrustShieldAiKey) return;

  const CONFIG = "trustshield_shared_ai_config";
  // Hai khóa cũ mà :4011, :4012 và :4013 vẫn đọc.
  const LEGACY_KEY = "trustshield_session_ai_key";
  const LEGACY_PROVIDER = "trustshield_session_ai_provider";
  const LABEL = { gemini: "Gemini", openai: "OpenAI", anthropic: "Claude", groq: "Groq", openrouter: "OpenRouter" };
  /** Tên hãng của khóa đặt trên máy chủ, do trang chính ghi. Không phải bí mật. */
  const SERVER_AI = "trustshield_server_ai";
  const API_PATH = /^\/(?:[a-z-]+\/)?(?:api|v1|webhooks?)\//;

  const store = {
    get(name) {
      try {
        return sessionStorage.getItem(name) ?? "";
      } catch {
        return memory[name] ?? "";
      }
    },
    set(name, value) {
      memory[name] = value;
      try {
        if (value) sessionStorage.setItem(name, value);
        else sessionStorage.removeItem(name);
      } catch {
        // Trình duyệt chặn lưu trữ: khóa chỉ sống tới khi tải lại trang.
      }
    },
  };
  const memory = {};

  function detect(key) {
    if (key.startsWith("sk-or-")) return "openrouter";
    if (key.startsWith("sk-ant-")) return "anthropic";
    if (key.startsWith("gsk_")) return "groq";
    if (key.startsWith("AIza")) return "gemini";
    if (key.startsWith("sk-")) return "openai";
    return "";
  }
  const isValid = (key) => /^[\x21-\x7e]{10,300}$/.test(key);

  /** Nơi nào cũng ghi đủ ba mục. Nếu lệch nhau thì hai mục cũ mới hơn, vì có mã cũ vừa ghi thẳng vào đó. */
  function get() {
    const key = store.get(LEGACY_KEY).trim();
    if (!isValid(key)) return null;
    let saved = {};
    try {
      saved = JSON.parse(store.get(CONFIG) || "{}");
    } catch {
      // Mục hỏng thì bỏ qua, còn đủ thông tin ở hai mục cũ.
    }
    const same = saved.key === key;
    const provider = detect(key) || (same && saved.provider) || store.get(LEGACY_PROVIDER);
    return LABEL[provider] ? { key, provider, label: LABEL[provider], model: same ? saved.model ?? "" : "", verified: same && saved.verified === true } : null;
  }

  const listeners = new Set();
  let lastSeen = JSON.stringify(get());
  function changed() {
    const now = get();
    const snapshot = JSON.stringify(now);
    if (snapshot === lastSeen) return;
    lastSeen = snapshot;
    listeners.forEach((fn) => fn(now));
  }
  function write(config) {
    store.set(CONFIG, config ? JSON.stringify(config) : "");
    store.set(LEGACY_KEY, config?.key ?? "");
    store.set(LEGACY_PROVIDER, config?.provider ?? "");
  }

  // ------------------------------------------------------------------ Báo cho mọi trang đang mở
  const channel = "BroadcastChannel" in window ? new BroadcastChannel("trustshield-ai-key") : null;
  const MESSAGE = "trustshield-ai-key";
  function announce(message) {
    channel?.postMessage(message);
    const sameOriginWindows = [window.parent, ...Array.from({ length: window.frames.length }, (_, i) => window.frames[i])];
    for (const target of sameOriginWindows) {
      if (target !== window) target.postMessage({ type: MESSAGE, ...message }, window.location.origin);
    }
  }
  function receive(message) {
    if (message?.action === "set" && isValid(message.config?.key ?? "") && LABEL[message.config.provider]) write(message.config);
    else if (message?.action === "clear") write(null);
    // Trang vừa mở ở thẻ khác hỏi xin khóa.
    else if (message?.action === "ask") {
      if (get()) channel?.postMessage({ action: "set", config: current() });
      return;
    } else return;
    changed();
  }
  channel?.addEventListener("message", (event) => receive(event.data));
  window.addEventListener("message", (event) => {
    if (event.origin === window.location.origin && event.data?.type === MESSAGE) receive(event.data);
  });
  // Khung nhúng cùng thẻ dùng chung sessionStorage, nên mã cũ ghi thẳng vào đó cũng được nhận ra.
  window.addEventListener("storage", (event) => {
    if (event.storageArea === sessionStorage) changed();
  });
  const current = () => {
    const c = get();
    return c && { key: c.key, provider: c.provider, model: c.model, verified: c.verified };
  };

  // ------------------------------------------------------------------ Gắn khóa vào mọi lời gọi API cùng nguồn
  const nativeFetch = window.fetch.bind(window);
  window.fetch = (input, init) => {
    const config = get();
    if (!config) return nativeFetch(input, init);
    let url;
    try {
      url = new URL(input instanceof Request ? input.url : input, document.baseURI);
    } catch {
      return nativeFetch(input, init);
    }
    if (url.origin !== window.location.origin || !API_PATH.test(url.pathname)) return nativeFetch(input, init);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (!headers.has("x-ai-api-key")) headers.set("x-ai-api-key", config.key);
    if (!headers.has("x-ai-provider")) headers.set("x-ai-provider", config.provider);
    return nativeFetch(input, { ...init, headers });
  };

  window.TrustShieldAiKey = {
    LABEL,
    serverAi: () => store.get(SERVER_AI),
    setServerAi(label) {
      store.set(SERVER_AI, label);
      renderNotes();
    },
    detect,
    isValid,
    get,
    /** Trả về cấu hình đã lưu, hoặc null khi không nhận ra hãng. */
    save({ key, provider = "", model = "", verified = false }) {
      const clean = key.trim();
      const known = detect(clean) || provider;
      if (!isValid(clean) || !LABEL[known]) return null;
      write({ key: clean, provider: known, model, verified });
      announce({ action: "set", config: current() });
      changed();
      return get();
    },
    clear() {
      write(null);
      announce({ action: "clear" });
      changed();
    },
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    /** Mở hộp thoại Khóa AI của trang chính. Trả false khi app đang mở riêng, không có trang chính. */
    openHub() {
      try {
        const host = [window, window.parent].find((w) => w.TrustShieldAiHub);
        host?.TrustShieldAiHub.open();
        return Boolean(host);
      } catch {
        return false;
      }
    },
  };

  // ------------------------------------------------------------------ Dòng trạng thái trong các app con
  function renderNotes() {
    const config = get();
    for (const note of document.querySelectorAll("[data-ai-shared-status]")) {
      note.textContent = config ? `Đang dùng khóa AI chung của phiên: ${config.label}${config.model ? ` (${config.model})` : ""}` : store.get(SERVER_AI) ? `Đang dùng khóa AI của máy chủ: ${store.get(SERVER_AI)}` : "Chưa có khóa AI. Nhập một lần ở trang chính là dùng được ở đây.";
      note.dataset.on = String(Boolean(config));
    }
  }
  listeners.add(renderNotes);
  const start = () => {
    renderNotes();
    // Giá trị của data-ai-open-hub là ô nhập hoặc nút mở cài đặt tại chỗ, dùng khi app đang mở riêng và không có trang chính.
    for (const button of document.querySelectorAll("[data-ai-open-hub]")) {
      button.addEventListener("click", () => {
        if (window.TrustShieldAiKey.openHub()) return;
        const local = document.getElementById(button.dataset.aiOpenHub);
        if (local instanceof HTMLButtonElement) return local.click();
        const details = local?.closest("details");
        if (details) details.open = true;
        local?.focus();
      });
    }
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();

  if (!get()) channel?.postMessage({ action: "ask" });
})();
