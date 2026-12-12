/**
 * Cảnh báo để người dùng biết ngay cả khi đang ở thẻ hoặc ứng dụng khác: thông báo của hệ điều hành,
 * cửa sổ nổi luôn ở trên cùng, chuông, giọng đọc và tên thẻ. Kênh nào bị chặn thì các kênh còn lại vẫn chạy.
 */
(() => {
  const REPEAT_MS = 12_000;
  const RANK = { SAFE_VIEW: 0, PII_INPUT_DETECTED: 1, SUSPICIOUS_LOGIN_FORM: 2, PHISHING_CRITICAL: 3 };
  const TONE = ["safe", "warn", "warn", "danger"];

  /** Trang chính khi đang chạy trong khung nhúng cùng địa chỉ. Cửa sổ nổi và tên thẻ chỉ điều khiển được từ đây. */
  const host = (() => {
    try {
      return window.top.document ? window.top : window;
    } catch {
      return window;
    }
  })();

  let soundOn = true;
  try {
    soundOn = localStorage.getItem("ts_screen_sound") !== "off";
  } catch {
    // Không đọc được lựa chọn cũ thì mặc định bật.
  }

  // ------------------------------------------------------------------ Thông báo hệ điều hành
  const canNotify = () => "Notification" in window && Notification.permission === "granted";
  async function askPermission() {
    if (!("Notification" in window)) return "unsupported";
    if (Notification.permission !== "default") return Notification.permission;
    try {
      return await Notification.requestPermission();
    } catch {
      return "denied";
    }
  }
  async function notify(title, body, urgent) {
    if (!canNotify()) return false;
    const options = { body, tag: "trustshield-screen", renotify: true, requireInteraction: urgent };
    try {
      const note = new Notification(title, options);
      note.onclick = () => {
        comeBack();
        note.close();
      };
    } catch {
      // Chrome trên Android chỉ cho gửi thông báo qua service worker.
      const registration = await navigator.serviceWorker?.getRegistration();
      if (!registration) return false;
      await registration.showNotification(title, options);
    }
    return true;
  }
  function comeBack() {
    host.focus();
    window.focus();
    document.getElementById("piiGuardModal")?.querySelector("button")?.focus();
  }

  // ------------------------------------------------------------------ Chuông và giọng đọc
  let audio = null;
  /** Gọi trong lúc người dùng bấm nút, vì trình duyệt chỉ cho phát tiếng sau một lần bấm. */
  function unlockSound() {
    audio ??= new AudioContext();
    void audio.resume();
  }
  function chime(urgent) {
    if (!soundOn || !audio) return;
    const notes = urgent ? [880, 660, 880, 660] : [660, 880];
    notes.forEach((frequency, i) => {
      const at = audio.currentTime + i * 0.18;
      const tone = audio.createOscillator();
      const volume = audio.createGain();
      tone.frequency.value = frequency;
      volume.gain.setValueAtTime(0.0001, at);
      volume.gain.exponentialRampToValueAtTime(0.25, at + 0.02);
      volume.gain.exponentialRampToValueAtTime(0.0001, at + 0.16);
      tone.connect(volume).connect(audio.destination);
      tone.start(at);
      tone.stop(at + 0.17);
    });
  }
  function speak(text) {
    if (!soundOn || !("speechSynthesis" in window)) return;
    speechSynthesis.cancel();
    const line = new SpeechSynthesisUtterance(text);
    line.lang = "vi-VN";
    const voice = speechSynthesis.getVoices().find((v) => /^vi\b/i.test(v.lang));
    if (voice) line.voice = voice;
    speechSynthesis.speak(line);
  }

  // ------------------------------------------------------------------ Cửa sổ nổi
  const pipApi = host.documentPictureInPicture;
  let pip = null;
  let pipParts = null;
  const PIP_STYLE = `
    :root { color-scheme: light; font: 400 15px/1.5 "Segoe UI", system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: flex; flex-direction: column; gap: 8px; padding: 14px 16px; box-sizing: border-box; background: #fff; color: #111827; }
    strong { font-size: 17px; line-height: 1.35; }
    p { margin: 0; flex: 1; overflow: auto; }
    small { color: #4b5563; }
    div { display: flex; gap: 8px; }
    button { flex: 1; min-height: 38px; border: 1px solid currentColor; border-radius: 8px; background: transparent; color: inherit; font: 600 14px "Segoe UI", system-ui, sans-serif; cursor: pointer; }
    body[data-tone="warn"] { background: #fdf5e8; color: #92500a; }
    body[data-tone="danger"] { background: #b91c1c; color: #fff; }
    body[data-tone="danger"] small { color: #fff; }
    body[data-flash="true"] { animation: flash 500ms 6 alternate; }
    @keyframes flash { to { filter: brightness(1.25); outline: 6px solid #d97706; outline-offset: -6px; } }
    @media (prefers-reduced-motion: reduce) { body { animation: none !important; } }`;
  let lastView = { tone: "safe", title: "Đang chờ khung hình đầu tiên", text: "Chuyển sang trang bạn cần dùng. Cửa sổ này luôn nằm trên cùng.", meta: "" };

  function paintPip(flash = false) {
    if (!pip) return;
    const doc = pip.document;
    doc.body.dataset.tone = lastView.tone;
    doc.body.dataset.flash = "false";
    pipParts.title.textContent = lastView.title;
    pipParts.text.textContent = lastView.text;
    pipParts.meta.textContent = lastView.meta;
    pipParts.go.hidden = lastView.tone === "safe";
    if (flash) requestAnimationFrame(() => (doc.body.dataset.flash = "true"));
  }
  async function openPip({ onStop, backLabel = "Xác thực khuôn mặt hoặc PIN", name = "TrustShield đang canh màn hình" } = {}) {
    if (!pipApi) return false;
    if (pip) {
      pip.focus();
      return true;
    }
    pip = await pipApi.requestWindow({ width: 360, height: 230 });
    const doc = pip.document;
    doc.documentElement.lang = "vi";
    doc.title = name;
    const style = doc.createElement("style");
    style.textContent = PIP_STYLE;
    doc.head.append(style);
    const make = (tag, text = "") => Object.assign(doc.createElement(tag), { textContent: text });
    const title = make("strong");
    title.setAttribute("role", "alert");
    const row = doc.createElement("div");
    const go = make("button", backLabel);
    const stop = make("button", "Dừng canh");
    pipParts = { title, text: make("p"), meta: make("small"), go };
    go.addEventListener("click", comeBack);
    stop.addEventListener("click", () => {
      onStop?.();
      pip?.close();
    });
    row.append(go, stop);
    doc.body.append(title, pipParts.text, pipParts.meta, row);
    pip.addEventListener("pagehide", () => {
      pip = null;
    });
    paintPip();
    return true;
  }

  // ------------------------------------------------------------------ Tên thẻ
  const originalTitle = host.document.title;
  let titleTimer = 0;
  function flashTitle(text) {
    clearInterval(titleTimer);
    if (!text) {
      host.document.title = originalTitle;
      return;
    }
    let on = true;
    host.document.title = text;
    titleTimer = setInterval(() => {
      on = !on;
      host.document.title = on ? text : originalTitle;
    }, 1000);
  }

  // ------------------------------------------------------------------ Quyết định khi nào báo
  let last = { rank: 0, inputs: "", typing: false, at: 0 };

  /**
   * Phát một cảnh báo. rank 0 là bình thường, 3 là nguy hiểm. Trả về true khi vừa báo mới, không tính lần nhắc lại quá sớm.
   * more: có diễn biến mới đáng báo dù mức không tăng.
   */
  function raise({ rank, key = "", more = false, tone = TONE[rank], title, text, meta = "", tabTitle = "", notice = title, speech = "" }) {
    const now = Date.now();
    lastView = { tone, title, text, meta };
    if (rank === 0) {
      last = { rank: 0, inputs: "", typing: false, at: last.at };
      flashTitle("");
      paintPip();
      return false;
    }
    const worse = rank > last.rank;
    const fire = worse || more || (key !== last.inputs && now - last.at > 3_000) || now - last.at >= REPEAT_MS;
    last = { ...last, rank, inputs: key, at: fire ? now : last.at };
    paintPip(fire);
    if (!fire) return false;
    flashTitle(tabTitle);
    void notify(notice, text, rank === 3);
    chime(rank === 3);
    if (worse || more) speak(speech || title);
    return true;
  }

  /** Kết quả quét màn hình của Screen Guardian. */
  function update(result) {
    const rank = RANK[result.status] ?? 0;
    const vision = result.aiVision ?? {};
    const inputs = (vision.detectedInputLabels ?? []).join(", ");
    const typing = vision.isUserTypingSensitiveData === true;
    const unread = result.inconclusive === true;
    const urgent = rank === 3;
    const startedTyping = typing && !last.typing;
    const askedId = /dinh danh|cccd|can cuoc/i.test(inputs.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/gi, "d")) || !inputs;
    const keepTyping = typing || (last.typing && rank <= last.rank);
    const fired = raise({
      rank,
      key: inputs,
      more: startedTyping,
      tone: unread ? "warn" : TONE[rank],
      title: unread ? "Chưa đọc được màn hình" : ["Chưa thấy ô nhập nhạy cảm", "Bạn đang nhập thông tin định danh", "Biểu mẫu đáng ngờ", "Dừng lại, có dấu hiệu giả mạo"][rank],
      text: rank === 0 && !unread ? vision.detectedBrandOrSite || "Vẫn đang canh." : result.headlineVi,
      meta: `${unread ? "Chưa chấm điểm" : `Rủi ro ${result.riskScore}/100`}${vision.used ? ` · ${vision.model}` : ""} · ${new Date().toLocaleTimeString("vi-VN")}`,
      tabTitle: urgent ? "⚠️ DỪNG LẠI: TRANG GIẢ MẠO!" : askedId ? "⚠️ PHÁT HIỆN NHẬP CCCD!" : "⚠️ ĐANG NHẬP THÔNG TIN NHẠY CẢM!",
      notice: urgent ? "Dừng lại. Trang này có dấu hiệu giả mạo" : "Bạn đang nhập thông tin định danh",
      speech: urgent ? "Dừng lại. Trang này có dấu hiệu giả mạo. Đừng nhập gì thêm." : `Cẩn thận. Bạn đang nhập ${inputs || "thông tin cá nhân"}. Kiểm tra lại địa chỉ trang, và đừng làm theo lời người lạ gọi điện.`,
    });
    if (rank > 0) last.typing = keepTyping;
    return fired;
  }
  function reset() {
    last = { rank: 0, inputs: "", typing: false, at: 0 };
    flashTitle("");
    if ("speechSynthesis" in window) speechSynthesis.cancel();
    pip?.close();
  }

  window.ScreenGuardianAlerts = {
    askPermission,
    unlockSound,
    openPip,
    update,
    raise,
    reset,
    comeBack,
    supportsPip: () => Boolean(pipApi),
    isPipOpen: () => Boolean(pip),
    isSoundOn: () => soundOn,
    toggleSound() {
      soundOn = !soundOn;
      try {
        localStorage.setItem("ts_screen_sound", soundOn ? "on" : "off");
      } catch {
        // Lựa chọn chỉ giữ tới khi tải lại trang.
      }
      if (soundOn) {
        unlockSound();
        chime(false);
      } else if ("speechSynthesis" in window) speechSynthesis.cancel();
      return soundOn;
    },
  };
})();
