/** Hộp thoại Khóa AI: nơi duy nhất cần nhập khóa. Phần lưu và đồng bộ nằm ở ai-key-sync.js. */
(() => {
  const $ = (id) => document.getElementById(id);
  const shared = window.TrustShieldAiKey;
  const dialog = $("aiKeyHub");
  const input = $("aiKeyInput");
  const select = $("aiKeyProvider");

  const say = (text, tone = "") => {
    $("aiKeyMessage").textContent = text;
    $("aiKeyMessage").dataset.tone = tone;
  };

  function renderButtons() {
    const config = shared.get();
    for (const button of document.querySelectorAll("[data-open-ai-key]")) {
      const label = config?.label ?? shared.serverAi();
      button.dataset.on = String(Boolean(label));
      button.setAttribute("aria-label", config ? `Khóa AI đang dùng: ${config.label}. Bấm để đổi hoặc xóa` : label ? `AI của máy chủ: ${label}. Bấm để dùng khóa riêng của bạn` : "Nhập khóa AI");
      button.querySelector("[data-ai-key-label]").textContent = label ? `AI: ${label}` : "Khóa AI";
    }
    $("btnAiKeyClear").hidden = !config;
  }

  function renderProvider() {
    const key = input.value.trim();
    const found = shared.detect(key);
    if (found) select.value = found;
    $("aiKeyDetected").textContent = !key ? "Dán khóa vào, hãng AI được nhận ra tự động." : found ? `Nhận ra khóa ${shared.LABEL[found]}.` : "Chưa nhận ra hãng. Chọn hãng ở dưới.";
    // Đã chắc hãng thì ẩn bớt lựa chọn, vẫn mở được để chọn tay.
    if (key && !found) $("aiKeyManual").open = true;
  }

  function open() {
    const config = shared.get();
    input.value = config?.key ?? "";
    input.type = "password";
    $("btnAiKeyReveal").textContent = "Hiện";
    select.value = config?.provider ?? "";
    $("aiKeyManual").open = false;
    renderProvider();
    say(config ? `Đang dùng ${config.label}${config.model ? ` (${config.model})` : ""} cho mọi tính năng trong phiên này.` : shared.serverAi() ? `Máy chủ đã có sẵn khóa ${shared.serverAi()}, bạn dùng được ngay. Nhập khóa riêng nếu muốn.` : "");
    document.body.dataset.nav = "closed";
    if (!dialog.open) dialog.showModal();
    input.focus();
  }

  $("formAiKey").addEventListener("submit", async (event) => {
    event.preventDefault();
    const key = input.value.trim();
    const provider = shared.detect(key) || select.value;
    if (!shared.isValid(key)) return say("Khóa chưa đúng dạng. Chép lại cả dòng, không có dấu cách.", "danger");
    if (!provider) {
      $("aiKeyManual").open = true;
      return say("Chọn hãng AI của khóa này.", "danger");
    }
    const submit = $("btnAiKeyActivate");
    submit.setAttribute("aria-busy", "true");
    submit.disabled = true;
    say("Đang gọi thử hãng AI.");
    try {
      const res = await fetch("/api/ai/test-key", { method: "POST", headers: { "content-type": "application/json", "x-ai-api-key": key, "x-ai-provider": provider }, body: "{}" });
      const body = await res.json();
      const result = body.data;
      if (!body.success) return say(body.error?.message ?? "Máy chủ chưa kiểm tra được khóa.", "danger");
      if (result.ok) {
        shared.save({ key, provider, model: result.model, verified: true });
        say(`Kết nối thành công: ${result.model} · ${result.latencyMs} ms. Đã bật cho toàn bộ tính năng.`, "safe");
      } else if (result.code === "QUOTA" || result.code === "TIMEOUT" || result.code === "UNAVAILABLE") {
        // Khóa có thể vẫn đúng, chỉ là hãng đang bận: lưu lại nhưng nói rõ.
        shared.save({ key, provider, model: result.model });
        say(`${result.message} Khóa đã được lưu cho phiên này, bấm lại để thử sau ít phút.`, "warn");
      } else say(result.message, "danger");
    } catch {
      say("Không gọi được máy chủ. Kiểm tra mạng rồi thử lại.", "danger");
    } finally {
      submit.removeAttribute("aria-busy");
      submit.disabled = false;
    }
  });

  input.addEventListener("input", renderProvider);
  $("btnAiKeyReveal").addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    $("btnAiKeyReveal").textContent = show ? "Ẩn" : "Hiện";
  });
  $("btnAiKeyClear").addEventListener("click", () => {
    shared.clear();
    input.value = "";
    select.value = "";
    renderProvider();
    say(shared.serverAi() ? `Đã xóa khóa khỏi phiên. Quay về khóa ${shared.serverAi()} của máy chủ.` : "Đã xóa khóa khỏi phiên. Mọi tính năng quay về bộ luật có sẵn.", "safe");
    input.focus();
  });
  $("btnAiKeyClose").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  // Đóng hộp thoại thì khóa không còn nằm trong ô nhập.
  dialog.addEventListener("close", () => {
    input.value = "";
  });
  for (const opener of document.querySelectorAll("[data-open-ai-key]")) opener.addEventListener("click", open);
  shared.subscribe(renderButtons);
  renderButtons();
  window.TrustShieldAiHub = { open };

  // Hỏi máy chủ có sẵn khóa không. Gửi khóa rỗng để lớp gắn khóa không chèn khóa phiên vào, nhờ vậy câu trả lời đúng là về khóa máy chủ.
  fetch("/api/ai/status", { headers: { "x-ai-api-key": "none" } })
    .then((res) => res.json())
    .then(({ data }) => {
      shared.setServerAi(data?.active?.source === "SERVER_ENV" ? data.active.label : "");
      renderButtons();
    })
    .catch(() => undefined);
})();
