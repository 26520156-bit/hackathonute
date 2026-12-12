// Đường dẫn API để tương đối, vì cổng gateway gắn ứng dụng này dưới một tiền tố.
const API = "api/v1/assistant";

const $ = (id) => document.getElementById(id);
const thread = $("thread");
const scroller = $("scroller");
const input = $("message");

const TEXT = {
  vi: {
    skip: "Tới ô nhập",
    brand: "Trợ lý an ninh",
    modeLabel: "Chế độ trợ lý",
    modeScam: "Chống lừa đảo",
    modeSecurity: "An ninh AI",
    readToggle: "Tự đọc câu trả lời",
    themeToggle: "Giao diện tối",
    langToggle: "Switch to English",
    newChat: "Cuộc mới",
    exportChat: "Tải biên bản",
    deleteChat: "Xóa cuộc này",
    threadLabel: "Cuộc trò chuyện",
    mic: "Nói thay vì gõ",
    send: "Gửi",
    stop: "Dừng trả lời",
    aiTitle: "Kết nối AI",
    aiLead: "Không có khóa, trợ lý vẫn trả lời bằng kiến thức sẵn có. Thêm khóa của bạn để hỏi được rộng hơn.",
    aiProvider: "Nhà cung cấp",
    aiKey: "Khóa API của bạn",
    aiTest: "Kiểm tra kết nối AI",
    aiSave: "Dùng AI này",
    keyClear: "Xóa khóa",
    confirmTitle: "Xóa cuộc trò chuyện?",
    confirmBody: "Nội dung bị xóa khỏi máy chủ và không lấy lại được. Tải biên bản trước nếu bạn cần giữ.",
    confirmNo: "Giữ lại",
    confirmYes: "Xóa",
    welcome: {
      scam: ["Bạn vừa nhận được gì?", "Dán tin nhắn, liên kết, hoặc kể người ta bảo bạn làm gì."],
      security: ["Bạn đang bảo vệ hệ thống AI nào?", "Hỏi về OWASP LLM, RAG, MCP, red team hoặc luật dữ liệu cá nhân."],
    },
    placeholder: { scam: "Dán tin nhắn hoặc liên kết", security: "Hỏi về an ninh AI hoặc tuân thủ" },
    fineprint: {
      scam: "Đây là trợ lý AI, có thể sai. Đang bị lừa thì gọi số in sau thẻ ngân hàng, hoặc 113.",
      security: "Đây là trợ lý AI, có thể sai. Kiểm tra lại trước khi áp dụng vào hệ thống thật.",
    },
    switched: { scam: "Đã chuyển sang Chống lừa đảo", security: "Đã chuyển sang An ninh AI" },
    maskedBefore: "Đã che trước khi đưa cho AI:",
    kinds: { CCCD: "số căn cước", PHONE: "số điện thoại", BANK_ACCOUNT: "số tài khoản", CARD_NUMBER: "số thẻ", EMAIL: "email", API_KEY: "khóa bí mật", CREDENTIAL: "mã OTP hoặc mật khẩu" },
    waiting: "Đang che thông tin cá nhân và kiểm tra",
    writing: "Đang soạn câu trả lời",
    live: "Dịch vụ của nhóm đã trả lời",
    local: "Bộ luật trong máy, vì dịch vụ không phản hồi",
    blockedNote: "Đã chặn một đoạn cố điều khiển trợ lý",
    listen: "Nghe",
    stopListening: "Dừng đọc",
    copy: "Sao chép",
    copied: "Đã sao chép",
    answeredBy: "Trả lời bởi",
    stopped: "Bạn đã dừng câu trả lời này.",
    netError: "Mất kết nối với trợ lý. Kiểm tra mạng rồi gửi lại.",
    noMic: "Trình duyệt này chưa hỗ trợ nói. Dùng Chrome hoặc Edge, hoặc gõ câu hỏi.",
    micDenied: "Trình duyệt chưa được phép dùng micro. Bật quyền micro cho trang này rồi thử lại.",
    micSilent: "Chưa nghe thấy gì. Bấm micro rồi nói gần máy hơn.",
    listening: "Đang nghe, bạn nói đi",
    noVoice: "Máy này chưa cài giọng đọc tiếng Việt, nên không đọc được câu trả lời.",
    noSpeech: "Trình duyệt này không đọc thành tiếng được.",
    codeSpoken: "Phần mẫu, bạn xem trên màn hình.",
    offline: "Kiến thức sẵn có",
    serverAi: "AI của máy chủ",
    show: "Hiện",
    hide: "Ẩn",
    testing: "Đang gọi thử",
    testOk: (model, ms) => `Kết nối được ${model}, mất ${(ms / 1000).toFixed(1)} giây.`,
    needKey: "Nhập khóa API trước đã.",
    keyHelp: (label) => `Khóa chỉ nằm trong tab này và đi kèm từng câu hỏi. Máy chủ không lưu, không ghi log. Câu hỏi được gửi tới ${label} sau khi che thông tin cá nhân.`,
    keyServer: (label) => `Máy chủ đã có khóa cho ${label}. Để trống nếu muốn dùng khóa đó.`,
    keyOllama: "Ollama chạy trên máy chủ này, không cần khóa.",
    keyCleared: "Đã xóa khóa khỏi tab này.",
    deleted: "Đã xóa cuộc trò chuyện.",
    exportFail: "Không tải được biên bản. Cuộc trò chuyện có thể đã hết hạn.",
    prompts: {
      scam: [
        "Tôi vừa chuyển tiền cho kẻ lừa đảo, phải làm gì ngay?",
        "Có người xưng công an bảo tôi dính vụ rửa tiền và phải chuyển tiền",
        "Tin nhắn này có phải lừa không: Tai khoan Vietcombank cua ban bi khoa, truy cap http://vcb-xacthuc.top de mo khoa",
        "Con tôi nhắn đang cấp cứu, cần chuyển gấp 30 triệu viện phí",
        "Tuyển CTV làm nhiệm vụ online 500k/ngày, nạp 2 triệu để nhận hoa hồng",
        "Làm đơn tố giác lừa đảo qua mạng thế nào?",
        "Cách nhận biết link giả ngân hàng?",
        "Vì sao chuyển trên 10 triệu phải quét mặt?",
      ],
      security: [
        "LLM01 là gì và phòng thế nào?",
        "Thiết kế kiến trúc LLM gateway cho ngân hàng",
        "RAG security cần chú ý những gì?",
        "MCP tool poisoning hoạt động ra sao?",
        "Lập kế hoạch red team cho một AI agent",
        "Nghị định 13 còn hiệu lực không, phải tuân thủ văn bản nào?",
        "Quyết định 2345 yêu cầu gì với ngân hàng số?",
        "Lộ khóa API của nhà cung cấp AI thì xử lý thế nào?",
      ],
    },
  },
  en: {
    skip: "Skip to input",
    brand: "Security assistant",
    modeLabel: "Assistant mode",
    modeScam: "Scam help",
    modeSecurity: "AI security",
    readToggle: "Read answers aloud",
    themeToggle: "Dark theme",
    langToggle: "Chuyển sang tiếng Việt",
    newChat: "New chat",
    exportChat: "Download record",
    deleteChat: "Delete this chat",
    threadLabel: "Conversation",
    mic: "Speak instead of typing",
    send: "Send",
    stop: "Stop answering",
    aiTitle: "AI connection",
    aiLead: "Without a key the assistant still answers from built-in knowledge. Add your own key to ask broader questions.",
    aiProvider: "Provider",
    aiKey: "Your API key",
    aiTest: "Test AI connection",
    aiSave: "Use this AI",
    keyClear: "Clear key",
    confirmTitle: "Delete this conversation?",
    confirmBody: "It is removed from the server and cannot be recovered. Download the record first if you need it.",
    confirmNo: "Keep it",
    confirmYes: "Delete",
    welcome: {
      scam: ["What did you just receive?", "Paste a message or link, or tell me what they asked you to do."],
      security: ["Which AI system are you protecting?", "Ask about OWASP LLM, RAG, MCP, red teaming or personal data law."],
    },
    placeholder: { scam: "Paste a message or link", security: "Ask about AI security or compliance" },
    fineprint: {
      scam: "This is an AI assistant and it can be wrong. If a scam is happening now, call the number on your bank card, or 113 in Vietnam.",
      security: "This is an AI assistant and it can be wrong. Verify before you apply anything to a live system.",
    },
    switched: { scam: "Switched to Scam help", security: "Switched to AI security" },
    maskedBefore: "Masked before any AI saw it:",
    kinds: { CCCD: "ID number", PHONE: "phone number", BANK_ACCOUNT: "account number", CARD_NUMBER: "card number", EMAIL: "email", API_KEY: "secret key", CREDENTIAL: "OTP or password" },
    waiting: "Masking personal details and checking",
    writing: "Writing the answer",
    live: "Answered by the team's service",
    local: "Local rules, because the service did not respond",
    blockedNote: "Blocked text that tried to control the assistant",
    listen: "Listen",
    stopListening: "Stop reading",
    copy: "Copy",
    copied: "Copied",
    answeredBy: "Answered by",
    stopped: "You stopped this answer.",
    netError: "Lost connection to the assistant. Check your network and send again.",
    noMic: "This browser does not support speech input. Use Chrome or Edge, or type your question.",
    micDenied: "The browser is not allowed to use the microphone. Allow it for this page and try again.",
    micSilent: "I did not hear anything. Press the microphone and speak closer.",
    listening: "Listening, go ahead",
    noVoice: "This device has no English voice installed, so I cannot read the answer.",
    noSpeech: "This browser cannot read text aloud.",
    codeSpoken: "See the sample on screen.",
    offline: "Built-in knowledge",
    serverAi: "Server AI",
    show: "Show",
    hide: "Hide",
    testing: "Testing",
    testOk: (model, ms) => `Connected to ${model} in ${(ms / 1000).toFixed(1)} seconds.`,
    needKey: "Enter an API key first.",
    keyHelp: (label) => `The key stays in this tab and travels with each question. The server does not store or log it. Questions go to ${label} after personal details are masked.`,
    keyServer: (label) => `The server already has a key for ${label}. Leave this empty to use it.`,
    keyOllama: "Ollama runs on this server and needs no key.",
    keyCleared: "Key removed from this tab.",
    deleted: "Conversation deleted.",
    exportFail: "Could not download the record. The conversation may have expired.",
    prompts: {
      scam: [
        "I just sent money to a scammer, what do I do right now?",
        "Someone from the police says I am linked to money laundering and must transfer money",
        "Is this a scam: Your Vietcombank account is locked, visit http://vcb-verify.top to unlock it",
        "My son texted that he is in hospital and needs 30 million VND urgently",
        "Job offer: simple online tasks, 500k a day, deposit 2 million to receive commission",
        "How do I report an online scam in Vietnam?",
        "How do I spot a fake bank website link?",
        "Why do transfers above 10 million VND need a face scan?",
      ],
      security: [
        "What is LLM01 and how do I prevent it?",
        "Design an LLM gateway architecture for a bank",
        "What matters most in RAG security?",
        "How does MCP tool poisoning work?",
        "Plan a red team exercise for an AI agent",
        "Is Decree 13 still in force, and what replaced it?",
        "What does Decision 2345 require from digital banks?",
        "Our AI vendor API key leaked, what now?",
      ],
    },
  },
};

const TOOL_ICON = { anti_scam_message: "i-message", phishing_url: "i-link", job_scam: "i-job", vn_legal: "i-law", ai_security_kb: "i-book" };

// Trình duyệt chặn lưu trữ thì ứng dụng vẫn chạy, chỉ không nhớ lựa chọn.
const keep = (storage, key, value) => {
  try {
    if (value === undefined) return window[storage].getItem(key);
    if (value === null) window[storage].removeItem(key);
    else window[storage].setItem(key, value);
  } catch { /* bỏ qua */ }
  return null;
};

const state = {
  mode: keep("sessionStorage", "assistant-mode") === "security" ? "security" : "scam",
  lang: keep("localStorage", "assistant-lang") === "en" ? "en" : "vi",
  autoRead: keep("localStorage", "assistant-read") === "1",
  sessionId: keep("sessionStorage", "assistant-session"),
  // Khóa API dùng chung giữa các ứng dụng qua sessionStorage (syncSharedSessionAi), đóng tab là mất. Không bao giờ vào localStorage.
  ai: { provider: "auto", model: "", key: "" },
  providers: [],
  request: null,
};
const t = (key) => TEXT[state.lang][key];

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("data-") || k.startsWith("aria-") || k === "role") node.setAttribute(k, v);
    else node[k] = v;
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

function icon(name, extra = "") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", `icon ${extra}`.trim());
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#${name}`);
  svg.append(use);
  return svg;
}

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("toast").textContent = ""; }, 5000);
}

// --- Markdown, dựng bằng DOM nên chữ của AI không bao giờ thành HTML ---------

// Số đã che như 091***678 cũng dùng dấu sao, phải nhận trước để không bị hiểu là chữ đậm.
const INLINE_RE = /(?:\*\*)?([A-Za-z0-9]{1,4}\*{3,}@?[A-Za-z0-9.]+)(?:\*\*)?|\*\*((?:[A-Za-z0-9]{1,4}\*{3,}@?[A-Za-z0-9.]+|\*(?!\*)|[^*])+?)\*\*(?!\*)|`([^`\n]+)`/g;

function inline(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(INLINE_RE)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const [, masked, bold, code] = m;
    out.push(masked ?? (bold !== undefined ? el("strong", {}, ...inline(bold)) : el("code", { textContent: code })));
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function codeBlock(body) {
  const copy = el("button", { type: "button", class: "quiet", textContent: t("copy") });
  copy.addEventListener("click", () => copyText(body, copy));
  return el("div", { class: "code" }, el("pre", { tabIndex: 0 }, el("code", { textContent: body })), copy);
}

function renderMarkdown(target, source) {
  const blocks = [];
  const lines = source.split("\n");
  let list = null;
  let para = [];
  const closePara = () => {
    if (para.length) blocks.push(el("p", {}, ...inline(para.join(" "))));
    para = [];
  };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      closePara();
      list = null;
      const body = [];
      for (i += 1; i < lines.length && !/^\s*```/.test(lines[i]); i += 1) body.push(lines[i]);
      blocks.push(codeBlock(body.join("\n")));
      continue;
    }
    const item = /^\s*(?:([-*•])|(\d+)[.)])\s+(.*)$/.exec(line);
    if (item) {
      closePara();
      const tag = item[1] ? "ul" : "ol";
      if (list?.tagName.toLowerCase() !== tag) {
        list = el(tag);
        blocks.push(list);
      }
      list.append(el("li", {}, el("div", {}, ...inline(item[3]))));
      continue;
    }
    if (!line.trim()) {
      closePara();
      continue;
    }
    list = null;
    const heading = /^\s*#{1,4}\s+(.*)$/.exec(line);
    if (heading) {
      closePara();
      blocks.push(el("p", {}, el("strong", {}, ...inline(heading[1]))));
    } else {
      para.push(line.trim());
    }
  }
  closePara();
  target.replaceChildren(...blocks);
}

async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const before = button.textContent;
    button.textContent = t("copied");
    setTimeout(() => { button.textContent = before; }, 1600);
  } catch {
    toast(text.length < 60 ? text : t("netError"));
  }
}

// --- Khung chat --------------------------------------------------------------

/** Ghim câu hỏi mới lên đầu khung. Không chạy theo chữ, để câu kết luận không trôi mất. */
const pinToTop = (node) => { scroller.scrollTop += node.getBoundingClientRect().top - scroller.getBoundingClientRect().top - 12; };

const toneOf = (score) => (score >= 60 ? "danger" : score >= 28 ? "warn" : "safe");

function addUserTurn(text, masked = []) {
  const slip = el("p", { class: "slip", textContent: text });
  const note = el("p", { class: "hint masked", hidden: true });
  const node = el("li", { class: "turn-user" }, slip, note);
  thread.append(node);
  const turn = {
    node,
    /** Thay chữ người dùng gõ bằng đúng bản AI nhận được, phần bị che được tô lên. */
    showMasked(maskedText, entities) {
      const values = [...new Set(entities.map((e) => e.maskedValue))].sort((a, b) => b.length - a.length);
      if (!values.length) return;
      const pattern = new RegExp(`(${values.map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "g");
      slip.replaceChildren(...maskedText.split(pattern).map((part) => (values.includes(part) ? el("mark", { textContent: part }) : part)));
      note.textContent = `${t("maskedBefore")} ${[...new Set(entities.map((e) => t("kinds")[e.kind] ?? e.kind))].join(", ")}.`;
      note.hidden = false;
    },
  };
  if (masked.length) turn.showMasked(text, masked);
  return turn;
}

function evidenceCard(e) {
  const score = e.riskScore === null || e.riskScore === undefined ? null : el("span", { class: "score", "data-tone": toneOf(e.riskScore), textContent: `${e.riskScore}/100` });
  const findings = (e.findings ?? []).map((f) => el("li", { textContent: f }));
  return el("details", {},
    el("summary", {}, icon(TOOL_ICON[e.tool] ?? "i-book"), el("span", { textContent: e.label }), score, icon("i-chevron", "chev")),
    el("div", { class: "detail" },
      el("p", { class: "found", textContent: e.summary }),
      findings.length ? el("ul", {}, ...findings) : null,
      el("p", { textContent: `${e.source === "live" ? t("live") : t("local")}${e.latencyMs === undefined ? "" : `, ${e.latencyMs} ms`}.` })));
}

function addAnswerTurn() {
  const headline = el("h2", { class: "headline", hidden: true });
  const waiting = el("p", { class: "waiting", role: "status", textContent: t("waiting") });
  const prose = el("div", { class: "prose" });
  const box = el("div", { class: "answer" }, headline, waiting, prose);
  const evidence = el("div", { class: "evidence" });
  const quickBar = el("div", { class: "quick-actions", hidden: true });
  const notes = el("div", { class: "notes" });
  const bar = el("div", { class: "answer-bar", hidden: true });
  thread.append(el("li", { class: "turn-answer" }, box, evidence, quickBar, notes, bar));
  let text = "";
  let frame = 0;
  const paint = () => {
    frame = 0;
    renderMarkdown(prose, text);
  };
  return {
    get text() { return text; },
    setHeadline(h) {
      if (!h) return;
      headline.textContent = h.text;
      headline.hidden = false;
      box.dataset.tone = h.tone;
    },
    addEvidence(e) {
      evidence.append(evidenceCard(e));
    },
    setQuickActions(actions) {
      if (!Array.isArray(actions) || !actions.length) return;
      quickBar.replaceChildren(
        ...actions.map((a) =>
          el("a", {
            class: "quick-action-btn",
            href: a.href,
            textContent: a.label,
            target: "_blank",
            rel: "noopener",
          }),
        ),
      );
      quickBar.hidden = false;
    },
    setProvider() { waiting.textContent = t("writing"); },
    addToken(chunk) {
      waiting.hidden = true;
      text += chunk;
      if (!frame) frame = requestAnimationFrame(paint);
    },
    addNote(message) { notes.append(el("p", { textContent: message })); },
    finish(finalText, by) {
      waiting.remove();
      if (finalText !== undefined) text = finalText;
      cancelAnimationFrame(frame);
      paint();
      if (!text) return;
      const listen = el("button", { type: "button", class: "quiet", textContent: t("listen") });
      listen.addEventListener("click", () => toggleSpeech(`${headline.textContent}. ${text}`, listen));
      const copy = el("button", { type: "button", class: "quiet", textContent: t("copy") });
      copy.addEventListener("click", () => copyText([headline.textContent, text].filter(Boolean).join("\n\n"), copy));
      bar.replaceChildren(listen, copy, by ? el("span", { class: "hint", textContent: `${t("answeredBy")} ${by}` }) : "");
      bar.hidden = false;
      this.listenButton = listen;
    },
    spoken() { return `${headline.textContent}. ${text}`; },
    listenButton: null,
  };
}

function setBusy(busy) {
  $("sendButton").hidden = busy;
  $("stopButton").hidden = !busy;
  thread.setAttribute("aria-busy", String(busy));
}

function showThread(active) {
  $("welcome").hidden = active;
  $("threadTools").hidden = !active;
}

function setSession(id) {
  state.sessionId = id;
  keep("sessionStorage", "assistant-session", id);
}

async function* readEvents(response) {
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += value;
    let cut;
    while ((cut = buffer.indexOf("\n\n")) !== -1) {
      const frame = buffer.slice(0, cut);
      buffer = buffer.slice(cut + 2);
      const event = /^event: (.+)$/m.exec(frame)?.[1];
      const data = /^data: (.+)$/m.exec(frame)?.[1];
      if (event && data) yield { event, data: JSON.parse(data) };
    }
  }
}

function aiPayload() {
  const { provider, model, key } = state.ai;
  return {
    body: { provider, ...(model && provider !== "auto" && provider !== "offline" ? { model } : {}) },
    headers: key && provider !== "auto" && provider !== "offline" ? { "X-AI-Api-Key": key } : {},
  };
}

async function ask(message, { spoken = false } = {}) {
  const text = message.trim();
  if (!text || state.request) return;
  stopSpeech();
  showThread(true);
  const userTurn = addUserTurn(text);
  const answer = addAnswerTurn();
  pinToTop(userTurn.node);
  const abort = new AbortController();
  state.request = abort;
  setBusy(true);

  let finished = false;
  try {
    const ai = aiPayload();
    const response = await fetch(`${API}/chat/stream`, {
      method: "POST",
      headers: { "content-type": "application/json", ...ai.headers },
      body: JSON.stringify({ message: text, mode: state.mode, language: "auto", ...(state.sessionId ? { sessionId: state.sessionId } : {}), ...ai.body }),
      signal: abort.signal,
    });
    if (!response.ok) {
      const error = await response.json().catch(() => null);
      throw new Error(error?.error?.message ?? t("netError"));
    }
    for await (const { event, data } of readEvents(response)) {
      if (event === "session") setSession(data.sessionId);
      else if (event === "guard") {
        userTurn.showMasked(data.maskedText, data.masked);
        if (data.blocked) answer.addNote(`${t("blockedNote")}, ${data.riskScore}/100.`);
      } else if (event === "tool") answer.addEvidence(data.evidence);
      else if (event === "headline") answer.setHeadline(data.headline);
      else if (event === "provider") answer.setProvider();
      else if (event === "token") answer.addToken(data.text);
      else if (event === "note") answer.addNote(data.text);
      else if (event === "error") throw new Error(data.message);
      else if (event === "done") {
        finished = true;
        if (Array.isArray(data.quickActions)) answer.setQuickActions(data.quickActions);
        const label = data.provider === "offline" ? t("offline") : state.providers.find((p) => p.id === data.provider)?.label ?? data.provider;
        answer.finish(data.answer, data.model ? `${label}, ${data.model}` : label);
        if ((spoken || state.autoRead) && answer.listenButton) toggleSpeech(answer.spoken(), answer.listenButton);
      }
    }
    if (!finished) throw new Error(t("netError"));
  } catch (err) {
    answer.finish();
    answer.addNote(abort.signal.aborted ? t("stopped") : err instanceof TypeError ? t("netError") : err.message);
    if (!answer.text && !abort.signal.aborted && !input.value) input.value = text;
  } finally {
    state.request = null;
    setBusy(false);
  }
}

// --- Đọc thành tiếng ----------------------------------------------------------

let speakingButton = null;

function stopSpeech() {
  window.speechSynthesis?.cancel();
  if (speakingButton) speakingButton.textContent = t("listen");
  speakingButton = null;
}

/** Bỏ ký hiệu Markdown, đọc số điện thoại từng chữ số cho người nghe kịp ghi. */
function speakable(text) {
  return text
    .replace(/```[\s\S]*?(?:```|$)/g, ` ${t("codeSpoken")} `)
    .replace(/\b(?:1[89]00|069)(?: \d{3,4}){1,2}\b/g, (n) => `${n.replace(/\D/g, "").split("").join(" ")},`)
    .replace(/[*`#>]/g, "")
    .replace(/\[\.\]/g, state.lang === "en" ? " dot " : " chấm ")
    .replace(/^\s*-\s+/gm, "");
}

function toggleSpeech(text, button) {
  if (!("speechSynthesis" in window)) return toast(t("noSpeech"));
  const wasThis = speakingButton === button;
  stopSpeech();
  if (wasThis) return;
  // Câu trả lời tiếng Anh vẫn đọc giọng Anh dù giao diện đang để tiếng Việt.
  const lang = /[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]/i.test(text) ? "vi-VN" : "en-US";
  const voices = speechSynthesis.getVoices();
  const voice = voices.find((v) => v.lang.replace("_", "-") === lang) ?? voices.find((v) => v.lang.startsWith(lang.slice(0, 2)));
  if (voices.length && !voice) return toast(t("noVoice"));
  // Chrome ngắt câu đọc quá 15 giây, nên chia theo câu.
  const parts = speakable(text).split(/(?<=[.?!:])\s+|\n+/).map((s) => s.trim()).filter(Boolean);
  speakingButton = button;
  button.textContent = t("stopListening");
  parts.forEach((part, i) => {
    const utterance = new SpeechSynthesisUtterance(part);
    utterance.lang = lang;
    if (voice) utterance.voice = voice;
    utterance.rate = state.mode === "scam" ? 0.9 : 1;
    if (i === parts.length - 1) utterance.onend = () => { if (speakingButton === button) stopSpeech(); };
    speechSynthesis.speak(utterance);
  });
}

// --- Nói vào micro --------------------------------------------------------------

const Recognition = window.SpeechRecognition ?? window.webkitSpeechRecognition;
let recognizer = null;

function toggleMic() {
  if (!Recognition) return toast(t("noMic"));
  if (recognizer) {
    recognizer.stop();
    return;
  }
  stopSpeech();
  recognizer = new Recognition();
  recognizer.lang = state.lang === "vi" ? "vi-VN" : "en-US";
  recognizer.interimResults = true;
  const before = input.value ? `${input.value.trimEnd()} ` : "";
  let heard = "";
  recognizer.onresult = (event) => {
    heard = [...event.results].map((r) => r[0].transcript).join(" ").trim();
    input.value = before + heard;
    resizeInput();
  };
  recognizer.onerror = (event) => {
    if (event.error === "not-allowed" || event.error === "service-not-allowed") toast(t("micDenied"));
    else if (event.error === "no-speech") toast(t("micSilent"));
  };
  recognizer.onend = () => {
    recognizer = null;
    $("micButton").classList.remove("listening");
    $("micButton").setAttribute("aria-pressed", "false");
    applyPlaceholder();
    if (heard) submit({ spoken: true });
  };
  $("micButton").classList.add("listening");
  $("micButton").setAttribute("aria-pressed", "true");
  input.placeholder = t("listening");
  recognizer.start();
}

// --- Kết nối AI ---------------------------------------------------------------

const specOf = (id) => state.providers.find((p) => p.id === id);

function aiLabel() {
  const { provider, key } = state.ai;
  if (provider === "offline") return t("offline");
  if (provider === "auto") return state.providers.find((p) => p.serverReady)?.label ?? t("offline");
  const spec = specOf(provider);
  return spec && (key || spec.serverReady || !spec.needsKey) ? spec.label : t("offline");
}

function refreshAiFields() {
  const id = $("providerSelect").value;
  const spec = specOf(id);
  $("aiFields").hidden = !spec;
  $("aiTest").hidden = !spec;
  $("keyClear").hidden = !spec || !spec.needsKey;
  $("aiResult").textContent = "";
  if (!spec) return;
  $("modelList").replaceChildren(...spec.models.map((m) => el("option", { value: m })));
  $("keyField").hidden = !spec.needsKey;
  $("keyHelp").textContent = !spec.needsKey ? t("keyOllama") : `${spec.serverReady ? `${t("keyServer")(spec.label)} ` : ""}${t("keyHelp")(spec.label)}`;
}

function fillProviders() {
  const anyServer = state.providers.some((p) => p.serverReady);
  $("providerSelect").replaceChildren(
    ...(anyServer ? [el("option", { value: "auto", textContent: t("serverAi") })] : []),
    el("option", { value: "offline", textContent: t("offline") }),
    ...state.providers.map((p) => el("option", { value: p.id, textContent: p.label })),
  );
  $("aiStatus").textContent = aiLabel();
}

function openAi() {
  const current = state.ai.provider === "auto" && !state.providers.some((p) => p.serverReady) ? "offline" : state.ai.provider;
  $("providerSelect").value = current;
  $("keyInput").value = state.ai.key;
  refreshAiFields();
  $("modelInput").value = state.ai.model || specOf(current)?.models[0] || "";
  $("aiDialog").showModal();
}

function showAiResult(message, tone = "") {
  $("aiResult").textContent = message;
  $("aiResult").dataset.tone = tone;
}

async function testAi() {
  const id = $("providerSelect").value;
  const spec = specOf(id);
  const key = $("keyInput").value.trim();
  if (spec.needsKey && !key && !spec.serverReady) {
    showAiResult(t("needKey"), "danger");
    $("keyInput").focus();
    return;
  }
  $("aiTest").disabled = true;
  showAiResult(t("testing"));
  try {
    const response = await fetch(`${API}/provider/test`, {
      method: "POST",
      headers: { "content-type": "application/json", ...(key && spec.needsKey ? { "X-AI-Api-Key": key } : {}) },
      body: JSON.stringify({ provider: id, model: $("modelInput").value.trim() || undefined, language: state.lang }),
    });
    const json = await response.json();
    if (!response.ok) showAiResult(json.error?.message ?? t("netError"), "danger");
    else if (json.data.ok) showAiResult(t("testOk")(json.data.model, json.data.latencyMs), "safe");
    else showAiResult(json.data.message, "danger");
  } catch {
    showAiResult(t("netError"), "danger");
  } finally {
    $("aiTest").disabled = false;
  }
}

const SHARED_AI_KEY_STORAGE = "trustshield_session_ai_key";
const SHARED_AI_PROVIDER_STORAGE = "trustshield_session_ai_provider";

function syncSharedSessionAi(provider, key) {
  keep("sessionStorage", SHARED_AI_KEY_STORAGE, key || null);
  keep("sessionStorage", SHARED_AI_PROVIDER_STORAGE, provider && provider !== "offline" && provider !== "auto" ? provider : null);
}

function hydrateSharedSessionAi() {
  const savedKey = keep("sessionStorage", SHARED_AI_KEY_STORAGE) || "";
  const savedProvider = keep("sessionStorage", SHARED_AI_PROVIDER_STORAGE) || "";
  if (savedKey) {
    const inferred =
      savedProvider ||
      (savedKey.startsWith("AIza") ? "gemini" : savedKey.startsWith("gsk_") ? "groq" : savedKey.startsWith("sk-ant-") ? "anthropic" : savedKey.startsWith("sk-") ? "openai" : "gemini");
    if (specOf(inferred)) {
      state.ai = { provider: inferred, model: specOf(inferred)?.models[0] || "", key: savedKey };
    }
  }
}

function saveAi(event) {
  const id = $("providerSelect").value;
  const spec = specOf(id);
  const key = spec?.needsKey ? $("keyInput").value.trim() : "";
  if (spec?.needsKey && !key && !spec.serverReady) {
    event.preventDefault();
    showAiResult(t("needKey"), "danger");
    $("keyInput").focus();
    return;
  }
  state.ai = { provider: id, model: spec ? $("modelInput").value.trim() : "", key };
  syncSharedSessionAi(id, key);
  $("aiStatus").textContent = aiLabel();
}

// --- Ngôn ngữ, chế độ, giao diện -------------------------------------------------

function applyPlaceholder() {
  input.placeholder = t("placeholder")[state.mode];
}

function applyMode() {
  document.body.dataset.mode = state.mode;
  for (const [id, mode] of [["modeScam", "scam"], ["modeSecurity", "security"]]) {
    $(id).setAttribute("aria-checked", String(state.mode === mode));
    $(id).tabIndex = state.mode === mode ? 0 : -1;
  }
  const [title, lead] = t("welcome")[state.mode];
  $("welcomeTitle").textContent = title;
  $("welcomeLead").textContent = lead;
  $("fineprint").textContent = t("fineprint")[state.mode];
  $("suggestions").replaceChildren(
    ...t("prompts")[state.mode].map((prompt, i) => {
      const button = el("button", { type: "button", textContent: prompt });
      button.addEventListener("click", () => ask(prompt));
      return el("li", { class: i === 0 && state.mode === "scam" ? "urgent" : "" }, button);
    }),
  );
  applyPlaceholder();
}

function setMode(mode) {
  if (mode === state.mode) return;
  state.mode = mode;
  keep("sessionStorage", "assistant-mode", mode);
  applyMode();
  if (thread.children.length) {
    if (thread.lastElementChild.classList.contains("turn-mode")) thread.lastElementChild.remove();
    thread.append(el("li", { class: "turn-mode", textContent: t("switched")[mode] }));
    scroller.scrollTop = scroller.scrollHeight;
  }
}

function applyLang() {
  document.documentElement.lang = state.lang;
  document.title = t("brand");
  for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
  for (const node of document.querySelectorAll("[data-i18n-label]")) {
    node.setAttribute("aria-label", t(node.dataset.i18nLabel));
    if (node.tagName === "BUTTON") node.title = t(node.dataset.i18nLabel);
  }
  $("langToggle").textContent = state.lang === "vi" ? "EN" : "VI";
  $("messageLabel").textContent = t("placeholder")[state.mode];
  $("keyReveal").textContent = $("keyInput").type === "password" ? t("show") : t("hide");
  fillProviders();
  applyMode();
}

function applyTheme(dark) {
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $("themeToggle").setAttribute("aria-pressed", String(dark));
}

function resizeInput() {
  input.style.height = "auto";
  input.style.height = `${input.scrollHeight}px`;
}

function submit(options) {
  if (state.request) return;
  const text = input.value;
  if (!text.trim()) {
    input.focus();
    return;
  }
  input.value = "";
  resizeInput();
  void ask(text, options);
}

function resetChat() {
  state.request?.abort();
  stopSpeech();
  setSession(null);
  thread.replaceChildren();
  showThread(false);
  scroller.scrollTop = 0;
  input.focus();
}

async function restore() {
  if (!state.sessionId) return;
  try {
    const response = await fetch(`${API}/sessions/${state.sessionId}`);
    if (!response.ok) throw new Error();
    const { data } = await response.json();
    if (!data.turns.length) return;
    showThread(true);
    let last;
    for (const turn of data.turns) {
      last = addUserTurn(turn.user);
      const answer = addAnswerTurn();
      const risk = Math.max(0, ...turn.evidence.map((e) => e.riskScore ?? 0));
      if (turn.headline) answer.setHeadline({ text: turn.headline, tone: toneOf(/^(?:Làm ngay|Act now)/.test(turn.headline) ? 100 : risk) });
      turn.evidence.forEach((e) => answer.addEvidence(e));
      answer.finish(turn.assistant, turn.provider === "offline" ? t("offline") : specOf(turn.provider)?.label ?? turn.provider);
    }
    pinToTop(last.node);
  } catch {
    setSession(null);
  }
}

// --- Gắn sự kiện -----------------------------------------------------------------

$("composer").addEventListener("submit", (event) => {
  event.preventDefault();
  submit();
});
input.addEventListener("input", resizeInput);
input.addEventListener("keydown", (event) => {
  // Bộ gõ tiếng Việt dùng Enter để chốt chữ, lúc đó chưa được gửi.
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    submit();
  }
});
$("stopButton").addEventListener("click", () => state.request?.abort());
$("micButton").addEventListener("click", toggleMic);

$("modeScam").addEventListener("click", () => setMode("scam"));
$("modeSecurity").addEventListener("click", () => setMode("security"));
for (const id of ["modeScam", "modeSecurity"]) {
  $(id).addEventListener("keydown", (event) => {
    if (!/^Arrow(Left|Right|Up|Down)$/.test(event.key)) return;
    event.preventDefault();
    setMode(state.mode === "scam" ? "security" : "scam");
    $(state.mode === "scam" ? "modeScam" : "modeSecurity").focus();
  });
}
$("langToggle").addEventListener("click", () => {
  state.lang = state.lang === "vi" ? "en" : "vi";
  keep("localStorage", "assistant-lang", state.lang);
  stopSpeech();
  applyLang();
});
$("themeToggle").addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme !== "dark";
  keep("localStorage", "assistant-theme", dark ? "dark" : "light");
  applyTheme(dark);
});
$("readToggle").addEventListener("click", () => {
  state.autoRead = !state.autoRead;
  keep("localStorage", "assistant-read", state.autoRead ? "1" : "0");
  $("readToggle").setAttribute("aria-pressed", String(state.autoRead));
  if (!state.autoRead) stopSpeech();
});

$("newChat").addEventListener("click", resetChat);
$("exportChat").addEventListener("click", async () => {
  try {
    const response = await fetch(`${API}/sessions/${state.sessionId}/export`);
    if (!response.ok) throw new Error();
    const url = URL.createObjectURL(await response.blob());
    const link = el("a", { href: url, download: `bien-ban-tu-van-${state.sessionId.slice(0, 8)}.md` });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  } catch {
    toast(t("exportFail"));
  }
});
$("deleteChat").addEventListener("click", () => {
  $("confirmDialog").returnValue = "";
  $("confirmDialog").showModal();
  $("confirmNo").focus();
});
$("confirmDialog").addEventListener("close", async () => {
  if ($("confirmDialog").returnValue !== $("confirmYes").value) return;
  const id = state.sessionId;
  state.request?.abort();
  try {
    const response = id ? await fetch(`${API}/sessions/${id}`, { method: "DELETE" }) : null;
    if (response && !response.ok && response.status !== 404) throw new Error();
    resetChat();
    toast(t("deleted"));
  } catch {
    toast(t("netError"));
  }
});

$("aiOpen").addEventListener("click", openAi);
$("providerSelect").addEventListener("change", () => {
  $("keyInput").value = "";
  refreshAiFields();
  $("modelInput").value = specOf($("providerSelect").value)?.models[0] ?? "";
});
$("keyReveal").addEventListener("click", () => {
  const hidden = $("keyInput").type === "password";
  $("keyInput").type = hidden ? "text" : "password";
  $("keyReveal").textContent = hidden ? t("hide") : t("show");
  $("keyReveal").setAttribute("aria-pressed", String(hidden));
});
$("keyClear").addEventListener("click", () => {
  $("keyInput").value = "";
  state.ai.key = "";
  syncSharedSessionAi("", "");
  $("aiStatus").textContent = aiLabel();
  showAiResult(t("keyCleared"));
});
$("aiTest").addEventListener("click", testAi);
$("aiForm").addEventListener("submit", saveAi);

window.speechSynthesis?.getVoices();
applyTheme(keep("localStorage", "assistant-theme") === "dark");
$("readToggle").setAttribute("aria-pressed", String(state.autoRead));
applyLang();
fetch(`${API}/providers`)
  .then((r) => (r.ok ? r.json() : { data: [] }))
  .then(({ data }) => {
    state.providers = data;
    hydrateSharedSessionAi();
    fillProviders();
  })
  .catch(() => {})
  .finally(restore);
