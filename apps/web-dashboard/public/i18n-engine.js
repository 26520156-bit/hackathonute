(() => {
  const $ = (id) => document.getElementById(id);

  // Dịch phần khung: điều hướng, tên trang, lời dẫn, tên công cụ. Nội dung trong từng công cụ vẫn là tiếng Việt.
  const DICT = {
    vi: {
      "common.skip": "Tới nội dung chính",
      "nav.landing": "Trang giới thiệu",
      "mode.citizen": "Người dân",
      "mode.enterprise": "Doanh nghiệp",
      "status.fallback": "Dịch vụ đang tắt được thay bằng bộ luật tại chỗ, nên kết quả có thể kém chi tiết hơn.",
      "menu.demo": "Công cụ demo",
      "menu.pitch": "Trình diễn 5 phút",
      "menu.warroom": "Màn hình War-Room",
      "menu.bot": "Chat thử với bot Zalo, Telegram",
      "menu.mobile": "Ứng dụng điện thoại",
      "menu.sdk": "Ngân hàng mẫu gắn SDK",
      "menu.senior": "Chế độ người cao tuổi",
      "menu.speaker": "Đọc to cảnh báo",
      "menu.testvoice": "Nghe thử giọng cảnh báo",
      "pitch.default": "Chọn một chặng hoặc bấm Alt 1 đến Alt 6. Lời dẫn gợi ý sẽ hiện ở đây.",
      "nav.c1": "Kiểm tra hàng ngày",
      "page.tin-nhan": "Tin nhắn và link lừa đảo",
      "page.bien-lai": "Ảnh biên lai và mã QR",
      "page.cuoc-goi": "Cuộc gọi và deepfake",
      "nav.c2": "Công cụ nâng cao",
      "page.email-web": "Email và web giả",
      "page.apk-crypto": "Mã độc APK và crypto",
      "page.dojo": "Luyện phản xạ Dojo",
      "nav.c3": "Gia đình và báo cáo",
      "page.giam-ho": "Người giám hộ và XAI",
      "page.do-thi": "Đồ thị và mật mã",
      "page.ho-so": "Tra cứu và hồ sơ A05",
      "nav.e1": "Phòng thủ lõi",
      "page.tuong-lua": "Tường lửa LLM và che PII",
      "page.rag": "Kiểm chứng RAG và ảo giác",
      "page.agent-mcp": "Bảo vệ AI agent và MCP",
      "nav.e2": "Quản trị và dữ liệu",
      "page.du-lieu": "Quét DLP và két AES-256",
      "page.ma-nguon": "Kiểm định code và đa tác tử",
      "page.chinh-sach": "Chính sách động",
      "nav.e3": "Giám sát SOC",
      "page.giam-sat": "Bản đồ và luồng sự kiện",
      "page.red-team": "Đấu trường red-team",
      "page.nhat-ky": "Honeypot và nhật ký",
      "senior.title": "Bác đang gặp chuyện nào?",
      "senior.police": "Có người gọi xưng công an",
      "senior.vneid": "Nhận link lạ, bảo tải VNeID",
      "senior.receipt": "Người lạ gửi ảnh chuyển khoản",
      "common.try": "Thử nhanh",
      "lead.tin-nhan": "Dán tin nhắn đáng ngờ hoặc đường link bạn vừa nhận vào đây, chúng tôi sẽ kiểm tra trong tích tắc.",
      "tool.message": "Tin nhắn",
      "tool.url": "Đường link",
      "tool.nlp": "Chữ viết lách",
      "common.tech": "Chi tiết kỹ thuật",
      "lead.bien-lai": "Có người gửi ảnh chuyển khoản hoặc đưa mã QR? Kiểm tra trước khi giao hàng hay quét mã.",
      "tool.receipt": "Ảnh biên lai",
      "tool.xray": "Soi điểm ảnh",
      "tool.qr": "Mã QR",
      "tool.dqt": "Bảng nén JPEG",
      "lead.cuoc-goi": "Nghe thử một cuộc gọi lừa đảo diễn ra thế nào, hoặc bật micro khi bạn nghi ngờ người đang gọi.",
      "tool.voice": "Nghe cuộc gọi",
      "tool.deepfake": "Video giả mặt",
      "lead.email-web": "Dán email đòi chuyển tiền hoặc mã nguồn trang web lạ để xem nó có đang lấy cắp mật khẩu không.",
      "tool.email": "Email",
      "tool.html": "Mã nguồn trang web",
      "lead.apk-crypto": "Được rủ cài app ngoài cửa hàng hay nạp tiền vào sàn tiền số? Kiểm tra trước khi đồng ý.",
      "tool.apk": "Ứng dụng APK",
      "tool.crypto": "Tiền số",
      "lead.dojo": "Mười tình huống hay gặp ở Việt Nam. Đoán xem đâu là lừa đảo, trả lời xong có giải thích ngay.",
      "lead.giam-ho": "Khi người thân sắp chuyển khoản lớn, lệnh được giữ 30 giây để bạn kịp xem lại cùng họ.",
      "tool.guardian": "Giữ lệnh 30 giây",
      "tool.risk": "Chấm điểm 7 yếu tố",
      "tool.keys": "Nhịp gõ phím",
      "lead.do-thi": "Xem tài khoản lừa đảo nối với nhau ra sao, và cách các ngân hàng cảnh báo nhau mà không lộ khách hàng.",
      "tool.graph": "Mạng lưới tội phạm",
      "tool.flow": "Dòng tiền",
      "tool.merkle": "Cây chứng cứ",
      "tool.bloom": "Đối chiếu ngân hàng",
      "lead.ho-so": "Tra cứu số tài khoản, số điện thoại bị báo cáo và soạn hồ sơ tố giác để nộp cho công an.",
      "tool.lookup": "Tra cứu số lạ",
      "tool.smurf": "Chia nhỏ lệnh",
      "tool.dossier": "Soạn hồ sơ tố giác",
      "lead.tuong-lua": "Kiểm tra câu lệnh trước khi gửi tới mô hình ngôn ngữ: chặn lệnh cài cắm và che dữ liệu cá nhân.",
      "tool.firewall": "Tường lửa",
      "tool.deepinspect": "Lệnh ngụy trang",
      "tool.sast": "Gia cố system prompt",
      "lead.rag": "Đối chiếu câu trả lời của AI với văn bản gốc và phát hiện tài liệu bị sửa lén.",
      "tool.factcheck": "Đối chiếu nguồn",
      "tool.grounding": "Số liệu bịa",
      "tool.ragmerkle": "Tài liệu bị sửa lén",
      "lead.agent-mcp": "Xem trước lệnh mà AI agent sắp chạy, chặn lệnh phá dữ liệu và công cụ bị tráo.",
      "tool.agent": "Lệnh của agent",
      "tool.mcp": "Công cụ MCP bị tráo",
      "lead.du-lieu": "Tìm và che CCCD, số thẻ, mật khẩu trong tài liệu trước khi chia sẻ hoặc gửi lên đám mây.",
      "tool.dlp": "Quét tài liệu",
      "tool.vault": "Két mã hóa",
      "lead.ma-nguon": "Soi mã nguồn do AI viết và chặn lệnh độc lây từ agent này sang agent khác.",
      "tool.code": "Mã nguồn AI viết",
      "tool.swarm": "Nhiều agent",
      "lead.chinh-sach": "Bật tắt các lớp bảo vệ, có hiệu lực ngay, và xem mức phủ theo danh mục OWASP cho LLM.",
      "tool.policy": "Lớp bảo vệ",
      "tool.owasp": "Danh mục OWASP",
      "lead.giam-sat": "Số liệu kiểm duyệt của hệ thống và các cảnh báo vừa ghi nhận.",
      "kpi.total": "Đã kiểm tra",
      "kpi.blocked": "Đã chặn",
      "kpi.pii": "Thông tin cá nhân đã che",
      "kpi.latency": "Độ trễ trung bình",
      "kpi.chain": "Nhật ký chuỗi băm",
      "lead.red-team": "Chạy 15 đòn tấn công mẫu vào hệ thống và xem đòn nào bị chặn, đòn nào lọt.",
      "lead.nhat-ky": "Đưa khóa giả cho kẻ tấn công để ghi lại dấu vết, và kiểm tra nhật ký có bị sửa không.",
      "tool.honeypot": "Bẫy khóa giả",
      "tool.audit": "Nhật ký chuỗi băm",
      "wr.title": "Màn hình War-Room",
      "wr.note": "Hiệu ứng và số đếm là mô phỏng để trình diễn. Riêng luồng sự kiện là thật.",
      "wr.salvo": "Mô phỏng một đợt tấn công",
      "wr.close": "Đóng",
      "wr.tps": "Công suất đo bằng benchmark",
      "wr.latency": "Độ trễ 60 giây gần nhất",
      "wr.donut": "Loại tấn công",
      "wr.feed": "Sự kiện thật từ hai dịch vụ",
      "bot.title": "Chat thử với bot",
    },
    en: {
      "common.skip": "Skip to content",
      "nav.landing": "Overview",
      "mode.citizen": "Citizens",
      "mode.enterprise": "Business",
      "status.fallback": "Services that are down are replaced by local rules, so answers may be less detailed.",
      "menu.demo": "Demo tools",
      "menu.pitch": "5-minute tour",
      "menu.warroom": "War room screen",
      "menu.bot": "Try the Zalo, Telegram bot",
      "menu.mobile": "Mobile app",
      "menu.sdk": "Sample bank with SDK",
      "menu.senior": "Senior mode",
      "menu.speaker": "Read warnings aloud",
      "menu.testvoice": "Hear the warning voice",
      "pitch.default": "Pick a stop or press Alt 1 to Alt 6. Suggested talking points appear here.",
      "nav.c1": "Everyday checks",
      "page.tin-nhan": "Scam messages and links",
      "page.bien-lai": "Receipts and QR codes",
      "page.cuoc-goi": "Calls and deepfakes",
      "nav.c2": "Advanced tools",
      "page.email-web": "Fake email and websites",
      "page.apk-crypto": "Malicious APK and crypto",
      "page.dojo": "Dojo practice",
      "nav.c3": "Family and reporting",
      "page.giam-ho": "Guardian and XAI",
      "page.do-thi": "Graphs and cryptography",
      "page.ho-so": "Lookup and A05 report",
      "nav.e1": "Core defense",
      "page.tuong-lua": "LLM firewall and PII masking",
      "page.rag": "RAG checks and hallucination",
      "page.agent-mcp": "AI agent and MCP protection",
      "nav.e2": "Governance and data",
      "page.du-lieu": "DLP scan and AES-256 vault",
      "page.ma-nguon": "Code review and multi-agent",
      "page.chinh-sach": "Live policies",
      "nav.e3": "SOC monitoring",
      "page.giam-sat": "Map and event stream",
      "page.red-team": "Red-team arena",
      "page.nhat-ky": "Honeypot and audit log",
      "senior.title": "What is happening?",
      "senior.police": "Someone called, claiming to be police",
      "senior.vneid": "A strange link says to install VNeID",
      "senior.receipt": "A stranger sent a transfer receipt",
      "common.try": "Try",
      "lead.tin-nhan": "Paste a suspicious message or the link you just received. We check it in a moment.",
      "tool.message": "Message",
      "tool.url": "Link",
      "tool.nlp": "Disguised text",
      "common.tech": "Technical details",
      "lead.bien-lai": "Someone sent a transfer receipt or a QR code? Check before you ship or scan.",
      "tool.receipt": "Receipt photo",
      "tool.xray": "Pixel inspection",
      "tool.qr": "QR code",
      "tool.dqt": "JPEG table",
      "lead.cuoc-goi": "Hear how a scam call unfolds, or turn on the microphone when you doubt the caller.",
      "tool.voice": "Listen to a call",
      "tool.deepfake": "Fake face video",
      "lead.email-web": "Paste an email asking for money, or the source of a strange page, to see if it steals passwords.",
      "tool.email": "Email",
      "tool.html": "Page source",
      "lead.apk-crypto": "Asked to install an app outside the store or fund a crypto exchange? Check before you agree.",
      "tool.apk": "APK file",
      "tool.crypto": "Crypto",
      "lead.dojo": "Ten common situations in Vietnam. Guess which ones are scams and read why right after.",
      "lead.giam-ho": "When a relative is about to send a large sum, the transfer waits 30 seconds so you can look at it together.",
      "tool.guardian": "Hold for 30 seconds",
      "tool.risk": "7-factor score",
      "tool.keys": "Typing rhythm",
      "lead.do-thi": "See how scam accounts connect, and how banks warn each other without exposing customers.",
      "tool.graph": "Crime network",
      "tool.flow": "Money flow",
      "tool.merkle": "Evidence tree",
      "tool.bloom": "Bank cross-check",
      "lead.ho-so": "Look up reported accounts and phone numbers, and draft a report to bring to the police.",
      "tool.lookup": "Look up a number",
      "tool.smurf": "Split transfers",
      "tool.dossier": "Draft a report",
      "lead.tuong-lua": "Check a prompt before it reaches the language model: block injected commands and mask personal data.",
      "tool.firewall": "Firewall",
      "tool.deepinspect": "Disguised commands",
      "tool.sast": "Harden a system prompt",
      "lead.rag": "Compare AI answers with the source text and catch documents that were changed.",
      "tool.factcheck": "Check sources",
      "tool.grounding": "Invented figures",
      "tool.ragmerkle": "Altered documents",
      "lead.agent-mcp": "Review the command an AI agent is about to run. Block destructive ones and swapped tools.",
      "tool.agent": "Agent commands",
      "tool.mcp": "Swapped MCP tools",
      "lead.du-lieu": "Find and mask ID numbers, cards and passwords before a document is shared or sent to the cloud.",
      "tool.dlp": "Scan a document",
      "tool.vault": "Encrypted vault",
      "lead.ma-nguon": "Inspect AI-written code and stop malicious instructions spreading between agents.",
      "tool.code": "AI-written code",
      "tool.swarm": "Multiple agents",
      "lead.chinh-sach": "Turn protection layers on or off with immediate effect, and see coverage of the OWASP list for LLMs.",
      "tool.policy": "Protection layers",
      "tool.owasp": "OWASP list",
      "lead.giam-sat": "Inspection figures and the latest alerts from the system.",
      "kpi.total": "Inspected",
      "kpi.blocked": "Blocked",
      "kpi.pii": "Personal data masked",
      "kpi.latency": "Average latency",
      "kpi.chain": "Hash-chained log",
      "lead.red-team": "Fire 15 sample attacks at the system and see which are blocked and which get through.",
      "lead.nhat-ky": "Hand attackers a fake key to trace them, and check whether the log was altered.",
      "tool.honeypot": "Fake key trap",
      "tool.audit": "Hash-chained log",
      "wr.title": "War room screen",
      "wr.note": "Effects and counters are simulated for the demo. Only the event stream is real.",
      "wr.salvo": "Simulate an attack wave",
      "wr.close": "Close",
      "wr.tps": "Throughput measured by benchmark",
      "wr.latency": "Latency, last 60 seconds",
      "wr.donut": "Attack types",
      "wr.feed": "Real events from both services",
      "bot.title": "Try the bot",
    },
  };

  let currentLang = "vi";

  function applyLanguage(lang) {
    currentLang = lang === "en" ? "en" : "vi";
    document.documentElement.lang = currentLang;
    document.body.dataset.lang = currentLang;

    const table = DICT[currentLang];
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      // Lời dẫn trình diễn đã đổi theo chặng thì không ghi đè.
      if (key === "pitch.default" && document.querySelector(".pitch-step-btn.active")) return;
      if (key && table[key]) {
        el.textContent = table[key];
      }
    });

    $("btnToggleLang").textContent = currentLang === "vi" ? "EN" : "VI";
    $("btnToggleLang").setAttribute("aria-label", currentLang === "vi" ? "Switch to English" : "Chuyển sang tiếng Việt");

    try {
      localStorage.setItem("m4_lang", currentLang);
    } catch {
      // ignore
    }
  }

  function initI18n() {
    try {
      const saved = localStorage.getItem("m4_lang");
      if (saved === "en" || saved === "vi") currentLang = saved;
    } catch {
      // ignore
    }

    $("btnToggleLang").addEventListener("click", () => {
      applyLanguage(currentLang === "vi" ? "en" : "vi");
    });

    applyLanguage(currentLang);
    window.setPortalLanguage = applyLanguage;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initI18n);
  } else {
    initI18n();
  }
})();
