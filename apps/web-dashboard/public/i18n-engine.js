(() => {
  const $ = (id) => document.getElementById(id);

  const DICT = {
    vi: {
      "brand.sub": "Cổng An Ninh Mạng Hợp Nhất · M4 Gateway (:3000)",
      "mode.enterprise.title": "DOANH NGHIỆP",
      "mode.enterprise.sub": "Enterprise SOC",
      "mode.citizen.title": "NGƯỜI DÂN",
      "mode.citizen.sub": "Lá Chắn Chống Lừa Đảo",
      "nav.warroom": "🛡️ War-Room HUD (Alt+W)",
      "nav.pitch": "🎬 Pitch Tour (Alt+1..6)",
      "nav.mobile": "📱 Mobile Super-App",
      "nav.sdk": "🏦 Demo Bank SDK",
      "demo.title": "Kịch bản Demo 1-Click cho Ban Giám Khảo",
      "demo.hint": "— Bấm 1 chạm để tự động nạp ca tấn công & phân tích ngay",
      "kpi.total": "Tổng lượt kiểm duyệt",
      "kpi.blocked": "Mối đe dọa đã chặn",
      "kpi.pii": "PII đã cứu (NĐ 13)",
      "kpi.latency": "Độ trễ Avg / P95",
      "kpi.chain": "Chuỗi băm SHA-256",
      "soc.tab.core": "🛡️ LLM Firewall, RAG & Audit",
      "soc.tab.suite4": "🏛️ Anti-Bypass, MCP, DLP 16 & OWASP 10/10",
      "soc.tab.honeypot": "🍯 AI Honeypot (MITRE ATLAS) & Merkle RAG",
      "soc.tab.nextgen": "🧬 Swarm Worm · Code SAST · AES-256 PII Vault",
      "soc.tab.agent": "🤖 AI Agent Tool-Call Firewall (OWASP LLM06)",
      "soc.tab.policy": "⚙️ Dynamic Policy Toggle",
      "soc.tab.redteam": "⚔️ Red-Team Battle Arena (15 Đòn)",
      "citizen.hero.title": "Kiểm tra lừa đảo tức thì — Dễ hiểu cho mọi lứa tuổi",
      "citizen.hero.sub": "Dán tin nhắn nghi vấn, đường link lạ, ảnh biên lai chuyển khoản hoặc mã VietQR để AI cảnh báo ngay trong tích tắc.",
      "wr.title": "PHÒNG TÁC CHIẾN AN NINH MẠNG 60FPS — EXECUTIVE WAR-ROOM HUD",
      "wr.salvo": "⚡ Bắn Đợt Tấn Công Mô Phỏng",
      "wr.close": "✕ Thoát War-Room (ESC)",
      "wr.latency": "ĐỘ TRỄ CUỘN 60 GIÂY (ROLLING LATENCY)",
      "wr.donut": "PHÂN BỔ LOẠI TẤN CÔNG (DONUT)",
      "wr.tps": "CÔNG SUẤT TỔNG HỢP (COMBINED TPS)",
      "wr.feed": "LUỒNG SỰ KIỆN SSE TRỰC TIẾP (:4001 & :4002)",
      "pitch.default": "🎤 Bấm chọn 1 trong 6 chặng (hoặc nhấn phím tắt Alt+1 đến Alt+6) để trình diễn liền mạch trong 5 phút trước Ban Giám Khảo!",
    },
    en: {
      "brand.sub": "Unified Cybersecurity Portal · M4 Gateway (:3000)",
      "mode.enterprise.title": "ENTERPRISE",
      "mode.enterprise.sub": "AI Defense SOC",
      "mode.citizen.title": "CITIZEN",
      "mode.citizen.sub": "Anti-Scam Shield",
      "nav.warroom": "🛡️ War-Room HUD (Alt+W)",
      "nav.pitch": "🎬 5-Min Pitch Tour (Alt+1..6)",
      "nav.mobile": "📱 Mobile Super-App",
      "nav.sdk": "🏦 Demo Bank SDK",
      "demo.title": "1-Click Judge Live Demo Scenarios",
      "demo.hint": "— Click once to auto-load attack vector & execute live defense",
      "kpi.total": "Total Inspections",
      "kpi.blocked": "Threats Blocked",
      "kpi.pii": "PII Protected (Decree 13)",
      "kpi.latency": "Avg / P95 Latency",
      "kpi.chain": "SHA-256 Audit Chain",
      "soc.tab.core": "🛡️ LLM Firewall, RAG & Audit",
      "soc.tab.suite4": "🏛️ Anti-Bypass, MCP, 16-Class DLP & OWASP 10/10",
      "soc.tab.honeypot": "🍯 AI Honeypot (MITRE ATLAS) & Merkle RAG",
      "soc.tab.nextgen": "🧬 Swarm Worm · Code SAST · AES-256 PII Vault",
      "soc.tab.agent": "🤖 AI Agent Tool-Call Firewall (OWASP LLM06)",
      "soc.tab.policy": "⚙️ Dynamic Policy Toggle",
      "soc.tab.redteam": "⚔️ Live Red-Team Arena (15 Strikes)",
      "citizen.hero.title": "Instant Anti-Scam Protection — Accessible for All Ages",
      "citizen.hero.sub": "Paste suspicious messages, phishing URLs, bank receipts, or VietQR payloads for real-time AI defense.",
      "wr.title": "60FPS CYBER DEFENSE OPERATIONS — EXECUTIVE WAR-ROOM HUD",
      "wr.salvo": "⚡ Launch Simulated Attack Salvo",
      "wr.close": "✕ Exit War-Room (ESC)",
      "wr.latency": "60-SECOND ROLLING LATENCY (MS)",
      "wr.donut": "ATTACK VECTOR DISTRIBUTION (DONUT)",
      "wr.tps": "COMBINED ENGINE THROUGHPUT (TPS)",
      "wr.feed": "LIVE SSE TELEMETRY FEED (:4001 & :4002)",
      "pitch.default": "🎤 Click any of the 6 pitch checkpoints (or press Alt+1..Alt+6) to deliver a seamless 5-minute executive demo!",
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
      if (key && table[key]) {
        el.textContent = table[key];
      }
    });

    const btn = $("btnToggleLang");
    if (btn) {
      btn.textContent = currentLang === "vi" ? "🇻🇳 VI | EN" : "🇬🇧 EN | VI";
    }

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

    $("btnToggleLang")?.addEventListener("click", () => {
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
