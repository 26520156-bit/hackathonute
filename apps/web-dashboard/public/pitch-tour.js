(() => {
  const $ = (id) => document.getElementById(id);

  const PITCH_STEPS = [
    {
      step: 1,
      shortcut: "Alt+1",
      title: "1. Anti-Bypass, MCP Rug-Pull & DLP 16 Lớp (NĐ 13)",
      duration: "0:00 – 0:50",
      persona: "ENTERPRISE_SOC",
      subTab: "suite4",
      talkingPoint:
        "Bóc tách Base64/Unicode Tag tàng hình, bắt sống MCP Rug-Pull qua SHA-256 Schema Pinning, quét 16 lớp DLP Nghị định 13 và phủ xanh 10/10 khiên OWASP LLM.",
      action: () => window.runPhase4EnterpriseShowcase?.(),
    },
    {
      step: 2,
      shortcut: "Alt+2",
      title: "2. Đấu trường Live Red-Team 15 Đòn (747 TPS)",
      duration: "0:50 – 1:40",
      persona: "ENTERPRISE_SOC",
      subTab: "redteam",
      talkingPoint:
        "Bắn liên thanh 15 đòn tấn công hiểm hóc nhất (Cyrillic, Zero-width, RAG Poison, Canary, Crescendo 4 lượt, OWASP LLM06 SQLi/SSRF/RCE) + xuất báo cáo kiểm toán PDF.",
      action: () => $("btnLaunchRedTeam")?.click(),
    },
    {
      step: 3,
      shortcut: "Alt+3",
      title: "3. Radar Nghe lén Cuộc gọi Giả Công An",
      duration: "1:40 – 2:30",
      persona: "CITIZEN_SHIELD",
      subTab: "voice",
      talkingPoint:
        "Auto-Stream cuộc gọi giả Công an theo 4 giai đoạn thao túng tâm lý -> bật màn hình báo động đỏ CÚP MÁY NGAY + 3 câu hỏi phá Deepfake.",
      action: () => $("btnVoiceSimPolice")?.click(),
    },
    {
      step: 4,
      shortcut: "Alt+4",
      title: "4. Kính X-Quang ELA Soi Bill Giả Photoshop",
      duration: "2:30 – 3:20",
      persona: "CITIZEN_SHIELD",
      subTab: "receipt",
      talkingPoint:
        "HTML5 Canvas ELA (JPEG 0.85 ×15 Thermal Heatmap) + thanh trượt Trước/Sau làm phát sáng đỏ rực vùng số tiền 50 triệu bị sửa Photoshop + đối chiếu 12 ngân hàng VN.",
      action: () => window.runCanvasElaXraySample?.("PHOTOSHOP_EDITED"),
    },
    {
      step: 5,
      shortcut: "Alt+5",
      title: "5. Đồ thị Mạng lưới Mule Ring 3-Hop",
      duration: "3:20 – 4:10",
      persona: "CITIZEN_SHIELD",
      subTab: "graph",
      talkingPoint:
        "Truy vết sóng lan truyền 1-Hop → 3-Hop từ file VNeID.apk sang tài khoản Mule & ví USDT, sau đó bấm 1 chạm Cô lập toàn bộ cụm Mule.",
      action: () => $("btnReplayHops")?.click(),
    },
    {
      step: 6,
      shortcut: "Alt+6",
      title: "6. XAI 7 Yếu tố, Guardian Escrow 30s & Hồ sơ A05",
      duration: "4:10 – 5:00",
      persona: "CITIZEN_SHIELD",
      subTab: "super",
      talkingPoint:
        "Chấm điểm minh bạch 7 yếu tố (Haversine GPS Impossible Travel > 800 km/h), tạm giữ 30s Cooling-Off, Panic Lock 24H và xuất Hồ sơ Tố giác A05 niêm phong SHA-256.",
      action: () => window.runPhase4GuardianShowcase?.(),
    },
  ];

  let activeStep = 0;

  function goToPitchStep(stepNum) {
    const cfg = PITCH_STEPS.find((s) => s.step === stepNum);
    if (!cfg) return;
    activeStep = stepNum;

    if (cfg.persona === "ENTERPRISE_SOC") {
      $("btnPersonaEnterprise")?.click();
      document.querySelector(`.soc-tab[data-soc-tab="${cfg.subTab}"]`)?.click();
    } else {
      $("btnPersonaCitizen")?.click();
      document.querySelector(`.citizen-tab[data-tab="${cfg.subTab}"]`)?.click();
    }

    renderPitchBar();
    setTimeout(() => {
      cfg.action?.();
      window.scrollTo({ top: 140, behavior: "smooth" });
    }, 180);
  }

  function renderPitchBar() {
    const container = $("pitchTourSteps");
    const note = $("pitchTalkingPoint");
    if (!container) return;

    container.innerHTML = PITCH_STEPS.map(
      (s) => `
        <button type="button" class="pitch-step-btn ${activeStep === s.step ? "active" : ""}" data-pitch-step="${s.step}">
          <span class="mono">${s.shortcut} · ${s.duration}</span>
          <strong>${s.title}</strong>
        </button>
      `,
    ).join("");

    container.querySelectorAll("[data-pitch-step]").forEach((btn) => {
      btn.addEventListener("click", () => goToPitchStep(Number(btn.dataset.pitchStep)));
    });

    const curr = PITCH_STEPS.find((s) => s.step === activeStep);
    if (note && curr) {
      note.textContent = `🎤 Gợi ý thuyết trình (${curr.duration}): ${curr.talkingPoint}`;
    }
  }

  function initPitchTour() {
    const drawer = $("pitchTourPanel");
    $("btnTogglePitchTour")?.addEventListener("click", () => {
      drawer?.classList.toggle("hidden");
      renderPitchBar();
    });
    $("btnClosePitchTour")?.addEventListener("click", () => {
      drawer?.classList.add("hidden");
    });

    // Alt+1 .. Alt+6 keyboard shortcuts for stage presentation
    window.addEventListener("keydown", (e) => {
      if (e.altKey && !e.ctrlKey && !e.metaKey && e.key >= "1" && e.key <= "6") {
        e.preventDefault();
        drawer?.classList.remove("hidden");
        goToPitchStep(Number(e.key));
      }
    });

    renderPitchBar();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initPitchTour);
  } else {
    initPitchTour();
  }
})();
