(() => {
  const $ = (id) => document.getElementById(id);

  const PITCH_STEPS = [
    {
      step: 1,
      title: "Lệnh ngụy trang, MCP và DLP",
      duration: "0:00 đến 0:50",
      stops: [["deepinspect", "Lệnh ngụy trang"], ["mcp", "Công cụ MCP bị tráo"], ["dlp", "Quét tài liệu"], ["owasp", "Danh mục OWASP"]],
      talkingPoint:
        "Bóc lệnh giấu trong Base64 và ký tự vô hình, bắt công cụ MCP bị tráo nhờ ghim mã SHA-256, quét 16 loại dữ liệu nhạy cảm theo Nghị định 13.",
      action: () => window.runPhase4EnterpriseShowcase?.(),
    },
    {
      step: 2,
      title: "15 đòn red-team",
      duration: "0:50 đến 1:40",
      stops: [["redteam", "Đấu trường"]],
      talkingPoint:
        "Chạy lần lượt 15 đòn: chữ Cyrillic, ký tự ẩn, tài liệu nhiễm độc, mã bẫy, tấn công nhiều lượt, SQL và lệnh shell. In được báo cáo.",
      action: () => $("btnLaunchRedTeam")?.click(),
    },
    {
      step: 3,
      title: "Cuộc gọi giả công an",
      duration: "1:40 đến 2:30",
      stops: [["voice", "Nghe cuộc gọi"], ["deepfake", "Video giả mặt"]],
      talkingPoint:
        "Cuộc gọi mẫu đi qua bốn bước thao túng, tới bước ba màn hình báo cúp máy kèm ba câu thử người thật.",
      action: () => $("btnVoiceSimPolice")?.click(),
    },
    {
      step: 4,
      title: "Biên lai sửa số tiền",
      duration: "2:30 đến 3:20",
      stops: [["xray", "Soi điểm ảnh"], ["dqt", "Bảng nén JPEG"]],
      talkingPoint:
        "Kéo thanh trượt để thấy vùng số tiền bị sửa sáng lên, rồi đối chiếu khuôn biên lai 12 ngân hàng.",
      action: () => window.runCanvasElaXraySample?.("PHOTOSHOP_EDITED"),
    },
    {
      step: 5,
      title: "Mạng lưới tài khoản lừa đảo",
      duration: "3:20 đến 4:10",
      stops: [["graph", "Mạng lưới tội phạm"], ["flow", "Dòng tiền"]],
      talkingPoint:
        "Lần theo ba bước từ tệp VNeID giả sang tài khoản trung gian và ví USDT, rồi cô lập cả nhóm bằng một nút.",
      action: () => $("btnReplayHops")?.click(),
    },
    {
      step: 6,
      title: "Người giám hộ và hồ sơ A05",
      duration: "4:10 đến 5:00",
      stops: [["risk", "Chấm điểm 7 yếu tố"], ["guardian", "Giữ lệnh 30 giây"], ["dossier", "Soạn hồ sơ"]],
      talkingPoint:
        "Chấm điểm bảy yếu tố có giải thích, giữ lệnh 30 giây chờ người thân, khóa khẩn cấp 24 giờ và soạn hồ sơ tố giác.",
      action: () => window.runPhase4GuardianShowcase?.(),
    },
  ];

  let activeStep = 0;

  function goToPitchStep(stepNum) {
    const cfg = PITCH_STEPS.find((s) => s.step === stepNum);
    if (!cfg) return;
    activeStep = stepNum;

    window.ui.openTool(cfg.stops[0][0]);

    renderPitchBar();
    setTimeout(() => {
      cfg.action?.();
      window.scrollTo({ top: 0, behavior: "smooth" });
    }, 180);
  }

  function renderPitchBar() {
    const container = $("pitchTourSteps");
    const note = $("pitchTalkingPoint");
    if (!container) return;

    container.innerHTML = PITCH_STEPS.map(
      (s) => `
        <button type="button" class="pitch-step-btn ${activeStep === s.step ? "active" : ""}" data-pitch-step="${s.step}">
          <strong>${s.title}</strong>
          <span>${s.duration}</span>
        </button>
      `,
    ).join("");

    container.querySelectorAll("[data-pitch-step]").forEach((btn) => {
      btn.addEventListener("click", () => goToPitchStep(Number(btn.dataset.pitchStep)));
    });

    const curr = PITCH_STEPS.find((s) => s.step === activeStep);
    if (note && curr) {
      note.textContent = curr.talkingPoint;
      $("pitchStops").innerHTML = curr.stops
        .map(([tool, label]) => `<button type="button" class="chip" data-open-tool="${tool}">${label}</button>`)
        .join("");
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
