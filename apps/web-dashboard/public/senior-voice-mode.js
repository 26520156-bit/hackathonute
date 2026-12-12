(() => {
  const $ = (id) => document.getElementById(id);

  const voiceState = {
    seniorMode: false,
    speakerEnabled: true,
    lastSpokenAt: 0,
  };

  const DEFAULT_ALERT_TEXT =
    "Cảnh báo nguy hiểm! Phát hiện dấu hiệu lừa đảo, tuyệt đối không chuyển tiền và cúp máy ngay lập tức!";

  function speakVietnameseAlert(message = DEFAULT_ALERT_TEXT, force = false) {
    if (!voiceState.speakerEnabled && !force) return;
    const now = Date.now();
    if (!force && now - voiceState.lastSpokenAt < 3500) return;
    voiceState.lastSpokenAt = now;

    if (!("speechSynthesis" in window)) return;
    try {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(message);
      utter.lang = "vi-VN";
      utter.rate = 0.96;
      utter.pitch = 1.0;

      const voices = window.speechSynthesis.getVoices();
      const viVoice = voices.find((v) => /vi(-|_)?vn/i.test(v.lang));
      if (viVoice) utter.voice = viVoice;
      window.speechSynthesis.speak(utter);
    } catch {
      // ignore speech synthesis restrictions
    }
  }

  function updateSpeakerButton() {
    const btn = $("btnToggleSpeaker");
    if (!btn) return;
    btn.textContent = voiceState.speakerEnabled ? "🔊 Loa Cảnh báo: BẬT" : "🔇 Loa Cảnh báo: TẮT";
    btn.classList.toggle("active", voiceState.speakerEnabled);
  }

  function toggleSeniorMode(forceState) {
    voiceState.seniorMode = typeof forceState === "boolean" ? forceState : !voiceState.seniorMode;
    document.body.dataset.senior = voiceState.seniorMode ? "true" : "false";

    const btn = $("btnToggleSeniorMode");
    const panel = $("seniorQuickPanel");
    if (btn) {
      btn.classList.toggle("active", voiceState.seniorMode);
      btn.textContent = voiceState.seniorMode
        ? "👴 Chế độ Cao Tuổi: ĐANG BẬT (Chữ to 1.25x)"
        : "👴 Chế độ Cao Tuổi + Giọng Nói Cảnh Báo";
    }
    if (panel) {
      panel.classList.toggle("hidden", !voiceState.seniorMode);
    }

    if (voiceState.seniorMode) {
      speakVietnameseAlert(
        "Đã bật chế độ bảo vệ người cao tuổi. Bác chỉ cần bấm 1 trong 3 nút lớn trên màn hình khi nghi ngờ bị lừa đảo!",
        true,
      );
    }
  }

  function toggleProjectorTheme() {
    const isProjector = document.body.dataset.theme === "projector";
    const next = isProjector ? "dark" : "projector";
    document.body.dataset.theme = next;
    try {
      localStorage.setItem("m4_theme", next);
    } catch {
      // ignore
    }
    const btn = $("btnToggleProjector");
    if (btn) {
      btn.textContent =
        next === "projector" ? "🌙 Dark Cyber SOC" : "☀️ Máy Chiếu Sáng";
    }
  }

  function observeDangerBannersForSpeech() {
    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        const el = m.target;
        if (
          el instanceof HTMLElement &&
          el.classList.contains("big-verdict-banner") &&
          el.classList.contains("danger") &&
          !el.closest(".hidden")
        ) {
          if (voiceState.seniorMode || document.body.dataset.persona === "CITIZEN_SHIELD") {
            speakVietnameseAlert(DEFAULT_ALERT_TEXT, false);
          }
          break;
        }
      }
    });

    document.querySelectorAll(".big-verdict-banner").forEach((banner) => {
      observer.observe(banner, { attributes: true, attributeFilter: ["class"], childList: true });
    });
  }

  function registerPwaServiceWorker() {
    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {
        // ignore if restricted
      });
    }
  }

  function initSeniorAndTheme() {
    // Restore theme if previously toggled
    try {
      const saved = localStorage.getItem("m4_theme");
      if (saved === "projector") {
        document.body.dataset.theme = "projector";
        const btn = $("btnToggleProjector");
        if (btn) btn.textContent = "🌙 Dark Cyber SOC";
      }
    } catch {
      // ignore
    }

    $("btnToggleProjector")?.addEventListener("click", toggleProjectorTheme);
    $("btnToggleSeniorMode")?.addEventListener("click", () => toggleSeniorMode());
    $("btnToggleSpeaker")?.addEventListener("click", () => {
      voiceState.speakerEnabled = !voiceState.speakerEnabled;
      if (!voiceState.speakerEnabled && "speechSynthesis" in window) {
        window.speechSynthesis.cancel();
      }
      updateSpeakerButton();
    });
    $("btnTestVoiceAlert")?.addEventListener("click", () => speakVietnameseAlert(DEFAULT_ALERT_TEXT, true));

    // 3 Giant Senior Quick-Action Buttons
    $("btnSeniorPolice")?.addEventListener("click", () => {
      document.querySelector('.citizen-tab[data-tab="voice"]')?.click();
      $("btnVoiceSimPolice")?.click();
      speakVietnameseAlert(
        "Cảnh báo khẩn cấp! Công an không bao giờ làm việc qua điện thoại và không yêu cầu chuyển tiền. Bác hãy cúp máy ngay lập tức!",
        true,
      );
    });

    $("btnSeniorVneid")?.addEventListener("click", () => {
      document.querySelector('.citizen-tab[data-tab="url"]')?.click();
      if ($("urlInput")) $("urlInput").value = "https://vneid-capnhat.example/VNeID_Update.apk";
      $("formUrl")?.requestSubmit();
      speakVietnameseAlert(
        "Nguy hiểm! Tuyệt đối không bấm link lạ và không tải tệp VNeID đuôi chấm A P K. Kẻ gian sẽ chiếm quyền điện thoại để lấy mã OTP!",
        true,
      );
    });

    $("btnSeniorReceipt")?.addEventListener("click", () => {
      document.querySelector('.citizen-tab[data-tab="receipt"]')?.click();
      window.runCanvasElaXraySample?.("PHOTOSHOP_EDITED");
      speakVietnameseAlert(
        "Cảnh báo biên lai chuyển khoản có dấu hiệu chỉnh sửa Photoshop! Bác phải mở ứng dụng ngân hàng kiểm tra tiền đã thực sự vào tài khoản chưa!",
        true,
      );
    });

    updateSpeakerButton();
    observeDangerBannersForSpeech();
    registerPwaServiceWorker();
    window.speakEmergencyAlert = speakVietnameseAlert;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSeniorAndTheme);
  } else {
    initSeniorAndTheme();
  }
})();
