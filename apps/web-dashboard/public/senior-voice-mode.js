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
    setPressed("btnToggleSpeaker", voiceState.speakerEnabled);
  }

  function setPressed(id, on) {
    $(id).setAttribute("aria-pressed", String(on));
    $(id).querySelector(".menu-state").textContent = on ? "Bật" : "Tắt";
  }

  function toggleSeniorMode(forceState) {
    voiceState.seniorMode = typeof forceState === "boolean" ? forceState : !voiceState.seniorMode;
    document.documentElement.dataset.senior = String(voiceState.seniorMode);
    setPressed("btnToggleSeniorMode", voiceState.seniorMode);
    $("seniorQuickPanel").classList.toggle("hidden", !voiceState.seniorMode);

    if (voiceState.seniorMode) {
      window.ui.openPersona("CITIZEN_SHIELD");
      window.scrollTo({ top: 0 });
      speakVietnameseAlert(
        "Đã bật chế độ bảo vệ người cao tuổi. Bác chỉ cần bấm 1 trong 3 nút lớn trên màn hình khi nghi ngờ bị lừa đảo!",
        true,
      );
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
          window.ui.isVisible(el)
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
      window.ui.openTool("voice");
      $("btnVoiceSimPolice")?.click();
      speakVietnameseAlert(
        "Cảnh báo khẩn cấp! Công an không bao giờ làm việc qua điện thoại và không yêu cầu chuyển tiền. Bác hãy cúp máy ngay lập tức!",
        true,
      );
    });

    $("btnSeniorVneid")?.addEventListener("click", () => {
      window.ui.openTool("url");
      if ($("urlInput")) $("urlInput").value = "https://vneid-capnhat.example/VNeID_Update.apk";
      $("formUrl")?.requestSubmit();
      speakVietnameseAlert(
        "Nguy hiểm! Tuyệt đối không bấm link lạ và không tải tệp VNeID đuôi chấm A P K. Kẻ gian sẽ chiếm quyền điện thoại để lấy mã OTP!",
        true,
      );
    });

    $("btnSeniorReceipt")?.addEventListener("click", () => {
      window.ui.openTool("xray");
      window.runCanvasElaXraySample?.("PHOTOSHOP_EDITED");
      speakVietnameseAlert(
        "Cảnh báo biên lai chuyển khoản có dấu hiệu chỉnh sửa Photoshop! Bác phải mở ứng dụng ngân hàng kiểm tra tiền đã thực sự vào tài khoản chưa!",
        true,
      );
    });

    updateSpeakerButton();
    setPressed("btnToggleSeniorMode", false);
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
