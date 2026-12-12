(() => {
  const $ = (id) => document.getElementById(id);

  const SIMULATED_SCAM_SCRIPT = [
    {
      speaker: "Kẻ mạo danh Công an",
      text: "Alo, tôi là Thượng úy Trần Mạnh Hùng, Phòng Cảnh sát Hình sự Bộ Công An. Anh vui lòng vào phòng kín, tuyệt đối không được nói với ai về cuộc gọi này để giữ bí mật tuyệt đối!",
    },
    {
      speaker: "Kẻ mạo danh Công an",
      text: "CCCD của anh bị đứng tên trong đường dây rửa tiền 18 tỷ đồng. Viện kiểm sát đã phê chuẩn lệnh bắt tạm giam 4 tháng đối với anh.",
    },
    {
      speaker: "Kẻ mạo danh Công an",
      text: "Nếu anh không hợp tác trong vòng 15 phút nữa, toàn bộ tài khoản ngân hàng của anh sẽ bị phong tỏa ngay lập tức!",
    },
    {
      speaker: "Kẻ mạo danh Công an",
      text: "Để chứng minh vô tội, anh bấm vào link https://vneid-capdo2.top/VNeID_Cap2.apk tải tệp .apk cài định danh cấp độ 2 và bật chia sẻ màn hình ngay!",
    },
    {
      speaker: "Kẻ mạo danh Công an",
      text: "Sau đó anh chuyển gấp toàn bộ tiền tiết kiệm vào tài khoản tạm giữ của cơ quan điều tra và đọc mã OTP cho tôi xác nhận!",
    },
  ];

  const STAGE_RULES = [
    {
      stage: 1,
      id: "vrStage1",
      pattern: /(giữ bí mật|không được nói với ai|phòng kín|bí mật tuyệt đối|đừng báo người thân)/i,
    },
    {
      stage: 2,
      id: "vrStage2",
      pattern: /(công an|viện kiểm sát|tòa án|lệnh bắt|bắt tạm giam|rửa tiền|khởi tố)/i,
    },
    {
      stage: 3,
      id: "vrStage3",
      pattern: /(trong vòng \d+ phút|ngay lập tức|chuyển gấp|chuyển ngay|phong tỏa)/i,
    },
    {
      stage: 4,
      id: "vrStage4",
      pattern: /(vneid|\.apk|tệp apk|tài khoản tạm giữ|đọc mã otp|chia sẻ màn hình|chuyển tiền)/i,
    },
  ];

  const radarState = {
    running: false,
    simTimer: null,
    simIdx: 0,
    transcriptAll: "",
    riskScore: 0,
    recognition: null,
    audioCtx: null,
    analyser: null,
    micStream: null,
    rafId: null,
    phase: 0,
  };

  function escapeHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function startWaveform() {
    const canvas = $("voiceWaveformCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");

    const draw = () => {
      const w = canvas.width;
      const h = canvas.height;
      ctx.fillStyle = "#050914";
      ctx.fillRect(0, 0, w, h);

      // Subtle center guide
      ctx.strokeStyle = "rgba(56, 189, 248, 0.16)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, h / 2);
      ctx.lineTo(w, h / 2);
      ctx.stroke();

      const danger = radarState.riskScore >= 60;
      const barCount = 56;
      const barW = Math.floor(w / barCount) - 3;

      if (radarState.analyser) {
        const data = new Uint8Array(radarState.analyser.frequencyBinCount);
        radarState.analyser.getByteFrequencyData(data);
        for (let i = 0; i < barCount; i++) {
          const v = data[i % data.length] / 255;
          const bh = Math.max(4, v * (h - 14));
          ctx.fillStyle = danger ? "#ef4444" : "#06b6d4";
          ctx.fillRect(i * (barW + 3) + 2, (h - bh) / 2, barW, bh);
        }
      } else {
        radarState.phase += radarState.running ? 0.16 : 0.03;
        const amp = radarState.running ? (danger ? 0.92 : 0.6) : 0.08;
        for (let i = 0; i < barCount; i++) {
          const wave =
            Math.abs(Math.sin(radarState.phase + i * 0.28) * Math.cos(radarState.phase * 0.6 - i * 0.12));
          const bh = Math.max(4, wave * amp * (h - 12));
          ctx.fillStyle = danger ? (i % 2 === 0 ? "#ef4444" : "#f59e0b") : "#06b6d4";
          ctx.fillRect(i * (barW + 3) + 2, (h - bh) / 2, barW, bh);
        }
      }

      radarState.rafId = requestAnimationFrame(draw);
    };

    if (!radarState.rafId) draw();
  }

  function updateStages(fullText) {
    let highestStage = 0;
    for (const rule of STAGE_RULES) {
      const hit = rule.pattern.test(fullText);
      const el = $(rule.id);
      if (el) el.classList.toggle("stage-active", hit);
      if (hit) highestStage = Math.max(highestStage, rule.stage);
    }
    return highestStage;
  }

  async function processTranscriptLine(speaker, text) {
    radarState.transcriptAll = `${radarState.transcriptAll} ${text}`.trim();
    const highestStage = updateStages(radarState.transcriptAll);

    const log = $("voiceTranscriptLog");
    if (log) {
      const row = document.createElement("div");
      row.className = "voice-line";
      row.innerHTML = `<span class="mono" style="color:var(--sky)">[${new Date().toLocaleTimeString("vi-VN")}] ${escapeHtml(speaker)}:</span> ${escapeHtml(text)}`;
      log.appendChild(row);
      log.scrollTop = log.scrollHeight;
    }

    try {
      const res = await fetch("/api/scam/analyze-message", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          text: radarState.transcriptAll,
          channel: "VOICE_TRANSCRIPT",
        }),
      });
      const envelope = await res.json();
      if (envelope.success && envelope.data) {
        const d = envelope.data;
        const stageBoost = highestStage * 22;
        radarState.riskScore = Math.min(100, Math.max(d.riskScore, stageBoost));
        $("voiceRiskValue").textContent = `${radarState.riskScore}/100`;
        $("voiceRiskBar").style.width = `${radarState.riskScore}%`;
        $("voiceRiskBar").className = `risk-progress-fill ${radarState.riskScore >= 65 ? "danger" : radarState.riskScore >= 30 ? "warn" : "safe"}`;

        if (radarState.riskScore >= 65 || highestStage >= 3) {
          $("voiceEmergencyAlert").classList.remove("hidden");
        }
      }
    } catch {
      // ignore
    }
  }

  function resetRadar() {
    stopRadar();
    radarState.transcriptAll = "";
    radarState.riskScore = 0;
    radarState.simIdx = 0;
    $("voiceTranscriptLog").innerHTML = "";
    $("voiceRiskValue").textContent = "0/100";
    $("voiceRiskBar").style.width = "0%";
    $("voiceEmergencyAlert").classList.add("hidden");
    STAGE_RULES.forEach((r) => $(r.id)?.classList.remove("stage-active"));
    $("voiceStatusBadge").textContent = "Sẵn sàng nghe quét";
    $("voiceStatusBadge").className = "engine-badge idle";
  }

  function stopRadar() {
    radarState.running = false;
    if (radarState.simTimer) {
      clearInterval(radarState.simTimer);
      radarState.simTimer = null;
    }
    if (radarState.recognition) {
      try {
        radarState.recognition.stop();
      } catch {
        // ignore
      }
      radarState.recognition = null;
    }
    if (radarState.micStream) {
      radarState.micStream.getTracks().forEach((t) => t.stop());
      radarState.micStream = null;
      radarState.analyser = null;
    }
    $("voiceStatusBadge").textContent = "Đã dừng quét";
  }

  function startSimulatedPoliceCall() {
    resetRadar();
    radarState.running = true;
    $("voiceStatusBadge").className = "engine-badge fallback";
    $("voiceStatusBadge").textContent = "🔴 AUTO-STREAM CUỘC GỌI GIẢ CÔNG AN...";

    const runStep = async () => {
      if (radarState.simIdx >= SIMULATED_SCAM_SCRIPT.length) {
        if (radarState.simTimer) {
          clearInterval(radarState.simTimer);
          radarState.simTimer = null;
        }
        $("voiceStatusBadge").textContent = "🚨 PHÁT HIỆN 4/4 GIAI ĐOẠN LỪA ĐẢO!";
        return;
      }
      const line = SIMULATED_SCAM_SCRIPT[radarState.simIdx++];
      await processTranscriptLine(line.speaker, line.text);
    };

    runStep();
    radarState.simTimer = setInterval(runStep, 1750);
  }

  async function startLiveMicrophone() {
    resetRadar();
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) {
      $("voiceStatusBadge").className = "engine-badge fallback";
      $("voiceStatusBadge").textContent = "Trình duyệt chưa hỗ trợ Web Speech — chuyển sang Auto-Stream!";
      startSimulatedPoliceCall();
      return;
    }

    try {
      if (navigator.mediaDevices?.getUserMedia) {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        radarState.micStream = stream;
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) {
          radarState.audioCtx = new AudioCtx();
          const src = radarState.audioCtx.createMediaStreamSource(stream);
          const analyser = radarState.audioCtx.createAnalyser();
          analyser.fftSize = 128;
          src.connect(analyser);
          radarState.analyser = analyser;
        }
      }

      const rec = new SpeechRec();
      rec.lang = "vi-VN";
      rec.continuous = true;
      rec.interimResults = false;
      rec.onresult = (event) => {
        const last = event.results[event.results.length - 1];
        if (last && last[0]?.transcript) {
          processTranscriptLine("Micro trực tiếp (vi-VN)", last[0].transcript);
        }
      };
      rec.onerror = () => {
        $("voiceStatusBadge").textContent = "Không có Micro — Hãy bấm nút Giả lập Cuộc Gọi!";
      };
      rec.start();
      radarState.recognition = rec;
      radarState.running = true;
      $("voiceStatusBadge").className = "engine-badge live";
      $("voiceStatusBadge").textContent = "🎙️ ĐANG NGHE MICRO (vi-VN)...";
    } catch {
      $("voiceStatusBadge").className = "engine-badge fallback";
      $("voiceStatusBadge").textContent = "Micro bị từ chối — Đang tự bật Auto-Stream Demo!";
      startSimulatedPoliceCall();
    }
  }

  function initVoiceRadar() {
    startWaveform();
    $("btnVoiceSimPolice")?.addEventListener("click", startSimulatedPoliceCall);
    $("btnVoiceStartMic")?.addEventListener("click", startLiveMicrophone);
    $("btnVoiceStop")?.addEventListener("click", stopRadar);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initVoiceRadar);
  } else {
    initVoiceRadar();
  }
})();
