/**
 * TrustShield.ai — Real-Time Dual-Mode Audio Capture, Waveform/16-Band FFT Visualizer,
 * 4-Second PCM WAV Chunk Encoder & Continuous Vietnamese SpeechRecognition (:4011)
 *
 * Hỗ trợ 2 chế độ thu âm thật trên trình duyệt:
 *  - Mode A (EXTERNAL_MIC): navigator.mediaDevices.getUserMedia({ audio: true })
 *  - Mode B (INTERNAL_SYSTEM_AUDIO): navigator.mediaDevices.getDisplayMedia({ video: true, audio: true })
 */
(function () {
  "use strict";

  const CHUNK_INTERVAL_MS = 4000;
  const TIMER_URL = new URL("scan-timer.js", document.currentScript.src);
  const TARGET_SAMPLE_RATE = 16000;

  function downsampleBuffer(floatSamples, inputRate, outputRate) {
    if (!floatSamples || floatSamples.length === 0) return new Float32Array(0);
    if (outputRate >= inputRate) return floatSamples;
    const ratio = inputRate / outputRate;
    const outLen = Math.max(1, Math.floor(floatSamples.length / ratio));
    const result = new Float32Array(outLen);
    for (let i = 0; i < outLen; i++) {
      const start = Math.floor(i * ratio);
      const end = Math.min(floatSamples.length, Math.floor((i + 1) * ratio));
      let sum = 0;
      let count = 0;
      for (let j = start; j < end; j++) {
        sum += floatSamples[j];
        count++;
      }
      result[i] = count > 0 ? sum / count : 0;
    }
    return result;
  }

  function encodeFloat32ToWavBase64(floatSamples, sampleRate) {
    const down = downsampleBuffer(floatSamples, sampleRate, TARGET_SAMPLE_RATE);
    const rate = sampleRate < TARGET_SAMPLE_RATE ? sampleRate : TARGET_SAMPLE_RATE;
    const dataBytes = down.length * 2;
    const buffer = new ArrayBuffer(44 + dataBytes);
    const view = new DataView(buffer);

    function writeAscii(offset, text) {
      for (let i = 0; i < text.length; i++) {
        view.setUint8(offset + i, text.charCodeAt(i));
      }
    }

    writeAscii(0, "RIFF");
    view.setUint32(4, 36 + dataBytes, true);
    writeAscii(8, "WAVE");
    writeAscii(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true); // PCM
    view.setUint16(22, 1, true); // mono
    view.setUint32(24, rate, true);
    view.setUint32(28, rate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeAscii(36, "data");
    view.setUint32(40, dataBytes, true);

    let offset = 44;
    for (let i = 0; i < down.length; i++) {
      const s = Math.max(-1, Math.min(1, down[i]));
      view.setInt16(offset, s < 0 ? s * 0x8000 : s * 0x7fff, true);
      offset += 2;
    }

    const bytes = new Uint8Array(buffer);
    let binary = "";
    const step = 0x4000;
    for (let i = 0; i < bytes.length; i += step) {
      binary += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + step)));
    }
    return btoa(binary);
  }

  function mergeFloatChunks(chunks) {
    let total = 0;
    for (let i = 0; i < chunks.length; i++) total += chunks[i].length;
    const merged = new Float32Array(total);
    let pos = 0;
    for (let i = 0; i < chunks.length; i++) {
      merged.set(chunks[i], pos);
      pos += chunks[i].length;
    }
    return merged;
  }

  class LiveCallAudioController {
    constructor(canvasEl, callbacks) {
      this.canvas = canvasEl;
      this.ctx = canvasEl ? canvasEl.getContext("2d") : null;
      this.callbacks = callbacks || {};
      this.captureMode = "EXTERNAL_MIC";
      this.isRunning = false;

      this.mediaStream = null;
      this.audioCtx = null;
      this.analyser = null;
      this.processorNode = null;
      this.sourceNode = null;
      this.rafId = 0;
      this.chunkTimer = 0;

      this.pcmRing = [];
      this.pendingTranscript = "";
      this.recognition = null;
      this.lastBands = new Array(16).fill(4);

      this.drawIdleSpectrum();
    }

    setCaptureMode(mode) {
      this.captureMode = mode === "INTERNAL_SYSTEM_AUDIO" ? "INTERNAL_SYSTEM_AUDIO" : "EXTERNAL_MIC";
    }

    /** sharedStream: luồng âm thanh của thẻ đang quay sẵn, khi canh cuộc gọi video. */
    async startCapture(sharedStream) {
      if (this.isRunning) return;
      if (!navigator.mediaDevices) {
        throw new Error("Trình duyệt chưa cấp quyền MediaDevices (cần chạy qua HTTPS hoặc localhost). Hãy nhập lời thoại hoặc tải file .wav/.m4a.");
      }

      // Chuẩn iOS Safari / Android Chrome: tạo & resume AudioContext ngay trong sự kiện chạm của người dùng
      const AudioCtxCtor = window.AudioContext || window.webkitAudioContext;
      if (AudioCtxCtor && !this.audioCtx) {
        this.audioCtx = new AudioCtxCtor();
      }
      if (this.audioCtx && this.audioCtx.state === "suspended") {
        try {
          await this.audioCtx.resume();
        } catch {
          // Tiếp tục thử lấy stream micro
        }
      }

      let stream;
      if (sharedStream) {
        stream = sharedStream;
      } else if (this.captureMode === "INTERNAL_SYSTEM_AUDIO") {
        if (typeof navigator.mediaDevices.getDisplayMedia !== "function") {
          this.stopCapture();
          throw new Error("Thiết bị di động không hỗ trợ getDisplayMedia. Vui lòng chuyển sang Chế độ A (Micro loa ngoài) hoặc tải bản ghi âm .wav/.m4a.");
        }
        stream = await navigator.mediaDevices.getDisplayMedia({
          video: true,
          audio: {
            echoCancellation: false,
            noiseSuppression: false,
            autoGainControl: false,
          },
        });
        // Ngắt luồng video ngay để đảm bảo quyền riêng tư — chỉ giữ audio track
        const videoTracks = stream.getVideoTracks();
        for (let i = 0; i < videoTracks.length; i++) {
          videoTracks[i].stop();
          stream.removeTrack(videoTracks[i]);
        }
        if (stream.getAudioTracks().length === 0) {
          throw new Error("Chưa bật 'Chia sẻ âm thanh tab / Share tab audio' trong hộp thoại trình duyệt.");
        }
      } else {
        if (typeof navigator.mediaDevices.getUserMedia !== "function") {
          this.stopCapture();
          throw new Error("Trình duyệt không hỗ trợ getUserMedia. Hãy tải bản ghi âm .wav/.m4a hoặc nhập lời thoại trực tiếp.");
        }
        stream = await navigator.mediaDevices.getUserMedia({
          audio: {
            echoCancellation: true,
            noiseSuppression: false,
            autoGainControl: true,
          },
        });
      }

      this.mediaStream = stream;
      if (!this.audioCtx && AudioCtxCtor) {
        this.audioCtx = new AudioCtxCtor();
      }
      if (this.audioCtx && this.audioCtx.state === "suspended") {
        await this.audioCtx.resume().catch(() => {});
      }
      this.sourceNode = this.audioCtx.createMediaStreamSource(stream);
      this.analyser = this.audioCtx.createAnalyser();
      this.analyser.fftSize = 512;
      this.analyser.smoothingTimeConstant = 0.78;
      this.sourceNode.connect(this.analyser);

      // Thu mẫu PCM thô để đóng gói .WAV mỗi 4 giây
      this.processorNode = this.audioCtx.createScriptProcessor(4096, 1, 1);
      this.pcmRing = [];
      this.processorNode.onaudioprocess = (ev) => {
        if (!this.isRunning) return;
        const input = ev.inputBuffer.getChannelData(0);
        this.pcmRing.push(new Float32Array(input));
      };
      this.sourceNode.connect(this.processorNode);
      this.processorNode.connect(this.audioCtx.destination);

      this.isRunning = true;
      this.pendingTranscript = "";
      this.startSpeechRecognition();
      this.renderLoop();

      // Tự động gửi đoạn âm thanh + lời thoại lên máy chủ mỗi 4 giây
      // Worker để trình duyệt không làm chậm khi người dùng đang ở thẻ cuộc gọi.
      this.chunkTimer = new Worker(TIMER_URL);
      this.chunkTimer.onmessage = () => this.flushChunk();
      this.chunkTimer.postMessage({ everyMs: CHUNK_INTERVAL_MS });

      const audioTrack = stream.getAudioTracks()[0];
      if (audioTrack) {
        audioTrack.onended = () => {
          this.stopCapture();
          if (typeof this.callbacks.onStopped === "function") {
            this.callbacks.onStopped("Luồng âm thanh đã kết thúc.");
          }
        };
      }
    }

    startSpeechRecognition() {
      const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!SpeechRec) return;
      try {
        const rec = new SpeechRec();
        rec.lang = "vi-VN";
        // Thu tiếng trong thẻ thì phải nhận dạng đúng tiếng đó, không phải micro. Chrome cũ bỏ qua tham số này và nghe micro.
        const track = this.captureMode === "INTERNAL_SYSTEM_AUDIO" ? this.mediaStream?.getAudioTracks()[0] : null;
        const listen = () => (track ? rec.start(track) : rec.start());
        rec.continuous = true;
        rec.interimResults = true;
        rec.onresult = (event) => {
          let interim = "";
          for (let i = event.resultIndex; i < event.results.length; i++) {
            const text = event.results[i][0].transcript;
            if (event.results[i].isFinal) {
              this.pendingTranscript = (this.pendingTranscript + " " + text).trim();
            } else {
              interim += text;
            }
          }
          if (typeof this.callbacks.onInterimTranscript === "function") {
            this.callbacks.onInterimTranscript((this.pendingTranscript + " " + interim).trim());
          }
        };
        rec.onerror = () => {
          // Không chặn luồng phân tích DSP khi SpeechRecognition tạm gián đoạn
        };
        rec.onend = () => {
          if (this.isRunning) {
            try {
              listen();
            } catch {
              // ignore restart error
            }
          }
        };
        listen();
        this.recognition = rec;
      } catch {
        this.recognition = null;
      }
    }

    flushChunk() {
      if (!this.isRunning || !this.audioCtx) return;
      const samples = mergeFloatChunks(this.pcmRing);
      this.pcmRing = [];
      const transcriptChunk = this.pendingTranscript.trim();
      this.pendingTranscript = "";

      let pcmBase64 = "";
      if (samples.length >= 256) {
        pcmBase64 = encodeFloat32ToWavBase64(samples, this.audioCtx.sampleRate);
      }

      if (!pcmBase64 && !transcriptChunk) return;
      if (typeof this.callbacks.onChunkReady === "function") {
        this.callbacks.onChunkReady({
          captureMode: this.captureMode,
          transcriptChunk,
          pcmBase64,
          audioMetrics: {
            sampleRate: this.audioCtx.sampleRate,
            spectrumBands: this.lastBands.slice(),
          },
        });
      }
    }

    stopCapture() {
      this.isRunning = false;
      if (this.chunkTimer) {
        this.chunkTimer.terminate();
        this.chunkTimer = 0;
      }
      if (this.rafId) {
        cancelAnimationFrame(this.rafId);
        this.rafId = 0;
      }
      if (this.recognition) {
        try {
          this.recognition.onend = null;
          this.recognition.stop();
        } catch {
          // ignore
        }
        this.recognition = null;
      }
      if (this.processorNode) {
        try {
          this.processorNode.disconnect();
        } catch {
          // ignore
        }
        this.processorNode = null;
      }
      if (this.sourceNode) {
        try {
          this.sourceNode.disconnect();
        } catch {
          // ignore
        }
        this.sourceNode = null;
      }
      if (this.audioCtx) {
        try {
          this.audioCtx.close();
        } catch {
          // ignore
        }
        this.audioCtx = null;
      }
      if (this.mediaStream) {
        const tracks = this.mediaStream.getTracks();
        for (let i = 0; i < tracks.length; i++) tracks[i].stop();
        this.mediaStream = null;
      }
      this.drawIdleSpectrum();
    }

    drawIdleSpectrum(bands) {
      if (!this.ctx || !this.canvas) return;
      const w = this.canvas.width;
      const h = this.canvas.height;
      this.ctx.fillStyle = "#10141c";
      this.ctx.fillRect(0, 0, w, h);

      const bars = Array.isArray(bands) && bands.length === 16 ? bands : new Array(16).fill(6);
      const gap = 6;
      const barW = (w - gap * 17) / 16;
      for (let i = 0; i < 16; i++) {
        const pct = Math.max(4, Math.min(100, Number(bars[i]) || 4));
        const bh = (pct / 100) * (h - 24);
        const x = gap + i * (barW + gap);
        this.ctx.fillStyle = pct >= 70 ? "#ef6b62" : "#60a5fa";
        this.ctx.fillRect(x, h - 12 - bh, barW, bh);
      }

      // Đường cơ sở waveform
      this.ctx.strokeStyle = "rgba(148, 163, 184, 0.35)";
      this.ctx.lineWidth = 1.2;
      this.ctx.beginPath();
      this.ctx.moveTo(0, h / 2);
      this.ctx.lineTo(w, h / 2);
      this.ctx.stroke();
    }

    renderLoop() {
      if (!this.isRunning || !this.analyser || !this.ctx || !this.canvas) return;
      const w = this.canvas.width;
      const h = this.canvas.height;
      const freqData = new Uint8Array(this.analyser.frequencyBinCount);
      const timeData = new Uint8Array(this.analyser.fftSize);
      this.analyser.getByteFrequencyData(freqData);
      this.analyser.getByteTimeDomainData(timeData);

      this.ctx.fillStyle = "#10141c";
      this.ctx.fillRect(0, 0, w, h);

      // 16-Band FFT Spectrum
      const bandSize = Math.max(1, Math.floor(freqData.length / 16));
      const gap = 6;
      const barW = (w - gap * 17) / 16;
      for (let i = 0; i < 16; i++) {
        let sum = 0;
        for (let j = 0; j < bandSize; j++) {
          sum += freqData[i * bandSize + j] || 0;
        }
        const pct = Math.round((sum / (bandSize * 255)) * 100);
        this.lastBands[i] = pct;
        const bh = Math.max(3, (pct / 100) * (h - 20));
        const x = gap + i * (barW + gap);
        this.ctx.fillStyle = i >= 12 ? "#f59e0b" : "#38bdf8";
        this.ctx.fillRect(x, h - 10 - bh, barW, bh);
      }

      // Real-time Waveform overlay
      this.ctx.strokeStyle = "#e2e8f0";
      this.ctx.lineWidth = 1.8;
      this.ctx.beginPath();
      const slice = w / timeData.length;
      for (let i = 0; i < timeData.length; i++) {
        const v = timeData[i] / 128.0;
        const y = (v * h) / 2;
        if (i === 0) this.ctx.moveTo(0, y);
        else this.ctx.lineTo(i * slice, y);
      }
      this.ctx.stroke();

      this.rafId = requestAnimationFrame(() => this.renderLoop());
    }
  }

  function playEmergencySiren() {
    try {
      const AudioCtxCtor = window.AudioContext || window.webkitAudioContext;
      const ctx = new AudioCtxCtor();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(820, ctx.currentTime);
      osc.frequency.linearRampToValueAtTime(1080, ctx.currentTime + 0.18);
      osc.frequency.linearRampToValueAtTime(820, ctx.currentTime + 0.36);
      gain.gain.setValueAtTime(0.14, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.42);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.44);
      setTimeout(() => {
        try {
          ctx.close();
        } catch {
          // ignore
        }
      }, 600);
    } catch {
      // Ignore autoplay restriction
    }
  }

  function speakVietnameseAlert(text) {
    if (!text || typeof window.speechSynthesis === "undefined") return;
    try {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(text);
      utter.lang = "vi-VN";
      utter.rate = 1.02;
      utter.pitch = 1.0;
      window.speechSynthesis.speak(utter);
    } catch {
      // Ignore synthesis errors
    }
  }

  window.TrustShieldLiveCall = {
    LiveCallAudioController,
    playEmergencySiren,
    speakVietnameseAlert,
    supportsDisplayAudio: () =>
      Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === "function"),
  };
})();
