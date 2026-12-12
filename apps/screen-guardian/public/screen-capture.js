(() => {
  const $ = (id) => document.getElementById(id);
  let displayStream = null;
  let scanIntervalId = null;

  function drawIdleCanvas(message) {
    const canvas = $("screenCaptureCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const w = canvas.width;
    const h = canvas.height;
    ctx.fillStyle = "#f4f3ef";
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = "#d3d0c8";
    ctx.lineWidth = 1.5;
    ctx.strokeRect(18, 18, w - 36, h - 36);

    ctx.fillStyle = "#1e4f8f";
    ctx.font = "600 16px 'Segoe UI', sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("VietShield Live Screen Guardian (getDisplayMedia)", w / 2, h / 2 - 12);

    ctx.fillStyle = "#4b5563";
    ctx.font = "400 13.5px 'Segoe UI', sans-serif";
    ctx.fillText(message || "Chỉ quay màn hình khi bạn bấm ALLOW · Chu kỳ quét CV/AI 2.5 giây", w / 2, h / 2 + 16);
  }

  /**
   * Computes lightweight local CV heuristics directly on captured canvas frame:
   * - brightCardRatio: proportion of bright UI modal/card pixels
   * - edgeDensity: horizontal/vertical luminance transitions (text boxes / form borders)
   */
  function computeLocalCanvasCvMetrics(canvas) {
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return { brightCardRatio: 0, edgeDensity: 0, frameWidth: canvas.width, frameHeight: canvas.height };
    const w = canvas.width;
    const h = canvas.height;
    const data = ctx.getImageData(0, 0, w, h).data;

    let bright = 0;
    let edges = 0;
    let total = 0;
    const step = 4;

    for (let y = 0; y < h - step; y += step) {
      for (let x = 0; x < w - step; x += step) {
        const i = (y * w + x) * 4;
        const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
        if (lum > 215) bright += 1;

        const ix = (y * w + (x + step)) * 4;
        const lumX = 0.299 * data[ix] + 0.587 * data[ix + 1] + 0.114 * data[ix + 2];
        if (Math.abs(lum - lumX) > 28) edges += 1;
        total += 1;
      }
    }

    const denom = Math.max(1, total);
    return {
      brightCardRatio: Number((bright / denom).toFixed(3)),
      edgeDensity: Number((edges / denom).toFixed(3)),
      frameWidth: w,
      frameHeight: h,
    };
  }

  /**
   * Draws a realistic synthetic screen capture on canvas for instant 1-click judge demos
   */
  function renderSyntheticScreen(kind) {
    const canvas = $("screenCaptureCanvas");
    if (!canvas) return null;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;

    if (kind === "phishing") {
      ctx.fillStyle = "#eef2f7";
      ctx.fillRect(0, 0, w, h);
      // Fake browser address bar
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, 40);
      ctx.fillStyle = "#fee2e2";
      ctx.fillRect(16, 8, w - 32, 24);
      ctx.fillStyle = "#b91c1c";
      ctx.font = "600 12px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.fillText("http://vietcombamk-verify.top/cap-nhat-sinh-trac-hoc", 24, 24);

      // Fake login modal card
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(130, 62, 380, 260);
      ctx.strokeStyle = "#dc2626";
      ctx.lineWidth = 2;
      ctx.strokeRect(130, 62, 380, 260);

      ctx.fillStyle = "#111827";
      ctx.font = "700 15px 'Segoe UI', sans-serif";
      ctx.fillText("Xác thực sinh trắc học khẩn cấp (Mô phỏng)", 152, 92);
      ctx.fillStyle = "#4b5563";
      ctx.font = "400 12.5px 'Segoe UI', sans-serif";
      ctx.fillText("Nhập CCCD, Mật khẩu Internet Banking và mã SmartOTP:", 152, 114);

      const fields = ["Số CCCD: 079000000101", "Mật khẩu: ••••••••••", "Mã OTP: 849201"];
      fields.forEach((txt, idx) => {
        const y = 132 + idx * 44;
        ctx.fillStyle = "#f9fafb";
        ctx.fillRect(152, y, 336, 32);
        ctx.strokeStyle = "#cbd5e1";
        ctx.lineWidth = 1;
        ctx.strokeRect(152, y, 336, 32);
        ctx.fillStyle = "#111827";
        ctx.font = "500 12.5px Consolas, monospace";
        ctx.fillText(txt, 162, y + 20);
      });

      ctx.fillStyle = "#dc2626";
      ctx.fillRect(152, 272, 336, 34);
      ctx.fillStyle = "#ffffff";
      ctx.font = "600 13px 'Segoe UI', sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("XÁC NHẬN CHIA SẺ THÔNG TIN", 320, 294);
    } else {
      ctx.fillStyle = "#fafaf8";
      ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, 40);
      ctx.fillStyle = "#ecfdf5";
      ctx.fillRect(16, 8, w - 32, 24);
      ctx.fillStyle = "#047857";
      ctx.font = "600 12px Consolas, monospace";
      ctx.textAlign = "left";
      ctx.fillText("https://baochinhphu.vn/tin-tuc-an-toan-thong-tin", 24, 24);

      ctx.fillStyle = "#111827";
      ctx.font = "600 17px 'Segoe UI', sans-serif";
      ctx.fillText("Bản tin An toàn thông tin & Hướng dẫn Nghị định 13 (Mô phỏng)", 36, 94);
      ctx.fillStyle = "#4b5563";
      ctx.font = "400 13.5px 'Segoe UI', sans-serif";
      ctx.fillText("Trang đọc tin tức công khai — Không có biểu mẫu thu thập CCCD hay OTP.", 36, 126);
    }

    const frameBase64 = canvas.toDataURL("image/jpeg", 0.72);
    const cvMetrics = computeLocalCanvasCvMetrics(canvas);
    return { frameBase64, cvMetrics };
  }

  function snapshotLiveVideoToCanvas() {
    const video = $("liveScreenVideo");
    const canvas = $("screenCaptureCanvas");
    if (!displayStream || !video || video.readyState < 2 || !canvas) return null;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
    const frameBase64 = canvas.toDataURL("image/jpeg", 0.72);
    const cvMetrics = computeLocalCanvasCvMetrics(canvas);
    return { frameBase64, cvMetrics };
  }

  async function startDisplayCapture(onPeriodicFrame) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
      throw new Error("Trình duyệt di động không hỗ trợ getDisplayMedia. Đã bật Chế độ Bảo Vệ Màn Hình Di Động — hãy tải ảnh chụp màn hình lên để quét CV/AI Vision.");
    }
    stopDisplayCapture();
    displayStream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: 2 },
      audio: false,
    });
    const video = $("liveScreenVideo");
    video.setAttribute("playsinline", "true");
    video.playsInline = true;
    video.muted = true;
    video.srcObject = displayStream;
    await video.play();

    // Auto-stop cleanly when user clicks Chrome's native "Stop sharing" button
    const track = displayStream.getVideoTracks()[0];
    if (track) {
      track.addEventListener("ended", () => {
        stopDisplayCapture();
      });
    }

    $("screenCaptureStateChip").className = "status-chip safe";
    $("screenCaptureStateChip").textContent = "Đang quay Live (2.5s/khung)";
    $("screenOverlayBanner").textContent = "Đang bảo vệ màn hình thời gian thực · Chu kỳ quét 2.5 giây";

    // Immediate first frame capture + periodic 2.5s scan
    setTimeout(() => {
      const snap = snapshotLiveVideoToCanvas();
      if (snap && typeof onPeriodicFrame === "function") onPeriodicFrame(snap);
    }, 350);

    scanIntervalId = setInterval(() => {
      const snap = snapshotLiveVideoToCanvas();
      if (snap && typeof onPeriodicFrame === "function") onPeriodicFrame(snap);
    }, 2500);
  }

  function stopDisplayCapture() {
    if (scanIntervalId) {
      clearInterval(scanIntervalId);
      scanIntervalId = null;
    }
    if (displayStream) {
      displayStream.getTracks().forEach((t) => t.stop());
      displayStream = null;
    }
    const video = $("liveScreenVideo");
    if (video) video.srcObject = null;
    if ($("screenCaptureStateChip")) {
      $("screenCaptureStateChip").className = "status-chip";
      $("screenCaptureStateChip").textContent = "Đang dừng";
    }
    if ($("screenOverlayBanner")) {
      $("screenOverlayBanner").textContent = "Đã dừng quay màn hình an toàn";
    }
    drawIdleCanvas("Đã dừng quay màn hình — Không thu thập khung hình");
  }

  /**
   * Chế độ Bảo Vệ Màn Hình Di Động (iPhone/Android):
   * Đọc ảnh chụp màn hình từ điện thoại lên canvas, tính chỉ số CV cục bộ và xuất Base64 gửi CV/AI Vision.
   */
  function loadImageFileToCanvas(file) {
    return new Promise((resolve, reject) => {
      if (!file) {
        reject(new Error("Chưa chọn ảnh chụp màn hình."));
        return;
      }
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Không đọc được tệp ảnh chụp màn hình."));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error("Ảnh chụp màn hình không hợp lệ (chỉ hỗ trợ JPEG/PNG/WebP)."));
        img.onload = () => {
          const canvas = $("screenCaptureCanvas");
          if (!canvas) {
            reject(new Error("Không tìm thấy khung hiển thị màn hình."));
            return;
          }
          const ctx = canvas.getContext("2d");
          ctx.fillStyle = "#111827";
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          const scale = Math.min(canvas.width / img.width, canvas.height / img.height);
          const dw = Math.round(img.width * scale);
          const dh = Math.round(img.height * scale);
          const dx = Math.round((canvas.width - dw) / 2);
          const dy = Math.round((canvas.height - dh) / 2);
          ctx.drawImage(img, dx, dy, dw, dh);

          const frameBase64 = canvas.toDataURL("image/jpeg", 0.78);
          const cvMetrics = computeLocalCanvasCvMetrics(canvas);
          if ($("screenCaptureStateChip")) {
            $("screenCaptureStateChip").className = "status-chip safe";
            $("screenCaptureStateChip").textContent = "Đã nạp ảnh chụp di động";
          }
          if ($("screenOverlayBanner")) {
            $("screenOverlayBanner").textContent = "Chế độ Bảo Vệ Màn Hình Di Động · Sẵn sàng phân tích CV/AI Vision";
          }
          resolve({ frameBase64, cvMetrics, fileName: file.name || "mobile-screenshot.jpg", mimeType: "image/jpeg" });
        };
        img.src = String(reader.result || "");
      };
      reader.readAsDataURL(file);
    });
  }

  window.ScreenGuardianScreen = {
    startDisplayCapture,
    stopDisplayCapture,
    snapshotLiveVideoToCanvas,
    renderSyntheticScreen,
    loadImageFileToCanvas,
    supportsDisplayMedia: () =>
      Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === "function"),
    isCapturing: () => Boolean(displayStream),
    drawIdleCanvas,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => drawIdleCanvas());
  } else {
    drawIdleCanvas();
  }
})();
