(() => {
  const $ = (id) => document.getElementById(id);
  // Đọc ngay lúc nạp: sau đó document.currentScript không còn.
  const TIMER_URL = new URL("scan-timer.js", document.currentScript.src);
  let displayStream = null;
  let ticker = null;
  /** Khung gửi đi phân tích, tách khỏi khung xem trước nhỏ trên trang để chữ còn đọc được. */
  const frame = document.createElement("canvas");
  const THUMB_W = 160;
  const THUMB_H = 90;
  const thumb = Object.assign(document.createElement("canvas"), { width: THUMB_W, height: THUMB_H });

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
    ctx.fillText(message || "Chỉ quay màn hình khi bạn bấm ALLOW · Màn hình đổi là quét ngay", w / 2, h / 2 + 16);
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
      ctx.fillText("Bản tin An toàn thông tin & Hướng dẫn Luật 91/2025 (Mô phỏng)", 36, 94);
      ctx.fillStyle = "#4b5563";
      ctx.font = "400 13.5px 'Segoe UI', sans-serif";
      ctx.fillText("Trang đọc tin tức công khai — Không có biểu mẫu thu thập CCCD hay OTP.", 36, 126);
    }

    const frameBase64 = canvas.toDataURL("image/jpeg", 0.72);
    const cvMetrics = computeLocalCanvasCvMetrics(canvas);
    return { frameBase64, cvMetrics };
  }

  /** Chữ trên biểu mẫu cần ít nhất 1280px mới đọc rõ; màn hình lớn hơn Full HD thì giữ 1600px. */
  const targetWidth = (sourceWidth) => Math.min(sourceWidth, sourceWidth > 1920 ? 1600 : 1280);

  function drawFrame(source, width, height) {
    frame.width = targetWidth(width);
    frame.height = Math.round((height * frame.width) / width);
    frame.getContext("2d", { willReadFrequently: true }).drawImage(source, 0, 0, frame.width, frame.height);
    const preview = $("screenCaptureCanvas");
    const ctx = preview.getContext("2d");
    ctx.fillStyle = "#111827";
    ctx.fillRect(0, 0, preview.width, preview.height);
    const scale = Math.min(preview.width / width, preview.height / height);
    ctx.drawImage(source, (preview.width - width * scale) / 2, (preview.height - height * scale) / 2, width * scale, height * scale);
  }

  function snapshotLiveVideoToCanvas() {
    const video = $("liveScreenVideo");
    if (!displayStream || !video || video.readyState < 2 || !video.videoWidth) return null;
    drawFrame(video, video.videoWidth, video.videoHeight);
    return { frameBase64: frame.toDataURL("image/jpeg", 0.82), cvMetrics: computeLocalCanvasCvMetrics(frame) };
  }

  // ------------------------------------------------------------------ Khi nào thì quét
  const CHECK_MS = 500;
  const IDLE_RESCAN_MS = 30_000;
  let scannedThumb = null;
  let scannedAt = 0;
  let scanning = false;
  let quietScans = 0;
  let pauseUntil = 0;

  function readThumb(video) {
    const ctx = thumb.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(video, 0, 0, THUMB_W, THUMB_H);
    const { data } = ctx.getImageData(0, 0, THUMB_W, THUMB_H);
    const gray = new Uint8Array(THUMB_W * THUMB_H);
    for (let i = 0; i < gray.length; i += 1) gray[i] = (data[i * 4] * 77 + data[i * 4 + 1] * 150 + data[i * 4 + 2] * 29) >> 8;
    return gray;
  }
  /** Con trỏ nhấp nháy chỉ đổi đúng một cột, gõ một chữ thì đổi từ hai cột trở lên. */
  function compare(before, now) {
    let cells = 0;
    let left = THUMB_W;
    let right = -1;
    for (let i = 0; i < now.length; i += 1) {
      if (Math.abs(now[i] - before[i]) < 7) continue;
      cells += 1;
      const x = i % THUMB_W;
      if (x < left) left = x;
      if (x > right) right = x;
    }
    return { changed: right - left >= 1, newScene: cells > now.length / 4 };
  }

  async function tick(onFrame) {
    const video = $("liveScreenVideo");
    if (scanning || !displayStream || !video?.videoWidth || video.readyState < 2) return;
    const now = Date.now();
    if (now < pauseUntil) return;
    const current = readThumb(video);
    const diff = scannedThumb ? compare(scannedThumb, current) : { changed: true, newScene: true };
    if (diff.newScene) quietScans = 0;
    // Trang đổi liên tục mà lâu không có gì đáng ngờ, ví dụ đang xem phim, thì giãn ra để đỡ tốn lượt AI.
    const wait = diff.changed ? (quietScans < 4 ? 1_500 : quietScans < 10 ? 4_000 : 8_000) : IDLE_RESCAN_MS;
    if (scannedAt && now - scannedAt < wait) return;
    scanning = true;
    scannedThumb = current;
    scannedAt = now;
    try {
      const result = await onFrame(snapshotLiveVideoToCanvas());
      quietScans = result?.status === "SAFE_VIEW" ? quietScans + 1 : 0;
      if (result?.aiVision?.error?.code === "QUOTA") pauseUntil = Date.now() + 20_000;
    } finally {
      scanning = false;
    }
  }

  /** stayHere: giữ người dùng ở lại trang này để mở cửa sổ nổi trước khi chuyển thẻ. */
  async function startDisplayCapture(onFrame, { stayHere = false, onEnded } = {}) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
      throw new Error("Trình duyệt này không cho trang web quay màn hình.");
    }
    stopDisplayCapture();
    const controller = "CaptureController" in window ? new CaptureController() : null;
    const stream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: 5 }, width: { ideal: 1920 }, height: { ideal: 1080 } },
      audio: false,
      selfBrowserSurface: "exclude",
      surfaceSwitching: "include",
      ...(controller ? { controller } : {}),
    });
    try {
      if (stayHere) controller?.setFocusBehavior("no-focus-change");
    } catch {
      // Quay cả màn hình thì không có thẻ nào để chuyển sang.
    }
    displayStream = stream;
    const video = $("liveScreenVideo");
    video.setAttribute("playsinline", "true");
    video.playsInline = true;
    video.muted = true;
    video.srcObject = stream;
    await video.play();

    // Người dùng bấm "Dừng chia sẻ" của Chrome
    stream.getVideoTracks()[0]?.addEventListener("ended", () => {
      stopDisplayCapture();
      onEnded?.();
    });

    $("screenCaptureStateChip").className = "status-chip safe";
    $("screenCaptureStateChip").textContent = "Đang canh";
    $("screenOverlayBanner").textContent = "Đang canh. Màn hình đổi hoặc bạn gõ chữ là quét ngay";

    scannedThumb = null;
    scannedAt = 0;
    quietScans = 0;
    pauseUntil = 0;
    ticker = new Worker(TIMER_URL);
    ticker.onmessage = () => void tick(onFrame);
    ticker.postMessage({ everyMs: CHECK_MS });
  }

  function stopDisplayCapture() {
    ticker?.terminate();
    ticker = null;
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
          drawFrame(img, img.width, img.height);
          const frameBase64 = frame.toDataURL("image/jpeg", 0.82);
          const cvMetrics = computeLocalCanvasCvMetrics(frame);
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
