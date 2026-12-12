(() => {
  const $ = (id) => document.getElementById(id);
  let camStream = null;
  let drawLoopId = null;

  let livenessStepProgress = 0;

  /**
   * Histogram / Min-Max Contrast Normalization (Cân sáng tự động vùng ROI mặt)
   * Giúp vector 64 chiều ổn định trong phòng tối, đèn vàng hoặc ngược sáng.
   */
  function normalizeFaceRoiHistogram(gray) {
    const n = gray.length;
    if (n === 0) return gray;
    // Xây dựng histogram 64 mức để cắt biên 2% nhiễu sáng/tối (robust percentile stretch)
    const bins = new Uint32Array(64);
    for (let i = 0; i < n; i++) {
      const b = Math.max(0, Math.min(63, Math.floor(gray[i] * 63)));
      bins[b] += 1;
    }
    const lowCut = Math.floor(n * 0.02);
    const highCut = Math.floor(n * 0.98);
    let acc = 0;
    let loBin = 0;
    let hiBin = 63;
    for (let b = 0; b < 64; b++) {
      acc += bins[b];
      if (acc >= lowCut) {
        loBin = b;
        break;
      }
    }
    acc = 0;
    for (let b = 0; b < 64; b++) {
      acc += bins[b];
      if (acc >= highCut) {
        hiBin = b;
        break;
      }
    }
    const lo = loBin / 63;
    const hi = hiBin / 63;
    const span = Math.max(0.08, hi - lo);
    const out = new Float32Array(n);
    for (let i = 0; i < n; i++) {
      const v = (gray[i] - lo) / span;
      out[i] = v < 0 ? 0 : v > 1 ? 1 : v;
    }
    return out;
  }

  /**
   * Pure-JS 64-D Face Feature Extractor (Histogram-Normalized Regional Intensity + Gradient)
   * Extracts strictly numerical 64-D vector from central face oval — ZERO raw face photo uploaded or persisted!
   */
  function extract64dFaceDescriptor(ctx, width, height) {
    // Crop central oval bounding box (center 50% width x 68% height)
    const rx = Math.floor(width * 0.25);
    const ry = Math.floor(height * 0.16);
    const rw = Math.max(32, Math.floor(width * 0.5));
    const rh = Math.max(32, Math.floor(height * 0.68));

    const img = ctx.getImageData(rx, ry, rw, rh).data;
    const rawGray = new Float32Array(rw * rh);
    for (let i = 0, p = 0; i < img.length; i += 4, p++) {
      rawGray[p] = (0.299 * img[i] + 0.587 * img[i + 1] + 0.114 * img[i + 2]) / 255;
    }
    const gray = normalizeFaceRoiHistogram(rawGray);

    // 4x4 grid = 16 facial zones; for each zone compute 4 descriptors -> 64 dimensions:
    // [meanIntensity, stdDevIntensity, horizEdgeGradient, vertEdgeGradient]
    const vec = new Array(64).fill(0);
    const cellW = Math.floor(rw / 4);
    const cellH = Math.floor(rh / 4);

    let idx = 0;
    for (let gy = 0; gy < 4; gy++) {
      for (let gx = 0; gx < 4; gx++) {
        const x0 = gx * cellW;
        const y0 = gy * cellH;
        let sum = 0;
        let sumSq = 0;
        let gxSum = 0;
        let gySum = 0;
        let count = 0;

        for (let y = y0; y < y0 + cellH - 1; y++) {
          for (let x = x0; x < x0 + cellW - 1; x++) {
            const v = gray[y * rw + x];
            const vx = gray[y * rw + (x + 1)];
            const vy = gray[(y + 1) * rw + x];
            sum += v;
            sumSq += v * v;
            gxSum += Math.abs(vx - v);
            gySum += Math.abs(vy - v);
            count += 1;
          }
        }
        const n = Math.max(1, count);
        const mean = sum / n;
        const variance = Math.max(0, sumSq / n - mean * mean);
        vec[idx++] = Number(mean.toFixed(5));
        vec[idx++] = Number(Math.sqrt(variance).toFixed(5));
        vec[idx++] = Number((gxSum / n).toFixed(5));
        vec[idx++] = Number((gySum / n).toFixed(5));
      }
    }

    // L2 normalize
    let normSq = 0;
    for (let i = 0; i < 64; i++) normSq += vec[i] * vec[i];
    const norm = Math.sqrt(normSq) || 1;
    return vec.map((v) => Number((v / norm).toFixed(6)));
  }

  function drawFaceCanvasIdle() {
    const canvas = $("faceCameraCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const w = canvas.width;
    const h = canvas.height;
    ctx.fillStyle = "#18202c";
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = "#8db4e8";
    ctx.lineWidth = 2;
    ctx.setLineDash([6, 5]);
    ctx.beginPath();
    ctx.ellipse(w / 2, h / 2, w * 0.24, h * 0.36, 0, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);

    ctx.fillStyle = "#e5e7eb";
    ctx.font = "500 13px 'Segoe UI', sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("Khung căn khuôn mặt Oval (64 chiều + Liveness)", w / 2, h - 18);
  }

  function renderCameraFrameLoop() {
    const video = $("faceCameraVideo");
    const canvas = $("faceCameraCanvas");
    if (!camStream || !video || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (ctx && video.readyState >= 2) {
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      // Vòng hướng dẫn căn khuôn mặt oval + thanh tiến độ Liveness trực quan
      ctx.strokeStyle = livenessStepProgress > 0 ? "#10b981" : "#34c08e";
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      ctx.ellipse(canvas.width / 2, canvas.height / 2, canvas.width * 0.24, canvas.height * 0.36, 0, 0, Math.PI * 2);
      ctx.stroke();

      if (livenessStepProgress > 0) {
        const barW = canvas.width - 40;
        ctx.fillStyle = "rgba(15, 23, 42, 0.72)";
        ctx.fillRect(20, 12, barW, 10);
        ctx.fillStyle = "#10b981";
        ctx.fillRect(20, 12, Math.round((livenessStepProgress / 3) * barW), 10);
      }
    }
    drawLoopId = requestAnimationFrame(renderCameraFrameLoop);
  }

  async function startCamera() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      throw new Error("Trình duyệt không hỗ trợ Camera (getUserMedia). Bạn có thể dùng mẫu mô phỏng hoặc chuyển sang Xác thực bằng Mã PIN.");
    }
    stopCamera();
    camStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "user", width: { ideal: 320 }, height: { ideal: 240 } },
      audio: false,
    });
    const video = $("faceCameraVideo");
    // Bắt buộc trên iPhone Safari để không bung full-screen làm hỏng khung quét mặt
    video.setAttribute("playsinline", "true");
    video.setAttribute("webkit-playsinline", "true");
    video.playsInline = true;
    video.muted = true;
    video.autoplay = true;
    video.srcObject = camStream;
    await video.play();
    $("faceCameraHint").textContent = "Camera trước đang mở (đã bật cân sáng tự động) — Giữ mặt trong khung oval và chớp mắt nhẹ.";
    renderCameraFrameLoop();
    return true;
  }

  function stopCamera() {
    if (drawLoopId) {
      cancelAnimationFrame(drawLoopId);
      drawLoopId = null;
    }
    if (camStream) {
      camStream.getTracks().forEach((t) => t.stop());
      camStream = null;
    }
    const video = $("faceCameraVideo");
    if (video) video.srcObject = null;
    drawFaceCanvasIdle();
    if ($("faceCameraHint")) {
      $("faceCameraHint").textContent = "Camera đã tắt an toàn — Không lưu bất kỳ ảnh thô nào.";
    }
  }

  async function captureLiveThreeFrames() {
    const video = $("faceCameraVideo");
    const canvas = $("faceCameraCanvas");
    if (!camStream || !video || video.readyState < 2) {
      throw new Error("Camera trước chưa bật. Hãy bấm 'Bật Camera trước', dùng mẫu mô phỏng hoặc chuyển sang xác thực Mã PIN dự phòng.");
    }
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const frames = [];
    livenessStepProgress = 0;
    try {
      for (let i = 0; i < 3; i++) {
        livenessStepProgress = i + 1;
        if ($("faceCameraHint")) {
          $("faceCameraHint").textContent = `Đang quét Liveness (cân sáng tự động) — Khung ${i + 1}/3…`;
        }
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        frames.push(extract64dFaceDescriptor(ctx, canvas.width, canvas.height));
        if (i < 2) await new Promise((r) => setTimeout(r, 260));
      }
      if ($("faceCameraHint")) {
        $("faceCameraHint").textContent = "Hoàn tất 3/3 khung hình Liveness — Đang so khớp vector 64 chiều…";
      }
      return frames;
    } finally {
      setTimeout(() => {
        livenessStepProgress = 0;
      }, 600);
    }
  }

  /**
   * Deterministic realistic synthetic 64-D vectors for judge demos without physical camera.
   * - ownerLive: 3 frames of the same person with subtle natural micro-motion (Liveness PASS, Cosine >= 0.96)
   * - staticPhoto: 3 identical frozen frames (Liveness FAIL -> STATIC_PHOTO_SPOOF)
   * - strangerLive: 3 frames of a different person with natural micro-motion (Cosine < 0.45 -> FACE_MISMATCH)
   */
  function buildSyntheticFaceFrames(mode) {
    const baseOwner = Array.from({ length: 64 }, (_, i) =>
      Number((0.52 + 0.34 * Math.sin(i * 0.41 + 0.7) + 0.14 * Math.cos(i * 0.19)).toFixed(5)),
    );
    const baseStranger = Array.from({ length: 64 }, (_, i) =>
      Number((0.48 + 0.39 * Math.cos(i * 0.73 + 2.1) - 0.18 * Math.sin(i * 0.55)).toFixed(5)),
    );

    const normalize = (arr) => {
      const n = Math.sqrt(arr.reduce((s, v) => s + v * v, 0)) || 1;
      return arr.map((v) => Number((v / n).toFixed(6)));
    };

    if (mode === "staticPhoto") {
      const frozen = normalize(baseOwner);
      return [frozen.slice(), frozen.slice(), frozen.slice()];
    }

    const src = mode === "strangerLive" ? baseStranger : baseOwner;
    return [0, 1, 2].map((step) =>
      normalize(
        src.map((v, idx) => v + (step === 0 ? 0 : (step === 1 ? 0.014 : -0.011) * Math.sin(idx * 1.1 + step))),
      ),
    );
  }

  window.ScreenGuardianFace = {
    startCamera,
    stopCamera,
    isCameraActive: () => Boolean(camStream),
    captureLiveThreeFrames,
    buildSyntheticFaceFrames,
    drawFaceCanvasIdle,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", drawFaceCanvasIdle);
  } else {
    drawFaceCanvasIdle();
  }
})();
