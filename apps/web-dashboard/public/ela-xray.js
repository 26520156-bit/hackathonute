(() => {
  const $ = (id) => document.getElementById(id);

  function thermalColor(v) {
    // v in [0, 255] -> Dark Indigo -> Blue -> Cyan -> Yellow -> Red -> White
    const x = Math.max(0, Math.min(255, v));
    if (x < 45) return [8, 14, Math.round(40 + (x / 45) * 140)];
    if (x < 105) {
      const t = (x - 45) / 60;
      return [Math.round(8 + t * 20), Math.round(14 + t * 200), Math.round(180 + t * 65)];
    }
    if (x < 165) {
      const t = (x - 105) / 60;
      return [Math.round(28 + t * 227), Math.round(214 + t * 30), Math.round(245 - t * 220)];
    }
    if (x < 220) {
      const t = (x - 165) / 55;
      return [255, Math.round(244 - t * 204), Math.round(25 - t * 20)];
    }
    const t = (x - 220) / 35;
    return [255, Math.round(40 + t * 215), Math.round(5 + t * 250)];
  }

  function loadImage(src) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = reject;
      img.src = src;
    });
  }

  function drawBaseVcbReceipt(ctx, w, h, opts) {
    // Rich realistic Vietcombank Digibank transfer receipt layout
    ctx.fillStyle = "#f4f7f5";
    ctx.fillRect(0, 0, w, h);

    // Header green gradient
    const grad = ctx.createLinearGradient(0, 0, w, 108);
    grad.addColorStop(0, "#005a34");
    grad.addColorStop(1, "#0b8a4b");
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, w, 108);

    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 20px Inter, sans-serif";
    ctx.fillText("Vietcombank Digibank", 24, 42);
    ctx.font = "13px Inter, sans-serif";
    ctx.fillStyle = "rgba(255,255,255,0.88)";
    ctx.fillText("CHUYỂN KHOẢN THÀNH CÔNG · NAPAS 247", 24, 68);

    // Green checkmark badge
    ctx.fillStyle = "#22c55e";
    ctx.beginPath();
    ctx.arc(w - 46, 52, 20, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "#ffffff";
    ctx.lineWidth = 3.5;
    ctx.beginPath();
    ctx.moveTo(w - 55, 52);
    ctx.lineTo(w - 48, 59);
    ctx.lineTo(w - 36, 45);
    ctx.stroke();

    // Card surface
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(20, 126, w - 40, h - 148);
    ctx.strokeStyle = "#d1fae5";
    ctx.lineWidth = 1.5;
    ctx.strokeRect(20, 126, w - 40, h - 148);

    // Amount box
    ctx.fillStyle = "#64748b";
    ctx.font = "12px Inter, sans-serif";
    ctx.fillText("SỐ TIỀN GIAO DỊCH", 38, 158);
    ctx.fillStyle = "#00693e";
    ctx.font = "bold 32px Inter, sans-serif";
    ctx.fillText(opts.amountText, 38, 196);

    ctx.fillStyle = "#475569";
    ctx.font = "12px JetBrains Mono, monospace";
    ctx.fillText(opts.timeText, 38, 220);

    // Divider
    ctx.strokeStyle = "#e2e8f0";
    ctx.beginPath();
    ctx.moveTo(36, 238);
    ctx.lineTo(w - 36, 238);
    ctx.stroke();

    const rows = [
      ["Người thụ hưởng", opts.recipient],
      ["Tài khoản đích", opts.account],
      ["Ngân hàng nhận", opts.bank],
      ["Mã giao dịch", opts.txRef],
      ["Nội dung", opts.note],
    ];

    let y = 268;
    for (const [label, val] of rows) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px Inter, sans-serif";
      ctx.fillText(label, 38, y);
      ctx.fillStyle = "#0f172a";
      ctx.font = "bold 14px Inter, sans-serif";
      ctx.fillText(val, 38, y + 20);
      y += 46;
    }
  }

  /**
   * Generates 3 physically accurate receipt samples directly on HTML5 Canvas:
   * - VALID_VCB: single clean JPEG compression pass -> uniform low ELA
   * - PHOTOSHOP_EDITED: base compressed at Q=0.60, then sharp pasted patch over Amount & Recipient -> high local ELA glow!
   * - ZALO_EXIF_STRIPPED: edited patch + simulated Zalo 2nd compression pass -> double quantization hotspots
   */
  /** Canvas không ghi EXIF, còn ảnh thật từ máy thì có: chèn một khối APP1 rỗng ngay sau mã mở đầu JPEG. */
  function withExif(dataUrl) {
    const [head, data] = dataUrl.split(",");
    const jpeg = atob(data);
    const app1 = "\xFF\xE1\x00\x16Exif\0\0II*\0\x08\0\0\0\0\0\0\0\0\0";
    return `${head},${btoa(jpeg.slice(0, 2) + app1 + jpeg.slice(2))}`;
  }

  async function generateSyntheticReceipt(kind) {
    const w = 440;
    const h = 720; // tỉ lệ màn hình điện thoại, dịch vụ coi ảnh dưới 1.6 là bất thường
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");

    if (kind === "VALID_VCB") {
      drawBaseVcbReceipt(ctx, w, h, {
        amountText: "2,500,000 VND",
        timeText: "12/12/2026 10:15:42 · FT2634608912",
        recipient: "NGUYEN THI MINH ANH",
        account: "1012 3456 78",
        bank: "Vietcombank (VCB)",
        txRef: "FT2634608912",
        note: "Thanh toan don hang #DH2026",
      });
      // Uniform single JPEG 0.85 pass
      return {
        dataUrl: withExif(canvas.toDataURL("image/jpeg", 0.85)),
        fileName: "vcb_authentic_2tr5.jpg",
        claimedAmountVnd: 2500000,
        noteText: "Biên lai giao dịch hợp lệ chuẩn VCB",
        scenarioHint: "VALID_VCB",
      };
    }

    // Start from authentic base screenshot compressed at low quality (saved image)
    drawBaseVcbReceipt(ctx, w, h, {
      amountText: "50,000 VND",
      timeText: "12/12/2026 09:41:10 · FT2634601104",
      recipient: "TRAN VAN BINH",
      account: "1903 8889 9900 11",
      bank: "Techcombank (TCB)",
      txRef: "FT2634601104",
      note: "Chuyen khoan thanh toan",
    });

    const compressedBase = await loadImage(canvas.toDataURL("image/jpeg", 0.55));
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(compressedBase, 0, 0);

    // FORGERY STEP: Paint crisp un-compressed patch over Amount & Recipient (real Photoshop splicing!)
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(34, 164, 355, 42);
    ctx.fillStyle = "#00693e";
    ctx.font = "bold 33px Arial, sans-serif";
    ctx.fillText(kind === "PHOTOSHOP_EDITED" ? "50,000,000 VND" : "25,000,000 VND", 38, 196);

    // Also splice transaction ref / recipient
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(34, 272, 340, 26);
    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 14.5px Arial, sans-serif";
    ctx.fillText(kind === "PHOTOSHOP_EDITED" ? "LE HOANG NAM (DA CHUYEN)" : "SHOP DIEN THOAI ABC", 38, 289);

    if (kind === "ZALO_EXIF_STRIPPED") {
      // Simulate Zalo stripping EXIF & re-encoding once at 0.72, then subtle edge sharpening
      const zaloPass = await loadImage(canvas.toDataURL("image/jpeg", 0.72));
      ctx.clearRect(0, 0, w, h);
      ctx.drawImage(zaloPass, 0, 0);
      ctx.fillStyle = "#00693e";
      ctx.font = "bold 33px Arial, sans-serif";
      ctx.fillText("25,000,000 VND", 38, 196);
      return {
        dataUrl: canvas.toDataURL("image/png"),
        fileName: "zalo_stripped_bill_25tr.jpg",
        claimedAmountVnd: 25000000,
        noteText: "Ảnh gửi qua Zalo xóa EXIF, đối tượng giục chuyển hàng gấp",
        scenarioHint: "ZALO_EXIF_STRIPPED",
      };
    }

    return {
      dataUrl: canvas.toDataURL("image/png"),
      fileName: "vcb_bill-gia_photoshop_50tr.jpg",
      claimedAmountVnd: 50000000,
      noteText: "Em chuyển nhầm 50 triệu rồi anh kiểm tra bill hoàn lại gấp giúp em!",
      scenarioHint: "PHOTOSHOP_EDITED",
    };
  }

  /**
   * Real HTML5 Canvas ELA Engine:
   * 1. Draw original image onto Canvas A
   * 2. Recompress Canvas A as JPEG quality 0.85 -> load back onto Canvas B
   * 3. Compute RGB absolute diff × 15 per pixel, map to Thermal Heatmap on Canvas C
   * 4. Compute 16x16 block anomaly score (hotspots)
   */
  async function runCanvasElaXray(dataUrl, meta) {
    const img = await loadImage(dataUrl);
    const maxW = 520;
    const scale = img.width > maxW ? maxW / img.width : 1;
    const w = Math.max(120, Math.round(img.width * scale));
    const h = Math.max(120, Math.round(img.height * scale));

    const origCanvas = $("xrayOrigCanvas");
    const heatCanvas = $("xrayHeatCanvas");
    if (!origCanvas || !heatCanvas) return;

    origCanvas.width = w;
    origCanvas.height = h;
    heatCanvas.width = w;
    heatCanvas.height = h;

    const origCtx = origCanvas.getContext("2d", { willReadFrequently: true });
    origCtx.drawImage(img, 0, 0, w, h);
    const origData = origCtx.getImageData(0, 0, w, h);

    // Step 2: Recompress JPEG at quality 0.85
    const recompressedUrl = origCanvas.toDataURL("image/jpeg", 0.85);
    const recompImg = await loadImage(recompressedUrl);
    const tempCanvas = document.createElement("canvas");
    tempCanvas.width = w;
    tempCanvas.height = h;
    const tempCtx = tempCanvas.getContext("2d", { willReadFrequently: true });
    tempCtx.drawImage(recompImg, 0, 0, w, h);
    const recompData = tempCtx.getImageData(0, 0, w, h);

    // Step 3: RGB diff × 15 -> Thermal Heatmap + 16x16 block statistics
    const heatCtx = heatCanvas.getContext("2d");
    const heatImg = heatCtx.createImageData(w, h);
    const o = origData.data;
    const r = recompData.data;
    const out = heatImg.data;

    const bs = 16;
    const bxCount = Math.ceil(w / bs);
    const byCount = Math.ceil(h / bs);
    const blockSums = new Float32Array(bxCount * byCount);
    const blockEdges = new Float32Array(bxCount * byCount);
    const gray = (i) => (o[i] + o[i + 1] + o[i + 2]) / 3;
    const blockCounts = new Uint32Array(bxCount * byCount);

    for (let y = 0; y < h; y++) {
      const by = Math.floor(y / bs);
      for (let x = 0; x < w; x++) {
        const idx = (y * w + x) * 4;
        const diff =
          (Math.abs(o[idx] - r[idx]) +
            Math.abs(o[idx + 1] - r[idx + 1]) +
            Math.abs(o[idx + 2] - r[idx + 2])) /
          3;
        const boosted = Math.min(255, diff * 15);
        const [cr, cg, cb] = thermalColor(boosted);
        out[idx] = cr;
        out[idx + 1] = cg;
        out[idx + 2] = cb;
        out[idx + 3] = 255;

        const bIdx = by * bxCount + Math.floor(x / bs);
        blockSums[bIdx] += diff;
        if (x < w - 1) blockEdges[bIdx] += Math.abs(gray(idx) - gray(idx + 4));
        if (y < h - 1) blockEdges[bIdx] += Math.abs(gray(idx) - gray(idx + w * 4));
        blockCounts[bIdx] += 1;
      }
    }

    heatCtx.putImageData(heatImg, 0, 0);

    // Chữ sắc nét luôn có sai phân cao, nên chia sai phân cho độ nét của ô rồi mới so với các ô khác.
    // Đo trên 36 ảnh chụp màn hình chưa sửa: nhiều nhất 4,5% ô lệch. Hai mẫu bị dán đè: 10,8% và 23,6%.
    // 7% ứng với điểm 45, là ngưỡng ELA_WARN ở src/live-adapters.ts.
    const errorPerEdge = [];
    for (let i = 0; i < blockSums.length; i++) {
      if (blockEdges[i] / blockCounts[i] > 3) errorPerEdge.push(blockSums[i] / blockEdges[i]);
    }
    errorPerEdge.sort((a, b) => a - b);
    const med = errorPerEdge[Math.floor(errorPerEdge.length / 2)] || 0;
    const hotspots = errorPerEdge.filter((e) => e > med * 3).length;

    const ratio = hotspots / Math.max(1, errorPerEdge.length);
    const computedElaScore = Math.min(99, Math.round(15 + ratio * 430));

    // Reveal stage & set default slider split 50%
    $("xrayStageShell").classList.remove("hidden");
    updateXraySplit(52);
    $("xraySlider").value = "52";
    $("xrayPixelSummary").textContent = hotspots ? `Có ${hotspots} ô sáng bất thường trên ảnh ${w} x ${h} điểm.` : `Không có ô nào sáng bất thường trên ảnh ${w} x ${h} điểm.`;

    // Call backend deep forensics (12 VN banks template check + fallback)
    try {
      const envelope = await window.ui.postJson("/api/scam/analyze-receipt-deep", {
        fileName: meta.fileName || "receipt.jpg",
        mimeType: "image/jpeg",
        imageBase64: dataUrl,
        claimedAmountVnd: meta.claimedAmountVnd,
        noteText: meta.noteText,
        clientElaScore: computedElaScore,
        anomalousHotspots: hotspots,
        scenarioHint: meta.scenarioHint || "CUSTOM",
      });
      if (envelope.success && envelope.data) {
        renderDeepForensicsResult(envelope);
      }
    } catch {
      // keep Canvas X-Ray usable even if network fails
    }
  }

  function updateXraySplit(percent) {
    const pct = Math.max(0, Math.min(100, Number(percent)));
    const overlay = $("xrayHeatClip");
    const divider = $("xrayDivider");
    if (overlay) overlay.style.clipPath = `inset(0 0 0 ${pct}%)`;
    if (divider) divider.style.left = `${pct}%`;
  }

  function renderDeepForensicsResult(envelope) {
    const d = envelope.data;
    window.renderSourceBadge("xrayEngineBadge", envelope, ":4002");

    const box = $("xrayDeepResult");
    if (!box) return;
    box.classList.remove("hidden");

    const tone =
      d.verdict === "HIGH_FORGERY_RISK"
        ? "danger"
        : d.verdict === "SUSPICIOUS_EDITED"
          ? "warn"
          : "safe";

    window.ui.verdict(
      "xrayVerdictBanner",
      tone,
      tone === "danger"
        ? "Có vùng trên ảnh bị ghép hoặc sửa số. Đây không phải biên lai thật."
        : tone === "warn"
          ? "Ảnh đã bị xóa thông tin gốc hoặc nén lại nhiều lần, chưa thể tin."
          : d.matchedBankTemplate
            ? "Mức nén đồng đều và khớp khuôn biên lai ngân hàng."
            : "Mức nén đồng đều, không thấy vùng bị ghép. Vẫn nên mở app ngân hàng xem tiền đã vào chưa.",
      `Điểm nghi ngờ ${d.suspicionScore}/100`,
    );

    const escapeHtml = (text) =>
      String(text ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const CHECK_NAME = { FAIL: ["danger", "Không khớp"], WARN: ["warn", "Cần xem lại"], PASS: ["safe", "Khớp"] };
    $("xrayBankChecks").innerHTML = (d.bankChecks || [])
      .map(
        (c) => `
          <div class="check-item">
            <div><strong>${escapeHtml(c.check)}</strong><span class="verdict-pill ${(CHECK_NAME[c.status] ?? CHECK_NAME.PASS)[0]}">${(CHECK_NAME[c.status] ?? CHECK_NAME.PASS)[1]}</span></div>
            <p>${escapeHtml(c.detail)}</p>
          </div>
        `,
      )
      .join("");

    window.ui.list("xraySignalsList", d.forensicSignals, "Không có điểm nào lệch khỏi ảnh gốc.");
  }

  function initElaXray() {
    const slider = $("xraySlider");
    if (slider) {
      slider.addEventListener("input", (e) => updateXraySplit(e.target.value));
    }

    document.querySelectorAll("[data-xray-sample]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const kind = btn.dataset.xraySample;
        const sample = await generateSyntheticReceipt(kind);
        await runCanvasElaXray(sample.dataUrl, sample);
      });
    });

    const xrayFile = (file) => {
      if (!file || ui.imageProblem(file)) return; // app.js báo lý do cho người dùng
      const reader = new FileReader();
      reader.onload = () => {
        runCanvasElaXray(String(reader.result || ""), { fileName: file.name, scenarioHint: "CUSTOM" }).catch(() =>
          ui.toast("Không mở được ảnh này. Tệp có thể đã hỏng, hãy chọn ảnh khác."),
        );
      };
      reader.readAsDataURL(file);
    };

    const rcpFile = $("rcpFile");
    if (rcpFile) {
      rcpFile.addEventListener("change", (e) => xrayFile(e.target.files?.[0]));
    }

    const dropZone = $("dropZone");
    if (dropZone) {
      dropZone.addEventListener("drop", (e) => xrayFile(e.dataTransfer?.files?.[0]));
    }

    // Expose hook for other scripts
    window.runCanvasElaXraySample = async (kind) => {
      const sample = await generateSyntheticReceipt(kind || "PHOTOSHOP_EDITED");
      await runCanvasElaXray(sample.dataUrl, sample);
    };
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initElaXray);
  } else {
    initElaXray();
  }
})();
