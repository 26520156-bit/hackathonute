/**
 * Cổng "Tải App Về Điện Thoại Android / iOS" & Quản lý PWA Standalone.
 * - Bắt sự kiện beforeinstallprompt cho cài đặt 1 chạm trên Android & Desktop.
 * - Tự nhận diện iOS Safari (hướng dẫn 3 bước trực quan) và Zalo/Facebook in-app browser.
 * - Tự vẽ mã QR Code chuẩn ISO/IEC 18004 (Byte mode + Reed-Solomon ECC-L) thuần JS cho Desktop.
 * - Tự ẩn nút tải app khi đang chạy trong chế độ app đã cài (display-mode: standalone).
 */
(() => {
  const $ = (id) => document.getElementById(id);
  let deferredPrompt = null;

  // =========================================================================
  // PURE-JS REAL SCANNABLE QR CODE SVG GENERATOR (QR Version 1..6, ECC-L)
  // =========================================================================
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeEc(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const buf = data.concat(new Array(ecLen).fill(0));
    for (let i = 0; i < data.length; i++) {
      const coef = buf[i];
      if (coef === 0) continue;
      for (let j = 0; j < gen.length; j++) {
        buf[i + j] ^= gfMul(gen[j], coef);
      }
    }
    return buf.slice(data.length);
  }

  // Version table for ECC-L single-block versions 1..5 (supports URLs up to 106 bytes)
  const QR_VERSIONS = [
    null,
    { ver: 1, size: 21, dataBytes: 19, ecBytes: 7, align: [] },
    { ver: 2, size: 25, dataBytes: 34, ecBytes: 10, align: [6, 18] },
    { ver: 3, size: 29, dataBytes: 55, ecBytes: 15, align: [6, 22] },
    { ver: 4, size: 33, dataBytes: 80, ecBytes: 20, align: [6, 26] },
    { ver: 5, size: 37, dataBytes: 108, ecBytes: 26, align: [6, 30] },
  ];

  function buildQrSvg(text, pxSize = 180) {
    const bytes = Array.from(new TextEncoder().encode(String(text || "https://hackathonute.vercel.app")));
    const spec = QR_VERSIONS.find((v) => v && bytes.length + 2 <= v.dataBytes) || QR_VERSIONS[5];
    const clipped = bytes.slice(0, spec.dataBytes - 2);

    // Encode Byte mode (0100) + 8-bit length + payload + terminator + padding
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4);
    pushBits(clipped.length, 8);
    for (const b of clipped) pushBits(b, 8);
    const maxBits = spec.dataBytes * 8;
    pushBits(0, Math.min(4, maxBits - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);
    const codewords = [];
    for (let i = 0; i < bits.length; i += 8) {
      let cw = 0;
      for (let j = 0; j < 8; j++) cw = (cw << 1) | bits[i + j];
      codewords.push(cw);
    }
    const pads = [0xec, 0x11];
    let padIdx = 0;
    while (codewords.length < spec.dataBytes) {
      codewords.push(pads[padIdx++ % 2]);
    }
    const fullBytes = codewords.concat(rsComputeEc(codewords, spec.ecBytes));

    const n = spec.size;
    const mat = Array.from({ length: n }, () => new Int8Array(n).fill(-1));
    const isFunc = Array.from({ length: n }, () => new Uint8Array(n));

    const setMod = (r, c, dark, func = true) => {
      if (r < 0 || c < 0 || r >= n || c >= n) return;
      mat[r][c] = dark ? 1 : 0;
      if (func) isFunc[r][c] = 1;
    };

    const drawFinder = (r0, c0) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = r0 + dr;
          const c = c0 + dc;
          if (r < 0 || c < 0 || r >= n || c >= n) continue;
          const inBox = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const dark =
            inBox &&
            (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
          setMod(r, c, dark, true);
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, n - 7);
    drawFinder(n - 7, 0);

    // Timing patterns
    for (let i = 8; i < n - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    // Alignment pattern(s)
    for (const ar of spec.align) {
      for (const ac of spec.align) {
        if (isFunc[ar][ac]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setMod(ar + dr, ac + dc, dark, true);
          }
        }
      }
    }

    // Dark module + reserve format info areas
    setMod(n - 8, 8, true, true);
    for (let i = 0; i < 9; i++) {
      if (i !== 6) {
        if (!isFunc[8][i]) isFunc[8][i] = 1;
        if (!isFunc[i][8]) isFunc[i][8] = 1;
      }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][n - 1 - i] = 1;
      isFunc[n - 1 - i][8] = 1;
    }

    // Place data + ECC bits in standard upward/downward zigzag with Mask 0 ((r + c) % 2 === 0)
    const allBits = [];
    for (const cw of fullBytes) {
      for (let b = 7; b >= 0; b--) allBits.push((cw >>> b) & 1);
    }
    let bitPtr = 0;
    let upward = true;
    for (let col = n - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      for (let step = 0; step < n; step++) {
        const r = upward ? n - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = col - dx;
          if (isFunc[r][c]) continue;
          const rawBit = bitPtr < allBits.length ? allBits[bitPtr++] : 0;
          const masked = (r + c) % 2 === 0 ? rawBit ^ 1 : rawBit;
          mat[r][c] = masked;
        }
      }
      upward = !upward;
    }

    // Format string for ECC-L (01) + Mask 0 (000) -> precomputed BCH+XOR = 0x77c4 (15 bits)
    const fmt = 0x77c4;
    const fmtBit = (i) => (fmt >>> i) & 1;
    const coords1 = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i++) {
      const bit = fmtBit(14 - i);
      mat[coords1[i][0]][coords1[i][1]] = bit;
      if (i < 8) mat[n - 1 - i][8] = bit;
      else mat[8][n - 15 + i] = bit;
    }

    const quiet = 3;
    const dim = n + quiet * 2;
    let pathD = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (mat[r][c] === 1) {
          pathD += `M${c + quiet},${r + quiet}h1v1h-1z`;
        }
      }
    }

    return (
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${pxSize}" height="${pxSize}" role="img" aria-label="Mã QR tải TrustShield App">` +
      `<rect width="${dim}" height="${dim}" rx="2" fill="#ffffff"/>` +
      `<path d="${pathD}" fill="#0f172a"/>` +
      `</svg>`
    );
  }

  // =========================================================================
  // OS & STANDALONE DETECTION
  // =========================================================================
  function isStandaloneMode() {
    return (
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true
    );
  }

  function detectClientEnv() {
    const ua = navigator.userAgent || "";
    const isIos = /iPhone|iPad|iPod/i.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    const isAndroid = /Android/i.test(ua);
    const isInAppBrowser = /(Zalo|FBAN|FBAV|Instagram|Line|MicroMessenger|TikTok)/i.test(ua);
    const isMobile = isIos || isAndroid || window.innerWidth <= 900;
    return { isIos, isAndroid, isInAppBrowser, isMobile };
  }

  function syncInstallButtonsVisibility() {
    const installed = isStandaloneMode();
    for (const el of document.querySelectorAll("[data-install-trigger]")) {
      el.classList.toggle("hidden", installed);
    }
    const topBtn = $("btnInstallApp");
    if (topBtn) topBtn.classList.toggle("hidden", installed);
  }

  // Register Service Worker cleanly across both / and /landing
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker
        .register("/sw.js")
        .then((reg) => {
          reg.update().catch(() => undefined);
        })
        .catch(() => undefined);
    });
  }

  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    syncInstallButtonsVisibility();
    updateModalPlatformState();
  });

  window.addEventListener("appinstalled", () => {
    deferredPrompt = null;
    syncInstallButtonsVisibility();
    closeInstallModal();
    if (window.ui && typeof window.ui.toast === "function") {
      window.ui.toast("Đã cài đặt TrustShield AI ra màn hình chính thành công.");
    }
  });

  // =========================================================================
  // MODAL CONTROLLER (WORKS ON BOTH / AND /landing)
  // =========================================================================
  function ensureLandingFallbackModal() {
    if ($("installAppModal")) return true;
    const host = document.createElement("div");
    host.id = "installAppModal";
    host.className = "install-modal-backdrop hidden";
    host.setAttribute("role", "dialog");
    host.setAttribute("aria-modal", "true");
    host.setAttribute("aria-labelledby", "installModalTitle");
    host.style.cssText =
      "position:fixed;inset:0;z-index:200;display:grid;place-items:center;padding:16px;background:rgba(10,12,18,0.72);backdrop-filter:blur(8px);";
    host.innerHTML =
      `<div style="width:100%;max-width:460px;background:#11141c;color:#f5f7fa;border:1px solid rgba(255,255,255,0.16);border-radius:16px;padding:22px;font-family:Inter,'Be Vietnam Pro',sans-serif;">` +
      `<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:10px;">` +
      `<h2 id="installModalTitle" style="margin:0;font-size:19px;">Tải TrustShield AI về điện thoại</h2>` +
      `<button id="btnCloseInstallModal" type="button" aria-label="Đóng" style="width:36px;height:36px;border-radius:8px;border:1px solid rgba(255,255,255,0.2);background:transparent;color:#fff;font-size:18px;cursor:pointer;">×</button>` +
      `</div>` +
      `<p id="installModalSubtitle" style="margin:0 0 14px;color:#b0b7c6;font-size:14px;line-height:1.5;">Cài đặt 1 chạm ra màn hình chính cho Android &amp; iOS, chạy toàn màn hình và hỗ trợ danh bạ khẩn cấp khi mất mạng.</p>` +
      `<div id="installPanelAndroid" style="display:none;margin-bottom:12px;">` +
      `<button id="btnInstallAndroidNow" type="button" style="width:100%;min-height:46px;border-radius:10px;border:0;background:#1e4f8f;color:#fff;font-weight:600;font-size:15px;cursor:pointer;">Cài App Android Ngay (1 Chạm)</button>` +
      `<p id="installAndroidHint" style="margin:10px 0 0;color:#cbd5e1;font-size:13.5px;line-height:1.5;"></p>` +
      `</div>` +
      `<div id="installPanelIos" style="display:none;margin-bottom:12px;background:rgba(255,255,255,0.06);padding:12px;border-radius:10px;font-size:14px;line-height:1.6;">` +
      `<strong>Hướng dẫn cài trên iPhone / iPad (Safari):</strong>` +
      `<ol style="margin:8px 0 0;padding-left:20px;"><li>Mở trang này bằng trình duyệt <strong>Safari</strong>.</li><li>Bấm nút <strong>Chia sẻ (□↑)</strong> ở cạnh dưới màn hình.</li><li>Chọn <strong>Thêm vào MH chính</strong> (Add to Home Screen) rồi bấm <strong>Thêm</strong>.</li></ol>` +
      `</div>` +
      `<div id="installPanelDesktop" style="display:none;text-align:center;">` +
      `<div id="installDesktopQrBox" style="display:inline-block;padding:10px;background:#fff;border-radius:12px;"></div>` +
      `<p style="margin:10px 0;color:#cbd5e1;font-size:13.5px;">Giơ camera điện thoại Android / iPhone quét mã QR trên để mở &amp; cài App ngay.</p>` +
      `<div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;">` +
      `<button id="btnInstallDesktopNow" type="button" style="min-height:42px;padding:0 16px;border-radius:8px;border:0;background:#1e4f8f;color:#fff;font-weight:600;cursor:pointer;">Cài App trên Máy tính</button>` +
      `<button id="btnCopyInstallLink" type="button" style="min-height:42px;padding:0 16px;border-radius:8px;border:1px solid rgba(255,255,255,0.25);background:transparent;color:#fff;font-weight:500;cursor:pointer;">Sao chép link cài đặt</button>` +
      `</div></div>` +
      `<p id="installFeedbackMsg" style="margin:10px 0 0;font-size:13.5px;color:#6ee7b7;"></p>` +
      `</div>`;
    document.body.appendChild(host);
    bindInstallModalControls();
    return true;
  }

  function updateModalPlatformState() {
    const modal = $("installAppModal");
    if (!modal) return;
    const env = detectClientEnv();
    const pAndroid = $("installPanelAndroid");
    const pIos = $("installPanelIos");
    const pDesktop = $("installPanelDesktop");
    const btnAndroid = $("btnInstallAndroidNow");
    const hintAndroid = $("installAndroidHint");
    const btnDesktop = $("btnInstallDesktopNow");
    const qrBox = $("installDesktopQrBox");

    if (pAndroid) pAndroid.style.display = "none";
    if (pIos) pIos.style.display = "none";
    if (pDesktop) pDesktop.style.display = "none";

    if (env.isIos) {
      if (pIos) pIos.style.display = "block";
      if ($("installModalTitle")) $("installModalTitle").textContent = "Cài TrustShield AI cho iPhone / iPad";
    } else if (env.isAndroid) {
      if (pAndroid) pAndroid.style.display = "block";
      if ($("installModalTitle")) $("installModalTitle").textContent = "Cài TrustShield AI cho Android";
      if (btnAndroid) btnAndroid.disabled = false;
      if (hintAndroid) {
        if (deferredPrompt) {
          hintAndroid.textContent = "Thiết bị Android của bạn đã sẵn sàng cài đặt trực tiếp trong 2 giây.";
        } else if (env.isInAppBrowser) {
          hintAndroid.textContent =
            "Bạn đang mở trong trình duyệt Zalo/Facebook. Bấm biểu tượng dấu ba chấm (⋮) góc trên phải → chọn 'Mở bằng Chrome' → bấm 'Cài đặt ứng dụng'.";
        } else {
          hintAndroid.textContent =
            "Nếu hộp thoại cài tự động chưa hiện: bấm biểu tượng ba chấm (⋮) trên góc phải Chrome/Edge → chọn 'Thêm vào màn hình chính' hoặc 'Cài đặt ứng dụng'.";
        }
      }
    } else {
      if (pDesktop) pDesktop.style.display = "block";
      if ($("installModalTitle")) $("installModalTitle").textContent = "Tải TrustShield AI về Điện thoại & Máy tính";
      if (qrBox) {
        const targetUrl = `${window.location.origin}/?source=qr`;
        qrBox.innerHTML = buildQrSvg(targetUrl, 176);
      }
      if (btnDesktop) {
        btnDesktop.style.display = deferredPrompt ? "inline-flex" : "none";
      }
    }
  }

  function openInstallModal() {
    ensureLandingFallbackModal();
    const modal = $("installAppModal");
    if (!modal) return;
    updateModalPlatformState();
    if ($("installFeedbackMsg")) $("installFeedbackMsg").textContent = "";
    modal.classList.remove("hidden");
    modal.style.display = "grid";
  }

  function closeInstallModal() {
    const modal = $("installAppModal");
    if (modal) {
      modal.classList.add("hidden");
      modal.style.display = "none";
    }
  }

  async function triggerNativeInstallPrompt() {
    const fb = $("installFeedbackMsg");
    if (!deferredPrompt) {
      if (fb) {
        fb.textContent =
          "Hãy mở menu trình duyệt (⋮) → chọn 'Cài đặt ứng dụng' hoặc 'Thêm vào màn hình chính' để hoàn tất.";
      }
      return;
    }
    try {
      await deferredPrompt.prompt();
      const choice = await deferredPrompt.userChoice;
      if (choice && choice.outcome === "accepted") {
        if (fb) fb.textContent = "Đang thêm biểu tượng TrustShield AI ra màn hình chính…";
        deferredPrompt = null;
      } else if (fb) {
        fb.textContent = "Bạn có thể bấm cài đặt lại bất kỳ lúc nào từ nút Tải App.";
      }
    } catch {
      if (fb) fb.textContent = "Trình duyệt cần xác nhận từ menu (⋮) → 'Cài đặt ứng dụng'.";
    }
  }

  let modalBound = false;
  function bindInstallModalControls() {
    if (modalBound) return;
    const modal = $("installAppModal");
    if (!modal) return;
    modalBound = true;

    const closeBtn = $("btnCloseInstallModal");
    if (closeBtn) closeBtn.addEventListener("click", closeInstallModal);
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeInstallModal();
    });

    const btnAndroid = $("btnInstallAndroidNow");
    if (btnAndroid) btnAndroid.addEventListener("click", triggerNativeInstallPrompt);

    const btnDesktop = $("btnInstallDesktopNow");
    if (btnDesktop) btnDesktop.addEventListener("click", triggerNativeInstallPrompt);

    const btnCopy = $("btnCopyInstallLink");
    if (btnCopy) {
      btnCopy.addEventListener("click", async () => {
        const url = window.location.origin;
        const fb = $("installFeedbackMsg");
        try {
          await navigator.clipboard.writeText(url);
          if (fb) fb.textContent = `Đã sao chép đường dẫn ${url} — gửi qua Zalo/SMS để mở trên điện thoại.`;
        } catch {
          if (fb) fb.textContent = `Đường dẫn cài App: ${url}`;
        }
      });
    }
  }

  let installInitialized = false;
  function initMobileInstall() {
    if (installInitialized) return;
    installInitialized = true;
    syncInstallButtonsVisibility();
    bindInstallModalControls();

    const topBtn = $("btnInstallApp");
    if (topBtn) topBtn.addEventListener("click", openInstallModal);

    for (const el of document.querySelectorAll("[data-install-trigger]")) {
      if (el !== topBtn) el.addEventListener("click", openInstallModal);
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeInstallModal();
    });
  }

  window.TrustShieldInstall = {
    open: openInstallModal,
    close: closeInstallModal,
    buildQrSvg,
    detectClientEnv,
  };

  // Bind immediately when script executes at end of <body> (instant on slow 3G/4G mobile without waiting on external fonts)
  if (document.body) {
    initMobileInstall();
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMobileInstall);
  }
})();
