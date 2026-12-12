(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    soundEnabled: true,
    activeOrder: null,
    lastPaidTxRef: "",
    standee: null,
    pendingReceiptFile: null,
    creatingOrder: false,
  };

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function postJson(url, body) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const json = await res.json().catch(() => ({}));
      return { status: res.status, json };
    } catch {
      return { status: 0, json: { error: { message: "Không kết nối được máy chủ POS. Vui lòng thử lại." } } };
    }
  }

  async function withButtonLock(btnOrId, fn) {
    const btn = typeof btnOrId === "string" ? $(btnOrId) : btnOrId;
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      return await fn();
    } catch {
      setSoundboxBanner("danger", "Có lỗi kết nối tạm thời", "Vui lòng thử lại sau giây lát.");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function safeVnd(val) {
    const n = Number(val);
    return Number.isFinite(n) ? Math.round(n).toLocaleString("vi-VN") : "0";
  }

  // Web Audio API chime (pleasant 2-tone for paid, low alarm for fraud) + Web Speech API vi-VN
  function playTone(kind) {
    if (!state.soundEnabled) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.connect(gain);
      gain.connect(ctx.destination);
      if (kind === "paid") {
        osc.type = "sine";
        osc.frequency.setValueAtTime(660, ctx.currentTime);
        osc.frequency.setValueAtTime(880, ctx.currentTime + 0.12);
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
        osc.start();
        osc.stop(ctx.currentTime + 0.36);
      } else {
        osc.type = "triangle";
        osc.frequency.setValueAtTime(340, ctx.currentTime);
        osc.frequency.setValueAtTime(240, ctx.currentTime + 0.15);
        gain.gain.setValueAtTime(0.11, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.42);
        osc.start();
        osc.stop(ctx.currentTime + 0.44);
      }
    } catch {
      // ignore audio autoplay restriction
    }
  }

  function speakVi(text, kind) {
    playTone(kind);
    if (!state.soundEnabled || !text || !("speechSynthesis" in window)) return;
    try {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = "vi-VN";
      u.rate = 1.0;
      window.speechSynthesis.speak(u);
    } catch {
      // ignore
    }
  }

  function buildPhotoshopJpegBase64() {
    return btoa("\xFF\xD8\xFF\xE1\x00\x68Exif\x00\x00Adobe Photoshop 2026 8BIM adobe_xmp FakeBill_POS\xFF\xD9");
  }

  function setSoundboxBanner(tone, title, sub, amountVnd) {
    const b = $("soundboxBanner");
    b.className = `verdict-banner${tone ? ` ${tone}` : ""}`;
    $("soundboxHeadline").textContent = title;
    $("soundboxSub").textContent = sub;
    if (typeof amountVnd === "number") {
      $("soundboxAmountPill").textContent = `${amountVnd.toLocaleString("vi-VN")} ₫`;
    }
  }

  function pushSoundboxFeed(tone, title, detail) {
    const feed = $("soundboxFeed");
    const row = document.createElement("div");
    row.className = `feed-item ${tone}`;
    row.innerHTML = `<strong>${esc(title)}</strong><div class="small-note">${esc(detail)}</div>`;
    feed.prepend(row);
  }

  // ========================================================================
  // TAB 1: CREATE ORDER & 5 REAL-WORLD POS SIMULATORS
  // ========================================================================
  async function createOrder(itemsSummary, amountVnd) {
    if (state.creatingOrder) return null;
    state.creatingOrder = true;
    try {
      const parsedAmount = Number(amountVnd);
      if (!Number.isFinite(parsedAmount) || parsedAmount < 1000 || parsedAmount > 500000000) {
        setSoundboxBanner("danger", "Số tiền đơn hàng không hợp lệ", "Vui lòng nhập số tiền hợp lệ từ 1.000đ đến 500.000.000đ.");
        return null;
      }
      const { status, json } = await postJson("/api/v1/pos/orders", { itemsSummary, amountVnd: parsedAmount });
      if (status !== 201 || !json.order) {
        setSoundboxBanner("danger", "Không tạo được đơn", json.error?.message || "Kiểm tra lại số tiền.");
        return null;
      }

      const o = json.order;
      state.activeOrder = o;
      $("activeOrderBadge").className = "chip";
      $("activeOrderBadge").textContent = o.orderCode;
      $("qrSvgMount").innerHTML = json.qrSvg;
      $("qrOrderCode").textContent = o.orderCode;
      $("qrBankName").textContent = o.bankName;
      $("qrAccountMasked").textContent = o.accountMasked;
      $("qrOrderStatus").textContent = o.status;
      $("qrExpiresAt").textContent = new Date(o.expiresAt).toLocaleTimeString("vi-VN");
      $("qrRawPayload").textContent = `${o.vietQrPayload}\n\nAudit SHA-256: ${json.auditHash}`;
      $("rcpOrderCodeInput").value = o.orderCode;
      $("refundProcedureBox").classList.add("hidden");
      setSoundboxBanner("warn", `Đang chờ khách chuyển khoản đơn ${o.orderCode}`, `Số tiền khóa cố định: ${o.amountVnd.toLocaleString("vi-VN")} đ · Nội dung: ${o.orderCode}`, o.amountVnd);
      refreshOrders();
      return o;
    } finally {
      state.creatingOrder = false;
    }
  }

  async function ensureActiveOrder(defaultAmount) {
    if (state.activeOrder && state.activeOrder.status === "PENDING") return state.activeOrder;
    return createOrder($("orderItemsInput").value.trim() || "Đơn thu ngân mẫu", defaultAmount || Number($("orderAmountInput").value || 185000));
  }

  async function simExactPay() {
    return withButtonLock("btnSimExactPay", async () => {
      const o = await ensureActiveOrder();
      if (!o) return;
      const txId = `SEPAY-${Date.now().toString(36).toUpperCase()}`;
      const { json } = await postJson("/api/v1/pos/demo/simulate-ipn", {
        provider: "SEPAY",
        transactionId: txId,
        orderCode: o.orderCode,
        amountVnd: o.amountVnd,
        description: `Thanh toan ${o.orderCode}`,
      });
      if (json.success) {
        state.lastPaidTxRef = txId;
        state.activeOrder.status = json.orderStatus || "VERIFIED_PAID";
        $("qrOrderStatus").textContent = state.activeOrder.status;
        $("activeOrderBadge").className = "chip online";
        setSoundboxBanner("safe", `Đã nhận đủ ${safeVnd(o.amountVnd)} đ`, json.message || "Xác nhận tiền vào tài khoản thành công.", o.amountVnd);
        await refreshOrders();
      } else {
        setSoundboxBanner("danger", "Không đối soát được IPN", json.error?.message || json.message || "Vui lòng thử lại.");
      }
    });
  }

  async function simShortPay() {
    return withButtonLock("btnSimShortPay", async () => {
      const o = await createOrder("Hộp cà phê đặc sản (Mô phỏng thiếu 1 số 0)", 500000);
      if (!o) return;
      const shortAmount = Math.round(o.amountVnd * 0.1);
      const { json } = await postJson("/api/v1/pos/demo/simulate-ipn", {
        provider: "CASSO",
        transactionId: `CASSO-SHORT-${Date.now().toString(36).toUpperCase()}`,
        orderCode: o.orderCode,
        amountVnd: shortAmount,
        description: `Thanh toan ${o.orderCode}`,
      });
      const st = json.orderStatus || "PARTIAL_PAID_MISMATCH";
      state.activeOrder.status = st;
      $("qrOrderStatus").textContent = st;
      $("activeOrderBadge").className = "chip danger";
      setSoundboxBanner("warn", `Cẩn thận — Khách chuyển thiếu ${safeVnd(o.amountVnd - shortAmount)} đ`, json.message || "Số tiền nhận thực tế nhỏ hơn đơn hàng.", shortAmount);
      await refreshOrders();
    });
  }

  async function simFakeBill() {
    return withButtonLock("btnSimFakeBill", async () => {
      const o = await createOrder("Combo 4 ly (Mô phỏng Bill giả chưa vào tiền)", 220000);
      if (!o) return;
      const { json } = await postJson("/api/v1/pos/verify-receipt", {
        orderCode: o.orderCode,
        fileName: "vcb_bill_photoshop.jpg",
        mimeType: "image/jpeg",
        imageBase64: buildPhotoshopJpegBase64(),
        claimedAmountVnd: o.amountVnd,
      });
      const verdict = json.verdict || "FAKE_BILL_BLOCKED";
      state.activeOrder.status = verdict;
      $("qrOrderStatus").textContent = verdict;
      $("activeOrderBadge").className = "chip danger";
      setSoundboxBanner("danger", json.headline || "Dừng lại — Bill giả", json.advice || "Chưa nhận tiền IPN.", 0);
      await refreshOrders();
    });
  }

  async function simReplayBill() {
    return withButtonLock("btnSimReplayBill", async () => {
      if (!state.lastPaidTxRef) {
        await simExactPay();
      }
      const o = await createOrder("Đơn mới (Mô phỏng khách chìa lại Bill cũ)", 185000);
      if (!o) return;
      const { json } = await postJson("/api/v1/pos/verify-receipt", {
        orderCode: o.orderCode,
        bankTxRef: state.lastPaidTxRef,
      });
      const verdict = json.verdict || "REPLAYED_RECEIPT";
      state.activeOrder.status = verdict;
      $("qrOrderStatus").textContent = verdict;
      $("activeOrderBadge").className = "chip danger";
      setSoundboxBanner("danger", json.headline || "Dừng lại — Dùng lại bill cũ", json.advice || "Mã giao dịch đã dùng cho đơn trước.", 0);
      await refreshOrders();
    });
  }

  async function simRefundTrap() {
    return withButtonLock("btnSimRefundTrap", async () => {
      const o = await createOrder("Ly cà phê 50k (Mô phỏng bẫy chuyển nhầm 20tr)", 50000);
      if (!o) return;
      const { json } = await postJson("/api/v1/pos/demo/simulate-ipn", {
        provider: "GENERIC",
        transactionId: `TRAP-${Date.now().toString(36).toUpperCase()}`,
        orderCode: o.orderCode,
        amountVnd: 20050000,
        description: `Chuyen nham ${o.orderCode}`,
        isMuleSuspect: true,
      });
      const st = json.orderStatus || "REFUND_TRAP_HOLD";
      state.activeOrder.status = st;
      $("qrOrderStatus").textContent = st;
      $("activeOrderBadge").className = "chip danger";
      setSoundboxBanner("danger", "Dừng lại — Khóa hoàn tiền mặt chống bẫy chuyển nhầm", json.message || "Tuyệt đối không hoàn tiền mặt tại quầy.", 20050000);
      if (Array.isArray(json.refundProcedure)) {
        const box = $("refundProcedureBox");
        box.classList.remove("hidden");
        box.innerHTML = `<strong>Quy trình xử lý chuẩn Cục A05:</strong><br/>${json.refundProcedure.map(esc).join("<br/>")}`;
      }
      await refreshOrders();
    });
  }

  // ========================================================================
  // TAB 2: RECEIPT FORENSICS & ORDERS TABLE
  // ========================================================================
  async function refreshOrders() {
    const res = await fetch("/api/v1/pos/orders");
    const json = await res.json();
    const body = $("ordersTableBody");
    const list = json.orders || [];
    if (!list.length) {
      body.innerHTML = `<tr><td colspan="5" class="muted">Chưa có đơn nào trong ca.</td></tr>`;
      return;
    }
    body.innerHTML = list
      .map(
        (o) => `
      <tr>
        <td class="mono"><strong>${esc(o.orderCode)}</strong></td>
        <td>${esc(o.itemsSummary)}</td>
        <td class="mono">${Number(o.amountVnd).toLocaleString("vi-VN")} ₫</td>
        <td class="mono">${Number(o.settledVnd).toLocaleString("vi-VN")} ₫</td>
        <td><span class="chip ${o.status === "VERIFIED_PAID" ? "online" : o.status === "PENDING" ? "" : "danger"}">${esc(o.status)}</span></td>
      </tr>
    `,
      )
      .join("");
  }

  async function submitVerifyReceipt(overridePayload) {
    const submitBtn = $("formVerifyReceipt")?.querySelector('button[type="submit"]');
    return withButtonLock(submitBtn, async () => {
      const orderCode = (overridePayload?.orderCode || $("rcpOrderCodeInput").value.trim() || state.activeOrder?.orderCode || "").trim();
      if (!orderCode) {
        await createOrder("Đơn kiểm định biên lai", 185000);
      }
      const payload = overridePayload || {
        orderCode: $("rcpOrderCodeInput").value.trim() || state.activeOrder?.orderCode,
        bankTxRef: $("rcpBankRefInput").value.trim() || undefined,
        ...(state.pendingReceiptFile || {}),
      };
      const { status, json } = await postJson("/api/v1/pos/verify-receipt", payload);
      const box = $("rcpVerdictCard");
      box.classList.remove("hidden");
      if (status !== 200) {
        box.className = "result-panel danger";
        box.innerHTML = `<strong>Bị chặn (HTTP ${status})</strong><div>${esc(json.error?.message || "Tệp không hợp lệ.")}</div>`;
        return;
      }
      const tone = json.verdict === "VERIFIED_PAID" ? "safe" : json.verdict === "PARTIAL_PAID_MISMATCH" ? "warn" : "danger";
      box.className = `result-panel ${tone}`;
      const sigs = Array.isArray(json.forensics?.forensicSignals)
        ? `<div class="small-note" style="margin-top:6px">Forensics: ${esc(json.forensics.forensicSignals.join(" · "))}</div>`
        : "";
      box.innerHTML = `<strong>${esc(json.headline || "Đã kiểm định biên lai")}</strong><div>${esc(json.advice || "")}</div>${sigs}<div class="mono small-note" style="margin-top:6px">Audit SHA-256: ${esc(json.auditHash || "—")}</div>`;
      await refreshOrders();
    });
  }

  // ========================================================================
  // TAB 3: STANDEE QR ANTI-HIJACK
  // ========================================================================
  async function loadBanksAndStandee() {
    const [bRes, sRes] = await Promise.all([fetch("/api/v1/pos/banks"), fetch("/api/v1/pos/standee")]);
    const bJson = await bRes.json();
    const sJson = await sRes.json();
    if (Array.isArray(bJson.banks)) {
      $("stBankBin").innerHTML = bJson.banks
        .map((b) => `<option value="${esc(b.bin)}">${esc(b.fullName)} (${esc(b.shortName)} · ${esc(b.bin)})</option>`)
        .join("");
    }
    if (sJson.success && sJson.data) {
      state.standee = sJson.data;
      $("stBankBin").value = sJson.data.bankBin;
      $("stScanPayload").value = sJson.data.qrPayload;
    }
  }

  async function submitRegisterStandee(overridePin) {
    const submitBtn = $("formRegisterStandee")?.querySelector('button[type="submit"]');
    return withButtonLock(submitBtn, async () => {
      const { status, json } = await postJson("/api/v1/pos/standee/register", {
        merchantId: "vietshield-coffee-hcm",
        merchantName: $("stMerchantName").value.trim(),
        bankBin: $("stBankBin").value,
        accountNumber: $("stAccountNumber").value.trim(),
        accountName: $("stAccountName").value.trim(),
        ownerPin: overridePin !== undefined ? overridePin : $("stOwnerPin").value.trim(),
      });
      const box = $("stRegisterResult");
      box.classList.remove("hidden");
      box.className = `result-panel ${status === 200 ? "safe" : "danger"}`;
      box.textContent = `[${json.code || status}] ${json.message || ""}`;
      if (status === 200 && json.standee) {
        state.standee = json.standee;
        $("stScanPayload").value = json.standee.qrPayload;
      }
    });
  }

  async function submitVerifyStandee(overrideQr) {
    const submitBtn = $("formVerifyStandee")?.querySelector('button[type="submit"]');
    return withButtonLock(submitBtn, async () => {
      const qrPayload = overrideQr !== undefined ? overrideQr : $("stScanPayload").value.trim();
      if (overrideQr !== undefined) $("stScanPayload").value = overrideQr;
      const { json } = await postJson("/api/v1/pos/standee/verify", {
        merchantId: "vietshield-coffee-hcm",
        qrPayload,
      });
      const d = json.data || {};
      const box = $("stVerifyResult");
      box.classList.remove("hidden");
      box.className = `result-panel ${d.hijackDetected ? "danger" : "safe"}`;
      box.innerHTML = `<strong>${esc(d.status || "CHECKED")}</strong><div>${esc(d.message || "")}</div><div class="mono small-note" style="margin-top:6px">Audit SHA-256: ${esc(d.auditHash || "—")}</div>`;
    });
  }

  // ========================================================================
  // TAB 4: HASH-CHAIN VERIFY & SHIFT REPORT
  // ========================================================================
  async function verifyLedgerAndLoadReport() {
    const [lRes, rRes] = await Promise.all([
      fetch("/api/v1/pos/ledger/verify"),
      fetch("/api/v1/pos/shift-report?format=json"),
    ]);
    const lJson = await lRes.json();
    const rJson = await rRes.json();

    const banner = $("ledgerVerifyBanner");
    banner.className = `result-panel ${lJson.valid ? "safe" : "danger"}`;
    banner.innerHTML = `<strong>${lJson.valid ? "Chuỗi băm SHA-256 toàn vẹn 100%" : "Phát hiện sai lệch chuỗi băm"}</strong><div>Số mục kiểm toán: ${lJson.totalEntries} · Head SHA-256: <span class="mono">${esc(lJson.headHash)}</span></div>`;

    const t = rJson.data?.totals || {};
    $("shiftSummaryGrid").innerHTML = [
      `<div class="kpi-box"><span>Doanh thu IPN xác thực</span><strong class="mono">${Number(t.verifiedRevenueVnd || 0).toLocaleString("vi-VN")} ₫</strong></div>`,
      `<div class="kpi-box"><span>Đơn đã nhận đủ tiền</span><strong class="mono">${t.verifiedPaidOrders || 0} / ${t.totalOrders || 0}</strong></div>`,
      `<div class="kpi-box"><span>Gian lận đã chặn</span><strong class="mono">${(t.fakeBillsBlocked || 0) + (t.shortPayMismatches || 0) + (t.replayedReceiptsBlocked || 0) + (t.refundTrapsHeld || 0) + (t.standeeHijacksDetected || 0)} ca</strong></div>`,
    ].join("");
    $("ledgerEntriesPre").textContent = JSON.stringify(lJson.recentEntries || [], null, 2);
  }

  // ========================================================================
  // LIVE SSE SOUNDBOX STREAM
  // ========================================================================
  function connectSse() {
    if (typeof EventSource === "undefined") return;
    const es = new EventSource("/api/v1/pos/events");
    es.addEventListener("hello", () => {
      $("posSseChip").className = "chip online";
      $("posSseChip").innerHTML = `<i class="dot"></i> Loa SSE đang nghe`;
    });
    es.addEventListener("soundbox_paid", (e) => {
      const ev = JSON.parse(e.data);
      pushSoundboxFeed("safe", ev.title, ev.speechText);
      speakVi(ev.speechText, "paid");
    });
    es.addEventListener("soundbox_alert", (e) => {
      const ev = JSON.parse(e.data);
      pushSoundboxFeed(ev.severity === "CRITICAL" ? "danger" : "warn", ev.title, ev.speechText);
      speakVi(ev.speechText, "alert");
    });
    es.addEventListener("standee_hijack", (e) => {
      const ev = JSON.parse(e.data);
      pushSoundboxFeed("danger", ev.title, ev.speechText);
      speakVi(ev.speechText, "alert");
    });
  }

  function switchTab(tab) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("panelCounter").classList.toggle("active", tab === "counter");
    $("panelReceipts").classList.toggle("active", tab === "receipts");
    $("panelStandee").classList.toggle("active", tab === "standee");
    $("panelReport").classList.toggle("active", tab === "report");
    if (tab === "receipts") refreshOrders();
    if (tab === "report") verifyLedgerAndLoadReport();
  }

  function init() {
    document.querySelectorAll(".tab-btn").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));

    const applyTheme = (theme) => {
      const next = theme === "dark" ? "dark" : "light";
      document.body.dataset.theme = next;
      $("btnToggleTheme").textContent = next === "dark" ? "Chế độ sáng ấm" : "Chế độ tối dịu";
    };

    $("btnToggleTheme").addEventListener("click", () => {
      applyTheme(document.body.dataset.theme === "dark" ? "light" : "dark");
    });

    window.addEventListener("message", (event) => {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === "trustshield-theme") {
        applyTheme(event.data.theme);
      }
    });

    const widgetCodeEl = $("widgetEmbedCode");
    if (widgetCodeEl) {
      widgetCodeEl.textContent = `<script src="${window.location.origin}/widget/vietshield-widget.js" data-merchant="vietshield-coffee-hcm"></script>`;
    }

    $("btnToggleSound").addEventListener("click", () => {
      state.soundEnabled = !state.soundEnabled;
      $("btnToggleSound").classList.toggle("active", state.soundEnabled);
      $("btnToggleSound").textContent = state.soundEnabled ? "Loa đọc tiền: Bật" : "Loa đọc tiền: Tắt";
    });

    ["btnMenuCoffee", "btnMenuPeachTea", "btnMenuCombo", "btnMenuShop500"].forEach((id) => {
      $(id).addEventListener("click", () => {
        const el = $(id);
        $("orderItemsInput").value = el.dataset.item;
        $("orderAmountInput").value = el.dataset.price;
        createOrder(el.dataset.item, Number(el.dataset.price));
      });
    });

    $("formCreateOrder").addEventListener("submit", (e) => {
      e.preventDefault();
      createOrder($("orderItemsInput").value.trim(), Number($("orderAmountInput").value || 0));
    });

    // Hỗ trợ nhấn phím Enter trên mọi ô nhập và textarea QR Standee
    [
      ["orderItemsInput", "formCreateOrder"],
      ["orderAmountInput", "formCreateOrder"],
      ["rcpOrderCodeInput", "formVerifyReceipt"],
      ["rcpBankRefInput", "formVerifyReceipt"],
      ["stMerchantName", "formRegisterStandee"],
      ["stAccountNumber", "formRegisterStandee"],
      ["stAccountName", "formRegisterStandee"],
      ["stOwnerPin", "formRegisterStandee"],
    ].forEach(([inputId, formId]) => {
      $(inputId)?.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.isComposing) {
          e.preventDefault();
          $(formId)?.requestSubmit();
        }
      });
    });
    $("stScanPayload")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        $("formVerifyStandee")?.requestSubmit();
      }
    });

    $("btnSimExactPay").addEventListener("click", simExactPay);
    $("btnSimShortPay").addEventListener("click", simShortPay);
    $("btnSimFakeBill").addEventListener("click", simFakeBill);
    $("btnSimReplayBill").addEventListener("click", simReplayBill);
    $("btnSimRefundTrap").addEventListener("click", simRefundTrap);

    // Tab 2 Receipts
    $("btnRefreshOrders").addEventListener("click", refreshOrders);
    $("rcpFileInput").addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {
        const b64 = String(reader.result || "").split(",")[1] || "";
        state.pendingReceiptFile = { fileName: f.name, mimeType: f.type || "image/jpeg", imageBase64: b64 };
      };
      reader.readAsDataURL(f);
    });
    $("btnRcpDemoPhotoshop").addEventListener("click", () =>
      submitVerifyReceipt({
        orderCode: $("rcpOrderCodeInput").value.trim() || state.activeOrder?.orderCode || "",
        fileName: "bill_photoshop_demo.jpg",
        mimeType: "image/jpeg",
        imageBase64: buildPhotoshopJpegBase64(),
      }),
    );
    $("btnRcpDemoSpoofHtml").addEventListener("click", () =>
      submitVerifyReceipt({
        orderCode: $("rcpOrderCodeInput").value.trim() || state.activeOrder?.orderCode || "",
        fileName: "bill.jpg",
        mimeType: "image/jpeg",
        imageBase64: btoa("<!doctype html><script>alert('xss')</script>"),
      }),
    );
    $("formVerifyReceipt").addEventListener("submit", (e) => {
      e.preventDefault();
      submitVerifyReceipt();
    });

    // Tab 3 Standee
    $("formRegisterStandee").addEventListener("submit", (e) => {
      e.preventDefault();
      submitRegisterStandee();
    });
    $("btnTestWrongOwnerPin").addEventListener("click", () => submitRegisterStandee("000000"));
    $("btnVerifyRealQr").addEventListener("click", () => {
      if (state.standee) submitVerifyStandee(state.standee.qrPayload);
    });
    $("btnVerifyHijackQr").addEventListener("click", () => {
      // Valid EMVCo VietQR pointing to attacker's Techcombank account (BIN 970407)
      const body = "00020101021138560010A0000007270126000697040701129900000099990208QRIBFTTA53037045802VN6304";
      // Compute CRC-16-CCITT inline for realistic attacker QR
      let crc = 0xffff;
      for (let i = 0; i < body.length; i++) {
        crc ^= body.charCodeAt(i) << 8;
        for (let b = 0; b < 8; b++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
      }
      submitVerifyStandee(body + crc.toString(16).toUpperCase().padStart(4, "0"));
    });
    $("btnVerifyBadCrcQr").addEventListener("click", () => {
      if (!state.standee) return;
      const qr = state.standee.qrPayload;
      const broken = qr.slice(0, -1) + (qr.endsWith("A") ? "B" : "A");
      submitVerifyStandee(broken);
    });
    $("formVerifyStandee").addEventListener("submit", (e) => {
      e.preventDefault();
      submitVerifyStandee();
    });

    // Tab 4 Report & Widget
    $("btnVerifyLedger").addEventListener("click", verifyLedgerAndLoadReport);
    $("btnCopyWidgetCode").addEventListener("click", async () => {
      const code = $("widgetEmbedCode").textContent;
      try {
        await navigator.clipboard.writeText(code);
        $("copyWidgetHint").textContent = "Đã sao chép đoạn mã nhúng Shadow DOM Widget.";
      } catch {
        $("copyWidgetHint").textContent = "Hãy bôi đen và sao chép đoạn mã phía trên.";
      }
    });

    connectSse();
    loadBanksAndStandee();
    createOrder("Combo 2 Cà phê + 2 Bánh mì", 185000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
