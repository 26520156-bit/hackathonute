export function buildPosOpenApiSpec(port: number): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "VietShield Merchant POS Shield API",
      version: "1.0.0",
      description:
        "Hệ thống chống Bill giả, chống dán đè Standee VietQR EMVCo CRC-16, đối soát IPN ngân hàng (SePay/Casso/Generic) và Loa báo tiền SSE cho hộ kinh doanh Việt Nam.",
    },
    servers: [{ url: `http://localhost:${port}`, description: "Local Merchant POS Shield" }],
    paths: {
      "/health": { get: { summary: "Kiểm tra sức khỏe dịch vụ POS Shield" } },
      "/metrics": { get: { summary: "Xuất bộ đếm Prometheus Text Exposition" } },
      "/api/v1/pos/banks": { get: { summary: "Danh sách 15 ngân hàng VietQR (BIN NAPAS)" } },
      "/api/v1/pos/standee/register": { post: { summary: "Khóa Standee VietQR chính chủ bằng Owner PIN (scrypt)" } },
      "/api/v1/pos/standee/verify": { post: { summary: "Kiểm định QR mica đầu ca chống dán đè tem QR" } },
      "/api/v1/pos/orders": {
        get: { summary: "Danh sách đơn hàng trong ca thu ngân" },
        post: { summary: "Tạo đơn thu ngân + xuất EMVCo VietQR & Pure-TS SVG QR" },
      },
      "/api/v1/pos/ipn/sepay": { post: { summary: "Webhook IPN biến động số dư chuẩn SePay (HMAC-SHA256)" } },
      "/api/v1/pos/ipn/casso": { post: { summary: "Webhook IPN biến động số dư chuẩn Casso (HMAC-SHA256)" } },
      "/api/v1/pos/ipn/generic": { post: { summary: "Webhook IPN biến động số dư chuẩn Generic Bank (HMAC-SHA256)" } },
      "/api/v1/pos/verify-receipt": { post: { summary: "Kiểm định ảnh bill + bắt 5 thủ đoạn lừa đảo thu ngân" } },
      "/api/v1/pos/events": { get: { summary: "Luồng SSE thời gian thực cho Loa Soundbox báo tiền" } },
      "/api/v1/pos/ledger/verify": { get: { summary: "Kiểm chứng toàn vẹn chuỗi băm SHA-256 sổ ca thu ngân" } },
      "/api/v1/pos/shift-report": { get: { summary: "Xuất báo cáo chốt ca JSON/CSV có chữ ký SHA-256" } },
      "/widget/vietshield-widget.js": { get: { summary: "Widget Shadow DOM nhúng 1 dòng cho website SME VN" } },
      "/widget/demo": { get: { summary: "Trang shop bán hàng mẫu tích hợp Widget sống" } },
    },
  };
}

export function renderPosDocsHtml(port: number): string {
  const spec = JSON.stringify(buildPosOpenApiSpec(port), null, 2).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VietShield POS Shield — API Explorer (:4008)</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #fafaf8; color: #111827; line-height: 1.55; }
    .wrap { max-width: 980px; margin: 0 auto; padding: 28px 20px; }
    h1 { margin: 0 0 6px; font-size: 24px; }
    p { color: #4b5563; margin: 0 0 18px; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px; margin-bottom: 14px; }
    .ep { display: flex; gap: 10px; align-items: center; padding: 8px 0; border-bottom: 1px solid #f1f3f6; }
    .ep:last-child { border-bottom: none; }
    .m { font-family: monospace; font-weight: 700; font-size: 12px; padding: 3px 8px; border-radius: 6px; background: #ebf2fa; color: #1e4f8f; }
    .p { font-family: monospace; font-weight: 600; font-size: 13px; }
    pre { background: #f6f7f9; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px; overflow-x: auto; font-size: 12px; }
    a { color: #1e4f8f; text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>VietShield POS Shield — OpenAPI 3.1 Explorer</h1>
    <p>Cổng :${port} · <a href="/">Mở Quầy Thu Ngân</a> · <a href="/widget/demo">Mở Shop Demo Widget</a> · <a href="/openapi.json">Tải openapi.json</a> · <a href="/metrics">Prometheus /metrics</a></p>
    <div class="card">
      <strong>Đặc tả OpenAPI 3.1 trực tiếp</strong>
      <pre>${spec}</pre>
    </div>
  </div>
</body>
</html>`;
}

export function renderVietShieldWidgetJs(originBase: string): string {
  const safeBase = originBase.replace(/["'<>\\]/g, "");
  return `(() => {
  if (window.__vietShieldWidgetMounted) return;
  window.__vietShieldWidgetMounted = true;

  const currentScript = document.currentScript;
  const merchantId = (currentScript && currentScript.getAttribute("data-merchant")) || "vietshield-coffee-hcm";
  const apiBase = (currentScript && currentScript.getAttribute("data-api")) || "${safeBase}";

  const host = document.createElement("div");
  host.id = "vietshield-sme-widget-host";
  document.body.appendChild(host);
  const shadow = host.attachShadow({ mode: "open" });

  shadow.innerHTML = \`
    <style>
      :host { all: initial; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; color: #111827; }
      .fab {
        position: fixed; right: 20px; bottom: 20px; z-index: 2147483000;
        background: #1e4f8f; color: #ffffff; border: 1px solid #163d70; border-radius: 999px;
        padding: 11px 18px; font-size: 14px; font-weight: 600; cursor: pointer;
        box-shadow: 0 4px 14px rgba(17,24,39,0.16);
      }
      .drawer {
        position: fixed; right: 20px; bottom: 72px; z-index: 2147483000; width: 356px; max-width: calc(100vw - 32px);
        background: #ffffff; border: 1px solid #e5e7eb; border-radius: 12px;
        box-shadow: 0 12px 30px rgba(17,24,39,0.14); padding: 16px; display: none;
      }
      .drawer.open { display: block; }
      .head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
      .title { font-size: 15px; font-weight: 700; color: #111827; }
      .close { background: #f6f7f9; border: 1px solid #e5e7eb; border-radius: 6px; padding: 4px 9px; cursor: pointer; font-size: 13px; }
      .box { background: #fafaf8; border: 1px solid #e5e7eb; border-radius: 8px; padding: 10px 12px; margin-bottom: 12px; font-size: 13px; }
      .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
      .safe { color: #047857; font-weight: 700; }
      .danger { color: #b91c1c; font-weight: 700; }
      .warn { color: #b45309; font-weight: 700; }
      textarea { width: 100%; box-sizing: border-box; border: 1px solid #d1d5db; border-radius: 8px; padding: 8px 10px; font-size: 13px; font-family: inherit; resize: vertical; }
      .btn { margin-top: 8px; width: 100%; background: #1e4f8f; color: #fff; border: none; border-radius: 8px; padding: 9px 12px; font-size: 13.5px; font-weight: 600; cursor: pointer; }
      .res { margin-top: 10px; padding: 10px; border-radius: 8px; background: #f6f7f9; border: 1px solid #e5e7eb; font-size: 13px; display: none; }
    </style>
    <button class="fab" id="vsFab" type="button">Xác thực Shop &amp; Soi COD</button>
    <div class="drawer" id="vsDrawer" role="dialog" aria-label="VietShield Shop Verification">
      <div class="head">
        <div class="title">VietShield · Xác thực Shop Chính Chủ</div>
        <button class="close" id="vsClose" type="button">Đóng</button>
      </div>
      <div class="box" id="vsMerchantBox">Đang đối chiếu vân tay SHA-256 của cửa hàng...</div>
      <label style="display:block;font-size:12.5px;font-weight:600;margin-bottom:5px;color:#4b5563">
        Dán đường link thanh toán hoặc mã vận đơn COD để kiểm tra:
      </label>
      <textarea id="vsInput" rows="2" placeholder="VD: https://vietcombamk-verify.top hoặc shipper đòi cọc trước 500k..."></textarea>
      <button class="btn" id="vsCheckBtn" type="button">Kiểm tra ngay</button>
      <div class="res" id="vsResult"></div>
    </div>
  \`;

  const fab = shadow.getElementById("vsFab");
  const drawer = shadow.getElementById("vsDrawer");
  const closeBtn = shadow.getElementById("vsClose");
  const merchantBox = shadow.getElementById("vsMerchantBox");
  const input = shadow.getElementById("vsInput");
  const checkBtn = shadow.getElementById("vsCheckBtn");
  const resBox = shadow.getElementById("vsResult");

  async function loadMerchant() {
    try {
      const r = await fetch(apiBase + "/api/v1/pos/widget/merchant-info?merchantId=" + encodeURIComponent(merchantId));
      const j = await r.json();
      if (j.success && j.data) {
        const m = j.data;
        merchantBox.innerHTML =
          '<div class="safe">Shop đã xác thực tài khoản chính chủ</div>' +
          '<div><strong>' + m.merchantName + '</strong></div>' +
          '<div>Ngân hàng: <strong>' + m.bankName + '</strong> · STK: <span class="mono">' + m.accountMasked + '</span></div>' +
          '<div class="mono" style="color:#6b7280;margin-top:3px">SHA-256: ' + m.fingerprintSha256.slice(0, 18) + '...</div>';
      }
    } catch {
      merchantBox.textContent = "Không kết nối được cổng xác thực VietShield.";
    }
  }

  fab.addEventListener("click", () => {
    drawer.classList.toggle("open");
    if (drawer.classList.contains("open")) loadMerchant();
  });
  closeBtn.addEventListener("click", () => drawer.classList.remove("open"));

  checkBtn.addEventListener("click", async () => {
    const text = input.value.trim();
    if (!text) return;
    resBox.style.display = "block";
    resBox.textContent = "Đang phân tích...";
    try {
      const r = await fetch(apiBase + "/api/v1/pos/widget/check-link-cod", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, merchantId }),
      });
      const j = await r.json();
      const cls = j.verdict === "BLOCK" ? "danger" : j.verdict === "WARN" ? "warn" : "safe";
      resBox.innerHTML =
        '<div class="' + cls + '">' + (j.headline || "Đã kiểm tra") + ' (' + (j.riskScore || 0) + '/100)</div>' +
        '<div style="margin-top:4px;color:#4b5563">' + ((j.flags && j.flags.join(" · ")) || "Hãy luôn đối chiếu STK chính chủ phía trên trước khi chuyển khoản.") + '</div>';
    } catch {
      resBox.textContent = "Lỗi kiểm tra tạm thời.";
    }
  });
})();
`;
}

export function renderWidgetDemoShopHtml(port: number): string {
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Tiệm Cà Phê &amp; Rang Xay VietShield — Trang Demo Nhúng Widget</title>
  <style>
    body { margin: 0; background: #fafaf8; color: #111827; font-family: system-ui, -apple-system, sans-serif; line-height: 1.6; }
    header { background: #ffffff; border-bottom: 1px solid #e5e7eb; padding: 16px 24px; display: flex; justify-content: space-between; align-items: center; }
    main { max-width: 960px; margin: 28px auto; padding: 0 20px; }
    .hero { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 24px; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
    .item { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px; }
    .price { font-weight: 700; color: #1e4f8f; margin-top: 8px; }
    code { background: #f1f3f6; padding: 2px 6px; border-radius: 5px; font-size: 12.5px; }
    @media (max-width: 760px) { .grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header>
    <strong>VietShield Coffee Roasters · Shop SME Demo</strong>
    <a href="/" style="color:#1e4f8f;text-decoration:none;font-weight:600">Quay lại Quầy Thu Ngân :${port}</a>
  </header>
  <main>
    <div class="hero">
      <h1 style="margin:0 0 8px;font-size:24px">Website bán hàng mẫu có nhúng Widget 1 dòng code</h1>
      <p style="margin:0;color:#4b5563">
        Bấm nút nổi <strong>"Xác thực Shop &amp; Soi COD"</strong> ở góc dưới bên phải để xem Widget chạy độc lập trong Shadow DOM, cho phép khách hàng kiểm tra STK chính chủ và dán link lạ/mã vận đơn COD.
      </p>
      <p style="margin:12px 0 0;font-size:13px;color:#6b7280">
        Đoạn mã nhúng trên trang này: <code>&lt;script src="http://localhost:${port}/widget/vietshield-widget.js" data-merchant="vietshield-coffee-hcm"&gt;&lt;/script&gt;</code>
      </p>
    </div>
    <div class="grid">
      <div class="item"><strong>Cà phê Arabica Cầu Đất 500g</strong><div class="price">245.000 ₫</div></div>
      <div class="item"><strong>Combo Phin &amp; Cà phê Sữa Đá</strong><div class="price">185.000 ₫</div></div>
      <div class="item"><strong>Trà Đào Cam Sả (Set 4 ly)</strong><div class="price">190.000 ₫</div></div>
    </div>
  </main>
  <script src="/widget/vietshield-widget.js" data-merchant="vietshield-coffee-hcm"></script>
</body>
</html>`;
}
