import { createServer } from "node:http";
import type { BotWebhookInboundEvent, PortalPersona } from "../../contracts/types";
import { OWASP_SECURITY_HEADERS, isScannerProbePath } from "../../shared/security-core/src";

/**
 * MÁY 4 (THIÊN) — WEB DASHBOARD (2 CHẾ ĐỘ: DOANH NGHIỆP & NGƯỜI DÂN) + BOT WEBHOOK (Port 3000)
 * Có thể nâng cấp sang Next.js / Vite React ngay trong thư mục `apps/web-dashboard/` mà không đụng máy khác.
 */

const PORT = Number(process.env.WEB_DASHBOARD_PORT || 3000);

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);

  if (isScannerProbePath(url.pathname)) {
    res.writeHead(403, OWASP_SECURITY_HEADERS).end("Forbidden");
    return;
  }

  if (req.method === "GET" && url.pathname === "/health") {
    res.writeHead(200, { "content-type": "application/json", ...OWASP_SECURITY_HEADERS });
    res.end(JSON.stringify({ ok: true, service: "web-dashboard", owner: "M4-Thien", modes: ["ENTERPRISE_SOC", "CITIZEN_SHIELD"] as PortalPersona[] }));
    return;
  }

  if (req.method === "POST" && (url.pathname === "/api/webhooks/telegram" || url.pathname === "/api/webhooks/zalo")) {
    let rawBody = "";
    for await (const chunk of req) rawBody += chunk;
    const event = JSON.parse(rawBody || "{}") as Partial<BotWebhookInboundEvent>;
    res.writeHead(200, { "content-type": "application/json", ...OWASP_SECURITY_HEADERS });
    res.end(
      JSON.stringify({
        received: true,
        platform: url.pathname.endsWith("telegram") ? "TELEGRAM" : "ZALO",
        chatId: event.chatId ?? "demo",
      }),
    );
    return;
  }

  res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...OWASP_SECURITY_HEADERS });
  res.end(`<!doctype html>
<html lang="vi">
<head><meta charset="utf-8"/><title>AI Defense & Anti-Scam 2026</title></head>
<body style="font-family:system-ui;background:#0b1020;color:#e2e8f0;padding:2rem">
  <h1>AI DEFENSE & ANTI-SCAM 2026 — Unified Portal (M4 - Thiên)</h1>
  <p>Chế độ 1: <strong>Enterprise AI Security SOC</strong> (LLM Firewall, PII Redaction, RAG Guard)</p>
  <p>Chế độ 2: <strong>Citizen Anti-Scam Shield</strong> (Soi tin nhắn, Link Phishing, Biên lai giả + Telegram/Zalo Bot)</p>
</body>
</html>`);
});

server.listen(PORT, () => {
  console.log(`[M4 - Web Dashboard & Bot] Listening on http://localhost:${PORT}`);
});
