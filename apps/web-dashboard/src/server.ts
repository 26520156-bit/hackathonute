import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  LlmGatewayInspectRequest,
  PhishingUrlAnalyzeRequest,
  PortalPersona,
  RagFactCheckRequest,
  ReceiptForensicsRequest,
  ScamMessageAnalyzeRequest,
  VietQrInspectRequest,
} from "@hackathon/contracts";
import {
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { handleBotWebhook } from "./bot-webhooks";
import { JUDGE_DEMO_SCENARIOS } from "./demo-scenarios";
import {
  analyzeMessageResilient,
  analyzeReceiptResilient,
  analyzeUrlResilient,
  checkUpstreamHealth,
  factCheckResilient,
  inspectPromptResilient,
  inspectVietQrResilient,
} from "./resilient-client";

const PORT = Number(process.env.WEB_DASHBOARD_PORT || 3000);
const MAX_BODY_BYTES = 6 * 1024 * 1024; // 6MB for base64 receipt images
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

async function readJsonBody<T>(req: IncomingMessage): Promise<T> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error("PAYLOAD_TOO_LARGE");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {} as T;
  return JSON.parse(raw) as T;
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  origin?: string | null,
): void {
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    ...buildCorsAndSecurityHeaders(origin),
  });
  res.end(JSON.stringify(payload));
}

async function serveStaticFile(res: ServerResponse, pathname: string): Promise<boolean> {
  const relPath = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const safePath = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, "");
  const fullPath = join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR)) return false;

  try {
    const content = await readFile(fullPath);
    const ext = extname(fullPath).toLowerCase();
    res.writeHead(200, {
      "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
      ...OWASP_SECURITY_HEADERS,
    });
    res.end(content);
    return true;
  } catch {
    return false;
  }
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const origin = req.headers.origin ?? null;

  if (isScannerProbePath(url.pathname)) {
    res.writeHead(403, OWASP_SECURITY_HEADERS).end("Forbidden");
    return;
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, buildCorsAndSecurityHeaders(origin));
    res.end();
    return;
  }

  // Sliding-window rate limit for API routes
  if (url.pathname.startsWith("/api/")) {
    const ip = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";
    const rl = checkRateLimit(ip, { bucket: "web-dashboard-api", limit: 120, windowMs: 60_000 });
    if (!rl.allowed) {
      sendJson(
        res,
        429,
        { success: false, error: { code: "RATE_LIMITED", message: `Quá nhiều yêu cầu. Thử lại sau ${rl.retryAfterSec}s.` } },
        origin,
      );
      return;
    }
  }

  try {
    // Health endpoint
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "web-dashboard",
          owner: "M4-Thien",
          port: PORT,
          modes: ["ENTERPRISE_SOC", "CITIZEN_SHIELD"] as PortalPersona[],
          timestamp: new Date().toISOString(),
        },
        origin,
      );
      return;
    }

    // System status + upstream health + telemetry
    if (req.method === "GET" && url.pathname === "/api/system/status") {
      const upstream = await checkUpstreamHealth();
      const telemetry = auditStore.getSnapshot(30);
      sendJson(res, 200, { success: true, upstream, telemetry }, origin);
      return;
    }

    // Audit chain endpoints
    if (req.method === "GET" && url.pathname === "/api/audit/logs") {
      sendJson(res, 200, { success: true, data: auditStore.getSnapshot(50) }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/audit/verify") {
      sendJson(res, 200, { success: true, data: auditStore.verify() }, origin);
      return;
    }

    // 8 Judge Demo Scenarios
    if (req.method === "GET" && url.pathname === "/api/demo/scenarios") {
      sendJson(res, 200, { success: true, scenarios: JUDGE_DEMO_SCENARIOS }, origin);
      return;
    }

    // === MODE 1: ENTERPRISE SOC (Proxied to M2 :4001 with 3s timeout + local fallback) ===
    if (req.method === "POST" && url.pathname === "/api/defense/inspect-prompt") {
      const body = await readJsonBody<Partial<LlmGatewayInspectRequest>>(req);
      const prompt = typeof body.prompt === "string" ? body.prompt : "";
      const result = await inspectPromptResilient({
        prompt,
        mode: body.mode === "CITIZEN_ASSISTANT" ? "CITIZEN_ASSISTANT" : "ENTERPRISE_STRICT",
        redactPiiBeforeLlm: body.redactPiiBeforeLlm ?? true,
        systemContextId: body.systemContextId,
        userId: body.userId,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/fact-check") {
      const body = await readJsonBody<Partial<RagFactCheckRequest>>(req);
      const claim = typeof body.claim === "string" ? body.claim : "";
      const result = await factCheckResilient({
        claim,
        domain: body.domain ?? "GENERAL",
        topK: body.topK ?? 3,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === MODE 2: CITIZEN SHIELD (Proxied to M3 :4002 with 3s timeout + local fallback) ===
    if (req.method === "POST" && url.pathname === "/api/scam/analyze-message") {
      const body = await readJsonBody<Partial<ScamMessageAnalyzeRequest>>(req);
      const text = typeof body.text === "string" ? body.text : "";
      const result = await analyzeMessageResilient({
        text,
        channel: body.channel ?? "WEB",
        senderId: body.senderId,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-url") {
      const body = await readJsonBody<Partial<PhishingUrlAnalyzeRequest>>(req);
      const urlOrText = typeof body.urlOrText === "string" ? body.urlOrText : "";
      const result = await analyzeUrlResilient({ urlOrText });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-receipt") {
      const body = await readJsonBody<Partial<ReceiptForensicsRequest>>(req);
      const result = await analyzeReceiptResilient({
        fileName: typeof body.fileName === "string" ? body.fileName : "receipt.jpg",
        mimeType: typeof body.mimeType === "string" ? body.mimeType : "image/jpeg",
        imageBase64: typeof body.imageBase64 === "string" ? body.imageBase64 : "",
        claimedAmountVnd: typeof body.claimedAmountVnd === "number" ? body.claimedAmountVnd : undefined,
        noteText: typeof body.noteText === "string" ? body.noteText : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/inspect-vietqr") {
      const body = await readJsonBody<Partial<VietQrInspectRequest>>(req);
      const result = await inspectVietQrResilient({
        qrPayload: typeof body.qrPayload === "string" ? body.qrPayload : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === BOT WEBHOOKS (Telegram & Zalo OA) ===
    if (req.method === "POST" && (url.pathname === "/api/webhooks/telegram" || url.pathname === "/api/webhooks/zalo")) {
      const body = await readJsonBody<Record<string, unknown>>(req);
      const platform = url.pathname.endsWith("telegram") ? "TELEGRAM" : "ZALO";
      const reply = await handleBotWebhook(platform, body);
      sendJson(res, 200, reply, origin);
      return;
    }

    // Static assets (Dashboard UI)
    if (req.method === "GET") {
      const served = await serveStaticFile(res, url.pathname);
      if (served) return;
      const fallbackIndex = await serveStaticFile(res, "/");
      if (fallbackIndex) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Endpoint không tồn tại." } }, origin);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Internal Server Error";
    const status = message === "PAYLOAD_TOO_LARGE" ? 413 : message.includes("JSON") ? 400 : 500;
    sendJson(res, status, { success: false, error: { code: "REQUEST_ERROR", message } }, origin);
  }
});

server.listen(PORT, () => {
  console.log(`[M4 - Web Dashboard & Bot] Running on http://localhost:${PORT}`);
});
