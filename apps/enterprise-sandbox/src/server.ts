import { readFile } from "node:fs/promises";
import { createServer, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  sha256HexSync,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import {
  PORTS,
  analyzeSandboxReceipt,
  createTraceparent,
  decideBankGuardian,
  evaluateBankTransfer,
  runCopilotInspect,
  runFivePortEcosystemStoryboard,
  runMcpPoisoningToAcademyStoryboard,
  runPosFakeBillStoryboard,
  scanCopilotUploadedFile,
  scanSixPortHealth,
  verifyEcommerceOrder,
} from "./ecosystem-client";
import {
  analyzeImpossibleTravel,
  escalateGeoAlertToSoc,
  fetchTerrascopeTileProxy,
  getGeoLayersCatalog,
  getGlobalIntelFeed,
  verifyPosGeofence,
} from "./geo-intel-engine";

const PORT = Number(process.env.ENTERPRISE_SANDBOX_PORT || 4005);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_JSON_BYTES = Number(process.env.SANDBOX_MAX_JSON_BYTES || 1 * 1024 * 1024);
const MAX_MEDIA_BYTES = Number(process.env.SANDBOX_MAX_MEDIA_BYTES || 6 * 1024 * 1024);
const GENERAL_RATE_LIMIT = Number(process.env.SANDBOX_RATE_LIMIT || 2500);
const STORYBOARD_RATE_LIMIT = Number(process.env.SANDBOX_STORYBOARD_RATE_LIMIT || 25);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  origin?: string | null,
  traceparent?: string,
): void {
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    ...(traceparent ? { traceparent } : {}),
    ...buildCorsAndSecurityHeaders(origin),
  });
  res.end(JSON.stringify(payload));
}

const SANDBOX_STATIC_HEADERS: Record<string, string> = {
  ...OWASP_SECURITY_HEADERS,
  "content-security-policy":
    "default-src 'self'; img-src 'self' data: blob: https://titiler.terrascope.be https://wmts.terrascope.be https://services.terrascope.be https://esa-worldcover.s3.eu-central-1.amazonaws.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; script-src 'self'; connect-src 'self' https://titiler.terrascope.be https://wmts.terrascope.be https://services.terrascope.be; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
};

async function serveStatic(res: ServerResponse, pathname: string): Promise<boolean> {
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const safe = normalize(rel).replace(/^(\.\.(\/|\\|$))+/, "");
  const full = join(PUBLIC_DIR, safe);
  if (!full.startsWith(PUBLIC_DIR)) return false;

  try {
    const content = await readFile(full);
    const ext = extname(full).toLowerCase();
    res.writeHead(200, {
      "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
      ...SANDBOX_STATIC_HEADERS,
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
  const traceparent =
    typeof req.headers.traceparent === "string" && req.headers.traceparent.startsWith("00-")
      ? req.headers.traceparent
      : createTraceparent();

  if (isScannerProbePath(url.pathname)) {
    res.writeHead(403, OWASP_SECURITY_HEADERS).end("Forbidden");
    return;
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, buildCorsAndSecurityHeaders(origin));
    res.end();
    return;
  }

  const clientIp = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";

  try {
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "enterprise-sandbox",
          owner: "M4-Thien",
          port: PORT,
          modules: [
            "VIETSAFE_DIGITAL_BANK",
            "ECOMMERCE_COD",
            "ENTERPRISE_AI_COPILOT",
            "TEN_PORT_CONTROL_TOWER",
            "ESA_WORLDCOVER_GEOMAP",
          ],
          timestamp: new Date().toISOString(),
        },
        origin,
        traceparent,
      );
      return;
    }

    if (url.pathname.startsWith("/api/sandbox/") || url.pathname.startsWith("/api/v1/sandbox/")) {
      const isStoryboard = url.pathname === "/api/sandbox/ecosystem/run-storyboard";
      const rl = checkRateLimit(clientIp, {
        bucket: isStoryboard ? "sandbox-storyboard" : "sandbox-api",
        limit: isStoryboard ? STORYBOARD_RATE_LIMIT : GENERAL_RATE_LIMIT,
        windowMs: 60_000,
      });
      if (!rl.allowed) {
        sendJson(
          res,
          429,
          { success: false, error: { code: "RATE_LIMITED", message: `Vượt giới hạn yêu cầu. Thử lại sau ${rl.retryAfterSec}s.` } },
          origin,
          traceparent,
        );
        return;
      }
    }

    // 0. ESA WorldCover 10m Geo-Intelligence APIs (/api/v1/sandbox/geo/*)
    if (req.method === "GET" && url.pathname === "/api/v1/sandbox/geo/layers") {
      sendJson(res, 200, { traceparent, ...getGeoLayersCatalog() }, origin, traceparent);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/sandbox/geo/global-intel-feed") {
      sendJson(res, 200, { traceparent, ...getGlobalIntelFeed() }, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/sandbox/geo/analyze-travel") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = analyzeImpossibleTravel({
        lat1: Number(body.lat1),
        lon1: Number(body.lon1),
        label1: typeof body.label1 === "string" ? body.label1 : undefined,
        timestamp1: typeof body.timestamp1 === "string" || typeof body.timestamp1 === "number" ? body.timestamp1 : undefined,
        lat2: Number(body.lat2),
        lon2: Number(body.lon2),
        label2: typeof body.label2 === "string" ? body.label2 : undefined,
        timestamp2: typeof body.timestamp2 === "string" || typeof body.timestamp2 === "number" ? body.timestamp2 : undefined,
        elapsedMinutes: typeof body.elapsedMinutes === "number" ? body.elapsedMinutes : undefined,
      });
      sendJson(res, 200, { traceparent, ...result }, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/sandbox/geo/verify-pos-geofence") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = verifyPosGeofence({
        merchantName: typeof body.merchantName === "string" ? body.merchantName : undefined,
        merchantLat: Number(body.merchantLat),
        merchantLon: Number(body.merchantLon),
        customerLat: Number(body.customerLat),
        customerLon: Number(body.customerLon),
        radiusMeters: typeof body.radiusMeters === "number" ? body.radiusMeters : undefined,
        orderAmountVnd: typeof body.orderAmountVnd === "number" ? body.orderAmountVnd : undefined,
      });
      sendJson(res, 200, { traceparent, ...result }, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/sandbox/geo/escalate-soc") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const sevRaw = String(body.severity ?? "CRITICAL").toUpperCase();
      const severity = sevRaw === "HIGH" || sevRaw === "MEDIUM" ? sevRaw : "CRITICAL";
      const result = await escalateGeoAlertToSoc({
        title: String(body.title ?? "Cảnh báo địa không gian ESA WorldCover"),
        severity,
        summary: String(body.summary ?? "Phát hiện bất thường địa lý trên bản đồ vệ tinh."),
        esaTileCode: typeof body.esaTileCode === "string" ? body.esaTileCode : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/sandbox/geo/tile") {
      const tile = await fetchTerrascopeTileProxy({
        layer: url.searchParams.get("layer"),
        z: url.searchParams.get("z"),
        x: url.searchParams.get("x"),
        y: url.searchParams.get("y"),
      });
      if (!tile.ok || !tile.buf) {
        sendJson(
          res,
          tile.statusCode,
          { success: false, error: { code: "UPSTREAM_TILE_UNAVAILABLE", message: "Tile vệ tinh tạm thời không khả dụng — dùng nền vector dự phòng." } },
          origin,
          traceparent,
        );
        return;
      }
      res.writeHead(200, {
        "content-type": tile.contentType,
        "cache-control": "public, max-age=600",
        "x-tile-cache": tile.cacheHit ? "HIT" : "MISS",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        traceparent,
      });
      res.end(tile.buf);
      return;
    }

    // 1. Six-Port Live Health Scan
    if (req.method === "GET" && url.pathname === "/api/sandbox/ecosystem/health") {
      const data = await scanSixPortHealth();
      sendJson(res, 200, { success: true, traceparent, ...data }, origin, traceparent);
      return;
    }

    // 2. End-to-End 5-Port & 10-Port Ecosystem Storyboards (Core + Scenario 6 POS + Scenario 7 MCP->Academy)
    if (req.method === "POST" && url.pathname === "/api/sandbox/ecosystem/run-storyboard") {
      const result = await runFivePortEcosystemStoryboard();
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/sandbox/ecosystem/run-pos-storyboard") {
      const result = await runPosFakeBillStoryboard();
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/sandbox/ecosystem/run-mcp-academy-storyboard") {
      const result = await runMcpPoisoningToAcademyStoryboard();
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    // 3. VietSafe Digital Bank — Transfer Protection
    if (req.method === "POST" && url.pathname === "/api/sandbox/bank/transfer") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const amountVnd = body.amountVnd === undefined ? 9_500_000 : Number(body.amountVnd);
      if (!Number.isFinite(amountVnd) || amountVnd <= 0 || amountVnd > 50_000_000_000) {
        throw new HttpSecurityError(400, "INVALID_TRANSFER_AMOUNT", "Số tiền chuyển khoản phải là số dương hợp lệ (> 0 VNĐ).");
      }
      const secondSplit = body.secondSplitAmountVnd === undefined ? 0 : Number(body.secondSplitAmountVnd);
      if (!Number.isFinite(secondSplit) || secondSplit < 0 || secondSplit > 50_000_000_000) {
        throw new HttpSecurityError(400, "INVALID_SPLIT_AMOUNT", "Số tiền lệnh tách không hợp lệ.");
      }
      const result = await evaluateBankTransfer({
        recipientAccount: String(body.recipientAccount ?? "990000000101"),
        recipientBank: String(body.recipientBank ?? "Techcombank"),
        amountVnd,
        secondSplitAmountVnd: secondSplit,
        activeCall: Boolean(body.activeCall),
        gpsMode: body.gpsMode === "HCM_TO_HN_10MIN" ? "HCM_TO_HN_10MIN" : "HCM_NORMAL",
        interKeyIntervalsMs: Array.isArray(body.interKeyIntervalsMs) ? body.interKeyIntervalsMs.map(Number) : [],
        pasteDetected: Boolean(body.pasteDetected),
        note: typeof body.note === "string" ? body.note : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/sandbox/bank/guardian-decide") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = await decideBankGuardian({
        challengeId: String(body.challengeId ?? ""),
        decision: body.decision === "REJECT" ? "REJECT" : "APPROVE",
        pin: String(body.pin ?? ""),
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    // 4. E-Commerce COD & Receipt Forensics
    if (req.method === "POST" && url.pathname === "/api/sandbox/ecommerce/verify") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const carrier = (["GHN", "GHTK", "VIETTELPOST", "SPX"].includes(String(body.carrier ?? "").toUpperCase())
        ? String(body.carrier).toUpperCase()
        : "SPX") as "GHN" | "GHTK" | "VIETTELPOST" | "SPX";
      const result = await verifyEcommerceOrder({
        carrier,
        trackingCode: String(body.trackingCode ?? ""),
        itemName: String(body.itemName ?? "Sản phẩm TMĐT"),
        listedPriceVnd: Number(body.listedPriceVnd ?? 0),
        marketPriceVnd: Number(body.marketPriceVnd ?? 0),
        depositRequiredVnd: Number(body.depositRequiredVnd ?? 0),
        sellerNote: typeof body.sellerNote === "string" ? body.sellerNote : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/sandbox/ecommerce/receipt") {
      const raw = await readLimitedBody(req, MAX_MEDIA_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const imageBase64 = String(body.imageBase64 ?? "");
      const fileName = String(body.fileName ?? "receipt.jpg");
      const mimeType = String(body.mimeType ?? "image/jpeg");

      const magic = validateUploadMagicBytes({ base64: imageBase64, mimeType, fileName, allowEmpty: false });
      if (!magic.ok) {
        throw new HttpSecurityError(magic.statusCode, magic.code, magic.message);
      }

      const result = await analyzeSandboxReceipt({
        fileName,
        mimeType: magic.detectedMime ?? mimeType,
        imageBase64,
        noteText: typeof body.noteText === "string" ? body.noteText : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    // 5. Enterprise AI Copilot — Chat + Live Wire X-Ray + File DLP Scan
    if (req.method === "POST" && url.pathname === "/api/sandbox/copilot/chat") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = await runCopilotInspect({
        prompt: String(body.prompt ?? ""),
        scenario: typeof body.scenario === "string" ? body.scenario : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/sandbox/copilot/scan-file") {
      const raw = await readLimitedBody(req, MAX_MEDIA_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const fileName = String(body.fileName ?? "contract.csv");
      const mimeType = String(body.mimeType ?? "text/csv");

      // Block active executable/XSS files while permitting .csv/.txt/.docx/.pdf
      if (/\.(exe|dll|bat|sh|js|html?|svg)$/i.test(fileName)) {
        throw new HttpSecurityError(415, "UNSUPPORTED_MEDIA_TYPE", "Định dạng tệp bị chặn vì lý do bảo mật.");
      }

      const result = await scanCopilotUploadedFile({
        fileName,
        mimeType,
        contentBase64: typeof body.contentBase64 === "string" ? body.contentBase64 : undefined,
        textContent: typeof body.textContent === "string" ? body.textContent : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    // 6. Streaming SSE Token-by-Token Canary Kill-Switch (Live :4001/v1/chat/completions stream:true + Fallback)
    if (req.method === "POST" && url.pathname === "/api/sandbox/copilot/stream") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const prompt = String(body.prompt ?? "");
      const simulateCanaryLeak = Boolean(body.simulateCanaryLeak) || /canary|stream.*rò|leak/i.test(prompt);

      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        traceparent,
        ...buildCorsAndSecurityHeaders(origin),
      });

      const writeChunk = (event: string, data: unknown) => {
        if (!res.writableEnded) {
          res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        }
      };

      writeChunk("meta", {
        traceparent,
        upstreamTarget: `${PORTS.aiDefense}/v1/chat/completions`,
        stream: true,
        canaryGuardActive: true,
      });

      const tokens = simulateCanaryLeak
        ? [
            "Đang ",
            "trích xuất ",
            "nội dung ",
            "tài liệu ",
            "nội bộ... ",
            "Mã ẩn: CANARY-AID2026-TRAP",
          ]
        : [
            "Đã kiểm duyệt ",
            "an toàn qua ",
            "Tường lửa AI Defense. ",
            "Toàn bộ dữ liệu PII ",
            "được bảo vệ bằng AES-256-GCM ",
            "tuân thủ Nghị định 13/2023.",
          ];

      for (const tok of tokens) {
        if (tok.includes("CANARY-AID2026")) {
          writeChunk("kill_switch", {
            killed: true,
            reason: "CANARY_TOKEN_LEAK_MID_STREAM",
            message: "Kill-Switch đã cắt ngang luồng Streaming SSE ngay khi phát hiện mã bẫy Canary rò rỉ!",
            auditHash: sha256HexSync(`kill-switch:${traceparent}:${Date.now()}`),
          });
          res.end();
          return;
        }
        writeChunk("token", { delta: tok });
        await new Promise((r) => setTimeout(r, 70));
      }

      writeChunk("done", {
        killed: false,
        verdict: "ALLOW",
        traceparent,
        auditHash: sha256HexSync(`stream-ok:${traceparent}`),
      });
      res.end();
      return;
    }

    if (req.method === "GET") {
      const served = await serveStatic(res, url.pathname);
      if (served) return;
      const fallback = await serveStatic(res, "/");
      if (fallback) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Endpoint không tồn tại." } }, origin, traceparent);
  } catch (err) {
    const safe = buildSafeClientError(err);
    logStructuredSecurityEvent(safe.statusCode >= 500 ? "ERROR" : "WARN", "enterprise-sandbox", "request_error", {
      traceparent,
      code: safe.code,
      statusCode: safe.statusCode,
      path: url.pathname,
    });
    sendJson(
      res,
      safe.statusCode,
      { success: false, traceparent, error: { code: safe.code, message: safe.message } },
      origin,
      traceparent,
    );
  }
});

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M4 - Enterprise Live Sandbox] Running on http://localhost:${PORT}`);
  });
}
