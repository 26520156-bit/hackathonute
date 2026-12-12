import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  buildStateCookieHeader,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseCookieHeader,
  parseJsonObjectBody,
  readLimitedBody,
  signCookieState,
  verifyCookieState,
} from "@hackathon/security-core";
import { BiometricAndPinVault, type EnrolledFaceRecord, type EnrolledPinRecord, verifyAuthProofToken } from "./biometric-pin-vault";
import { ConsentAndDeviceGuard, detectDeviceProfile } from "./consent-and-device-guard";
import { ScreenVisionAnalyzer, getGuardianAiStatus, testGuardianAiKey } from "./screen-vision-analyzer";
import { GuardianWalStore } from "./wal-store";

const PORT = Number(process.env.SCREEN_GUARDIAN_PORT || 4012);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_JSON_BYTES = Number(process.env.SCREEN_GUARDIAN_MAX_JSON_BYTES || 1 * 1024 * 1024);
const MAX_FRAME_BYTES = Number(process.env.SCREEN_GUARDIAN_MAX_FRAME_BYTES || 6 * 1024 * 1024);
const GENERAL_RATE_LIMIT = Number(process.env.SCREEN_GUARDIAN_RATE_LIMIT || 3000);
const SENSITIVE_AUTH_RATE_LIMIT = Number(process.env.SCREEN_GUARDIAN_AUTH_RATE_LIMIT || 120);

const wal = new GuardianWalStore();
const consentGuard = new ConsentAndDeviceGuard(wal);
const visionAnalyzer = new ScreenVisionAnalyzer(consentGuard, wal);
const vault = new BiometricAndPinVault(wal);

const metrics = {
  requestsTotal: 0,
  consentAllows: 0,
  consentDenies: 0,
  consentRevokes: 0,
  framesAnalyzed: 0,
  piiAlerts: 0,
  faceEnrolls: 0,
  faceVerifiesPass: 0,
  faceVerifiesFail: 0,
  pinSetups: 0,
  pinVerifiesPass: 0,
  pinVerifiesFail: 0,
  pinRecoveries: 0,
  hostPairs: 0,
  hostEvents: 0,
  startedAtMs: Date.now(),
};

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function createTraceparent(): string {
  return `00-${randomBytes(16).toString("hex")}-${randomBytes(8).toString("hex")}-01`;
}

function buildGuardianCorsHeaders(origin?: string | null): Record<string, string> {
  const base = buildCorsAndSecurityHeaders(origin);
  return {
    ...base,
    "Access-Control-Allow-Headers": `${base["Access-Control-Allow-Headers"]}, X-AI-Api-Key, X-AI-Provider, X-Consent-Token, X-Agent-Token`,
  };
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  origin?: string | null,
  traceparent?: string,
  extraCookies?: string[],
): void {
  const headers: Record<string, string | string[]> = {
    "content-type": "application/json; charset=utf-8",
    ...(traceparent ? { traceparent } : {}),
    ...buildGuardianCorsHeaders(origin),
  };
  if (extraCookies && extraCookies.length > 0) {
    headers["set-cookie"] = extraCookies.length === 1 ? extraCookies[0] : extraCookies;
  }
  res.writeHead(statusCode, headers);
  res.end(JSON.stringify(payload));
}

function hydrateVaultFromCookies(cookieHeader: string | string[] | undefined): void {
  const cookies = parseCookieHeader(cookieHeader);
  const pinRec = verifyCookieState<EnrolledPinRecord>("sg-pin", cookies.sg_pin_vault);
  if (pinRec) vault.importPinRecord(pinRec);
  const faceRec = verifyCookieState<EnrolledFaceRecord>("sg-face", cookies.sg_face_vault);
  if (faceRec) vault.importFaceRecord(faceRec);
}

function buildPinCookie(userId?: string | null): string[] {
  const rec = vault.exportPinRecord(userId);
  if (!rec) return [];
  return [buildStateCookieHeader("sg_pin_vault", signCookieState("sg-pin", rec, 7 * 24 * 60 * 60_000), 7 * 24 * 3600)];
}

function buildFaceCookie(userId?: string | null): string[] {
  const rec = vault.exportFaceRecord(userId);
  if (!rec) return [];
  return [buildStateCookieHeader("sg_face_vault", signCookieState("sg-face", rec, 7 * 24 * 60 * 60_000), 7 * 24 * 3600)];
}

// Static UI needs camera=(self) & display-capture=(self) for explicit user-approved getUserMedia / getDisplayMedia
const GUARDIAN_STATIC_HEADERS: Record<string, string> = {
  ...OWASP_SECURITY_HEADERS,
  "Permissions-Policy": "camera=(self), display-capture=(self), geolocation=(), payment=(), usb=()",
  "Content-Security-Policy":
    "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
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
      ...GUARDIAN_STATIC_HEADERS,
    });
    res.end(content);
    return true;
  } catch {
    return false;
  }
}

function readHeader(reqHeaders: Record<string, string | string[] | undefined>, name: string): string | null {
  const v = reqHeaders[name.toLowerCase()] ?? reqHeaders[name];
  if (Array.isArray(v)) return v[0] ?? null;
  return typeof v === "string" ? v : null;
}

function buildOpenApiSpec(): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "VietShield Screen Guardian & Biometric/PIN API",
      version: "1.0.0",
      description:
        "Zero-Stealth Live Screen Protection with explicit ALLOW/DENY Consent Ledger (SHA-256), CV/AI Vision PII Guard, Mobile 64-D Face Biometric + Liveness, Desktop scrypt PIN + Personal-Info Recovery, and Opt-In Host Companion Agent.",
    },
    servers: [{ url: `http://localhost:${PORT}` }],
    paths: {
      "/health": { get: { summary: "Service health & WAL integrity status" } },
      "/metrics": { get: { summary: "Prometheus text exposition metrics" } },
      "/api/v1/guardian/ai/status": { get: { summary: "Inspect configured AI providers (Gemini/OpenAI/Anthropic/Groq, zero key exposure)" } },
      "/api/v1/guardian/ai/test-key": { post: { summary: "Live ping test for BYOK or server AI API key (zero logging/persistence)" } },
      "/api/v1/guardian/device-profile": { get: { summary: "Detect MOBILE_PHONE vs DESKTOP_LAPTOP & auth policy" } },
      "/api/v1/guardian/consent/decide": { post: { summary: "Record explicit ALLOW/DENY consent and issue 30m HMAC token" } },
      "/api/v1/guardian/consent/revoke": { post: { summary: "Instantly revoke active consent tokens & disconnect host agents" } },
      "/api/v1/guardian/consent/status": { get: { summary: "Inspect session consent scopes" } },
      "/api/v1/guardian/screen/analyze-frame": { post: { summary: "Analyze captured screen frame + form context (requires ALLOW consent)" } },
      "/api/v1/guardian/action/authorize": { post: { summary: "Finalize 2-step PII sharing confirmation with Face or PIN proof token" } },
      "/api/v1/guardian/face/enroll": { post: { summary: "Enroll 64-D L2-normalized face descriptor with Liveness check (zero raw image)" } },
      "/api/v1/guardian/face/verify": { post: { summary: "Verify live face cosine similarity (>=0.86) + anti-photo Liveness" } },
      "/api/v1/guardian/face/status": { get: { summary: "Check enrolled face descriptor status" } },
      "/api/v1/guardian/pin/setup": { post: { summary: "Configure 6-digit scrypt PIN & 5 scrypt-hashed personal recovery fields" } },
      "/api/v1/guardian/pin/verify": { post: { summary: "Verify 6-digit PIN (constant-time, 5-min lock after 3 failures -> 423)" } },
      "/api/v1/guardian/pin/recover": { post: { summary: "Recover forgotten PIN by verifying all 5 personal fields (constant-time, zero oracle)" } },
      "/api/v1/guardian/pin/status": { get: { summary: "Check PIN setup & lockout status" } },
      "/api/v1/guardian/host/pairing-code": { post: { summary: "Generate 6-digit 5-min pairing code for Opt-In Host Companion Agent" } },
      "/api/v1/guardian/host/pair": { post: { summary: "Pair Host Companion Agent with 6-digit code" } },
      "/api/v1/guardian/host/telemetry": { post: { summary: "Submit PII-redacted host telemetry event" } },
      "/api/v1/guardian/host/disconnect": { post: { summary: "Emergency disconnect Host Companion Agent" } },
      "/api/v1/guardian/host/status": { get: { summary: "List connected Host Companion Agents" } },
      "/api/v1/guardian/audit/ledger": { get: { summary: "Read recent SHA-256 Consent & Security Audit Ledger entries" } },
      "/api/v1/guardian/audit/verify": { get: { summary: "Verify SHA-256 hash chain integrity" } },
      "/api/v1/guardian/events": { get: { summary: "Live Server-Sent Events stream for alerts, consent & host agent" } },
    },
  };
}

function buildDocsHtml(): string {
  return `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Screen Guardian API Explorer (:4012)</title>
<style>
  body { font-family: "Segoe UI", system-ui, sans-serif; background: #fafaf8; color: #111827; margin: 0; padding: 28px; line-height: 1.55; }
  .wrap { max-width: 960px; margin: 0 auto; }
  h1 { margin: 0 0 8px; font-size: 24px; }
  p { color: #4b5563; margin: 0 0 18px; }
  .card { background: #fff; border: 1px solid #e6e4df; border-radius: 10px; padding: 16px; margin-bottom: 12px; }
  code { font-family: Consolas, monospace; background: #f3f4f6; padding: 2px 6px; border-radius: 4px; font-size: 13px; }
  .row { display: flex; justify-content: space-between; gap: 10px; padding: 8px 0; border-bottom: 1px solid #f0eee9; font-size: 14px; }
  .row:last-child { border-bottom: none; }
  .method { font-weight: 700; color: #1e4f8f; min-width: 54px; display: inline-block; }
  a { color: #1e4f8f; text-decoration: none; font-weight: 600; }
</style>
</head>
<body>
<div class="wrap">
  <h1>VietShield Screen Guardian API Explorer (Port ${PORT})</h1>
  <p>Zero-Stealth Consent Ledger · Live Screen CV/Vision PII Shield · Mobile Face Biometric + Liveness · Desktop scrypt PIN + Recovery</p>
  <p><a href="/">← Quay lại Giao diện Screen Guardian</a> · <a href="/openapi.json">OpenAPI 3.1 JSON</a> · <a href="/metrics">Prometheus /metrics</a> · <a href="/health">/health</a></p>
  <div class="card">
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/consent/decide</code></span><span>Cấp phép tường minh ALLOW / DENY</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/consent/revoke</code></span><span>Tắt &amp; thu hồi quyền ngay lập tức</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/screen/analyze-frame</code></span><span>Phân tích khung hình màn hình &amp; form PII (yêu cầu ALLOW)</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/action/authorize</code></span><span>Mở khóa chia sẻ PII sau xác thực Khuôn mặt / PIN</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/face/enroll</code></span><span>Đăng ký vector khuôn mặt 64 chiều + Liveness (0 lưu ảnh thô)</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/face/verify</code></span><span>Xác thực khuôn mặt Cosine &ge; 0.86 + chống ảnh tĩnh</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/pin/setup</code></span><span>Cài đặt Mã PIN 6 số scrypt + 5 trường khôi phục băm scrypt</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/pin/verify</code></span><span>Xác thực PIN hằng thời gian (khóa 5 phút sau 3 lần sai)</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/pin/recover</code></span><span>Khôi phục PIN khi quên bằng hồ sơ cá nhân đã đăng ký</span></div>
    <div class="row"><span><span class="method">POST</span> <code>/api/v1/guardian/host/pairing-code</code></span><span>Sinh mã ghép nối 6 chữ số cho Host Companion Agent</span></div>
    <div class="row"><span><span class="method">GET</span> <code>/api/v1/guardian/audit/verify</code></span><span>Kiểm chứng toàn vẹn chuỗi kiểm toán SHA-256</span></div>
    <div class="row"><span><span class="method">GET</span> <code>/api/v1/guardian/events</code></span><span>Luồng SSE cảnh báo &amp; trạng thái thời gian thực</span></div>
  </div>
</div>
</body>
</html>`;
}

function buildPrometheusMetrics(): string {
  const uptimeSec = Math.floor((Date.now() - metrics.startedAtMs) / 1000);
  const walStats = wal.verifyIntegrity();
  const visionStats = visionAnalyzer.getStats();
  return [
    "# HELP screen_guardian_requests_total Total HTTP requests handled by Screen Guardian",
    "# TYPE screen_guardian_requests_total counter",
    `screen_guardian_requests_total ${metrics.requestsTotal}`,
    "# HELP screen_guardian_consent_decisions_total Consent decisions recorded",
    "# TYPE screen_guardian_consent_decisions_total counter",
    `screen_guardian_consent_decisions_total{decision="allow"} ${metrics.consentAllows}`,
    `screen_guardian_consent_decisions_total{decision="deny"} ${metrics.consentDenies}`,
    `screen_guardian_consent_decisions_total{decision="revoke"} ${metrics.consentRevokes}`,
    "# HELP screen_guardian_frames_analyzed_total Screen frames analyzed with ALLOW consent",
    "# TYPE screen_guardian_frames_analyzed_total counter",
    `screen_guardian_frames_analyzed_total ${visionStats.framesAnalyzed}`,
    "# HELP screen_guardian_pii_alerts_total Sensitive PII screen/form alerts triggered",
    "# TYPE screen_guardian_pii_alerts_total counter",
    `screen_guardian_pii_alerts_total ${visionStats.alertsTriggered}`,
    "# HELP screen_guardian_face_verifications_total Face biometric verifications",
    "# TYPE screen_guardian_face_verifications_total counter",
    `screen_guardian_face_verifications_total{outcome="pass"} ${metrics.faceVerifiesPass}`,
    `screen_guardian_face_verifications_total{outcome="fail"} ${metrics.faceVerifiesFail}`,
    "# HELP screen_guardian_pin_verifications_total Desktop scrypt PIN verifications",
    "# TYPE screen_guardian_pin_verifications_total counter",
    `screen_guardian_pin_verifications_total{outcome="pass"} ${metrics.pinVerifiesPass}`,
    `screen_guardian_pin_verifications_total{outcome="fail"} ${metrics.pinVerifiesFail}`,
    "# HELP screen_guardian_pin_recoveries_total Successful forgotten-PIN recoveries",
    "# TYPE screen_guardian_pin_recoveries_total counter",
    `screen_guardian_pin_recoveries_total ${metrics.pinRecoveries}`,
    "# HELP screen_guardian_wal_entries_total Total SHA-256 hash-chained WAL entries",
    "# TYPE screen_guardian_wal_entries_total gauge",
    `screen_guardian_wal_entries_total ${walStats.totalEntries}`,
    "# HELP screen_guardian_wal_chain_valid Whether SHA-256 audit chain is intact (1=valid,0=tampered)",
    "# TYPE screen_guardian_wal_chain_valid gauge",
    `screen_guardian_wal_chain_valid ${walStats.valid ? 1 : 0}`,
    "# HELP screen_guardian_uptime_seconds Service uptime in seconds",
    "# TYPE screen_guardian_uptime_seconds gauge",
    `screen_guardian_uptime_seconds ${uptimeSec}`,
    "",
  ].join("\n");
}

const server = createServer(async (req, res) => {
  metrics.requestsTotal += 1;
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
    res.writeHead(204, buildGuardianCorsHeaders(origin));
    res.end();
    return;
  }

  const clientIp = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";

  try {
    // -------------------------------------------------------------------------
    // OBSERVABILITY: /health, /metrics, /openapi.json, /docs
    // -------------------------------------------------------------------------
    if (req.method === "GET" && url.pathname === "/health") {
      const chain = wal.verifyIntegrity();
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "screen-guardian",
          owner: "M4-Thien",
          port: PORT,
          zeroStealthEnforced: true,
          zeroPlaintextSecrets: true,
          zeroRawFaceStorage: true,
          auditChainValid: chain.valid,
          auditEntries: chain.totalEntries,
          headHash: chain.headHash,
          timestamp: new Date().toISOString(),
        },
        origin,
        traceparent,
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/metrics") {
      res.writeHead(200, {
        "content-type": "text/plain; version=0.0.4; charset=utf-8",
        ...OWASP_SECURITY_HEADERS,
        traceparent,
      });
      res.end(buildPrometheusMetrics());
      return;
    }

    if (req.method === "GET" && url.pathname === "/openapi.json") {
      sendJson(res, 200, buildOpenApiSpec(), origin, traceparent);
      return;
    }

    if (req.method === "GET" && url.pathname === "/docs") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        ...GUARDIAN_STATIC_HEADERS,
        traceparent,
      });
      res.end(buildDocsHtml());
      return;
    }

    // -------------------------------------------------------------------------
    // RATE LIMITING FOR ALL API ROUTES
    // -------------------------------------------------------------------------
    if (url.pathname.startsWith("/api/v1/guardian/")) {
      const isSensitiveAuth =
        url.pathname === "/api/v1/guardian/pin/verify" ||
        url.pathname === "/api/v1/guardian/pin/recover" ||
        url.pathname === "/api/v1/guardian/face/verify" ||
        url.pathname === "/api/v1/guardian/host/pair";

      const rl = checkRateLimit(clientIp, {
        bucket: isSensitiveAuth ? "screen-guardian-auth" : "screen-guardian-api",
        limit: isSensitiveAuth ? SENSITIVE_AUTH_RATE_LIMIT : GENERAL_RATE_LIMIT,
        windowMs: 60_000,
      });
      if (!rl.allowed) {
        sendJson(
          res,
          429,
          {
            success: false,
            error: {
              code: "RATE_LIMITED",
              message: `Vượt giới hạn tốc độ yêu cầu. Vui lòng thử lại sau ${rl.retryAfterSec} giây.`,
            },
          },
          origin,
          traceparent,
        );
        return;
      }
    }

    // -------------------------------------------------------------------------
    // SHARED AI API KEY STATUS & LIVE PING TEST (ZERO KEY PERSISTENCE)
    // -------------------------------------------------------------------------
    if (req.method === "GET" && url.pathname === "/api/v1/guardian/ai/status") {
      sendJson(res, 200, { success: true, ...getGuardianAiStatus() }, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/ai/test-key") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const byokKey = readHeader(req.headers, "x-ai-api-key");
      const provider =
        typeof body.provider === "string"
          ? body.provider
          : readHeader(req.headers, "x-ai-provider") ?? "auto";
      const ping = await testGuardianAiKey({ provider, byokApiKey: byokKey });
      sendJson(res, 200, { success: true, ...ping }, origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // LIVE SSE STREAM
    // -------------------------------------------------------------------------
    if (req.method === "GET" && url.pathname === "/api/v1/guardian/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        traceparent,
        ...buildCorsAndSecurityHeaders(origin),
      });

      const writeEvent = (event: string, data: Record<string, unknown>) => {
        if (!res.writableEnded) {
          res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        }
      };

      writeEvent("connected", {
        service: "screen-guardian",
        port: PORT,
        zeroStealth: true,
        timestamp: new Date().toISOString(),
      });

      const unsub = consentGuard.subscribe((event, data) => writeEvent(event, data));
      const hb = setInterval(() => {
        if (!res.writableEnded) res.write(`: heartbeat ${Date.now()}\n\n`);
      }, 20_000);

      req.on("close", () => {
        clearInterval(hb);
        unsub();
      });
      return;
    }

    // -------------------------------------------------------------------------
    // DEVICE PROFILE & CONSENT PORTAL (ALLOW / DENY / REVOKE)
    // -------------------------------------------------------------------------
    if (req.method === "GET" && url.pathname === "/api/v1/guardian/device-profile") {
      const override = url.searchParams.get("override");
      const profile = detectDeviceProfile(req.headers["user-agent"], override);
      sendJson(res, 200, { success: true, ...profile }, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/consent/decide") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = consentGuard.decideConsent({
        sessionId: typeof body.sessionId === "string" ? body.sessionId : undefined,
        userId: typeof body.userId === "string" ? body.userId : undefined,
        deviceType: typeof body.deviceType === "string" ? body.deviceType : undefined,
        decision: String(body.decision ?? ""),
        scopes: body.scopes,
        userAgent: req.headers["user-agent"] ?? null,
        reason: typeof body.reason === "string" ? body.reason : undefined,
      });
      if (result.decision === "ALLOW") metrics.consentAllows += 1;
      else metrics.consentDenies += 1;
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/consent/revoke") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const consentToken =
        (typeof body.consentToken === "string" ? body.consentToken : null) ??
        readHeader(req.headers, "x-consent-token");
      const result = consentGuard.revokeConsent({
        sessionId: typeof body.sessionId === "string" ? body.sessionId : undefined,
        consentToken: consentToken ?? undefined,
        reason: typeof body.reason === "string" ? body.reason : undefined,
      });
      metrics.consentRevokes += 1;
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/guardian/consent/status") {
      const sessionId = url.searchParams.get("sessionId");
      const status = consentGuard.getSessionStatus(sessionId);
      sendJson(res, 200, { success: true, found: Boolean(status), session: status }, origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // LIVE SCREEN CAPTURE & VISION PII ANALYZER (STRICT ALLOW GATE)
    // -------------------------------------------------------------------------
    if (req.method === "POST" && url.pathname === "/api/v1/guardian/screen/analyze-frame") {
      const raw = await readLimitedBody(req, MAX_FRAME_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const consentToken =
        (typeof body.consentToken === "string" ? body.consentToken : null) ??
        readHeader(req.headers, "x-consent-token");
      const byokApiKey = readHeader(req.headers, "x-ai-api-key");
      const byokProvider = readHeader(req.headers, "x-ai-provider");

      const result = await visionAnalyzer.analyzeFrame({
        consentToken,
        frameBase64: typeof body.frameBase64 === "string" ? body.frameBase64 : undefined,
        mimeType: typeof body.mimeType === "string" ? body.mimeType : undefined,
        fileName: typeof body.fileName === "string" ? body.fileName : undefined,
        pageUrl: typeof body.pageUrl === "string" ? body.pageUrl : undefined,
        pageTitle: typeof body.pageTitle === "string" ? body.pageTitle : undefined,
        visibleText: typeof body.visibleText === "string" ? body.visibleText : undefined,
        focusedFieldName: typeof body.focusedFieldName === "string" ? body.focusedFieldName : undefined,
        typedPreview: typeof body.typedPreview === "string" ? body.typedPreview : undefined,
        deviceTypeOverride: typeof body.deviceTypeOverride === "string" ? body.deviceTypeOverride : undefined,
        clientMetrics:
          body.clientMetrics && typeof body.clientMetrics === "object"
            ? (body.clientMetrics as Record<string, number>)
            : undefined,
        useAiVision: body.useAiVision === false ? false : true,
        byokApiKey,
        byokProvider,
      });
      metrics.framesAnalyzed += 1;
      if (result.requiresTwoStepConfirmation) metrics.piiAlerts += 1;
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/action/authorize") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const challengeId = String(body.challengeId ?? "").trim();
      const userConfirmedShare = Boolean(body.userConfirmedShare);
      const proofToken =
        (typeof body.authProofToken === "string" ? body.authProofToken : null) ??
        readHeader(req.headers, "x-auth-proof");
      const proofClaims = verifyAuthProofToken(proofToken);

      const result = visionAnalyzer.resolvePiiShareChallenge({
        challengeId,
        userConfirmedShare,
        authProofUserId: proofClaims?.userId,
        authMethod: proofClaims?.method,
        authProofDetail: proofClaims ? `${proofClaims.method}:${proofClaims.score}` : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // MOBILE FACE BIOMETRIC ENROLLMENT & LIVENESS VERIFICATION
    // -------------------------------------------------------------------------
    if (url.pathname.startsWith("/api/v1/guardian/face/") || url.pathname.startsWith("/api/v1/guardian/pin/")) {
      hydrateVaultFromCookies(req.headers.cookie);
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/face/enroll") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const userId = typeof body.userId === "string" ? body.userId : undefined;
      const result = vault.enrollFace({
        userId,
        frameVectors: body.frameVectors,
        blinkDetected: Boolean(body.blinkDetected),
        authProofToken: (typeof body.authProofToken === "string" ? body.authProofToken : null) ?? readHeader(req.headers, "x-auth-proof"),
      });
      metrics.faceEnrolls += 1;
      sendJson(res, 200, result, origin, traceparent, buildFaceCookie(userId));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/face/verify") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const userId = typeof body.userId === "string" ? body.userId : undefined;
      const out = vault.verifyFace({
        userId,
        frameVectors: body.frameVectors,
        blinkDetected: Boolean(body.blinkDetected),
      });
      if (out.statusCode === 200) metrics.faceVerifiesPass += 1;
      else metrics.faceVerifiesFail += 1;
      sendJson(res, out.statusCode, out.body, origin, traceparent, buildFaceCookie(userId));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/guardian/face/status") {
      const userId = url.searchParams.get("userId");
      sendJson(res, 200, vault.getFaceStatus(userId), origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // DESKTOP SCRYPT 6-DIGIT PIN SETUP, VERIFY & PERSONAL-INFO RECOVERY
    // -------------------------------------------------------------------------
    if (req.method === "POST" && url.pathname === "/api/v1/guardian/pin/setup") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const userId = typeof body.userId === "string" ? body.userId : undefined;
      const result = vault.setupPin({
        userId,
        pin: String(body.pin ?? ""),
        fullName: String(body.fullName ?? ""),
        dateOfBirth: String(body.dateOfBirth ?? ""),
        phoneOrCccdLast4: String(body.phoneOrCccdLast4 ?? ""),
        email: String(body.email ?? ""),
        securityQuestion: typeof body.securityQuestion === "string" ? body.securityQuestion : undefined,
        securityAnswer: String(body.securityAnswer ?? ""),
      });
      metrics.pinSetups += 1;
      sendJson(res, 200, result, origin, traceparent, buildPinCookie(userId));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/pin/verify") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const userId = typeof body.userId === "string" ? body.userId : undefined;
      const out = vault.verifyPin({
        userId,
        pin: String(body.pin ?? ""),
      });
      if (out.statusCode === 200) metrics.pinVerifiesPass += 1;
      else metrics.pinVerifiesFail += 1;
      sendJson(res, out.statusCode, out.body, origin, traceparent, buildPinCookie(userId));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/pin/recover") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const userId = typeof body.userId === "string" ? body.userId : undefined;
      const out = vault.recoverPin({
        userId,
        fullName: String(body.fullName ?? ""),
        dateOfBirth: String(body.dateOfBirth ?? ""),
        phoneOrCccdLast4: String(body.phoneOrCccdLast4 ?? ""),
        email: String(body.email ?? ""),
        securityAnswer: String(body.securityAnswer ?? ""),
        newPin: String(body.newPin ?? ""),
      });
      if (out.statusCode === 200) {
        metrics.pinRecoveries += 1;
        consentGuard.emit("pin_recovered", {
          userId: body.userId ?? "demo-citizen-vn",
          auditHash: out.body.auditHash,
          timestamp: new Date().toISOString(),
        });
      }
      sendJson(res, out.statusCode, out.body, origin, traceparent, buildPinCookie(userId));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/guardian/pin/status") {
      const userId = url.searchParams.get("userId");
      sendJson(res, 200, vault.getPinStatus(userId), origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // OPT-IN LOCAL HOST COMPANION AGENT PAIRING & TELEMETRY
    // -------------------------------------------------------------------------
    if (req.method === "POST" && url.pathname === "/api/v1/guardian/host/pairing-code") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const consentToken =
        (typeof body.consentToken === "string" ? body.consentToken : null) ??
        readHeader(req.headers, "x-consent-token");
      const result = consentGuard.createHostPairingCode(consentToken);
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/host/pair") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = consentGuard.pairHostAgent({
        pairingCode: String(body.pairingCode ?? ""),
        hostName: typeof body.hostName === "string" ? body.hostName : undefined,
        platform: typeof body.platform === "string" ? body.platform : undefined,
        agentVersion: typeof body.agentVersion === "string" ? body.agentVersion : undefined,
      });
      metrics.hostPairs += 1;
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/host/telemetry") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const agentToken =
        (typeof body.agentToken === "string" ? body.agentToken : null) ??
        readHeader(req.headers, "x-agent-token");
      const result = consentGuard.ingestHostTelemetry(agentToken, {
        category: typeof body.category === "string" ? body.category : undefined,
        windowTitle: typeof body.windowTitle === "string" ? body.windowTitle : undefined,
        url: typeof body.url === "string" ? body.url : undefined,
        clipboardSample: typeof body.clipboardSample === "string" ? body.clipboardSample : undefined,
        detectedTypes: body.detectedTypes,
        cpuLoadPercent: typeof body.cpuLoadPercent === "number" ? body.cpuLoadPercent : undefined,
      });
      metrics.hostEvents += 1;
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/guardian/host/disconnect") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = consentGuard.disconnectHostAgent({
        agentId: typeof body.agentId === "string" ? body.agentId : undefined,
        sessionId: typeof body.sessionId === "string" ? body.sessionId : undefined,
        reason: typeof body.reason === "string" ? body.reason : undefined,
      });
      sendJson(res, 200, result, origin, traceparent);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/guardian/host/status") {
      const sessionId = url.searchParams.get("sessionId");
      const agents = consentGuard.listHostAgents(sessionId);
      sendJson(
        res,
        200,
        {
          success: true,
          totalAgents: agents.length,
          activeAgents: agents.filter((a) => a.active).length,
          agents,
        },
        origin,
        traceparent,
      );
      return;
    }

    // -------------------------------------------------------------------------
    // CONSENT & SECURITY AUDIT LEDGER (SHA-256 HASH CHAIN)
    // -------------------------------------------------------------------------
    if (req.method === "GET" && url.pathname === "/api/v1/guardian/audit/ledger") {
      const limit = Number(url.searchParams.get("limit") || 40);
      const integrity = wal.verifyIntegrity();
      sendJson(
        res,
        200,
        {
          success: true,
          integrity,
          entries: wal.getRecentEntries(Number.isFinite(limit) ? limit : 40),
        },
        origin,
        traceparent,
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/guardian/audit/verify") {
      const integrity = wal.verifyIntegrity();
      sendJson(res, integrity.valid ? 200 : 409, { success: integrity.valid, ...integrity }, origin, traceparent);
      return;
    }

    // -------------------------------------------------------------------------
    // STATIC UI ASSETS
    // -------------------------------------------------------------------------
    if (req.method === "GET") {
      const served = await serveStatic(res, url.pathname);
      if (served) return;
    }

    sendJson(
      res,
      404,
      { success: false, error: { code: "NOT_FOUND", message: `Route ${req.method} ${url.pathname} không tồn tại.` } },
      origin,
      traceparent,
    );
  } catch (err) {
    if (err instanceof HttpSecurityError) {
      sendJson(
        res,
        err.statusCode,
        { success: false, error: { code: err.code, message: err.message } },
        origin,
        traceparent,
      );
      return;
    }

    logStructuredSecurityEvent("ERROR", "screen-guardian", "UNHANDLED_SERVER_ERROR", {
      detail: err instanceof Error ? err.message : "unknown_error",
    });

    const safe = buildSafeClientError(err);
    sendJson(
      res,
      safe.statusCode,
      { success: false, error: { code: safe.code, message: safe.message } },
      origin,
      traceparent,
    );
  }
});

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M4 Screen Guardian] Listening on http://localhost:${PORT} (Zero-Stealth · Face + scrypt PIN)`);
  });
}
