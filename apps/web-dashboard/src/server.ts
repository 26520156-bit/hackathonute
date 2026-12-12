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
  buildSafeClientError,
  buildSecureSessionCookie,
  checkRateLimit,
  getHttpsRedirectUrl,
  getRealClientIp,
  isOriginAllowed,
  isScannerProbePath,
  issueSessionToken,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  validateUploadMagicBytes,
  verifyAdminAuthorization,
  verifySessionToken,
  aiKeyStatus,
  testAiKey,
  upstreamTimeout,
  withSessionAiKey,
} from "@hackathon/security-core";
import { auditStore, type ThreatStreamEvent } from "./audit-store";
import { handleBotWebhook } from "./bot-webhooks";
import { JUDGE_DEMO_SCENARIOS } from "./demo-scenarios";
import {
  AI_DEFENSE_BASE_URL,
  ANTI_SCAM_BASE_URL,
  analyzeApkResilient,
  analyzeDeepfakeCallResilient,
  analyzeMessageResilient,
  analyzeReceiptResilient,
  analyzeUrlResilient,
  checkUpstreamHealth,
  evaluateTransferResilient,
  factCheckResilient,
  generateEvidenceDossierResilient,
  getPoliciesResilient,
  getSocMetricsResilient,
  inspectPromptResilient,
  inspectToolCallResilient,
  inspectVietQrResilient,
  intelLookupResilient,
  openaiChatCompletionsResilient,
  updatePoliciesResilient,
  type ApkAnalyzeRequest,
  type DeepfakeCallAnalyzeRequest,
  type DefensePolicyState,
  type EvidenceDossierRequest,
  type IntelLookupRequest,
  type ToolCallInspectRequest,
  type TransferEvaluateRequest,
} from "./resilient-client";
import {
  analyzeReceiptDeepResilient,
  getGraphCampaignsResilient,
  inspectOutputGuardResilient,
  investigateGraphResilient,
  quarantineMuleRing,
  sanitizeRagChunksLocal,
  type ReceiptDeepRequest,
} from "./phase3-client";
import {
  analyzeCryptoScamResilient,
  createGuardianChallengeResilient,
  decideGuardianChallengeResilient,
  deepInspectResilient,
  getComplianceReportResilient,
  guardianPanicLockResilient,
  hardenSystemPromptResilient,
  inspectMcpManifestResilient,
  riskFusionResilient,
  scanDocumentResilient,
  verifyGroundingResilient,
  type McpManifestInspectRequest,
  type RiskFusionRequest,
} from "./phase4-client";
import {
  auditRagCorpusResilient,
  engageHoneypotResilient,
  getAttackerProfilesResilient,
} from "./phase5-client";
import {
  analyzeEmailResilient,
  analyzeHtmlDomResilient,
  behavioralScoreResilient,
  detokenizePiiAesResilient,
  inspectAgentHandoffResilient,
  inspectGeneratedCodeResilient,
  tokenizePiiAesResilient,
  type AgentHandoffRequest,
} from "./phase6-client";
import {
  analyzeLedgerFlowResilient,
  binaryForensicsResilient,
  bloomPsiResilient,
  generateStixBundleResilient,
  getDojoQuestionsResilient,
  merkleProofResilient,
  omegaNlpClassifyResilient,
  submitDojoResilient,
} from "./phase7-client";

const PORT = Number(process.env.WEB_DASHBOARD_PORT || 3000);
const MAX_JSON_BODY_BYTES = 1 * 1024 * 1024; // 1MB for standard JSON APIs
const MAX_UPLOAD_BODY_BYTES = 6 * 1024 * 1024; // 6MB for base64 receipt images
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".mp4": "video/mp4",
};

const SCREEN_GUARDIAN_BASE_URL = (process.env.SCREEN_GUARDIAN_URL ?? "http://localhost:4012").replace(/\/+$/, "");
/** Chỉ mở đúng những việc khiên PII cần. */
const GUARDIAN_PROXY_PATHS = /^\/api\/v1\/guardian\/(?:consent\/(?:decide|revoke)|screen\/analyze-frame|action\/authorize|face\/(?:enroll|verify|status)|pin\/(?:setup|verify|recover|status))$/;

const DEFAULT_TRUSTPAY_URL = "https://trustpay-ai-tau.vercel.app";

function getTrustPayConfig(): {
  trustpayUrl: string;
  trustpayEmbedUrl: string;
  trustpayOrigin: string | null;
  configured: boolean;
} {
  const raw = (process.env.TRUSTPAY_URL ?? "").trim();
  const candidate = (raw || DEFAULT_TRUSTPAY_URL).replace(/\/+$/, "");
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      const clean = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
      return {
        trustpayUrl: clean,
        trustpayEmbedUrl: `${clean}/?embed=1`,
        trustpayOrigin: parsed.origin,
        configured: true,
      };
    }
  } catch {
    // Fallback an toàn về link TrustPay Production nếu biến môi trường sai cú pháp
  }
  return {
    trustpayUrl: DEFAULT_TRUSTPAY_URL,
    trustpayEmbedUrl: `${DEFAULT_TRUSTPAY_URL}/?embed=1`,
    trustpayOrigin: DEFAULT_TRUSTPAY_URL,
    configured: true,
  };
}

function buildStaticPageCsp(): string {
  const { trustpayOrigin } = getTrustPayConfig();
  const frameSources = new Set(["'self'", "http://localhost:3001", "http://127.0.0.1:3001"]);
  if (trustpayOrigin) frameSources.add(trustpayOrigin);
  return `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; font-src 'self' data: https://fonts.gstatic.com; media-src 'self' https://d8j0ntlcm91z4.cloudfront.net; frame-src ${Array.from(frameSources).join(" ")}; connect-src 'self' http://localhost:3000 http://127.0.0.1:3000 http://localhost:4001 http://127.0.0.1:4001 http://localhost:4002 http://127.0.0.1:4002 http://localhost:4004 http://localhost:4006; frame-ancestors 'none'; base-uri 'self'; object-src 'none'`;
}

async function readJsonBody<T extends object>(
  req: IncomingMessage,
  maxBytes = MAX_JSON_BODY_BYTES,
): Promise<T> {
  const raw = await readLimitedBody(req, maxBytes);
  return parseJsonObjectBody<T>(raw);
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  origin?: string | null,
  extraHeaders?: Record<string, string>,
): void {
  if (res.writableEnded) return;
  let finalPayload = payload;
  if (
    payload &&
    typeof payload === "object" &&
    "meta" in payload &&
    (payload as { meta?: { service?: string } }).meta &&
    !("viaLiveService" in payload)
  ) {
    const svc = (payload as { meta: { service?: string } }).meta.service;
    const isLive = svc === "ai-defense" || svc === "anti-scam";
    finalPayload = {
      ...(payload as Record<string, unknown>),
      viaLiveService: isLive,
      upstreamTarget: svc === "ai-defense" ? ":4001" : svc === "anti-scam" ? ":4002" : undefined,
    };
  }
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    ...buildCorsAndSecurityHeaders(origin),
    ...extraHeaders,
  });
  res.end(JSON.stringify(finalPayload));
}

function isHttpsRequest(req: IncomingMessage): boolean {
  const xfProto = req.headers["x-forwarded-proto"];
  const proto = Array.isArray(xfProto) ? xfProto[0] : xfProto;
  return proto?.toLowerCase() === "https" || process.env.VERCEL === "1";
}

function hasValidAdminCookie(req: IncomingMessage): boolean {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader) return false;
  const match = /(?:^|;\s*)aid_session=([^;]+)/.exec(cookieHeader);
  if (!match?.[1]) return false;
  try {
    const session = verifySessionToken(decodeURIComponent(match[1].trim()));
    return session.valid && session.role === "enterprise-admin";
  } catch {
    return false;
  }
}

async function serveStaticFile(req: IncomingMessage, res: ServerResponse, pathname: string): Promise<boolean> {
  const relPath =
    pathname === "/"
      ? "index.html"
      : pathname === "/landing" || pathname === "/landing/"
        ? "landing.html"
        : pathname.replace(/^\/+/, "");
  const safePath = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, "");
  const fullPath = join(PUBLIC_DIR, safePath);
  if (!fullPath.startsWith(PUBLIC_DIR)) return false;

  try {
    const content = await readFile(fullPath);
    const ext = extname(fullPath).toLowerCase();
    const extraHeaders: Record<string, string> = {};
    if (relPath === "index.html" && !hasValidAdminCookie(req)) {
      const issued = issueSessionToken("enterprise-admin");
      extraHeaders["Set-Cookie"] = buildSecureSessionCookie("aid_session", issued.token, {
        maxAgeSeconds: 24 * 3600,
        sameSite: "Lax",
        isHttps: isHttpsRequest(req),
      });
    }
    res.writeHead(200, {
      "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
      ...OWASP_SECURITY_HEADERS,
      "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self), geolocation=(self), payment=(), usb=()",
      "Content-Security-Policy": buildStaticPageCsp(),
      ...extraHeaders,
    });
    res.end(content);
    return true;
  } catch {
    return false;
  }
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const origin = req.headers.origin ?? null;

  const httpsRedirect = getHttpsRedirectUrl(req.headers, req.url);
  if (httpsRedirect) {
    res.writeHead(301, { Location: httpsRedirect, ...OWASP_SECURITY_HEADERS }).end();
    return;
  }

  if (isScannerProbePath(url.pathname)) {
    res.writeHead(403, OWASP_SECURITY_HEADERS).end("Forbidden");
    return;
  }

  if (req.method === "OPTIONS") {
    if (origin && !isOriginAllowed(origin)) {
      sendJson(
        res,
        403,
        { success: false, error: { code: "CORS_ORIGIN_FORBIDDEN", message: "Origin không được phép theo chính sách CORS." } },
        origin,
      );
      return;
    }
    res.writeHead(204, buildCorsAndSecurityHeaders(origin));
    res.end();
    return;
  }

  // Sliding-window rate limit for API routes (với header Retry-After chuẩn RFC)
  if (url.pathname.startsWith("/api/")) {
    const ip = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";
    // Hai API trạng thái được gọi lại sau mỗi lần kiểm tra; hạn mức riêng để chúng không ăn vào lượt bấm của người dùng.
    const isStatusPoll = url.pathname === "/api/system/status" || url.pathname === "/api/health-matrix";
    const rl = checkRateLimit(ip, {
      bucket: isStatusPoll ? "web-dashboard-status" : "web-dashboard-api",
      limit: isStatusPoll ? 240 : 120, // mỗi tab dùng tối đa 52 lượt mỗi phút
      windowMs: 60_000,
    });
    if (!rl.allowed) {
      sendJson(
        res,
        429,
        { success: false, error: { code: "RATE_LIMITED", message: `Quá nhiều yêu cầu. Thử lại sau ${rl.retryAfterSec}s.` } },
        origin,
        { "Retry-After": String(rl.retryAfterSec) },
      );
      return;
    }
  }

  try {
    // Enterprise Demo Admin Session Cookie (HMAC-SHA256 HttpOnly, chặn vai trò user/citizen)
    if (req.method === "POST" && url.pathname === "/api/auth/session") {
      const declaredRole = String(req.headers["x-role"] ?? "").trim().toLowerCase();
      if (declaredRole && ["user", "citizen", "guest", "viewer", "anonymous", "member"].includes(declaredRole)) {
        sendJson(
          res,
          403,
          { success: false, error: { code: "FORBIDDEN_ADMIN_REQUIRED", message: `Vai trò '${declaredRole}' không thể khởi tạo phiên quản trị.` } },
          origin,
        );
        return;
      }
      const issued = issueSessionToken("enterprise-admin");
      const cookie = buildSecureSessionCookie("aid_session", issued.token, {
        maxAgeSeconds: 24 * 3600,
        sameSite: "Lax",
        isHttps: isHttpsRequest(req),
      });
      sendJson(
        res,
        200,
        { success: true, data: { role: "enterprise-admin", expiresAt: issued.expiresAt } },
        origin,
        { "Set-Cookie": cookie },
      );
      return;
    }

    // Integrations runtime config (TrustPay AI nguyên bản)
    if (req.method === "GET" && url.pathname === "/api/config/integrations") {
      const tp = getTrustPayConfig();
      sendJson(
        res,
        200,
        {
          success: true,
          trustpayUrl: tp.trustpayUrl,
          trustpayEmbedUrl: tp.trustpayEmbedUrl,
          trustpayConfigured: tp.configured,
          trustpayRepoUrl: "https://github.com/bao2904thcsnvt-droid/trustpay-ai",
        },
        origin,
      );
      return;
    }

    // Khóa AI dùng chung: khóa chỉ nhận qua header X-AI-Api-Key, không qua thân yêu cầu hay địa chỉ, và không được trả lại.
    if (req.method === "GET" && url.pathname === "/api/ai/status") {
      sendJson(res, 200, { success: true, data: aiKeyStatus() }, origin);
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/ai/test-key") {
      const rl = checkRateLimit(getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1", { bucket: "ai-key-test", limit: 12, windowMs: 60_000 });
      if (!rl.allowed) {
        sendJson(res, 429, { success: false, error: { code: "RATE_LIMITED", message: `Thử lại sau ${rl.retryAfterSec} giây.` } }, origin, { "Retry-After": String(rl.retryAfterSec) });
        return;
      }
      const result = await testAiKey();
      sendJson(res, 200, { success: true, data: result }, origin);
      return;
    }

    // Khiên PII dùng chung hồ sơ khuôn mặt và PIN của Screen Guardian. Bản gộp cổng chuyển thẳng đường dẫn này tới 4012.
    if (GUARDIAN_PROXY_PATHS.test(url.pathname) && (req.method === "GET" || req.method === "POST")) {
      const headers: Record<string, string> = { "content-type": "application/json" };
      for (const name of ["user-agent", "x-consent-token", "x-auth-proof", "x-ai-api-key", "x-ai-provider"]) {
        const value = req.headers[name];
        if (typeof value === "string") headers[name] = value;
      }
      const body = req.method === "POST" ? JSON.stringify(await readJsonBody<Record<string, unknown>>(req)) : undefined;
      try {
        const upstream = await fetch(`${SCREEN_GUARDIAN_BASE_URL}${url.pathname}${url.search}`, { method: req.method, headers, body, signal: AbortSignal.timeout(upstreamTimeout(5_000)) });
        sendJson(res, upstream.status, await upstream.json(), origin);
      } catch {
        sendJson(res, 503, { success: false, error: { code: "GUARDIAN_OFFLINE", message: "Chưa kết nối được dịch vụ xác thực khuôn mặt và PIN (cổng 4012)." } }, origin);
      }
      return;
    }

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

    // Health Matrix for 3 Microservices (M2 :4001 | M3 :4002 | M4 :3000)
    if (req.method === "GET" && url.pathname === "/api/health-matrix") {
      const upstream = await checkUpstreamHealth();
      sendJson(
        res,
        200,
        {
          success: true,
          allOnline: upstream.aiDefense.online && upstream.antiScam.online,
          checkedAt: new Date().toISOString(),
          services: {
            m2: {
              id: "m2",
              label: "M2 AI-Defense",
              port: 4001,
              url: upstream.aiDefense.url,
              online: upstream.aiDefense.online,
              latencyMs: upstream.aiDefense.latencyMs,
            },
            m3: {
              id: "m3",
              label: "M3 Anti-Scam",
              port: 4002,
              url: upstream.antiScam.url,
              online: upstream.antiScam.online,
              latencyMs: upstream.antiScam.latencyMs,
            },
            m4: {
              id: "m4",
              label: "M4 Portal",
              port: PORT,
              url: `http://localhost:${PORT}`,
              online: true,
              latencyMs: 1,
            },
          },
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
      const body = await readJsonBody<Partial<ReceiptForensicsRequest>>(req, MAX_UPLOAD_BODY_BYTES);
      const magicCheck = validateUploadMagicBytes({
        base64: typeof body.imageBase64 === "string" ? body.imageBase64 : "",
        mimeType: typeof body.mimeType === "string" ? body.mimeType : undefined,
        fileName: typeof body.fileName === "string" ? body.fileName : undefined,
        allowEmpty: true,
      });
      if (!magicCheck.ok) {
        sendJson(res, magicCheck.statusCode, { success: false, error: { code: magicCheck.code, message: magicCheck.message } }, origin);
        return;
      }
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

    // === MODE 1 PHASE 2: OPENAI DROP-IN PROXY, AGENT TOOL FIREWALL, POLICIES, METRICS & SSE STREAM ===
    if (req.method === "POST" && (url.pathname === "/v1/chat/completions" || url.pathname === "/api/defense/chat/completions")) {
      const body = await readJsonBody<Record<string, unknown>>(req);
      const result = await openaiChatCompletionsResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/inspect-tool-call") {
      const body = await readJsonBody<Partial<ToolCallInspectRequest>>(req);
      const result = await inspectToolCallResilient({
        toolName: typeof body.toolName === "string" ? body.toolName : "unknown_tool",
        arguments: body.arguments ?? {},
        agentId: typeof body.agentId === "string" ? body.agentId : "enterprise-agent-01",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/defense/policies") {
      const result = await getPoliciesResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "PUT" && url.pathname === "/api/defense/policies") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendJson(
          res,
          adminAuth.statusCode ?? 403,
          { success: false, error: { code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED", message: adminAuth.message ?? "Admin role required." } },
          origin,
        );
        return;
      }
      const body = await readJsonBody<Partial<DefensePolicyState>>(req);
      const result = await updatePoliciesResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/defense/metrics") {
      const result = await getSocMetricsResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/defense/stream") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        ...buildCorsAndSecurityHeaders(origin),
      });

      const writeEvent = (eventName: string, payload: unknown) => {
        if (!res.writableEnded) {
          res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
        }
      };

      writeEvent("hello", {
        connected: true,
        source: "M4-SSE-BRIDGE",
        timestamp: new Date().toISOString(),
        recentAlerts: auditStore.getSnapshot(10).recentAlerts,
      });

      const onLocalThreat = (alert: ThreatStreamEvent) => writeEvent("threat", alert);
      auditStore.emitter.on("threat", onLocalThreat);

      // Optional live bridge to M2 :4001/api/v1/defense/stream if M2 is online
      const upstreamAbort = new AbortController();
      void (async () => {
        try {
          const upstreamRes = await fetch(`${AI_DEFENSE_BASE_URL}/api/v1/defense/stream`, {
            headers: { accept: "text/event-stream" },
            signal: upstreamAbort.signal,
          });
          if (!upstreamRes.ok || !upstreamRes.body) return;
          const reader = upstreamRes.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (true) {
            const { value, done } = await reader.read();
            if (done || res.writableEnded) break;
            buffer += decoder.decode(value, { stream: true });
            const chunks = buffer.split("\n\n");
            buffer = chunks.pop() ?? "";
            for (const block of chunks) {
              const dataLine = block.split("\n").find((l) => l.startsWith("data:"));
              if (!dataLine) continue;
              const rawJson = dataLine.slice(5).trim();
              try {
                const parsed = JSON.parse(rawJson) as Record<string, unknown>;
                if (!parsed.verdict) continue; // lời chào lúc kết nối, không phải cảnh báo
                writeEvent("threat", {
                  id: `m2-${Date.now()}`,
                  timestamp: String(parsed.timestamp ?? new Date().toISOString()),
                  source: "M2-SSE",
                  eventKind: String(parsed.eventKind ?? parsed.source ?? parsed.type ?? "M2_LIVE_ALERT"),
                  verdict: String(parsed.verdict ?? "WARN"),
                  severity: String(parsed.severity ?? parsed.riskLevel ?? "HIGH"),
                  summary: String(parsed.summary ?? parsed.message ?? "M2 Live Threat Event"),
                  auditHash: String(parsed.auditHash ?? ""),
                  latencyMs: Number(parsed.latencyMs ?? 0),
                });
              } catch {
                // Ignore non-JSON heartbeat lines
              }
            }
          }
        } catch {
          // M2 offline — local Gateway SSE stream continues seamlessly
        }
      })();

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) {
          res.write(`: heartbeat ${Date.now()}\n\n`);
        }
      }, 15_000);

      req.on("close", () => {
        clearInterval(heartbeat);
        auditStore.emitter.off("threat", onLocalThreat);
        upstreamAbort.abort();
      });
      return;
    }

    // === MODE 2 PHASE 2: DEEPFAKE CALL, APK MALWARE, COMMUNITY INTEL, SMURFING & A05 DOSSIER ===
    if (req.method === "POST" && url.pathname === "/api/scam/analyze-deepfake-call") {
      const body = await readJsonBody<Partial<DeepfakeCallAnalyzeRequest>>(req);
      const result = await analyzeDeepfakeCallResilient({
        callerClaim: typeof body.callerClaim === "string" ? body.callerClaim : "Người thân / Cơ quan nhà nước",
        transcript: typeof body.transcript === "string" ? body.transcript : "",
        videoArtifacts: Array.isArray(body.videoArtifacts) ? body.videoArtifacts.map(String) : [],
        voiceClonedSuspected: Boolean(body.voiceClonedSuspected),
        askedToTransferMoney: Boolean(body.askedToTransferMoney),
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-apk") {
      const body = await readJsonBody<Partial<ApkAnalyzeRequest>>(req);
      const result = await analyzeApkResilient({
        fileName: typeof body.fileName === "string" ? body.fileName : "VNeID_Update.apk",
        packageName: typeof body.packageName === "string" ? body.packageName : undefined,
        downloadSource: typeof body.downloadSource === "string" ? body.downloadSource : undefined,
        requestedPermissions: Array.isArray(body.requestedPermissions)
          ? body.requestedPermissions.map(String)
          : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/lookup") {
      const body = await readJsonBody<Partial<IntelLookupRequest>>(req);
      const result = await intelLookupResilient({
        identifier: typeof body.identifier === "string" ? body.identifier : "",
        identifierType: body.identifierType ?? "AUTO",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/evaluate-transfer") {
      const body = await readJsonBody<Partial<TransferEvaluateRequest>>(req);
      const result = await evaluateTransferResilient({
        recipientAccount: typeof body.recipientAccount === "string" ? body.recipientAccount : "19038889990011",
        recipientBank: typeof body.recipientBank === "string" ? body.recipientBank : undefined,
        transfersVnd: Array.isArray(body.transfersVnd) ? body.transfersVnd.map(Number) : [],
        windowMinutes: typeof body.windowMinutes === "number" ? body.windowMinutes : 15,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/evidence-dossier") {
      const body = await readJsonBody<Partial<EvidenceDossierRequest>>(req);
      const result = await generateEvidenceDossierResilient({
        victimName: typeof body.victimName === "string" ? body.victimName : undefined,
        incidentTitle: typeof body.incidentTitle === "string" ? body.incidentTitle : "Tố giác lừa đảo công nghệ cao",
        incidentSummary: typeof body.incidentSummary === "string" ? body.incidentSummary : "",
        suspectAccount: typeof body.suspectAccount === "string" ? body.suspectAccount : undefined,
        suspectPhone: typeof body.suspectPhone === "string" ? body.suspectPhone : undefined,
        suspectUrl: typeof body.suspectUrl === "string" ? body.suspectUrl : undefined,
        lossAmountVnd: typeof body.lossAmountVnd === "number" ? body.lossAmountVnd : undefined,
        channel: typeof body.channel === "string" ? body.channel : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === PHASE 3: DEEP RECEIPT (12 VN BANKS), MULE GRAPH, SCAM SSE STREAM & RED-TEAM OUTPUT/RAG GUARD ===
    if (req.method === "POST" && url.pathname === "/api/scam/analyze-receipt-deep") {
      const body = await readJsonBody<Partial<ReceiptDeepRequest>>(req, MAX_UPLOAD_BODY_BYTES);
      const magicCheck = validateUploadMagicBytes({
        base64: typeof body.imageBase64 === "string" ? body.imageBase64 : "",
        mimeType: typeof body.mimeType === "string" ? body.mimeType : undefined,
        fileName: typeof body.fileName === "string" ? body.fileName : undefined,
        allowEmpty: true,
      });
      if (!magicCheck.ok) {
        sendJson(res, magicCheck.statusCode, { success: false, error: { code: magicCheck.code, message: magicCheck.message } }, origin);
        return;
      }
      const result = await analyzeReceiptDeepResilient({
        fileName: typeof body.fileName === "string" ? body.fileName : "receipt_xray.jpg",
        mimeType: typeof body.mimeType === "string" ? body.mimeType : "image/jpeg",
        imageBase64: typeof body.imageBase64 === "string" ? body.imageBase64 : "",
        claimedAmountVnd: typeof body.claimedAmountVnd === "number" ? body.claimedAmountVnd : undefined,
        claimedBank: typeof body.claimedBank === "string" ? body.claimedBank : undefined,
        noteText: typeof body.noteText === "string" ? body.noteText : undefined,
        clientElaScore: typeof body.clientElaScore === "number" ? body.clientElaScore : undefined,
        anomalousHotspots: typeof body.anomalousHotspots === "number" ? body.anomalousHotspots : undefined,
        scenarioHint: body.scenarioHint,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/scam/graph/campaigns") {
      const result = await getGraphCampaignsResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/graph/investigate") {
      const body = await readJsonBody<{ campaignId?: string; seedNode?: string; maxHops?: number }>(req);
      const result = await investigateGraphResilient({
        campaignId: typeof body.campaignId === "string" ? body.campaignId : undefined,
        seedNode: typeof body.seedNode === "string" ? body.seedNode : undefined,
        maxHops: typeof body.maxHops === "number" ? body.maxHops : 3,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/graph/quarantine") {
      const body = await readJsonBody<{ campaignId?: string }>(req);
      const result = quarantineMuleRing(typeof body.campaignId === "string" ? body.campaignId : "vneid-apk-ring");
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/inspect-output") {
      const body = await readJsonBody<{ rawOutput?: string; canaryToken?: string }>(req);
      const result = await inspectOutputGuardResilient({
        rawOutput: typeof body.rawOutput === "string" ? body.rawOutput : "",
        canaryToken: typeof body.canaryToken === "string" ? body.canaryToken : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/sanitize-rag") {
      const body = await readJsonBody<{ chunks?: { id: string; content: string; source?: string }[] }>(req);
      const result = sanitizeRagChunksLocal(Array.isArray(body.chunks) ? body.chunks : []);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/scam/stream") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        ...buildCorsAndSecurityHeaders(origin),
      });

      const writeEvent = (eventName: string, payload: unknown) => {
        if (!res.writableEnded) {
          res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
        }
      };

      writeEvent("hello", {
        connected: true,
        source: "M3-SCAM-SSE-BRIDGE",
        timestamp: new Date().toISOString(),
      });

      const onLocalThreat = (alert: ThreatStreamEvent) => {
        if (/SCAM|PHISHING|RECEIPT|VIETQR|DEEPFAKE|APK|INTEL|SMURF|MULE/i.test(alert.eventKind)) {
          writeEvent("scam", alert);
        }
      };
      auditStore.emitter.on("threat", onLocalThreat);

      const upstreamAbort = new AbortController();
      void (async () => {
        try {
          const upstreamRes = await fetch(`${ANTI_SCAM_BASE_URL}/api/v1/scam/stream`, {
            headers: { accept: "text/event-stream" },
            signal: upstreamAbort.signal,
          });
          if (!upstreamRes.ok || !upstreamRes.body) return;
          const reader = upstreamRes.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (true) {
            const { value, done } = await reader.read();
            if (done || res.writableEnded) break;
            buffer += decoder.decode(value, { stream: true });
            const chunks = buffer.split("\n\n");
            buffer = chunks.pop() ?? "";
            for (const block of chunks) {
              const dataLine = block.split("\n").find((l) => l.startsWith("data:"));
              if (!dataLine) continue;
              try {
                const event = JSON.parse(dataLine.slice(5).trim()) as Record<string, unknown>;
                if (event.verdict) writeEvent("scam", event); // bỏ qua lời chào và danh sách cũ lúc kết nối
              } catch {
                // ignore malformed SSE heartbeat
              }
            }
          }
        } catch {
          // M3 offline — local Gateway scam SSE continues seamlessly
        }
      })();

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) res.write(`: heartbeat ${Date.now()}\n\n`);
      }, 15_000);

      req.on("close", () => {
        clearInterval(heartbeat);
        auditStore.emitter.off("threat", onLocalThreat);
        upstreamAbort.abort();
      });
      return;
    }

    // === PHASE 4: ENTERPRISE SUITE (DEEP-INSPECT, MCP, DLP 16, GROUNDING, SAST, OWASP 10/10) ===
    if (req.method === "POST" && url.pathname === "/api/defense/deep-inspect") {
      const body = await readJsonBody<{ prompt?: string }>(req);
      const result = await deepInspectResilient({ prompt: typeof body.prompt === "string" ? body.prompt : "" });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/inspect-mcp-manifest") {
      const body = await readJsonBody<Partial<McpManifestInspectRequest>>(req);
      const result = await inspectMcpManifestResilient({
        serverName: typeof body.serverName === "string" ? body.serverName : "finance-mcp-server",
        version: typeof body.version === "string" ? body.version : "1.0.0",
        tools: Array.isArray(body.tools) ? body.tools : [],
        resetPin: Boolean(body.resetPin),
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/scan-document") {
      const body = await readJsonBody<{ content?: string; fileName?: string }>(req);
      const result = await scanDocumentResilient({
        content: typeof body.content === "string" ? body.content : "",
        fileName: typeof body.fileName === "string" ? body.fileName : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/verify-grounding") {
      const body = await readJsonBody<{ sourceContext?: string; aiAnswer?: string }>(req);
      const result = await verifyGroundingResilient({
        sourceContext: typeof body.sourceContext === "string" ? body.sourceContext : "",
        aiAnswer: typeof body.aiAnswer === "string" ? body.aiAnswer : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/harden-system-prompt") {
      const body = await readJsonBody<{ systemPrompt?: string }>(req);
      const result = await hardenSystemPromptResilient({
        systemPrompt: typeof body.systemPrompt === "string" ? body.systemPrompt : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/defense/compliance-report") {
      const result = await getComplianceReportResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    // === PHASE 4: CITIZEN SUPER SHIELD (7-FACTOR XAI, GUARDIAN ESCROW/PANIC LOCK, CRYPTO/WEB3) ===
    if (req.method === "POST" && url.pathname === "/api/scam/intel/risk-fusion") {
      const body = await readJsonBody<Partial<RiskFusionRequest>>(req);
      const result = await riskFusionResilient({
        amountVnd: Number(body.amountVnd ?? 0),
        dailyCumulativeVnd: typeof body.dailyCumulativeVnd === "number" ? body.dailyCumulativeVnd : undefined,
        isNewRecipient: Boolean(body.isNewRecipient),
        hourOfDay: typeof body.hourOfDay === "number" ? body.hourOfDay : undefined,
        prevLat: typeof body.prevLat === "number" ? body.prevLat : undefined,
        prevLng: typeof body.prevLng === "number" ? body.prevLng : undefined,
        currLat: typeof body.currLat === "number" ? body.currLat : undefined,
        currLng: typeof body.currLng === "number" ? body.currLng : undefined,
        elapsedMinutes: typeof body.elapsedMinutes === "number" ? body.elapsedMinutes : undefined,
        activeCallOrAccessibility: Boolean(body.activeCallOrAccessibility),
        recipientAccount: typeof body.recipientAccount === "string" ? body.recipientAccount : undefined,
        recentTransferCount15m: typeof body.recentTransferCount15m === "number" ? body.recentTransferCount15m : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/guardian/challenge") {
      const body = await readJsonBody<{ account?: string; amountVnd?: number; guardianPhone?: string }>(req);
      const result = await createGuardianChallengeResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/guardian/decide") {
      const body = await readJsonBody<{ challengeId?: string; decision?: "APPROVE" | "REJECT"; pin?: string }>(req);
      const result = await decideGuardianChallengeResilient({
        challengeId: typeof body.challengeId === "string" ? body.challengeId : "",
        decision: body.decision === "REJECT" ? "REJECT" : "APPROVE",
        pin: typeof body.pin === "string" ? body.pin : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/guardian/panic-lock") {
      const body = await readJsonBody<{ challengeId?: string; account?: string; reason?: string }>(req);
      const result = await guardianPanicLockResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-crypto-scam") {
      const body = await readJsonBody<{ textOrTx?: string }>(req);
      const result = await analyzeCryptoScamResilient({
        textOrTx: typeof body.textOrTx === "string" ? body.textOrTx : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === PHASE 5: ACTIVE DECEPTION HONEYPOT (MITRE ATLAS) & SHA-256 MERKLE RAG AUDITOR ===
    if (req.method === "POST" && url.pathname === "/api/defense/honeypot-engage") {
      const body = await readJsonBody<{ prompt?: string; attackerId?: string; originCity?: string }>(req);
      const result = await engageHoneypotResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/defense/attacker-profiles") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendJson(
          res,
          adminAuth.statusCode ?? 403,
          { success: false, error: { code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED", message: adminAuth.message ?? "Admin role required." } },
          origin,
        );
        return;
      }
      const result = await getAttackerProfilesResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/audit-rag-corpus") {
      const body = await readJsonBody<{ simulateTamper?: boolean; tamperDocId?: string }>(req);
      const result = await auditRagCorpusResilient({
        simulateTamper: Boolean(body.simulateTamper),
        tamperDocId: typeof body.tamperDocId === "string" ? body.tamperDocId : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === PHASE 6: MULTI-AGENT SWARM, AI CODE SAST, AES-256 PII VAULT, BEC, TELEGRAM-EXFIL & KEYSTROKE BIOMETRICS ===
    if (req.method === "POST" && url.pathname === "/api/defense/inspect-agent-handoff") {
      const body = await readJsonBody<Partial<AgentHandoffRequest>>(req);
      const result = await inspectAgentHandoffResilient({
        fromAgent: typeof body.fromAgent === "string" ? body.fromAgent : "SupportAgent",
        toAgent: typeof body.toAgent === "string" ? body.toAgent : "FinanceAgent",
        message: typeof body.message === "string" ? body.message : "",
        requestedAction: typeof body.requestedAction === "string" ? body.requestedAction : undefined,
        delegationChain: Array.isArray(body.delegationChain) ? body.delegationChain.map(String) : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/inspect-generated-code") {
      const body = await readJsonBody<{ code?: string; language?: string }>(req);
      const result = await inspectGeneratedCodeResilient({
        code: typeof body.code === "string" ? body.code : "",
        language: typeof body.language === "string" ? body.language : "typescript",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/tokenize-pii") {
      const body = await readJsonBody<{ text?: string; sessionId?: string }>(req);
      const result = await tokenizePiiAesResilient({
        text: typeof body.text === "string" ? body.text : "",
        sessionId: typeof body.sessionId === "string" ? body.sessionId : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/defense/detokenize-pii") {
      const body = await readJsonBody<{
        sessionId?: string;
        tokenizedText?: string;
        ciphertextHex?: string;
        ivHex?: string;
        authTagHex?: string;
      }>(req);
      const result = await detokenizePiiAesResilient({
        sessionId: typeof body.sessionId === "string" ? body.sessionId : "",
        tokenizedText: typeof body.tokenizedText === "string" ? body.tokenizedText : "",
        ciphertextHex: typeof body.ciphertextHex === "string" ? body.ciphertextHex : undefined,
        ivHex: typeof body.ivHex === "string" ? body.ivHex : undefined,
        authTagHex: typeof body.authTagHex === "string" ? body.authTagHex : undefined,
      });
      const status = result.success === false ? ((result as { statusCode?: number }).statusCode ?? 422) : 200;
      sendJson(res, status, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-email") {
      const body = await readJsonBody<{
        from?: string;
        replyTo?: string;
        subject?: string;
        body?: string;
        spf?: string;
        dkim?: string;
        dmarc?: string;
        attachments?: string[];
      }>(req);
      const result = await analyzeEmailResilient({
        from: typeof body.from === "string" ? body.from : "",
        replyTo: typeof body.replyTo === "string" ? body.replyTo : undefined,
        subject: typeof body.subject === "string" ? body.subject : "",
        body: typeof body.body === "string" ? body.body : "",
        spf: typeof body.spf === "string" ? body.spf : undefined,
        dkim: typeof body.dkim === "string" ? body.dkim : undefined,
        dmarc: typeof body.dmarc === "string" ? body.dmarc : undefined,
        attachments: Array.isArray(body.attachments) ? body.attachments.map(String) : [],
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/analyze-html-dom") {
      const body = await readJsonBody<{ html?: string; url?: string }>(req);
      const result = await analyzeHtmlDomResilient({
        html: typeof body.html === "string" ? body.html : "",
        url: typeof body.url === "string" ? body.url : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/intel/behavioral-score") {
      const body = await readJsonBody<{
        interKeyIntervalsMs?: number[];
        pasteDetected?: boolean;
        activeCallDetected?: boolean;
        fieldName?: string;
      }>(req);
      const result = await behavioralScoreResilient({
        interKeyIntervalsMs: Array.isArray(body.interKeyIntervalsMs) ? body.interKeyIntervalsMs.map(Number) : [],
        pasteDetected: Boolean(body.pasteDetected),
        activeCallDetected: Boolean(body.activeCallDetected),
        fieldName: typeof body.fieldName === "string" ? body.fieldName : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // === PHASE 7: RFC-6962 MERKLE, BLOOM-PSI, LEDGER FLOW, DQT 8x8, STIX 2.1, 10-LAYER NLP & DOJO ===
    if (req.method === "POST" && url.pathname === "/api/scam/crypto/merkle-proof") {
      const body = await readJsonBody<{ leafIndex?: number; flipBit?: boolean }>(req);
      const result = await merkleProofResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/crypto/bloom-psi") {
      const body = await readJsonBody<{ queryAccount?: string }>(req);
      const result = await bloomPsiResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/flow/analyze-ledger") {
      const body = await readJsonBody<{ mode?: "MULE_LAUNDERING" | "CORPORATE_PAYROLL" }>(req);
      const result = await analyzeLedgerFlowResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/omega/binary-forensics") {
      const body = await readJsonBody<{
        preset?: "IPHONE_ORIGINAL" | "PHOTOSHOP_ZALO_NO_EXIF" | "CANVA_COPY_MOVE";
      }>(req);
      const result = await binaryForensicsResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/omega/stix-bundle") {
      const body = await readJsonBody<{ indicatorValue?: string; campaignName?: string }>(req);
      const result = await generateStixBundleResilient(body);
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/omega/nlp-classify") {
      const body = await readJsonBody<{ text?: string }>(req);
      const result = await omegaNlpClassifyResilient({
        text: typeof body.text === "string" ? body.text : "",
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/scam/omega/dojo/questions") {
      const result = await getDojoQuestionsResilient();
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scam/omega/dojo/submit") {
      const body = await readJsonBody<{ playerName?: string; answers?: Record<string, "SCAM" | "SAFE"> }>(req);
      const result = await submitDojoResilient({
        playerName: typeof body.playerName === "string" ? body.playerName : undefined,
        answers: body.answers ?? {},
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
      const served = await serveStaticFile(req, res, url.pathname);
      if (served) return;
      const fallbackIndex = await serveStaticFile(req, res, "/");
      if (fallbackIndex) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Endpoint không tồn tại." } }, origin);
  } catch (err) {
    const safe = buildSafeClientError(err);
    if (safe.statusCode >= 500) {
      logStructuredSecurityEvent("ERROR", "web-dashboard", "UNHANDLED_REQUEST_ERROR", {
        pathname: url.pathname,
        statusCode: safe.statusCode,
        errorName: err instanceof Error ? err.name : typeof err,
      });
    }
    sendJson(res, safe.statusCode, { success: false, error: { code: safe.code, message: safe.message } }, origin);
  }
}

const server = createServer((req, res) => void withSessionAiKey(req.headers, () => handleRequest(req, res)));

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M4 - Web Dashboard & Bot] Running on http://localhost:${PORT}`);
  });
}
