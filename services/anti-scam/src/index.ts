import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  ApiEnvelope,
  PhishingUrlAnalyzeRequest,
  PhishingUrlAnalyzeResponse,
  ReceiptForensicsRequest,
  ReceiptForensicsResponse,
  ScamMessageAnalyzeRequest,
  ScamMessageAnalyzeResponse,
  VietQrInspectRequest,
  VietQrInspectResponse,
} from "@hackathon/contracts";
import {
  type AuditChainEntry,
  appendAuditEntry,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getHttpsRedirectUrl,
  HttpSecurityError,
  isOriginAllowed,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  validateUploadMagicBytes,
  verifyAdminAuthorization,
} from "@hackathon/security-core";
import { assertTrustedWrite, clientIpOf, htmlHeaders, parseRequestUrl } from "./hardening/http-guard.js";
import { validateBody } from "./hardening/request-schema.js";
import { analyzeMessageAndVoice } from "./engines/message-voice-radar.js";
import { analyzePhishingUrl } from "./engines/phishing-domain-intel.js";
import { analyzeReceiptForensics, inspectVietQr } from "./engines/vision-receipt-forensics.js";
import {
  type DeepfakeCallAnalyzeRequest,
  type DeepfakeCallAnalyzeResponse,
  analyzeDeepfakeCall,
} from "./advanced/deepfake-call-shield.js";
import {
  type ApkMalwareAnalyzeRequest,
  type ApkMalwareAnalyzeResponse,
  analyzeApkMalware,
} from "./advanced/apk-malware-inspector.js";
import {
  DEMO_SCENARIOS_2026,
  type DemoScenarioItem,
  type ScamTelemetrySnapshot,
  getScamTelemetrySnapshot,
  recordScamTelemetry,
} from "./advanced/scam-telemetry.js";
import {
  type BotAlertFormatRequest,
  type BotAlertFormatResponse,
  formatBotAlert,
} from "./advanced/bot-alert-formatter.js";
import {
  attachSseClient,
  broadcastBlockedScamEvent,
  getSseClientCount,
} from "./advanced/scam-sse-stream.js";
import {
  type DeepReceiptAnalyzeRequest,
  type DeepReceiptAnalyzeResponse,
  analyzeReceiptDeepTemplate,
} from "./heavy-lab/vn-bank-receipt-templates.js";
import {
  type GraphInvestigateRequest,
  type GraphInvestigateResponse,
  investigateScamGraph,
  listScamGraphCampaigns,
} from "./heavy-lab/scam-knowledge-graph.js";
import {
  type CryptoScamAnalyzeRequest,
  type CryptoScamAnalyzeResponse,
  analyzeCryptoScam,
} from "./heavy-lab/crypto-scam-inspector.js";
import {
  type BecEmailAnalyzeRequest,
  type BecEmailAnalyzeResponse,
  analyzeBecEmail,
} from "./heavy-lab/bec-email-forensics.js";
import {
  type HtmlDomAnalyzeRequest,
  type HtmlDomAnalyzeResponse,
  analyzeHtmlPhishingDom,
} from "./heavy-lab/html-phishing-dom-analyzer.js";
import {
  type BinaryForensicsRequest,
  type BinaryForensicsResponse,
  analyzeBinaryForensics,
} from "../omega-lab/binary-forensics-engine.js";
import {
  type NlpClassifyRequest,
  type NlpClassifyResponse,
  classifyVietnameseScamNlp,
} from "../omega-lab/vn-nlp-deobfuscator.js";
import { type StixBundle, exportStix21Bundle } from "../omega-lab/stix-exporter.js";
import {
  type DojoGradeRequest,
  type DojoGradeResponse,
  gradeDojoSubmission,
  listDojoScenarios,
} from "../omega-lab/scam-dojo.js";
import {
  type AudioDeepfakeDspResponse,
  type AudioWavAnalyzeRequest,
  WavFormatError,
  analyzeAudioDeepfakeWav,
} from "../production-lab/audio-deepfake-dsp.js";
import {
  type LiveDomainInspectRequest,
  type LiveDomainReputationResponse,
  inspectDomainLiveReputation,
} from "../production-lab/live-domain-reputation.js";
import {
  type EcommerceVerifyRequest,
  type EcommerceVerifyResponse,
  verifyEcommerceAndCod,
} from "../production-lab/ecommerce-fraud-shield.js";
import {
  buildOpenApiSpec,
  prodTelemetryWal,
  renderInteractiveDocsHtml,
} from "../production-lab/scam-prod-ops.js";
import {
  type PdfSummonsForensicsRequest,
  type PdfSummonsForensicsResult,
  PdfFormatError,
  analyzePdfSummonsRequest,
} from "../forensics-v2/pdf-summons-forensics.js";
import {
  type CccdMathValidationResult,
  type CccdVerifyRequest,
  verifyCccdMathLogic,
} from "../forensics-v2/cccd-math-validator.js";
import {
  type BrandHomoglyphInspectResult,
  inspectVnBrand55Homoglyph,
} from "../v3-killchain/vn-brand-homoglyph-50.js";
import {
  type MultimodalKillChainRequest,
  type MultimodalKillChainResponse,
  buildM3LegalSelfCheckReport,
  correlateMultimodalKillChain,
} from "../v3-killchain/multimodal-chain-correlator.js";

/**
 * MÁY 3 (QUÂN) — ANTI-SCAM SERVICE (Port 4002)
 * 1. POST /api/v1/scam/analyze-message : Phân tích SMS/Zalo/Telegram/Voice & thao túng tâm lý 4 giai đoạn
 * 2. POST /api/v1/scam/analyze-url     : Bắt link Phishing 30+ thương hiệu VN, IDN Punycode & tệp .APK/.EXE
 * 3. POST /api/v1/scam/analyze-receipt : Pháp y ảnh biên lai chuyển khoản (EXIF/PNG/JPEG + ELA + Vision OCR)
 * 4. POST /api/v1/scam/inspect-vietqr  : Kiểm định chuẩn EMVCo NAPAS 247 (A000000727, CRC-16) & Quishing
 * 5. ANY  /api/v1/scam/intel/*         : Ủy quyền động an toàn sang ./intel-hub/index.js
 */

const PORT = Number(process.env.ANTI_SCAM_PORT || 4002);
const MAX_JSON_BODY_BYTES = 1 * 1024 * 1024; // 1MB cho JSON text APIs
const MAX_UPLOAD_BODY_BYTES = 6 * 1024 * 1024; // 6MB cho ảnh biên lai base64
const SDK_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../sdk");
const MOBILE_PWA_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../mobile-pwa");

let latestAuditEntry: AuditChainEntry | null = null;

function recordAudit(eventKind: string, summary: Record<string, string | number | boolean>): string {
  latestAuditEntry = appendAuditEntry(latestAuditEntry, eventKind, summary);
  return latestAuditEntry.hash;
}

function isUploadPath(pathname: string): boolean {
  return (
    pathname === "/api/v1/scam/analyze-receipt" ||
    pathname === "/api/v1/scam/analyze-receipt-deep" ||
    pathname === "/api/v1/scam/omega/binary-forensics" ||
    pathname === "/api/v1/scam/prod/analyze-audio-wav" ||
    pathname === "/api/v1/scam/v2/analyze-pdf-document" ||
    pathname === "/api/v1/scam/v3/correlate-killchain"
  );
}

function trackTelemetry(params: {
  endpoint: string;
  category: string;
  blocked: boolean;
  latencyMs: number;
  protectedAmountVnd?: number | null;
}): void {
  recordScamTelemetry(params);
  prodTelemetryWal.record(params);
}

function parseJsonBody<T extends object>(rawBody: string, pathname: string): T {
  return validateBody(pathname, parseJsonObjectBody<T>(rawBody));
}

/** Nhóm thao tác nhạy cảm hoặc tốn tài nguyên có hạn mức riêng, thấp hơn hạn mức chung. */
function rateLimitFor(pathname: string): { bucket: string; limit: number } {
  if (pathname.startsWith("/api/v1/scam/intel/guardian/")) return { bucket: "anti-scam-guardian", limit: 30 };
  if (pathname === "/api/v1/scam/prod/inspect-domain-live") return { bucket: "anti-scam-live-dns", limit: 30 };
  if (isUploadPath(pathname)) return { bucket: "anti-scam-upload", limit: 30 };
  return { bucket: "anti-scam-api", limit: 90 };
}


type IntelHubModule = {
  handleIntelHubRequest?: (
    req: IncomingMessage,
    res: ServerResponse,
    ctx: { pathname: string; rawBody: string; secHeaders: Record<string, string>; started: number },
  ) => Promise<boolean | void> | boolean | void;
  handleIntelRequest?: (
    req: IncomingMessage,
    res: ServerResponse,
    ctx: { pathname: string; rawBody: string; secHeaders: Record<string, string>; started: number },
  ) => Promise<boolean | void> | boolean | void;
  default?: (
    req: IncomingMessage,
    res: ServerResponse,
    ctx: { pathname: string; rawBody: string; secHeaders: Record<string, string>; started: number },
  ) => Promise<boolean | void> | boolean | void;
};

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const started = performance.now();
  const secHeaders = buildCorsAndSecurityHeaders(req.headers.origin);

  const sendJson = <T>(status: number, payload: ApiEnvelope<T>, extraHeaders?: Record<string, string>) => {
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      ...secHeaders,
      ...extraHeaders,
    });
    res.end(JSON.stringify(payload));
  };

  const sendError = (err: unknown) => {
    const safe = buildSafeClientError(err);
    sendJson(safe.statusCode, {
      success: false,
      error: { code: safe.code, message: safe.message },
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
  };

  // 0. Production HTTPS Redirect
  const httpsRedirect = getHttpsRedirectUrl(req.headers, req.url);
  if (httpsRedirect) {
    res.writeHead(301, { Location: httpsRedirect, ...secHeaders }).end();
    return;
  }

  if (req.method === "OPTIONS") {
    if (req.headers.origin && !isOriginAllowed(req.headers.origin)) {
      sendJson(403, {
        success: false,
        error: { code: "CORS_ORIGIN_FORBIDDEN", message: "Origin không được phép theo chính sách CORS." },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }
    res.writeHead(204, secHeaders).end();
    return;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = parseRequestUrl(req.url);
    assertTrustedWrite(req);
  } catch (err) {
    sendError(err);
    return;
  }
  const pathname = parsedUrl.pathname;
  const clientIp = clientIpOf(req);

  if (isScannerProbePath(pathname)) {
    res.writeHead(403, secHeaders).end("Forbidden");
    return;
  }

  if (req.method === "GET" && pathname === "/health") {
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", ...secHeaders });
    res.end(
      JSON.stringify({
        ok: true,
        service: "anti-scam",
        owner: "M3-Quan",
        port: PORT,
        // Cấu hình nội bộ không lộ ra ngoài ở production.
        ...(process.env.NODE_ENV === "production" ? {} : { geminiEnabled: Boolean(process.env.GEMINI_API_KEY?.trim()) }),
        sseSubscribers: getSseClientCount(),
        endpoints: [
          "POST /api/v1/scam/analyze-message",
          "POST /api/v1/scam/analyze-url",
          "POST /api/v1/scam/analyze-receipt",
          "POST /api/v1/scam/analyze-receipt-deep",
          "POST /api/v1/scam/inspect-vietqr",
          "POST /api/v1/scam/analyze-deepfake-call",
          "POST /api/v1/scam/analyze-apk",
          "POST /api/v1/scam/analyze-crypto-scam",
          "POST /api/v1/scam/analyze-email",
          "POST /api/v1/scam/analyze-html-dom",
          "POST /api/v1/scam/format-bot-reply",
          "POST /api/v1/scam/graph/investigate",
          "GET /api/v1/scam/graph/campaigns",
          "GET /api/v1/scam/stream",
          "GET /api/v1/scam/metrics",
          "GET /api/v1/scam/demo-scenarios",
          "GET /sdk/demo-bank",
          "GET /sdk/trustguard.js",
          "GET /mobile",
          "POST /api/v1/scam/omega/binary-forensics",
          "POST /api/v1/scam/omega/nlp-classify",
          "GET /api/v1/scam/omega/stix-bundle",
          "GET /api/v1/scam/omega/dojo/scenarios",
          "POST /api/v1/scam/omega/dojo/grade",
          "POST /api/v1/scam/prod/analyze-audio-wav",
          "POST /api/v1/scam/prod/inspect-domain-live",
          "POST /api/v1/scam/prod/verify-ecommerce",
          "POST /api/v1/scam/v2/analyze-pdf-document",
          "POST /api/v1/scam/v2/verify-cccd-logic",
          "POST /api/v1/scam/v3/correlate-killchain",
          "POST /api/v1/scam/v3/inspect-brand-55",
          "POST /api/v1/scam/v3/legal-selfcheck",
          "GET /openapi.json",
          "GET /docs",
          "GET /metrics",
          "ANY /api/v1/scam/intel/*",
        ],
      }),
    );
    return;
  }

  if (req.method === "GET" && pathname === "/sdk/demo-bank") {
    const html = readFileSync(resolve(SDK_DIR, "demo-bank-host.html"), "utf8");
    res.writeHead(200, htmlHeaders(html, secHeaders));
    res.end(html);
    return;
  }

  if (req.method === "GET" && pathname === "/sdk/trustguard.js") {
    const js = readFileSync(resolve(SDK_DIR, "trustguard.js"), "utf8");
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", ...secHeaders });
    res.end(js);
    return;
  }

  // TrustShield VN Mobile Super-App PWA (GET /mobile & static assets)
  if (req.method === "GET" && (pathname === "/mobile" || pathname === "/mobile/")) {
    const html = readFileSync(resolve(MOBILE_PWA_DIR, "index.html"), "utf8");
    res.writeHead(200, htmlHeaders(html, secHeaders));
    res.end(html);
    return;
  }
  if (req.method === "GET" && pathname === "/mobile/manifest.webmanifest") {
    const manifest = readFileSync(resolve(MOBILE_PWA_DIR, "manifest.webmanifest"), "utf8");
    res.writeHead(200, { "content-type": "application/manifest+json; charset=utf-8", ...secHeaders });
    res.end(manifest);
    return;
  }
  if (req.method === "GET" && pathname === "/mobile/app.js") {
    const js = readFileSync(resolve(MOBILE_PWA_DIR, "app.js"), "utf8");
    res.writeHead(200, { "content-type": "application/javascript; charset=utf-8", ...secHeaders });
    res.end(js);
    return;
  }
  if (req.method === "GET" && pathname === "/mobile/styles.css") {
    const css = readFileSync(resolve(MOBILE_PWA_DIR, "styles.css"), "utf8");
    res.writeHead(200, { "content-type": "text/css; charset=utf-8", ...secHeaders });
    res.end(css);
    return;
  }

  // Số liệu vận hành: mở ở máy dev, cần token quản trị ở production.
  if (pathname === "/metrics") {
    const admin = verifyAdminAuthorization(req.headers);
    if (!admin.authorized) {
      sendError(new HttpSecurityError(admin.statusCode ?? 403, admin.code ?? "FORBIDDEN", admin.message ?? "Cần quyền quản trị."));
      return;
    }
  }

  // Production Ops: OpenAPI 3.1 (/openapi.json), Interactive Explorer (/docs), Prometheus (/metrics)
  if (req.method === "GET" && pathname === "/openapi.json") {
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", ...secHeaders });
    res.end(JSON.stringify(buildOpenApiSpec(PORT), null, 2));
    return;
  }
  if (req.method === "GET" && (pathname === "/docs" || pathname === "/docs/")) {
    const html = renderInteractiveDocsHtml();
    res.writeHead(200, htmlHeaders(html, secHeaders));
    res.end(html);
    return;
  }
  if (req.method === "GET" && pathname === "/metrics") {
    res.writeHead(200, { "content-type": "text/plain; version=0.0.4; charset=utf-8", ...secHeaders });
    res.end(prodTelemetryWal.renderPrometheusMetrics());
    return;
  }

  if (req.method === "GET" && pathname === "/api/v1/scam/stream") {
    if (!attachSseClient(req, res, secHeaders, clientIp)) {
      sendError(new HttpSecurityError(429, "TOO_MANY_STREAMS", "Đã đạt số luồng sự kiện tối đa, hãy đóng bớt tab rồi thử lại."));
    }
    return;
  }

  // Sliding-window Rate Limit
  const rate = checkRateLimit(clientIp, { ...rateLimitFor(pathname), windowMs: 60_000 });

  if (!rate.allowed) {
    sendJson(
      429,
      {
        success: false,
        error: {
          code: "RATE_LIMITED",
          message: `Quá giới hạn truy vấn. Vui lòng thử lại sau ${rate.retryAfterSec} giây.`,
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      },
      { "Retry-After": String(rate.retryAfterSec) },
    );
    return;
  }

  let rawBody = "";
  const maxBodyBytes = isUploadPath(pathname) ? MAX_UPLOAD_BODY_BYTES : MAX_JSON_BODY_BYTES;
  try {
    if (req.method !== "GET" && req.method !== "HEAD") {
      rawBody = await readLimitedBody(req, maxBodyBytes);
    }
  } catch (err) {
    if (err instanceof WavFormatError || err instanceof PdfFormatError) {
      sendJson(err.statusCode, {
        success: false,
        error: {
          code: err.code,
          message: err.message,
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }
    const safe = buildSafeClientError(err);
    sendJson(safe.statusCode, {
      success: false,
      error: {
        code: safe.code,
        message: safe.message,
      },
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  // Ủy quyền động các route /api/v1/scam/intel/* sang ./intel-hub/index.js (an toàn khi phát triển song song)
  if (pathname.startsWith("/api/v1/scam/intel/")) {
    try {
      const intelHubPath = "./intel-hub/index.js";
      const hub = (await import(intelHubPath)) as IntelHubModule;
      const handler = hub.handleIntelHubRequest ?? hub.handleIntelRequest ?? hub.default;
      if (typeof handler === "function") {
        const handled = await handler(req, res, { pathname, rawBody, secHeaders, started });
        if (handled !== false || res.writableEnded) return;
      }
      sendJson(501, {
        success: false,
        error: {
          code: "INTEL_HUB_HANDLER_MISSING",
          message: "Module intel-hub đã nạp nhưng chưa export hàm xử lý route.",
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    } catch {
      sendJson(503, {
        success: false,
        error: {
          code: "INTEL_HUB_UNAVAILABLE",
          message: "Phân hệ Threat Intel Hub (/api/v1/scam/intel/*) đang khởi tạo hoặc chưa sẵn sàng.",
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }
  }

  try {
    // 1. POST /api/v1/scam/analyze-message
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-message") {
      const body = parseJsonBody<ScamMessageAnalyzeRequest>(rawBody, pathname);
      const result = await analyzeMessageAndVoice({
        text: typeof body.text === "string" ? body.text : "",
        channel: body.channel ?? "SMS",
        senderId: body.senderId,
      });
      const auditHash = recordAudit("SCAM_MESSAGE_ANALYZED", {
        channel: body.channel ?? "SMS",
        category: result.data.category,
        riskScore: result.data.riskScore,
        verdict: result.data.verdict,
        piiRedactedCount: result.piiRedactedCount,
      });

      const latencyMs = Math.round(performance.now() - started);
      const blocked = result.data.verdict === "BLOCK" || result.data.verdict === "HOLD_GUARDIAN";
      recordScamTelemetry({
        endpoint: pathname,
        category: result.data.category,
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: result.data.category,
          verdict: result.data.verdict,
          riskScore: result.data.riskScore,
          riskLevel: result.data.riskLevel,
          summary: result.data.redFlags[0] ?? result.data.urgentAdvice,
          protectedAmountVnd: 15_000_000,
          latencyMs,
        });
      }

      sendJson<ScamMessageAnalyzeResponse>(200, {
        success: true,
        data: result.data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: result.engine,
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 2. POST /api/v1/scam/analyze-url
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-url") {
      const body = parseJsonBody<PhishingUrlAnalyzeRequest>(rawBody, pathname);
      const data: PhishingUrlAnalyzeResponse = analyzePhishingUrl(
        typeof body.urlOrText === "string" ? body.urlOrText : "",
      );
      const auditHash = recordAudit("PHISHING_URL_ANALYZED", {
        domain: data.domain ?? "none",
        verdict: data.verdict,
        riskScore: data.riskScore,
        impersonatedBrand: data.impersonatedBrand ?? "none",
      });

      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "DANGEROUS_PHISHING";
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "PHISHING_TYPOSQUATTING",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.flags[0] ?? `Chặn link giả mạo ${data.impersonatedBrand ?? data.domain ?? ""}`.trim(),
          protectedAmountVnd: 15_000_000,
          latencyMs,
        });
      }

      sendJson<PhishingUrlAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 3. POST /api/v1/scam/analyze-receipt
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-receipt") {
      const body = parseJsonBody<ReceiptForensicsRequest>(rawBody, pathname);
      const magicCheck = validateUploadMagicBytes({
        base64: body.imageBase64,
        mimeType: body.mimeType,
        fileName: body.fileName,
        allowEmpty: true,
      });
      if (!magicCheck.ok) {
        sendJson(magicCheck.statusCode, {
          success: false,
          error: { code: magicCheck.code, message: magicCheck.message },
          meta: {
            requestId: crypto.randomUUID(),
            service: "anti-scam",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        });
        return;
      }
      const result = await analyzeReceiptForensics({
        fileName: body.fileName ?? "receipt.jpg",
        mimeType: body.mimeType ?? "image/jpeg",
        imageBase64: body.imageBase64 ?? "",
        claimedAmountVnd: body.claimedAmountVnd,
        noteText: body.noteText,
      });
      const auditHash = recordAudit("RECEIPT_FORENSICS_ANALYZED", {
        verdict: result.data.verdict,
        suspicionScore: result.data.suspicionScore,
        editorsCount: result.data.detectedEditors.length,
        hasEla: typeof result.data.elaTamperingScore === "number",
      });

      const latencyMs = Math.round(performance.now() - started);
      const blocked = result.data.verdict === "HIGH_FORGERY_RISK";
      const protectedAmt = body.claimedAmountVnd ?? result.data.ocrExtracted.amountVnd ?? 15_000_000;
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "FAKE_RECEIPT_FORGERY" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: protectedAmt,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_RECEIPT_FORGERY",
          verdict: result.data.verdict,
          riskScore: result.data.suspicionScore,
          riskLevel: result.data.riskLevel,
          summary: result.data.forensicSignals[0] ?? "Chặn ảnh biên lai chuyển khoản giả mạo.",
          protectedAmountVnd: protectedAmt,
          latencyMs,
        });
      }

      sendJson<ReceiptForensicsResponse>(200, {
        success: true,
        data: result.data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: result.engine,
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 4. POST /api/v1/scam/inspect-vietqr
    if (req.method === "POST" && pathname === "/api/v1/scam/inspect-vietqr") {
      const body = parseJsonBody<VietQrInspectRequest>(rawBody, pathname);
      const data: VietQrInspectResponse = inspectVietQr({
        qrPayload: typeof body.qrPayload === "string" ? body.qrPayload : "",
      });
      const auditHash = recordAudit("VIETQR_INSPECTED", {
        isValidVietQr: data.isValidVietQr,
        crcValid: data.crcValid,
        riskScore: data.riskScore,
        bankBin: data.bankBin ?? "none",
      });

      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.riskScore >= 60;
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: data.amountVnd,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "PHISHING_TYPOSQUATTING",
          verdict: "BLOCK",
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.warnings[0] ?? "Chặn mã QR giả mạo / Quishing.",
          protectedAmountVnd: data.amountVnd ?? 15_000_000,
          latencyMs,
        });
      }

      sendJson<VietQrInspectResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 5. POST /api/v1/scam/analyze-deepfake-call
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-deepfake-call") {
      const body = parseJsonBody<DeepfakeCallAnalyzeRequest>(rawBody, pathname);
      const data: DeepfakeCallAnalyzeResponse = analyzeDeepfakeCall(body);
      const latencyMs = Math.round(performance.now() - started);
      const auditHash = recordAudit("DEEPFAKE_CALL_ANALYZED", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        deepfakeProbability: data.deepfakeProbability,
      });
      const blocked = data.verdict === "BLOCK" || data.verdict === "HOLD_GUARDIAN";
      recordScamTelemetry({
        endpoint: pathname,
        category: data.riskScore >= 28 ? "DEEPFAKE_VIDEO_CALL" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: body.requestedAmountVnd,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "DEEPFAKE_VIDEO_CALL",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.detectedSignals[0] ?? "Chặn cuộc gọi Video Call Deepfake mượn tiền gấp.",
          protectedAmountVnd: body.requestedAmountVnd ?? 15_000_000,
          latencyMs,
        });
      }

      sendJson<DeepfakeCallAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 6. POST /api/v1/scam/analyze-apk
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-apk") {
      const body = parseJsonBody<ApkMalwareAnalyzeRequest>(rawBody, pathname);
      const data: ApkMalwareAnalyzeResponse = analyzeApkMalware(body);
      const latencyMs = Math.round(performance.now() - started);
      const auditHash = recordAudit("APK_MALWARE_ANALYZED", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        lethalComboDetected: data.lethalComboDetected,
        impersonatedApp: data.impersonatedApp ?? "none",
      });
      const blocked = data.verdict === "BLOCK";
      recordScamTelemetry({
        endpoint: pathname,
        category: data.riskScore >= 28 ? "FAKE_VNEID_MALWARE_APK" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_VNEID_MALWARE_APK",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.flags[0] ?? `Chặn tệp .APK mã độc giả mạo ${data.impersonatedApp ?? "ứng dụng"}.`,
          protectedAmountVnd: 15_000_000,
          latencyMs,
        });
      }

      sendJson<ApkMalwareAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 7. GET /api/v1/scam/metrics
    if (req.method === "GET" && pathname === "/api/v1/scam/metrics") {
      const data: ScamTelemetrySnapshot = getScamTelemetrySnapshot();
      sendJson<ScamTelemetrySnapshot>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 8. GET /api/v1/scam/demo-scenarios
    if (req.method === "GET" && pathname === "/api/v1/scam/demo-scenarios") {
      sendJson<{ count: number; scenarios: readonly DemoScenarioItem[] }>(200, {
        success: true,
        data: {
          count: DEMO_SCENARIOS_2026.length,
          scenarios: DEMO_SCENARIOS_2026,
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 9. POST /api/v1/scam/format-bot-reply
    if (req.method === "POST" && pathname === "/api/v1/scam/format-bot-reply") {
      const body = parseJsonBody<BotAlertFormatRequest>(rawBody, pathname);
      const data: BotAlertFormatResponse = formatBotAlert(body);
      sendJson<BotAlertFormatResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 10. POST /api/v1/scam/analyze-receipt-deep (12-Bank Receipt Template + Pixel ELA)
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-receipt-deep") {
      const body = parseJsonBody<DeepReceiptAnalyzeRequest>(rawBody, pathname);
      const magicCheck = validateUploadMagicBytes({
        base64: body.imageBase64,
        mimeType: body.mimeType,
        fileName: body.fileName,
        allowEmpty: true,
      });
      if (!magicCheck.ok) {
        sendJson(magicCheck.statusCode, {
          success: false,
          error: { code: magicCheck.code, message: magicCheck.message },
          meta: {
            requestId: crypto.randomUUID(),
            service: "anti-scam",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        });
        return;
      }
      const result = await analyzeReceiptDeepTemplate({
        ...body,
        fileName: body.fileName ?? "receipt.jpg",
        mimeType: body.mimeType ?? "image/jpeg",
        imageBase64: body.imageBase64 ?? "",
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = result.data.verdict === "HIGH_FORGERY_RISK";
      const protectedAmt = body.claimedAmountVnd ?? result.data.ocrExtracted.amountVnd ?? 15_000_000;
      const auditHash = recordAudit("RECEIPT_DEEP_TEMPLATE_ANALYZED", {
        verdict: result.data.verdict,
        suspicionScore: result.data.suspicionScore,
        bankId: result.data.matchedBankTemplate?.bankId ?? "unknown",
        deviationsCount: result.data.templateDeviations.length,
        exifStripped: result.data.exifStrippedDetected,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "FAKE_RECEIPT_FORGERY" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: protectedAmt,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_RECEIPT_FORGERY",
          verdict: result.data.verdict,
          riskScore: result.data.suspicionScore,
          riskLevel: result.data.riskLevel,
          summary:
            result.data.templateDeviations[0]?.explanation ??
            result.data.forensicSignals[0] ??
            "Chặn biên lai giả sai lệch khuôn mẫu ngân hàng VN.",
          protectedAmountVnd: protectedAmt,
          latencyMs,
        });
      }

      sendJson<DeepReceiptAnalyzeResponse>(200, {
        success: true,
        data: result.data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: result.engine,
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 11. POST /api/v1/scam/graph/investigate (BFS Multi-Hop & Mule Ring Risk Propagation)
    if (req.method === "POST" && pathname === "/api/v1/scam/graph/investigate") {
      const body = parseJsonBody<GraphInvestigateRequest>(rawBody, pathname);
      const data: GraphInvestigateResponse = investigateScamGraph({
        query: typeof body.query === "string" ? body.query : "",
        maxHops: body.maxHops,
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("SCAM_GRAPH_INVESTIGATED", {
        matchedSeed: data.matchedSeedNodeId ?? "none",
        nodesFound: data.nodes.length,
        propagatedRiskScore: data.propagatedRiskScore,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "MULE_SMURFING" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "MULE_SMURFING",
          verdict: data.verdict,
          riskScore: data.propagatedRiskScore,
          riskLevel: data.riskLevel,
          summary: data.investigationNotes[0] ?? `Phát hiện cụm mạng lưới Mule liên đới '${data.query}'.`,
          protectedAmountVnd: 25_000_000,
          latencyMs,
        });
      }

      sendJson<GraphInvestigateResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 12. GET /api/v1/scam/graph/campaigns
    if (req.method === "GET" && pathname === "/api/v1/scam/graph/campaigns") {
      const data = listScamGraphCampaigns();
      sendJson(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 13. POST /api/v1/scam/analyze-crypto-scam (Pig-Butchering / Forex / Web3 Drainer)
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-crypto-scam") {
      const body = parseJsonBody<CryptoScamAnalyzeRequest>(rawBody, pathname);
      const data: CryptoScamAnalyzeResponse = analyzeCryptoScam(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("CRYPTO_SCAM_ANALYZED", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        threatType: data.threatType,
        unlimitedApproval: data.web3Inspection.unlimitedApprovalDetected,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: data.riskScore >= 28 ? "ROMANCE_INVESTMENT_SCAM" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "ROMANCE_INVESTMENT_SCAM",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.redFlags[0] ?? "Chặn lừa đảo tiền ảo / Web3 Wallet Drainer.",
          protectedAmountVnd: 30_000_000,
          latencyMs,
        });
      }

      sendJson<CryptoScamAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 14. POST /api/v1/scam/analyze-email (BEC CEO Fraud & SPF/DKIM/DMARC Forensics)
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-email") {
      const body = parseJsonBody<BecEmailAnalyzeRequest>(rawBody, pathname);
      const data: BecEmailAnalyzeResponse = analyzeBecEmail(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("BEC_EMAIL_ANALYZED", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        becCategory: data.becCategory,
        replyToHijacked: data.replyToHijacked,
        spf: data.authHeaderStatus.spf,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: data.riskScore >= 28 ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "PHISHING_TYPOSQUATTING",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.redFlags[0] ?? "Chặn email giả mạo doanh nghiệp (BEC / SPF-DKIM fail).",
          protectedAmountVnd: 50_000_000,
          latencyMs,
        });
      }

      sendJson<BecEmailAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 15. POST /api/v1/scam/analyze-html-dom (HTML/DOM Phishing Kit & Telegram Exfil Detector)
    if (req.method === "POST" && pathname === "/api/v1/scam/analyze-html-dom") {
      const body = parseJsonBody<HtmlDomAnalyzeRequest>(rawBody, pathname);
      const data: HtmlDomAnalyzeResponse = analyzeHtmlPhishingDom({
        url: typeof body.url === "string" ? body.url : undefined,
        htmlSnapshot: typeof body.htmlSnapshot === "string" ? body.htmlSnapshot : "",
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("HTML_DOM_PHISHING_ANALYZED", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        kitType: data.kitType,
        telegramExfil: data.indicators.telegramExfilDetected,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: data.riskScore >= 28 ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "PHISHING_TYPOSQUATTING",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.redFlags[0] ?? "Chặn mã nguồn Phishing Kit đánh cắp mật khẩu/OTP.",
          protectedAmountVnd: 25_000_000,
          latencyMs,
        });
      }

      sendJson<HtmlDomAnalyzeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 16. POST /api/v1/scam/omega/binary-forensics (JPEG DQT + PNG IEND/LSB + Copy-Move 8x8)
    if (req.method === "POST" && pathname === "/api/v1/scam/omega/binary-forensics") {
      const body = parseJsonBody<BinaryForensicsRequest>(rawBody, pathname);
      const data: BinaryForensicsResponse = analyzeBinaryForensics(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "HIGH_FORGERY_RISK";
      const auditHash = recordAudit("OMEGA_BINARY_FORENSICS", {
        format: data.format,
        verdict: data.verdict,
        suspicionScore: data.suspicionScore,
        copyMoveDetected: Boolean(data.copyMove?.copyMoveDetected),
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: blocked ? "FAKE_RECEIPT_FORGERY" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_RECEIPT_FORGERY",
          verdict: data.verdict,
          riskScore: data.suspicionScore,
          riskLevel: data.riskLevel,
          summary: data.forensicSignals[0] ?? "Chặn ảnh giả mạo qua giám định nhị phân DQT/Copy-Move.",
          protectedAmountVnd: 20_000_000,
          latencyMs,
        });
      }

      sendJson<BinaryForensicsResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 17. POST /api/v1/scam/omega/nlp-classify (10-Layer VN Deobfuscator + 200-Sample NLP)
    if (req.method === "POST" && pathname === "/api/v1/scam/omega/nlp-classify") {
      const body = parseJsonBody<NlpClassifyRequest>(rawBody, pathname);
      const data: NlpClassifyResponse = classifyVietnameseScamNlp({
        text: typeof body.text === "string" ? body.text : "",
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("OMEGA_NLP_CLASSIFIED", {
        predictedLabel: data.predictedLabel,
        verdict: data.verdict,
        riskScore: data.riskScore,
        obfuscationScore: data.deobfuscation.obfuscationScore,
      });
      recordScamTelemetry({
        endpoint: pathname,
        category: data.isScam ? data.predictedLabel : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: data.predictedLabel,
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.redFlags[0] ?? `Chặn tin nhắn lách luật tiếng Việt (${data.predictedLabel}).`,
          protectedAmountVnd: 15_000_000,
          latencyMs,
        });
      }

      sendJson<NlpClassifyResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 18. GET /api/v1/scam/omega/stix-bundle (OASIS STIX 2.1 Exporter, ?download=1)
    if (req.method === "GET" && pathname === "/api/v1/scam/omega/stix-bundle") {
      const bundle: StixBundle = exportStix21Bundle();
      if (parsedUrl.searchParams.get("download") === "1") {
        res.writeHead(200, {
          "content-type": "application/stix+json; charset=utf-8",
          "content-disposition": 'attachment; filename="trustshield-vn-stix-2.1.json"',
          ...secHeaders,
        });
        res.end(JSON.stringify(bundle, null, 2));
        return;
      }
      sendJson<StixBundle>(200, {
        success: true,
        data: bundle,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 19. GET /api/v1/scam/omega/dojo/scenarios
    if (req.method === "GET" && pathname === "/api/v1/scam/omega/dojo/scenarios") {
      const data = listDojoScenarios();
      sendJson(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 20. POST /api/v1/scam/omega/dojo/grade
    if (req.method === "POST" && pathname === "/api/v1/scam/omega/dojo/grade") {
      const body = parseJsonBody<DojoGradeRequest>(rawBody, pathname);
      const data: DojoGradeResponse = gradeDojoSubmission(body);
      sendJson<DojoGradeResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          auditHash: data.certificate.certificateSha256,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 21. POST /api/v1/scam/prod/analyze-audio-wav (Pure-TS WAV PCM + Radix-2 FFT Deepfake DSP)
    if (req.method === "POST" && pathname === "/api/v1/scam/prod/analyze-audio-wav") {
      const body = parseJsonBody<AudioWavAnalyzeRequest>(rawBody, pathname);
      const data: AudioDeepfakeDspResponse = analyzeAudioDeepfakeWav({
        fileName: typeof body.fileName === "string" ? body.fileName : "voice.wav",
        wavBase64: typeof body.wavBase64 === "string" ? body.wavBase64 : "",
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "HIGH_DEEPFAKE_AUDIO_RISK";
      const auditHash = recordAudit("PROD_AUDIO_WAV_DSP", {
        verdict: data.verdict,
        syntheticProbability: data.syntheticProbability,
        sampleRate: data.wavHeader.sampleRate,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "DEEPFAKE_VIDEO_CALL" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "DEEPFAKE_VIDEO_CALL",
          verdict: data.verdict,
          riskScore: data.syntheticProbability,
          riskLevel: data.riskLevel,
          summary: data.forensicSignals[0] ?? "Chặn tệp ghi âm nghi vấn Voice Clone Deepfake (FFT DSP).",
          protectedAmountVnd: 25_000_000,
          latencyMs,
        });
      }

      sendJson<AudioDeepfakeDspResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 22. POST /api/v1/scam/prod/inspect-domain-live (Live DNS/TLS X.509 + SSRF Hard-Lock)
    if (req.method === "POST" && pathname === "/api/v1/scam/prod/inspect-domain-live") {
      const body = parseJsonBody<LiveDomainInspectRequest>(rawBody, pathname);
      const data: LiveDomainReputationResponse = await inspectDomainLiveReputation({
        urlOrDomain: typeof body.urlOrDomain === "string" ? body.urlOrDomain : "",
        liveNetworkCheck: Boolean(body.liveNetworkCheck),
        offlineMode: body.offlineMode,
      });
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "DANGEROUS_PHISHING" || data.verdict === "SSRF_BLOCKED";
      const auditHash = recordAudit("PROD_DOMAIN_REPUTATION", {
        domain: data.domain ?? "none",
        verdict: data.verdict,
        riskScore: data.riskScore,
        ssrfBlocked: data.ssrfBlocked,
        networkMode: data.networkMode,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "PHISHING_TYPOSQUATTING",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.flags[0] ?? `Chặn tên miền rủi ro / SSRF (${data.domain ?? ""}).`,
          protectedAmountVnd: 15_000_000,
          latencyMs,
        });
      }

      sendJson<LiveDomainReputationResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 23. POST /api/v1/scam/prod/verify-ecommerce (VN E-Commerce & Shipper COD Fraud Shield)
    if (req.method === "POST" && pathname === "/api/v1/scam/prod/verify-ecommerce") {
      const body = parseJsonBody<EcommerceVerifyRequest>(rawBody, pathname);
      const data: EcommerceVerifyResponse = verifyEcommerceAndCod(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "BLOCK";
      const auditHash = recordAudit("PROD_ECOMMERCE_COD_VERIFY", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        scamType: data.scamType,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "MULE_SMURFING" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: body.listedPriceVnd ?? 15_000_000,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "MULE_SMURFING",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.redFlags[0] ?? "Chặn kịch bản lừa đảo Shipper COD / Đặt cọc TMĐT.",
          protectedAmountVnd: body.listedPriceVnd ?? 15_000_000,
          latencyMs,
        });
      }

      sendJson<EcommerceVerifyResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 24. POST /api/v1/scam/v2/analyze-pdf-document (Fake Police Summons / Court Order PDF Binary Forensics)
    if (req.method === "POST" && pathname === "/api/v1/scam/v2/analyze-pdf-document") {
      const body = parseJsonBody<PdfSummonsForensicsRequest>(rawBody, pathname);
      const data: PdfSummonsForensicsResult = analyzePdfSummonsRequest(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "HIGH_FORGERY_RISK";
      const auditHash = recordAudit("V2_PDF_SUMMONS_FORENSICS", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        eofCount: data.structure.eofCount,
        suspiciousTool: data.metadata.suspiciousToolDetected ?? "none",
        signed: data.structure.hasValidDigitalSignatureStructure,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "FAKE_RECEIPT_FORGERY" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: blocked ? 50_000_000 : null,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_RECEIPT_FORGERY",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: data.findings[0]?.title ?? "Chặn tệp PDF Giấy triệu tập / Lệnh bắt giả mạo.",
          protectedAmountVnd: 50_000_000,
          latencyMs,
        });
      }

      sendJson<PdfSummonsForensicsResult>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 25. POST /api/v1/scam/v2/verify-cccd-logic (63-Province CCCD Math Validator — Zero-Storage Decree 13)
    if (req.method === "POST" && pathname === "/api/v1/scam/v2/verify-cccd-logic") {
      const body = parseJsonBody<CccdVerifyRequest>(rawBody, pathname);
      const data: CccdMathValidationResult = verifyCccdMathLogic(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "INVALID_OR_FABRICATED_CCCD";
      // NGHỊ ĐỊNH 13 BẮT BUỘC: Chỉ ghi bản đã che mờ (079******123), KHÔNG BAO GIỜ ghi số CCCD gốc!
      const auditHash = recordAudit("V2_CCCD_MATH_VERIFY", {
        maskedCccd: data.maskedCccd,
        valid: data.valid,
        verdict: data.verdict,
        riskScore: data.riskScore,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "FAKE_RECEIPT_FORGERY" : "NONE",
        blocked,
        latencyMs,
      });
      if (blocked) {
        broadcastBlockedScamEvent({
          endpoint: pathname,
          category: "FAKE_RECEIPT_FORGERY",
          verdict: data.verdict,
          riskScore: data.riskScore,
          riskLevel: data.riskLevel,
          summary: `Phát hiện số CCCD sai logic toán học (${data.maskedCccd}).`,
          protectedAmountVnd: 20_000_000,
          latencyMs,
        });
      }

      sendJson<CccdMathValidationResult>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 26. POST /api/v1/scam/v3/correlate-killchain (Multimodal 5-Stage Kill-Chain Correlator + BLHS Evidence Bundle)
    if (req.method === "POST" && pathname === "/api/v1/scam/v3/correlate-killchain") {
      const body = parseJsonBody<MultimodalKillChainRequest>(rawBody, pathname);
      const data: MultimodalKillChainResponse = correlateMultimodalKillChain(body);
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "CRITICAL_MULTIMODAL_KILLCHAIN";
      const auditHash = recordAudit("V3_MULTIMODAL_KILLCHAIN", {
        verdict: data.verdict,
        killChainScore: data.killChainScore,
        stagesTriggered: data.stagesTriggeredCount,
        bundleId: data.evidenceBundle.bundleId,
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "POLICE_GOV_IMPERSONATION" : "NONE",
        blocked,
        latencyMs,
        protectedAmountVnd: body.lossAmountVnd ?? (blocked ? 50_000_000 : null),
      });
      sendJson<MultimodalKillChainResponse>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 27. POST /api/v1/scam/v3/inspect-brand-55 (57-Brand & Gov Portal Homoglyph Matrix)
    if (req.method === "POST" && pathname === "/api/v1/scam/v3/inspect-brand-55") {
      const body = parseJsonBody<{ urlOrDomain?: string }>(rawBody, pathname);
      const data: BrandHomoglyphInspectResult = inspectVnBrand55Homoglyph(
        typeof body.urlOrDomain === "string" ? body.urlOrDomain : "",
      );
      const latencyMs = Math.round(performance.now() - started);
      const blocked = data.verdict === "CRITICAL_BRAND_SPOOFING";
      const auditHash = recordAudit("V3_BRAND_55_HOMOGLYPH", {
        verdict: data.verdict,
        riskScore: data.riskScore,
        official: data.isOfficialVerified,
        matchedBrand: data.matchedBrand ?? "none",
      });
      trackTelemetry({
        endpoint: pathname,
        category: blocked ? "PHISHING_TYPOSQUATTING" : "NONE",
        blocked,
        latencyMs,
      });
      sendJson<BrandHomoglyphInspectResult>(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          auditHash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 28. POST /api/v1/scam/v3/legal-selfcheck (M3 Legal Compliance Self-Audit vs vn-law-check 2026)
    if (req.method === "POST" && pathname === "/api/v1/scam/v3/legal-selfcheck") {
      const data = buildM3LegalSelfCheckReport();
      const latencyMs = Math.round(performance.now() - started);
      sendJson(200, {
        success: true,
        data,
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs,
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    sendJson(404, {
      success: false,
      error: { code: "NOT_FOUND", message: `Route ${req.method} ${pathname} không tồn tại.` },
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
  } catch (err) {
    if (err instanceof WavFormatError || err instanceof PdfFormatError) {
      sendJson(err.statusCode, {
        success: false,
        error: {
          code: err.code,
          message: err.message,
        },
        meta: {
          requestId: crypto.randomUUID(),
          service: "anti-scam",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }
    const safe = buildSafeClientError(err);
    const code = err instanceof HttpSecurityError ? err.code : safe.code;
    if (safe.statusCode >= 500) {
      logStructuredSecurityEvent("ERROR", "anti-scam", "UNHANDLED_REQUEST_ERROR", {
        pathname,
        statusCode: safe.statusCode,
        errorName: err instanceof Error ? err.name : typeof err,
      });
    }
    sendJson(safe.statusCode, {
      success: false,
      error: {
        code,
        message: safe.message,
      },
      meta: {
        requestId: crypto.randomUUID(),
        service: "anti-scam",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
  }
}

const server = createServer((req, res) => {
  // Lỗi lọt ra khỏi hàm async sẽ dừng cả tiến trình, nên đây là chốt chặn cuối.
  handleRequest(req, res).catch((err) => {
    logStructuredSecurityEvent("ERROR", "anti-scam", "UNCAUGHT_HANDLER_ERROR", { errorName: err instanceof Error ? err.name : typeof err });
    if (res.headersSent) {
      res.destroy();
      return;
    }
    const safe = buildSafeClientError(err);
    res.writeHead(safe.statusCode, { "content-type": "application/json; charset=utf-8", ...buildCorsAndSecurityHeaders() });
    res.end(JSON.stringify({ success: false, error: { code: safe.code, message: safe.message } }));
  });
});

// Client gửi nhỏ giọt (slowloris) không giữ được kết nối lâu. Luồng SSE không bị ảnh hưởng: body của nó đã nhận xong.
server.headersTimeout = 10_000;
server.requestTimeout = 30_000;

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M3 - Anti-Scam] Listening on http://localhost:${PORT}`);
  });
}
