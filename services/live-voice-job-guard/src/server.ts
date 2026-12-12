/**
 * TrustShield.ai — Live Voice & Job Scam Guard HTTP Server (Port 4011)
 *
 * - 100% Pure TypeScript / Node 20+ built-ins (Zero external runtime dependencies).
 * - Bảo mật HTTP 20 lớp: OWASP headers (cho phép microphone & display-capture same-origin),
 *   strict CORS (cho phép X-AI-Api-Key), Rate Limit 429, Payload Limit 413, Strict JSON Object 400,
 *   Scanner Probe Block 404, Zero API-Key Logging/Persistence, Crash-Safe WAL SHA-256.
 * - Export { server } và DISABLE_AUTO_LISTEN=1 tương thích trực tiếp Unified 11-in-1 Gateway.
 */

import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  withSessionAiKey,
} from "../../../shared/security-core/src/index";
import {
  getConfiguredAiStatus,
  scrubApiSecrets,
  testAiProviderConnection,
  type AiProviderName,
} from "./ai-provider-client";
import { JOB_SCAM_DEMO_SAMPLES } from "./job-scam-corpus";
import { analyzeJobScam, type JobScamInput } from "./job-scam-engine";
import {
  analyzeLiveCallChunk,
  DEMO_CALL_SCENARIOS,
  runDemoCallSimulation,
  type CallCaptureMode,
  type LiveCallChunkInput,
} from "./live-call-engine";
import {
  buildOpenApiSpec,
  createTelemetryState,
  observeLatency,
  renderDocsHtml,
  renderPrometheusMetrics,
} from "./openapi-and-metrics";
import { checkMeetFace, readSheet } from "./meet-face-engine";
import { VoiceJobWalStore } from "./wal-store";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(__dirname, "..", "public");
const PORT = Number(process.env.VOICE_JOB_PORT || process.env.PORT || 4011);

const MAX_JSON_BYTES = 1 * 1024 * 1024; // 1 MB cho JSON thông thường
const MAX_AUDIO_JSON_BYTES = 5 * 1024 * 1024; // 5 MB cho chunk kèm .wav Base64

const MIME_BY_EXT: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function buildServiceHeaders(req: IncomingMessage): Record<string, string> {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
  const base = buildCorsAndSecurityHeaders(origin);
  return {
    ...base,
    "Permissions-Policy": "camera=(), geolocation=(), payment=(), usb=(), microphone=(self), display-capture=(self)",
    "Access-Control-Allow-Headers":
      `${base["Access-Control-Allow-Headers"]}, X-AI-Api-Key`,
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self' http://localhost:3000 http://127.0.0.1:3000 http://localhost:4011 http://127.0.0.1:4011; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
  };
}

function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const headers = {
    ...buildServiceHeaders(req),
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  };
  res.writeHead(statusCode, headers);
  res.end(JSON.stringify(body));
}

function sendText(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  contentType: string,
  text: string,
): void {
  res.writeHead(statusCode, {
    ...buildServiceHeaders(req),
    "Content-Type": contentType,
  });
  res.end(text);
}

function extractByokKey(req: IncomingMessage): string | undefined {
  const raw = req.headers["x-ai-api-key"];
  const val = Array.isArray(raw) ? raw[0] : raw;
  const trimmed = (val ?? "").trim();
  return trimmed.length >= 10 ? trimmed : undefined;
}

export function createVoiceJobServer(options?: {
  walPath?: string;
  rateLimitPerMin?: number;
  port?: number;
}): { server: Server; walStore: VoiceJobWalStore } {
  const walStore = new VoiceJobWalStore(options?.walPath);
  const telemetry = createTelemetryState();
  const rateLimitPerMin =
    options?.rateLimitPerMin ?? Number(process.env.VOICE_JOB_RATE_LIMIT || 300);
  const effectivePort = options?.port ?? PORT;

  const srv = createServer(async (req, res) => {
    const started = performance.now();
    telemetry.requestsTotal += 1;
    const byokKey = extractByokKey(req);

    try {
      const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? `localhost:${effectivePort}`}`);
      const pathname = parsedUrl.pathname;
      const method = (req.method ?? "GET").toUpperCase();

      if (isScannerProbePath(pathname)) {
        sendJson(req, res, 404, { success: false, error: "NOT_FOUND" });
        return;
      }

      if (method === "OPTIONS") {
        res.writeHead(204, buildServiceHeaders(req));
        res.end();
        return;
      }

      // Rate limiting cho API routes
      if (pathname.startsWith("/api/")) {
        const ip = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";
        const rl = checkRateLimit(ip, {
          bucket: `voice-job-4011-${effectivePort}`,
          limit: rateLimitPerMin,
          windowMs: 60_000,
        });
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            {
              success: false,
              error: "RATE_LIMIT_EXCEEDED",
              message: "Quá nhiều yêu cầu trong 1 phút. Vui lòng thử lại sau ít giây.",
              retryAfterSec: rl.retryAfterSec,
            },
            { "Retry-After": String(rl.retryAfterSec) },
          );
          return;
        }
      }

      // --- Observability & Docs ---
      if (method === "GET" && pathname === "/health") {
        const integrity = walStore.getIntegrityStatus();
        sendJson(req, res, 200, {
          status: "ok",
          service: "@hackathon/live-voice-job-guard",
          port: effectivePort,
          version: "1.0.0",
          walIntegrity: integrity,
          aiStatus: getConfiguredAiStatus(),
          uptimeSec: Math.round((Date.now() - telemetry.startedAtMs) / 1000),
        });
        return;
      }

      if (method === "GET" && pathname === "/metrics") {
        const integrity = walStore.getIntegrityStatus();
        sendText(
          req,
          res,
          200,
          "text/plain; version=0.0.4; charset=utf-8",
          renderPrometheusMetrics(telemetry, integrity.totalAuditEntries),
        );
        return;
      }

      if (method === "GET" && pathname === "/openapi.json") {
        sendJson(req, res, 200, buildOpenApiSpec(effectivePort));
        return;
      }

      if (method === "GET" && pathname === "/docs") {
        sendText(req, res, 200, "text/html; charset=utf-8", renderDocsHtml());
        return;
      }

      // --- AI Provider Status & Live Ping Test (never exposes keys) ---
      if (method === "GET" && (pathname === "/api/v1/voice-job/ai-status" || pathname === "/api/v1/voice-job/ai/status")) {
        sendJson(req, res, 200, {
          success: true,
          ...getConfiguredAiStatus(),
          demoCallScenarios: DEMO_CALL_SCENARIOS.map((s) => ({
            id: s.id,
            title: s.title,
            captureMode: s.captureMode,
            audioMode: s.audioMode,
            description: s.description,
            turnCount: s.turns.length,
          })),
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/voice-job/ai/test-key") {
        const raw = await readLimitedBody(req, MAX_JSON_BYTES);
        const body = parseJsonObjectBody<Record<string, unknown>>(raw);
        const provider = typeof body.provider === "string" ? (body.provider as AiProviderName) : "auto";
        const ping = await testAiProviderConnection({ provider, byokApiKey: byokKey });
        sendJson(req, res, 200, { success: true, ...ping });
        return;
      }

      // --- PART 1: REAL-TIME LIVE CALL ANALYSIS ---
      if (method === "POST" && pathname === "/api/v1/voice-job/live-call/analyze-chunk") {
        const raw = await readLimitedBody(req, MAX_AUDIO_JSON_BYTES);
        const body = parseJsonObjectBody<Record<string, unknown>>(raw);

        const transcriptChunk = typeof body.transcriptChunk === "string" ? body.transcriptChunk : "";
        const pcmBase64 = typeof body.pcmBase64 === "string" ? body.pcmBase64 : undefined;
        const audioMetrics =
          body.audioMetrics && typeof body.audioMetrics === "object" && !Array.isArray(body.audioMetrics)
            ? (body.audioMetrics as LiveCallChunkInput["audioMetrics"])
            : undefined;

        if (!transcriptChunk.trim() && !pcmBase64?.trim() && !audioMetrics) {
          sendJson(req, res, 400, {
            success: false,
            error: "EMPTY_CALL_CHUNK",
            message: "Cần cung cấp ít nhất transcriptChunk, pcmBase64 (.wav) hoặc audioMetrics.",
          });
          return;
        }

        const captureMode: CallCaptureMode =
          body.captureMode === "INTERNAL_SYSTEM_AUDIO" ? "INTERNAL_SYSTEM_AUDIO" : "EXTERNAL_MIC";

        const result = await analyzeLiveCallChunk(
          {
            sessionId: typeof body.sessionId === "string" ? body.sessionId : undefined,
            captureMode,
            transcriptChunk,
            pcmBase64,
            audioMetrics,
            aiProvider: typeof body.aiProvider === "string" ? (body.aiProvider as AiProviderName) : undefined,
            byokApiKey: byokKey,
            offlineMode: body.offlineMode === true,
            privateCall: body.privateCall === true,
          },
          walStore,
        );

        telemetry.callsAnalyzedTotal += 1;
        if (result.safetyLevel === "DANGER_SCAM" || result.safetyLevel === "CRITICAL_HANGUP") {
          telemetry.scamCallsFlaggedTotal += 1;
        }
        if (result.safetyLevel === "CRITICAL_HANGUP") {
          telemetry.criticalHangupAlertsTotal += 1;
        }

        if (process.env.SILENT_ACCESS_LOGS !== "1") {
          logStructuredSecurityEvent("INFO", "live-voice-job-guard", "LIVE_CALL_CHUNK_PROCESSED", {
            sessionId: result.sessionId,
            captureMode: result.captureMode,
            safetyLevel: result.safetyLevel,
            safetyMeterScore: result.safetyMeterScore,
            deepfakeProb: result.audioDeepfake.syntheticVoiceProbability,
            usedExternalAi: result.aiReasoning.usedExternalAi,
          });
        }

        sendJson(req, res, 200, { success: true, ...result });
        return;
      }

      // --- Cuộc gọi video: soi khuôn mặt thật hay giả trước khi ghi âm ---
      if (method === "POST" && pathname === "/api/v1/voice-job/meet/face-check") {
        const body = parseJsonObjectBody<Record<string, unknown>>(await readLimitedBody(req, MAX_AUDIO_JSON_BYTES));
        if (body.consent !== true) {
          sendJson(req, res, 403, { success: false, error: "CONSENT_REQUIRED", message: "Cần báo cho người trong cuộc gọi và bấm đồng ý trước khi soi khuôn mặt." });
          return;
        }
        const sheetBase64 = readSheet(body.sheetBase64);
        if (!sheetBase64) {
          sendJson(req, res, 415, { success: false, error: "JPEG_REQUIRED", message: "Cần ảnh JPEG ghép từ cuộc gọi." });
          return;
        }
        const result = await withSessionAiKey(req.headers, () =>
          checkMeetFace({ sheetBase64, frameMotion: typeof body.frameMotion === "number" ? body.frameMotion : undefined, challenge: body.challenge === true }),
        );
        sendJson(req, res, 200, { success: true, ...result });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/voice-job/live-call/simulate-demo") {
        const raw = await readLimitedBody(req, MAX_JSON_BYTES);
        const body = parseJsonObjectBody<Record<string, unknown>>(raw);
        const scenarioId =
          typeof body.scenarioId === "string" ? body.scenarioId : DEMO_CALL_SCENARIOS[0].id;
        const sim = await runDemoCallSimulation(scenarioId, walStore, {
          aiProvider: typeof body.aiProvider === "string" ? (body.aiProvider as AiProviderName) : undefined,
          byokApiKey: byokKey,
          offlineMode: body.offlineMode !== false,
        });
        telemetry.callsAnalyzedTotal += sim.turnResults.length;
        const last = sim.turnResults[sim.turnResults.length - 1];
        if (last && (last.safetyLevel === "DANGER_SCAM" || last.safetyLevel === "CRITICAL_HANGUP")) {
          telemetry.scamCallsFlaggedTotal += 1;
        }
        if (last?.safetyLevel === "CRITICAL_HANGUP") {
          telemetry.criticalHangupAlertsTotal += 1;
        }
        sendJson(req, res, 200, { success: true, ...sim });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/voice-job/live-call/sessions") {
        sendJson(req, res, 200, {
          success: true,
          walIntegrity: walStore.getIntegrityStatus(),
          sessions: walStore.listSessions(30),
          recentJobScans: walStore.listRecentJobScans(20),
        });
        return;
      }

      const sessionMatch = pathname.match(/^\/api\/v1\/voice-job\/live-call\/sessions\/([^/]+)$/);
      if (method === "GET" && sessionMatch) {
        const sid = decodeURIComponent(sessionMatch[1]);
        const session = walStore.getSession(sid);
        if (!session) {
          sendJson(req, res, 404, {
            success: false,
            error: "SESSION_NOT_FOUND",
            message: "Không tìm thấy phiên gọi yêu cầu.",
          });
          return;
        }
        sendJson(req, res, 200, { success: true, session });
        return;
      }

      // --- PART 2: DEEP 12-PATTERN VIETNAMESE JOB SCAM ENGINE ---
      if (method === "GET" && pathname === "/api/v1/voice-job/job-scam/samples") {
        sendJson(req, res, 200, {
          success: true,
          samples: JOB_SCAM_DEMO_SAMPLES,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/voice-job/job-scam/analyze") {
        const raw = await readLimitedBody(req, MAX_JSON_BYTES);
        const body = parseJsonObjectBody<Record<string, unknown>>(raw);

        const jobInput: JobScamInput = {
          jobTitle: typeof body.jobTitle === "string" ? body.jobTitle : undefined,
          companyName: typeof body.companyName === "string" ? body.companyName : undefined,
          taxCode: typeof body.taxCode === "string" ? body.taxCode : undefined,
          salaryText: typeof body.salaryText === "string" ? body.salaryText : undefined,
          salaryMonthlyVnd: typeof body.salaryMonthlyVnd === "number" ? body.salaryMonthlyVnd : undefined,
          contactChannel: typeof body.contactChannel === "string" ? body.contactChannel : undefined,
          contactEmailOrLink: typeof body.contactEmailOrLink === "string" ? body.contactEmailOrLink : undefined,
          contactPhone: typeof body.contactPhone === "string" ? body.contactPhone : undefined,
          requirementsSummary: typeof body.requirementsSummary === "string" ? body.requirementsSummary : undefined,
          description: typeof body.description === "string" ? body.description : undefined,
          imagePreviewText: typeof body.imagePreviewText === "string" ? body.imagePreviewText : undefined,
          offerLetterText: typeof body.offerLetterText === "string" ? body.offerLetterText : undefined,
          aiProvider: typeof body.aiProvider === "string" ? (body.aiProvider as AiProviderName) : undefined,
          byokApiKey: byokKey,
          offlineMode: body.offlineMode === true,
        };

        const hasAnyText = Boolean(
          jobInput.jobTitle?.trim() ||
            jobInput.description?.trim() ||
            jobInput.offerLetterText?.trim() ||
            jobInput.contactEmailOrLink?.trim(),
        );
        if (!hasAnyText) {
          sendJson(req, res, 400, {
            success: false,
            error: "EMPTY_JOB_INPUT",
            message: "Vui lòng nhập tiêu đề hoặc nội dung tin tuyển dụng cần kiểm tra.",
          });
          return;
        }

        const result = await analyzeJobScam(jobInput, walStore);
        telemetry.jobsAnalyzedTotal += 1;
        if (result.verdict === "HIGH_JOB_SCAM_RISK" || result.verdict === "CRITICAL_TRAFFICKING_OR_FRAUD") {
          telemetry.jobScamsFlaggedTotal += 1;
        }
        if (result.humanTraffickingAlert) {
          telemetry.traffickingAlertsTotal += 1;
        }

        sendJson(req, res, 200, { success: true, ...result });
        return;
      }

      // --- Static UI Files (public/) ---
      if (method === "GET") {
        const cleanRel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        if (!cleanRel.includes("..")) {
          const filePath = resolve(PUBLIC_DIR, cleanRel);
          if (filePath.startsWith(PUBLIC_DIR) && existsSync(filePath)) {
            const ext = extname(filePath).toLowerCase();
            const mime = MIME_BY_EXT[ext];
            if (mime) {
              const content = readFileSync(filePath, "utf8");
              sendText(req, res, 200, mime, content);
              return;
            }
          }
        }
      }

      sendJson(req, res, 404, {
        success: false,
        error: "ROUTE_NOT_FOUND",
        message: "Đường dẫn không tồn tại trên Live Voice & Job Guard (:4011).",
      });
    } catch (err) {
      const safeErr = buildSafeClientError(err);
      sendJson(req, res, safeErr.statusCode, {
        success: false,
        error: safeErr.code,
        message: scrubApiSecrets(safeErr.message, byokKey),
      });
    } finally {
      observeLatency(telemetry, Math.max(0.05, performance.now() - started));
    }
  });

  return { server: srv, walStore };
}

const defaultInstance = createVoiceJobServer();
export const server: Server = defaultInstance.server;
export const walStore: VoiceJobWalStore = defaultInstance.walStore;

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(
      `[TrustShield Live Voice & Job Guard] Listening on http://localhost:${PORT} (Docs: /docs | Metrics: /metrics | Health: /health)`,
    );
  });
}
