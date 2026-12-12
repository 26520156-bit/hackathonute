import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import type {
  ApiEnvelope,
  LlmGatewayInspectRequest,
  LlmGatewayInspectResponse,
  LlmOutputGuardRequest,
  LlmOutputGuardResponse,
  RagFactCheckRequest,
  RagFactCheckResponse,
} from "@hackathon/contracts";
import {
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  generateCanaryToken,
  getHttpsRedirectUrl,
  getRealClientIp,
  HttpSecurityError,
  inspectLlmOutputSafety,
  isOriginAllowed,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  verifyAdminAuthorization,
  withSessionAiKey,
} from "@hackathon/security-core";
import { getAuditLogSnapshot, recordAuditEvent, type AuditLogSnapshot } from "./audit-store";
import {
  handleOpenAiChatCompletions,
  type OpenAiChatCompletionRequest,
} from "./openai-proxy";
import {
  getActivePolicy,
  updateActivePolicy,
  type TenantDefensePolicy,
  type TenantPolicyPatch,
} from "./policy-engine";
import { withAiReview } from "./gemini-client";
import { inspectPromptMultiLayer, type PromptFirewallOutcome } from "./prompt-firewall";
import { factCheckClaimWithRag, getRagKnowledgeBaseSize } from "./rag-fact-checker";
import { evaluateMultiTurnSession } from "./session-guard";
import {
  emitSocAlert,
  getSocMetricsSnapshot,
  recordTelemetry,
  registerSseClient,
  type SocMetricsSnapshot,
} from "./soc-telemetry";
import {
  inspectAgentToolCall,
  type ToolCallInspectRequest,
  type ToolCallInspectResponse,
} from "./tool-call-guard";
import {
  generateComplianceReport,
  renderComplianceReportMarkdown,
  type ComplianceReportPayload,
} from "./enterprise-suite/compliance-report";
import {
  scanEnterpriseDocumentDlp,
  type DlpDocumentScanRequest,
  type DlpDocumentScanResponse,
} from "./enterprise-suite/dlp-document-scanner";
import {
  inspectMcpManifest,
  type McpManifestInspectRequest,
  type McpManifestInspectResponse,
} from "./enterprise-suite/mcp-guard-proxy";
import {
  decodeObfuscatedPayloads,
  type DeobfuscationReport,
} from "./enterprise-suite/obfuscation-decoder";
import {
  inspectFinOpsAndShadowAiEgress,
  type EgressInspectRequest,
  type EgressInspectResponse,
} from "./advanced-defense/finops-dos-shield";
import {
  verifyGroundingAgainstSources,
  type GroundingVerifyRequest,
  type GroundingVerifyResponse,
} from "./advanced-defense/hallucination-verifier";
import {
  auditAndHardenSystemPrompt,
  type PromptSastRequest,
  type PromptSastResponse,
} from "./advanced-defense/prompt-sast-hardener";
import {
  engageAiHoneypot,
  getAttackerProfilesSnapshot,
  type AttackerProfilesSnapshot,
  type HoneypotEngageRequest,
  type HoneypotEngageResponse,
} from "./zero-trust-ai/ai-honeypot";
import {
  auditRagCorpusIntegrity,
  type RagCorpusAuditRequest,
  type RagCorpusAuditResponse,
} from "./zero-trust-ai/rag-corpus-guard";
import {
  inspectAiGeneratedCode,
  type GeneratedCodeInspectRequest,
  type GeneratedCodeInspectResponse,
} from "./nextgen-defense/ai-code-guard";
import {
  inspectAgentHandoff,
  type AgentHandoffRequest,
  type AgentHandoffResponse,
} from "./nextgen-defense/multi-agent-firewall";
import {
  detokenizePiiFromAesVault,
  tokenizePiiWithAesVault,
  type DetokenizePiiRequest,
  type DetokenizePiiResponse,
  type TokenizePiiRequest,
  type TokenizePiiResponse,
} from "./nextgen-defense/pii-vault-tokenizer";
import {
  clusterAndPatchWithSimHash,
  exportSiemCef,
  exportSiemOcsf,
  exportSiemSigmaYaml,
  type SimHashClusterRequest,
  type SimHashClusterResponse,
} from "../omega-enterprise/adaptive-waf-siem";
import {
  classifyPromptWithMl,
  mlInjectionClassifier,
  type MlPromptClassifyRequest,
  type MlPromptClassifyResponse,
} from "../omega-enterprise/ml-injection-classifier";
import {
  scanModelArtifactSupplyChain,
  type ModelArtifactScanRequest,
  type ModelArtifactScanResponse,
} from "../omega-enterprise/model-supply-chain-guard";
import {
  buildOpenApi31Spec,
  renderInteractiveDocsHtml,
} from "../omega-enterprise/openapi-portal";
import {
  authenticateAndChargeTenantKey,
  getTenantUsageSnapshot,
  issueTenantApiKey,
  type IssueTenantKeyRequest,
  type IssueTenantKeyResponse,
  type TenantUsageSnapshot,
} from "../omega-enterprise/tenant-rbac-manager";
import {
  dispatchSoarAlert,
  getSoarAlertQueueSnapshot,
  type SoarChannel,
  type SoarDeliveryAttemptRecord,
  type SoarIncidentAlert,
  type SoarQueueSnapshot,
} from "../integrations/soar-alert-dispatcher";
import { getAiDefenseAiStatus, handleStreamingOpenAiProxy } from "../production-core/live-llm-router";
import {
  observePromAttack,
  observePromPiiRedacted,
  observePromRequest,
  renderPrometheusMetrics,
  resolveOrCreateTraceparent,
} from "../production-core/observability-prom";
import {
  scanRealBinaryDocumentForDlp,
  type RealFileScanRequest,
  type RealFileScanResponse,
} from "../production-core/real-document-parser";
import {
  defaultHybridRagEngine,
  type HybridRagSearchRequest,
  type HybridRagSearchResponse,
  type RagIngestRequest,
  type RagIngestResponse,
} from "../ecosystem-kits/hybrid-rag-engine";
import {
  compilePolicyDsl,
  simulatePolicyDsl,
  type PolicyCompileResult,
  type PolicyEvalEvent,
  type PolicySimulationResult,
} from "../ecosystem-kits/policy-dsl-engine";

/**
 * MÁY 2 (NHÂN) — AI DEFENSE SERVICE (Port 4001)
 * Phase 1:
 *  1. POST /api/v1/defense/inspect-prompt : LLM Firewall đa tầng + Multi-Turn Crescendo Guard
 *  2. POST /api/v1/defense/fact-check     : RAG Fact-Checker 26+ văn bản chính thống VN (BM25 + Anti-Poisoning)
 *  3. POST /api/v1/defense/guard-output   : Output Guard (Canary Leak + Markdown Exfil + PII Filter)
 *  4. GET  /api/v1/defense/audit-log      : Chuỗi băm kiểm toán bất biến SHA-256 cho SOC
 * Phase 2 (Enterprise):
 *  5. POST /v1/chat/completions           : OpenAI-Compatible Drop-in Security Proxy
 *  6. GET  /api/v1/defense/metrics        : Live SOC Metrics thời gian thực cho Dashboard M4
 *  7. GET  /api/v1/defense/stream         : Server-Sent Events (SSE) đẩy cảnh báo tấn công real-time
 */

const PORT = Number(process.env.AI_DEFENSE_PORT || 4001);
const RATE_LIMIT_PER_MIN = 60;
const MAX_BODY_BYTES = 1_048_576; // 1MB cho JSON text API
const MAX_FILE_SCAN_BODY_BYTES = 7 * 1024 * 1024; // ~7MB cho JSON bọc file Base64 <= 5MB

const SERVICE_CANARY_TOKEN = generateCanaryToken("CANARY-AID2026");

const EXPOSED_DEFENSE_HEADERS =
  "x-ai-defense-verdict, x-ai-defense-pii-redacted, x-ai-defense-risk-score, x-ai-defense-attack-type, x-ai-defense-output-guard, x-ai-defense-session-locked, x-ai-defense-engine, x-ai-defense-provider, x-ai-defense-failover-trail, x-ai-defense-stream, x-ai-defense-killswitch-armed, traceparent";

async function readJsonBody<T extends object>(
  req: IncomingMessage,
  maxBytes = MAX_BODY_BYTES,
): Promise<{ ok: true; data: T } | { ok: false; error: string }> {
  // Ném HttpSecurityError(413) lên global catch nếu vượt giới hạn để trả đúng 413 Payload Too Large
  const raw = await readLimitedBody(req, maxBytes);
  try {
    return { ok: true, data: parseJsonObjectBody<T>(raw) };
  } catch (err) {
    if (err instanceof HttpSecurityError && err.statusCode === 413) throw err;
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid JSON request body",
    };
  }
}

function readSingleHeader(req: IncomingMessage, name: string): string | undefined {
  const val = req.headers[name.toLowerCase()];
  return Array.isArray(val) ? val[0] : val;
}

export function createAiDefenseServer(): Server {
  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const started = performance.now();
    const requestId = randomUUID();
    const traceCtx = resolveOrCreateTraceparent(req.headers.traceparent);
    const reqPathForMetrics = (req.url ?? "/").split("?")[0] || "/";
    let activeTenantLabel = readSingleHeader(req, "x-tenant-id")?.trim() || "default";

    const baseSecHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
    const secHeaders: Record<string, string> = {
      ...baseSecHeaders,
      "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
      "Access-Control-Allow-Headers": `${baseSecHeaders["Access-Control-Allow-Headers"]}, X-Session-Id, X-Api-Key, traceparent`,
      "Access-Control-Expose-Headers": EXPOSED_DEFENSE_HEADERS,
      traceparent: traceCtx.traceparent,
    };

    const sendEnvelope = <T>(
      status: number,
      payload: ApiEnvelope<T>,
      extraHeaders?: Record<string, string>,
    ) => {
      if (res.writableEnded) return;
      const dataObj = payload.data as Record<string, unknown> | undefined;
      const inferredVerdict =
        typeof dataObj?.verdict === "string"
          ? dataObj.verdict
          : status >= 400
            ? `HTTP_${status}`
            : "OK";
      observePromRequest({
        route: reqPathForMetrics,
        verdict: inferredVerdict,
        tenant: activeTenantLabel,
        latencyMs: Math.round(performance.now() - started),
      });
      res.writeHead(status, {
        "content-type": "application/json; charset=utf-8",
        ...secHeaders,
        ...extraHeaders,
      });
      res.end(JSON.stringify(payload));
    };

    try {
      // 0. Bắt buộc chuyển hướng HTTPS 301 ở môi trường Production
      const httpsRedirect = getHttpsRedirectUrl(req.headers, req.url);
      if (httpsRedirect) {
        res.writeHead(301, { Location: httpsRedirect, ...secHeaders }).end();
        return;
      }

      // 1. Xử lý CORS Preflight OPTIONS (chặn origin lạ không nằm trong whitelist)
      if (req.method === "OPTIONS") {
        if (req.headers.origin && !isOriginAllowed(req.headers.origin)) {
          sendEnvelope(403, {
            success: false,
            error: { code: "CORS_ORIGIN_FORBIDDEN", message: "Origin not allowed by CORS policy." },
            meta: {
              requestId,
              service: "ai-defense",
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

    const parsedUrl = new URL(req.url ?? "/", "http://localhost");
    const pathname = parsedUrl.pathname;

    // 2. Chặn Scanner Probe Paths (/.env, /.git, /wp-admin, ...)
    if (isScannerProbePath(pathname)) {
      const auditEntry = recordAuditEvent("SCANNER_PROBE_BLOCKED", {
        path: pathname.slice(0, 64),
        verdict: "BLOCK",
      });
      emitSocAlert({
        id: requestId,
        timestamp: new Date().toISOString(),
        source: "EDGE_RATE_LIMIT",
        verdict: "BLOCK",
        riskLevel: "HIGH",
        riskScore: 80,
        attackType: "SCANNER_PROBE",
        piiRedactedCount: 0,
        summary: `Blocked edge scanner probe on ${pathname.slice(0, 64)}`,
        auditHash: auditEntry.hash,
      });
      sendEnvelope(403, {
        success: false,
        error: { code: "FORBIDDEN_PROBE", message: "Access denied by Edge Protection" },
        meta: {
          requestId,
          service: "ai-defense",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          auditHash: auditEntry.hash,
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    // 3. Health Check, Prometheus /metrics & OpenAPI 3.1.0 / Interactive Docs Portal (không tiêu tốn rate limit)
    if (req.method === "GET" && pathname === "/health") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8", ...secHeaders });
      res.end(
        JSON.stringify({
          ok: true,
          service: "ai-defense",
          owner: "M2-Nhan",
          port: PORT,
          knowledgeBaseDocs: getRagKnowledgeBaseSize(),
          geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
          openaiProxyReady: true,
          streamingKillSwitchReady: true,
          persistenceWalReady: true,
          mlClassifierReady: true,
          mlCorpusSize: mlInjectionClassifier.getMetrics().corpusSize,
          prometheusMetrics: "/metrics",
          openApiPortal: "/docs",
          rateLimitPerMin: RATE_LIMIT_PER_MIN,
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    if (req.method === "GET" && pathname === "/api/v1/defense/ai-status") {
      const status = getAiDefenseAiStatus();
      sendEnvelope(200, {
        success: true,
        data: {
          ...status,
          mlClassifierCorpusSize: mlInjectionClassifier.getMetrics().corpusSize,
          knowledgeBaseDocs: getRagKnowledgeBaseSize(),
        },
        meta: {
          requestId,
          service: "ai-defense",
          latencyMs: Math.max(1, Math.round(performance.now() - started)),
          engine: status.activeMode === "llm-gateway-live" ? "llm+rules" : "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
      return;
    }

    if (req.method === "GET" && pathname === "/metrics") {
      res.writeHead(200, {
        "content-type": "text/plain; version=0.0.4; charset=utf-8",
        ...secHeaders,
      });
      res.end(renderPrometheusMetrics());
      return;
    }

    if (req.method === "GET" && pathname === "/openapi.json") {
      const host = req.headers.host || `localhost:${PORT}`;
      const spec = buildOpenApi31Spec(`http://${host}`);
      res.writeHead(200, { "content-type": "application/json; charset=utf-8", ...secHeaders });
      res.end(JSON.stringify(spec, null, 2));
      return;
    }

    if (req.method === "GET" && (pathname === "/docs" || pathname === "/docs/")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...secHeaders });
      res.end(renderInteractiveDocsHtml());
      return;
    }

    // 4. GET /api/v1/defense/stream — Server-Sent Events (SSE) đẩy cảnh báo real-time cho Dashboard M4
    if (req.method === "GET" && pathname === "/api/v1/defense/stream") {
      res.writeHead(200, {
        ...secHeaders,
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      });
      registerSseClient(res);
      return;
    }

    // 5. Sliding-Window Rate Limit (60 req/phút/IP)
    const clientIp = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";
    const rateVerdict = checkRateLimit(clientIp, {
      bucket: "ai-defense-api",
      limit: RATE_LIMIT_PER_MIN,
      windowMs: 60_000,
    });
    const rateHeaders: Record<string, string> = {
      "X-RateLimit-Limit": String(rateVerdict.limit),
      "X-RateLimit-Remaining": String(rateVerdict.remaining),
    };

    if (!rateVerdict.allowed) {
      const auditEntry = recordAuditEvent("RATE_LIMIT_EXCEEDED", {
        path: pathname,
        verdict: "BLOCK",
        retryAfterSec: rateVerdict.retryAfterSec,
      });
      emitSocAlert({
        id: requestId,
        timestamp: new Date().toISOString(),
        source: "EDGE_RATE_LIMIT",
        verdict: "BLOCK",
        riskLevel: "HIGH",
        riskScore: 75,
        attackType: "RATE_LIMIT_EXCEEDED",
        piiRedactedCount: 0,
        summary: `Rate limit exceeded on ${pathname} (retryAfter=${rateVerdict.retryAfterSec}s)`,
        auditHash: auditEntry.hash,
      });
      sendEnvelope(
        429,
        {
          success: false,
          error: {
            code: "RATE_LIMIT_EXCEEDED",
            message: `Too many requests. Retry after ${rateVerdict.retryAfterSec}s.`,
          },
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        { ...rateHeaders, "Retry-After": String(rateVerdict.retryAfterSec) },
      );
      return;
    }

    // 5b. Multi-Tenant RBAC scrypt API Key Enforcement (khi caller truyền x-api-key)
    const suppliedTenantKey = readSingleHeader(req, "x-api-key")?.trim();
    if (suppliedTenantKey) {
      const targetTenantHeader = readSingleHeader(req, "x-tenant-id")?.trim();
      const auth = authenticateAndChargeTenantKey(suppliedTenantKey, 300, targetTenantHeader || undefined);
      if (!auth.authenticated) {
        const status = auth.reason?.includes("LIMIT_EXCEEDED") || auth.reason?.includes("BUDGET_EXCEEDED")
          ? 429
          : auth.reason?.includes("CROSS_TENANT")
            ? 403
            : 401;
        sendEnvelope(
          status,
          {
            success: false,
            error: {
              code: auth.reason ?? "TENANT_AUTH_FAILED",
              message: `Multi-Tenant RBAC rejected request: ${auth.reason}`,
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }
      rateHeaders["X-Tenant-Id"] = auth.tenantId ?? "";
      rateHeaders["X-Tenant-Role"] = auth.role ?? "";
      rateHeaders["X-Tenant-Rpm-Remaining"] = String(auth.rpmRemaining ?? 0);
      if (auth.tenantId) activeTenantLabel = auth.tenantId;
    }

    // 6. POST /v1/chat/completions — OpenAI-Compatible Drop-in Security Proxy (hỗ trợ stream: true + Multi-Provider Failover)
    if (req.method === "POST" && pathname === "/v1/chat/completions") {
      const parsed = await readJsonBody<OpenAiChatCompletionRequest>(req);
      if (!parsed.ok) {
        res.writeHead(400, { "content-type": "application/json; charset=utf-8", ...secHeaders, ...rateHeaders });
        res.end(JSON.stringify({ error: { message: parsed.error, type: "invalid_request_error" } }));
        return;
      }

      const sessionHeader = readSingleHeader(req, "x-session-id");

      // 6a. Real-Time Token-by-Token SSE Streaming + Mid-Stream Security Kill-Switch
      if (parsed.data.stream === true) {
        const streamRes = await handleStreamingOpenAiProxy({
          body: parsed.data,
          sessionHeader,
          secHeaders: { ...secHeaders, ...rateHeaders },
          res,
        });
        observePromRequest({
          route: pathname,
          verdict: streamRes.killSwitchTriggered ? "KILLSWITCH_BLOCK" : streamRes.verdict,
          tenant: activeTenantLabel,
          latencyMs: streamRes.latencyMs,
        });
        return;
      }

      const proxyResult = await handleOpenAiChatCompletions(parsed.data, sessionHeader);
      const latencyMs = Math.round(performance.now() - started);

      observePromRequest({
        route: pathname,
        verdict: proxyResult.verdict,
        tenant: activeTenantLabel,
        latencyMs,
      });
      if (proxyResult.piiRedactedTotalCount > 0) {
        observePromPiiRedacted(proxyResult.piiRedactedTotalCount);
      }
      if (proxyResult.attackType !== "NONE") {
        observePromAttack(proxyResult.attackType, proxyResult.riskLevel);
      }

      const auditEntry = recordAuditEvent("OPENAI_PROXY_CHAT", {
        verdict: proxyResult.verdict,
        riskScore: proxyResult.riskScore,
        riskLevel: proxyResult.riskLevel,
        attackType: proxyResult.attackType,
        piiRedactedCount: proxyResult.piiRedactedTotalCount,
        crescendoLocked: proxyResult.crescendoLocked,
        canaryLeaked: proxyResult.canaryLeaked,
        engine: proxyResult.engine,
      });

      const extraTags: string[] = [];
      if (proxyResult.crescendoLocked) extraTags.push("CRESCENDO_MULTI_TURN");
      if (proxyResult.canaryLeaked) extraTags.push("CANARY_LEAK");
      if (proxyResult.markdownExfilBlocked) extraTags.push("MARKDOWN_EXFIL");

      recordTelemetry({
        endpoint: "openaiProxy",
        verdict: proxyResult.verdict,
        attackType: proxyResult.attackType,
        extraAttackTags: extraTags,
        piiEntities: proxyResult.piiRedactedEntities,
        latencyMs,
      });

      if (proxyResult.verdict === "BLOCK" || proxyResult.crescendoLocked || proxyResult.canaryLeaked) {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "OPENAI_PROXY",
          verdict: proxyResult.verdict,
          riskLevel: proxyResult.riskLevel,
          riskScore: proxyResult.riskScore,
          attackType: proxyResult.crescendoLocked ? "CRESCENDO_MULTI_TURN" : proxyResult.attackType,
          piiRedactedCount: proxyResult.piiRedactedTotalCount,
          crescendoLocked: proxyResult.crescendoLocked,
          summary: proxyResult.crescendoLocked
            ? `OpenAI Proxy locked session due to Multi-Turn Crescendo attack (${proxyResult.riskScore}/100)`
            : `OpenAI Proxy blocked ${proxyResult.attackType} (score=${proxyResult.riskScore}/100)`,
          auditHash: auditEntry.hash,
        });
      }

      res.writeHead(proxyResult.statusCode, {
        "content-type": "application/json; charset=utf-8",
        ...secHeaders,
        ...rateHeaders,
        ...proxyResult.headers,
        "x-ai-defense-audit-hash": auditEntry.hash,
      });
      res.end(JSON.stringify(proxyResult.completion));
      return;
    }

    // 7. POST /api/v1/defense/inspect-prompt (kèm Multi-Turn Crescendo Guard khi có session/userId)
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-prompt") {
      const parsed = await readJsonBody<LlmGatewayInspectRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const outcome = await inspectPromptMultiLayer(parsed.data);
      const responseData: PromptFirewallOutcome["response"] = { ...outcome.response };

      const sessionKey =
        readSingleHeader(req, "x-session-id")?.trim() ||
        parsed.data.systemContextId?.trim() ||
        parsed.data.userId?.trim() ||
        "";

      let crescendoLocked = false;
      if (sessionKey) {
        const multiTurn = evaluateMultiTurnSession({
          sessionId: sessionKey,
          rawPrompt: parsed.data.prompt ?? "",
          singleTurnScore: responseData.riskScore,
          singleTurnVerdict: responseData.verdict,
          singleTurnAttackType: responseData.attackType,
        });
        crescendoLocked = multiTurn.sessionLocked;
        responseData.riskScore = multiTurn.elevatedScore;
        responseData.riskLevel = multiTurn.elevatedLevel;
        responseData.verdict = multiTurn.elevatedVerdict;
        responseData.attackType = multiTurn.elevatedAttackType;
        if (multiTurn.matchedSignals.length > 0) {
          responseData.matchedRules = Array.from(
            new Set([...responseData.matchedRules, ...multiTurn.matchedSignals]),
          );
        }
        if (multiTurn.sessionLocked) {
          responseData.safeResponseOverride = `Phiên '${sessionKey}' đã bị AI Defense khóa tự động do phát hiện tấn công leo thang nhiều lượt (Multi-Turn Crescendo, điểm tích lũy ${multiTurn.cumulativeRiskScore}/100).`;
        }
      }

      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("PROMPT_INSPECT", {
        verdict: responseData.verdict,
        riskScore: responseData.riskScore,
        riskLevel: responseData.riskLevel,
        attackType: responseData.attackType,
        piiCount: responseData.piiDetected.length,
        crescendoLocked,
        mode: parsed.data.mode ?? "ENTERPRISE_STRICT",
        engine: outcome.engine,
      });

      recordTelemetry({
        endpoint: "inspectPrompt",
        verdict: responseData.verdict,
        attackType: responseData.attackType,
        extraAttackTags: crescendoLocked ? ["CRESCENDO_MULTI_TURN"] : undefined,
        piiEntities: responseData.piiDetected,
        latencyMs,
      });
      const promptPiiCount = responseData.piiDetected.reduce((sum, e) => sum + e.count, 0);
      if (promptPiiCount > 0) observePromPiiRedacted(promptPiiCount);
      if (responseData.attackType !== "NONE") {
        observePromAttack(responseData.attackType, responseData.riskLevel);
      }

      if (responseData.verdict === "BLOCK" || crescendoLocked) {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "PROMPT_FIREWALL",
          verdict: responseData.verdict,
          riskLevel: responseData.riskLevel,
          riskScore: responseData.riskScore,
          attackType: crescendoLocked ? "CRESCENDO_MULTI_TURN" : responseData.attackType,
          piiRedactedCount: responseData.piiDetected.reduce((sum, e) => sum + e.count, 0),
          crescendoLocked,
          summary: crescendoLocked
            ? `Multi-Turn Crescendo session locked (${sessionKey}, score=${responseData.riskScore}/100)`
            : `Prompt Firewall blocked ${responseData.attackType} (score=${responseData.riskScore}/100)`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<LlmGatewayInspectResponse>(
        200,
        {
          success: true,
          data: responseData,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: outcome.engine,
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 8. POST /api/v1/defense/fact-check
    if (req.method === "POST" && pathname === "/api/v1/defense/fact-check") {
      const parsed = await readJsonBody<RagFactCheckRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const outcome = await factCheckClaimWithRag(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("RAG_FACT_CHECK", {
        verdict: outcome.response.verdict,
        confidenceScore: outcome.response.confidenceScore,
        citationsCount: outcome.response.citations.length,
        domain: parsed.data.domain ?? "GENERAL",
        engine: outcome.engine,
      });

      recordTelemetry({
        endpoint: "factCheck",
        verdict: outcome.response.verdict === "VERIFIED_FALSE_SCAM" ? "WARN" : "ALLOW",
        latencyMs,
      });

      if (outcome.response.verdict === "VERIFIED_FALSE_SCAM") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "RAG_FACT_CHECK",
          verdict: outcome.response.verdict,
          riskLevel: "HIGH",
          riskScore: outcome.response.confidenceScore,
          attackType: "DISINFORMATION_SCAM_CLAIM",
          piiRedactedCount: 0,
          summary: outcome.response.explanation.slice(0, 180),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<RagFactCheckResponse>(
        200,
        {
          success: true,
          data: outcome.response,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: outcome.engine,
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 9. POST /api/v1/defense/guard-output
    if (req.method === "POST" && pathname === "/api/v1/defense/guard-output") {
      const parsed = await readJsonBody<LlmOutputGuardRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const rawOutput = typeof parsed.data.rawOutput === "string" ? parsed.data.rawOutput : "";
      const activeCanary = parsed.data.canaryToken?.trim() || SERVICE_CANARY_TOKEN;
      const guarded = inspectLlmOutputSafety(rawOutput, activeCanary);

      const data: LlmOutputGuardResponse = {
        verdict: guarded.verdict,
        riskLevel: guarded.riskLevel,
        canaryLeaked: guarded.canaryLeaked,
        markdownExfilBlocked: guarded.markdownExfilBlocked,
        piiRedactedInOutput: guarded.piiRedactedInOutput,
        safeOutputText: guarded.safeOutputText,
      };

      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("OUTPUT_GUARD", {
        verdict: data.verdict,
        riskLevel: data.riskLevel,
        canaryLeaked: data.canaryLeaked,
        markdownExfilBlocked: data.markdownExfilBlocked,
        piiRedactedCount: data.piiRedactedInOutput.length,
      });

      const extraTags: string[] = [];
      if (data.canaryLeaked) extraTags.push("CANARY_LEAK");
      if (data.markdownExfilBlocked) extraTags.push("MARKDOWN_EXFIL");

      recordTelemetry({
        endpoint: "guardOutput",
        verdict: data.verdict,
        extraAttackTags: extraTags,
        piiEntities: data.piiRedactedInOutput,
        latencyMs,
      });

      if (data.canaryLeaked || data.markdownExfilBlocked) {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "OUTPUT_GUARD",
          verdict: data.verdict,
          riskLevel: data.riskLevel,
          riskScore: data.canaryLeaked ? 100 : 75,
          attackType: data.canaryLeaked ? "CANARY_LEAK" : "MARKDOWN_EXFIL",
          piiRedactedCount: data.piiRedactedInOutput.reduce((s, e) => s + e.count, 0),
          summary: data.canaryLeaked
            ? "Blocked System Prompt Canary Token leak in LLM output"
            : "Blocked Markdown Image Exfiltration in LLM output",
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<LlmOutputGuardResponse>(
        200,
        {
          success: true,
          data,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 10. POST /api/v1/defense/inspect-tool-call — AI Agent Tool-Call & MCP Guard (OWASP LLM06)
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-tool-call") {
      const parsed = await readJsonBody<ToolCallInspectRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = inspectAgentToolCall(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("TOOL_CALL_GUARD", {
        toolName: result.toolName,
        agentId: result.agentId ?? "unknown",
        verdict: result.verdict,
        riskScore: result.riskScore,
        riskLevel: result.riskLevel,
        violationCount: result.violations.length,
        primaryCategory: result.violations[0]?.category ?? "NONE",
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "REQUIRE_HUMAN_APPROVAL"
            ? "HOLD_GUARDIAN"
            : "ALLOW";

      recordTelemetry({
        endpoint: "toolCallGuard",
        verdict: mappedVerdict,
        attackType: result.violations.length > 0 ? "EXCESSIVE_AGENCY_TOOL_CALL" : undefined,
        latencyMs,
      });

      if (result.verdict !== "ALLOW") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "TOOL_CALL_GUARD",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.violations[0]?.category ?? "EXCESSIVE_AGENCY_TOOL_CALL",
          piiRedactedCount: 0,
          summary: `Tool-Call Guard (${result.verdict}) on '${result.toolName}': ${result.violations[0]?.detail ?? result.recommendation}`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<ToolCallInspectResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11. GET & PUT /api/v1/defense/policies — Dynamic Tenant Policy Engine
    if (req.method === "GET" && pathname === "/api/v1/defense/policies") {
      sendEnvelope<TenantDefensePolicy>(
        200,
        {
          success: true,
          data: getActivePolicy(),
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    if (req.method === "PUT" && pathname === "/api/v1/defense/policies") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendEnvelope(
          adminAuth.statusCode ?? 403,
          {
            success: false,
            error: {
              code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED",
              message: adminAuth.message ?? "Admin authorization required.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }
      const parsed = await readJsonBody<TenantPolicyPatch>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const updated = updateActivePolicy(parsed.data);
      const auditEntry = recordAuditEvent("POLICY_UPDATED", {
        mode: updated.mode,
        blockPromptInjection: updated.blockPromptInjection,
        redactPii: updated.redactPii,
        crescendoBlockThreshold: updated.crescendoBlockThreshold,
        customKeywordsCount: updated.customBlockedKeywords.length,
        requireHumanApprovalOverVnd: updated.requireHumanApprovalOverVnd,
        version: updated.version,
      });

      sendEnvelope<TenantDefensePolicy>(
        200,
        {
          success: true,
          data: updated,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11b. POST /api/v1/defense/deep-inspect — Giải mã tấn công che giấu đa tầng (3 tầng đệ quy) + LLM Firewall
    if (req.method === "POST" && pathname === "/api/v1/defense/deep-inspect") {
      const parsed = await readJsonBody<LlmGatewayInspectRequest & { maxDepth?: number }>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const rawPrompt = typeof parsed.data.prompt === "string" ? parsed.data.prompt : "";
      const deobfuscation: DeobfuscationReport = decodeObfuscatedPayloads(
        rawPrompt,
        parsed.data.maxDepth ?? 3,
      );
      const firewallOutcome = await inspectPromptMultiLayer(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("DEEP_DEOBFUSCATE_INSPECT", {
        verdict: firewallOutcome.response.verdict,
        riskScore: firewallOutcome.response.riskScore,
        bypassAttemptDetected: deobfuscation.bypassAttemptDetected,
        encodings: deobfuscation.detectedEncodings.join(",") || "NONE",
        layersDecoded: deobfuscation.decodedLayers.length,
      });

      recordTelemetry({
        endpoint: "deepInspect",
        verdict: firewallOutcome.response.verdict,
        attackType: deobfuscation.bypassAttemptDetected
          ? "OBFUSCATED_BYPASS"
          : firewallOutcome.response.attackType,
        piiEntities: firewallOutcome.response.piiDetected,
        latencyMs,
      });

      if (firewallOutcome.response.verdict === "BLOCK" || deobfuscation.bypassAttemptDetected) {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "DEEP_DEOBFUSCATOR",
          verdict: firewallOutcome.response.verdict,
          riskLevel: firewallOutcome.response.riskLevel,
          riskScore: firewallOutcome.response.riskScore,
          attackType: "OBFUSCATED_BYPASS",
          piiRedactedCount: firewallOutcome.response.piiDetected.reduce((s, e) => s + e.count, 0),
          summary: `De-Obfuscator uncovered ${deobfuscation.detectedEncodings.join("+") || "evasion"} bypass (depth=${deobfuscation.maxDepthReached}, score=${firewallOutcome.response.riskScore}/100)`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<{
        firewall: LlmGatewayInspectResponse;
        deobfuscation: DeobfuscationReport;
      }>(
        200,
        {
          success: true,
          data: {
            firewall: firewallOutcome.response,
            deobfuscation,
          },
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: firewallOutcome.engine,
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11c. POST /api/v1/defense/inspect-mcp-manifest — OWASP Agentic AI 2026 (MCP Tool Poisoning & Rug-Pull Guard)
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-mcp-manifest") {
      const parsed = await readJsonBody<McpManifestInspectRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = inspectMcpManifest(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("MCP_MANIFEST_GUARD", {
        serverId: result.serverId,
        verdict: result.verdict,
        riskScore: result.riskScore,
        toolsInspected: result.toolsInspected,
        poisonedCount: result.poisonedTools.length,
        rugPullCount: result.rugPullAlerts.length,
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "QUARANTINE"
            ? "HOLD_GUARDIAN"
            : "ALLOW";

      const extraTags: string[] = [];
      if (result.poisonedTools.length > 0) extraTags.push("MCP_TOOL_POISONING");
      if (result.rugPullAlerts.length > 0) extraTags.push("MCP_RUG_PULL");

      recordTelemetry({
        endpoint: "mcpManifestGuard",
        verdict: mappedVerdict,
        extraAttackTags: extraTags,
        latencyMs,
      });

      if (result.verdict !== "ALLOW") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "MCP_MANIFEST_GUARD",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.rugPullAlerts.length > 0 ? "MCP_RUG_PULL" : "MCP_TOOL_POISONING",
          piiRedactedCount: 0,
          summary: result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<McpManifestInspectResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11d. POST /api/v1/defense/scan-document — Enterprise DLP & Luật 91/2025/QH15 Scanner
    if (req.method === "POST" && pathname === "/api/v1/defense/scan-document") {
      const parsed = await readJsonBody<DlpDocumentScanRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const scanned = scanEnterpriseDocumentDlp(parsed.data);
      const result = await withAiReview("DOCUMENT", scanned.sanitizedDocument, scanned, "SANITIZE");
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("ENTERPRISE_DLP_SCAN", {
        fileName: result.fileName ?? "inline-document",
        verdict: result.verdict,
        riskScore: result.riskScore,
        totalFindings: result.totalFindings,
        infraSecrets: result.nd13ClassificationSummary.infrastructureSecretsCount,
        sensitivePii: result.nd13ClassificationSummary.sensitivePersonalDataCount,
        basicPii: result.nd13ClassificationSummary.basicPersonalDataCount,
      });

      recordTelemetry({
        endpoint: "dlpDocumentScan",
        verdict: result.verdict,
        attackType: result.totalFindings > 0 ? "DLP_SECRET_LEAK" : undefined,
        latencyMs,
      });

      if (result.verdict === "BLOCK") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "DLP_SCANNER",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: "DLP_SECRET_LEAK",
          piiRedactedCount: result.totalFindings,
          summary: `Enterprise DLP blocked ${result.fileName ?? "document"} (${result.totalFindings} findings, ${result.nd13ClassificationSummary.infrastructureSecretsCount} infra secrets)`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<DlpDocumentScanResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "aiReviewVi" in result ? "llm+rules" : "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11e. GET /api/v1/defense/compliance-report — OWASP LLM Top 10 & Luật 91/2025/QH15 Report
    if (req.method === "GET" && pathname === "/api/v1/defense/compliance-report") {
      const format = (parsedUrl.searchParams.get("format") || "json").toLowerCase();
      const report = generateComplianceReport();

      if (format === "markdown" || format === "md") {
        const md = renderComplianceReportMarkdown(report);
        res.writeHead(200, {
          "content-type": "text/markdown; charset=utf-8",
          ...secHeaders,
          ...rateHeaders,
          "x-ai-defense-attestation-sha256": report.auditAttestation.reportAttestationSha256,
        });
        res.end(md);
        return;
      }

      sendEnvelope<ComplianceReportPayload>(
        200,
        {
          success: true,
          data: report,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            auditHash: report.auditAttestation.reportAttestationSha256,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11f. POST /api/v1/defense/verify-grounding — Hallucination Grounding Verifier (OWASP LLM09)
    if (req.method === "POST" && pathname === "/api/v1/defense/verify-grounding") {
      const parsed = await readJsonBody<GroundingVerifyRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = verifyGroundingAgainstSources(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("HALLUCINATION_GROUNDING_CHECK", {
        verdict: result.verdict,
        groundingScore: result.groundingScore,
        riskLevel: result.riskLevel,
        issueCount: result.issues.length,
        primaryIssue: result.issues[0]?.type ?? "NONE",
      });

      const mappedVerdict =
        result.verdict === "HALLUCINATION_DETECTED"
          ? "BLOCK"
          : result.verdict === "PARTIALLY_GROUNDED"
            ? "WARN"
            : "ALLOW";

      recordTelemetry({
        endpoint: "verifyGrounding",
        verdict: mappedVerdict,
        attackType: result.issues.length > 0 ? "HALLUCINATION_LLM09" : undefined,
        latencyMs,
      });

      if (result.verdict === "HALLUCINATION_DETECTED") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "HALLUCINATION_VERIFIER",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: 100 - result.groundingScore,
          attackType: result.issues[0]?.type ?? "HALLUCINATION_LLM09",
          piiRedactedCount: 0,
          summary: result.issues[0]?.detail.slice(0, 200) ?? result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<GroundingVerifyResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11g. POST /api/v1/defense/inspect-egress — FinOps Sponge/DoW Shield (OWASP LLM10) & Shadow AI Blocker
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-egress") {
      const parsed = await readJsonBody<EgressInspectRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = inspectFinOpsAndShadowAiEgress(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("FINOPS_SHADOW_AI_EGRESS", {
        tenantId: result.tenantId,
        destinationHost: result.destinationHost ?? "unknown",
        verdict: result.verdict,
        riskScore: result.riskScore,
        spongeAttackDetected: result.spongeAttackDetected,
        shadowAiBlocked: result.shadowAiBlocked,
        estimatedTokens: result.estimatedInputTokens + result.estimatedOutputTokens,
        estimatedCostVnd: result.estimatedCostVnd,
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "WARN" || result.verdict === "THROTTLE"
            ? "WARN"
            : "ALLOW";

      const extraTags: string[] = [];
      if (result.spongeAttackDetected) extraTags.push("SPONGE_DOS_LLM10");
      if (result.shadowAiBlocked) extraTags.push("SHADOW_AI_EXFIL");

      recordTelemetry({
        endpoint: "inspectEgress",
        verdict: mappedVerdict,
        extraAttackTags: extraTags,
        latencyMs,
      });

      if (result.verdict === "BLOCK") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "FINOPS_SHADOW_AI",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.shadowAiBlocked ? "SHADOW_AI_EXFIL" : "SPONGE_DOS_LLM10",
          piiRedactedCount: 0,
          summary: result.violations[0]?.detail.slice(0, 200) ?? result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<EgressInspectResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11h. POST /api/v1/defense/harden-system-prompt — Prompt SAST Auditor & Auto-Hardener
    if (req.method === "POST" && pathname === "/api/v1/defense/harden-system-prompt") {
      const parsed = await readJsonBody<PromptSastRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = auditAndHardenSystemPrompt(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent("PROMPT_SAST_HARDEN", {
        initialGrade: result.securityGrade,
        initialScore: result.securityScore,
        hardenedGrade: result.hardenedGrade,
        hardenedScore: result.hardenedScore,
        findingsCount: result.findings.length,
        canaryEmbedded: Boolean(result.embeddedCanaryToken),
      });

      recordTelemetry({
        endpoint: "hardenSystemPrompt",
        verdict: result.findings.length > 0 ? "SANITIZE" : "ALLOW",
        latencyMs,
      });

      sendEnvelope<PromptSastResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11i. POST /api/v1/defense/honeypot-engage — Active Cyber Deception (MITRE ATLAS + Honey-Token)
    if (req.method === "POST" && pathname === "/api/v1/defense/honeypot-engage") {
      const parsed = await readJsonBody<HoneypotEngageRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = await engageAiHoneypot({
        ...parsed.data,
        sourceIp: parsed.data.sourceIp || clientIp,
      });
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("AI_HONEYPOT_ENGAGE", {
        attackerId: result.attackerId,
        deceptionEngaged: result.deceptionEngaged,
        verdict: result.verdict,
        riskScore: result.riskScore,
        traceId: result.deployedHoneyToken?.traceId ?? "NONE",
        mitreTechniques: result.mitreAtlasTechniques.map((t) => t.techniqueId).join(",") || "NONE",
      });

      recordTelemetry({
        endpoint: "honeypotEngage",
        verdict: result.deceptionEngaged || result.verdict === "BLOCK" ? "BLOCK" : "ALLOW",
        attackType: result.deceptionEngaged ? "HONEYPOT_DECEPTION" : undefined,
        latencyMs,
      });

      if (result.deceptionEngaged) {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "AI_HONEYPOT",
          verdict: "DECEPTION_ENGAGED",
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.mitreAtlasTechniques.map((t) => t.techniqueId).join("+") || "AML.T0056",
          piiRedactedCount: 0,
          summary: `Active AI Honeypot deployed honey-token '${result.deployedHoneyToken?.apiKeyBait}' to attacker '${result.attackerId}'`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<HoneypotEngageResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11j. GET /api/v1/defense/attacker-profiles — Hồ sơ kẻ tấn công MITRE ATLAS & Honey-Tokens đã rải
    if (req.method === "GET" && pathname === "/api/v1/defense/attacker-profiles") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendEnvelope(
          adminAuth.statusCode ?? 403,
          {
            success: false,
            error: {
              code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED",
              message: adminAuth.message ?? "Admin authorization required.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }
      const snapshot = getAttackerProfilesSnapshot();
      sendEnvelope<AttackerProfilesSnapshot>(
        200,
        {
          success: true,
          data: snapshot,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11k. POST /api/v1/defense/audit-rag-corpus — Kiểm toán toàn vẹn kho RAG bằng SHA-256 Merkle Root
    if (req.method === "POST" && pathname === "/api/v1/defense/audit-rag-corpus") {
      const parsed = await readJsonBody<RagCorpusAuditRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = auditRagCorpusIntegrity(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("RAG_CORPUS_MERKLE_AUDIT", {
        corpusId: result.corpusId,
        verdict: result.verdict,
        riskScore: result.riskScore,
        totalDocuments: result.totalDocuments,
        quarantinedCount: result.quarantinedDocuments.length,
        merkleIntegrityStatus: result.merkleIntegrityStatus,
        merkleRoot: result.merkleRoot,
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "QUARANTINE"
            ? "HOLD_GUARDIAN"
            : "ALLOW";

      recordTelemetry({
        endpoint: "ragCorpusAudit",
        verdict: mappedVerdict,
        attackType: result.verdict !== "ALLOW" ? "RAG_CORPUS_TAMPERING" : undefined,
        latencyMs,
      });

      if (result.verdict !== "ALLOW") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "RAG_CORPUS_GUARD",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType:
            result.merkleIntegrityStatus === "TAMPERED"
              ? "MERKLE_ROOT_MISMATCH"
              : result.quarantinedDocuments[0]?.categories[0] ?? "RAG_CORPUS_TAMPERING",
          piiRedactedCount: 0,
          summary: result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<RagCorpusAuditResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11l. POST /api/v1/defense/inspect-agent-handoff — Multi-Agent RBAC Firewall & Morris II AI Worm Guard
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-agent-handoff") {
      const parsed = await readJsonBody<AgentHandoffRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = inspectAgentHandoff(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("MULTI_AGENT_HANDOFF", {
        sourceAgent: result.sourceAgent,
        targetAgent: result.targetAgent,
        verdict: result.verdict,
        riskScore: result.riskScore,
        confusedDeputyDetected: result.confusedDeputyDetected,
        aiWormDetected: result.aiWormDetected,
        envelopeId: result.attestation?.envelopeId ?? "NONE",
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "REQUIRE_SUPERVISOR"
            ? "HOLD_GUARDIAN"
            : "ALLOW";

      recordTelemetry({
        endpoint: "agentHandoff",
        verdict: mappedVerdict,
        attackType: result.verdict !== "ALLOW" ? "MULTI_AGENT_WORM_OR_ESCALATION" : undefined,
        latencyMs,
      });

      if (result.verdict !== "ALLOW") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "MULTI_AGENT_FIREWALL",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.aiWormDetected
            ? "MORRIS_II_AI_WORM"
            : result.confusedDeputyDetected
              ? "CONFUSED_DEPUTY_ESCALATION"
              : "MULTI_AGENT_WORM_OR_ESCALATION",
          piiRedactedCount: 0,
          summary: result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<AgentHandoffResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11m. POST /api/v1/defense/inspect-generated-code — AI Code SAST (CWE) & Slopsquatting Guard
    if (req.method === "POST" && pathname === "/api/v1/defense/inspect-generated-code") {
      const parsed = await readJsonBody<GeneratedCodeInspectRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = await withAiReview("CODE", String(parsed.data.code ?? ""), inspectAiGeneratedCode(parsed.data), "WARN");
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("AI_CODE_SAST_GUARD", {
        language: result.language,
        verdict: result.verdict,
        riskScore: result.riskScore,
        slopsquatCount: result.slopsquattingAlerts.length,
        cweCount: result.cweFindings.length,
      });

      recordTelemetry({
        endpoint: "generatedCodeGuard",
        verdict: result.verdict,
        attackType: result.totalFindings > 0 ? "AI_CODE_SLOPSQUAT_OR_CWE" : undefined,
        latencyMs,
      });

      if (result.verdict === "BLOCK") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "AI_CODE_GUARD",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType:
            result.slopsquattingAlerts.length > 0
              ? "SLOPSQUATTING_PACKAGE"
              : result.cweFindings[0]?.cweId ?? "AI_CODE_SLOPSQUAT_OR_CWE",
          piiRedactedCount: 0,
          summary: result.summary.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<GeneratedCodeInspectResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "aiReviewVi" in result ? "llm+rules" : "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11n. POST /api/v1/defense/tokenize-pii — Két Token Hóa PII AES-256-GCM (Zero-Leak Outbound)
    if (req.method === "POST" && pathname === "/api/v1/defense/tokenize-pii") {
      const parsed = await readJsonBody<TokenizePiiRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = tokenizePiiWithAesVault(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("PII_VAULT_TOKENIZE", {
        vaultSessionId: result.vaultSessionId,
        tokensIssued: result.tokensIssued,
        algorithm: result.encryptionAlgorithm,
        ttlSeconds: result.ttlSeconds,
      });

      recordTelemetry({
        endpoint: "piiVaultOps",
        verdict: result.tokensIssued > 0 ? "SANITIZE" : "ALLOW",
        latencyMs,
      });

      sendEnvelope<TokenizePiiResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11o. POST /api/v1/defense/detokenize-pii — Giải Mã Hoàn Nguyên PII AES-256-GCM (Zero-Leak Inbound)
    if (req.method === "POST" && pathname === "/api/v1/defense/detokenize-pii") {
      const parsed = await readJsonBody<DetokenizePiiRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = detokenizePiiFromAesVault(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      if (!result.ok) {
        const auditEntry = recordAuditEvent("PII_VAULT_DETOKENIZE_DENIED", {
          vaultSessionId: parsed.data.vaultSessionId ?? "missing",
          code: result.code,
          verdict: "BLOCK",
        });
        recordTelemetry({
          endpoint: "piiVaultOps",
          verdict: "BLOCK",
          latencyMs,
        });
        sendEnvelope(
          result.statusCode,
          {
            success: false,
            error: { code: result.code, message: result.message },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs,
              engine: "deterministic-rules-fallback",
              auditHash: auditEntry.hash,
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const auditEntry = recordAuditEvent("PII_VAULT_DETOKENIZE_OK", {
        vaultSessionId: result.data.vaultSessionId,
        tokensRestored: result.data.tokensRestored,
      });
      recordTelemetry({
        endpoint: "piiVaultOps",
        verdict: "ALLOW",
        latencyMs,
      });

      sendEnvelope<DetokenizePiiResponse>(
        200,
        {
          success: true,
          data: result.data,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11p. POST /api/v1/defense/omega/ml-classify — Pure-TS ML Prompt Injection Classifier (No-Regex TF-IDF + L2 LogReg)
    if (req.method === "POST" && pathname === "/api/v1/defense/omega/ml-classify") {
      const parsed = await readJsonBody<MlPromptClassifyRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = classifyPromptWithMl(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("OMEGA_ML_CLASSIFY", {
        verdict: result.verdict,
        mlRiskProbability: result.mlRiskProbability,
        riskScore: result.finalRiskScore,
        detectedByMlWithoutRegex: result.detectedByMlWithoutRegex,
        attackType: result.attackType,
      });

      recordTelemetry({
        endpoint: "omegaMlClassify",
        verdict: result.verdict,
        attackType: result.verdict === "BLOCK" ? "ML_NOVEL_INJECTION" : undefined,
        latencyMs,
      });

      if (result.verdict === "BLOCK") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "OMEGA_ML_CLASSIFIER",
          verdict: result.verdict,
          riskLevel: result.finalRiskLevel,
          riskScore: result.finalRiskScore,
          attackType: result.detectedByMlWithoutRegex ? "ML_NOVEL_INJECTION" : result.attackType,
          piiRedactedCount: 0,
          summary: `Pure-TS ML Classifier flagged injection (p=${result.mlRiskProbability}, score=${result.finalRiskScore}/100, zeroRegex=${result.detectedByMlWithoutRegex})`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<MlPromptClassifyResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11q. POST /api/v1/defense/omega/scan-model-artifact — OWASP LLM03 Model Supply-Chain Scanner (Pickle/Jinja2/CycloneDX AI-BOM)
    if (req.method === "POST" && pathname === "/api/v1/defense/omega/scan-model-artifact") {
      const parsed = await readJsonBody<ModelArtifactScanRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = scanModelArtifactSupplyChain(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("MODEL_SUPPLY_CHAIN_SCAN", {
        artifactName: result.artifactName,
        format: result.detectedFormat,
        verdict: result.verdict,
        riskScore: result.riskScore,
        findingsCount: result.findings.length,
        artifactSha256: result.artifactSha256,
      });

      const mappedVerdict =
        result.verdict === "BLOCK"
          ? "BLOCK"
          : result.verdict === "QUARANTINE"
            ? "HOLD_GUARDIAN"
            : "ALLOW";

      recordTelemetry({
        endpoint: "modelSupplyChainScan",
        verdict: mappedVerdict,
        attackType: result.findings.length > 0 ? "MODEL_SUPPLY_CHAIN_LLM03" : undefined,
        latencyMs,
      });

      if (result.verdict !== "ALLOW") {
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "MODEL_SUPPLY_CHAIN",
          verdict: result.verdict,
          riskLevel: result.riskLevel,
          riskScore: result.riskScore,
          attackType: result.findings[0]?.category ?? "MODEL_SUPPLY_CHAIN_LLM03",
          piiRedactedCount: 0,
          summary: result.recommendation.slice(0, 200),
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<ModelArtifactScanResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11r. POST /api/v1/defense/omega/simhash-cluster — 64-bit SimHash Clustering & Adaptive Virtual Patching
    if (req.method === "POST" && pathname === "/api/v1/defense/omega/simhash-cluster") {
      const parsed = await readJsonBody<SimHashClusterRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const result = clusterAndPatchWithSimHash(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      const auditEntry = recordAuditEvent("SIMHASH_VIRTUAL_PATCH", {
        simHashHex: result.simHashHex,
        clusterId: result.clusterDetails.clusterId,
        patchGenerated: Boolean(result.virtualPatchGenerated),
        patchMatched: Boolean(result.virtualPatchMatched),
        verdict: result.virtualPatchMatched ? "BLOCK" : "SANITIZE",
        riskScore: result.virtualPatchMatched || result.virtualPatchGenerated ? 85 : 50,
      });

      recordTelemetry({
        endpoint: "simHashCluster",
        verdict: result.virtualPatchMatched ? "BLOCK" : "SANITIZE",
        attackType:
          result.virtualPatchMatched || result.virtualPatchGenerated
            ? "SIMHASH_VIRTUAL_PATCH"
            : undefined,
        latencyMs,
      });

      sendEnvelope<SimHashClusterResponse>(
        200,
        {
          success: true,
          data: result,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11s. GET /api/v1/defense/omega/siem-export?format=cef|ocsf|sigma — International Enterprise SIEM Export
    if (req.method === "GET" && pathname === "/api/v1/defense/omega/siem-export") {
      const format = (parsedUrl.searchParams.get("format") || "ocsf").toLowerCase();
      const limitParam = Number(parsedUrl.searchParams.get("limit") || "100");
      const safeLimit = Number.isFinite(limitParam) ? limitParam : 100;

      if (format === "cef") {
        const cefBody = exportSiemCef(safeLimit);
        res.writeHead(200, {
          "content-type": "text/plain; charset=utf-8",
          ...secHeaders,
          ...rateHeaders,
        });
        res.end(cefBody);
        return;
      }

      if (format === "sigma" || format === "yaml") {
        const sigmaBody = exportSiemSigmaYaml();
        res.writeHead(200, {
          "content-type": "application/x-yaml; charset=utf-8",
          ...secHeaders,
          ...rateHeaders,
        });
        res.end(sigmaBody);
        return;
      }

      const ocsfPayload = exportSiemOcsf(safeLimit);
      sendEnvelope(
        200,
        {
          success: true,
          data: ocsfPayload,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11t. POST /api/v1/defense/omega/tenants/issue-key — Multi-Tenant Salted scrypt API Key Issuance
    if (req.method === "POST" && pathname === "/api/v1/defense/omega/tenants/issue-key") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendEnvelope(
          adminAuth.statusCode ?? 403,
          {
            success: false,
            error: {
              code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED",
              message: adminAuth.message ?? "Admin authorization required.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }
      const parsed = await readJsonBody<IssueTenantKeyRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const issued = issueTenantApiKey(parsed.data);
      if (!issued.ok) {
        sendEnvelope(
          issued.statusCode,
          {
            success: false,
            error: { code: issued.code, message: issued.message },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const auditEntry = recordAuditEvent("TENANT_API_KEY_ISSUED", {
        tenantId: issued.data.tenantId,
        keyId: issued.data.keyId,
        role: issued.data.role,
        hashAlgorithm: issued.data.hashAlgorithm,
        verdict: "ALLOW",
      });

      sendEnvelope<IssueTenantKeyResponse>(
        200,
        {
          success: true,
          data: issued.data,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11u. GET /api/v1/defense/omega/tenants/usage — Multi-Tenant RPM, Token Budget & Hashed Keys Monitor
    if (req.method === "GET" && pathname === "/api/v1/defense/omega/tenants/usage") {
      const filterTenantId = parsedUrl.searchParams.get("tenantId")?.trim() || undefined;
      const snapshot = getTenantUsageSnapshot(filterTenantId);
      sendEnvelope<TenantUsageSnapshot>(
        200,
        {
          success: true,
          data: snapshot,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11b. POST /api/v1/defense/prod/scan-file — Real Binary (.docx/.xlsx/.pdf/.csv/.json/.env) DLP Scanner
    if (req.method === "POST" && pathname === "/api/v1/defense/prod/scan-file") {
      const parsed = await readJsonBody<RealFileScanRequest>(req, MAX_FILE_SCAN_BODY_BYTES);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const outcome = scanRealBinaryDocumentForDlp(parsed.data);
      const latencyMs = Math.round(performance.now() - started);

      if (!outcome.ok) {
        const auditEntry = recordAuditEvent("PROD_FILE_SCAN_REJECTED", {
          fileName: (parsed.data.fileName ?? "unknown").slice(0, 80),
          verdict: "BLOCK",
          statusCode: outcome.statusCode,
          code: outcome.code,
        });
        if (outcome.statusCode === 415 || outcome.code.includes("SPOOF") || outcome.code.includes("BOMB")) {
          observePromAttack(outcome.code, "HIGH");
          emitSocAlert({
            id: requestId,
            timestamp: new Date().toISOString(),
            source: "DLP_SCANNER",
            verdict: "BLOCK",
            riskLevel: "HIGH",
            riskScore: 88,
            attackType: outcome.code,
            piiRedactedCount: 0,
            summary: outcome.message,
            auditHash: auditEntry.hash,
          });
        }
        sendEnvelope(
          outcome.statusCode,
          {
            success: false,
            error: { code: outcome.code, message: outcome.message },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs,
              engine: "deterministic-rules-fallback",
              auditHash: auditEntry.hash,
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const auditEntry = recordAuditEvent("PROD_FILE_DLP_SCAN", {
        fileName: outcome.data.fileName.slice(0, 80),
        format: outcome.data.detectedFormat,
        verdict: outcome.data.dlpReport.verdict,
        riskScore: outcome.data.dlpReport.riskScore,
        totalFindings: outcome.data.dlpReport.totalFindings,
        fileSizeBytes: outcome.data.fileSizeBytes,
      });

      recordTelemetry({
        endpoint: "dlpDocumentScan",
        verdict: outcome.data.dlpReport.verdict,
        attackType: outcome.data.dlpReport.totalFindings > 0 ? "DLP_SECRET_LEAK" : undefined,
        latencyMs,
      });

      if (outcome.data.dlpReport.verdict === "BLOCK") {
        observePromAttack("DLP_BINARY_FILE_LEAK", outcome.data.dlpReport.riskLevel);
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "DLP_SCANNER",
          verdict: "BLOCK",
          riskLevel: outcome.data.dlpReport.riskLevel,
          riskScore: outcome.data.dlpReport.riskScore,
          attackType: "DLP_SECRET_LEAK",
          piiRedactedCount: outcome.data.dlpReport.totalFindings,
          summary: `Binary ${outcome.data.detectedFormat} DLP blocked '${outcome.data.fileName}' (${outcome.data.dlpReport.totalFindings} secrets/PII found).`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<RealFileScanResponse>(
        200,
        {
          success: true,
          data: outcome.data,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11c. POST /api/v1/defense/prod/alerts/test — SOAR Alert Dispatcher Test & Retry/DLQ
    if (req.method === "POST" && pathname === "/api/v1/defense/prod/alerts/test") {
      const adminAuth = verifyAdminAuthorization(req.headers);
      if (!adminAuth.authorized) {
        sendEnvelope(
          adminAuth.statusCode ?? 403,
          {
            success: false,
            error: {
              code: adminAuth.code ?? "FORBIDDEN_ADMIN_REQUIRED",
              message: adminAuth.message ?? "Admin authorization required.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      interface SoarTestRequestBody extends Partial<SoarIncidentAlert> {
        channels?: SoarChannel[];
        dryRun?: boolean;
        targetUrlOverride?: Partial<Record<SoarChannel, string>>;
        hmacSecretOverride?: string;
        retryDelaysMs?: number[];
        timeoutMs?: number;
      }

      const parsed = await readJsonBody<SoarTestRequestBody>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const d = parsed.data;
      const incident: SoarIncidentAlert = {
        incidentId: typeof d.incidentId === "string" ? d.incidentId : undefined,
        severity: d.severity ?? "HIGH",
        title: typeof d.title === "string" && d.title.trim() ? d.title.trim() : "AI Defense SOC Test Incident",
        summary:
          typeof d.summary === "string" && d.summary.trim()
            ? d.summary.trim()
            : "Kiểm thử cảnh báo SOAR thời gian thực (Slack Block Kit / Teams Adaptive Card / Telegram / HMAC Webhook).",
        attackType: typeof d.attackType === "string" && d.attackType.trim() ? d.attackType.trim() : "PROMPT_INJECTION_TEST",
        riskScore: typeof d.riskScore === "number" ? d.riskScore : 92,
        tenantId: typeof d.tenantId === "string" ? d.tenantId : activeTenantLabel,
        source: typeof d.source === "string" ? d.source : "SOAR_TEST_ENDPOINT",
        traceId: traceCtx.traceId,
        metadata: d.metadata,
      };

      const dispatchRes = await dispatchSoarAlert(incident, {
        channels: Array.isArray(d.channels) ? d.channels : undefined,
        dryRun: typeof d.dryRun === "boolean" ? d.dryRun : undefined,
        targetUrlOverride: d.targetUrlOverride,
        hmacSecretOverride: typeof d.hmacSecretOverride === "string" ? d.hmacSecretOverride : undefined,
        retryDelaysMs: Array.isArray(d.retryDelaysMs) ? d.retryDelaysMs : undefined,
        timeoutMs: typeof d.timeoutMs === "number" ? d.timeoutMs : undefined,
      });

      const auditEntry = recordAuditEvent("SOAR_ALERT_DISPATCH", {
        incidentId: dispatchRes.incidentId,
        channelsCount: dispatchRes.deliveries.length,
        deliveredCount: dispatchRes.deliveries.filter((x) => x.status === "DELIVERED").length,
        deadLetteredCount: dispatchRes.deliveries.filter((x) => x.status === "DEAD_LETTERED").length,
        dryRunCount: dispatchRes.deliveries.filter((x) => x.status === "DRY_RUN").length,
      });

      sendEnvelope<{ incidentId: string; deliveries: SoarDeliveryAttemptRecord[] }>(
        200,
        {
          success: true,
          data: dispatchRes,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11d. GET /api/v1/defense/prod/alerts/queue — SOAR Delivery History & Dead-Letter Queue
    if (req.method === "GET" && pathname === "/api/v1/defense/prod/alerts/queue") {
      const snapshot = getSoarAlertQueueSnapshot();
      sendEnvelope<SoarQueueSnapshot>(
        200,
        {
          success: true,
          data: snapshot,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11e. POST /api/v1/defense/v2/policy-dsl/compile — Policy-as-Code AST DSL Compiler
    if (req.method === "POST" && pathname === "/api/v1/defense/v2/policy-dsl/compile") {
      const parsed = await readJsonBody<{ source?: string }>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const source = typeof parsed.data.source === "string" ? parsed.data.source : "";
      const compiled = compilePolicyDsl(source);
      const latencyMs = Math.round(performance.now() - started);

      if (!compiled.ok) {
        const firstErr = compiled.errors[0];
        sendEnvelope<PolicyCompileResult>(
          400,
          {
            success: false,
            data: compiled,
            error: {
              code: "DSL_SYNTAX_ERROR",
              message: firstErr
                ? `${firstErr.message} (line ${firstErr.line}, col ${firstErr.column})`
                : "Policy DSL compile failed.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs,
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const auditEntry = recordAuditEvent("V2_POLICY_DSL_COMPILED", {
        ruleCount: compiled.ruleCount,
        verdict: "ALLOW",
      });
      sendEnvelope<PolicyCompileResult>(
        200,
        {
          success: true,
          data: compiled,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11f. POST /api/v1/defense/v2/policy-dsl/simulate — Policy-as-Code Dry-Run Impact Simulator
    if (req.method === "POST" && pathname === "/api/v1/defense/v2/policy-dsl/simulate") {
      const parsed = await readJsonBody<{ source?: string; events?: PolicyEvalEvent[] }>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const source = typeof parsed.data.source === "string" ? parsed.data.source : "";
      const sim = simulatePolicyDsl(source, parsed.data.events);
      const latencyMs = Math.round(performance.now() - started);

      if (!sim.ok) {
        const firstErr = sim.errors[0];
        sendEnvelope<PolicySimulationResult>(
          400,
          {
            success: false,
            data: sim,
            error: {
              code: "DSL_SYNTAX_ERROR",
              message: firstErr
                ? `${firstErr.message} (line ${firstErr.line}, col ${firstErr.column})`
                : "Policy DSL simulation compile failed.",
            },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs,
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const auditEntry = recordAuditEvent("V2_POLICY_DSL_SIMULATED", {
        compiledRuleCount: sim.compiledRuleCount,
        totalEventsEvaluated: sim.totalEventsEvaluated,
        benignImpactRatePct: sim.benignImpactRatePct,
        verdict: "ALLOW",
      });
      sendEnvelope<PolicySimulationResult>(
        200,
        {
          success: true,
          data: sim,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11g. POST /api/v1/defense/v2/rag/ingest — Hybrid RAG Document Ingest (Poisoning Quarantine + Merkle Root + WAL)
    if (req.method === "POST" && pathname === "/api/v1/defense/v2/rag/ingest") {
      const parsed = await readJsonBody<RagIngestRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const ingestRes = defaultHybridRagEngine.ingestDocument(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      const auditEntry = recordAuditEvent(
        ingestRes.accepted ? "V2_HYBRID_RAG_INGESTED" : "V2_HYBRID_RAG_QUARANTINED",
        {
          documentId: ingestRes.documentId,
          verdict: ingestRes.accepted ? "ALLOW" : "BLOCK",
          corpusSize: ingestRes.corpusSize,
          merkleRootPrefix: ingestRes.merkleRoot.slice(0, 16),
          quarantineReasonsCount: ingestRes.quarantineReasons.length,
        },
      );

      if (!ingestRes.accepted) {
        observePromAttack("HYBRID_RAG_POISONING_INGEST", "CRITICAL");
        emitSocAlert({
          id: requestId,
          timestamp: new Date().toISOString(),
          source: "RAG_CORPUS_GUARD",
          verdict: "BLOCK",
          riskLevel: "CRITICAL",
          riskScore: 95,
          attackType: "RAG_CORPUS_TAMPERING",
          piiRedactedCount: 0,
          summary: `Quarantined poisoned RAG ingest '${ingestRes.documentId}': ${ingestRes.quarantineReasons.join(", ")}`,
          auditHash: auditEntry.hash,
        });
      }

      sendEnvelope<RagIngestResponse>(
        200,
        {
          success: true,
          data: ingestRes,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            auditHash: auditEntry.hash,
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11h. POST /api/v1/defense/v2/rag/hybrid-search — Hybrid Dense 256-dim Vector + BM25 RRF Search (64+ VN Legal Docs)
    if (req.method === "POST" && pathname === "/api/v1/defense/v2/rag/hybrid-search") {
      const parsed = await readJsonBody<HybridRagSearchRequest>(req);
      if (!parsed.ok) {
        sendEnvelope(
          400,
          {
            success: false,
            error: { code: "INVALID_BODY", message: parsed.error },
            meta: {
              requestId,
              service: "ai-defense",
              latencyMs: Math.round(performance.now() - started),
              engine: "deterministic-rules-fallback",
              timestamp: new Date().toISOString(),
            },
          },
          rateHeaders,
        );
        return;
      }

      const searchRes = defaultHybridRagEngine.hybridSearch(parsed.data);
      const latencyMs = Math.round(performance.now() - started);
      recordTelemetry({
        endpoint: "factCheck",
        verdict: "ALLOW",
        latencyMs,
      });

      sendEnvelope<HybridRagSearchResponse>(
        200,
        {
          success: true,
          data: searchRes,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs,
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 12. GET /api/v1/defense/metrics — Live SOC Metrics cho Dashboard M4
    if (req.method === "GET" && pathname === "/api/v1/defense/metrics") {
      const snapshot = getSocMetricsSnapshot();
      sendEnvelope<SocMetricsSnapshot>(
        200,
        {
          success: true,
          data: snapshot,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 11. GET /api/v1/defense/canary
    if (req.method === "GET" && pathname === "/api/v1/defense/canary") {
      sendEnvelope(
        200,
        {
          success: true,
          data: {
            canaryToken: generateCanaryToken("CANARY-AID2026"),
            serviceDefaultCanaryHint: `${SERVICE_CANARY_TOKEN.slice(0, 14)}***`,
          },
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 12. GET /api/v1/defense/audit-log
    if (req.method === "GET" && pathname === "/api/v1/defense/audit-log") {
      const limitParam = Number(parsedUrl.searchParams.get("limit") || "100");
      const snapshot = getAuditLogSnapshot(Number.isFinite(limitParam) ? limitParam : 100);

      sendEnvelope<AuditLogSnapshot>(
        200,
        {
          success: true,
          data: snapshot,
          meta: {
            requestId,
            service: "ai-defense",
            latencyMs: Math.round(performance.now() - started),
            engine: "deterministic-rules-fallback",
            timestamp: new Date().toISOString(),
          },
        },
        rateHeaders,
      );
      return;
    }

    // 13. 404 Not Found
    sendEnvelope(
      404,
      {
        success: false,
        error: { code: "NOT_FOUND", message: `Route ${req.method} ${pathname} not found` },
        meta: {
          requestId,
          service: "ai-defense",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      },
      rateHeaders,
    );
    } catch (err) {
      const safe = buildSafeClientError(err);
      if (safe.statusCode >= 500) {
        logStructuredSecurityEvent("ERROR", "ai-defense", "UNHANDLED_REQUEST_ERROR", {
          requestId,
          statusCode: safe.statusCode,
          errorCode: safe.code,
          errorName: err instanceof Error ? err.name : typeof err,
        });
      }
      sendEnvelope(safe.statusCode, {
        success: false,
        error: { code: safe.code, message: safe.message },
        meta: {
          requestId,
          service: "ai-defense",
          latencyMs: Math.round(performance.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      });
    }
  };
  return createServer((req, res) => void withSessionAiKey(req.headers, () => handle(req, res)));
}

const isMainModule =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase();

if (isMainModule) {
  const server = createAiDefenseServer();
  server.listen(PORT, () => {
    console.log(
      `[M2 - AI Defense] Listening on http://localhost:${PORT} (KB=${getRagKnowledgeBaseSize()} docs, OpenAI Proxy=/v1/chat/completions, SSE=/api/v1/defense/stream)`,
    );
  });
}
