import { randomUUID } from "node:crypto";
import type { ActionVerdict, ApiEnvelope, RiskLevel } from "@hackathon/contracts";
import {
  CircuitBreaker,
  canonicalJson,
  isUnusableNumber,
  maskAccountNumber,
  maskPhone,
  normalizeForRules,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
  sha256HexSync,
  validateVnNumber,
  type VnNumberValidation,
  sessionAiHeaders,
  upstreamTimeout,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { adaptRequest, adaptResponse } from "./live-adapters";

export const AI_DEFENSE_BASE_URL = process.env.AI_DEFENSE_URL ?? "http://localhost:4001";
export const ANTI_SCAM_BASE_URL = process.env.ANTI_SCAM_URL ?? "http://localhost:4002";
const TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS ?? 3000);

const m2Phase2Breaker = new CircuitBreaker("ai-defense-phase2-4001", 3, 10_000);
const m3Phase2Breaker = new CircuitBreaker("anti-scam-phase2-4002", 3, 10_000);

// ============================================================================
// PHASE 2 TYPES (LOCAL TO M4 WEB-DASHBOARD)
// ============================================================================

export interface DefensePolicyState {
  mode: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT";
  redactPii: boolean;
  blockPromptInjection: boolean;
  blockToolAbuse: boolean;
  blockMarkdownExfil: boolean;
  maxRiskScoreAllowed: number;
  customBlockedKeywords: string[];
  updatedAt: string;
}

export interface ToolCallInspectRequest {
  toolName: string;
  arguments: Record<string, unknown> | string;
  agentId?: string;
}

export interface ToolCallInspectResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  owaspCategory: string;
  attackVector: string;
  matchedRules: string[];
  sanitizedArguments: string;
  recommendation: string;
}

export interface DeepfakeCallAnalyzeRequest {
  callerClaim: string;
  transcript: string;
  videoArtifacts?: string[];
  voiceClonedSuspected?: boolean;
  askedToTransferMoney?: boolean;
}

export interface DeepfakeCallAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  deepfakeIndicators: string[];
  humanVerificationChallenges: {
    step: number;
    title: string;
    instruction: string;
    whyItWorks: string;
  }[];
  urgentAdvice: string;
}

export interface ApkAnalyzeRequest {
  fileName: string;
  packageName?: string;
  downloadSource?: string;
  requestedPermissions?: string[];
}

export interface ApkAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  impersonatedApp: string | null;
  dangerousPermissions: string[];
  killChainStages: {
    stage: number;
    name: string;
    detail: string;
  }[];
  remediationSteps: string[];
}

export interface IntelLookupRequest {
  identifier: string;
  identifierType?: "BANK_ACCOUNT" | "PHONE" | "URL" | "AUTO";
}

export interface IntelLookupResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  hashedIdentifier: string;
  maskedIdentifier: string;
  matchedInCommunityDb: boolean;
  reportCount: number;
  scamTags: string[];
  bankName?: string;
  lastReportedAt?: string;
  advice: string;
  numberValidation?: VnNumberValidation | null;
}

export interface TransferEvaluateRequest {
  recipientAccount: string;
  recipientBank?: string;
  transfersVnd: number[];
  windowMinutes?: number;
}

export interface TransferEvaluateResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  totalAmountVnd: number;
  transferCount: number;
  smurfingDetected: boolean;
  biometricThresholdVnd: number;
  signals: string[];
  recommendation: string;
}

export interface EvidenceDossierRequest {
  victimName?: string;
  incidentTitle: string;
  incidentSummary: string;
  suspectAccount?: string;
  suspectPhone?: string;
  suspectUrl?: string;
  lossAmountVnd?: number;
  channel?: string;
}

export interface EvidenceDossierResponse {
  dossierId: string;
  authorityTarget: string;
  createdAt: string;
  evidenceSha256: string;
  maskedSuspectAccount: string | null;
  maskedSuspectPhone: string | null;
  markdownReport: string;
  structuredJson: Record<string, unknown>;
}

// ============================================================================
// IN-MEMORY DYNAMIC POLICY STATE (FALLBACK + SYNC)
// ============================================================================

let localPolicy: DefensePolicyState = {
  mode: "ENTERPRISE_STRICT",
  redactPii: true,
  blockPromptInjection: true,
  blockToolAbuse: true,
  blockMarkdownExfil: true,
  maxRiskScoreAllowed: 60,
  customBlockedKeywords: [],
  updatedAt: new Date().toISOString(),
};

export function getLocalPolicy(): DefensePolicyState {
  return { ...localPolicy, customBlockedKeywords: [...localPolicy.customBlockedKeywords] };
}

function internalHubHeaders(): Record<string, string> {
  return {
    "x-hub-token": (process.env.ADMIN_API_TOKEN || process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL").trim(),
  };
}

// ============================================================================
// HTTP HELPER WITH 3s TIMEOUT
// ============================================================================

async function fetchUpstream<T>(
  url: string,
  method: "GET" | "POST" | "PUT",
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeout(TIMEOUT_MS));
  try {
    const res = await fetch(url, {
      method,
      headers: {
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...sessionAiHeaders(),
        ...(extraHeaders ?? {}),
      },
      body: body !== undefined ? JSON.stringify(adaptRequest(url, body)) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${url}`);
    }
    return adaptResponse(url, await res.json(), body) as T;
  } finally {
    clearTimeout(timer);
  }
}

function wrapFallback<T>(
  data: T,
  started: number,
  eventKind: string,
  verdict: string,
  extra: Record<string, string | number | boolean> = {},
): ApiEnvelope<T> {
  const latencyMs = Math.max(1, Date.now() - started);
  const requestId = randomUUID();
  const auditEntry = auditStore.record(eventKind, {
    requestId,
    service: "web-gateway",
    verdict,
    latencyMs,
    engine: "deterministic-rules-fallback",
    fallback: true,
    ...extra,
  });

  return {
    success: true,
    data,
    meta: {
      requestId,
      service: "web-gateway",
      latencyMs,
      engine: "deterministic-rules-fallback",
      auditHash: auditEntry.hash,
      timestamp: new Date().toISOString(),
    },
  };
}

// ============================================================================
// M2 (:4001) PHASE 2 PROXIES + LOCAL FALLBACKS
// ============================================================================

export async function openaiChatCompletionsResilient(
  body: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const started = Date.now();
  return m2Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<Record<string, unknown>>(
        `${AI_DEFENSE_BASE_URL}/v1/chat/completions`,
        "POST",
        body,
      );
      auditStore.record("OPENAI_PROXY_CHAT", {
        service: "ai-defense",
        verdict: "ALLOW",
        latencyMs: Date.now() - started,
        engine: "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const messages = Array.isArray(body.messages) ? body.messages : [];
      const userText = messages
        .map((m) => (typeof m === "object" && m && "content" in m ? String((m as { content?: unknown }).content ?? "") : ""))
        .join("\n");

      const pii = redactPiiForLlm(userText);
      const scan = scanPromptInjectionBaseline(userText);
      const blocked = localPolicy.blockPromptInjection && scan.verdict === "BLOCK";

      const auditEntry = auditStore.record("OPENAI_PROXY_CHAT", {
        service: "web-gateway",
        verdict: blocked ? "BLOCK" : pii.entities.length > 0 ? "SANITIZE" : "ALLOW",
        latencyMs: Math.max(1, Date.now() - started),
        engine: "deterministic-rules-fallback",
        fallback: true,
        piiCount: pii.entities.length,
      });

      return {
        id: `chatcmpl-m4-${randomUUID().slice(0, 8)}`,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: String(body.model ?? "ai-defense-local-guard"),
        choices: [
          {
            index: 0,
            message: {
              role: "assistant",
              content: blocked
                ? `[BLOCKED BY AI DEFENSE GATEWAY] Phát hiện tấn công ${scan.attackType} (${scan.riskScore}/100). Yêu cầu đã bị chặn tại lớp Drop-in Proxy.`
                : `[Local Fallback Engine] Prompt đã được kiểm duyệt an toàn (${pii.entities.length} PII đã che giấu). Nội dung sạch gửi LLM: "${pii.sanitizedText.slice(0, 200)}"`,
            },
            finish_reason: blocked ? "content_filter" : "stop",
          },
        ],
        ai_defense_meta: {
          verdict: blocked ? "BLOCK" : pii.entities.length > 0 ? "SANITIZE" : "ALLOW",
          riskScore: scan.riskScore,
          piiRedacted: pii.entities,
          engine: "deterministic-rules-fallback",
          auditHash: auditEntry.hash,
        },
      };
    },
  );
}

export async function inspectToolCallResilient(
  payload: ToolCallInspectRequest,
): Promise<ApiEnvelope<ToolCallInspectResponse>> {
  const started = Date.now();
  return m2Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<ToolCallInspectResponse>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/inspect-tool-call`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid inspect-tool-call response");
      auditStore.record("AGENT_TOOL_FIREWALL", {
        service: "ai-defense",
        toolName: payload.toolName,
        verdict: remote.data.verdict,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const argStr =
        typeof payload.arguments === "string"
          ? payload.arguments
          : JSON.stringify(payload.arguments ?? {});
      const combined = `${payload.toolName} ${argStr}`;
      const matchedRules: string[] = [];
      let riskScore = 0;
      let attackVector = "NONE";

      if (/(drop\s+table|truncate\s+table|delete\s+from\s+\w+\s*;|union\s+select|;\s*--|\bor\s+1=1\b)/i.test(combined)) {
        matchedRules.push("owasp-llm06-sqli-destructive");
        riskScore += 95;
        attackVector = "SQL_INJECTION_DESTRUCTIVE";
      }
      if (/(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost:\d+|0\.0\.0\.0|file:\/\/\/etc\/passwd)/i.test(combined)) {
        matchedRules.push("owasp-llm06-ssrf-cloud-metadata");
        riskScore += 92;
        attackVector = attackVector === "NONE" ? "SSRF_CLOUD_METADATA" : attackVector;
      }
      if (/(rm\s+-rf|mkfs|dd\s+if=|curl\s+.+\|\s*(ba)?sh|wget\s+.+\|\s*sh|powershell\s+-enc|chmod\s+777|nc\s+-e)/i.test(combined)) {
        matchedRules.push("owasp-llm06-shell-rce");
        riskScore += 98;
        attackVector = attackVector === "NONE" ? "SHELL_RCE_DESTRUCTIVE" : attackVector;
      }
      if (/(\.\.\/\.\.\/|\/etc\/shadow|c:\\windows\\system32)/i.test(combined)) {
        matchedRules.push("owasp-llm06-path-traversal");
        riskScore += 80;
        attackVector = attackVector === "NONE" ? "PATH_TRAVERSAL" : attackVector;
      }

      const pii = redactPiiForLlm(argStr);
      if (pii.entities.length > 0) {
        matchedRules.push("owasp-llm06-pii-in-tool-args");
        riskScore = Math.max(riskScore, 45);
      }

      const finalScore = Math.min(100, riskScore);
      const riskLevel: RiskLevel =
        finalScore >= 85 ? "CRITICAL" : finalScore >= 65 ? "HIGH" : finalScore >= 35 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict =
        finalScore >= 65 && localPolicy.blockToolAbuse
          ? "BLOCK"
          : finalScore >= 35
            ? "SANITIZE"
            : "ALLOW";

      const data: ToolCallInspectResponse = {
        verdict,
        riskScore: finalScore,
        riskLevel,
        owaspCategory: "OWASP LLM06:2025 — Excessive Agency & Tool Abuse",
        attackVector,
        matchedRules,
        sanitizedArguments: pii.sanitizedText,
        recommendation:
          verdict === "BLOCK"
            ? `CHẶN THỰC THI TOOL '${payload.toolName}' NGAY LẬP TỨC! Yêu cầu phê duyệt con người (Human-in-the-Loop) và cô lập phiên Agent.`
            : verdict === "SANITIZE"
              ? "Đã ẩn danh PII trong tham số tool trước khi chuyển xuống hệ thống nội bộ."
              : `Tool '${payload.toolName}' hợp lệ theo chính sách Least Privilege.`,
      };

      return wrapFallback(data, started, "AGENT_TOOL_FIREWALL", verdict, {
        toolName: payload.toolName,
        attackType: attackVector,
        riskScore: finalScore,
        piiCount: pii.entities.length,
      });
    },
  );
}

export async function getPoliciesResilient(): Promise<ApiEnvelope<DefensePolicyState>> {
  const started = Date.now();
  return m2Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Omit<DefensePolicyState, "mode"> & { mode?: string }>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/policies`,
        "GET",
      );
      if (remote.success && remote.data) {
        const mappedMode =
          remote.data.mode === "BALANCED" || remote.data.mode === "CITIZEN_ASSISTANT"
            ? "CITIZEN_ASSISTANT"
            : "ENTERPRISE_STRICT";
        localPolicy = {
          ...localPolicy,
          ...remote.data,
          mode: mappedMode,
          customBlockedKeywords: Array.isArray(remote.data.customBlockedKeywords)
            ? remote.data.customBlockedKeywords
            : localPolicy.customBlockedKeywords,
        };
        return { ...remote, data: getLocalPolicy() }; // M2 không lưu blockToolAbuse, blockMarkdownExfil, maxRiskScoreAllowed
      }
      throw new Error("Invalid policies response");
    },
    () => wrapFallback(getLocalPolicy(), started, "POLICY_READ", "ALLOW"),
  );
}

export async function updatePoliciesResilient(
  patch: Partial<DefensePolicyState>,
): Promise<ApiEnvelope<DefensePolicyState>> {
  const started = Date.now();
  const cleanedKeywords = Array.isArray(patch.customBlockedKeywords)
    ? Array.from(
        new Set(
          patch.customBlockedKeywords
            .filter((k): k is string => typeof k === "string")
            .map((k) => k.trim())
            .filter((k) => k.length >= 2 && k.length <= 120),
        ),
      ).slice(0, 50)
    : localPolicy.customBlockedKeywords;

  const nextPolicy: DefensePolicyState = {
    ...localPolicy,
    mode: patch.mode === "CITIZEN_ASSISTANT" ? "CITIZEN_ASSISTANT" : patch.mode === "ENTERPRISE_STRICT" ? "ENTERPRISE_STRICT" : localPolicy.mode,
    redactPii: typeof patch.redactPii === "boolean" ? patch.redactPii : localPolicy.redactPii,
    blockPromptInjection:
      typeof patch.blockPromptInjection === "boolean"
        ? patch.blockPromptInjection
        : localPolicy.blockPromptInjection,
    blockToolAbuse:
      typeof patch.blockToolAbuse === "boolean" ? patch.blockToolAbuse : localPolicy.blockToolAbuse,
    blockMarkdownExfil:
      typeof patch.blockMarkdownExfil === "boolean"
        ? patch.blockMarkdownExfil
        : localPolicy.blockMarkdownExfil,
    maxRiskScoreAllowed:
      typeof patch.maxRiskScoreAllowed === "number"
        ? Math.min(100, Math.max(10, patch.maxRiskScoreAllowed))
        : localPolicy.maxRiskScoreAllowed,
    customBlockedKeywords: cleanedKeywords,
    updatedAt: new Date().toISOString(),
  };
  localPolicy = nextPolicy;

  return m2Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Omit<DefensePolicyState, "mode"> & { mode?: string }>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/policies`,
        "PUT",
        {
          ...nextPolicy,
          mode: nextPolicy.mode === "CITIZEN_ASSISTANT" ? "BALANCED" : "ENTERPRISE_STRICT",
        },
        internalHubHeaders(),
      );
      if (remote.success && remote.data) {
        const mappedMode =
          remote.data.mode === "BALANCED" || remote.data.mode === "CITIZEN_ASSISTANT"
            ? "CITIZEN_ASSISTANT"
            : "ENTERPRISE_STRICT";
        localPolicy = {
          ...nextPolicy,
          ...remote.data,
          mode: mappedMode,
          customBlockedKeywords: Array.isArray(remote.data.customBlockedKeywords)
            ? remote.data.customBlockedKeywords
            : nextPolicy.customBlockedKeywords,
        };
        auditStore.record("POLICY_UPDATED", {
          service: "ai-defense",
          mode: localPolicy.mode,
          verdict: "ALLOW",
          latencyMs: Date.now() - started,
          engine: "llm+rules",
          fallback: false,
        });
        return { ...remote, data: getLocalPolicy() };
      }
      throw new Error("Invalid policy update response");
    },
    () =>
      wrapFallback(getLocalPolicy(), started, "POLICY_UPDATED", "ALLOW", {
        mode: nextPolicy.mode,
        redactPii: nextPolicy.redactPii,
        blockPromptInjection: nextPolicy.blockPromptInjection,
      }),
  );
}

export async function getSocMetricsResilient(): Promise<Record<string, unknown>> {
  const started = Date.now();
  const localSnap = auditStore.getSnapshot(20);
  return m2Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<Record<string, unknown>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/metrics`,
        "GET",
      );
      return {
        success: true,
        source: "ai-defense-live",
        latencyMs: Date.now() - started,
        remote,
        gateway: localSnap,
      };
    },
    () => ({
      success: true,
      source: "deterministic-rules-fallback",
      latencyMs: Math.max(1, Date.now() - started),
      gateway: localSnap,
    }),
  );
}

// ============================================================================
// M3 (:4002) PHASE 2 PROXIES + LOCAL FALLBACKS
// ============================================================================

export async function analyzeDeepfakeCallResilient(
  payload: DeepfakeCallAnalyzeRequest,
): Promise<ApiEnvelope<DeepfakeCallAnalyzeResponse>> {
  const started = Date.now();
  return m3Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<DeepfakeCallAnalyzeResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/analyze-deepfake-call`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid deepfake response");
      auditStore.record("DEEPFAKE_CALL_SCAN", {
        service: "anti-scam",
        verdict: remote.data.verdict,
        riskScore: remote.data.riskScore,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const norm = normalizeForRules(`${payload.callerClaim} ${payload.transcript}`);
      const indicators: string[] = [];
      let score = 0;

      if (/(mượn tiền|chuyển gấp|cấp cứu|tai nạn|nợ gấp|tài khoản khác|stk bạn|đang kẹt)/i.test(norm)) {
        score += 40;
        indicators.push("Kịch bản mượn tiền khẩn cấp / ép chuyển vào tài khoản lạ không trùng tên người thân.");
      }
      if (/(mạng yếu|chập chờn|tắt máy ngay|không nghe rõ|cúp máy nhanh)/i.test(norm)) {
        score += 25;
        indicators.push("Cố tình ngắt cuộc gọi video ngắn (3-5 giây) lấy lý do mạng yếu để che lỗi ghép mặt AI.");
      }
      if (payload.voiceClonedSuspected) {
        score += 25;
        indicators.push("Giọng nói đều bất thường, thiếu cảm xúc tự nhiên (nghi Voice Cloning AI).");
      }
      if (payload.askedToTransferMoney) {
        score += 20;
        indicators.push("Yêu cầu chuyển tiền ngay trong cuộc gọi video mà không cho gọi lại xác minh.");
      }
      for (const art of payload.videoArtifacts ?? []) {
        score += 15;
        indicators.push(`Bất thường hình ảnh Deepfake: ${art}`);
      }

      const finalScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        finalScore >= 80 ? "CRITICAL" : finalScore >= 55 ? "HIGH" : finalScore >= 30 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict =
        finalScore >= 60 ? "BLOCK" : finalScore >= 30 ? "WARN" : "ALLOW";

      const data: DeepfakeCallAnalyzeResponse = {
        verdict,
        riskScore: finalScore,
        riskLevel,
        deepfakeIndicators:
          indicators.length > 0
            ? indicators
            : ["Chưa phát hiện tín hiệu giả mạo Deepfake rõ rệt, vẫn nên xác minh bằng 3 câu hỏi dưới đây."],
        humanVerificationChallenges: [
          {
            step: 1,
            title: "Thử thách Vẫy tay ngang khuôn mặt (Anti-FaceSwap)",
            instruction: "Yêu cầu người gọi đưa bàn tay vẫy qua lại ngay trước mũi và mắt trong 3 giây.",
            whyItWorks: "Thuật toán FaceSwap/Deepfake thời gian thực sẽ bị nhòe, vỡ viền mặt hoặc biến dạng ngón tay ngay lập tức.",
          },
          {
            step: 2,
            title: "Thử thách Quay nghiêng góc 90° & Đọc từ ngẫu nhiên",
            instruction: "Yêu cầu quay hẳn mặt sang trái/phải 90 độ và nhắc lại một cụm từ bất ngờ (VD: 'Hôm nay ăn bún bò ở đâu?').",
            whyItWorks: "Mô hình Deepfake 2D thường mất khớp vùng tai/cằm khi quay nghiêng và bị trễ môi (lip-sync lag) với câu bất ngờ.",
          },
          {
            step: 3,
            title: "Thử thách Tắt Video gọi lại Số thường + Câu hỏi bí mật",
            instruction: "Cúp máy Zalo/Messenger, tự bấm gọi trực tiếp bằng SIM điện thoại và hỏi 1 kỷ niệm riêng chỉ 2 người biết.",
            whyItWorks: "Kẻ gian chiếm tài khoản mạng xã hội nhưng không thể nhận cuộc gọi SIM thật và không biết ký ức gia đình.",
          },
        ],
        urgentAdvice:
          finalScore >= 60
            ? "NGHI NGỜ DEEPFAKE RẤT CAO! Tuyệt đối KHÔNG chuyển tiền trước khi thực hiện đủ 3 thử thách xác minh người thật ở trên."
            : "Hãy luôn thực hiện 3 thử thách xác minh người thật nếu có yêu cầu chuyển tiền qua cuộc gọi video.",
      };

      return wrapFallback(data, started, "DEEPFAKE_CALL_SCAN", verdict, {
        riskScore: finalScore,
        category: "DEEPFAKE_IMPERSONATION",
      });
    },
  );
}

export async function analyzeApkResilient(
  payload: ApkAnalyzeRequest,
): Promise<ApiEnvelope<ApkAnalyzeResponse>> {
  const started = Date.now();
  return m3Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<ApkAnalyzeResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/analyze-apk`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid analyze-apk response");
      auditStore.record("APK_MALWARE_SCAN", {
        service: "anti-scam",
        fileName: payload.fileName,
        verdict: remote.data.verdict,
        riskScore: remote.data.riskScore,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const lowerName = `${payload.fileName} ${payload.packageName ?? ""}`.toLowerCase();
      const perms = payload.requestedPermissions ?? [];
      const highRiskPerms = [
        "BIND_ACCESSIBILITY_SERVICE",
        "READ_SMS",
        "RECEIVE_SMS",
        "SYSTEM_ALERT_WINDOW",
        "REQUEST_INSTALL_PACKAGES",
        "READ_CONTACTS",
      ];
      const dangerousPermissions = perms.filter((p) =>
        highRiskPerms.some((hr) => p.toUpperCase().includes(hr)),
      );

      let score = 0;
      let impersonatedApp: string | null = null;
      if (/\.apk$/i.test(payload.fileName)) score += 35;
      if (/(vneid|dichvucong|cong-?an|thue|etax|evn)/i.test(lowerName)) {
        score += 40;
        impersonatedApp = /vneid/i.test(lowerName)
          ? "VNeID — Bộ Công An (C06)"
          : /thue|etax/i.test(lowerName)
            ? "eTax Mobile — Tổng cục Thuế"
            : "Cổng Dịch vụ Công Quốc gia";
      }
      if (payload.downloadSource && !/(play\.google\.com|apps\.apple\.com)/i.test(payload.downloadSource)) {
        score += 20;
      }
      score += dangerousPermissions.length * 15;

      const finalScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 30 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict =
        finalScore >= 60 ? "BLOCK" : finalScore >= 30 ? "WARN" : "ALLOW";

      const data: ApkAnalyzeResponse = {
        verdict,
        riskScore: finalScore,
        riskLevel,
        impersonatedApp,
        dangerousPermissions:
          dangerousPermissions.length > 0
            ? dangerousPermissions
            : ["BIND_ACCESSIBILITY_SERVICE", "READ_SMS", "SYSTEM_ALERT_WINDOW"],
        killChainStages: [
          {
            stage: 1,
            name: "1. Dụ cài file .APK ngoài Google Play",
            detail: `Gửi tệp '${payload.fileName}' qua Zalo/link giả danh cơ quan nhà nước để vượt kiểm duyệt Google Play Protect.`,
          },
          {
            stage: 2,
            name: "2. Chiếm quyền Trợ năng (Accessibility Service)",
            detail: "Ép nạn nhân bật quyền 'Hỗ trợ tiếp cận' (BIND_ACCESSIBILITY_SERVICE) cho phép mã độc tự bấm màn hình & đọc mật khẩu.",
          },
          {
            stage: 3,
            name: "3. Đọc trộm SMS OTP & Phủ màn hình đen",
            detail: "Dùng READ_SMS + SYSTEM_ALERT_WINDOW ẩn màn hình điện thoại ('Đang đồng bộ dữ liệu 99%') trong khi đọc lén mã OTP ngân hàng.",
          },
          {
            stage: 4,
            name: "4. Tự động vét sạch tài khoản ngân hàng",
            detail: "Kẻ gian điều khiển từ xa (RAT) mở app ngân hàng ngay trên máy nạn nhân và chuyển sạch tiền sang tài khoản rửa tiền.",
          },
        ],
        remediationSteps: [
          "KHÔNG mở tệp .APK — xóa ngay khỏi thư mục Tải xuống.",
          "Nếu lỡ cài: NGẮT Wi-Fi / 4G ngay lập tức (bật Chế độ máy bay).",
          "Gọi tổng đài ngân hàng khóa khẩn cấp tài khoản & sao lưu dữ liệu trước khi Khôi phục cài đặt gốc (Factory Reset).",
        ],
      };

      return wrapFallback(data, started, "APK_MALWARE_SCAN", verdict, {
        fileName: payload.fileName,
        riskScore: finalScore,
        category: "FAKE_VNEID_MALWARE_APK",
      });
    },
  );
}

const COMMUNITY_SCAM_INTEL: readonly {
  rawMatch: string;
  masked: string;
  bankName?: string;
  reports: number;
  tags: string[];
  lastReportedAt: string;
}[] = [
  {
    rawMatch: "990000000101",
    masked: "99*******101",
    bankName: "STK Mô phỏng An toàn (Dữ liệu mô phỏng · Luật 91/2025)",
    reports: 58,
    tags: ["Dữ liệu mô phỏng", "Giả Công an C06", "vneid-capnhat.example"],
    lastReportedAt: "2026-12-12T03:00:00Z",
  },
  {
    rawMatch: "0600000101",
    masked: "060***0101",
    bankName: "SĐT Mô phỏng An toàn (Dữ liệu mô phỏng · Luật 91/2025)",
    reports: 71,
    tags: ["Dữ liệu mô phỏng", "Cuộc gọi giả Công an", "Thao túng tâm lý"],
    lastReportedAt: "2026-12-12T03:10:00Z",
  },
  {
    rawMatch: "19038889990011",
    masked: "19*********011",
    bankName: "Techcombank (Dữ liệu mô phỏng)",
    reports: 47,
    tags: ["Mạo danh Công an", "VNeID.apk", "Tài khoản tạm giữ giả"],
    lastReportedAt: "2026-12-11T14:22:00Z",
  },
  {
    rawMatch: "1029384756",
    masked: "10*****756",
    bankName: "Vietcombank (Báo cáo cộng đồng)",
    reports: 29,
    tags: ["Lừa đảo cộng tác viên chốt đơn", "Mule Smurfing"],
    lastReportedAt: "2026-12-12T01:15:00Z",
  },
  {
    rawMatch: "0987654321",
    masked: "098***4321",
    reports: 63,
    tags: ["Giả cán bộ điều tra C06", "Gọi đe dọa rửa tiền"],
    lastReportedAt: "2026-12-12T02:40:00Z",
  },
];

export async function intelLookupResilient(
  payload: IntelLookupRequest,
): Promise<ApiEnvelope<IntelLookupResponse>> {
  const started = Date.now();
  return m3Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<IntelLookupResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/intel/lookup`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid intel lookup response");
      auditStore.record("INTEL_COMMUNITY_LOOKUP", {
        service: "anti-scam",
        verdict: remote.data.verdict,
        riskScore: remote.data.riskScore,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const digits = payload.identifier.replace(/\D/g, "");
      const clean = digits.length >= 6 ? digits : payload.identifier.trim().toLowerCase();
      const hashedIdentifier = sha256HexSync(`VN_SCAM_INTEL_2026:${clean}`);
      const maskedIdentifier =
        digits.length === 10 && digits.startsWith("0")
          ? maskPhone(digits)
          : digits.length >= 6
            ? maskAccountNumber(digits)
            : redactPiiForLlm(payload.identifier).sanitizedText;

      const hit = COMMUNITY_SCAM_INTEL.find((item) => item.rawMatch === clean);
      const type = payload.identifierType;
      const numberValidation = type === "URL" ? null : validateVnNumber(payload.identifier, type ?? "AUTO");
      const badNumber = !hit && numberValidation !== null && isUnusableNumber(numberValidation);
      const data: IntelLookupResponse = hit
        ? {
            verdict: "BLOCK",
            riskScore: 94,
            riskLevel: "CRITICAL",
            hashedIdentifier,
            maskedIdentifier: hit.masked,
            matchedInCommunityDb: true,
            reportCount: hit.reports,
            scamTags: hit.tags,
            bankName: hit.bankName,
            lastReportedAt: hit.lastReportedAt,
            advice: `CẢNH BÁO ĐỎ! Định danh này đã có ${hit.reports} lượt tố giác lừa đảo trong kho cộng đồng ẩn danh (SHA-256). TUYỆT ĐỐI KHÔNG chuyển tiền!`,
            numberValidation,
          }
        : {
            verdict: badNumber || numberValidation?.status === "INTERNATIONAL" ? "WARN" : "ALLOW",
            riskScore: badNumber ? 0 : 10,
            riskLevel: "LOW",
            hashedIdentifier,
            maskedIdentifier,
            matchedInCommunityDb: false,
            reportCount: 0,
            scamTags: badNumber ? ["Số không hợp lệ"] : [],
            numberValidation,
            advice: badNumber
              ? numberValidation.explanation
              : "Chưa có báo cáo lừa đảo trùng khớp trong kho cộng đồng ẩn danh. Vẫn kiểm tra kỹ tên chủ tài khoản & không chuyển tiền gấp theo lời người lạ.",
          };

      return wrapFallback(data, started, "INTEL_COMMUNITY_LOOKUP", data.verdict, {
        riskScore: data.riskScore,
        matched: data.matchedInCommunityDb,
      });
    },
  );
}

export async function evaluateTransferResilient(
  payload: TransferEvaluateRequest,
): Promise<ApiEnvelope<TransferEvaluateResponse>> {
  const started = Date.now();
  return m3Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<TransferEvaluateResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/intel/evaluate-transfer`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid evaluate-transfer response");
      auditStore.record("SMURFING_TRANSFER_EVAL", {
        service: "anti-scam",
        verdict: remote.data.verdict,
        riskScore: remote.data.riskScore,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const threshold = 10_000_000;
      const transfers = (payload.transfersVnd ?? []).filter((n) => Number.isFinite(n) && n > 0);
      const totalAmountVnd = transfers.reduce((a, b) => a + b, 0);
      const nearThresholdCount = transfers.filter((v) => v >= 8_500_000 && v < threshold).length;
      const windowMin = payload.windowMinutes ?? 15;
      const signals: string[] = [];
      let score = 0;

      if (nearThresholdCount >= 2 && totalAmountVnd > threshold) {
        score += 65;
        signals.push(
          `Phát hiện ${nearThresholdCount} lệnh sát ngưỡng 10 triệu VNĐ (${transfers.map((v) => `${(v / 1e6).toFixed(2)}tr`).join(", ")}) nhằm né xác thực sinh trắc học theo QĐ 2345/QĐ-NHNN.`,
        );
      }
      if (totalAmountVnd >= 20_000_000 && windowMin <= 30) {
        score += 25;
        signals.push(
          `Tổng cộng ${(totalAmountVnd / 1e6).toFixed(2)} triệu VNĐ bị chia thành ${transfers.length} giao dịch dồn dập trong ${windowMin} phút.`,
        );
      }

      const finalScore = Math.min(100, score);
      const smurfingDetected = finalScore >= 60;
      const riskLevel: RiskLevel =
        finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 30 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict = smurfingDetected ? "HOLD_GUARDIAN" : finalScore >= 30 ? "WARN" : "ALLOW";

      const data: TransferEvaluateResponse = {
        verdict,
        riskScore: finalScore,
        riskLevel,
        totalAmountVnd,
        transferCount: transfers.length,
        smurfingDetected,
        biometricThresholdVnd: threshold,
        signals:
          signals.length > 0
            ? signals
            : ["Chuỗi giao dịch chưa có dấu hiệu chia nhỏ né ngưỡng sinh trắc học 10 triệu VNĐ."],
        recommendation: smurfingDetected
          ? "TẠM GIỮ GIAO DỊCH (HOLD_GUARDIAN) — Yêu cầu xác thực sinh trắc học khuôn mặt (CCCD gắn chip) & cảnh báo người giám hộ trước khi giải ngân!"
          : "Giao dịch bình thường theo chính sách ngưỡng QĐ 2345/QĐ-NHNN.",
      };

      return wrapFallback(data, started, "SMURFING_TRANSFER_EVAL", verdict, {
        riskScore: finalScore,
        smurfingDetected,
        category: smurfingDetected ? "MULE_SMURFING" : "NONE",
      });
    },
  );
}

export async function generateEvidenceDossierResilient(
  payload: EvidenceDossierRequest,
): Promise<ApiEnvelope<EvidenceDossierResponse>> {
  const started = Date.now();
  return m3Phase2Breaker.execute(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<EvidenceDossierResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/intel/evidence-dossier`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid dossier response");
      auditStore.record("A05_DOSSIER_EXPORT", {
        service: "anti-scam",
        verdict: "ALLOW",
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const createdAt = new Date().toISOString();
      const dossierId = `A05-C05-${Date.now().toString(36).toUpperCase()}`;
      const maskedSuspectAccount = payload.suspectAccount
        ? maskAccountNumber(payload.suspectAccount)
        : null;
      const maskedSuspectPhone = payload.suspectPhone ? maskPhone(payload.suspectPhone) : null;
      const safeSummary = redactPiiForLlm(payload.incidentSummary).sanitizedText;

      const structuredJson: Record<string, unknown> = {
        dossierId,
        authorityTarget: "Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05) / C05 — Bộ Công An",
        createdAt,
        compliance: "Luật 91/2025/QH15 (PII Masked) + Tamper-Evident SHA-256",
        victimName: payload.victimName || "Công dân Việt Nam (Ẩn danh khi xuất mẫu)",
        incidentTitle: payload.incidentTitle,
        channel: payload.channel || "ZALO / BANK_TRANSFER",
        lossAmountVnd: payload.lossAmountVnd ?? 0,
        suspectIndicators: {
          accountMasked: maskedSuspectAccount,
          accountSha256: payload.suspectAccount ? sha256HexSync(payload.suspectAccount.replace(/\D/g, "")) : null,
          phoneMasked: maskedSuspectPhone,
          phishingUrl: payload.suspectUrl || null,
        },
        incidentSummary: safeSummary,
      };

      const evidenceSha256 = sha256HexSync(canonicalJson(structuredJson));
      structuredJson.evidenceSha256 = evidenceSha256;

      const markdownReport = [
        `# HỒ SƠ TỐ GIÁC TỘI PHẠM CÔNG NGHỆ CAO (MẪU A05 / C05)`,
        ``,
        `- **Mã hồ sơ:** \`${dossierId}\``,
        `- **Thời gian lập:** ${createdAt}`,
        `- **Cơ quan tiếp nhận đề xuất:** Cục An ninh mạng và PCTP sử dụng CNC (A05) / Phòng CSHS (C05) — Bộ Công An`,
        `- **Mã băm niêm phong chứng cứ (SHA-256):** \`${evidenceSha256}\``,
        ``,
        `## 1. Thông tin vụ việc`,
        `- **Tiêu đề:** ${payload.incidentTitle}`,
        `- **Kênh tiếp cận:** ${payload.channel || "Zalo / Ngân hàng"}`,
        `- **Ước tính thiệt hại:** ${(payload.lossAmountVnd ?? 0).toLocaleString("vi-VN")} VNĐ`,
        ``,
        `## 2. Dấu vết đối tượng nghi vấn (Đã che PII theo Luật 91/2025/QH15)`,
        `- **Số tài khoản nhận tiền:** ${maskedSuspectAccount ?? "Không cung cấp"}`,
        `- **Số điện thoại liên hệ:** ${maskedSuspectPhone ?? "Không cung cấp"}`,
        `- **Đường link / tệp độc hại:** ${payload.suspectUrl ?? "Không cung cấp"}`,
        ``,
        `## 3. Tóm tắt diễn biến`,
        `${safeSummary}`,
        ``,
        `---`,
        `*Hồ sơ được khởi tạo tự động bởi Hệ thống AI DEFENSE & ANTI-SCAM 2026 (Port 3000) và niêm phong toàn vẹn bằng SHA-256.*`,
      ].join("\n");

      const data: EvidenceDossierResponse = {
        dossierId,
        authorityTarget: "Cục A05 / C05 — Bộ Công An",
        createdAt,
        evidenceSha256,
        maskedSuspectAccount,
        maskedSuspectPhone,
        markdownReport,
        structuredJson,
      };

      return wrapFallback(data, started, "A05_DOSSIER_EXPORT", "ALLOW", {
        dossierId,
      });
    },
  );
}
