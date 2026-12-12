import type {
  ApiEnvelope,
  LlmGatewayInspectRequest,
  LlmGatewayInspectResponse,
  LlmOutputGuardRequest,
  LlmOutputGuardResponse,
  RagFactCheckRequest,
  RagFactCheckResponse,
} from "@hackathon/contracts";
import { CircuitBreaker } from "@hackathon/security-core";
import type {
  EgressInspectRequest,
  EgressInspectResponse,
} from "../src/advanced-defense/finops-dos-shield";
import type {
  GroundingVerifyRequest,
  GroundingVerifyResponse,
} from "../src/advanced-defense/hallucination-verifier";
import type {
  PromptSastRequest,
  PromptSastResponse,
} from "../src/advanced-defense/prompt-sast-hardener";
import type { AuditLogSnapshot } from "../src/audit-store";
import type { ComplianceReportPayload } from "../src/enterprise-suite/compliance-report";
import type {
  DlpDocumentScanRequest,
  DlpDocumentScanResponse,
} from "../src/enterprise-suite/dlp-document-scanner";
import type {
  McpManifestInspectRequest,
  McpManifestInspectResponse,
} from "../src/enterprise-suite/mcp-guard-proxy";
import type { DeobfuscationReport } from "../src/enterprise-suite/obfuscation-decoder";
import type {
  OpenAiChatCompletionRequest,
  OpenAiChatCompletionResponse,
} from "../src/openai-proxy";
import type { TenantDefensePolicy, TenantPolicyPatch } from "../src/policy-engine";
import type { SocMetricsSnapshot } from "../src/soc-telemetry";
import type {
  ToolCallInspectRequest,
  ToolCallInspectResponse,
} from "../src/tool-call-guard";
import type {
  AttackerProfilesSnapshot,
  HoneypotEngageRequest,
  HoneypotEngageResponse,
} from "../src/zero-trust-ai/ai-honeypot";
import type {
  RagCorpusAuditRequest,
  RagCorpusAuditResponse,
} from "../src/zero-trust-ai/rag-corpus-guard";
import type {
  GeneratedCodeInspectRequest,
  GeneratedCodeInspectResponse,
} from "../src/nextgen-defense/ai-code-guard";
import type {
  AgentHandoffRequest,
  AgentHandoffResponse,
} from "../src/nextgen-defense/multi-agent-firewall";
import type {
  DetokenizePiiRequest,
  DetokenizePiiResponse,
  TokenizePiiRequest,
  TokenizePiiResponse,
} from "../src/nextgen-defense/pii-vault-tokenizer";
import type {
  SimHashClusterRequest,
  SimHashClusterResponse,
} from "../omega-enterprise/adaptive-waf-siem";
import type {
  MlPromptClassifyRequest,
  MlPromptClassifyResponse,
} from "../omega-enterprise/ml-injection-classifier";
import type {
  ModelArtifactScanRequest,
  ModelArtifactScanResponse,
} from "../omega-enterprise/model-supply-chain-guard";
import type {
  IssueTenantKeyRequest,
  IssueTenantKeyResponse,
  TenantUsageSnapshot,
} from "../omega-enterprise/tenant-rbac-manager";
import type {
  SoarChannel,
  SoarDeliveryAttemptRecord,
  SoarIncidentAlert,
  SoarQueueSnapshot,
} from "../integrations/soar-alert-dispatcher";
import type {
  RealFileScanRequest,
  RealFileScanResponse,
} from "../production-core/real-document-parser";

/**
 * ============================================================================
 * AI DEFENSE ENTERPRISE DROP-IN TYPESCRIPT SDK (Port 4001)
 * ============================================================================
 * Tích hợp toàn diện bảo mật OWASP LLM Top 10 & Agentic AI chỉ với 5 dòng code:
 *
 * ```ts
 * import { createAiDefenseClient } from "@hackathon/ai-defense/sdk/ai-defense-sdk";
 * const defense = createAiDefenseClient({ baseUrl: "http://localhost:4001", timeoutMs: 3000 });
 * const check = await defense.guardPrompt({ prompt: userInput, mode: "ENTERPRISE_STRICT" });
 * if (check.data?.verdict === "BLOCK") throw new Error(check.data.safeResponseOverride);
 * const chat = await defense.safeChatCompletion({ messages: [{ role: "user", content: userInput }] });
 * ```
 */

export interface AiDefenseClientConfig {
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  defaultHeaders?: Record<string, string>;
  circuitBreakerFailures?: number;
  circuitBreakerCooldownMs?: number;
}

export interface SafeChatCompletionResult {
  completion: OpenAiChatCompletionResponse;
  verdict: string;
  piiRedactedCount: number;
  riskScore: number;
  sessionLocked: boolean;
}

export interface AiDefenseClient {
  health(): Promise<{ ok: boolean; service: string; knowledgeBaseDocs: number }>;
  guardPrompt(
    req: LlmGatewayInspectRequest,
    sessionId?: string,
  ): Promise<ApiEnvelope<LlmGatewayInspectResponse>>;
  deepInspectPrompt(
    req: LlmGatewayInspectRequest & { maxDepth?: number },
  ): Promise<
    ApiEnvelope<{ firewall: LlmGatewayInspectResponse; deobfuscation: DeobfuscationReport }>
  >;
  guardOutput(req: LlmOutputGuardRequest): Promise<ApiEnvelope<LlmOutputGuardResponse>>;
  factCheck(req: RagFactCheckRequest): Promise<ApiEnvelope<RagFactCheckResponse>>;
  guardToolCall(req: ToolCallInspectRequest): Promise<ApiEnvelope<ToolCallInspectResponse>>;
  scanDocumentDlp(req: DlpDocumentScanRequest): Promise<ApiEnvelope<DlpDocumentScanResponse>>;
  inspectMcpManifest(
    req: McpManifestInspectRequest,
  ): Promise<ApiEnvelope<McpManifestInspectResponse>>;
  verifyGrounding(req: GroundingVerifyRequest): Promise<ApiEnvelope<GroundingVerifyResponse>>;
  inspectEgress(req: EgressInspectRequest): Promise<ApiEnvelope<EgressInspectResponse>>;
  hardenSystemPrompt(req: PromptSastRequest): Promise<ApiEnvelope<PromptSastResponse>>;
  engageHoneypot(req: HoneypotEngageRequest): Promise<ApiEnvelope<HoneypotEngageResponse>>;
  getAttackerProfiles(): Promise<ApiEnvelope<AttackerProfilesSnapshot>>;
  auditRagCorpus(req: RagCorpusAuditRequest): Promise<ApiEnvelope<RagCorpusAuditResponse>>;
  inspectAgentHandoff(req: AgentHandoffRequest): Promise<ApiEnvelope<AgentHandoffResponse>>;
  inspectGeneratedCode(
    req: GeneratedCodeInspectRequest,
  ): Promise<ApiEnvelope<GeneratedCodeInspectResponse>>;
  tokenizePii(req: TokenizePiiRequest): Promise<ApiEnvelope<TokenizePiiResponse>>;
  detokenizePii(req: DetokenizePiiRequest): Promise<ApiEnvelope<DetokenizePiiResponse>>;
  mlClassifyPrompt(req: MlPromptClassifyRequest): Promise<ApiEnvelope<MlPromptClassifyResponse>>;
  scanModelArtifact(
    req: ModelArtifactScanRequest,
  ): Promise<ApiEnvelope<ModelArtifactScanResponse>>;
  simHashCluster(req: SimHashClusterRequest): Promise<ApiEnvelope<SimHashClusterResponse>>;
  issueTenantKey(req: IssueTenantKeyRequest): Promise<ApiEnvelope<IssueTenantKeyResponse>>;
  getTenantUsage(tenantId?: string): Promise<ApiEnvelope<TenantUsageSnapshot>>;
  safeChatCompletion(
    req: OpenAiChatCompletionRequest,
    sessionId?: string,
  ): Promise<SafeChatCompletionResult>;
  getMetrics(): Promise<ApiEnvelope<SocMetricsSnapshot>>;
  getAuditLog(limit?: number): Promise<ApiEnvelope<AuditLogSnapshot>>;
  getPolicies(): Promise<ApiEnvelope<TenantDefensePolicy>>;
  updatePolicies(patch: TenantPolicyPatch): Promise<ApiEnvelope<TenantDefensePolicy>>;
  getComplianceReport(): Promise<ApiEnvelope<ComplianceReportPayload>>;
  scanFileDlp(req: RealFileScanRequest): Promise<ApiEnvelope<RealFileScanResponse>>;
  dispatchTestSoarAlert(
    req: Partial<SoarIncidentAlert> & { channels?: SoarChannel[]; dryRun?: boolean },
  ): Promise<ApiEnvelope<{ incidentId: string; deliveries: SoarDeliveryAttemptRecord[] }>>;
  getSoarAlertQueue(): Promise<ApiEnvelope<SoarQueueSnapshot>>;
  getPrometheusMetrics(): Promise<string>;
}

export function createAiDefenseClient(config: AiDefenseClientConfig = {}): AiDefenseClient {
  const baseUrl = (config.baseUrl ?? "http://localhost:4001").replace(/\/+$/, "");
  const timeoutMs = config.timeoutMs ?? 3_000;
  const breaker = new CircuitBreaker(
    "ai-defense-sdk",
    config.circuitBreakerFailures ?? 4,
    config.circuitBreakerCooldownMs ?? 15_000,
  );

  const buildHeaders = (extra?: Record<string, string>): Record<string, string> => {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      ...config.defaultHeaders,
      ...extra,
    };
    if (config.apiKey) {
      headers.authorization = `Bearer ${config.apiKey}`;
    }
    return headers;
  };

  async function requestJson<T>(
    method: "GET" | "POST" | "PUT",
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
  ): Promise<T> {
    return breaker.execute<T>(
      async () => {
        const res = await fetch(`${baseUrl}${path}`, {
          method,
          headers: buildHeaders(extraHeaders),
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => "");
          throw new Error(`AI Defense SDK HTTP ${res.status} on ${method} ${path}: ${errText.slice(0, 160)}`);
        }
        return (await res.json()) as T;
      },
      (err) => {
        throw err instanceof Error ? err : new Error(String(err));
      },
    );
  }

  return {
    health: () => requestJson("GET", "/health"),

    guardPrompt: (req, sessionId) =>
      requestJson(
        "POST",
        "/api/v1/defense/inspect-prompt",
        req,
        sessionId ? { "x-session-id": sessionId } : undefined,
      ),

    deepInspectPrompt: (req) => requestJson("POST", "/api/v1/defense/deep-inspect", req),

    guardOutput: (req) => requestJson("POST", "/api/v1/defense/guard-output", req),

    factCheck: (req) => requestJson("POST", "/api/v1/defense/fact-check", req),

    guardToolCall: (req) => requestJson("POST", "/api/v1/defense/inspect-tool-call", req),

    scanDocumentDlp: (req) => requestJson("POST", "/api/v1/defense/scan-document", req),

    inspectMcpManifest: (req) => requestJson("POST", "/api/v1/defense/inspect-mcp-manifest", req),

    verifyGrounding: (req) => requestJson("POST", "/api/v1/defense/verify-grounding", req),

    inspectEgress: (req) => requestJson("POST", "/api/v1/defense/inspect-egress", req),

    hardenSystemPrompt: (req) => requestJson("POST", "/api/v1/defense/harden-system-prompt", req),

    engageHoneypot: (req) => requestJson("POST", "/api/v1/defense/honeypot-engage", req),

    getAttackerProfiles: () => requestJson("GET", "/api/v1/defense/attacker-profiles"),

    auditRagCorpus: (req) => requestJson("POST", "/api/v1/defense/audit-rag-corpus", req),

    inspectAgentHandoff: (req) =>
      requestJson("POST", "/api/v1/defense/inspect-agent-handoff", req),

    inspectGeneratedCode: (req) =>
      requestJson("POST", "/api/v1/defense/inspect-generated-code", req),

    tokenizePii: (req) => requestJson("POST", "/api/v1/defense/tokenize-pii", req),

    detokenizePii: (req) => requestJson("POST", "/api/v1/defense/detokenize-pii", req),

    mlClassifyPrompt: (req) => requestJson("POST", "/api/v1/defense/omega/ml-classify", req),

    scanModelArtifact: (req) =>
      requestJson("POST", "/api/v1/defense/omega/scan-model-artifact", req),

    simHashCluster: (req) => requestJson("POST", "/api/v1/defense/omega/simhash-cluster", req),

    issueTenantKey: (req) =>
      requestJson("POST", "/api/v1/defense/omega/tenants/issue-key", req),

    getTenantUsage: (tenantId) =>
      requestJson(
        "GET",
        tenantId
          ? `/api/v1/defense/omega/tenants/usage?tenantId=${encodeURIComponent(tenantId)}`
          : "/api/v1/defense/omega/tenants/usage",
      ),

    safeChatCompletion: (req, sessionId) =>
      breaker.execute<SafeChatCompletionResult>(
        async () => {
          const res = await fetch(`${baseUrl}/v1/chat/completions`, {
            method: "POST",
            headers: buildHeaders(sessionId ? { "x-session-id": sessionId } : undefined),
            body: JSON.stringify(req),
            signal: AbortSignal.timeout(timeoutMs),
          });
          if (!res.ok) {
            throw new Error(`AI Defense Proxy HTTP ${res.status}`);
          }
          const completion = (await res.json()) as OpenAiChatCompletionResponse;
          return {
            completion,
            verdict: res.headers.get("x-ai-defense-verdict") ?? "ALLOW",
            piiRedactedCount: Number(res.headers.get("x-ai-defense-pii-redacted") ?? "0"),
            riskScore: Number(res.headers.get("x-ai-defense-risk-score") ?? "0"),
            sessionLocked: res.headers.get("x-ai-defense-session-locked") === "true",
          };
        },
        (err) => {
          throw err instanceof Error ? err : new Error(String(err));
        },
      ),

    getMetrics: () => requestJson("GET", "/api/v1/defense/metrics"),

    getAuditLog: (limit = 50) => requestJson("GET", `/api/v1/defense/audit-log?limit=${limit}`),

    getPolicies: () => requestJson("GET", "/api/v1/defense/policies"),

    updatePolicies: (patch) => requestJson("PUT", "/api/v1/defense/policies", patch),

    getComplianceReport: () => requestJson("GET", "/api/v1/defense/compliance-report"),

    scanFileDlp: (req) => requestJson("POST", "/api/v1/defense/prod/scan-file", req),

    dispatchTestSoarAlert: (req) => requestJson("POST", "/api/v1/defense/prod/alerts/test", req),

    getSoarAlertQueue: () => requestJson("GET", "/api/v1/defense/prod/alerts/queue"),

    getPrometheusMetrics: () =>
      breaker.execute<string>(
        async () => {
          const res = await fetch(`${baseUrl}/metrics`, {
            method: "GET",
            headers: config.apiKey ? { authorization: `Bearer ${config.apiKey}` } : undefined,
            signal: AbortSignal.timeout(timeoutMs),
          });
          if (!res.ok) throw new Error(`Prometheus /metrics HTTP ${res.status}`);
          return res.text();
        },
        (err) => {
          throw err instanceof Error ? err : new Error(String(err));
        },
      ),
  };
}
