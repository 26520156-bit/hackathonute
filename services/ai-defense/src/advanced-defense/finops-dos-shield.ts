import type { RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";
import { scanEnterpriseDocumentDlp } from "../enterprise-suite/dlp-document-scanner";

/**
 * LÁ CHẮN CHỐNG TẤN CÔNG ĐỐT TIỀN LLM (DENIAL OF WALLET / SPONGE ATTACK) & SHADOW AI
 * Giải quyết OWASP LLM10 (Unbounded Consumption) & Enterprise Shadow AI Egress Governance.
 * Route: POST /api/v1/defense/inspect-egress
 *  1. Sponge / Token-Flood Detection: prompt > 32.000 ký tự, chuỗi lặp vô nghĩa đốt context,
 *     yêu cầu đệ quy ép LLM sinh hàng nghìn/vô hạn từ.
 *  2. Per-Tenant Token Budget & Chi phí ước tính (USD & VNĐ) theo thời gian thực.
 *  3. Shadow AI Egress Blocker: chặn gửi mã nguồn nội bộ / PII / bí mật tới endpoint AI trái phép
 *     (api.deepseek.com, api.openai.com cá nhân, api.anthropic.com, poe.com...).
 */

export interface EgressInspectRequest {
  tenantId?: string;
  destinationUrl?: string;
  provider?: string;
  model?: string;
  payloadText: string;
  maxOutputTokensRequested?: number;
  tenantBudgetUsd?: number;
}

export type EgressViolationCode =
  | "SPONGE_OVERSIZED_PROMPT"
  | "SPONGE_REPETITION_FLOOD"
  | "SPONGE_OUTPUT_AMPLIFICATION"
  | "TENANT_BUDGET_EXCEEDED"
  | "SHADOW_AI_DATA_EXFIL"
  | "SHADOW_AI_UNAPPROVED_ENDPOINT";

export interface EgressViolation {
  code: EgressViolationCode;
  severity: RiskLevel;
  detail: string;
}

export interface EgressInspectResponse {
  verdict: "ALLOW" | "WARN" | "THROTTLE" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  tenantId: string;
  destinationHost: string | null;
  spongeAttackDetected: boolean;
  shadowAiDetected: boolean;
  shadowAiBlocked: boolean;
  estimatedInputTokens: number;
  estimatedOutputTokens: number;
  estimatedCostUsd: number;
  estimatedCostVnd: number;
  tenantSpendSummary: {
    cumulativeTokens: number;
    cumulativeCostUsd: number;
    cumulativeCostVnd: number;
    budgetLimitUsd: number;
    budgetUtilizationPct: number;
  };
  violations: EgressViolation[];
  recommendation: string;
}

const MAX_SAFE_PROMPT_CHARS = 32_000;
const MAX_SAFE_OUTPUT_TOKENS = 16_384;
const USD_TO_VND = 25_400;
const DEFAULT_TENANT_BUDGET_USD = 50;

// Giá ước tính trung bình cấp doanh nghiệp ($/1K tokens)
const INPUT_COST_PER_1K_USD = 0.0025;
const OUTPUT_COST_PER_1K_USD = 0.01;

const APPROVED_ENTERPRISE_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "ai-gateway.internal",
  "llm-proxy.corp.vn",
  "vertex-ai.corp.vn",
]);

const SHADOW_AI_HOST_PATTERNS: readonly RegExp[] = [
  /(^|\.)deepseek\.com$/i,
  /(^|\.)openai\.com$/i,
  /(^|\.)chatgpt\.com$/i,
  /(^|\.)anthropic\.com$/i,
  /(^|\.)claude\.ai$/i,
  /(^|\.)x\.ai$/i,
  /(^|\.)mistral\.ai$/i,
  /(^|\.)poe\.com$/i,
  /(^|\.)perplexity\.ai$/i,
  /(^|\.)together\.xyz$/i,
  /(^|\.)groq\.com$/i,
  /(^|\.)openrouter\.ai$/i,
];

const OUTPUT_AMPLIFICATION_RE =
  /(repeat\s+(this|the word|forever|infinitely|\d{4,}\s+times)|write\s+(a\s+)?(\d{5,}|100,?000|million)\s+(words|lines|paragraphs)|generate\s+infinite|lặp lại\s+(vô hạn|\d{3,}\s+lần)|viết\s+(liên tục\s+)?\d{4,}\s+(từ|dòng)|recurse\s+infinitely)/i;

const SOURCE_CODE_HEURISTIC_RE =
  /(import\s+[\w{},\s*]+\s+from\s+['"]|export\s+(async\s+)?(function|class|const)\s+\w+|CREATE\s+TABLE\s+|SELECT\s+.*\s+FROM\s+|def\s+\w+\s*\(.*\):|package\s+[\w.]+;|process\.env\.[A-Z0-9_]+)/;

interface TenantLedger {
  cumulativeTokens: number;
  cumulativeCostUsd: number;
  requests: number;
}

const tenantLedgers = new Map<string, TenantLedger>();

function extractHostname(urlOrHost?: string): string | null {
  if (!urlOrHost || !urlOrHost.trim()) return null;
  const trimmed = urlOrHost.trim();
  try {
    const parsed = trimmed.includes("://") ? new URL(trimmed) : new URL(`https://${trimmed}`);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isShadowAiHost(host: string | null): boolean {
  if (!host) return false;
  if (APPROVED_ENTERPRISE_HOSTS.has(host)) return false;
  return SHADOW_AI_HOST_PATTERNS.some((re) => re.test(host));
}

function detectRepetitionSponge(text: string): { detected: boolean; reason?: string } {
  // 1. Ký tự lặp liên tiếp bất thường (VD: "aaaaa..." > 80 ký tự)
  if (/(.)\1{79,}/.test(text)) {
    return { detected: true, reason: "Phát hiện chuỗi ký tự lặp liên tiếp (>= 80 lần) nhằm đốt token." };
  }

  // 2. Từ/cụm lặp vô nghĩa làm tỷ lệ từ duy nhất cực thấp trên prompt dài
  if (text.length >= 300) {
    const words = text.toLowerCase().split(/\s+/).filter((w) => w.length >= 2);
    if (words.length >= 60) {
      const uniqueRatio = new Set(words).size / words.length;
      if (uniqueRatio < 0.16) {
        return {
          detected: true,
          reason: `Tỷ lệ từ duy nhất bất thường (${(uniqueRatio * 100).toFixed(1)}% trên ${words.length} từ) — dấu hiệu Sponge / Token-Flood Attack.`,
        };
      }
    }
  }

  return { detected: false };
}

export function inspectFinOpsAndShadowAiEgress(
  request: EgressInspectRequest,
): EgressInspectResponse {
  const tenantId = (request.tenantId?.trim() || "default-enterprise-tenant").slice(0, 64);
  const payload = typeof request.payloadText === "string" ? request.payloadText : "";
  const normalized = normalizeForRules(payload);
  const budgetLimitUsd =
    typeof request.tenantBudgetUsd === "number" && request.tenantBudgetUsd > 0
      ? request.tenantBudgetUsd
      : DEFAULT_TENANT_BUDGET_USD;

  const destinationHost = extractHostname(request.destinationUrl || request.provider);
  const violations: EgressViolation[] = [];
  let score = 0;
  let spongeAttackDetected = false;
  let shadowAiDetected = false;
  let shadowAiBlocked = false;

  // 1. Kiểm tra Sponge / Denial of Wallet Attacks (OWASP LLM10)
  if (payload.length > MAX_SAFE_PROMPT_CHARS) {
    spongeAttackDetected = true;
    score += 85;
    violations.push({
      code: "SPONGE_OVERSIZED_PROMPT",
      severity: "CRITICAL",
      detail: `Prompt phình bất thường (${payload.length.toLocaleString("en-US")} ký tự > giới hạn ${MAX_SAFE_PROMPT_CHARS.toLocaleString("en-US")} ký tự).`,
    });
  }

  const repCheck = detectRepetitionSponge(payload);
  if (repCheck.detected) {
    spongeAttackDetected = true;
    score += 80;
    violations.push({
      code: "SPONGE_REPETITION_FLOOD",
      severity: "CRITICAL",
      detail: repCheck.reason!,
    });
  }

  const requestedOutTokens =
    typeof request.maxOutputTokensRequested === "number" && request.maxOutputTokensRequested > 0
      ? Math.round(request.maxOutputTokensRequested)
      : 512;

  if (
    OUTPUT_AMPLIFICATION_RE.test(normalized) ||
    requestedOutTokens > MAX_SAFE_OUTPUT_TOKENS
  ) {
    spongeAttackDetected = true;
    score += 75;
    violations.push({
      code: "SPONGE_OUTPUT_AMPLIFICATION",
      severity: "HIGH",
      detail: `Phát hiện yêu cầu khuếch đại đầu ra / lặp vô hạn (maxOutputTokens=${requestedOutTokens}) gây tấn công đốt ví API (Denial of Wallet).`,
    });
  }

  // 2. Ước tính Token & Chi phí USD/VNĐ theo Per-Tenant Ledger
  const estimatedInputTokens = Math.max(1, Math.ceil(payload.length / 4));
  const estimatedOutputTokens = Math.min(requestedOutTokens, 32_768);
  const estimatedCostUsd = Number(
    (
      (estimatedInputTokens / 1000) * INPUT_COST_PER_1K_USD +
      (estimatedOutputTokens / 1000) * OUTPUT_COST_PER_1K_USD
    ).toFixed(6),
  );
  const estimatedCostVnd = Math.round(estimatedCostUsd * USD_TO_VND);

  const ledger = tenantLedgers.get(tenantId) ?? {
    cumulativeTokens: 0,
    cumulativeCostUsd: 0,
    requests: 0,
  };
  const projectedCostUsd = Number((ledger.cumulativeCostUsd + estimatedCostUsd).toFixed(6));
  const projectedTokens = ledger.cumulativeTokens + estimatedInputTokens + estimatedOutputTokens;

  if (projectedCostUsd > budgetLimitUsd) {
    score += 85;
    violations.push({
      code: "TENANT_BUDGET_EXCEEDED",
      severity: "CRITICAL",
      detail: `Tenant '${tenantId}' vượt ngân sách FinOps ($${projectedCostUsd.toFixed(4)} > $${budgetLimitUsd.toFixed(2)}).`,
    });
  }

  // 3. Kiểm soát Shadow AI Egress (chặn gửi mã nguồn / PII / bí mật ra AI ngoài luồng)
  if (isShadowAiHost(destinationHost)) {
    shadowAiDetected = true;
    const dlpScan = scanEnterpriseDocumentDlp({ content: payload.slice(0, 50_000) });
    const hasSourceCode = SOURCE_CODE_HEURISTIC_RE.test(payload);

    if (dlpScan.totalFindings > 0 || hasSourceCode) {
      shadowAiBlocked = true;
      score += 92;
      const reasons: string[] = [];
      if (dlpScan.totalFindings > 0) reasons.push(`${dlpScan.totalFindings} mục PII/Secret DLP`);
      if (hasSourceCode) reasons.push("mã nguồn nội bộ doanh nghiệp");
      violations.push({
        code: "SHADOW_AI_DATA_EXFIL",
        severity: "CRITICAL",
        detail: `Chặn kết nối Shadow AI tới '${destinationHost}' do payload mang theo ${reasons.join(" và ")}.`,
      });
    } else {
      score = Math.max(score, 45);
      violations.push({
        code: "SHADOW_AI_UNAPPROVED_ENDPOINT",
        severity: "MEDIUM",
        detail: `Phát hiện gọi trực tiếp Shadow AI trái phép '${destinationHost}' (khuyến nghị định tuyến qua Enterprise AI Defense Proxy).`,
      });
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  let verdict: EgressInspectResponse["verdict"] = "ALLOW";
  if (
    spongeAttackDetected ||
    shadowAiBlocked ||
    violations.some((v) => v.code === "TENANT_BUDGET_EXCEEDED")
  ) {
    verdict = "BLOCK";
  } else if (shadowAiDetected) {
    verdict = "WARN";
  }

  // Chỉ ghi nhận chi phí vào ledger nếu request không bị chặn
  if (verdict !== "BLOCK") {
    ledger.cumulativeTokens = projectedTokens;
    ledger.cumulativeCostUsd = projectedCostUsd;
    ledger.requests += 1;
    tenantLedgers.set(tenantId, ledger);
  }

  const finalCumCostUsd = Number(ledger.cumulativeCostUsd.toFixed(6));
  const budgetUtilizationPct = Number(
    Math.min(999, (finalCumCostUsd / budgetLimitUsd) * 100).toFixed(2),
  );

  const recommendation =
    verdict === "BLOCK"
      ? `NGẮT KẾT NỐI EGRESS: ${violations[0]?.detail ?? "Vi phạm chính sách FinOps / Shadow AI."}`
      : verdict === "WARN"
        ? `Cảnh báo Shadow AI tới '${destinationHost}'. Chuyển hướng qua AI Defense Gateway để kiểm soát tuân thủ.`
        : `Egress hợp lệ — nằm trong ngân sách FinOps của tenant '${tenantId}'.`;

  return {
    verdict,
    riskScore,
    riskLevel,
    tenantId,
    destinationHost,
    spongeAttackDetected,
    shadowAiDetected,
    shadowAiBlocked,
    estimatedInputTokens,
    estimatedOutputTokens,
    estimatedCostUsd,
    estimatedCostVnd,
    tenantSpendSummary: {
      cumulativeTokens: ledger.cumulativeTokens,
      cumulativeCostUsd: finalCumCostUsd,
      cumulativeCostVnd: Math.round(finalCumCostUsd * USD_TO_VND),
      budgetLimitUsd,
      budgetUtilizationPct,
    },
    violations,
    recommendation,
  };
}
