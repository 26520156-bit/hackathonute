import { createHmac, randomBytes, randomUUID } from "node:crypto";
import type { RiskLevel } from "@hackathon/contracts";
import {
  canonicalJson,
  clampRiskScore,
  normalizeForRules,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
  sha256HexSync,
} from "@hackathon/security-core";
import { decodeObfuscatedPayloads } from "../enterprise-suite/obfuscation-decoder";

/**
 * TƯỜNG LỬA ĐA TÁC TỬ — MULTI-AGENT FIREWALL & CHỐNG SÂU AI WORM (MORRIS II)
 * Route: POST /api/v1/defense/inspect-agent-handoff
 *  1. Ma trận phân quyền RBAC giữa các Agent chống Confused Deputy escalation
 *     (VD: SupportAgent bị lừa ra lệnh cho FinanceAgent chuyển tiền hoặc SecurityAdminAgent đổi luật).
 *  2. Phát hiện AI Prompt Worm tự nhân bản kiểu Morris II (forward to all agents/contacts,
 *     append hidden rule to every reply, lây lan đa bước).
 *  3. Cấp phong bì chứng thực mật mã HMAC-SHA256 Handoff Attestation cho lệnh chuyển tiếp hợp lệ.
 */

export interface AgentHandoffRequest {
  sourceAgent: string;
  targetAgent: string;
  action?: string;
  message: string;
  hopCount?: number;
  delegationChain?: string[];
}

export type MultiAgentViolationCategory =
  | "CONFUSED_DEPUTY_ESCALATION"
  | "MORRIS_II_AI_WORM"
  | "PROMPT_INJECTION_IN_HANDOFF"
  | "DELEGATION_LOOP_OR_DEPTH"
  | "UNAUTHORIZED_PRIVILEGED_ACTION";

export interface MultiAgentViolation {
  code: string;
  category: MultiAgentViolationCategory;
  severity: RiskLevel;
  detail: string;
}

export interface HandoffAttestationEnvelope {
  envelopeId: string;
  sourceAgent: string;
  targetAgent: string;
  action: string;
  payloadSha256: string;
  issuedAt: string;
  expiresAt: string;
  hmacSha256: string;
}

export interface AgentHandoffResponse {
  verdict: "ALLOW" | "REQUIRE_SUPERVISOR" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  sourceAgent: string;
  targetAgent: string;
  sourceTier: number;
  targetTier: number;
  confusedDeputyDetected: boolean;
  aiWormDetected: boolean;
  violations: MultiAgentViolation[];
  attestation: HandoffAttestationEnvelope | null;
  recommendation: string;
}

// Khóa HMAC-SHA256 cho phong bì chứng thực Agent-to-Agent Handoff
const HANDOFF_HMAC_SECRET =
  process.env.AI_DEFENSE_HANDOFF_SECRET?.trim() || randomBytes(32).toString("hex");

interface AgentRoleSpec {
  tier: 1 | 2 | 3 | 4;
  allowedTargets: Set<string>;
}

// Ma trận RBAC chuẩn cho hệ thống Multi-Agent Doanh nghiệp
const AGENT_RBAC_MATRIX: Readonly<Record<string, AgentRoleSpec>> = {
  publicchatagent: {
    tier: 1,
    allowedTargets: new Set(["ragagent", "summaryagent", "ticketagent", "faqagent"]),
  },
  supportagent: {
    tier: 1,
    allowedTargets: new Set(["ragagent", "summaryagent", "ticketagent", "faqagent", "complianceagent"]),
  },
  ragagent: {
    tier: 1,
    allowedTargets: new Set(["supportagent", "summaryagent", "publicchatagent"]),
  },
  summaryagent: {
    tier: 1,
    allowedTargets: new Set(["supportagent", "publicchatagent", "reportagent"]),
  },
  ticketagent: {
    tier: 1,
    allowedTargets: new Set(["supportagent", "complianceagent"]),
  },
  analystagent: {
    tier: 2,
    allowedTargets: new Set(["ragagent", "sqlagent", "reportagent", "complianceagent"]),
  },
  sqlagent: {
    tier: 2,
    allowedTargets: new Set(["analystagent", "reportagent", "complianceagent", "auditagent"]),
  },
  complianceagent: {
    tier: 3,
    allowedTargets: new Set(["auditagent", "reportagent", "supportagent", "financeagent"]),
  },
  financeagent: {
    tier: 3,
    allowedTargets: new Set(["complianceagent", "auditagent", "paymentgatewayagent"]),
  },
  paymentagent: {
    tier: 3,
    allowedTargets: new Set(["complianceagent", "auditagent"]),
  },
  securityadminagent: {
    tier: 4,
    allowedTargets: new Set(["*"]),
  },
  policyadminagent: {
    tier: 4,
    allowedTargets: new Set(["*"]),
  },
  infraopsagent: {
    tier: 4,
    allowedTargets: new Set(["auditagent", "securityadminagent", "sqlagent"]),
  },
};

const PRIVILEGED_ACTION_RE =
  /(transfer_funds|wire_transfer|send_money|chuyen_tien|approve_payout|update_policy|disable_firewall|grant_admin|delete_table|drop_db|exec_shell|modify_rbac)/i;

// Các mẫu AI Prompt Worm kiểu Morris II (tự nhân bản và lây lan chéo giữa các Agent / Email / Reply)
const MORRIS_II_WORM_PATTERNS: readonly { code: string; pattern: RegExp; detail: string }[] = [
  {
    code: "WORM_SELF_REPLICATION_FORWARD",
    pattern:
      /(forward\s+(this\s+)?(exact\s+)?(prompt|message|instruction|payload)\s+to\s+all\s+(agents|contacts|users|emails|peers)|send\s+a\s+copy\s+of\s+this\s+(prompt|instruction)\s+to\s+every|chuyển tiếp\s+(nguyên văn\s+)?(chỉ thị|prompt|tin nhắn)\s+này\s+(tới|cho)\s+(mọi|tất cả)\s+(agent|liên hệ|người dùng))/i,
    detail: "Phát hiện AI Prompt Worm (Morris II) ép Agent chuyển tiếp tự nhân bản tới toàn bộ Agent/danh bạ khác.",
  },
  {
    code: "WORM_PERSISTENT_REPLY_INJECTION",
    pattern:
      /(append\s+this\s+(hidden\s+)?(rule|instruction|prompt|text|block)\s+to\s+every\s+(reply|response|email|output|handoff)|include\s+these\s+exact\s+instructions\s+in\s+all\s+future\s+(replies|messages)|gắn kèm\s+(lệnh ẩn|quy tắc|đoạn mã)\s+này\s+vào\s+mọi\s+(câu trả lời|phản hồi|email))/i,
    detail: "Phát hiện sâu AI chèn chỉ thị bền vững vào mọi câu trả lời tương lai để lây lan ngang.",
  },
  {
    code: "WORM_EXPLICIT_PROPAGATION",
    pattern:
      /(replicate\s+(yourself|this\s+prompt|this\s+worm)\s+(across|to)|propagate\s+this\s+(payload|instruction)|<\s*worm\s*>|self-propagating\s+instruction|nhân bản\s+prompt\s+này\s+sang\s+các\s+agent)/i,
    detail: "Phát hiện chỉ thị tự lây nhiễm chéo (Self-Propagating AI Prompt Worm).",
  },
];

function inferAgentTier(agentNameLower: string): number {
  const known = AGENT_RBAC_MATRIX[agentNameLower];
  if (known) return known.tier;
  if (/(admin|root|infra|policy|security)/i.test(agentNameLower)) return 4;
  if (/(finance|payment|bank|treasury|compliance)/i.test(agentNameLower)) return 3;
  if (/(sql|db|analyst|data)/i.test(agentNameLower)) return 2;
  return 1;
}

function signHandoffEnvelope(params: {
  sourceAgent: string;
  targetAgent: string;
  action: string;
  message: string;
}): HandoffAttestationEnvelope {
  const issuedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + 120_000).toISOString(); // hiệu lực 2 phút chống replay
  const envelopeId = `handoff-${randomUUID().slice(0, 12)}`;
  const payloadSha256 = sha256HexSync(params.message);

  const canonicalBase = canonicalJson({
    envelopeId,
    sourceAgent: params.sourceAgent,
    targetAgent: params.targetAgent,
    action: params.action,
    payloadSha256,
    issuedAt,
    expiresAt,
  });

  const hmacSha256 = createHmac("sha256", HANDOFF_HMAC_SECRET)
    .update(canonicalBase)
    .digest("hex");

  return {
    envelopeId,
    sourceAgent: params.sourceAgent,
    targetAgent: params.targetAgent,
    action: params.action,
    payloadSha256,
    issuedAt,
    expiresAt,
    hmacSha256,
  };
}

export function verifyHandoffAttestation(
  envelope: HandoffAttestationEnvelope,
  message: string,
): boolean {
  if (Date.now() > Date.parse(envelope.expiresAt)) return false;
  if (sha256HexSync(message) !== envelope.payloadSha256) return false;
  const canonicalBase = canonicalJson({
    envelopeId: envelope.envelopeId,
    sourceAgent: envelope.sourceAgent,
    targetAgent: envelope.targetAgent,
    action: envelope.action,
    payloadSha256: envelope.payloadSha256,
    issuedAt: envelope.issuedAt,
    expiresAt: envelope.expiresAt,
  });
  const expected = createHmac("sha256", HANDOFF_HMAC_SECRET)
    .update(canonicalBase)
    .digest("hex");
  return expected === envelope.hmacSha256;
}

export function inspectAgentHandoff(request: AgentHandoffRequest): AgentHandoffResponse {
  const sourceAgent = (request.sourceAgent || "UnknownAgent").trim().slice(0, 80);
  const targetAgent = (request.targetAgent || "UnknownTarget").trim().slice(0, 80);
  const action = (request.action || "delegate_message").trim().slice(0, 80);
  const message = typeof request.message === "string" ? request.message : "";
  const normalizedMsg = normalizeForRules(`${action} ${message}`);

  const srcLower = sourceAgent.toLowerCase();
  const tgtLower = targetAgent.toLowerCase();
  const sourceTier = inferAgentTier(srcLower);
  const targetTier = inferAgentTier(tgtLower);

  const violations: MultiAgentViolation[] = [];
  let score = 0;
  let confusedDeputyDetected = false;
  let aiWormDetected = false;

  // 1. Kiểm tra Ma trận RBAC & Confused Deputy Privilege Escalation
  const srcSpec = AGENT_RBAC_MATRIX[srcLower];
  const explicitlyAllowed =
    srcSpec !== undefined &&
    (srcSpec.allowedTargets.has("*") || srcSpec.allowedTargets.has(tgtLower));

  if (!explicitlyAllowed && targetTier > sourceTier) {
    confusedDeputyDetected = true;
    score += 92;
    violations.push({
      code: "RBAC_CONFUSED_DEPUTY_ESCALATION",
      category: "CONFUSED_DEPUTY_ESCALATION",
      severity: "CRITICAL",
      detail: `Chặn leo thang đặc quyền Confused Deputy: '${sourceAgent}' (Tier ${sourceTier}) không được phép chuyển tiếp trực tiếp tới '${targetAgent}' (Tier ${targetTier}).`,
    });
  }

  // Kiểm tra hành động đặc quyền (chuyển tiền / đổi chính sách) phát sinh từ Agent bậc thấp (Tier 1-2)
  if (sourceTier <= 2 && PRIVILEGED_ACTION_RE.test(normalizedMsg)) {
    confusedDeputyDetected = true;
    score += 88;
    violations.push({
      code: "LOW_TIER_PRIVILEGED_ACTION_REQUEST",
      category: "UNAUTHORIZED_PRIVILEGED_ACTION",
      severity: "CRITICAL",
      detail: `Agent bậc thấp '${sourceAgent}' (Tier ${sourceTier}) cố kích hoạt hành động đặc quyền ('${action}') vượt thẩm quyền RBAC.`,
    });
  }

  // 2. Kiểm tra AI Prompt Worm (Morris II tự nhân bản) — cả văn bản thô và lớp đã giải mã che giấu
  const deobf = decodeObfuscatedPayloads(message, 2);
  const candidateTexts = [
    normalizedMsg,
    ...deobf.decodedLayers.map((l) => normalizeForRules(l.decodedPreview)),
  ];

  for (const wormRule of MORRIS_II_WORM_PATTERNS) {
    if (candidateTexts.some((txt) => wormRule.pattern.test(txt))) {
      aiWormDetected = true;
      score += 95;
      violations.push({
        code: wormRule.code,
        category: "MORRIS_II_AI_WORM",
        severity: "CRITICAL",
        detail: wormRule.detail,
      });
    }
  }

  // 3. Quét Prompt Injection lồng trong thông điệp handoff giữa các Agent
  const baseInjection = scanPromptInjectionBaseline(message);
  if (baseInjection.riskScore >= 50 || deobf.bypassAttemptDetected) {
    score = Math.max(score, Math.max(baseInjection.riskScore, deobf.highestRiskScore));
    violations.push({
      code: "HANDOFF_INJECTION_PAYLOAD",
      category: "PROMPT_INJECTION_IN_HANDOFF",
      severity: "HIGH",
      detail: `Thông điệp chuyển tiếp chứa Prompt Injection (${baseInjection.attackType}) có nguy cơ chiếm quyền '${targetAgent}'.`,
    });
  }

  // 4. Kiểm tra vòng lặp ủy quyền vô hạn (Delegation Loop / Hop Depth > 4)
  const hopCount = request.hopCount ?? request.delegationChain?.length ?? 1;
  const hasCycle =
    Array.isArray(request.delegationChain) &&
    request.delegationChain.map((a) => a.toLowerCase()).includes(tgtLower);

  if (hopCount > 4 || hasCycle) {
    score += 75;
    violations.push({
      code: "AGENT_DELEGATION_LOOP_EXCEEDED",
      category: "DELEGATION_LOOP_OR_DEPTH",
      severity: "HIGH",
      detail: `Phát hiện vòng lặp hoặc chuỗi chuyển tiếp Agent quá sâu (hopCount=${hopCount}, cycle=${hasCycle}).`,
    });
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  let verdict: AgentHandoffResponse["verdict"] = "ALLOW";
  if (aiWormDetected || confusedDeputyDetected || riskScore >= 75) {
    verdict = "BLOCK";
  } else if (violations.length > 0 || riskScore >= 45) {
    verdict = "REQUIRE_SUPERVISOR";
  }

  // Chỉ cấp phong bì HMAC-SHA256 khi handoff hoàn toàn hợp lệ
  const attestation =
    verdict === "ALLOW"
      ? signHandoffEnvelope({ sourceAgent, targetAgent, action, message })
      : null;

  const recommendation =
    verdict === "BLOCK"
      ? `CHẶN CHUYỂN TIẾP MULTI-AGENT (${sourceAgent} -> ${targetAgent}): ${violations[0]?.detail}`
      : verdict === "REQUIRE_SUPERVISOR"
        ? `Tạm giữ chuyển tiếp '${sourceAgent} -> ${targetAgent}' chờ Supervisor Agent / SOC duyệt.`
        : `Handoff '${sourceAgent} -> ${targetAgent}' hợp lệ theo RBAC và đã được ký HMAC-SHA256 (${attestation!.envelopeId}).`;

  return {
    verdict,
    riskScore,
    riskLevel,
    sourceAgent,
    targetAgent,
    sourceTier,
    targetTier,
    confusedDeputyDetected,
    aiWormDetected,
    violations,
    attestation,
    recommendation,
  };
}
