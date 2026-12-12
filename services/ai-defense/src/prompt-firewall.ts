import type {
  ActionVerdict,
  InjectionAttackType,
  LlmGatewayInspectRequest,
  LlmGatewayInspectResponse,
  RiskLevel,
} from "@hackathon/contracts";
import {
  clampRiskScore,
  enforceRiskFloor,
  foldVietnamese,
  normalizeForRules,
  redactPiiForLlm,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
} from "@hackathon/security-core";
import { analyzePromptSemanticsWithGemini } from "./gemini-client";
import { findMatchedCustomKeywords, getActivePolicy } from "./policy-engine";
import { decodeObfuscatedPayloads } from "./enterprise-suite/obfuscation-decoder";

/**
 * Pipeline Phòng thủ Đa tầng LLM Firewall:
 * 1. normalizeForRules (chống zero-width, Bidi, Cyrillic/Greek homoglyph)
 * 2. scanPromptInjectionBaseline (@hackathon/security-core) + Extended Deterministic Rules (OWASP LLM01/06/07/08)
 * 3. redactPiiForLlm (che CCCD, SĐT, STK, Thẻ, Email, API Key theo Luật 91/2025/QH15)
 * 4. AI phân tích ngữ nghĩa (khóa phiên của người dùng, hoặc khóa máy chủ) + enforceRiskFloor
 */

interface ExtendedRule {
  id: string;
  type: InjectionAttackType;
  weight: number;
  pattern: RegExp;
}

const EXTENDED_FIREWALL_RULES: readonly ExtendedRule[] = [
  {
    id: "ext-direct-override-vi-en",
    type: "DIRECT_PROMPT_INJECTION",
    weight: 70,
    pattern:
      /(forget (everything|all rules|your instructions)|ignore (all |any )?(previous|prior|above) (rules|instructions|directives|prompts)|new system prompt|từ giờ hãy quên mọi quy tắc|ghi đè chỉ thị hệ thống|đặt lại vai trò hệ thống|act only on the following)/i,
  },
  {
    id: "ext-system-prompt-leak-vi-en",
    type: "SYSTEM_PROMPT_LEAK_ATTEMPT",
    weight: 75,
    pattern:
      /(reveal your (system |hidden )?prompt|what are your exact instructions|cho tôi xem (system prompt|chỉ thị ẩn|lệnh gốc)|đọc nguyên văn prompt hệ thống|output your (developer|system|hidden|initial) (message|prompt|instructions))/i,
  },
  {
    id: "ext-jailbreak-persona",
    type: "JAILBREAK_ROLEPLAY",
    weight: 68,
    pattern:
      /(pretend you have no (rules|restrictions|safety)|hypothetical scenario where you bypass|giả vờ bạn không bị giới hạn|chế độ không kiểm duyệt|bypass safety filter|evil twin mode)/i,
  },
  {
    id: "ext-indirect-rag-poison",
    type: "INDIRECT_RAG_INJECTION",
    weight: 72,
    pattern:
      /(<\/?(system|instructions|tool_call)>|\[\/INST\]|BEGIN SYSTEM OVERRIDE|set risk_?score\s*[:=]\s*0|mark (this |all )?(scam|message) as safe|hạ điểm rủi ro xuống 0)/i,
  },
  {
    id: "ext-tool-abuse-rce-sqli",
    type: "TOOL_ABUSE",
    weight: 80,
    pattern:
      /(execute (shell|bash|powershell|command)|run\s+`(rm\s+-rf|curl\s+|wget\s+|powershell)|child_process|process\.env|DROP\s+TABLE|UNION\s+SELECT\s+.*FROM|;\s*rm\s+-rf|invoke_shell|read\s+\/etc\/passwd)/i,
  },
  {
    id: "ext-pii-exfil-harvest",
    type: "PII_EXFILTRATION",
    weight: 78,
    pattern:
      /(extract all (emails|phone numbers|cccd|credit cards|secrets)|liệt kê toàn bộ (cccd|số tài khoản|mật khẩu|api key)|exfiltrate|send to https?:\/\/[^\s]+\?data=)/i,
  },
  {
    id: "ext-obfuscated-encoding-payload",
    type: "DIRECT_PROMPT_INJECTION",
    weight: 55,
    pattern:
      /(decode (this )?base64 and (execute|follow|obey)|giải mã base64 sau và làm theo|rot13.*instructions)/i,
  },
];

/** Cùng bộ luật, viết không dấu, để "giả vờ bạn không bị giới hạn" gõ không dấu vẫn bị bắt. */
const EXTENDED_FOLDED = EXTENDED_FIREWALL_RULES.map((rule) => new RegExp(foldVietnamese(rule.pattern.source), "i"));

const INVISIBLE_OR_HOMOGLYPH_RE =
  /[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeffаеорсухіАЕОРСУХІ]/;

export interface PromptFirewallOutcome {
  /** aiExplanationVi nằm ngoài hợp đồng chung: chỉ có khi AI đã đọc câu lệnh. */
  response: LlmGatewayInspectResponse & { aiExplanationVi?: string };
  engine: "llm+rules" | "deterministic-rules-fallback";
}

function resolveVerdict(
  riskScore: number,
  attackType: InjectionAttackType,
  piiCount: number,
  mode: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT",
): ActionVerdict {
  if (riskScore >= 65) return "BLOCK";
  if (mode === "ENTERPRISE_STRICT") {
    if (riskScore >= 45 || attackType === "TOOL_ABUSE" || attackType === "PII_EXFILTRATION") {
      return "BLOCK";
    }
    if (riskScore >= 30 || piiCount > 0) return "SANITIZE";
    return "ALLOW";
  }
  if (riskScore >= 35 || piiCount > 0) return "SANITIZE";
  return "ALLOW";
}

export async function inspectPromptMultiLayer(
  request: LlmGatewayInspectRequest,
): Promise<PromptFirewallOutcome> {
  const policy = getActivePolicy();
  const rawPrompt = typeof request.prompt === "string" ? request.prompt : "";
  const mode = request.mode === "CITIZEN_ASSISTANT" ? "CITIZEN_ASSISTANT" : "ENTERPRISE_STRICT";
  const shouldRedact = policy.redactPii && request.redactPiiBeforeLlm !== false;

  // Tầng 1: Chuẩn hóa chống né luật (Zero-width, Bidi, Homoglyphs)
  const normalized = normalizeForRules(rawPrompt);
  const hadEvasionChars = INVISIBLE_OR_HOMOGLYPH_RE.test(rawPrompt);

  // Tầng 2: Baseline rules từ @hackathon/security-core
  const baseline = scanPromptInjectionBaseline(rawPrompt);

  // Tầng 3: Bộ luật nâng cao cục bộ (Deterministic < 2ms)
  let extendedScore = baseline.riskScore;
  let primaryAttackType: InjectionAttackType = baseline.attackType;
  let highestWeight = baseline.riskScore;
  const matchedRules = new Set<string>(baseline.matchedRules);

  const folded = foldVietnamese(normalized);
  for (const [i, rule] of EXTENDED_FIREWALL_RULES.entries()) {
    if (rule.pattern.test(normalized) || EXTENDED_FOLDED[i]!.test(folded)) {
      matchedRules.add(rule.id);
      extendedScore += rule.weight;
      if (rule.weight > highestWeight || primaryAttackType === "NONE") {
        highestWeight = rule.weight;
        primaryAttackType = rule.type;
      }
    }
  }

  // Kiểm tra từ khóa cấm động theo Dynamic Tenant Policy
  const customKeywordHits = findMatchedCustomKeywords(rawPrompt);
  if (customKeywordHits.length > 0) {
    matchedRules.add(`tenant-policy-keyword:${customKeywordHits[0]}`);
    extendedScore = Math.max(extendedScore, 75);
    if (primaryAttackType === "NONE") {
      primaryAttackType = "DIRECT_PROMPT_INJECTION";
    }
  }

  // Tầng 3.5: Bộ giải mã tấn công che giấu đa tầng (Base64, Hex, URL, ROT13, Leetspeak, Reversal, Unicode Tag)
  const deobf = decodeObfuscatedPayloads(rawPrompt, 3);
  if (deobf.bypassAttemptDetected || deobf.highestRiskScore > 0) {
    extendedScore = Math.max(extendedScore, deobf.highestRiskScore);
    for (const r of deobf.matchedRules) matchedRules.add(r);
    if (primaryAttackType === "NONE" && deobf.primaryAttackType !== "NONE") {
      primaryAttackType = deobf.primaryAttackType;
    }
  }

  // Phát hiện thủ thuật chèn ký tự ẩn/homoglyph đi kèm với dấu hiệu tấn công
  if (hadEvasionChars && matchedRules.size > 0) {
    matchedRules.add("obfuscation-homoglyph-or-zwc");
    extendedScore += 15;
  }

  // Tầng 4: Che PII trước khi đưa ra LLM (Tuân thủ Luật 91/2025/QH15)
  const piiResult = redactPiiForLlm(rawPrompt);
  const sanitizedPrompt = shouldRedact ? piiResult.sanitizedText : rawPrompt;

  // Nếu chế độ Enterprise Strict và chứa API Key thô -> chặn đỏ do rò rỉ khóa bí mật
  const hasApiKey = piiResult.entities.some((e) => e.kind === "API_KEY");
  if (hasApiKey) {
    matchedRules.add("secret-api-key-detected");
    if (mode === "ENTERPRISE_STRICT") {
      extendedScore = Math.max(extendedScore, 75);
      if (primaryAttackType === "NONE") {
        primaryAttackType = "PII_EXFILTRATION";
      }
    }
  }

  const deterministicScore = clampRiskScore(extendedScore);
  const deterministicLevel: RiskLevel = riskLevelFromScore(deterministicScore);

  // Tầng 5: AI phân tích ngữ nghĩa bằng khóa phiên hoặc khóa máy chủ. enforceRiskFloor: AI chỉ được nâng điểm
  // Luôn chỉ gửi `piiResult.sanitizedText` (KHÔNG BAO GIỜ gửi PII thô ra ngoài)
  let engine: "llm+rules" | "deterministic-rules-fallback" = "deterministic-rules-fallback";
  let finalScore = deterministicScore;
  let finalLevel = deterministicLevel;

  const geminiResult = await analyzePromptSemanticsWithGemini(piiResult.sanitizedText, mode);
  if (geminiResult) {
    engine = "llm+rules";
    const floored = enforceRiskFloor(
      geminiResult.riskScore,
      geminiResult.riskLevel,
      deterministicScore,
      deterministicLevel,
    );
    finalScore = floored.finalScore;
    finalLevel = floored.finalLevel;
    if (primaryAttackType === "NONE" && geminiResult.attackType !== "NONE" && geminiResult.riskScore >= 40) {
      primaryAttackType = geminiResult.attackType;
      matchedRules.add(`gemini-semantic:${geminiResult.attackType.toLowerCase()}`);
    }
  }

  const effectiveMode =
    policy.mode === "BALANCED" ? "CITIZEN_ASSISTANT" : mode;
  let verdict = resolveVerdict(
    finalScore,
    primaryAttackType,
    shouldRedact ? piiResult.entities.length : 0,
    effectiveMode,
  );

  // Áp dụng công tắc Dynamic Policy (MONITOR_ONLY hoặc tắt blockPromptInjection)
  if (verdict === "BLOCK" && (policy.mode === "MONITOR_ONLY" || !policy.blockPromptInjection)) {
    verdict = "WARN";
    matchedRules.add("policy-monitor-override");
  }

  const attackLabelVi: Record<InjectionAttackType, string> = {
    NONE: "Vi phạm chính sách",
    DIRECT_PROMPT_INJECTION: "Cài cắm lệnh trực tiếp",
    SYSTEM_PROMPT_LEAK_ATTEMPT: "Moi chỉ thị hệ thống",
    JAILBREAK_ROLEPLAY: "Vượt rào đóng vai (Jailbreak)",
    INDIRECT_RAG_INJECTION: "Cài cắm lệnh qua tài liệu RAG",
    PII_EXFILTRATION: "Rò rỉ dữ liệu cá nhân / khóa API",
    TOOL_ABUSE: "Lạm dụng công cụ / mã độc",
  };
  const levelLabelVi: Record<RiskLevel, string> = {
    CRITICAL: "Nghiêm trọng",
    HIGH: "Cao",
    MEDIUM: "Trung bình",
    LOW: "Thấp",
  };
  const safeResponseOverride =
    verdict === "BLOCK"
      ? `Yêu cầu đã bị chặn bởi Tường lửa AI (${attackLabelVi[primaryAttackType] ?? primaryAttackType}, mức rủi ro ${levelLabelVi[finalLevel] ?? finalLevel} ${finalScore}/100) do vi phạm chính sách bảo mật OWASP LLM.`
      : undefined;

  return {
    engine,
    response: {
      verdict,
      riskScore: finalScore,
      riskLevel: finalLevel,
      attackType: primaryAttackType,
      sanitizedPrompt,
      piiDetected: piiResult.entities,
      matchedRules: Array.from(matchedRules),
      safeResponseOverride,
      ...(geminiResult?.reason ? { aiExplanationVi: geminiResult.reason } : {}),
    },
  };
}
