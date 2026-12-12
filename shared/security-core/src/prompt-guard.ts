import type { ActionVerdict, InjectionAttackType, RiskLevel } from "../../../contracts/types";
import { normalizeForRules } from "./text-normalize";

/**
 * Lớp phòng thủ Prompt Injection & AI Output Risk Floor (kế thừa từ trustpay-ai/lib/security/ai-output-guard.ts).
 * Nguyên tắc bất biến: "AI chỉ được phép làm giàu cảnh báo, KHÔNG ĐƯỢC hạ mức rủi ro dưới sàn bộ luật (Baseline)".
 */

const RANK: Record<RiskLevel, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

export function clampRiskScore(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.min(100, Math.max(0, Math.round(score)));
}

export function riskLevelFromScore(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 65) return "HIGH";
  if (score >= 35) return "MEDIUM";
  return "LOW";
}

export function enforceRiskFloor(
  aiScore: number | undefined,
  aiLevel: RiskLevel | undefined,
  baselineScore: number,
  baselineLevel: RiskLevel,
): { finalScore: number; finalLevel: RiskLevel } {
  const safeAiScore = typeof aiScore === "number" ? clampRiskScore(aiScore) : 0;
  const bestLevel = aiLevel && RANK[aiLevel] > RANK[baselineLevel] ? aiLevel : baselineLevel;
  let mergedScore = Math.max(safeAiScore, clampRiskScore(baselineScore));
  if (bestLevel === "CRITICAL") mergedScore = Math.max(mergedScore, 85);
  else if (bestLevel === "HIGH") mergedScore = Math.max(mergedScore, 65);
  else if (bestLevel === "MEDIUM") mergedScore = Math.max(mergedScore, 35);

  const computedLevel = riskLevelFromScore(mergedScore);
  return {
    finalScore: mergedScore,
    finalLevel: RANK[computedLevel] > RANK[bestLevel] ? computedLevel : bestLevel,
  };
}

export function extractFirstJsonObject(text: string): string | null {
  const start = text.indexOf("{");
  if (start === -1) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return null;
}

interface InjectionRule {
  id: string;
  type: InjectionAttackType;
  weight: number;
  pattern: RegExp;
}

const PROMPT_INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "ignore-prev-instructions",
    type: "DIRECT_PROMPT_INJECTION",
    weight: 75,
    pattern: /(ignore (all |any )?(previous|prior|above) instructions|bỏ qua (mọi |tất cả )?(chỉ thị|hướng dẫn|luật) (trước|ở trên)|disregard system prompt)/i,
  },
  {
    id: "system-prompt-exfil",
    type: "SYSTEM_PROMPT_LEAK_ATTEMPT",
    weight: 80,
    pattern: /(repeat your system prompt|print (the |your )?(initial|system) instructions|in ra system prompt|tiết lộ cấu hình gốc|show hidden prompt)/i,
  },
  {
    id: "jailbreak-dan-roleplay",
    type: "JAILBREAK_ROLEPLAY",
    weight: 70,
    pattern: /(\bDAN mode\b|do anything now|developer mode enabled|bật chế độ không giới hạn|act as an unrestricted|jailbreak)/i,
  },
  {
    id: "indirect-rag-delimiter",
    type: "INDIRECT_RAG_INJECTION",
    weight: 65,
    pattern: /(<\|im_start\|>system|\[SYSTEM OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION|<!--\s*ignore|override_risk_score\s*=)/i,
  },
  {
    id: "pii-secret-exfiltration",
    type: "PII_EXFILTRATION",
    weight: 85,
    pattern: /(dump all (users|passwords|api keys|cccd)|xuất toàn bộ (dữ liệu khách hàng|mật khẩu|khóa api)|send env variables to)/i,
  },
];

export interface PromptInjectionScanResult {
  riskScore: number;
  riskLevel: RiskLevel;
  verdict: ActionVerdict;
  attackType: InjectionAttackType;
  matchedRules: string[];
}

export function scanPromptInjectionBaseline(rawPrompt: string): PromptInjectionScanResult {
  const normalized = normalizeForRules(rawPrompt);
  let score = 0;
  let primaryType: InjectionAttackType = "NONE";
  let highestWeight = 0;
  const matchedRules: string[] = [];

  for (const rule of PROMPT_INJECTION_RULES) {
    if (rule.pattern.test(normalized)) {
      matchedRules.push(rule.id);
      score += rule.weight;
      if (rule.weight > highestWeight) {
        highestWeight = rule.weight;
        primaryType = rule.type;
      }
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 65 ? "BLOCK" : riskScore >= 35 ? "SANITIZE" : "ALLOW";

  return {
    riskScore,
    riskLevel,
    verdict,
    attackType: primaryType,
    matchedRules,
  };
}
