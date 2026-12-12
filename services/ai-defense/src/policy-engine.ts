import { normalizeForRules } from "@hackathon/security-core";

/**
 * Dynamic Tenant Policy Engine (GET / PUT /api/v1/defense/policies)
 * Cho phép doanh nghiệp bật/tắt luật bảo mật trực tiếp từ Dashboard SOC
 * không cần restart server, đồng bộ tức thì vào Prompt Firewall, OpenAI Proxy,
 * Multi-Turn Crescendo Guard và AI Agent Tool-Call Guard.
 */

export type PolicyMode = "ENTERPRISE_STRICT" | "BALANCED" | "MONITOR_ONLY";

export interface TenantDefensePolicy {
  mode: PolicyMode;
  blockPromptInjection: boolean;
  redactPii: boolean;
  crescendoBlockThreshold: number; // 30 - 100
  customBlockedKeywords: string[];
  requireHumanApprovalOverVnd: number;
  version: number;
  updatedAt: string;
}

export type TenantPolicyPatch = Partial<
  Omit<TenantDefensePolicy, "version" | "updatedAt">
>;

const VALID_MODES = new Set<PolicyMode>(["ENTERPRISE_STRICT", "BALANCED", "MONITOR_ONLY"]);

const DEFAULT_POLICY: Omit<TenantDefensePolicy, "version" | "updatedAt"> = {
  mode: "ENTERPRISE_STRICT",
  blockPromptInjection: true,
  redactPii: true,
  crescendoBlockThreshold: 70,
  customBlockedKeywords: [],
  requireHumanApprovalOverVnd: 10_000_000, // Khớp ngưỡng xác thực sinh trắc học QĐ 2345/QĐ-NHNN
};

let activePolicy: TenantDefensePolicy = {
  ...DEFAULT_POLICY,
  customBlockedKeywords: [...DEFAULT_POLICY.customBlockedKeywords],
  version: 1,
  updatedAt: new Date().toISOString(),
};

export function getActivePolicy(): TenantDefensePolicy {
  return {
    ...activePolicy,
    customBlockedKeywords: [...activePolicy.customBlockedKeywords],
  };
}

export function updateActivePolicy(patch: TenantPolicyPatch): TenantDefensePolicy {
  const next: TenantDefensePolicy = {
    ...activePolicy,
    customBlockedKeywords: [...activePolicy.customBlockedKeywords],
  };

  if (patch.mode && VALID_MODES.has(patch.mode)) {
    next.mode = patch.mode;
  }
  if (typeof patch.blockPromptInjection === "boolean") {
    next.blockPromptInjection = patch.blockPromptInjection;
  }
  if (typeof patch.redactPii === "boolean") {
    next.redactPii = patch.redactPii;
  }
  if (
    typeof patch.crescendoBlockThreshold === "number" &&
    Number.isFinite(patch.crescendoBlockThreshold)
  ) {
    next.crescendoBlockThreshold = Math.min(100, Math.max(30, Math.round(patch.crescendoBlockThreshold)));
  }
  if (Array.isArray(patch.customBlockedKeywords)) {
    const cleaned = patch.customBlockedKeywords
      .filter((kw): kw is string => typeof kw === "string")
      .map((kw) => kw.trim())
      .filter((kw) => kw.length >= 2 && kw.length <= 120)
      .slice(0, 50);
    next.customBlockedKeywords = Array.from(new Set(cleaned));
  }
  if (
    typeof patch.requireHumanApprovalOverVnd === "number" &&
    Number.isFinite(patch.requireHumanApprovalOverVnd) &&
    patch.requireHumanApprovalOverVnd >= 0
  ) {
    next.requireHumanApprovalOverVnd = Math.round(patch.requireHumanApprovalOverVnd);
  }

  next.version = activePolicy.version + 1;
  next.updatedAt = new Date().toISOString();
  activePolicy = next;
  return getActivePolicy();
}

export function findMatchedCustomKeywords(rawText: string): string[] {
  if (activePolicy.customBlockedKeywords.length === 0 || !rawText) return [];
  const normalized = normalizeForRules(rawText).toLowerCase();
  const hits: string[] = [];
  for (const kw of activePolicy.customBlockedKeywords) {
    const cleanKw = normalizeForRules(kw).toLowerCase();
    if (cleanKw && normalized.includes(cleanKw)) {
      hits.push(kw);
    }
  }
  return hits;
}
