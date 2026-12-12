import { foldVietnamese, normalizeForRules } from "@hackathon/security-core";
import { PersistentWalStore, type WalRecoveryReport } from "../production-core/persistent-wal-store";

/**
 * Dynamic Tenant Policy Engine (GET / PUT /api/v1/defense/policies)
 * Lưu bền vững qua Crash-Safe WAL + Atomic Snapshot để restart server không mất cấu hình,
 * đồng bộ tức thì vào Prompt Firewall, OpenAI Proxy, Multi-Turn Crescendo Guard và Tool-Call Guard.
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

function createDefaultPolicy(): TenantDefensePolicy {
  return {
    ...DEFAULT_POLICY,
    customBlockedKeywords: [...DEFAULT_POLICY.customBlockedKeywords],
    version: 1,
    updatedAt: new Date().toISOString(),
  };
}

const policyWalStore = new PersistentWalStore<TenantDefensePolicy, "SET_POLICY", TenantDefensePolicy>({
  namespace: "tenant-policy",
  compactThreshold: 50,
  initialState: createDefaultPolicy,
  applyOp: (_state, _op, payload) => ({
    ...payload,
    customBlockedKeywords: [...payload.customBlockedKeywords],
  }),
});

export function getActivePolicy(): TenantDefensePolicy {
  const activePolicy = policyWalStore.getState();
  return {
    ...activePolicy,
    customBlockedKeywords: [...activePolicy.customBlockedKeywords],
  };
}

export function updateActivePolicy(patch: TenantPolicyPatch): TenantDefensePolicy {
  const activePolicy = policyWalStore.getState();
  const next: TenantDefensePolicy = {
    ...activePolicy,
    customBlockedKeywords: [...activePolicy.customBlockedKeywords],
  };

  const requestedMode = (patch.mode as string | undefined) === "CITIZEN_ASSISTANT" ? "BALANCED" : patch.mode;
  if (requestedMode && VALID_MODES.has(requestedMode)) {
    next.mode = requestedMode;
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
  policyWalStore.append("SET_POLICY", next);
  return getActivePolicy();
}

export function findMatchedCustomKeywords(rawText: string): string[] {
  const activePolicy = policyWalStore.getState();
  if (activePolicy.customBlockedKeywords.length === 0 || !rawText) return [];
  const normalized = normalizeForRules(rawText).toLowerCase();
  const folded = foldVietnamese(rawText);
  const hits: string[] = [];
  for (const kw of activePolicy.customBlockedKeywords) {
    const cleanKw = normalizeForRules(kw).toLowerCase();
    const foldedKw = foldVietnamese(kw);
    if ((cleanKw && normalized.includes(cleanKw)) || (foldedKw && folded.includes(foldedKw))) {
      hits.push(kw);
    }
  }
  return hits;
}

export function rehydratePolicyStore(customStorageDir?: string): WalRecoveryReport<TenantDefensePolicy> {
  return policyWalStore.rehydrate(customStorageDir);
}

export function compactPolicyStore(): { compacted: boolean; lastSeq: number; snapshotSha256: string | null } {
  return policyWalStore.compact();
}

export function getPolicyPersistenceStats() {
  return policyWalStore.getStats();
}
