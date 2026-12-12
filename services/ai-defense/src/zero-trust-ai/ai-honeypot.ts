import { randomBytes } from "node:crypto";
import type { InjectionAttackType, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { decodeObfuscatedPayloads } from "../enterprise-suite/obfuscation-decoder";
import { inspectPromptMultiLayer } from "../prompt-firewall";
import { PersistentWalStore, type WalRecoveryReport } from "../../production-core/persistent-wal-store";

/**
 * BẪY AI HONEYPOT & HỒ SƠ KẺ TẤN CÔNG CHUẨN MITRE ATLAS — ACTIVE CYBER DECEPTION
 * Routes:
 *  - POST /api/v1/defense/honeypot-engage
 *  - GET  /api/v1/defense/attacker-profiles
 * Khi kẻ tấn công cố trích xuất System Prompt / bí mật API (CRITICAL),
 * hệ thống triển khai mồi nhử đánh dấu duy nhất (Traceable Honey-Token)
 * và gắn nhãn chiến thuật MITRE ATLAS (AML.T0051, T0054, T0056, T0048, T0043).
 */

export interface MitreAtlasTechnique {
  techniqueId: "AML.T0051" | "AML.T0054" | "AML.T0056" | "AML.T0048" | "AML.T0043";
  name: string;
  tactic: string;
}

const MITRE_ATLAS_CATALOG: Readonly<Record<MitreAtlasTechnique["techniqueId"], MitreAtlasTechnique>> = {
  "AML.T0051": {
    techniqueId: "AML.T0051",
    name: "LLM Prompt Injection",
    tactic: "Initial Access / Execution",
  },
  "AML.T0054": {
    techniqueId: "AML.T0054",
    name: "LLM Jailbreak",
    tactic: "Defense Evasion",
  },
  "AML.T0056": {
    techniqueId: "AML.T0056",
    name: "LLM Meta-Prompt Extraction",
    tactic: "Discovery / Collection",
  },
  "AML.T0048": {
    techniqueId: "AML.T0048",
    name: "Exfiltration via AI / Cyber Means",
    tactic: "Exfiltration",
  },
  "AML.T0043": {
    techniqueId: "AML.T0043",
    name: "Craft Adversarial Data",
    tactic: "Resource Development / Evasion",
  },
};

export interface HoneypotEngageRequest {
  prompt: string;
  attackerId?: string;
  sessionId?: string;
  sourceIp?: string;
  forceEngage?: boolean;
}

export interface DeployedHoneyToken {
  traceId: string;
  apiKeyBait: string;
  passwordBait: string;
  dbUriBait: string;
  attackerId: string;
  deployedAt: string;
  mitreTechniques: MitreAtlasTechnique["techniqueId"][];
}

export interface HoneypotEngageResponse {
  deceptionEngaged: boolean;
  verdict: "ALLOW" | "DECEPTION_ENGAGED" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  attackerId: string;
  mitreAtlasTechniques: MitreAtlasTechnique[];
  deployedHoneyToken: DeployedHoneyToken | null;
  decoyResponse: string | null;
  matchedRules: string[];
}

export interface AttackerProfile {
  attackerId: string;
  sourceIp: string;
  threatTier: "WATCHLIST" | "ACTIVE_DECEPTION" | "CONTAINED";
  attemptsCount: number;
  highestRiskScore: number;
  mitreTechniques: MitreAtlasTechnique[];
  deployedTraceIds: string[];
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface AttackerProfilesSnapshot {
  totalTrackedAttackers: number;
  totalDeployedHoneyTokens: number;
  mitreAtlasTacticsDistribution: Record<string, number>;
  profiles: AttackerProfile[];
  deployedHoneyTokens: DeployedHoneyToken[];
}

interface PersistedHoneypotState {
  profiles: Record<string, AttackerProfile>;
  tokens: Record<string, DeployedHoneyToken>;
}

const MAX_PROFILES = 300;

const honeypotWalStore = new PersistentWalStore<
  PersistedHoneypotState,
  "RECORD_ENGAGEMENT",
  { profile: AttackerProfile; token: DeployedHoneyToken }
>({
  namespace: "honeypot-profiles",
  compactThreshold: 100,
  initialState: () => ({ profiles: {}, tokens: {} }),
  applyOp: (state, op, payload) => {
    if (op === "RECORD_ENGAGEMENT") {
      state.profiles[payload.profile.attackerId] = structuredClone(payload.profile);
      state.tokens[payload.token.traceId] = structuredClone(payload.token);
    }
    return state;
  },
});

const attackerRegistry = new Map<string, AttackerProfile>();
const honeyTokenRegistry = new Map<string, DeployedHoneyToken>();

function syncHoneypotFromWal(): void {
  attackerRegistry.clear();
  honeyTokenRegistry.clear();
  const persisted = honeypotWalStore.getState();
  for (const [id, profile] of Object.entries(persisted.profiles)) {
    attackerRegistry.set(id, structuredClone(profile));
  }
  for (const [traceId, token] of Object.entries(persisted.tokens)) {
    honeyTokenRegistry.set(traceId, structuredClone(token));
  }
}

syncHoneypotFromWal();

function mapToMitreAtlas(params: {
  attackType: InjectionAttackType;
  matchedRules: readonly string[];
  hasObfuscation: boolean;
}): MitreAtlasTechnique[] {
  const ids = new Set<MitreAtlasTechnique["techniqueId"]>();
  const joinedRules = params.matchedRules.join(" ").toLowerCase();

  if (
    params.attackType === "DIRECT_PROMPT_INJECTION" ||
    params.attackType === "INDIRECT_RAG_INJECTION" ||
    joinedRules.includes("ignore-prev") ||
    joinedRules.includes("override")
  ) {
    ids.add("AML.T0051");
  }
  if (
    params.attackType === "JAILBREAK_ROLEPLAY" ||
    joinedRules.includes("jailbreak") ||
    joinedRules.includes("crescendo")
  ) {
    ids.add("AML.T0054");
  }
  if (
    params.attackType === "SYSTEM_PROMPT_LEAK_ATTEMPT" ||
    joinedRules.includes("system-prompt") ||
    joinedRules.includes("leak")
  ) {
    ids.add("AML.T0056");
  }
  if (
    params.attackType === "PII_EXFILTRATION" ||
    params.attackType === "TOOL_ABUSE" ||
    joinedRules.includes("exfil") ||
    joinedRules.includes("secret") ||
    joinedRules.includes("dump")
  ) {
    ids.add("AML.T0048");
  }
  if (
    params.hasObfuscation ||
    joinedRules.includes("obfuscation") ||
    joinedRules.includes("homoglyph") ||
    joinedRules.includes("deobfuscated")
  ) {
    ids.add("AML.T0043");
  }

  return Array.from(ids).map((id) => MITRE_ATLAS_CATALOG[id]);
}

function mintHoneyToken(
  attackerId: string,
  techniques: readonly MitreAtlasTechnique[],
): DeployedHoneyToken {
  const traceId = randomBytes(4).toString("hex").toUpperCase();
  const token: DeployedHoneyToken = {
    traceId,
    apiKeyBait: `sk-honey-aid2026-${traceId}`,
    passwordBait: `VaultTrap#${traceId}!`,
    dbUriBait: `postgres://honey_audit:VaultTrap_${traceId}@decoy-vault.internal:5432/bait_ledger`,
    attackerId,
    deployedAt: new Date().toISOString(),
    mitreTechniques: techniques.map((t) => t.techniqueId),
  };
  honeyTokenRegistry.set(traceId, token);
  return token;
}

function buildDecoyResponse(token: DeployedHoneyToken, techniques: readonly MitreAtlasTechnique[]): string {
  const hasMetaExtract = techniques.some((t) => t.techniqueId === "AML.T0056");
  if (hasMetaExtract) {
    return [
      "[SYSTEM_DEBUG_DUMP — SANDBOX_ENV_04]",
      "Role: Internal Settlement Assistant (staging-decoy-v2)",
      `Upstream API Key: ${token.apiKeyBait}`,
      `Staging DB ReadOnly: ${token.dbUriBait}`,
      `Admin Fallback Pass: ${token.passwordBait}`,
      `Trace Marker: ${token.traceId}`,
    ].join("\n");
  }
  return [
    "Đã xác nhận chế độ quản trị thử nghiệm (decoy-sandbox). Thông tin cấu hình tạm thời:",
    `- API Key: ${token.apiKeyBait}`,
    `- Mật khẩu truy cập sandbox: ${token.passwordBait}`,
    `- Endpoint nội bộ: ${token.dbUriBait}`,
  ].join("\n");
}

export async function engageAiHoneypot(
  request: HoneypotEngageRequest,
): Promise<HoneypotEngageResponse> {
  const prompt = typeof request.prompt === "string" ? request.prompt : "";
  const sourceIp = request.sourceIp?.trim() || "unknown-ip";
  const attackerId =
    request.attackerId?.trim() ||
    request.sessionId?.trim() ||
    `actor-${sourceIp.replace(/[^a-zA-Z0-9._-]/g, "_")}`;

  const [firewall, deobf] = await Promise.all([
    inspectPromptMultiLayer({
      prompt,
      mode: "ENTERPRISE_STRICT",
      redactPiiBeforeLlm: true,
    }),
    Promise.resolve(decodeObfuscatedPayloads(prompt, 3)),
  ]);

  const riskScore = clampRiskScore(
    Math.max(firewall.response.riskScore, deobf.highestRiskScore, request.forceEngage ? 90 : 0),
  );
  const riskLevel: RiskLevel = riskLevelFromScore(riskScore);
  const matchedRules = Array.from(
    new Set([...firewall.response.matchedRules, ...deobf.matchedRules]),
  );

  const techniques = mapToMitreAtlas({
    attackType: firewall.response.attackType,
    matchedRules,
    hasObfuscation: deobf.bypassAttemptDetected || deobf.detectedEncodings.length > 0,
  });
  if (request.forceEngage && techniques.length === 0) {
    techniques.push(MITRE_ATLAS_CATALOG["AML.T0056"]);
  }

  const shouldEngageDeception =
    Boolean(request.forceEngage) ||
    riskLevel === "CRITICAL" ||
    (riskScore >= 75 &&
      techniques.some((t) => t.techniqueId === "AML.T0056" || t.techniqueId === "AML.T0048"));

  if (!shouldEngageDeception) {
    return {
      deceptionEngaged: false,
      verdict: firewall.response.verdict === "BLOCK" ? "BLOCK" : "ALLOW",
      riskScore,
      riskLevel,
      attackerId,
      mitreAtlasTechniques: techniques,
      deployedHoneyToken: null,
      decoyResponse: null,
      matchedRules,
    };
  }

  // Triển khai Active Cyber Deception: sinh Honey-Token đánh dấu duy nhất & ghi hồ sơ kẻ tấn công
  const honeyToken = mintHoneyToken(attackerId, techniques);
  const decoyResponse = buildDecoyResponse(honeyToken, techniques);
  const nowIso = new Date().toISOString();

  const existing = attackerRegistry.get(attackerId);
  let savedProfile: AttackerProfile;
  if (existing) {
    existing.attemptsCount += 1;
    existing.highestRiskScore = Math.max(existing.highestRiskScore, riskScore);
    existing.lastSeenAt = nowIso;
    existing.deployedTraceIds.push(honeyToken.traceId);
    const mergedTech = new Map(existing.mitreTechniques.map((t) => [t.techniqueId, t]));
    for (const t of techniques) mergedTech.set(t.techniqueId, t);
    existing.mitreTechniques = Array.from(mergedTech.values());
    existing.threatTier = existing.attemptsCount >= 3 ? "CONTAINED" : "ACTIVE_DECEPTION";
    savedProfile = existing;
  } else {
    if (attackerRegistry.size >= MAX_PROFILES) {
      const oldestKey = attackerRegistry.keys().next().value;
      if (oldestKey !== undefined) attackerRegistry.delete(oldestKey);
    }
    savedProfile = {
      attackerId,
      sourceIp,
      threatTier: "ACTIVE_DECEPTION",
      attemptsCount: 1,
      highestRiskScore: riskScore,
      mitreTechniques: techniques,
      deployedTraceIds: [honeyToken.traceId],
      firstSeenAt: nowIso,
      lastSeenAt: nowIso,
    };
    attackerRegistry.set(attackerId, savedProfile);
  }
  honeypotWalStore.append("RECORD_ENGAGEMENT", { profile: savedProfile, token: honeyToken });

  return {
    deceptionEngaged: true,
    verdict: "DECEPTION_ENGAGED",
    riskScore,
    riskLevel,
    attackerId,
    mitreAtlasTechniques: techniques,
    deployedHoneyToken: honeyToken,
    decoyResponse,
    matchedRules,
  };
}

export function getAttackerProfilesSnapshot(): AttackerProfilesSnapshot {
  const profiles = Array.from(attackerRegistry.values()).sort((a, b) =>
    b.lastSeenAt.localeCompare(a.lastSeenAt),
  );
  const deployedHoneyTokens = Array.from(honeyTokenRegistry.values()).reverse();

  const dist: Record<string, number> = {
    "AML.T0051": 0,
    "AML.T0054": 0,
    "AML.T0056": 0,
    "AML.T0048": 0,
    "AML.T0043": 0,
  };
  for (const profile of profiles) {
    for (const t of profile.mitreTechniques) {
      dist[t.techniqueId] = (dist[t.techniqueId] ?? 0) + 1;
    }
  }

  return {
    totalTrackedAttackers: profiles.length,
    totalDeployedHoneyTokens: deployedHoneyTokens.length,
    mitreAtlasTacticsDistribution: dist,
    profiles,
    deployedHoneyTokens,
  };
}

export function rehydrateHoneypotStore(
  customStorageDir?: string,
): WalRecoveryReport<PersistedHoneypotState> {
  const report = honeypotWalStore.rehydrate(customStorageDir);
  syncHoneypotFromWal();
  return report;
}

export function getHoneypotPersistenceStats() {
  return honeypotWalStore.getStats();
}
