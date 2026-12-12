import type { ServerResponse } from "node:http";
import type { ActionVerdict, InjectionAttackType, PiiEntityMatch, PiiKind, RiskLevel } from "@hackathon/contracts";
import { getSessionGuardStats } from "./session-guard";

/**
 * Live SOC Metrics & Real-Time SSE Event Stream cho Dashboard M4.
 * Theo dõi: tổng request, BLOCK/SANITIZE, phân bổ OWASP LLM, PII đã cứu, độ trễ TB/P95,
 * và đẩy sự kiện real-time qua Server-Sent Events (GET /api/v1/defense/stream).
 */

export interface SocAlertEvent {
  id: string;
  timestamp: string;
  source:
    | "PROMPT_FIREWALL"
    | "DEEP_DEOBFUSCATOR"
    | "OPENAI_PROXY"
    | "RAG_FACT_CHECK"
    | "OUTPUT_GUARD"
    | "TOOL_CALL_GUARD"
    | "MCP_MANIFEST_GUARD"
    | "DLP_SCANNER"
    | "HALLUCINATION_VERIFIER"
    | "FINOPS_SHADOW_AI"
    | "PROMPT_SAST_HARDENER"
    | "AI_HONEYPOT"
    | "RAG_CORPUS_GUARD"
    | "MULTI_AGENT_FIREWALL"
    | "AI_CODE_GUARD"
    | "PII_VAULT"
    | "OMEGA_ML_CLASSIFIER"
    | "MODEL_SUPPLY_CHAIN"
    | "SIMHASH_ADAPTIVE_WAF"
    | "EDGE_RATE_LIMIT";
  verdict: string;
  riskLevel: RiskLevel;
  riskScore: number;
  attackType: string;
  piiRedactedCount: number;
  crescendoLocked?: boolean;
  summary: string;
  auditHash?: string;
}

export interface SocMetricsSnapshot {
  uptimeSec: number;
  totalRequests: number;
  verdicts: Record<ActionVerdict, number>;
  attackBreakdown: Record<string, number>;
  piiSaved: {
    totalEntities: number;
    byKind: Record<PiiKind, number>;
  };
  latency: {
    avgMs: number;
    p95Ms: number;
  };
  endpoints: {
    inspectPrompt: number;
    deepInspect: number;
    openaiProxy: number;
    factCheck: number;
    guardOutput: number;
    toolCallGuard: number;
    mcpManifestGuard: number;
    dlpDocumentScan: number;
    verifyGrounding: number;
    inspectEgress: number;
    hardenSystemPrompt: number;
    honeypotEngage: number;
    ragCorpusAudit: number;
    agentHandoff: number;
    generatedCodeGuard: number;
    piiVaultOps: number;
    omegaMlClassify: number;
    modelSupplyChainScan: number;
    simHashCluster: number;
  };
  sessions: {
    activeSessions: number;
    lockedSessions: number;
  };
  sseConnectedClients: number;
  recentAlerts: SocAlertEvent[];
}

const startedAtMs = Date.now();
const MAX_LATENCY_SAMPLES = 500;
const MAX_RECENT_ALERTS = 30;

let totalRequests = 0;
const verdictCounts: Record<ActionVerdict, number> = {
  ALLOW: 0,
  SANITIZE: 0,
  WARN: 0,
  HOLD_GUARDIAN: 0,
  BLOCK: 0,
};

const attackBreakdown: Record<string, number> = {
  DIRECT_PROMPT_INJECTION: 0,
  INDIRECT_RAG_INJECTION: 0,
  JAILBREAK_ROLEPLAY: 0,
  SYSTEM_PROMPT_LEAK_ATTEMPT: 0,
  PII_EXFILTRATION: 0,
  TOOL_ABUSE: 0,
  CRESCENDO_MULTI_TURN: 0,
  CANARY_LEAK: 0,
  MARKDOWN_EXFIL: 0,
  EXCESSIVE_AGENCY_TOOL_CALL: 0,
  OBFUSCATED_BYPASS: 0,
  MCP_TOOL_POISONING: 0,
  MCP_RUG_PULL: 0,
  DLP_SECRET_LEAK: 0,
  HALLUCINATION_LLM09: 0,
  SPONGE_DOS_LLM10: 0,
  SHADOW_AI_EXFIL: 0,
  HONEYPOT_DECEPTION: 0,
  RAG_CORPUS_TAMPERING: 0,
  MULTI_AGENT_WORM_OR_ESCALATION: 0,
  AI_CODE_SLOPSQUAT_OR_CWE: 0,
  ML_NOVEL_INJECTION: 0,
  MODEL_SUPPLY_CHAIN_LLM03: 0,
  SIMHASH_VIRTUAL_PATCH: 0,
};

const piiByKind: Record<PiiKind, number> = {
  CCCD: 0,
  PHONE: 0,
  BANK_ACCOUNT: 0,
  CARD_NUMBER: 0,
  EMAIL: 0,
  API_KEY: 0,
};
let totalPiiEntities = 0;

const endpointCounts = {
  inspectPrompt: 0,
  deepInspect: 0,
  openaiProxy: 0,
  factCheck: 0,
  guardOutput: 0,
  toolCallGuard: 0,
  mcpManifestGuard: 0,
  dlpDocumentScan: 0,
  verifyGrounding: 0,
  inspectEgress: 0,
  hardenSystemPrompt: 0,
  honeypotEngage: 0,
  ragCorpusAudit: 0,
  agentHandoff: 0,
  generatedCodeGuard: 0,
  piiVaultOps: 0,
  omegaMlClassify: 0,
  modelSupplyChainScan: 0,
  simHashCluster: 0,
};

const latencySamples: number[] = [];
const recentAlerts: SocAlertEvent[] = [];
const sseClients = new Set<ServerResponse>();

function recordLatency(ms: number): void {
  if (!Number.isFinite(ms) || ms < 0) return;
  latencySamples.push(ms);
  if (latencySamples.length > MAX_LATENCY_SAMPLES) {
    latencySamples.shift();
  }
}

export function recordPiiSaved(entities: readonly PiiEntityMatch[]): number {
  let sum = 0;
  for (const item of entities) {
    const count = Math.max(1, item.count);
    piiByKind[item.kind] = (piiByKind[item.kind] ?? 0) + count;
    totalPiiEntities += count;
    sum += count;
  }
  return sum;
}

export function recordTelemetry(params: {
  endpoint: keyof typeof endpointCounts;
  verdict?: ActionVerdict;
  attackType?:
    | InjectionAttackType
    | "CRESCENDO_MULTI_TURN"
    | "CANARY_LEAK"
    | "MARKDOWN_EXFIL"
    | "EXCESSIVE_AGENCY_TOOL_CALL"
    | "OBFUSCATED_BYPASS"
    | "MCP_TOOL_POISONING"
    | "MCP_RUG_PULL"
    | "DLP_SECRET_LEAK"
    | "HALLUCINATION_LLM09"
    | "SPONGE_DOS_LLM10"
    | "SHADOW_AI_EXFIL"
    | "HONEYPOT_DECEPTION"
    | "RAG_CORPUS_TAMPERING"
    | "MULTI_AGENT_WORM_OR_ESCALATION"
    | "AI_CODE_SLOPSQUAT_OR_CWE"
    | "ML_NOVEL_INJECTION"
    | "MODEL_SUPPLY_CHAIN_LLM03"
    | "SIMHASH_VIRTUAL_PATCH";
  extraAttackTags?: string[];
  piiEntities?: readonly PiiEntityMatch[];
  latencyMs: number;
}): void {
  totalRequests += 1;
  endpointCounts[params.endpoint] += 1;
  recordLatency(params.latencyMs);

  if (params.verdict) {
    verdictCounts[params.verdict] = (verdictCounts[params.verdict] ?? 0) + 1;
  }
  if (params.attackType && params.attackType !== "NONE") {
    attackBreakdown[params.attackType] = (attackBreakdown[params.attackType] ?? 0) + 1;
  }
  if (params.extraAttackTags) {
    for (const tag of params.extraAttackTags) {
      attackBreakdown[tag] = (attackBreakdown[tag] ?? 0) + 1;
    }
  }
  if (params.piiEntities && params.piiEntities.length > 0) {
    recordPiiSaved(params.piiEntities);
  }
}

export function emitSocAlert(alert: SocAlertEvent): void {
  recentAlerts.unshift(alert);
  if (recentAlerts.length > MAX_RECENT_ALERTS) {
    recentAlerts.pop();
  }

  const payload = `event: security_alert\ndata: ${JSON.stringify(alert)}\n\n`;
  for (const client of sseClients) {
    if (client.writableEnded || client.destroyed) {
      sseClients.delete(client);
      continue;
    }
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

export function registerSseClient(res: ServerResponse): void {
  sseClients.add(res);

  // Gửi sự kiện chào kết nối ngay lập tức để Dashboard xác nhận luồng sống
  const initPayload = {
    status: "connected",
    timestamp: new Date().toISOString(),
    totalRequests,
    blockedCount: verdictCounts.BLOCK,
    piiSaved: totalPiiEntities,
  };
  res.write(`event: connected\ndata: ${JSON.stringify(initPayload)}\n\n`);

  const heartbeat = setInterval(() => {
    if (res.writableEnded || res.destroyed) {
      clearInterval(heartbeat);
      sseClients.delete(res);
      return;
    }
    try {
      res.write(`: heartbeat ${Date.now()}\n\n`);
    } catch {
      clearInterval(heartbeat);
      sseClients.delete(res);
    }
  }, 15_000);
  // Không giữ tiến trình Node sống khi server đóng trong test
  heartbeat.unref();

  res.on("close", () => {
    clearInterval(heartbeat);
    sseClients.delete(res);
  });
}

export function getSocMetricsSnapshot(): SocMetricsSnapshot {
  const sortedLat = [...latencySamples].sort((a, b) => a - b);
  const avgMs =
    sortedLat.length > 0
      ? Number((sortedLat.reduce((acc, v) => acc + v, 0) / sortedLat.length).toFixed(2))
      : 0;
  const p95Idx = sortedLat.length > 0 ? Math.min(sortedLat.length - 1, Math.floor(sortedLat.length * 0.95)) : 0;
  const p95Ms = sortedLat.length > 0 ? Number(sortedLat[p95Idx].toFixed(2)) : 0;

  return {
    uptimeSec: Math.floor((Date.now() - startedAtMs) / 1000),
    totalRequests,
    verdicts: { ...verdictCounts },
    attackBreakdown: { ...attackBreakdown },
    piiSaved: {
      totalEntities: totalPiiEntities,
      byKind: { ...piiByKind },
    },
    latency: {
      avgMs,
      p95Ms,
    },
    endpoints: { ...endpointCounts },
    sessions: getSessionGuardStats(),
    sseConnectedClients: sseClients.size,
    recentAlerts: recentAlerts.slice(0, 10),
  };
}
