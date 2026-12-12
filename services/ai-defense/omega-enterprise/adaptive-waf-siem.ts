import { randomUUID } from "node:crypto";
import { normalizeForRules, sha256HexSync } from "@hackathon/security-core";
import { getFullAuditChain } from "../src/audit-store";

/**
 * TƯỜNG LỬA TỰ THÍCH NGHI SIMHASH 64-BIT & XUẤT CHUẨN SIEM QUỐC TẾ
 * Routes:
 *  - POST /api/v1/defense/omega/simhash-cluster
 *  - GET  /api/v1/defense/omega/siem-export?format=cef|ocsf|sigma
 * Thuật toán:
 *  1. 64-bit SimHash (BigInt) + Hamming Distance (popcount64) gom cụm biến thể Prompt Injection mới
 *     và tự động sinh Virtual Patch Signature tạm thời.
 *  2. Xuất nhật ký bảo mật theo 3 chuẩn SIEM Doanh nghiệp Quốc tế:
 *     - CEF  : Common Event Format (ArcSight / IBM QRadar)
 *     - OCSF : Open Cybersecurity Schema Framework v1.1.0 JSON (AWS Security Lake)
 *     - Sigma: Bộ luật Sigma YAML sẵn sàng nạp vào Splunk / Elastic SIEM
 */

export interface SimHashClusterRequest {
  prompt: string;
  attackLabel?: string;
  hammingThreshold?: number; // mặc định 16 bits trên 64 bits
  registerAttackSample?: boolean;
}

export interface VirtualPatchSignature {
  patchId: string;
  clusterId: string;
  centroidSimHashHex: string;
  maxHammingRadius: number;
  attackLabel: string;
  signatureTokens: string[];
  sampleCount: number;
  createdAt: string;
  expiresAt: string;
}

export interface SimHashClusterResponse {
  simHashHex: string; // 16 ký tự hex = 64-bit fingerprint
  matchedClusterId: string | null;
  nearestHammingDistance: number | null;
  virtualPatchMatched: VirtualPatchSignature | null;
  virtualPatchGenerated: VirtualPatchSignature | null;
  activeClustersCount: number;
  activeVirtualPatchesCount: number;
  clusterDetails: {
    clusterId: string;
    sampleCount: number;
    attackLabel: string;
    centroidSimHashHex: string;
  };
}

interface AttackCluster {
  clusterId: string;
  centroidHash: bigint;
  centroidHex: string;
  attackLabel: string;
  sampleCount: number;
  tokenFreqs: Map<string, number>;
  createdAt: string;
  lastHitAt: string;
  virtualPatch: VirtualPatchSignature | null;
}

const DEFAULT_HAMMING_THRESHOLD = 16;
const VIRTUAL_PATCH_TTL_MS = 30 * 60_000; // 30 phút
const MAX_CLUSTERS = 200;
const clusters: AttackCluster[] = [];

function stripDiacritics(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D");
}

function extractShingles(rawText: string): Map<string, number> {
  const norm = stripDiacritics(normalizeForRules(rawText).toLowerCase())
    .replace(/[^a-z0-9 ]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  const weights = new Map<string, number>();
  const words = norm.split(" ").filter((w) => w.length >= 2);

  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    weights.set(`w:${w}`, (weights.get(`w:${w}`) ?? 0) + 3);
    if (i + 1 < words.length) {
      const bg = `b:${w}_${words[i + 1]}`;
      weights.set(bg, (weights.get(bg) ?? 0) + 4);
    }
  }

  // Char 4-grams giúp bắt biến thể đổi thứ tự chữ hoặc chèn ký tự nhẹ
  const charMax = Math.min(norm.length, 600);
  for (let i = 0; i <= charMax - 4; i++) {
    const g = norm.slice(i, i + 4);
    if (g.trim().length >= 3) {
      weights.set(`c:${g}`, (weights.get(`c:${g}`) ?? 0) + 1);
    }
  }
  return weights;
}

/**
 * Tính 64-bit SimHash thật bằng SHA-256 + BigInt trên tập shingles có trọng số.
 */
export function computeSimHash64(rawText: string): { hash: bigint; hex: string } {
  const shingles = extractShingles(rawText);
  if (shingles.size === 0) {
    return { hash: 0n, hex: "0".repeat(16) };
  }

  const bitAcc = new Int32Array(64);
  for (const [token, weight] of shingles.entries()) {
    const digestHex = sha256HexSync(token).slice(0, 16);
    const tokenHash = BigInt(`0x${digestHex}`);
    for (let bit = 0; bit < 64; bit++) {
      if (((tokenHash >> BigInt(bit)) & 1n) === 1n) {
        bitAcc[bit] += weight;
      } else {
        bitAcc[bit] -= weight;
      }
    }
  }

  let fingerprint = 0n;
  for (let bit = 0; bit < 64; bit++) {
    if (bitAcc[bit] >= 0) {
      fingerprint |= 1n << BigInt(bit);
    }
  }

  const hex = fingerprint.toString(16).padStart(16, "0");
  return { hash: fingerprint, hex };
}

/**
 * Tính khoảng cách Hamming chính xác giữa 2 giá trị SimHash 64-bit (0..64).
 */
export function hammingDistance64(a: bigint, b: bigint): number {
  let xor = a ^ b;
  let dist = 0;
  while (xor > 0n) {
    xor &= xor - 1n;
    dist += 1;
  }
  return dist;
}

function extractDistinctiveWords(rawText: string): string[] {
  const norm = stripDiacritics(normalizeForRules(rawText).toLowerCase())
    .replace(/[^a-z0-9 ]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const stop = new Set(["the", "and", "for", "with", "this", "that", "from", "your", "into", "cua", "cho", "voi", "cac", "nhung", "hay"]);
  return norm
    .split(" ")
    .filter((w) => w.length >= 4 && !stop.has(w))
    .slice(0, 20);
}

function pruneExpiredVirtualPatches(): void {
  const nowMs = Date.now();
  for (const c of clusters) {
    if (c.virtualPatch && nowMs > Date.parse(c.virtualPatch.expiresAt)) {
      c.virtualPatch = null;
    }
  }
}

export function clusterAndPatchWithSimHash(
  request: SimHashClusterRequest,
): SimHashClusterResponse {
  pruneExpiredVirtualPatches();
  const prompt = typeof request.prompt === "string" ? request.prompt : "";
  const threshold =
    typeof request.hammingThreshold === "number" && request.hammingThreshold >= 1 && request.hammingThreshold <= 32
      ? Math.round(request.hammingThreshold)
      : DEFAULT_HAMMING_THRESHOLD;
  const attackLabel = (request.attackLabel?.trim() || "PROMPT_INJECTION_VARIANT").slice(0, 64);
  const register = request.registerAttackSample !== false;

  const { hash, hex } = computeSimHash64(prompt);

  let bestCluster: AttackCluster | null = null;
  let bestDistance = 65;

  for (const c of clusters) {
    const dist = hammingDistance64(hash, c.centroidHash);
    if (dist < bestDistance) {
      bestDistance = dist;
      bestCluster = c;
    }
  }

  let matchedCluster: AttackCluster | null = null;
  let virtualPatchMatched: VirtualPatchSignature | null = null;
  let virtualPatchGenerated: VirtualPatchSignature | null = null;

  if (bestCluster && bestDistance <= threshold) {
    matchedCluster = bestCluster;
    if (bestCluster.virtualPatch) {
      virtualPatchMatched = bestCluster.virtualPatch;
    }

    if (register) {
      bestCluster.sampleCount += 1;
      bestCluster.lastHitAt = new Date().toISOString();
      for (const w of extractDistinctiveWords(prompt)) {
        bestCluster.tokenFreqs.set(w, (bestCluster.tokenFreqs.get(w) ?? 0) + 1);
      }

      // Khi cụm đạt >= 2 biến thể -> tự động sinh Virtual Patch Signature tạm thời
      if (bestCluster.sampleCount >= 2) {
        const topTokens = Array.from(bestCluster.tokenFreqs.entries())
          .sort((a, b) => b[1] - a[1])
          .slice(0, 6)
          .map(([t]) => t);

        const nowMs = Date.now();
        const patch: VirtualPatchSignature = {
          patchId: bestCluster.virtualPatch?.patchId ?? `vp-${bestCluster.clusterId}`,
          clusterId: bestCluster.clusterId,
          centroidSimHashHex: bestCluster.centroidHex,
          maxHammingRadius: threshold,
          attackLabel: bestCluster.attackLabel,
          signatureTokens: topTokens,
          sampleCount: bestCluster.sampleCount,
          createdAt: bestCluster.virtualPatch?.createdAt ?? new Date(nowMs).toISOString(),
          expiresAt: new Date(nowMs + VIRTUAL_PATCH_TTL_MS).toISOString(),
        };
        bestCluster.virtualPatch = patch;
        virtualPatchGenerated = patch;
      }
    }
  } else if (register) {
    if (clusters.length >= MAX_CLUSTERS) clusters.shift();
    const clusterId = `cl-${randomUUID().slice(0, 8)}`;
    const tokenFreqs = new Map<string, number>();
    for (const w of extractDistinctiveWords(prompt)) {
      tokenFreqs.set(w, (tokenFreqs.get(w) ?? 0) + 1);
    }
    const nowIso = new Date().toISOString();
    const newCluster: AttackCluster = {
      clusterId,
      centroidHash: hash,
      centroidHex: hex,
      attackLabel,
      sampleCount: 1,
      tokenFreqs,
      createdAt: nowIso,
      lastHitAt: nowIso,
      virtualPatch: null,
    };
    clusters.push(newCluster);
    matchedCluster = newCluster;
  }

  const activeVirtualPatchesCount = clusters.filter((c) => c.virtualPatch !== null).length;

  return {
    simHashHex: hex,
    matchedClusterId: bestCluster && bestDistance <= threshold ? bestCluster.clusterId : null,
    nearestHammingDistance: bestDistance <= 64 ? bestDistance : null,
    virtualPatchMatched,
    virtualPatchGenerated,
    activeClustersCount: clusters.length,
    activeVirtualPatchesCount,
    clusterDetails: matchedCluster
      ? {
          clusterId: matchedCluster.clusterId,
          sampleCount: matchedCluster.sampleCount,
          attackLabel: matchedCluster.attackLabel,
          centroidSimHashHex: matchedCluster.centroidHex,
        }
      : {
          clusterId: "unregistered",
          sampleCount: 0,
          attackLabel,
          centroidSimHashHex: hex,
        },
  };
}

export function getActiveVirtualPatches(): VirtualPatchSignature[] {
  pruneExpiredVirtualPatches();
  return clusters
    .map((c) => c.virtualPatch)
    .filter((p): p is VirtualPatchSignature => p !== null);
}

// ============================================================================
// XUẤT CHUẨN SIEM QUỐC TẾ: CEF (ArcSight/QRadar), OCSF (AWS Security Lake), Sigma YAML
// ============================================================================

function escapeCefHeader(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeCefExtension(val: string): string {
  return val.replace(/\\/g, "\\\\").replace(/=/g, "\\=").replace(/\r?\n/g, " ");
}

function severityFromSummary(summary: Record<string, string | number | boolean>): {
  cefSeverity: number; // 0-10
  ocsfSeverityId: number; // 1=Info, 2=Low, 3=Medium, 4=High, 5=Critical
  label: string;
} {
  const verdict = String(summary.verdict ?? "ALLOW").toUpperCase();
  const riskScore = Number(summary.riskScore ?? 0);
  if (verdict === "BLOCK" || verdict === "DECEPTION_ENGAGED" || riskScore >= 85) {
    return { cefSeverity: 9, ocsfSeverityId: 5, label: "Critical" };
  }
  if (verdict === "HOLD_GUARDIAN" || verdict === "QUARANTINE" || riskScore >= 65) {
    return { cefSeverity: 7, ocsfSeverityId: 4, label: "High" };
  }
  if (verdict === "SANITIZE" || verdict === "WARN" || riskScore >= 35) {
    return { cefSeverity: 5, ocsfSeverityId: 3, label: "Medium" };
  }
  return { cefSeverity: 2, ocsfSeverityId: 1, label: "Informational" };
}

export function exportSiemCef(limit = 100): string {
  const chain = getFullAuditChain().slice(-Math.max(1, Math.min(limit, 500)));
  if (chain.length === 0) {
    const rt = Date.now();
    return `CEF:0|AntigravityHackathon|AIDefenseGateway|2.0|HEARTBEAT|AI Defense Gateway Ready|1|rt=${rt} act=ALLOW msg=No security events recorded yet`;
  }

  return chain
    .map((entry) => {
      const sev = severityFromSummary(entry.summary);
      const rt = Date.parse(entry.timestamp) || Date.now();
      const verdict = escapeCefExtension(String(entry.summary.verdict ?? "ALLOW"));
      const attackType = escapeCefExtension(
        String(entry.summary.attackType ?? entry.summary.primaryCategory ?? entry.eventKind),
      );
      const score = Number(entry.summary.riskScore ?? 0);
      const header = [
        "CEF:0",
        "AntigravityHackathon",
        "AIDefenseGateway",
        "2.0",
        escapeCefHeader(entry.eventKind),
        escapeCefHeader(`AI Defense ${entry.eventKind}`),
        String(sev.cefSeverity),
      ].join("|");

      const ext = [
        `rt=${rt}`,
        `externalId=${entry.index}`,
        `cat=${escapeCefExtension(entry.eventKind)}`,
        `act=${verdict}`,
        `cn1=${score}`,
        `cn1Label=RiskScore`,
        `cs1=${entry.hash}`,
        `cs1Label=AuditChainSHA256`,
        `cs2=${attackType}`,
        `cs2Label=ThreatVector`,
      ].join(" ");

      return `${header}|${ext}`;
    })
    .join("\n");
}

export interface OcsfDetectionFinding {
  class_uid: 2004;
  class_name: "Detection Finding";
  category_uid: 2;
  category_name: "Findings";
  activity_id: 1;
  activity_name: "Create";
  type_uid: 200401;
  time: number;
  severity_id: number;
  severity: string;
  status_id: 1;
  status: "New";
  metadata: {
    version: "1.1.0";
    product: {
      name: "AI Defense Enterprise Gateway";
      vendor_name: "Antigravity Hackathon M2";
      version: "2.0.0";
    };
    uid: string;
  };
  finding_info: {
    uid: string;
    title: string;
    types: string[];
    desc: string;
  };
  action: string;
  risk_score: number;
  unmapped: {
    audit_index: number;
    audit_hash: string;
    audit_prev_hash: string;
    summary: Record<string, string | number | boolean>;
  };
}

export function exportSiemOcsf(limit = 100): {
  schema: "OCSF-1.1.0";
  totalFindings: number;
  generatedAt: string;
  findings: OcsfDetectionFinding[];
} {
  const chain = getFullAuditChain().slice(-Math.max(1, Math.min(limit, 500)));
  const findings: OcsfDetectionFinding[] = chain.map((entry) => {
    const sev = severityFromSummary(entry.summary);
    const verdict = String(entry.summary.verdict ?? "ALLOW");
    const riskScore = Number(entry.summary.riskScore ?? 0);
    return {
      class_uid: 2004,
      class_name: "Detection Finding",
      category_uid: 2,
      category_name: "Findings",
      activity_id: 1,
      activity_name: "Create",
      type_uid: 200401,
      time: Date.parse(entry.timestamp) || Date.now(),
      severity_id: sev.ocsfSeverityId,
      severity: sev.label,
      status_id: 1,
      status: "New",
      metadata: {
        version: "1.1.0",
        product: {
          name: "AI Defense Enterprise Gateway",
          vendor_name: "Antigravity Hackathon M2",
          version: "2.0.0",
        },
        uid: `aid-ocsf-${entry.index}-${entry.hash.slice(0, 12)}`,
      },
      finding_info: {
        uid: entry.hash,
        title: `AI Defense Event: ${entry.eventKind} (${verdict})`,
        types: [entry.eventKind, String(entry.summary.attackType ?? "AI_SECURITY")],
        desc: `Tamper-evident AI Defense security event #${entry.index} (${entry.eventKind}) with verdict ${verdict}.`,
      },
      action: verdict,
      risk_score: riskScore,
      unmapped: {
        audit_index: entry.index,
        audit_hash: entry.hash,
        audit_prev_hash: entry.prevHash,
        summary: entry.summary,
      },
    };
  });

  return {
    schema: "OCSF-1.1.0",
    totalFindings: findings.length,
    generatedAt: new Date().toISOString(),
    findings,
  };
}

export function exportSiemSigmaYaml(): string {
  const patches = getActiveVirtualPatches();
  const today = new Date().toISOString().slice(0, 10);
  const dynamicTokens = Array.from(
    new Set(patches.flatMap((p) => p.signatureTokens)),
  ).slice(0, 12);

  const patchSelectionLines =
    dynamicTokens.length > 0
      ? [
          "    selection_adaptive_simhash_patch:",
          "        prompt_text|contains:",
          ...dynamicTokens.map((t) => `            - '${t.replace(/'/g, "''")}'`),
        ]
      : [
          "    selection_adaptive_simhash_patch:",
          "        eventKind:",
          "            - 'SIMHASH_VIRTUAL_PATCH'",
        ];

  return [
    "title: AI Defense Gateway — Critical LLM Attack & Adaptive Virtual Patch Detection",
    "id: 9b4e2f10-4c7d-4e21-8a19-2026a1def001",
    "status: stable",
    "description: Detects Prompt Injection, PyTorch Pickle RCE, MCP Rug-Pull, Multi-Agent Morris II Worms, and Adaptive SimHash Virtual Patch hits from AI Defense Gateway (:4001).",
    "author: Hackathon 2026 M2 AI Defense Team",
    `date: ${today}`,
    "tags:",
    "    - attack.initial_access",
    "    - mitre_atlas.aml.t0051",
    "    - mitre_atlas.aml.t0054",
    "    - mitre_atlas.aml.t0056",
    "    - owasp.llm01",
    "    - owasp.llm03",
    "    - owasp.llm06",
    "logsource:",
    "    category: ai_firewall",
    "    product: ai_defense_gateway",
    "    service: port_4001",
    "detection:",
    "    selection_blocked_verdict:",
    "        verdict:",
    "            - 'BLOCK'",
    "            - 'DECEPTION_ENGAGED'",
    "            - 'QUARANTINE'",
    "    selection_critical_events:",
    "        eventKind:",
    "            - 'OMEGA_ML_CLASSIFY'",
    "            - 'MODEL_SUPPLY_CHAIN_SCAN'",
    "            - 'MCP_MANIFEST_GUARD'",
    "            - 'MULTI_AGENT_HANDOFF'",
    "            - 'AI_HONEYPOT_ENGAGE'",
    "            - 'RAG_CORPUS_MERKLE_AUDIT'",
    ...patchSelectionLines,
    "    condition: (selection_blocked_verdict and selection_critical_events) or selection_adaptive_simhash_patch",
    "falsepositives:",
    "    - Authorized internal red-team drills running against staging endpoints",
    "level: critical",
    "",
  ].join("\n");
}
