import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, maskAccountNumber, maskPhone, riskLevelFromScore } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #2: ĐỒ THỊ TÌNH BÁO MẠNG LƯỚI LỪA ĐẢO & MULE RING GRAPH ENGINE
 * Routes:
 *  - POST /api/v1/scam/graph/investigate : BFS Multi-Hop Tracing (2-3 bước) + Risk Propagation
 *  - GET  /api/v1/scam/graph/campaigns   : Danh sách 5 chiến dịch lừa đảo mô phỏng liên kết chéo
 *
 * Lưu ý tuân thủ Nghị định 13/2023/NĐ-CP: Toàn bộ SĐT/STK nạp sẵn là dữ liệu mô phỏng đã che mờ.
 */

export type GraphNodeKind = "Phone" | "BankAccount" | "PhishingDomain" | "ApkHash" | "Campaign";

export type GraphEdgeRelation =
  | "OPERATES"
  | "DISTRIBUTES"
  | "RECEIVES_FUNDS"
  | "TRANSFERS_TO_MULE"
  | "IMPERSONATES_VIA"
  | "CALLED_FROM"
  | "SHARES_INFRASTRUCTURE";

export interface ScamGraphNode {
  id: string;
  kind: GraphNodeKind;
  label: string;
  normalizedKey: string;
  baseRiskScore: number; // 0 - 100
  tags: string[];
  syntheticDemo: true;
}

export interface ScamGraphEdge {
  from: string;
  to: string;
  relation: GraphEdgeRelation;
  weight: number; // 0.5 - 1.0 độ mạnh liên kết
  evidence: string;
}

export interface GraphInvestigateRequest {
  query: string;
  maxHops?: number; // 1 - 3, mặc định 3
}

export interface InvestigatedGraphNode extends ScamGraphNode {
  hopDistance: number;
  propagatedRiskScore: number;
}

export interface GraphInvestigateResponse {
  query: string;
  matchedSeedNodeId: string | null;
  maxHopsUsed: number;
  propagatedRiskScore: number;
  riskLevel: RiskLevel;
  verdict: ActionVerdict;
  campaignNames: string[];
  nodes: InvestigatedGraphNode[];
  edges: ScamGraphEdge[];
  hopSummary: Record<string, number>;
  investigationNotes: string[];
}

export interface CampaignSummary {
  campaignId: string;
  name: string;
  tactic: string;
  severity: RiskLevel;
  estimatedVictimsDemo: number;
  linkedEntityCount: number;
  sampleQueries: string[];
}

const SEED_NODES: readonly ScamGraphNode[] = [
  // === 5 CHIẾN DỊCH LỪA ĐẢO MÔ PHỎNG ===
  {
    id: "CAMP-VNEID-APK-2026",
    kind: "Campaign",
    label: "Chiến dịch VNeID.apk RAT Chiếm Quyền Trợ Năng",
    normalizedKey: "camp-vneid-apk-2026",
    baseRiskScore: 98,
    tags: ["FAKE_VNEID_MALWARE_APK", "ACCESSIBILITY_RAT", "POLICE_IMPERSONATION"],
    syntheticDemo: true,
  },
  {
    id: "CAMP-SHOPEE-CTV-2026",
    kind: "Campaign",
    label: "Đường dây Tuyển CTV Shopee/TikTok Làm Nhiệm Vụ",
    normalizedKey: "camp-shopee-ctv-2026",
    baseRiskScore: 94,
    tags: ["TASK_COMMISSION_SCAM", "VIP_UPGRADE_TRAP"],
    syntheticDemo: true,
  },
  {
    id: "CAMP-FAKEBILL-SHIPPER-2026",
    kind: "Campaign",
    label: "Mạng lưới Bill Giả Chuyển Nhầm & Giả Shipper",
    normalizedKey: "camp-fakebill-shipper-2026",
    baseRiskScore: 91,
    tags: ["FAKE_RECEIPT_FORGERY", "FAKE_SHIPPER"],
    syntheticDemo: true,
  },
  {
    id: "CAMP-DEEPFAKE-LOAN-2026",
    kind: "Campaign",
    label: "Nhóm Video Call Deepfake Mượn Tiền Gấp Xuyên Biên Giới",
    normalizedKey: "camp-deepfake-loan-2026",
    baseRiskScore: 96,
    tags: ["DEEPFAKE_VIDEO_CALL", "VOICE_CLONE"],
    syntheticDemo: true,
  },
  {
    id: "CAMP-MULE-SMURFING-10M",
    kind: "Campaign",
    label: "Cụm Tài Khoản Mule Chia Nhỏ < 10 Triệu Né Sinh Trắc Học (QĐ 2345)",
    normalizedKey: "camp-mule-smurfing-10m",
    baseRiskScore: 95,
    tags: ["MULE_SMURFING", "BIOMETRIC_BYPASS_UNDER_10M"],
    syntheticDemo: true,
  },

  // === PHISHING DOMAINS ===
  {
    id: "DOM-VNEID-VERIFY",
    kind: "PhishingDomain",
    label: "vneid.login-verify.top",
    normalizedKey: "vneid.login-verify.top",
    baseRiskScore: 96,
    tags: ["SUBDOMAIN_SPOOF", "APK_DROPPER"],
    syntheticDemo: true,
  },
  {
    id: "DOM-SHOPEE-CTV",
    kind: "PhishingDomain",
    label: "ctv-shopee-vip.xyz",
    normalizedKey: "ctv-shopee-vip.xyz",
    baseRiskScore: 90,
    tags: ["TASK_PORTAL", "RISKY_TLD"],
    syntheticDemo: true,
  },
  {
    id: "DOM-FAKEBILL-TOOL",
    kind: "PhishingDomain",
    label: "taobill-nhanh.top",
    normalizedKey: "taobill-nhanh.top",
    baseRiskScore: 88,
    tags: ["FAKEBILL_GENERATOR"],
    syntheticDemo: true,
  },

  // === APK HASHES ===
  {
    id: "APK-VNEID-RAT-01",
    kind: "ApkHash",
    label: "sha256:9f82a4c1e0d7b3a2_vneid_rat_demo",
    normalizedKey: "sha256:9f82a4c1e0d7b3a2_vneid_rat_demo",
    baseRiskScore: 99,
    tags: ["BIND_ACCESSIBILITY_SERVICE", "READ_SMS", "SYSTEM_ALERT_WINDOW"],
    syntheticDemo: true,
  },

  // === PHONES (MÔ PHỎNG AN TOÀN ĐÃ CHE MỜ THEO NĐ 13) ===
  {
    id: "PHN-POLICE-01",
    kind: "Phone",
    label: "098***901",
    normalizedKey: "098***901",
    baseRiskScore: 92,
    tags: ["SPOOFED_POLICE_CALLER"],
    syntheticDemo: true,
  },
  {
    id: "PHN-CTV-02",
    kind: "Phone",
    label: "091***204",
    normalizedKey: "091***204",
    baseRiskScore: 86,
    tags: ["TELEGRAM_RECRUITER"],
    syntheticDemo: true,
  },
  {
    id: "PHN-SHIPPER-03",
    kind: "Phone",
    label: "036***558",
    normalizedKey: "036***558",
    baseRiskScore: 84,
    tags: ["FAKE_SHIPPER_COD"],
    syntheticDemo: true,
  },
  {
    id: "PHN-VOIP-DF-04",
    kind: "Phone",
    label: "+855***432",
    normalizedKey: "+855***432",
    baseRiskScore: 94,
    tags: ["FOREIGN_VOIP", "DEEPFAKE_CALLER"],
    syntheticDemo: true,
  },

  // === BANK ACCOUNTS (TÀI KHOẢN MULE ĐA TẦNG - MÔ PHỎNG) ===
  {
    id: "ACC-MULE-T1-A",
    kind: "BankAccount",
    label: "190***8801 (TCB-Mule-T1)",
    normalizedKey: "190***8801",
    baseRiskScore: 89,
    tags: ["TIER1_COLLECTOR", "VNEID_VICTIM_FUNDS"],
    syntheticDemo: true,
  },
  {
    id: "ACC-MULE-T1-B",
    kind: "BankAccount",
    label: "102***4412 (VCB-Mule-T1)",
    normalizedKey: "102***4412",
    baseRiskScore: 85,
    tags: ["TIER1_COLLECTOR", "CTV_DEPOSIT"],
    syntheticDemo: true,
  },
  {
    id: "ACC-MULE-T1-C",
    kind: "BankAccount",
    label: "088***7721 (MB-Mule-T1)",
    normalizedKey: "088***7721",
    baseRiskScore: 82,
    tags: ["TIER1_COLLECTOR", "DEEPFAKE_RECIPIENT"],
    syntheticDemo: true,
  },
  {
    id: "ACC-MULE-HUB-01",
    kind: "BankAccount",
    label: "220***9900 (Mule-Aggregator-Hub)",
    normalizedKey: "220***9900",
    baseRiskScore: 45, // Nút trung gian ban đầu điểm trung bình -> Risk Propagation sẽ đẩy lên HIGH/CRITICAL!
    tags: ["INTERMEDIARY_MULE", "MULTI_RING_BRIDGE"],
    syntheticDemo: true,
  },
  {
    id: "ACC-SMURF-SUB-1",
    kind: "BankAccount",
    label: "310***1101 (Smurf-9.5M-A)",
    normalizedKey: "310***1101",
    baseRiskScore: 40,
    tags: ["UNDER_10M_SPLIT", "RAPID_FAN_OUT"],
    syntheticDemo: true,
  },
  {
    id: "ACC-SMURF-SUB-2",
    kind: "BankAccount",
    label: "310***1102 (Smurf-9.8M-B)",
    normalizedKey: "310***1102",
    baseRiskScore: 40,
    tags: ["UNDER_10M_SPLIT", "RAPID_FAN_OUT"],
    syntheticDemo: true,
  },
  {
    id: "ACC-CASHOUT-OTC",
    kind: "BankAccount",
    label: "999***0008 (USDT-OTC-Cashout)",
    normalizedKey: "999***0008",
    baseRiskScore: 78,
    tags: ["CRYPTO_OTC_CASHOUT"],
    syntheticDemo: true,
  },
];

const SEED_EDGES: readonly ScamGraphEdge[] = [
  // Campaign 1: VNeID.apk RAT
  { from: "CAMP-VNEID-APK-2026", to: "PHN-POLICE-01", relation: "OPERATES", weight: 0.95, evidence: "Đầu số giả danh Công an điều hướng cài VNeID giả" },
  { from: "PHN-POLICE-01", to: "DOM-VNEID-VERIFY", relation: "DISTRIBUTES", weight: 0.95, evidence: "Gửi link giả mạo qua Zalo/SMS" },
  { from: "DOM-VNEID-VERIFY", to: "APK-VNEID-RAT-01", relation: "DISTRIBUTES", weight: 1.0, evidence: "Lưu trữ payload VNeID_Muc2.apk" },
  { from: "APK-VNEID-RAT-01", to: "ACC-MULE-T1-A", relation: "RECEIVES_FUNDS", weight: 0.92, evidence: "Tự động chuyển tiền nạn nhân về STK thu gom tầng 1" },
  { from: "ACC-MULE-T1-A", to: "ACC-MULE-HUB-01", relation: "TRANSFERS_TO_MULE", weight: 0.9, evidence: "Luân chuyển tiền trong vòng 90 giây" },

  // Campaign 2: CTV Shopee/TikTok
  { from: "CAMP-SHOPEE-CTV-2026", to: "PHN-CTV-02", relation: "OPERATES", weight: 0.92, evidence: "Nhắn tin mời làm CTV chốt đơn hoa hồng" },
  { from: "PHN-CTV-02", to: "DOM-SHOPEE-CTV", relation: "IMPERSONATES_VIA", weight: 0.9, evidence: "Điều hướng đăng ký gói VIP trên web giả" },
  { from: "DOM-SHOPEE-CTV", to: "ACC-MULE-T1-B", relation: "RECEIVES_FUNDS", weight: 0.93, evidence: "Nhận tiền nạp nhiệm vụ VIP" },
  { from: "ACC-MULE-T1-B", to: "ACC-MULE-HUB-01", relation: "TRANSFERS_TO_MULE", weight: 0.88, evidence: "Gom dòng tiền về cùng tài khoản Mule trung tâm" },

  // Campaign 3: Fake Bill & Shipper
  { from: "CAMP-FAKEBILL-SHIPPER-2026", to: "PHN-SHIPPER-03", relation: "OPERATES", weight: 0.9, evidence: "Gọi giả Shipper báo chuyển nhầm hội viên" },
  { from: "PHN-SHIPPER-03", to: "DOM-FAKEBILL-TOOL", relation: "SHARES_INFRASTRUCTURE", weight: 0.85, evidence: "Tạo ảnh biên lai giả gửi nạn nhân" },
  { from: "PHN-SHIPPER-03", to: "ACC-MULE-T1-B", relation: "RECEIVES_FUNDS", weight: 0.85, evidence: "Dùng chung STK thu hồi tiền hoàn" },

  // Campaign 4: Deepfake Video Call Loan
  { from: "CAMP-DEEPFAKE-LOAN-2026", to: "PHN-VOIP-DF-04", relation: "CALLED_FROM", weight: 0.95, evidence: "Gọi video call Deepfake 9 giây rồi tắt" },
  { from: "PHN-VOIP-DF-04", to: "ACC-MULE-T1-C", relation: "RECEIVES_FUNDS", weight: 0.94, evidence: "Ép chuyển tiền cấp cứu vào STK tên bạn" },
  { from: "ACC-MULE-T1-C", to: "ACC-MULE-HUB-01", relation: "TRANSFERS_TO_MULE", weight: 0.9, evidence: "Đẩy dòng tiền qua trục Mule trung gian" },

  // Campaign 5: Mule Smurfing < 10 triệu (QĐ 2345)
  { from: "CAMP-MULE-SMURFING-10M", to: "ACC-MULE-HUB-01", relation: "OPERATES", weight: 0.94, evidence: "Điều phối tách lệnh 9.5tr - 9.8tr né sinh trắc học" },
  { from: "ACC-MULE-HUB-01", to: "ACC-SMURF-SUB-1", relation: "TRANSFERS_TO_MULE", weight: 0.92, evidence: "Tách 4 giao dịch 9.500.000đ liên tiếp" },
  { from: "ACC-MULE-HUB-01", to: "ACC-SMURF-SUB-2", relation: "TRANSFERS_TO_MULE", weight: 0.92, evidence: "Tách 3 giao dịch 9.800.000đ liên tiếp" },
  { from: "ACC-SMURF-SUB-1", to: "ACC-CASHOUT-OTC", relation: "TRANSFERS_TO_MULE", weight: 0.9, evidence: "Quy đổi USDT qua kênh OTC không định danh" },
  { from: "ACC-SMURF-SUB-2", to: "ACC-CASHOUT-OTC", relation: "TRANSFERS_TO_MULE", weight: 0.9, evidence: "Quy đổi USDT qua kênh OTC không định danh" },
];

const nodeMap = new Map<string, ScamGraphNode>(SEED_NODES.map((n) => [n.id, n]));

function normalizeQueryTokens(raw: string): string[] {
  const trimmed = raw.trim().toLowerCase();
  const tokens = new Set<string>([trimmed]);
  // Tự động tạo dạng che mờ nếu người dùng nhập SĐT 10 số hoặc STK thật
  const digits = trimmed.replace(/\D/g, "");
  if (digits.length === 10 && digits.startsWith("0")) {
    tokens.add(maskPhone(digits).toLowerCase());
  }
  if (digits.length >= 6 && digits.length <= 19) {
    tokens.add(maskAccountNumber(digits).toLowerCase());
  }
  // Rút gọn domain từ URL nếu người dùng dán nguyên link
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      const host = new URL(trimmed).hostname.toLowerCase().replace(/^www\./, "");
      tokens.add(host);
    }
  } catch {
    // ignore
  }
  return Array.from(tokens);
}

function findSeedNode(query: string): ScamGraphNode | null {
  const candidates = normalizeQueryTokens(query);
  for (const node of SEED_NODES) {
    const idLower = node.id.toLowerCase();
    const keyLower = node.normalizedKey.toLowerCase();
    const labelLower = node.label.toLowerCase();
    if (
      candidates.some(
        (c) =>
          c.length >= 3 &&
          (idLower === c || keyLower === c || labelLower.includes(c) || c.includes(keyLower)),
      )
    ) {
      return node;
    }
  }
  return null;
}

/**
 * BFS Multi-Hop Tracing (2-3 bước) + Risk Propagation (lan truyền rủi ro từ nút độc hại).
 */
export function investigateScamGraph(req: GraphInvestigateRequest): GraphInvestigateResponse {
  const query = (req.query ?? "").trim();
  const maxHops = Math.min(3, Math.max(1, Math.round(req.maxHops ?? 3)));
  const seed = query ? findSeedNode(query) : null;

  if (!seed) {
    return {
      query,
      matchedSeedNodeId: null,
      maxHopsUsed: maxHops,
      propagatedRiskScore: 0,
      riskLevel: "LOW",
      verdict: "ALLOW",
      campaignNames: [],
      nodes: [],
      edges: [],
      hopSummary: {},
      investigationNotes: [
        "Thực thể chưa xuất hiện trong Đồ thị Tình báo Lừa đảo cục bộ. Tiếp tục kết hợp kiểm tra nội dung/URL.",
      ],
    };
  }

  // Xây danh sách kề vô hướng để truy vết cả 2 chiều (nạn nhân -> mule -> chiến dịch)
  const adjacency = new Map<string, Array<{ neighbor: string; edge: ScamGraphEdge }>>();
  for (const edge of SEED_EDGES) {
    if (!adjacency.has(edge.from)) adjacency.set(edge.from, []);
    if (!adjacency.has(edge.to)) adjacency.set(edge.to, []);
    adjacency.get(edge.from)!.push({ neighbor: edge.to, edge });
    adjacency.get(edge.to)!.push({ neighbor: edge.from, edge });
  }

  // BFS Multi-Hop
  const hopDist = new Map<string, number>([[seed.id, 0]]);
  const queue: string[] = [seed.id];
  const collectedEdges = new Map<string, ScamGraphEdge>();

  while (queue.length > 0) {
    const curr = queue.shift()!;
    const dist = hopDist.get(curr)!;
    if (dist >= maxHops) continue;

    for (const { neighbor, edge } of adjacency.get(curr) ?? []) {
      const edgeKey = `${edge.from}->${edge.to}:${edge.relation}`;
      collectedEdges.set(edgeKey, edge);
      if (!hopDist.has(neighbor)) {
        hopDist.set(neighbor, dist + 1);
        queue.push(neighbor);
      }
    }
  }

  // Risk Propagation (Iterative relaxation 3 vòng theo độ mạnh cạnh * hệ số suy hao 0.82)
  const DECAY = 0.82;
  const riskMap = new Map<string, number>();
  for (const id of hopDist.keys()) {
    riskMap.set(id, nodeMap.get(id)?.baseRiskScore ?? 0);
  }

  for (let iter = 0; iter < 3; iter++) {
    const nextRisk = new Map<string, number>(riskMap);
    for (const edge of collectedEdges.values()) {
      const rFrom = riskMap.get(edge.from);
      const rTo = riskMap.get(edge.to);
      if (rFrom !== undefined && rTo !== undefined) {
        const propTo = Math.round(rFrom * edge.weight * DECAY);
        const propFrom = Math.round(rTo * edge.weight * DECAY);
        if (propTo > (nextRisk.get(edge.to) ?? 0)) nextRisk.set(edge.to, propTo);
        if (propFrom > (nextRisk.get(edge.from) ?? 0)) nextRisk.set(edge.from, propFrom);
      }
    }
    for (const [k, v] of nextRisk.entries()) riskMap.set(k, v);
  }

  const nodes: InvestigatedGraphNode[] = [];
  const campaignNames: string[] = [];
  const hopSummary: Record<string, number> = {};

  for (const [id, hop] of hopDist.entries()) {
    const rawNode = nodeMap.get(id);
    if (!rawNode) continue;
    const pRisk = clampRiskScore(riskMap.get(id) ?? rawNode.baseRiskScore);
    nodes.push({
      ...rawNode,
      hopDistance: hop,
      propagatedRiskScore: pRisk,
    });
    hopSummary[`hop_${hop}`] = (hopSummary[`hop_${hop}`] ?? 0) + 1;
    if (rawNode.kind === "Campaign") {
      campaignNames.push(rawNode.label);
    }
  }

  nodes.sort((a, b) => a.hopDistance - b.hopDistance || b.propagatedRiskScore - a.propagatedRiskScore);

  const highRiskLinkedCount = nodes.filter((n) => n.id !== seed.id && n.baseRiskScore >= 85).length;
  const seedPropagated = riskMap.get(seed.id) ?? seed.baseRiskScore;
  const clusterBoost = highRiskLinkedCount >= 3 ? 10 : highRiskLinkedCount >= 1 ? 5 : 0;
  const propagatedRiskScore = clampRiskScore(Math.max(seed.baseRiskScore, seedPropagated) + clusterBoost);
  const riskLevel = riskLevelFromScore(propagatedRiskScore);
  const verdict: ActionVerdict =
    propagatedRiskScore >= 70 ? "BLOCK" : propagatedRiskScore >= 40 ? "WARN" : "ALLOW";

  const investigationNotes: string[] = [
    `Truy vết BFS ${maxHops} bước từ nút gốc '${seed.label}' phát hiện ${nodes.length} thực thể và ${collectedEdges.size} liên kết dòng tiền/hạ tầng.`,
  ];
  if (propagatedRiskScore > seed.baseRiskScore) {
    investigationNotes.push(
      `Lan truyền rủi ro (Risk Propagation): điểm rủi ro của '${seed.label}' tăng từ ${seed.baseRiskScore} lên ${propagatedRiskScore}/100 do liên đới trực tiếp với ${highRiskLinkedCount} nút độc hại.`,
    );
  }
  if (campaignNames.length > 0) {
    investigationNotes.push(`Liên đới chiến dịch đã xác định: ${campaignNames.join(" | ")}.`);
  }

  return {
    query,
    matchedSeedNodeId: seed.id,
    maxHopsUsed: maxHops,
    propagatedRiskScore,
    riskLevel,
    verdict,
    campaignNames,
    nodes,
    edges: Array.from(collectedEdges.values()),
    hopSummary,
    investigationNotes,
  };
}

export function listScamGraphCampaigns(): {
  totalNodes: number;
  totalEdges: number;
  campaigns: CampaignSummary[];
} {
  const sampleMap: Record<string, string[]> = {
    "CAMP-VNEID-APK-2026": ["vneid.login-verify.top", "098***901", "190***8801"],
    "CAMP-SHOPEE-CTV-2026": ["ctv-shopee-vip.xyz", "091***204", "102***4412"],
    "CAMP-FAKEBILL-SHIPPER-2026": ["taobill-nhanh.top", "036***558"],
    "CAMP-DEEPFAKE-LOAN-2026": ["+855***432", "088***7721"],
    "CAMP-MULE-SMURFING-10M": ["220***9900", "310***1101", "999***0008"],
  };

  const campaigns: CampaignSummary[] = SEED_NODES.filter((n) => n.kind === "Campaign").map((c, idx) => {
    const sub = investigateScamGraph({ query: c.id, maxHops: 2 });
    return {
      campaignId: c.id,
      name: c.label,
      tactic: c.tags.join(", "),
      severity: riskLevelFromScore(c.baseRiskScore),
      estimatedVictimsDemo: 120 + idx * 45,
      linkedEntityCount: sub.nodes.length,
      sampleQueries: sampleMap[c.id] ?? [c.id],
    };
  });

  return {
    totalNodes: SEED_NODES.length,
    totalEdges: SEED_EDGES.length,
    campaigns,
  };
}
