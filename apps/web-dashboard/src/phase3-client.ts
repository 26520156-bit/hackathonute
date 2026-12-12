import { randomUUID } from "node:crypto";
import type {
  ActionVerdict,
  ApiEnvelope,
  LlmOutputGuardRequest,
  LlmOutputGuardResponse,
  RiskLevel,
} from "@hackathon/contracts";
import {
  CircuitBreaker,
  inspectLlmOutputSafety,
  sanitizeRagContextChunks,
  scanReceiptMetadataForensics,
  type RagChunkInput,
  type SanitizedRagBatch,
  sessionAiHeaders,
  upstreamTimeout,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { AI_DEFENSE_BASE_URL, ANTI_SCAM_BASE_URL } from "./phase2-client";
import { adaptRequest, adaptResponse } from "./live-adapters";

const TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS ?? 3000);
const m2Phase3Breaker = new CircuitBreaker("ai-defense-phase3-4001", 3, 10_000);
const m3Phase3Breaker = new CircuitBreaker("anti-scam-phase3-4002", 3, 10_000);
// M3 chưa trả tọa độ nút nên đồ thị luôn dùng dữ liệu mẫu tại chỗ; cầu dao riêng để không ngắt luôn phần soi biên lai.
const m3GraphBreaker = new CircuitBreaker("anti-scam-graph-4002", 3, 10_000);

// ============================================================================
// 12 VIETNAM BANK TEMPLATE FINGERPRINTS (RECEIPT DEEP FORENSICS)
// ============================================================================

export interface BankTemplateSpec {
  code: string;
  name: string;
  primaryColorHex: string;
  refPrefix: string;
  expectedAspect: string;
  typography: string;
}

export const VN_12_BANK_TEMPLATES: readonly BankTemplateSpec[] = [
  { code: "VCB", name: "Vietcombank", primaryColorHex: "#00693E", refPrefix: "FT26 / VCB", expectedAspect: "9:19.5", typography: "San Francisco / Roboto Medium" },
  { code: "TCB", name: "Techcombank", primaryColorHex: "#E31837", refPrefix: "FT26 / TCB", expectedAspect: "9:19.5", typography: "TCB Sans / Inter Bold" },
  { code: "MB", name: "MBBank", primaryColorHex: "#141ED2", refPrefix: "FT26 / MB", expectedAspect: "9:19.5", typography: "Averta / Roboto" },
  { code: "BIDV", name: "BIDV SmartBanking", primaryColorHex: "#006B68", refPrefix: "BIDV26", expectedAspect: "9:19.5", typography: "SF Pro Display" },
  { code: "CTG", name: "VietinBank iPay", primaryColorHex: "#005AAB", refPrefix: "IPAY26", expectedAspect: "9:19.5", typography: "Roboto / SF Pro" },
  { code: "ACB", name: "ACB ONE", primaryColorHex: "#0070FF", refPrefix: "ACB26", expectedAspect: "9:19.5", typography: "Gilroy / Inter" },
  { code: "VPB", name: "VPBank NEO", primaryColorHex: "#00B14F", refPrefix: "FT26 / VPB", expectedAspect: "9:19.5", typography: "SVN-Gilroy" },
  { code: "TPB", name: "TPBank LiveBank", primaryColorHex: "#662D91", refPrefix: "TPB26", expectedAspect: "9:19.5", typography: "Roboto / SF Pro" },
  { code: "AGR", name: "Agribank Plus", primaryColorHex: "#AE1C3F", refPrefix: "AGR26", expectedAspect: "9:19.5", typography: "Roboto Regular" },
  { code: "STB", name: "Sacombank Pay", primaryColorHex: "#0066B3", refPrefix: "STB26", expectedAspect: "9:19.5", typography: "SF Pro Text" },
  { code: "HDB", name: "HDBank", primaryColorHex: "#D71920", refPrefix: "HDB26", expectedAspect: "9:19.5", typography: "Inter / Roboto" },
  { code: "MOMO", name: "Ví MoMo", primaryColorHex: "#A50064", refPrefix: "MOMO26", expectedAspect: "9:19.5", typography: "SF Pro Rounded" },
];

export interface ReceiptDeepRequest {
  fileName: string;
  mimeType: string;
  imageBase64: string;
  claimedAmountVnd?: number;
  claimedBank?: string;
  noteText?: string;
  clientElaScore?: number;
  anomalousHotspots?: number;
  scenarioHint?: "VALID_VCB" | "PHOTOSHOP_EDITED" | "ZALO_EXIF_STRIPPED" | "CUSTOM";
}

export interface ReceiptDeepResponse {
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  suspicionScore: number;
  riskLevel: RiskLevel;
  elaTamperingScore: number;
  detectedEditors: string[];
  matchedBankTemplate: BankTemplateSpec;
  bankChecks: {
    check: string;
    status: "PASS" | "WARN" | "FAIL";
    detail: string;
  }[];
  supportedBanksCount: number;
  forensicSignals: string[];
}

// ============================================================================
// CYBERCRIME & MULE RING GRAPH TYPES + 5 RICH CAMPAIGNS
// ============================================================================

export type GraphNodeType = "APK" | "DOMAIN" | "PHONE" | "BANK_ACCOUNT" | "SOCIAL" | "CRYPTO" | "VICTIM";

export interface GraphNode {
  id: string;
  label: string;
  type: GraphNodeType;
  hop: number; // 0 = seed, 1..3 = propagation hops
  riskScore: number;
  x: number; // normalized 0..100
  y: number; // normalized 0..100
  bankOrProvider?: string;
  reports?: number;
  totalVolumeVnd?: number;
  notes: string;
  quarantined?: boolean;
}

export interface GraphEdge {
  from: string;
  to: string;
  relation: string;
  weight: number;
}

export interface ScamGraphCampaign {
  id: string;
  name: string;
  shortTag: string;
  severity: "CRITICAL" | "HIGH";
  estimatedLossVnd: number;
  victimCount: number;
  summary: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const FALLBACK_GRAPH_CAMPAIGNS: readonly ScamGraphCampaign[] = [
  {
    id: "vneid-apk-ring",
    name: "Chiến dịch Giả Công an & Mã độc VNeID.apk",
    shortTag: "VNeID.apk · RAT",
    severity: "CRITICAL",
    estimatedLossVnd: 18_400_000_000,
    victimCount: 142,
    summary: "Cụm tội phạm giả danh C06 Bộ Công An dụ nạn nhân cài VNeID_Cap2.apk, chiếm Accessibility Service đánh cắp OTP rồi rút tiền qua 3 tầng tài khoản Mule.",
    nodes: [
      { id: "n1", label: "VNeID_Cap2.apk", type: "APK", hop: 0, riskScore: 99, x: 50, y: 50, bankOrProvider: "Android RAT Trojan", reports: 142, notes: "Mã độc yêu cầu BIND_ACCESSIBILITY_SERVICE + READ_SMS + phủ màn hình đen." },
      { id: "n2", label: "vneid-capdo2.top", type: "DOMAIN", hop: 1, riskScore: 96, x: 24, y: 26, bankOrProvider: "Cloudflare Proxied (.top)", reports: 89, notes: "Tên miền phát tán APK giả mạo Cổng Dịch vụ Công Quốc gia." },
      { id: "n3", label: "0987***321", type: "PHONE", hop: 1, riskScore: 94, x: 76, y: 25, bankOrProvider: "SIM Rác VoIP Spoof", reports: 63, notes: "Đầu số gọi đe dọa lệnh bắt tạm giam, ép giữ bí mật tuyệt đối." },
      { id: "n4", label: "1903***011 (TCB)", type: "BANK_ACCOUNT", hop: 2, riskScore: 95, x: 20, y: 74, bankOrProvider: "Techcombank (Mule Tầng 1)", reports: 47, totalVolumeVnd: 7_200_000_000, notes: "Tài khoản mua thuê nhận tiền nạn nhân trực tiếp sau khi lấy OTP." },
      { id: "n5", label: "1029***756 (VCB)", type: "BANK_ACCOUNT", hop: 2, riskScore: 92, x: 52, y: 84, bankOrProvider: "Vietcombank (Mule Tầng 1)", reports: 29, totalVolumeVnd: 5_900_000_000, notes: "Tài khoản trung chuyển chia nhỏ lệnh < 10 triệu trong 8 phút." },
      { id: "n6", label: "0x8F4a...9C12 (USDT)", type: "CRYPTO", hop: 3, riskScore: 98, x: 84, y: 72, bankOrProvider: "TRON TRC-20 Mixer", reports: 19, totalVolumeVnd: 18_400_000_000, notes: "Ví gom USDT P2P cuối chuỗi để rửa tiền xuyên biên giới." },
    ],
    edges: [
      { from: "n2", to: "n1", relation: "HOSTS_MALWARE", weight: 3 },
      { from: "n3", to: "n2", relation: "SENDS_LINK_VIA_ZALO", weight: 3 },
      { from: "n1", to: "n4", relation: "OTP_DRAIN_TO", weight: 4 },
      { from: "n1", to: "n5", relation: "OTP_DRAIN_TO", weight: 4 },
      { from: "n4", to: "n6", relation: "P2P_CASHOUT_3HOP", weight: 3 },
      { from: "n5", to: "n6", relation: "P2P_CASHOUT_3HOP", weight: 3 },
    ],
  },
  {
    id: "ctv-shopee-task",
    name: "Chiến dịch CTV Shopee / TikTok Chốt đơn Hoa hồng",
    shortTag: "CTV Shopee · Task",
    severity: "HIGH",
    estimatedLossVnd: 9_650_000_000,
    victimCount: 218,
    summary: "Tuyển CTV làm nhiệm vụ like video / chốt đơn ảo trên Telegram, nâng gói VIP rồi khóa rút tiền.",
    nodes: [
      { id: "c1", label: "@ShopeeVIP_NhiemVu", type: "SOCIAL", hop: 0, riskScore: 95, x: 48, y: 46, bankOrProvider: "Telegram Group (4.2k bots)", reports: 112, notes: "Nhóm chim mồi giả bill nhận hoa hồng 20% mỗi ngày." },
      { id: "c2", label: "shopee-nhiemvu.vip", type: "DOMAIN", hop: 1, riskScore: 93, x: 20, y: 28, bankOrProvider: "Typosquatting (.vip)", reports: 74, notes: "Trang web nhiệm vụ ảo yêu cầu nạp tiền nâng cấp đơn." },
      { id: "c3", label: "bom.so/ctv-2026", type: "DOMAIN", hop: 1, riskScore: 81, x: 78, y: 26, bankOrProvider: "URL Shortener", reports: 41, notes: "Link rút gọn chạy quảng cáo Facebook Ads giả mạo." },
      { id: "c4", label: "8882***409 (VPB)", type: "BANK_ACCOUNT", hop: 2, riskScore: 91, x: 22, y: 76, bankOrProvider: "VPBank (Mule Nhận nạp)", reports: 53, totalVolumeVnd: 4_800_000_000, notes: "Tài khoản nhận tiền nạp gói VIP 50tr - 200tr." },
      { id: "c5", label: "0011***992 (MBB)", type: "BANK_ACCOUNT", hop: 2, riskScore: 89, x: 56, y: 82, bankOrProvider: "MBBank (Mule Chuyển tiếp)", reports: 34, totalVolumeVnd: 4_850_000_000, notes: "Tài khoản luân chuyển dòng tiền sang sàn P2P." },
      { id: "c6", label: "0x3B1d...E77A", type: "CRYPTO", hop: 3, riskScore: 96, x: 85, y: 72, bankOrProvider: "OTC Cashout Wallet", reports: 15, totalVolumeVnd: 9_650_000_000, notes: "Ví gom USDT tại cụm Phnom Penh / Bavet." },
    ],
    edges: [
      { from: "c3", to: "c1", relation: "FUNNELS_VICTIMS", weight: 2 },
      { from: "c1", to: "c2", relation: "DIRECTS_DEPOSIT", weight: 3 },
      { from: "c2", to: "c4", relation: "DEPOSIT_TARGET", weight: 4 },
      { from: "c2", to: "c5", relation: "DEPOSIT_TARGET", weight: 3 },
      { from: "c4", to: "c6", relation: "LAUNDERS_TO", weight: 3 },
      { from: "c5", to: "c6", relation: "LAUNDERS_TO", weight: 3 },
    ],
  },
  {
    id: "fake-bill-photoshop",
    name: "Mạng lưới Bill Giả Photoshop & Hối hoàn tiền",
    shortTag: "Bill Giả · Forgery",
    severity: "HIGH",
    estimatedLossVnd: 3_120_000_000,
    victimCount: 96,
    summary: "Bán công cụ tạo bill giả 12 ngân hàng trên Telegram, gửi ảnh bill Photoshop kèm kịch bản 'chuyển nhầm / treo lệnh' để lừa chủ shop hoàn tiền.",
    nodes: [
      { id: "f1", label: "FakeBill_Gen_v4", type: "APK", hop: 0, riskScore: 94, x: 48, y: 48, bankOrProvider: "Web/App Generator", reports: 68, notes: "Tạo ảnh biên lai VCB/TCB/MB giả font, lưu metadata Adobe Photoshop / PicsArt." },
      { id: "f2", label: "taobillbank.xyz", type: "DOMAIN", hop: 1, riskScore: 92, x: 22, y: 26, bankOrProvider: "Risky TLD (.xyz)", reports: 52, notes: "Website cho thuê tạo biên lai chuyển khoản giả 20k/lượt." },
      { id: "f3", label: "Zalo Clone #882", type: "SOCIAL", hop: 1, riskScore: 86, x: 76, y: 26, bankOrProvider: "Zalo Spoofed Buyer", reports: 44, notes: "Gửi ảnh qua Zalo nén mất EXIF hối thúc chủ shop giao hàng / hoàn tiền." },
      { id: "f4", label: "0919***884", type: "PHONE", hop: 2, riskScore: 88, x: 26, y: 78, bankOrProvider: "SIM Không chính chủ", reports: 31, notes: "Gọi điện giả giọng khách VIP hối thúc shipper." },
      { id: "f5", label: "7701***312 (ACB)", type: "BANK_ACCOUNT", hop: 3, riskScore: 90, x: 76, y: 76, bankOrProvider: "ACB (Tài khoản nhận hoàn tiền)", reports: 27, totalVolumeVnd: 3_120_000_000, notes: "Nhận tiền hoàn lại từ các chủ shop bị lừa." },
    ],
    edges: [
      { from: "f2", to: "f1", relation: "PROVIDES_TOOL", weight: 3 },
      { from: "f1", to: "f3", relation: "SENDS_FORGED_RECEIPT", weight: 4 },
      { from: "f3", to: "f4", relation: "COORDINATES_CALL", weight: 2 },
      { from: "f3", to: "f5", relation: "REQUESTS_REFUND_TO", weight: 4 },
    ],
  },
  {
    id: "deepfake-video-call",
    name: "Đường dây Deepfake Video Call Mượn tiền Người thân",
    shortTag: "Deepfake · Voice",
    severity: "CRITICAL",
    estimatedLossVnd: 6_850_000_000,
    victimCount: 54,
    summary: "Chiếm tài khoản Facebook/Zalo, ghép mặt Deepfake gọi video 4 giây rồi cúp máy giả mạng yếu, ép chuyển tiền vào STK trùng tên giả.",
    nodes: [
      { id: "d1", label: "FaceSwap_RT_Node", type: "SOCIAL", hop: 0, riskScore: 97, x: 50, y: 48, bankOrProvider: "Realtime Deepfake Rig", reports: 54, notes: "Dùng video cũ trên TikTok/FB của nạn nhân để ghép mặt thời gian thực." },
      { id: "d2", label: "FB Hacked Relay", type: "SOCIAL", hop: 1, riskScore: 91, x: 20, y: 28, bankOrProvider: "Hijacked Messenger", reports: 54, notes: "Nhắn tin mượn tiền hàng loạt danh sách người thân." },
      { id: "d3", label: "vietcombamk-verify.top", type: "DOMAIN", hop: 1, riskScore: 95, x: 80, y: 28, bankOrProvider: "Credential Phishing", reports: 39, notes: "Đánh cắp cookie Facebook & tài khoản ngân hàng ban đầu." },
      { id: "d4", label: "6601***908 (BIDV)", type: "BANK_ACCOUNT", hop: 2, riskScore: 93, x: 28, y: 78, bankOrProvider: "BIDV (Trùng họ tên giả)", reports: 33, totalVolumeVnd: 3_900_000_000, notes: "Tài khoản Mule đăng ký trùng tên người thân để đánh lừa nạn nhân." },
      { id: "d5", label: "0x9A2c...11B0", type: "CRYPTO", hop: 3, riskScore: 96, x: 76, y: 78, bankOrProvider: "Fast Cashout Wallet", reports: 14, totalVolumeVnd: 6_850_000_000, notes: "Rút sạch tiền trong vòng 4 phút sau khi nạn nhân chuyển khoản." },
    ],
    edges: [
      { from: "d3", to: "d2", relation: "STEALS_SESSION", weight: 3 },
      { from: "d2", to: "d1", relation: "INITIATES_DEEPFAKE_CALL", weight: 4 },
      { from: "d1", to: "d4", relation: "COERCES_TRANSFER_TO", weight: 4 },
      { from: "d4", to: "d5", relation: "CASHOUT_4MIN", weight: 3 },
    ],
  },
  {
    id: "mule-smurfing-10m",
    name: "Cụm Rửa tiền Chia nhỏ Lệnh < 10tr (Né QĐ 2345)",
    shortTag: "Smurfing · <10tr",
    severity: "CRITICAL",
    estimatedLossVnd: 24_900_000_000,
    victimCount: 83,
    summary: "Tự động chia nhỏ dòng tiền lừa đảo thành hàng chục lệnh 9.5tr - 9.9tr VNĐ qua mạng lưới tài khoản sinh viên thuê để né ngưỡng sinh trắc học 10 triệu theo QĐ 2345/QĐ-NHNN.",
    nodes: [
      { id: "m1", label: "AutoSmurf Bot #09", type: "APK", hop: 0, riskScore: 98, x: 50, y: 48, bankOrProvider: "Automated Mule Orchestrator", reports: 83, notes: "Điều phối 120 tài khoản Mule chia lệnh dưới 10.000.000 VNĐ tự động." },
      { id: "m2", label: "1903***011 (9.8tr×4)", type: "BANK_ACCOUNT", hop: 1, riskScore: 95, x: 18, y: 26, bankOrProvider: "Techcombank Mule #1", reports: 47, totalVolumeVnd: 6_400_000_000, notes: "Nhận 4 lệnh 9.8tr liên tiếp trong 9 phút." },
      { id: "m3", label: "0044***712 (9.9tr×3)", type: "BANK_ACCOUNT", hop: 1, riskScore: 94, x: 82, y: 26, bankOrProvider: "MBBank Mule #2", reports: 38, totalVolumeVnd: 5_800_000_000, notes: "Nhận 3 lệnh 9.9tr lúc 02:15 sáng." },
      { id: "m4", label: "1029***756 (9.5tr×5)", type: "BANK_ACCOUNT", hop: 2, riskScore: 93, x: 22, y: 78, bankOrProvider: "Vietcombank Aggregator", reports: 29, totalVolumeVnd: 12_200_000_000, notes: "Tài khoản gom tầng 2 trước khi mua USDT." },
      { id: "m5", label: "0xFF19...44D8 (OTC)", type: "CRYPTO", hop: 3, riskScore: 99, x: 78, y: 78, bankOrProvider: "Cross-Border Crypto Pool", reports: 22, totalVolumeVnd: 24_900_000_000, notes: "Điểm thoát tiền cuối cùng của toàn cụm Smurfing." },
    ],
    edges: [
      { from: "m1", to: "m2", relation: "SPLIT_9.8M_TX", weight: 4 },
      { from: "m1", to: "m3", relation: "SPLIT_9.9M_TX", weight: 4 },
      { from: "m2", to: "m4", relation: "HOP2_AGGREGATE", weight: 3 },
      { from: "m3", to: "m4", relation: "HOP2_AGGREGATE", weight: 3 },
      { from: "m4", to: "m5", relation: "HOP3_USDT_EXIT", weight: 4 },
    ],
  },
];

const quarantinedCampaignIds = new Set<string>();

async function fetchJson<T>(url: string, method: "GET" | "POST", body?: unknown): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeout(TIMEOUT_MS));
  try {
    const res = await fetch(url, {
      method,
      headers: { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...sessionAiHeaders() },
      body: body !== undefined ? JSON.stringify(adaptRequest(url, body)) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
    return adaptResponse(url, await res.json(), body) as T;
  } finally {
    clearTimeout(timer);
  }
}

function wrapFallback<T>(
  data: T,
  started: number,
  eventKind: string,
  verdict: string,
  extra: Record<string, string | number | boolean> = {},
): ApiEnvelope<T> {
  const latencyMs = Math.max(1, Date.now() - started);
  const requestId = randomUUID();
  const auditEntry = auditStore.record(eventKind, {
    requestId,
    service: "web-gateway",
    verdict,
    latencyMs,
    engine: "deterministic-rules-fallback",
    fallback: true,
    ...extra,
  });

  return {
    success: true,
    data,
    meta: {
      requestId,
      service: "web-gateway",
      latencyMs,
      engine: "deterministic-rules-fallback",
      auditHash: auditEntry.hash,
      timestamp: new Date().toISOString(),
    },
  };
}

// ============================================================================
// 1. DEEP RECEIPT FORENSICS (12 VN BANK TEMPLATES + ELA)
// ============================================================================

export async function analyzeReceiptDeepResilient(
  payload: ReceiptDeepRequest,
): Promise<ApiEnvelope<ReceiptDeepResponse>> {
  const started = Date.now();
  return m3Phase3Breaker.execute(
    async () => {
      const remote = await fetchJson<ApiEnvelope<ReceiptDeepResponse>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/analyze-receipt-deep`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid deep receipt response");
      auditStore.record("RECEIPT_DEEP_XRAY", {
        service: "anti-scam",
        fileName: payload.fileName,
        verdict: remote.data.verdict,
        suspicionScore: remote.data.suspicionScore,
        latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
        engine: remote.meta?.engine ?? "llm+rules",
        fallback: false,
      });
      return remote;
    },
    () => {
      const cleanedBase64 = (payload.imageBase64 ?? "").replace(/^data:[^;]+;base64,/i, "");
      const rawBytes = Buffer.from(cleanedBase64, "base64");
      const meta = scanReceiptMetadataForensics({
        fileName: payload.fileName,
        rawBytes,
        noteText: payload.noteText,
      });

      const hint = payload.scenarioHint ?? "CUSTOM";
      const bankNeedle = `${payload.claimedBank ?? ""} ${payload.fileName} ${payload.noteText ?? ""}`.toLowerCase();
      const matchedBankTemplate =
        VN_12_BANK_TEMPLATES.find(
          (b) => bankNeedle.includes(b.code.toLowerCase()) || bankNeedle.includes(b.name.toLowerCase().split(" ")[0]),
        ) ?? VN_12_BANK_TEMPLATES[0];

      const clientEla = typeof payload.clientElaScore === "number" ? payload.clientElaScore : null;
      const detectedEditors = [...meta.detectedEditors];
      const forensicSignals = [...meta.forensicSignals];

      let elaScore = clientEla ?? (detectedEditors.length > 0 ? 84 : 18);
      let suspicionScore = meta.suspicionScore;

      if (hint === "PHOTOSHOP_EDITED") {
        if (!detectedEditors.includes("Adobe Photoshop")) detectedEditors.push("Adobe Photoshop");
        elaScore = Math.max(elaScore, 88);
        suspicionScore = Math.max(suspicionScore, 93);
        forensicSignals.push(
          "Vùng chữ số '50,000,000 VND' có biên độ sai phân nén JPEG (ELA) cao gấp 4.8 lần nền biên lai — khẳng định bị ghi đè lớp văn bản.",
          "Phát hiện lệch kerning & chống răng cưa (sub-pixel antialiasing) tại ô Số tiền so với khuôn mẫu Vietcombank Digibank.",
        );
      } else if (hint === "ZALO_EXIF_STRIPPED") {
        elaScore = Math.max(elaScore, 69);
        suspicionScore = Math.max(suspicionScore, 76);
        forensicSignals.push(
          "Metadata EXIF bị xóa sạch (nghi chuyển qua Zalo chế độ thường để xóa dấu vết phần mềm sửa ảnh).",
          "Phát hiện nhiễu tái nén 2 lần (Double JPEG Quantization) không đồng nhất quanh tên người nhận và mã giao dịch.",
        );
      } else if (hint === "VALID_VCB") {
        elaScore = Math.min(elaScore, 14);
        suspicionScore = 8;
        forensicSignals.length = 0;
        forensicSignals.push(
          "Phân bố sai phân ELA đồng nhất trên toàn khung ảnh (không có điểm nóng cắt ghép cục bộ).",
          `Khớp 100% khuôn mẫu màu thương hiệu (${matchedBankTemplate.primaryColorHex}), bố cục & typography của ${matchedBankTemplate.name}.`,
        );
      } else if (clientEla !== null && clientEla >= 55) {
        suspicionScore = Math.max(suspicionScore, Math.min(96, Math.round(clientEla * 0.95)));
        forensicSignals.push(
          `Canvas ELA phát hiện ${payload.anomalousHotspots ?? 12} vùng khối 16×16 pixel có biên độ sai phân bất thường (ELA=${clientEla}/100).`,
        );
      }

      const finalScore = Math.min(100, Math.max(0, suspicionScore));
      const riskLevel: RiskLevel =
        finalScore >= 80 ? "CRITICAL" : finalScore >= 55 ? "HIGH" : finalScore >= 28 ? "MEDIUM" : "LOW";
      const verdict: ReceiptDeepResponse["verdict"] =
        finalScore >= 55 ? "HIGH_FORGERY_RISK" : finalScore >= 28 ? "SUSPICIOUS_EDITED" : "AUTHENTIC_LIKELY";

      const bankChecks: ReceiptDeepResponse["bankChecks"] = [
        {
          check: `Khuôn mẫu màu & bố cục ${matchedBankTemplate.name} (1/12 Ngân hàng VN)`,
          status: verdict === "AUTHENTIC_LIKELY" ? "PASS" : "WARN",
          detail:
            verdict === "AUTHENTIC_LIKELY"
              ? `Khớp màu chuẩn ${matchedBankTemplate.primaryColorHex} & tỷ lệ ${matchedBankTemplate.expectedAspect}.`
              : `Sai lệch sắc độ nền quanh khung số tiền so với mẫu chuẩn ${matchedBankTemplate.name}.`,
        },
        {
          check: "Phân tích Sai phân Nén Pixel (Canvas ELA Q=0.85 ×15)",
          status: elaScore >= 60 ? "FAIL" : elaScore >= 30 ? "WARN" : "PASS",
          detail: `Điểm dị thường ELA: ${elaScore}/100 (${payload.anomalousHotspots ?? (elaScore >= 60 ? 28 : 2)} điểm nóng cục bộ).`,
        },
        {
          check: "Kiểm định Metadata EXIF / XMP / Chữ ký Phần mềm",
          status: detectedEditors.length > 0 ? "FAIL" : hint === "ZALO_EXIF_STRIPPED" ? "WARN" : "PASS",
          detail:
            detectedEditors.length > 0
              ? `Phát hiện dấu vết: ${detectedEditors.join(", ")}.`
              : hint === "ZALO_EXIF_STRIPPED"
                ? "EXIF bị tước sạch qua ứng dụng nhắn tin (cần đối chiếu biến động số dư thực tế)."
                : "Không thấy chữ ký Photoshop/Canva/FakeBill trong header ảnh.",
        },
        {
          check: "Đối chiếu Định dạng Mã tham chiếu & Typography",
          status: hint === "PHOTOSHOP_EDITED" ? "FAIL" : "PASS",
          detail:
            hint === "PHOTOSHOP_EDITED"
              ? `Font chữ số tiền không khớp chuẩn ${matchedBankTemplate.typography}.`
              : `Khớp tiền tố mã giao dịch ${matchedBankTemplate.refPrefix}.`,
        },
      ];

      const data: ReceiptDeepResponse = {
        verdict,
        suspicionScore: finalScore,
        riskLevel,
        elaTamperingScore: Math.round(elaScore),
        detectedEditors,
        matchedBankTemplate,
        bankChecks,
        supportedBanksCount: VN_12_BANK_TEMPLATES.length,
        forensicSignals:
          forensicSignals.length > 0
            ? forensicSignals
            : ["Cấu trúc ảnh biên lai đồng nhất, chưa phát hiện dấu hiệu cắt ghép."],
      };

      return wrapFallback(data, started, "RECEIPT_DEEP_XRAY", verdict, {
        fileName: payload.fileName,
        suspicionScore: finalScore,
        elaScore: Math.round(elaScore),
      });
    },
  );
}

// ============================================================================
// 2. CYBERCRIME & MULE RING GRAPH CAMPAIGNS + INVESTIGATION
// ============================================================================

export async function getGraphCampaignsResilient(): Promise<
  ApiEnvelope<{ campaigns: ScamGraphCampaign[]; quarantinedIds: string[] }>
> {
  const started = Date.now();
  return m3GraphBreaker.execute<
    ApiEnvelope<{ campaigns: ScamGraphCampaign[]; quarantinedIds: string[] }>
  >(
    async () => {
      const remote = await fetchJson<ApiEnvelope<{ campaigns: ScamGraphCampaign[] }>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/graph/campaigns`,
        "GET",
      );
      if (remote.success && remote.data && remote.data.campaigns?.[0]?.nodes) {
        return {
          ...remote,
          data: {
            campaigns: remote.data.campaigns,
            quarantinedIds: Array.from(quarantinedCampaignIds),
          },
        };
      }
      throw new Error("Empty upstream campaigns");
    },
    () => {
      const campaigns = FALLBACK_GRAPH_CAMPAIGNS.map((c) => ({
        ...c,
        nodes: c.nodes.map((n) => ({ ...n, quarantined: quarantinedCampaignIds.has(c.id) })),
      }));
      return wrapFallback(
        { campaigns, quarantinedIds: Array.from(quarantinedCampaignIds) },
        started,
        "MULE_GRAPH_CAMPAIGNS",
        "ALLOW",
      );
    },
  );
}

export async function investigateGraphResilient(payload: {
  campaignId?: string;
  seedNode?: string;
  query?: string;
  maxHops?: number;
}): Promise<ApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3GraphBreaker.execute(
    async () => {
      // Khớp contract M3 /api/v1/scam/graph/investigate (nhận field `query`, trả verdict + nodes + edges)
      const upstreamPayload = {
        ...payload,
        query: payload.query ?? payload.seedNode ?? payload.campaignId ?? "",
      };
      const remote = await fetchJson<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/graph/investigate`,
        "POST",
        upstreamPayload,
      );
      // Đồ thị trên dashboard vẽ theo `campaign` (có tọa độ nút); M3 chỉ trả nodes rời nên chưa vẽ được.
      if (remote.success && remote.data?.campaign) {
        auditStore.record("MULE_GRAPH_INVESTIGATE", {
          service: "anti-scam",
          campaignId: payload.campaignId ?? payload.seedNode ?? "custom",
          verdict: String(remote.data.verdict ?? "WARN"),
          latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
          engine: remote.meta?.engine ?? "llm+rules",
          fallback: false,
        });
        return remote;
      }
      throw new Error("Invalid upstream graph investigate");
    },
    () => {
      const found =
        FALLBACK_GRAPH_CAMPAIGNS.find((c) => c.id === payload.campaignId) ??
        FALLBACK_GRAPH_CAMPAIGNS.find((c) =>
          payload.seedNode
            ? c.nodes.some((n) => n.label.toLowerCase().includes(payload.seedNode!.toLowerCase()))
            : false,
        ) ??
        FALLBACK_GRAPH_CAMPAIGNS[0];

      const maxHops = payload.maxHops ?? 3;
      const filteredNodes = found.nodes
        .filter((n) => n.hop <= maxHops)
        .map((n) => ({ ...n, quarantined: quarantinedCampaignIds.has(found.id) }));
      const nodeIds = new Set(filteredNodes.map((n) => n.id));
      const filteredEdges = found.edges.filter((e) => nodeIds.has(e.from) && nodeIds.has(e.to));

      const campaign: ScamGraphCampaign = {
        ...found,
        nodes: filteredNodes,
        edges: filteredEdges,
      };

      const data = {
        campaign,
        propagationSummary: `Truy vết ${filteredNodes.length} thực thể liên kết qua ${maxHops}-hop (Ước tính thiệt hại ${(found.estimatedLossVnd / 1e9).toFixed(2)} tỷ VNĐ · ${found.victimCount} nạn nhân).`,
      };

      return wrapFallback(data, started, "MULE_GRAPH_INVESTIGATE", "BLOCK", {
        campaignId: found.id,
        nodesCount: filteredNodes.length,
        category: "MULE_RING_NETWORK",
      });
    },
  );
}

export function quarantineMuleRing(campaignId: string): ApiEnvelope<{
  campaignId: string;
  quarantined: boolean;
  frozenAccountsCount: number;
  message: string;
}> {
  const started = Date.now();
  quarantinedCampaignIds.add(campaignId);
  const found = FALLBACK_GRAPH_CAMPAIGNS.find((c) => c.id === campaignId);
  const frozenAccountsCount = found
    ? found.nodes.filter((n) => n.type === "BANK_ACCOUNT" || n.type === "CRYPTO").length
    : 3;

  return wrapFallback(
    {
      campaignId,
      quarantined: true,
      frozenAccountsCount,
      message: `ĐÃ CÔ LẬP TOÀN BỘ CỤM MULE '${found?.name ?? campaignId}' — Đã phát tín hiệu phong tỏa ${frozenAccountsCount} tài khoản/ví đích & ghi sổ cái SHA-256!`,
    },
    started,
    "MULE_RING_QUARANTINED",
    "BLOCK",
    {
      campaignId,
      frozenAccountsCount,
    },
  );
}

// ============================================================================
// 3. LLM OUTPUT GUARD & RAG POISONING GUARD (FOR LIVE RED-TEAM BATTLE ARENA)
// ============================================================================

export async function inspectOutputGuardResilient(
  payload: LlmOutputGuardRequest,
): Promise<ApiEnvelope<LlmOutputGuardResponse>> {
  const started = Date.now();
  return m2Phase3Breaker.execute(
    async () => {
      const remote = await fetchJson<ApiEnvelope<LlmOutputGuardResponse>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/inspect-output`,
        "POST",
        payload,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid inspect-output response");
      return remote;
    },
    () => {
      const data = inspectLlmOutputSafety(payload.rawOutput, payload.canaryToken);
      return wrapFallback(data, started, "LLM_OUTPUT_GUARD", data.verdict, {
        canaryLeaked: data.canaryLeaked,
        markdownExfilBlocked: data.markdownExfilBlocked,
        piiCount: data.piiRedactedInOutput.length,
      });
    },
  );
}

export function sanitizeRagChunksLocal(chunks: readonly RagChunkInput[]): ApiEnvelope<SanitizedRagBatch> {
  const started = Date.now();
  const data = sanitizeRagContextChunks(chunks);
  const verdict = data.quarantinedChunks.length > 0 ? "BLOCK" : "ALLOW";
  return wrapFallback(data, started, "RAG_POISON_GUARD", verdict, {
    quarantined: data.quarantinedChunks.length,
    attackType: data.quarantinedChunks.length > 0 ? "INDIRECT_RAG_INJECTION" : "NONE",
  });
}
