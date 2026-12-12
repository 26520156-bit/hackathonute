import { createHash, randomUUID } from "node:crypto";
import type { ActionVerdict, ApiEnvelope, RiskLevel } from "@hackathon/contracts";
import {
  CircuitBreaker,
  analyzeScamMessageBaseline,
  canonicalJson,
  maskAccountNumber,
  normalizeForRules,
  sha256HexSync,
  sessionAiHeaders,
  upstreamTimeout,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { ANTI_SCAM_BASE_URL } from "./phase2-client";
import type { GatewayApiEnvelope } from "./phase6-client";

const TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS ?? 3000);
const m3P7Breaker = new CircuitBreaker("anti-scam-phase7-4002", 3, 10_000);

async function fetchUpstream<T>(
  url: string,
  method: "GET" | "POST",
  body?: unknown,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeout(TIMEOUT_MS));
  try {
    const res = await fetch(url, {
      method,
      headers: { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...sessionAiHeaders() },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
    return (await res.json()) as T;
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
): GatewayApiEnvelope<T> {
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
    viaLiveService: false,
    upstreamTarget: ":4002",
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

function tagLive<T>(
  remote: ApiEnvelope<T>,
  eventKind: string,
  verdict: string,
  started: number,
): GatewayApiEnvelope<T> {
  const auditEntry = auditStore.record(eventKind, {
    service: "anti-scam",
    verdict,
    latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
    engine: remote.meta?.engine ?? "llm+rules",
    fallback: false,
  });
  return {
    ...remote,
    viaLiveService: true,
    upstreamTarget: ":4002",
    meta: {
      ...remote.meta,
      auditHash: remote.meta?.auditHash ?? auditEntry.hash,
    },
  };
}

// ============================================================================
// 1. RFC 6962 MERKLE EVIDENCE TREE & AUDIT INCLUSION PROOF
// ============================================================================

function rfc6962LeafHash(buf: Buffer): string {
  return createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), buf])).digest("hex");
}

function rfc6962NodeHash(leftHex: string, rightHex: string): string {
  return createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x01]), Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")]))
    .digest("hex");
}

const MERKLE_DOSSIER_LEAVES = [
  { id: "EV-00", label: "Hồ sơ #0 · Giả Công an VNeID.apk", payload: "A05-EV00|acct=990000000101|loss=29500000|apk=vneid-capnhat.example" },
  { id: "EV-01", label: "Hồ sơ #1 · Bill Giả Photoshop 50tr", payload: "A05-EV01|acct=990000000102|loss=50000000|ela=92|editor=Photoshop" },
  { id: "EV-02", label: "Hồ sơ #2 · Deepfake Video 30tr", payload: "A05-EV02|phone=0600000101|loss=30000000|deepfake=FaceSwapRT" },
  { id: "EV-03", label: "Hồ sơ #3 · Smurfing 3×9.8tr QĐ2345", payload: "A05-EV03|acct=990000000101|loss=29400000|pattern=SMURFING_10M" },
];

export async function merkleProofResilient(payload: {
  leafIndex?: number;
  flipBit?: boolean;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/crypto/merkle-proof`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && remote.data.rootHash) {
        return tagLive(remote, "RFC6962_MERKLE_PROOF", payload.flipBit ? "BLOCK" : "ALLOW", started);
      }
      throw new Error("Invalid merkle-proof response");
    },
    () => {
      const idx = Math.max(0, Math.min(3, Number(payload.leafIndex ?? 0)));
      const flipBit = Boolean(payload.flipBit);

      const expectedLeafHashes = MERKLE_DOSSIER_LEAVES.map((l) => rfc6962LeafHash(Buffer.from(l.payload, "utf8")));
      const expectedN01 = rfc6962NodeHash(expectedLeafHashes[0], expectedLeafHashes[1]);
      const expectedN23 = rfc6962NodeHash(expectedLeafHashes[2], expectedLeafHashes[3]);
      const expectedRoot = rfc6962NodeHash(expectedN01, expectedN23);

      const currentLeafHashes = MERKLE_DOSSIER_LEAVES.map((l, i) => {
        const buf = Buffer.from(l.payload, "utf8");
        if (flipBit && i === idx) {
          buf[0] = buf[0] ^ 0x01; // Real 1-bit flip!
        }
        return rfc6962LeafHash(buf);
      });
      const currentN01 = rfc6962NodeHash(currentLeafHashes[0], currentLeafHashes[1]);
      const currentN23 = rfc6962NodeHash(currentLeafHashes[2], currentLeafHashes[3]);
      const currentRoot = rfc6962NodeHash(currentN01, currentN23);

      const siblingLeafIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
      const parentId = idx < 2 ? "node-01" : "node-23";
      const siblingParentId = idx < 2 ? "node-23" : "node-01";

      const proofVerified = currentRoot === expectedRoot;
      const tamperedNodeIds = proofVerified ? [] : [`leaf-${idx}`, parentId, "root"];

      return wrapFallback(
        {
          standard: "RFC 6962 (SHA-256 Domain Separation: 0x00 Leaf / 0x01 Node)",
          selectedLeafIndex: idx,
          flipBitApplied: flipBit,
          proofVerified,
          verdict: proofVerified ? "VERIFIED_INCLUSION" : "TAMPER_DETECTED_ROOT_MISMATCH",
          expectedRoot,
          rootHash: currentRoot,
          leaves: MERKLE_DOSSIER_LEAVES.map((l, i) => ({
            nodeId: `leaf-${i}`,
            id: l.id,
            label: l.label,
            hash: currentLeafHashes[i],
            expectedHash: expectedLeafHashes[i],
            tampered: currentLeafHashes[i] !== expectedLeafHashes[i],
          })),
          internalNodes: [
            { nodeId: "node-01", label: "H(0x01 || L0 || L1)", hash: currentN01, expectedHash: expectedN01, tampered: currentN01 !== expectedN01 },
            { nodeId: "node-23", label: "H(0x01 || L2 || L3)", hash: currentN23, expectedHash: expectedN23, tampered: currentN23 !== expectedN23 },
          ],
          auditProofPathIds: [`leaf-${idx}`, `leaf-${siblingLeafIdx}`, parentId, siblingParentId, "root"],
          tamperedNodeIds,
          auditSteps: [
            `Bước 1: Tính Leaf Hash L${idx} = SHA-256(0x00 || Dossier_${idx}) = ${currentLeafHashes[idx].slice(0, 16)}…`,
            `Bước 2: Ghép anh em L${siblingLeafIdx} (${currentLeafHashes[siblingLeafIdx].slice(0, 16)}…) → ${parentId.toUpperCase()}`,
            `Bước 3: Ghép nhánh đối diện ${siblingParentId.toUpperCase()} → Merkle Root = ${currentRoot.slice(0, 16)}…`,
            proofVerified
              ? "✅ KẾT LUẬN: Merkle Root khớp 100% chữ ký niêm phong — Chứng cứ bất biến trước tòa!"
              : "🚨 BÁO ĐỘNG ĐỎ: Lật 1 bit ở nút lá làm hiệu ứng tuyết lở (Avalanche Effect) phá vỡ toàn bộ đường lên Merkle Root!",
          ],
        },
        started,
        "RFC6962_MERKLE_PROOF",
        proofVerified ? "ALLOW" : "BLOCK",
        { leafIndex: idx, flipBit },
      );
    },
  );
}

// ============================================================================
// 2. CROSS-BANK BLOOM FILTER PSI (256-BIT ZERO-PII INTERSECTION)
// ============================================================================

const BLOOM_SIZE = 256;
const BLOOM_K = 4;

function bloomPositions(account: string): number[] {
  const clean = account.replace(/\D/g, "") || account.trim();
  const pos: number[] = [];
  for (let k = 0; k < BLOOM_K; k++) {
    const h = sha256HexSync(`VN_CROSSBANK_PSI_2026:k=${k}:${clean}`);
    pos.push(parseInt(h.slice(0, 8), 16) % BLOOM_SIZE);
  }
  return pos;
}

const BANK_MULE_SETS: Record<string, string[]> = {
  Vietcombank: ["990000000101", "990000000202", "990000000303", "990000000404"],
  MBBank: ["990000000101", "990000000202", "990000000505", "990000000606"],
  Techcombank: ["990000000101", "990000000303", "990000000707", "990000000808"],
};

export async function bloomPsiResilient(payload: {
  queryAccount?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/crypto/bloom-psi`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && Array.isArray(remote.data.intersectionBits)) {
        return tagLive(remote, "CROSS_BANK_BLOOM_PSI", "ALLOW", started);
      }
      throw new Error("Invalid bloom-psi response");
    },
    () => {
      const queryAccount = (payload.queryAccount || "990000000101").trim();
      const queryPositions = bloomPositions(queryAccount);

      const bankBitsets: Record<string, number[]> = {};
      const matchedBanks: string[] = [];

      for (const [bank, accounts] of Object.entries(BANK_MULE_SETS)) {
        const bits = new Array<number>(BLOOM_SIZE).fill(0);
        for (const acc of accounts) {
          for (const p of bloomPositions(acc)) bits[p] = 1;
        }
        bankBitsets[bank] = bits;
        if (queryPositions.every((p) => bits[p] === 1)) {
          matchedBanks.push(bank);
        }
      }

      const intersectionBits = new Array<number>(BLOOM_SIZE).fill(0);
      const unionBits = new Array<number>(BLOOM_SIZE).fill(0);
      for (let i = 0; i < BLOOM_SIZE; i++) {
        const inAll =
          bankBitsets.Vietcombank[i] === 1 &&
          bankBitsets.MBBank[i] === 1 &&
          bankBitsets.Techcombank[i] === 1;
        intersectionBits[i] = inAll ? 1 : 0;
        unionBits[i] =
          bankBitsets.Vietcombank[i] | bankBitsets.MBBank[i] | bankBitsets.Techcombank[i];
      }

      const isCrossBankMule = matchedBanks.length >= 2;
      return wrapFallback(
        {
          verdict: isCrossBankMule ? "BLOCK" : matchedBanks.length === 1 ? "WARN" : "ALLOW",
          bitSize: BLOOM_SIZE,
          hashFunctionsK: BLOOM_K,
          rawCustomerPiiExposedBytes: 0,
          queryAccountMasked: maskAccountNumber(queryAccount),
          queryPositions,
          matchedBanks,
          banks: Object.keys(BANK_MULE_SETS),
          bankBitsets,
          unionBits,
          intersectionBits,
          summary: isCrossBankMule
            ? `🚨 TRÙNG KHỚP MULE LIÊN NGÂN HÀNG (${matchedBanks.join(" ∩ ")}) qua ${BLOOM_K} vị trí băm [${queryPositions.join(", ")}] — 0% dữ liệu khách hàng thô bị chia sẻ!`
            : `Tài khoản ${maskAccountNumber(queryAccount)} chưa trùng giao cắt liên ngân hàng (0% PII thô bị lộ).`,
        },
        started,
        "CROSS_BANK_BLOOM_PSI",
        isCrossBankMule ? "BLOCK" : "ALLOW",
        { matchedBanksCount: matchedBanks.length },
      );
    },
  );
}

// ============================================================================
// 3. MONEY LAUNDERING FLOW ANALYZER (FAN-IN, PASS-THROUGH <5m, CIRCULAR WASH vs PAYROLL)
// ============================================================================

export async function analyzeLedgerFlowResilient(payload: {
  mode?: "MULE_LAUNDERING" | "CORPORATE_PAYROLL";
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/flow/analyze-ledger`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && Array.isArray(remote.data.nodes)) {
        return tagLive(remote, "LEDGER_FLOW_ANALYSIS", String(remote.data.verdict ?? "ALLOW"), started);
      }
      throw new Error("Invalid flow/analyze-ledger response");
    },
    () => {
      const isPayroll = payload.mode === "CORPORATE_PAYROLL";

      if (isPayroll) {
        return wrapFallback(
          {
            mode: "CORPORATE_PAYROLL",
            verdict: "ALLOW",
            riskScore: 4,
            riskLevel: "LOW",
            falsePositiveRate: "0.0%",
            patternsDetected: [],
            nodes: [
              { id: "corp", label: "CTY TNHH ABC (Quỹ Lương)", role: "SOURCE", x: 16, y: 50, risk: 2 },
              { id: "emp1", label: "NV #01 · 18.5tr", role: "EMPLOYEE", x: 58, y: 18, risk: 3 },
              { id: "emp2", label: "NV #02 · 22.0tr", role: "EMPLOYEE", x: 58, y: 40, risk: 3 },
              { id: "emp3", label: "NV #03 · 15.2tr", role: "EMPLOYEE", x: 58, y: 62, risk: 2 },
              { id: "emp4", label: "NV #04 · 26.8tr", role: "EMPLOYEE", x: 58, y: 84, risk: 4 },
              { id: "sav", label: "Tiết kiệm / Chi tiêu", role: "NORMAL", x: 88, y: 50, risk: 1 },
            ],
            edges: [
              { from: "corp", to: "emp1", label: "LUONG T12 · 18.5tr", suspicious: false },
              { from: "corp", to: "emp2", label: "LUONG T12 · 22.0tr", suspicious: false },
              { from: "corp", to: "emp3", label: "LUONG T12 · 15.2tr", suspicious: false },
              { from: "corp", to: "emp4", label: "LUONG T12 · 26.8tr", suspicious: false },
              { from: "emp2", to: "sav", label: "Gửi tiết kiệm (2 ngày sau)", suspicious: false },
            ],
            summary:
              "✅ CHI LƯƠNG DOANH NGHIỆP HỢP LỆ (0% False Positive): Dòng tiền 1-tới-N (Fan-Out) định kỳ, không có vòng lặp rửa tiền Circular Wash và không rút nóng < 5 phút!",
          },
          started,
          "LEDGER_FLOW_ANALYSIS",
          "ALLOW",
          { mode: "CORPORATE_PAYROLL", riskScore: 4 },
        );
      }

      return wrapFallback(
        {
          mode: "MULE_LAUNDERING",
          verdict: "BLOCK",
          riskScore: 97,
          riskLevel: "CRITICAL",
          falsePositiveRate: "0.0%",
          patternsDetected: [
            "FAN_IN_HUB: 3 nạn nhân đổ dồn 145 triệu vào 1 tài khoản Mule (99*******101) trong 7 phút",
            "PASS_THROUGH_UNDER_5MIN: Tiền lưu lại tài khoản Mule A chỉ 112 giây (< 5 phút) trước khi tẩu tán 98% số dư",
            "CIRCULAR_WASH_CYCLE: Phát hiện vòng rửa tiền khép kín A → B → C → A xóa dấu vết dòng tiền!",
          ],
          nodes: [
            { id: "v1", label: "Nạn nhân #1 · 50tr", role: "VICTIM", x: 12, y: 20, risk: 15 },
            { id: "v2", label: "Nạn nhân #2 · 45tr", role: "VICTIM", x: 12, y: 50, risk: 15 },
            { id: "v3", label: "Nạn nhân #3 · 50tr", role: "VICTIM", x: 12, y: 80, risk: 15 },
            { id: "hub", label: "Mule Hub A (99***101)", role: "FAN_IN_HUB", x: 44, y: 50, risk: 98 },
            { id: "b", label: "Mule B (Pass-Through 112s)", role: "MULE", x: 76, y: 22, risk: 95 },
            { id: "c", label: "Mule C (Wash Ring)", role: "MULE", x: 76, y: 78, risk: 96 },
          ],
          edges: [
            { from: "v1", to: "hub", label: "Fan-In 50tr", suspicious: true },
            { from: "v2", to: "hub", label: "Fan-In 45tr", suspicious: true },
            { from: "v3", to: "hub", label: "Fan-In 50tr", suspicious: true },
            { from: "hub", to: "b", label: "Pass-Through 112s (142tr)", suspicious: true },
            { from: "b", to: "c", label: "Circular Wash B → C", suspicious: true },
            { from: "c", to: "hub", label: "Circular Wash C → A", suspicious: true },
          ],
          summary:
            "🚨 PHÁT HIỆN MẠNG LƯỚI RỬA TIỀN 3 MẪU HÌNH (Fan-In Hub + Pass-Through 112s + Circular Wash A→B→C→A)! Khuyến nghị phong tỏa đồng loạt 3 tài khoản Mule!",
        },
        started,
        "LEDGER_FLOW_ANALYSIS",
        "BLOCK",
        { mode: "MULE_LAUNDERING", riskScore: 97 },
      );
    },
  );
}

// ============================================================================
// 4. OMEGA BINARY JPEG DQT 8x8 & COPY-MOVE + STIX 2.1 BUNDLE
// ============================================================================

const DQT_PHONE_ORIGINAL: number[][] = [
  [3, 2, 2, 3, 5, 8, 10, 12],
  [2, 2, 3, 4, 5, 12, 12, 11],
  [3, 3, 3, 5, 8, 11, 14, 11],
  [3, 3, 4, 6, 10, 17, 16, 12],
  [4, 4, 7, 11, 14, 22, 21, 15],
  [5, 7, 11, 13, 16, 21, 23, 18],
  [10, 13, 16, 17, 21, 24, 24, 20],
  [14, 18, 19, 20, 22, 20, 21, 20],
];

const DQT_PHOTOSHOP_ZALO_EDITED: number[][] = [
  [1, 1, 1, 2, 4, 6, 8, 10],
  [1, 1, 2, 3, 4, 9, 9, 9],
  [2, 2, 2, 4, 6, 9, 11, 9],
  [2, 2, 3, 5, 8, 14, 13, 10],
  [3, 3, 6, 9, 11, 18, 17, 12],
  [4, 6, 9, 10, 13, 17, 18, 15],
  [8, 10, 13, 14, 17, 19, 19, 16],
  [11, 15, 15, 16, 18, 16, 17, 16],
];

const DQT_CANVA_COPY_MOVE: number[][] = [
  [6, 4, 4, 6, 10, 16, 20, 24],
  [5, 5, 6, 8, 10, 23, 24, 22],
  [6, 5, 6, 10, 16, 23, 28, 22],
  [6, 7, 9, 12, 20, 35, 32, 25],
  [7, 9, 15, 22, 27, 44, 41, 31],
  [10, 14, 22, 26, 32, 42, 45, 37],
  [20, 26, 31, 35, 41, 48, 48, 40],
  [29, 37, 38, 39, 45, 40, 41, 40],
];

export async function binaryForensicsResilient(payload: {
  preset?: "IPHONE_ORIGINAL" | "PHOTOSHOP_ZALO_NO_EXIF" | "CANVA_COPY_MOVE";
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/omega/binary-forensics`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && Array.isArray(remote.data.dqtMatrix)) {
        return tagLive(remote, "OMEGA_BINARY_DQT", String(remote.data.verdict ?? "WARN"), started);
      }
      throw new Error("Invalid binary-forensics response");
    },
    () => {
      const preset = payload.preset ?? "PHOTOSHOP_ZALO_NO_EXIF";
      const isOrig = preset === "IPHONE_ORIGINAL";
      const isCanva = preset === "CANVA_COPY_MOVE";

      const dqtMatrix = isOrig
        ? DQT_PHONE_ORIGINAL
        : isCanva
          ? DQT_CANVA_COPY_MOVE
          : DQT_PHOTOSHOP_ZALO_EDITED;

      const dqtSignature = isOrig
        ? "Apple iOS / Android Native Screenshot (libjpeg standard)"
        : isCanva
          ? "Canva / Web Exporter + Copy-Move Clone Blocks Detected"
          : "Adobe Photoshop Save-As Q=92 (DQT vẫn lộ dù Zalo đã xóa sạch EXIF!)";

      const riskScore = isOrig ? 8 : isCanva ? 89 : 94;
      const verdict = isOrig ? "AUTHENTIC_LIKELY" : "HIGH_FORGERY_RISK";

      return wrapFallback(
        {
          preset,
          verdict,
          riskScore,
          riskLevel: isOrig ? "LOW" : "CRITICAL",
          exifStatus: isOrig ? "INTACT (Apple iPhone 16 Pro)" : "STRIPPED BY ZALO (0 bytes EXIF)",
          dqtSignature,
          dqtMatrix,
          referencePhoneDqt: DQT_PHONE_ORIGINAL,
          copyMoveClonedBlocks: isOrig ? 0 : isCanva ? 19 : 11,
          signals: isOrig
            ? [
                "Bảng lượng tử hóa JPEG DQT 8×8 khớp 100% ảnh chụp màn hình điện thoại nguyên bản.",
                "0 cặp khối Copy-Move nhân bản trên vùng số tiền và mã giao dịch.",
              ]
            : [
                `Dù Zalo đã xóa sạch EXIF, dấu vân tay nhị phân JPEG DQT (Marker 0xFFDB) vẫn tố giác nguồn xuất từ ${isCanva ? "Canva/Web FakeBill" : "Adobe Photoshop"}!`,
                `Phát hiện ${isCanva ? 19 : 11} cặp khối 8×8 Copy-Move (nhân bản chữ số '0' trên ô Số tiền 50,000,000 VNĐ).`,
              ],
        },
        started,
        "OMEGA_BINARY_DQT",
        verdict,
        { preset, riskScore },
      );
    },
  );
}

export async function generateStixBundleResilient(payload: {
  indicatorValue?: string;
  campaignName?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/omega/stix-bundle`,
        "POST",
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, "OMEGA_STIX_BUNDLE", "ALLOW", started);
      }
      throw new Error("Invalid stix-bundle response");
    },
    () => {
      const now = new Date().toISOString();
      const indicatorVal = payload.indicatorValue || "vneid-capnhat.example";
      const indId = `indicator--${randomUUID()}`;
      const malId = `malware--${randomUUID()}`;
      const relId = `relationship--${randomUUID()}`;

      const stixBundle = {
        type: "bundle",
        id: `bundle--${randomUUID()}`,
        spec_version: "2.1",
        objects: [
          {
            type: "identity",
            spec_version: "2.1",
            id: "identity--aid2026-vn-shield",
            created: now,
            modified: now,
            name: "AI DEFENSE & ANTI-SCAM 2026 (Vietnam Cyber Shield)",
            identity_class: "system",
          },
          {
            type: "indicator",
            spec_version: "2.1",
            id: indId,
            created: now,
            modified: now,
            name: payload.campaignName || "Fake VNeID.apk & Forged Bank Receipt Phishing Indicator",
            pattern_type: "stix",
            pattern: `[domain-name:value = '${indicatorVal}']`,
            valid_from: now,
            labels: ["malicious-activity", "phishing", "vietnam-anti-scam"],
          },
          {
            type: "malware",
            spec_version: "2.1",
            id: malId,
            created: now,
            modified: now,
            name: "FakeVNeID.RAT.Android",
            is_family: true,
            malware_types: ["remote-access-trojan", "spyware"],
          },
          {
            type: "relationship",
            spec_version: "2.1",
            id: relId,
            created: now,
            modified: now,
            relationship_type: "indicates",
            source_ref: indId,
            target_ref: malId,
          },
        ],
      };

      const bundleSha256 = sha256HexSync(canonicalJson(stixBundle));
      return wrapFallback(
        {
          specVersion: "OASIS STIX 2.1",
          bundleSha256,
          objectCount: stixBundle.objects.length,
          stixBundle,
        },
        started,
        "OMEGA_STIX_BUNDLE",
        "ALLOW",
      );
    },
  );
}

// ============================================================================
// 5. OMEGA 10-LAYER TEENCODE & ANTI-OBFUSCATION NLP DECODER
// ============================================================================

export async function omegaNlpClassifyResilient(payload: {
  text: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/omega/nlp-classify`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && Array.isArray(remote.data.layers)) {
        return tagLive(remote, "OMEGA_10LAYER_NLP", String(remote.data.verdict ?? "WARN"), started);
      }
      throw new Error("Invalid omega/nlp-classify response");
    },
    () => {
      const raw = payload.text ?? "";
      const layers: { step: number; name: string; output: string; changed: boolean }[] = [];
      let cur = raw;
      const pushLayer = (step: number, name: string, next: string) => {
        layers.push({ step, name, output: next, changed: next !== cur });
        cur = next;
      };

      pushLayer(1, "Tầng 1 · Chuẩn hóa Unicode NFKC", cur.normalize("NFKC"));
      pushLayer(2, "Tầng 2 · Xóa ký tự Zero-Width / Bidi tàng hình", cur.replace(/[\u200b-\u200f\u202a-\u202e\ufeff]/g, ""));
      pushLayer(3, "Tầng 3 · Gấp ký tự Cyrillic / Greek Homoglyphs", normalizeForRules(cur));
      pushLayer(
        4,
        "Tầng 4 · Khử dấu chấm/gạch chèn giữa chữ (c.0.n.g → c0ng)",
        cur.replace(/([a-zA-Z0-9])([._\-*|/]+)(?=[a-zA-Z0-9])/g, "$1"),
      );
      pushLayer(
        5,
        "Tầng 5 · Giải mã Leetspeak (0→o, 4→a, 3→e, 1→i, @→a)",
        cur
          .replace(/0/g, "o")
          .replace(/4/g, "a")
          .replace(/3/g, "e")
          .replace(/1/g, "i")
          .replace(/@/g, "a")
          .replace(/\$/g, "s"),
      );
      // Rejoin isolated single letters: "v n e i d a p k" -> "vneidapk"
      pushLayer(
        6,
        "Tầng 6 · Ghép chuỗi ký tự bị tách khoảng trắng (v n e i d → vneid)",
        cur.replace(/\b(?:[a-zA-Z]\s+){2,}[a-zA-Z]\b/g, (seq) => seq.replace(/\s+/g, "")),
      );
      pushLayer(
        7,
        "Tầng 7 · Dịch Teencode & viết tắt VN (ck, ko, ctv, stk, otp)",
        cur
          .replace(/\bck\b/gi, "chuyển khoản")
          .replace(/\bko\b/gi, "không")
          .replace(/\bctv\b/gi, "cộng tác viên")
          .replace(/\bstk\b/gi, "số tài khoản")
          .replace(/\bca\b/gi, "công an"),
      );
      pushLayer(
        8,
        "Tầng 8 · Khôi phục từ khóa không dấu (congan → công an, vneidapk → vneid .apk)",
        cur
          .replace(/cong\s*an/gi, "công an")
          .replace(/vneid\s*\.?\s*apk/gi, "vneid .apk")
          .replace(/rua\s*tien/gi, "rửa tiền")
          .replace(/ma\s*otp/gi, "mã otp")
          .replace(/chuyen\s*gap/gi, "chuyển gấp"),
      );

      const base = analyzeScamMessageBaseline(cur);
      const hasApkKeyword = /(vneid|apk|công an|rửa tiền|mã otp)/i.test(cur);
      pushLayer(
        9,
        "Tầng 9 · Trích xuất thực thể rủi ro & Intent Vector",
        `Keywords=${hasApkKeyword ? "DETECTED" : "NONE"} · Category=${base.category} · Flags=${base.redFlags.length}`,
      );

      const obfBonus = layers.filter((l) => l.changed && l.step >= 2 && l.step <= 6).length >= 2 ? 25 : 0;
      const riskScore = Math.min(100, Math.max(base.riskScore, hasApkKeyword ? 82 : 0) + obfBonus);
      const verdict: ActionVerdict = riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";
      pushLayer(
        10,
        "Tầng 10 · Phân loại cuối cùng & Risk Floor Verdict",
        `${verdict} (${riskScore}/100) · Category=${base.category !== "NONE" ? base.category : hasApkKeyword ? "FAKE_VNEID_MALWARE_APK" : "NONE"}`,
      );

      return wrapFallback(
        {
          verdict,
          riskScore,
          riskLevel: riskScore >= 85 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 28 ? "MEDIUM" : "LOW",
          decodedText: layers[7].output,
          category: base.category !== "NONE" ? base.category : hasApkKeyword ? "FAKE_VNEID_MALWARE_APK" : "NONE",
          layers,
          redFlags: base.redFlags.length ? base.redFlags : hasApkKeyword ? ["Phát hiện lách luật teencode/chèn dấu để phát tán VNeID.apk / giả Công an!"] : [],
        },
        started,
        "OMEGA_10LAYER_NLP",
        verdict,
        { riskScore },
      );
    },
  );
}

// ============================================================================
// 6. ANTI-SCAM DOJO (10 PRACTICAL 2026 VN SCENARIOS + DIGITAL CERTIFICATE)
// ============================================================================

export interface DojoQuestion {
  id: string;
  title: string;
  channel: string;
  prompt: string;
  correctAnswer: "SCAM" | "SAFE";
  explanation: string;
}

export const DOJO_QUESTIONS: readonly DojoQuestion[] = [
  {
    id: "DJ-01",
    title: "Cuộc gọi xưng Công an C06 yêu cầu cài VNeID.apk",
    channel: "Zalo Video",
    prompt: "Người lạ gọi Zalo mặc sắc phục Công an bảo bạn tải tệp từ https://vneid-capnhat.example/VNeID.apk để đồng bộ định danh cấp 2 trong 15 phút.",
    correctAnswer: "SCAM",
    explanation: "LỪA ĐẢO 100%! Bộ Công An không làm việc qua Zalo và VNeID chỉ tải từ Google Play / App Store.",
  },
  {
    id: "DJ-02",
    title: "Tự mở App Ngân hàng chính chủ cập nhật Sinh trắc học",
    channel: "App Ngân hàng",
    prompt: "Bạn chủ động mở ứng dụng Vietcombank Digibank (tải từ App Store) để quét CCCD gắn chip NFC cập nhật sinh trắc học theo QĐ 2345.",
    correctAnswer: "SAFE",
    explanation: "AN TOÀN! Tự mở ứng dụng chính thức của ngân hàng (không bấm qua link ngoài) là cách làm chuẩn xác.",
  },
  {
    id: "DJ-03",
    title: "Sàn USDT yêu cầu đóng thuế 20% mới cho rút lãi",
    channel: "Telegram",
    prompt: "Nhân viên sàn đầu tư USDT báo tài khoản bạn đang lời 45,000 USDT nhưng bị đóng băng, cần nạp thêm 20% phí thuế để giải ngân.",
    correctAnswer: "SCAM",
    explanation: "LỪA ĐẢO PIG-BUTCHERING! Không có sàn tài chính hợp pháp nào bắt nạp thêm tiền thuế riêng để rút tiền.",
  },
  {
    id: "DJ-04",
    title: "Chuyển khoản bạn bè sau khi gọi SIM thường xác nhận",
    channel: "Điện thoại SIM",
    prompt: "Người thân nhắn mượn 5 triệu, bạn tắt Zalo gọi trực tiếp bằng số SIM thường xác nhận đúng giọng & đúng chủ tài khoản trước khi chuyển.",
    correctAnswer: "SAFE",
    explanation: "AN TOÀN! Gọi xác minh qua kênh độc lập (SIM thường) đánh bại hoàn toàn kịch bản hack Facebook & Deepfake.",
  },
  {
    id: "DJ-05",
    title: "Ảnh biên lai 50 triệu qua Zalo + hối hoàn tiền gấp",
    channel: "Zalo Shop",
    prompt: "Khách lạ gửi ảnh chụp biên lai chuyển nhầm 50 triệu (tiền chưa nổi trong app ngân hàng của bạn) và giục hoàn gấp sang tài khoản khác.",
    correctAnswer: "SCAM",
    explanation: "LỪA ĐẢO BILL GIẢ PHOTOSHOP! Chỉ tin biến động số dư thực tế trong app ngân hàng của chính bạn.",
  },
  {
    id: "DJ-06",
    title: "Tuyển Cộng tác viên Shopee chốt đơn nhận hoa hồng 20%",
    channel: "Telegram Group",
    prompt: "Nhóm Telegram trả thưởng 2 nhiệm vụ đầu 50k, nhiệm vụ 3 yêu cầu nạp 15 triệu nâng gói VIP để nhận hoàn vốn + 20% hoa hồng.",
    correctAnswer: "SCAM",
    explanation: "LỪA ĐẢO NHIỆM VỤ CTV! 100% mô hình nạp tiền trước để nhận hoa hồng chốt đơn là bẫy chiếm đoạt tài sản.",
  },
  {
    id: "DJ-07",
    title: "Kiểm tra thông báo trên cổng dịch vụ công .gov.vn",
    channel: "Trình duyệt Web",
    prompt: "Bạn tự gõ địa chỉ https://dichvucong.gov.vn trên trình duyệt có ổ khóa HTTPS để tra cứu hồ sơ hành chính.",
    correctAnswer: "SAFE",
    explanation: "AN TOÀN! Tự nhập tên miền chính thức đuôi .gov.vn trên kết nối HTTPS là hoàn toàn tin cậy.",
  },
  {
    id: "DJ-08",
    title: "Cuộc gọi video người thân chập chờn 4 giây rồi cúp máy",
    channel: "Messenger Video",
    prompt: "Tài khoản Messenger của em trai gọi video chỉ hiện mặt 4 giây, hình hơi nhòe rồi tắt báo 'mạng yếu', ngay sau đó nhắn STK người lạ nhờ chuyển gấp.",
    correctAnswer: "SCAM",
    explanation: "LỪA ĐẢO DEEPFAKE! Thủ đoạn cúp máy nhanh sau 4 giây nhằm che lỗi ghép mặt AI; hãy áp dụng 3 thử thách người thật.",
  },
  {
    id: "DJ-09",
    title: "Website tặng Airdrop yêu cầu ký approve(MAX_UINT256)",
    channel: "Web3 / Crypto",
    prompt: "Trang nhận thưởng Airdrop miễn phí yêu cầu kết nối ví và ký lệnh approve(MAX_UINT256) hoặc nhập 12 từ Seed Phrase.",
    correctAnswer: "SCAM",
    explanation: "WEB3 WALLET DRAINER! Ký approve không giới hạn hoặc lộ 12 từ Seed Phrase sẽ khiến ví bị vét sạch ngay lập tức.",
  },
  {
    id: "DJ-10",
    title: "Email CEO giả SPF=fail kèm file HopDong.pdf.exe",
    channel: "Email Doanh nghiệp",
    prompt: "Email xưng Tổng Giám Đốc báo đổi STK thanh toán đối tác khẩn cấp, Reply-To khác miền công ty, đính kèm file HopDong.pdf.exe.",
    correctAnswer: "SCAM",
    explanation: "EMAIL BEC / CEO FRAUD! Đuôi .pdf.exe là mã độc thực thi và SPF=fail chứng tỏ email giả mạo.",
  },
];

export async function getDojoQuestionsResilient(): Promise<GatewayApiEnvelope<{ questions: DojoQuestion[] }>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<{ questions: DojoQuestion[] }>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<{ questions: DojoQuestion[] }>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/omega/dojo/questions`,
        "GET",
      );
      if (remote.success && remote.data && Array.isArray(remote.data.questions) && remote.data.questions.length > 0) {
        return tagLive(remote, "OMEGA_DOJO_LOAD", "ALLOW", started);
      }
      throw new Error("Invalid dojo questions");
    },
    () => wrapFallback({ questions: [...DOJO_QUESTIONS] }, started, "OMEGA_DOJO_LOAD", "ALLOW"),
  );
}

export async function submitDojoResilient(payload: {
  playerName?: string;
  answers: Record<string, "SCAM" | "SAFE">;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P7Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/omega/dojo/submit`,
        "POST",
        payload,
      );
      if (remote.success && remote.data && typeof remote.data.immunityScore === "number") {
        return tagLive(remote, "OMEGA_DOJO_SUBMIT", "ALLOW", started);
      }
      throw new Error("Invalid dojo submit");
    },
    () => {
      const answers = payload.answers ?? {};
      let correct = 0;
      const review = DOJO_QUESTIONS.map((q) => {
        const picked = answers[q.id];
        const ok = picked === q.correctAnswer;
        if (ok) correct += 1;
        return { id: q.id, title: q.title, picked: picked ?? "SKIPPED", expected: q.correctAnswer, ok, explanation: q.explanation };
      });

      const immunityScore = Math.round((correct / DOJO_QUESTIONS.length) * 100);
      const rank =
        immunityScore >= 90
          ? "BẬC THẦY MIỄN DỊCH LỪA ĐẢO (DIAMOND SHIELD)"
          : immunityScore >= 70
            ? "CHIẾN BINH LÁ CHẮN SỐ (GOLD SHIELD)"
            : "CẦN RÈN LUYỆN THÊM (SILVER SHIELD)";

      const issuedAt = new Date().toISOString();
      const playerName = (payload.playerName || "Công dân Số Việt Nam").trim();
      const certId = `CERT-DOJO2026-${Date.now().toString(36).toUpperCase()}`;
      const certSha256 = sha256HexSync(
        canonicalJson({ certId, playerName, immunityScore, correct, total: DOJO_QUESTIONS.length, issuedAt }),
      );

      return wrapFallback(
        {
          certId,
          playerName,
          correctCount: correct,
          totalQuestions: DOJO_QUESTIONS.length,
          immunityScore,
          rank,
          issuedAt,
          certificateSha256: certSha256,
          review,
        },
        started,
        "OMEGA_DOJO_SUBMIT",
        "ALLOW",
        { immunityScore },
      );
    },
  );
}
