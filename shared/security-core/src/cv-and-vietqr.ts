import type { RiskLevel } from "../../../contracts/types";
import { maskAccountNumber } from "./pii-masking";

/**
 * 1. Error Level Analysis (ELA) cấp độ Pixel (kế thừa từ trustpay-ai/lib/cv-forensics.ts):
 *    Phát hiện vùng chữ số/tên người nhận bị cắt ghép trên ảnh biên lai bằng thống kê bền vững MAD Z-Score.
 * 2. VietQR / EMVCo TLV & CRC-16/CCITT-FALSE Inspector (kế thừa từ trustpay-ai/lib/qr/emvco.ts):
 *    Giải mã & kiểm định chữ ký CRC mã QR chuyển khoản NAPAS 247, phát hiện QR giả / gài link độc.
 */

export const ELA_BLOCK_SIZE = 16;
const MAD_Z_THRESHOLD = 3.5;

export interface ElaForensicsResult {
  width: number;
  height: number;
  blocksX: number;
  blocksY: number;
  anomalousBlockCount: number;
  anomalousRatio: number;
  tamperingScore: number; // 0 - 100
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Tính điểm chỉnh sửa ảnh ELA trên 2 buffer RGBA (ảnh gốc vs ảnh tái nén JPEG quality ~0.85).
 * Thuần TypeScript — chạy được cả trên Node (sharp/canvas) lẫn trình duyệt.
 */
export function computeEla(
  originalRgba: Uint8ClampedArray | Uint8Array,
  recompressedRgba: Uint8ClampedArray | Uint8Array,
  width: number,
  height: number,
): ElaForensicsResult {
  const pixels = width * height;
  if (pixels <= 0 || originalRgba.length < pixels * 4 || recompressedRgba.length < pixels * 4) {
    throw new RangeError("Invalid RGBA buffer dimensions for ELA");
  }

  const rawDiff = new Float32Array(pixels);
  for (let i = 0; i < pixels; i++) {
    const o = i * 4;
    rawDiff[i] =
      (Math.abs(originalRgba[o] - recompressedRgba[o]) +
        Math.abs(originalRgba[o + 1] - recompressedRgba[o + 1]) +
        Math.abs(originalRgba[o + 2] - recompressedRgba[o + 2])) /
      3;
  }

  const blocksX = Math.max(1, Math.ceil(width / ELA_BLOCK_SIZE));
  const blocksY = Math.max(1, Math.ceil(height / ELA_BLOCK_SIZE));
  const blockErrors = new Float32Array(blocksX * blocksY);
  const blockCounts = new Uint32Array(blocksX * blocksY);

  for (let y = 0; y < height; y++) {
    const by = Math.floor(y / ELA_BLOCK_SIZE);
    for (let x = 0; x < width; x++) {
      const b = by * blocksX + Math.floor(x / ELA_BLOCK_SIZE);
      blockErrors[b] += rawDiff[y * width + x];
      blockCounts[b] += 1;
    }
  }

  const means: number[] = [];
  for (let b = 0; b < blockErrors.length; b++) {
    blockErrors[b] = blockCounts[b] > 0 ? blockErrors[b] / blockCounts[b] : 0;
    means.push(blockErrors[b]);
  }

  const med = median(means);
  const mad = median(means.map((v) => Math.abs(v - med)));
  const scale = Math.max(1.4826 * mad, 0.35);

  let anomalous = 0;
  let excess = 0;
  for (let b = 0; b < blockErrors.length; b++) {
    const z = (blockErrors[b] - med) / scale;
    if (z > MAD_Z_THRESHOLD) {
      anomalous += 1;
      excess += Math.min(4, z / MAD_Z_THRESHOLD);
    }
  }

  const anomalousRatio = anomalous / blockErrors.length;
  const spread = anomalousRatio > 0.6 ? 0.5 : 1;
  const tamperingScore =
    anomalous === 0 ? 0 : Math.max(0, Math.min(100, Math.round(spread * (35 + 400 * anomalousRatio + 4 * excess))));

  return {
    width,
    height,
    blocksX,
    blocksY,
    anomalousBlockCount: anomalous,
    anomalousRatio,
    tamperingScore,
  };
}

// ============================================================================
// VIETQR / EMVCo TLV & CRC-16/CCITT-FALSE INSPECTOR
// ============================================================================

export const NAPAS_GUID = "A000000727";

export const VIETQR_BANKS: Readonly<Record<string, string>> = {
  "970436": "Vietcombank",
  "970415": "VietinBank",
  "970418": "BIDV",
  "970405": "Agribank",
  "970422": "MBBank",
  "970407": "Techcombank",
  "970416": "ACB",
  "970432": "VPBank",
  "970423": "TPBank",
  "970403": "Sacombank",
  "970437": "HDBank",
  "970441": "VIB",
  "970443": "SHB",
  "970412": "PVcomBank",
  "971025": "MoMo",
};

export interface TlvField {
  tag: string;
  length: number;
  value: string;
  children?: TlvField[];
}

export function crc16Ccitt(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let crc = 0xffff;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, "0");
}

export function verifyEmvCrc(rawPayload: string): { valid: boolean; expected: string | null; actual: string | null } {
  const payload = rawPayload.trim();
  if (payload.length < 8 || payload.slice(-8, -4) !== "6304") {
    return { valid: false, expected: null, actual: null };
  }
  const actual = payload.slice(-4).toUpperCase();
  const expected = crc16Ccitt(payload.slice(0, -4));
  return { valid: actual === expected, expected, actual };
}

function parseTlvFlat(payload: string): TlvField[] | null {
  const fields: TlvField[] = [];
  let idx = 0;
  while (idx < payload.length) {
    const tag = payload.slice(idx, idx + 2);
    const lenStr = payload.slice(idx + 2, idx + 4);
    if (!/^\d{2}$/.test(tag) || !/^\d{2}$/.test(lenStr)) return null;
    const length = Number(lenStr);
    const end = idx + 4 + length;
    if (length === 0 || end > payload.length) return null;
    fields.push({ tag, length, value: payload.slice(idx + 4, end) });
    idx = end;
  }
  return fields;
}

export interface VietQrInspectionReport {
  isValidVietQr: boolean;
  crcValid: boolean;
  bankBin: string | null;
  bankName: string | null;
  accountMasked: string | null;
  amountVnd: number | null;
  purposeNote: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  warnings: string[];
}

export function inspectVietQrPayload(rawQrText: string): VietQrInspectionReport {
  const trimmed = rawQrText.trim();
  const warnings: string[] = [];
  let score = 0;

  if (/^https?:\/\//i.test(trimmed)) {
    return {
      isValidVietQr: false,
      crcValid: false,
      bankBin: null,
      bankName: null,
      accountMasked: null,
      amountVnd: null,
      purposeNote: null,
      riskScore: 75,
      riskLevel: "HIGH",
      warnings: ["Mã QR KHÔNG phải chuẩn chuyển khoản NAPAS VietQR mà chứa đường dẫn Web (nguy cơ Quishing / cài mã độc)."],
    };
  }

  const crc = verifyEmvCrc(trimmed);
  const topFields = parseTlvFlat(trimmed);
  if (!topFields || !crc.valid) {
    return {
      isValidVietQr: false,
      crcValid: crc.valid,
      bankBin: null,
      bankName: null,
      accountMasked: null,
      amountVnd: null,
      purposeNote: null,
      riskScore: 80,
      riskLevel: "HIGH",
      warnings: ["Cấu trúc EMVCo hoặc mã kiểm tra CRC-16 không hợp lệ — nghi mã QR bị can thiệp hoặc làm giả."],
    };
  }

  const find = (list: TlvField[] | null | undefined, t: string) => list?.find((f) => f.tag === t);
  const napasField = find(topFields, "38");
  const napasChildren = napasField ? parseTlvFlat(napasField.value) : null;
  const guid = find(napasChildren, "00")?.value ?? null;
  const beneficiary = find(napasChildren, "01");
  const benChildren = beneficiary ? parseTlvFlat(beneficiary.value) : null;
  const bankBin = find(benChildren, "00")?.value ?? null;
  const rawAccount = find(benChildren, "01")?.value ?? null;

  const currency = find(topFields, "53")?.value ?? null;
  const rawAmount = find(topFields, "54")?.value ?? null;
  const addData = find(topFields, "62");
  const addChildren = addData ? parseTlvFlat(addData.value) : null;
  const purposeNote = find(addChildren, "08")?.value ?? null;

  if (guid !== NAPAS_GUID) {
    score += 45;
    warnings.push("Định danh tổ chức chuyển mạch không phải NAPAS 247 (A000000727).");
  }
  if (currency && currency !== "704") {
    score += 40;
    warnings.push(`Mã tiền tệ khác VNĐ (ISO ${currency}) — cảnh giác thanh toán ngoại tệ trá hình.`);
  }
  if (bankBin && !VIETQR_BANKS[bankBin]) {
    score += 20;
    warnings.push(`Mã BIN ngân hàng (${bankBin}) nằm ngoài danh bạ phổ biến.`);
  }

  const riskScore = Math.min(100, score);
  const riskLevel: RiskLevel = riskScore >= 65 ? "HIGH" : riskScore >= 30 ? "MEDIUM" : "LOW";

  return {
    isValidVietQr: guid === NAPAS_GUID && crc.valid,
    crcValid: crc.valid,
    bankBin,
    bankName: bankBin ? (VIETQR_BANKS[bankBin] ?? "Unknown Bank") : null,
    accountMasked: rawAccount ? maskAccountNumber(rawAccount) : null,
    amountVnd: rawAmount && Number.isFinite(Number(rawAmount)) ? Number(rawAmount) : null,
    purposeNote,
    riskScore,
    riskLevel,
    warnings,
  };
}
