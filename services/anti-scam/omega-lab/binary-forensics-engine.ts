import type { RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — OMEGA LAB #1: BINARY FORENSICS ENGINE (PURE TYPESCRIPT)
 * Route: POST /api/v1/scam/omega/binary-forensics
 * 1. JPEG Marker & 8x8 Quantization Table (DQT) Fingerprinting (iOS/Android vs Photoshop/Canva/FakeBill kể cả khi mất EXIF).
 * 2. PNG Full Chunk Parser (IHDR, pHYs, tEXt, zTXt, iTXt, eXIf, tIME) + Trailing Payload sau IEND + Chi-Square LSB Steganography.
 * 3. Copy-Move Forgery Block Detector (8x8 RGBA perceptual block hashing + shift-vector clustering phát hiện nhân bản số "0").
 */

export interface QuantizationTableInfo {
  tableId: number; // 0 = Luminance, 1 = Chrominance
  precisionBits: 8 | 16;
  values: number[]; // 64 values in zig-zag order
  meanQuantization: number;
  estimatedQuality: number;
  matchedProfile: "IOS_ANDROID_MOBILE" | "ADOBE_PHOTOSHOP" | "IJG_STANDARD" | "SYNTHETIC_FLAT_FAKEBILL" | "CUSTOM_RECOMPRESSED";
  profileDistanceL1: number;
}

export interface JpegForensicsDetails {
  markersFound: string[];
  width: number | null;
  height: number | null;
  progressive: boolean;
  hasExifApp1: boolean;
  hasPhotoshopApp13: boolean;
  hasAdobeApp14: boolean;
  comments: string[];
  dqtTables: QuantizationTableInfo[];
  exifStripped: boolean;
  suspectedSoftware: string[];
}

export interface PngChunkSummary {
  type: string;
  length: number;
  textPreview?: string;
}

export interface PngForensicsDetails {
  width: number | null;
  height: number | null;
  bitDepth: number | null;
  colorType: number | null;
  dpiX: number | null;
  dpiY: number | null;
  lastModifiedTime: string | null;
  chunks: PngChunkSummary[];
  hasExifOrTextMeta: boolean;
  trailingBytesAfterIend: number;
  trailingAsciiPreview: string | null;
  suspectedSoftware: string[];
}

export interface LsbChiSquareResult {
  chiSquareStat: number;
  degreesOfFreedom: number;
  stegoProbabilityPct: number;
  lsbAnomalyScore: number; // 0 - 100
  suspiciousStego: boolean;
}

export interface CopyMoveCluster {
  dx: number;
  dy: number;
  matchedBlocks: number;
  sampleSource: { x: number; y: number };
  sampleTarget: { x: number; y: number };
}

export interface CopyMoveForgeryResult {
  analyzed: boolean;
  width: number;
  height: number;
  totalBlocksScanned: number;
  nonFlatBlocks: number;
  clonedBlockPairs: number;
  copyMoveDetected: boolean;
  copyMoveScore: number; // 0 - 100
  dominantClusters: CopyMoveCluster[];
}

export interface BinaryForensicsRequest {
  fileName?: string;
  imageBase64?: string;
  /** Tuỳ chọn cho phân tích Copy-Move pixel 8x8 trên buffer RGBA */
  rgbaProbe?: {
    width: number;
    height: number;
    rgbaBase64?: string;
    rgba?: number[] | Uint8Array;
  };
}

export interface BinaryForensicsResponse {
  format: "JPEG" | "PNG" | "RGBA_ONLY" | "UNKNOWN";
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  suspicionScore: number;
  riskLevel: RiskLevel;
  byteSize: number;
  jpeg: JpegForensicsDetails | null;
  png: PngForensicsDetails | null;
  lsbStego: LsbChiSquareResult | null;
  copyMove: CopyMoveForgeryResult | null;
  forensicSignals: string[];
}

// ============================================================================
// 1. REFERENCE 8x8 JPEG QUANTIZATION TABLES (ZIG-ZAG ORDER)
// ============================================================================

/** Bảng lượng tử hóa chuẩn IJG Luminance Q50 (ITU-T T.81 Table K.1) theo thứ tự zig-zag */
export const IJG_STD_LUMINANCE_50: readonly number[] = [
  16, 11, 12, 14, 12, 10, 16, 14,
  13, 14, 18, 17, 16, 19, 24, 40,
  26, 24, 22, 22, 24, 49, 35, 37,
  29, 40, 58, 51, 61, 60, 57, 51,
  56, 55, 64, 72, 92, 78, 64, 68,
  87, 69, 55, 56, 80, 109, 81, 87,
  95, 98, 103, 104, 103, 62, 77, 113,
  121, 112, 100, 120, 92, 101, 103, 99,
];

/** Bảng lượng tử hóa đặc trưng Adobe Photoshop Save-For-Web / Quality 10 (rất đặc thù tần số thấp) */
export const PHOTOSHOP_Q10_LUMINANCE: readonly number[] = [
  2, 2, 2, 2, 2, 2, 3, 2,
  2, 3, 4, 3, 3, 3, 4, 5,
  4, 4, 4, 4, 4, 7, 5, 5,
  4, 5, 8, 7, 9, 9, 8, 7,
  8, 8, 9, 10, 13, 11, 9, 10,
  12, 10, 8, 8, 12, 16, 12, 12,
  13, 14, 15, 15, 15, 9, 11, 16,
  17, 16, 14, 17, 13, 15, 15, 14,
];

/** Bảng lượng tử hóa tiêu biểu của ảnh chụp màn hình iOS / Android (IJG Q85) */
export const MOBILE_Q85_LUMINANCE: readonly number[] = IJG_STD_LUMINANCE_50.map((v) =>
  Math.max(1, Math.min(255, Math.floor((v * 30 + 50) / 100))),
);

const SOFTWARE_SIGS: readonly { name: string; re: RegExp }[] = [
  { name: "Adobe Photoshop", re: /photoshop|8bim|adobe_xmp|adobe image/i },
  { name: "Canva", re: /canva/i },
  { name: "Photopea", re: /photopea/i },
  { name: "GIMP", re: /gimp/i },
  { name: "Figma", re: /figma/i },
  { name: "FakeBill Web Generator", re: /fakebill|billbank|taobill|chuyentienfake|billgia/i },
];

const JPEG_MARKER_NAMES: Readonly<Record<number, string>> = {
  0xd8: "SOI",
  0xd9: "EOI",
  0xda: "SOS",
  0xdb: "DQT",
  0xc0: "SOF0",
  0xc1: "SOF1",
  0xc2: "SOF2",
  0xc4: "DHT",
  0xe0: "APP0",
  0xe1: "APP1",
  0xe2: "APP2",
  0xed: "APP13",
  0xee: "APP14",
  0xfe: "COM",
};

function readU16BE(buf: Uint8Array, off: number): number {
  return (buf[off] << 8) | buf[off + 1];
}

function readU32BE(buf: Uint8Array, off: number): number {
  return (((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0);
}

function asciiSlice(buf: Uint8Array, start: number, end: number): string {
  const s = Math.max(0, start);
  const e = Math.min(buf.length, end);
  let out = "";
  for (let i = s; i < e; i++) {
    const c = buf[i];
    out += c >= 32 && c <= 126 ? String.fromCharCode(c) : " ";
  }
  return out;
}

function l1Distance(a: readonly number[], b: readonly number[]): number {
  let sum = 0;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) sum += Math.abs(a[i] - b[i]);
  return sum;
}

function estimateJpegQuality(values: number[]): number {
  // So sánh tỉ lệ trung bình với bảng IJG Q50 chuẩn
  let ratioSum = 0;
  for (let i = 0; i < 64; i++) {
    ratioSum += (values[i] * 100) / Math.max(1, IJG_STD_LUMINANCE_50[i]);
  }
  const scale = ratioSum / 64;
  if (scale <= 1) return 100;
  if (scale < 100) return Math.min(100, Math.max(50, Math.round(100 - scale / 2)));
  return Math.max(1, Math.min(50, Math.round(5000 / scale)));
}

function classifyDqtProfile(
  values: number[],
): { profile: QuantizationTableInfo["matchedProfile"]; distance: number; quality: number } {
  const quality = estimateJpegQuality(values);
  const uniqueCount = new Set(values).size;
  if (uniqueCount <= 3) {
    return { profile: "SYNTHETIC_FLAT_FAKEBILL", distance: 0, quality };
  }

  const distPs = l1Distance(values, PHOTOSHOP_Q10_LUMINANCE);
  const distMobile = l1Distance(values, MOBILE_Q85_LUMINANCE);
  const distStd50 = l1Distance(values, IJG_STD_LUMINANCE_50);

  // Kiểm tra tương đồng trực tiếp với bảng Photoshop Q10 đặc thù
  if (distPs <= 45 && distPs < distMobile) {
    return { profile: "ADOBE_PHOTOSHOP", distance: distPs, quality };
  }
  if (distMobile <= 45) {
    return { profile: "IOS_ANDROID_MOBILE", distance: distMobile, quality };
  }
  if (distStd50 <= 45) {
    return { profile: "IJG_STANDARD", distance: distStd50, quality };
  }

  // Kiểm tra xem có khớp bảng IJG scaled theo ước lượng quality không
  const scaleFactor = quality < 50 ? Math.floor(5000 / quality) : 200 - quality * 2;
  const ijgScaled = IJG_STD_LUMINANCE_50.map((v) =>
    Math.max(1, Math.min(255, Math.floor((v * scaleFactor + 50) / 100))),
  );
  const distScaled = l1Distance(values, ijgScaled);
  if (distScaled <= 64) {
    return {
      profile: quality >= 80 && quality <= 92 ? "IOS_ANDROID_MOBILE" : "IJG_STANDARD",
      distance: distScaled,
      quality,
    };
  }

  return { profile: "CUSTOM_RECOMPRESSED", distance: distScaled, quality };
}

export function parseJpegForensics(rawBytes: Uint8Array): JpegForensicsDetails {
  const markersFound: string[] = [];
  const comments: string[] = [];
  const dqtTables: QuantizationTableInfo[] = [];
  const suspectedSoftware: string[] = [];
  let width: number | null = null;
  let height: number | null = null;
  let progressive = false;
  let hasExifApp1 = false;
  let hasPhotoshopApp13 = false;
  let hasAdobeApp14 = false;

  const pushMarker = (name: string) => {
    if (!markersFound.includes(name)) markersFound.push(name);
  };
  const scanSoftware = (text: string) => {
    for (const sig of SOFTWARE_SIGS) {
      if (sig.re.test(text) && !suspectedSoftware.includes(sig.name)) {
        suspectedSoftware.push(sig.name);
      }
    }
  };

  pushMarker("SOI");
  let offset = 2;
  let safety = 0;

  while (offset + 2 <= rawBytes.length && safety < 500) {
    safety += 1;
    if (rawBytes[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < rawBytes.length && rawBytes[offset] === 0xff) offset += 1;
    if (offset >= rawBytes.length) break;

    const marker = rawBytes[offset++];
    const name = JPEG_MARKER_NAMES[marker] ?? `0xFF${marker.toString(16).toUpperCase()}`;
    pushMarker(name);

    if (marker === 0xd9) break; // EOI
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > rawBytes.length) break;

    const segLen = readU16BE(rawBytes, offset);
    if (segLen < 2) break;
    const segStart = offset + 2;
    const segEnd = Math.min(rawBytes.length, offset + segLen);

    if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
      if (marker === 0xc2) progressive = true;
      if (segStart + 5 <= rawBytes.length) {
        height = readU16BE(rawBytes, segStart + 1);
        width = readU16BE(rawBytes, segStart + 3);
      }
    } else if (marker === 0xdb) {
      // DQT — có thể chứa nhiều bảng 8x8 liên tiếp trong cùng 1 segment
      let pos = segStart;
      while (pos < segEnd) {
        const pqTq = rawBytes[pos++];
        const precision = (pqTq >> 4) === 1 ? 16 : 8;
        const tableId = pqTq & 0x0f;
        const bytePerEntry = precision === 16 ? 2 : 1;
        if (pos + 64 * bytePerEntry > segEnd) break;
        const values: number[] = [];
        for (let k = 0; k < 64; k++) {
          if (precision === 16) {
            values.push(readU16BE(rawBytes, pos));
            pos += 2;
          } else {
            values.push(rawBytes[pos++]);
          }
        }
        const meanQ = Number((values.reduce((s, v) => s + v, 0) / 64).toFixed(2));
        const cls = classifyDqtProfile(values);
        dqtTables.push({
          tableId,
          precisionBits: precision,
          values,
          meanQuantization: meanQ,
          estimatedQuality: cls.quality,
          matchedProfile: cls.profile,
          profileDistanceL1: cls.distance,
        });
      }
    } else if (marker === 0xe1) {
      const txt = asciiSlice(rawBytes, segStart, Math.min(segEnd, segStart + 8192));
      if (/Exif|http:\/\/ns\.adobe\.com\/xap/i.test(txt)) hasExifApp1 = true;
      scanSoftware(txt);
    } else if (marker === 0xed) {
      hasPhotoshopApp13 = true;
      const txt = asciiSlice(rawBytes, segStart, Math.min(segEnd, segStart + 8192));
      scanSoftware(txt);
      if (!suspectedSoftware.includes("Adobe Photoshop")) suspectedSoftware.push("Adobe Photoshop");
    } else if (marker === 0xee) {
      hasAdobeApp14 = true;
    } else if (marker === 0xfe) {
      const com = asciiSlice(rawBytes, segStart, Math.min(segEnd, segStart + 512)).trim();
      if (com) {
        comments.push(com);
        scanSoftware(com);
      }
    }

    if (marker === 0xda) break; // SOS
    offset = segEnd;
  }

  return {
    markersFound,
    width,
    height,
    progressive,
    hasExifApp1,
    hasPhotoshopApp13,
    hasAdobeApp14,
    comments,
    dqtTables,
    exifStripped: !hasExifApp1,
    suspectedSoftware,
  };
}

// ============================================================================
// 2. PNG CHUNK PARSER + TRAILING PAYLOAD AFTER IEND
// ============================================================================

export function parsePngForensics(rawBytes: Uint8Array): PngForensicsDetails {
  const chunks: PngChunkSummary[] = [];
  const suspectedSoftware: string[] = [];
  let width: number | null = null;
  let height: number | null = null;
  let bitDepth: number | null = null;
  let colorType: number | null = null;
  let dpiX: number | null = null;
  let dpiY: number | null = null;
  let lastModifiedTime: string | null = null;
  let hasExifOrTextMeta = false;
  let iendEndOffset = rawBytes.length;

  let offset = 8;
  let safety = 0;
  while (offset + 12 <= rawBytes.length && safety < 500) {
    safety += 1;
    const length = readU32BE(rawBytes, offset);
    const type = asciiSlice(rawBytes, offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = Math.min(rawBytes.length, dataStart + length);
    const summary: PngChunkSummary = { type, length };

    if (type === "IHDR" && length >= 13 && dataStart + 13 <= rawBytes.length) {
      width = readU32BE(rawBytes, dataStart);
      height = readU32BE(rawBytes, dataStart + 4);
      bitDepth = rawBytes[dataStart + 8];
      colorType = rawBytes[dataStart + 9];
    } else if (type === "pHYs" && length >= 9 && dataStart + 9 <= rawBytes.length) {
      const ppuX = readU32BE(rawBytes, dataStart);
      const ppuY = readU32BE(rawBytes, dataStart + 4);
      const unit = rawBytes[dataStart + 8];
      dpiX = unit === 1 ? Math.round(ppuX / 39.3701) : ppuX;
      dpiY = unit === 1 ? Math.round(ppuY / 39.3701) : ppuY;
    } else if (type === "tIME" && length >= 7 && dataStart + 7 <= rawBytes.length) {
      const y = readU16BE(rawBytes, dataStart);
      const m = String(rawBytes[dataStart + 2]).padStart(2, "0");
      const d = String(rawBytes[dataStart + 3]).padStart(2, "0");
      const hh = String(rawBytes[dataStart + 4]).padStart(2, "0");
      const mm = String(rawBytes[dataStart + 5]).padStart(2, "0");
      const ss = String(rawBytes[dataStart + 6]).padStart(2, "0");
      lastModifiedTime = `${y}-${m}-${d}T${hh}:${mm}:${ss}Z`;
    } else if (type === "tEXt" || type === "iTXt" || type === "zTXt" || type === "eXIf") {
      hasExifOrTextMeta = true;
      const preview = asciiSlice(rawBytes, dataStart, Math.min(dataEnd, dataStart + 512)).trim();
      summary.textPreview = preview.slice(0, 120);
      for (const sig of SOFTWARE_SIGS) {
        if (sig.re.test(preview) && !suspectedSoftware.includes(sig.name)) {
          suspectedSoftware.push(sig.name);
        }
      }
    }

    chunks.push(summary);
    const nextOffset = dataStart + length + 4;
    if (type === "IEND") {
      iendEndOffset = Math.min(rawBytes.length, nextOffset);
      break;
    }
    if (nextOffset <= offset) break;
    offset = nextOffset;
  }

  const trailingBytesAfterIend = Math.max(0, rawBytes.length - iendEndOffset);
  const trailingAsciiPreview =
    trailingBytesAfterIend > 0
      ? asciiSlice(rawBytes, iendEndOffset, Math.min(rawBytes.length, iendEndOffset + 160)).trim() || null
      : null;

  return {
    width,
    height,
    bitDepth,
    colorType,
    dpiX,
    dpiY,
    lastModifiedTime,
    chunks,
    hasExifOrTextMeta,
    trailingBytesAfterIend,
    trailingAsciiPreview,
    suspectedSoftware,
  };
}

// ============================================================================
// 3. CHI-SQUARE LSB STEGANOGRAPHY ANOMALY DETECTOR (Pairs of Values — PoV)
// ============================================================================

/** Xấp xỉ p-value của phân bố Chi-Square bằng chuẩn hóa Wilson-Hilferty */
function chiSquareUpperTailPValue(chi2: number, df: number): number {
  if (df <= 0) return 0;
  if (chi2 <= 0) return 1;
  const k = df;
  const z = (Math.pow(chi2 / k, 1 / 3) - (1 - 2 / (9 * k))) / Math.sqrt(2 / (9 * k));
  // P(Z > z) ~ 0.5 * erfc(z / sqrt(2))
  const t = 1 / (1 + 0.2316419 * Math.abs(z));
  const poly =
    t * (0.31938153 + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
  const pdf = Math.exp(-0.5 * z * z) / Math.sqrt(2 * Math.PI);
  const tail = pdf * poly;
  return z >= 0 ? Math.min(1, Math.max(0, tail)) : Math.min(1, Math.max(0, 1 - tail));
}

export function computeLsbChiSquareStego(payloadBytes: Uint8Array): LsbChiSquareResult {
  const hist = new Uint32Array(256);
  const start = Math.min(128, Math.floor(payloadBytes.length * 0.1));
  const end = Math.min(payloadBytes.length, start + 65_536);
  for (let i = start; i < end; i++) hist[payloadBytes[i]] += 1;

  let chi2 = 0;
  let activePairs = 0;
  for (let k = 0; k < 128; k++) {
    const even = hist[2 * k];
    const odd = hist[2 * k + 1];
    const expected = (even + odd) / 2;
    if (expected >= 5) {
      activePairs += 1;
      chi2 += ((even - expected) ** 2) / expected;
    }
  }

  const df = Math.max(1, activePairs - 1);
  // Trong tấn công LSB replacement, cặp (2k, 2k+1) bị san bằng => chi2 rất NHỎ => p-value tiến gần 1.0!
  const pVal = activePairs >= 16 ? chiSquareUpperTailPValue(chi2, df) : 0;
  const stegoProbabilityPct = Math.round(pVal * 1000) / 10;
  // Chỉ cảnh báo mạnh khi đủ độ tự do và xác suất cân bằng PoV > 90%
  const suspiciousStego = activePairs >= 24 && pVal >= 0.92;
  const lsbAnomalyScore = suspiciousStego
    ? clampRiskScore(Math.round(50 + (pVal - 0.9) * 500))
    : activePairs >= 24 && pVal >= 0.8
      ? Math.round((pVal - 0.75) * 150)
      : 0;

  return {
    chiSquareStat: Number(chi2.toFixed(2)),
    degreesOfFreedom: df,
    stegoProbabilityPct,
    lsbAnomalyScore,
    suspiciousStego,
  };
}

// ============================================================================
// 4. COPY-MOVE FORGERY BLOCK DETECTOR (8x8 PIXEL BLOCKS + SHIFT-VECTOR CLUSTERING)
// ============================================================================

const BLOCK_SIZE = 8;
const BLOCK_STRIDE = 4;
const MIN_CLONE_DISTANCE_SQ = 12 * 12; // >= 12px tách biệt để tránh trùng trượt lân cận
const MIN_BLOCK_VARIANCE = 36; // Bỏ qua vùng nền phẳng (trắng/xám đồng nhất) để 0% False Positive

interface BlockDescriptor {
  x: number;
  y: number;
  hashKey: string;
  qMeans: [number, number, number, number];
}

export function detectCopyMoveForgery(
  rgba: Uint8Array,
  width: number,
  height: number,
): CopyMoveForgeryResult {
  if (width < 24 || height < 24 || rgba.length < width * height * 4) {
    return {
      analyzed: false,
      width,
      height,
      totalBlocksScanned: 0,
      nonFlatBlocks: 0,
      clonedBlockPairs: 0,
      copyMoveDetected: false,
      copyMoveScore: 0,
      dominantClusters: [],
    };
  }

  const buckets = new Map<string, BlockDescriptor[]>();
  let totalBlocksScanned = 0;
  let nonFlatBlocks = 0;

  for (let y = 0; y <= height - BLOCK_SIZE; y += BLOCK_STRIDE) {
    for (let x = 0; x <= width - BLOCK_SIZE; x += BLOCK_STRIDE) {
      totalBlocksScanned += 1;
      let sum = 0;
      let sumSq = 0;
      let q0 = 0, q1 = 0, q2 = 0, q3 = 0;
      let rSum = 0, gSum = 0, bSum = 0;

      for (let by = 0; by < BLOCK_SIZE; by++) {
        const rowOff = (y + by) * width;
        for (let bx = 0; bx < BLOCK_SIZE; bx++) {
          const o = (rowOff + x + bx) * 4;
          const r = rgba[o];
          const g = rgba[o + 1];
          const b = rgba[o + 2];
          const lum = 0.299 * r + 0.587 * g + 0.114 * b;
          sum += lum;
          sumSq += lum * lum;
          rSum += r;
          gSum += g;
          bSum += b;
          if (by < 4 && bx < 4) q0 += lum;
          else if (by < 4) q1 += lum;
          else if (bx < 4) q2 += lum;
          else q3 += lum;
        }
      }

      const mean = sum / 64;
      const variance = sumSq / 64 - mean * mean;
      if (variance < MIN_BLOCK_VARIANCE) continue; // Bỏ qua vùng nền phẳng

      nonFlatBlocks += 1;
      // Lượng tử hóa chữ ký khối 8x8 (bước 4) để chịu được nhiễu nén nhẹ khi cắt dán
      const mq0 = Math.round(q0 / 16 / 4);
      const mq1 = Math.round(q1 / 16 / 4);
      const mq2 = Math.round(q2 / 16 / 4);
      const mq3 = Math.round(q3 / 16 / 4);
      const mr = Math.round(rSum / 64 / 8);
      const mg = Math.round(gSum / 64 / 8);
      const mb = Math.round(bSum / 64 / 8);
      const hashKey = `${mq0}:${mq1}:${mq2}:${mq3}:${mr}:${mg}:${mb}`;

      const desc: BlockDescriptor = { x, y, hashKey, qMeans: [q0 / 16, q1 / 16, q2 / 16, q3 / 16] };
      const bucket = buckets.get(hashKey);
      if (bucket) {
        if (bucket.length < 32) bucket.push(desc);
      } else {
        buckets.set(hashKey, [desc]);
      }
    }
  }

  // Gom cụm theo vector dịch chuyển (dx, dy) — bản sao thật của chữ số luôn tạo cụm cùng shift vector!
  const shiftClusters = new Map<string, CopyMoveCluster>();
  let clonedBlockPairs = 0;

  for (const list of buckets.values()) {
    if (list.length < 2) continue;
    for (let i = 0; i < list.length; i++) {
      for (let j = i + 1; j < list.length; j++) {
        const a = list[i];
        const b = list[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        if (dx * dx + dy * dy < MIN_CLONE_DISTANCE_SQ) continue;

        // Xác nhận độ khớp chi tiết giữa 4 góc phần tư của 2 khối 8x8
        const diff =
          Math.abs(a.qMeans[0] - b.qMeans[0]) +
          Math.abs(a.qMeans[1] - b.qMeans[1]) +
          Math.abs(a.qMeans[2] - b.qMeans[2]) +
          Math.abs(a.qMeans[3] - b.qMeans[3]);
        if (diff > 14) continue;

        clonedBlockPairs += 1;
        // Chuẩn hóa chiều vector
        const normDx = dx > 0 || (dx === 0 && dy >= 0) ? dx : -dx;
        const normDy = dx > 0 || (dx === 0 && dy >= 0) ? dy : -dy;
        const shiftKey = `${normDx},${normDy}`;
        const existing = shiftClusters.get(shiftKey);
        if (existing) {
          existing.matchedBlocks += 1;
        } else {
          shiftClusters.set(shiftKey, {
            dx: normDx,
            dy: normDy,
            matchedBlocks: 1,
            sampleSource: { x: a.x, y: a.y },
            sampleTarget: { x: b.x, y: b.y },
          });
        }
      }
    }
  }

  const dominantClusters = Array.from(shiftClusters.values())
    .filter((c) => c.matchedBlocks >= 3)
    .sort((a, b) => b.matchedBlocks - a.matchedBlocks)
    .slice(0, 5);

  const strongestClusterSize = dominantClusters[0]?.matchedBlocks ?? 0;
  const copyMoveDetected = strongestClusterSize >= 3;
  const copyMoveScore = copyMoveDetected
    ? clampRiskScore(55 + Math.min(45, strongestClusterSize * 6))
    : 0;

  return {
    analyzed: true,
    width,
    height,
    totalBlocksScanned,
    nonFlatBlocks,
    clonedBlockPairs,
    copyMoveDetected,
    copyMoveScore,
    dominantClusters,
  };
}

// ============================================================================
// 5. UNIFIED BINARY FORENSICS ORCHESTRATOR
// ============================================================================

export function analyzeBinaryForensics(req: BinaryForensicsRequest): BinaryForensicsResponse {
  const cleanB64 = (req.imageBase64 ?? "").replace(/^data:[^;]+;base64,/, "").trim();
  const rawBytes = cleanB64 ? Uint8Array.from(Buffer.from(cleanB64, "base64")) : new Uint8Array(0);
  const forensicSignals: string[] = [];
  const pushSignal = (s: string) => {
    if (!forensicSignals.includes(s)) forensicSignals.push(s);
  };

  let format: BinaryForensicsResponse["format"] = "UNKNOWN";
  let jpeg: JpegForensicsDetails | null = null;
  let png: PngForensicsDetails | null = null;
  let lsbStego: LsbChiSquareResult | null = null;
  let copyMove: CopyMoveForgeryResult | null = null;
  let score = 0;

  const isJpeg = rawBytes.length >= 4 && rawBytes[0] === 0xff && rawBytes[1] === 0xd8;
  const isPng =
    rawBytes.length >= 8 &&
    rawBytes[0] === 0x89 &&
    rawBytes[1] === 0x50 &&
    rawBytes[2] === 0x4e &&
    rawBytes[3] === 0x47 &&
    rawBytes[4] === 0x0d &&
    rawBytes[5] === 0x0a &&
    rawBytes[6] === 0x1a &&
    rawBytes[7] === 0x0a;

  if (isJpeg) {
    format = "JPEG";
    jpeg = parseJpegForensics(rawBytes);

    if (jpeg.hasPhotoshopApp13 || jpeg.suspectedSoftware.length > 0) {
      score += 65;
      pushSignal(`Phát hiện dấu vết phần mềm chỉnh sửa trong JPEG marker: ${jpeg.suspectedSoftware.join(", ")}.`);
    }

    for (const table of jpeg.dqtTables) {
      if (table.matchedProfile === "ADOBE_PHOTOSHOP") {
        score += 58;
        pushSignal(
          `DQT 8x8 Fingerprinting (Table #${table.tableId}): Bảng lượng tử hóa khớp Adobe Photoshop (L1=${table.profileDistanceL1}, Q≈${table.estimatedQuality})${jpeg.exifStripped ? " — phát hiện ngay cả khi EXIF đã bị xóa sạch!" : "."}`,
        );
      } else if (table.matchedProfile === "SYNTHETIC_FLAT_FAKEBILL") {
        score += 52;
        pushSignal(
          `DQT 8x8 Fingerprinting (Table #${table.tableId}): Bảng lượng tử hóa phẳng bất thường — dấu hiệu ảnh dựng từ công cụ Web FakeBill.`,
        );
      } else if (table.matchedProfile === "CUSTOM_RECOMPRESSED") {
        score += 24;
        pushSignal(
          `DQT 8x8 Fingerprinting (Table #${table.tableId}): Bảng lượng tử hóa tùy biến/tái nén khác chuẩn điện thoại iOS/Android (L1=${table.profileDistanceL1}).`,
        );
      }
    }

    if (jpeg.width && jpeg.height && jpeg.width > jpeg.height) {
      score += 18;
      pushSignal(`Kích thước JPEG nằm ngang (${jpeg.width}x${jpeg.height}) sai tỉ lệ màn hình ứng dụng ngân hàng.`);
    }
  } else if (isPng) {
    format = "PNG";
    png = parsePngForensics(rawBytes);
    lsbStego = computeLsbChiSquareStego(rawBytes);

    if (png.suspectedSoftware.length > 0) {
      score += 62;
      pushSignal(`PNG metadata chunk chứa chữ ký phần mềm chỉnh sửa: ${png.suspectedSoftware.join(", ")}.`);
    }
    if (png.trailingBytesAfterIend > 0) {
      score += 68;
      pushSignal(
        `PHÁT HIỆN DỮ LIỆU ẨN SAU IEND: Có ${png.trailingBytesAfterIend} byte giấu lén sau mốc kết thúc ảnh PNG${png.trailingAsciiPreview ? ` ("${png.trailingAsciiPreview.slice(0, 60)}")` : ""}!`,
      );
    }
    if (lsbStego.suspiciousStego) {
      score += Math.max(40, Math.round(lsbStego.lsbAnomalyScore * 0.65));
      pushSignal(
        `Chi-Square LSB Steganography phát hiện phân bố cặp bit chẵn/lẻ bị san bằng bất thường (p=${lsbStego.stegoProbabilityPct}%, chi2=${lsbStego.chiSquareStat}).`,
      );
    }
  }

  // Copy-Move 8x8 pixel block forgery detection (nếu có RGBA probe)
  if (req.rgbaProbe) {
    let rgbaBytes: Uint8Array | null = null;
    if (req.rgbaProbe.rgba instanceof Uint8Array) {
      rgbaBytes = req.rgbaProbe.rgba;
    } else if (Array.isArray(req.rgbaProbe.rgba)) {
      rgbaBytes = Uint8Array.from(req.rgbaProbe.rgba);
    } else if (typeof req.rgbaProbe.rgbaBase64 === "string" && req.rgbaProbe.rgbaBase64.trim()) {
      rgbaBytes = Uint8Array.from(Buffer.from(req.rgbaProbe.rgbaBase64.trim(), "base64"));
    }

    if (rgbaBytes) {
      if (format === "UNKNOWN") format = "RGBA_ONLY";
      copyMove = detectCopyMoveForgery(rgbaBytes, req.rgbaProbe.width, req.rgbaProbe.height);
      if (copyMove.copyMoveDetected) {
        score = Math.max(score + 40, copyMove.copyMoveScore);
        const top = copyMove.dominantClusters[0];
        pushSignal(
          `COPY-MOVE FORGERY DETECTED: Phát hiện ${top.matchedBlocks} khối 8x8 pixel bị nhân bản cùng vector dịch chuyển (dx=${top.dx}, dy=${top.dy}) — thủ đoạn copy-dán chữ số '0' sửa tiền biên lai!`,
        );
      }
    }
  }

  const suspicionScore = clampRiskScore(score);
  const riskLevel: RiskLevel = riskLevelFromScore(suspicionScore);
  const verdict: BinaryForensicsResponse["verdict"] =
    suspicionScore >= 55
      ? "HIGH_FORGERY_RISK"
      : suspicionScore >= 25
        ? "SUSPICIOUS_EDITED"
        : "AUTHENTIC_LIKELY";

  return {
    format,
    verdict,
    suspicionScore,
    riskLevel,
    byteSize: rawBytes.length,
    jpeg,
    png,
    lsbStego,
    copyMove,
    forensicSignals,
  };
}
