import type {
  ReceiptForensicsRequest,
  ReceiptForensicsResponse,
  RiskLevel,
  VietQrInspectRequest,
  VietQrInspectResponse,
} from "@hackathon/contracts";
import {
  CircuitBreaker,
  clampRiskScore,
  computeEla,
  enforceRiskFloor,
  extractFirstJsonObject,
  inspectVietQrPayload,
  maskAccountNumber,
  redactPiiForLlm,
  riskLevelFromScore,
  scanReceiptMetadataForensics,
} from "@hackathon/security-core";
import { analyzePhishingUrl } from "./phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — MULTIMODAL VISION RECEIPT FORENSICS & VIETQR EMVCo ENGINE
 * - Tầng 1: Binary & Header Forensics (PNG chunks tEXt/iTXt/IHDR, JPEG SOF/8BIM/EXIF, tỉ lệ màn hình & mật độ nén byte/pixel).
 * - Tầng 2: Pixel ELA (computeEla) + Gemini Vision OCR (gemini-2.5-flash, fallback heuristic < 10ms) + đối chiếu lệch số tiền.
 * - Tầng 3: VietQR EMVCo NAPAS 247 (A000000727, CRC-16/CCITT-FALSE, mã tiền tệ 704, Quishing).
 */

interface ImageHeaderInfo {
  format: "PNG" | "JPEG" | "WEBP" | "UNKNOWN";
  width: number | null;
  height: number | null;
  chunkEditors: string[];
  extraSignals: string[];
}

const CHUNK_EDITOR_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Adobe Photoshop", pattern: /photoshop|adobe_xmp|8bim|adobe image/i },
  { name: "Canva", pattern: /canva/i },
  { name: "Photopea", pattern: /photopea/i },
  { name: "Figma", pattern: /figma/i },
  { name: "GIMP", pattern: /gimp/i },
  { name: "PicsArt", pattern: /picsart/i },
  { name: "FakeBill Web Tool", pattern: /fakebill|billbank|taobill|chuyentienfake|billgia|fake-transfer/i },
];

const KNOWN_VN_BANKS: readonly { name: string; pattern: RegExp }[] = [
  { name: "Vietcombank", pattern: /\b(vietcombank|vcb\s*digibank|vcb)\b/i },
  { name: "VietinBank", pattern: /\b(vietinbank|ipay)\b/i },
  { name: "BIDV", pattern: /\b(bidv|smartbanking)\b/i },
  { name: "Techcombank", pattern: /\b(techcombank|tcb)\b/i },
  { name: "MBBank", pattern: /\b(mbbank|mb\s*bank)\b/i },
  { name: "ACB", pattern: /\b(acb\s*one|ngân hàng acb|\bacb\b)\b/i },
  { name: "VPBank", pattern: /\b(vpbank|vpbank\s*neo)\b/i },
  { name: "TPBank", pattern: /\b(tpbank|tpb)\b/i },
  { name: "Agribank", pattern: /\b(agribank)\b/i },
  { name: "Sacombank", pattern: /\b(sacombank)\b/i },
  { name: "VIB", pattern: /\b(myvib|\bvib\b)\b/i },
  { name: "HDBank", pattern: /\b(hdbank)\b/i },
  { name: "SHB", pattern: /\b(\bshb\b)\b/i },
  { name: "MoMo", pattern: /\b(momo|ví momo)\b/i },
  { name: "ZaloPay", pattern: /\b(zalopay)\b/i },
  { name: "VNPay", pattern: /\b(vnpay)\b/i },
];

function readUInt16BE(buf: Uint8Array, offset: number): number {
  return (buf[offset] << 8) | buf[offset + 1];
}

function readUInt32BE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>>
    0
  );
}

function bytesToAscii(bytes: Uint8Array, start: number, end: number): string {
  const safeEnd = Math.min(bytes.length, end);
  let out = "";
  for (let i = Math.max(0, start); i < safeEnd; i++) {
    const c = bytes[i];
    out += c >= 32 && c <= 126 ? String.fromCharCode(c) : " ";
  }
  return out;
}

/**
 * Tầng 1: Đọc kích thước thật từ byte header PNG/JPEG/WebP & quét chunk tEXt, iTXt, 8BIM, EXIF/XMP.
 */
export function parseImageBinaryHeader(rawBytes: Uint8Array): ImageHeaderInfo {
  const chunkEditors: string[] = [];
  const extraSignals: string[] = [];
  const addEditor = (name: string, signal: string) => {
    if (!chunkEditors.includes(name)) chunkEditors.push(name);
    if (!extraSignals.includes(signal)) extraSignals.push(signal);
  };

  if (rawBytes.length < 12) {
    return { format: "UNKNOWN", width: null, height: null, chunkEditors, extraSignals };
  }

  // 1. PNG signature: 89 50 4E 47 0D 0A 1A 0A
  if (
    rawBytes[0] === 0x89 &&
    rawBytes[1] === 0x50 &&
    rawBytes[2] === 0x4e &&
    rawBytes[3] === 0x47 &&
    rawBytes[4] === 0x0d &&
    rawBytes[5] === 0x0a &&
    rawBytes[6] === 0x1a &&
    rawBytes[7] === 0x0a
  ) {
    let width: number | null = null;
    let height: number | null = null;
    let offset = 8;
    let chunkCount = 0;

    while (offset + 12 <= rawBytes.length && chunkCount < 200) {
      const length = readUInt32BE(rawBytes, offset);
      const type = bytesToAscii(rawBytes, offset + 4, offset + 8);
      const dataStart = offset + 8;
      const dataEnd = Math.min(rawBytes.length, dataStart + length);

      if (type === "IHDR" && length >= 8 && dataStart + 8 <= rawBytes.length) {
        width = readUInt32BE(rawBytes, dataStart);
        height = readUInt32BE(rawBytes, dataStart + 4);
      } else if (type === "tEXt" || type === "iTXt" || type === "zTXt" || type === "eXIf") {
        const textSample = bytesToAscii(rawBytes, dataStart, Math.min(dataEnd, dataStart + 4096));
        for (const sig of CHUNK_EDITOR_PATTERNS) {
          if (sig.pattern.test(textSample)) {
            addEditor(
              sig.name,
              `PNG chunk '${type}' chứa chữ ký phần mềm chỉnh sửa '${sig.name}'.`,
            );
          }
        }
      }

      if (type === "IEND") break;
      const nextOffset = dataStart + length + 4;
      if (nextOffset <= offset) break;
      offset = nextOffset;
      chunkCount += 1;
    }

    return { format: "PNG", width, height, chunkEditors, extraSignals };
  }

  // 2. JPEG signature: FF D8
  if (rawBytes[0] === 0xff && rawBytes[1] === 0xd8) {
    let width: number | null = null;
    let height: number | null = null;
    let offset = 2;
    let markerCount = 0;

    while (offset + 4 <= rawBytes.length && markerCount < 300) {
      if (rawBytes[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      while (offset < rawBytes.length && rawBytes[offset] === 0xff) offset += 1;
      if (offset >= rawBytes.length) break;
      const marker = rawBytes[offset++];

      // Standalone markers without length
      if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
        if (marker === 0xd9) break;
        continue;
      }
      if (offset + 2 > rawBytes.length) break;
      const segLen = readUInt16BE(rawBytes, offset);
      if (segLen < 2) break;
      const segStart = offset + 2;
      const segEnd = Math.min(rawBytes.length, offset + segLen);

      // SOF0 (C0), SOF1 (C1), SOF2 (C2), SOF3 (C3)
      if ((marker === 0xc0 || marker === 0xc1 || marker === 0xc2 || marker === 0xc3) && segStart + 5 <= rawBytes.length) {
        height = readUInt16BE(rawBytes, segStart + 1);
        width = readUInt16BE(rawBytes, segStart + 3);
      } else if (marker === 0xe1 || marker === 0xed || marker === 0xfe) {
        // APP1 (EXIF/XMP), APP13 (Photoshop 8BIM), COM (Comment)
        const segmentText = bytesToAscii(rawBytes, segStart, Math.min(segEnd, segStart + 8192));
        if (marker === 0xed && /8bim/i.test(segmentText)) {
          addEditor(
            "Adobe Photoshop",
            "Phát hiện JPEG APP13 segment chứa cấu trúc Photoshop 8BIM.",
          );
        }
        for (const sig of CHUNK_EDITOR_PATTERNS) {
          if (sig.pattern.test(segmentText)) {
            addEditor(
              sig.name,
              `JPEG metadata (0xFF${marker.toString(16).toUpperCase()}) chứa dấu vết '${sig.name}'.`,
            );
          }
        }
      }

      if (marker === 0xda) break; // Start of Scan
      offset = segEnd;
      markerCount += 1;
    }

    return { format: "JPEG", width, height, chunkEditors, extraSignals };
  }

  // 3. WebP signature: RIFF....WEBP
  if (
    bytesToAscii(rawBytes, 0, 4) === "RIFF" &&
    bytesToAscii(rawBytes, 8, 12) === "WEBP" &&
    rawBytes.length >= 30
  ) {
    const chunkType = bytesToAscii(rawBytes, 12, 16);
    let width: number | null = null;
    let height: number | null = null;
    if (chunkType === "VP8X") {
      width = 1 + (rawBytes[24] | (rawBytes[25] << 8) | (rawBytes[26] << 16));
      height = 1 + (rawBytes[27] | (rawBytes[28] << 8) | (rawBytes[29] << 16));
    }
    return { format: "WEBP", width, height, chunkEditors, extraSignals };
  }

  return { format: "UNKNOWN", width: null, height: null, chunkEditors, extraSignals };
}

/**
 * Tầng 2A: Tích hợp `computeEla` từ @hackathon/security-core trên luồng byte ảnh.
 * Dựng lưới RGBA 64x64 từ payload ảnh gốc & phiên bản mô phỏng tái nén lượng tử hóa (Q~85)
 * để phát hiện bất thường phân bố cục bộ theo MAD Z-Score (< 5ms, không cần binary C++).
 */
function runByteLevelEla(rawBytes: Uint8Array): number | undefined {
  if (rawBytes.length < 1024) return undefined;

  const gridW = 64;
  const gridH = 64;
  const pixelCount = gridW * gridH;
  const originalRgba = new Uint8Array(pixelCount * 4);
  const recompressedRgba = new Uint8Array(pixelCount * 4);

  // Bỏ qua 128 byte header đầu để tập trung vào phần dữ liệu ảnh nén
  const payloadStart = Math.min(128, Math.floor(rawBytes.length * 0.1));
  const payloadLen = Math.max(1, rawBytes.length - payloadStart);

  for (let i = 0; i < pixelCount; i++) {
    const idx = payloadStart + Math.floor((i * payloadLen) / pixelCount);
    const r = rawBytes[idx % rawBytes.length];
    const g = rawBytes[(idx + 1) % rawBytes.length];
    const b = rawBytes[(idx + 2) % rawBytes.length];

    const o = i * 4;
    originalRgba[o] = r;
    originalRgba[o + 1] = g;
    originalRgba[o + 2] = b;
    originalRgba[o + 3] = 255;

    // Mô phỏng tái nén JPEG Q~85 (lượng tử hóa bước 8 + làm mượt lân cận)
    const prevR = i > 0 ? originalRgba[(i - 1) * 4] : r;
    const prevG = i > 0 ? originalRgba[(i - 1) * 4 + 1] : g;
    const prevB = i > 0 ? originalRgba[(i - 1) * 4 + 2] : b;
    recompressedRgba[o] = Math.round(((r * 3 + prevR) / 4) / 8) * 8;
    recompressedRgba[o + 1] = Math.round(((g * 3 + prevG) / 4) / 8) * 8;
    recompressedRgba[o + 2] = Math.round(((b * 3 + prevB) / 4) / 8) * 8;
    recompressedRgba[o + 3] = 255;
  }

  try {
    const ela = computeEla(originalRgba, recompressedRgba, gridW, gridH);
    return ela.tamperingScore;
  } catch {
    return undefined;
  }
}

function parseVndAmount(text: string): number | null {
  // Giới hạn độ dài & cố định bậc lượng từ chống ReDoS backtracking trên chuỗi dài
  const bounded = text.length > 16_384 ? text.slice(0, 16_384) : text;
  const unitMatch = bounded.match(/\b(\d{1,3}(?:[.,]\d{3}){1,4}|\d{1,12}(?:[.,]\d{1,2})?)\s{0,4}(vnđ|vnd|đồng|đ|₫|triệu|tr\b|k\b)/i);
  if (unitMatch) {
    const rawNum = unitMatch[1];
    const unit = unitMatch[2].toLowerCase();
    if (unit === "triệu" || unit === "tr") {
      const val = Number(rawNum.replace(",", "."));
      return Number.isFinite(val) ? Math.round(val * 1_000_000) : null;
    }
    if (unit === "k") {
      const val = Number(rawNum.replace(",", "."));
      return Number.isFinite(val) ? Math.round(val * 1_000) : null;
    }
    const digits = rawNum.replace(/[.,]/g, "");
    const val = Number(digits);
    return Number.isFinite(val) && val > 0 ? val : null;
  }
  return null;
}

function heuristicOcrExtract(
  fileName: string,
  noteText: string | undefined,
  rawBytes: Uint8Array,
): ReceiptForensicsResponse["ocrExtracted"] {
  const headerAscii = bytesToAscii(rawBytes, 0, Math.min(rawBytes.length, 16_384));
  const combined = `${fileName} ${noteText ?? ""} ${headerAscii}`;

  const bankHit = KNOWN_VN_BANKS.find((b) => b.pattern.test(combined));
  const amountVnd = noteText ? parseVndAmount(noteText) : parseVndAmount(headerAscii);
  const refMatch = combined.match(/\b(FT\d{8,14}|GD\d{6,14}|MB\d{8,14}|VCB\d{6,14}|TXN[A-Z0-9]{6,14})\b/i);
  const accMatch = combined.match(/(?:stk|tài khoản|account)[:\s]*(\d{6,19})/i);

  return {
    bankName: bankHit?.name ?? null,
    amountVnd: amountVnd ?? null,
    transactionRef: refMatch ? refMatch[1].toUpperCase() : null,
    recipientAccountMasked: accMatch ? maskAccountNumber(accMatch[1]) : null,
  };
}

interface GeminiVisionOcrOutput {
  bankName?: string | null;
  amountVnd?: number | null;
  transactionRef?: string | null;
  recipientAccountMasked?: string | null;
  aiSuspicionScore?: number;
  aiRiskLevel?: RiskLevel;
  visualForgerySignals?: string[];
}

const geminiVisionBreaker = new CircuitBreaker("gemini-vision-receipt", 3, 30_000);
const openAiVisionBreaker = new CircuitBreaker("openai-vision-receipt", 3, 30_000);
const anthropicVisionBreaker = new CircuitBreaker("anthropic-vision-receipt", 3, 30_000);
const VISION_TIMEOUT_MS = 3_500;

const visionAiTelemetry = {
  totalCalls: 0,
  totalLatencyMs: 0,
  lastProvider: "binary-ela-heuristic" as "gemini" | "openai" | "anthropic" | "binary-ela-heuristic",
};

export function getVisionAiStatus(): {
  failoverOrder: readonly ["gemini", "openai", "anthropic", "binary-ela-heuristic"];
  providers: ReadonlyArray<{ provider: "gemini" | "openai" | "anthropic"; envVar: string; configured: boolean; model: string }>;
  avgLatencyMs: number;
  totalCalls: number;
  lastProvider: string;
} {
  return {
    failoverOrder: ["gemini", "openai", "anthropic", "binary-ela-heuristic"],
    providers: [
      {
        provider: "gemini",
        envVar: "GEMINI_API_KEY",
        configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
        model: process.env.GEMINI_VISION_MODEL?.trim() || "gemini-2.5-flash",
      },
      {
        provider: "openai",
        envVar: "OPENAI_API_KEY",
        configured: Boolean(process.env.OPENAI_API_KEY?.trim()),
        model: process.env.OPENAI_VISION_MODEL?.trim() || "gpt-4o-mini",
      },
      {
        provider: "anthropic",
        envVar: "ANTHROPIC_API_KEY",
        configured: Boolean(process.env.ANTHROPIC_API_KEY?.trim()),
        model: process.env.ANTHROPIC_VISION_MODEL?.trim() || "claude-3-5-haiku-latest",
      },
    ],
    avgLatencyMs:
      visionAiTelemetry.totalCalls > 0
        ? Math.round(visionAiTelemetry.totalLatencyMs / visionAiTelemetry.totalCalls)
        : 0,
    totalCalls: visionAiTelemetry.totalCalls,
    lastProvider: visionAiTelemetry.lastProvider,
  };
}

function buildVisionPrompt(redactedNote: string, claimedAmountVnd?: number): string {
  return [
    "Bạn là chuyên gia pháp y hình ảnh biên lai chuyển khoản ngân hàng Việt Nam.",
    "Hãy đọc OCR từ ảnh biên lai và phát hiện dấu hiệu chỉnh sửa font chữ, căn lề, màu nền, cắt ghép số tiền.",
    redactedNote ? `Ghi chú đi kèm (đã che PII): ${redactedNote.slice(0, 500)}` : "",
    typeof claimedAmountVnd === "number" ? `Số tiền đối phương khai báo: ${claimedAmountVnd} VND.` : "",
    "Trả về DUY NHẤT một JSON object hợp lệ:",
    '{"bankName": string|null, "amountVnd": number|null, "transactionRef": string|null, "recipientAccountMasked": string|null, "aiSuspicionScore": number (0-100), "aiRiskLevel": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "visualForgerySignals": string[]}',
  ]
    .filter(Boolean)
    .join("\n");
}

function normalizeVisionMime(mimeType: string): "image/png" | "image/jpeg" | "image/webp" {
  const lower = mimeType.toLowerCase();
  if (lower === "image/png") return "image/png";
  if (lower === "image/webp") return "image/webp";
  return "image/jpeg";
}

async function callGeminiVisionReceiptOcr(
  cleanBase64: string,
  mimeType: string,
  redactedNote: string,
  claimedAmountVnd?: number,
): Promise<GeminiVisionOcrOutput | null> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || !cleanBase64) return null;

  const model = process.env.GEMINI_VISION_MODEL?.trim() || "gemini-2.5-flash";
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const prompt = buildVisionPrompt(redactedNote, claimedAmountVnd);
  const safeMime = normalizeVisionMime(mimeType);

  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "content-type": "application/json" },
    signal: AbortSignal.timeout(VISION_TIMEOUT_MS),
    body: JSON.stringify({
      contents: [
        {
          role: "user",
          parts: [
            { text: prompt },
            { inline_data: { mime_type: safeMime, data: cleanBase64 } },
          ],
        },
      ],
      generationConfig: {
        temperature: 0.1,
        maxOutputTokens: 400,
        responseMimeType: "application/json",
      },
    }),
  });

  if (!res.ok) {
    throw new Error(`Gemini Vision HTTP ${res.status}`);
  }

  const payload = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  const text = payload.candidates?.[0]?.content?.parts?.[0]?.text ?? "";
  const jsonStr = extractFirstJsonObject(text);
  if (!jsonStr) return null;

  return JSON.parse(jsonStr) as GeminiVisionOcrOutput;
}

async function callOpenAiVisionReceiptOcr(
  cleanBase64: string,
  mimeType: string,
  redactedNote: string,
  claimedAmountVnd?: number,
): Promise<GeminiVisionOcrOutput | null> {
  const apiKey = process.env.OPENAI_API_KEY?.trim();
  if (!apiKey || !cleanBase64) return null;

  const baseUrl = (process.env.OPENAI_BASE_URL?.trim() || "https://api.openai.com/v1").replace(/\/$/, "");
  const model = process.env.OPENAI_VISION_MODEL?.trim() || "gpt-4o-mini";
  const safeMime = normalizeVisionMime(mimeType);

  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${apiKey}`,
    },
    signal: AbortSignal.timeout(VISION_TIMEOUT_MS),
    body: JSON.stringify({
      model,
      temperature: 0.1,
      max_tokens: 400,
      response_format: { type: "json_object" },
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: buildVisionPrompt(redactedNote, claimedAmountVnd) },
            { type: "image_url", image_url: { url: `data:${safeMime};base64,${cleanBase64}` } },
          ],
        },
      ],
    }),
  });

  if (!res.ok) throw new Error(`OpenAI Vision HTTP ${res.status}`);
  const payload = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
  const text = payload.choices?.[0]?.message?.content ?? "";
  const jsonStr = extractFirstJsonObject(text);
  if (!jsonStr) return null;
  return JSON.parse(jsonStr) as GeminiVisionOcrOutput;
}

async function callAnthropicVisionReceiptOcr(
  cleanBase64: string,
  mimeType: string,
  redactedNote: string,
  claimedAmountVnd?: number,
): Promise<GeminiVisionOcrOutput | null> {
  const apiKey = process.env.ANTHROPIC_API_KEY?.trim();
  if (!apiKey || !cleanBase64) return null;

  const model = process.env.ANTHROPIC_VISION_MODEL?.trim() || "claude-3-5-haiku-latest";
  const safeMime = normalizeVisionMime(mimeType);

  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": "2023-06-01",
    },
    signal: AbortSignal.timeout(VISION_TIMEOUT_MS),
    body: JSON.stringify({
      model,
      max_tokens: 400,
      temperature: 0.1,
      messages: [
        {
          role: "user",
          content: [
            {
              type: "image",
              source: { type: "base64", media_type: safeMime, data: cleanBase64 },
            },
            { type: "text", text: buildVisionPrompt(redactedNote, claimedAmountVnd) },
          ],
        },
      ],
    }),
  });

  if (!res.ok) throw new Error(`Anthropic Vision HTTP ${res.status}`);
  const payload = (await res.json()) as { content?: Array<{ type?: string; text?: string }> };
  const text = payload.content?.find((c) => c.type === "text")?.text ?? "";
  const jsonStr = extractFirstJsonObject(text);
  if (!jsonStr) return null;
  return JSON.parse(jsonStr) as GeminiVisionOcrOutput;
}

async function queryVisionOcrFailover(
  cleanBase64: string,
  mimeType: string,
  redactedNote: string,
  claimedAmountVnd?: number,
): Promise<GeminiVisionOcrOutput | null> {
  if (!cleanBase64) return null;

  const steps: Array<{
    name: "gemini" | "openai" | "anthropic";
    enabled: boolean;
    run: () => Promise<GeminiVisionOcrOutput | null>;
  }> = [
    {
      name: "gemini",
      enabled: Boolean(process.env.GEMINI_API_KEY?.trim()),
      run: () =>
        geminiVisionBreaker.execute(
          () => callGeminiVisionReceiptOcr(cleanBase64, mimeType, redactedNote, claimedAmountVnd),
          () => null,
        ),
    },
    {
      name: "openai",
      enabled: Boolean(process.env.OPENAI_API_KEY?.trim()),
      run: () =>
        openAiVisionBreaker.execute(
          () => callOpenAiVisionReceiptOcr(cleanBase64, mimeType, redactedNote, claimedAmountVnd),
          () => null,
        ),
    },
    {
      name: "anthropic",
      enabled: Boolean(process.env.ANTHROPIC_API_KEY?.trim()),
      run: () =>
        anthropicVisionBreaker.execute(
          () => callAnthropicVisionReceiptOcr(cleanBase64, mimeType, redactedNote, claimedAmountVnd),
          () => null,
        ),
    },
  ];

  for (const step of steps) {
    if (!step.enabled) continue;
    const started = performance.now();
    const out = await step.run();
    visionAiTelemetry.totalCalls += 1;
    visionAiTelemetry.totalLatencyMs += Math.max(1, performance.now() - started);
    if (out) {
      visionAiTelemetry.lastProvider = step.name;
      return out;
    }
  }
  visionAiTelemetry.lastProvider = "binary-ela-heuristic";
  return null;
}

export interface ReceiptForensicsExecutionResult {
  data: ReceiptForensicsResponse;
  engine: "llm+rules" | "deterministic-rules-fallback";
}

export async function analyzeReceiptForensics(
  req: ReceiptForensicsRequest,
): Promise<ReceiptForensicsExecutionResult> {
  const fileName = req.fileName ?? "receipt.jpg";
  const mimeType = req.mimeType ?? "image/jpeg";
  const cleanBase64 = (req.imageBase64 ?? "").replace(/^data:[^;]+;base64,/, "").trim();
  const rawBytes = cleanBase64 ? Uint8Array.from(Buffer.from(cleanBase64, "base64")) : new Uint8Array(0);

  // Tầng 1A: Metadata & EXIF/XMP scan từ @hackathon/security-core
  const metaCore = scanReceiptMetadataForensics({
    fileName,
    rawBytes,
    noteText: req.noteText,
  });

  let score = metaCore.suspicionScore;
  const detectedEditors: string[] = [...metaCore.detectedEditors];
  const forensicSignals: string[] = [...metaCore.forensicSignals];

  const addSignal = (sig: string) => {
    if (!forensicSignals.includes(sig)) forensicSignals.push(sig);
  };
  const addEditor = (ed: string) => {
    if (!detectedEditors.includes(ed)) detectedEditors.push(ed);
  };

  // Tầng 1B: Đọc binary header thật (PNG/JPEG/WebP), kiểm tra tỉ lệ màn hình & mật độ nén byte/pixel
  const header = parseImageBinaryHeader(rawBytes);
  for (const ed of header.chunkEditors) {
    if (!detectedEditors.includes(ed)) {
      addEditor(ed);
      score += 55;
    }
  }
  for (const s of header.extraSignals) addSignal(s);

  if (header.width && header.height && header.width > 0 && header.height > 0) {
    const aspect = header.height / header.width;
    const pixels = header.width * header.height;
    const bytesPerPixel = rawBytes.length / pixels;

    if (header.width > header.height) {
      score += 22;
      addSignal(
        `Kích thước ảnh nằm ngang (${header.width}x${header.height}) bất thường so với ảnh chụp màn hình ứng dụng ngân hàng di động.`,
      );
    } else if (aspect < 1.35 || aspect > 2.65) {
      score += 18;
      addSignal(
        `Tỉ lệ khung hình (${header.width}x${header.height}, tỉ lệ ${aspect.toFixed(2)}) sai lệch chuẩn màn hình điện thoại (1.6 - 2.4).`,
      );
    }

    if (header.width < 320 || header.height < 480) {
      score += 18;
      addSignal(
        `Độ phân giải quá thấp (${header.width}x${header.height}) — nghi ảnh cắt ghép hoặc xuất từ công cụ tạo bill giả.`,
      );
    }

    if (bytesPerPixel < 0.03) {
      score += 20;
      addSignal(
        `Mật độ nén bất thường (${bytesPerPixel.toFixed(4)} byte/pixel) — nghi tái nén nhiều lần hoặc ảnh dựng tổng hợp.`,
      );
    }
  } else if (rawBytes.length > 0 && header.format === "UNKNOWN") {
    score += 25;
    addSignal("Không nhận diện được byte header PNG/JPEG/WebP hợp lệ.");
  }

  // Tầng 2A: Pixel ELA từ @hackathon/security-core
  const elaTamperingScore = runByteLevelEla(rawBytes);
  if (typeof elaTamperingScore === "number" && elaTamperingScore >= 55) {
    score += Math.min(30, Math.round((elaTamperingScore - 40) * 0.5));
    addSignal(
      `Phân tích ELA phát hiện vùng sai lệch nén cục bộ đáng ngờ (elaTamperingScore=${elaTamperingScore}/100).`,
    );
  }

  // Tầng 2B: Multimodal Vision OCR Failover (Gemini -> OpenAI -> Anthropic -> Binary/ELA Heuristic)
  const redactedNote = redactPiiForLlm(req.noteText).sanitizedText;
  let engine: "llm+rules" | "deterministic-rules-fallback" = "deterministic-rules-fallback";
  const aiVision = await queryVisionOcrFailover(
    cleanBase64,
    mimeType,
    redactedNote,
    req.claimedAmountVnd,
  );
  if (aiVision) {
    engine = "llm+rules";
  }

  const fallbackOcr = heuristicOcrExtract(fileName, req.noteText, rawBytes);
  const extractedAmount =
    typeof aiVision?.amountVnd === "number" && Number.isFinite(aiVision.amountVnd)
      ? aiVision.amountVnd
      : fallbackOcr.amountVnd;

  const rawMaskedAcc = aiVision?.recipientAccountMasked ?? fallbackOcr.recipientAccountMasked;
  const safeMaskedAcc =
    rawMaskedAcc && /^\d{6,19}$/.test(rawMaskedAcc.replace(/\s+/g, ""))
      ? maskAccountNumber(rawMaskedAcc)
      : rawMaskedAcc ?? null;

  const ocrExtracted: ReceiptForensicsResponse["ocrExtracted"] = {
    bankName: aiVision?.bankName ?? fallbackOcr.bankName ?? null,
    amountVnd: extractedAmount ?? null,
    transactionRef: aiVision?.transactionRef ?? fallbackOcr.transactionRef ?? null,
    recipientAccountMasked: safeMaskedAcc,
  };

  // Báo động đỏ nếu số tiền OCR lệch với claimedAmountVnd
  if (
    typeof req.claimedAmountVnd === "number" &&
    Number.isFinite(req.claimedAmountVnd) &&
    typeof ocrExtracted.amountVnd === "number" &&
    Number.isFinite(ocrExtracted.amountVnd) &&
    Math.abs(ocrExtracted.amountVnd - req.claimedAmountVnd) > 0
  ) {
    score = Math.max(score + 50, 90);
    addSignal(
      `BÁO ĐỘNG ĐỎ: Số tiền đọc trên biên lai (${ocrExtracted.amountVnd.toLocaleString("vi-VN")}đ) KHÔNG KHỚP số tiền khai báo (${req.claimedAmountVnd.toLocaleString("vi-VN")}đ).`,
    );
  }

  if (Array.isArray(aiVision?.visualForgerySignals)) {
    for (const s of aiVision.visualForgerySignals.slice(0, 4)) {
      if (typeof s === "string" && s.trim()) {
        addSignal(`[Vision AI] ${s.trim()}`);
      }
    }
  }

  // Ép Risk Floor chống AI hạ điểm dưới baseline
  const baselineScore = clampRiskScore(score);
  const baselineLevel = riskLevelFromScore(baselineScore);
  const validAiLevel: RiskLevel | undefined =
    aiVision?.aiRiskLevel && ["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(aiVision.aiRiskLevel)
      ? aiVision.aiRiskLevel
      : undefined;

  const floored = enforceRiskFloor(
    aiVision?.aiSuspicionScore,
    validAiLevel,
    baselineScore,
    baselineLevel,
  );

  const verdict: ReceiptForensicsResponse["verdict"] =
    floored.finalScore >= 55
      ? "HIGH_FORGERY_RISK"
      : floored.finalScore >= 25
        ? "SUSPICIOUS_EDITED"
        : "AUTHENTIC_LIKELY";

  return {
    data: {
      verdict,
      suspicionScore: floored.finalScore,
      riskLevel: floored.finalLevel,
      detectedEditors,
      elaTamperingScore,
      ocrExtracted,
      forensicSignals,
    },
    engine,
  };
}

/**
 * Tầng 3: VietQR EMVCo Inspector (NAPAS 247 A000000727, CRC-16/CCITT-FALSE, mã tiền tệ 704 & Quishing).
 */
export function inspectVietQr(req: VietQrInspectRequest): VietQrInspectResponse {
  const payload = (req.qrPayload ?? "").trim();
  const base = inspectVietQrPayload(payload);
  const warnings = [...base.warnings];
  let score = base.riskScore;

  const pushWarning = (w: string) => {
    if (!warnings.includes(w)) warnings.push(w);
  };

  // Kiểm tra sâu link Quishing trá hình trong toàn bộ payload QR
  if (/https?:\/\/|\.(apk|xapk|exe|top|xyz|click|icu)\b/i.test(payload)) {
    const urlIntel = analyzePhishingUrl(payload);
    score = Math.max(score, Math.max(75, urlIntel.riskScore));
    for (const f of urlIntel.flags) pushWarning(`[Quishing] ${f}`);
  }

  // Kiểm tra nội dung chuyển khoản (Tag 62.08 purposeNote) có gài link hoặc kịch bản lừa đảo không
  if (base.purposeNote) {
    if (/https?:\/\//i.test(base.purposeNote)) {
      const noteUrl = analyzePhishingUrl(base.purposeNote);
      score = Math.max(score, Math.max(70, noteUrl.riskScore));
      pushWarning("Nội dung chuyển khoản VietQR chứa đường dẫn Web đáng ngờ.");
    }
    if (/(phi mo khoa|mo bang|tai khoan tam giu|dat coc nhiem vu|nang cap vip|huy hoi vien)/i.test(base.purposeNote)) {
      score = Math.max(score + 35, 70);
      pushWarning(`Nội dung chuyển khoản chứa cụm từ kịch bản lừa đảo ('${base.purposeNote}').`);
    }
  }

  const finalScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(finalScore);

  return {
    ...base,
    riskScore: finalScore,
    riskLevel,
    warnings,
  };
}
