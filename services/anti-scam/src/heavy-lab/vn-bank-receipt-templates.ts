import type { ReceiptForensicsRequest, ReceiptForensicsResponse, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, computeEla, riskLevelFromScore } from "@hackathon/security-core";
import {
  analyzeReceiptForensics,
  parseImageBinaryHeader,
} from "../engines/vision-receipt-forensics.js";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #1: BỘ GIÁM ĐỊNH KHUÔN MẪU BIÊN LAI 12 NGÂN HÀNG & VÍ ĐIỆN TỬ VN
 * Route: POST /api/v1/scam/analyze-receipt-deep
 * Giải quyết bài toán mất sạch metadata EXIF khi gửi ảnh qua Zalo/Messenger bằng:
 * 1. Đối chiếu quy chuẩn cấu trúc 12 ngân hàng/ví VN (regex mã giao dịch, đơn vị VND/đ, dấu phân cách, định dạng ngày giờ, tỉ lệ màn hình).
 * 2. Đối chiếu nhất quán số tiền bằng chữ tiếng Việt vs số tiền bằng số.
 * 3. Kết hợp vision-receipt-forensics.ts + Pixel-Level ELA (computeEla).
 */

export interface VnBankReceiptTemplate {
  bankId: string;
  bankName: string;
  aliases: readonly string[];
  transactionRefRegex: RegExp;
  transactionRefExample: string;
  expectedCurrency: "VND" | "đ";
  expectedThousandSeparator: "," | ".";
  timestampRegex: RegExp;
  timestampFormatHint: string;
  aspectRatioRange: readonly [number, number];
  brandAccentHex: string;
}

export const VN_BANK_RECEIPT_TEMPLATES: readonly VnBankReceiptTemplate[] = [
  {
    bankId: "VCB",
    bankName: "Vietcombank",
    aliases: ["vietcombank", "vcb", "vcb digibank", "vcbdigibank"],
    transactionRefRegex: /^(?:\d{10,12}|VCB\d{8,14}|FT\d{12})$/i,
    transactionRefExample: "260412889912 hoặc FT261029988776",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b(?:\d{2}:\d{2}(?::\d{2})?.*\d{2}\/\d{2}\/\d{4}|\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?)\b/,
    timestampFormatHint: "HH:mm Thứ ..., dd/MM/yyyy hoặc dd/MM/yyyy HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#006B3F",
  },
  {
    bankId: "MB",
    bankName: "MBBank",
    aliases: ["mbbank", "mb bank", "mb-bank", "quân đội"],
    transactionRefRegex: /^FT\d{12,14}$/i,
    transactionRefExample: "FT261029988776",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b(?:\d{2}:\d{2}:\d{2},?\s*\d{2}\/\d{2}\/\d{4}|\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2})\b/,
    timestampFormatHint: "HH:mm:ss, dd/MM/yyyy",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#141ED2",
  },
  {
    bankId: "TCB",
    bankName: "Techcombank",
    aliases: ["techcombank", "tcb", "techcombank mobile"],
    transactionRefRegex: /^FT\d{12}[A-Z0-9]{0,4}$/i,
    transactionRefExample: "FT261029988776",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b(?:\d{1,2}\s+tháng\s+\d{1,2},?\s+\d{4}.*\d{2}:\d{2}|\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2})\b/i,
    timestampFormatHint: "dd tháng MM, yyyy lúc HH:mm",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#E31837",
  },
  {
    bankId: "BIDV",
    bankName: "BIDV",
    aliases: ["bidv", "smartbanking", "bidv smartbanking"],
    transactionRefRegex: /^(?:BIDV\d{8,14}|\d{10,16}|FT\d{12})$/i,
    transactionRefExample: "BIDV2604129988 hoặc 998877665544",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#00599C",
  },
  {
    bankId: "CTG",
    bankName: "VietinBank",
    aliases: ["vietinbank", "ipay", "vietinbank ipay"],
    transactionRefRegex: /^(?:\d{12,16}|IPAY\d{8,14}|FT\d{12})$/i,
    transactionRefExample: "2026041200998812",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy HH:mm",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#005BAA",
  },
  {
    bankId: "ACB",
    bankName: "ACB",
    aliases: ["acb", "acb one", "ngân hàng á châu"],
    transactionRefRegex: /^(?:ACB\d{8,14}|\d{8,14}|FT\d{12})$/i,
    transactionRefExample: "ACB2604128899",
    expectedCurrency: "VND",
    expectedThousandSeparator: ".",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s*[-,]?\s*\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy - HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#0055A5",
  },
  {
    bankId: "VPB",
    bankName: "VPBank",
    aliases: ["vpbank", "vpbank neo", "vpb"],
    transactionRefRegex: /^(?:FT\d{12}|VPB\d{8,14})$/i,
    transactionRefExample: "FT261029988776",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#00874E",
  },
  {
    bankId: "TPB",
    bankName: "TPBank",
    aliases: ["tpbank", "tpb", "tiên phong"],
    transactionRefRegex: /^(?:FT\d{12}|\d{10,16})$/i,
    transactionRefExample: "FT261029988776",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b(?:\d{2}:\d{2}\s+\d{2}\/\d{2}\/\d{4}|\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2})\b/,
    timestampFormatHint: "HH:mm dd/MM/yyyy",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#6D28D9",
  },
  {
    bankId: "AGR",
    bankName: "Agribank",
    aliases: ["agribank", "agribank plus", "agribank e-mobile"],
    transactionRefRegex: /^(?:\d{10,16}|AGR\d{8,14}|FT\d{12})$/i,
    transactionRefExample: "26041200112233",
    expectedCurrency: "VND",
    expectedThousandSeparator: ",",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#AE1C3F",
  },
  {
    bankId: "STB",
    bankName: "Sacombank",
    aliases: ["sacombank", "sacombank pay", "stb"],
    transactionRefRegex: /^(?:STB\d{10,14}|FT\d{12}|\d{10,14})$/i,
    transactionRefExample: "STB260412998877",
    expectedCurrency: "VND",
    expectedThousandSeparator: ".",
    timestampRegex: /\b\d{2}\/\d{2}\/\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/,
    timestampFormatHint: "dd/MM/yyyy HH:mm:ss",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#005596",
  },
  {
    bankId: "MOMO",
    bankName: "MoMo",
    aliases: ["momo", "ví momo"],
    transactionRefRegex: /^\d{10,13}$/,
    transactionRefExample: "68912345678",
    expectedCurrency: "đ",
    expectedThousandSeparator: ".",
    timestampRegex: /\b(?:\d{2}:\d{2}\s*-\s*\d{2}\/\d{2}\/\d{4}|\d{2}\/\d{2}\/\d{4})\b/,
    timestampFormatHint: "HH:mm - dd/MM/yyyy",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#A50064",
  },
  {
    bankId: "ZALOPAY",
    bankName: "ZaloPay",
    aliases: ["zalopay", "ví zalopay"],
    transactionRefRegex: /^(?:\d{6}_?\d{8,14}|\d{12,18})$/,
    transactionRefExample: "260412_000088991234",
    expectedCurrency: "đ",
    expectedThousandSeparator: ".",
    timestampRegex: /\b(?:\d{2}:\d{2}\s*-\s*\d{2}\/\d{2}\/\d{4}|\d{2}\/\d{2}\/\d{4})\b/,
    timestampFormatHint: "HH:mm - dd/MM/yyyy",
    aspectRatioRange: [1.65, 2.38],
    brandAccentHex: "#0068FF",
  },
];

export interface DeepReceiptAnalyzeRequest extends ReceiptForensicsRequest {
  bankNameHint?: string;
  transactionRef?: string;
  formattedAmountText?: string;
  amountInWords?: string;
  timestampText?: string;
  ocrText?: string;
  /** Tuỳ chọn cho kiểm thử pixel-level ELA trực tiếp trên 2 buffer RGBA */
  elaPixelProbe?: {
    width: number;
    height: number;
    originalRgba: Uint8Array;
    recompressedRgba: Uint8Array;
  };
}

export interface TemplateDeviation {
  code:
    | "REF_FORMAT_MISMATCH"
    | "CURRENCY_UNIT_MISMATCH"
    | "THOUSAND_SEPARATOR_MISMATCH"
    | "TIMESTAMP_FORMAT_OR_INVALID"
    | "AMOUNT_WORDS_VS_NUMBER_MISMATCH"
    | "SCREEN_ASPECT_RATIO_MISMATCH"
    | "EXIF_STRIPPED_SOCIAL_REUPLOAD"
    | "PIXEL_ELA_LOCAL_TAMPERING";
  severity: "MEDIUM" | "HIGH" | "CRITICAL";
  field: string;
  expected: string;
  actual: string;
  explanation: string;
}

export interface DeepReceiptAnalyzeResponse extends ReceiptForensicsResponse {
  matchedBankTemplate: {
    bankId: string;
    bankName: string;
    transactionRefExample: string;
    expectedCurrency: string;
    expectedThousandSeparator: string;
  } | null;
  exifStrippedDetected: boolean;
  amountWordsParsedVnd: number | null;
  templateDeviations: TemplateDeviation[];
  pixelElaDetails?: {
    width: number;
    height: number;
    anomalousBlockCount: number;
    anomalousRatio: number;
    tamperingScore: number;
  };
}

const VN_DIGITS: Readonly<Record<string, number>> = {
  không: 0,
  linh: 0,
  lẻ: 0,
  một: 1,
  mốt: 1,
  hai: 2,
  ba: 3,
  bốn: 4,
  tư: 4,
  năm: 5,
  lăm: 5,
  nhăm: 5,
  sáu: 6,
  bảy: 7,
  bẩy: 7,
  tám: 8,
  chín: 9,
};

/**
 * Bộ giải mã số tiền bằng chữ tiếng Việt (vd: "năm triệu hai trăm nghìn đồng" -> 5200000)
 * để phát hiện kẻ gian chỉ sửa con số mà quên sửa dòng "Bằng chữ" trên biên lai!
 */
export function parseVietnameseAmountWords(raw?: string): number | null {
  if (!raw || !raw.trim()) return null;
  const cleaned = raw
    .toLowerCase()
    .replace(/\(|\)|chẵn|đồng|vnđ|vnd|\.|,/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return null;

  const tokens = cleaned.split(" ");
  let total = 0;
  let currentGroup = 0;
  let currentNum = 0;
  let sawNumericWord = false;

  for (const tok of tokens) {
    if (tok in VN_DIGITS) {
      currentNum = VN_DIGITS[tok];
      sawNumericWord = true;
    } else if (tok === "mười") {
      currentGroup += 10;
      currentNum = 0;
      sawNumericWord = true;
    } else if (tok === "mươi") {
      currentGroup += (currentNum || 1) * 10;
      currentNum = 0;
      sawNumericWord = true;
    } else if (tok === "trăm") {
      currentGroup += (currentNum || 1) * 100;
      currentNum = 0;
      sawNumericWord = true;
    } else if (tok === "nghìn" || tok === "ngàn") {
      total += (currentGroup + currentNum || 1) * 1_000;
      currentGroup = 0;
      currentNum = 0;
      sawNumericWord = true;
    } else if (tok === "triệu") {
      total += (currentGroup + currentNum || 1) * 1_000_000;
      currentGroup = 0;
      currentNum = 0;
      sawNumericWord = true;
    } else if (tok === "tỷ" || tok === "tỉ") {
      total += (currentGroup + currentNum || 1) * 1_000_000_000;
      currentGroup = 0;
      currentNum = 0;
      sawNumericWord = true;
    }
  }

  total += currentGroup + currentNum;
  return sawNumericWord && total > 0 ? total : null;
}

export function findVnBankTemplate(hintText: string): VnBankReceiptTemplate | null {
  const lower = hintText.toLowerCase();
  for (const tpl of VN_BANK_RECEIPT_TEMPLATES) {
    if (tpl.aliases.some((a) => lower.includes(a))) {
      return tpl;
    }
  }
  return null;
}

function hasExifOrXmpMetadata(rawBytes: Uint8Array): boolean {
  const limit = Math.min(rawBytes.length, 65_536);
  let ascii = "";
  for (let i = 0; i < limit; i++) {
    const c = rawBytes[i];
    ascii += c >= 32 && c <= 126 ? String.fromCharCode(c) : " ";
  }
  return /Exif|http:\/\/ns\.adobe\.com\/xap|iTXt|eXIf|ICC_PROFILE/i.test(ascii);
}

function validateCalendarTimestamp(ts: string): string | null {
  const dateMatch = ts.match(/(\d{2})\/(\d{2})\/(\d{4})/);
  if (dateMatch) {
    const day = Number(dateMatch[1]);
    const month = Number(dateMatch[2]);
    const year = Number(dateMatch[3]);
    if (month < 1 || month > 12 || day < 1 || day > 31) {
      return `Ngày tháng không tồn tại (${dateMatch[0]})`;
    }
    const parsed = new Date(year, month - 1, day);
    if (parsed.getDate() !== day || parsed.getMonth() !== month - 1) {
      return `Ngày lịch không hợp lệ (${dateMatch[0]})`;
    }
    const tomorrow = Date.now() + 86_400_000;
    if (parsed.getTime() > tomorrow) {
      return `Thời điểm giao dịch nằm ở tương lai (${dateMatch[0]})`;
    }
  }
  const timeMatch = ts.match(/\b(\d{2}):(\d{2})(?::(\d{2}))?\b/);
  if (timeMatch) {
    const hh = Number(timeMatch[1]);
    const mm = Number(timeMatch[2]);
    const ss = timeMatch[3] ? Number(timeMatch[3]) : 0;
    if (hh > 23 || mm > 59 || ss > 59) {
      return `Giờ phút giây không hợp lệ (${timeMatch[0]})`;
    }
  }
  return null;
}

export async function analyzeReceiptDeepTemplate(
  req: DeepReceiptAnalyzeRequest,
): Promise<{ data: DeepReceiptAnalyzeResponse; engine: "llm+rules" | "deterministic-rules-fallback" }> {
  // 1. Chạy bộ pháp y ảnh gốc (EXIF/XMP + Header + Byte ELA + Vision OCR)
  const baseResult = await analyzeReceiptForensics(req);
  const base = baseResult.data;

  const cleanBase64 = (req.imageBase64 ?? "").replace(/^data:[^;]+;base64,/, "").trim();
  const rawBytes = cleanBase64 ? Uint8Array.from(Buffer.from(cleanBase64, "base64")) : new Uint8Array(0);
  const headerInfo = parseImageBinaryHeader(rawBytes);

  const templateDeviations: TemplateDeviation[] = [];
  const forensicSignals = [...base.forensicSignals];
  let score = base.suspicionScore;

  const addSignal = (s: string) => {
    if (!forensicSignals.includes(s)) forensicSignals.push(s);
  };

  // 2. Phát hiện ảnh đã bị xóa sạch EXIF (đặc trưng khi gửi qua Zalo/Messenger)
  const exifStrippedDetected = rawBytes.length > 0 && !hasExifOrXmpMetadata(rawBytes);
  if (exifStrippedDetected && base.detectedEditors.length === 0) {
    templateDeviations.push({
      code: "EXIF_STRIPPED_SOCIAL_REUPLOAD",
      severity: "MEDIUM",
      field: "EXIF/XMP",
      expected: "Metadata ảnh chụp màn hình gốc (EXIF/iTXt/ICC)",
      actual: "Không còn metadata EXIF (nghi ảnh gửi qua Zalo/Messenger hoặc xuất từ web fakebill)",
      explanation:
        "Ảnh bị mất sạch EXIF — kích hoạt chế độ giám định sâu Khuôn mẫu 12 Ngân hàng + ELA Pixel.",
    });
    score += 10;
    addSignal("Ảnh bị xóa sạch metadata EXIF (thường gặp khi gửi qua Zalo/Messenger) — chuyển sang giám định cấu trúc khuôn mẫu ngân hàng.");
  }

  // 3. Xác định khuôn mẫu ngân hàng/ví VN
  const combinedHint = [
    req.bankNameHint,
    base.ocrExtracted.bankName,
    req.fileName,
    req.ocrText,
    req.noteText,
  ]
    .filter(Boolean)
    .join(" ");
  const tpl = findVnBankTemplate(combinedHint);

  const effectiveRef = (req.transactionRef ?? base.ocrExtracted.transactionRef ?? "").trim();
  const ocrBlob = `${req.ocrText ?? ""} ${req.formattedAmountText ?? ""} ${req.noteText ?? ""}`;

  if (tpl) {
    // 3a. Kiểm tra định dạng mã giao dịch (VD: Techcombank/MBBank phải là FT\d{12})
    if (effectiveRef && !tpl.transactionRefRegex.test(effectiveRef)) {
      score += 32;
      templateDeviations.push({
        code: "REF_FORMAT_MISMATCH",
        severity: "HIGH",
        field: "transactionRef",
        expected: `Định dạng chuẩn ${tpl.bankName} (VD: ${tpl.transactionRefExample})`,
        actual: effectiveRef,
        explanation: `Mã giao dịch '${effectiveRef}' không khớp quy chuẩn kỹ thuật của ${tpl.bankName}.`,
      });
      addSignal(
        `Sai định dạng mã giao dịch ${tpl.bankName}: nhận '${effectiveRef}', chuẩn phải dạng '${tpl.transactionRefExample}'.`,
      );
    }

    // 3b. Kiểm tra dấu phân cách hàng nghìn & đơn vị tiền tệ (VND vs VNĐ vs đ)
    const amtText = (req.formattedAmountText ?? "").trim() ||
      (ocrBlob.match(/\d{1,3}(?:[.,]\d{3})+\s*(?:VND|VNĐ|vnđ|đ|₫)/i)?.[0] ?? "");
    if (amtText) {
      const hasMixedSep = /\d\.\d{3},\d{3}|\d,\d{3}\.\d{3}/.test(amtText);
      const sepMatch = amtText.match(/\d([.,])\d{3}/);
      const actualSep = sepMatch?.[1] ?? null;

      if (hasMixedSep || (actualSep && actualSep !== tpl.expectedThousandSeparator)) {
        score += 22;
        templateDeviations.push({
          code: "THOUSAND_SEPARATOR_MISMATCH",
          severity: "HIGH",
          field: "amountSeparator",
          expected: `Dấu phân cách '${tpl.expectedThousandSeparator}' theo giao diện ${tpl.bankName}`,
          actual: amtText,
          explanation: `Ký tự phân cách hàng nghìn trong '${amtText}' sai lệch chuẩn hiển thị của app ${tpl.bankName}.`,
        });
        addSignal(`Sai quy chuẩn dấu phân cách số tiền trên biên lai ${tpl.bankName} ('${amtText}').`);
      }

      const unitMatch = amtText.match(/(VND|VNĐ|vnđ|đ|₫)/i);
      if (unitMatch) {
        const actualUnit = unitMatch[1];
        const unitMatches =
          (tpl.expectedCurrency === "VND" && actualUnit === "VND") ||
          (tpl.expectedCurrency === "đ" && (actualUnit === "đ" || actualUnit === "₫"));
        if (!unitMatches) {
          score += 20;
          templateDeviations.push({
            code: "CURRENCY_UNIT_MISMATCH",
            severity: "MEDIUM",
            field: "currencyUnit",
            expected: tpl.expectedCurrency,
            actual: actualUnit,
            explanation: `App ${tpl.bankName} hiển thị đơn vị '${tpl.expectedCurrency}', nhưng biên lai lại ghi '${actualUnit}'.`,
          });
          addSignal(`Sai đơn vị tiền tệ khuôn mẫu ${tpl.bankName}: ghi '${actualUnit}' thay vì '${tpl.expectedCurrency}'.`);
        }
      }
    }

    // 3c. Kiểm tra định dạng ngày giờ & tính hợp lệ lịch
    const tsCandidate = (req.timestampText ?? "").trim();
    if (tsCandidate) {
      const invalidCal = validateCalendarTimestamp(tsCandidate);
      if (invalidCal) {
        score += 35;
        templateDeviations.push({
          code: "TIMESTAMP_FORMAT_OR_INVALID",
          severity: "CRITICAL",
          field: "timestamp",
          expected: `Thời gian lịch hợp lệ (${tpl.timestampFormatHint})`,
          actual: tsCandidate,
          explanation: invalidCal,
        });
        addSignal(`Dấu thời gian trên biên lai bất hợp lệ: ${invalidCal}.`);
      } else if (!tpl.timestampRegex.test(tsCandidate)) {
        score += 18;
        templateDeviations.push({
          code: "TIMESTAMP_FORMAT_OR_INVALID",
          severity: "MEDIUM",
          field: "timestamp",
          expected: tpl.timestampFormatHint,
          actual: tsCandidate,
          explanation: `Định dạng ngày giờ '${tsCandidate}' khác chuẩn hiển thị của ${tpl.bankName}.`,
        });
        addSignal(`Sai định dạng ngày giờ ${tpl.bankName}: '${tsCandidate}' (chuẩn: ${tpl.timestampFormatHint}).`);
      }
    }

    // 3d. Kiểm tra tỉ lệ màn hình iOS/Android
    if (headerInfo.width && headerInfo.height) {
      const ratio = headerInfo.height / headerInfo.width;
      const [minR, maxR] = tpl.aspectRatioRange;
      if (ratio < minR || ratio > maxR) {
        score += 18;
        templateDeviations.push({
          code: "SCREEN_ASPECT_RATIO_MISMATCH",
          severity: "MEDIUM",
          field: "imageDimensions",
          expected: `Tỉ lệ dọc smartphone ${minR} - ${maxR}`,
          actual: `${headerInfo.width}x${headerInfo.height} (tỉ lệ ${ratio.toFixed(2)})`,
          explanation: `Kích thước ảnh không khớp khung màn hình ứng dụng ${tpl.bankName} trên iOS/Android.`,
        });
      }
    }
  }

  // 4. Đối chiếu số tiền bằng chữ tiếng Việt vs số tiền bằng số
  const amountWordsParsedVnd = parseVietnameseAmountWords(req.amountInWords);
  const referenceNumericAmount = req.claimedAmountVnd ?? base.ocrExtracted.amountVnd;
  if (
    amountWordsParsedVnd !== null &&
    typeof referenceNumericAmount === "number" &&
    referenceNumericAmount > 0 &&
    Math.abs(amountWordsParsedVnd - referenceNumericAmount) > 0
  ) {
    score = Math.max(score + 45, 90);
    templateDeviations.push({
      code: "AMOUNT_WORDS_VS_NUMBER_MISMATCH",
      severity: "CRITICAL",
      field: "amountInWords",
      expected: `${referenceNumericAmount.toLocaleString("vi-VN")}đ`,
      actual: `${amountWordsParsedVnd.toLocaleString("vi-VN")}đ ("${req.amountInWords}")`,
      explanation:
        "Bất nhất nghiêm trọng giữa số tiền bằng chữ và số tiền bằng số — lỗi điển hình khi chỉnh sửa biên lai thủ công.",
    });
    addSignal(
      `BÁO ĐỘNG ĐỎ: Số tiền bằng chữ (${amountWordsParsedVnd.toLocaleString("vi-VN")}đ) KHÔNG KHỚP số tiền bằng số (${referenceNumericAmount.toLocaleString("vi-VN")}đ).`,
    );
  }

  // 5. Pixel-level ELA (computeEla từ @hackathon/security-core) nếu có buffer RGBA trực tiếp
  let elaTamperingScore = base.elaTamperingScore;
  let pixelElaDetails: DeepReceiptAnalyzeResponse["pixelElaDetails"] = undefined;
  if (req.elaPixelProbe) {
    const elaRes = computeEla(
      req.elaPixelProbe.originalRgba,
      req.elaPixelProbe.recompressedRgba,
      req.elaPixelProbe.width,
      req.elaPixelProbe.height,
    );
    elaTamperingScore = elaRes.tamperingScore;
    pixelElaDetails = {
      width: elaRes.width,
      height: elaRes.height,
      anomalousBlockCount: elaRes.anomalousBlockCount,
      anomalousRatio: Math.round(elaRes.anomalousRatio * 1000) / 1000,
      tamperingScore: elaRes.tamperingScore,
    };
    if (elaRes.tamperingScore >= 40) {
      score = Math.max(score + Math.round(elaRes.tamperingScore * 0.6), elaRes.tamperingScore);
      templateDeviations.push({
        code: "PIXEL_ELA_LOCAL_TAMPERING",
        severity: elaRes.tamperingScore >= 70 ? "CRITICAL" : "HIGH",
        field: "pixelEla",
        expected: "Phân bố sai số nén JPEG đồng nhất toàn ảnh (ELA < 35)",
        actual: `ELA=${elaRes.tamperingScore}/100 (${elaRes.anomalousBlockCount} khối 16x16 dị thường)`,
        explanation:
          "Phát hiện vùng chữ số/tên người nhận có mức sai số nén cục bộ cao đột biến so với nền ảnh (MAD Z-Score > 3.5).",
      });
      addSignal(
        `Pixel ELA phát hiện ${elaRes.anomalousBlockCount} khối ảnh bị cắt ghép cục bộ (tamperingScore=${elaRes.tamperingScore}/100).`,
      );
    }
  }

  const finalScore = clampRiskScore(score);
  const finalLevel: RiskLevel = riskLevelFromScore(finalScore);
  const verdict: ReceiptForensicsResponse["verdict"] =
    finalScore >= 55
      ? "HIGH_FORGERY_RISK"
      : finalScore >= 25
        ? "SUSPICIOUS_EDITED"
        : "AUTHENTIC_LIKELY";

  return {
    data: {
      ...base,
      verdict,
      suspicionScore: finalScore,
      riskLevel: finalLevel,
      elaTamperingScore,
      ocrExtracted: {
        ...base.ocrExtracted,
        bankName: base.ocrExtracted.bankName ?? tpl?.bankName ?? null,
        transactionRef: effectiveRef || base.ocrExtracted.transactionRef || null,
      },
      forensicSignals,
      matchedBankTemplate: tpl
        ? {
            bankId: tpl.bankId,
            bankName: tpl.bankName,
            transactionRefExample: tpl.transactionRefExample,
            expectedCurrency: tpl.expectedCurrency,
            expectedThousandSeparator: tpl.expectedThousandSeparator,
          }
        : null,
      exifStrippedDetected,
      amountWordsParsedVnd,
      templateDeviations,
      pixelElaDetails,
    },
    engine: baseResult.engine,
  };
}
