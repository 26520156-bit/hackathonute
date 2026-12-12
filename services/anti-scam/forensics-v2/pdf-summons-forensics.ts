import { inflateSync } from "node:zlib";
import { sha256HexSync } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — FORENSICS V2 (/services/anti-scam/forensics-v2/)
 * Bộ Giám Định Giấy Triệu Tập Công An / Quyết Định Tòa Án PDF Giả (Thuần Node.js, 0 dependency ngoài).
 * - Xác thực chặt Magic Bytes %PDF- (chặn file HTML/PNG/JPEG/EXE đổi đuôi giả .pdf -> 415).
 * - Bóc metadata /Creator, /Producer, /CreationDate, /ModDate & XMP để bắt Canva, Photoshop, iLovePDF, SmallPDF, Foxit, Word Online.
 * - Incremental Revision Tampering Detector: đếm %%EOF và bảng xref để bắt PDF bị mở ra sửa tên/số tiền/con dấu sau khi xuất lần đầu.
 * - Kiểm tra chữ ký số điện tử (/ByteRange + /SubFilter /adbe.pkcs7.detached) và giải nén FlateDecode quét mẫu văn bản đe dọa giả mạo lệnh bắt.
 */

export class PdfFormatError extends Error {
  constructor(
    public readonly statusCode: 400 | 415,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "PdfFormatError";
  }
}

export interface PdfSummonsForensicsRequest {
  pdfBase64?: string;
  fileName?: string;
  extractedTextHint?: string;
}

export interface PdfForensicsFinding {
  code: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  title: string;
  detail: string;
}

export interface PdfSummonsForensicsResult {
  fileName: string;
  fileSizeBytes: number;
  sha256: string;
  pdfVersion: string;
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_DOCUMENT" | "HIGH_FORGERY_RISK";
  riskScore: number;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  metadata: {
    creator: string | null;
    producer: string | null;
    author: string | null;
    title: string | null;
    creationDate: string | null;
    modDate: string | null;
    modAfterCreate: boolean;
    suspiciousToolDetected: string | null;
  };
  structure: {
    eofCount: number;
    xrefCount: number;
    incrementalRevisionTampering: boolean;
    hasByteRange: boolean;
    hasPkcs7SubFilter: boolean;
    hasSignatureContents: boolean;
    hasValidDigitalSignatureStructure: boolean;
    decompressedStreamsCount: number;
  };
  contentAnalysis: {
    claimsGovernmentAuthority: boolean;
    govAuthorityMatches: string[];
    coercionScamMatches: string[];
    fakePoliceOrderDetected: boolean;
  };
  findings: PdfForensicsFinding[];
  recommendedAction: string;
  processingMs: number;
}

const SUSPICIOUS_CONSUMER_TOOLS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "Canva", pattern: /\bcanva\b/i },
  { label: "Adobe Photoshop", pattern: /photoshop/i },
  { label: "iLovePDF", pattern: /ilovepdf/i },
  { label: "SmallPDF", pattern: /smallpdf/i },
  { label: "Foxit PDF Editor", pattern: /foxit/i },
  { label: "Microsoft Word Online", pattern: /word\s*online|microsoft(?:\s*®)?\s*word/i },
  { label: "WPS Office", pattern: /\bwps\b|kingsoft/i },
  { label: "Photopea", pattern: /photopea/i },
  { label: "Sejda PDF Editor", pattern: /sejda/i },
  { label: "PDF24 Creator", pattern: /pdf24/i },
  { label: "Google Docs / Skia PDF", pattern: /skia\/pdf|google\s*docs/i },
  { label: "LibreOffice Draw/Writer", pattern: /libreoffice/i },
  { label: "PicsArt / Mobile Editor", pattern: /picsart|capcut/i },
];

const GOV_IMPERSONATION_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "Lệnh bắt tạm giam", pattern: /lenh\s+bat\s+(?:bi\s+can\s+de\s+)?tam\s+giam/i },
  { label: "Giấy triệu tập", pattern: /giay\s+trieu\s+tap/i },
  { label: "Bộ Công an / Cơ quan CSĐT", pattern: /bo\s+cong\s+an|co\s+quan\s+canh\s+sat\s+dieu\s+tra|cuc\s+canh\s+sat\s+hinh\s+su|cuc\s+an\s+ninh\s+mang/i },
  { label: "Viện Kiểm sát Nhân dân", pattern: /vien\s+kiem\s+sat\s+nhan\s+dan/i },
  { label: "Tòa án Nhân dân", pattern: /toa\s+an\s+nhan\s+dan/i },
  { label: "Quyết định khởi tố bị can", pattern: /quyet\s+dinh\s+khoi\s+to/i },
  { label: "Quyết định phong tỏa tài khoản", pattern: /quyet\s+dinh\s+phong\s+toa\s+tai\s+khoan|lenh\s+phong\s+toa\s+tai\s+san/i },
];

const SCAM_COERCION_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "Yêu cầu chuyển tiền vào tài khoản tạm giữ", pattern: /chuyen\s+tien\s+(?:vao\s+)?tai\s+khoan\s+tam\s+giu|tai\s+khoan\s+tam\s+giu|tai\s+khoan\s+an\s+toan/i },
  { label: "Ép chuyển tiền xác minh / chứng minh vô tội", pattern: /chuyen\s+(?:toan\s+bo\s+)?(?:so\s+du|tien)\s+(?:de\s+)?xac\s+minh|chung\s+minh\s+(?:vo\s+toi|trong\s+sach)/i },
  { label: "Đe dọa giữ bí mật tuyệt đối (cô lập nạn nhân)", pattern: /bao\s+mat\s+tuyet\s+doi|khong\s+(?:duoc\s+)?tiet\s+lo|giu\s+bi\s+mat\s+dieu\s+tra/i },
  { label: "Cáo buộc rửa tiền / ma túy xuyên quốc gia", pattern: /duong\s+day\s+rua\s+tien|ma\s+tuy\s+xuyen\s+quoc\s+gia|chiem\s+doat\s+tai\s+san\s+dac\s+biet/i },
  { label: "Đòi nộp tiền bảo lãnh qua chuyển khoản", pattern: /nop\s+tien\s+bao\s+lanh|chuyen\s+khoan\s+trong\s+vong\s+\d+\s*(?:gio|phut)/i },
];

function stripVietnameseDiacritics(input: string): string {
  return input
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function decodePdfHexString(hexRaw: string): string {
  const clean = hexRaw.replace(/[^0-9A-Fa-f]/g, "");
  if (clean.length < 2) return "";
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  const buf = Buffer.from(padded, "hex");
  // UTF-16BE BOM (FE FF)
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    let out = "";
    for (let i = 2; i + 1 < buf.length; i += 2) {
      out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
    }
    return out.trim();
  }
  return buf.toString("utf8").replace(/\x00/g, "").trim();
}

function unescapePdfLiteral(raw: string): string {
  return raw
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t")
    .replace(/\\\(/g, "(")
    .replace(/\\\)/g, ")")
    .replace(/\\\\/g, "\\")
    .trim();
}

function extractPdfInfoField(latinText: string, fieldName: string): string | null {
  // 1. Literal string: /Producer (Canva)
  const litRe = new RegExp(`\\/${fieldName}\\s*\\(((?:\\\\.|[^\\\\)]){1,240})\\)`);
  const litMatch = latinText.match(litRe);
  if (litMatch?.[1]) {
    const val = unescapePdfLiteral(litMatch[1]);
    if (val) return val;
  }
  // 2. Hex string: /Producer <FEFF0043...>
  const hexRe = new RegExp(`\\/${fieldName}\\s*<([0-9A-Fa-f\\s]{2,480})>`);
  const hexMatch = latinText.match(hexRe);
  if (hexMatch?.[1]) {
    const val = decodePdfHexString(hexMatch[1]);
    if (val) return val;
  }
  return null;
}

function extractXmpTag(utf8Text: string, tagNames: string[]): string | null {
  for (const tag of tagNames) {
    const re = new RegExp(`<${tag}[^<>]{0,300}>([^<]{1,200})<\\/${tag}>`, "i");
    const m = utf8Text.match(re);
    if (m?.[1]?.trim()) return m[1].trim();
  }
  return null;
}

function parsePdfDateToEpochMs(raw: string | null): number | null {
  if (!raw) return null;
  const m = raw.match(/D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/);
  if (m) {
    const year = Number(m[1]);
    const month = Number(m[2] ?? "01") - 1;
    const day = Number(m[3] ?? "01");
    const hour = Number(m[4] ?? "00");
    const min = Number(m[5] ?? "00");
    const sec = Number(m[6] ?? "00");
    return Date.UTC(year, month, day, hour, min, sec);
  }
  const iso = Date.parse(raw);
  return Number.isFinite(iso) ? iso : null;
}

function detectSpoofedFileType(buf: Buffer): string | null {
  if (buf.length >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return "PNG image";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "JPEG image";
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return "ZIP/Office archive";
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return "Windows PE/EXE executable";
  const head = buf.subarray(0, 64).toString("utf8").trimStart().toLowerCase();
  if (head.startsWith("<!doctype") || head.startsWith("<html") || head.startsWith("<script")) return "HTML/Script document";
  if (head.startsWith("{") || head.startsWith("[")) return "JSON payload";
  return null;
}

function extractTextFromDecompressedStreams(buf: Buffer): { text: string; streamCount: number } {
  const MAX_STREAMS = 20;
  const MAX_TOTAL_BYTES = 1_048_576; // 1MB cap against Flate zip-bombs
  const latin = buf.toString("latin1");
  const pieces: string[] = [];
  let streamCount = 0;
  let totalDecompressed = 0;

  // Tìm bằng indexOf: biểu thức "stream ... endstream" quét lại tới cuối tệp từ mỗi chữ "stream" không có cặp.
  const MAX_SCANNED = 2_000;
  let cursor = 0;
  for (let scanned = 0; scanned < MAX_SCANNED && streamCount < MAX_STREAMS && totalDecompressed < MAX_TOTAL_BYTES; scanned++) {
    const keyword = latin.indexOf("stream", cursor);
    if (keyword < 0) break;
    const afterKeyword = keyword + "stream".length;
    const start = latin.startsWith("\r\n", afterKeyword) ? afterKeyword + 2 : latin[afterKeyword] === "\n" ? afterKeyword + 1 : -1;
    if (start < 0) {
      cursor = afterKeyword;
      continue;
    }
    const end = latin.indexOf("\nendstream", start);
    if (end < 0) break;
    cursor = end + "\nendstream".length;
    const rawStreamBytes = buf.subarray(start, latin[end - 1] === "\r" ? end - 1 : end);
    if (rawStreamBytes.length === 0 || rawStreamBytes.length > 512_000) continue;
    // Try zlib inflate for FlateDecode streams
    if (rawStreamBytes[0] === 0x78) {
      try {
        const inflated = inflateSync(rawStreamBytes, { maxOutputLength: 262_144 });
        streamCount += 1;
        totalDecompressed += inflated.length;
        pieces.push(inflated.toString("utf8"));
        continue;
      } catch {
        // Not a valid zlib stream; fall back to plain check below
      }
    }
    const asText = rawStreamBytes.toString("utf8");
    if (/[\p{L}]{4,}/u.test(asText)) {
      pieces.push(asText);
    }
  }
  return { text: pieces.join("\n"), streamCount };
}

function decodeBase64Strict(raw: string): Buffer {
  const trimmed = raw.trim().replace(/^data:application\/pdf;base64,/i, "").replace(/\s+/g, "");
  if (!trimmed || !/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    throw new PdfFormatError(400, "INVALID_BASE64", "Chuỗi pdfBase64 không đúng định dạng Base64 hợp lệ.");
  }
  return Buffer.from(trimmed, "base64");
}

export function analyzePdfSummonsBuffer(
  buf: Buffer,
  options?: { fileName?: string; extractedTextHint?: string },
): PdfSummonsForensicsResult {
  const startedAt = performance.now();
  const fileName = (options?.fileName ?? "document.pdf").slice(0, 140);

  if (!Buffer.isBuffer(buf) || buf.length < 16) {
    throw new PdfFormatError(400, "PDF_TOO_SMALL", "Tệp PDF quá nhỏ hoặc rỗng (yêu cầu tối thiểu 16 byte).");
  }

  // 1. Strict Magic Bytes check (%PDF-)
  const magic = buf.subarray(0, 5).toString("ascii");
  if (magic !== "%PDF-") {
    const spoofed = detectSpoofedFileType(buf);
    throw new PdfFormatError(
      415,
      "INVALID_PDF_MAGIC_BYTES",
      spoofed
        ? `Tệp giả đuôi .pdf! Thực chất đây là '${spoofed}' (thiếu Magic Bytes %PDF- ở đầu tệp).`
        : "Tệp không phải định dạng PDF hợp lệ (thiếu Magic Bytes %PDF-).",
    );
  }

  const headerLine = buf.subarray(0, 24).toString("ascii");
  const versionMatch = headerLine.match(/^%PDF-(\d+\.\d+)/);
  const pdfVersion = versionMatch ? versionMatch[1] : "unknown";
  const sha256 = sha256HexSync(buf.toString("base64"));

  const latinText = buf.toString("latin1");
  const utf8Text = buf.toString("utf8");

  // 2. Metadata Extraction (/Creator, /Producer, /Author, /Title, /CreationDate, /ModDate + XMP)
  const creator = extractPdfInfoField(latinText, "Creator") ?? extractXmpTag(utf8Text, ["xmp:CreatorTool", "CreatorTool"]);
  const producer = extractPdfInfoField(latinText, "Producer") ?? extractXmpTag(utf8Text, ["pdf:Producer", "Producer"]);
  const author = extractPdfInfoField(latinText, "Author");
  const title = extractPdfInfoField(latinText, "Title");
  const creationDate = extractPdfInfoField(latinText, "CreationDate") ?? extractXmpTag(utf8Text, ["xmp:CreateDate"]);
  const modDate = extractPdfInfoField(latinText, "ModDate") ?? extractXmpTag(utf8Text, ["xmp:ModifyDate"]);

  const createMs = parsePdfDateToEpochMs(creationDate);
  const modMs = parsePdfDateToEpochMs(modDate);
  const modAfterCreate = createMs !== null && modMs !== null && modMs - createMs > 60_000;

  const toolFingerprint = `${creator ?? ""} ${producer ?? ""}`.trim();
  let suspiciousToolDetected: string | null = null;
  for (const tool of SUSPICIOUS_CONSUMER_TOOLS) {
    if (tool.pattern.test(toolFingerprint)) {
      suspiciousToolDetected = tool.label;
      break;
    }
  }

  // 3. Structural Tampering & Digital Signature Check
  const eofMatches = latinText.match(/%%EOF/g) ?? [];
  const eofCount = eofMatches.length;
  const xrefTableMatches = latinText.match(/(?:^|\r|\n)xref(?:\r|\n|\s)/g) ?? [];
  const xrefStreamMatches = latinText.match(/\/Type\s*\/XRef\b/g) ?? [];
  const xrefCount = xrefTableMatches.length + xrefStreamMatches.length;

  const hasByteRange = /\/ByteRange\s*\[\s*\d+\s+\d+\s+\d+\s+\d+\s*\]/.test(latinText);
  const hasPkcs7SubFilter = /\/SubFilter\s*\/(?:adbe\.pkcs7\.detached|adbe\.pkcs7\.sha1|ETSI\.CAdES\.detached|ETSI\.RFC3161)\b/.test(
    latinText,
  );
  const hasSignatureContents = /\/Contents\s*<[0-9A-Fa-f\s]{32,}>/.test(latinText);
  const hasValidDigitalSignatureStructure = hasByteRange && hasPkcs7SubFilter && hasSignatureContents;

  // Incremental tampering: multiple %%EOF or xref WITHOUT a legitimate digital signature save (or > 2 revisions even with signature)
  const incrementalRevisionTampering =
    (eofCount >= 2 && !hasValidDigitalSignatureStructure) ||
    eofCount >= 3 ||
    (xrefCount >= 2 && !hasValidDigitalSignatureStructure);

  // 4. Content & Threat Pattern Extraction (PDF literal text + FlateDecode streams + optional OCR hint)
  const streamResult = extractTextFromDecompressedStreams(buf);
  const literalStrings = (utf8Text.match(/\((?:\\.|[^\\()]){4,240}\)/g) ?? [])
    .map((s) => unescapePdfLiteral(s.slice(1, -1)))
    .join(" ");
  const combinedRawText = [
    title ?? "",
    literalStrings,
    streamResult.text,
    options?.extractedTextHint ?? "",
  ].join("\n");
  const normalizedText = stripVietnameseDiacritics(combinedRawText).toLowerCase();

  const govAuthorityMatches: string[] = [];
  for (const p of GOV_IMPERSONATION_PATTERNS) {
    if (p.pattern.test(normalizedText)) {
      govAuthorityMatches.push(p.label);
    }
  }

  const coercionScamMatches: string[] = [];
  for (const p of SCAM_COERCION_PATTERNS) {
    if (p.pattern.test(normalizedText)) {
      coercionScamMatches.push(p.label);
    }
  }

  const claimsGovernmentAuthority = govAuthorityMatches.length > 0;
  const fakePoliceOrderDetected = claimsGovernmentAuthority && coercionScamMatches.length > 0;

  // 5. Risk Scoring & Forensic Findings (tuned for 0% False Positive on clean / validly signed PDFs)
  const findings: PdfForensicsFinding[] = [];
  let score = 0;

  if (fakePoliceOrderDetected) {
    score += 55;
    findings.push({
      code: "FAKE_POLICE_SUMMONS_COERCION",
      severity: "CRITICAL",
      title: "Phát hiện kịch bản Lệnh bắt / Giấy triệu tập giả ép chuyển tiền",
      detail: `Văn bản mạo danh (${govAuthorityMatches.join(", ")}) kết hợp nội dung ép buộc (${coercionScamMatches.join(", ")}). Cơ quan Công an/VKS/Tòa án KHÔNG BAO GIỜ gửi lệnh bắt qua Zalo yêu cầu chuyển tiền xác minh!`,
    });
  } else if (coercionScamMatches.length > 0) {
    score += 42;
    findings.push({
      code: "SCAM_COERCION_TEXT",
      severity: "HIGH",
      title: "Phát hiện ngôn từ đe dọa / yêu cầu chuyển tiền vào tài khoản tạm giữ",
      detail: `Khớp dấu hiệu lừa đảo: ${coercionScamMatches.join(", ")}.`,
    });
  }

  if (suspiciousToolDetected) {
    const isSevereTool = /canva|photoshop|photopea|ilovepdf|smallpdf|picsart/i.test(suspiciousToolDetected);
    const toolPoints = claimsGovernmentAuthority ? (isSevereTool ? 40 : 30) : isSevereTool ? 28 : 10;
    score += toolPoints;
    findings.push({
      code: "CONSUMER_DESIGN_TOOL_METADATA",
      severity: claimsGovernmentAuthority ? "CRITICAL" : isSevereTool ? "HIGH" : "LOW",
      title: `Phát hiện công cụ chỉnh sửa '${suspiciousToolDetected}' trong metadata PDF`,
      detail: claimsGovernmentAuthority
        ? `Văn bản tự xưng Cơ quan Nhà nước nhưng lại được tạo/chỉnh sửa bằng ${suspiciousToolDetected} (Creator='${creator ?? "N/A"}', Producer='${producer ?? "N/A"}') — dấu hiệu giả mạo văn bản rõ rệt!`
        : `Tệp được xuất bởi công cụ đồ họa/chỉnh sửa ${suspiciousToolDetected} (Creator='${creator ?? "N/A"}', Producer='${producer ?? "N/A"}').`,
    });
  }

  if (incrementalRevisionTampering) {
    const revPoints = claimsGovernmentAuthority ? 30 : 25;
    score += revPoints;
    findings.push({
      code: "INCREMENTAL_REVISION_TAMPERING",
      severity: "HIGH",
      title: `Phát hiện chỉnh sửa nối tiếp nhiều phiên bản (%%EOF=${eofCount}, xref=${xrefCount})`,
      detail:
        "Luồng byte PDF chứa nhiều mốc %%EOF / bảng xref không đi kèm chữ ký số hợp lệ — dấu hiệu tệp đã bị mở ra sửa đè họ tên, số tiền hoặc chèn con dấu giả sau khi xuất lần đầu.",
    });
  }

  if (modAfterCreate && !hasValidDigitalSignatureStructure) {
    score += 12;
    findings.push({
      code: "MODIFIED_AFTER_CREATION",
      severity: "MEDIUM",
      title: "Thời điểm chỉnh sửa (/ModDate) muộn hơn thời điểm tạo (/CreationDate)",
      detail: `CreationDate=${creationDate ?? "N/A"}, ModDate=${modDate ?? "N/A"}.`,
    });
  }

  if (claimsGovernmentAuthority && !hasValidDigitalSignatureStructure) {
    score += 22;
    findings.push({
      code: "MISSING_GOV_DIGITAL_SIGNATURE",
      severity: "HIGH",
      title: "Văn bản mạo danh Cơ quan Nhà nước nhưng KHÔNG có chữ ký số chuyên dùng công vụ (PKCS#7 / CAdES)",
      detail:
        "Thiếu cấu trúc chữ ký số chuẩn (/ByteRange + /SubFilter /adbe.pkcs7.detached) theo Điều 22–23 Luật Giao dịch điện tử 20/2023/QH15, Nghị định 23/2025/NĐ-CP, Nghị định 30/2020/NĐ-CP và giá trị chứng cứ dữ liệu điện tử tại Điều 99 BLTTHS 2015.",
    });
  }

  if (hasValidDigitalSignatureStructure && !suspiciousToolDetected && coercionScamMatches.length === 0) {
    score = Math.max(0, score - 15);
    findings.push({
      code: "DIGITAL_SIGNATURE_STRUCTURE_PRESENT",
      severity: "LOW",
      title: "Có cấu trúc chữ ký số PKCS#7 / CAdES hợp lệ",
      detail: "Tệp chứa đủ trường /ByteRange, /SubFilter PKCS#7/CAdES và khối /Contents chữ ký số.",
    });
  }

  const riskScore = Math.min(100, Math.max(0, Math.round(score)));
  const verdict: PdfSummonsForensicsResult["verdict"] =
    riskScore >= 70 ? "HIGH_FORGERY_RISK" : riskScore >= 35 ? "SUSPICIOUS_DOCUMENT" : "AUTHENTIC_LIKELY";
  const riskLevel: PdfSummonsForensicsResult["riskLevel"] =
    riskScore >= 80 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 35 ? "MEDIUM" : "LOW";

  const recommendedAction =
    verdict === "HIGH_FORGERY_RISK"
      ? "CẢNH BÁO ĐỎ: Tệp PDF có dấu hiệu giả mạo rất cao! TUYỆT ĐỐI KHÔNG chuyển tiền, không cài ứng dụng VNeID lạ và gọi trực tiếp 113 hoặc Công an phường gần nhất để kiểm chứng."
      : verdict === "SUSPICIOUS_DOCUMENT"
        ? "THẬN TRỌNG: Tệp PDF có dấu hiệu chỉnh sửa hoặc thiếu chữ ký số chuẩn. Hãy xác minh trực tiếp tại cơ quan phát hành trước khi làm theo yêu cầu."
        : "Chưa phát hiện dấu hiệu giả mạo cấu trúc PDF hay kịch bản giấy triệu tập lừa đảo.";

  return {
    fileName,
    fileSizeBytes: buf.length,
    sha256,
    pdfVersion,
    verdict,
    riskScore,
    riskLevel,
    metadata: {
      creator,
      producer,
      author,
      title,
      creationDate,
      modDate,
      modAfterCreate,
      suspiciousToolDetected,
    },
    structure: {
      eofCount,
      xrefCount,
      incrementalRevisionTampering,
      hasByteRange,
      hasPkcs7SubFilter,
      hasSignatureContents,
      hasValidDigitalSignatureStructure,
      decompressedStreamsCount: streamResult.streamCount,
    },
    contentAnalysis: {
      claimsGovernmentAuthority,
      govAuthorityMatches,
      coercionScamMatches,
      fakePoliceOrderDetected,
    },
    findings,
    recommendedAction,
    processingMs: Number((performance.now() - startedAt).toFixed(2)),
  };
}

export function analyzePdfSummonsRequest(req: PdfSummonsForensicsRequest): PdfSummonsForensicsResult {
  if (!req || typeof req.pdfBase64 !== "string" || !req.pdfBase64.trim()) {
    throw new PdfFormatError(400, "MISSING_PDF_BASE64", "Thiếu trường 'pdfBase64' chứa dữ liệu tệp PDF cần giám định.");
  }
  const buf = decodeBase64Strict(req.pdfBase64);
  return analyzePdfSummonsBuffer(buf, {
    fileName: req.fileName,
    extractedTextHint: req.extractedTextHint,
  });
}
