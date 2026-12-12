import { inflateRawSync, inflateSync } from "node:zlib";
import {
  scanEnterpriseDocumentDlp,
  type DlpDocumentScanResponse,
} from "../src/enterprise-suite/dlp-document-scanner";
import {
  tokenizePiiWithAesVault,
  type TokenizePiiResponse,
} from "../src/nextgen-defense/pii-vault-tokenizer";
import { observePromDocumentScanned, observePromPiiRedacted } from "./observability-prom";

/**
 * BỘ BÓC TÁCH & QUÉT DLP TÀI LIỆU NHỊ PHÂN THẬT (0 DEPENDENCY NGOÀI — THUẦN NODE.JS + node:zlib)
 * Route: POST /api/v1/defense/prod/scan-file
 *
 * Hỗ trợ:
 *  - OOXML `.docx` (ZIP Local File Header / Central Directory + DEFLATE `word/document.xml`, header/footer)
 *  - OOXML `.xlsx` (ZIP + DEFLATE `xl/sharedStrings.xml`, `xl/worksheets/sheet*.xml`)
 *  - Binary `.pdf` (Xác thực Magic Bytes `%PDF-`, giải nén stream `/FlateDecode`, bóc khối `BT ... ET` Tj/TJ/Hex)
 *  - Structured `.csv`, `.json`, `.env`, `.yaml`/`.yml`, `.txt`
 *  - Chống giả mạo đuôi tệp bằng Magic Bytes (chặn `.html`, `.svg`, `.exe`, `.sh` đổi tên thành `.docx`/`.pdf` -> HTTP 415)
 *  - Chống Zip-Bomb (giới hạn 5MB đầu vào & 10MB giải nén)
 *  - Quét DLP 16+ lớp Nghị định 13/2023/NĐ-CP + Luhn Checksum + tùy chọn Token hóa AES-256-GCM.
 */

export type DetectedFileFormat =
  | "DOCX"
  | "XLSX"
  | "PDF"
  | "CSV"
  | "JSON"
  | "ENV"
  | "YAML"
  | "TEXT";

export interface RealFileScanRequest {
  fileName: string;
  mimeType?: string;
  fileBase64: string;
  tokenizePii?: boolean;
  ownerUserId?: string;
  ttlSeconds?: number;
}

export interface RealFileScanResponse {
  fileName: string;
  detectedFormat: DetectedFileFormat;
  magicBytesVerified: boolean;
  fileSizeBytes: number;
  extractedCharCount: number;
  extractedEntries: string[];
  structuredKeysDetected: string[];
  dlpReport: DlpDocumentScanResponse;
  vaultTokenization?: TokenizePiiResponse;
}

export type RealFileScanOutcome =
  | { ok: true; statusCode: 200; data: RealFileScanResponse }
  | { ok: false; statusCode: 400 | 413 | 415; code: string; message: string };

export const MAX_SCAN_FILE_BYTES = 5 * 1024 * 1024; // 5 MB
const MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024; // 10 MB (chống Zip-Bomb)
const MAX_ZIP_ENTRIES = 250;

interface ZipEntry {
  name: string;
  compressionMethod: number;
  compressedData: Buffer;
  uncompressedSize: number;
}

function getFileExtension(fileName: string): string {
  const clean = fileName.trim().toLowerCase();
  const dot = clean.lastIndexOf(".");
  return dot >= 0 ? clean.slice(dot) : "";
}

function decodeXmlEntities(xmlText: string): string {
  return xmlText
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    });
}

function isZipMagic(buf: Buffer): boolean {
  return (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06))
  );
}

function isPdfMagic(buf: Buffer): boolean {
  if (buf.length < 5) return false;
  const head = buf.subarray(0, Math.min(16, buf.length)).toString("latin1");
  return head.includes("%PDF-");
}

function detectBlockedDangerousMagic(buf: Buffer): string | null {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return "EXECUTABLE_PE_MZ";
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return "EXECUTABLE_ELF";
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xfe && buf[1] === 0xed && buf[2] === 0xfa && (buf[3] === 0xce || buf[3] === 0xcf)) ||
      (buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe))
  ) {
    return "EXECUTABLE_MACHO";
  }
  if (buf.length >= 2 && buf[0] === 0x23 && buf[1] === 0x21) {
    return "SHELL_SCRIPT_SHEBANG";
  }
  const head = buf.subarray(0, Math.min(512, buf.length)).toString("utf8").trimStart().toLowerCase();
  if (
    head.startsWith("<!doctype html") ||
    head.startsWith("<html") ||
    head.startsWith("<script") ||
    head.includes("<script>") ||
    head.includes("<script ")
  ) {
    return "ACTIVE_HTML_OR_SCRIPT";
  }
  if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg"))) {
    return "ACTIVE_SVG_XML";
  }
  return null;
}

/**
 * Đọc danh sách tệp bên trong tệp ZIP bằng Central Directory (chuẩn PKZIP 2.0)
 * kèm fallback Local File Header — hoàn toàn thuần Node.js.
 */
function parseZipEntries(zipBuf: Buffer): ZipEntry[] {
  const entries: ZipEntry[] = [];

  // Tìm End of Central Directory (0x06054b50) từ cuối buffer lùi tối đa 65557 byte
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minOffset; i -= 1) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }

  if (eocdOffset >= 0) {
    const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
    const cdSize = zipBuf.readUInt32LE(eocdOffset + 12);
    const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

    if (totalEntries > MAX_ZIP_ENTRIES) {
      throw new Error("ZIP_BOMB_TOO_MANY_ENTRIES");
    }

    let cursor = cdOffset;
    const cdEnd = Math.min(zipBuf.length, cdOffset + cdSize);

    for (let idx = 0; idx < totalEntries && cursor + 46 <= cdEnd; idx += 1) {
      if (zipBuf.readUInt32LE(cursor) !== 0x02014b50) break;
      const compressionMethod = zipBuf.readUInt16LE(cursor + 10);
      const compressedSize = zipBuf.readUInt32LE(cursor + 20);
      const uncompressedSize = zipBuf.readUInt32LE(cursor + 24);
      const nameLen = zipBuf.readUInt16LE(cursor + 28);
      const extraLen = zipBuf.readUInt16LE(cursor + 30);
      const commentLen = zipBuf.readUInt16LE(cursor + 32);
      const localHeaderOffset = zipBuf.readUInt32LE(cursor + 42);

      const name = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
      cursor += 46 + nameLen + extraLen + commentLen;

      if (localHeaderOffset + 30 > zipBuf.length) continue;
      if (zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) continue;

      const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
      const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
      const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      const dataEnd = dataStart + compressedSize;
      if (dataEnd > zipBuf.length) continue;

      entries.push({
        name,
        compressionMethod,
        compressedData: zipBuf.subarray(dataStart, dataEnd),
        uncompressedSize,
      });
    }
    return entries;
  }

  // Fallback: quét tuần tự Local File Header (0x04034b50)
  let offset = 0;
  while (offset + 30 <= zipBuf.length && entries.length < MAX_ZIP_ENTRIES) {
    if (zipBuf.readUInt32LE(offset) !== 0x04034b50) break;
    const compressionMethod = zipBuf.readUInt16LE(offset + 8);
    const compressedSize = zipBuf.readUInt32LE(offset + 18);
    const uncompressedSize = zipBuf.readUInt32LE(offset + 22);
    const nameLen = zipBuf.readUInt16LE(offset + 26);
    const extraLen = zipBuf.readUInt16LE(offset + 28);
    const name = zipBuf.subarray(offset + 30, offset + 30 + nameLen).toString("utf8");
    const dataStart = offset + 30 + nameLen + extraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBuf.length || compressedSize === 0 && compressionMethod === 8) break;

    entries.push({
      name,
      compressionMethod,
      compressedData: zipBuf.subarray(dataStart, dataEnd),
      uncompressedSize,
    });
    offset = dataEnd;
  }

  return entries;
}

function decompressZipEntry(entry: ZipEntry, remainingBudget: number): Buffer {
  if (entry.uncompressedSize > remainingBudget) {
    throw new Error("ZIP_BOMB_DECOMPRESSED_LIMIT");
  }
  if (entry.compressionMethod === 0) {
    if (entry.compressedData.length > remainingBudget) {
      throw new Error("ZIP_BOMB_DECOMPRESSED_LIMIT");
    }
    return entry.compressedData;
  }
  if (entry.compressionMethod === 8) {
    return inflateRawSync(entry.compressedData, { maxOutputLength: remainingBudget });
  }
  return Buffer.alloc(0);
}

function extractTextFromDocxXml(xml: string): string {
  const withBreaks = xml
    .replace(/<w:tab\s*\/>/gi, "\t")
    .replace(/<w:br[^>]*\/>/gi, "\n")
    .replace(/<\/w:tc>/gi, "\t")
    .replace(/<\/w:p>/gi, "\n")
    .replace(/<\/w:tr>/gi, "\n");
  const stripped = withBreaks.replace(/<[^>]+>/g, "");
  return decodeXmlEntities(stripped)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function parseDocxBuffer(buf: Buffer): { text: string; entries: string[] } {
  const entries = parseZipEntries(buf);
  const targetEntries = entries.filter((e) =>
    /^word\/(document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml$/i.test(e.name),
  );
  if (targetEntries.length === 0) {
    throw new Error("INVALID_DOCX_STRUCTURE");
  }

  let budget = MAX_DECOMPRESSED_BYTES;
  const chunks: string[] = [];
  const extractedNames: string[] = [];

  for (const entry of targetEntries) {
    const rawXml = decompressZipEntry(entry, budget);
    budget -= rawXml.length;
    extractedNames.push(entry.name);
    const extracted = extractTextFromDocxXml(rawXml.toString("utf8"));
    if (extracted) chunks.push(extracted);
  }

  return { text: chunks.join("\n\n"), entries: extractedNames };
}

function parseXlsxBuffer(buf: Buffer): { text: string; entries: string[] } {
  const entries = parseZipEntries(buf);
  const sharedStringsEntry = entries.find((e) => e.name.toLowerCase() === "xl/sharedstrings.xml");
  const sheetEntries = entries.filter((e) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(e.name));

  if (!sharedStringsEntry && sheetEntries.length === 0) {
    throw new Error("INVALID_XLSX_STRUCTURE");
  }

  let budget = MAX_DECOMPRESSED_BYTES;
  const extractedNames: string[] = [];
  const sharedStrings: string[] = [];

  if (sharedStringsEntry) {
    const rawXml = decompressZipEntry(sharedStringsEntry, budget);
    budget -= rawXml.length;
    extractedNames.push(sharedStringsEntry.name);
    const xmlStr = rawXml.toString("utf8");
    const siMatches = xmlStr.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/gi);
    for (const m of siMatches) {
      const cellText = Array.from(m[1].matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/gi))
        .map((tm) => decodeXmlEntities(tm[1]))
        .join("");
      sharedStrings.push(cellText);
    }
  }

  const lines: string[] = [];
  for (const sheet of sheetEntries) {
    const rawXml = decompressZipEntry(sheet, budget);
    budget -= rawXml.length;
    extractedNames.push(sheet.name);
    const xmlStr = rawXml.toString("utf8");
    const rowMatches = xmlStr.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/gi);
    for (const row of rowMatches) {
      const cells: string[] = [];
      const cellMatches = row[1].matchAll(/<c\b([^>]*)>([\s\S]*?)<\/c>/gi);
      for (const cell of cellMatches) {
        const attrs = cell[1];
        const inner = cell[2];
        const isShared = /\bt="s"/i.test(attrs);
        const isInline = /\bt="inlineStr"/i.test(attrs);
        if (isInline) {
          const inlineText = Array.from(inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/gi))
            .map((tm) => decodeXmlEntities(tm[1]))
            .join("");
          if (inlineText) cells.push(inlineText);
        } else {
          const valMatch = /<v\b[^>]*>([\s\S]*?)<\/v>/i.exec(inner);
          if (valMatch) {
            const rawVal = valMatch[1].trim();
            if (isShared) {
              const idx = Number.parseInt(rawVal, 10);
              if (Number.isFinite(idx) && sharedStrings[idx] !== undefined) {
                cells.push(sharedStrings[idx]);
              }
            } else {
              cells.push(decodeXmlEntities(rawVal));
            }
          }
        }
      }
      if (cells.length > 0) lines.push(cells.join(" | "));
    }
  }

  if (lines.length === 0 && sharedStrings.length > 0) {
    lines.push(...sharedStrings);
  }

  return { text: lines.join("\n"), entries: extractedNames };
}

function unescapePdfLiteral(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = raw[i + 1];
    if (next === undefined) break;
    i += 1;
    if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "t") out += "\t";
    else if (next === "b") out += "\b";
    else if (next === "f") out += "\f";
    else if (next === "(" || next === ")" || next === "\\") out += next;
    else if (/[0-7]/.test(next)) {
      let oct = next;
      if (/[0-7]/.test(raw[i + 1] ?? "")) {
        oct += raw[i + 1];
        i += 1;
        if (/[0-7]/.test(raw[i + 1] ?? "")) {
          oct += raw[i + 1];
          i += 1;
        }
      }
      out += String.fromCharCode(parseInt(oct, 8));
    } else {
      out += next;
    }
  }
  return out;
}

function decodePdfHexString(hex: string): string {
  const clean = hex.replace(/\s+/g, "");
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  const bytes = Buffer.from(padded, "hex");
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    // UTF-16BE
    let text = "";
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      text += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return text;
  }
  return bytes.toString("utf8");
}

function extractTextFromPdfContentStream(content: string): string {
  const extractedLines: string[] = [];
  const btBlocks = content.matchAll(/\bBT\b([\s\S]*?)\bET\b/g);

  for (const blockMatch of btBlocks) {
    const block = blockMatch[1];
    const parts: string[] = [];

    // Phân tích tuần tự các toán tử `(literal) Tj`, `[ ... ] TJ`, `<hex> Tj`
    let i = 0;
    while (i < block.length) {
      const ch = block[i];
      if (ch === "(") {
        let depth = 1;
        let j = i + 1;
        while (j < block.length && depth > 0) {
          if (block[j] === "\\") {
            j += 2;
            continue;
          }
          if (block[j] === "(") depth += 1;
          else if (block[j] === ")") depth -= 1;
          j += 1;
        }
        const literal = block.slice(i + 1, j - 1);
        const after = block.slice(j, j + 12);
        if (/^\s*(Tj|'|")/.test(after)) {
          parts.push(unescapePdfLiteral(literal));
        }
        i = j;
        continue;
      }

      if (ch === "[") {
        let j = i + 1;
        let inParen = false;
        while (j < block.length) {
          if (block[j] === "\\" && inParen) {
            j += 2;
            continue;
          }
          if (block[j] === "(") inParen = true;
          else if (block[j] === ")") inParen = false;
          else if (block[j] === "]" && !inParen) break;
          j += 1;
        }
        const arrBody = block.slice(i + 1, j);
        const after = block.slice(j + 1, j + 12);
        if (/^\s*TJ\b/.test(after)) {
          let buf = "";
          let k = 0;
          while (k < arrBody.length) {
            if (arrBody[k] === "(") {
              let depth = 1;
              let m = k + 1;
              while (m < arrBody.length && depth > 0) {
                if (arrBody[m] === "\\") {
                  m += 2;
                  continue;
                }
                if (arrBody[m] === "(") depth += 1;
                else if (arrBody[m] === ")") depth -= 1;
                m += 1;
              }
              buf += unescapePdfLiteral(arrBody.slice(k + 1, m - 1));
              k = m;
            } else if (arrBody[k] === "<") {
              const endHex = arrBody.indexOf(">", k + 1);
              if (endHex > k) {
                buf += decodePdfHexString(arrBody.slice(k + 1, endHex));
                k = endHex + 1;
              } else {
                k += 1;
              }
            } else {
              k += 1;
            }
          }
          if (buf) parts.push(buf);
        }
        i = j + 1;
        continue;
      }

      if (ch === "<" && block[i + 1] !== "<") {
        const endHex = block.indexOf(">", i + 1);
        if (endHex > i) {
          const hexBody = block.slice(i + 1, endHex);
          const after = block.slice(endHex + 1, endHex + 12);
          if (/^\s*Tj\b/.test(after)) {
            parts.push(decodePdfHexString(hexBody));
          }
          i = endHex + 1;
          continue;
        }
      }

      i += 1;
    }

    if (parts.length > 0) {
      extractedLines.push(parts.join("\n"));
    }
  }

  return extractedLines.join("\n").trim();
}

function parsePdfBuffer(buf: Buffer): { text: string; entries: string[] } {
  const latin1 = buf.toString("latin1");
  const streamsExtracted: string[] = [];
  const extractedChunks: string[] = [];
  let streamIdx = 0;
  let searchPos = 0;

  while (searchPos < latin1.length) {
    const streamToken = latin1.indexOf("stream", searchPos);
    if (streamToken === -1) break;

    // Kiểm tra dictionary ngay trước từ khóa `stream`
    const dictStart = Math.max(0, streamToken - 512);
    const dictSlice = latin1.slice(dictStart, streamToken);
    const isFlate = /\/FlateDecode\b/.test(dictSlice);

    let dataStart = streamToken + 6;
    if (latin1[dataStart] === "\r" && latin1[dataStart + 1] === "\n") dataStart += 2;
    else if (latin1[dataStart] === "\n" || latin1[dataStart] === "\r") dataStart += 1;
    else {
      searchPos = streamToken + 6;
      continue;
    }

    const endStreamToken = latin1.indexOf("endstream", dataStart);
    if (endStreamToken === -1) break;

    let dataEnd = endStreamToken;
    while (dataEnd > dataStart && (buf[dataEnd - 1] === 0x0a || buf[dataEnd - 1] === 0x0d)) {
      dataEnd -= 1;
    }

    const rawSlice = buf.subarray(dataStart, dataEnd);
    streamIdx += 1;
    let decodedText = "";

    if (isFlate) {
      try {
        const inflated = inflateSync(rawSlice, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
        decodedText = inflated.toString("utf8");
        streamsExtracted.push(`pdf-stream-${streamIdx}:FlateDecode`);
      } catch {
        try {
          const inflatedRaw = inflateRawSync(rawSlice, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
          decodedText = inflatedRaw.toString("utf8");
          streamsExtracted.push(`pdf-stream-${streamIdx}:FlateRaw`);
        } catch {
          decodedText = "";
        }
      }
    } else {
      decodedText = rawSlice.toString("utf8");
      streamsExtracted.push(`pdf-stream-${streamIdx}:Plain`);
    }

    if (decodedText) {
      const fromBt = extractTextFromPdfContentStream(decodedText);
      if (fromBt) extractedChunks.push(fromBt);
    }

    searchPos = endStreamToken + 9;
  }

  // Fallback nếu tệp PDF có khối BT...ET nằm ngoài cặp stream/endstream
  if (extractedChunks.length === 0) {
    const direct = extractTextFromPdfContentStream(latin1);
    if (direct) {
      extractedChunks.push(direct);
      streamsExtracted.push("pdf-inline-BT");
    }
  }

  return {
    text: extractedChunks.join("\n").trim(),
    entries: streamsExtracted,
  };
}

function parseStructuredTextFile(
  format: "CSV" | "JSON" | "ENV" | "YAML" | "TEXT",
  rawText: string,
): { normalizedText: string; keys: string[] } {
  const keys: string[] = [];

  if (format === "JSON") {
    try {
      const parsed = JSON.parse(rawText) as unknown;
      const collectKeys = (obj: unknown, prefix = ""): void => {
        if (keys.length >= 40 || !obj || typeof obj !== "object") return;
        if (Array.isArray(obj)) {
          for (let i = 0; i < Math.min(5, obj.length); i += 1) {
            collectKeys(obj[i], `${prefix}[${i}]`);
          }
          return;
        }
        for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
          const full = prefix ? `${prefix}.${k}` : k;
          keys.push(full);
          if (v && typeof v === "object") collectKeys(v, full);
        }
      };
      collectKeys(parsed);
    } catch {
      // Quét như văn bản thô nếu JSON không chuẩn hoàn toàn
    }
    return { normalizedText: rawText, keys };
  }

  if (format === "ENV") {
    for (const line of rawText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq > 0 && keys.length < 50) {
        keys.push(trimmed.slice(0, eq).trim());
      }
    }
    return { normalizedText: rawText, keys };
  }

  if (format === "CSV") {
    const firstLine = rawText.split(/\r?\n/).find((l) => l.trim().length > 0) ?? "";
    const headers = firstLine
      .split(",")
      .map((h) => h.trim().replace(/^"|"$/g, ""))
      .filter(Boolean)
      .slice(0, 30);
    keys.push(...headers);
    return { normalizedText: rawText, keys };
  }

  if (format === "YAML") {
    for (const line of rawText.split(/\r?\n/)) {
      const m = /^\s*([a-zA-Z0-9_.-]+)\s*:/.exec(line);
      if (m && keys.length < 40) keys.push(m[1]);
    }
    return { normalizedText: rawText, keys };
  }

  return { normalizedText: rawText, keys };
}

/**
 * Pipeline quét DLP file thật: Base64 -> Magic Bytes -> Parser thuần Node.js -> DLP NĐ13 16 lớp -> (tùy chọn) AES-256-GCM Vault.
 */
export function scanRealBinaryDocumentForDlp(request: RealFileScanRequest): RealFileScanOutcome {
  const fileName = typeof request.fileName === "string" ? request.fileName.trim().slice(0, 180) : "";
  if (!fileName) {
    return { ok: false, statusCode: 400, code: "MISSING_FILE_NAME", message: "fileName is required." };
  }

  if (typeof request.fileBase64 !== "string" || request.fileBase64.trim().length === 0) {
    return { ok: false, statusCode: 400, code: "MISSING_FILE_BASE64", message: "fileBase64 is required." };
  }

  const cleanedBase64 = request.fileBase64.replace(/^data:[^;]+;base64,/i, "").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleanedBase64)) {
    return {
      ok: false,
      statusCode: 400,
      code: "INVALID_BASE64",
      message: "fileBase64 must be a valid Base64 encoded payload.",
    };
  }

  const fileBuf = Buffer.from(cleanedBase64, "base64");
  if (fileBuf.length === 0) {
    return { ok: false, statusCode: 400, code: "EMPTY_FILE", message: "Decoded file is empty." };
  }
  if (fileBuf.length > MAX_SCAN_FILE_BYTES) {
    return {
      ok: false,
      statusCode: 413,
      code: "FILE_TOO_LARGE",
      message: `Decoded file exceeds maximum allowed size (${MAX_SCAN_FILE_BYTES} bytes).`,
    };
  }

  // 1. Chặn tuyệt đối tệp thực thi / script / HTML / SVG dù có đổi đuôi thành .docx/.pdf/.csv!
  const dangerousSig = detectBlockedDangerousMagic(fileBuf);
  if (dangerousSig) {
    return {
      ok: false,
      statusCode: 415,
      code: "MAGIC_BYTES_SPOOF_DETECTED",
      message: `Blocked dangerous file signature '${dangerousSig}' disguised as '${fileName}'.`,
    };
  }

  const ext = getFileExtension(fileName);
  const mimeLower = (request.mimeType ?? "").toLowerCase();

  if (ext === ".html" || ext === ".htm" || ext === ".svg" || ext === ".exe" || ext === ".sh" || ext === ".js") {
    return {
      ok: false,
      statusCode: 415,
      code: "UNSUPPORTED_FILE_EXTENSION",
      message: `Extension '${ext}' is blocked by Enterprise DLP upload policy.`,
    };
  }

  let detectedFormat: DetectedFileFormat;
  let extractedText = "";
  let extractedEntries: string[] = [];
  let structuredKeysDetected: string[] = [];

  try {
    if (ext === ".docx" || mimeLower.includes("wordprocessingml")) {
      if (!isZipMagic(fileBuf)) {
        return {
          ok: false,
          statusCode: 415,
          code: "MAGIC_BYTES_SPOOF_DETECTED",
          message: "File claims to be .docx but does not contain valid OOXML ZIP magic bytes (PK\\x03\\x04).",
        };
      }
      detectedFormat = "DOCX";
      const parsed = parseDocxBuffer(fileBuf);
      extractedText = parsed.text;
      extractedEntries = parsed.entries;
    } else if (ext === ".xlsx" || mimeLower.includes("spreadsheetml")) {
      if (!isZipMagic(fileBuf)) {
        return {
          ok: false,
          statusCode: 415,
          code: "MAGIC_BYTES_SPOOF_DETECTED",
          message: "File claims to be .xlsx but does not contain valid OOXML ZIP magic bytes (PK\\x03\\x04).",
        };
      }
      detectedFormat = "XLSX";
      const parsed = parseXlsxBuffer(fileBuf);
      extractedText = parsed.text;
      extractedEntries = parsed.entries;
    } else if (ext === ".pdf" || mimeLower === "application/pdf") {
      if (!isPdfMagic(fileBuf)) {
        return {
          ok: false,
          statusCode: 415,
          code: "MAGIC_BYTES_SPOOF_DETECTED",
          message: "File claims to be .pdf but does not start with valid PDF magic bytes (%PDF-).",
        };
      }
      detectedFormat = "PDF";
      const parsed = parsePdfBuffer(fileBuf);
      extractedText = parsed.text;
      extractedEntries = parsed.entries;
    } else if (
      ext === ".csv" ||
      ext === ".json" ||
      ext === ".env" ||
      fileName.toLowerCase().startsWith(".env") ||
      ext === ".yaml" ||
      ext === ".yml" ||
      ext === ".txt" ||
      ext === ".md" ||
      ext === ""
    ) {
      // Từ chối tệp nhị phân chứa byte NUL giả mạo file văn bản
      if (fileBuf.includes(0x00)) {
        return {
          ok: false,
          statusCode: 415,
          code: "BINARY_PAYLOAD_IN_TEXT_FILE",
          message: "Unexpected binary NUL bytes inside plain/structured text upload.",
        };
      }
      const rawText = fileBuf.toString("utf8");
      detectedFormat =
        ext === ".csv"
          ? "CSV"
          : ext === ".json"
            ? "JSON"
            : ext === ".env" || fileName.toLowerCase().startsWith(".env")
              ? "ENV"
              : ext === ".yaml" || ext === ".yml"
                ? "YAML"
                : "TEXT";
      const parsed = parseStructuredTextFile(detectedFormat, rawText);
      extractedText = parsed.normalizedText;
      structuredKeysDetected = parsed.keys;
      extractedEntries = [fileName];
    } else {
      return {
        ok: false,
        statusCode: 415,
        code: "UNSUPPORTED_MEDIA_TYPE",
        message: `Unsupported file type '${ext}'. Allowed: .docx, .xlsx, .pdf, .csv, .json, .env, .yaml, .txt.`,
      };
    }
  } catch (err) {
    const code = err instanceof Error ? err.message : "DOCUMENT_PARSE_ERROR";
    if (code.startsWith("ZIP_BOMB")) {
      return {
        ok: false,
        statusCode: 413,
        code,
        message: "Archive decompression exceeded Enterprise DLP safety bounds (potential Zip-Bomb).",
      };
    }
    return {
      ok: false,
      statusCode: 415,
      code,
      message: `Failed to parse '${fileName}' as valid ${ext || "document"} archive.`,
    };
  }

  // 2. Chạy quét DLP 16+ lớp Nghị định 13/2023/NĐ-CP + Luhn checksum
  const dlpReport = scanEnterpriseDocumentDlp({
    fileName,
    content: extractedText,
  });

  observePromDocumentScanned(1);
  if (dlpReport.totalFindings > 0) {
    observePromPiiRedacted(dlpReport.totalFindings);
  }

  // 3. Tùy chọn token hóa hai chiều bằng két AES-256-GCM
  let vaultTokenization: TokenizePiiResponse | undefined;
  if (request.tokenizePii) {
    vaultTokenization = tokenizePiiWithAesVault({
      text: extractedText,
      ownerUserId: request.ownerUserId,
      ttlSeconds: request.ttlSeconds,
    });
  }

  return {
    ok: true,
    statusCode: 200,
    data: {
      fileName,
      detectedFormat,
      magicBytesVerified: true,
      fileSizeBytes: fileBuf.length,
      extractedCharCount: extractedText.length,
      extractedEntries,
      structuredKeysDetected,
      dlpReport,
      vaultTokenization,
    },
  };
}
