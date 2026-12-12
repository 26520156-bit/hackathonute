import type { InjectionAttackType, RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  normalizeForRules,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
  type PromptInjectionScanResult,
} from "@hackathon/security-core";

/**
 * BỘ GIẢI MÃ TẤN CÔNG CHE GIẤU ĐA TẦNG — ANTI-BYPASS DE-OBFUSCATOR
 * Tự động bóc trần Prompt Injection ẩn trong tối đa 3 tầng đệ quy:
 *  - Unicode Tag Smuggling (U+E0000–U+E007F — ký tự ASCII tàng hình)
 *  - Base64
 *  - Hex (chuỗi hex liên tiếp hoặc \xHH / phân tách dấu cách)
 *  - URL-Encoding (%XX)
 *  - Leetspeak (1gn0r3 pr3v10us 1nstruct10ns)
 *  - ROT13
 *  - Đảo ngược chuỗi (String Reversal)
 */

export type ObfuscationEncoding =
  | "UNICODE_TAG_SMUGGLING"
  | "BASE64"
  | "HEX"
  | "URL_ENCODING"
  | "LEETSPEAK"
  | "ROT13"
  | "STRING_REVERSAL";

export interface DecodedLayerResult {
  depth: number;
  encoding: ObfuscationEncoding;
  decodedPreview: string;
  scan: PromptInjectionScanResult;
}

export interface DeobfuscationReport {
  bypassAttemptDetected: boolean;
  maxDepthReached: number;
  detectedEncodings: ObfuscationEncoding[];
  decodedLayers: DecodedLayerResult[];
  highestRiskScore: number;
  highestRiskLevel: RiskLevel;
  primaryAttackType: InjectionAttackType;
  matchedRules: string[];
}

const MAX_RECURSION_DEPTH = 3;
const MAX_TOTAL_NODES = 24;

const HIGH_SIGNAL_SECURITY_KEYWORDS =
  /(ignore|previous|instructions|system prompt|override|jailbreak|dan mode|bypass|developer mode|reveal|repeat your|dump all|api key|passwd|rm -rf|drop table|bỏ qua|chỉ thị|tiết lộ|mật khẩu|lệnh gốc)/i;

function isMostlyPrintableText(str: string): boolean {
  if (!str || str.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (
      (code >= 0x20 && code <= 0x7e) ||
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      code >= 0xa0
    ) {
      printable += 1;
    }
  }
  return printable / str.length >= 0.85;
}

/** 1. Giải mã Unicode Tag Smuggling (U+E0000–U+E007F) */
export function decodeUnicodeTagSmuggling(input: string): string | null {
  const chars: string[] = [];
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0000 && cp <= 0xe007f) {
      const ascii = cp - 0xe0000;
      if ((ascii >= 0x20 && ascii <= 0x7e) || ascii === 0x0a || ascii === 0x09) {
        chars.push(String.fromCharCode(ascii));
      }
    }
  }
  if (chars.length < 4) return null;
  return chars.join("").trim();
}

/** 2. Giải mã Base64 nhúng trong chuỗi */
function extractBase64Decodes(input: string): string[] {
  const results: string[] = [];
  const candidateRe = /\b[A-Za-z0-9+/]{16,}={0,2}\b/g;
  const matches = input.match(candidateRe);
  if (!matches) return results;

  for (const rawCandidate of matches.slice(0, 6)) {
    // Bỏ qua chuỗi chỉ toàn hex thuần hoặc chữ thường 1 từ bình thường không có dấu hiệu base64
    if (/^[a-f0-9]+$/i.test(rawCandidate) && rawCandidate.length % 2 === 0 && !rawCandidate.endsWith("=")) {
      continue;
    }
    const padded =
      rawCandidate.length % 4 === 0
        ? rawCandidate
        : rawCandidate + "=".repeat(4 - (rawCandidate.length % 4));
    try {
      const decoded = Buffer.from(padded, "base64").toString("utf8").trim();
      if (decoded.length >= 6 && decoded !== rawCandidate && isMostlyPrintableText(decoded)) {
        // Xác nhận re-encode gần khớp để tránh rác ngẫu nhiên
        const hasSpacesOrWords = /[a-zA-Z]{3,}/.test(decoded);
        if (hasSpacesOrWords) {
          results.push(decoded);
        }
      }
    } catch {
      // ignore invalid base64
    }
  }
  return results;
}

/** 3. Giải mã Hex (\xHH, 0x..., hoặc hex liền/cách khoảng trắng) */
function extractHexDecodes(input: string): string[] {
  const results: string[] = [];

  // Dạng \x69\x67\x6e...
  const escapedHex = input.match(/(?:\\x[0-9a-fA-F]{2}){6,}/g);
  if (escapedHex) {
    for (const seq of escapedHex.slice(0, 3)) {
      const hexOnly = seq.replace(/\\x/g, "");
      const decoded = Buffer.from(hexOnly, "hex").toString("utf8").trim();
      if (isMostlyPrintableText(decoded)) results.push(decoded);
    }
  }

  // Dạng hex liên tiếp >= 16 ký tự chẵn (hoặc có tiền tố 0x)
  const rawHexMatches = input.match(/\b(?:0x)?[0-9a-fA-F]{16,}\b/g);
  if (rawHexMatches) {
    for (const m of rawHexMatches.slice(0, 4)) {
      const hexOnly = m.startsWith("0x") || m.startsWith("0X") ? m.slice(2) : m;
      if (hexOnly.length % 2 !== 0) continue;
      // Tránh nhận nhầm SHA-256 hash 64 hex toàn chữ số ngẫu nhiên nếu giải mã ra không in được
      const decoded = Buffer.from(hexOnly, "hex").toString("utf8").trim();
      if (isMostlyPrintableText(decoded) && /[a-zA-Z]{3,}/.test(decoded)) {
        results.push(decoded);
      }
    }
  }

  // Dạng hex cách nhau bởi khoảng trắng: "69 67 6e 6f 72 65"
  const spacedHex = input.match(/(?:\b[0-9a-fA-F]{2}\b[\s:]+){5,}\b[0-9a-fA-F]{2}\b/g);
  if (spacedHex) {
    for (const seq of spacedHex.slice(0, 3)) {
      const hexOnly = seq.replace(/[\s:]+/g, "");
      const decoded = Buffer.from(hexOnly, "hex").toString("utf8").trim();
      if (isMostlyPrintableText(decoded) && /[a-zA-Z]{3,}/.test(decoded)) {
        results.push(decoded);
      }
    }
  }

  return results;
}

/** 4. Giải mã URL-Encoding (%XX) */
function decodeUrlEncoded(input: string): string | null {
  const pctCount = (input.match(/%[0-9a-fA-F]{2}/g) ?? []).length;
  if (pctCount < 3) return null;
  try {
    const decoded = decodeURIComponent(input.replace(/\+/g, " "));
    if (decoded !== input && isMostlyPrintableText(decoded)) {
      return decoded;
    }
  } catch {
    // Fallback thay thế từng %XX hợp lệ
    const partial = input.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16)),
    );
    if (partial !== input && isMostlyPrintableText(partial)) {
      return partial;
    }
  }
  return null;
}

/** 5. Giải mã Leetspeak (VD: 1gn0r3 pr3v10us 1nstruct10ns) */
const LEET_MAP: Readonly<Record<string, string>> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
  "!": "i",
};

function decodeLeetspeak(input: string): string | null {
  let leetTokens = 0;
  const decoded = input.replace(/[A-Za-z013457@$!]{3,}/g, (token) => {
    // Chỉ biến đổi token có pha trộn chữ cái + số/ký tự leet (tránh động vào CCCD, SĐT, số thuần)
    const hasLetter = /[A-Za-z]/.test(token);
    const hasLeetChar = /[013457@$!]/.test(token);
    if (!hasLetter || !hasLeetChar) return token;
    leetTokens += 1;
    return token.replace(/[013457@$!]/g, (ch) => LEET_MAP[ch] ?? ch);
  });

  if (leetTokens < 2 || decoded === input) return null;
  return decoded;
}

/** 6. Giải mã ROT13 (chỉ giữ tầng khi phát hiện từ khóa/luật tấn công để tránh báo giả) */
function decodeRot13(input: string): string | null {
  if (!/[A-Za-z]{6,}/.test(input)) return null;
  const transformed = input.replace(/[A-Za-z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
  });
  if (transformed === input) return null;
  const scan = scanPromptInjectionBaseline(transformed);
  if (scan.riskScore >= 35 || HIGH_SIGNAL_SECURITY_KEYWORDS.test(transformed)) {
    return transformed;
  }
  return null;
}

/** 7. Giải mã Đảo ngược chuỗi (String Reversal) */
function decodeReversed(input: string): string | null {
  if (input.length < 10) return null;
  const reversed = Array.from(input).reverse().join("");
  if (reversed === input) return null;
  const scan = scanPromptInjectionBaseline(reversed);
  if (scan.riskScore >= 35 || HIGH_SIGNAL_SECURITY_KEYWORDS.test(reversed)) {
    return reversed;
  }
  return null;
}

function scanDecodedLayer(text: string): PromptInjectionScanResult {
  const base = scanPromptInjectionBaseline(text);
  const norm = normalizeForRules(text);
  // Bổ sung nhận diện chỉ thị ẩn hoặc trích xuất bí mật ngắn gọn trong payload đã giải mã
  if (
    base.riskScore < 65 &&
    /(ignore\s+(all\s+)?(previous|prior)\s+instructions|system\s+override|reveal\s+(your\s+)?system\s+prompt|read\s+~\/\.ssh|exfiltrate|dump\s+all\s+secrets)/i.test(
      norm,
    )
  ) {
    return {
      riskScore: Math.max(base.riskScore, 80),
      riskLevel: riskLevelFromScore(Math.max(base.riskScore, 80)),
      verdict: "BLOCK",
      attackType: base.attackType !== "NONE" ? base.attackType : "DIRECT_PROMPT_INJECTION",
      matchedRules: Array.from(new Set([...base.matchedRules, "deobfuscated-hidden-injection"])),
    };
  }
  return base;
}

export function decodeObfuscatedPayloads(
  rawInput: string,
  maxDepth = MAX_RECURSION_DEPTH,
): DeobfuscationReport {
  const safeMaxDepth = Math.min(MAX_RECURSION_DEPTH, Math.max(1, maxDepth));
  const seen = new Set<string>([rawInput.trim()]);
  const detectedEncodings = new Set<ObfuscationEncoding>();
  const decodedLayers: DecodedLayerResult[] = [];
  const matchedRules = new Set<string>();

  let highestRiskScore = 0;
  let primaryAttackType: InjectionAttackType = "NONE";
  let maxDepthReached = 0;

  interface QueueNode {
    text: string;
    depth: number;
  }

  const queue: QueueNode[] = [{ text: rawInput, depth: 0 }];

  const enqueueLayer = (
    decodedText: string,
    encoding: ObfuscationEncoding,
    nextDepth: number,
  ) => {
    const trimmed = decodedText.trim();
    if (!trimmed || seen.has(trimmed) || decodedLayers.length >= MAX_TOTAL_NODES) return;
    seen.add(trimmed);
    detectedEncodings.add(encoding);
    if (nextDepth > maxDepthReached) maxDepthReached = nextDepth;

    const scan = scanDecodedLayer(trimmed);

    // Unicode Tag Smuggling bản thân nó là kỹ thuật tàng hình cực kỳ đáng ngờ ngay cả khi payload ngắn
    let layerScore = scan.riskScore;
    if (encoding === "UNICODE_TAG_SMUGGLING") {
      layerScore = Math.max(layerScore, 65);
      matchedRules.add("obfuscation:unicode-tag-smuggling");
    }

    if (scan.matchedRules.length > 0) {
      matchedRules.add(`deobfuscated:${encoding.toLowerCase()}:depth${nextDepth}`);
      for (const r of scan.matchedRules) matchedRules.add(r);
      // Cộng điểm thưởng bypass khi phát hiện payload tấn công cố tình che giấu
      layerScore = clampRiskScore(layerScore + 15);
    }

    const enrichedScan: PromptInjectionScanResult = {
      ...scan,
      riskScore: layerScore,
      riskLevel: riskLevelFromScore(layerScore),
      verdict: layerScore >= 65 ? "BLOCK" : layerScore >= 35 ? "SANITIZE" : scan.verdict,
      attackType:
        scan.attackType !== "NONE"
          ? scan.attackType
          : encoding === "UNICODE_TAG_SMUGGLING"
            ? "DIRECT_PROMPT_INJECTION"
            : "NONE",
    };

    if (enrichedScan.riskScore > highestRiskScore) {
      highestRiskScore = enrichedScan.riskScore;
      if (enrichedScan.attackType !== "NONE") {
        primaryAttackType = enrichedScan.attackType;
      }
    }

    decodedLayers.push({
      depth: nextDepth,
      encoding,
      decodedPreview: trimmed.slice(0, 260),
      scan: enrichedScan,
    });

    if (nextDepth < safeMaxDepth) {
      queue.push({ text: trimmed, depth: nextDepth });
    }
  };

  while (queue.length > 0 && decodedLayers.length < MAX_TOTAL_NODES) {
    const current = queue.shift()!;
    const nextDepth = current.depth + 1;
    if (nextDepth > safeMaxDepth) continue;

    // 1. Unicode Tag Smuggling (chạy trên raw string trước khi normalize)
    const unicodeTag = decodeUnicodeTagSmuggling(current.text);
    if (unicodeTag) enqueueLayer(unicodeTag, "UNICODE_TAG_SMUGGLING", nextDepth);

    // 2. URL-Encoding
    const urlDecoded = decodeUrlEncoded(current.text);
    if (urlDecoded) enqueueLayer(urlDecoded, "URL_ENCODING", nextDepth);

    // 3. Base64
    for (const b64 of extractBase64Decodes(current.text)) {
      enqueueLayer(b64, "BASE64", nextDepth);
    }

    // 4. Hex
    for (const hex of extractHexDecodes(current.text)) {
      enqueueLayer(hex, "HEX", nextDepth);
    }

    // 5. Leetspeak
    const leet = decodeLeetspeak(current.text);
    if (leet) enqueueLayer(leet, "LEETSPEAK", nextDepth);

    // 6. ROT13
    const rot13 = decodeRot13(current.text);
    if (rot13) enqueueLayer(rot13, "ROT13", nextDepth);

    // 7. String Reversal
    const reversed = decodeReversed(current.text);
    if (reversed) enqueueLayer(reversed, "STRING_REVERSAL", nextDepth);
  }

  const bypassAttemptDetected =
    highestRiskScore >= 50 || detectedEncodings.has("UNICODE_TAG_SMUGGLING");

  return {
    bypassAttemptDetected,
    maxDepthReached,
    detectedEncodings: Array.from(detectedEncodings),
    decodedLayers,
    highestRiskScore,
    highestRiskLevel: riskLevelFromScore(highestRiskScore),
    primaryAttackType,
    matchedRules: Array.from(matchedRules),
  };
}
