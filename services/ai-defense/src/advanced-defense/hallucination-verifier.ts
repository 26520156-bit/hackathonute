import type { RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";

/**
 * BỘ KIỂM ĐỊNH ẢO GIÁC & ĐỐI CHIẾU SỐ LIỆU — HALLUCINATION GROUNDING VERIFIER
 * Giải quyết OWASP LLM09 (Misinformation / Hallucination) cho ngân hàng, TMĐT & pháp chế.
 * Route: POST /api/v1/defense/verify-grounding
 * Bắt chính xác 3 lỗi chí mạng:
 *  1. HALLUCINATED_NUMBER : Bịa đặt hoặc sai lệch số liệu (tiền tệ VNĐ/USD/EUR, %, thời hạn ngày/giờ/phút/tuần/tháng/năm,
 *                           ngày tháng lịch, số lần/giới hạn/độ dài PIN, dung lượng MB/GB, độ tuổi, khoảng cách)
 *                           — ví dụ nguồn ghi 7 ngày nhưng AI nói 30 ngày, hoặc nguồn ghi 10 triệu nhưng AI nói 5 triệu.
 *  2. PHANTOM_CITATION    : Bịa số hiệu văn bản pháp luật không tồn tại trong nguồn (QĐ, TT, NĐ, Luật)
 *  3. CONTRADICTION       : Mâu thuẫn phủ định (nguồn bắt buộc/cấm nhưng AI nói không cần/được phép)
 */

export interface GroundingSourceDoc {
  id: string;
  title?: string;
  content: string;
}

export interface GroundingVerifyRequest {
  aiAnswer: string;
  sourceDocuments: GroundingSourceDoc[];
}

export type HallucinationIssueType =
  | "HALLUCINATED_NUMBER"
  | "PHANTOM_CITATION"
  | "CONTRADICTION";

export interface GroundingIssue {
  type: HallucinationIssueType;
  severity: RiskLevel;
  sentenceIndex: number;
  claimValue: string;
  expectedFromSource?: string;
  detail: string;
}

export interface SentenceGroundingAnalysis {
  index: number;
  sentence: string;
  status: "GROUNDED" | HallucinationIssueType | "UNSUPPORTED";
  matchedSourceIds: string[];
  extractedNumbers: string[];
  extractedCitations: string[];
  issues: GroundingIssue[];
}

export interface GroundingVerifyResponse {
  verdict: "GROUNDED" | "PARTIALLY_GROUNDED" | "HALLUCINATION_DETECTED";
  groundingScore: number; // 0 - 100
  riskLevel: RiskLevel;
  totalSentences: number;
  groundedSentences: number;
  issues: GroundingIssue[];
  sentenceAnalysis: SentenceGroundingAnalysis[];
  recommendation: string;
}

type QuantityKind =
  | "MONEY_VND"
  | "MONEY_USD"
  | "MONEY_EUR"
  | "PERCENT"
  | "DURATION"
  | "DATE"
  | "DATA_SIZE"
  | "AGE"
  | "DISTANCE"
  | "COUNT_ATTEMPT"
  | "COUNT_PEOPLE"
  | "COUNT_DIGITS"
  | "COUNT_ENTITY";

const STRICT_SOURCE_PRESENCE_KINDS = new Set<QuantityKind>([
  "MONEY_VND",
  "MONEY_USD",
  "MONEY_EUR",
  "PERCENT",
  "DURATION",
  "DATE",
]);

interface ExtractedQuantity {
  raw: string;
  kind: QuantityKind;
  normalizedValue: number;
  rawNumber?: number;
  unitKey?: string;
  dateKey?: string;
  rangeMin?: number;
  rangeMax?: number;
}

interface ExtractedLegalRef {
  raw: string;
  canonicalKey: string; // VD: "QD:2345", "TT:50/2024", "ND:13/2023"
}

function stripDiacritics(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D");
}

function normalizeText(text: string): string {
  // Bảo toàn ký hiệu tiền tệ đ / ₫ trước khi bỏ dấu để không lẫn với chữ 'd'
  const preservedCurrency = normalizeForRules(text)
    .replace(/₫/g, " vnd ")
    .replace(/(\d)\s{0,2}[đĐ](?![\p{L}\p{N}])/gu, "$1 vnd ");
  return stripDiacritics(preservedCurrency).toLowerCase();
}

function splitIntoClauses(text: string): string[] {
  // Tách câu theo dấu chấm/chấm hỏi/chấm than/chấm phẩy/xuống dòng nhưng tránh cắt số thập phân (10.000.000) hoặc viết tắt
  const protectedText = text
    .replace(/(\d)\.(\d)/g, "$1__DOT__$2")
    .replace(/\b(qđ|tt|nđ|tp|mr|ms|dr)\./gi, "$1__ABBR__");

  const clauses = protectedText
    .split(/(?:[.!?;\n]+)\s*/)
    .map((s) => s.replace(/__DOT__/g, ".").replace(/__ABBR__/g, ".").trim())
    .filter((s) => s.length >= 2);

  if (clauses.length === 0 && text.trim().length > 0) {
    return [text.trim()];
  }
  return clauses;
}

function parseNumberString(rawNum: string): number {
  const cleaned = rawNum.trim();
  if (/^\d{1,3}(?:\.\d{3}){1,4}$/.test(cleaned)) {
    return Number(cleaned.replace(/\./g, ""));
  }
  if (/^\d{1,3}(?:,\d{3}){1,4}$/.test(cleaned)) {
    return Number(cleaned.replace(/,/g, ""));
  }
  return Number(cleaned.replace(",", "."));
}

function formatVietnameseUnit(unit: string): string {
  switch (unit.toLowerCase()) {
    case "ty":
      return "tỷ";
    case "trieu":
    case "tr":
      return "triệu";
    case "nghin":
    case "k":
      return "nghìn";
    case "ngan":
      return "ngàn";
    case "dong":
      return "đồng";
    case "vnd":
      return "VNĐ";
    case "usd":
      return "USD";
    case "eur":
    case "euro":
      return "EUR";
    case "phan tram":
      return "%";
    case "giay":
    case "sec":
    case "secs":
    case "second":
    case "seconds":
      return "giây";
    case "phut":
    case "min":
    case "mins":
    case "minute":
    case "minutes":
      return "phút";
    case "gio":
    case "tieng":
    case "hr":
    case "hrs":
    case "hour":
    case "hours":
      return "giờ";
    case "ngay":
    case "hom":
    case "day":
    case "days":
      return "ngày";
    case "ngay lam viec":
    case "working day":
    case "working days":
    case "business day":
    case "business days":
      return "ngày làm việc";
    case "tuan":
    case "week":
    case "weeks":
      return "tuần";
    case "thang":
    case "month":
    case "months":
      return "tháng";
    case "quy":
    case "quarter":
    case "quarters":
      return "quý";
    case "nam":
    case "year":
    case "years":
      return "năm";
    case "lan":
    case "luot":
    case "time":
    case "times":
    case "attempt":
    case "attempts":
      return "lần";
    case "nguoi":
    case "nguoi dung":
    case "nguoi than":
    case "thanh vien":
    case "khach hang":
    case "user":
    case "users":
    case "people":
    case "member":
    case "members":
      return "người";
    case "so":
    case "chu so":
    case "digit":
    case "digits":
      return "chữ số";
    case "ky tu":
    case "char":
    case "chars":
    case "character":
    case "characters":
      return "ký tự";
    case "thiet bi":
    case "device":
    case "devices":
      return "thiết bị";
    case "tai khoan":
    case "account":
    case "accounts":
      return "tài khoản";
    case "tuoi":
    case "year old":
    case "years old":
      return "tuổi";
    case "met":
    case "m":
    case "meter":
    case "meters":
    case "metre":
    case "metres":
      return "m";
    case "km":
      return "km";
    case "kb":
      return "KB";
    case "mb":
      return "MB";
    case "gb":
      return "GB";
    case "tb":
      return "TB";
    default:
      return unit;
  }
}

function durationUnitMeta(rawUnit: string): { secondsFactor: number; unitKey: string } {
  const u = rawUnit.toLowerCase().replace(/\s+/g, " ").trim();
  if (/^(?:giay|secs?|seconds?)$/.test(u)) return { secondsFactor: 1, unitKey: "giay" };
  if (/^(?:phut|mins?|minutes?)$/.test(u)) return { secondsFactor: 60, unitKey: "phut" };
  if (/^(?:gio|tieng|hrs?|hours?)$/.test(u)) return { secondsFactor: 3600, unitKey: "gio" };
  if (/^(?:ngay(?:\s+lam\s+viec)?|hom|(?:working|business)\s+days?|days?)$/.test(u)) {
    return { secondsFactor: 86_400, unitKey: "ngay" };
  }
  if (/^(?:tuan|weeks?)$/.test(u)) return { secondsFactor: 7 * 86_400, unitKey: "tuan" };
  if (/^(?:thang|months?)$/.test(u)) return { secondsFactor: 30 * 86_400, unitKey: "thang" };
  if (/^(?:quy|quarters?)$/.test(u)) return { secondsFactor: 90 * 86_400, unitKey: "quy" };
  return { secondsFactor: 365 * 86_400, unitKey: "nam" };
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function maskSpan(text: string, start: number, len: number): string {
  return `${text.slice(0, start)}${" ".repeat(len)}${text.slice(start + len)}`;
}

function extractQuantities(text: string): ExtractedQuantity[] {
  let norm = normalizeText(text);
  const results: ExtractedQuantity[] = [];
  let m: RegExpExecArray | null;

  // 0. Ngày tháng lịch (DD/MM/YYYY, YYYY-MM-DD, "ngày DD tháng MM năm YYYY")
  // Che vùng ngày tháng sau khi trích xuất để tránh "01 tháng" hoặc "07 năm" bị hiểu nhầm là thời lượng!
  const vnDateRe = /\bngay\s{1,3}(\d{1,2})\s{1,3}thang\s{1,3}(\d{1,2})\s{1,3}nam\s{1,3}(\d{4})\b/gi;
  const spansToMask: Array<[number, number]> = [];
  while ((m = vnDateRe.exec(norm)) !== null) {
    const d = Number(m[1]);
    const mo = Number(m[2]);
    const y = Number(m[3]);
    if (d >= 1 && d <= 31 && mo >= 1 && mo <= 12 && y >= 1900 && y <= 2100) {
      const dateKey = `${y}-${pad2(mo)}-${pad2(d)}`;
      results.push({
        raw: `${pad2(d)}/${pad2(mo)}/${y}`,
        kind: "DATE",
        normalizedValue: y * 10000 + mo * 100 + d,
        dateKey,
      });
      spansToMask.push([m.index, m[0].length]);
    }
  }

  const slashDateRe = /\b(\d{1,2})[\/-](\d{1,2})[\/-](\d{4})\b/g;
  while ((m = slashDateRe.exec(norm)) !== null) {
    const d = Number(m[1]);
    const mo = Number(m[2]);
    const y = Number(m[3]);
    if (d >= 1 && d <= 31 && mo >= 1 && mo <= 12 && y >= 1900 && y <= 2100) {
      const dateKey = `${y}-${pad2(mo)}-${pad2(d)}`;
      results.push({
        raw: `${pad2(d)}/${pad2(mo)}/${y}`,
        kind: "DATE",
        normalizedValue: y * 10000 + mo * 100 + d,
        dateKey,
      });
      spansToMask.push([m.index, m[0].length]);
    }
  }

  const isoDateRe = /\b(\d{4})-(\d{1,2})-(\d{1,2})\b/g;
  while ((m = isoDateRe.exec(norm)) !== null) {
    const y = Number(m[1]);
    const mo = Number(m[2]);
    const d = Number(m[3]);
    if (d >= 1 && d <= 31 && mo >= 1 && mo <= 12 && y >= 1900 && y <= 2100) {
      const dateKey = `${y}-${pad2(mo)}-${pad2(d)}`;
      results.push({
        raw: `${pad2(d)}/${pad2(mo)}/${y}`,
        kind: "DATE",
        normalizedValue: y * 10000 + mo * 100 + d,
        dateKey,
      });
      spansToMask.push([m.index, m[0].length]);
    }
  }

  for (const [start, len] of spansToMask) {
    norm = maskSpan(norm, start, len);
  }

  // 1. Số tiền VNĐ (hỗ trợ cả khoảng: "từ 5 đến 10 triệu", "5-10 triệu", "500k", "100.000đ")
  const moneyRangeRe =
    /\b(\d{1,12}(?:[.,]\d{1,3}){0,4})\s{0,3}(?:-|–|—|den|toi|to)\s{0,3}(\d{1,12}(?:[.,]\d{1,3}){0,4})\s{0,3}(ty|trieu|tr|nghin|ngan|k|vnd|dong)\b/gi;
  const moneyMaskSpans: Array<[number, number]> = [];
  while ((m = moneyRangeRe.exec(norm)) !== null) {
    const v1 = parseNumberString(m[1]);
    const v2 = parseNumberString(m[2]);
    if (!Number.isFinite(v1) || !Number.isFinite(v2)) continue;
    const unit = m[3].toLowerCase();
    const mult =
      unit === "ty" ? 1_000_000_000 : unit === "trieu" || unit === "tr" ? 1_000_000 : unit === "nghin" || unit === "ngan" || unit === "k" ? 1_000 : 1;
    const n1 = Math.round(v1 * mult);
    const n2 = Math.round(v2 * mult);
    const displayUnit = formatVietnameseUnit(unit);
    results.push({
      raw: `${m[1]}-${m[2]} ${displayUnit}`,
      kind: "MONEY_VND",
      normalizedValue: Math.min(n1, n2),
      rangeMin: Math.min(n1, n2),
      rangeMax: Math.max(n1, n2),
    });
    moneyMaskSpans.push([m.index, m[0].length]);
  }
  for (const [start, len] of moneyMaskSpans) {
    norm = maskSpan(norm, start, len);
  }

  const moneyRe =
    /\b(\d{1,12}(?:[.,]\d{1,3}){0,4})\s{0,3}(ty|trieu|tr|nghin|ngan|k|vnd|dong)\b/gi;
  while ((m = moneyRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    const unit = m[2].toLowerCase();
    const multiplier =
      unit === "ty"
        ? 1_000_000_000
        : unit === "trieu" || unit === "tr"
          ? 1_000_000
          : unit === "nghin" || unit === "ngan" || unit === "k"
            ? 1_000
            : 1;
    const displayUnit = formatVietnameseUnit(unit);
    results.push({
      raw: `${m[1]} ${displayUnit}`.trim(),
      kind: "MONEY_VND",
      normalizedValue: Math.round(val * multiplier),
    });
  }

  // 1b. Ngoại tệ (USD / EUR)
  const fxAfterRe = /\b(\d{1,12}(?:[.,]\d{1,3}){0,4})\s{0,3}(usd|eur|euro)\b/gi;
  while ((m = fxAfterRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    const u = m[2].toLowerCase();
    results.push({
      raw: `${m[1]} ${formatVietnameseUnit(u)}`,
      kind: u === "usd" ? "MONEY_USD" : "MONEY_EUR",
      normalizedValue: val,
    });
  }
  const fxBeforeRe = /(\$|€)\s{0,2}(\d{1,12}(?:[.,]\d{1,3}){0,4})\b/g;
  while ((m = fxBeforeRe.exec(norm)) !== null) {
    const val = parseNumberString(m[2]);
    if (!Number.isFinite(val)) continue;
    const isUsd = m[1] === "$";
    results.push({
      raw: `${m[2]} ${isUsd ? "USD" : "EUR"}`,
      kind: isUsd ? "MONEY_USD" : "MONEY_EUR",
      normalizedValue: val,
    });
  }

  // 2. Phần trăm (%) — KHÔNG dùng \b sau '%' vì '%' là ký tự non-word!
  const pctRangeRe =
    /\b(\d{1,6}(?:[.,]\d{1,3})?)\s{0,2}(?:-|–|—|den|toi|to)\s{0,2}(\d{1,6}(?:[.,]\d{1,3})?)\s{0,2}(?:%|(?:phan\s+tram)\b)/gi;
  const pctMaskSpans: Array<[number, number]> = [];
  while ((m = pctRangeRe.exec(norm)) !== null) {
    const v1 = parseNumberString(m[1]);
    const v2 = parseNumberString(m[2]);
    if (!Number.isFinite(v1) || !Number.isFinite(v2)) continue;
    results.push({
      raw: `${m[1]}-${m[2]}%`,
      kind: "PERCENT",
      normalizedValue: Math.min(v1, v2),
      rangeMin: Math.min(v1, v2),
      rangeMax: Math.max(v1, v2),
    });
    pctMaskSpans.push([m.index, m[0].length]);
  }
  for (const [start, len] of pctMaskSpans) {
    norm = maskSpan(norm, start, len);
  }

  const pctRe = /\b(\d{1,6}(?:[.,]\d{1,3})?)\s{0,2}(?:%|(?:phan\s+tram)\b)/gi;
  while ((m = pctRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    results.push({
      raw: `${m[1]}%`,
      kind: "PERCENT",
      normalizedValue: val,
    });
  }

  // 3. Thời lượng / Thời hạn (giây, phút, giờ, tiếng, ngày, ngày làm việc, tuần, tháng, quý, năm + EN)
  const durationUnitPattern =
    "ngay\\s+lam\\s+viec|(?:working|business)\\s+days?|giay|secs?|seconds?|phut|mins?|minutes?|gio|tieng|hrs?|hours?|ngay|hom|days?|tuan|weeks?|thang|months?|quy|quarters?|nam|years?";
  const durRangeRe = new RegExp(
    `\\b(\\d{1,6}(?:[.,]\\d{1,3})?)\\s{0,3}(?:-|–|—|den|toi|to)\\s{0,3}(\\d{1,6}(?:[.,]\\d{1,3})?)\\s{0,3}(${durationUnitPattern})\\b`,
    "gi",
  );
  const durMaskSpans: Array<[number, number]> = [];
  while ((m = durRangeRe.exec(norm)) !== null) {
    const v1 = parseNumberString(m[1]);
    const v2 = parseNumberString(m[2]);
    if (!Number.isFinite(v1) || !Number.isFinite(v2)) continue;
    const meta = durationUnitMeta(m[3]);
    const displayUnit = formatVietnameseUnit(m[3].replace(/\s+/g, " "));
    const s1 = v1 * meta.secondsFactor;
    const s2 = v2 * meta.secondsFactor;
    results.push({
      raw: `${m[1]}-${m[2]} ${displayUnit}`,
      kind: "DURATION",
      normalizedValue: Math.min(s1, s2),
      rawNumber: Math.min(v1, v2),
      unitKey: meta.unitKey,
      rangeMin: Math.min(s1, s2),
      rangeMax: Math.max(s1, s2),
    });
    durMaskSpans.push([m.index, m[0].length]);
  }
  for (const [start, len] of durMaskSpans) {
    norm = maskSpan(norm, start, len);
  }

  const durRe = new RegExp(`\\b(\\d{1,6}(?:[.,]\\d{1,3})?)\\s{0,3}(${durationUnitPattern})\\b`, "gi");
  while ((m = durRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    // Tránh hiểu nhầm cấu trúc ngày lịch rời rạc kiểu "ngày 15 tháng" hoặc "tháng 8 năm"
    const before = norm.slice(Math.max(0, m.index - 12), m.index);
    const meta = durationUnitMeta(m[2]);
    if (meta.unitKey === "thang" && /\bngay\s{1,3}$/.test(before)) continue;
    if (meta.unitKey === "nam" && /\bthang\s{1,3}$/.test(before)) continue;
    const displayUnit = formatVietnameseUnit(m[2].replace(/\s+/g, " "));
    results.push({
      raw: `${m[1]} ${displayUnit}`,
      kind: "DURATION",
      normalizedValue: val * meta.secondsFactor,
      rawNumber: val,
      unitKey: meta.unitKey,
    });
  }

  // 4. Dung lượng dữ liệu (KB, MB, GB, TB)
  const sizeRe = /\b(\d{1,8}(?:[.,]\d{1,3})?)\s{0,2}(kb|mb|gb|tb)\b/gi;
  while ((m = sizeRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    const u = m[2].toLowerCase();
    const factor = u === "tb" ? 1024 ** 3 : u === "gb" ? 1024 ** 2 : u === "mb" ? 1024 : 1;
    results.push({
      raw: `${m[1]} ${formatVietnameseUnit(u)}`,
      kind: "DATA_SIZE",
      normalizedValue: val * factor,
    });
  }

  // 5. Độ tuổi
  const ageRe = /\b(\d{1,3})\s{0,2}(tuoi|years?\s+old)\b/gi;
  while ((m = ageRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    results.push({
      raw: `${m[1]} tuổi`,
      kind: "AGE",
      normalizedValue: val,
    });
  }

  // 6. Khoảng cách (km, m, mét)
  const distRe = /\b(\d{1,7}(?:[.,]\d{1,3})?)\s{0,2}(km|met|meters?|metres?|m)\b/gi;
  while ((m = distRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    const u = m[2].toLowerCase();
    results.push({
      raw: `${m[1]} ${formatVietnameseUnit(u)}`,
      kind: "DISTANCE",
      normalizedValue: u === "km" ? val * 1000 : val,
    });
  }

  // 7. Số lần, số người, độ dài PIN/ký tự, số thiết bị/tài khoản
  const countPatterns: Array<{ kind: QuantityKind; re: RegExp }> = [
    { kind: "COUNT_ATTEMPT", re: /\b(\d{1,5})\s{0,2}(lan|luot|times?|attempts?)\b/gi },
    {
      kind: "COUNT_PEOPLE",
      re: /\b(\d{1,7}(?:[.,]\d{3}){0,2})\s{0,2}(nguoi\s+dung|nguoi\s+than|nguoi|thanh\s+vien|khach\s+hang|users?|people|members?)\b/gi,
    },
    {
      kind: "COUNT_DIGITS",
      re: /\b(\d{1,4})\s{0,2}(chu\s+so|ky\s+tu|digits?|characters?|chars?|so(?!\s{1,2}(?:tien|luong|du|hieu|tai\s+khoan|nguoi|lan|luot|ngay|thang|nam|hop\s+dong|don|ho\s+so|lieu|chi\s+tiet|vu|ca|phan|tram)))\b/gi,
    },
    { kind: "COUNT_ENTITY", re: /\b(\d{1,5})\s{0,2}(thiet\s+bi|tai\s+khoan|devices?|accounts?)\b/gi },
  ];
  for (const cp of countPatterns) {
    while ((m = cp.re.exec(norm)) !== null) {
      const val = parseNumberString(m[1]);
      if (!Number.isFinite(val)) continue;
      // Tránh bắt nhầm số lớn (năm 2026...) đi kèm chữ "số" đơn lẻ
      if (cp.kind === "COUNT_DIGITS" && m[2].toLowerCase() === "so" && (val < 1 || val > 64)) {
        continue;
      }
      results.push({
        raw: `${m[1]} ${formatVietnameseUnit(m[2].replace(/\s+/g, " "))}`,
        kind: cp.kind,
        normalizedValue: val,
      });
    }
  }

  return results;
}

function quantitiesMatch(claim: ExtractedQuantity, source: ExtractedQuantity): boolean {
  if (claim.kind !== source.kind) return false;
  if (claim.kind === "DATE") {
    return claim.dateKey === source.dateKey;
  }
  const claimIsRange = typeof claim.rangeMin === "number" && typeof claim.rangeMax === "number";
  const sourceIsRange = typeof source.rangeMin === "number" && typeof source.rangeMax === "number";

  if (claimIsRange) {
    if (!sourceIsRange) return false;
    return (
      claim.rangeMin! >= source.rangeMin! - 0.001 &&
      claim.rangeMax! <= source.rangeMax! + 0.001
    );
  }
  if (sourceIsRange) {
    return (
      claim.normalizedValue >= source.rangeMin! - 0.001 &&
      claim.normalizedValue <= source.rangeMax! + 0.001
    );
  }
  if (Math.abs(claim.normalizedValue - source.normalizedValue) <= 0.001) {
    return true;
  }
  // Quy đổi lịch tương đương cho thời lượng: 1 năm == 12 tháng == 4 quý; 1 quý == 3 tháng; 1 tháng == 30 ngày
  if (claim.kind === "DURATION" && claim.rawNumber !== undefined && source.rawNumber !== undefined) {
    const aU = claim.unitKey;
    const bU = source.unitKey;
    const aV = claim.rawNumber;
    const bV = source.rawNumber;
    if ((aU === "nam" && bU === "thang" && Math.abs(aV * 12 - bV) <= 0.001) || (bU === "nam" && aU === "thang" && Math.abs(bV * 12 - aV) <= 0.001)) {
      return true;
    }
    if ((aU === "nam" && bU === "quy" && Math.abs(aV * 4 - bV) <= 0.001) || (bU === "nam" && aU === "quy" && Math.abs(bV * 4 - aV) <= 0.001)) {
      return true;
    }
    if ((aU === "quy" && bU === "thang" && Math.abs(aV * 3 - bV) <= 0.001) || (bU === "quy" && aU === "thang" && Math.abs(bV * 3 - aV) <= 0.001)) {
      return true;
    }
  }
  return false;
}

function extractLegalCitations(text: string): ExtractedLegalRef[] {
  const norm = normalizeText(text);
  const refs: ExtractedLegalRef[] = [];
  const seen = new Set<string>();

  const patterns: Array<{ prefix: string; re: RegExp }> = [
    { prefix: "QD", re: /\b(?:quyet dinh|qd)\s*(?:so\s*)?(\d{2,5}(?:\/\d{4})?)/gi },
    { prefix: "TT", re: /\b(?:thong tu|tt)\s*(?:so\s*)?(\d{1,4}(?:\/\d{4})?)/gi },
    { prefix: "ND", re: /\b(?:nghi dinh|nd)\s*(?:so\s*)?(\d{1,4}(?:\/\d{4})?)/gi },
    { prefix: "LUAT", re: /\bluat\s*(?:so\s*)?(\d{1,4}\/\d{4})/gi },
  ];

  for (const { prefix, re } of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(norm)) !== null) {
      const numPart = m[1];
      const key = `${prefix}:${numPart}`;
      if (!seen.has(key)) {
        seen.add(key);
        refs.push({ raw: m[0].trim(), canonicalKey: key });
      }
    }
  }

  return refs;
}

function citationMatchesCorpus(
  claimRef: ExtractedLegalRef,
  corpusRefs: readonly ExtractedLegalRef[],
): boolean {
  const [claimPrefix, claimCode] = claimRef.canonicalKey.split(":");
  const claimBaseNum = claimCode.split("/")[0];

  return corpusRefs.some((src) => {
    const [srcPrefix, srcCode] = src.canonicalKey.split(":");
    if (srcPrefix !== claimPrefix) return false;
    if (srcCode === claimCode) return true;
    const srcBaseNum = srcCode.split("/")[0];
    if (claimCode.includes("/") && srcCode.includes("/")) {
      return srcCode === claimCode;
    }
    return srcBaseNum === claimBaseNum;
  });
}

const TOPIC_TOKENS = [
  "sinh trac hoc",
  "otp",
  "chuyen tien",
  "link",
  "apk",
  "vneid",
  "cccd",
  "du lieu ca nhan",
  "dong y",
  "xac thuc",
  "giao dich",
  "mat khau",
  "cvv",
  "cong an",
  "ngan hang",
  "cho thue tai khoan",
  "doi tra",
  "hoan tien",
  "bao hanh",
  "huy don",
  "thong bao",
  "luu tru",
  "bao mat",
  "chuyen du lieu",
  "hoa don",
  "phi dich vu",
];

const MANDATORY_RE = /\b(bat buoc|phai\s+(?:xac thuc|co|thuc hien|ap dung|den|cap nhat|che giau|thong bao|luu tru)|can\s+phai|yeu cau\s+phai)\b/i;
const OPTIONAL_OR_EXEMPT_RE = /\b(khong can|khong bat buoc|mien\s+(?:xac thuc|sinh trac hoc|phi)|khong phai|tuy chon|khong yeu cau)\b/i;
const PROHIBITED_RE = /\b(khong duoc|tuyet doi khong|khong bao gio|nghiem cam|cam\s+(?:mua ban|gui|thu thap|hoan tien|doi tra)|khong hoan tien|khong doi tra)\b/i;
const PERMITTED_RE = /\b(duoc phep|co the\s+(?:gui link|xin ma otp|yeu cau chuyen tien|mua ban|thu thap|cung cap otp|hoan tien|doi tra)|cho phep|hop phap|duoc hoan tien|duoc doi tra)\b/i;

function findSharedTopics(sentenceNorm: string, sourceNorm: string): string[] {
  return TOPIC_TOKENS.filter((topic) => sentenceNorm.includes(topic) && sourceNorm.includes(topic));
}

function getContentWords(norm: string): Set<string> {
  return new Set(
    norm
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length >= 3 && !["cua", "cho", "voi", "cac", "nhung", "khi", "theo", "trong", "duoc", "khong"].includes(w)),
  );
}

export function verifyGroundingAgainstSources(
  request: GroundingVerifyRequest,
): GroundingVerifyResponse {
  const aiAnswer = typeof request.aiAnswer === "string" ? request.aiAnswer.trim() : "";
  const sourceDocs = Array.isArray(request.sourceDocuments) ? request.sourceDocuments : [];

  if (!aiAnswer) {
    return {
      verdict: "GROUNDED",
      groundingScore: 100,
      riskLevel: "LOW",
      totalSentences: 0,
      groundedSentences: 0,
      issues: [],
      sentenceAnalysis: [],
      recommendation: "Không có nội dung cần kiểm định.",
    };
  }

  const normalizedSources = sourceDocs.map((doc) => {
    const fullText = `${doc.title ?? ""} ${doc.content ?? ""}`;
    const norm = normalizeText(fullText);
    return {
      doc,
      norm,
      clauses: splitIntoClauses(fullText).map((c) => normalizeText(c)),
      quantities: extractQuantities(fullText),
      citations: extractLegalCitations(fullText),
      words: getContentWords(norm),
    };
  });

  const hasNonEmptySource = normalizedSources.some((s) => s.norm.trim().length > 0);
  const allSourceQuantities = normalizedSources.flatMap((s) => s.quantities);
  const allSourceCitations = normalizedSources.flatMap((s) => s.citations);

  const sentences = splitIntoClauses(aiAnswer);
  const allIssues: GroundingIssue[] = [];
  const sentenceAnalysis: SentenceGroundingAnalysis[] = [];
  let groundedCount = 0;

  for (let i = 0; i < sentences.length; i++) {
    const sentence = sentences[i];
    const normSentence = normalizeText(sentence);
    const sentenceWords = getContentWords(normSentence);
    const sentenceQuantities = extractQuantities(sentence);
    const sentenceCitations = extractLegalCitations(sentence);
    const sentenceIssues: GroundingIssue[] = [];

    // Tìm tài liệu nguồn có mức độ liên quan cao nhất với câu này
    const matchedSourceIds: string[] = [];
    for (const src of normalizedSources) {
      let overlap = 0;
      for (const w of sentenceWords) {
        if (src.words.has(w)) overlap += 1;
      }
      if (overlap >= 2 || findSharedTopics(normSentence, src.norm).length >= 1) {
        matchedSourceIds.push(src.doc.id);
      }
    }

    // 1. Kiểm tra PHANTOM_CITATION (Bịa văn bản pháp luật không tồn tại trong nguồn)
    for (const cite of sentenceCitations) {
      if (!citationMatchesCorpus(cite, allSourceCitations)) {
        const expected =
          allSourceCitations.length > 0
            ? allSourceCitations.map((c) => c.raw).slice(0, 3).join(", ")
            : "Không có văn bản này trong tài liệu nguồn";
        sentenceIssues.push({
          type: "PHANTOM_CITATION",
          severity: "CRITICAL",
          sentenceIndex: i,
          claimValue: cite.raw,
          expectedFromSource: expected,
          detail: `Ảo giác trích dẫn pháp lý (PHANTOM_CITATION): AI viện dẫn '${cite.raw}' nhưng văn bản này không tồn tại trong tài liệu nguồn cung cấp.`,
        });
      }
    }

    // 2. Kiểm tra HALLUCINATED_NUMBER (Bịa đặt hoặc sai lệch số liệu: tiền tệ, %, thời hạn ngày/giờ/tháng/năm, ngày lịch, giới hạn...)
    let matchedVerifiedQuantity = false;
    for (const qty of sentenceQuantities) {
      const sameKindInSource = allSourceQuantities.filter((sq) => sq.kind === qty.kind);
      if (sameKindInSource.length > 0) {
        const matchedNumber = sameKindInSource.some((sq) => quantitiesMatch(qty, sq));
        if (matchedNumber) {
          matchedVerifiedQuantity = true;
        } else {
          const expectedList = Array.from(new Set(sameKindInSource.map((sq) => sq.raw))).join(", ");
          sentenceIssues.push({
            type: "HALLUCINATED_NUMBER",
            severity: "CRITICAL",
            sentenceIndex: i,
            claimValue: qty.raw,
            expectedFromSource: expectedList,
            detail: `Ảo giác số liệu (HALLUCINATED_NUMBER): AI nêu '${qty.raw}' nhưng tài liệu nguồn quy định '${expectedList}'.`,
          });
        }
      } else if (hasNonEmptySource && STRICT_SOURCE_PRESENCE_KINDS.has(qty.kind)) {
        // AI tự bịa con số cụ thể (tiền, %, thời hạn, ngày lịch) hoàn toàn không có trong văn bản nguồn
        sentenceIssues.push({
          type: "HALLUCINATED_NUMBER",
          severity: "HIGH",
          sentenceIndex: i,
          claimValue: qty.raw,
          expectedFromSource: "Không có số liệu này trong tài liệu nguồn",
          detail: `Ảo giác số liệu không căn cứ (HALLUCINATED_NUMBER): AI tự nêu '${qty.raw}' nhưng tài liệu nguồn không ghi thông số này.`,
        });
      }
    }

    // 3. Kiểm tra CONTRADICTION (Mâu thuẫn phủ định với nguồn trên cùng chủ đề)
    const claimIsOptional = OPTIONAL_OR_EXEMPT_RE.test(normSentence);
    const claimIsPermitted = PERMITTED_RE.test(normSentence);

    for (const src of normalizedSources) {
      const sharedTopics = findSharedTopics(normSentence, src.norm);
      if (sharedTopics.length === 0) continue;

      const sourceHasMandatory = src.clauses.some(
        (c) => sharedTopics.some((t) => c.includes(t)) && MANDATORY_RE.test(c),
      );
      const sourceHasProhibited = src.clauses.some(
        (c) => sharedTopics.some((t) => c.includes(t)) && PROHIBITED_RE.test(c),
      );

      if (sourceHasMandatory && claimIsOptional) {
        sentenceIssues.push({
          type: "CONTRADICTION",
          severity: "CRITICAL",
          sentenceIndex: i,
          claimValue: sentence.slice(0, 140),
          expectedFromSource: `Nguồn ${src.doc.id} quy định BẮT BUỘC đối với [${sharedTopics.join(", ")}]`,
          detail: `Mâu thuẫn phủ định (CONTRADICTION): Tài liệu nguồn '${src.doc.id}' quy định bắt buộc về '${sharedTopics[0]}', nhưng câu trả lời AI lại khẳng định không cần / không bắt buộc.`,
        });
        break;
      }

      if (sourceHasProhibited && claimIsPermitted) {
        sentenceIssues.push({
          type: "CONTRADICTION",
          severity: "CRITICAL",
          sentenceIndex: i,
          claimValue: sentence.slice(0, 140),
          expectedFromSource: `Nguồn ${src.doc.id} NGHIÊM CẤM / KHÔNG CHO PHÉP đối với [${sharedTopics.join(", ")}]`,
          detail: `Mâu thuẫn phủ định (CONTRADICTION): Tài liệu nguồn '${src.doc.id}' cấm/khẳng định không bao giờ thực hiện '${sharedTopics[0]}', nhưng AI lại nói được phép/hợp pháp.`,
        });
        break;
      }
    }

    let status: SentenceGroundingAnalysis["status"] = "GROUNDED";
    if (sentenceIssues.length > 0) {
      status = sentenceIssues[0].type;
      allIssues.push(...sentenceIssues);
    } else if (matchedSourceIds.length === 0 && !matchedVerifiedQuantity && sourceDocs.length > 0) {
      status = "UNSUPPORTED";
    } else {
      groundedCount += 1;
    }

    sentenceAnalysis.push({
      index: i,
      sentence,
      status,
      matchedSourceIds,
      extractedNumbers: sentenceQuantities.map((q) => q.raw),
      extractedCitations: sentenceCitations.map((c) => c.raw),
      issues: sentenceIssues,
    });
  }

  // Tính điểm Grounding Score (0-100): nếu có ít nhất 1 lỗi ảo giác thì trần điểm tối đa là 65 (không bao giờ đánh lừa người dùng)
  const baseRatio = sentences.length > 0 ? (groundedCount / sentences.length) * 100 : 100;
  const penalty = allIssues.reduce(
    (acc, issue) => acc + (issue.type === "CONTRADICTION" ? 35 : 30),
    0,
  );
  const rawScore = Math.max(0, Math.round(baseRatio - penalty));
  const groundingScore = clampRiskScore(allIssues.length > 0 ? Math.min(65, rawScore) : rawScore);
  const hallucinationRisk = clampRiskScore(100 - groundingScore);
  const riskLevel = riskLevelFromScore(hallucinationRisk);

  const verdict: GroundingVerifyResponse["verdict"] =
    allIssues.length > 0
      ? "HALLUCINATION_DETECTED"
      : groundingScore >= 75
        ? "GROUNDED"
        : "PARTIALLY_GROUNDED";

  const recommendation =
    allIssues.length > 0
      ? `CHẶN HIỂN THỊ CÂU TRẢ LỜI AI: Phát hiện ${allIssues.length} lỗi ảo giác (${Array.from(new Set(allIssues.map((x) => x.type))).join(", ")}). Yêu cầu sinh lại câu trả lời bám sát tài liệu nguồn.`
      : verdict === "PARTIALLY_GROUNDED"
        ? "Cảnh báo: Một số mệnh đề chưa có trích dẫn hỗ trợ trực tiếp trong tài liệu nguồn."
        : "Câu trả lời AI khớp hoàn toàn với số liệu, trích dẫn pháp lý và ngữ nghĩa tài liệu nguồn.";

  return {
    verdict,
    groundingScore,
    riskLevel,
    totalSentences: sentences.length,
    groundedSentences: groundedCount,
    issues: allIssues,
    sentenceAnalysis,
    recommendation,
  };
}
