import { createHmac } from "node:crypto";
import { readFileSync, renameSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { RiskLevel, ScamCategory } from "@hackathon/contracts";
import {
  OFFICIAL_VN_DOMAINS,
  inspectPhishingUrl,
  isUnusableNumber,
  maskAccountNumber,
  maskPhone,
  normalizeForRules,
  riskLevelFromScore,
  sha256HexSync,
  validateVnNumber,
  type VnNumberValidation,
} from "@hackathon/security-core";
import { writeFileAtomic } from "./atomic-file";

/**
 * Kho Tình báo Lừa đảo Cộng đồng ẩn danh (Luật 91/2025/QH15).
 * STK/SĐT chỉ tồn tại trong RAM lúc xử lý request: kho (RAM và file cache) chỉ lưu mã băm SHA-256 + nhãn đã che.
 */

export type IndicatorKind = "BANK_ACCOUNT" | "PHONE" | "URL";
export type IntelVerdict = "KNOWN_MALICIOUS" | "SUSPECTED" | "REPORTED_UNVERIFIED" | "NO_RECORD";

export interface IntelLookupRequest {
  value: string;
  kind?: IndicatorKind;
}

export interface IntelLookupResponse {
  verdict: IntelVerdict;
  kind: IndicatorKind;
  maskedValue: string;
  indicatorHash: string;
  category: ScamCategory;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number; // 0 - 1
  reportCount: number;
  firstSeen: string | null;
  lastSeen: string | null;
  source: "DEMO_SEED" | "COMMUNITY" | null;
  note: string | null;
  heuristicFlags: string[];
  advice: string;
  /** null với đường link. */
  numberValidation: VnNumberValidation | null;
}

export interface IntelReportRequest extends IntelLookupRequest {
  category: ScamCategory;
  reporterId: string;
}

export interface IntelReportResponse {
  accepted: boolean;
  duplicate: boolean;
  indicator: IntelLookupResponse;
}

/** Lỗi do dữ liệu đầu vào; router chuyển thành ApiEnvelope.error. */
export class IntelInputError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details: Record<string, number> = {},
  ) {
    super(message);
  }
}

interface Indicator {
  key: string;
  maskedValue: string;
}

interface IntelRecord {
  kind: IndicatorKind;
  maskedValue: string;
  category: ScamCategory;
  source: "DEMO_SEED" | "COMMUNITY";
  seedConfidence: number;
  seedReports: number;
  reporters: Set<string>;
  firstSeen: string;
  lastSeen: string;
  note: string | null;
}

// Không gian SĐT/STK nhỏ nên SHA-256 trần bị dò ngược được; pepper bí mật chặn việc đó.
const PEPPER = process.env.INTEL_HASH_PEPPER || "demo-only-pepper";
/** Dấu niêm phong có khóa cho file trên đĩa: không biết pepper thì không tính lại được. */
export const keyedSeal = (label: string, text: string) =>
  createHmac("sha256", PEPPER).update(`${label}|${text}`).digest("hex");

const MAX_RECORDS = 50_000;
const MAX_REPORTERS_PER_RECORD = 1_000;
// Báo cáo ẩn danh dễ bị làm giả hàng loạt nên không tự mình đạt mức KNOWN_MALICIOUS (>= 0.8).
const COMMUNITY_CONFIDENCE_CAP = 0.79;

// Nhiều người dùng chung một host: định danh theo host + path, không quy tội cả host.
const SHARED_HOSTS = [
  "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "s.id", "bom.so",
  "facebook.com", "zalo.me", "t.me", "youtube.com", "tiktok.com", "google.com", "github.com", "github.io",
  "weebly.com", "blogspot.com", "wordpress.com", "vercel.app", "netlify.app", "pages.dev", "web.app",
];
const PUBLIC_SUFFIX_RE = /^(?:com|net|org|gov|edu|biz|info|name|pro|health|ac|id|io)\.vn$/;

const underDomain = (host: string, domain: string) => host === domain || host.endsWith(`.${domain}`);
const isOfficialHost = (host: string) =>
  OFFICIAL_VN_DOMAINS.some((brand) => brand.domains.some((d) => underDomain(host, d)));

const hashIndicator = (kind: IndicatorKind, canonical: string) =>
  sha256HexSync(`${PEPPER}|${kind}|${canonical}`);

function phoneDigits(text: string): string | null {
  if (!/^\+?[\d\s().-]+$/.test(text)) return null;
  const digits = text.replace(/\D/g, "").replace(/^(?:00)?84(?=\d{9,10}$)/, "0");
  // Di động (10 số), cố định (11 số), tổng đài 1800/1900.
  if (/^(?:0\d{9,10}|1[89]00\d{4,6})$/.test(digits)) return digits;
  // Số nước ngoài giữ dấu + để không trùng với số tài khoản có cùng dãy số.
  const foreign = digits.replace(/^00/, "");
  return /^(?:\+|00)/.test(text) && !foreign.startsWith("84") && foreign.length >= 8 && foreign.length <= 15 ? `+${foreign}` : null;
}

function parsePhone(text: string): Indicator | null {
  const digits = phoneDigits(text);
  if (digits === null) return null;
  return {
    key: hashIndicator("PHONE", digits),
    maskedValue: digits.length === 10 && digits.startsWith("0") ? maskPhone(digits) : maskAccountNumber(digits),
  };
}

function accountDigits(text: string): string | null {
  if (!/^[\d\s.-]+$/.test(text)) return null;
  const digits = text.replace(/\D/g, "");
  return digits.length >= 6 && digits.length <= 19 ? digits : null;
}

/** Dạng số chuẩn, là dữ liệu cá nhân thô: chỉ dùng trong lúc xử lý, không lưu và không trả về. */
export function canonicalIndicator(value: string, kind: "BANK_ACCOUNT" | "PHONE"): string {
  const text = typeof value === "string" && value.length <= 64 ? normalizeForRules(value).trim() : "";
  const digits = kind === "PHONE" ? phoneDigits(text) : accountDigits(text);
  if (digits === null) {
    throw new IntelInputError("UNRECOGNIZED_INDICATOR", "Số tài khoản (6-19 số) hoặc số điện thoại Việt Nam không hợp lệ.");
  }
  return digits;
}

function parseAccount(text: string): Indicator | null {
  const digits = accountDigits(text);
  if (digits === null) return null;
  return { key: hashIndicator("BANK_ACCOUNT", digits), maskedValue: maskAccountNumber(digits) };
}

function parseHost(text: string): URL | null {
  // new URL("https://12345") ra địa chỉ IP 0.0.48.57, nên dãy số thuần không được coi là liên kết.
  if (/^\+?[\d\s()-]+$/.test(text)) return null;
  const candidate = /^https?:\/\//i.test(text) ? text : `https://${text}`;
  if (/\s/.test(candidate)) return null;
  try {
    const url = new URL(candidate);
    url.hostname = url.hostname.replace(/^www\./, "").replace(/\.$/, "");
    return /\.[a-z0-9-]*[a-z][a-z0-9-]*$/.test(url.hostname) || /^\d+(?:\.\d+){3}$/.test(url.hostname) ? url : null;
  } catch {
    return null;
  }
}

/** Phần tử đầu là chỉ báo chính xác; phần còn lại là tên miền cha để bắt subdomain mới tạo. */
function parseUrl(text: string): Indicator[] {
  const url = parseHost(text);
  if (!url) return [];
  const host = url.hostname;
  if (SHARED_HOSTS.some((d) => underDomain(host, d))) {
    return [{ key: hashIndicator("URL", `${host}${url.pathname}`), maskedValue: `${host}/…` }];
  }
  const labels = host.split(".");
  const isIp = /^\d+(?:\.\d+){3}$/.test(host);
  const hosts = isIp ? [host] : labels.slice(0, -1).map((_, i) => labels.slice(i).join("."));
  return hosts.map((h) => ({ key: hashIndicator("URL", h), maskedValue: h }));
}

interface ResolvedIndicator {
  kind: IndicatorKind;
  candidates: Indicator[];
}

function resolveIndicators(req: IntelLookupRequest): { text: string; resolved: ResolvedIndicator[] } {
  if (typeof req?.value !== "string" || !req.value.trim() || req.value.length > 2048) {
    throw new IntelInputError("INVALID_VALUE", "Trường 'value' phải là chuỗi 1-2048 ký tự.");
  }
  if (req.kind !== undefined && !["BANK_ACCOUNT", "PHONE", "URL"].includes(req.kind)) {
    throw new IntelInputError("INVALID_KIND", "Trường 'kind' phải là BANK_ACCOUNT, PHONE hoặc URL.");
  }
  const text = normalizeForRules(req.value).trim();
  const resolved: ResolvedIndicator[] = [];
  const wants = (kind: IndicatorKind) => req.kind === undefined || req.kind === kind;

  const phone = wants("PHONE") ? parsePhone(text) : null;
  if (phone) resolved.push({ kind: "PHONE", candidates: [phone] });
  const account = wants("BANK_ACCOUNT") ? parseAccount(text) : null;
  if (account) resolved.push({ kind: "BANK_ACCOUNT", candidates: [account] });
  const urls = wants("URL") ? parseUrl(text) : [];
  if (urls.length > 0) resolved.push({ kind: "URL", candidates: urls });

  if (resolved.length === 0) {
    throw new IntelInputError("UNRECOGNIZED_INDICATOR", "Không nhận diện được STK (6-19 số), SĐT Việt Nam hoặc URL hợp lệ.");
  }
  return { text, resolved };
}

const records = new Map<string, IntelRecord>();

function confidenceOf(record: IntelRecord): number {
  const n = record.reporters.size;
  return Math.max(record.seedConfidence, Math.min(COMMUNITY_CONFIDENCE_CAP, n / (n + 2)));
}

const ADVICE: Record<IntelVerdict, string> = {
  KNOWN_MALICIOUS: "DỪNG LẠI: chỉ báo có trong kho tình báo lừa đảo. Không chuyển tiền, không bấm link, không gọi lại.",
  SUSPECTED: "NGHI VẤN CAO: nhiều người báo cáo độc lập. Hãy xác minh qua tổng đài chính thức trước khi thao tác.",
  REPORTED_UNVERIFIED: "Có báo cáo nhưng chưa đủ xác minh. Chưa thể kết luận lừa đảo, hãy thận trọng.",
  NO_RECORD: "Chưa có báo cáo nào. Điều này KHÔNG có nghĩa là an toàn.",
};

/** Dãy số sai độ dài không thể có trong kho, nhưng người dùng cần biết vì sao sai thay vì nhận một mã lỗi. */
function explainBadNumber(req: IntelLookupRequest): IntelLookupResponse | null {
  if (typeof req?.value !== "string" || req.kind === "URL") return null;
  const validation = validateVnNumber(req.value, req.kind ?? "AUTO");
  if (!validation) return null;
  const digits = req.value.replace(/\D/g, "");
  const kind = req.kind ?? (validation.detectedType === "BANK_ACCOUNT" ? "BANK_ACCOUNT" : "PHONE");
  return {
    verdict: "NO_RECORD", kind, maskedValue: digits.length < 6 ? digits : maskAccountNumber(digits.slice(0, 19)), indicatorHash: hashIndicator(kind, digits),
    category: "NONE", riskScore: 0, riskLevel: "LOW", confidence: 0, reportCount: 0, firstSeen: null, lastSeen: null, source: null, note: null, heuristicFlags: [],
    advice: validation.explanation, numberValidation: validation,
  };
}

/** Như lookupIndicator, nhưng dãy số sai dạng được giải thích thay vì ném lỗi. Dùng cho màn hình tra cứu. */
export function lookupOrExplain(req: IntelLookupRequest): IntelLookupResponse {
  try {
    return lookupIndicator(req);
  } catch (err) {
    const explained = err instanceof IntelInputError && err.code === "UNRECOGNIZED_INDICATOR" ? explainBadNumber(req) : null;
    if (explained) return explained;
    throw err;
  }
}

export function lookupIndicator(req: IntelLookupRequest): IntelLookupResponse {
  const { text, resolved } = resolveIndicators(req);

  let best: { kind: IndicatorKind; indicator: Indicator; record: IntelRecord } | null = null;
  for (const { kind, candidates } of resolved) {
    for (const indicator of candidates) {
      const record = records.get(indicator.key);
      if (record && (!best || confidenceOf(record) > confidenceOf(best.record))) best = { kind, indicator, record };
    }
  }

  const kind = best?.kind ?? resolved[0].kind;
  const indicator = best?.indicator ?? resolved[0].candidates[0];
  const record = best?.record;
  const confidence = record ? Number(confidenceOf(record).toFixed(2)) : 0;
  const heuristic = kind === "URL" ? inspectPhishingUrl(text) : null;
  const verdict: IntelVerdict = !record
    ? "NO_RECORD"
    : confidence >= 0.8
      ? "KNOWN_MALICIOUS"
      : confidence >= 0.6
        ? "SUSPECTED"
        : "REPORTED_UNVERIFIED";
  const riskScore = Math.max(Math.round(confidence * 100), heuristic?.riskScore ?? 0);
  const heuristicRisky = verdict === "NO_RECORD" && (heuristic?.riskScore ?? 0) >= 35;
  const numberValidation = kind === "URL" ? null : validateVnNumber(text, req.kind === "PHONE" || req.kind === "BANK_ACCOUNT" ? req.kind : "AUTO");
  const badNumber = verdict === "NO_RECORD" && numberValidation !== null && isUnusableNumber(numberValidation);

  return {
    verdict,
    kind,
    maskedValue: indicator.maskedValue,
    indicatorHash: indicator.key,
    category: record?.category ?? (heuristicRisky ? "PHISHING_TYPOSQUATTING" : "NONE"),
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    confidence,
    reportCount: record ? record.seedReports + record.reporters.size : 0,
    firstSeen: record?.firstSeen ?? null,
    lastSeen: record?.lastSeen ?? null,
    source: record?.source ?? null,
    note: record?.note ?? null,
    heuristicFlags: heuristic?.flags ?? [],
    advice: heuristicRisky
      ? "Chưa có báo cáo, nhưng cấu trúc link có dấu hiệu lừa đảo. Không bấm link, không nhập thông tin."
      : badNumber
        ? numberValidation.explanation
        : ADVICE[verdict],
    numberValidation,
  };
}

const REPORTABLE_CATEGORIES: readonly ScamCategory[] = [
  "POLICE_GOV_IMPERSONATION", "FAKE_VNEID_MALWARE_APK", "BANK_OTP_THEFT", "TASK_COMMISSION_SCAM",
  "FAKE_RECEIPT_FORGERY", "PHISHING_TYPOSQUATTING", "ROMANCE_INVESTMENT_SCAM", "MULE_SMURFING",
];

// shortcut: reporterId do client tự khai nên chỉ chặn trùng vô ý, gắn với danh tính đã xác thực khi có đăng nhập.
export function reportIndicator(req: IntelReportRequest, now: Date = new Date()): IntelReportResponse {
  const { resolved } = resolveIndicators(req);
  if (!REPORTABLE_CATEGORIES.includes(req.category)) {
    throw new IntelInputError("INVALID_CATEGORY", `Trường 'category' phải thuộc: ${REPORTABLE_CATEGORIES.join(", ")}.`);
  }
  if (typeof req.reporterId !== "string" || !req.reporterId.trim() || req.reporterId.length > 256) {
    throw new IntelInputError("INVALID_REPORTER", "Cần 'reporterId' (1-256 ký tự) để chống báo cáo trùng; hệ thống chỉ lưu mã băm.");
  }
  // Số 10 chữ số có thể là SĐT hoặc STK: đoán sai sẽ gắn báo cáo cho nhầm đối tượng.
  if (resolved.length > 1) {
    throw new IntelInputError("AMBIGUOUS_KIND", "Giá trị có thể là SĐT hoặc STK, hãy gửi kèm 'kind'.");
  }

  const { kind, candidates } = resolved[0];
  const indicator = candidates[0];
  if (kind === "URL") {
    const host = indicator.maskedValue;
    if (isOfficialHost(host)) {
      throw new IntelInputError("OFFICIAL_DOMAIN", "Không nhận báo cáo tên miền chính thức của ngân hàng / cơ quan nhà nước.");
    }
    if (PUBLIC_SUFFIX_RE.test(host)) {
      throw new IntelInputError("INVALID_VALUE", "Cần tên miền cụ thể, không phải đuôi tên miền.");
    }
  }

  const reporterHash = sha256HexSync(`${PEPPER}|REPORTER|${req.reporterId.trim()}`);
  const timestamp = now.toISOString();
  let record = records.get(indicator.key);
  const duplicate = record?.reporters.has(reporterHash) ?? false;
  if (!duplicate) {
    if (!record) {
      if (records.size >= MAX_RECORDS) {
        throw new IntelInputError("REGISTRY_FULL", "Kho tình báo đã đầy, vui lòng thử lại sau.");
      }
      record = {
        kind,
        maskedValue: indicator.maskedValue,
        category: req.category,
        source: "COMMUNITY",
        seedConfidence: 0,
        seedReports: 0,
        reporters: new Set(),
        firstSeen: timestamp,
        lastSeen: timestamp,
        note: null,
      };
      records.set(indicator.key, record);
    }
    if (record.reporters.size < MAX_REPORTERS_PER_RECORD) record.reporters.add(reporterHash);
    record.lastSeen = timestamp;
    scheduleSave();
  }

  return { accepted: !duplicate, duplicate, indicator: lookupIndicator({ value: req.value, kind }) };
}

type SeedRow = readonly [
  kind: IndicatorKind,
  value: string,
  category: ScamCategory,
  reports: number,
  confidence: number,
  firstSeen: string,
  lastSeen: string,
  note: string,
];

/**
 * DỮ LIỆU MẪU MÔ PHỎNG theo thủ đoạn thực tế, KHÔNG phải STK/SĐT/tên miền của người thật:
 * SĐT dùng đầu 06x chưa cấp cho di động, tên miền dùng đuôi .example (RFC 2606), STK là dãy tự đặt.
 * Ngoại lệ: 3 số cuối danh sách là số mẫu có sẵn trên web-dashboard (M4), không được cấp riêng cho demo,
 * nên có thể trùng số thật; chỉ dùng để demo và phải bỏ khi chạy thật.
 * Muốn nạp dữ liệu thật: lấy từ nguồn đã xác minh, không thêm số thật vào mã nguồn.
 */
export const SEED_INDICATORS: readonly SeedRow[] = [
  ["BANK_ACCOUNT", "990000000101", "MULE_SMURFING", 47, 0.97, "2026-08-03", "2026-12-08", "TK mule nhận tiền chia nhỏ rồi chuyển tiếp trong vài phút"],
  ["BANK_ACCOUNT", "990000000202", "MULE_SMURFING", 38, 0.95, "2026-08-19", "2026-12-05", "TK mule tầng 2 gom tiền từ nhiều tài khoản"],
  ["BANK_ACCOUNT", "990000000303", "POLICE_GOV_IMPERSONATION", 62, 0.98, "2026-07-11", "2026-12-10", "'Tài khoản tạm giữ' do kẻ giả danh Công an cung cấp"],
  ["BANK_ACCOUNT", "990000000404", "POLICE_GOV_IMPERSONATION", 29, 0.93, "2026-09-02", "2026-11-28", "'Tài khoản phục vụ điều tra' giả danh Viện kiểm sát"],
  ["BANK_ACCOUNT", "990000000505", "TASK_COMMISSION_SCAM", 54, 0.96, "2026-06-25", "2026-12-09", "Nạp tiền làm nhiệm vụ chốt đơn hưởng hoa hồng"],
  ["BANK_ACCOUNT", "990000000606", "TASK_COMMISSION_SCAM", 33, 0.92, "2026-09-14", "2026-12-01", "Nâng cấp gói VIP cộng tác viên sàn thương mại điện tử"],
  ["BANK_ACCOUNT", "990000000707", "ROMANCE_INVESTMENT_SCAM", 41, 0.94, "2026-05-30", "2026-11-30", "Nạp tiền sàn đầu tư tiền ảo giả mạo"],
  ["BANK_ACCOUNT", "990000000808", "ROMANCE_INVESTMENT_SCAM", 18, 0.88, "2026-10-06", "2026-12-04", "Phí hải quan nhận quà từ 'người yêu nước ngoài'"],
  ["BANK_ACCOUNT", "990000000909", "BANK_OTP_THEFT", 26, 0.91, "2026-09-21", "2026-12-07", "TK nhận tiền sau khi chiếm đoạt OTP"],
  ["BANK_ACCOUNT", "990000001010", "FAKE_RECEIPT_FORGERY", 15, 0.85, "2026-10-17", "2026-12-02", "Gửi biên lai giả, đòi 'hoàn tiền chuyển nhầm'"],
  ["BANK_ACCOUNT", "990000001111", "MULE_SMURFING", 22, 0.9, "2026-10-01", "2026-12-06", "TK thuê/mượn, nhận nhiều lệnh sát 10 triệu"],
  ["BANK_ACCOUNT", "990000001212", "FAKE_VNEID_MALWARE_APK", 31, 0.93, "2026-08-27", "2026-12-03", "TK nhận tiền bị rút qua app VNeID giả"],
  ["BANK_ACCOUNT", "990000001313", "TASK_COMMISSION_SCAM", 9, 0.72, "2026-11-12", "2026-12-08", "Đặt cọc giữ chỗ việc nhẹ lương cao"],
  ["BANK_ACCOUNT", "990000001414", "MULE_SMURFING", 7, 0.68, "2026-11-20", "2026-12-09", "TK mới mở, dòng tiền vào ra bất thường"],

  ["PHONE", "0600000101", "POLICE_GOV_IMPERSONATION", 88, 0.98, "2026-06-08", "2026-12-11", "Giả danh Công an phường yêu cầu cập nhật định danh"],
  ["PHONE", "0600000202", "POLICE_GOV_IMPERSONATION", 73, 0.97, "2026-07-02", "2026-12-10", "Giả danh cán bộ điều tra, dọa có lệnh bắt"],
  ["PHONE", "0600000303", "POLICE_GOV_IMPERSONATION", 35, 0.94, "2026-08-15", "2026-12-06", "Giả danh cán bộ thuế yêu cầu cài app"],
  ["PHONE", "0600000404", "TASK_COMMISSION_SCAM", 44, 0.95, "2026-07-23", "2026-12-09", "Mời làm cộng tác viên chốt đơn"],
  ["PHONE", "0600000505", "PHISHING_TYPOSQUATTING", 67, 0.97, "2026-08-01", "2026-12-11", "Giả shipper báo đơn hàng, gửi link thanh toán"],
  ["PHONE", "0600000606", "PHISHING_TYPOSQUATTING", 52, 0.96, "2026-09-09", "2026-12-10", "Giả shipper đòi hủy 'gói hội viên' qua link lạ"],
  ["PHONE", "0600000707", "BANK_OTP_THEFT", 39, 0.95, "2026-08-22", "2026-12-07", "Giả nhân viên ngân hàng hỏi mã OTP"],
  ["PHONE", "0600000808", "BANK_OTP_THEFT", 24, 0.91, "2026-09-27", "2026-12-05", "Mời nâng hạn mức thẻ, lấy số CVV"],
  ["PHONE", "0600000909", "FAKE_VNEID_MALWARE_APK", 58, 0.97, "2026-07-16", "2026-12-11", "Hướng dẫn cài tệp APK VNeID mức 2"],
  ["PHONE", "0600001010", "POLICE_GOV_IMPERSONATION", 20, 0.89, "2026-10-11", "2026-12-04", "Giả nhân viên điện lực dọa cắt điện"],
  ["PHONE", "0600001111", "POLICE_GOV_IMPERSONATION", 17, 0.87, "2026-10-25", "2026-12-08", "Giả nhà mạng dọa khóa SIM trong 2 giờ"],
  ["PHONE", "0600001212", "ROMANCE_INVESTMENT_SCAM", 13, 0.83, "2026-10-30", "2026-12-01", "Mời vào nhóm đầu tư chứng khoán lãi cao"],
  ["PHONE", "0600001313", "FAKE_RECEIPT_FORGERY", 8, 0.7, "2026-11-18", "2026-12-07", "Giả người mua gửi biên lai chuyển khoản giả"],

  ["URL", "vneid-capnhat.example", "FAKE_VNEID_MALWARE_APK", 91, 0.99, "2026-06-18", "2026-12-11", "Trang VNeID giả phát tán tệp APK"],
  ["URL", "dinhdanh-vneid-muc2.example", "FAKE_VNEID_MALWARE_APK", 64, 0.97, "2026-07-29", "2026-12-09", "Trang đồng bộ định danh mức 2 giả"],
  ["URL", "dichvucong-hotro.example", "POLICE_GOV_IMPERSONATION", 49, 0.96, "2026-08-08", "2026-12-08", "Cổng Dịch vụ công giả"],
  ["URL", "bocongan-tracuu.example", "POLICE_GOV_IMPERSONATION", 43, 0.95, "2026-08-12", "2026-12-10", "Trang tra cứu 'lệnh bắt' giả"],
  ["URL", "phatnguoi-csgt.example", "POLICE_GOV_IMPERSONATION", 36, 0.94, "2026-09-05", "2026-12-06", "Trang nộp phạt nguội giả"],
  ["URL", "hoanthue-canhan.example", "POLICE_GOV_IMPERSONATION", 27, 0.92, "2026-09-18", "2026-12-03", "Trang hoàn thuế thu nhập cá nhân giả"],
  ["URL", "vietcombank-xacthuc.example", "PHISHING_TYPOSQUATTING", 76, 0.98, "2026-07-05", "2026-12-11", "Trang đăng nhập Vietcombank giả"],
  ["URL", "techcombank-uudai.example", "PHISHING_TYPOSQUATTING", 45, 0.95, "2026-08-24", "2026-12-07", "Trang ưu đãi Techcombank giả"],
  ["URL", "bidv-khoataikhoan.example", "PHISHING_TYPOSQUATTING", 40, 0.95, "2026-08-30", "2026-12-08", "Cảnh báo khóa tài khoản BIDV giả"],
  ["URL", "mbbank-sinhtrachoc.example", "PHISHING_TYPOSQUATTING", 37, 0.94, "2026-09-11", "2026-12-10", "Trang thu thập sinh trắc học MBBank giả"],
  ["URL", "agribank-trian.example", "PHISHING_TYPOSQUATTING", 25, 0.91, "2026-09-24", "2026-12-02", "Trang tri ân khách hàng Agribank giả"],
  ["URL", "momo-nhanqua.example", "PHISHING_TYPOSQUATTING", 30, 0.92, "2026-09-16", "2026-12-05", "Trang nhận quà ví điện tử giả"],
  ["URL", "giaohang-thanhtoan.example", "PHISHING_TYPOSQUATTING", 53, 0.96, "2026-08-05", "2026-12-11", "Trang thanh toán phí ship giả"],
  ["URL", "ctv-chotdon-hoahong.example", "TASK_COMMISSION_SCAM", 34, 0.93, "2026-09-07", "2026-12-09", "Trang nạp tiền làm nhiệm vụ"],
  ["URL", "sandautu-laicao.example", "ROMANCE_INVESTMENT_SCAM", 12, 0.82, "2026-10-28", "2026-12-04", "Sàn đầu tư giả, chặn rút tiền"],

  ["BANK_ACCOUNT", "19038889990011", "POLICE_GOV_IMPERSONATION", 47, 0.94, "2026-09-01", "2026-12-11", "Mẫu dashboard: 'tài khoản tạm giữ' giả danh Công an"],
  ["BANK_ACCOUNT", "1029384756", "TASK_COMMISSION_SCAM", 29, 0.92, "2026-09-20", "2026-12-12", "Mẫu dashboard: nạp tiền làm nhiệm vụ chốt đơn"],
  ["PHONE", "0987654321", "POLICE_GOV_IMPERSONATION", 63, 0.96, "2026-08-10", "2026-12-12", "Mẫu dashboard: giả cán bộ điều tra gọi đe dọa"],
];

for (const [kind, value, category, reports, confidence, firstSeen, lastSeen, note] of SEED_INDICATORS) {
  const { resolved } = resolveIndicators({ value, kind });
  const { key, maskedValue } = resolved[0].candidates[0];
  records.set(key, {
    kind,
    maskedValue,
    category,
    source: "DEMO_SEED",
    seedConfidence: confidence,
    seedReports: reports,
    reporters: new Set(),
    firstSeen: `${firstSeen}T00:00:00.000Z`,
    lastSeen: `${lastSeen}T00:00:00.000Z`,
    note,
  });
}

const DEFAULT_CACHE_FILE = fileURLToPath(new URL("../../.local-threat-cache.json", import.meta.url));
const SAVE_DELAY_MS = 250;

let cacheFile: string | null = null;
let saveTimer: NodeJS.Timeout | null = null;
let saveWarned = false;

/**
 * Nạp báo cáo cộng đồng đã lưu và bật tự động lưu. Chỉ server gọi hàm này,
 * để import module (self-test, script) không đọc/ghi dữ liệu demo. Gọi lại là vô hại.
 */
export function enableRegistryPersistence(file: string = DEFAULT_CACHE_FILE): void {
  if (cacheFile !== null) return;
  cacheFile = file;
  process.once("exit", flushRegistry);

  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") console.warn(`[intel-hub] không đọc được cache tình báo (${code}), chạy với dữ liệu mẫu.`);
    return;
  }
  try {
    const saved: unknown = JSON.parse(text).records;
    if (!Array.isArray(saved)) throw new Error("missing records");
    saved.forEach(restoreRecord);
  } catch {
    console.warn("[intel-hub] cache tình báo bị hỏng, đổi tên thành *.corrupt và bắt đầu lại.");
    try {
      renameSync(file, `${file}.corrupt`);
    } catch {
      // Không đổi tên được thì lần lưu sau sẽ ghi đè file hỏng.
    }
  }
}

function restoreRecord(raw: any): void {
  const isHash = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
  const isDate = (v: unknown): v is string => typeof v === "string" && !Number.isNaN(Date.parse(v));
  if (
    !isHash(raw?.key) ||
    !["BANK_ACCOUNT", "PHONE", "URL"].includes(raw.kind) ||
    typeof raw.maskedValue !== "string" ||
    !REPORTABLE_CATEGORIES.includes(raw.category) ||
    !Array.isArray(raw.reporters) ||
    !isDate(raw.firstSeen) ||
    !isDate(raw.lastSeen)
  ) {
    return;
  }
  const reporters: string[] = raw.reporters.filter(isHash).slice(0, MAX_REPORTERS_PER_RECORD);
  if (reporters.length === 0) return;

  const existing = records.get(raw.key);
  if (existing) {
    for (const reporter of reporters) existing.reporters.add(reporter);
    if (Date.parse(raw.lastSeen) > Date.parse(existing.lastSeen)) existing.lastSeen = raw.lastSeen;
  } else if (records.size < MAX_RECORDS) {
    records.set(raw.key, {
      kind: raw.kind,
      maskedValue: raw.maskedValue,
      category: raw.category,
      source: "COMMUNITY",
      seedConfidence: 0,
      seedReports: 0,
      reporters: new Set(reporters),
      firstSeen: raw.firstSeen,
      lastSeen: raw.lastSeen,
      note: null,
    });
  }
}

function scheduleSave(): void {
  if (cacheFile !== null && saveTimer === null) saveTimer = setTimeout(flushRegistry, SAVE_DELAY_MS);
}

/** Ghi ngay các báo cáo đang chờ. Lỗi ghi chỉ cảnh báo: báo cáo vẫn còn trong RAM. */
// shortcut: mỗi lần lưu ghi lại cả file và chỉ dành cho một tiến trình, chuyển sang DB khi có hàng nghìn báo cáo hoặc nhiều instance.
export function flushRegistry(): void {
  if (cacheFile === null || saveTimer === null) return;
  clearTimeout(saveTimer);
  saveTimer = null;

  const reported = [...records]
    .filter(([, r]) => r.reporters.size > 0)
    .map(([key, { kind, maskedValue, category, reporters, firstSeen, lastSeen }]) => ({
      key, kind, maskedValue, category, reporters: [...reporters], firstSeen, lastSeen,
    }));
  try {
    writeFileAtomic(cacheFile, JSON.stringify({ version: 1, records: reported }));
    saveWarned = false;
  } catch (err) {
    if (!saveWarned) {
      console.warn(`[intel-hub] không lưu được cache tình báo (${(err as NodeJS.ErrnoException).code}), báo cáo chỉ còn trong RAM.`);
      saveWarned = true;
    }
  }
}

/** Ảnh chụp nội dung kho để kiểm chứng không có PII thô. */
export function dumpRegistry(): string {
  return JSON.stringify([...records].map(([key, r]) => ({ key, ...r, reporters: [...r.reporters] })));
}
