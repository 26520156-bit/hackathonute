import type {
  ActionVerdict,
  PhishingUrlAnalyzeResponse,
  RiskLevel,
  ScamCategory,
  ScamMessageAnalyzeResponse,
} from "../../../contracts/types";
import { normalizeForRules } from "./text-normalize";

/**
 * Bộ máy Nhận diện Lừa đảo Tài chính, Phishing Typosquatting Ngân hàng VN, Biên lai giả & ELA Forensics.
 * Kế thừa trực tiếp từ trustpay-ai/lib/security/tier0-defense-engine.ts & lib/cv-forensics.ts.
 */

interface ScamRule {
  id: string;
  category: ScamCategory;
  label: string;
  weight: number;
  pattern: RegExp;
}

const SCAM_MESSAGE_RULES: readonly ScamRule[] = [
  {
    id: "impersonate-police",
    category: "POLICE_GOV_IMPERSONATION",
    label: "Mạo danh Công an / Viện kiểm sát / Tòa án đe dọa hình sự",
    weight: 50,
    pattern: /(công an|viện kiểm sát|tòa án|cán bộ điều tra|lệnh bắt|bắt tạm giam|đường dây rửa tiền|tài khoản tạm giữ)/gi,
  },
  {
    id: "fake-vneid-apk",
    category: "FAKE_VNEID_MALWARE_APK",
    label: "Dụ cài VNeID giả / file .APK chiếm quyền điều khiển (RAT)",
    weight: 55,
    pattern: /(vneid|tải app|file apk|tệp apk|\.apk|đồng bộ định danh|cấp độ 2|chia sẻ màn hình|ultraview|anydesk|teamviewer)/gi,
  },
  {
    id: "otp-theft",
    category: "BANK_OTP_THEFT",
    label: "Chiếm đoạt mã OTP / Mật khẩu ngân hàng / CVV",
    weight: 45,
    pattern: /(đọc mã otp|cung cấp otp|mã xác thực|mã pin|mật khẩu ngân hàng|mã cvv|hủy phí thường niên|khóa thẻ)/gi,
  },
  {
    id: "task-scam",
    category: "TASK_COMMISSION_SCAM",
    label: "Tuyển cộng tác viên làm nhiệm vụ chốt đơn hưởng hoa hồng",
    weight: 40,
    pattern: /(làm nhiệm vụ|nhận hoa hồng|nạp tiền nhận thưởng|hoàn tiền đơn hàng|cộng tác viên tiktok|cộng tác viên shopee|nâng cấp gói vip)/gi,
  },
  {
    id: "urgency-coercion",
    category: "POLICE_GOV_IMPERSONATION",
    label: "Thao túng tâm lý ép chuyển gấp & giữ bí mật tuyệt đối",
    weight: 30,
    pattern: /(chuyển ngay|chuyển gấp|không được nói với ai|giữ bí mật tuyệt đối|phong tỏa tài khoản|trong vòng \d+ phút)/gi,
  },
];

export const OFFICIAL_VN_DOMAINS: readonly { brand: string; domains: string[]; keywords: string[] }[] = [
  { brand: "Vietcombank", domains: ["vietcombank.com.vn"], keywords: ["vietcombank", "vcbdigibank"] },
  { brand: "VietinBank", domains: ["vietinbank.vn"], keywords: ["vietinbank", "ipay"] },
  { brand: "BIDV", domains: ["bidv.com.vn"], keywords: ["bidv", "smartbanking"] },
  { brand: "Techcombank", domains: ["techcombank.com", "techcombank.com.vn"], keywords: ["techcombank"] },
  { brand: "MBBank", domains: ["mbbank.com.vn"], keywords: ["mbbank"] },
  { brand: "ACB", domains: ["acb.com.vn"], keywords: ["acb"] },
  { brand: "TPBank", domains: ["tpb.vn"], keywords: ["tpbank"] },
  { brand: "VPBank", domains: ["vpbank.com.vn"], keywords: ["vpbank"] },
  { brand: "Agribank", domains: ["agribank.com.vn"], keywords: ["agribank"] },
  { brand: "MoMo", domains: ["momo.vn"], keywords: ["momo"] },
  { brand: "VNeID / Bộ Công An", domains: ["vneid.gov.vn", "dichvucong.gov.vn", "bocongan.gov.vn"], keywords: ["vneid", "dichvucong", "bocongan"] },
  { brand: "Tổng cục Thuế", domains: ["gdt.gov.vn", "thuedientu.gdt.gov.vn"], keywords: ["thuedientu", "tongcucthue"] },
];

const RISKY_TLDS = new Set(["xyz", "top", "click", "icu", "vip", "cc", "tk", "ml", "ga", "cf", "gq", "loan", "work", "buzz", "sbs", "shop"]);
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "s.id", "bom.so"]);
const DANGEROUS_EXT_RE = /\.(apk|xapk|exe|msi|scr|bat|ps1|vbs)(\?.*|#.*)?$/i;

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = temp;
    }
  }
  return dp[n];
}

function toRiskLevel(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

export function inspectPhishingUrl(rawInput: string): PhishingUrlAnalyzeResponse {
  const trimmed = rawInput.trim();
  const urlMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  const candidate = urlMatch
    ? urlMatch[0]
    : /^[a-z0-9.-]+\.[a-z]{2,}(\/[^\s]*)?$/i.test(trimmed)
      ? `https://${trimmed}`
      : null;

  if (!candidate) {
    if (DANGEROUS_EXT_RE.test(trimmed)) {
      return {
        extractedUrl: null,
        domain: null,
        riskScore: 95,
        riskLevel: "CRITICAL",
        verdict: "DANGEROUS_PHISHING",
        impersonatedBrand: /vneid/i.test(trimmed) ? "VNeID / Bộ Công An" : null,
        flags: ["Tệp cài đặt độc hại (.APK/.EXE) ngoài kho ứng dụng chính thức."],
      };
    }
    return {
      extractedUrl: null,
      domain: null,
      riskScore: 0,
      riskLevel: "LOW",
      verdict: "LOW_RISK",
      impersonatedBrand: null,
      flags: [],
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { extractedUrl: null, domain: null, riskScore: 0, riskLevel: "LOW", verdict: "LOW_RISK", impersonatedBrand: null, flags: [] };
  }

  const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
  const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const flags: string[] = [];
  let score = 0;

  for (const entry of OFFICIAL_VN_DOMAINS) {
    if (entry.domains.some((d) => host === d || host.endsWith(`.${d}`))) {
      if (parsed.protocol !== "https:") {
        return {
          extractedUrl: parsed.toString(),
          domain: host,
          riskScore: 35,
          riskLevel: "MEDIUM",
          verdict: "SUSPICIOUS",
          impersonatedBrand: entry.brand,
          flags: ["Tên miền chính thức nhưng kết nối qua HTTP không mã hóa."],
        };
      }
      return {
        extractedUrl: parsed.toString(),
        domain: host,
        riskScore: 0,
        riskLevel: "LOW",
        verdict: "OFFICIAL_SAFE",
        impersonatedBrand: entry.brand,
        flags: [`Tên miền chính thức của ${entry.brand}.`],
      };
    }
  }

  if (DANGEROUS_EXT_RE.test(fullPath) || /(download|tai|install).*apk/i.test(fullPath)) {
    score += 75;
    flags.push("Phát tán tệp .APK / mã thực thi độc hại chiếm quyền điện thoại.");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 55;
    flags.push("Dùng địa chỉ IP thô thay vì tên miền tổ chức.");
  }
  if (host.includes("xn--")) {
    score += 45;
    flags.push("Kỹ thuật giả mạo ký tự quốc tế IDN Punycode (xn--).");
  }
  if (SHORTENERS.has(host)) {
    score += 35;
    flags.push(`Link rút gọn che giấu đích đến (${host}).`);
  }
  const tld = host.split(".").pop() ?? "";
  if (RISKY_TLDS.has(tld)) {
    score += 25;
    flags.push(`Đuôi tên miền rủi ro cao (.${tld}).`);
  }

  let impersonatedBrand: string | null = null;
  const hostBase = host.split(".")[0] ?? host;
  for (const entry of OFFICIAL_VN_DOMAINS) {
    const kwHit = entry.keywords.find((kw) => kw.length >= 4 && (host.includes(kw) || fullPath.includes(kw)));
    if (kwHit) {
      impersonatedBrand = entry.brand;
      score += 60;
      flags.push(`Mạo danh thương hiệu ${entry.brand} (chứa '${kwHit}' trên tên miền lạ '${host}').`);
      break;
    }
    for (const official of entry.domains) {
      const base = official.split(".")[0] ?? official;
      const dist = base.length >= 5 ? levenshteinDistance(hostBase, base) : 99;
      if (dist > 0 && dist <= 2) {
        impersonatedBrand = entry.brand;
        score += 65;
        flags.push(`Typosquatting ${entry.brand}: '${host}' chỉ sai khác ${dist} ký tự so với '${official}'.`);
        break;
      }
    }
    if (impersonatedBrand) break;
  }

  const riskScore = Math.min(100, score);
  const riskLevel = toRiskLevel(riskScore);
  const verdict = riskScore >= 60 ? "DANGEROUS_PHISHING" : riskScore >= 28 ? "SUSPICIOUS" : "LOW_RISK";

  return {
    extractedUrl: parsed.toString(),
    domain: host,
    riskScore,
    riskLevel,
    verdict,
    impersonatedBrand,
    flags,
  };
}

export function analyzeScamMessageBaseline(text: string): ScamMessageAnalyzeResponse {
  const normalized = normalizeForRules(text);
  const redFlags: string[] = [];
  let score = 0;
  let primaryCategory: ScamCategory = "NONE";
  let highestWeight = 0;
  let hitCount = 0;

  for (const rule of SCAM_MESSAGE_RULES) {
    const matches = normalized.match(rule.pattern);
    if (matches && matches.length > 0) {
      hitCount += 1;
      redFlags.push(`${rule.label} ("${matches[0].trim()}")`);
      score += rule.weight;
      if (rule.weight > highestWeight) {
        highestWeight = rule.weight;
        primaryCategory = rule.category;
      }
    }
  }

  if (hitCount >= 2) score += 20;

  const extractedUrls = normalized.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
  for (const u of extractedUrls) {
    const urlRep = inspectPhishingUrl(u);
    if (urlRep.riskScore >= 28) {
      score = Math.max(score, urlRep.riskScore);
      redFlags.push(...urlRep.flags);
      if (primaryCategory === "NONE") primaryCategory = "PHISHING_TYPOSQUATTING";
    }
  }

  const riskScore = Math.min(100, score);
  const riskLevel = toRiskLevel(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const urgentAdvice =
    riskScore >= 60
      ? "DỪNG LẠI NGAY! Tuyệt đối KHÔNG chuyển tiền, KHÔNG bấm link, KHÔNG cài file .APK và KHÔNG đọc mã OTP."
      : riskScore >= 28
        ? "CẢNH BÁO NGHI VẤN: Hãy gọi trực tiếp tổng đài chính thức hoặc hỏi người thân trước khi thao tác."
        : "Chưa phát hiện mẫu lừa đảo phổ biến.";

  return {
    verdict,
    riskScore,
    riskLevel,
    category: primaryCategory,
    redFlags,
    extractedUrls,
    urgentAdvice,
  };
}

const EDITOR_SIGNATURES: readonly { name: string; pattern: RegExp }[] = [
  { name: "Adobe Photoshop", pattern: /photoshop|adobe_xmp|8bim/i },
  { name: "Canva", pattern: /canva/i },
  { name: "Photopea", pattern: /photopea/i },
  { name: "GIMP", pattern: /gimp/i },
  { name: "PicsArt", pattern: /picsart/i },
  { name: "FakeBill Generator", pattern: /fakebill|billbank|taobill|chuyentienfake/i },
];

export function scanReceiptMetadataForensics(params: {
  fileName: string;
  rawBytes: Uint8Array;
  noteText?: string;
}): {
  suspicionScore: number;
  riskLevel: RiskLevel;
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  detectedEditors: string[];
  forensicSignals: string[];
} {
  const maxLen = Math.min(params.rawBytes.length, 65_536);
  let asciiHeader = "";
  for (let i = 0; i < maxLen; i++) {
    const c = params.rawBytes[i];
    asciiHeader += c >= 32 && c <= 126 ? String.fromCharCode(c) : " ";
  }

  let score = 0;
  const detectedEditors: string[] = [];
  const signals: string[] = [];
  const lowerName = params.fileName.toLowerCase();

  for (const sig of EDITOR_SIGNATURES) {
    if (sig.pattern.test(asciiHeader) || sig.pattern.test(lowerName)) {
      detectedEditors.push(sig.name);
      score += 60;
      signals.push(`Phát hiện dấu vết phần mềm chỉnh sửa '${sig.name}' trong metadata EXIF/XMP.`);
    }
  }

  if (/(fake|edit|sua|bill-gia|tao-bill)/i.test(lowerName)) {
    score += 35;
    signals.push(`Tên file '${params.fileName}' mang dấu hiệu công cụ tạo biên lai giả.`);
  }

  if (params.rawBytes.length > 0 && params.rawBytes.length < 12_000) {
    score += 20;
    signals.push("Dung lượng ảnh quá nhỏ (< 12KB) bất thường so với ảnh chụp màn hình ngân hàng thật.");
  }

  if (params.noteText && /(chuyển nhầm|hoàn lại gấp|tiền bị treo|đã chuyển rồi)/i.test(params.noteText)) {
    score += 30;
    signals.push("Đi kèm kịch bản hối thúc ('chuyển nhầm / treo lệnh / hoàn tiền gấp').");
  }

  const suspicionScore = Math.min(100, score);
  const riskLevel = toRiskLevel(suspicionScore);
  const verdict =
    suspicionScore >= 55 ? "HIGH_FORGERY_RISK" : suspicionScore >= 25 ? "SUSPICIOUS_EDITED" : "AUTHENTIC_LIKELY";

  return { suspicionScore, riskLevel, verdict, detectedEditors, forensicSignals: signals };
}
