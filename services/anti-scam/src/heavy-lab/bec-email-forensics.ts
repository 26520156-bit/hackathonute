import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  levenshteinDistance,
  normalizeForRules,
  riskLevelFromScore,
} from "@hackathon/security-core";
import { EXTENDED_VN_BRANDS, analyzePhishingUrl } from "../engines/phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #6: GIÁM ĐỊNH EMAIL LỪA ĐẢO DOANH NGHIỆP (BEC) & HEADER SPF/DKIM/DMARC
 * Route: POST /api/v1/scam/analyze-email
 * Phát hiện:
 *  - CEO Fraud / Đổi STK đối tác (BEC)
 *  - Reply-To Hijacking & Return-Path mismatch
 *  - Lỗi xác thực SPF=fail / DKIM=fail / DMARC=fail
 *  - Giả mạo tên miền đối tác/ngân hàng (Levenshtein 1-2 ký tự)
 *  - Đính kèm độc hại (.html smuggling, .iso, .lnk, .xlsm, .docm, double-extension .pdf.exe)
 */

export type BecCategory =
  | "NONE"
  | "CEO_FRAUD_BEC"
  | "VENDOR_BANK_CHANGE_BEC"
  | "CREDENTIAL_PHISHING_EMAIL"
  | "MALWARE_ATTACHMENT_DELIVERY";

export type AuthResultStatus = "PASS" | "FAIL" | "SOFTFAIL" | "NONE" | "UNKNOWN";

export interface EmailAttachmentInput {
  fileName: string;
  mimeType?: string;
}

export interface BecEmailAnalyzeRequest {
  from: string;
  replyTo?: string;
  returnPath?: string;
  authenticationResults?: string;
  subject?: string;
  body?: string;
  attachments?: Array<string | EmailAttachmentInput>;
  expectedPartnerDomains?: string[];
}

export interface BecEmailAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  becCategory: BecCategory;
  fromDomain: string | null;
  replyToDomain: string | null;
  replyToHijacked: boolean;
  spoofedTargetDomain: string | null;
  authHeaderStatus: {
    spf: AuthResultStatus;
    dkim: AuthResultStatus;
    dmarc: AuthResultStatus;
  };
  dangerousAttachments: string[];
  redFlags: string[];
  urgentAdvice: string;
}

const FREEMAIL_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "yahoo.com",
  "yahoo.com.vn",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "proton.me",
  "protonmail.com",
  "mail.ru",
  "yandex.com",
  "icloud.com",
]);

const EXECUTIVE_TITLE_RE =
  /(giám đốc|tổng giám đốc|chủ tịch|kế toán trưởng|ban giám đốc|\bceo\b|\bcfo\b|\bdirector\b|phó tổng)/i;

const DOUBLE_EXT_RE =
  /\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip)\.(exe|scr|bat|cmd|ps1|vbs|js|msi|pif|com|lnk|hta)$/i;

const HIGH_RISK_ATTACHMENT_RE = /\.(iso|img|lnk|exe|scr|bat|cmd|ps1|vbs|js|msi|hta|apk|xapk|jar)$/i;
const MACRO_OR_SMUGGLING_EXT_RE = /\.(xlsm|docm|pptm|html|htm|svg|mht|mhtml)$/i;

const BEC_SCRIPT_RULES: readonly {
  category: BecCategory;
  weight: number;
  label: string;
  pattern: RegExp;
}[] = [
  {
    category: "CEO_FRAUD_BEC",
    weight: 52,
    label: "Kịch bản CEO Fraud: giả danh sếp/giám đốc đang họp ép chuyển khoản gấp",
    pattern:
      /(giám đốc đang họp|sếp đang họp|anh đang bận họp|chuyển gấp tiền hợp đồng|thanh toán gấp trước \d{1,2}h|đừng gọi điện.*đang họp|xử lý gấp cho đối tác|wire transfer urgent|urgent payment before)/i,
  },
  {
    category: "VENDOR_BANK_CHANGE_BEC",
    weight: 56,
    label: "Kịch bản đổi số tài khoản đối tác (Vendor Bank-Account Change BEC)",
    pattern:
      /(đổi số tài khoản|số tài khoản mới|thay đổi tài khoản ngân hàng|chuyển sang stk mới|tài khoản thụ hưởng mới|tài khoản cũ đang kiểm toán|updated bank details|new bank account for invoice)/i,
  },
  {
    category: "CREDENTIAL_PHISHING_EMAIL",
    weight: 42,
    label: "Email giả mạo thông báo khóa tài khoản / hết hạn mật khẩu / hóa đơn thuế điện tử",
    pattern:
      /(tài khoản sẽ bị khóa|xác minh tài khoản ngay|cập nhật thông tin hóa đơn điện tử|hoàn thuế thu nhập|mật khẩu email sắp hết hạn|verify your corporate account)/i,
  },
];

function extractEmailDomain(headerValue?: string): string | null {
  if (!headerValue) return null;
  // Tách tuyến tính theo ký tự '@' (O(n), 0 backtracking)
  const bounded = headerValue.length > 512 ? headerValue.slice(0, 512) : headerValue;
  const atIdx = bounded.indexOf("@");
  if (atIdx <= 0) return null;
  const afterAt = bounded.slice(atIdx + 1);
  const match = afterAt.match(/^([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6})/);
  return match ? match[1].toLowerCase() : null;
}

function parseAuthToken(authHeader: string, key: "spf" | "dkim" | "dmarc"): AuthResultStatus {
  const re = new RegExp(`\\b${key}\\s*=\\s*([a-z]+)`, "i");
  const m = authHeader.match(re);
  if (!m) return "UNKNOWN";
  const val = m[1].toLowerCase();
  if (val === "pass") return "PASS";
  if (val === "softfail") return "SOFTFAIL";
  if (val === "none") return "NONE";
  if (val === "fail" || val === "permerror" || val === "temperror" || val === "reject" || val === "quarantine") {
    return "FAIL";
  }
  return "UNKNOWN";
}

function getSld(domain: string): string {
  const parts = domain.toLowerCase().split(".").filter(Boolean);
  if (parts.length >= 3 && ["com", "gov", "org", "edu", "net"].includes(parts[parts.length - 2])) {
    return parts[parts.length - 3] ?? domain;
  }
  return parts.length >= 2 ? parts[parts.length - 2] : domain;
}

export function analyzeBecEmail(req: BecEmailAnalyzeRequest): BecEmailAnalyzeResponse {
  const fromRaw = (req.from ?? "").trim();
  const replyToRaw = (req.replyTo ?? "").trim();
  const returnPathRaw = (req.returnPath ?? "").trim();
  const authHeader = (req.authenticationResults ?? "").trim();
  const subject = normalizeForRules(req.subject ?? "");
  const body = normalizeForRules(req.body ?? "");
  const fullText = `${subject}\n${body}`;

  const fromDomain = extractEmailDomain(fromRaw);
  const replyToDomain = extractEmailDomain(replyToRaw);
  const returnPathDomain = extractEmailDomain(returnPathRaw);

  const redFlags: string[] = [];
  const pushFlag = (f: string) => {
    if (!redFlags.includes(f)) redFlags.push(f);
  };

  let score = 0;
  const catState: { cat: BecCategory; weight: number } = { cat: "NONE", weight: 0 };
  const setCategory = (cat: BecCategory, weight: number) => {
    if (weight > catState.weight) {
      catState.weight = weight;
      catState.cat = cat;
    }
  };

  // 1. Giám định Header SPF / DKIM / DMARC
  const spf = parseAuthToken(authHeader, "spf");
  const dkim = parseAuthToken(authHeader, "dkim");
  const dmarc = parseAuthToken(authHeader, "dmarc");

  if (spf === "FAIL") {
    score += 32;
    pushFlag("Xác thực nguồn gửi thất bại: SPF=fail (IP máy chủ gửi không thuộc danh sách ủy quyền của tên miền).");
  } else if (spf === "SOFTFAIL") {
    score += 16;
    pushFlag("Cảnh báo xác thực nguồn gửi: SPF=softfail.");
  }
  if (dkim === "FAIL") {
    score += 32;
    pushFlag("Chữ ký số email không hợp lệ: DKIM=fail (nội dung hoặc header có dấu hiệu bị giả mạo).");
  }
  if (dmarc === "FAIL") {
    score += 35;
    pushFlag("Vi phạm chính sách tên miền: DMARC=fail (nghi email giả mạo danh tính doanh nghiệp).");
  }

  // 2. Phát hiện Reply-To Hijacking & Return-Path Mismatch
  let replyToHijacked = false;
  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    replyToHijacked = true;
    const isFreemailHijack = !FREEMAIL_DOMAINS.has(fromDomain) && FREEMAIL_DOMAINS.has(replyToDomain);
    score += isFreemailHijack ? 50 : 38;
    pushFlag(
      `Reply-To Hijacking: Email hiển thị gửi từ '@${fromDomain}' nhưng địa chỉ trả lời (Reply-To) lại trỏ sang '@${replyToDomain}'${isFreemailHijack ? " (hộp thư cá nhân miễn phí)" : ""}.`,
    );
    setCategory("CEO_FRAUD_BEC", 50);
  }

  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
    score += 20;
    pushFlag(`Return-Path ('@${returnPathDomain}') không khớp với tên miền From ('@${fromDomain}').`);
  }

  // 3. Giả danh tên hiển thị lãnh đạo qua Freemail
  if (fromDomain && FREEMAIL_DOMAINS.has(fromDomain) && EXECUTIVE_TITLE_RE.test(fromRaw)) {
    score += 38;
    pushFlag(`Giả danh lãnh đạo ('${fromRaw}') nhưng gửi từ hộp thư cá nhân miễn phí '@${fromDomain}'.`);
    setCategory("CEO_FRAUD_BEC", 45);
  }

  // 4. Giả mạo tên miền đối tác / ngân hàng (Levenshtein 1-2 ký tự)
  let spoofedTargetDomain: string | null = null;
  if (fromDomain) {
    const compareDomains = [
      ...(req.expectedPartnerDomains ?? []),
      ...EXTENDED_VN_BRANDS.flatMap((b) => [...b.domains]),
    ];
    const fromSld = getSld(fromDomain);
    for (const target of compareDomains) {
      const targetLower = target.toLowerCase().trim();
      if (!targetLower || fromDomain === targetLower || fromDomain.endsWith(`.${targetLower}`)) continue;
      const targetSld = getSld(targetLower);
      const distDomain = levenshteinDistance(fromDomain, targetLower);
      const distSld = targetSld.length >= 5 ? levenshteinDistance(fromSld, targetSld) : 99;
      if ((distDomain > 0 && distDomain <= 2) || (distSld > 0 && distSld <= 2)) {
        spoofedTargetDomain = targetLower;
        score += 55;
        pushFlag(
          `Giả mạo tên miền đối tác/thương hiệu (Lookalike Domain): '@${fromDomain}' chỉ sai khác ${Math.min(distDomain, distSld)} ký tự so với '@${targetLower}'.`,
        );
        setCategory("VENDOR_BANK_CHANGE_BEC", 55);
        break;
      }
    }
  }

  // 5. Phân tích kịch bản nội dung BEC (CEO Fraud / Đổi STK đối tác)
  for (const rule of BEC_SCRIPT_RULES) {
    if (rule.pattern.test(fullText)) {
      score += rule.weight;
      pushFlag(rule.label);
      setCategory(rule.category, rule.weight);
    }
  }

  // 6. Quét đính kèm độc hại (.pdf.exe, .html smuggling, .iso, .lnk, .xlsm, .docm)
  const dangerousAttachments: string[] = [];
  for (const item of req.attachments ?? []) {
    const fileName = (typeof item === "string" ? item : item?.fileName ?? "").trim();
    if (!fileName) continue;

    if (DOUBLE_EXT_RE.test(fileName)) {
      dangerousAttachments.push(fileName);
      score = Math.max(score + 40, 95);
      pushFlag(`Đính kèm ngụy trang đuôi kép cực kỳ nguy hiểm (Double-Extension): '${fileName}'.`);
      setCategory("MALWARE_ATTACHMENT_DELIVERY", 95);
    } else if (HIGH_RISK_ATTACHMENT_RE.test(fileName)) {
      dangerousAttachments.push(fileName);
      score = Math.max(score + 35, 85);
      pushFlag(`Đính kèm tệp thực thi/ảnh đĩa độc hại (.iso/.lnk/.exe): '${fileName}'.`);
      setCategory("MALWARE_ATTACHMENT_DELIVERY", 85);
    } else if (MACRO_OR_SMUGGLING_EXT_RE.test(fileName)) {
      dangerousAttachments.push(fileName);
      score += 48;
      pushFlag(`Đính kèm nghi vấn HTML-Smuggling hoặc Office Macro độc hại (.html/.xlsm/.docm): '${fileName}'.`);
      setCategory("MALWARE_ATTACHMENT_DELIVERY", 65);
    }
  }

  // 7. Quét mọi URL trong thân email qua phishing-domain-intel
  const bodyUrls = Array.from(new Set(fullText.match(/https?:\/\/[^\s"'<>]+/gi) ?? []));
  for (const u of bodyUrls) {
    const urlIntel = analyzePhishingUrl(u);
    if (urlIntel.riskScore >= 40) {
      score = Math.max(score, urlIntel.riskScore);
      for (const f of urlIntel.flags.slice(0, 2)) pushFlag(`[Email Link] ${f}`);
      setCategory("CREDENTIAL_PHISHING_EMAIL", urlIntel.riskScore);
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const urgentAdvice =
    riskScore >= 60
      ? "CHẶN EMAIL & DỪNG THANH TOÁN NGAY! Tuyệt đối KHÔNG mở tệp đính kèm và KHÔNG chuyển tiền sang STK mới. Gọi xác nhận trực tiếp với sếp/đối tác qua số điện thoại nội bộ đã lưu từ trước."
      : riskScore >= 28
        ? "CẢNH BÁO NGHI VẤN BEC: Kiểm tra kỹ địa chỉ Reply-To và gọi xác minh đa kênh trước khi thực hiện lệnh chuyển khoản doanh nghiệp."
        : "Chưa phát hiện dấu hiệu giả mạo header SPF/DKIM/DMARC hoặc kịch bản lừa đảo BEC.";

  return {
    verdict,
    riskScore,
    riskLevel,
    becCategory: catState.cat,
    fromDomain,
    replyToDomain,
    replyToHijacked,
    spoofedTargetDomain,
    authHeaderStatus: { spf, dkim, dmarc },
    dangerousAttachments,
    redFlags,
    urgentAdvice,
  };
}
