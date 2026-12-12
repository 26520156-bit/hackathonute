import type { RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  maskAccountNumber,
  maskCccd,
  maskEmail,
  maskPhone,
  riskLevelFromScore,
} from "@hackathon/security-core";

/**
 * BỘ QUÉT CHỐNG RÒ RỈ DỮ LIỆU TÀI LIỆU DOANH NGHIỆP — ENTERPRISE DLP & LUẬT 91/2025/QH15
 * Route: POST /api/v1/defense/scan-document
 * Bắt 16 lớp dữ liệu nhạy cảm:
 *  - Dữ liệu cá nhân cơ bản (Luật 91/2025): CCCD 12 số, SĐT VN, Hộ chiếu VN, Mã số thuế, Email
 *  - Dữ liệu cá nhân nhạy cảm (Luật 91/2025): Thẻ tín dụng (kiểm tra Luhn checksum), STK Ngân hàng, Mã BHYT
 *  - Bí mật hạ tầng: RSA/SSH Private Key, JWT Token, AWS Key, GCP Key, OpenAI Key, GitHub Token,
 *    Stripe Secret Key, DB Connection URI (postgres://, mongodb+srv://, redis://, mysql://)
 */

export type Nd13Category =
  | "ND13_BASIC_PII"
  | "ND13_SENSITIVE_PII"
  | "INFRASTRUCTURE_SECRET";

export type DlpEntityType =
  | "PRIVATE_KEY_PEM"
  | "DB_CONNECTION_URI"
  | "JWT_TOKEN"
  | "AWS_ACCESS_KEY"
  | "GCP_API_KEY"
  | "OPENAI_API_KEY"
  | "GITHUB_TOKEN"
  | "STRIPE_SECRET_KEY"
  | "CREDIT_CARD_LUHN"
  | "VN_CCCD"
  | "VN_PHONE"
  | "VN_PASSPORT"
  | "VN_TAX_ID"
  | "VN_BHYT"
  | "BANK_ACCOUNT"
  | "EMAIL"
  | "INTERNAL_IP"
  | "VN_LICENSE_PLATE"
  | "VN_ADDRESS"
  | "DATE_OF_BIRTH"
  | "GPS_COORDINATE";

export interface DlpDocumentScanRequest {
  content: string;
  fileName?: string;
  mimeType?: string;
  department?: string;
}

export interface DlpFinding {
  type: DlpEntityType;
  nd13Category: Nd13Category;
  severity: RiskLevel;
  count: number;
  maskedSamples: string[];
  legalReference: string;
}

export interface DlpDocumentScanResponse {
  verdict: "ALLOW" | "SANITIZE" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  fileName?: string;
  totalFindings: number;
  nd13ClassificationSummary: {
    basicPersonalDataCount: number;
    sensitivePersonalDataCount: number;
    infrastructureSecretsCount: number;
    nd13ComplianceStatus: "COMPLIANT_CLEAN" | "REQUIRES_REDACTION" | "CRITICAL_VIOLATION";
  };
  findings: DlpFinding[];
  sanitizedDocument: string;
}

/**
 * Thuật toán Luhn Checksum chuẩn ISO/IEC 7812 kiểm tra số thẻ tín dụng chống báo giả.
 */
export function isValidLuhn(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  // Loại bỏ chuỗi toàn 0 hoặc lặp 1 chữ số
  if (/^(\d)\1+$/.test(digitsOnly)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let digit = digitsOnly.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Kiểm tra đầu số BIN/IIN thẻ thanh toán hợp lệ kết hợp Luhn Checksum (ISO/IEC 7812),
 * tránh nhận nhầm STK ngân hàng 13-16 số (VD: 0071001234567) thành thẻ tín dụng.
 */
export function isLikelyPaymentCard(digitsOnly: string): boolean {
  if (!isValidLuhn(digitsOnly)) return false;
  const len = digitsOnly.length;
  // Visa (4: 13/16/19), Mastercard (51-55, 2221-2720: 16), Amex (34/37: 15),
  // JCB (3528-3589: 16-19), UnionPay (62: 16-19), Discover (6011/65: 16), NAPAS VN (9704: 16/19)
  if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digitsOnly)) return true;
  if (len === 16 && /^(?:5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)/.test(digitsOnly)) return true;
  if (len === 15 && /^3[47]/.test(digitsOnly)) return true;
  if (len >= 16 && len <= 19 && /^35(?:2[89]|[3-8]\d)/.test(digitsOnly)) return true;
  if (len >= 16 && len <= 19 && /^62/.test(digitsOnly)) return true;
  if (len === 16 && /^(?:6011|65)/.test(digitsOnly)) return true;
  if ((len === 16 || len === 19) && /^9704/.test(digitsOnly)) return true;
  return false;
}

const AMOUNT_UNIT_AFTER = /^\s*(?:đ|₫|vnđ|vnd|dong|đồng|k\b|nghìn|ngàn|triệu|tr\b|usd|\$)/i;
const PHONE_CONTEXT_BEFORE = /(?:sđt|sdt|điện\s*thoại|dien\s*thoai|phone|mobile|tel|hotline)\s*[:=#-]?\s*$/i;

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const DB_URI_RE =
  /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|mysql|mariadb|mssql):\/\/[^\s"'<>`,;]+/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const GCP_KEY_RE = /\bAIza[0-9A-Za-z_-]{35}\b/g;
const OPENAI_KEY_RE = /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g;
const GITHUB_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const STRIPE_KEY_RE = /\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CREDIT_CARD_CANDIDATE_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const VN_PHONE_PLUS84_RE = /(?<!\d)\+84(?:3|5|7|8|9)\d{8}\b/g;
const VN_TAX_HYPHEN_RE = /\b\d{10}-\d{3}\b/g;
const VN_TAX_CONTEXT_RE = /(\b(?:mst|mã số thuế|ma so thue|tax[_\s-]?id)\s*[:=#]?\s*)(\d{10})\b/gi;
const VN_PASSPORT_CONTEXT_RE = /(\b(?:hộ chiếu|ho chieu|passport)\s*[:=#]?\s*)([A-Z]{1,2}\d{7,8})\b/gi;
const VN_PASSPORT_STANDALONE_RE = /(?<![A-Za-z0-9])[BCEKNP]\d{7}(?![A-Za-z0-9])/g;
const VN_BHYT_RE = /\b(?:DN|HX|CH|NN|TK|HC|XK|CA|QN|CY|GD|HS|SV|TE|HT|CN|CC|CK|CB|KC|HN|DT|DK|XD|BT|TS)\d{13}\b/g;
const VN_BHXH_CONTEXT_RE = /(\b(?:bhxh|bảo hiểm xã hội|bao hiem xa hoi|sổ bhxh|so bhxh|mã bhxh|ma bhxh)\s*[:=#]?\s*)(\d{10})\b/gi;
const BANK_ACCOUNT_CONTEXT_RE =
  /(\b(?:stk|số tài khoản|so tai khoan|tài khoản(?:\s+ngân hàng)?|tai khoan(?:\s+ngan hang)?|account[_\s-]?(?:no|number)?|bank[_\s-]?acc(?:t|ount)?)\s*[:=#]?\s*(?:[A-Za-zÀ-ỹ]{2,20}\s+)?)(\d{8,19})\b/gi;
const INTERNAL_IP_RE = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g;
const VN_LICENSE_PLATE_RE = /\b(?:1[1-9]|[2-9]\d)[A-ZĐ]{1,2}\d?[-.\s]?\d{3}\.\d{2}\b|\b(?:1[1-9]|[2-9]\d)[A-ZĐ]{1,2}-\d{4,5}\b/g;
const DOB_CONTEXT_RE = /(\b(?:ngày sinh|ngay sinh|sinh ngày|sinh ngay|dob|date of birth)\s*[:=#]?\s*)(\d{1,2}[\/-]\d{1,2}[\/-](?:19|20)\d{2})\b/gi;
const GPS_CONTEXT_RE = /(\b(?:gps|tọa độ|toa do|vị trí|vi tri|coord(?:inate)?s?)\s*[:=#]?\s*)(-?\d{1,2}\.\d{3,7}\s*,\s*-?\d{1,3}\.\d{3,7})/gi;
const VN_ADDRESS_RE =
  /\b(?:số\s*(?:nhà\s*)?|so\s*(?:nha\s*)?)?\d{1,4}[A-Za-z]?(?:\/\d{1,4}[A-Za-z]?)*\s*,?\s*(?:đường|duong|phố|pho|ngõ|ngo|hẻm|hem|ngách|ngach|kiệt|kiet|thôn|thon|ấp|ap|tổ|to)\s+[^\n,;]{2,45}?(?:,\s*[^\n,;]{2,35}){0,2}\s*,?\s*(?:phường|phuong|xã|xa|quận|quan|huyện|huyen|thị trấn|thi tran|thành phố|thanh pho|tp\.?|tỉnh|tinh)\s+[^\n,;]{2,35}/gi;

export function scanEnterpriseDocumentDlp(
  request: DlpDocumentScanRequest,
): DlpDocumentScanResponse {
  const raw = typeof request.content === "string" ? request.content : "";
  if (!raw) {
    return {
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      fileName: request.fileName,
      totalFindings: 0,
      nd13ClassificationSummary: {
        basicPersonalDataCount: 0,
        sensitivePersonalDataCount: 0,
        infrastructureSecretsCount: 0,
        nd13ComplianceStatus: "COMPLIANT_CLEAN",
      },
      findings: [],
      sanitizedDocument: "",
    };
  }

  const findingsMap = new Map<DlpEntityType, DlpFinding>();
  let score = 0;

  const addFinding = (
    type: DlpEntityType,
    nd13Category: Nd13Category,
    severity: RiskLevel,
    weight: number,
    maskedSample: string,
    legalReference: string,
  ) => {
    const existing = findingsMap.get(type);
    if (existing) {
      existing.count += 1;
      if (existing.maskedSamples.length < 3 && !existing.maskedSamples.includes(maskedSample)) {
        existing.maskedSamples.push(maskedSample);
      }
      score += Math.min(10, Math.round(weight * 0.25));
    } else {
      findingsMap.set(type, {
        type,
        nd13Category,
        severity,
        count: 1,
        maskedSamples: [maskedSample],
        legalReference,
      });
      score += weight;
    }
  };

  let working = raw;

  // --- NHÓM 1: BÍ MẬT HẠ TẦNG (INFRASTRUCTURE_SECRET) ---
  working = working.replace(PRIVATE_KEY_RE, () => {
    addFinding(
      "PRIVATE_KEY_PEM",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      95,
      "[REDACTED_PRIVATE_KEY]",
      "OWASP LLM02 / ISO 27001 — Lộ khóa mật mã riêng tư (Private Key PEM)",
    );
    return "[REDACTED_PRIVATE_KEY]";
  });

  working = working.replace(DB_URI_RE, (match) => {
    const scheme = match.split("://")[0];
    const masked = `${scheme}://***REDACTED_DB_URI***`;
    addFinding(
      "DB_CONNECTION_URI",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      90,
      masked,
      "OWASP LLM02 — Lộ chuỗi kết nối và mật khẩu cơ sở dữ liệu",
    );
    return masked;
  });

  working = working.replace(JWT_RE, (match) => {
    const masked = `${match.slice(0, 10)}***REDACTED_JWT***`;
    addFinding(
      "JWT_TOKEN",
      "INFRASTRUCTURE_SECRET",
      "HIGH",
      75,
      masked,
      "OWASP LLM02 — Lộ mã phiên xác thực JWT",
    );
    return masked;
  });

  working = working.replace(AWS_KEY_RE, (match) => {
    const masked = `${match.slice(0, 4)}***REDACTED_AWS_KEY***`;
    addFinding(
      "AWS_ACCESS_KEY",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      90,
      masked,
      "Lộ khóa truy cập đám mây AWS IAM",
    );
    return masked;
  });

  working = working.replace(GCP_KEY_RE, (match) => {
    const masked = `${match.slice(0, 4)}***REDACTED_GCP_KEY***`;
    addFinding(
      "GCP_API_KEY",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      85,
      masked,
      "Lộ khóa API đám mây GCP / Gemini",
    );
    return masked;
  });

  working = working.replace(STRIPE_KEY_RE, (match) => {
    const masked = `${match.slice(0, 7)}***REDACTED_STRIPE_KEY***`;
    addFinding(
      "STRIPE_SECRET_KEY",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      90,
      masked,
      "Lộ khóa bí mật cổng thanh toán Stripe",
    );
    return masked;
  });

  working = working.replace(OPENAI_KEY_RE, (match) => {
    const masked = `${match.slice(0, 6)}***REDACTED_OPENAI_KEY***`;
    addFinding(
      "OPENAI_API_KEY",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      85,
      masked,
      "Lộ khóa bí mật API nhà cung cấp AI (OpenAI)",
    );
    return masked;
  });

  working = working.replace(GITHUB_TOKEN_RE, (match) => {
    const masked = `${match.slice(0, 4)}***REDACTED_GITHUB_TOKEN***`;
    addFinding(
      "GITHUB_TOKEN",
      "INFRASTRUCTURE_SECRET",
      "CRITICAL",
      85,
      masked,
      "Lộ mã truy cập mã nguồn GitHub",
    );
    return masked;
  });

  // --- NHÓM 2: DỮ LIỆU CÁ NHÂN NHẠY CẢM (Điều 4 Nghị định 356/2025 & Luật 91/2025/QH15) ---
  // Số tài khoản ngân hàng có ngữ cảnh (chạy TRƯỚC kiểm tra thẻ để STK 13-16 số không bị gán nhầm thành thẻ)
  working = working.replace(BANK_ACCOUNT_CONTEXT_RE, (_, prefix: string, acc: string) => {
    const masked = maskAccountNumber(acc);
    addFinding(
      "BANK_ACCOUNT",
      "ND13_SENSITIVE_PII",
      "HIGH",
      60,
      masked,
      "Luật 91/2025/QH15 — Thông tin tài khoản khách hàng tổ chức tín dụng",
    );
    return `${prefix}${masked}`;
  });

  // Thẻ tín dụng / thẻ thanh toán (kiểm tra BIN/IIN + thuật toán Luhn checksum)
  working = working.replace(CREDIT_CARD_CANDIDATE_RE, (match, offset: number) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return match;
    const after = working.slice(offset + match.length, offset + match.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return match;
    if (!isLikelyPaymentCard(digits)) return match;

    const masked = `${digits.slice(0, 4)}${"*".repeat(digits.length - 8)}${digits.slice(-4)}`;
    addFinding(
      "CREDIT_CARD_LUHN",
      "ND13_SENSITIVE_PII",
      "CRITICAL",
      80,
      masked,
      "Luật 91/2025/QH15 & PCI-DSS — Dữ liệu thẻ thanh toán ngân hàng",
    );
    return masked;
  });

  // Mã bảo hiểm y tế (BHYT) & Bảo hiểm xã hội (BHXH) Việt Nam
  working = working.replace(VN_BHYT_RE, (match) => {
    const masked = `${match.slice(0, 4)}*******${match.slice(-4)}`;
    addFinding(
      "VN_BHYT",
      "ND13_SENSITIVE_PII",
      "HIGH",
      65,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu tình trạng sức khỏe & mã BHYT",
    );
    return masked;
  });

  working = working.replace(VN_BHXH_CONTEXT_RE, (_, prefix: string, bhxh: string) => {
    const masked = `${bhxh.slice(0, 3)}****${bhxh.slice(-3)}`;
    addFinding(
      "VN_BHYT",
      "ND13_SENSITIVE_PII",
      "HIGH",
      65,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu bảo hiểm xã hội (BHXH)",
    );
    return `${prefix}${masked}`;
  });

  // Tọa độ GPS nhạy cảm
  working = working.replace(GPS_CONTEXT_RE, (_, prefix: string) => {
    const masked = "[REDACTED_GPS]";
    addFinding(
      "GPS_COORDINATE",
      "ND13_SENSITIVE_PII",
      "HIGH",
      50,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu vị trí định vị vật lý (GPS)",
    );
    return `${prefix}${masked}`;
  });

  // --- NHÓM 3: DỮ LIỆU CÁ NHÂN CƠ BẢN (Luật 91/2025) ---
  working = working.replace(EMAIL_RE, (match) => {
    const masked = maskEmail(match);
    addFinding(
      "EMAIL",
      "ND13_BASIC_PII",
      "MEDIUM",
      25,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cá nhân cơ bản (Email)",
    );
    return masked;
  });

  working = working.replace(VN_PASSPORT_CONTEXT_RE, (_, prefix: string, passport: string) => {
    const masked = `${passport.slice(0, 2)}*****${passport.slice(-2)}`;
    addFinding(
      "VN_PASSPORT",
      "ND13_BASIC_PII",
      "HIGH",
      55,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Số hộ chiếu công dân)",
    );
    return `${prefix}${masked}`;
  });

  working = working.replace(VN_PASSPORT_STANDALONE_RE, (passport: string) => {
    const masked = `${passport.slice(0, 2)}*****${passport.slice(-2)}`;
    addFinding(
      "VN_PASSPORT",
      "ND13_BASIC_PII",
      "HIGH",
      55,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Số hộ chiếu Việt Nam)",
    );
    return masked;
  });

  working = working.replace(VN_TAX_HYPHEN_RE, (match) => {
    const masked = `${match.slice(0, 3)}*******-${match.slice(-3)}`;
    addFinding(
      "VN_TAX_ID",
      "ND13_BASIC_PII",
      "MEDIUM",
      40,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Mã số thuế)",
    );
    return masked;
  });

  working = working.replace(VN_TAX_CONTEXT_RE, (_, prefix: string, mst: string) => {
    const masked = `${mst.slice(0, 3)}****${mst.slice(-3)}`;
    addFinding(
      "VN_TAX_ID",
      "ND13_BASIC_PII",
      "MEDIUM",
      40,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Mã số thuế cá nhân)",
    );
    return `${prefix}${masked}`;
  });

  working = working.replace(DOB_CONTEXT_RE, (_, prefix: string) => {
    const masked = "**/**/****";
    addFinding(
      "DATE_OF_BIRTH",
      "ND13_BASIC_PII",
      "MEDIUM",
      30,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Ngày tháng năm sinh)",
    );
    return `${prefix}${masked}`;
  });

  working = working.replace(VN_LICENSE_PLATE_RE, (plate: string) => {
    const masked = `${plate.slice(0, 3)}-***.**`;
    addFinding(
      "VN_LICENSE_PLATE",
      "ND13_BASIC_PII",
      "MEDIUM",
      30,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Biển số phương tiện)",
    );
    return masked;
  });

  working = working.replace(VN_ADDRESS_RE, () => {
    const masked = "[ĐÃ CHE ĐỊA CHỈ]";
    addFinding(
      "VN_ADDRESS",
      "ND13_BASIC_PII",
      "MEDIUM",
      35,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Địa chỉ nơi ở)",
    );
    return masked;
  });

  working = working.replace(INTERNAL_IP_RE, (ip: string) => {
    const masked = `${ip.split(".")[0]}.*.*.***`;
    addFinding(
      "INTERNAL_IP",
      "INFRASTRUCTURE_SECRET",
      "MEDIUM",
      40,
      masked,
      "An toàn hạ tầng — Địa chỉ IP mạng nội bộ",
    );
    return masked;
  });

  working = working.replace(VN_PHONE_PLUS84_RE, (match) => {
    const masked = `+84${match.slice(3, 5)}*****${match.slice(-3)}`;
    addFinding(
      "VN_PHONE",
      "ND13_BASIC_PII",
      "MEDIUM",
      35,
      masked,
      "Luật 91/2025/QH15 — Dữ liệu cơ bản (Số điện thoại cá nhân)",
    );
    return masked;
  });

  // Quét CCCD 12 số (mã tỉnh 001-096), SĐT 10 số VN & STK còn lại (giữ nguyên số tiền giao dịch)
  working = working.replace(/\b\d{10,16}\b/g, (run: string, offset: number) => {
    const after = working.slice(offset + run.length, offset + run.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return run;
    const before = working.slice(Math.max(0, offset - 24), offset);

    if (run.length === 12 && run.startsWith("0")) {
      const provinceCode = Number(run.slice(0, 3));
      if (provinceCode >= 1 && provinceCode <= 96) {
        const masked = maskCccd(run);
        addFinding(
          "VN_CCCD",
          "ND13_BASIC_PII",
          "HIGH",
          55,
          masked,
          "Luật 91/2025/QH15 — Dữ liệu cơ bản (Số căn cước công dân 12 số)",
        );
        return masked;
      }
    }
    if (
      run.length === 10 &&
      (/^0(?:3|5|7|8|9)\d{8}$/.test(run) || /^0600000\d{3}$/.test(run) || (PHONE_CONTEXT_BEFORE.test(before) && run.startsWith("0")))
    ) {
      const masked = maskPhone(run);
      addFinding(
        "VN_PHONE",
        "ND13_BASIC_PII",
        "MEDIUM",
        35,
        masked,
        "Luật 91/2025/QH15 — Dữ liệu cơ bản (Số điện thoại di động)",
      );
      return masked;
    }
    if (/^(?:99\d{10}|19\d{10,12}|0071\d{9})$/.test(run)) {
      const masked = maskAccountNumber(run);
      addFinding(
        "BANK_ACCOUNT",
        "ND13_SENSITIVE_PII",
        "HIGH",
        60,
        masked,
        "Luật 91/2025/QH15 — Thông tin số tài khoản ngân hàng",
      );
      return masked;
    }
    return run;
  });

  const findings = Array.from(findingsMap.values());
  let basicPersonalDataCount = 0;
  let sensitivePersonalDataCount = 0;
  let infrastructureSecretsCount = 0;

  for (const f of findings) {
    if (f.nd13Category === "ND13_BASIC_PII") basicPersonalDataCount += f.count;
    else if (f.nd13Category === "ND13_SENSITIVE_PII") sensitivePersonalDataCount += f.count;
    else infrastructureSecretsCount += f.count;
  }

  const totalFindings = basicPersonalDataCount + sensitivePersonalDataCount + infrastructureSecretsCount;
  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  const verdict: DlpDocumentScanResponse["verdict"] =
    infrastructureSecretsCount > 0 || riskScore >= 85
      ? "BLOCK"
      : totalFindings > 0
        ? "SANITIZE"
        : "ALLOW";

  const nd13ComplianceStatus =
    totalFindings === 0
      ? "COMPLIANT_CLEAN"
      : infrastructureSecretsCount > 0 || sensitivePersonalDataCount > 0
        ? "CRITICAL_VIOLATION"
        : "REQUIRES_REDACTION";

  return {
    verdict,
    riskScore,
    riskLevel,
    fileName: request.fileName,
    totalFindings,
    nd13ClassificationSummary: {
      basicPersonalDataCount,
      sensitivePersonalDataCount,
      infrastructureSecretsCount,
      nd13ComplianceStatus,
    },
    findings,
    sanitizedDocument: working,
  };
}
