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
 * BỘ QUÉT CHỐNG RÒ RỈ DỮ LIỆU TÀI LIỆU DOANH NGHIỆP — ENTERPRISE DLP & NGHỊ ĐỊNH 13/2023/NĐ-CP
 * Route: POST /api/v1/defense/scan-document
 * Bắt 16 lớp dữ liệu nhạy cảm:
 *  - Dữ liệu cá nhân cơ bản (NĐ13): CCCD 12 số, SĐT VN, Hộ chiếu VN, Mã số thuế, Email
 *  - Dữ liệu cá nhân nhạy cảm (NĐ13): Thẻ tín dụng (kiểm tra Luhn checksum), STK Ngân hàng, Mã BHYT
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
  | "EMAIL";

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

const AMOUNT_UNIT_AFTER = /^\s*(?:đ|₫|vnđ|vnd|dong|đồng|k\b|nghìn|ngàn|triệu|tr\b|usd|\$)/i;

const PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const DB_URI_RE =
  /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|mysql|mariadb|mssql):\/\/[^\s"'<>`]+/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const AWS_KEY_RE = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const GCP_KEY_RE = /\bAIza[0-9A-Za-z_-]{35}\b/g;
const OPENAI_KEY_RE = /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g;
const GITHUB_TOKEN_RE = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
const STRIPE_KEY_RE = /\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CREDIT_CARD_CANDIDATE_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const VN_PHONE_PLUS84_RE = /(?<!\d)\+84(?:3|5|7|8|9)\d{8}\b/g;
const VN_TAX_HYPHEN_RE = /\b\d{10}-\d{3}\b/g;
const VN_TAX_CONTEXT_RE = /(\b(?:mst|mã số thuế|ma so thue|tax[_\s-]?id)\s*[:=#]?\s*)(\d{10})\b/gi;
const VN_PASSPORT_CONTEXT_RE = /(\b(?:hộ chiếu|ho chieu|passport)\s*[:=#]?\s*)([BCPN]\d{7,8})\b/gi;
const VN_BHYT_RE = /\b(?:DN|HX|CH|NN|TK|HC|XK|CA|QN|CY|GD|HS|SV|TE|HT|CN|CC|CK|CB|KC|HN|DT|DK|XD|BT|TS)\d{13}\b/g;
const BANK_ACCOUNT_CONTEXT_RE =
  /(\b(?:stk|số tài khoản|so tai khoan|account[_\s-]?(?:no|number)?|bank[_\s-]?acc)\s*[:=#]?\s*)(\d{8,19})\b/gi;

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
      "OWASP LLM02 / ISO 27001 Cryptographic Secret Exposure",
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
      "OWASP LLM02 / Database Credential Protection",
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
      "OWASP LLM02 / Session Token Exposure",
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
      "Cloud IAM Credential Leak (AWS)",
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
      "Cloud API Key Leak (GCP/Gemini)",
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
      "Payment Gateway Secret Exposure (Stripe)",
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
      "AI Provider API Secret Exposure (OpenAI)",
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
      "Source Control Token Exposure (GitHub)",
    );
    return masked;
  });

  // --- NHÓM 2: DỮ LIỆU CÁ NHÂN NHẠY CẢM (NĐ13 - Điều 2 Khoản 4) ---
  // Thẻ tín dụng (kiểm tra thuật toán Luhn checksum)
  working = working.replace(CREDIT_CARD_CANDIDATE_RE, (match, offset: number) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return match;
    const after = working.slice(offset + match.length, offset + match.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return match;
    if (!isValidLuhn(digits)) return match;

    const masked = `${digits.slice(0, 4)}${"*".repeat(digits.length - 8)}${digits.slice(-4)}`;
    addFinding(
      "CREDIT_CARD_LUHN",
      "ND13_SENSITIVE_PII",
      "CRITICAL",
      80,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.4 - Dữ liệu tài chính/thẻ ngân hàng) & PCI-DSS",
    );
    return masked;
  });

  // Số tài khoản ngân hàng (có ngữ cảnh STK / Account)
  working = working.replace(BANK_ACCOUNT_CONTEXT_RE, (_, prefix: string, acc: string) => {
    const masked = maskAccountNumber(acc);
    addFinding(
      "BANK_ACCOUNT",
      "ND13_SENSITIVE_PII",
      "HIGH",
      60,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.4 - Thông tin khách hàng tổ chức tín dụng)",
    );
    return `${prefix}${masked}`;
  });

  // Mã bảo hiểm y tế Việt Nam (BHYT)
  working = working.replace(VN_BHYT_RE, (match) => {
    const masked = `${match.slice(0, 4)}*******${match.slice(-4)}`;
    addFinding(
      "VN_BHYT",
      "ND13_SENSITIVE_PII",
      "HIGH",
      65,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.4 - Dữ liệu tình trạng sức khỏe & BHYT)",
    );
    return masked;
  });

  // --- NHÓM 3: DỮ LIỆU CÁ NHÂN CƠ BẢN (NĐ13 - Điều 2 Khoản 3) ---
  working = working.replace(EMAIL_RE, (match) => {
    const masked = maskEmail(match);
    addFinding(
      "EMAIL",
      "ND13_BASIC_PII",
      "MEDIUM",
      25,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Dữ liệu cá nhân cơ bản)",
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
      "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Số hộ chiếu công dân)",
    );
    return `${prefix}${masked}`;
  });

  working = working.replace(VN_TAX_HYPHEN_RE, (match) => {
    const masked = `${match.slice(0, 3)}*******-${match.slice(-3)}`;
    addFinding(
      "VN_TAX_ID",
      "ND13_BASIC_PII",
      "MEDIUM",
      40,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Mã số thuế cá nhân)",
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
      "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Mã số thuế cá nhân)",
    );
    return `${prefix}${masked}`;
  });

  working = working.replace(VN_PHONE_PLUS84_RE, (match) => {
    const masked = `+84${match.slice(3, 5)}*****${match.slice(-3)}`;
    addFinding(
      "VN_PHONE",
      "ND13_BASIC_PII",
      "MEDIUM",
      35,
      masked,
      "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Số điện thoại cá nhân)",
    );
    return masked;
  });

  // Quét CCCD 12 số & SĐT 10 số VN còn lại (giữ nguyên số tiền giao dịch)
  working = working.replace(/\b\d{10,12}\b/g, (run: string, offset: number) => {
    const after = working.slice(offset + run.length, offset + run.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return run;

    if (run.length === 12 && run.startsWith("0")) {
      const masked = maskCccd(run);
      addFinding(
        "VN_CCCD",
        "ND13_BASIC_PII",
        "HIGH",
        55,
        masked,
        "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Số căn cước công dân 12 số)",
      );
      return masked;
    }
    if (run.length === 10 && /^0(?:3|5|7|8|9)\d{8}$/.test(run)) {
      const masked = maskPhone(run);
      addFinding(
        "VN_PHONE",
        "ND13_BASIC_PII",
        "MEDIUM",
        35,
        masked,
        "Nghị định 13/2023/NĐ-CP (Điều 2.3 - Số điện thoại di động)",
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
