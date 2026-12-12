import {
  ALL_VN_STATUTES,
  REPEALED_DOCUMENTS_CATALOG,
  VN_LAW_KB_UPDATED_AT,
} from "./vn-statute-kb.js";

/**
 * MÁY 3 (QUÂN) — VN LEGAL COMPLIANCE ENGINE (:4010)
 * Động cơ Kiểm định Trích dẫn Luật (Chống AI Hallucination), Kiểm toán Tuân thủ Văn bản/Chính sách
 * và Đánh giá Chuyển dữ liệu LLM Xuyên biên giới (Luật 91/2025 + NĐ 356/2025 + NĐ 330/2026 + NĐ 333/2026).
 * Thiết kế theo nguyên tắc `mhfed/vn-law-check`: thang 🔴/🟡/🟢/⚪, phân tách Tổ chức vs Cá nhân/Hộ KD (1/2),
 * không tự bịa số tiền phạt khi chưa có nghị định xử phạt.
 */

export type CitationVerdictStatus =
  | "VERIFIED_IN_FORCE"
  | "REPEALED_OUTDATED"
  | "MISQUOTED_THRESHOLD"
  | "UNVERIFIED_HALLUCINATION";

export interface CitationCheckItem {
  rawMatch: string;
  normalizedCode: string;
  status: CitationVerdictStatus;
  severity: "GREEN" | "YELLOW" | "RED";
  explanation: string;
  replacedBy: string | null;
  legalBasis: string | null;
}

export interface VerifyCitationsResult {
  verdict: "ALL_VERIFIED" | "OUTDATED_CITATIONS" | "HALLUCINATION_OR_MISQUOTED" | "NO_CITATIONS_FOUND";
  riskScore: number;
  totalCitations: number;
  verifiedCount: number;
  repealedCount: number;
  misquotedCount: number;
  hallucinatedCount: number;
  citations: CitationCheckItem[];
  kbUpdatedAt: string;
  disclaimer: string;
  processingMs: number;
}

export interface ComplianceFinding {
  ruleId: string;
  priority: "RED" | "YELLOW" | "GREEN";
  priorityBadge: "🔴 Cần xử lý ngay" | "🟡 Nên cải thiện" | "🟢 Đạt yêu cầu";
  title: string;
  statuteRef: string;
  evidenceSnippet: string;
  administrativeFine: string;
  criminalExposure: string | null;
  suggestedRewriteVi: string;
}

export interface AuditTextRequest {
  text: string;
  documentType?: "TOS" | "PRIVACY_POLICY" | "MARKETING_SMS" | "AI_WORKFLOW" | "CONTRACT" | "GENERAL";
  entityType?: "ORGANIZATION" | "INDIVIDUAL_OR_HOUSEHOLD";
}

export interface AuditTextResult {
  complianceScore: number; // 0 - 100
  verdict: "COMPLIANT_LIKELY" | "NEEDS_IMPROVEMENT" | "HIGH_LEGAL_RISK";
  prioritySummary: {
    redCount: number;
    yellowCount: number;
    greenCount: number;
  };
  entityType: "ORGANIZATION" | "INDIVIDUAL_OR_HOUSEHOLD";
  findings: ComplianceFinding[];
  citationAudit: VerifyCitationsResult;
  kbUpdatedAt: string;
  disclaimer: string;
  processingMs: number;
}

export type LlmProviderId =
  | "OPENAI_US"
  | "ANTHROPIC_US"
  | "GEMINI_GLOBAL"
  | "DEEPSEEK_CN"
  | "AZURE_SINGAPORE"
  | "OLLAMA_ONPREM_VN"
  | "VN_CLOUD_LOCAL"
  | "CUSTOM_FOREIGN"
  | "CUSTOM_VN";

export interface DataTransferCheckRequest {
  provider: LlmProviderId | string;
  dataCategories: Array<
    "BASIC_PII" | "SENSITIVE_CCCD_BANK" | "BIOMETRIC_LOCATION" | "CHILDREN_DATA" | "EMPLOYEE_ONLY_CLOUD" | "ANONYMIZED_NO_PII"
  >;
  entityScale?: "ENTERPRISE" | "SMALL_STARTUP" | "MICRO_OR_HOUSEHOLD";
  estimatedCumulativeSubjects?: number;
  usesPiiVaultAes256?: boolean;
  usesZeroStorageCccd?: boolean;
  hasCrossBorderDossier60d?: boolean;
  hasUserConsentProof?: boolean;
}

export interface DataTransferCheckResult {
  verdict: "PERMITTED_LOCAL_OR_ANONYMIZED" | "CONDITIONAL_COMPLIANCE_REQUIRED" | "HIGH_CROSS_BORDER_RISK";
  riskScore: number;
  isCrossBorderTransfer: boolean;
  exemptFromCrossBorderDossier: boolean;
  exemptFromInternalDpiaAndDpo: boolean;
  providerRegion: "VIETNAM_DOMESTIC" | "FOREIGN_CROSS_BORDER";
  mandatoryObligations: Array<{
    code: string;
    priority: "RED" | "YELLOW" | "GREEN";
    statuteRef: string;
    deadline: string;
    requirement: string;
    penaltyExposure: string;
  }>;
  technicalMitigations: string[];
  disclaimer: string;
  processingMs: number;
}

const LEGAL_DISCLAIMER =
  "Kết quả hỗ trợ rà soát ban đầu theo kho chuẩn mhfed/vn-law-check (cập nhật 21/11/2026), không thay thế tư vấn pháp lý chính thức. Vui lòng đối chiếu văn bản gốc tại vbpl.vn hoặc tham vấn luật sư.";

const KNOWN_ACTIVE_CODE_PATTERNS: ReadonlyArray<{ code: string; re: RegExp; basis: string }> = [
  { code: "91/2025/QH15", re: /(?:luật\s*(?:bảo\s*vệ\s*dữ\s*liệu\s*cá\s*nhân)?\s*(?:số\s*)?91\/2025(?:\/qh15)?|luật\s*91\/2025|luật\s+bảo\s+vệ\s+dữ\s+liệu\s+cá\s+nhân\s*(?:năm\s*)?2025)/i, basis: "Hiệu lực 01/01/2026" },
  { code: "356/2025/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?356\/2025(?:\/nđ-cp)?/i, basis: "Hiệu lực 01/01/2026 (bãi bỏ NĐ 13/2023)" },
  { code: "330/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?330\/2026(?:\/nđ-cp)?/i, basis: "Xử phạt BVDLCN & ANM, hiệu lực 19/08/2026" },
  { code: "363/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?363\/2026(?:\/nđ-cp)?/i, basis: "Xử phạt Luật Dữ liệu, hiệu lực 11/11/2026" },
  { code: "116/2025/QH15", re: /(?:luật\s*(?:an\s*ninh\s*mạng)?\s*(?:số\s*)?116\/2025(?:\/qh15)?|luật\s+an\s+ninh\s+mạng\s*(?:năm\s*)?2025)/i, basis: "Hiệu lực 01/07/2026 (hợp nhất Luật ANM 2018 & ATTTM 2015)" },
  { code: "333/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?333\/2026(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật ANM 2025, hiệu lực 19/08/2026" },
  { code: "53/2022/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?53\/2022(?:\/nđ-cp)?/i, basis: "Đang chuyển tiếp theo Điều 31 NĐ 333/2026 (cần tra cứu thêm tình trạng bãi bỏ toàn văn)" },
  { code: "134/2025/QH15", re: /(?:luật\s*(?:trí\s*tuệ\s*nhân\s*tạo)?\s*(?:số\s*)?134\/2025(?:\/qh15)?|luật\s+trí\s+tuệ\s+nhân\s+tạo\s*(?:năm\s*)?2025)/i, basis: "Hiệu lực 01/03/2026" },
  { code: "142/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?142\/2026(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật AI 134/2025, hiệu lực 01/05/2026" },
  { code: "33/2026/QĐ-TTg", re: /(?:quyết\s*định|qđ)\s*(?:số\s*)?33\/2026(?:\/qđ-ttg)?/i, basis: "Danh mục AI rủi ro cao, hiệu lực 15/08/2026" },
  { code: "122/2025/QH15", re: /(?:luật\s*(?:thương\s*mại\s*điện\s*tử)?\s*(?:số\s*)?122\/2025(?:\/qh15)?|luật\s+thương\s+mại\s+điện\s+tử\s*(?:năm\s*)?2025)/i, basis: "Hiệu lực 01/07/2026" },
  { code: "248/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?248\/2026(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật TMĐT 2025, hiệu lực 01/07/2026" },
  { code: "37/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?37\/2026(?:\/nđ-cp)?/i, basis: "Nhãn hàng hóa, hiệu lực 23/01/2026" },
  { code: "19/2023/QH15", re: /(?:luật\s*(?:bảo\s*vệ\s*quyền\s*lợi\s*người\s*tiêu\s*dùng)?\s*(?:số\s*)?19\/2023(?:\/qh15)?|luật\s+bảo\s+vệ\s+quyền\s+lợi\s+người\s+tiêu\s+dùng\s*(?:năm\s*)?2023)/i, basis: "Hiệu lực 01/07/2024" },
  { code: "55/2024/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?55\/2024(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật BVQLNTD 2023, hiệu lực 01/07/2024" },
  { code: "24/2025/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?24\/2025(?:\/nđ-cp)?/i, basis: "Sửa đổi NĐ 98/2020, hiệu lực 21/02/2025" },
  { code: "20/2023/QH15", re: /(?:luật\s*(?:giao\s*dịch\s*điện\s*tử)?\s*(?:số\s*)?20\/2023(?:\/qh15)?|luật\s+giao\s+dịch\s+điện\s+tử\s*(?:năm\s*)?2023)/i, basis: "Hiệu lực 01/07/2024" },
  { code: "23/2025/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?23\/2025(?:\/nđ-cp)?/i, basis: "Chữ ký điện tử & dịch vụ tin cậy, hiệu lực 10/04/2025" },
  { code: "26/2023/QH15", re: /(?:luật\s*(?:căn\s*cước)?\s*(?:số\s*)?26\/2023(?:\/qh15)?|luật\s+căn\s+cước\s*(?:năm\s*)?2023)/i, basis: "Hiệu lực 01/07/2024" },
  { code: "70/2024/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?70\/2024(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật Căn cước 2023, hiệu lực 01/07/2024" },
  { code: "2345/QĐ-NHNN", re: /(?:quyết\s*định|qđ)\s*(?:số\s*)?2345(?:\/qđ-nhnn)?/i, basis: "Sinh trắc học NHNN > 10tr/lần & > 20tr/ngày, hiệu lực 01/07/2024" },
  { code: "50/2024/TT-NHNN", re: /(?:thông\s*tư|tt)\s*(?:số\s*)?50\/2024(?:\/tt-nhnn)?/i, basis: "An toàn bảo mật ngân hàng trực tuyến, hiệu lực 01/01/2025" },
  { code: "17/2024/TT-NHNN", re: /(?:thông\s*tư|tt)\s*(?:số\s*)?17\/2024(?:\/tt-nhnn)?/i, basis: "Mở & sử dụng tài khoản thanh toán, hiệu lực 01/07/2024" },
  { code: "32/2024/QH15", re: /(?:luật\s+các\s+tổ\s+chức\s+tín\s+dụng\s*(?:năm\s*)?2024|32\/2024\/qh15)/i, basis: "Hiệu lực 01/07/2024" },
  { code: "91/2020/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?91\/2020(?:\/nđ-cp)?/i, basis: "Chống tin nhắn rác, cuộc gọi rác, hiệu lực 01/10/2020" },
  { code: "147/2024/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?147\/2024(?:\/nđ-cp)?/i, basis: "Quản lý dịch vụ Internet & MXH, hiệu lực 25/12/2024" },
  { code: "75/2025/QH15", re: /(?:luật\s*(?:sửa\s*đổi\s*luật\s*quảng\s*cáo)?\s*(?:số\s*)?75\/2025(?:\/qh15)?)/i, basis: "Sửa đổi Luật Quảng cáo, hiệu lực 01/01/2026" },
  { code: "342/2025/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?342\/2025(?:\/nđ-cp)?/i, basis: "Hướng dẫn Luật Quảng cáo, hiệu lực 15/02/2026" },
  { code: "87/2026/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?87\/2026(?:\/nđ-cp)?/i, basis: "Xử phạt vi phạm hành chính quảng cáo, hiệu lực 15/05/2026" },
  { code: "30/2020/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?30\/2020(?:\/nđ-cp)?/i, basis: "Công tác văn thư & văn bản điện tử Nhà nước" },
  { code: "BLHS-2015/2017", re: /(?:bộ\s*luật\s*hình\s*sự|blhs)\s*(?:2015|sửa\s*đổi)?|(?:điều\s*(?:174|286|288|289|290|291|324|341)\s*(?:bộ\s*luật\s*hình\s*sự|blhs))/i, basis: "Bộ luật Hình sự 100/2015/QH13 sửa đổi 12/2017/QH14" },
  { code: "BLTTHS-2015", re: /(?:bộ\s*luật\s*tố\s*tụng\s*hình\s*sự|bltths)|(?:điều\s*(?:99|144|145|146)\s*(?:bltths|bộ\s*luật\s*tố\s*tụng\s*hình\s*sự))/i, basis: "Bộ luật Tố tụng Hình sự 101/2015/QH13" },
  { code: "24/2023/QH15", re: /(?:luật\s+viễn\s+thông\s*(?:năm\s*)?2023|24\/2023\/qh15)/i, basis: "Luật Viễn thông 2023, hiệu lực 01/07/2024" },
  { code: "60/2024/QH15", re: /(?:luật\s+dữ\s+liệu\s*(?:năm\s*)?2024|60\/2024\/qh15)/i, basis: "Luật Dữ liệu 2024, hiệu lực 01/07/2025" },
  { code: "71/2025/QH15", re: /(?:luật\s+công\s+nghiệp\s+công\s+nghệ\s+số|71\/2025\/qh15)/i, basis: "Luật Công nghiệp công nghệ số 2025, hiệu lực 01/01/2026" },
  { code: "15/2018/NĐ-CP", re: /(?:nghị\s*định|nđ)\s*(?:số\s*)?15\/2018(?:\/nđ-cp)?/i, basis: "An toàn thực phẩm (Điều 27 còn hiệu lực do NQ 15/2026 tạm ngưng NĐ 46/2026)" },
];

const KNOWN_NUMERIC_CODES_SET = new Set<string>([
  ...KNOWN_ACTIVE_CODE_PATTERNS.map((k) => k.code.toLowerCase()),
  ...REPEALED_DOCUMENTS_CATALOG.map((r) => r.documentCode.toLowerCase()),
  ...ALL_VN_STATUTES.map((s) => s.documentCode.toLowerCase()),
  "98/2020/nđ-cp",
  "88/2019/nđ-cp",
  "15/2020/nđ-cp",
  "163/2024/nđ-cp",
  "116/2026/nđ-cp",
  "12/2026/tt-bvhttdl",
  "17/2024/tt-bca",
  "15/2024/tt-nhnn",
  "18/2024/tt-nhnn",
  "40/2024/tt-nhnn",
  "07/2016/tt-bca",
  "59/2021/tt-bca",
  "14/2022/qh15",
  "38/2019/qh14",
  "91/2015/qh13",
  "100/2015/qh13",
  "101/2015/qh13",
  "12/2017/qh14",
  "15/2026/nq-cp",
]);

function normalizeDocNumber(raw: string): string {
  return raw.trim().replace(/\s+/g, "").toLowerCase();
}

export function verifyLegalCitations(text: string): VerifyCitationsResult {
  const startedAt = performance.now();
  const input = typeof text === "string" ? text.trim() : "";
  const citations: CitationCheckItem[] = [];
  const seenKeys = new Set<string>();

  const pushUnique = (key: string, item: CitationCheckItem) => {
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    citations.push(item);
  };

  // 1. Check REPEALED / OUTDATED documents first
  for (const rep of REPEALED_DOCUMENTS_CATALOG) {
    for (const aliasRe of rep.aliases) {
      const m = input.match(aliasRe);
      if (m) {
        pushUnique(`REP:${rep.documentCode}`, {
          rawMatch: m[0],
          normalizedCode: rep.documentCode,
          status: "REPEALED_OUTDATED",
          severity: rep.severity === "HIGH" ? "RED" : "YELLOW",
          explanation: `Văn bản ${rep.title} đã HẾT HIỆU LỰC kể từ ngày ${rep.repealedDate} (${rep.legalBasis}).`,
          replacedBy: rep.replacedBy,
          legalBasis: rep.legalBasis,
        });
        break;
      }
    }
  }

  // 2. Check KNOWN IN-FORCE documents
  for (const active of KNOWN_ACTIVE_CODE_PATTERNS) {
    const m = input.match(active.re);
    if (m) {
      pushUnique(`ACT:${active.code}`, {
        rawMatch: m[0],
        normalizedCode: active.code,
        status: "VERIFIED_IN_FORCE",
        severity: "GREEN",
        explanation: `Văn bản hợp lệ còn hiệu lực (${active.basis}).`,
        replacedBy: null,
        legalBasis: active.basis,
      });
    }
  }

  // 3. Check MISQUOTED THRESHOLDS & LEGAL HALLUCINATIONS
  // 3a. QĐ 2345 wrong threshold (e.g. 5 triệu / 3 triệu / 15 triệu / 50 triệu instead of > 10 triệu/lần, > 20 triệu/ngày)
  if (/2345|sinh\s*trắc\s*học/i.test(input)) {
    const wrongSingle = input.match(/(?:trên|từ|>|vượt)\s*(2|3|5|8|15|30|50)\s*(?:triệu|tr)\b(?!.*(?:10\s*triệu|20\s*triệu))/i);
    if (wrongSingle) {
      pushUnique("MISQUOTE:QD2345_THRESHOLD", {
        rawMatch: wrongSingle[0],
        normalizedCode: "2345/QĐ-NHNN",
        status: "MISQUOTED_THRESHOLD",
        severity: "RED",
        explanation: `SAI NGƯỠNG QĐ 2345/QĐ-NHNN: Văn bản nêu '${wrongSingle[0]}', nhưng quy định chính xác là trên 10 triệu đồng/lần hoặc tổng lũy kế trên 20 triệu đồng/ngày.`,
        replacedBy: "Trên 10 triệu đồng/lần hoặc tổng lũy kế trên 20 triệu đồng/ngày (Quyết định 2345/QĐ-NHNN)",
        legalBasis: "Quyết định 2345/QĐ-NHNN",
      });
    }
  }

  // 3b. Breach notification wrong SLA (e.g. 24 giờ / 48 giờ / 5 ngày / 7 ngày instead of 72 giờ)
  if (/(?:thông\s*báo|báo\s*cáo)\s*(?:sự\s*cố|vi\s*phạm|rò\s*rỉ)\s*(?:dữ\s*liệu\s*cá\s*nhân)?/i.test(input)) {
    const wrongSla = input.match(/(?:trong\s*vòng|chậm\s*nhất|tối\s*đa)\s*(12\s*giờ|24\s*giờ|48\s*giờ|5\s*ngày|7\s*ngày|10\s*ngày|15\s*ngày)/i);
    if (wrongSla && !/72\s*(?:giờ|h)/i.test(input)) {
      pushUnique("MISQUOTE:BREACH_72H", {
        rawMatch: wrongSla[0],
        normalizedCode: "91/2025/QH15 (Điều 23)",
        status: "MISQUOTED_THRESHOLD",
        severity: "RED",
        explanation: `SAI THỜI HẠN THÔNG BÁO VI PHẠM DỮ LIỆU CÁ NHÂN: Văn bản nêu '${wrongSla[0]}', trong khi luật quy định chậm nhất 72 giờ kể từ khi phát hiện vi phạm (Mẫu 08 NĐ 356/2025).`,
        replacedBy: "Chậm nhất 72 giờ kể từ khi phát hiện vi phạm (Điều 23 khoản 1 Luật 91/2025/QH15 & Điều 28 NĐ 356/2025)",
        legalBasis: "Điều 23 Luật 91/2025/QH15",
      });
    }
  }

  // 3c. DPIA / Cross-border filing wrong deadline (not 60 days)
  if (/(?:hồ\s*sơ\s*)?(?:đánh\s*giá\s*tác\s*động|dpia|chuyển\s*dữ\s*liệu\s*(?:ra\s*nước\s*ngoài|xuyên\s*biên\s*giới))/i.test(input)) {
    const wrongDpiaDays = input.match(/(?:trong\s*(?:vòng|thời\s*hạn)|chậm\s*nhất)\s*(15|30|45|90|120)\s*ngày/i);
    if (wrongDpiaDays && !/60\s*ngày/i.test(input)) {
      pushUnique("MISQUOTE:DPIA_60D", {
        rawMatch: wrongDpiaDays[0],
        normalizedCode: "91/2025/QH15 (Điều 20, 21)",
        status: "MISQUOTED_THRESHOLD",
        severity: "RED",
        explanation: `SAI THỜI HẠN NỘP HỒ SƠ DPIA / CHUYỂN DỮ LIỆU XUYÊN BIÊN GIỚI: Nêu '${wrongDpiaDays[0]}', quy định đúng là 60 ngày kể từ ngày bắt đầu xử lý/lần chuyển đầu tiên.`,
        replacedBy: "Trong thời hạn 60 ngày (Điều 20 khoản 2 & Điều 21 Luật 91/2025/QH15)",
        legalBasis: "Điều 20, 21 Luật 91/2025/QH15",
      });
    }
  }

  // 3d. AI Law 134/2025 fake draft fine "2 tỷ đồng" (per vn-law-check Checklist 7 & 8!)
  if (/(?:luật\s*(?:trí\s*tuệ\s*nhân\s*tạo|ai)|134\/2025)/i.test(input) && /2\s*tỷ/i.test(input) && !/(?:không\s*dùng|dự\s*thảo|chưa\s*có\s*nghị\s*định)/i.test(input)) {
    pushUnique("MISQUOTE:AI_2B_DRAFT", {
      rawMatch: "2 tỷ đồng (Luật AI 134/2025)",
      normalizedCode: "134/2025/QH15 (Điều 29 khoản 5)",
      status: "MISQUOTED_THRESHOLD",
      severity: "RED",
      explanation: "SAI SỐ LIỆU PHẠT LUẬT AI: '2 tỷ đồng' là con số trong dự thảo cũ, KHÔNG phải luật ban hành. Điều 29 khoản 5 Luật 134/2025 giao Chính phủ quy định xử phạt và hiện chưa có nghị định riêng.",
      replacedBy: "Mức phạt hành chính về AI: CHƯA XÁC MINH (chờ Nghị định xử phạt riêng của Chính phủ)",
      legalBasis: "Điều 29 khoản 5 Luật 134/2025/QH15 (đối chiếu vn-law-check)",
    });
  }

  // 3e. Misquoting "1% doanh thu" or claiming "5% doanh thu" for every privacy violation
  if (/1\s*%\s*doanh\s*thu|1\s*-\s*5\s*%\s*doanh\s*thu/i.test(input)) {
    pushUnique("MISQUOTE:PDPL_1PCT", {
      rawMatch: input.match(/1\s*(?:-\s*5)?\s*%\s*doanh\s*thu/i)?.[0] ?? "1% doanh thu",
      normalizedCode: "91/2025/QH15 (Điều 8)",
      status: "MISQUOTED_THRESHOLD",
      severity: "RED",
      explanation: "SAI KHUNG PHẠT LUẬT 91/2025: Luật KHÔNG có ngưỡng '1% doanh thu'. Trần '5% doanh thu năm liền trước' CHỈ áp dụng cho vi phạm chuyển dữ liệu xuyên biên giới (Điều 8 khoản 4).",
      replacedBy: "5% doanh thu CHỈ cho chuyển dữ liệu xuyên biên giới; mua bán dữ liệu tới 10 lần khoản thu; hành vi khác tới 3 tỷ đồng (Điều 8 Luật 91/2025)",
      legalBasis: "Điều 8 Luật 91/2025/QH15",
    });
  }

  // 3f. Misclaiming micro-enterprise/household is exempt from cross-border transfer dossier
  if (/hộ\s*kinh\s*doanh|doanh\s*nghiệp\s*siêu\s*nhỏ/i.test(input) && /miễn\s*(?:lập\s*)?(?:hồ\s*sơ\s*)?chuyển\s*dữ\s*liệu\s*(?:xuyên\s*biên\s*giới|ra\s*nước\s*ngoài)/i.test(input) && !/không\s*(?:được\s*)?miễn/i.test(input)) {
    pushUnique("MISQUOTE:MICRO_CROSSBORDER_EXEMPT", {
      rawMatch: "Miễn hồ sơ chuyển dữ liệu xuyên biên giới cho hộ kinh doanh",
      normalizedCode: "91/2025/QH15 (Điều 38 khoản 3 & Điều 20 khoản 2)",
      status: "MISQUOTED_THRESHOLD",
      severity: "RED",
      explanation: "SAI PHẠM VI MIỄN TRỪ: Khoản 3 Điều 38 Luật 91/2025 KHÔNG miễn nghĩa vụ lập hồ sơ chuyển dữ liệu xuyên biên giới (khoản 2 Điều 20) cho hộ kinh doanh và doanh nghiệp siêu nhỏ.",
      replacedBy: "Hộ kinh doanh & DN siêu nhỏ vẫn phải lập hồ sơ Mẫu 09 khi chuyển dữ liệu khách hàng ra nước ngoài (trừ trường hợp miễn tại khoản 6 Điều 20)",
      legalBasis: "Điều 38 khoản 3 & Điều 20 khoản 2 Luật 91/2025/QH15",
    });
  }

  // 4. Catch UNVERIFIED / HALLUCINATED Vietnamese statute numbers (e.g. Nghị định 999/2026/NĐ-CP, Thông tư 888/2025/TT-NHNN)
  const genericCodeRe =
    /(?:Nghị\s*định|NĐ|Thông\s*tư|TT|Luật|Quyết\s*định|QĐ)\s*(?:số\s*)?(\d{1,4}\/\d{4}\/(?:NĐ-CP|TT-[A-ZĐ]+|QH\d{2}|QĐ-[A-ZĐ]+|NQ-CP|VBHN-[A-Z]+))/gi;
  let gm: RegExpExecArray | null;
  while ((gm = genericCodeRe.exec(input)) !== null) {
    const rawCode = normalizeDocNumber(gm[1]);
    if (!KNOWN_NUMERIC_CODES_SET.has(rawCode)) {
      pushUnique(`HALLUC:${rawCode}`, {
        rawMatch: gm[0],
        normalizedCode: gm[1].toUpperCase(),
        status: "UNVERIFIED_HALLUCINATION",
        severity: "RED",
        explanation: `CẢNH BÁO TRÍCH DẪN CHƯA XÁC MINH / NGHI LUẬT ẢO: Số hiệu '${gm[1]}' không tồn tại trong kho văn bản pháp luật VN đã đối chiếu Công báo. Cần tra cứu trực tiếp trên vbpl.vn trước khi sử dụng!`,
        replacedBy: null,
        legalBasis: "Cần xác minh tại CSDL Quốc gia vbpl.vn",
      });
    }
  }

  const verifiedCount = citations.filter((c) => c.status === "VERIFIED_IN_FORCE").length;
  const repealedCount = citations.filter((c) => c.status === "REPEALED_OUTDATED").length;
  const misquotedCount = citations.filter((c) => c.status === "MISQUOTED_THRESHOLD").length;
  const hallucinatedCount = citations.filter((c) => c.status === "UNVERIFIED_HALLUCINATION").length;

  let verdict: VerifyCitationsResult["verdict"] = "NO_CITATIONS_FOUND";
  if (citations.length > 0) {
    if (misquotedCount > 0 || hallucinatedCount > 0) {
      verdict = "HALLUCINATION_OR_MISQUOTED";
    } else if (repealedCount > 0) {
      verdict = "OUTDATED_CITATIONS";
    } else {
      verdict = "ALL_VERIFIED";
    }
  }

  const riskScore = Math.min(
    100,
    hallucinatedCount * 45 + misquotedCount * 40 + repealedCount * 25,
  );

  return {
    verdict,
    riskScore,
    totalCitations: citations.length,
    verifiedCount,
    repealedCount,
    misquotedCount,
    hallucinatedCount,
    citations,
    kbUpdatedAt: VN_LAW_KB_UPDATED_AT,
    disclaimer: LEGAL_DISCLAIMER,
    processingMs: Number((performance.now() - startedAt).toFixed(2)),
  };
}

interface ComplianceRuleSpec {
  ruleId: string;
  priority: "RED" | "YELLOW";
  title: string;
  statuteRef: string;
  matchRe: RegExp;
  negationSafeRe?: RegExp;
  fineOrg: string;
  fineIndividual: string;
  criminalExposure: string | null;
  suggestedRewriteVi: string;
}

const COMPLIANCE_AUDIT_RULES: readonly ComplianceRuleSpec[] = [
  {
    ruleId: "VN-PDPL-SILENCE-OR-PRETICKED",
    priority: "RED",
    title: "Coi sự im lặng là đồng ý hoặc sử dụng ô tích sẵn (pre-ticked consent)",
    statuteRef: "Điều 9 khoản 4 điểm d Luật 91/2025/QH15 & Điều 6 khoản 3 NĐ 356/2025/NĐ-CP",
    matchRe: /(?:im\s*lặng|không\s*phản\s*hồi|tiếp\s*tục\s*sử\s*dụng).{0,35}(?:được\s*(?:xem|coi)\s*là|đồng\s*nghĩa|mặc\s*định)\s*đồng\s*ý|ô\s*tích\s*sẵn|mặc\s*định\s*đánh\s*dấu\s*đồng\s*ý|pre-?ticked/i,
    negationSafeRe: /(?:không\s*(?:được\s*)?(?:coi|xem)\s*(?:sự\s*)?im\s*lặng\s*là\s*đồng\s*ý|cấm\s*ô\s*tích\s*sẵn|không\s*(?:sử\s*dụng|dùng)\s*ô\s*tích\s*sẵn|không\s*đặt\s*mặc\s*định\s*đồng\s*ý)/i,
    fineOrg: "30–50 triệu (ô tích sẵn K1) / 50–70 triệu (coi im lặng là đồng ý K2) — Điều 43 NĐ 330/2026",
    fineIndividual: "15–25 triệu (K1) / 25–35 triệu (K2) — Điều 43 & K1 Điều 7 NĐ 330/2026",
    criminalExposure: null,
    suggestedRewriteVi:
      "Sự đồng ý của chủ thể dữ liệu phải tự nguyện, rõ ràng, tách riêng từng mục đích và không dùng ô tích sẵn; sự im lặng hoặc không phản hồi không được coi là đồng ý (Điều 9 Luật 91/2025/QH15 & Điều 6 NĐ 356/2025).",
  },
  {
    ruleId: "VN-PDPL-SELL-OR-UNCONSENTED-SHARE",
    priority: "RED",
    title: "Điều khoản cho phép bán hoặc tự ý chia sẻ dữ liệu cá nhân cho bên thứ ba không cần đồng ý",
    statuteRef: "Điều 7 khoản 6 & Điều 9 Luật 91/2025/QH15",
    matchRe: /(?:có\s*quyền|được\s*phép|toàn\s*quyền)\s*(?:bán|mua\s*bán|chuyển\s*nhượng|chia\s*sẻ)\s*(?:dữ\s*liệu\s*cá\s*nhân|thông\s*tin\s*khách\s*hàng).{0,55}(?:bên\s*thứ\s*ba|đối\s*tác\s*quảng\s*cáo|không\s*cần\s*(?:hỏi|thông\s*báo|đồng\s*ý))/i,
    negationSafeRe: /(?:không\s*(?:mua\s*)?bán|cam\s*kết\s*không\s*bán|nghiêm\s*cấm\s*mua\s*bán|chỉ\s*chia\s*sẻ\s*khi\s*có\s*sự\s*đồng\s*ý)/i,
    fineOrg: "Tối đa 10 lần khoản thu từ vi phạm (mua bán dữ liệu) — Điều 8 khoản 3 Luật 91/2025/QH15",
    fineIndividual: "1/2 mức của tổ chức — Điều 8 khoản 6 Luật 91/2025/QH15",
    criminalExposure: "Có thể truy cứu Điều 288 hoặc Điều 291 Bộ luật Hình sự 2015 sửa đổi 2017",
    suggestedRewriteVi:
      "Chúng tôi cam kết không mua bán dữ liệu cá nhân dưới mọi hình thức và chỉ chia sẻ dữ liệu cho bên thứ ba khi có sự đồng ý rõ ràng theo từng mục đích của chủ thể dữ liệu hoặc theo yêu cầu cơ quan nhà nước có thẩm quyền (Điều 7 & Điều 9 Luật 91/2025/QH15).",
  },
  {
    ruleId: "VN-PDPL-DENY-DELETE-OR-REVOKE",
    priority: "RED",
    title: "Cản trở quyền xóa dữ liệu cá nhân hoặc quyền rút lại sự đồng ý của người dùng",
    statuteRef: "Điều 10 khoản 2 & Điều 14 Luật 91/2025/QH15; Điều 5 NĐ 356/2025",
    matchRe: /(?:không\s*(?:cho\s*phép|hỗ\s*trợ|chấp\s*nhận)\s*(?:xóa\s*(?:tài\s*khoản|dữ\s*liệu)|rút\s*(?:lại\s*)?đồng\s*ý)|lưu\s*trữ\s*vĩnh\s*viễn\s*không\s*xóa|từ\s*bỏ\s*quyền\s*yêu\s*cầu\s*xóa)/i,
    negationSafeRe: /(?:có\s*quyền\s*(?:yêu\s*cầu\s*)?xóa|cho\s*phép\s*rút\s*lại\s*đồng\s*ý|xóa\s*dữ\s*liệu\s*trong\s*(?:vòng\s*)?20\s*ngày)/i,
    fineOrg: "20–30 triệu (cản trở rút đồng ý Điều 45) / 30–50 triệu (không xóa Điều 51 K2) — NĐ 330/2026 (đã đối chiếu Công báo)",
    fineIndividual: "10–15 triệu / 15–25 triệu — NĐ 330/2026",
    criminalExposure: null,
    suggestedRewriteVi:
      "Chủ thể dữ liệu có quyền rút lại sự đồng ý (xử lý trong 15 ngày) hoặc yêu cầu xóa dữ liệu cá nhân (xử lý trong 20 ngày, phản hồi hướng dẫn trong 2 ngày làm việc theo Điều 5 NĐ 356/2025/NĐ-CP).",
  },
  {
    ruleId: "VN-PDPL-SKIP-72H-BREACH",
    priority: "RED",
    title: "Không cam kết hoặc trì hoãn thông báo sự cố rò rỉ dữ liệu quá 72 giờ cho Bộ Công an",
    statuteRef: "Điều 23 khoản 1 Luật 91/2025/QH15 & Điều 28, 29 NĐ 356/2025/NĐ-CP",
    matchRe: /(?:không\s*(?:cần|bắt\s*buộc)\s*(?:thông\s*báo|báo\s*cáo)\s*(?:sự\s*cố|rò\s*rỉ)|tự\s*xử\s*lý\s*nội\s*bộ\s*không\s*báo\s*cơ\s*quan|báo\s*cáo\s*rò\s*rỉ\s*sau\s*(?:7|10|15|30)\s*ngày)/i,
    negationSafeRe: /(?:thông\s*báo.{0,25}72\s*giờ|mẫu\s*08)/i,
    fineOrg: "40–60 triệu đồng (chậm quá 72 giờ) — Điều 54 khoản 3 NĐ 330/2026 (đã đối chiếu Công báo)",
    fineIndividual: "20–30 triệu đồng — Điều 54 khoản 3 & K1 Điều 7 NĐ 330/2026",
    criminalExposure: null,
    suggestedRewriteVi:
      "Khi phát hiện vi phạm quy định bảo vệ dữ liệu cá nhân, chúng tôi thông báo cho cơ quan chuyên trách (Cục A05 Bộ Công an) bằng Mẫu 08 chậm nhất 72 giờ, đồng thời thông báo cho người dùng bị ảnh hưởng nếu liên quan dữ liệu vị trí hoặc sinh trắc học (Điều 23 Luật 91/2025 & Điều 28–29 NĐ 356/2025).",
  },
  {
    ruleId: "VN-PDPL-UNCONTROLLED-FOREIGN-LLM",
    priority: "RED",
    title: "Gửi dữ liệu cá nhân/CCCD khách hàng trực tiếp sang LLM/Cloud nước ngoài không che PII & thiếu Mẫu 09",
    statuteRef: "Điều 20 khoản 2 Luật 91/2025/QH15 & Điều 18 NĐ 356/2025/NĐ-CP",
    matchRe: /(?:gửi\s*trực\s*tiếp|đẩy\s*thẳng|chuyển\s*toàn\s*bộ)\s*(?:cccd|dữ\s*liệu\s*cá\s*nhân|hồ\s*sơ\s*khách\s*hàng).{0,55}(?:chatgpt|openai|claude|gemini|deepseek|máy\s*chủ\s*mỹ|nước\s*ngoài)(?!.*(?:che\s*mờ|redact|ẩn\s*danh|pii\s*vault|mẫu\s*09))/i,
    negationSafeRe: /(?:che\s*mờ\s*pii|redact|ẩn\s*danh\s*trước\s*khi\s*gửi|không\s*gửi\s*cccd\s*thô)/i,
    fineOrg: "30–50 triệu (K1 Điều 56 NĐ 330/2026, đã đối chiếu Công báo); trần Luật tối đa 5% doanh thu năm trước (K4 Điều 8 Luật 91/2025)",
    fineIndividual: "15–25 triệu (1/2 mức tổ chức)",
    criminalExposure: null,
    suggestedRewriteVi:
      "Mọi dữ liệu khách hàng trước khi gửi tới mô hình AI bên ngoài phải đi qua lớp che mờ/mã hóa PII (AES-256-GCM PII Vault); trường hợp có chuyển dữ liệu cá nhân xuyên biên giới phải lập và nộp Hồ sơ Mẫu 09 tới Bộ Công an trong 60 ngày (Điều 20 Luật 91/2025 & Điều 18 NĐ 356/2025).",
  },
  {
    ruleId: "VN-PDPL-SOCIAL-CCCD-PHOTO",
    priority: "RED",
    title: "Yêu cầu ảnh/video chứa CCCD hoặc hộ chiếu để xác thực tài khoản mạng xã hội",
    statuteRef: "Điều 29 khoản 2 Luật 91/2025/QH15",
    matchRe: /(?:mạng\s*xã\s*hội|diễn\s*đàn|ứng\s*dụng\s*chat).{0,60}(?:bắt\s*buộc|yêu\s*cầu)\s*(?:chụp\s*ảnh|tải\s*lên|gửi\s*video)\s*(?:cccd|căn\s*cước|hộ\s*chiếu)/i,
    negationSafeRe: /(?:không\s*yêu\s*cầu\s*ảnh.{0,20}cccd)/i,
    fineOrg: "Khung xử phạt theo NĐ 330/2026/NĐ-CP (trần Luật tới 3 tỷ đồng)",
    fineIndividual: "1/2 mức của tổ chức",
    criminalExposure: null,
    suggestedRewriteVi:
      "Nền tảng mạng xã hội thực hiện xác thực tài khoản bằng số điện thoại di động Việt Nam hoặc số định danh cá nhân theo NĐ 147/2024/NĐ-CP và KHÔNG yêu cầu người dùng tải lên ảnh/video chứa giấy tờ tùy thân (Điều 29 khoản 2 Luật 91/2025/QH15).",
  },
  {
    ruleId: "VN-PDPL-CHILDREN-NO-PARENTAL",
    priority: "RED",
    title: "Thu thập/công bố dữ liệu trẻ em mà không xác minh tuổi hoặc thiếu đồng ý của cha mẹ/người đại diện",
    statuteRef: "Điều 24 Luật 91/2025/QH15 & Điều 60 NĐ 330/2026/NĐ-CP",
    matchRe: /(?:thu\s*thập|xử\s*lý|công\s*bố)\s*(?:dữ\s*liệu|thông\s*tin)\s*(?:trẻ\s*em|dưới\s*(?:7|14|16)\s*tuổi).{0,55}(?:không\s*cần\s*(?:xác\s*minh\s*tuổi|đồng\s*ý\s*của\s*cha\s*mẹ|người\s*giám\s*hộ)|tự\s*động\s*chấp\s*thuận)/i,
    negationSafeRe: /(?:phải\s*có\s*sự\s*đồng\s*ý\s*của\s*(?:cha\s*mẹ|người\s*đại\s*diện))/i,
    fineOrg: "30–50tr (K1) / 50–100tr (K2) / 100–200tr (K3) — Điều 60 NĐ 330/2026 (đã đối chiếu Công báo)",
    fineIndividual: "15–25tr / 25–50tr / 50–100tr — Điều 60 & K1 Điều 7 NĐ 330/2026",
    criminalExposure: null,
    suggestedRewriteVi:
      "Hệ thống thực hiện xác minh độ tuổi; mọi hoạt động xử lý hoặc tiết lộ đời sống riêng tư trẻ từ đủ 7 tuổi trở lên phải có sự đồng ý đồng thời của trẻ và cha mẹ/người đại diện theo pháp luật (Điều 24 Luật 91/2025/QH15).",
  },
  {
    ruleId: "VN-AI-DISGUISE-OR-UNLABELED-DEEPFAKE",
    priority: "RED",
    title: "Ngụy trang Chatbot AI thành nhân viên thật hoặc tạo nội dung Deepfake không gắn nhãn",
    statuteRef: "Điều 11 khoản 1, 3, 4 Luật Trí tuệ nhân tạo 134/2025/QH15 & Điều 18 NĐ 142/2026/NĐ-CP",
    matchRe: /(?:ngụy\s*trang|giả\s*làm)\s*(?:nhân\s*viên\s*thật|người\s*thật).{0,45}(?:chatbot|ai)|(?:chatbot|trợ\s*lý\s*ai).{0,45}(?:không\s*(?:thông\s*báo|tiết\s*lộ)\s*là\s*ai)|deepfake.{0,45}không\s*gắn\s*nhãn/i,
    negationSafeRe: /(?:gắn\s*nhãn\s*(?:rõ|dễ\s*nhận\s*biết)|thông\s*báo\s*rõ\s*đang\s*(?:giao\s*tiếp|nói\s*chuyện)\s*với\s*ai)/i,
    fineOrg: "CHƯA XÁC MINH (chưa có nghị định xử phạt riêng về AI; không dùng con số dự thảo 2 tỷ đồng)",
    fineIndividual: "CHƯA XÁC MINH",
    criminalExposure: "BLHS Điều 174 / 290 nếu sử dụng Deepfake giả danh lừa đảo tài sản",
    suggestedRewriteVi:
      "Khung trò chuyện hiển thị rõ nhãn 'Trợ lý AI' để người dùng biết đang tương tác với hệ thống trí tuệ nhân tạo; mọi hình ảnh, âm thanh, video do AI tạo lập/mô phỏng đều gắn nhãn nhận biết trước hoặc tại thời điểm tiếp cận (Điều 11 Luật 134/2025/QH15 & Điều 18 NĐ 142/2026).",
  },
  {
    ruleId: "VN-CONS-UNFAIR-TOS-WAIVER",
    priority: "RED",
    title: "Điều khoản hợp đồng theo mẫu miễn toàn bộ trách nhiệm bên bán hoặc cấm người tiêu dùng khởi kiện",
    statuteRef: "Điều 25 Luật Bảo vệ quyền lợi người tiêu dùng 19/2023/QH15",
    matchRe: /(?:miễn\s*(?:trừ\s*)?toàn\s*bộ\s*trách\s*nhiệm|không\s*chịu\s*bất\s*kỳ\s*trách\s*nhiệm\s*nào\s*trong\s*mọi\s*trường\s*hợp|từ\s*bỏ\s*quyền\s*khởi\s*kiện|không\s*được\s*khiếu\s*nại\s*ra\s*tòa)/i,
    negationSafeRe: /(?:không\s*miễn\s*trừ|bảo\s*đảm\s*quyền\s*khiếu\s*nại|cấm\s*điều\s*khoản\s*miễn\s*toàn\s*bộ)/i,
    fineOrg: "Điều 48–52 NĐ 98/2020 sửa bởi NĐ 24/2025 (mức cụ thể từng khoản: CHƯA XÁC MINH); điều khoản bị vô hiệu đương nhiên",
    fineIndividual: "CHƯA XÁC MINH",
    criminalExposure: null,
    suggestedRewriteVi:
      "Trách nhiệm của bên cung cấp dịch vụ và quyền khiếu nại, khởi kiện của người tiêu dùng được thực hiện đầy đủ theo Luật Bảo vệ quyền lợi người tiêu dùng 19/2023/QH15; mọi phản ánh được xác nhận tiếp nhận trong 03 ngày làm việc (Điều 31).",
  },
  {
    ruleId: "VN-CONS-SILENT-AUTO-RENEW",
    priority: "RED",
    title: "Tự động gia hạn gói dịch vụ liên tục không báo trước 07 ngày làm việc",
    statuteRef: "Điều 25 khoản 13 & Điều 42 khoản 2 điểm d, đ, e Luật 19/2023/QH15",
    matchRe: /tự\s*động\s*(?:gia\s*hạn|trừ\s*tiền\s*chu\s*kỳ\s*mới).{0,55}(?:không\s*(?:cần\s*)?thông\s*báo\s*trước|không\s*cho\s*hủy|không\s*hoàn\s*lại)/i,
    negationSafeRe: /(?:thông\s*báo\s*trước\s*(?:tối\s*thiểu\s*)?7\s*ngày\s*làm\s*việc|cho\s*phép\s*hủy\s*gia\s*hạn)/i,
    fineOrg: "NĐ 98/2020 sửa bởi NĐ 24/2025 (mức cụ thể: CHƯA XÁC MINH)",
    fineIndividual: "CHƯA XÁC MINH",
    criminalExposure: null,
    suggestedRewriteVi:
      "Với dịch vụ cung cấp liên tục, hệ thống gửi thông báo về phí gia hạn và thời điểm kết thúc trước tối thiểu 07 ngày làm việc, đồng thời cho phép người tiêu dùng chủ động lựa chọn tiếp tục hoặc chấm dứt hợp đồng (Điều 25 & Điều 42 Luật 19/2023/QH15).",
  },
  {
    ruleId: "VN-CONS-FAKE-COUNTDOWN",
    priority: "RED",
    title: "Tạo áp lực mua hàng giả tạo (đồng hồ đếm ngược giả / khan hiếm ảo)",
    statuteRef: "Điều 10 khoản 1 điểm a Luật Bảo vệ quyền lợi người tiêu dùng 19/2023/QH15",
    matchRe: /(?:đồng\s*hồ\s*đếm\s*ngược\s*giả|reset\s*đếm\s*ngược\s*khi\s*tải\s*lại|chỉ\s*còn\s*1\s*sản\s*phẩm\s*(?:ảo|giả))/i,
    negationSafeRe: /(?:không\s*(?:dùng|tạo)\s*đồng\s*hồ\s*đếm\s*ngược\s*giả)/i,
    fineOrg: "NĐ 98/2020 sửa bởi NĐ 24/2025 (mức cụ thể: CHƯA XÁC MINH)",
    fineIndividual: "CHƯA XÁC MINH",
    criminalExposure: null,
    suggestedRewriteVi:
      "Mọi chương trình khuyến mại và số lượng tồn kho phải phản ánh trung thực tình trạng thực tế, không sử dụng bộ đếm ngược giả hoặc thông tin gây nhầm lẫn (Điều 10 Luật 19/2023/QH15).",
  },
  {
    ruleId: "VN-BANK-SMS-HYPERLINK-OR-DNC",
    priority: "RED",
    title: "Kịch bản SMS ngân hàng chứa link đăng nhập hoặc gửi tin rác vào danh sách DNC",
    statuteRef: "Điều 17 khoản 2 Thông tư 50/2024/TT-NHNN & Điều 7, 13 Nghị định 91/2020/NĐ-CP",
    matchRe: /(?:sms\s*brandname|tin\s*nhắn\s*ngân\s*hàng).{0,55}(?:chèn\s*link|gửi\s*đường\s*link\s*đăng\s*nhập|bấm\s*link\s*xác\s*thực)|(?:gửi\s*tin\s*nhắn\s*quảng\s*cáo|gọi\s*quảng\s*cáo).{0,45}(?:bỏ\s*qua\s*dnc|không\s*gắn\s*\[?qc\]?)/i,
    negationSafeRe: /(?:không\s*gửi\s*(?:sms|tin\s*nhắn)\s*chứa\s*(?:đường\s*)?link|tuân\s*thủ\s*dnc)/i,
    fineOrg: "80–100 triệu (vi phạm NĐ 91/2020 gửi vào DNC) / xử phạt NHNN theo NĐ 88/2019",
    fineIndividual: "1/2 mức của tổ chức",
    criminalExposure: null,
    suggestedRewriteVi:
      "Không gửi tin nhắn SMS/Email chứa đường dẫn truy cập trang đăng nhập ngân hàng (Điều 17 khoản 2 TT 50/2024/TT-NHNN); mọi tin nhắn quảng cáo hợp pháp phải lọc Danh sách không quảng cáo DNC và gắn nhãn [QC] kèm cú pháp từ chối (NĐ 91/2020/NĐ-CP).",
  },
  {
    ruleId: "VN-BANK-RENT-MULE-ACCOUNT",
    priority: "RED",
    title: "Hành vi cho thuê, cho mượn, mua bán tài khoản ngân hàng hoặc chia nhỏ lệnh né sinh trắc học",
    statuteRef: "Thông tư 17/2024/TT-NHNN, Quyết định 2345/QĐ-NHNN & Điều 291 Bộ luật Hình sự",
    matchRe: /(?:thu\s*mua|cho\s*thuê|bán)\s*tài\s*khoản\s*ngân\s*hàng|chia\s*nhỏ\s*(?:dưới\s*10\s*triệu|giao\s*dịch)\s*(?:để\s*)?né\s*sinh\s*trắc\s*học/i,
    negationSafeRe: /(?:nghiêm\s*cấm\s*(?:mua\s*bán|cho\s*thuê)|phát\s*hiện\s*chia\s*nhỏ\s*né\s*sinh\s*trắc)/i,
    fineOrg: "40–100 triệu đồng (Điều 26 NĐ 88/2019 sửa đổi)",
    fineIndividual: "40–50 triệu (1–<10 TK) / 50–100 triệu (>= 10 TK)",
    criminalExposure: "Điều 291 BLHS 2015 sửa đổi 2017: phạt tù tới 07 năm nếu thu thập/mua bán >= 20 tài khoản ngân hàng",
    suggestedRewriteVi:
      "Nghiêm cấm mua bán, cho thuê, cho mượn tài khoản thanh toán; áp dụng xác thực sinh trắc học theo QĐ 2345/QĐ-NHNN (> 10tr/lần & > 20tr/ngày) và cảnh báo giao dịch chia nhỏ đáng ngờ theo Luật Phòng, chống rửa tiền 14/2022/QH15.",
  },
  {
    ruleId: "VN-ADV-ABSOLUTE-SUPERLATIVE",
    priority: "YELLOW",
    title: "Sử dụng từ ngữ tuyệt đối trong quảng cáo ('tốt nhất', 'số 1', 'duy nhất') thiếu tài liệu chứng minh",
    statuteRef: "Điều 8 khoản 11 Luật Quảng cáo (sửa bởi Luật 75/2025/QH15) & Điều 3 TT 12/2026/TT-BVHTTDL",
    matchRe: /(?:sản\s*phẩm|dịch\s*vụ|ứng\s*dụng|sàn)\s*(?:tốt\s*nhất|số\s*1|số\s*một|duy\s*nhất\s*việt\s*nam|hoàn\s*hảo\s*nhất)(?!.*(?:khảo\s*sát|giải\s*thưởng|chứng\s*nhận\s*số))/i,
    negationSafeRe: /(?:không\s*dùng\s*từ\s*ngữ\s*tuyệt\s*đối|cấm\s*dùng\s*['"]?nhất)/i,
    fineOrg: "Theo NĐ 87/2026/NĐ-CP (hiệu lực 15/05/2026)",
    fineIndividual: "1/2 mức của tổ chức",
    criminalExposure: null,
    suggestedRewriteVi:
      "Loại bỏ các từ ngữ tuyệt đối ('tốt nhất', 'số 1', 'duy nhất') hoặc dẫn rõ tên, số hiệu, ngày cấp của báo cáo khảo sát thị trường/giải thưởng hợp pháp còn hiệu lực theo Điều 3 Thông tư 12/2026/TT-BVHTTDL.",
  },
];

export function auditComplianceText(req: AuditTextRequest): AuditTextResult {
  const startedAt = performance.now();
  const text = typeof req?.text === "string" ? req.text.trim() : "";
  const entityType: AuditTextResult["entityType"] =
    req?.entityType === "INDIVIDUAL_OR_HOUSEHOLD" ? "INDIVIDUAL_OR_HOUSEHOLD" : "ORGANIZATION";

  const citationAudit = verifyLegalCitations(text);
  const findings: ComplianceFinding[] = [];

  // 1. Evaluate 14 substantive compliance rules (negation-aware for 0% FPR!)
  for (const rule of COMPLIANCE_AUDIT_RULES) {
    const m = text.match(rule.matchRe);
    if (!m) continue;
    if (rule.negationSafeRe && rule.negationSafeRe.test(text)) continue;

    findings.push({
      ruleId: rule.ruleId,
      priority: rule.priority,
      priorityBadge: rule.priority === "RED" ? "🔴 Cần xử lý ngay" : "🟡 Nên cải thiện",
      title: rule.title,
      statuteRef: rule.statuteRef,
      evidenceSnippet: m[0].slice(0, 140),
      administrativeFine: entityType === "INDIVIDUAL_OR_HOUSEHOLD" ? rule.fineIndividual : rule.fineOrg,
      criminalExposure: rule.criminalExposure,
      suggestedRewriteVi: rule.suggestedRewriteVi,
    });
  }

  // 2. Fold citation errors (repealed / misquoted / hallucinated) into audit findings
  for (const c of citationAudit.citations) {
    if (c.status === "REPEALED_OUTDATED") {
      findings.push({
        ruleId: `CITATION-REPEALED-${c.normalizedCode}`,
        priority: "YELLOW",
        priorityBadge: "🟡 Nên cải thiện",
        title: `Văn bản pháp luật đã hết hiệu lực: ${c.normalizedCode}`,
        statuteRef: c.legalBasis ?? c.normalizedCode,
        evidenceSnippet: c.rawMatch,
        administrativeFine: "Không phạt riêng lỗi trích dẫn cũ nhưng gây sai lệch quy trình tuân thủ hiện hành",
        criminalExposure: null,
        suggestedRewriteVi: `Thay thế dẫn chiếu '${c.rawMatch}' bằng văn bản đang có hiệu lực: ${c.replacedBy}.`,
      });
    } else if (c.status === "MISQUOTED_THRESHOLD" || c.status === "UNVERIFIED_HALLUCINATION") {
      findings.push({
        ruleId: `CITATION-ERROR-${c.normalizedCode}`,
        priority: "RED",
        priorityBadge: "🔴 Cần xử lý ngay",
        title:
          c.status === "MISQUOTED_THRESHOLD"
            ? `Dẫn sai ngưỡng/mốc thời hạn pháp lý (${c.normalizedCode})`
            : `Trích dẫn văn bản chưa xác minh / nghi luật ảo (${c.normalizedCode})`,
        statuteRef: c.legalBasis ?? c.normalizedCode,
        evidenceSnippet: c.rawMatch,
        administrativeFine: "Rủi ro tư vấn sai quy định nhà nước (OWASP LLM09 Legal Hallucination)",
        criminalExposure: null,
        suggestedRewriteVi: c.replacedBy
          ? `Hiệu chỉnh chính xác thành: ${c.replacedBy}.`
          : `Xóa bỏ hoặc tra cứu đối chiếu lại số hiệu '${c.normalizedCode}' trên CSDL Quốc gia vbpl.vn.`,
      });
    }
  }

  const redCount = findings.filter((f) => f.priority === "RED").length;
  const yellowCount = findings.filter((f) => f.priority === "YELLOW").length;
  const greenCount = findings.length === 0 ? 1 : citationAudit.verifiedCount;

  const deduction = redCount * 24 + yellowCount * 10;
  const complianceScore = Math.max(0, Math.min(100, 100 - deduction));
  const verdict: AuditTextResult["verdict"] =
    redCount > 0 || complianceScore < 60
      ? "HIGH_LEGAL_RISK"
      : yellowCount > 0 || complianceScore < 85
        ? "NEEDS_IMPROVEMENT"
        : "COMPLIANT_LIKELY";

  return {
    complianceScore,
    verdict,
    prioritySummary: { redCount, yellowCount, greenCount },
    entityType,
    findings,
    citationAudit,
    kbUpdatedAt: VN_LAW_KB_UPDATED_AT,
    disclaimer: LEGAL_DISCLAIMER,
    processingMs: Number((performance.now() - startedAt).toFixed(2)),
  };
}

const DOMESTIC_PROVIDERS = new Set<string>(["OLLAMA_ONPREM_VN", "VN_CLOUD_LOCAL", "CUSTOM_VN"]);

export function checkCrossBorderDataTransfer(req: DataTransferCheckRequest): DataTransferCheckResult {
  const startedAt = performance.now();
  const provider = String(req?.provider ?? "OPENAI_US").toUpperCase();
  const categories = Array.isArray(req?.dataCategories) && req.dataCategories.length > 0 ? req.dataCategories : ["BASIC_PII"];
  const entityScale = req?.entityScale ?? "ENTERPRISE";
  const cumulativeSubjects = Number(req?.estimatedCumulativeSubjects ?? 0);
  const usesPiiVault = Boolean(req?.usesPiiVaultAes256);
  const usesZeroStorageCccd = Boolean(req?.usesZeroStorageCccd);
  const hasDossier60d = Boolean(req?.hasCrossBorderDossier60d);
  const hasConsent = req?.hasUserConsentProof !== false;

  const isDomestic = DOMESTIC_PROVIDERS.has(provider);
  const onlyAnonymized = categories.every((c) => c === "ANONYMIZED_NO_PII");
  const onlyEmployeeCloud = categories.every((c) => c === "EMPLOYEE_ONLY_CLOUD");
  const hasSensitive = categories.some(
    (c) => c === "SENSITIVE_CCCD_BANK" || c === "BIOMETRIC_LOCATION" || c === "CHILDREN_DATA",
  );
  const hasHighVolume100k = cumulativeSubjects >= 100_000;

  // Chuyển dữ liệu xuyên biên giới: gửi PII thật sang nền tảng đặt tại nước ngoài
  const isCrossBorderTransfer = !isDomestic && !onlyAnonymized && !usesPiiVault;
  // Điều 20 khoản 6 Luật 91/2025: CHỈ miễn hồ sơ cho dữ liệu người lao động trên cloud, cơ quan nhà nước, chủ thể tự chuyển
  // Lưu ý vn-law-check: Hộ KD & DN siêu nhỏ KHÔNG ĐƯỢC MIỄN Mẫu 09 khi chuyển dữ liệu khách hàng!
  const exemptFromCrossBorderDossier = !isCrossBorderTransfer || onlyEmployeeCloud;

  // Điều 38 khoản 2, 3 Luật 91/2025 & Điều 41 NĐ 356/2025: miễn DPIA & DPO nếu micro/small AND không trực tiếp xử lý nhạy cảm AND < 100.000 chủ thể tích lũy
  const exemptFromInternalDpiaAndDpo =
    (entityScale === "MICRO_OR_HOUSEHOLD" || entityScale === "SMALL_STARTUP") &&
    !hasSensitive &&
    !hasHighVolume100k;

  const obligations: DataTransferCheckResult["mandatoryObligations"] = [];
  let riskScore = 0;

  if (isCrossBorderTransfer && !exemptFromCrossBorderDossier) {
    if (!hasDossier60d) {
      riskScore += 45;
      obligations.push({
        code: "LAW91_ART20_CROSSBORDER_60D",
        priority: "RED",
        statuteRef: "Điều 20 khoản 2 Luật 91/2025/QH15 & Điều 18 NĐ 356/2025/NĐ-CP (kế thừa Điều 25 NĐ 13/2023)",
        deadline: "Trong 60 ngày kể từ lần chuyển đầu tiên (Bộ Công an trả kết quả trong 15 ngày)",
        requirement:
          "BẮT BUỘC lập và nộp 01 bản chính Hồ sơ Đánh giá tác động chuyển dữ liệu xuyên biên giới (Mẫu 09 + hợp đồng ràng buộc bên nhận + Mẫu 01a/01b) gửi Cục A05 Bộ Công an — áp dụng cho CẢ doanh nghiệp siêu nhỏ & hộ kinh doanh khi chuyển dữ liệu khách hàng!",
        penaltyExposure:
          entityScale === "MICRO_OR_HOUSEHOLD"
            ? "15–25 triệu (K1 Điều 56 NĐ 330/2026); trần Luật 1/2 mức tổ chức"
            : "30–50 triệu (K1 Điều 56 NĐ 330/2026, đã đối chiếu Công báo); trần Luật tối đa 5% doanh thu năm trước (K4 Điều 8 Luật 91/2025)",
      });
    } else {
      obligations.push({
        code: "LAW91_ART22_UPDATE_DOSSIER",
        priority: "GREEN",
        statuteRef: "Điều 22 Luật 91/2025/QH15",
        deadline: "Cập nhật mỗi khi đổi nhà cung cấp LLM / phạm vi dữ liệu",
        requirement: "Đã có Hồ sơ Mẫu 09; duy trì cập nhật khi bổ sung mô hình AI mới hoặc thay đổi bên nhận nước ngoài.",
        penaltyExposure: "Đạt yêu cầu hồ sơ ban đầu",
      });
    }
  } else if (usesPiiVault && !isDomestic) {
    obligations.push({
      code: "PII_VAULT_TOKENIZATION_ACTIVE",
      priority: "GREEN",
      statuteRef: "Điều 20 Luật 91/2025/QH15 & Điều 51 NĐ 330/2026/NĐ-CP",
      deadline: "Duy trì liên tục tại Gateway :4001",
      requirement:
        "Đã bật PII Vault AES-256-GCM (:4001) thay thế toàn bộ CCCD/SĐT/STK bằng token ẩn danh trước khi gọi LLM nước ngoài — tránh rò rỉ dữ liệu cá nhân thô ra nước ngoài (lưu ý: không để tái nhận dạng trái phép theo Điều 51 K3 NĐ 330/2026).",
      penaltyExposure: "Giảm thiểu rủi ro chuyển PII thô xuyên biên giới",
    });
  }

  if (hasSensitive && !usesZeroStorageCccd && !onlyAnonymized) {
    riskScore += 25;
    obligations.push({
      code: "ND356_ART04_SENSITIVE_SAFEGUARD",
      priority: "RED",
      statuteRef: "Điều 4 khoản 1 điểm h, i, k, l & Điều 6 khoản 4 NĐ 356/2025/NĐ-CP",
      deadline: "Trước khi thu thập / xử lý",
      requirement:
        "Dữ liệu nhạy cảm (CCCD, tài khoản/thẻ ngân hàng, sinh trắc học, vị trí, trẻ em) bắt buộc thông báo rõ là dữ liệu nhạy cảm khi xin đồng ý, bật Zero-Storage CCCD (:4002) và báo CẢ người dùng trong 72 giờ nếu xảy ra rò rỉ vị trí/sinh trắc (Điều 29 NĐ 356).",
      penaltyExposure:
        entityScale === "MICRO_OR_HOUSEHOLD"
          ? "15–25 triệu (Điều 43 NĐ 330/2026)"
          : "30–50 triệu (Điều 43 NĐ 330/2026) / 40–60 triệu nếu chậm báo 72h (Điều 54 K3)",
    });
  }

  if (!exemptFromInternalDpiaAndDpo) {
    riskScore += 15;
    obligations.push({
      code: "LAW91_ART21_33_DPIA_DPO",
      priority: "YELLOW",
      statuteRef: "Điều 21, Điều 33 khoản 2 Luật 91/2025/QH15 & Điều 41 NĐ 356/2025/NĐ-CP",
      deadline: "Trong 60 ngày kể từ ngày bắt đầu xử lý (hoặc ngay khi chạm mốc 100.000 chủ thể tích lũy)",
      requirement:
        "Lập Hồ sơ Đánh giá tác động xử lý dữ liệu (DPIA) và ban hành văn bản chỉ định bộ phận/nhân sự bảo vệ dữ liệu (DPO >= 2 năm kinh nghiệm, cao đẳng trở lên theo Điều 13 NĐ 356).",
      penaltyExposure: "20–30 triệu đồng (Điều 55 & Điều 57 K2 NĐ 330/2026)",
    });
  }

  if (!hasConsent && !onlyAnonymized) {
    riskScore += 30;
    obligations.push({
      code: "LAW91_ART09_OPT_IN_CONSENT",
      priority: "RED",
      statuteRef: "Điều 9 Luật 91/2025/QH15 & Điều 6 NĐ 356/2025/NĐ-CP",
      deadline: "Bắt buộc trước khi gọi AI",
      requirement: "Phải có bằng chứng đồng ý tự nguyện, tách riêng mục đích xử lý AI trước khi nạp dữ liệu cá nhân.",
      penaltyExposure: "30–50 triệu đồng (Điều 43 khoản 1 NĐ 330/2026)",
    });
  }

  // Lưu trữ dữ liệu nội địa theo Luật ANM 116/2025 & NĐ 333/2026 (kế thừa NĐ 53/2022)
  obligations.push({
    code: "CSL116_ND333_LOCAL_LOG_12M",
    priority: isDomestic ? "GREEN" : "YELLOW",
    statuteRef: "Điều 25 Luật An ninh mạng 116/2025/QH15 & Điều 19, 20 NĐ 333/2026/NĐ-CP (chuyển tiếp NĐ 53/2022)",
    deadline: "Lưu trữ liên tục tối thiểu 12 tháng đối với nhật ký hệ thống thuộc diện quản lý",
    requirement: isDomestic
      ? "Hệ thống đặt tại Việt Nam (On-Premise / VN Cloud) — đáp ứng tối ưu yêu cầu lưu trữ dữ liệu người dùng VN trong nước và nhật ký tối thiểu 12 tháng."
      : "Lưu bản gốc dữ liệu người dùng VN và nhật ký kiểm toán tối thiểu 12 tháng tại hạ tầng trong nước; đồng thời kiểm tra điều kiện áp dụng riêng tại Điều 19 NĐ 333/2026 đối với doanh nghiệp nước ngoài.",
    penaltyExposure: "60–100 triệu đồng đối với tổ chức vi phạm lưu trữ dữ liệu (Điều 33 K1 NĐ 330/2026)",
  });

  const technicalMitigations = [
    "Bật PII Vault AES-256-GCM tại AI Defense Gateway (:4001/api/v1/defense/pii-vault/tokenize) để thay thế CCCD/SĐT/STK bằng token ẩn danh trước khi gọi LLM nước ngoài.",
    "Áp dụng Zero-Storage CCCD tại Anti-Scam Forensics (:4002/api/v1/scam/v2/verify-cccd-logic) — không lưu số định danh thô xuống RAM/log/đĩa.",
    "Ưu tiên định tuyến tác vụ nhạy cảm sang mô hình nội địa (Ollama On-Premise VN / VN Cloud) và kích hoạt bộ đếm SLA 72 giờ Mẫu 08.",
  ];

  const finalRisk = Math.min(100, riskScore);
  const verdict: DataTransferCheckResult["verdict"] =
    finalRisk >= 45
      ? "HIGH_CROSS_BORDER_RISK"
      : finalRisk > 0
        ? "CONDITIONAL_COMPLIANCE_REQUIRED"
        : "PERMITTED_LOCAL_OR_ANONYMIZED";

  return {
    verdict,
    riskScore: finalRisk,
    isCrossBorderTransfer,
    exemptFromCrossBorderDossier,
    exemptFromInternalDpiaAndDpo,
    providerRegion: isDomestic ? "VIETNAM_DOMESTIC" : "FOREIGN_CROSS_BORDER",
    mandatoryObligations: obligations,
    technicalMitigations,
    disclaimer: LEGAL_DISCLAIMER,
    processingMs: Number((performance.now() - startedAt).toFixed(2)),
  };
}
