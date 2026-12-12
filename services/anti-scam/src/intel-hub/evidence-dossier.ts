import type { ReceiptForensicsResponse, RiskLevel, ScamCategory, ScamMessageAnalyzeRequest } from "@hackathon/contracts";
import {
  type AuditChainEntry,
  analyzeScamMessageBaseline,
  appendAuditEntry,
  canonicalJson,
  clampRiskScore,
  inspectPhishingUrl,
  maskAccountNumber,
  maskCccd,
  maskEmail,
  maskPhone,
  normalizeForRules,
  redactPiiForLlm,
  riskLevelFromScore,
  sha256HexSync,
  verifyAuditChain,
} from "@hackathon/security-core";
import { IntelInputError, lookupIndicator } from "./community-threat-registry";
import { type TransferEvaluateRequest, evaluateTransfer } from "./mule-velocity-shield";

/**
 * Hồ sơ chứng cứ số hỗ trợ người dân tố giác lừa đảo mạng (gửi A05 / C02 / Công an địa phương).
 * PII được che trước khi vào hồ sơ; mỗi bằng chứng là một mắt xích trong chuỗi băm SHA-256.
 */

export interface EvidenceDossierRequest {
  victim?: { fullName?: string; phone?: string; cccd?: string; accountNumber?: string; email?: string };
  narrative?: string;
  lossAmountVnd?: number;
  /** source = VICTIM_STATEMENT khi text là lời kể của người tố giác, không phải tin nhắn của kẻ gian. */
  message?: { text: string; source?: "MESSAGE" | "VICTIM_STATEMENT"; channel?: ScamMessageAnalyzeRequest["channel"]; receivedAt?: string };
  phishing?: { urlOrText: string; accessedAt?: string };
  /** Kết quả trả về từ /api/v1/scam/analyze-receipt. */
  receipt?: { result: ReceiptForensicsResponse; fileName?: string; receivedAt?: string };
  transfer?: TransferEvaluateRequest;
  /** STK / SĐT / URL của nghi phạm; chỉ lưu bản che và mã băm. */
  suspectIndicators?: string[];
}

export type EvidenceKind = "SCAM_MESSAGE" | "VICTIM_STATEMENT" | "TYPOSQUATTING_URL" | "RECEIPT_EXIF_ELA" | "SMURFING_TRANSFER" | "THREAT_INTEL_MATCH";

export interface EvidenceItem {
  id: string;
  kind: EvidenceKind;
  title: string;
  occurredAt: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: string[];
  maskedExcerpt: string | null;
  /** Băm của nội dung gốc để cơ quan điều tra đối chiếu với bản gốc người tố giác giữ. */
  originalSha256: string | null;
}

export interface DossierContent {
  dossierId: string;
  createdAt: string;
  category: ScamCategory;
  riskScore: number;
  riskLevel: RiskLevel;
  victim: {
    fullName: string | null;
    phone: string | null;
    cccd: string | null;
    accountNumber: string | null;
    email: string | null;
  };
  narrative: string | null;
  lossAmountVnd: number | null;
  timeline: { timestamp: string; event: string }[];
  evidence: EvidenceItem[];
  legalBasis: { article: string; title: string; relevance: string }[];
  disclaimer: string;
}

export interface EvidenceDossier {
  content: DossierContent;
  seal: { algorithm: "SHA-256"; contentHash: string; sealHash: string; auditChain: AuditChainEntry[] };
  markdown: string;
}

const MAX_TEXT = 10_000;
const MAX_NAME = 100;
const MAX_INDICATORS = 20;

const LEGAL_BASIS: DossierContent["legalBasis"] = [
  {
    article: "Điều 174 Bộ luật Hình sự 2015 (sửa đổi, bổ sung 2017)",
    title: "Tội lừa đảo chiếm đoạt tài sản",
    relevance: "Dùng thủ đoạn gian dối để chiếm đoạt tài sản của người khác.",
  },
  {
    article: "Điều 290 Bộ luật Hình sự 2015 (sửa đổi, bổ sung 2017)",
    title: "Tội sử dụng mạng máy tính, mạng viễn thông, phương tiện điện tử thực hiện hành vi chiếm đoạt tài sản",
    relevance:
      "Áp dụng khi hành vi không thuộc trường hợp quy định tại Điều 173 và Điều 174; việc định tội do cơ quan tiến hành tố tụng quyết định.",
  },
];

const DISCLAIMER =
  "Hồ sơ do hệ thống tự động tổng hợp để hỗ trợ người tố giác, không phải văn bản của cơ quan nhà nước và không phải kết luận giám định. " +
  "Người tố giác cần giữ bản gốc (tin nhắn, ảnh, sao kê) và cung cấp thông tin đầy đủ trực tiếp cho cơ quan công an.";

function readText(value: unknown, field: string): string {
  if (typeof value !== "string" || !value.trim() || value.length > MAX_TEXT) {
    throw new IntelInputError("INVALID_FIELD", `Trường '${field}' phải là chuỗi 1-${MAX_TEXT} ký tự.`);
  }
  return value;
}

function readOptionalText(value: unknown, field: string): string | null {
  return value === undefined || value === null || value === "" ? null : readText(value, field);
}

function readTime(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  const time = typeof value === "string" ? Date.parse(value) : Number.NaN;
  if (Number.isNaN(time)) throw new IntelInputError("INVALID_TIMESTAMP", `Trường '${field}' phải là chuỗi ISO 8601 hợp lệ.`);
  return new Date(time).toISOString();
}

function assertObject(value: unknown, field: string): void {
  if (value !== undefined && (value === null || typeof value !== "object" || Array.isArray(value))) {
    throw new IntelInputError("INVALID_FIELD", `Trường '${field}' phải là object.`);
  }
}

const maskName = (name: string) =>
  name.trim().split(/\s+/).map((word) => `${[...word][0]}***`).join(" ");

// Core trả nguyên giá trị khi sai định dạng, nên giá trị không che được phải bị ẩn hẳn.
function maskOrHide(value: string | null, mask: (v: string) => string): string | null {
  if (value === null) return null;
  const masked = mask(value);
  return masked === value ? "***" : masked;
}

const digitsOnly = (text: string) => text.replace(/\D/g, "");

/** redactPiiForLlm bỏ sót số có dấu cách/chấm và số đứng trước "đồng ý", "k", "tr"; xử lý trước tại đây. */
function buildMasker(victimName: string | null): (text: string) => string {
  const nameRe = victimName
    ? new RegExp(
        normalizeForRules(victimName)
          .trim()
          .split(/\s+/)
          .map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
          .join("\\s+"),
        "giu",
      )
    : null;
  return (text) => {
    let out = normalizeForRules(text)
      .replace(/(?<!\d)0\d{2}(?:[ .-]\d{3}){3}(?!\d)/g, digitsOnly)
      .replace(/(?<!\d)(?:\+?84|0)[ .-]?\d{2,3}[ .-]?\d{3}[ .-]?\d{3,4}(?!\d)/g, (m) => digitsOnly(m).replace(/^84/, "0"))
      .replace(/(?<!\d)\d{4}(?:[ .-]\d{4}){2,3}(?:[ .-]\d{1,3})?(?!\d)/g, digitsOnly)
      .replace(/(?<!\d)0\d{8,18}(?!\d)/g, (m) =>
        m.length === 10 ? maskPhone(m) : m.length === 12 ? maskCccd(m) : maskAccountNumber(m),
      );
    if (nameRe && victimName) out = out.replace(nameRe, maskName(victimName));
    return redactPiiForLlm(out).sanitizedText;
  };
}

// Link lừa đảo trong hồ sơ không được bấm nhầm.
const defang = (text: string) => text.replace(/http(s?):\/\//gi, "hxxp$1://");

export function createEvidenceDossier(req: EvidenceDossierRequest, now: Date = new Date()): EvidenceDossier {
  for (const field of ["victim", "message", "phishing", "receipt", "transfer"] as const) assertObject(req[field], field);

  const victimName = readOptionalText(req.victim?.fullName, "victim.fullName");
  // Tên được dựng thành biểu thức tìm kiếm để che trong toàn hồ sơ, nên phải ngắn.
  if (victimName && victimName.length > MAX_NAME) throw new IntelInputError("INVALID_FIELD", `Trường 'victim.fullName' dài quá ${MAX_NAME} ký tự.`);
  const maskPii = buildMasker(victimName);
  const clean = (text: string) => defang(maskPii(text));
  const createdAt = now.toISOString();
  const evidence: EvidenceItem[] = [];
  const categories: { category: ScamCategory; score: number }[] = [];
  const timeline: DossierContent["timeline"] = [];

  const addEvidence = (item: Omit<EvidenceItem, "id" | "riskLevel">, category: ScamCategory) => {
    const riskScore = clampRiskScore(item.riskScore);
    const id = `BC-${String(evidence.length + 1).padStart(2, "0")}`;
    evidence.push({
      ...item,
      id,
      riskScore,
      riskLevel: riskLevelFromScore(riskScore),
      findings: item.findings.map(clean),
    });
    if (category !== "NONE") categories.push({ category, score: riskScore });
    if (item.occurredAt) timeline.push({ timestamp: item.occurredAt, event: `${item.title} (${id})` });
  };

  if (req.message) {
    const text = readText(req.message.text, "message.text");
    const channel = readOptionalText(req.message.channel, "message.channel");
    const result = analyzeScamMessageBaseline(text);
    const isStatement = req.message.source === "VICTIM_STATEMENT";
    addEvidence(
      {
        kind: isStatement ? "VICTIM_STATEMENT" : "SCAM_MESSAGE",
        title: isStatement
          ? "Lời trình bày của người tố giác"
          : `Nhận tin nhắn nghi lừa đảo${channel ? ` qua ${clean(channel)}` : ""}`,
        occurredAt: readTime(req.message.receivedAt, "message.receivedAt"),
        riskScore: result.riskScore,
        findings: result.redFlags,
        maskedExcerpt: clean(text),
        originalSha256: sha256HexSync(text),
      },
      result.category,
    );
  }

  if (req.phishing) {
    const text = readText(req.phishing.urlOrText, "phishing.urlOrText");
    const result = inspectPhishingUrl(text);
    addEvidence(
      {
        kind: "TYPOSQUATTING_URL",
        title: "Truy cập / nhận link nghi giả mạo",
        occurredAt: readTime(req.phishing.accessedAt, "phishing.accessedAt"),
        riskScore: result.riskScore,
        findings: result.flags,
        maskedExcerpt: clean(text),
        originalSha256: sha256HexSync(text),
      },
      result.riskScore >= 35 ? "PHISHING_TYPOSQUATTING" : "NONE",
    );
  }

  if (req.receipt) {
    const result = req.receipt.result;
    const isStringArray = (v: unknown): v is string[] =>
      Array.isArray(v) && v.length <= 100 && v.every((s) => typeof s === "string" && s.length <= MAX_TEXT);
    if (
      !result ||
      typeof result.suspicionScore !== "number" ||
      !isStringArray(result.forensicSignals) ||
      !isStringArray(result.detectedEditors) ||
      (result.elaTamperingScore !== undefined && typeof result.elaTamperingScore !== "number")
    ) {
      throw new IntelInputError("INVALID_FIELD", "Trường 'receipt.result' phải là kết quả từ /api/v1/scam/analyze-receipt.");
    }
    const fileName = readOptionalText(req.receipt.fileName, "receipt.fileName");
    addEvidence(
      {
        kind: "RECEIPT_EXIF_ELA",
        title: "Nhận ảnh biên lai cần giám định",
        occurredAt: readTime(req.receipt.receivedAt, "receipt.receivedAt"),
        riskScore: result.suspicionScore,
        findings: [
          ...result.forensicSignals,
          ...(result.detectedEditors.length > 0
            ? [`Phần mềm chỉnh sửa trong EXIF/XMP: ${result.detectedEditors.join(", ")}.`]
            : []),
          ...(result.elaTamperingScore !== undefined
            ? [`Điểm ELA (sai lệch mức nén): ${result.elaTamperingScore}/100.`]
            : []),
          "Kết quả phân tích ảnh do ứng dụng gửi kèm, cần đối chiếu với ảnh gốc.",
        ],
        maskedExcerpt: fileName ? clean(fileName) : null,
        originalSha256: null,
      },
      result.suspicionScore >= 35 ? "FAKE_RECEIPT_FORGERY" : "NONE",
    );
  }

  if (req.transfer) {
    const result = evaluateTransfer(req.transfer, now);
    for (const t of req.transfer.recentTransfers ?? []) {
      timeline.push({
        timestamp: new Date(t.timestamp).toISOString(),
        event: `Lệnh chuyển ${t.amountVnd.toLocaleString("vi-VN")}đ`,
      });
    }
    addEvidence(
      {
        kind: "SMURFING_TRANSFER",
        title: `Lệnh chuyển ${req.transfer.amountVnd.toLocaleString("vi-VN")}đ được đánh giá rủi ro`,
        occurredAt: readTime(req.transfer.timestamp, "transfer.timestamp") ?? createdAt,
        riskScore: result.riskScore,
        findings: result.signals,
        maskedExcerpt: null,
        originalSha256: null,
      },
      result.category,
    );
  }

  const suspects = req.suspectIndicators ?? [];
  if (!Array.isArray(suspects) || suspects.length > MAX_INDICATORS) {
    throw new IntelInputError("INVALID_FIELD", `Trường 'suspectIndicators' phải là mảng tối đa ${MAX_INDICATORS} phần tử.`);
  }
  for (const value of suspects) {
    const intel = lookupIndicator({ value });
    addEvidence(
      {
        kind: "THREAT_INTEL_MATCH",
        title: `Tra cứu chỉ báo ${intel.kind} ${intel.maskedValue}`,
        occurredAt: null,
        riskScore: intel.riskScore,
        findings: [
          `Kết quả kho tình báo: ${intel.verdict}, ${intel.reportCount} báo cáo, độ tin cậy ${intel.confidence}.`,
          ...(intel.source === "DEMO_SEED" ? ["Nguồn: dữ liệu mẫu mô phỏng, không dùng làm chứng cứ thật."] : []),
          ...intel.heuristicFlags,
        ],
        maskedExcerpt: null,
        originalSha256: null,
      },
      intel.category,
    );
  }

  if (evidence.length === 0) {
    throw new IntelInputError(
      "NO_EVIDENCE",
      "Cần ít nhất một bằng chứng: message, phishing, receipt, transfer hoặc suspectIndicators.",
    );
  }
  const loss = req.lossAmountVnd ?? null;
  if (loss !== null && (!Number.isSafeInteger(loss) || loss < 0)) {
    throw new IntelInputError("INVALID_AMOUNT", "Trường 'lossAmountVnd' phải là số nguyên không âm (VND).");
  }

  const narrative = readOptionalText(req.narrative, "narrative");
  const riskScore = Math.max(...evidence.map((e) => e.riskScore));
  timeline.push({ timestamp: createdAt, event: "Hệ thống lập hồ sơ và đóng dấu SHA-256" });
  timeline.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

  const content: DossierContent = {
    dossierId: `HS-${createdAt.slice(0, 10).replace(/-/g, "")}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    createdAt,
    category: categories.sort((a, b) => b.score - a.score)[0]?.category ?? "NONE",
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    victim: {
      fullName: victimName ? maskName(victimName) : null,
      phone: maskOrHide(readOptionalText(req.victim?.phone, "victim.phone"), (v) => {
        const digits = digitsOnly(v).replace(/^84(?=\d{9}$)/, "0");
        const masked = maskPhone(digits);
        return masked === digits ? v : masked;
      }),
      cccd: maskOrHide(readOptionalText(req.victim?.cccd, "victim.cccd"), maskCccd),
      accountNumber: maskOrHide(readOptionalText(req.victim?.accountNumber, "victim.accountNumber"), maskAccountNumber),
      email: maskOrHide(readOptionalText(req.victim?.email, "victim.email"), maskEmail),
    },
    narrative: narrative ? clean(narrative) : null,
    lossAmountVnd: loss,
    timeline,
    evidence,
    legalBasis: LEGAL_BASIS,
    disclaimer: DISCLAIMER,
  };

  const auditChain: AuditChainEntry[] = [];
  const append = (kind: string, summary: AuditChainEntry["summary"]) =>
    auditChain.push(appendAuditEntry(auditChain.at(-1) ?? null, kind, summary, createdAt));
  for (const item of evidence) {
    append("EVIDENCE_ADDED", { evidenceId: item.id, kind: item.kind, evidenceHash: sha256HexSync(canonicalJson(item)) });
  }
  const contentHash = sha256HexSync(canonicalJson(content));
  append("DOSSIER_SEALED", { dossierId: content.dossierId, evidenceCount: evidence.length, contentHash });
  const sealHash = auditChain[auditChain.length - 1].hash;

  return {
    content,
    seal: { algorithm: "SHA-256", contentHash, sealHash, auditChain },
    markdown: renderMarkdown(content, sealHash),
  };
}

/**
 * Băm không có khóa: chỉ chứng minh toàn vẹn khi so với sealHash đã lưu/nộp ở nơi khác,
 * vì người sửa hồ sơ có thể tính lại cả chuỗi. Truyền trustedSealHash để kiểm tra đầy đủ.
 */
export function verifyEvidenceDossier(dossier: EvidenceDossier, trustedSealHash?: string): boolean {
  const { content, seal, markdown } = dossier;
  const last = seal.auditChain.at(-1);
  return (
    last !== undefined &&
    verifyAuditChain(seal.auditChain).ok &&
    last.hash === seal.sealHash &&
    (trustedSealHash === undefined || trustedSealHash === seal.sealHash) &&
    seal.contentHash === sha256HexSync(canonicalJson(content)) &&
    last.summary.contentHash === seal.contentHash &&
    markdown === renderMarkdown(content, seal.sealHash)
  );
}

// Nội dung do kẻ gian soạn không được chèn link, ảnh hay HTML vào văn bản.
const md = (text: string) => text.replace(/\s+/g, " ").replace(/[\\`*_[\]<>|#~&]/g, "\\$&").trim();

const formatTime = (iso: string) =>
  new Date(iso).toLocaleString("vi-VN", { timeZone: "Asia/Ho_Chi_Minh", hour12: false });

function renderMarkdown(c: DossierContent, sealHash: string): string {
  const field = (label: string, value: string | null) => `- ${label}: ${value ? md(value) : "(chưa cung cấp)"}`;
  return [
    "**CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM**",
    "",
    "**Độc lập - Tự do - Hạnh phúc**",
    "",
    "# HỒ SƠ CHỨNG CỨ SỐ KÈM ĐƠN TỐ GIÁC TỘI PHẠM",
    "",
    "Kính gửi: Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05); Cục Cảnh sát hình sự (C02); Công an địa phương nơi cư trú.",
    "",
    `- Mã hồ sơ: ${c.dossierId}`,
    `- Thời điểm lập: ${formatTime(c.createdAt)} (giờ Việt Nam)`,
    `- Nhóm thủ đoạn: ${md(c.category)}`,
    `- Mức rủi ro: ${c.riskLevel} (${c.riskScore}/100)`,
    "",
    "## I. Người tố giác (đã che theo Nghị định 13/2023/NĐ-CP)",
    "",
    field("Họ tên", c.victim.fullName),
    field("Số điện thoại", c.victim.phone),
    field("CCCD", c.victim.cccd),
    field("Số tài khoản", c.victim.accountNumber),
    field("Email", c.victim.email),
    field("Thiệt hại khai báo", c.lossAmountVnd === null ? null : `${c.lossAmountVnd.toLocaleString("vi-VN")}đ`),
    "",
    "## II. Tóm tắt sự việc",
    "",
    c.narrative ? md(c.narrative) : "(chưa cung cấp)",
    "",
    "## III. Dòng thời gian",
    "",
    ...c.timeline.map((t, i) => `${i + 1}. ${formatTime(t.timestamp)}: ${md(t.event)}`),
    "",
    "## IV. Bằng chứng kỹ thuật",
    "",
    ...c.evidence.flatMap((e) => [
      `### ${e.id}. ${md(e.title)}`,
      "",
      `- Loại: ${md(e.kind)}`,
      `- Rủi ro: ${e.riskLevel} (${e.riskScore}/100)`,
      ...(e.maskedExcerpt ? [`- Trích nội dung (đã che): ${md(e.maskedExcerpt)}`] : []),
      ...(e.findings.length > 0
        ? e.findings.map((f) => `- Dấu hiệu: ${md(f)}`)
        : ["- Dấu hiệu: không phát hiện mẫu đã biết"]),
      ...(e.originalSha256 ? [`- SHA-256 bản gốc: \`${e.originalSha256}\``] : []),
      "",
    ]),
    "## V. Căn cứ pháp lý đề nghị xem xét",
    "",
    ...c.legalBasis.map((l) => `- **${l.article}**: ${l.title}. ${l.relevance}`),
    "",
    "## VI. Dấu toàn vẹn",
    "",
    `- Mã niêm phong SHA-256: \`${sealHash}\``,
    "",
    "## VII. Lưu ý",
    "",
    c.disclaimer,
    "",
    "Người tố giác (ký, ghi rõ họ tên): ..............................",
    "",
  ].join("\n");
}
