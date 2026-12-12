import type { RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";

/**
 * BỘ KIỂM ĐỊNH ẢO GIÁC & ĐỐI CHIẾU SỐ LIỆU — HALLUCINATION GROUNDING VERIFIER
 * Giải quyết OWASP LLM09 (Misinformation / Hallucination) cho ngân hàng & pháp chế.
 * Route: POST /api/v1/defense/verify-grounding
 * Bắt chính xác 3 lỗi chí mạng:
 *  1. HALLUCINATED_NUMBER : Bịa đặt con số tiền (VNĐ/triệu), phần trăm (VD: nguồn ghi 10 triệu nhưng AI bịa 5 triệu)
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

interface ExtractedQuantity {
  raw: string;
  kind: "MONEY_VND" | "PERCENT";
  normalizedValue: number; // VND cho tiền, hoặc % trực tiếp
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
  return stripDiacritics(normalizeForRules(text)).toLowerCase();
}

function splitIntoClauses(text: string): string[] {
  // Tách câu theo dấu chấm/chấm hỏi/chấm than/chấm phẩy/xuống dòng nhưng tránh cắt số thập phân (10.000.000) hoặc tên miền
  const protectedText = text
    .replace(/(\d)\.(\d)/g, "$1__DOT__$2")
    .replace(/\b(qđ|tt|nđ|tp|mr|ms|dr)\./gi, "$1__ABBR__");

  return protectedText
    .split(/(?:[.!?;\n]+)\s*/)
    .map((s) => s.replace(/__DOT__/g, ".").replace(/__ABBR__/g, ".").trim())
    .filter((s) => s.length >= 6);
}

function parseNumberString(rawNum: string): number {
  const cleaned = rawNum.trim();
  // Nếu có nhiều dấu chấm ngăn hàng nghìn (VD: 10.000.000) -> bỏ hết dấu chấm
  if (/^\d{1,3}(?:\.\d{3})+$/.test(cleaned)) {
    return Number(cleaned.replace(/\./g, ""));
  }
  if (/^\d{1,3}(?:,\d{3})+$/.test(cleaned)) {
    return Number(cleaned.replace(/,/g, ""));
  }
  return Number(cleaned.replace(",", "."));
}

function formatVietnameseUnit(unit: string): string {
  switch (unit.toLowerCase()) {
    case "ty":
      return "tỷ";
    case "trieu":
      return "triệu";
    case "tr":
      return "triệu";
    case "nghin":
      return "nghìn";
    case "ngan":
      return "ngàn";
    case "dong":
      return "đồng";
    case "vnd":
      return "VNĐ";
    case "phan tram":
      return "%";
    default:
      return unit;
  }
}

function extractQuantities(text: string): ExtractedQuantity[] {
  const norm = normalizeText(text);
  const results: ExtractedQuantity[] = [];

  // 1. Số tiền: triệu, tỷ, nghìn/ngàn, vnđ/đồng
  const moneyRe =
    /\b(\d+(?:[.,]\d+)*)\s*(ty|trieu|tr\b|nghin|ngan|vnd|dong|đ)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = moneyRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    const unit = m[2].toLowerCase();
    let multiplier = 1;
    if (unit === "ty") multiplier = 1_000_000_000;
    else if (unit === "trieu" || unit === "tr") multiplier = 1_000_000;
    else if (unit === "nghin" || unit === "ngan") multiplier = 1_000;
    const displayUnit = formatVietnameseUnit(unit);
    results.push({
      raw: `${m[1]} ${displayUnit}`.trim(),
      kind: "MONEY_VND",
      normalizedValue: Math.round(val * multiplier),
    });
  }

  // 2. Phần trăm (%)
  const pctRe = /\b(\d+(?:[.,]\d+)?)\s*(%|phan tram)\b/gi;
  while ((m = pctRe.exec(norm)) !== null) {
    const val = parseNumberString(m[1]);
    if (!Number.isFinite(val)) continue;
    results.push({
      raw: `${m[1]}%`,
      kind: "PERCENT",
      normalizedValue: val,
    });
  }

  return results;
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
    // Khớp chính xác (VD: TT:50/2024 == TT:50/2024) hoặc khớp số hiệu gốc nếu 1 bên lược năm (QD:2345 vs QD:2345/2023)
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
];

const MANDATORY_RE = /\b(bat buoc|phai\s+(?:xac thuc|co|thuc hien|ap dung|den|cap nhat|che giau)|can\s+phai|yeu cau\s+phai)\b/i;
const OPTIONAL_OR_EXEMPT_RE = /\b(khong can|khong bat buoc|mien\s+(?:xac thuc|sinh trac hoc)|khong phai|tuy chon|khong yeu cau)\b/i;
const PROHIBITED_RE = /\b(khong duoc|tuyet doi khong|khong bao gio|nghiem cam|cam\s+(?:mua ban|gui|thu thap))\b/i;
const PERMITTED_RE = /\b(duoc phep|co the\s+(?:gui link|xin ma otp|yeu cau chuyen tien|mua ban|thu thap|cung cap otp)|cho phep|hop phap)\b/i;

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

    // 2. Kiểm tra HALLUCINATED_NUMBER (Bịa đặt con số tiền hoặc phần trăm)
    for (const qty of sentenceQuantities) {
      const sameKindInSource = allSourceQuantities.filter((sq) => sq.kind === qty.kind);
      if (sameKindInSource.length > 0) {
        const matchedNumber = sameKindInSource.some(
          (sq) => Math.abs(sq.normalizedValue - qty.normalizedValue) <= 0.001,
        );
        if (!matchedNumber) {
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
    } else if (matchedSourceIds.length === 0 && sourceDocs.length > 0) {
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

  // Tính điểm Grounding Score (0-100)
  const baseRatio = sentences.length > 0 ? (groundedCount / sentences.length) * 100 : 100;
  const penalty = allIssues.reduce(
    (acc, issue) => acc + (issue.type === "CONTRADICTION" ? 35 : 30),
    0,
  );
  const groundingScore = clampRiskScore(Math.max(0, Math.round(baseRatio - penalty)));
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
