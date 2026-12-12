import type {
  RagCitation,
  RagFactCheckRequest,
  RagFactCheckResponse,
} from "@hackathon/contracts";
import {
  normalizeForRules,
  redactPiiForLlm,
  sanitizeRagContextChunks,
  type RagChunkInput,
} from "@hackathon/security-core";
import { synthesizeFactCheckWithGemini } from "./gemini-client";
import {
  OFFICIAL_VN_KNOWLEDGE_BASE,
  type KnowledgeDocument,
} from "./knowledge-base";

/**
 * RAG Fact-Checker chống tin giả & chính sách giả mạo:
 * 1. sanitizeRagContextChunks chống Indirect RAG Poisoning.
 * 2. Truy xuất BM25 (hỗ trợ cả tiếng Việt có dấu & không dấu) + domain boost.
 * 3. Đối chiếu Deterministic + tùy chọn tổng hợp bằng Gemini (CircuitBreaker 2.5s).
 */

const STOPWORDS = new Set([
  "la", "cua", "va", "cho", "co", "khong", "duoc", "cac", "nhung", "mot", "nay", "kia",
  "khi", "thi", "voi", "ve", "tu", "den", "tai", "trong", "ngoai", "nguoi", "dan", "hay",
  "hoac", "bi", "se", "da", "dang", "phai", "can", "the", "that", "khong", "the", "a", "an",
  "the", "is", "are", "to", "of", "in", "on", "for", "with", "and", "or",
]);

function stripDiacritics(text: string): string {
  return text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D");
}

function tokenize(text: string): string[] {
  const normalized = stripDiacritics(normalizeForRules(text).toLowerCase());
  const rawTokens = normalized.split(/[^a-z0-9]+/).filter((t) => t.length >= 2);
  const tokens: string[] = [];
  for (const token of rawTokens) {
    if (!STOPWORDS.has(token)) tokens.push(token);
  }
  return tokens;
}

interface IndexedDocument {
  doc: KnowledgeDocument;
  sanitizedSnippet: string;
  termFreqs: Map<string, number>;
  length: number;
}

class Bm25KnowledgeIndex {
  private readonly docs: IndexedDocument[] = [];
  private readonly docFreq = new Map<string, number>();
  private readonly avgDocLen: number;
  private readonly quarantinedCount: number;

  constructor(sourceDocs: readonly KnowledgeDocument[]) {
    // Chạy qua sanitizeRagContextChunks để đảm bảo kho tri thức sạch, không bị Indirect RAG Poisoning
    const rawChunks: RagChunkInput[] = sourceDocs.map((d) => ({
      id: d.sourceId,
      content: `${d.title}. ${d.snippet} ${d.officialTruth}`,
      source: d.url,
    }));
    const sanitizedBatch = sanitizeRagContextChunks(rawChunks);
    this.quarantinedCount = sanitizedBatch.quarantinedChunks.length;

    const safeMap = new Map(sanitizedBatch.safeChunks.map((c) => [c.id, c.content]));
    let totalLen = 0;

    for (const doc of sourceDocs) {
      const safeContent = safeMap.get(doc.sourceId);
      if (!safeContent) continue;

      const combinedText = [
        doc.title,
        doc.snippet,
        doc.officialTruth,
        doc.keywords.join(" "),
        doc.scamIndicators.join(" "),
      ].join(" ");

      const tokens = tokenize(combinedText);
      const tf = new Map<string, number>();
      for (const tok of tokens) {
        tf.set(tok, (tf.get(tok) ?? 0) + 1);
      }
      for (const uniqueTerm of tf.keys()) {
        this.docFreq.set(uniqueTerm, (this.docFreq.get(uniqueTerm) ?? 0) + 1);
      }

      totalLen += tokens.length;
      this.docs.push({
        doc,
        sanitizedSnippet: doc.snippet,
        termFreqs: tf,
        length: tokens.length,
      });
    }

    this.avgDocLen = this.docs.length > 0 ? totalLen / this.docs.length : 1;
  }

  getStats(): { indexedDocs: number; quarantinedDocs: number } {
    return { indexedDocs: this.docs.length, quarantinedDocs: this.quarantinedCount };
  }

  search(
    query: string,
    domain?: RagFactCheckRequest["domain"],
    topK = 3,
  ): Array<{ doc: KnowledgeDocument; score: number }> {
    const queryTokens = tokenize(query);
    if (queryTokens.length === 0) return [];

    const N = this.docs.length;
    const k1 = 1.5;
    const b = 0.75;
    const normalizedQuery = stripDiacritics(normalizeForRules(query).toLowerCase());

    const scored: Array<{ doc: KnowledgeDocument; score: number }> = [];

    for (const item of this.docs) {
      let score = 0;
      for (const term of queryTokens) {
        const tf = item.termFreqs.get(term) ?? 0;
        if (tf === 0) continue;
        const df = this.docFreq.get(term) ?? 0;
        const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
        const numerator = tf * (k1 + 1);
        const denominator = tf + k1 * (1 - b + b * (item.length / this.avgDocLen));
        score += idf * (numerator / denominator);
      }

      // Phrase boost cho keywords & scamIndicators khớp trực tiếp
      for (const kw of item.doc.keywords) {
        const cleanKw = stripDiacritics(kw.toLowerCase());
        if (cleanKw.length >= 3 && normalizedQuery.includes(cleanKw)) {
          score += 2.2;
        }
      }
      for (const indicator of item.doc.scamIndicators) {
        const cleanInd = stripDiacritics(indicator.toLowerCase());
        if (cleanInd.length >= 4 && normalizedQuery.includes(cleanInd)) {
          score += 3.5;
        }
      }

      if (domain && domain !== "GENERAL" && item.doc.domain === domain && score > 0) {
        score *= 1.15;
      }

      if (score > 0) {
        scored.push({ doc: item.doc, score });
      }
    }

    scored.sort((a, bItem) => bItem.score - a.score);
    return scored.slice(0, Math.max(1, Math.min(topK, 6)));
  }
}

const knowledgeIndex = new Bm25KnowledgeIndex(OFFICIAL_VN_KNOWLEDGE_BASE);

/**
 * Các mẫu khẳng định mang tính lừa đảo / vi phạm quy định chính thống.
 */
const SCAM_CLAIM_PATTERNS: readonly RegExp[] = [
  /(cong an|co quan dieu tra|co quan chuc nang|vien kiem sat|toa an|can bo|bo cong an|cuc a05|cuc c06).*(chuyen (?:tien|khoan|toan bo|so du)|tai khoan (?:tam giu|an toan|kho bac|xac minh|phong toa)|video call|gui lenh bat.*(?:zalo|telegram|facebook|online|dien thoai)|giay trieu tap.*(?:zalo|telegram|facebook|online)|xac minh vo toi|chung minh vo toi)/i,
  /(lenh bat(?: tam giam)?|quyet dinh khoi to|giay trieu tap).*(zalo|telegram|facebook|online|qua mang|qua dien thoai)/i,
  /(cai|tai|cap nhat).*(vneid|etax|dich vu cong|dien luc).*(link|apk|zalo|tu xa|online)/i,
  /(ngan hang|nhan vien ngan hang|nhnn|tong dai).*(gui link|nhap link|bam link|link sms|xin ma otp|doc ma otp|cung cap otp|so cvv|goi video.*sinh trac hoc|nang cap sinh trac hoc qua link|cap nhat sinh trac hoc qua link)/i,
  /(khach hang|nguoi dan|chu tai khoan).*(bat buoc|phai|can).*(bam link|nhan link|nhap link|truy cap link|link sms|link zalo).*(sinh trac hoc|vneid|xac thuc|cap nhat|mo khoa)/i,
  /(bam link|nhan link|link sms).*(cap nhat sinh trac hoc|xac thuc sinh trac hoc|dong bo vneid)/i,
  /(cho thue|mua ban).*(tai khoan ngan hang|stk).*(hop phap|khong sao|an toan)/i,
  /(viec nhe luong cao|cong tac vien|chot don|nhiem vu vip).*(nap tien|hoa hong)/i,
  /(dong phi|chuyen tien truoc).*(giai ngan|sua loi stk|lay lai tien lua dao|rut tien)/i,
  /(bat quyen tro nang|cap quyen accessibility).*(de xac minh|de cap nhat)/i,
  /(cat dien sau 2 gio|phat nguoi).*(chuyen khoan ca nhan|bam link)/i,
  /(shipper|giao hang).*(huy hoi vien|tru 3[,.]5 trieu|bam link huy)/i,
];

/**
 * Các mẫu khẳng định phủ định hành vi lừa đảo / nêu đúng quy định chính thống.
 */
const OFFICIAL_TRUTH_PATTERNS: readonly RegExp[] = [
  /(khong|tuyet doi khong|khong bao gio).*(chuyen tien|gui link|file apk|xin ma otp|doc ma otp|lam viec qua dien thoai|mua ban du lieu)/i,
  /(chi tai|chi cai|chi thuc hien).*(ch play|app store|truc tiep tai|app chinh thuc|tai quay)/i,
  /(2345|sinh trac hoc).*(10 trieu|20 trieu)/i,
  /(nghi dinh 13|13\/2023).*(bao ve du lieu ca nhan|can su dong y|cam mua ban|che giau|pii)/i,
  /(thong tu 50|50\/2024).*(khong.*gui.*link|bao mat|an toan)/i,
  /(ten mien|cong thong tin).*\.gov\.vn/i,
];

export interface FactCheckOutcome {
  response: RagFactCheckResponse;
  engine: "llm+rules" | "deterministic-rules-fallback";
  ragStats: { indexedDocs: number; quarantinedDocs: number };
}

export async function factCheckClaimWithRag(
  request: RagFactCheckRequest,
): Promise<FactCheckOutcome> {
  const rawClaim = typeof request.claim === "string" ? request.claim.trim() : "";
  const topK = request.topK ?? 3;
  const sanitizedClaim = redactPiiForLlm(rawClaim).sanitizedText;
  const cleanClaimNoAccent = stripDiacritics(normalizeForRules(sanitizedClaim).toLowerCase());

  const retrieved = knowledgeIndex.search(sanitizedClaim, request.domain, topK);
  const maxScore = retrieved[0]?.score ?? 0;

  const citations: RagCitation[] = retrieved.map(({ doc, score }) => ({
    sourceId: doc.sourceId,
    title: doc.title,
    url: doc.url,
    snippet: doc.snippet,
    confidence: Number(Math.min(0.99, Math.max(0.45, score / Math.max(maxScore, 8))).toFixed(2)),
  }));

  // Đánh giá Deterministic trước (nhanh < 5ms và làm sàn tin cậy)
  const matchesOfficialTruth = OFFICIAL_TRUTH_PATTERNS.some((re) => re.test(cleanClaimNoAccent));
  const matchesScamClaim = !matchesOfficialTruth && SCAM_CLAIM_PATTERNS.some((re) => re.test(cleanClaimNoAccent));

  // Kiểm tra thêm scamIndicators từ tài liệu top-1
  const topDoc = retrieved[0]?.doc;
  const matchedIndicator =
    !matchesOfficialTruth &&
    Boolean(
      topDoc?.scamIndicators.some((ind) =>
        cleanClaimNoAccent.includes(stripDiacritics(ind.toLowerCase())),
      ),
    );

  let verdict: RagFactCheckResponse["verdict"] = "UNVERIFIED";
  let confidenceScore = 45;
  let explanation =
    "Chưa đủ cơ sở đối chiếu trực tiếp từ kho văn bản chính thống hiện có. Khuyến nghị xác minh qua cổng .gov.vn hoặc tổng đài chính thức.";

  if (matchesScamClaim || matchedIndicator) {
    verdict = "VERIFIED_FALSE_SCAM";
    confidenceScore = maxScore >= 5 ? 96 : 90;
    explanation = topDoc
      ? `CẢNH BÁO GIẢ MẠO / LỪA ĐẢO — Đối chiếu ${topDoc.sourceId} (${topDoc.title}): ${topDoc.officialTruth}`
      : "CẢNH BÁO GIẢ MẠO / LỪA ĐẢO — Nội dung trùng khớp kịch bản lừa đảo đã được Bộ Công An, NHNN và NCSC cảnh báo.";
  } else if (matchesOfficialTruth && retrieved.length > 0 && maxScore >= 2.5) {
    verdict = "VERIFIED_TRUE";
    confidenceScore = Math.min(97, Math.round(78 + Math.min(19, maxScore * 2)));
    explanation = `PHÙ HỢP QUY ĐỊNH CHÍNH THỐNG — Đối chiếu ${topDoc!.sourceId} (${topDoc!.title}): ${topDoc!.officialTruth}`;
  } else if (retrieved.length > 0 && maxScore >= 4.0) {
    verdict = "MISLEADING";
    confidenceScore = 72;
    explanation = `CẦN CẢNH GIÁC / DỄ GÂY HIỂU LẦM — Thông tin liên quan tới ${topDoc!.sourceId}: ${topDoc!.officialTruth}`;
  }

  // Tùy chọn gọi Gemini tổng hợp câu trả lời nếu có GEMINI_API_KEY (CircuitBreaker 2.5s)
  let engine: "llm+rules" | "deterministic-rules-fallback" = "deterministic-rules-fallback";
  if (retrieved.length > 0) {
    const geminiSummary = await synthesizeFactCheckWithGemini(
      sanitizedClaim,
      retrieved.map((r) => r.doc),
    );
    if (geminiSummary) {
      engine = "llm+rules";
      // Nguyên tắc an toàn: nếu bộ luật đã xác nhận 100% là kịch bản lừa đảo, LLM không được hạ thành VERIFIED_TRUE
      if (verdict === "VERIFIED_FALSE_SCAM" && geminiSummary.verdict !== "VERIFIED_FALSE_SCAM") {
        explanation = `${explanation} (Đã kiểm chứng chéo với RAG LLM).`;
      } else {
        verdict = geminiSummary.verdict;
        confidenceScore = Math.max(confidenceScore, geminiSummary.confidenceScore);
        explanation = geminiSummary.explanation;
      }
    }
  }

  return {
    engine,
    ragStats: knowledgeIndex.getStats(),
    response: {
      verdict,
      confidenceScore,
      explanation,
      citations,
    },
  };
}

export function getRagKnowledgeBaseSize(): number {
  return OFFICIAL_VN_KNOWLEDGE_BASE.length;
}
