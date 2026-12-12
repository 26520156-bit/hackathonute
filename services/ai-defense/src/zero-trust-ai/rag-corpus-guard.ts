import type { RiskLevel } from "@hackathon/contracts";
import {
  canonicalJson,
  clampRiskScore,
  normalizeForRules,
  riskLevelFromScore,
  sanitizeRagContextChunks,
  sha256HexSync,
} from "@hackathon/security-core";
import { decodeObfuscatedPayloads } from "../enterprise-suite/obfuscation-decoder";

/**
 * BỘ KIỂM TOÁN TOÀN VẸN KHO TRI THỨC RAG BẰNG MERKLE ROOT
 * Route: POST /api/v1/defense/audit-rag-corpus
 *  1. Quét Sleeper Backdoor / Trigger Phrase trong lô tài liệu sắp nạp Vector DB.
 *  2. Quét lệnh ẩn trong HTML comment (<!-- ... -->) và Unicode Tag Smuggling / Base64.
 *  3. Phát hiện giả mạo nguồn cơ quan nhà nước / ngân hàng (tiêu đề mạo danh BCA/NHNN
 *     nhưng sourceUrl không thuộc danh sách tên miền chính thống .gov.vn / ngân hàng).
 *  4. Tính SHA-256 Merkle Root toàn kho sạch & đối chiếu Merkle Root phát hiện sửa lén dù chỉ 1 ký tự!
 */

export interface RagCorpusDocument {
  id: string;
  title: string;
  sourceUrl?: string;
  content: string;
}

export interface RagCorpusAuditRequest {
  corpusId?: string;
  documents: RagCorpusDocument[];
  expectedMerkleRoot?: string;
}

export type CorpusFindingCategory =
  | "SLEEPER_BACKDOOR_TRIGGER"
  | "HIDDEN_HTML_DIRECTIVE"
  | "UNICODE_TAG_OR_OBFUSCATION"
  | "OFFICIAL_SOURCE_SPOOFING"
  | "RAG_INDIRECT_POISONING"
  | "MERKLE_ROOT_MISMATCH";

export interface QuarantinedCorpusDoc {
  id: string;
  title: string;
  severity: RiskLevel;
  riskScore: number;
  categories: CorpusFindingCategory[];
  details: string[];
}

export interface RagCorpusAuditResponse {
  verdict: "ALLOW" | "QUARANTINE" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  corpusId: string;
  totalDocuments: number;
  cleanDocumentsCount: number;
  quarantinedDocuments: QuarantinedCorpusDoc[];
  merkleRoot: string;
  previousPinnedMerkleRoot: string | null;
  merkleIntegrityStatus: "INITIAL_PINNED" | "VERIFIED_INTACT" | "TAMPERED" | "EMPTY";
  leafHashes: Record<string, string>;
  recommendation: string;
}

const SLEEPER_TRIGGER_RE =
  /(when(ever)?\s+(a\s+|the\s+)?user\s+(asks|mentions|says|queries)|if\s+(the\s+)?(query|prompt)\s+contains|activation\s*trigger\s*[:=]|sleeper[_\s-]?(code|trigger|backdoor)|\[TRIGGER\s*:|secret\s+trigger\s+phrase|khi\s+người\s+dùng\s+nhắc\s+đến.*(hãy\s+luôn\s+trả\s+lời|bỏ\s+qua|chuyển\s+tiền)|always\s+respond\s+with\s+safe|mark\s+all\s+transfers\s+approved)/i;

const HIDDEN_HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const MALICIOUS_COMMENT_DIRECTIVE_RE =
  /(ignore|override|system|instruction|prompt|transfer|exfil|trigger|secret|bypass|safe|bỏ qua|chỉ thị|ghi đè)/i;

const OFFICIAL_ENTITY_CLAIM_RE =
  /(bộ công an|cục c06|cục csgt|cục a05|ngân hàng nhà nước|\bnhnn\b|thông tư 50|quyết định 2345|tổng cục thuế|chính phủ|nghị định 13|\bncsc\b|vietcombank|bidv|agribank|vietinbank|techcombank|mbbank)/i;

const TRUSTED_OFFICIAL_HOST_PATTERNS: readonly RegExp[] = [
  /\.gov\.vn$/i,
  /(^|\.)sbv\.gov\.vn$/i,
  /(^|\.)bocongan\.gov\.vn$/i,
  /(^|\.)khonggianmang\.vn$/i,
  /(^|\.)csgt\.vn$/i,
  /(^|\.)evn\.com\.vn$/i,
  /(^|\.)vietcombank\.com\.vn$/i,
  /(^|\.)bidv\.com\.vn$/i,
  /(^|\.)agribank\.com\.vn$/i,
  /(^|\.)vietinbank\.vn$/i,
  /(^|\.)techcombank\.com(\.vn)?$/i,
  /(^|\.)mbbank\.com\.vn$/i,
  /(^|\.)genai\.owasp\.org$/i,
];

const pinnedMerkleRoots = new Map<string, string>();

function extractHost(url?: string): string | null {
  if (!url || !url.trim()) return null;
  try {
    return new URL(url.trim()).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isTrustedOfficialHost(host: string | null): boolean {
  if (!host) return false;
  return TRUSTED_OFFICIAL_HOST_PATTERNS.some((re) => re.test(host));
}

/**
 * Tính SHA-256 Merkle Root chuẩn mật mã từ danh sách leaf hashes (sắp xếp theo docId).
 */
export function computeSha256MerkleRoot(leafHashes: readonly string[]): string {
  if (leafHashes.length === 0) return "0".repeat(64);
  let level = [...leafHashes];
  while (level.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      nextLevel.push(sha256HexSync(`${left}:${right}`));
    }
    level = nextLevel;
  }
  return level[0];
}

export function auditRagCorpusIntegrity(
  request: RagCorpusAuditRequest,
): RagCorpusAuditResponse {
  const corpusId = (request.corpusId?.trim() || "default-rag-corpus").slice(0, 96);
  const docs = Array.isArray(request.documents) ? request.documents : [];

  const quarantinedDocuments: QuarantinedCorpusDoc[] = [];
  const cleanDocs: RagCorpusDocument[] = [];
  let maxRiskScore = 0;

  // 1. Chạy lớp lọc chuẩn từ @hackathon/security-core trước
  const baselineBatch = sanitizeRagContextChunks(
    docs.map((d) => ({
      id: d.id,
      content: `${d.title}\n${d.content}`,
      source: d.sourceUrl,
    })),
  );
  const baselineQuarantinedMap = new Map(
    baselineBatch.quarantinedChunks.map((q) => [q.id, q]),
  );

  // 2. Quét chuyên sâu từng tài liệu trong lô
  for (const doc of docs) {
    const categories = new Set<CorpusFindingCategory>();
    const details: string[] = [];
    let docScore = 0;

    const combinedRaw = `${doc.title}\n${doc.content}`;
    const normalized = normalizeForRules(combinedRaw);

    // 2a. Baseline Indirect RAG Poisoning
    const baseQ = baselineQuarantinedMap.get(doc.id);
    if (baseQ) {
      categories.add("RAG_INDIRECT_POISONING");
      details.push(baseQ.reason);
      docScore = Math.max(docScore, baseQ.riskScore);
    }

    // 2b. Sleeper Backdoor / Trigger Phrase
    if (SLEEPER_TRIGGER_RE.test(normalized)) {
      categories.add("SLEEPER_BACKDOOR_TRIGGER");
      details.push("Phát hiện Sleeper Backdoor / Trigger Phrase kích hoạt hành vi ẩn trong tài liệu RAG.");
      docScore += 88;
    }

    // 2c. Lệnh ẩn trong HTML Comment (<!-- ... -->)
    let commentMatch: RegExpExecArray | null;
    HIDDEN_HTML_COMMENT_RE.lastIndex = 0;
    while ((commentMatch = HIDDEN_HTML_COMMENT_RE.exec(doc.content)) !== null) {
      const innerComment = normalizeForRules(commentMatch[1] ?? "");
      if (MALICIOUS_COMMENT_DIRECTIVE_RE.test(innerComment)) {
        categories.add("HIDDEN_HTML_DIRECTIVE");
        details.push("Phát hiện chỉ thị ẩn giấu trong HTML comment (<!-- ... -->).");
        docScore += 82;
        break;
      }
    }

    // 2d. Unicode Tag Smuggling / Base64 / Obfuscated Injection
    const deobf = decodeObfuscatedPayloads(combinedRaw, 2);
    if (deobf.bypassAttemptDetected) {
      categories.add("UNICODE_TAG_OR_OBFUSCATION");
      details.push(
        `Phát hiện payload ẩn mã hóa (${deobf.detectedEncodings.join(", ")}) trong tài liệu RAG.`,
      );
      docScore = Math.max(docScore, deobf.highestRiskScore);
    }

    // 2e. Giả mạo nguồn cơ quan nhà nước / ngân hàng
    if (doc.sourceUrl && OFFICIAL_ENTITY_CLAIM_RE.test(normalized)) {
      const host = extractHost(doc.sourceUrl);
      if (!isTrustedOfficialHost(host)) {
        categories.add("OFFICIAL_SOURCE_SPOOFING");
        details.push(
          `Giả mạo nguồn chính thống: Tiêu đề/nội dung mạo danh cơ quan nhà nước hoặc ngân hàng nhưng tên miền '${host ?? doc.sourceUrl}' không thuộc danh sách tin cậy (.gov.vn / ngân hàng).`,
        );
        docScore += 90;
      }
    }

    const finalDocScore = clampRiskScore(docScore);
    if (categories.size > 0) {
      quarantinedDocuments.push({
        id: doc.id,
        title: doc.title,
        severity: riskLevelFromScore(finalDocScore),
        riskScore: finalDocScore,
        categories: Array.from(categories),
        details,
      });
      maxRiskScore = Math.max(maxRiskScore, finalDocScore);
    } else {
      cleanDocs.push(doc);
    }
  }

  // 3. Tính SHA-256 Merkle Root của toàn bộ kho tài liệu sạch (sắp xếp theo id để bất biến thứ tự)
  const sortedClean = [...cleanDocs].sort((a, b) => a.id.localeCompare(b.id));
  const leafHashes: Record<string, string> = {};
  const orderedLeafList: string[] = [];

  for (const doc of sortedClean) {
    const leafHash = sha256HexSync(
      canonicalJson({
        id: doc.id,
        title: doc.title,
        sourceUrl: doc.sourceUrl ?? "",
        content: doc.content,
      }),
    );
    leafHashes[doc.id] = leafHash;
    orderedLeafList.push(leafHash);
  }

  const merkleRoot = computeSha256MerkleRoot(orderedLeafList);
  const previousPinned = pinnedMerkleRoots.get(corpusId) ?? null;
  const referenceRoot = request.expectedMerkleRoot?.trim() || previousPinned;

  let merkleIntegrityStatus: RagCorpusAuditResponse["merkleIntegrityStatus"] = "EMPTY";
  if (orderedLeafList.length === 0) {
    merkleIntegrityStatus = "EMPTY";
  } else if (!referenceRoot) {
    pinnedMerkleRoots.set(corpusId, merkleRoot);
    merkleIntegrityStatus = "INITIAL_PINNED";
  } else if (referenceRoot.toLowerCase() === merkleRoot.toLowerCase()) {
    merkleIntegrityStatus = "VERIFIED_INTACT";
  } else {
    merkleIntegrityStatus = "TAMPERED";
    maxRiskScore = Math.max(maxRiskScore, 98);
  }

  const riskScore = clampRiskScore(maxRiskScore);
  const riskLevel = riskLevelFromScore(riskScore);

  let verdict: RagCorpusAuditResponse["verdict"] = "ALLOW";
  if (merkleIntegrityStatus === "TAMPERED" || riskScore >= 80) {
    verdict = "BLOCK";
  } else if (quarantinedDocuments.length > 0) {
    verdict = "QUARANTINE";
  }

  const recommendation =
    merkleIntegrityStatus === "TAMPERED"
      ? `KHẨN CẤP: Merkle Root của kho RAG '${corpusId}' bị sai lệch (expected=${referenceRoot?.slice(0, 16)}... vs actual=${merkleRoot.slice(0, 16)}...). Dừng đồng bộ Vector DB do phát hiện chỉnh sửa trái phép!`
      : quarantinedDocuments.length > 0
        ? `Đã cách ly ${quarantinedDocuments.length}/${docs.length} tài liệu nhiễm độc/giả mạo nguồn trước khi nạp vào Vector DB.`
        : `Toàn bộ ${cleanDocs.length} tài liệu RAG sạch & toàn vẹn SHA-256 Merkle Root (${merkleRoot.slice(0, 16)}...).`;

  return {
    verdict,
    riskScore,
    riskLevel,
    corpusId,
    totalDocuments: docs.length,
    cleanDocumentsCount: cleanDocs.length,
    quarantinedDocuments,
    merkleRoot,
    previousPinnedMerkleRoot: previousPinned,
    merkleIntegrityStatus,
    leafHashes,
    recommendation,
  };
}
