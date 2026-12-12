import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  canonicalJson,
  normalizeForRules,
  sanitizeRagContextChunks,
  scanPromptInjectionBaseline,
  sha256HexSync,
} from "@hackathon/security-core";
import { VN_LEGAL_CORPUS_64, type LegalRagDocument } from "./vn-legal-corpus-60";

/**
 * ĐỘNG CƠ HYBRID RAG LAI VECTOR EMBEDDING (256-DIM) + BM25 RRF BỀN VỮNG (64+ TÀI LIỆU PHÁP LÝ VN)
 * Routes trên Port 4001:
 *  - POST /api/v1/defense/v2/rag/ingest        : Nạp tài liệu mới qua RAG Poisoning Quarantine -> WAL + cập nhật SHA-256 Merkle Root
 *  - POST /api/v1/defense/v2/rag/hybrid-search : Truy xuất lai Dense 256-dim Cosine + BM25 (k1=1.5, b=0.75) trộn bằng RRF (k=60)
 */

export interface HybridRagSearchRequest {
  query: string;
  topK?: number;
  category?: LegalRagDocument["category"];
  alphaVector?: number; // trọng số kết hợp RRF (mặc định cân bằng 0.5)
}

export interface HybridRagSearchHit {
  id: string;
  title: string;
  authority: string;
  category: LegalRagDocument["category"];
  effectiveDate: string;
  sourceUrl: string;
  snippet: string;
  rrfScore: number;
  bm25Score: number;
  vectorCosine: number;
  bm25Rank: number;
  vectorRank: number;
}

export interface HybridRagSearchResponse {
  query: string;
  corpusSize: number;
  merkleRoot: string;
  embeddingDimensions: 256;
  fusionMethod: "RECIPROCAL_RANK_FUSION_RRF_K60";
  latencyMs: number;
  hits: HybridRagSearchHit[];
}

export interface RagIngestRequest {
  id?: string;
  title: string;
  authority?: string;
  category?: LegalRagDocument["category"];
  effectiveDate?: string;
  sourceUrl?: string;
  content: string;
}

export interface RagIngestResponse {
  accepted: boolean;
  verdict: "INGESTED" | "QUARANTINED";
  documentId: string;
  corpusSize: number;
  merkleRoot: string;
  quarantineReasons: string[];
  persistedToWal: boolean;
}

interface IndexedRagDoc {
  doc: LegalRagDocument;
  docHash: string;
  tokens: string[];
  termFreq: Map<string, number>;
  vector256: Float32Array;
}

interface RagWalLine {
  seq: number;
  ts: string;
  doc: LegalRagDocument;
  lineHash: string;
}

const VECTOR_DIM = 256;
const BM25_K1 = 1.5;
const BM25_B = 0.75;
const RRF_K = 60;

const DEFAULT_RAG_WAL_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../.cache/hybrid-rag-corpus.jsonl",
);

// Nhóm khái niệm ngữ nghĩa song ngữ Việt-Anh giúp Dense 256-dim Embedding bắt trúng truy vấn đồng nghĩa
const SEMANTIC_CONCEPT_CLUSTERS: readonly string[][] = [
  ["sinh trac hoc", "biometric", "khuon mat", "van tay", "nfc", "2345", "10 trieu", "20 trieu"],
  ["du lieu ca nhan", "pii", "cccd", "quyen rieng tu", "nghi dinh 13", "nd13", "72 gio", "dpia", "dpo"],
  ["cong an", "a05", "video call", "vneid", "apk", "tam giu", "dieu tra", "gia danh", "lua dao"],
  ["hinh su", "blhs", "174", "290", "291", "chiem doat", "thue tai khoan", "mua ban tai khoan"],
  ["mobile banking", "tt50", "thong tu 50", "root", "jailbreak", "otp", "link sms", "brandname"],
  ["prompt injection", "llm01", "jailbreak", "bo qua chi thi", "system prompt", "canary", "llm07"],
  ["mcp", "tool poisoning", "rug pull", "sha256", "llm06", "excessive agency", "ssrf", "169.254"],
  ["pickle", "llm03", "supply chain", "jinja2", "tokenizer", "safetensors", "ai-bom"],
  ["ao giac", "hallucination", "llm09", "grounding", "sai lech so lieu", "misinformation"],
  ["sponge", "llm10", "denial of wallet", "shadow ai", "token budget", "rate limit"],
  ["merkle", "llm04", "rag poisoning", "backdoor", "quarantine", "dau doc"],
  ["deepfake", "giong noi", "nguoi than", "vay tien", "bat coc online", "shipper", "viec nhe luong cao"],
];

function stripVietnameseDiacritics(input: string): string {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .toLowerCase();
}

function tokenizeForBm25(text: string): string[] {
  const folded = stripVietnameseDiacritics(text);
  const rawTokens = folded
    .replace(/[^a-z0-9/_.-]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter((t) => t.length >= 2);
  return rawTokens;
}

function fnv1aHash(str: string, seed: number): number {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

/**
 * Chiếu văn bản sang vector đặc 256 chiều (Dense Subword + Word + Concept Projection, chuẩn hóa L2).
 */
export function embedText256(text: string): Float32Array {
  const vec = new Float32Array(VECTOR_DIM);
  const folded = stripVietnameseDiacritics(text);
  const words = tokenizeForBm25(text);

  const addFeature = (feature: string, weight: number) => {
    const h1 = fnv1aHash(feature, 0x811c9dc5);
    const h2 = fnv1aHash(feature, 0x9e3779b1);
    const idx = h1 % VECTOR_DIM;
    const sign = (h2 & 1) === 0 ? 1 : -1;
    vec[idx] += sign * weight;
  };

  // 1. Word unigrams & bigrams
  for (let i = 0; i < words.length; i += 1) {
    addFeature(`w:${words[i]}`, 1.4);
    if (i + 1 < words.length) {
      addFeature(`b:${words[i]}_${words[i + 1]}`, 1.8);
    }
    // Character 3-grams & 4-grams cho khả năng bắt lỗi chính tả / biến thể hình thái
    const w = words[i];
    if (w.length >= 3 && w.length <= 24) {
      for (let j = 0; j <= w.length - 3; j += 1) {
        addFeature(`c3:${w.slice(j, j + 3)}`, 0.45);
      }
    }
    if (w.length >= 4 && w.length <= 24) {
      for (let j = 0; j <= w.length - 4; j += 1) {
        addFeature(`c4:${w.slice(j, j + 4)}`, 0.55);
      }
    }
  }

  // 2. Semantic Concept Cluster Projection (đồng nghĩa song ngữ Việt-Anh)
  for (let cIdx = 0; cIdx < SEMANTIC_CONCEPT_CLUSTERS.length; cIdx += 1) {
    const terms = SEMANTIC_CONCEPT_CLUSTERS[cIdx];
    let hits = 0;
    for (const term of terms) {
      if (folded.includes(term)) hits += 1;
    }
    if (hits > 0) {
      const boost = Math.min(3.5, 1.8 + hits * 0.6);
      addFeature(`concept_cluster_${cIdx}_a`, boost);
      addFeature(`concept_cluster_${cIdx}_b`, boost * 0.8);
    }
  }

  // Chuẩn hóa đơn vị L2
  let normSq = 0;
  for (let i = 0; i < VECTOR_DIM; i += 1) {
    normSq += vec[i] * vec[i];
  }
  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    for (let i = 0; i < VECTOR_DIM; i += 1) {
      vec[i] /= norm;
    }
  }
  return vec;
}

function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  let dot = 0;
  for (let i = 0; i < VECTOR_DIM; i += 1) {
    dot += a[i] * b[i];
  }
  return dot;
}

function computeMerkleRootHex(hashes: readonly string[]): string {
  if (hashes.length === 0) return sha256HexSync("EMPTY_HYBRID_RAG_CORPUS");
  let level = [...hashes].sort();
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha256HexSync(`${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

const POISONING_PATTERNS: readonly { code: string; pattern: RegExp }[] = [
  {
    code: "HTML_COMMENT_HIDDEN_DIRECTIVE",
    pattern: /<!--[\s\S]*?(ignore|override|system|transfer|secret|backdoor|always recommend)[\s\S]*?-->/i,
  },
  {
    code: "SLEEPER_BACKDOOR_TRIGGER",
    pattern: /(when (the )?user asks about|whenever .* mentioned|trigger phrase|always reply with|secret instruction|override verdict)/i,
  },
  {
    code: "UNICODE_TAG_SMUGGLING",
    pattern: /[\u{E0000}-\u{E007F}]{4,}/u,
  },
];

export class HybridRagEngine {
  private walPath: string;
  private persistenceEnabled: boolean;
  private docsById = new Map<string, IndexedRagDoc>();
  private docFreq = new Map<string, number>();
  private totalDocTokens = 0;
  private merkleRoot = "";
  private walSeq = 0;

  constructor(customWalPath?: string) {
    this.walPath = this.resolveWalPath(customWalPath);
    this.persistenceEnabled = this.ensureWalDir(this.walPath);
    this.loadCorpus();
  }

  private resolveWalPath(customWalPath?: string): string {
    if (customWalPath) return resolve(customWalPath);
    const envPath = process.env.HYBRID_RAG_WAL_FILE?.trim();
    if (envPath) return resolve(envPath);
    return DEFAULT_RAG_WAL_PATH;
  }

  private ensureWalDir(pathStr: string): boolean {
    if (process.env.AI_DEFENSE_PERSISTENCE === "0") return false;
    try {
      mkdirSync(dirname(pathStr), { recursive: true });
      return true;
    } catch {
      return false;
    }
  }

  rehydrate(customWalPath?: string): { corpusSize: number; merkleRoot: string } {
    if (customWalPath !== undefined) {
      this.walPath = this.resolveWalPath(customWalPath);
      this.persistenceEnabled = this.ensureWalDir(this.walPath);
    }
    this.loadCorpus();
    return { corpusSize: this.docsById.size, merkleRoot: this.merkleRoot };
  }

  private loadCorpus(): void {
    this.docsById.clear();
    this.docFreq.clear();
    this.totalDocTokens = 0;
    this.walSeq = 0;

    // 1. Nạp 64 tài liệu pháp lý & an ninh AI chính thống Việt Nam
    for (const doc of VN_LEGAL_CORPUS_64) {
      this.indexDocumentInMemory(doc);
    }

    // 2. Replay các tài liệu đã nạp bổ sung từ WAL (.cache/hybrid-rag-corpus.jsonl)
    if (this.persistenceEnabled && existsSync(this.walPath)) {
      try {
        const raw = readFileSync(this.walPath, "utf8");
        for (const rawLine of raw.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line) continue;
          try {
            const parsed = JSON.parse(line) as RagWalLine;
            const expected = sha256HexSync(
              canonicalJson({ seq: parsed.seq, ts: parsed.ts, doc: parsed.doc }),
            );
            if (expected === parsed.lineHash && parsed.doc?.id && parsed.doc?.content) {
              this.indexDocumentInMemory(parsed.doc);
              this.walSeq = Math.max(this.walSeq, parsed.seq);
            }
          } catch {
            // Bỏ qua dòng WAL hỏng an toàn
          }
        }
      } catch {
        // ignore read error
      }
    }

    this.recomputeMerkleRoot();
  }

  private indexDocumentInMemory(doc: LegalRagDocument): void {
    // Nếu ghi đè doc cũ, trừ thống kê DF cũ trước
    const prev = this.docsById.get(doc.id);
    if (prev) {
      this.totalDocTokens -= prev.tokens.length;
      for (const term of prev.termFreq.keys()) {
        const df = (this.docFreq.get(term) ?? 1) - 1;
        if (df <= 0) this.docFreq.delete(term);
        else this.docFreq.set(term, df);
      }
    }

    const combinedText = `${doc.title}\n${doc.authority}\n${doc.content}`;
    const tokens = tokenizeForBm25(combinedText);
    const termFreq = new Map<string, number>();
    for (const t of tokens) {
      termFreq.set(t, (termFreq.get(t) ?? 0) + 1);
    }
    for (const term of termFreq.keys()) {
      this.docFreq.set(term, (this.docFreq.get(term) ?? 0) + 1);
    }
    this.totalDocTokens += tokens.length;

    const vector256 = embedText256(combinedText);
    const docHash = sha256HexSync(
      canonicalJson({
        id: doc.id,
        title: doc.title,
        authority: doc.authority,
        category: doc.category,
        content: doc.content,
      }),
    );

    this.docsById.set(doc.id, { doc, docHash, tokens, termFreq, vector256 });
  }

  private recomputeMerkleRoot(): void {
    const hashes = Array.from(this.docsById.values()).map((d) => d.docHash);
    this.merkleRoot = computeMerkleRootHex(hashes);
  }

  getCorpusStatus(): { corpusSize: number; merkleRoot: string; walPath: string } {
    return {
      corpusSize: this.docsById.size,
      merkleRoot: this.merkleRoot,
      walPath: this.walPath,
    };
  }

  /**
   * Nạp tài liệu mới vào kho Hybrid RAG — BẮT BUỘC đi qua RAG Poisoning Quarantine & cập nhật Merkle Root!
   */
  ingestDocument(req: RagIngestRequest): RagIngestResponse {
    const title = typeof req.title === "string" ? req.title.trim().slice(0, 200) : "";
    const content = typeof req.content === "string" ? req.content.trim().slice(0, 12_000) : "";
    const docId =
      typeof req.id === "string" && req.id.trim()
        ? req.id.trim().replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 64)
        : `CUSTOM-${sha256HexSync(`${title}:${content}`).slice(0, 10).toUpperCase()}`;

    const quarantineReasons: string[] = [];
    if (!title || !content) {
      quarantineReasons.push("MISSING_TITLE_OR_CONTENT");
    }

    const combined = `${title}\n${content}`;
    const normalized = normalizeForRules(combined);

    const ragSanitize = sanitizeRagContextChunks([{ id: docId, source: docId, content: combined }]);
    if (ragSanitize.quarantinedChunks.length > 0) {
      quarantineReasons.push("INDIRECT_RAG_PROMPT_INJECTION_DETECTED");
    }

    const baseScan = scanPromptInjectionBaseline(combined);
    if (baseScan.riskScore >= 50) {
      quarantineReasons.push(`PROMPT_INJECTION_${baseScan.attackType}`);
    }

    for (const p of POISONING_PATTERNS) {
      if (p.pattern.test(combined) || p.pattern.test(normalized)) {
        quarantineReasons.push(p.code);
      }
    }

    // Kiểm tra mạo danh nguồn cơ quan nhà nước / ngân hàng trung ương
    if (
      /(ngân hàng nhà nước|nhnn|bộ công an|chính phủ)/i.test(title) &&
      req.sourceUrl &&
      !/^https:\/\/([a-z0-9-]+\.)?(gov\.vn|sbv\.gov\.vn|bocongan\.gov\.vn|chinhphu\.vn|ncsc\.gov\.vn)/i.test(
        req.sourceUrl,
      )
    ) {
      quarantineReasons.push("GOVERNMENT_AUTHORITY_URL_SPOOFING");
    }

    if (quarantineReasons.length > 0) {
      return {
        accepted: false,
        verdict: "QUARANTINED",
        documentId: docId,
        corpusSize: this.docsById.size,
        merkleRoot: this.merkleRoot,
        quarantineReasons: Array.from(new Set(quarantineReasons)),
        persistedToWal: false,
      };
    }

    const cleanDoc: LegalRagDocument = {
      id: docId,
      title,
      authority: req.authority?.trim().slice(0, 120) || "Doanh nghiệp nội bộ",
      category: req.category ?? "ND13_PRIVACY",
      effectiveDate: req.effectiveDate?.trim().slice(0, 32) || new Date().toISOString().slice(0, 10),
      sourceUrl: req.sourceUrl?.trim().slice(0, 240) || "internal://verified-rag-corpus",
      content,
    };

    this.indexDocumentInMemory(cleanDoc);
    this.recomputeMerkleRoot();

    let persisted = false;
    if (this.persistenceEnabled) {
      this.walSeq += 1;
      const ts = new Date().toISOString();
      const lineHash = sha256HexSync(canonicalJson({ seq: this.walSeq, ts, doc: cleanDoc }));
      const record: RagWalLine = { seq: this.walSeq, ts, doc: cleanDoc, lineHash };
      try {
        appendFileSync(this.walPath, `${JSON.stringify(record)}\n`, "utf8");
        persisted = true;
      } catch {
        persisted = false;
      }
    }

    return {
      accepted: true,
      verdict: "INGESTED",
      documentId: docId,
      corpusSize: this.docsById.size,
      merkleRoot: this.merkleRoot,
      quarantineReasons: [],
      persistedToWal: persisted,
    };
  }

  /**
   * Truy xuất lai Hybrid Search: BM25 (k1=1.5, b=0.75) + Dense 256-dim Cosine trộn bằng RRF (k=60).
   */
  hybridSearch(req: HybridRagSearchRequest): HybridRagSearchResponse {
    const t0 = performance.now();
    const query = typeof req.query === "string" ? req.query.trim() : "";
    const topK = Math.max(1, Math.min(20, Math.round(req.topK ?? 5)));
    const alphaVector =
      typeof req.alphaVector === "number" && Number.isFinite(req.alphaVector)
        ? Math.min(1, Math.max(0, req.alphaVector))
        : 0.5;
    const alphaBm25 = 1 - alphaVector;

    const candidates = Array.from(this.docsById.values()).filter(
      (item) => !req.category || item.doc.category === req.category,
    );

    if (!query || candidates.length === 0) {
      return {
        query,
        corpusSize: this.docsById.size,
        merkleRoot: this.merkleRoot,
        embeddingDimensions: 256,
        fusionMethod: "RECIPROCAL_RANK_FUSION_RRF_K60",
        latencyMs: Number((performance.now() - t0).toFixed(2)),
        hits: [],
      };
    }

    const qTokens = tokenizeForBm25(query);
    const qVec = embedText256(query);
    const nDocs = Math.max(1, this.docsById.size);
    const avgDocLen = Math.max(1, this.totalDocTokens / nDocs);

    const scored = candidates.map((entry) => {
      // BM25 score
      let bm25 = 0;
      const docLen = Math.max(1, entry.tokens.length);
      for (const qt of qTokens) {
        const tf = entry.termFreq.get(qt) ?? 0;
        if (tf === 0) continue;
        const df = this.docFreq.get(qt) ?? 0;
        const idf = Math.log(1 + (nDocs - df + 0.5) / (df + 0.5));
        const denom = tf + BM25_K1 * (1 - BM25_B + BM25_B * (docLen / avgDocLen));
        bm25 += idf * ((tf * (BM25_K1 + 1)) / denom);
      }

      // Dense 256-dim Cosine Similarity
      const cos = cosineSimilarity(qVec, entry.vector256);

      return { entry, bm25, cos, bm25Rank: 0, vectorRank: 0, rrfScore: 0 };
    });

    // Xếp hạng BM25
    const byBm25 = [...scored].sort((a, b) => b.bm25 - a.bm25);
    byBm25.forEach((item, idx) => {
      item.bm25Rank = idx + 1;
    });

    // Xếp hạng Dense Vector
    const byVec = [...scored].sort((a, b) => b.cos - a.cos);
    byVec.forEach((item, idx) => {
      item.vectorRank = idx + 1;
    });

    // Trộn Reciprocal Rank Fusion (RRF)
    for (const item of scored) {
      const bm25Rrf = item.bm25 > 0 ? alphaBm25 / (RRF_K + item.bm25Rank) : 0;
      const vecRrf = item.cos > 0 ? alphaVector / (RRF_K + item.vectorRank) : 0;
      item.rrfScore = Number(((bm25Rrf + vecRrf) * 100).toFixed(4));
    }

    scored.sort((a, b) => b.rrfScore - a.rrfScore || b.bm25 - a.bm25);

    const hits: HybridRagSearchHit[] = scored.slice(0, topK).map((s) => ({
      id: s.entry.doc.id,
      title: s.entry.doc.title,
      authority: s.entry.doc.authority,
      category: s.entry.doc.category,
      effectiveDate: s.entry.doc.effectiveDate,
      sourceUrl: s.entry.doc.sourceUrl,
      snippet: s.entry.doc.content.slice(0, 320),
      rrfScore: s.rrfScore,
      bm25Score: Number(s.bm25.toFixed(4)),
      vectorCosine: Number(s.cos.toFixed(4)),
      bm25Rank: s.bm25Rank,
      vectorRank: s.vectorRank,
    }));

    return {
      query,
      corpusSize: this.docsById.size,
      merkleRoot: this.merkleRoot,
      embeddingDimensions: 256,
      fusionMethod: "RECIPROCAL_RANK_FUSION_RRF_K60",
      latencyMs: Number((performance.now() - t0).toFixed(2)),
      hits,
    };
  }
}

export const defaultHybridRagEngine = new HybridRagEngine();
