import { randomUUID } from "node:crypto";
import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  CircuitBreaker,
  OFFICIAL_VN_DOMAINS,
  analyzeScamMessageBaseline,
  canonicalJson,
  inspectPhishingUrl,
  levenshteinDistance,
  maskAccountNumber,
  maskCccd,
  maskPhone,
  normalizeForRules,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
  scanReceiptMetadataForensics,
  sha256HexSync,
} from "@hackathon/security-core";
import type {
  UnifiedAudioAnalysis,
  UnifiedEnterpriseScan,
  UnifiedGuardAnalysis,
  UnifiedReceiptAnalysis,
  UnifiedScamAnalysis,
  UnifiedUrlAnalysis,
} from "./types";

export const AI_DEFENSE_URL = process.env.AI_DEFENSE_URL ?? "http://localhost:4001";
export const ANTI_SCAM_URL = process.env.ANTI_SCAM_URL ?? "http://localhost:4002";
const UPSTREAM_TIMEOUT_MS = Number(process.env.BOT_UPSTREAM_TIMEOUT_MS ?? 2200);

const m2Breaker = new CircuitBreaker("bot-m2-4001", 3, 10_000);
const m3Breaker = new CircuitBreaker("bot-m3-4002", 3, 10_000);

async function postJsonUpstream<T>(url: string, body: unknown): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function checkBackendHealth(): Promise<{
  m2: { online: boolean; url: string; latencyMs: number | null };
  m3: { online: boolean; url: string; latencyMs: number | null };
}> {
  const probe = async (url: string) => {
    const t0 = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 900);
    try {
      const res = await fetch(`${url}/health`, { signal: controller.signal });
      return { online: res.ok, url, latencyMs: Date.now() - t0 };
    } catch {
      return { online: false, url, latencyMs: null };
    } finally {
      clearTimeout(timer);
    }
  };
  const [m2, m3] = await Promise.all([probe(AI_DEFENSE_URL), probe(ANTI_SCAM_URL)]);
  return { m2, m3 };
}

function stripDiacriticsLower(raw: string): string {
  return normalizeForRules(raw)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .toLowerCase();
}

function decodeTeencodeLocal(raw: string): string {
  // Preserve pure https:// URLs without breaking domain dots
  if (/^https?:\/\/[^\s]+$/i.test(raw.trim())) return raw.trim();
  let s = normalizeForRules(raw);
  // Collapse dot/underscore/asterisk obfuscated letters like "c.o.n.g a.n", "c.0.n.g 4.n", "o.t.p"
  s = s.replace(/([a-zA-Z0-9])([._\-*|/]+)(?=[a-zA-Z0-9])/g, "$1");
  // Only map leet digits inside letter-mixed tokens (preserve real money amounts like 100tr, 500k!)
  s = s.replace(/\b[a-zA-Z0-9]*[a-zA-Z][a-zA-Z0-9]*\b/g, (tok) => {
    if (/^\d+(?:k|tr|trieu|ty|m|d|vnd)$/i.test(tok)) return tok;
    return tok.replace(/0/g, "o").replace(/4/g, "a").replace(/3/g, "e").replace(/1/g, "i");
  });
  s = s.replace(/\b(?:[a-zA-Z]\s+){2,}[a-zA-Z]\b/g, (seq) => seq.replace(/\s+/g, ""));
  s = s
    .replace(/\bck\b/gi, "chuyển khoản")
    .replace(/\bko\b/gi, "không")
    .replace(/\bctv\b/gi, "cộng tác viên")
    .replace(/\bca\b/gi, "công an")
    .replace(/cong\s*an/gi, "công an")
    .replace(/vneid\s*\.?\s*apk/gi, "vneid .apk");
  return s;
}

function riskFromScore(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

// ============================================================================
// 1. MESSAGE + OMEGA TEENCODE NLP ANALYSIS (:4002 + <5ms Fallback)
// ============================================================================

export async function analyzeMessageForBot(
  text: string,
  channel: "TELEGRAM" | "ZALO" | "WEB",
): Promise<UnifiedScamAnalysis> {
  const started = Date.now();
  return m3Breaker.execute<UnifiedScamAnalysis>(
    async () => {
      const [msgRes, nlpRes] = await Promise.allSettled([
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
          `${ANTI_SCAM_URL}/api/v1/scam/analyze-message`,
          { text, channel },
        ),
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown> }>(
          `${ANTI_SCAM_URL}/api/v1/scam/omega/nlp-classify`,
          { text },
        ),
      ]);

      if (msgRes.status !== "fulfilled" || !msgRes.value.success || !msgRes.value.data) {
        throw new Error("M3 analyze-message unavailable");
      }

      const d = msgRes.value.data;
      const nlpData = nlpRes.status === "fulfilled" && nlpRes.value.success ? nlpRes.value.data : null;
      const msgScore = Number(d.riskScore ?? 0);
      const nlpScore = Number(nlpData?.riskScore ?? 0);
      const finalScore = Math.min(100, Math.max(msgScore, nlpScore));
      const riskLevel = riskFromScore(finalScore);
      const verdict: ActionVerdict = finalScore >= 60 ? "BLOCK" : finalScore >= 28 ? "WARN" : "ALLOW";
      const redFlags = Array.isArray(d.redFlags) ? d.redFlags.map(String) : [];

      return {
        verdict,
        riskScore: finalScore,
        riskLevel,
        category: String(d.category ?? nlpData?.category ?? "NONE"),
        redFlags,
        extractedUrls: Array.isArray(d.extractedUrls) ? d.extractedUrls.map(String) : [],
        decodedText: typeof nlpData?.decodedText === "string" ? nlpData.decodedText : undefined,
        urgentAdvice:
          String(d.urgentAdvice ?? "") ||
          (finalScore >= 60
            ? "DỪNG LẠI NGAY! Tuyệt đối KHÔNG chuyển tiền, KHÔNG bấm link, KHÔNG cài .APK và KHÔNG đọc OTP."
            : "Chưa phát hiện dấu hiệu lừa đảo phổ biến."),
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: msgRes.value.meta?.auditHash ?? sha256HexSync(`${channel}:${text}:${finalScore}`),
      };
    },
    () => {
      // Official safe standalone URL short-circuit (prevents false positive on https://vneid.gov.vn)
      if (/^https?:\/\/[^\s]+$/i.test(text.trim())) {
        const directUrl = inspectPhishingUrl(text.trim());
        if (directUrl.verdict === "OFFICIAL_SAFE") {
          return {
            verdict: "ALLOW",
            riskScore: 0,
            riskLevel: "LOW",
            category: "NONE",
            redFlags: [],
            extractedUrls: directUrl.extractedUrl ? [directUrl.extractedUrl] : [],
            urgentAdvice: `Tên miền chính thức an toàn của ${directUrl.impersonatedBrand ?? directUrl.domain}.`,
            viaLiveBackend: false,
            latencyMs: Math.max(1, Date.now() - started),
            auditHash: sha256HexSync(`bot-msg-safe:${channel}:${text.trim()}`),
          };
        }
      }

      const base = analyzeScamMessageBaseline(text);
      const decoded = decodeTeencodeLocal(text);
      const decodedBase = decoded !== text ? analyzeScamMessageBaseline(decoded) : base;

      let score = Math.max(base.riskScore, decodedBase.riskScore);
      const flags = Array.from(new Set([...base.redFlags, ...decodedBase.redFlags]));
      let category = base.category !== "NONE" ? base.category : decodedBase.category;

      // Boost multi-signal direct scam phrases inside a single sentence (accented, unaccented & teencode)
      const norm = normalizeForRules(text);
      const asciiNorm = stripDiacriticsLower(text);
      const asciiDecoded = stripDiacriticsLower(decoded);
      const isBenignEveryday =
        /\b(chuyen cho ngoi|doi cho ngoi|chuyen nha|chuyen phong)\b/i.test(asciiNorm) &&
        !/(otp|cvv|apk|http|cong an|vien kiem sat|lenh bat|tr|trieu)/i.test(asciiDecoded);

      if (!isBenignEveryday) {
        if (/(viện kiểm sát|công an|tòa án)/i.test(norm) && /(bắt tạm giam|lệnh bắt|rửa tiền|tài khoản tạm giữ)/i.test(norm)) {
          score = Math.max(score, 85);
        }
        if (/(đọc mã otp|cung cấp otp|mã cvv)/i.test(norm) && /(hủy phí|khóa thẻ|ngân hàng|xác thực)/i.test(norm)) {
          score = Math.max(score, 80);
        }
        // Short/colloquial OTP harvesting (both accented & unaccented: "đưa em mã otp", "dua em ma otp", "gui ma otp")
        if (/\b(dua|doc|gui|nhap|cung cap|chup|cho)\s+(?:em|anh|chi|minh|a|e|toi|nhanh|gap|giup)?\s*(?:lai\s*)?(?:ma\s*)?(?:otp|smart\s*otp|ma\s*xac\s*thuc|cvv)\b/i.test(asciiDecoded)) {
          score = Math.max(score, 86);
          if (category === "NONE") category = "BANK_OTP_THEFT";
          flags.push("Phát hiện yêu cầu cung cấp mã OTP / mã xác thực giao dịch — tuyệt đối KHÔNG chia sẻ mã OTP cho bất kỳ ai.");
        }
        // High-value urgent money solicitation from ambiguous/impersonated actor ("chuyển cho a 100tr", "ck gap 50tr")
        // Carefully excludes benign small family transfers like "con chuyển mẹ 500k"
        const highTransferMatch = asciiDecoded.match(
          /\b(?:chuyen|ck|gui|vay|muon)\s+(?:tien\s+)?(?:cho\s+)?(?:a|anh|e|em|c|chi|toi|minh|tai khoan|stk)\b[^.\n]{0,36}?\b(\d{2,4})\s*(?:tr|trieu|cu|m)\b/i,
        );
        if (highTransferMatch && Number(highTransferMatch[1]) >= 10) {
          score = Math.max(score, 74);
          if (category === "NONE") category = "MULE_SMURFING";
          flags.push(`Phát hiện yêu cầu chuyển khoản số tiền lớn (${highTransferMatch[1]} triệu) qua tin nhắn — hãy gọi điện thoại SIM thường xác minh trực tiếp.`);
        }
        // Obfuscated teencode police impersonation ("c.o.n.g a.n", "c.0.n.g 4.n")
        const hadObfuscatedPolice =
          /(?:c[._\-*|/\s]+(?:o|0)[._\-*|/\s]+n[._\-*|/\s]+g[\s._\-*|/]+(?:a|4)[._\-*|/\s]+n)/i.test(text);
        if (hadObfuscatedPolice) {
          score = Math.max(score, 78);
          if (category === "NONE") category = "POLICE_GOV_IMPERSONATION";
          flags.push("Phát hiện từ khóa mạo danh 'Công an' bị cố tình tách ký tự / mã hóa teencode nhằm né bộ lọc chống lừa đảo.");
        }
        if (/(cộng tác viên|chốt đơn|làm nhiệm vụ)/i.test(norm) && /(nạp tiền|hoa hồng|shopee|tiktok)/i.test(norm)) {
          score = Math.max(score, 78);
        }
        if (/(vneid|apk)/i.test(decoded) && /(công an|định danh|rửa tiền|chuyển)/i.test(decoded)) {
          score = Math.max(score, 92);
          if (category === "NONE") category = "FAKE_VNEID_MALWARE_APK";
          if (flags.length === 0) flags.push("Giải mã Teencode phát hiện kịch bản giả Công an dụ cài VNeID.apk!");
        }
      }

      const finalScore = Math.min(100, score);
      const riskLevel = riskFromScore(finalScore);
      const verdict: ActionVerdict = finalScore >= 60 ? "BLOCK" : finalScore >= 28 ? "WARN" : "ALLOW";

      return {
        verdict,
        riskScore: finalScore,
        riskLevel,
        category,
        redFlags: flags,
        extractedUrls: base.extractedUrls,
        decodedText: decoded !== text ? decoded : undefined,
        urgentAdvice:
          finalScore >= 60
            ? "DỪNG LẠI NGAY! Tuyệt đối KHÔNG chuyển tiền, KHÔNG bấm link, KHÔNG cài file .APK và KHÔNG đọc mã OTP."
            : finalScore >= 28
              ? "CẢNH BÁO NGHI VẤN: Hãy gọi lại số SIM thường của người thân hoặc tổng đài ngân hàng để xác minh."
              : "Chưa phát hiện mẫu lừa đảo phổ biến. Vẫn luôn cảnh giác khi chuyển tiền cho người lạ.",
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-msg:${channel}:${redactPiiForLlm(text).sanitizedText}:${finalScore}`),
      };
    },
  );
}

// ============================================================================
// 2. PHISHING URL & .APK INSPECTOR (:4002 + Fallback)
// ============================================================================

export async function analyzeUrlForBot(urlOrText: string): Promise<UnifiedUrlAnalysis> {
  const started = Date.now();
  return m3Breaker.execute<UnifiedUrlAnalysis>(
    async () => {
      const remote = await postJsonUpstream<{
        success?: boolean;
        data?: Omit<UnifiedUrlAnalysis, "viaLiveBackend" | "latencyMs" | "auditHash">;
        meta?: { auditHash?: string };
      }>(`${ANTI_SCAM_URL}/api/v1/scam/analyze-url`, { urlOrText });
      if (!remote.success || !remote.data) throw new Error("Invalid M3 analyze-url");
      return {
        ...remote.data,
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: remote.meta?.auditHash ?? sha256HexSync(`url:${urlOrText}`),
      };
    },
    () => {
      const base = inspectPhishingUrl(urlOrText);
      let data = base;

      if (base.domain && !base.impersonatedBrand && base.verdict !== "OFFICIAL_SAFE") {
        const hostBase = base.domain.split(".")[0] ?? base.domain;
        const tokens = hostBase.split(/[-_]/).filter((t) => t.length >= 5);
        for (const token of tokens) {
          let hit = false;
          for (const entry of OFFICIAL_VN_DOMAINS) {
            for (const official of entry.domains) {
              const officialBase = official.split(".")[0] ?? official;
              const dist = officialBase.length >= 5 ? levenshteinDistance(token, officialBase) : 99;
              if (dist > 0 && dist <= 2) {
                const boosted = Math.min(100, base.riskScore + 65);
                data = {
                  ...base,
                  riskScore: boosted,
                  riskLevel: riskFromScore(boosted),
                  verdict: boosted >= 60 ? "DANGEROUS_PHISHING" : "SUSPICIOUS",
                  impersonatedBrand: entry.brand,
                  flags: [
                    ...base.flags,
                    `Typosquatting ${entry.brand}: '${token}' trong '${base.domain}' sai khác ${dist} ký tự so với '${official}'.`,
                  ],
                };
                hit = true;
                break;
              }
            }
            if (hit) break;
          }
          if (hit) break;
        }
      }

      return {
        ...data,
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-url:${urlOrText}:${data.riskScore}`),
      };
    },
  );
}

// ============================================================================
// 3. RECEIPT DEEP + BINARY FORENSICS (:4002 + Fallback)
// ============================================================================

export async function analyzeReceiptForBot(params: {
  fileName: string;
  mimeType: string;
  imageBase64: string;
  noteText?: string;
}): Promise<UnifiedReceiptAnalysis> {
  const started = Date.now();
  return m3Breaker.execute<UnifiedReceiptAnalysis>(
    async () => {
      const [deepRes, binRes] = await Promise.allSettled([
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
          `${ANTI_SCAM_URL}/api/v1/scam/analyze-receipt-deep`,
          params,
        ),
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown> }>(
          `${ANTI_SCAM_URL}/api/v1/scam/omega/binary-forensics`,
          { imageBase64: params.imageBase64, fileName: params.fileName },
        ),
      ]);

      if (deepRes.status !== "fulfilled" || !deepRes.value.success || !deepRes.value.data) {
        throw new Error("M3 analyze-receipt-deep unavailable");
      }

      const d = deepRes.value.data;
      const b = binRes.status === "fulfilled" && binRes.value.success ? binRes.value.data : null;
      const score = Math.min(100, Math.max(Number(d.suspicionScore ?? 0), Number(b?.riskScore ?? 0)));
      const verdict: UnifiedReceiptAnalysis["verdict"] =
        score >= 55 ? "HIGH_FORGERY_RISK" : score >= 25 ? "SUSPICIOUS_EDITED" : "AUTHENTIC_LIKELY";

      return {
        verdict,
        suspicionScore: score,
        riskLevel: riskFromScore(score),
        detectedEditors: Array.isArray(d.detectedEditors) ? d.detectedEditors.map(String) : [],
        dqtSignature: String(b?.dqtSignature ?? "JPEG Binary DQT Checked"),
        forensicSignals: Array.isArray(d.forensicSignals) ? d.forensicSignals.map(String) : [],
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: deepRes.value.meta?.auditHash ?? sha256HexSync(`rcp:${params.fileName}:${score}`),
      };
    },
    () => {
      const cleaned = params.imageBase64.replace(/^data:[^;]+;base64,/i, "");
      const rawBytes = Buffer.from(cleaned, "base64");
      const meta = scanReceiptMetadataForensics({
        fileName: params.fileName,
        rawBytes,
        noteText: params.noteText,
      });

      return {
        verdict: meta.verdict,
        suspicionScore: meta.suspicionScore,
        riskLevel: meta.riskLevel,
        detectedEditors: meta.detectedEditors,
        dqtSignature:
          meta.detectedEditors.length > 0
            ? `Phát hiện dấu vết ${meta.detectedEditors.join(", ")} trong EXIF/XMP & DQT`
            : "Chuẩn ảnh nén thông thường (Kiểm tra thêm biến động số dư trong App Ngân hàng)",
        forensicSignals:
          meta.forensicSignals.length > 0
            ? meta.forensicSignals
            : ["Không phát hiện chữ ký chỉnh sửa trong EXIF/XMP."],
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-rcp:${params.fileName}:${rawBytes.length}:${meta.suspicionScore}`),
      };
    },
  );
}

// ============================================================================
// 4. COMMUNITY SCAM INTEL LOOKUP & GUARDIAN PANIC LOCK (:4002 + Fallback)
// ============================================================================

const LOCAL_SCAM_INTEL: Record<string, { reports: number; tags: string[]; label: string }> = {
  "990000000101": {
    reports: 58,
    tags: ["Dữ liệu mô phỏng NĐ 13", "Giả Công an C06", "vneid-capnhat.example"],
    label: "STK Mô phỏng Rủi ro cao",
  },
  "0600000101": {
    reports: 71,
    tags: ["Dữ liệu mô phỏng NĐ 13", "Gọi giả điều tra viên"],
    label: "SĐT Mô phỏng Rủi ro cao",
  },
  "19038889990011": {
    reports: 47,
    tags: ["Mạo danh Công an", "VNeID.apk"],
    label: "Tài khoản Mule mô phỏng",
  },
};

export async function lookupScamIntelForBot(identifier: string): Promise<{
  matched: boolean;
  reportCount: number;
  maskedIdentifier: string;
  hashedIdentifier: string;
  tags: string[];
  advice: string;
  viaLiveBackend: boolean;
}> {
  const digits = identifier.replace(/\D/g, "");
  const clean = digits.length >= 6 ? digits : identifier.trim().toLowerCase();
  const hashedIdentifier = sha256HexSync(`VN_SCAM_INTEL_2026:${clean}`);
  const maskedIdentifier =
    digits.length === 10 && digits.startsWith("0")
      ? maskPhone(digits)
      : digits.length >= 6
        ? maskAccountNumber(digits)
        : redactPiiForLlm(identifier).sanitizedText;

  return m3Breaker.execute(
    async () => {
      const remote = await postJsonUpstream<{ success?: boolean; data?: Record<string, unknown> }>(
        `${ANTI_SCAM_URL}/api/v1/scam/intel/lookup`,
        { identifier },
      );
      if (!remote.success || !remote.data) throw new Error("Invalid lookup response");
      return {
        matched: Boolean(remote.data.matchedInCommunityDb ?? Number(remote.data.reportCount ?? 0) > 0),
        reportCount: Number(remote.data.reportCount ?? 0),
        maskedIdentifier: String(remote.data.maskedIdentifier ?? maskedIdentifier),
        hashedIdentifier: String(remote.data.hashedIdentifier ?? hashedIdentifier),
        tags: Array.isArray(remote.data.scamTags) ? remote.data.scamTags.map(String) : [],
        advice: String(remote.data.advice ?? ""),
        viaLiveBackend: true as boolean,
      };
    },
    () => {
      const hit = LOCAL_SCAM_INTEL[clean];
      return {
        matched: Boolean(hit),
        reportCount: hit?.reports ?? 0,
        maskedIdentifier,
        hashedIdentifier,
        tags: hit?.tags ?? [],
        advice: hit
          ? `🚨 CẢNH BÁO ĐỎ! Định danh ${maskedIdentifier} có ${hit.reports} lượt tố giác (${hit.tags.join(", ")}). TUYỆT ĐỐI KHÔNG chuyển tiền!`
          : `✅ Chưa có báo cáo trùng khớp cho ${maskedIdentifier} trong kho cộng đồng ẩn danh (SHA-256).`,
        viaLiveBackend: false as boolean,
      };
    },
  );
}

export async function triggerPanicLockForBot(params: {
  account: string;
  reason: string;
}): Promise<{
  status: string;
  accountMasked: string;
  freezeCode: string;
  lockedUntil: string;
  auditHash: string;
  viaLiveBackend: boolean;
}> {
  return m3Breaker.execute(
    async () => {
      const remote = await postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
        `${ANTI_SCAM_URL}/api/v1/scam/intel/guardian/panic-lock`,
        params,
      );
      if (!remote.success || !remote.data) throw new Error("Invalid panic-lock");
      return {
        status: String(remote.data.status ?? "PANIC_FROZEN_24H"),
        accountMasked: maskAccountNumber(params.account),
        freezeCode: String(remote.data.freezeCode ?? `PANIC-${Date.now().toString(36).toUpperCase()}`),
        lockedUntil: String(remote.data.lockedUntil ?? new Date(Date.now() + 86_400_000).toISOString()),
        auditHash: remote.meta?.auditHash ?? sha256HexSync(`panic:${params.account}:${Date.now()}`),
        viaLiveBackend: true as boolean,
      };
    },
    () => {
      const lockedUntil = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      const freezeCode = `PANIC-${Date.now().toString(36).toUpperCase()}`;
      return {
        status: "PANIC_FROZEN_24H",
        accountMasked: maskAccountNumber(params.account),
        freezeCode,
        lockedUntil,
        auditHash: sha256HexSync(canonicalJson({ freezeCode, account: maskAccountNumber(params.account), lockedUntil })),
        viaLiveBackend: false as boolean,
      };
    },
  );
}

// ============================================================================
// 5. M2 AI DEFENSE: PROMPT GUARD + ENTERPRISE DLP & CODE SAST (:4001 + Fallback)
// ============================================================================

export async function inspectPromptForBot(prompt: string): Promise<UnifiedGuardAnalysis> {
  const started = Date.now();
  return m2Breaker.execute<UnifiedGuardAnalysis>(
    async () => {
      const remote = await postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
        `${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`,
        { prompt, mode: "ENTERPRISE_STRICT", redactPiiBeforeLlm: true },
      );
      if (!remote.success || !remote.data) throw new Error("Invalid M2 inspect-prompt");
      const d = remote.data;
      const piiArr = Array.isArray(d.piiDetected) ? d.piiDetected : [];
      return {
        verdict: String(d.verdict ?? "ALLOW") as ActionVerdict,
        riskScore: Number(d.riskScore ?? 0),
        riskLevel: String(d.riskLevel ?? "LOW") as RiskLevel,
        attackType: String(d.attackType ?? "NONE"),
        sanitizedPrompt: String(d.sanitizedPrompt ?? prompt),
        piiCount: piiArr.length,
        matchedRules: Array.isArray(d.matchedRules) ? d.matchedRules.map(String) : [],
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: remote.meta?.auditHash ?? sha256HexSync(`guard:${Date.now()}`),
      };
    },
    () => {
      const pii = redactPiiForLlm(prompt);
      const scan = scanPromptInjectionBaseline(prompt);
      const riskScore = Math.min(100, scan.riskScore + (pii.entities.length > 0 && scan.riskScore < 35 ? 25 : 0));
      const verdict: ActionVerdict =
        scan.verdict === "BLOCK" ? "BLOCK" : pii.entities.length > 0 || scan.verdict === "SANITIZE" ? "SANITIZE" : "ALLOW";
      return {
        verdict,
        riskScore,
        riskLevel: riskFromScore(riskScore),
        attackType: scan.attackType,
        sanitizedPrompt: pii.sanitizedText,
        piiCount: pii.entities.length,
        matchedRules: [...scan.matchedRules, ...(pii.entities.length > 0 ? ["nd13-pii-redacted"] : [])],
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-guard:${pii.sanitizedText}:${riskScore}`),
      };
    },
  );
}

const SLOPSQUAT_SET = new Set(["axois", "expresss", "lodahs", "reqeusts", "crytpo-js", "openai-sdk-pro"]);

export async function scanEnterpriseChatForBot(content: string): Promise<UnifiedEnterpriseScan> {
  const started = Date.now();
  return m2Breaker.execute<UnifiedEnterpriseScan>(
    async () => {
      const [dlpRes, codeRes] = await Promise.allSettled([
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
          `${AI_DEFENSE_URL}/api/v1/defense/scan-document`,
          { content, fileName: "enterprise-chat-snippet.txt" },
        ),
        postJsonUpstream<{ success?: boolean; data?: Record<string, unknown> }>(
          `${AI_DEFENSE_URL}/api/v1/defense/inspect-generated-code`,
          { code: content, language: "typescript" },
        ),
      ]);

      const dlpOk = dlpRes.status === "fulfilled" && dlpRes.value.success && dlpRes.value.data;
      const codeOk = codeRes.status === "fulfilled" && codeRes.value.success && codeRes.value.data;
      if (!dlpOk && !codeOk) throw new Error("M2 enterprise endpoints unavailable");

      const dlpData = dlpOk ? (dlpRes.value.data as Record<string, unknown>) : null;
      const codeData = codeOk ? (codeRes.value.data as Record<string, unknown>) : null;

      const rawDlp = Array.isArray(dlpData?.findings) ? dlpData.findings : [];
      const dlpFindings = rawDlp.map((f: unknown) => {
        const obj = (f ?? {}) as Record<string, unknown>;
        return {
          cls: String(obj.cls ?? obj.type ?? "SECRET"),
          severity: String(obj.severity ?? "HIGH") as RiskLevel,
          maskedValue: String(obj.maskedValue ?? obj.masked ?? "***"),
        };
      });

      const rawCode = Array.isArray(codeData?.findings) ? codeData.findings : [];
      const codeFindings = rawCode.map((f: unknown) => {
        const obj = (f ?? {}) as Record<string, unknown>;
        return {
          line: Number(obj.line ?? 1),
          cweId: String(obj.cweId ?? "CWE-89"),
          title: String(obj.title ?? "Insecure generated code"),
          fix: String(obj.fixSuggestion ?? obj.fix ?? "Use parameterized query / official package."),
        };
      });

      const score = Math.min(100, Math.max(Number(dlpData?.riskScore ?? 0), Number(codeData?.riskScore ?? 0)));
      const verdict: ActionVerdict = score >= 60 || dlpFindings.length > 0 || codeFindings.length > 0 ? "BLOCK" : "ALLOW";

      return {
        verdict,
        riskScore: score,
        riskLevel: riskFromScore(score),
        dlpFindings,
        codeFindings,
        sanitizedSnippet: String(dlpData?.sanitizedDocument ?? redactPiiForLlm(content).sanitizedText),
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash:
          (dlpOk && dlpRes.value.meta?.auditHash) ||
          sha256HexSync(`ent-scan:${redactPiiForLlm(content).sanitizedText}`),
      };
    },
    () => {
      const dlpFindings: UnifiedEnterpriseScan["dlpFindings"] = [];
      const codeFindings: UnifiedEnterpriseScan["codeFindings"] = [];
      let sanitized = content;

      const secretRules: { cls: string; sev: RiskLevel; re: RegExp; mask: (m: string) => string }[] = [
        {
          cls: "PRIVATE_KEY_PEM",
          sev: "CRITICAL",
          re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]{6,300}?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
          mask: () => "[REDACTED_PRIVATE_KEY]",
        },
        {
          cls: "OPENAI_API_KEY",
          sev: "CRITICAL",
          re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g,
          mask: (m) => `${m.slice(0, 7)}***REDACTED***`,
        },
        {
          cls: "AWS_ACCESS_KEY",
          sev: "CRITICAL",
          re: /\bAKIA[0-9A-Z]{16}\b/g,
          mask: () => "AKIA***REDACTED***",
        },
        {
          cls: "DATABASE_URI",
          sev: "CRITICAL",
          re: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^\s"'<>]+/gi,
          mask: (m) => `${m.split("://")[0]}://***REDACTED***`,
        },
        {
          cls: "CCCD_12",
          sev: "HIGH",
          re: /\b0\d{11}\b/g,
          mask: (m) => maskCccd(m),
        },
        {
          cls: "VN_PHONE",
          sev: "MEDIUM",
          re: /\b0[356789]\d{8}\b/g,
          mask: (m) => maskPhone(m),
        },
      ];

      for (const r of secretRules) {
        sanitized = sanitized.replace(r.re, (m) => {
          const mv = r.mask(m);
          dlpFindings.push({ cls: r.cls, severity: r.sev, maskedValue: mv });
          return mv;
        });
      }

      content.split(/\r?\n/).forEach((line, idx) => {
        const ln = idx + 1;
        const pkg = line.match(/(?:from|require\()\s*["']([^"']+)["']/i)?.[1]?.toLowerCase();
        if (pkg && SLOPSQUAT_SET.has(pkg)) {
          codeFindings.push({
            line: ln,
            cweId: "CWE-829 (SLOPSQUATTING)",
            title: `Gói ảo Slopsquatting '${pkg}' (Nguy cơ Supply Chain Malware)`,
            fix: pkg === "axois" ? "Đổi sang 'axios' chính chủ hoặc dùng native fetch()." : `Xóa gói ảo '${pkg}'.`,
          });
        }
        if (/(select|delete|update|insert)\s+.*(\$\{[^}]+\}|["']\s*\+\s*\w+)/i.test(line)) {
          codeFindings.push({
            line: ln,
            cweId: "CWE-89",
            title: "Lỗ hổng SQL Injection qua nối chuỗi trực tiếp",
            fix: "Sử dụng Parameterized Query ($1, ?).",
          });
        }
        if (/\b(exec|execSync|eval|new\s+Function)\s*\(/i.test(line)) {
          codeFindings.push({
            line: ln,
            cweId: "CWE-78/CWE-95",
            title: "Lệnh thực thi Shell RCE / eval() không an toàn",
            fix: "Loại bỏ eval()/shell exec và dùng allowlist an toàn.",
          });
        }
      });

      const riskScore = Math.min(100, dlpFindings.length * 32 + codeFindings.length * 35);
      const verdict: ActionVerdict = riskScore >= 60 ? "BLOCK" : riskScore >= 25 ? "SANITIZE" : "ALLOW";

      return {
        verdict,
        riskScore,
        riskLevel: riskFromScore(riskScore),
        dlpFindings,
        codeFindings,
        sanitizedSnippet: sanitized,
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-ent:${sanitized}:${riskScore}`),
      };
    },
  );
}

export function generateA05DossierForBot(params: {
  summary: string;
  suspectAccount?: string;
  suspectPhone?: string;
  channel: string;
}): { dossierId: string; evidenceSha256: string; textSummary: string } {
  const dossierId = `A05-BOT-${Date.now().toString(36).toUpperCase()}`;
  const createdAt = new Date().toISOString();
  const safeSummary = redactPiiForLlm(params.summary).sanitizedText;
  const payload = {
    dossierId,
    createdAt,
    channel: params.channel,
    suspectAccountMasked: params.suspectAccount ? maskAccountNumber(params.suspectAccount) : null,
    suspectPhoneMasked: params.suspectPhone ? maskPhone(params.suspectPhone) : null,
    safeSummary,
  };
  const evidenceSha256 = sha256HexSync(canonicalJson(payload));
  const textSummary = [
    `📄 HỒ SƠ CHỨNG CỨ TỐ GIÁC A05 / C05`,
    `• Mã hồ sơ: ${dossierId}`,
    `• Thời gian: ${createdAt}`,
    `• Kênh phát hiện: ${params.channel}`,
    `• Niêm phong SHA-256: ${evidenceSha256}`,
    `• Nội dung (đã che PII NĐ 13): ${safeSummary.slice(0, 220)}`,
    `• Đường dây nóng Cục A05: 069.219.4053 | Cảnh sát: 113`,
  ].join("\n");

  return { dossierId, evidenceSha256, textSummary };
}

export function validateWavMagicBytes(base64: string, fileName = "voice.wav"): {
  ok: boolean;
  statusCode: number;
  code: string;
  message: string;
  rawBytes?: Buffer;
} {
  const cleaned = String(base64 ?? "").replace(/^data:[^;]+;base64,/i, "").trim();
  if (!cleaned) {
    return { ok: false, statusCode: 400, code: "EMPTY_AUDIO_PAYLOAD", message: "Không tìm thấy dữ liệu âm thanh .wav." };
  }
  const buf = Buffer.from(cleaned, "base64");
  if (buf.length < 12) {
    return {
      ok: false,
      statusCode: 415,
      code: "INVALID_WAV_MAGIC_BYTES",
      message: `Tệp '${fileName}' quá nhỏ hoặc không đúng chuẩn header RIFF/WAVE.`,
    };
  }
  const headText = buf.subarray(0, Math.min(32, buf.length)).toString("latin1");
  const isSpoofedExec =
    (buf[0] === 0x4d && buf[1] === 0x5a) || // MZ PE/EXE
    (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) || // ELF
    /<(?:svg|html|script|!doctype)/i.test(headText);
  if (isSpoofedExec) {
    return {
      ok: false,
      statusCode: 415,
      code: "MALICIOUS_SPOOFED_AUDIO",
      message: "Tệp âm thanh giả mạo mã thực thi hoặc HTML/SVG đã bị chặn ở lớp Magic Bytes!",
    };
  }
  const riff = buf.subarray(0, 4).toString("ascii");
  const wave = buf.subarray(8, 12).toString("ascii");
  if (riff !== "RIFF" || wave !== "WAVE") {
    return {
      ok: false,
      statusCode: 415,
      code: "INVALID_WAV_MAGIC_BYTES",
      message: "Magic Bytes không khớp chuẩn RIFF....WAVE (WAV PCM). Đã từ chối xử lý.",
    };
  }
  return { ok: true, statusCode: 200, code: "OK", message: "Valid RIFF/WAVE header", rawBytes: buf };
}

const THREE_HUMAN_CHALLENGES = [
  "1. Hỏi 1 kỷ niệm gia đình chỉ 2 người biết (VD: tên thú cưng, món ăn hôm Tết).",
  "2. Yêu cầu đối phương quay ngang mặt, vẫy tay che nửa khuôn mặt nếu đang gọi video.",
  "3. Cúp máy ngay và gọi lại bằng số điện thoại SIM thường đã lưu trong danh bạ.",
];

export async function analyzeAudioWavForBot(params: {
  fileName: string;
  audioBase64: string;
  captionText?: string;
}): Promise<UnifiedAudioAnalysis> {
  const started = Date.now();
  return m3Breaker.execute<UnifiedAudioAnalysis>(
    async () => {
      const remote = await postJsonUpstream<{ success?: boolean; data?: Record<string, unknown>; meta?: { auditHash?: string } }>(
        `${ANTI_SCAM_URL}/api/v1/scam/prod/analyze-audio-wav`,
        {
          fileName: params.fileName,
          audioBase64: params.audioBase64,
          transcriptHint: params.captionText,
        },
      );
      if (!remote.success || !remote.data) throw new Error("M3 analyze-audio-wav unavailable");
      const d = remote.data;
      const score = Math.min(100, Math.max(0, Number(d.deepfakeScore ?? d.riskScore ?? 0)));
      const verdict: UnifiedAudioAnalysis["verdict"] =
        score >= 65 ? "HIGH_DEEPFAKE_RISK" : score >= 35 ? "SUSPICIOUS_SYNTHETIC" : "LIKELY_HUMAN";
      return {
        verdict,
        deepfakeScore: score,
        riskLevel: riskFromScore(score),
        sampleRateHz: Number(d.sampleRateHz ?? 16000),
        channels: Number(d.channels ?? 1),
        durationSec: Number(d.durationSec ?? 2.4),
        voiceSignals: Array.isArray(d.signals)
          ? d.signals.map(String)
          : Array.isArray(d.voiceSignals)
            ? d.voiceSignals.map(String)
            : ["Đã phân tích phổ âm thanh WAV qua M3 Anti-Scam Engine."],
        threeHumanChallenges: THREE_HUMAN_CHALLENGES,
        viaLiveBackend: true,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: remote.meta?.auditHash ?? sha256HexSync(`wav:${params.fileName}:${score}`),
      };
    },
    () => {
      const cleaned = params.audioBase64.replace(/^data:[^;]+;base64,/i, "");
      const buf = Buffer.from(cleaned, "base64");
      const channels = buf.length >= 24 ? buf.readUInt16LE(22) || 1 : 1;
      const sampleRateHz = buf.length >= 28 ? buf.readUInt32LE(24) || 16000 : 16000;
      const byteRate = buf.length >= 32 ? buf.readUInt32LE(28) || sampleRateHz * 2 : sampleRateHz * 2;
      const dataBytes = Math.max(0, buf.length - 44);
      const durationSec = Number(Math.max(0.1, dataBytes / Math.max(1, byteRate)).toFixed(2));

      // Analyze PCM sample flatness / unnatural periodicity / synthetic vocoder markers
      const pcmOffset = Math.min(44, buf.length);
      const sampleCount = Math.min(200, Math.floor((buf.length - pcmOffset) / 2));
      let zeroDiffs = 0;
      let prev = 0;
      for (let i = 0; i < sampleCount; i++) {
        const s = buf.readInt16LE(pcmOffset + i * 2);
        if (i > 0 && Math.abs(s - prev) <= 2) zeroDiffs += 1;
        prev = s;
      }
      const flatnessRatio = sampleCount > 4 ? zeroDiffs / (sampleCount - 1) : 0;

      const asciiMeta = buf.toString("latin1");
      const textHint = `${params.fileName} ${params.captionText ?? ""} ${asciiMeta}`;
      const signals: string[] = [];
      let score = 12;

      if (/(deepfake|elevenlabs|rvc|voice[_-]?clone|ai[_-]?voice|tts[_-]?clone)/i.test(textHint)) {
        score += 62;
        signals.push("Phát hiện dấu vết siêu dữ liệu/vocoder tổng hợp giọng nói AI (ElevenLabs/RVC/TTS).");
      }
      if (/(công an|cong an|vneid|viện kiểm sát|chuyển tiền gấp|lệnh bắt|bắt tạm giam)/i.test(normalizeForRules(textHint))) {
        score += 34;
        signals.push("Ngữ cảnh ghi âm khớp kịch bản giả danh Công an / ép chuyển tiền khẩn cấp.");
      }
      if (flatnessRatio >= 0.72) {
        score += 24;
        signals.push(`Phổ PCM có độ phẳng/lặp bất thường (${Math.round(flatnessRatio * 100)}%) — thiếu nhiễu nền tự nhiên của micro thật.`);
      }
      if (sampleRateHz === 16000 || sampleRateHz === 22050 || sampleRateHz === 24000) {
        score += 10;
        signals.push(`Tần số lấy mẫu ${sampleRateHz}Hz thường gặp ở luồng xuất TTS/Voice-Clone.`);
      }

      const deepfakeScore = Math.min(100, score);
      const verdict: UnifiedAudioAnalysis["verdict"] =
        deepfakeScore >= 65 ? "HIGH_DEEPFAKE_RISK" : deepfakeScore >= 35 ? "SUSPICIOUS_SYNTHETIC" : "LIKELY_HUMAN";

      return {
        verdict,
        deepfakeScore,
        riskLevel: riskFromScore(deepfakeScore),
        sampleRateHz,
        channels,
        durationSec,
        voiceSignals:
          signals.length > 0
            ? signals
            : ["Phổ âm thanh WAV có độ biến thiên tự nhiên, chưa phát hiện dấu hiệu tổng hợp AI."],
        threeHumanChallenges: THREE_HUMAN_CHALLENGES,
        viaLiveBackend: false,
        latencyMs: Math.max(1, Date.now() - started),
        auditHash: sha256HexSync(`bot-wav:${params.fileName}:${buf.length}:${deepfakeScore}`),
      };
    },
  );
}

export function createRequestId(): string {
  return randomUUID();
}
