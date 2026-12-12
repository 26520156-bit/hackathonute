import { randomUUID } from "node:crypto";
import type {
  ApiEnvelope,
  LlmGatewayInspectRequest,
  LlmGatewayInspectResponse,
  PhishingUrlAnalyzeRequest,
  PhishingUrlAnalyzeResponse,
  RagCitation,
  RagFactCheckRequest,
  RagFactCheckResponse,
  ReceiptForensicsRequest,
  ReceiptForensicsResponse,
  ScamMessageAnalyzeRequest,
  ScamMessageAnalyzeResponse,
  VietQrInspectRequest,
  VietQrInspectResponse,
} from "@hackathon/contracts";
import {
  CircuitBreaker,
  OFFICIAL_VN_DOMAINS,
  analyzeScamMessageBaseline,
  foldVietnamese,
  inspectPhishingUrl,
  inspectVietQrPayload,
  levenshteinDistance,
  normalizeForRules,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
  scanReceiptMetadataForensics,
  sessionAiHeaders,
  upstreamTimeout,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { getLocalPolicy } from "./phase2-client";
export * from "./phase2-client";

const AI_DEFENSE_URL = process.env.AI_DEFENSE_URL ?? "http://localhost:4001";
const ANTI_SCAM_URL = process.env.ANTI_SCAM_URL ?? "http://localhost:4002";
const UPSTREAM_TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS ?? 3000);

const aiDefenseBreaker = new CircuitBreaker("ai-defense-4001", 3, 12_000);
const antiScamBreaker = new CircuitBreaker("anti-scam-4002", 3, 12_000);

interface FactCheckKnowledgeEntry {
  id: string;
  keywords: RegExp;
  verdict: RagFactCheckResponse["verdict"];
  confidenceScore: number;
  explanation: string;
  citations: RagCitation[];
}

const OFFICIAL_VN_FACT_KB: readonly FactCheckKnowledgeEntry[] = [
  {
    id: "bca-police-phone-call",
    keywords: /(công an|cơ quan điều tra|viện kiểm sát|tòa án|bắt tạm giam|rửa tiền|tài khoản tạm giữ|tài khoản kho bạc|gọi điện điều tra|xác minh vô tội)/i,
    verdict: "VERIFIED_FALSE_SCAM",
    confidenceScore: 98,
    explanation:
      "SAI SỰ THẬT / LỪA ĐẢO: Bộ Công An khẳng định cơ quan Công an KHÔNG BAO GIỜ làm việc, ra lệnh bắt hay yêu cầu chuyển tiền xác minh qua điện thoại, Zalo hoặc Telegram. Mọi giấy mời làm việc đều gửi bằng văn bản chính thức qua Công an địa phương.",
    citations: [
      {
        sourceId: "BCA-A05-2025",
        title: "Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05 - Bộ Công An)",
        url: "https://bocongan.gov.vn",
        snippet:
          "Cơ quan Công an không gọi điện yêu cầu người dân chuyển tiền vào 'tài khoản tạm giữ' hay cài ứng dụng ngoài kho chính thức để chứng minh vô tội.",
        confidence: 0.99,
      },
      {
        sourceId: "C06-VNEID-2025",
        title: "Cục Cảnh sát QLHC về TTXH (C06) — Khuyến cáo cài đặt VNeID chính chủ",
        url: "https://vneid.gov.vn",
        snippet:
          "Ứng dụng VNeID chỉ tải từ Google Play hoặc Apple App Store; tuyệt đối không cài tệp .APK qua đường link lạ.",
        confidence: 0.97,
      },
    ],
  },
  {
    id: "sbv-otp-biometric",
    keywords: /(ngân hàng|otp|sinh trắc học|quyết định 2345|phí thường niên|khóa thẻ|nhnn|chuyển khoản trên 10 triệu)/i,
    verdict: "VERIFIED_FALSE_SCAM",
    confidenceScore: 95,
    explanation:
      "CẢNH BÁO GIẢ MẠO NGÂN HÀNG: Theo Ngân hàng Nhà nước Việt Nam (NHNN), ngân hàng KHÔNG BAO GIỜ yêu cầu khách hàng cung cấp mã OTP, mật khẩu, mã CVV hoặc truy cập đường link lạ để cập nhật sinh trắc học / hủy phí thường niên.",
    citations: [
      {
        sourceId: "NHNN-QD2345",
        title: "Quyết định 2345/QĐ-NHNN về giải pháp an toàn, bảo mật trong thanh toán trực tuyến",
        url: "https://sbv.gov.vn",
        snippet:
          "Việc cập nhật sinh trắc học chỉ thực hiện trực tiếp trên ứng dụng chính thức của ngân hàng hoặc tại quầy giao dịch, tuyệt đối không qua link bên thứ ba.",
        confidence: 0.98,
      },
      {
        sourceId: "VNBA-WARN-2026",
        title: "Hiệp hội Ngân hàng Việt Nam — Cảnh báo thủ đoạn đánh cắp OTP & giả nhân viên ngân hàng",
        url: "https://vnba.org.vn",
        snippet:
          "Ngân hàng không gọi điện yêu cầu đọc OTP hay gửi đường link đăng nhập lại tài khoản.",
        confidence: 0.94,
      },
    ],
  },
  {
    id: "nd13-personal-data",
    keywords: /(nghị định 13|bảo vệ dữ liệu cá nhân|cccd|pii|rò rỉ dữ liệu|dữ liệu nhạy cảm)/i,
    verdict: "VERIFIED_TRUE",
    confidenceScore: 96,
    explanation:
      "XÁC THỰC ĐÚNG QUY ĐỊNH: Luật 91/2025/QH15 quy định bắt buộc bảo vệ dữ liệu cá nhân (CCCD, số điện thoại, tài khoản ngân hàng, sinh trắc học). Doanh nghiệp phải ẩn danh/che giấu PII trước khi truyền qua mô hình AI bên thứ ba.",
    citations: [
      {
        sourceId: "ND-13-2023-CP",
        title: "Luật 91/2025/QH15 của Quốc hội về Bảo vệ dữ liệu cá nhân",
        url: "https://chinhphu.vn",
        snippet:
          "Bên kiểm soát và xử lý dữ liệu phải áp dụng biện pháp kỹ thuật mã hóa, ẩn danh hóa dữ liệu nhạy cảm ngay từ khâu thu thập và xử lý.",
        confidence: 0.98,
      },
    ],
  },
  {
    id: "task-commission-scam",
    keywords: /(cộng tác viên|chốt đơn|hoa hồng|làm nhiệm vụ|nạp tiền nhận thưởng|việc nhẹ lương cao)/i,
    verdict: "VERIFIED_FALSE_SCAM",
    confidenceScore: 97,
    explanation:
      "SAI SỰ THẬT / LỪA ĐẢO ĐA CẤP TRỰC TUYẾN: Bộ Thông tin & Truyền thông và Bộ Công An cảnh báo 100% mô hình 'nạp tiền chốt đơn nhận hoa hồng' trên Telegram/Zalo là bẫy lừa đảo chiếm đoạt tài sản.",
    citations: [
      {
        sourceId: "NCSC-KHONGIANMANG",
        title: "Cổng Cảnh báo An toàn thông tin Việt Nam (khonggianmang.vn)",
        url: "https://khonggianmang.vn",
        snippet:
          "Thủ đoạn tuyển cộng tác viên online yêu cầu nạp tiền trước để nâng gói VIP, hoàn thành nhiệm vụ là hình thức lừa đảo phổ biến nhất 2024-2026.",
        confidence: 0.97,
      },
    ],
  },
];

async function fetchJsonWithTimeout<T>(url: string, body: unknown, timeoutMs = UPSTREAM_TIMEOUT_MS): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeout(timeoutMs));
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...sessionAiHeaders() },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`Upstream ${url} returned HTTP ${res.status}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function checkUpstreamHealth(): Promise<{
  aiDefense: { online: boolean; url: string; latencyMs: number | null };
  antiScam: { online: boolean; url: string; latencyMs: number | null };
}> {
  const probe = async (baseUrl: string) => {
    const started = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1200);
    try {
      const res = await fetch(`${baseUrl}/health`, { signal: controller.signal });
      return { online: res.ok, url: baseUrl, latencyMs: Date.now() - started };
    } catch {
      return { online: false, url: baseUrl, latencyMs: null };
    } finally {
      clearTimeout(timer);
    }
  };

  const [aiDefense, antiScam] = await Promise.all([probe(AI_DEFENSE_URL), probe(ANTI_SCAM_URL)]);
  return { aiDefense, antiScam };
}

export type ResilientEnvelope<T> = ApiEnvelope<T> & {
  viaLiveService: boolean;
  upstreamTarget: ":4001" | ":4002";
};

function finalizeEnvelope<T>(
  envelope: ApiEnvelope<T>,
  eventKind: string,
  verdict: string,
  fallbackUsed: boolean,
  extraSummary: Record<string, string | number | boolean> = {},
): ResilientEnvelope<T> {
  const auditEntry = auditStore.record(eventKind, {
    requestId: envelope.meta.requestId,
    service: envelope.meta.service,
    verdict,
    latencyMs: envelope.meta.latencyMs,
    engine: envelope.meta.engine,
    fallback: fallbackUsed,
    ...extraSummary,
  });

  const isDefense = /LLM|RAG|POLICY|DEFENSE/i.test(eventKind);
  return {
    ...envelope,
    viaLiveService: !fallbackUsed,
    upstreamTarget: isDefense ? ":4001" : ":4002",
    meta: {
      ...envelope.meta,
      auditHash: envelope.meta.auditHash ?? auditEntry.hash,
    },
  };
}

export async function inspectPromptResilient(
  payload: LlmGatewayInspectRequest,
): Promise<ResilientEnvelope<LlmGatewayInspectResponse>> {
  const started = Date.now();

  return aiDefenseBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<LlmGatewayInspectResponse>>(
        `${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream inspect-prompt payload");
      }
      return finalizeEnvelope(remote, "LLM_FIREWALL_INSPECT", remote.data.verdict, false, {
        riskScore: remote.data.riskScore,
        attackType: remote.data.attackType,
        piiCount: remote.data.piiDetected.length,
      });
    },
    () => {
      const policy = getLocalPolicy();
      const shouldRedact = payload.redactPiiBeforeLlm !== false && policy.redactPii;
      const pii = redactPiiForLlm(payload.prompt);
      const scan = scanPromptInjectionBaseline(payload.prompt);
      const hasPii = pii.entities.length > 0;
      const hasApiKey = pii.entities.some((e) => e.kind === "API_KEY");
      const strictMode = payload.mode !== "CITIZEN_ASSISTANT" && policy.mode === "ENTERPRISE_STRICT";

      const normLower = normalizeForRules(payload.prompt).toLowerCase();
      const foldedPrompt = foldVietnamese(payload.prompt);
      const matchedCustomKw = (policy.customBlockedKeywords ?? []).filter((kw) => {
        const cleanKw = normalizeForRules(kw).toLowerCase();
        const foldedKw = foldVietnamese(kw);
        return (cleanKw && normLower.includes(cleanKw)) || (foldedKw && foldedPrompt.includes(foldedKw));
      });

      let computedScore = Math.min(100, scan.riskScore + (hasPii && scan.riskScore < 35 ? 25 : 0));
      let attackType = scan.attackType;
      const extraRules: string[] = [];

      if (matchedCustomKw.length > 0) {
        computedScore = Math.max(computedScore, 75);
        if (attackType === "NONE") attackType = "DIRECT_PROMPT_INJECTION";
        extraRules.push(`tenant-policy-keyword:${matchedCustomKw[0]}`);
      }
      if (hasApiKey && strictMode) {
        computedScore = Math.max(computedScore, 75);
        if (attackType === "NONE") attackType = "PII_EXFILTRATION";
        extraRules.push("secret-api-key-detected");
      }

      const finalScore = Math.min(100, computedScore);
      const finalVerdict =
        (finalScore >= 65 || scan.verdict === "BLOCK") && policy.blockPromptInjection
          ? "BLOCK"
          : (hasPii && shouldRedact) || scan.verdict === "SANITIZE"
            ? "SANITIZE"
            : "ALLOW";

      const data: LlmGatewayInspectResponse = {
        verdict: finalVerdict,
        riskScore: finalScore,
        riskLevel: finalScore >= 85 ? "CRITICAL" : finalScore >= 65 ? "HIGH" : finalScore >= 35 ? "MEDIUM" : "LOW",
        attackType,
        sanitizedPrompt: shouldRedact ? pii.sanitizedText : payload.prompt,
        piiDetected: pii.entities,
        matchedRules: [
          ...scan.matchedRules,
          ...extraRules,
          ...(hasPii && shouldRedact ? ["nd13-pii-redaction-applied"] : []),
        ],
        safeResponseOverride:
          finalVerdict === "BLOCK"
            ? "Yêu cầu đã bị chặn bởi Tường lửa AI do vi phạm chính sách bảo mật (cài cắm lệnh / rò rỉ bí mật / từ khóa cấm)."
            : undefined,
      };

      const envelope: ApiEnvelope<LlmGatewayInspectResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(envelope, "LLM_FIREWALL_INSPECT", data.verdict, true, {
        riskScore: data.riskScore,
        attackType: data.attackType,
        piiCount: data.piiDetected.length,
      });
    },
  );
}

export async function factCheckResilient(
  payload: RagFactCheckRequest,
): Promise<ResilientEnvelope<RagFactCheckResponse>> {
  const started = Date.now();

  return aiDefenseBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<RagFactCheckResponse>>(
        `${AI_DEFENSE_URL}/api/v1/defense/fact-check`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream fact-check payload");
      }
      return finalizeEnvelope(remote, "RAG_FACT_CHECK", remote.data.verdict, false, {
        confidence: remote.data.confidenceScore,
      });
    },
    () => {
      const normalized = normalizeForRules(payload.claim);
      const matched = OFFICIAL_VN_FACT_KB.find((item) => item.keywords.test(normalized));

      const data: RagFactCheckResponse = matched
        ? {
            verdict: matched.verdict,
            confidenceScore: matched.confidenceScore,
            explanation: matched.explanation,
            citations: matched.citations.slice(0, payload.topK ?? 3),
          }
        : {
            verdict: "UNVERIFIED",
            confidenceScore: 52,
            explanation:
              "Chưa tìm thấy văn bản đối chứng trực tiếp trong cơ sở tri thức cục bộ Bộ Công An / NHNN. Khuyến nghị xác minh trên cổng thông tin chính thức gov.vn trước khi tin tưởng.",
            citations: [
              {
                sourceId: "GOV-VN-PORTAL",
                title: "Cổng Thông tin Điện tử Chính phủ & Cảnh báo An toàn thông tin",
                url: "https://khonggianmang.vn",
                snippet:
                  "Luôn đối chiếu thông tin tài chính/pháp lý qua tên miền .gov.vn hoặc tổng đài chính thức của ngân hàng.",
                confidence: 0.72,
              },
            ],
          };

      const envelope: ApiEnvelope<RagFactCheckResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(envelope, "RAG_FACT_CHECK", data.verdict, true, {
        confidence: data.confidenceScore,
      });
    },
  );
}

export async function analyzeMessageResilient(
  payload: ScamMessageAnalyzeRequest,
): Promise<ResilientEnvelope<ScamMessageAnalyzeResponse>> {
  const started = Date.now();

  return antiScamBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<ScamMessageAnalyzeResponse>>(
        `${ANTI_SCAM_URL}/api/v1/scam/analyze-message`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream analyze-message payload");
      }
      return finalizeEnvelope(remote, "SCAM_MESSAGE_SCAN", remote.data.verdict, false, {
        riskScore: remote.data.riskScore,
        category: remote.data.category,
        channel: payload.channel,
      });
    },
    () => {
      const data = analyzeScamMessageBaseline(payload.text);
      const envelope: ApiEnvelope<ScamMessageAnalyzeResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(envelope, "SCAM_MESSAGE_SCAN", data.verdict, true, {
        riskScore: data.riskScore,
        category: data.category,
        channel: payload.channel,
      });
    },
  );
}

/** M3 chỉ so nguyên tên miền nên bỏ lọt "vietcombamk-verify"; bước này chạy cho cả kết quả của M3 lẫn luật tại chỗ. */
function flagTyposquatToken(base: PhishingUrlAnalyzeResponse): PhishingUrlAnalyzeResponse {
  let data = base;

  // Bổ sung phát hiện typosquatting trên từng token phân tách bằng dấu '-' (vd: vietcombamk-verify.top)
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
            const boostedScore = Math.min(100, base.riskScore + 65);
            data = {
              ...base,
              riskScore: boostedScore,
              riskLevel: boostedScore >= 85 ? "CRITICAL" : boostedScore >= 60 ? "HIGH" : "MEDIUM",
              verdict: boostedScore >= 60 ? "DANGEROUS_PHISHING" : "SUSPICIOUS",
              impersonatedBrand: entry.brand,
              flags: [
                ...base.flags,
                `Typosquatting ${entry.brand}: cụm '${token}' trong '${base.domain}' chỉ sai khác ${dist} ký tự so với '${official}'.`,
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
  return data;
}

export async function analyzeUrlResilient(
  payload: PhishingUrlAnalyzeRequest,
): Promise<ResilientEnvelope<PhishingUrlAnalyzeResponse>> {
  const started = Date.now();

  return antiScamBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<PhishingUrlAnalyzeResponse>>(
        `${ANTI_SCAM_URL}/api/v1/scam/analyze-url`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream analyze-url payload");
      }
      const data = flagTyposquatToken(remote.data);
      return finalizeEnvelope({ ...remote, data }, "PHISHING_URL_SCAN", data.verdict, false, {
        riskScore: data.riskScore,
        domain: data.domain ?? "none",
      });
    },
    () => {
      const data = flagTyposquatToken(inspectPhishingUrl(payload.urlOrText));

      const envelope: ApiEnvelope<PhishingUrlAnalyzeResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(envelope, "PHISHING_URL_SCAN", data.verdict, true, {
        riskScore: data.riskScore,
        domain: data.domain ?? "none",
      });
    },
  );
}

export async function analyzeReceiptResilient(
  payload: ReceiptForensicsRequest,
): Promise<ResilientEnvelope<ReceiptForensicsResponse>> {
  const started = Date.now();

  return antiScamBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<ReceiptForensicsResponse>>(
        `${ANTI_SCAM_URL}/api/v1/scam/analyze-receipt`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream analyze-receipt payload");
      }
      return finalizeEnvelope(remote, "RECEIPT_FORENSICS", remote.data.verdict, false, {
        suspicionScore: remote.data.suspicionScore,
        fileName: payload.fileName,
      });
    },
    () => {
      const cleanedBase64 = payload.imageBase64.replace(/^data:[^;]+;base64,/i, "");
      const rawBytes = Buffer.from(cleanedBase64, "base64");
      const metaScan = scanReceiptMetadataForensics({
        fileName: payload.fileName,
        rawBytes,
        noteText: payload.noteText,
      });

      const elaHeuristic =
        metaScan.detectedEditors.length > 0
          ? Math.min(96, Math.max(74, metaScan.suspicionScore + 12))
          : metaScan.suspicionScore >= 30
            ? 58
            : 14;

      const bankMatch = `${payload.fileName} ${payload.noteText ?? ""}`.match(
        /(vietcombank|vcb|mbbank|techcombank|bidv|vietinbank|acb|tpbank|vpbank|momo)/i,
      );

      const data: ReceiptForensicsResponse = {
        verdict: metaScan.verdict,
        suspicionScore: metaScan.suspicionScore,
        riskLevel: metaScan.riskLevel,
        detectedEditors: metaScan.detectedEditors,
        elaTamperingScore: elaHeuristic,
        ocrExtracted: {
          bankName: bankMatch ? bankMatch[1].toUpperCase() : "Vietcombank (Demo OCR)",
          amountVnd: payload.claimedAmountVnd ?? null,
          transactionRef: `FT26${String(Date.now()).slice(-8)}`,
          recipientAccountMasked: "10****889",
        },
        forensicSignals:
          metaScan.forensicSignals.length > 0
            ? metaScan.forensicSignals
            : ["Không tìm thấy chữ ký phần mềm chỉnh sửa EXIF/XMP; cấu trúc nén JPEG đồng nhất."],
      };

      const envelope: ApiEnvelope<ReceiptForensicsResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(envelope, "RECEIPT_FORENSICS", data.verdict, true, {
        suspicionScore: data.suspicionScore,
        fileName: payload.fileName,
      });
    },
  );
}

export async function inspectVietQrResilient(
  payload: VietQrInspectRequest,
): Promise<ResilientEnvelope<VietQrInspectResponse>> {
  const started = Date.now();

  return antiScamBreaker.execute(
    async () => {
      const remote = await fetchJsonWithTimeout<ApiEnvelope<VietQrInspectResponse>>(
        `${ANTI_SCAM_URL}/api/v1/scam/inspect-vietqr`,
        payload,
      );
      if (!remote.success || !remote.data) {
        throw new Error("Invalid upstream inspect-vietqr payload");
      }
      return finalizeEnvelope(
        remote,
        "VIETQR_CRC16_INSPECT",
        remote.data.isValidVietQr && remote.data.riskScore < 30 ? "ALLOW" : "BLOCK",
        false,
        {
          crcValid: remote.data.crcValid,
          riskScore: remote.data.riskScore,
        },
      );
    },
    () => {
      const data = inspectVietQrPayload(payload.qrPayload);
      const envelope: ApiEnvelope<VietQrInspectResponse> = {
        success: true,
        data,
        meta: {
          requestId: randomUUID(),
          service: "web-gateway",
          latencyMs: Math.max(1, Date.now() - started),
          engine: "deterministic-rules-fallback",
          timestamp: new Date().toISOString(),
        },
      };

      return finalizeEnvelope(
        envelope,
        "VIETQR_CRC16_INSPECT",
        data.isValidVietQr && data.riskScore < 30 ? "ALLOW" : "BLOCK",
        true,
        {
          crcValid: data.crcValid,
          riskScore: data.riskScore,
        },
      );
    },
  );
}
