import { createHash, randomBytes } from "node:crypto";
import {
  ANTHROPIC_API_VERSION,
  CircuitBreaker,
  HttpSecurityError,
  LLM_DEFAULT_MODELS,
  SENSITIVE_LABEL_VI,
  canonicalJson,
  claudeFastOptions,
  detectSensitive,
  maskSensitive,
  readClaudeText,
  readGeminiText,
  redactPiiForLlm,
  sha256HexSync,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import type { ConsentAndDeviceGuard, DeviceType } from "./consent-and-device-guard";
import type { GuardianWalStore } from "./wal-store";

/**
 * Multi-Layer Live Screen Vision & PII Form Protection Engine.
 *
 * Layer 1: Binary Magic-Bytes validation (JPEG/PNG/WebP only — blocks .svg/.html/.exe with 415)
 *          + Pure-TS JPEG/PNG dimension & byte-entropy / UI card structure inspection (ZERO disk writes).
 * Layer 2: Deterministic NLP/URL/DOM PII & Phishing baseline (@hackathon/security-core) + Risk Floor.
 * Layer 3: Optional Live Multimodal Vision AI (Gemini Vision / OpenAI GPT-4o-mini Vision via env or BYOK X-AI-Api-Key)
 *          strictly in RAM with CircuitBreaker + graceful instant fallback.
 *
 * Produces a 2-Step PII Sharing Challenge when sensitive input or phishing login is detected.
 */

export type ScreenVerdictStatus =
  | "SAFE_VIEW"
  | "PII_INPUT_DETECTED"
  | "SUSPICIOUS_LOGIN_FORM"
  | "PHISHING_CRITICAL";

export interface ScreenClientMetrics {
  formInputCount?: number;
  passwordFieldCount?: number;
  brightCardRatio?: number;
  edgeDensity?: number;
  frameWidth?: number;
  frameHeight?: number;
}

export interface AnalyzeScreenFrameInput {
  consentToken?: string | null;
  frameBase64?: string;
  mimeType?: string;
  fileName?: string;
  pageUrl?: string;
  pageTitle?: string;
  visibleText?: string;
  focusedFieldName?: string;
  typedPreview?: string;
  deviceTypeOverride?: string;
  clientMetrics?: ScreenClientMetrics;
  useAiVision?: boolean;
  byokApiKey?: string | null;
  byokProvider?: string | null;
}

export interface PendingPiiChallenge {
  challengeId: string;
  sessionId: string;
  userId: string;
  deviceType: DeviceType;
  requiredAuthMethod: "FACE_BIOMETRIC" | "SCRYPT_PIN";
  verdict: ScreenVerdictStatus;
  detectedPiiTypes: string[];
  createdAt: number;
  expiresAt: number;
  resolved: boolean;
  resolution?: "SHARE_AUTHORIZED" | "SHARE_BLOCKED";
}

const CHALLENGE_TTL_MS = 5 * 60_000;
const aiVisionBreaker = new CircuitBreaker("screen-guardian-vision-ai", 3, 20_000);

interface BinaryFrameFeatures {
  format: string;
  byteLength: number;
  width: number | null;
  height: number | null;
  shannonEntropy: number;
  frameSha256Prefix: string;
}

function inspectBinaryImageFeatures(buf: Buffer, detectedMime: string): BinaryFrameFeatures {
  let width: number | null = null;
  let height: number | null = null;

  if (detectedMime === "image/png" && buf.length >= 24) {
    width = buf.readUInt32BE(16);
    height = buf.readUInt32BE(20);
  } else if (detectedMime === "image/jpeg") {
    let i = 2;
    while (i + 9 < buf.length) {
      if (buf[i] !== 0xff) break;
      const marker = buf[i + 1];
      const segLen = buf.readUInt16BE(i + 2);
      if (marker === 0xc0 || marker === 0xc2) {
        height = buf.readUInt16BE(i + 5);
        width = buf.readUInt16BE(i + 7);
        break;
      }
      if (segLen < 2) break;
      i += 2 + segLen;
    }
  }

  // Compute Shannon byte entropy over up to first 16KB sample (fast < 0.2ms)
  const sampleLen = Math.min(buf.length, 16_384);
  const freq = new Uint32Array(256);
  for (let i = 0; i < sampleLen; i++) {
    freq[buf[i]] += 1;
  }
  let entropy = 0;
  for (let b = 0; b < 256; b++) {
    if (freq[b] === 0) continue;
    const p = freq[b] / sampleLen;
    entropy -= p * Math.log2(p);
  }

  return {
    format: detectedMime,
    byteLength: buf.length,
    width,
    height,
    shannonEntropy: Number(entropy.toFixed(3)),
    frameSha256Prefix: createHash("sha256").update(buf).digest("hex").slice(0, 16),
  };
}

interface VisionAiResult {
  used: boolean;
  provider: string;
  sensitiveFormDetected: boolean;
  phishingSuspected: boolean;
  aiRiskScore: number;
  piiTypes?: string[];
  summaryVi: string;
}

export type GuardianAiProvider = "gemini" | "openai" | "anthropic" | "groq";

export const GUARDIAN_AI_MODELS: Readonly<Record<GuardianAiProvider, string>> = {
  ...LLM_DEFAULT_MODELS,
  groq: "llama-3.3-70b-versatile",
};

const GUARDIAN_SECRET_RE =
  /\b(?:gsk_[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b/g;

function scrubGuardianSecret(text: string, ephemeralKey?: string | null): string {
  let out = text.replace(GUARDIAN_SECRET_RE, "[REDACTED_API_KEY]");
  const k = (ephemeralKey ?? "").trim();
  if (k.length >= 8) out = out.split(k).join("[REDACTED_API_KEY]");
  return out;
}

export function getGuardianAiStatus(): {
  providers: Record<GuardianAiProvider, { envConfigured: boolean; model: string }>;
  byokSupported: boolean;
  sharedSessionStorageKeys: { key: string; provider: string };
} {
  return {
    providers: {
      gemini: { envConfigured: Boolean((process.env.GEMINI_API_KEY ?? "").trim()), model: GUARDIAN_AI_MODELS.gemini },
      openai: { envConfigured: Boolean((process.env.OPENAI_API_KEY ?? "").trim()), model: GUARDIAN_AI_MODELS.openai },
      anthropic: { envConfigured: Boolean((process.env.ANTHROPIC_API_KEY ?? "").trim()), model: GUARDIAN_AI_MODELS.anthropic },
      groq: { envConfigured: Boolean((process.env.GROQ_API_KEY ?? "").trim()), model: GUARDIAN_AI_MODELS.groq },
    },
    byokSupported: true,
    sharedSessionStorageKeys: {
      key: "trustshield_session_ai_key",
      provider: "trustshield_session_ai_provider",
    },
  };
}

export async function testGuardianAiKey(params: {
  provider?: string | null;
  byokApiKey?: string | null;
}): Promise<{
  ok: boolean;
  provider: string;
  model: string;
  keySource: "BYOK_HEADER" | "SERVER_ENV" | "NONE";
  latencyMs: number;
  code: string;
  message: string;
}> {
  const started = performance.now();
  const reqProv = (params.provider ?? "auto").trim().toLowerCase();
  const byok = (params.byokApiKey ?? "").trim();

  let target: GuardianAiProvider | null = null;
  let apiKey = "";
  let keySource: "BYOK_HEADER" | "SERVER_ENV" | "NONE" = "NONE";

  if (byok.length >= 10) {
    keySource = "BYOK_HEADER";
    apiKey = byok;
    if (reqProv === "gemini" || (reqProv === "auto" && byok.startsWith("AIza"))) target = "gemini";
    else if (reqProv === "groq" || (reqProv === "auto" && byok.startsWith("gsk_"))) target = "groq";
    else if (reqProv === "anthropic" || (reqProv === "auto" && byok.startsWith("sk-ant-"))) target = "anthropic";
    else if (reqProv === "openai" || (reqProv === "auto" && byok.startsWith("sk-"))) target = "openai";
    else target = "gemini";
  } else {
    const envMap: Record<GuardianAiProvider, string> = {
      gemini: (process.env.GEMINI_API_KEY ?? "").trim(),
      openai: (process.env.OPENAI_API_KEY ?? "").trim(),
      anthropic: (process.env.ANTHROPIC_API_KEY ?? "").trim(),
      groq: (process.env.GROQ_API_KEY ?? "").trim(),
    };
    if (reqProv === "gemini" || reqProv === "openai" || reqProv === "anthropic" || reqProv === "groq") {
      if (envMap[reqProv]) {
        target = reqProv;
        apiKey = envMap[reqProv];
        keySource = "SERVER_ENV";
      }
    } else if (reqProv === "auto") {
      for (const p of ["gemini", "openai", "anthropic", "groq"] as const) {
        if (envMap[p]) {
          target = p;
          apiKey = envMap[p];
          keySource = "SERVER_ENV";
          break;
        }
      }
    }
  }

  if (!target || !apiKey) {
    return {
      ok: false,
      provider: "local-cv-nlp",
      model: "vietshield-cv-nlp-v1",
      keySource: "NONE",
      latencyMs: Math.round((performance.now() - started) * 100) / 100,
      code: "NO_API_KEY",
      message: "Chưa có API Key cho nhà cung cấp đã chọn. Đang dùng tầng Computer Vision + NLP nội bộ (< 5ms).",
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const model = GUARDIAN_AI_MODELS[target];
    let resp: Response;
    if (target === "gemini") {
      resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers: { "content-type": "application/json", "x-goog-api-key": apiKey },
        body: JSON.stringify({ contents: [{ parts: [{ text: "Reply OK" }] }], generationConfig: { maxOutputTokens: 12 } }),
      });
    } else if (target === "anthropic") {
      resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers: { "content-type": "application/json", "x-api-key": apiKey, "anthropic-version": ANTHROPIC_API_VERSION },
        body: JSON.stringify({ model, max_tokens: 12, ...claudeFastOptions(model), messages: [{ role: "user", content: "Reply OK" }] }),
      });
    } else {
      const endpoint =
        target === "groq" ? "https://api.groq.com/openai/v1/chat/completions" : "https://api.openai.com/v1/chat/completions";
      resp = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({ model, max_tokens: 12, messages: [{ role: "user", content: "Reply OK" }] }),
      });
    }
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    if (!resp.ok) {
      const isBadKey = resp.status === 400 || resp.status === 401 || resp.status === 403;
      return {
        ok: false,
        provider: target,
        model,
        keySource,
        latencyMs,
        code: isBadKey ? "BAD_KEY" : resp.status === 429 ? "QUOTA" : "UNAVAILABLE",
        message: scrubGuardianSecret(
          isBadKey ? "API Key không đúng hoặc thiếu quyền truy cập." : `Nhà cung cấp AI trả lỗi HTTP ${resp.status}.`,
          params.byokApiKey,
        ),
      };
    }
    return {
      ok: true,
      provider: target,
      model,
      keySource,
      latencyMs,
      code: "CONNECTED",
      message: `Kết nối ${target} (${model}) thành công trong ${latencyMs} ms.`,
    };
  } catch {
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    return {
      ok: false,
      provider: target,
      model: GUARDIAN_AI_MODELS[target],
      keySource,
      latencyMs,
      code: "UNAVAILABLE",
      message: "Không thể kết nối nhà cung cấp AI (quá thời gian chờ hoặc mạng bị chặn).",
    };
  } finally {
    clearTimeout(timer);
  }
}

async function runOptionalMultimodalVisionAi(params: {
  frameBase64: string;
  mimeType: string;
  byokApiKey?: string | null;
  byokProvider?: string | null;
}): Promise<VisionAiResult> {
  const cleanB64 = params.frameBase64.replace(/^data:[^;]+;base64,/i, "").trim();
  const explicitKey = (params.byokApiKey ?? "").trim();
  const geminiKey =
    (params.byokProvider === "gemini" && explicitKey) ||
    (explicitKey.startsWith("AIza") ? explicitKey : "") ||
    (process.env.GEMINI_API_KEY ?? "").trim();
  const anthropicKey =
    (params.byokProvider === "anthropic" && explicitKey) ||
    (explicitKey.startsWith("sk-ant-") ? explicitKey : "") ||
    (process.env.ANTHROPIC_API_KEY ?? "").trim();
  const groqKey =
    (params.byokProvider === "groq" && explicitKey) ||
    (explicitKey.startsWith("gsk_") ? explicitKey : "") ||
    (process.env.GROQ_API_KEY ?? "").trim();
  const openaiKey =
    (params.byokProvider === "openai" && explicitKey) ||
    (explicitKey.startsWith("sk-") && !explicitKey.startsWith("sk-ant-") ? explicitKey : "") ||
    (process.env.OPENAI_API_KEY ?? "").trim();

  if (!geminiKey && !openaiKey && !anthropicKey && !groqKey) {
    return {
      used: false,
      provider: "local-cv-nlp-fallback",
      sensitiveFormDetected: false,
      phishingSuspected: false,
      aiRiskScore: 0,
      summaryVi: "Đang chạy tầng Computer Vision + NLP nội bộ tốc độ cao (< 5ms, không gửi ảnh ra ngoài).",
    };
  }

  const prompt =
    "Bạn là chuyên gia an ninh mạng. Phân tích ảnh chụp màn hình này và trả lời DUY NHẤT 1 JSON object có các trường: " +
    '{"sensitiveFormDetected":boolean,"phishingSuspected":boolean,"riskScore":number(0-100),"piiTypes":string[],"summaryVi":string}. ' +
    "piiTypes chỉ gồm các loại nhìn thấy trên màn hình, chọn trong: CCCD, CMND, PASSPORT, PHONE, CARD_NUMBER, CVV, OTP, PASSWORD, BANK_ACCOUNT, EMAIL, ADDRESS. Không chép lại giá trị. " +
    "Kiểm tra xem màn hình có phải form đăng ký/đăng nhập/chuyển khoản đang yêu cầu nhập CCCD, hộ chiếu, mật khẩu, OTP, số thẻ ngân hàng không và có dấu hiệu trang web lừa đảo giả mạo không.";

  return aiVisionBreaker.execute<VisionAiResult>(
    async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        let rawText = "";
        let provider = "gemini-vision";

        if (geminiKey) {
          provider = `${GUARDIAN_AI_MODELS.gemini}-vision`;
          const url = `https://generativelanguage.googleapis.com/v1beta/models/${GUARDIAN_AI_MODELS.gemini}:generateContent`;
          const res = await fetch(url, {
            method: "POST",
            redirect: "error",
            headers: { "content-type": "application/json", "x-goog-api-key": geminiKey },
            body: JSON.stringify({
              contents: [
                {
                  parts: [
                    { text: prompt },
                    { inline_data: { mime_type: params.mimeType, data: cleanB64 } },
                  ],
                },
              ],
            }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`Gemini Vision HTTP ${res.status}`);
          rawText = readGeminiText(await res.json());
        } else if (anthropicKey) {
          provider = `${GUARDIAN_AI_MODELS.anthropic}-vision`;
          const res = await fetch("https://api.anthropic.com/v1/messages", {
            method: "POST",
            redirect: "error",
            headers: {
              "content-type": "application/json",
              "x-api-key": anthropicKey,
              "anthropic-version": ANTHROPIC_API_VERSION,
            },
            body: JSON.stringify({
              model: GUARDIAN_AI_MODELS.anthropic,
              max_tokens: 400,
              ...claudeFastOptions(GUARDIAN_AI_MODELS.anthropic),
              messages: [
                {
                  role: "user",
                  content: [
                    { type: "image", source: { type: "base64", media_type: params.mimeType, data: cleanB64 } },
                    { type: "text", text: prompt },
                  ],
                },
              ],
            }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`Anthropic Vision HTTP ${res.status}`);
          rawText = readClaudeText(await res.json());
        } else if (openaiKey) {
          provider = "openai-gpt4o-mini-vision";
          const res = await fetch("https://api.openai.com/v1/chat/completions", {
            method: "POST",
            redirect: "error",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${openaiKey}`,
            },
            body: JSON.stringify({
              model: "gpt-4o-mini",
              max_tokens: 220,
              messages: [
                {
                  role: "user",
                  content: [
                    { type: "text", text: prompt },
                    {
                      type: "image_url",
                      image_url: { url: `data:${params.mimeType};base64,${cleanB64}` },
                    },
                  ],
                },
              ],
            }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`OpenAI Vision HTTP ${res.status}`);
          const data = (await res.json()) as {
            choices?: { message?: { content?: string } }[];
          };
          rawText = data.choices?.[0]?.message?.content ?? "";
        } else {
          provider = "groq-llama-3.3-70b-guard";
          const res = await fetch("https://api.groq.com/openai/v1/chat/completions", {
            method: "POST",
            redirect: "error",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${groqKey}`,
            },
            body: JSON.stringify({
              model: GUARDIAN_AI_MODELS.groq,
              max_tokens: 220,
              messages: [
                { role: "user", content: `${prompt}\nMetadata ảnh: mime=${params.mimeType}, sizeB64=${cleanB64.length}` },
              ],
            }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`Groq HTTP ${res.status}`);
          const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
          rawText = data.choices?.[0]?.message?.content ?? "";
        }

        const jsonMatch = rawText.match(/\{[\s\S]*\}/);
        const parsed = jsonMatch ? (JSON.parse(jsonMatch[0]) as Record<string, unknown>) : {};
        return {
          used: true,
          provider,
          sensitiveFormDetected: Boolean(parsed.sensitiveFormDetected),
          phishingSuspected: Boolean(parsed.phishingSuspected),
          aiRiskScore: Math.max(0, Math.min(100, Number(parsed.riskScore ?? 0) || 0)),
          piiTypes: Array.isArray(parsed.piiTypes) ? parsed.piiTypes.filter((t) => typeof t === "string" && t in SENSITIVE_LABEL_VI).map(String) : [],
          summaryVi:
            typeof parsed.summaryVi === "string" && parsed.summaryVi.trim()
              ? parsed.summaryVi.trim().slice(0, 260)
              : "Đã phân tích khung hình bằng Multimodal Vision AI trong RAM (không lưu đĩa).",
        };
      } finally {
        clearTimeout(timer);
      }
    },
    () => ({
      used: false,
      provider: "local-cv-nlp-fallback",
      sensitiveFormDetected: false,
      phishingSuspected: false,
      aiRiskScore: 0,
      summaryVi: "AI Vision bên ngoài không phản hồi — đã tự động chuyển về tầng Computer Vision + NLP nội bộ.",
    }),
  );
}

const PHISHING_DOMAIN_PATTERNS: { re: RegExp; reason: string; weight: number }[] = [
  {
    re: /\b(?:vietcombamk|vietinbamk|techcombamk|mbbamk|agribamk|bidv-verify|vcb-xacthuc|vneid-capnhat|cong-an-xacthuc|dichvucong-capnhat)\b/i,
    reason: "Tên miền giả mạo ngân hàng / VNeID / cơ quan nhà nước (typosquatting)",
    weight: 55,
  },
  {
    re: /https?:\/\/[^\s/]+\.(?:top|xyz|tk|ml|ga|cf|gq|click|buzz)\b/i,
    reason: "Tên miền đuôi rủi ro cao thường dùng cho trang đánh cắp tài khoản",
    weight: 35,
  },
  {
    re: /http:\/\/(?:\d{1,3}\.){3}\d{1,3}/i,
    reason: "Trang đăng nhập chạy trực tiếp trên địa chỉ IP HTTP không mã hóa",
    weight: 45,
  },
  {
    re: /(?:nhập\s+otp|mã\s+otp|smart\s*otp|cvv|số\s+thẻ|seed\s*phrase|12\s+từ\s+khôi\s+phục|tải\s+vneid\.apk)/i,
    reason: "Nội dung trên màn hình yêu cầu thông tin xác thực nhạy cảm (OTP / CVV / Seed Phrase / APK)",
    weight: 42,
  },
];

const SENSITIVE_FIELD_PATTERNS: { re: RegExp; label: string; weight: number }[] = [
  { re: /(cccd|cmnd|căn cước|chứng minh nhân dân|citizen.?id|national.?id)/i, label: "CCCD_CMND", weight: 36 },
  { re: /(passport|hộ chiếu|ho chieu)/i, label: "PASSPORT", weight: 36 },
  { re: /(mật khẩu|mat khau|password|passwd|passcode|pin\b)/i, label: "PASSWORD_CREDENTIAL", weight: 38 },
  { re: /(otp|smart.?otp|mã xác thực|verification.?code)/i, label: "OTP_TOKEN", weight: 42 },
  { re: /(số tài khoản|stk|bank.?account|số thẻ|card.?number|cvv|cvc)/i, label: "BANK_CARD_ACCOUNT", weight: 40 },
  { re: /(email|số điện thoại|sdt|phone|họ và tên|ngày sinh|địa chỉ)/i, label: "PERSONAL_IDENTITY", weight: 22 },
  { re: /(api.?key|secret|token|private.?key|seed.?phrase)/i, label: "SECRET_KEY", weight: 44 },
];

export class ScreenVisionAnalyzer {
  private readonly pendingChallenges = new Map<string, PendingPiiChallenge>();
  private framesAnalyzed = 0;
  private alertsTriggered = 0;

  constructor(
    private readonly consentGuard: ConsentAndDeviceGuard,
    private readonly wal: GuardianWalStore,
  ) {}

  public getStats(): { framesAnalyzed: number; alertsTriggered: number; pendingChallenges: number } {
    return {
      framesAnalyzed: this.framesAnalyzed,
      alertsTriggered: this.alertsTriggered,
      pendingChallenges: this.pendingChallenges.size,
    };
  }

  public async analyzeFrame(input: AnalyzeScreenFrameInput): Promise<Record<string, unknown>> {
    // 1. STRICT ZERO-STEALTH GATE: Require active ALLOW Consent Token!
    const requiredScope = input.frameBase64 ? "SCREEN_CAPTURE" : "PII_FORM_GUARD";
    const claims = this.consentGuard.requireConsent(input.consentToken, requiredScope);

    const deviceType: DeviceType =
      input.deviceTypeOverride === "MOBILE_PHONE" || input.deviceTypeOverride === "DESKTOP_LAPTOP"
        ? input.deviceTypeOverride
        : claims.deviceType;
    const requiredAuthMethod = deviceType === "MOBILE_PHONE" ? "FACE_BIOMETRIC" : "SCRYPT_PIN";

    // 2. Binary Magic Bytes & Pure-TS Frame Feature Extraction (if frame provided)
    let binaryFeatures: BinaryFrameFeatures | null = null;
    let validatedMime = "image/jpeg";
    if (input.frameBase64 !== undefined && input.frameBase64 !== "") {
      const magic = validateUploadMagicBytes({
        base64: input.frameBase64,
        mimeType: input.mimeType ?? "image/jpeg",
        fileName: input.fileName ?? "screen-frame.jpg",
        allowEmpty: false,
      });
      if (!magic.ok) {
        throw new HttpSecurityError(magic.statusCode, magic.code, magic.message);
      }
      if (magic.detectedMime === "application/pdf") {
        throw new HttpSecurityError(
          415,
          "UNSUPPORTED_MEDIA_TYPE",
          "Khung hình màn hình chỉ hỗ trợ định dạng ảnh JPEG, PNG hoặc WebP.",
        );
      }
      validatedMime = magic.detectedMime ?? "image/jpeg";
      const cleanB64 = input.frameBase64.replace(/^data:[^;]+;base64,/i, "").trim();
      const buf = Buffer.from(cleanB64, "base64");
      binaryFeatures = inspectBinaryImageFeatures(buf, validatedMime);
    }

    // 3. Deterministic CV + NLP + URL + Form Context Analysis
    const pageUrl = String(input.pageUrl ?? "").trim().slice(0, 500);
    const pageTitle = String(input.pageTitle ?? "").trim().slice(0, 200);
    const visibleText = String(input.visibleText ?? "").trim().slice(0, 3000);
    const focusedField = String(input.focusedFieldName ?? "").trim().slice(0, 120);
    const typedPreview = String(input.typedPreview ?? "").trim().slice(0, 600);

    const combinedText = [pageUrl, pageTitle, visibleText, focusedField, typedPreview]
      .filter(Boolean)
      .join("\n");

    // Nhãn ô nhập và tiêu đề trang là ngữ cảnh: "482913" chỉ là OTP khi trang đang hỏi OTP.
    const context = `${focusedField} ${pageTitle} ${visibleText}`;
    const detectedPii = detectSensitive(combinedText, context);
    const redacted = redactPiiForLlm(maskSensitive(combinedText, context));
    const detectedPiiTypes = new Set<string>([...redacted.entities.map((e) => e.kind), ...detectedPii.map((h) => h.kind)]);
    const signals: string[] = [];
    let deterministicScore = 0;

    const directHits = Math.max(redacted.entities.length, detectedPii.length);
    if (directHits > 0) {
      deterministicScore += Math.min(55, 24 + directHits * 14);
      signals.push(
        `Phát hiện dữ liệu cá nhân trực tiếp trong trường nhập: ${Array.from(detectedPiiTypes).join(", ")}`,
      );
    }

    for (const pat of SENSITIVE_FIELD_PATTERNS) {
      if (pat.re.test(`${focusedField} ${pageTitle} ${visibleText}`)) {
        detectedPiiTypes.add(pat.label);
        deterministicScore += pat.weight;
        signals.push(`Trường biểu mẫu nhạy cảm đang mở: ${pat.label}`);
      }
    }

    let phishingHit = false;
    for (const p of PHISHING_DOMAIN_PATTERNS) {
      if (p.re.test(combinedText)) {
        phishingHit = true;
        deterministicScore += p.weight;
        signals.push(p.reason);
      }
    }

    // Local CV heuristics from canvas frame metrics
    const metrics = input.clientMetrics ?? {};
    const formInputs = Math.max(0, Number(metrics.formInputCount ?? 0) || 0);
    const pwdFields = Math.max(0, Number(metrics.passwordFieldCount ?? 0) || 0);
    const brightCardRatio = Math.max(0, Math.min(1, Number(metrics.brightCardRatio ?? 0) || 0));
    const edgeDensity = Math.max(0, Math.min(1, Number(metrics.edgeDensity ?? 0) || 0));

    if (pwdFields > 0) {
      detectedPiiTypes.add("PASSWORD_CREDENTIAL");
      deterministicScore += 34;
      signals.push(`CV phát hiện ${pwdFields} ô nhập mật khẩu trên khung hình`);
    } else if (formInputs >= 2) {
      deterministicScore += 22;
      signals.push(`CV phát hiện biểu mẫu thu thập thông tin (${formInputs} ô nhập)`);
    }
    if (brightCardRatio >= 0.35 && edgeDensity >= 0.14) {
      deterministicScore += 12;
      signals.push("CV nhận diện bố cục hộp thoại đăng nhập / thanh toán nổi trên màn hình");
    }

    const baselineScore = Math.min(100, deterministicScore);

    // 4. Optional Multimodal AI Vision in RAM (only if API key configured and image provided)
    let aiVision: VisionAiResult = {
      used: false,
      provider: "local-cv-nlp-fallback",
      sensitiveFormDetected: false,
      phishingSuspected: false,
      aiRiskScore: 0,
      summaryVi: "Đang chạy tầng Computer Vision + NLP nội bộ (< 5ms, giữ dữ liệu 100% cục bộ).",
    };
    if (input.frameBase64 && input.useAiVision !== false) {
      aiVision = await runOptionalMultimodalVisionAi({
        frameBase64: input.frameBase64,
        mimeType: validatedMime,
        byokApiKey: input.byokApiKey,
        byokProvider: input.byokProvider,
      });
      if (aiVision.used) {
        for (const type of aiVision.piiTypes ?? []) detectedPiiTypes.add(type);
        if (aiVision.sensitiveFormDetected) {
          detectedPiiTypes.add("AI_VISION_SENSITIVE_FORM");
          signals.push(`AI Vision (${aiVision.provider}): ${aiVision.summaryVi}`);
        }
        if (aiVision.phishingSuspected) {
          phishingHit = true;
          signals.push(`AI Vision cảnh báo dấu hiệu trang giả mạo`);
        }
      }
    }

    // 5. RISK FLOOR PRINCIPLE: Never let AI lower deterministic baseline score!
    const riskScore = Math.min(100, Math.max(baselineScore, aiVision.aiRiskScore));

    let status: ScreenVerdictStatus = "SAFE_VIEW";
    let headlineVi = "Chưa thấy nguy hiểm — Không phát hiện thao tác nhập thông tin nhạy cảm.";
    let requiresTwoStepConfirmation = false;

    if (phishingHit && riskScore >= 65) {
      status = "PHISHING_CRITICAL";
      headlineVi = "Dừng lại — Màn hình có dấu hiệu giả mạo đang thu thập thông tin cá nhân / OTP";
      requiresTwoStepConfirmation = true;
    } else if (
      detectedPiiTypes.size > 0 ||
      aiVision.sensitiveFormDetected ||
      riskScore >= 32
    ) {
      status = phishingHit ? "SUSPICIOUS_LOGIN_FORM" : "PII_INPUT_DETECTED";
      headlineVi =
        status === "SUSPICIOUS_LOGIN_FORM"
          ? "Cẩn thận — Phát hiện biểu mẫu đăng nhập / tài chính nghi vấn"
          : "Cẩn thận — Phát hiện thao tác nhập thông tin cá nhân nhạy cảm (PII)";
      requiresTwoStepConfirmation = true;
    }

    this.framesAnalyzed += 1;
    let challenge: PendingPiiChallenge | null = null;
    if (requiresTwoStepConfirmation) {
      this.alertsTriggered += 1;
      const now = Date.now();
      // Prune expired challenges
      for (const [cid, ch] of this.pendingChallenges.entries()) {
        if (ch.expiresAt <= now) this.pendingChallenges.delete(cid);
      }
      const challengeId = `pii_ch_${randomBytes(6).toString("hex")}`;
      challenge = {
        challengeId,
        sessionId: claims.sessionId,
        userId: claims.userId,
        deviceType,
        requiredAuthMethod,
        verdict: status,
        detectedPiiTypes: Array.from(detectedPiiTypes),
        createdAt: now,
        expiresAt: now + CHALLENGE_TTL_MS,
        resolved: false,
      };
      this.pendingChallenges.set(challengeId, challenge);
    }

    // Persist ONLY privacy-safe metadata (NEVER raw frame or raw PII!)
    const walEntry = this.wal.append("SCREEN_FRAME_ANALYZED", {
      sessionId: claims.sessionId,
      userId: claims.userId,
      deviceType,
      status,
      riskScore,
      baselineScore,
      detectedPiiTypes: Array.from(detectedPiiTypes),
      challengeId: challenge?.challengeId ?? null,
      visionProvider: aiVision.provider,
      frameSha256Prefix: binaryFeatures?.frameSha256Prefix ?? null,
    });

    if (requiresTwoStepConfirmation) {
      this.consentGuard.emit("pii_alert", {
        sessionId: claims.sessionId,
        status,
        riskScore,
        detectedPiiTypes: Array.from(detectedPiiTypes),
        detectedPii,
        challengeId: challenge?.challengeId,
        requiredAuthMethod,
        headlineVi,
        timestamp: walEntry.timestamp,
        auditHash: walEntry.entryHash,
      });
    }

    return {
      success: true,
      status,
      riskScore,
      baselineRiskFloor: baselineScore,
      headlineVi,
      requiresTwoStepConfirmation,
      confirmationPromptVi: requiresTwoStepConfirmation
        ? "Hệ thống phát hiện thao tác nhập thông tin cá nhân nhạy cảm (CCCD / Hộ chiếu / Mật khẩu / Ngân hàng / OTP). Bạn có THỰC SỰ đồng ý chia sẻ thông tin này cho trang này không?"
        : null,
      requiredAuthMethod,
      deviceType,
      challengeId: challenge?.challengeId ?? null,
      detectedPiiTypes: Array.from(detectedPiiTypes),
      detectedPii: detectedPii.map((h) => ({ ...h, label: SENSITIVE_LABEL_VI[h.kind] })),
      signals,
      redactedSnippet: redacted.sanitizedText.slice(0, 220),
      binaryFeatures,
      aiVision,
      auditHash: walEntry.entryHash,
      analyzedAt: walEntry.timestamp,
    };
  }

  public resolvePiiShareChallenge(input: {
    challengeId: string;
    userConfirmedShare: boolean;
    authProofUserId?: string;
    authMethod?: "FACE_BIOMETRIC" | "SCRYPT_PIN";
    authProofDetail?: string;
  }): {
    success: true;
    challengeId: string;
    decision: "SHARE_AUTHORIZED" | "SHARE_BLOCKED";
    unlocked: boolean;
    requiredAuthMethod: "FACE_BIOMETRIC" | "SCRYPT_PIN";
    messageVi: string;
    auditHash: string;
  } {
    const ch = this.pendingChallenges.get((input.challengeId ?? "").trim());
    if (!ch || ch.expiresAt <= Date.now()) {
      throw new HttpSecurityError(
        404,
        "CHALLENGE_NOT_FOUND",
        "Phiên cảnh báo chia sẻ PII không tồn tại hoặc đã hết hạn.",
      );
    }

    if (!input.userConfirmedShare) {
      ch.resolved = true;
      ch.resolution = "SHARE_BLOCKED";
      const walEntry = this.wal.append("PII_SHARE_DECISION", {
        challengeId: ch.challengeId,
        sessionId: ch.sessionId,
        userId: ch.userId,
        decision: "SHARE_BLOCKED",
        reason: "User declined sharing sensitive PII",
      });
      this.consentGuard.emit("pii_share_resolved", {
        challengeId: ch.challengeId,
        decision: "SHARE_BLOCKED",
        timestamp: walEntry.timestamp,
      });
      return {
        success: true,
        challengeId: ch.challengeId,
        decision: "SHARE_BLOCKED",
        unlocked: false,
        requiredAuthMethod: ch.requiredAuthMethod,
        messageVi: "Đã khóa thao tác chia sẻ thông tin cá nhân theo yêu cầu từ chối của bạn.",
        auditHash: walEntry.entryHash,
      };
    }

    // User wants to proceed -> MUST provide valid Face Biometric or scrypt PIN proof!
    // Bằng chứng xác thực phải thuộc đúng người đã cấp quyền cho phiên này.
    if (input.authProofUserId !== ch.userId) {
      throw new HttpSecurityError(
        403,
        "IDENTITY_VERIFICATION_REQUIRED",
        ch.requiredAuthMethod === "FACE_BIOMETRIC"
          ? "Bắt buộc xác thực khuôn mặt thật (kèm Liveness) trước khi mở khóa chia sẻ thông tin cá nhân."
          : "Bắt buộc xác thực Mã PIN 6 số trên máy tính trước khi mở khóa chia sẻ thông tin cá nhân.",
      );
    }

    ch.resolved = true;
    ch.resolution = "SHARE_AUTHORIZED";
    const walEntry = this.wal.append("PII_SHARE_DECISION", {
      challengeId: ch.challengeId,
      sessionId: ch.sessionId,
      userId: ch.userId,
      decision: "SHARE_AUTHORIZED",
      authMethod: input.authMethod ?? ch.requiredAuthMethod,
      authProofDetail: String(input.authProofDetail ?? "verified").slice(0, 120),
    });

    this.consentGuard.emit("pii_share_resolved", {
      challengeId: ch.challengeId,
      decision: "SHARE_AUTHORIZED",
      authMethod: input.authMethod ?? ch.requiredAuthMethod,
      timestamp: walEntry.timestamp,
    });

    return {
      success: true,
      challengeId: ch.challengeId,
      decision: "SHARE_AUTHORIZED",
      unlocked: true,
      requiredAuthMethod: ch.requiredAuthMethod,
      messageVi:
        "Đã xác thực danh tính thành công. Bạn được phép tiếp tục thao tác nhập thông tin cá nhân cho phiên này.",
      auditHash: walEntry.entryHash,
    };
  }
}
