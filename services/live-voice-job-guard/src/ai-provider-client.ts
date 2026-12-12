/**
 * Live Generative AI Reasoning Bridge (BYOK + Env API Key, Zero-Leak Security)
 *
 * - Hỗ trợ 3 nhà cung cấp thật: Gemini (gemini-2.5-flash), OpenAI (gpt-4o-mini), Anthropic (claude-3-5-haiku-20241022).
 * - Ưu tiên khóa người dùng cung cấp qua header X-AI-Api-Key (chỉ giữ trong RAM phiên xử lý, TUYỆT ĐỐI không ghi log/WAL/response).
 * - Tự động che sạch PII bằng redactPiiForLlm() trước khi gọi AI ngoài và bọc CircuitBreaker (timeout 2.8s).
 * - Luôn áp dụng enforceRiskFloor() để AI chỉ được phép bổ sung cảnh báo, không bao giờ hạ điểm thấp hơn sàn quy tắc/ML.
 */

import type { RiskLevel } from "../../../contracts/types";
import {
  CircuitBreaker,
  clampRiskScore,
  enforceRiskFloor,
  maskCccd,
  maskPhone,
  normalizeForRules,
  redactPiiForLlm,
  riskLevelFromScore,
} from "../../../shared/security-core/src/index";

/**
 * Chuẩn hóa tiếng Việt không dấu + chữ thường (khử NFD marks, đ/Đ -> d, homoglyph, invisible chars).
 */
export function foldVietnameseAscii(raw: string): string {
  if (!raw) return "";
  return normalizeForRules(raw)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase();
}

const VN_MOBILE_STRICT_RE = /(?<!\d)(0[35789]\d{8})(?!\d)/g;
const VN_CCCD_STRICT_RE = /(?<!\d)(0\d{11})(?!\d)/g;

/**
 * Bọc redactPiiForLlm + bổ sung lớp bảo vệ tuyệt đối cho SĐT 10 số & CCCD 12 số
 * (tránh lỗi regex ASCII word-boundary trước chữ tiếng Việt như "kèm", "để").
 */
export function redactPiiStrict(raw: string, ephemeralKey?: string): {
  sanitizedText: string;
  entitiesCount: number;
} {
  const base = redactPiiForLlm(raw);
  let count = base.entities.reduce((acc, e) => acc + e.count, 0);
  let text = base.sanitizedText;

  text = text.replace(VN_CCCD_STRICT_RE, (m) => {
    count += 1;
    return maskCccd(m);
  });
  text = text.replace(VN_MOBILE_STRICT_RE, (m) => {
    count += 1;
    return maskPhone(m);
  });

  text = scrubApiSecrets(text, ephemeralKey);
  return { sanitizedText: text, entitiesCount: count };
}

export type AiProviderName = "auto" | "gemini" | "openai" | "anthropic" | "groq" | "offline";
export type ConcreteAiProvider = "gemini" | "openai" | "anthropic" | "groq";

export interface AiReasoningRequest {
  task: "LIVE_CALL_SCAM" | "JOB_SCAM";
  provider?: AiProviderName;
  byokApiKey?: string;
  offlineMode?: boolean;
  sanitizedContext: string;
  baselineScore: number;
  baselineLevel: RiskLevel;
}

export interface AiReasoningOutcome {
  usedExternalAi: boolean;
  providerUsed: ConcreteAiProvider | "offline-fallback";
  modelUsed: string;
  keySource: "BYOK_HEADER" | "SERVER_ENV" | "NONE";
  aiRiskScore: number;
  finalRiskScore: number;
  finalRiskLevel: RiskLevel;
  summaryVi: string;
  actionAdviceVi: string;
  latencyMs: number;
  fallbackReason?: string;
}

export interface AiConnectionPingResult {
  ok: boolean;
  provider: ConcreteAiProvider | "offline";
  model: string;
  keySource: "BYOK_HEADER" | "SERVER_ENV" | "NONE";
  latencyMs: number;
  code: string;
  message: string;
}

const aiCircuit = new CircuitBreaker("voice-job-llm-bridge", 4, 25_000);
const SECRET_PATTERN_RE =
  /\b(?:gsk_[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g;

/**
 * Rà soát sạch mọi chuỗi bí mật / khóa BYOK trước khi trả về client hoặc ghi nhật ký.
 */
export function scrubApiSecrets(text: string, ephemeralKey?: string): string {
  let out = text.replace(SECRET_PATTERN_RE, "[REDACTED_API_KEY]");
  const key = (ephemeralKey ?? "").trim();
  if (key.length >= 8) {
    out = out.split(key).join("[REDACTED_API_KEY]");
  }
  return out;
}

function resolveProviderAndKey(
  requested: AiProviderName | undefined,
  byokHeader?: string,
  allowEnvEvenIfDisabled = false,
): {
  provider: ConcreteAiProvider | null;
  apiKey: string;
  keySource: "BYOK_HEADER" | "SERVER_ENV" | "NONE";
} {
  const mode = (requested ?? "auto").toLowerCase() as AiProviderName;
  if (mode === "offline") {
    return { provider: null, apiKey: "", keySource: "NONE" };
  }

  const byok = (byokHeader ?? "").trim();
  if (byok.length >= 10) {
    if (mode === "gemini" || (mode === "auto" && byok.startsWith("AIza"))) {
      return { provider: "gemini", apiKey: byok, keySource: "BYOK_HEADER" };
    }
    if (mode === "groq" || (mode === "auto" && byok.startsWith("gsk_"))) {
      return { provider: "groq", apiKey: byok, keySource: "BYOK_HEADER" };
    }
    if (mode === "anthropic" || (mode === "auto" && byok.startsWith("sk-ant-"))) {
      return { provider: "anthropic", apiKey: byok, keySource: "BYOK_HEADER" };
    }
    if (mode === "openai" || (mode === "auto" && byok.startsWith("sk-"))) {
      return { provider: "openai", apiKey: byok, keySource: "BYOK_HEADER" };
    }
    // Khóa BYOK tùy chỉnh khác ở chế độ auto: mặc định định tuyến sang gemini
    return { provider: "gemini", apiKey: byok, keySource: "BYOK_HEADER" };
  }

  // Không dùng khóa môi trường khi đang chạy chế độ test offline
  if (process.env.DISABLE_EXTERNAL_LLM === "1" && !allowEnvEvenIfDisabled) {
    return { provider: null, apiKey: "", keySource: "NONE" };
  }

  const envGemini = (process.env.GEMINI_API_KEY ?? "").trim();
  const envOpenAi = (process.env.OPENAI_API_KEY ?? "").trim();
  const envAnthropic = (process.env.ANTHROPIC_API_KEY ?? "").trim();
  const envGroq = (process.env.GROQ_API_KEY ?? "").trim();

  if (mode === "gemini" && envGemini) return { provider: "gemini", apiKey: envGemini, keySource: "SERVER_ENV" };
  if (mode === "openai" && envOpenAi) return { provider: "openai", apiKey: envOpenAi, keySource: "SERVER_ENV" };
  if (mode === "anthropic" && envAnthropic) return { provider: "anthropic", apiKey: envAnthropic, keySource: "SERVER_ENV" };
  if (mode === "groq" && envGroq) return { provider: "groq", apiKey: envGroq, keySource: "SERVER_ENV" };

  if (mode === "auto") {
    if (envGemini) return { provider: "gemini", apiKey: envGemini, keySource: "SERVER_ENV" };
    if (envOpenAi) return { provider: "openai", apiKey: envOpenAi, keySource: "SERVER_ENV" };
    if (envAnthropic) return { provider: "anthropic", apiKey: envAnthropic, keySource: "SERVER_ENV" };
    if (envGroq) return { provider: "groq", apiKey: envGroq, keySource: "SERVER_ENV" };
  }

  return { provider: null, apiKey: "", keySource: "NONE" };
}

export const DEFAULT_MODELS: Readonly<Record<ConcreteAiProvider, string>> = {
  gemini: "gemini-2.5-flash",
  openai: "gpt-4o-mini",
  anthropic: "claude-3-5-haiku-latest",
  groq: "llama-3.3-70b-versatile",
};

export function getConfiguredAiStatus(): {
  providers: Record<ConcreteAiProvider, { envConfigured: boolean; model: string }>;
  byokSupported: boolean;
  sharedSessionStorageKeys: { key: string; provider: string };
  piiRedactionMandatory: boolean;
  riskFloorEnforced: boolean;
} {
  return {
    providers: {
      gemini: { envConfigured: Boolean((process.env.GEMINI_API_KEY ?? "").trim()), model: DEFAULT_MODELS.gemini },
      openai: { envConfigured: Boolean((process.env.OPENAI_API_KEY ?? "").trim()), model: DEFAULT_MODELS.openai },
      anthropic: { envConfigured: Boolean((process.env.ANTHROPIC_API_KEY ?? "").trim()), model: DEFAULT_MODELS.anthropic },
      groq: { envConfigured: Boolean((process.env.GROQ_API_KEY ?? "").trim()), model: DEFAULT_MODELS.groq },
    },
    byokSupported: true,
    sharedSessionStorageKeys: {
      key: "trustshield_session_ai_key",
      provider: "trustshield_session_ai_provider",
    },
    piiRedactionMandatory: true,
    riskFloorEnforced: true,
  };
}

function buildSystemInstruction(task: AiReasoningRequest["task"]): string {
  if (task === "LIVE_CALL_SCAM") {
    return [
      "Bạn là chuyên gia phòng chống lừa đảo qua điện thoại & Deepfake tại Việt Nam.",
      "Phân tích đoạn hội thoại đã che PII dưới đây và CHỈ trả về JSON hợp lệ với đúng 3 khóa:",
      '{"riskScore": <0..100>, "summaryVi": "<1-2 câu tiếng Việt phân tích ý đồ thao túng>", "actionAdviceVi": "<1 câu khuyến nghị hành động ngay>"}',
      "Không bọc markdown, không lặp lại dữ liệu cá nhân.",
    ].join(" ");
  }
  return [
    "Bạn là chuyên gia an ninh tuyển dụng chống lừa đảo việc làm tại Việt Nam.",
    "Phân tích tin tuyển dụng đã che PII dưới đây (phí đặt cọc, CTV chốt đơn, việc nhẹ Campuchia, HR giả mạo, cắp CCCD) và CHỈ trả về JSON hợp lệ:",
    '{"riskScore": <0..100>, "summaryVi": "<1-2 câu tiếng Việt đánh giá rủi ro>", "actionAdviceVi": "<1 câu lời khuyên kiểm chứng trước khi đi phỏng vấn>"}',
    "Không bọc markdown.",
  ].join(" ");
}

function parseJsonFromLlmText(rawText: string): { riskScore?: number; summaryVi?: string; actionAdviceVi?: string } | null {
  const start = rawText.indexOf("{");
  const end = rawText.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const parsed = JSON.parse(rawText.slice(start, end + 1)) as Record<string, unknown>;
    return {
      riskScore: typeof parsed.riskScore === "number" ? parsed.riskScore : undefined,
      summaryVi: typeof parsed.summaryVi === "string" ? parsed.summaryVi.slice(0, 320) : undefined,
      actionAdviceVi: typeof parsed.actionAdviceVi === "string" ? parsed.actionAdviceVi.slice(0, 260) : undefined,
    };
  } catch {
    return null;
  }
}

async function callExternalProvider(
  provider: ConcreteAiProvider,
  apiKey: string,
  systemPrompt: string,
  userContent: string,
  timeoutMs = 2_800,
  maxTokens = 280,
): Promise<{ model: string; rawText: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    if (provider === "gemini") {
      const model = DEFAULT_MODELS.gemini;
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`;
      const resp = await fetch(url, {
        method: "POST",
        signal: controller.signal,
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          contents: [{ role: "user", parts: [{ text: `${systemPrompt}\n\nNội dung cần phân tích:\n${userContent}` }] }],
          generationConfig: { temperature: 0.1, maxOutputTokens: maxTokens },
        }),
      });
      if (!resp.ok) throw new Error(`Gemini HTTP ${resp.status}`);
      const json = (await resp.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const text = json.candidates?.[0]?.content?.parts?.[0]?.text ?? "";
      return { model, rawText: text };
    }

    if (provider === "openai" || provider === "groq") {
      const model = DEFAULT_MODELS[provider];
      const endpoint =
        provider === "groq"
          ? "https://api.groq.com/openai/v1/chat/completions"
          : "https://api.openai.com/v1/chat/completions";
      const resp = await fetch(endpoint, {
        method: "POST",
        signal: controller.signal,
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          temperature: 0.1,
          max_tokens: maxTokens,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userContent },
          ],
        }),
      });
      if (!resp.ok) throw new Error(`${provider === "groq" ? "Groq" : "OpenAI"} HTTP ${resp.status}`);
      const json = (await resp.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      return { model, rawText: json.choices?.[0]?.message?.content ?? "" };
    }

    const model = DEFAULT_MODELS.anthropic;
    const resp = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      signal: controller.signal,
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model,
        max_tokens: maxTokens,
        system: systemPrompt,
        messages: [{ role: "user", content: userContent }],
      }),
    });
    if (!resp.ok) throw new Error(`Anthropic HTTP ${resp.status}`);
    const json = (await resp.json()) as {
      content?: Array<{ text?: string }>;
    };
    return { model, rawText: json.content?.[0]?.text ?? "" };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Ping kiểm tra nhanh API Key AI thật (200 OK + độ trễ ms).
 * TUYỆT ĐỐI không lưu khóa xuống đĩa/WAL hay in ra log/response!
 */
export async function testAiProviderConnection(params: {
  provider?: AiProviderName;
  byokApiKey?: string;
}): Promise<AiConnectionPingResult> {
  const started = performance.now();
  const resolved = resolveProviderAndKey(params.provider, params.byokApiKey, true);

  if (!resolved.provider || !resolved.apiKey) {
    return {
      ok: false,
      provider: "offline",
      model: "trustshield-deterministic-dsp-nlp-v1",
      keySource: "NONE",
      latencyMs: Math.round((performance.now() - started) * 100) / 100,
      code: "NO_API_KEY",
      message: "Chưa có API Key cho nhà cung cấp đã chọn. Hệ thống vẫn hoạt động 100% bằng bộ não Hybrid DSP/ML nội bộ.",
    };
  }

  if (process.env.DISABLE_EXTERNAL_LLM === "1" && !params.byokApiKey) {
    return {
      ok: false,
      provider: resolved.provider,
      model: DEFAULT_MODELS[resolved.provider],
      keySource: resolved.keySource,
      latencyMs: Math.round((performance.now() - started) * 100) / 100,
      code: "OFFLINE_TEST_MODE",
      message: "Đang bật DISABLE_EXTERNAL_LLM=1 trong môi trường kiểm thử nội bộ.",
    };
  }

  try {
    const res = await callExternalProvider(
      resolved.provider,
      resolved.apiKey,
      "Reply with exactly OK.",
      "ping",
      4_000,
      16,
    );
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    return {
      ok: true,
      provider: resolved.provider,
      model: res.model,
      keySource: resolved.keySource,
      latencyMs,
      code: "CONNECTED",
      message: `Kết nối ${resolved.provider} (${res.model}) thành công trong ${latencyMs} ms.`,
    };
  } catch (err) {
    const latencyMs = Math.round((performance.now() - started) * 100) / 100;
    const rawMsg = err instanceof Error ? err.message : "UNAVAILABLE";
    const statusHint = /HTTP\s*(401|403|400)/.test(rawMsg)
      ? "API Key không hợp lệ hoặc không có quyền truy cập model này."
      : /HTTP\s*429/.test(rawMsg)
        ? "API Key đang hết hạn mức hoặc bị giới hạn tốc độ (429)."
        : "Không thể kết nối tới nhà cung cấp AI (lỗi mạng hoặc quá thời gian chờ).";
    return {
      ok: false,
      provider: resolved.provider,
      model: DEFAULT_MODELS[resolved.provider],
      keySource: resolved.keySource,
      latencyMs,
      code: /HTTP\s*(401|403|400)/.test(rawMsg) ? "BAD_KEY" : "UNAVAILABLE",
      message: scrubApiSecrets(statusHint, params.byokApiKey),
    };
  }
}

export async function runGuardedAiReasoning(req: AiReasoningRequest): Promise<AiReasoningOutcome> {
  const started = performance.now();
  // Bắt buộc che PII + bí mật trước khi ra bất kỳ nhà cung cấp AI nào
  const safeInput = redactPiiStrict(req.sanitizedContext, req.byokApiKey).sanitizedText.slice(0, 2400);

  const resolved = req.offlineMode
    ? { provider: null, apiKey: "", keySource: "NONE" as const }
    : resolveProviderAndKey(req.provider, req.byokApiKey);

  const buildOfflineFallback = (reason: string): AiReasoningOutcome => {
    const floor = enforceRiskFloor(req.baselineScore, req.baselineLevel, req.baselineScore, req.baselineLevel);
    const summaryVi =
      req.task === "LIVE_CALL_SCAM"
        ? floor.finalScore >= 85
          ? "Động cơ nội bộ (DSP + NLP 5 giai đoạn) xác định tín hiệu thao túng khẩn cấp cực cao — cần cúp máy ngay."
          : floor.finalScore >= 60
            ? "Phát hiện kịch bản gây áp lực đặc trưng của lừa đảo qua điện thoại — tuyệt đối không cung cấp OTP hay cài ứng dụng."
            : floor.finalScore >= 30
              ? "Có dấu hiệu bất thường cần cảnh giác và kiểm chứng chéo qua số điện thoại chính thức."
              : "Chưa ghi nhận mẫu lời thoại lừa đảo hay giọng tổng hợp AI bất thường trong đoạn này."
        : floor.finalScore >= 65
          ? "Bộ máy ML TF-IDF + 12 luật tuyển dụng Việt Nam xác định nguy cơ lừa đảo việc làm cao."
          : floor.finalScore >= 35
            ? "Tin tuyển dụng có điểm bất thường cần đối chiếu mã số thuế và kênh liên hệ chính thức."
            : "Tin tuyển dụng phù hợp mặt bằng thị trường và chưa thấy dấu hiệu thu phí hay lôi kéo trái phép.";

    const actionAdviceVi =
      req.task === "LIVE_CALL_SCAM"
        ? floor.finalScore >= 60
          ? "Ngắt cuộc gọi ngay, không chuyển tiền, gọi lại tổng đài chính thức hoặc người thân bằng số đã lưu."
          : "Tiếp tục lắng nghe tỉnh táo, tuyệt đối không đọc mã OTP và không cài file .apk."
        : floor.finalScore >= 35
          ? "Không nộp bất kỳ khoản phí nào, không chuyển sang nhóm Telegram kín và tra cứu MST doanh nghiệp trên Cổng thông tin quốc gia."
          : "Vẫn nên kiểm tra email tuyển dụng tên miền công ty và xác nhận địa chỉ văn phòng trước khi phỏng vấn.";

    return {
      usedExternalAi: false,
      providerUsed: "offline-fallback",
      modelUsed: "trustshield-deterministic-dsp-nlp-v1",
      keySource: "NONE",
      aiRiskScore: floor.finalScore,
      finalRiskScore: floor.finalScore,
      finalRiskLevel: floor.finalLevel,
      summaryVi,
      actionAdviceVi,
      latencyMs: Math.round((performance.now() - started) * 100) / 100,
      fallbackReason: scrubApiSecrets(reason, req.byokApiKey),
    };
  };

  if (!resolved.provider || !resolved.apiKey) {
    return buildOfflineFallback(
      req.offlineMode ? "Chế độ Offline AI được chọn (0ms mạng ngoài)." : "Không cấu hình AI API Key — dùng lõi DSP/ML nội bộ.",
    );
  }

  return aiCircuit.execute<AiReasoningOutcome>(
    async () => {
      const { model, rawText } = await callExternalProvider(
        resolved.provider!,
        resolved.apiKey,
        buildSystemInstruction(req.task),
        safeInput,
      );
      const parsed = parseJsonFromLlmText(rawText);
      const aiScore = typeof parsed?.riskScore === "number" ? clampRiskScore(parsed.riskScore) : req.baselineScore;
      const aiLevel = riskLevelFromScore(aiScore);
      const floored = enforceRiskFloor(aiScore, aiLevel, req.baselineScore, req.baselineLevel);

      return {
        usedExternalAi: true,
        providerUsed: resolved.provider!,
        modelUsed: model,
        keySource: resolved.keySource,
        aiRiskScore: aiScore,
        finalRiskScore: floored.finalScore,
        finalRiskLevel: floored.finalLevel,
        summaryVi: scrubApiSecrets(
          parsed?.summaryVi || "Phân tích AI hoàn tất, đã áp dụng ngưỡng sàn an toàn chống hạ điểm.",
          req.byokApiKey,
        ),
        actionAdviceVi: scrubApiSecrets(
          parsed?.actionAdviceVi || "Kiểm chứng qua kênh chính thức trước khi hành động.",
          req.byokApiKey,
        ),
        latencyMs: Math.round((performance.now() - started) * 100) / 100,
      };
    },
    (err) => {
      const msg = err instanceof Error ? err.message : "External AI unavailable";
      return buildOfflineFallback(`AI ngoài tạm lỗi (${msg}) — tự động hạ cánh an toàn về lõi nội bộ.`);
    },
  );
}
