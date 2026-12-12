import { AsyncLocalStorage } from "node:async_hooks";
import { CircuitBreaker } from "./audit-and-resilience";
import { ANTHROPIC_API_VERSION, LLM_DEFAULT_MODELS, LLM_VISION_MODELS, claudeFastOptions, pickClaudeModel, readClaudeText, readGeminiText } from "./llm-models";

/**
 * Khóa AI của phiên: người dùng nhập một lần ở dashboard, trình duyệt gửi kèm mỗi yêu cầu qua
 * `X-AI-Api-Key` và `X-AI-Provider`, mọi dịch vụ dùng chung tệp này để đọc và gọi AI.
 *
 * Khóa chỉ sống trong bộ nhớ của đúng yêu cầu đang xử lý (AsyncLocalStorage): không ghi đĩa, không ghi log,
 * không nằm trong URL, không lẫn sang yêu cầu của người khác.
 */

export type AiProvider = "gemini" | "openai" | "anthropic" | "groq" | "openrouter";
export const AI_PROVIDERS: readonly AiProvider[] = ["gemini", "openai", "anthropic", "groq", "openrouter"];
export const AI_PROVIDER_LABEL: Readonly<Record<AiProvider, string>> = { gemini: "Gemini", openai: "OpenAI", anthropic: "Claude", groq: "Groq", openrouter: "OpenRouter" };

const ENV_KEY: Readonly<Record<AiProvider, string>> = {
  gemini: "GEMINI_API_KEY", openai: "OPENAI_API_KEY", anthropic: "ANTHROPIC_API_KEY", groq: "GROQ_API_KEY", openrouter: "OPENROUTER_API_KEY",
};

export const isAiProvider = (value: unknown): value is AiProvider => AI_PROVIDERS.includes(value as AiProvider);

/** Nhận ra hãng từ phần đầu của khóa. Trả null khi không nhận ra, để giao diện hỏi người dùng. */
export function detectAiProvider(key: string): AiProvider | null {
  if (key.startsWith("sk-or-")) return "openrouter";
  if (key.startsWith("sk-ant-")) return "anthropic";
  if (key.startsWith("gsk_")) return "groq";
  if (key.startsWith("AIza")) return "gemini";
  if (key.startsWith("sk-")) return "openai";
  return null;
}

export interface SessionAiKey {
  provider: AiProvider;
  apiKey: string;
}

type HeaderBag = Record<string, string | string[] | undefined>;
const one = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value)?.trim() ?? "";

/** Khóa sai định dạng thì coi như không có, vì chuỗi này sẽ đi thẳng vào header gửi cho hãng AI. */
export function readSessionAiKey(headers: HeaderBag): SessionAiKey | null {
  const apiKey = one(headers["x-ai-api-key"]);
  if (!/^[\x21-\x7e]{10,300}$/.test(apiKey)) return null;
  const named = one(headers["x-ai-provider"]).toLowerCase();
  // Phần đầu khóa đáng tin hơn tên hãng gửi kèm: dán khóa mới mà tên cũ còn sót thì vẫn gọi đúng nơi.
  const provider = detectAiProvider(apiKey) ?? (isAiProvider(named) ? named : null);
  return provider && { provider, apiKey };
}

const current = new AsyncLocalStorage<SessionAiKey | null>();
export const sessionAiKey = (): SessionAiKey | null => current.getStore() ?? null;

/**
 * Bọc phần xử lý một yêu cầu. Mọi lời gọi AI bên trong tự dùng khóa của yêu cầu đó.
 * Bản gộp cổng gọi các dịch vụ trong cùng tiến trình: yêu cầu nội bộ không kèm header thì giữ khóa của người gọi bên ngoài.
 */
export const withSessionAiKey = <T>(headers: HeaderBag, run: () => T): T => current.run(readSessionAiKey(headers) ?? sessionAiKey(), run);

/** Có khóa phiên hoặc khóa máy chủ thì chờ dịch vụ phía sau lâu hơn, vì nó đang đợi hãng AI. */
export const upstreamTimeout = (defaultMs: number) => (aiCandidates().length > 0 ? Math.max(defaultMs, 25_000) : defaultMs);

/** Header để chuyển khóa phiên sang dịch vụ nội bộ kế tiếp. */
export function sessionAiHeaders(): Record<string, string> {
  const session = sessionAiKey();
  return session ? { "x-ai-api-key": session.apiKey, "x-ai-provider": session.provider } : {};
}

export interface AiCandidate extends SessionAiKey {
  source: "SESSION" | "SERVER_ENV";
}

/** Khóa phiên đứng đầu, sau đó mới tới khóa cấu hình trên máy chủ. */
export function aiCandidates(): AiCandidate[] {
  const session = sessionAiKey();
  const fromEnv = AI_PROVIDERS.flatMap((provider): AiCandidate[] => {
    const apiKey = process.env[ENV_KEY[provider]]?.trim() ?? "";
    return apiKey.length > 10 ? [{ provider, apiKey, source: "SERVER_ENV" }] : [];
  });
  return session ? [{ ...session, source: "SESSION" }, ...fromEnv] : fromEnv;
}

export type AiErrorCode = "BAD_KEY" | "QUOTA" | "UNKNOWN_MODEL" | "BAD_REQUEST" | "UNAVAILABLE" | "TIMEOUT" | "EMPTY";
const AI_ERROR_VI: Readonly<Record<AiErrorCode, string>> = {
  BAD_KEY: "Khóa API không đúng, đã bị thu hồi hoặc thiếu quyền",
  QUOTA: "Khóa đã hết hạn mức hoặc gọi quá nhanh",
  UNKNOWN_MODEL: "Model không tồn tại hoặc khóa không được dùng model này",
  BAD_REQUEST: "Hãng AI từ chối yêu cầu",
  UNAVAILABLE: "Không kết nối được với hãng AI",
  TIMEOUT: "Hãng AI trả lời quá lâu",
  EMPTY: "Hãng AI không trả về nội dung đọc được",
};

/** Không mang theo nội dung lỗi của hãng, vì có hãng lặp lại một phần khóa trong đó. */
export class AiCallError extends Error {
  constructor(readonly provider: AiProvider, readonly code: AiErrorCode, readonly httpStatus = 0) {
    super(`${AI_PROVIDER_LABEL[provider]}: ${AI_ERROR_VI[code]}${httpStatus ? ` (HTTP ${httpStatus})` : ""}.`);
    this.name = "AiCallError";
  }
}

export interface AskAiRequest {
  system?: string;
  prompt: string;
  image?: { mimeType: string; base64: string };
  json?: boolean;
  maxTokens?: number;
  timeoutMs: number;
  /** Tên model riêng cho từng hãng, thường lấy từ biến môi trường. Bỏ trống thì dùng model mặc định. */
  models?: Partial<Record<AiProvider, string | undefined>>;
}

export const OPENAI_STYLE_BASE: Readonly<Record<"openai" | "groq" | "openrouter", string>> = {
  openai: "https://api.openai.com/v1", groq: "https://api.groq.com/openai/v1", openrouter: "https://openrouter.ai/api/v1",
};

export function aiModel(provider: AiProvider, req: Pick<AskAiRequest, "image" | "models"> = {}): string {
  const wanted = req.models?.[provider]?.trim();
  if (provider === "anthropic") return pickClaudeModel(wanted);
  return wanted || (req.image ? LLM_VISION_MODELS : LLM_DEFAULT_MODELS)[provider];
}

/** Đường dẫn gọi AI của máy chủ có thể đổi bằng biến môi trường; khóa phiên luôn đi thẳng tới hãng. */
function wire(c: AiCandidate, model: string, req: AskAiRequest): { url: string; headers: Record<string, string>; body: unknown } {
  // Gemini và Claude tính cả phần suy nghĩ vào giới hạn này, để hẹp quá thì JSON bị cắt giữa chừng.
  const maxTokens = Math.max(req.maxTokens ?? 0, 1_024);
  if (c.provider === "gemini") {
    return {
      url: `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
      headers: { "x-goog-api-key": c.apiKey },
      body: {
        ...(req.system ? { system_instruction: { parts: [{ text: req.system }] } } : {}),
        contents: [{ role: "user", parts: [...(req.image ? [{ inline_data: { mime_type: req.image.mimeType, data: req.image.base64 } }] : []), { text: req.prompt }] }],
        generationConfig: { temperature: 0.1, maxOutputTokens: maxTokens, ...(req.json ? { responseMimeType: "application/json" } : {}) },
      },
    };
  }
  if (c.provider === "anthropic") {
    return {
      url: "https://api.anthropic.com/v1/messages",
      headers: { "x-api-key": c.apiKey, "anthropic-version": ANTHROPIC_API_VERSION },
      body: {
        model,
        max_tokens: maxTokens,
        ...claudeFastOptions(model),
        ...(req.system ? { system: req.system } : {}),
        messages: [{ role: "user", content: req.image ? [{ type: "image", source: { type: "base64", media_type: req.image.mimeType, data: req.image.base64 } }, { type: "text", text: req.prompt }] : req.prompt }],
      },
    };
  }
  const base = (c.provider === "openai" && c.source === "SERVER_ENV" && process.env.OPENAI_BASE_URL?.trim()) || OPENAI_STYLE_BASE[c.provider];
  return {
    url: `${base.replace(/\/+$/, "")}/chat/completions`,
    headers: { authorization: `Bearer ${c.apiKey}` },
    body: {
      model,
      temperature: 0.1,
      max_tokens: maxTokens,
      ...(req.json ? { response_format: { type: "json_object" } } : {}),
      messages: [
        ...(req.system ? [{ role: "system", content: req.system }] : []),
        { role: "user", content: req.image ? [{ type: "text", text: req.prompt }, { type: "image_url", image_url: { url: `data:${req.image.mimeType};base64,${req.image.base64}` } }] : req.prompt },
      ],
    },
  };
}

export interface AiAnswer {
  text: string;
  provider: AiProvider;
  model: string;
  source: AiCandidate["source"];
  latencyMs: number;
}

/** Gọi đúng một hãng. Lỗi nào cũng thành AiCallError để bên gọi nói rõ cho người dùng. */
export async function askAi(candidate: AiCandidate, req: AskAiRequest): Promise<AiAnswer> {
  const started = performance.now();
  const { provider } = candidate;
  const model = aiModel(provider, req);
  const { url, headers, body } = wire(candidate, model, req);
  let res: Response;
  let payload: unknown;
  try {
    // Không đi theo chuyển hướng: khóa không được gửi sang máy chủ khác.
    res = await fetch(url, { method: "POST", redirect: "error", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(req.timeoutMs) });
    payload = await res.json().catch(() => null);
  } catch (err) {
    throw new AiCallError(provider, err instanceof Error && err.name === "TimeoutError" ? "TIMEOUT" : "UNAVAILABLE");
  }
  if (!res.ok) {
    const badGeminiKey = provider === "gemini" && res.status === 400 && /API_KEY_INVALID|API key not valid/i.test(JSON.stringify(payload));
    const code: AiErrorCode =
      res.status === 401 || res.status === 403 || badGeminiKey ? "BAD_KEY" : res.status === 404 ? "UNKNOWN_MODEL" : res.status === 402 || res.status === 429 ? "QUOTA" : res.status >= 500 ? "UNAVAILABLE" : "BAD_REQUEST";
    throw new AiCallError(provider, code, res.status);
  }
  const text =
    provider === "gemini" ? readGeminiText(payload) : provider === "anthropic" ? readClaudeText(payload) : ((payload as { choices?: Array<{ message?: { content?: string } }> } | null)?.choices?.[0]?.message?.content ?? "");
  if (!text.trim()) throw new AiCallError(provider, "EMPTY");
  return { text, provider, model, source: candidate.source, latencyMs: Math.round(performance.now() - started) };
}

export const SESSION_TIMEOUT_MS = 12_000;
const SERVER_TIMEOUT_MS = 8_000;
const breakers = new Map<string, CircuitBreaker>();

export interface AiOutcome<T> {
  value: T | null;
  answer: AiAnswer | null;
  /** Lỗi của khóa phiên nếu có, vì đó là khóa người dùng đang chờ nó chạy. Không có thì là lỗi cuối cùng. */
  error: AiCallError | null;
}

/**
 * Thử lần lượt khóa phiên rồi khóa máy chủ cho tới khi có câu trả lời đọc được.
 * Cầu dao chỉ áp dụng cho khóa máy chủ: một người dán khóa sai không được làm tắt AI của người khác.
 */
export async function firstAiAnswer<T>(scope: string, req: AskAiRequest, parse: (text: string) => T | null): Promise<AiOutcome<T>> {
  let error: AiCallError | null = null;
  for (const candidate of aiCandidates()) {
    const attempt = async () => {
      // Người dùng tự bật AI thì chờ lâu hơn. Khóa máy chủ chờ vừa đủ để đọc xong một ảnh; hỏng 3 lần thì cầu dao ngắt.
      const timeoutMs = Math.max(req.timeoutMs, candidate.source === "SESSION" ? SESSION_TIMEOUT_MS : SERVER_TIMEOUT_MS);
      const answer = await askAi(candidate, { ...req, timeoutMs });
      const value = parse(answer.text);
      if (value === null) throw new AiCallError(candidate.provider, "EMPTY");
      return { value, answer, error: null };
    };
    const onError = (err: unknown) => {
      if (error === null || error.provider !== sessionAiKey()?.provider) error = err instanceof AiCallError ? err : new AiCallError(candidate.provider, "UNAVAILABLE");
      return null;
    };
    const name = `${scope}:${candidate.provider}`;
    if (!breakers.has(name)) breakers.set(name, new CircuitBreaker(name, 3, 30_000));
    const result = candidate.source === "SESSION" ? await attempt().catch(onError) : await breakers.get(name)!.execute(attempt, onError);
    if (result) return result;
  }
  return { value: null, answer: null, error };
}

export interface AiKeyTest {
  ok: boolean;
  provider: AiProvider | null;
  providerLabel: string | null;
  model: string | null;
  source: AiCandidate["source"] | null;
  latencyMs: number;
  code: "CONNECTED" | "NO_API_KEY" | AiErrorCode;
  httpStatus: number;
  message: string;
}

/** Gọi thử thật một câu rất ngắn. Dùng cho mọi nút "Kiểm tra khóa". */
export async function testAiKey(): Promise<AiKeyTest> {
  const started = performance.now();
  const candidate = aiCandidates()[0];
  const base = { provider: candidate?.provider ?? null, providerLabel: candidate ? AI_PROVIDER_LABEL[candidate.provider] : null, model: candidate ? aiModel(candidate.provider) : null, source: candidate?.source ?? null };
  if (!candidate) return { ok: false, ...base, latencyMs: 0, code: "NO_API_KEY", httpStatus: 0, message: "Chưa có khóa AI. Dán khóa Gemini, OpenAI, Claude, Groq hoặc OpenRouter." };
  try {
    const answer = await askAi(candidate, { prompt: "Reply with the single word OK.", timeoutMs: 12_000 });
    return { ok: true, ...base, latencyMs: answer.latencyMs, code: "CONNECTED", httpStatus: 200, message: `Kết nối thành công: ${answer.model} · ${answer.latencyMs} ms` };
  } catch (err) {
    const failure = err instanceof AiCallError ? err : new AiCallError(candidate.provider, "UNAVAILABLE");
    return { ok: false, ...base, latencyMs: Math.round(performance.now() - started), code: failure.code, httpStatus: failure.httpStatus, message: failure.message };
  }
}

/** Trạng thái để giao diện hiển thị. Không bao giờ chứa khóa. */
export function aiKeyStatus(): { active: { provider: AiProvider; label: string; model: string; source: AiCandidate["source"] } | null; providers: Record<AiProvider, { envConfigured: boolean; model: string; visionModel: string }> } {
  const candidate = aiCandidates()[0];
  return {
    active: candidate ? { provider: candidate.provider, label: AI_PROVIDER_LABEL[candidate.provider], model: aiModel(candidate.provider), source: candidate.source } : null,
    providers: Object.fromEntries(
      AI_PROVIDERS.map((p) => [p, { envConfigured: (process.env[ENV_KEY[p]]?.trim().length ?? 0) > 10, model: LLM_DEFAULT_MODELS[p], visionModel: LLM_VISION_MODELS[p] }]),
    ) as Record<AiProvider, { envConfigured: boolean; model: string; visionModel: string }>,
  };
}
