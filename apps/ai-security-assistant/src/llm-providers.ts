import type { Lang } from "./text-guard";

/**
 * Gọi AI thật theo luồng. Khóa API chỉ đi qua tham số hàm và header gửi đi: không lưu, không ghi log,
 * không chép nội dung lỗi của nhà cung cấp ra ngoài vì một số nơi lặp lại một phần khóa trong lỗi.
 */

export type ProviderId = "gemini" | "openai" | "anthropic" | "groq" | "openrouter" | "ollama";

export interface ProviderSpec {
  id: ProviderId;
  label: string;
  /** Model đầu tiên là mặc định. */
  models: readonly string[];
  needsKey: boolean;
}

// Đối chiếu trang chính thức ngày 12/12/2026. claude-3-5-haiku và claude-3-5-sonnet đã ngừng phục vụ;
// gemini-2.5-flash được Google tự chuyển sang gemini-3.5-flash-lite; gpt-4o và gpt-4o-mini dừng ngày 14/01/2027.
export const PROVIDERS: readonly ProviderSpec[] = [
  { id: "gemini", label: "Google Gemini", models: ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-2.5-flash"], needsKey: true },
  { id: "openai", label: "OpenAI", models: ["gpt-4o-mini", "gpt-4o", "gpt-6-luna"], needsKey: true },
  { id: "anthropic", label: "Anthropic Claude", models: ["claude-haiku-5-5", "claude-sonnet-5-5"], needsKey: true },
  { id: "groq", label: "Groq", models: ["openai/gpt-oss-120b", "openai/gpt-oss-20b"], needsKey: true },
  { id: "openrouter", label: "OpenRouter", models: ["google/gemini-3.5-flash-lite", "openai/gpt-4o-mini"], needsKey: true },
  { id: "ollama", label: "Ollama", models: ["llama3.1", "qwen3"], needsKey: false },
];

const ENV: Record<ProviderId, { key?: string; model: string; base: string; defaultBase: string }> = {
  gemini: { key: "GEMINI_API_KEY", model: "GEMINI_MODEL", base: "GEMINI_BASE_URL", defaultBase: "https://generativelanguage.googleapis.com" },
  openai: { key: "OPENAI_API_KEY", model: "OPENAI_MODEL", base: "OPENAI_BASE_URL", defaultBase: "https://api.openai.com/v1" },
  anthropic: { key: "ANTHROPIC_API_KEY", model: "ANTHROPIC_MODEL", base: "ANTHROPIC_BASE_URL", defaultBase: "https://api.anthropic.com" },
  groq: { key: "GROQ_API_KEY", model: "GROQ_MODEL", base: "GROQ_BASE_URL", defaultBase: "https://api.groq.com/openai/v1" },
  openrouter: { key: "OPENROUTER_API_KEY", model: "OPENROUTER_MODEL", base: "OPENROUTER_BASE_URL", defaultBase: "https://openrouter.ai/api/v1" },
  ollama: { model: "OLLAMA_MODEL", base: "OLLAMA_BASE_URL", defaultBase: "http://localhost:11434" },
};

export const isProviderId = (value: unknown): value is ProviderId =>
  typeof value === "string" && PROVIDERS.some((p) => p.id === value);

const spec = (id: ProviderId) => PROVIDERS.find((p) => p.id === id) as ProviderSpec;
export const providerLabel = (id: ProviderId) => spec(id).label;
export const defaultModel = (id: ProviderId) => process.env[ENV[id].model]?.trim() || (spec(id).models[0] as string);
const baseUrl = (id: ProviderId) => (process.env[ENV[id].base]?.trim() || ENV[id].defaultBase).replace(/\/+$/, "");

export function serverKey(id: ProviderId): string | null {
  const name = ENV[id].key;
  return (name && process.env[name]?.trim()) || null;
}

/** Ollama chỉ được coi là có sẵn khi người vận hành khai báo địa chỉ. */
export const isConfigured = (id: ProviderId) =>
  id === "ollama" ? Boolean(process.env.OLLAMA_BASE_URL) : serverKey(id) !== null;

const MODEL_RE = /^[A-Za-z0-9][\w.:/-]{0,79}$/;
const KEY_RE = /^[\x21-\x7e]{8,256}$/;
export const isValidKey = (key: string) => KEY_RE.test(key);
export const isValidModel = (model: string) => MODEL_RE.test(model) && !model.includes("..");

/** Dùng khóa của máy chủ thì chỉ được chọn model trong danh sách, để người lạ không gọi model đắt tiền. */
export function resolveModel(id: ProviderId, requested: string | undefined, ownKey: boolean): string | null {
  if (!requested) return defaultModel(id);
  if (spec(id).models.includes(requested) || requested === defaultModel(id)) return requested;
  return ownKey && isValidModel(requested) ? requested : null;
}

export type ProviderErrorCode =
  | "BAD_KEY" | "NO_ACCESS" | "UNKNOWN_MODEL" | "QUOTA" | "BAD_REQUEST" | "UNAVAILABLE" | "TIMEOUT" | "EMPTY" | "REFUSED" | "CANCELLED";

const ERROR_TEXT: Record<ProviderErrorCode, Record<Lang, string>> = {
  BAD_KEY: { vi: "Khóa API không đúng hoặc đã bị thu hồi.", en: "The API key is wrong or has been revoked." },
  NO_ACCESS: { vi: "Khóa này không có quyền dùng model đã chọn.", en: "This key cannot use the selected model." },
  UNKNOWN_MODEL: { vi: "Model không tồn tại hoặc đã ngừng phục vụ. Chọn model khác.", en: "The model does not exist or has been retired. Pick another one." },
  QUOTA: { vi: "Khóa đã hết hạn mức hoặc gọi quá nhanh. Thử lại sau ít phút.", en: "The key is out of quota or rate limited. Try again in a few minutes." },
  BAD_REQUEST: { vi: "Nhà cung cấp AI từ chối yêu cầu.", en: "The AI provider rejected the request." },
  UNAVAILABLE: { vi: "Không kết nối được với nhà cung cấp AI.", en: "The AI provider could not be reached." },
  TIMEOUT: { vi: "Nhà cung cấp AI trả lời quá lâu.", en: "The AI provider took too long to answer." },
  EMPTY: { vi: "Nhà cung cấp AI không trả về nội dung.", en: "The AI provider returned no content." },
  REFUSED: { vi: "Nhà cung cấp AI từ chối trả lời nội dung này.", en: "The AI provider declined to answer this." },
  CANCELLED: { vi: "Đã dừng.", en: "Stopped." },
};

export class ProviderError extends Error {
  constructor(readonly code: ProviderErrorCode, readonly status = 0) {
    super(code);
    this.name = "ProviderError";
  }
  text(lang: Lang): string {
    return ERROR_TEXT[this.code][lang];
  }
}

function codeFromStatus(id: ProviderId, status: number, body: string): ProviderErrorCode {
  if (status === 401) return "BAD_KEY";
  // Gemini trả 400 khi khóa sai.
  if (status === 400 && id === "gemini" && /API_KEY_INVALID|API key not valid/i.test(body)) return "BAD_KEY";
  if (status === 403) return "NO_ACCESS";
  if (status === 404) return "UNKNOWN_MODEL";
  if (status === 402 || status === 429) return "QUOTA";
  if (status >= 500) return "UNAVAILABLE";
  return "BAD_REQUEST";
}

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

export interface LlmRequest {
  provider: ProviderId;
  model: string;
  apiKey: string | null;
  system: string;
  messages: ChatMessage[];
  maxTokens?: number;
  signal?: AbortSignal;
}

// Haiku và Sonnet 5.5 tính cả phần suy nghĩ vào giới hạn này, nên để rộng.
const DEFAULT_MAX_TOKENS = 8_000;
const FIRST_BYTE_MS = 20_000;
// Ollama nạp model từ đĩa vào card hình ở lần gọi đầu, có máy mất hơn một phút.
const OLLAMA_FIRST_BYTE_MS = 120_000;
const IDLE_MS = 25_000;
const MAX_OUTPUT_CHARS = 24_000;

interface WireRequest {
  url: string;
  headers: Record<string, string>;
  body: unknown;
}

function buildRequest(req: LlmRequest): WireRequest {
  const base = baseUrl(req.provider);
  const maxTokens = req.maxTokens ?? DEFAULT_MAX_TOKENS;
  switch (req.provider) {
    case "gemini":
      return {
        url: `${base}/v1beta/models/${encodeURIComponent(req.model)}:streamGenerateContent?alt=sse`,
        headers: { "x-goog-api-key": req.apiKey ?? "" },
        body: {
          systemInstruction: { parts: [{ text: req.system }] },
          contents: req.messages.map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] })),
          generationConfig: { maxOutputTokens: maxTokens },
        },
      };
    case "anthropic": {
      const headers: Record<string, string> = { "x-api-key": req.apiKey ?? "", "anthropic-version": "2026-10-21" };
      const body: Record<string, unknown> = {
        model: req.model,
        max_tokens: maxTokens,
        stream: true,
        system: req.system,
        messages: req.messages,
      };
      if (spec("anthropic").models.includes(req.model)) body.output_config = { effort: "low" };
      if (req.model === "claude-sonnet-5-5") {
        // Câu hỏi về tấn công mạng có thể bị bộ lọc của Sonnet từ chối nhầm; Anthropic tự chuyển model dự phòng.
        headers["anthropic-beta"] = "server-side-fallback-2026-07-01";
        body.fallbacks = "default";
      }
      return { url: `${base}/v1/messages`, headers, body };
    }
    default: {
      const isOllama = req.provider === "ollama";
      return {
        url: `${base}${isOllama ? "/v1" : ""}/chat/completions`,
        headers: req.apiKey ? { authorization: `Bearer ${req.apiKey}` } : {},
        body: {
          model: req.model,
          stream: true,
          [isOllama ? "max_tokens" : "max_completion_tokens"]: maxTokens,
          messages: [{ role: "system", content: req.system }, ...req.messages],
        },
      };
    }
  }
}

/** Rút phần chữ trong một sự kiện SSE. Ba định dạng: Gemini, Anthropic, và kiểu OpenAI. */
function readEvent(id: ProviderId, event: any): { text: string; refused: boolean; failed: boolean } {
  let text = "";
  let refused = false;
  let failed = false;
  if (id === "gemini") {
    const candidate = event?.candidates?.[0];
    for (const part of candidate?.content?.parts ?? []) if (typeof part?.text === "string" && !part.thought) text += part.text;
    refused = /SAFETY|PROHIBITED|BLOCKLIST/.test(candidate?.finishReason ?? "") || Boolean(event?.promptFeedback?.blockReason);
    failed = Boolean(event?.error);
  } else if (id === "anthropic") {
    if (event?.type === "content_block_delta" && event.delta?.type === "text_delta") text = event.delta.text ?? "";
    refused = event?.type === "message_delta" && event.delta?.stop_reason === "refusal";
    failed = event?.type === "error";
  } else {
    const choice = event?.choices?.[0];
    if (typeof choice?.delta?.content === "string") text = choice.delta.content;
    refused = choice?.finish_reason === "content_filter" || typeof choice?.delta?.refusal === "string";
    failed = Boolean(event?.error);
  }
  return { text, refused, failed };
}

async function* readLines(body: AsyncIterable<Uint8Array>, onChunk: () => void): AsyncGenerator<string> {
  const decoder = new TextDecoder();
  let buffer = "";
  for await (const chunk of body) {
    onChunk();
    buffer += decoder.decode(chunk, { stream: true });
    if (buffer.length > 1_000_000) throw new ProviderError("BAD_REQUEST");
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? "";
    yield* lines;
  }
  if (buffer) yield buffer;
}

export async function* streamChat(req: LlmRequest): AsyncGenerator<string> {
  const wire = buildRequest(req);
  const abort = new AbortController();
  let timedOut = false;
  let timer: NodeJS.Timeout | undefined;
  const arm = (ms: number) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      timedOut = true;
      abort.abort();
    }, ms);
  };
  const onCancel = () => abort.abort();
  req.signal?.addEventListener("abort", onCancel, { once: true });
  if (req.signal?.aborted) abort.abort();

  try {
    arm(req.provider === "ollama" ? OLLAMA_FIRST_BYTE_MS : FIRST_BYTE_MS);
    const res = await fetch(wire.url, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "text/event-stream", ...wire.headers },
      body: JSON.stringify(wire.body),
      signal: abort.signal,
      // Không đi theo chuyển hướng: khóa không được gửi sang máy chủ khác.
      redirect: "error",
    });
    if (!res.ok || !res.body) {
      const body = (await res.text().catch(() => "")).slice(0, 4_000);
      throw new ProviderError(codeFromStatus(req.provider, res.status, body), res.status);
    }

    let total = 0;
    let refused = false;
    for await (const line of readLines(res.body as unknown as AsyncIterable<Uint8Array>, () => arm(IDLE_MS))) {
      if (!line.startsWith("data:")) continue;
      const data = line.slice(5).trim();
      if (!data || data === "[DONE]") continue;
      let event: unknown;
      try {
        event = JSON.parse(data);
      } catch {
        continue;
      }
      const part = readEvent(req.provider, event);
      if (part.failed) throw new ProviderError("UNAVAILABLE");
      refused ||= part.refused;
      if (part.text) {
        total += part.text.length;
        yield part.text;
        if (total > MAX_OUTPUT_CHARS) return;
      }
    }
    if (total === 0) throw new ProviderError(refused ? "REFUSED" : "EMPTY");
  } catch (err) {
    if (err instanceof ProviderError) throw err;
    if (req.signal?.aborted) throw new ProviderError("CANCELLED");
    throw new ProviderError(timedOut ? "TIMEOUT" : "UNAVAILABLE");
  } finally {
    clearTimeout(timer);
    req.signal?.removeEventListener("abort", onCancel);
    abort.abort();
  }
}

export async function testConnection(req: Omit<LlmRequest, "system" | "messages">): Promise<{ ok: true; latencyMs: number }> {
  const started = performance.now();
  for await (const _ of streamChat({
    ...req,
    maxTokens: 2_000,
    system: "Reply with the single word OK.",
    messages: [{ role: "user", content: "OK?" }],
  })) {
    break;
  }
  return { ok: true, latencyMs: Math.round(performance.now() - started) };
}
