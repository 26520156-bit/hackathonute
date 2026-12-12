/**
 * Một chỗ duy nhất cho tên model AI mặc định và cách đọc phản hồi, dùng chung cho mọi dịch vụ.
 * Đối chiếu trang chính thức ngày 12/12/2026: Claude 3.5 trả 404 từ tháng 2/2026,
 * gemini-2.5-flash được Google tự chuyển sang gemini-3.5-flash-lite từ 01/12/2026.
 * Groq tắt llama-3.3-70b-versatile từ 16/08/2026 và khuyên chuyển sang openai/gpt-oss-120b.
 * OpenAI ngừng gpt-4o-mini ngày 14/01/2027.
 */
export const LLM_DEFAULT_MODELS = {
  gemini: "gemini-3.5-flash-lite",
  openai: "gpt-4o-mini",
  anthropic: "claude-haiku-5-5",
  groq: "openai/gpt-oss-120b",
  openrouter: "google/gemini-3.5-flash-lite",
} as const;

/** Model đọc được ảnh. Trên Groq chỉ Qwen nhận ảnh. */
export const LLM_VISION_MODELS = { ...LLM_DEFAULT_MODELS, groq: "qwen/qwen3.8-27b" } as const;

export const ANTHROPIC_API_VERSION = "2026-10-21";

const RETIRED_CLAUDE_RE = /^claude-(?:instant|[123](?:[.-]|$))/i;

/** Lấy tên đầu tiên còn phục vụ được, để biến môi trường cũ không làm hỏng cả nhánh dự phòng. */
export function pickClaudeModel(...candidates: Array<string | undefined>): string {
  for (const name of candidates) {
    const model = name?.trim();
    if (model && !RETIRED_CLAUDE_RE.test(model)) return model;
  }
  return LLM_DEFAULT_MODELS.anthropic;
}

/**
 * Phần thêm vào thân yêu cầu khi dùng model mặc định: tắt suy nghĩ vì các dịch vụ chỉ chờ 2 đến 4 giây.
 * Model khác giữ mặc định của Anthropic, vì có model từ chối tham số này. Không bao giờ gửi `temperature`:
 * các model hiện hành trả 400.
 */
export function claudeFastOptions(model: string): Record<string, unknown> {
  return model === LLM_DEFAULT_MODELS.anthropic ? { thinking: { type: "disabled" }, output_config: { effort: "low" } } : {};
}

/** Claude có thể trả khối `thinking` trước khối `text`, nên không được lấy mù khối đầu tiên. */
export function readClaudeText(payload: unknown): string {
  const blocks = (payload as { content?: Array<{ type?: string; text?: string }> } | null)?.content;
  return Array.isArray(blocks) ? blocks.filter((b) => b?.type === "text").map((b) => b.text ?? "").join("") : "";
}

/** Gemini đánh dấu phần suy nghĩ bằng `thought: true`. */
export function readGeminiText(payload: unknown): string {
  const parts = (payload as { candidates?: Array<{ content?: { parts?: Array<{ text?: string; thought?: boolean }> } }> } | null)?.candidates?.[0]?.content?.parts;
  return Array.isArray(parts) ? parts.filter((p) => !p?.thought).map((p) => p?.text ?? "").join("") : "";
}
