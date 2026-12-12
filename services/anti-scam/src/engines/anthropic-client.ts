import { extractFirstJsonObject } from "@hackathon/security-core";

/** claude-3-5-haiku đã ngừng phục vụ từ 19/02/2026, gọi sẽ nhận 404. */
export const ANTHROPIC_DEFAULT_MODEL = "claude-haiku-5-5";

/**
 * Hỏi Claude và lấy về một JSON object. Không gửi `temperature`: các model hiện hành trả 400 khi nhận tham số này.
 * Lỗi HTTP được ném ra để CircuitBreaker của bên gọi đếm.
 */
export async function askClaudeForJson<T>(params: {
  apiKey: string;
  model: string;
  content: string | ReadonlyArray<Record<string, unknown>>;
  timeoutMs: number;
}): Promise<T | null> {
  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": params.apiKey,
      "anthropic-version": "2026-10-21",
    },
    signal: AbortSignal.timeout(params.timeoutMs),
    body: JSON.stringify({
      model: params.model,
      max_tokens: 1_024,
      // Hạn chờ chỉ 2 đến 3 giây nên tắt suy nghĩ. Chỉ áp cho model mặc định, vì model khác có thể từ chối.
      ...(params.model === ANTHROPIC_DEFAULT_MODEL ? { thinking: { type: "disabled" }, output_config: { effort: "low" } } : {}),
      messages: [{ role: "user", content: params.content }],
    }),
  });
  if (!res.ok) throw new Error(`Anthropic HTTP ${res.status}`);

  const payload = (await res.json()) as { content?: Array<{ type?: string; text?: string }> };
  const json = extractFirstJsonObject(payload.content?.find((c) => c.type === "text")?.text ?? "");
  return json ? (JSON.parse(json) as T) : null;
}
