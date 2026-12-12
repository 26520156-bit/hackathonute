import { ANTHROPIC_API_VERSION, claudeFastOptions, extractFirstJsonObject, readClaudeText } from "@hackathon/security-core";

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
      "anthropic-version": ANTHROPIC_API_VERSION,
    },
    signal: AbortSignal.timeout(params.timeoutMs),
    body: JSON.stringify({
      model: params.model,
      max_tokens: 1_024,
      ...claudeFastOptions(params.model),
      messages: [{ role: "user", content: params.content }],
    }),
  });
  if (!res.ok) throw new Error(`Anthropic HTTP ${res.status}`);

  const json = extractFirstJsonObject(readClaudeText(await res.json()));
  return json ? (JSON.parse(json) as T) : null;
}
