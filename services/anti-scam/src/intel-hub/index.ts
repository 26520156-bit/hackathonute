import type { IncomingMessage, ServerResponse } from "node:http";
import type { ApiEnvelope } from "@hackathon/contracts";
import { IntelInputError, enableRegistryPersistence, lookupIndicator, reportIndicator } from "./community-threat-registry";
import { createEvidenceDossier } from "./evidence-dossier";
import { evaluateTransfer } from "./mule-velocity-shield";

export * from "./community-threat-registry";
export * from "./evidence-dossier";
export * from "./mule-velocity-shield";

const PREFIX = "/api/v1/scam/intel/";
const MAX_BODY_CHARS = 256 * 1024;

// Mỗi hàm tự kiểm tra dữ liệu đầu vào, nên body chưa tin cậy được truyền thẳng.
const ROUTES = new Map<string, (body: any) => unknown>([
  ["lookup", (body) => lookupIndicator(body)],
  ["report", (body) => reportIndicator(body)],
  ["evaluate-transfer", (body) => evaluateTransfer(body)],
  ["evidence-dossier", (body) => createEvidenceDossier(body)],
]);

/** Trả về null khi đường dẫn không thuộc Intel Hub để server xử lý tiếp. */
export function handleIntelHubRoute(method: string, pathname: string, rawBody: string): ApiEnvelope<unknown> | null {
  const started = performance.now();
  const path = pathname.split("?")[0];
  const route = path.startsWith(PREFIX) ? ROUTES.get(path.slice(PREFIX.length)) : undefined;
  if (!route) return null;

  const meta = (auditHash?: string): ApiEnvelope<unknown>["meta"] => ({
    requestId: crypto.randomUUID(),
    service: "anti-scam",
    latencyMs: Math.round(performance.now() - started),
    engine: "deterministic-rules-fallback",
    ...(auditHash ? { auditHash } : {}),
    timestamp: new Date().toISOString(),
  });
  const fail = (code: string, message: string): ApiEnvelope<unknown> => ({
    success: false,
    error: { code, message },
    meta: meta(),
  });

  if (method !== "POST") return fail("METHOD_NOT_ALLOWED", "Endpoint này chỉ nhận POST.");
  if (rawBody.length > MAX_BODY_CHARS) return fail("PAYLOAD_TOO_LARGE", "Nội dung gửi lên vượt quá 256KB.");

  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return fail("INVALID_JSON", "Body không phải JSON hợp lệ.");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return fail("INVALID_JSON", "Body phải là một JSON object.");
  }

  try {
    const data = route(body);
    const sealHash = (data as { seal?: { sealHash: string } }).seal?.sealHash;
    return { success: true, data, meta: meta(sealHash) };
  } catch (err) {
    if (err instanceof IntelInputError) return fail(err.code, err.message);
    // Chỉ ghi tên lỗi: message có thể chứa PII từ request.
    console.error("[intel-hub] unexpected error:", err instanceof Error ? err.name : typeof err);
    return fail("INTERNAL_ERROR", "Lỗi nội bộ, vui lòng thử lại.");
  }
}

export function intelHubHttpStatus(envelope: ApiEnvelope<unknown>): number {
  if (envelope.success) return 200;
  switch (envelope.error?.code) {
    case "METHOD_NOT_ALLOWED":
      return 405;
    case "PAYLOAD_TOO_LARGE":
      return 413;
    case "INTERNAL_ERROR":
      return 500;
    case "REGISTRY_FULL":
      return 503;
    default:
      return 400;
  }
}

/** Điểm nối mà services/anti-scam/src/index.ts gọi động; trả false khi đường dẫn không thuộc Intel Hub. */
export function handleIntelHubRequest(
  req: IncomingMessage,
  res: ServerResponse,
  ctx: { pathname: string; rawBody: string; secHeaders: Record<string, string> },
): boolean {
  enableRegistryPersistence();
  const envelope = handleIntelHubRoute(req.method ?? "GET", ctx.pathname, ctx.rawBody);
  if (!envelope) return false;
  res.writeHead(intelHubHttpStatus(envelope), { "content-type": "application/json; charset=utf-8", ...ctx.secHeaders });
  res.end(JSON.stringify(envelope));
  return true;
}
