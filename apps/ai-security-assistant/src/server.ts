import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getHttpsRedirectUrl,
  getRealClientIp,
  isOriginAllowed,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
} from "@hackathon/security-core";
import { runChatTurn, type ChatInput } from "./assistant-brain";
import { PROVIDERS, ProviderError, defaultModel, isConfigured, isProviderId, isValidKey, resolveModel, serverKey, testConnection, type ProviderId } from "./llm-providers";
import { metrics } from "./metrics";
import { buildOpenApi, renderDocs } from "./openapi-docs";
import { SESSION_ID_RE, SessionStore, exportMarkdown } from "./session-store";
import type { Lang } from "./text-guard";

const PORT = Number(process.env.AI_ASSISTANT_PORT || 4013);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_BODY_BYTES = 64 * 1024;
const MAX_MESSAGE_CHARS = 8_000;
const MAX_ACTIVE_CHATS = 100;
const limits = {
  general: () => Number(process.env.ASSISTANT_RATE_LIMIT || 300),
  chat: () => Number(process.env.ASSISTANT_CHAT_RATE_LIMIT || 40),
  test: () => Number(process.env.ASSISTANT_TEST_RATE_LIMIT || 10),
};

export const store = new SessionStore();
let activeChats = 0;

// Trang không có mã hay kiểu viết thẳng trong HTML, nên CSP không cần 'unsafe-inline'.
const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

function headersFor(origin: string | null, extra: Record<string, string> = {}): Record<string, string> {
  return {
    ...buildCorsAndSecurityHeaders(origin),
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-AI-Api-Key",
    "Content-Security-Policy": CSP,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Referrer-Policy": "no-referrer",
    ...extra,
  };
}

function sendJson(res: ServerResponse, status: number, payload: unknown, origin: string | null, extra: Record<string, string> = {}): void {
  res.writeHead(status, headersFor(origin, { "content-type": "application/json; charset=utf-8", ...extra }));
  res.end(JSON.stringify(payload));
}

const STATIC: Record<string, { file: string; type: string; cache?: string }> = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
  "/ai-key-sync.js": { file: "ai-key-sync.js", type: "text/javascript; charset=utf-8" },
  "/assistant-app.js": { file: "assistant-app.js", type: "text/javascript; charset=utf-8" },
};
for (const weight of [400, 500, 600]) {
  for (const subset of ["latin", "vietnamese"]) {
    const file = `fonts/be-vietnam-pro-${weight}-${subset}.woff2`;
    STATIC[`/${file}`] = { file, type: "font/woff2", cache: "public, max-age=604800" };
  }
}

function header(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name];
  return (Array.isArray(value) ? value[0] : value)?.trim() || undefined;
}

/** X-Forwarded-For do người gọi tự đặt được, nên chỉ tin khi có proxy đứng trước. */
function clientIp(req: IncomingMessage): string {
  const behindProxy = Boolean(process.env.VERCEL) || process.env.TRUST_PROXY === "1";
  return (behindProxy ? getRealClientIp(req.headers) : null) ?? req.socket?.remoteAddress ?? "unknown";
}

function enforceLimit(req: IncomingMessage, bucket: keyof typeof limits): void {
  const verdict = checkRateLimit(clientIp(req), { bucket: `assistant-${bucket}`, limit: limits[bucket]() });
  if (verdict.allowed) return;
  metrics.count("rate_limited_total", { bucket });
  throw Object.assign(new HttpSecurityError(429, "RATE_LIMITED", `Bạn gửi quá nhanh. Thử lại sau ${verdict.retryAfterSec} giây.`), {
    retryAfter: verdict.retryAfterSec,
  });
}

/** Trang lạ không được mượn trình duyệt của người dùng để gọi trợ lý và tiêu khóa của máy chủ. */
function enforceOrigin(req: IncomingMessage): void {
  const origin = header(req, "origin");
  if (!origin) return;
  let sameHost = false;
  try {
    sameHost = new URL(origin).host === header(req, "host");
  } catch {
    sameHost = false;
  }
  if (!sameHost && !isOriginAllowed(origin)) throw new HttpSecurityError(403, "ORIGIN_NOT_ALLOWED", "Trang web này không được phép gọi trợ lý.");
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  if (!/^application\/json\b/i.test(header(req, "content-type") ?? "")) {
    throw new HttpSecurityError(415, "UNSUPPORTED_MEDIA_TYPE", "Cần gửi content-type: application/json.");
  }
  return parseJsonObjectBody(await readLimitedBody(req, MAX_BODY_BYTES));
}

const bad = (code: string, message: string) => new HttpSecurityError(400, code, message);

function readKey(req: IncomingMessage): string | null {
  const key = header(req, "x-ai-api-key");
  if (!key) return null;
  if (!isValidKey(key)) throw bad("INVALID_API_KEY_FORMAT", "Khóa API có ký tự lạ hoặc sai độ dài.");
  return key;
}

function resolveLlm(req: IncomingMessage, body: Record<string, unknown>, lang: Lang): Pick<ChatInput, "llm" | "llmNote"> {
  const requested = body.provider ?? "auto";
  const key = readKey(req);
  if (requested === "offline") return { llm: null };
  let id: ProviderId | undefined;
  if (requested === "auto") {
    if (key) throw bad("PROVIDER_REQUIRED", "Gửi khóa API thì phải nói rõ provider.");
    id = PROVIDERS.find((p) => isConfigured(p.id))?.id;
    if (!id) return { llm: null };
  } else if (isProviderId(requested)) {
    id = requested;
  } else {
    throw bad("UNKNOWN_PROVIDER", "Provider phải là auto, offline, gemini, openai, anthropic, groq hoặc ollama.");
  }
  const needsKey = PROVIDERS.find((p) => p.id === id)?.needsKey;
  const apiKey = key ?? serverKey(id);
  if (needsKey && !apiKey) {
    return {
      llm: null,
      llmNote: lang === "en" ? "No API key for this provider yet. I answered from built-in knowledge." : "Chưa có khóa API cho nhà cung cấp này. Tôi trả lời bằng kiến thức sẵn có.",
    };
  }
  if (body.model !== undefined && typeof body.model !== "string") throw bad("INVALID_MODEL", "model phải là chuỗi.");
  const model = resolveModel(id, requested === "auto" ? undefined : (body.model as string | undefined)?.trim() || undefined, key !== null);
  if (!model) throw bad("MODEL_NOT_ALLOWED", "Model này không có trong danh sách. Dùng khóa riêng nếu muốn gọi model khác.");
  return { llm: { provider: id, model, apiKey, ownKey: key !== null } };
}

async function readChat(req: IncomingMessage): Promise<Omit<ChatInput, "signal">> {
  const body = await readBody(req);
  if (typeof body.message !== "string" || !body.message.trim()) throw bad("MESSAGE_REQUIRED", "Thiếu nội dung câu hỏi (message).");
  if (body.message.length > MAX_MESSAGE_CHARS) throw new HttpSecurityError(413, "MESSAGE_TOO_LONG", `Câu hỏi dài quá ${MAX_MESSAGE_CHARS} ký tự. Dán đoạn quan trọng nhất thôi.`);
  const mode = body.mode ?? "scam";
  if (mode !== "scam" && mode !== "security") throw bad("UNKNOWN_MODE", "mode phải là scam hoặc security.");
  const lang = body.language ?? "auto";
  if (lang !== "auto" && lang !== "vi" && lang !== "en") throw bad("UNKNOWN_LANGUAGE", "language phải là auto, vi hoặc en.");
  if (body.sessionId !== undefined && body.sessionId !== null && (typeof body.sessionId !== "string" || !SESSION_ID_RE.test(body.sessionId))) {
    throw bad("INVALID_SESSION_ID", "sessionId không đúng định dạng.");
  }
  const llm = resolveLlm(req, body, lang === "en" ? "en" : "vi");
  // Phiên hết hạn hoặc lạ thì mở phiên mới với mã mới, không nhận mã do người gọi tự đặt.
  const session = (typeof body.sessionId === "string" ? store.get(body.sessionId) : null) ?? store.create();
  return { message: body.message, mode, lang, session, ...llm };
}

async function withChatSlot<T>(job: () => Promise<T>): Promise<T> {
  if (activeChats >= MAX_ACTIVE_CHATS) throw new HttpSecurityError(503, "BUSY", "Trợ lý đang quá tải. Thử lại sau vài giây.");
  activeChats += 1;
  try {
    return await job();
  } finally {
    activeChats -= 1;
  }
}

/** Người dùng đóng trang thì ngừng gọi AI, không đốt thêm tiền. */
function abortOnClose(res: ServerResponse): AbortSignal {
  const abort = new AbortController();
  res.on("close", () => {
    if (!res.writableFinished) abort.abort();
  });
  return abort.signal;
}

async function handleStream(req: IncomingMessage, res: ServerResponse, origin: string | null): Promise<void> {
  const chat = await readChat(req);
  await withChatSlot(async () => {
    res.writeHead(200, headersFor(origin, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-store, no-transform",
      "x-accel-buffering": "no",
    }));
    const send = (event: string, data: unknown) => {
      if (!res.writableEnded && !res.destroyed) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };
    const heartbeat = setInterval(() => res.write(": ping\n\n"), 10_000);
    try {
      const result = await runChatTurn({ ...chat, signal: abortOnClose(res) }, store, ({ type, ...data }) => send(type, data));
      send("done", result);
    } catch (err) {
      const safe = buildSafeClientError(err);
      logStructuredSecurityEvent("ERROR", "ai-security-assistant", "stream_failed", { code: safe.code });
      send("error", { code: safe.code, message: "Trợ lý gặp lỗi khi trả lời. Bạn thử gửi lại." });
    } finally {
      clearInterval(heartbeat);
      res.end();
    }
  });
}

async function handleApi(req: IncomingMessage, res: ServerResponse, path: string, origin: string | null): Promise<boolean> {
  const method = req.method ?? "GET";
  if (path === "/api/v1/assistant/chat" && method === "POST") {
    enforceLimit(req, "chat");
    const chat = await readChat(req);
    const result = await withChatSlot(() => runChatTurn({ ...chat, signal: abortOnClose(res) }, store));
    sendJson(res, 200, { success: true, data: result }, origin);
    return true;
  }
  if (path === "/api/v1/assistant/chat/stream" && method === "POST") {
    enforceLimit(req, "chat");
    await handleStream(req, res, origin);
    return true;
  }
  if ((path === "/api/v1/assistant/providers" || path === "/api/v1/assistant/ai/status") && method === "GET") {
    const data = PROVIDERS.map((p) => ({ id: p.id, label: p.label, needsKey: p.needsKey, models: [...new Set([defaultModel(p.id), ...p.models])], serverReady: isConfigured(p.id) }));
    const providersMap = Object.fromEntries(
      data.map((p) => [p.id, { envConfigured: p.serverReady, model: p.models[0] }]),
    );
    sendJson(
      res,
      200,
      {
        success: true,
        data,
        providers: providersMap,
        byokSupported: true,
        sharedSessionStorageKeys: {
          key: "trustshield_session_ai_key",
          provider: "trustshield_session_ai_provider",
        },
      },
      origin,
    );
    return true;
  }
  if ((path === "/api/v1/assistant/provider/test" || path === "/api/v1/assistant/ai/test-key") && method === "POST") {
    enforceLimit(req, "test");
    const body = await readBody(req);
    const lang: Lang = body.language === "en" ? "en" : "vi";
    let providerCandidate = body.provider;
    const rawKey = header(req, "x-ai-api-key");
    if ((!providerCandidate || providerCandidate === "auto") && path === "/api/v1/assistant/ai/test-key") {
      if (rawKey?.startsWith("sk-or-")) providerCandidate = "openrouter";
      else if (rawKey?.startsWith("AIza")) providerCandidate = "gemini";
      else if (rawKey?.startsWith("gsk_")) providerCandidate = "groq";
      else if (rawKey?.startsWith("sk-ant-")) providerCandidate = "anthropic";
      else if (rawKey?.startsWith("sk-")) providerCandidate = "openai";
      else providerCandidate = PROVIDERS.find((p) => isConfigured(p.id))?.id ?? "gemini";
    }
    if (!isProviderId(providerCandidate)) throw bad("UNKNOWN_PROVIDER", "Chọn một nhà cung cấp AI để kiểm tra.");
    const { llm, llmNote } = resolveLlm(req, { ...body, provider: providerCandidate }, lang);
    if (!llm) {
      sendJson(res, 200, { success: true, ok: false, code: "NO_KEY", message: llmNote, data: { ok: false, code: "NO_KEY", message: llmNote } }, origin);
      return true;
    }
    try {
      const { latencyMs } = await testConnection({ ...llm, signal: abortOnClose(res) });
      sendJson(res, 200, { success: true, ok: true, provider: llm.provider, model: llm.model, latencyMs, data: { ok: true, model: llm.model, latencyMs } }, origin);
    } catch (err) {
      const failure = err instanceof ProviderError ? err : new ProviderError("UNAVAILABLE");
      sendJson(res, 200, { success: true, ok: false, provider: llm.provider, code: failure.code, message: failure.text(lang), data: { ok: false, code: failure.code, message: failure.text(lang) } }, origin);
    }
    return true;
  }
  const match = /^\/api\/v1\/assistant\/sessions\/([^/]+)(\/export)?$/.exec(path);
  if (match) {
    const id = match[1] as string;
    const session = SESSION_ID_RE.test(id) ? store.get(id) : null;
    if (!session) throw new HttpSecurityError(404, "SESSION_NOT_FOUND", "Không tìm thấy cuộc trò chuyện này. Có thể nó đã bị xóa hoặc quá 24 giờ.");
    if (match[2] && method === "GET") {
      res.writeHead(200, headersFor(origin, {
        "content-type": "text/markdown; charset=utf-8",
        "content-disposition": `attachment; filename="bien-ban-tu-van-${id.slice(0, 8)}.md"`,
      }));
      res.end(exportMarkdown(session, session.turns.at(-1)?.lang ?? "vi"));
      return true;
    }
    if (!match[2] && method === "GET") {
      sendJson(res, 200, { success: true, data: { sessionId: id, turns: session.turns.map(({ context: _c, ...turn }) => turn) } }, origin);
      return true;
    }
    if (!match[2] && method === "DELETE") {
      await store.remove(id);
      sendJson(res, 200, { success: true, data: { deleted: true } }, origin);
      return true;
    }
  }
  return false;
}

const server = createServer(async (req, res) => {
  const origin = header(req, "origin") ?? null;
  try {
    // "//" hay đường dẫn hỏng làm new URL ném lỗi, nên phải nằm trong try.
    let path: string;
    try {
      path = new URL(req.url ?? "/", "http://localhost").pathname;
    } catch {
      throw bad("INVALID_URL", "Đường dẫn không hợp lệ.");
    }
    if (isScannerProbePath(path)) throw new HttpSecurityError(403, "FORBIDDEN", "Không được phép.");
    const httpsUrl = getHttpsRedirectUrl(req.headers, req.url);
    if (httpsUrl) {
      // Khóa API đã lỡ đi qua HTTP thì chuyển hướng cũng muộn. Từ chối để người dùng biết.
      if (path.startsWith("/api/")) throw new HttpSecurityError(403, "HTTPS_REQUIRED", "Chỉ nhận yêu cầu qua HTTPS.");
      res.writeHead(301, headersFor(origin, { location: httpsUrl }));
      res.end();
      return;
    }
    if (req.method === "OPTIONS") {
      res.writeHead(204, headersFor(origin));
      res.end();
      return;
    }
    enforceLimit(req, "general");

    if (path.startsWith("/api/")) {
      enforceOrigin(req);
      if (await handleApi(req, res, path, origin)) return;
      throw new HttpSecurityError(404, "NOT_FOUND", "Không có đường dẫn này.");
    }
    if (req.method !== "GET" && req.method !== "HEAD") throw new HttpSecurityError(405, "METHOD_NOT_ALLOWED", "Phương thức không được hỗ trợ.");

    if (path === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "ai-security-assistant",
        owner: "M3-Quan",
        port: PORT,
        modes: ["scam", "security"],
        ai: PROVIDERS.filter((p) => isConfigured(p.id)).map((p) => p.id),
        memory: { sessions: store.size, durable: store.durable, recoveredTurns: store.recovery.turns, skippedLines: store.recovery.skippedLines },
        timestamp: new Date().toISOString(),
      }, origin);
      return;
    }
    if (path === "/metrics") {
      const body = metrics.render({ sessions: store.size, active_chats: activeChats, wal_bytes: await store.walBytes(), wal_durable: store.durable ? 1 : 0 });
      res.writeHead(200, headersFor(origin, { "content-type": "text/plain; version=0.0.4; charset=utf-8" }));
      res.end(body);
      return;
    }
    if (path === "/openapi.json") {
      sendJson(res, 200, buildOpenApi(PORT), origin);
      return;
    }
    if (path === "/docs") {
      res.writeHead(200, headersFor(origin, { "content-type": "text/html; charset=utf-8" }));
      res.end(renderDocs(PORT));
      return;
    }
    const asset = Object.hasOwn(STATIC, path) ? STATIC[path] : undefined;
    if (asset) {
      const content = await readFile(join(PUBLIC_DIR, asset.file));
      res.writeHead(200, headersFor(origin, { "content-type": asset.type, "cache-control": asset.cache ?? "no-cache" }));
      res.end(content);
      return;
    }
    throw new HttpSecurityError(404, "NOT_FOUND", "Không có trang này.");
  } catch (err) {
    const safe = buildSafeClientError(err);
    metrics.count("http_errors_total", { status: String(safe.statusCode) });
    if (safe.statusCode >= 500) logStructuredSecurityEvent("ERROR", "ai-security-assistant", "request_failed", { code: safe.code, statusCode: safe.statusCode });
    if (res.headersSent) {
      res.end();
      return;
    }
    const retryAfter = (err as { retryAfter?: number }).retryAfter;
    sendJson(res, safe.statusCode, { success: false, error: { code: safe.code, message: safe.message } }, origin, {
      ...(retryAfter ? { "retry-after": String(retryAfter) } : {}),
      // Thân yêu cầu quá lớn chưa được đọc hết, giữ kết nối sẽ làm lệch yêu cầu sau.
      ...(safe.statusCode === 413 ? { connection: "close" } : {}),
    });
  }
});
server.headersTimeout = 15_000;
server.requestTimeout = 30_000;

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M3 - AI Security Assistant] http://localhost:${PORT}`);
  });
}
