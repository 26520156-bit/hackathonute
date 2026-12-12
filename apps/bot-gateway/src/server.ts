import { createHmac } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseJsonObjectBody,
  readLimitedBody,
  sha256HexSync,
} from "@hackathon/security-core";
import { handleDiscordInteraction, handleSlackWebhook, verifySlackHmacSignature } from "./adapters/enterprise-chat-bot";
import {
  handleTelegramUpdate,
  startTelegramPollingIfEnabled,
  verifyTelegramSecretHeader,
} from "./adapters/telegram-bot";
import { handleZaloOaEvent, verifyZaloOaV3Signature } from "./adapters/zalo-oa-bot";
import { checkBackendHealth, createRequestId, triggerPanicLockForBot } from "./backend-client";
import { familyHub } from "./family-guardian-hub";
import type { BotPlatform, BotStreamEvent } from "./types";

const PORT = Number(process.env.BOT_GATEWAY_PORT || 4003);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_JSON_BYTES = Number(process.env.BOT_MAX_JSON_BYTES || 1 * 1024 * 1024); // 1MB default
const MAX_MEDIA_BYTES = Number(process.env.BOT_MAX_MEDIA_BYTES || 6 * 1024 * 1024); // 6MB photo receipts
const WEBHOOK_RATE_LIMIT = Number(process.env.BOT_WEBHOOK_RATE_LIMIT || 2500);
const PAIR_RATE_LIMIT = Number(process.env.BOT_PAIR_RATE_LIMIT || 20);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  origin?: string | null,
): void {
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    ...buildCorsAndSecurityHeaders(origin),
  });
  res.end(JSON.stringify(payload));
}

async function serveStatic(res: ServerResponse, pathname: string): Promise<boolean> {
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const safe = normalize(rel).replace(/^(\.\.(\/|\\|$))+/, "");
  const full = join(PUBLIC_DIR, safe);
  if (!full.startsWith(PUBLIC_DIR)) return false;

  try {
    const content = await readFile(full);
    const ext = extname(full).toLowerCase();
    res.writeHead(200, {
      "content-type": MIME_TYPES[ext] ?? "application/octet-stream",
      ...OWASP_SECURITY_HEADERS,
    });
    res.end(content);
    return true;
  } catch {
    return false;
  }
}

function readHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

const pollingStarted = startTelegramPollingIfEnabled();

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const origin = req.headers.origin ?? null;
  const requestId = createRequestId();

  if (isScannerProbePath(url.pathname)) {
    res.writeHead(403, OWASP_SECURITY_HEADERS).end("Forbidden");
    return;
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, buildCorsAndSecurityHeaders(origin));
    res.end();
    return;
  }

  const clientIp = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";

  try {
    // 1. Health endpoint
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "bot-gateway",
          owner: "M4-Thien",
          port: PORT,
          channels: ["TELEGRAM", "ZALO", "SLACK", "DISCORD", "FAMILY_GUARDIAN_HUB"],
          telegramPolling: pollingStarted,
          timestamp: new Date().toISOString(),
        },
        origin,
      );
      return;
    }

    // 2. Live connection status & config overview
    if (req.method === "GET" && url.pathname === "/api/bot/status") {
      const backends = await checkBackendHealth();
      sendJson(
        res,
        200,
        {
          success: true,
          port: PORT,
          backends,
          channels: {
            telegram: {
              webhookPath: "/webhooks/telegram",
              botTokenConfigured: Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim()),
              webhookSecretEnforced: Boolean(process.env.TELEGRAM_WEBHOOK_SECRET?.trim()),
              livePollingActive: pollingStarted,
            },
            zalo: {
              webhookPath: "/webhooks/zalo",
              accessTokenConfigured: Boolean(process.env.ZALO_OA_ACCESS_TOKEN?.trim()),
              oaSecretEnforced: Boolean(process.env.ZALO_OA_SECRET?.trim()),
            },
            slack: {
              webhookPath: "/webhooks/slack",
              signingSecretEnforced: Boolean(process.env.SLACK_SIGNING_SECRET?.trim()),
            },
            discord: {
              webhookPath: "/webhooks/discord",
              commands: ["/ai-scan", "/code-audit"],
            },
          },
          familyHub: {
            groupsCount: familyHub.getGroupsSummary().length,
            alertsCount: familyHub.getAlerts().length,
            recentEvents: familyHub.getRecentEvents(15),
          },
        },
        origin,
      );
      return;
    }

    // 3. Real-time Bot & Family Guardian SSE Stream
    if (req.method === "GET" && url.pathname === "/api/bot/stream") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        ...buildCorsAndSecurityHeaders(origin),
      });

      const sendEvent = (eventName: string, data: unknown) => {
        if (!res.writableEnded) {
          res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
        }
      };

      sendEvent("hello", {
        connected: true,
        service: "bot-gateway",
        recentEvents: familyHub.getRecentEvents(10),
        recentAlerts: familyHub.getAlerts().slice(0, 10),
        timestamp: new Date().toISOString(),
      });

      const onBotEvent = (ev: BotStreamEvent) => {
        sendEvent(ev.eventType === "FAMILY_CASCADE_ALERT" ? "family_alert" : "bot_event", ev);
      };
      familyHub.emitter.on("bot_event", onBotEvent);

      const hb = setInterval(() => {
        if (!res.writableEnded) res.write(`: heartbeat ${Date.now()}\n\n`);
      }, 15_000);

      req.on("close", () => {
        clearInterval(hb);
        familyHub.emitter.off("bot_event", onBotEvent);
      });
      return;
    }

    // Rate-limit webhook & API routes
    if (url.pathname.startsWith("/webhooks/") || url.pathname.startsWith("/api/bot/")) {
      const isPairRoute = url.pathname === "/api/bot/family/create-pair";
      const rl = checkRateLimit(clientIp, {
        bucket: isPairRoute ? "bot-family-pair" : "bot-gateway-general",
        limit: isPairRoute ? PAIR_RATE_LIMIT : WEBHOOK_RATE_LIMIT,
        windowMs: 60_000,
      });
      if (!rl.allowed) {
        sendJson(
          res,
          429,
          {
            success: false,
            error: {
              code: "RATE_LIMITED",
              message: `Quá giới hạn yêu cầu. Vui lòng thử lại sau ${rl.retryAfterSec}s.`,
            },
          },
          origin,
        );
        return;
      }
    }

    // 4. TELEGRAM PRODUCTION WEBHOOK (POST /webhooks/telegram)
    if (req.method === "POST" && url.pathname === "/webhooks/telegram") {
      const secretHeader = readHeader(req.headers, "x-telegram-bot-api-secret-token");
      if (!verifyTelegramSecretHeader(secretHeader)) {
        logStructuredSecurityEvent("WARN", "bot-gateway", "telegram_invalid_secret_token", { requestId });
        sendJson(
          res,
          401,
          { success: false, error: { code: "UNAUTHORIZED_TELEGRAM_SECRET", message: "Invalid X-Telegram-Bot-Api-Secret-Token." } },
          origin,
        );
        return;
      }

      const rawBody = await readLimitedBody(req, MAX_MEDIA_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const explicitGroupId = typeof body.familyGroupId === "string" ? body.familyGroupId : undefined;
      const result = await handleTelegramUpdate(body, explicitGroupId);
      sendJson(res, 200, result, origin);
      return;
    }

    // 5. ZALO OA V3 PRODUCTION WEBHOOK (POST /webhooks/zalo)
    if (req.method === "POST" && url.pathname === "/webhooks/zalo") {
      const rawBody = await readLimitedBody(req, MAX_MEDIA_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const sigHeader = readHeader(req.headers, "x-zevent-signature");

      if (!verifyZaloOaV3Signature({ signatureHeader: sigHeader, rawBody, parsedBody: body })) {
        logStructuredSecurityEvent("WARN", "bot-gateway", "zalo_invalid_signature", { requestId });
        sendJson(
          res,
          401,
          { success: false, error: { code: "UNAUTHORIZED_ZALO_SIGNATURE", message: "Invalid X-ZEvent-Signature." } },
          origin,
        );
        return;
      }

      const explicitGroupId = typeof body.familyGroupId === "string" ? body.familyGroupId : undefined;
      const result = await handleZaloOaEvent(body, explicitGroupId);
      sendJson(res, 200, result, origin);
      return;
    }

    // 6. ENTERPRISE SLACK EVENTS & SLASH COMMAND (POST /webhooks/slack)
    if (req.method === "POST" && url.pathname === "/webhooks/slack") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const sigCheck = verifySlackHmacSignature({
        signatureHeader: readHeader(req.headers, "x-slack-signature"),
        timestampHeader: readHeader(req.headers, "x-slack-request-timestamp"),
        rawBody,
      });
      if (!sigCheck.ok) {
        logStructuredSecurityEvent("WARN", "bot-gateway", "slack_signature_rejected", {
          requestId,
          reason: sigCheck.reason,
        });
        sendJson(
          res,
          401,
          { success: false, error: { code: sigCheck.reason ?? "UNAUTHORIZED_SLACK", message: "Slack HMAC signature or timestamp invalid." } },
          origin,
        );
        return;
      }

      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const result = await handleSlackWebhook(body);
      sendJson(res, 200, result, origin);
      return;
    }

    // 7. ENTERPRISE DISCORD INTERACTIONS (POST /webhooks/discord)
    if (req.method === "POST" && url.pathname === "/webhooks/discord") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const result = await handleDiscordInteraction(body);
      sendJson(res, 200, result, origin);
      return;
    }

    // 8. FAMILY GUARDIAN HUB APIs
    if (req.method === "POST" && url.pathname === "/api/bot/family/create-pair") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const platform = (["TELEGRAM", "ZALO", "SLACK", "DISCORD"].includes(String(body.platform ?? "").toUpperCase())
        ? String(body.platform).toUpperCase()
        : "ZALO") as BotPlatform;

      const pair = familyHub.createPairingCode({
        guardianChatId: String(body.guardianChatId ?? "demo-guardian-phone"),
        guardianName: typeof body.guardianName === "string" ? body.guardianName : "Con (Người Giám Hộ)",
        platform,
        familyName: typeof body.familyName === "string" ? body.familyName : "Vòng Tay Gia Đình An Toàn",
        ttlMs: typeof body.ttlMs === "number" ? body.ttlMs : undefined,
      });
      sendJson(res, 200, { success: true, data: pair }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/bot/family/join") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const platform = (["TELEGRAM", "ZALO", "SLACK", "DISCORD"].includes(String(body.platform ?? "").toUpperCase())
        ? String(body.platform).toUpperCase()
        : "ZALO") as BotPlatform;

      const joined = familyHub.joinWithCode({
        code: String(body.code ?? ""),
        elderChatId: String(body.elderChatId ?? "demo-elder-phone"),
        elderName: typeof body.elderName === "string" ? body.elderName : "Ba/Mẹ",
        platform,
      });
      sendJson(res, joined.ok ? 200 : 400, { success: joined.ok, data: joined }, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/bot/family/alerts") {
      const groupId = url.searchParams.get("groupId") ?? undefined;
      sendJson(
        res,
        200,
        {
          success: true,
          alerts: familyHub.getAlerts(groupId),
          groups: familyHub.getGroupsSummary(),
        },
        origin,
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/bot/family/panic-lock") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const account = String(body.account ?? "990000000101");
      const reason = String(body.reason ?? "Con kích hoạt Panic Lock 24h từ Vòng Tay Gia Đình");
      const groupId = typeof body.groupId === "string" ? body.groupId : undefined;

      const lockRes = await triggerPanicLockForBot({ account, reason });
      familyHub.recordPanicLock(groupId, lockRes.lockedUntil, lockRes.freezeCode);
      sendJson(res, 200, { success: true, data: lockRes }, origin);
      return;
    }

    // 9. Interactive HMAC / SHA-256 Signature Verifier Helper for Tab 3 Console
    if (req.method === "POST" && url.pathname === "/api/bot/verify-hmac-demo") {
      const rawBody = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(rawBody);
      const protocol = String(body.protocol ?? "SLACK").toUpperCase();
      const secret = String(body.secret ?? "demo-secret-2026");
      const payload = String(body.payload ?? '{"text":"test"}');
      const timestamp = String(body.timestamp ?? Math.floor(Date.now() / 1000));
      const candidateSig = typeof body.candidateSignature === "string" ? body.candidateSignature.trim() : "";

      let expectedSignature = "";
      let valid = false;

      if (protocol === "ZALO") {
        const appId = String(body.appId ?? "zalo-oa-2026");
        expectedSignature = `mac=${sha256HexSync(`${appId}${payload}${timestamp}${secret}`)}`;
        valid = candidateSig
          ? verifyZaloOaV3Signature({
              signatureHeader: candidateSig,
              rawBody: payload,
              parsedBody: { app_id: appId, timestamp },
              oaSecret: secret,
            })
          : true;
      } else if (protocol === "TELEGRAM") {
        expectedSignature = secret;
        valid = candidateSig ? verifyTelegramSecretHeader(candidateSig, secret) : true;
      } else {
        expectedSignature = `v0=${createHmac("sha256", secret).update(`v0:${timestamp}:${payload}`, "utf8").digest("hex")}`;
        valid = candidateSig
          ? verifySlackHmacSignature({
              signatureHeader: candidateSig,
              timestampHeader: timestamp,
              rawBody: payload,
              signingSecret: secret,
            }).ok
          : true;
      }

      sendJson(
        res,
        200,
        {
          success: true,
          protocol,
          timestamp,
          expectedSignature,
          valid,
        },
        origin,
      );
      return;
    }

    // 10. Static Dual-Phone & Enterprise Bot UI
    if (req.method === "GET") {
      const served = await serveStatic(res, url.pathname);
      if (served) return;
      const fallbackHtml = await serveStatic(res, "/");
      if (fallbackHtml) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Route không tồn tại." } }, origin);
  } catch (err) {
    const safe = buildSafeClientError(err);
    logStructuredSecurityEvent(safe.statusCode >= 500 ? "ERROR" : "WARN", "bot-gateway", "request_error", {
      requestId,
      statusCode: safe.statusCode,
      code: safe.code,
      path: url.pathname,
    });
    sendJson(
      res,
      safe.statusCode,
      { success: false, requestId, error: { code: safe.code, message: safe.message } },
      origin,
    );
  }
});

server.listen(PORT, () => {
  console.log(`[M4 - Multi-Channel Bot Gateway & Family Hub] Running on http://localhost:${PORT}`);
});
