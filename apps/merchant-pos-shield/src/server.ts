import { readFile } from "node:fs/promises";
import { createServer, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  buildStateCookieHeader,
  checkRateLimit,
  getRealClientIp,
  isScannerProbePath,
  logStructuredSecurityEvent,
  parseCookieHeader,
  parseJsonObjectBody,
  readLimitedBody,
  signCookieState,
  verifyCookieState,
} from "@hackathon/security-core";
import {
  createPosOrder,
  inspectWidgetLinkOrCod,
  processBankIpn,
  signIpnPayload,
  verifyCustomerReceipt,
  verifyIpnSignatureAndTimestamp,
  type IpnProvider,
} from "./bank-ipn-engine";
import {
  buildPosOpenApiSpec,
  renderPosDocsHtml,
  renderVietShieldWidgetJs,
  renderWidgetDemoShopHtml,
} from "./openapi-and-widget";
import { posLedger, type PosOrderRecord, type PosStreamEvent } from "./pos-ledger";
import { VN_15_BANKS, decodeVietQrPayload, renderVietQrSvg } from "./vietqr-registry";

const PORT = Number(process.env.MERCHANT_POS_PORT || 4008);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_JSON_BYTES = Number(process.env.POS_MAX_JSON_BYTES || 1 * 1024 * 1024);
const MAX_MEDIA_BYTES = Number(process.env.POS_MAX_MEDIA_BYTES || 5 * 1024 * 1024);
const GENERAL_RATE_LIMIT = Number(process.env.POS_RATE_LIMIT || 3500);
const SENSITIVE_RATE_LIMIT = Number(process.env.POS_SENSITIVE_RATE_LIMIT || 40);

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
  extraCookies?: string[],
): void {
  const headers: Record<string, string | string[]> = {
    "content-type": "application/json; charset=utf-8",
    ...buildCorsAndSecurityHeaders(origin),
  };
  if (extraCookies && extraCookies.length > 0) {
    headers["set-cookie"] = extraCookies.length === 1 ? extraCookies[0] : extraCookies;
  }
  res.writeHead(statusCode, headers);
  res.end(JSON.stringify(payload));
}

function hydratePosOrdersFromCookies(cookieHeader: string | string[] | undefined): void {
  const cookies = parseCookieHeader(cookieHeader);
  const saved = verifyCookieState<PosOrderRecord[]>("pos-orders", cookies.pos_orders_state);
  if (Array.isArray(saved)) posLedger.importOrders(saved);
}

function buildPosOrdersCookie(): string[] {
  const compact = posLedger.listOrders(6).map((o) => ({
    ...o,
    vietQrPayload: "",
    itemsSummary: o.itemsSummary.slice(0, 60),
  }));
  return [buildStateCookieHeader("pos_orders_state", signCookieState("pos-orders", compact, 24 * 60 * 60_000), 86400)];
}

function readHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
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

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);
  const origin = req.headers.origin ?? null;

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
    // 1. Health, Metrics, OpenAPI 3.1, Docs
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "merchant-pos-shield",
          owner: "M4-Thien",
          port: PORT,
          banksSupported: VN_15_BANKS.length,
          modules: ["VIETQR_EMVCO_15_BANKS", "PURE_TS_SVG_QR", "STANDEE_SCRYPT_GUARD", "BANK_IPN_ENGINE", "SHADOW_DOM_WIDGET"],
          timestamp: new Date().toISOString(),
        },
        origin,
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/metrics") {
      res.writeHead(200, {
        "content-type": "text/plain; version=0.0.4; charset=utf-8",
        ...OWASP_SECURITY_HEADERS,
      });
      res.end(posLedger.renderPrometheusMetrics());
      return;
    }

    if (req.method === "GET" && url.pathname === "/openapi.json") {
      sendJson(res, 200, buildPosOpenApiSpec(PORT), origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/docs") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        ...OWASP_SECURITY_HEADERS,
      });
      res.end(renderPosDocsHtml(PORT));
      return;
    }

    // 2. Embeddable Shadow DOM Widget & Live Demo Page
    if (req.method === "GET" && url.pathname === "/widget/vietshield-widget.js") {
      const fwdProto = (readHeader(req.headers, "x-forwarded-proto") || "").split(",")[0]?.trim().toLowerCase();
      const proto = fwdProto === "https" ? "https" : "http";
      const hostBase = `${proto}://${req.headers.host || `localhost:${PORT}`}`;
      res.writeHead(200, {
        "content-type": "application/javascript; charset=utf-8",
        "access-control-allow-origin": "*",
        ...OWASP_SECURITY_HEADERS,
      });
      res.end(renderVietShieldWidgetJs(hostBase));
      return;
    }

    if (req.method === "GET" && url.pathname === "/widget/demo") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        ...OWASP_SECURITY_HEADERS,
      });
      res.end(renderWidgetDemoShopHtml(PORT));
      return;
    }

    // 3. Rate Limiting for API routes
    if (url.pathname.startsWith("/api/v1/pos/")) {
      const isSensitive = url.pathname === "/api/v1/pos/standee/register";
      const rl = checkRateLimit(clientIp, {
        bucket: isSensitive ? "pos-standee-register" : "pos-api-general",
        limit: isSensitive ? SENSITIVE_RATE_LIMIT : GENERAL_RATE_LIMIT,
        windowMs: 60_000,
      });
      if (!rl.allowed) {
        sendJson(
          res,
          429,
          { success: false, error: { code: "RATE_LIMITED", message: `Vượt giới hạn yêu cầu. Thử lại sau ${rl.retryAfterSec}s.` } },
          origin,
        );
        return;
      }
    }

    // 4. Real-Time SSE Soundbox Event Stream
    if (req.method === "GET" && url.pathname === "/api/v1/pos/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        ...buildCorsAndSecurityHeaders(origin),
      });
      res.write(`event: hello\ndata: ${JSON.stringify({ connected: true, service: "merchant-pos-shield", port: PORT })}\n\n`);
      const onPosEvent = (ev: PosStreamEvent) => {
        if (!res.writableEnded) {
          res.write(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
        }
      };
      posLedger.emitter.on("pos_event", onPosEvent);
      const hb = setInterval(() => {
        if (!res.writableEnded) res.write(`: heartbeat ${Date.now()}\n\n`);
      }, 15_000);
      req.on("close", () => {
        clearInterval(hb);
        posLedger.emitter.off("pos_event", onPosEvent);
      });
      return;
    }

    // 5. Banks, Standee Info, Register & Verify
    if (req.method === "GET" && url.pathname === "/api/v1/pos/banks") {
      sendJson(res, 200, { success: true, banks: VN_15_BANKS }, origin);
      return;
    }

    if (req.method === "GET" && (url.pathname === "/api/v1/pos/standee" || url.pathname === "/api/v1/pos/widget/merchant-info")) {
      const merchantId = url.searchParams.get("merchantId") ?? "vietshield-coffee-hcm";
      const standee = posLedger.getPublicStandee(merchantId);
      const rendered = renderVietQrSvg(standee.qrPayload, `Standee ${standee.merchantName}`);
      sendJson(res, 200, { success: true, data: { ...standee, qrSvg: rendered.svg } }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/pos/standee/register") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = posLedger.registerOrUpdateStandee({
        merchantId: String(body.merchantId ?? "vietshield-coffee-hcm"),
        merchantName: String(body.merchantName ?? "Tiệm Cà Phê VietShield (Mô phỏng)"),
        bankBin: String(body.bankBin ?? "970436"),
        accountNumber: String(body.accountNumber ?? "990000000101"),
        accountName: String(body.accountName ?? "CHU QUAN CHINH CHU"),
        ownerPin: String(body.ownerPin ?? ""),
      });
      sendJson(res, result.statusCode, { success: result.ok, ...result }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/pos/standee/verify") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const merchantId = String(body.merchantId ?? "vietshield-coffee-hcm");
      const qrPayload = String(body.qrPayload ?? "");
      const result = posLedger.verifyStandeeQr(merchantId, qrPayload);
      sendJson(res, 200, { success: true, data: result }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/pos/vietqr/decode") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const decoded = decodeVietQrPayload(String(body.qrPayload ?? ""));
      sendJson(res, 200, { success: true, data: decoded }, origin);
      return;
    }

    // 6. Orders Create & List
    if (
      url.pathname === "/api/v1/pos/orders" ||
      url.pathname === "/api/v1/pos/demo/simulate-ipn" ||
      url.pathname === "/api/v1/pos/verify-receipt" ||
      url.pathname === "/api/v1/pos/shift-report"
    ) {
      hydratePosOrdersFromCookies(req.headers.cookie);
    }

    if (req.method === "GET" && url.pathname === "/api/v1/pos/orders") {
      sendJson(res, 200, { success: true, orders: posLedger.listOrders(40) }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/pos/orders") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const created = createPosOrder({
        merchantId: typeof body.merchantId === "string" ? body.merchantId : undefined,
        itemsSummary: String(body.itemsSummary ?? "Đơn hàng tại quầy"),
        amountVnd: Number(body.amountVnd ?? 0),
        ttlMinutes: typeof body.ttlMinutes === "number" ? body.ttlMinutes : 15,
      });
      sendJson(res, 201, { success: true, ...created }, origin, buildPosOrdersCookie());
      return;
    }

    // 7. Signed Bank IPN Webhooks: SePay / Casso / Generic
    if (
      req.method === "POST" &&
      (url.pathname === "/api/v1/pos/ipn/sepay" ||
        url.pathname === "/api/v1/pos/ipn/casso" ||
        url.pathname === "/api/v1/pos/ipn/generic")
    ) {
      const provider: IpnProvider = url.pathname.endsWith("/sepay")
        ? "SEPAY"
        : url.pathname.endsWith("/casso")
          ? "CASSO"
          : "GENERIC";
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const sigCheck = verifyIpnSignatureAndTimestamp({
        provider,
        signatureHeader: readHeader(req.headers, "x-vietshield-signature"),
        timestampHeader: readHeader(req.headers, "x-vietshield-timestamp"),
        rawBody: raw,
      });
      if (!sigCheck.ok) {
        sendJson(
          res,
          401,
          { success: false, error: { code: sigCheck.code ?? "UNAUTHORIZED_IPN", message: sigCheck.message } },
          origin,
        );
        return;
      }

      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const ipnRes = processBankIpn({
        provider,
        transactionId: String(body.transactionId ?? body.id ?? body.referenceCode ?? ""),
        amountVnd: Number(body.amountVnd ?? body.transferAmount ?? body.amount ?? 0),
        description: String(body.description ?? body.content ?? ""),
        orderCode: typeof body.orderCode === "string" ? body.orderCode : undefined,
        senderAccountHint: typeof body.senderAccountHint === "string" ? body.senderAccountHint : undefined,
        isMuleSuspect: Boolean(body.isMuleSuspect),
      });
      sendJson(res, ipnRes.statusCode, { success: ipnRes.ok, ...ipnRes }, origin);
      return;
    }

    // 7b. UI Counter Simulator Helper (signs real HMAC-SHA256 internally so counter demo tests real IPN pipeline)
    if (req.method === "POST" && url.pathname === "/api/v1/pos/demo/simulate-ipn") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const providerRaw = String(body.provider ?? "SEPAY").toUpperCase();
      const provider: IpnProvider = providerRaw === "CASSO" ? "CASSO" : providerRaw === "GENERIC" ? "GENERIC" : "SEPAY";
      const ts = String(Math.floor(Date.now() / 1000));
      const payloadObj = {
        transactionId: String(body.transactionId ?? `BNK-${Date.now().toString(36).toUpperCase()}`),
        amountVnd: Number(body.amountVnd ?? 0),
        description: String(body.description ?? body.orderCode ?? ""),
        orderCode: typeof body.orderCode === "string" ? body.orderCode : undefined,
        isMuleSuspect: Boolean(body.isMuleSuspect),
      };
      const rawSigned = JSON.stringify(payloadObj);
      const signature = signIpnPayload(provider, ts, rawSigned);
      const verified = verifyIpnSignatureAndTimestamp({
        provider,
        signatureHeader: signature,
        timestampHeader: ts,
        rawBody: rawSigned,
      });
      if (!verified.ok) {
        sendJson(res, 401, { success: false, error: { code: verified.code, message: verified.message } }, origin);
        return;
      }
      const ipnRes = processBankIpn({ provider, ...payloadObj });
      sendJson(
        res,
        ipnRes.statusCode,
        { success: ipnRes.ok, hmacVerified: true, signaturePreview: signature.slice(0, 16), ...ipnRes },
        origin,
        buildPosOrdersCookie(),
      );
      return;
    }

    // 8. Verify Customer Receipt (5 Scam Attacks)
    if (req.method === "POST" && url.pathname === "/api/v1/pos/verify-receipt") {
      const raw = await readLimitedBody(req, MAX_MEDIA_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = await verifyCustomerReceipt({
        orderCode: String(body.orderCode ?? ""),
        fileName: typeof body.fileName === "string" ? body.fileName : undefined,
        mimeType: typeof body.mimeType === "string" ? body.mimeType : undefined,
        imageBase64: typeof body.imageBase64 === "string" ? body.imageBase64 : undefined,
        claimedAmountVnd: typeof body.claimedAmountVnd === "number" ? body.claimedAmountVnd : undefined,
        bankTxRef: typeof body.bankTxRef === "string" ? body.bankTxRef : undefined,
        customerAsksCashRefund: Boolean(body.customerAsksCashRefund),
        noteText: typeof body.noteText === "string" ? body.noteText : undefined,
      });
      sendJson(res, 200, result, origin, buildPosOrdersCookie());
      return;
    }

    // 9. Ledger Hash-Chain & Shift Report
    if (req.method === "GET" && url.pathname === "/api/v1/pos/ledger/verify") {
      const check = posLedger.verifyHashChain();
      sendJson(res, 200, { success: true, ...check, recentEntries: posLedger.getLedgerEntries(25) }, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/pos/shift-report") {
      const fmt = url.searchParams.get("format") === "csv" ? "csv" : "json";
      const report = posLedger.buildShiftReport(fmt);
      res.writeHead(200, {
        "content-type": report.contentType,
        ...(fmt === "csv" ? { "content-disposition": 'attachment; filename="vietshield-shift-report.csv"' } : {}),
        "x-report-sha256": report.reportHash,
        ...buildCorsAndSecurityHeaders(origin),
      });
      res.end(report.body);
      return;
    }

    // 10. Widget Link / COD Check Endpoint
    if (req.method === "POST" && url.pathname === "/api/v1/pos/widget/check-link-cod") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = inspectWidgetLinkOrCod({
        text: String(body.text ?? ""),
        merchantId: typeof body.merchantId === "string" ? body.merchantId : undefined,
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // 11. Static POS UI
    if (req.method === "GET") {
      const served = await serveStatic(res, url.pathname);
      if (served) return;
      const fallback = await serveStatic(res, "/");
      if (fallback) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Endpoint POS không tồn tại." } }, origin);
  } catch (err) {
    const safe = buildSafeClientError(err);
    logStructuredSecurityEvent(safe.statusCode >= 500 ? "ERROR" : "WARN", "merchant-pos-shield", "request_error", {
      code: safe.code,
      statusCode: safe.statusCode,
      path: url.pathname,
    });
    sendJson(res, safe.statusCode, { success: false, error: { code: safe.code, message: safe.message } }, origin);
  }
});

export { server };

if (process.env.DISABLE_AUTO_LISTEN !== "1") {
  server.listen(PORT, () => {
    console.log(`[M4 - VietShield Merchant POS Shield] Running on http://localhost:${PORT}`);
  });
}
