import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpSecurityError,
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  isScannerProbePath,
  parseJsonObjectBody,
  readLimitedBody,
} from "@hackathon/security-core";
import {
  ALL_VN_STATUTES,
  REPEALED_DOCUMENTS_CATALOG,
  type StatuteDomain,
  type StatuteStatus,
  VN_LAW_KB_UPDATED_AT,
  queryVnStatutes,
} from "./vn-statute-kb.js";
import {
  type AuditTextRequest,
  type DataTransferCheckRequest,
  auditComplianceText,
  checkCrossBorderDataTransfer,
  verifyLegalCitations,
} from "./compliance-auditor.js";
import {
  type GenerateDenunciationRequest,
  type GenerateNd13PackRequest,
  type SignedDossierRecord,
  LegalDossierStore,
} from "./denunciation-builder.js";

/**
 * MÁY 3 (QUÂN) — VN LEGAL COMPLIANCE ENGINE (:4010)
 * HTTP Server chuẩn Production: 20 lớp bảo mật OWASP, Rate Limit 429, JSON null->400, 1MB->413,
 * OpenAPI 3.1 /docs, Prometheus /metrics, Ed25519 Signed Legal Dossiers & Warm-Calm LegalTech UI.
 */

const SERVICE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PUBLIC_DIR = resolve(SERVICE_ROOT, "public");
const AUDIT_MD_PATH = resolve(SERVICE_ROOT, "VN_LAW_MONOREPO_AUDIT.md");

export interface VnLegalServerOptions {
  port?: number;
  dossierStore?: LegalDossierStore;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  disableRateLimit?: boolean;
  adminKey?: string;
}

function getClientIp(req: IncomingMessage): string {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    return xff.split(",")[0].trim();
  }
  return req.socket.remoteAddress ?? "127.0.0.1";
}

function sendRaw(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  contentType: string,
  body: string | Buffer,
  extraHeaders?: Record<string, string>,
): void {
  const cors = buildCorsAndSecurityHeaders(req.headers.origin);
  res.writeHead(statusCode, {
    ...OWASP_SECURITY_HEADERS,
    ...cors,
    "Content-Type": contentType,
    ...(extraHeaders ?? {}),
  });
  res.end(body);
}

function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  sendRaw(req, res, statusCode, "application/json; charset=utf-8", JSON.stringify(payload), extraHeaders);
}

function readAsset(name: string): string | null {
  try {
    return readFileSync(resolve(PUBLIC_DIR, name), "utf8");
  } catch {
    return null;
  }
}

function buildOpenApiSpec(port: number): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "VN Legal Compliance, Anti-Hallucination & A05 Denunciation Engine (:4010)",
      version: "1.0.0",
      description:
        "Dịch vụ LegalTech kiểm định tuân thủ pháp luật Việt Nam (chuẩn mhfed/vn-law-check 21/11/2026: Luật 91/2025, NĐ 356/2025, NĐ 330/2026, Luật ANM 116/2025, Luật AI 134/2025, QĐ 2345, TT 17/50/2024, BLHS/BLTTHS), chống AI dẫn luật ảo và khởi tạo hồ sơ tố giác ký số Ed25519.",
    },
    servers: [{ url: `http://localhost:${port}`, description: "VN Legal Compliance Engine (:4010)" }],
    paths: {
      "/health": { get: { summary: "Service health & statute KB summary", responses: { "200": { description: "OK" } } } },
      "/metrics": { get: { summary: "Prometheus Text Exposition metrics", responses: { "200": { description: "Prometheus metrics" } } } },
      "/api/v1/legal/statutes": { get: { summary: "Query 88+ structured Vietnam legal articles", responses: { "200": { description: "Statute list" } } } },
      "/api/v1/legal/repealed": { get: { summary: "List repealed Vietnam statutes & their active replacements", responses: { "200": { description: "Repealed catalog" } } } },
      "/api/v1/legal/monorepo-audit": { get: { summary: "Read VN_LAW_MONOREPO_AUDIT.md cross-audit report", responses: { "200": { description: "Audit markdown" } } } },
      "/api/v1/legal/verify-citations": { post: { summary: "Detect repealed statutes, misquoted thresholds & hallucinated VN citations", responses: { "200": { description: "Citation audit" } } } },
      "/api/v1/legal/audit-text": { post: { summary: "Audit ToS, Privacy Policy, SMS or AI workflow for VN legal compliance (0-100)", responses: { "200": { description: "Compliance audit" } } } },
      "/api/v1/legal/check-data-transfer": { post: { summary: "Evaluate cross-border LLM data transfer (Law 91/2025 Art 20 & ND 333/2026)", responses: { "200": { description: "Transfer matrix" } } } },
      "/api/v1/legal/generate-denunciation": { post: { summary: "Generate Ed25519-signed Criminal Denunciation (BLTTHS 144-146) + Bank Freeze Form", responses: { "201": { description: "Signed dossier" } } } },
      "/api/v1/legal/generate-nd13-pack": { post: { summary: "Generate zero-PII 72h Breach Notice (Form 08 / legacy Form 03) + DPIA Pack", responses: { "201": { description: "Signed pack" } } } },
      "/api/v1/legal/dossiers/{id}/verify": { get: { summary: "Verify SHA-256 + Ed25519 cryptographic integrity of a legal dossier", responses: { "200": { description: "Verification result" } } } },
      "/api/v1/legal/dossiers/{id}/print": { get: { summary: "Render printable official Vietnamese administrative HTML (NĐ 30/2020)", responses: { "200": { description: "Printable HTML" } } } },
    },
  };
}

function renderDocsHtml(): string {
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenAPI Explorer — VN Legal Compliance Engine (:4010)</title>
  <style>
    :root { --bg:#F6F7F9; --surface:#FFFFFF; --border:#E5E7EB; --ink:#111827; --muted:#4B5563; --accent:#1E4F8F; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }
    .wrap { max-width:960px; margin:0 auto; padding:28px 20px 56px; }
    .hdr { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }
    h1 { margin:0; font-size:21px; font-weight:600; }
    .sub { color:var(--muted); font-size:13.5px; margin-top:4px; }
    .btn { display:inline-block; padding:8px 13px; border-radius:8px; border:1px solid var(--border); background:var(--surface); color:var(--accent); text-decoration:none; font-size:13px; font-weight:500; cursor:pointer; }
    .card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:15px 18px; margin-bottom:12px; }
    .row { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
    .m { font-family:ui-monospace,Consolas,monospace; font-size:12px; font-weight:600; padding:3px 8px; border-radius:6px; background:#EEF3FA; color:var(--accent); }
    .p { font-family:ui-monospace,Consolas,monospace; font-size:13px; font-weight:600; }
    .d { color:var(--muted); font-size:13px; margin-top:6px; }
    pre { background:#F9FAFB; border:1px solid var(--border); border-radius:8px; padding:12px; font-size:12px; overflow:auto; max-height:260px; margin-top:10px; display:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div>
        <h1>VN Legal Compliance &amp; Denunciation Engine — API Explorer (:4010)</h1>
        <div class="sub">Chuẩn đối chiếu Công báo mhfed/vn-law-check (21/11/2026) · Chữ ký số Ed25519 · OpenAPI 3.1.0</div>
      </div>
      <div class="row">
        <a class="btn" href="/">← Mở Giao diện LegalTech</a>
        <a class="btn" href="/openapi.json" target="_blank">openapi.json</a>
        <a class="btn" href="/metrics" target="_blank">/metrics</a>
      </div>
    </div>
    <div id="list"></div>
  </div>
  <script>
    const eps = [
      ["GET", "/health", "Trạng thái dịch vụ và số lượng điều khoản pháp luật Việt Nam"],
      ["GET", "/api/v1/legal/statutes", "Tra cứu kho 88+ điều khoản pháp luật Việt Nam có cấu trúc"],
      ["GET", "/api/v1/legal/repealed", "Danh mục văn bản đã hết hiệu lực & văn bản thay thế 2026"],
      ["GET", "/api/v1/legal/monorepo-audit", "Đọc báo cáo Kiểm toán Pháp lý toàn Monorepo M1–M5"],
      ["GET", "/metrics", "Chỉ số giám sát Prometheus Text Exposition"]
    ];
    const root = document.getElementById("list");
    eps.forEach(([m, p, d], i) => {
      const el = document.createElement("div");
      el.className = "card";
      el.innerHTML = '<div class="row"><span class="m">' + m + '</span><span class="p">' + p + '</span><button class="btn" style="margin-left:auto" data-u="' + p + '" data-i="' + i + '">Thử ngay</button></div><div class="d">' + d + '</div><pre id="o-' + i + '"></pre>';
      root.appendChild(el);
    });
    root.addEventListener("click", async (e) => {
      const b = e.target.closest("button[data-u]");
      if (!b) return;
      const o = document.getElementById("o-" + b.dataset.i);
      o.style.display = "block";
      const r = await fetch(b.dataset.u);
      o.textContent = "HTTP " + r.status + "\\n\\n" + (await r.text()).slice(0, 3500);
    });
  </script>
</body>
</html>`;
}

export function createVnLegalServer(options: VnLegalServerOptions = {}): {
  server: Server;
  dossierStore: LegalDossierStore;
} {
  const port = options.port ?? (Number(process.env.VN_LEGAL_PORT ?? process.env.PORT ?? 4010) || 4010);
  const dossierStore = options.dossierStore ?? new LegalDossierStore();
  const rateLimitMax = options.rateLimitMax ?? 240;
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 60_000;
  const adminKey = options.adminKey ?? (process.env.VN_LEGAL_ADMIN_KEY || "vn-legal-admin-2026");
  const rateScope = `vn-legal-${port}-${Math.random().toString(36).slice(2, 8)}`;

  const metrics = {
    requestsTotal: 0,
    citationsAuditedTotal: 0,
    hallucinationsOrRepealedCaughtTotal: 0,
    dossiersSignedTotal: 0,
    latencyBuckets: { "5": 0, "15": 0, "50": 0, "150": 0, "500": 0, "+Inf": 0 } as Record<string, number>,
    latencySumMs: 0,
    latencyCount: 0,
  };

  const recordLatency = (ms: number) => {
    metrics.requestsTotal += 1;
    metrics.latencyCount += 1;
    metrics.latencySumMs += ms;
    for (const t of [5, 15, 50, 150, 500]) {
      if (ms <= t) metrics.latencyBuckets[String(t)] += 1;
    }
    metrics.latencyBuckets["+Inf"] += 1;
  };

  const server = createServer(async (req, res) => {
    const startedAt = performance.now();
    const method = (req.method ?? "GET").toUpperCase();
    const url = new URL(req.url ?? "/", `http://localhost:${port}`);
    const pathname = url.pathname;

    res.on("finish", () => recordLatency(Math.max(0.01, performance.now() - startedAt)));

    try {
      // 1. Scanner probe guard
      if (isScannerProbePath(pathname)) {
        sendJson(req, res, 403, { error: "FORBIDDEN_PROBE_PATH", message: "Đường dẫn không hợp lệ." });
        return;
      }

      // 2. CORS preflight
      if (method === "OPTIONS") {
        const cors = buildCorsAndSecurityHeaders(req.headers.origin);
        res.writeHead(204, {
          ...OWASP_SECURITY_HEADERS,
          ...cors,
          "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, X-Legal-Admin-Key",
        });
        res.end();
        return;
      }

      // 3. Rate limit (skip /health)
      if (!options.disableRateLimit && pathname !== "/health") {
        const rl = checkRateLimit(getClientIp(req), {
          bucket: rateScope,
          limit: rateLimitMax,
          windowMs: rateLimitWindowMs,
        });
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: "RATE_LIMITED", message: "Quá giới hạn tần suất truy vấn cổng Pháp lý.", retryAfterSec: rl.retryAfterSec },
            { "Retry-After": String(Math.max(1, rl.retryAfterSec)) },
          );
          return;
        }
      }

      // 4. Static LegalTech UI
      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const html = readAsset("index.html");
        if (!html) {
          sendJson(req, res, 500, { error: "UI_MISSING" });
          return;
        }
        sendRaw(req, res, 200, "text/html; charset=utf-8", html);
        return;
      }
      if (method === "GET" && pathname === "/styles.css") {
        const css = readAsset("styles.css");
        if (!css) {
          sendJson(req, res, 404, { error: "NOT_FOUND" });
          return;
        }
        sendRaw(req, res, 200, "text/css; charset=utf-8", css);
        return;
      }
      if (method === "GET" && pathname === "/app.js") {
        const js = readAsset("app.js");
        if (!js) {
          sendJson(req, res, 404, { error: "NOT_FOUND" });
          return;
        }
        sendRaw(req, res, 200, "application/javascript; charset=utf-8", js);
        return;
      }

      // 5. Ops: /health, /metrics, /openapi.json, /docs
      if (method === "GET" && pathname === "/health") {
        sendJson(req, res, 200, {
          status: "ok",
          service: "vn-legal-compliance-engine",
          port,
          kbUpdatedAt: VN_LAW_KB_UPDATED_AT,
          statutesCount: ALL_VN_STATUTES.length,
          repealedCount: REPEALED_DOCUMENTS_CATALOG.length,
          dossiersSigned: dossierStore.listDossiers().length,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (method === "GET" && pathname === "/metrics") {
        const mem = process.memoryUsage();
        const lines = [
          "# HELP vn_legal_requests_total Total HTTP requests handled by VN Legal Compliance Engine (:4010).",
          "# TYPE vn_legal_requests_total counter",
          `vn_legal_requests_total ${metrics.requestsTotal}`,
          "# HELP vn_legal_statutes_loaded Number of structured Vietnam legal articles loaded.",
          "# TYPE vn_legal_statutes_loaded gauge",
          `vn_legal_statutes_loaded ${ALL_VN_STATUTES.length}`,
          "# HELP vn_legal_dossiers_signed_total Ed25519-signed legal dossiers generated.",
          "# TYPE vn_legal_dossiers_signed_total counter",
          `vn_legal_dossiers_signed_total ${metrics.dossiersSignedTotal}`,
          "# HELP vn_legal_hallucinations_caught_total Repealed/misquoted/hallucinated legal citations caught.",
          "# TYPE vn_legal_hallucinations_caught_total counter",
          `vn_legal_hallucinations_caught_total ${metrics.hallucinationsOrRepealedCaughtTotal}`,
          "# HELP vn_legal_request_duration_ms Request latency histogram in ms.",
          "# TYPE vn_legal_request_duration_ms histogram",
          ...Object.entries(metrics.latencyBuckets).map(([le, c]) => `vn_legal_request_duration_ms_bucket{le="${le}"} ${c}`),
          `vn_legal_request_duration_ms_sum ${metrics.latencySumMs.toFixed(2)}`,
          `vn_legal_request_duration_ms_count ${metrics.latencyCount}`,
          "# HELP process_resident_memory_bytes Resident set size in bytes.",
          "# TYPE process_resident_memory_bytes gauge",
          `process_resident_memory_bytes ${mem.rss}`,
        ];
        sendRaw(req, res, 200, "text/plain; version=0.0.4; charset=utf-8", `${lines.join("\n")}\n`);
        return;
      }

      if (method === "GET" && pathname === "/openapi.json") {
        sendJson(req, res, 200, buildOpenApiSpec(port));
        return;
      }
      if (method === "GET" && pathname === "/docs") {
        sendRaw(req, res, 200, "text/html; charset=utf-8", renderDocsHtml());
        return;
      }

      // Admin WAL inspection route (protected -> HTTP 401 on missing/wrong key)
      if (method === "GET" && pathname === "/api/v1/legal/admin/wal-status") {
        const provided = String(req.headers["x-legal-admin-key"] ?? "");
        if (!provided || provided !== adminKey) {
          sendJson(req, res, 401, { error: "UNAUTHORIZED", message: "Thiếu hoặc sai khóa quản trị X-Legal-Admin-Key." });
          return;
        }
        sendJson(req, res, 200, {
          ok: true,
          dossiersCount: dossierStore.listDossiers().length,
          replayedWalCount: dossierStore.replayedWalCount,
          corruptWalSkipped: dossierStore.corruptWalSkipped,
        });
        return;
      }

      // 6. Legal Knowledge Base & Cross-Audit endpoints
      if (method === "GET" && pathname === "/api/v1/legal/statutes") {
        const domain = (url.searchParams.get("domain") || undefined) as StatuteDomain | undefined;
        const status = (url.searchParams.get("status") || undefined) as StatuteStatus | undefined;
        const search = url.searchParams.get("search") || undefined;
        const items = queryVnStatutes({ domain, status, search });
        sendJson(req, res, 200, {
          kbUpdatedAt: VN_LAW_KB_UPDATED_AT,
          total: items.length,
          items,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/legal/repealed") {
        sendJson(req, res, 200, {
          kbUpdatedAt: VN_LAW_KB_UPDATED_AT,
          total: REPEALED_DOCUMENTS_CATALOG.length,
          items: REPEALED_DOCUMENTS_CATALOG.map(({ aliases: _aliases, ...rest }) => rest),
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/legal/monorepo-audit") {
        let markdown = "";
        try {
          markdown = readFileSync(AUDIT_MD_PATH, "utf8");
        } catch {
          markdown = "Chưa tìm thấy tệp VN_LAW_MONOREPO_AUDIT.md.";
        }
        sendJson(req, res, 200, {
          source: "mhfed/vn-law-check (21/11/2026)",
          markdown,
        });
        return;
      }

      // 7. Citation Verifier, Compliance Auditor & Cross-Border Transfer Matrix
      if (method === "POST" && pathname === "/api/v1/legal/verify-citations") {
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<{ text?: string }>(raw);
        if (typeof body.text !== "string" || !body.text.trim()) {
          sendJson(req, res, 400, { error: "MISSING_TEXT", message: "Thiếu trường 'text' chứa văn bản cần kiểm định trích dẫn." });
          return;
        }
        const result = verifyLegalCitations(body.text);
        metrics.citationsAuditedTotal += 1;
        metrics.hallucinationsOrRepealedCaughtTotal +=
          result.repealedCount + result.misquotedCount + result.hallucinatedCount;
        sendJson(req, res, 200, { ok: true, data: result });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/legal/audit-text") {
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<AuditTextRequest>(raw);
        if (typeof body.text !== "string" || !body.text.trim()) {
          sendJson(req, res, 400, { error: "MISSING_TEXT", message: "Thiếu trường 'text' chứa nội dung cần kiểm toán tuân thủ." });
          return;
        }
        const result = auditComplianceText(body);
        metrics.citationsAuditedTotal += 1;
        metrics.hallucinationsOrRepealedCaughtTotal +=
          result.citationAudit.repealedCount +
          result.citationAudit.misquotedCount +
          result.citationAudit.hallucinatedCount;
        sendJson(req, res, 200, { ok: true, data: result });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/legal/check-data-transfer") {
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<DataTransferCheckRequest>(raw);
        const result = checkCrossBorderDataTransfer(body);
        sendJson(req, res, 200, { ok: true, data: result });
        return;
      }

      // 8. Ed25519-Signed Dossier Generators, Verifier & Printable Official HTML
      if (method === "POST" && pathname === "/api/v1/legal/generate-denunciation") {
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<GenerateDenunciationRequest>(raw);
        if (typeof body.narrative !== "string" || !body.narrative.trim()) {
          sendJson(req, res, 400, { error: "MISSING_NARRATIVE", message: "Thiếu trường 'narrative' mô tả diễn biến sự việc lừa đảo." });
          return;
        }
        const rawLoss = (body as unknown as Record<string, unknown>).lossAmountVnd;
        if (rawLoss !== undefined && rawLoss !== null && rawLoss !== "") {
          const parsedLoss = Number(rawLoss);
          if (!Number.isFinite(parsedLoss) || parsedLoss < 0 || parsedLoss > 10_000_000_000_000) {
            sendJson(req, res, 400, {
              error: "INVALID_LOSS_AMOUNT",
              message: "Số tiền thiệt hại (lossAmountVnd) phải là số không âm hợp lệ (>= 0 VNĐ).",
            });
            return;
          }
        }
        const record = dossierStore.generateDenunciation(body);
        const phoneWarnings = Array.isArray(record.payload.phoneWarnings)
          ? (record.payload.phoneWarnings as string[])
          : [];
        metrics.dossiersSignedTotal += 1;
        sendJson(req, res, 201, {
          ok: true,
          phoneWarnings,
          dossier: record,
          verifyUrl: `/api/v1/legal/dossiers/${record.dossierId}/verify`,
          printUrl: `/api/v1/legal/dossiers/${record.dossierId}/print`,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/legal/generate-nd13-pack") {
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<GenerateNd13PackRequest>(raw);
        if (typeof body.organizationName !== "string" || !body.organizationName.trim()) {
          sendJson(req, res, 400, { error: "MISSING_ORG_NAME", message: "Thiếu trường 'organizationName'." });
          return;
        }
        const record = dossierStore.generateBreach72hAndDpiaPack(body);
        metrics.dossiersSignedTotal += 1;
        sendJson(req, res, 201, {
          ok: true,
          dossier: record,
          verifyUrl: `/api/v1/legal/dossiers/${record.dossierId}/verify`,
          printUrl: `/api/v1/legal/dossiers/${record.dossierId}/print`,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/legal/dossiers") {
        sendJson(req, res, 200, { dossiers: dossierStore.listDossiers() });
        return;
      }

      const dossierMatch = pathname.match(/^\/api\/v1\/legal\/dossiers\/([^/]+)(\/verify|\/print)?$/);
      if (dossierMatch && method === "POST" && dossierMatch[2] === "/verify") {
        const dossierId = decodeURIComponent(dossierMatch[1]);
        const raw = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody<{ dossier?: SignedDossierRecord }>(raw);
        const stored = dossierStore.getDossier(dossierId);
        const result = stored
          ? dossierStore.verifyDossier(dossierId)
          : body.dossier && body.dossier.dossierId === dossierId && body.dossier.payload
            ? dossierStore.verifyDossierRecord(body.dossier)
            : dossierStore.verifyDossier(dossierId);
        sendJson(req, res, result.exists ? 200 : 404, { ok: result.valid, verification: result });
        return;
      }

      if (dossierMatch && method === "GET") {
        const dossierId = decodeURIComponent(dossierMatch[1]);
        const subAction = dossierMatch[2] ?? "";

        if (subAction === "/verify") {
          const result = dossierStore.verifyDossier(dossierId);
          sendJson(req, res, result.exists ? 200 : 404, { ok: result.valid, verification: result });
          return;
        }
        if (subAction === "/print") {
          const html = dossierStore.renderPrintHtml(dossierId);
          if (!html) {
            sendJson(req, res, 404, { error: "DOSSIER_NOT_FOUND" });
            return;
          }
          sendRaw(req, res, 200, "text/html; charset=utf-8", html);
          return;
        }
        const record = dossierStore.getDossier(dossierId);
        if (!record) {
          sendJson(req, res, 404, { error: "DOSSIER_NOT_FOUND" });
          return;
        }
        sendJson(req, res, 200, { ok: true, dossier: record });
        return;
      }

      sendJson(req, res, 404, { error: "NOT_FOUND", message: `Không tìm thấy đường dẫn ${method} ${pathname}.` });
    } catch (err) {
      if (err instanceof HttpSecurityError) {
        sendJson(req, res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      const safe = buildSafeClientError(err);
      sendJson(req, res, safe.statusCode, { error: safe.code, message: safe.message });
    }
  });

  return { server, dossierStore };
}
