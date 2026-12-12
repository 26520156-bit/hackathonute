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
} from "@hackathon/security-core";
import { certificateNotary, type CertificatePayload } from "./certificate-notary";
import {
  ACADEMY_SCENARIOS,
  TRACK_METADATA,
  findScenarioById,
  getScenariosByTrack,
  type AcademyTrackId,
} from "./curriculum-corpus";
import { drillEngine } from "./drill-campaign-engine";

const PORT = Number(process.env.SECURITY_ACADEMY_PORT || 4009);
const PUBLIC_DIR = join(fileURLToPath(new URL("..", import.meta.url)), "public");
const MAX_JSON_BYTES = Number(process.env.ACADEMY_MAX_JSON_BYTES || 1 * 1024 * 1024);
const GENERAL_RATE_LIMIT = Number(process.env.ACADEMY_RATE_LIMIT || 3500);
const ISSUE_CERT_RATE_LIMIT = Number(process.env.ACADEMY_CERT_RATE_LIMIT || 30);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function buildOpenApiSpec(): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "TrustShield Security Academy API",
      version: "1.0.0",
      description:
        "Nền tảng đào tạo 60 kịch bản phân nhánh 3 lượt chống lừa đảo & AI Security (Nghị định 13 / ISO 27001 A.6.3), Xưởng thực hành AI Coach và Công chứng Chứng chỉ số Ed25519.",
    },
    servers: [{ url: `http://localhost:${PORT}`, description: "Local TrustShield Security Academy" }],
    paths: {
      "/health": { get: { summary: "Sức khỏe dịch vụ Security Academy" } },
      "/metrics": { get: { summary: "Prometheus Text Exposition Metrics" } },
      "/api/v1/academy/tracks": { get: { summary: "4 Lộ trình đào tạo (60 kịch bản chuẩn hóa)" } },
      "/api/v1/academy/scenarios": { get: { summary: "Danh sách kịch bản theo track (citizen/enterprise/developer/merchant)" } },
      "/api/v1/academy/scenarios/{id}": { get: { summary: "Chi tiết cây quyết định 3 lượt của 1 kịch bản" } },
      "/api/v1/academy/attempts": { post: { summary: "Nộp kết quả diễn tập kịch bản và chấm điểm + Dấu Hiệu Đỏ" } },
      "/api/v1/academy/campaigns": {
        get: { summary: "Ma trận Miễn Dịch phòng ban, MTTD & Skill Radar 6 trục" },
        post: { summary: "Tạo chiến dịch diễn tập mới cho phòng ban (CISO/HR)" },
      },
      "/api/v1/academy/compliance-report": { get: { summary: "Xuất báo cáo tuân thủ ISO 27001 A.6.3 / NĐ 13 (JSON/CSV)" } },
      "/api/v1/academy/coach/practice-dlp": { post: { summary: "Xưởng thực hành viết lại prompt sạch 0% PII (M2 :4001)" } },
      "/api/v1/academy/coach/dissect-scam": { post: { summary: "Xưởng mổ xẻ tin nhắn lừa đảo đối chiếu Radar (M3 :4002)" } },
      "/api/v1/academy/certificates/issue": { post: { summary: "Cấp Chứng chỉ số ký mật mã Ed25519 (khi điểm >= 80%)" } },
      "/api/v1/academy/certificates/{certId}/verify": {
        get: { summary: "Kiểm chứng công khai chữ ký Ed25519 + SHA-256" },
        post: { summary: "Kiểm chứng payload/signature (hỗ trợ kiểm thử giả mạo 1 byte)" },
      },
      "/api/v1/academy/certificates/{certId}/card": { get: { summary: "Xuất thẻ chứng chỉ HTML/SVG sẵn sàng in PDF" } },
    },
  };
}

function renderDocsHtml(): string {
  const spec = JSON.stringify(buildOpenApiSpec(), null, 2).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TrustShield Academy — OpenAPI 3.1 Explorer (:4009)</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #fafaf8; color: #111827; line-height: 1.55; }
    .wrap { max-width: 980px; margin: 0 auto; padding: 28px 20px; }
    pre { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px; overflow-x: auto; font-size: 12px; }
    a { color: #1e4f8f; text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1 style="margin:0 0 6px">TrustShield Security Academy — OpenAPI 3.1</h1>
    <p style="color:#4b5563;margin:0 0 18px">Cổng :${PORT} · <a href="/">Mở Học Viện</a> · <a href="/openapi.json">openapi.json</a> · <a href="/metrics">Prometheus /metrics</a></p>
    <pre>${spec}</pre>
  </div>
</body>
</html>`;
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown, origin?: string | null): void {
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
    if (req.method === "GET" && url.pathname === "/health") {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "security-academy",
          owner: "M4-Thien",
          port: PORT,
          totalScenarios: ACADEMY_SCENARIOS.length,
          tracks: Object.keys(TRACK_METADATA),
          ed25519KeyFingerprint: certificateNotary.getPublicKeyInfo().fingerprintSha256,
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
      res.end(drillEngine.renderPrometheusMetrics());
      return;
    }

    if (req.method === "GET" && url.pathname === "/openapi.json") {
      sendJson(res, 200, buildOpenApiSpec(), origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/docs") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...OWASP_SECURITY_HEADERS });
      res.end(renderDocsHtml());
      return;
    }

    if (url.pathname.startsWith("/api/v1/academy/")) {
      const isCertIssue = url.pathname === "/api/v1/academy/certificates/issue";
      const rl = checkRateLimit(clientIp, {
        bucket: isCertIssue ? "academy-cert-issue" : "academy-api-general",
        limit: isCertIssue ? ISSUE_CERT_RATE_LIMIT : GENERAL_RATE_LIMIT,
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

    // 1. Tracks & 60 Scenarios
    if (req.method === "GET" && url.pathname === "/api/v1/academy/tracks") {
      const counts = {
        citizen: getScenariosByTrack("citizen").length,
        enterprise: getScenariosByTrack("enterprise").length,
        developer: getScenariosByTrack("developer").length,
        merchant: getScenariosByTrack("merchant").length,
      };
      sendJson(
        res,
        200,
        { success: true, totalScenarios: ACADEMY_SCENARIOS.length, counts, tracks: Object.values(TRACK_METADATA) },
        origin,
      );
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/academy/scenarios") {
      const track = url.searchParams.get("track") ?? "all";
      const list = getScenariosByTrack(track);
      sendJson(res, 200, { success: true, total: list.length, scenarios: list }, origin);
      return;
    }

    const scMatch = url.pathname.match(/^\/api\/v1\/academy\/scenarios\/([A-Za-z0-9-]+)$/);
    if (req.method === "GET" && scMatch) {
      const sc = findScenarioById(scMatch[1]);
      if (!sc) {
        sendJson(res, 404, { success: false, error: { code: "SCENARIO_NOT_FOUND", message: "Không tìm thấy kịch bản." } }, origin);
        return;
      }
      sendJson(res, 200, { success: true, scenario: sc }, origin);
      return;
    }

    // 2. Submit Scenario Attempt
    if (req.method === "POST" && url.pathname === "/api/v1/academy/attempts") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = drillEngine.submitScenarioAttempt({
        learnerName: String(body.learnerName ?? "Học viên TrustShield"),
        department: String(body.department ?? "Cộng đồng"),
        scenarioId: String(body.scenarioId ?? ""),
        choices: Array.isArray(body.choices) ? body.choices.map(String) : ["A", "A", "A"],
        detectSeconds: typeof body.detectSeconds === "number" ? body.detectSeconds : 24,
        campaignId: typeof body.campaignId === "string" ? body.campaignId : undefined,
      });
      sendJson(res, result.ok ? 200 : 404, { success: result.ok, ...result }, origin);
      return;
    }

    // 3. CISO / HR Readiness Matrix, Campaigns & ISO 27001 / ND13 Compliance Report
    if (req.method === "GET" && url.pathname === "/api/v1/academy/campaigns") {
      sendJson(res, 200, { success: true, data: drillEngine.getReadinessMatrix() }, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/academy/campaigns") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const trackRaw = String(body.track ?? "enterprise") as AcademyTrackId;
      const created = drillEngine.createCampaign({
        title: String(body.title ?? "Chiến dịch diễn tập An ninh mạng"),
        targetDepartment: String(body.targetDepartment ?? "Kỹ thuật"),
        track: trackRaw in TRACK_METADATA ? trackRaw : "enterprise",
        scenarioIds: Array.isArray(body.scenarioIds) ? body.scenarioIds.map(String) : undefined,
        createdBy: typeof body.createdBy === "string" ? body.createdBy : "CISO / HR",
      });
      sendJson(res, 201, { success: true, campaign: created }, origin);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/academy/compliance-report") {
      const fmt = url.searchParams.get("format") === "csv" ? "csv" : "json";
      const report = drillEngine.buildComplianceReport(fmt);
      res.writeHead(200, {
        "content-type": report.contentType,
        ...(fmt === "csv" ? { "content-disposition": 'attachment; filename="trustshield-iso27001-nd13-report.csv"' } : {}),
        "x-report-sha256": report.reportSha256,
        ...buildCorsAndSecurityHeaders(origin),
      });
      res.end(report.body);
      return;
    }

    // 4. Live AI Coach Practice Lab (M2 DLP & M3 Scam Dissection)
    if (req.method === "POST" && url.pathname === "/api/v1/academy/coach/practice-dlp") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = await drillEngine.practiceDlpRewrite({
        originalDirtyPrompt: String(body.originalDirtyPrompt ?? ""),
        learnerCleanPrompt: String(body.learnerCleanPrompt ?? ""),
      });
      sendJson(res, 200, result, origin);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/academy/coach/dissect-scam") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const result = await drillEngine.practiceScamDissection({
        sampleMessage: String(body.sampleMessage ?? ""),
        selectedCategory: String(body.selectedCategory ?? ""),
        identifiedRedFlags: Array.isArray(body.identifiedRedFlags) ? body.identifiedRedFlags.map(String) : [],
      });
      sendJson(res, 200, result, origin);
      return;
    }

    // 5. Ed25519 Digital Certificates: List, Issue, Verify, Printable Card
    if (req.method === "GET" && url.pathname === "/api/v1/academy/certificates") {
      sendJson(
        res,
        200,
        {
          success: true,
          notary: certificateNotary.getPublicKeyInfo(),
          certificates: certificateNotary.listCertificates(30),
        },
        origin,
      );
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/v1/academy/certificates/issue") {
      const raw = await readLimitedBody(req, MAX_JSON_BYTES);
      const body = parseJsonObjectBody<Record<string, unknown>>(raw);
      const trackRaw = String(body.track ?? "citizen") as AcademyTrackId;
      const issued = certificateNotary.issueCertificate({
        learnerName: String(body.learnerName ?? "Nguyễn Minh Anh"),
        department: String(body.department ?? "Cộng đồng"),
        track: trackRaw in TRACK_METADATA ? trackRaw : "citizen",
        scorePercent: Number(body.scorePercent ?? 0),
        completedScenarios: Number(body.completedScenarios ?? 1),
      });
      sendJson(res, issued.statusCode, { success: issued.ok, ...issued }, origin);
      return;
    }

    const verifyMatch = url.pathname.match(/^\/api\/v1\/academy\/certificates\/([A-Za-z0-9-]+)\/verify$/);
    if (verifyMatch && (req.method === "GET" || req.method === "POST")) {
      let overrides: { payloadOverride?: CertificatePayload; signatureOverride?: string } | undefined;
      if (req.method === "POST") {
        const raw = await readLimitedBody(req, MAX_JSON_BYTES);
        const body = parseJsonObjectBody<Record<string, unknown>>(raw);
        overrides = {
          payloadOverride: body.payloadOverride as CertificatePayload | undefined,
          signatureOverride: typeof body.signatureOverride === "string" ? body.signatureOverride : undefined,
        };
      }
      const check = certificateNotary.verifyCertificate(verifyMatch[1], overrides);
      sendJson(res, check.found ? 200 : 404, { success: check.valid, ...check }, origin);
      return;
    }

    const cardMatch = url.pathname.match(/^\/api\/v1\/academy\/certificates\/([A-Za-z0-9-]+)\/card$/);
    if (req.method === "GET" && cardMatch) {
      const cert = certificateNotary.getCertificate(cardMatch[1]);
      if (!cert) {
        sendJson(res, 404, { success: false, error: { code: "CERT_NOT_FOUND", message: "Không tìm thấy chứng chỉ." } }, origin);
        return;
      }
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        ...OWASP_SECURITY_HEADERS,
      });
      res.end(certificateNotary.renderCertificateCardHtml(cert));
      return;
    }

    // 6. Static Academy Frontend
    if (req.method === "GET") {
      const served = await serveStatic(res, url.pathname);
      if (served) return;
      const fallback = await serveStatic(res, "/");
      if (fallback) return;
    }

    sendJson(res, 404, { success: false, error: { code: "NOT_FOUND", message: "Endpoint Academy không tồn tại." } }, origin);
  } catch (err) {
    const safe = buildSafeClientError(err);
    logStructuredSecurityEvent(safe.statusCode >= 500 ? "ERROR" : "WARN", "security-academy", "request_error", {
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
    console.log(`[M4 - TrustShield Security Academy] Running on http://localhost:${PORT}`);
  });
}
