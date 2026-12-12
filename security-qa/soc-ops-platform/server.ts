import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildCorsAndSecurityHeaders,
  buildSafeClientError,
  checkRateLimit,
  getRealClientIp,
  HttpSecurityError,
  isScannerProbePath,
  parseJsonObjectBody,
  readLimitedBody,
} from "@hackathon/security-core";
import { SocCaseManager, type CaseSeverity, type CaseSource, type CaseStatus } from "./case-manager";
import { SoarPlaybookEngine } from "./playbook-engine";
import { ComplianceEvidenceRoom, type Decree13NoticeInput } from "./compliance-evidence-room";
import { SreDrWatchdog, type MonitoredServiceConfig } from "./sre-dr-watchdog";

/**
 * MÁY 5 (KHA) — DEFENSIVE SOC OPS PLATFORM & CISO CERTIFICATION HUB (PORT 4004)
 * Tích hợp đầy đủ 5 trụ cột vận hành bảo mật phòng thủ:
 *   1. SOC Incident Case Manager (Crash-Safe JSONL WAL + SHA-256 Audit Chain + SSE Ingestion)
 *   2. NIST SP 800-61r3 Defensive SOAR Playbook Runner (PB-01 .. PB-08)
 *   3. Legal Compliance Evidence Room (Nghị định 13/2023 Form 03 72h, NHNN TT50/QĐ2345, NIST AI RMF, ISO 27001)
 *   4. SRE 4-Port SLA Watchdog & Automated DR Backup/Restore Integrity Drill
 *   5. Warm Calm Light/Soft Dark CISO Web UI (GET /)
 *
 * Bảo mật HTTP cứng hóa:
 *   - OWASP_SECURITY_HEADERS + strict CORS (no '*')
 *   - Scanner probe blocking (/.env, /.git -> 403)
 *   - Body size limit 512KB (413 PAYLOAD_TOO_LARGE)
 *   - Strict JSON object parser (null/array/primitive -> 400, prototype pollution stripped)
 *   - Sliding-window Rate Limiter (429 Too Many Requests + Retry-After)
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(HERE, "public");
const MAX_BODY_BYTES = 512 * 1024;

export interface SocOpsServerOptions {
  port?: number;
  host?: string;
  cacheDir?: string;
  seedDemo?: boolean;
  enableSse?: boolean;
  enableSrePolling?: boolean;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  rateLimitBucket?: string;
  aiDefenseUrl?: string;
  antiScamUrl?: string;
  monitoredServices?: MonitoredServiceConfig[];
}

export interface SocOpsServerHandle {
  server: Server;
  port: number;
  baseUrl: string;
  caseManager: SocCaseManager;
  playbookEngine: SoarPlaybookEngine;
  complianceRoom: ComplianceEvidenceRoom;
  sreWatchdog: SreDrWatchdog;
  close: () => Promise<void>;
}

const STATIC_ALLOWLIST: Readonly<Record<string, { file: string; contentType: string }>> = {
  "/": { file: "index.html", contentType: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", contentType: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", contentType: "text/css; charset=utf-8" },
  "/app.js": { file: "app.js", contentType: "application/javascript; charset=utf-8" },
};

function sendJson(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const headers: Record<string, string> = {
    ...buildCorsAndSecurityHeaders(req.headers.origin),
    "Content-Type": "application/json; charset=utf-8",
    ...(extraHeaders ?? {}),
  };
  res.writeHead(statusCode, headers);
  res.end(JSON.stringify(body));
}

function sendStatic(
  req: IncomingMessage,
  res: ServerResponse,
  fileName: string,
  contentType: string,
): void {
  const fullPath = resolve(PUBLIC_DIR, fileName);
  if (!existsSync(fullPath)) {
    sendJson(req, res, 404, { error: "ASSET_NOT_FOUND", message: `Static asset '${fileName}' not found.` });
    return;
  }
  const buf = readFileSync(fullPath);
  const headers: Record<string, string> = {
    ...buildCorsAndSecurityHeaders(req.headers.origin),
    "Content-Type": contentType,
  };
  res.writeHead(200, headers);
  res.end(buf);
}

const VALID_SEVERITIES = new Set<CaseSeverity>(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const VALID_STATUSES = new Set<CaseStatus>(["OPEN", "TRIAGING", "CONTAINED", "RESOLVED", "POSTMORTEM_CLOSED"]);
const VALID_SOURCES = new Set<CaseSource>([
  "AI_DEFENSE_SSE",
  "ANTI_SCAM_SSE",
  "MANUAL_TICKET",
  "SOAR_PLAYBOOK",
  "SRE_WATCHDOG",
]);

export function createSocOpsServer(options: SocOpsServerOptions = {}): Promise<SocOpsServerHandle> {
  const requestedPort = options.port ?? Number(process.env.SOC_OPS_PORT || 4004);
  const host = options.host ?? "127.0.0.1";
  const rateLimitMax = options.rateLimitMax ?? Number(process.env.SOC_RATE_LIMIT_MAX || 300);
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 60_000;
  const rateLimitBucket = options.rateLimitBucket ?? `soc-ops-${requestedPort}-${Date.now()}`;

  const caseManager = new SocCaseManager({
    cacheDir: options.cacheDir,
    seedDemo: options.seedDemo ?? true,
  });

  const playbookEngine = new SoarPlaybookEngine({
    aiDefenseUrl: options.aiDefenseUrl,
    antiScamUrl: options.antiScamUrl,
    caseManager,
  });

  const complianceRoom = new ComplianceEvidenceRoom();

  const sreWatchdog = new SreDrWatchdog({
    selfPort: requestedPort,
    walPathProvider: () => caseManager.getWalPath(),
    services: options.monitoredServices,
  });

  if (options.enableSse) {
    caseManager.startSseIngestion(
      options.aiDefenseUrl ?? process.env.AI_DEFENSE_URL ?? "http://127.0.0.1:4001",
      options.antiScamUrl ?? process.env.ANTI_SCAM_URL ?? "http://127.0.0.1:4002",
    );
  }
  if (options.enableSrePolling) {
    sreWatchdog.startPolling(15_000);
  }

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const rawUrl = req.url ?? "/";
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, `http://${req.headers.host || "127.0.0.1"}`);
    } catch {
      sendJson(req, res, 400, { error: "MALFORMED_URL", message: "Invalid request URL." });
      return;
    }

    const pathname = parsedUrl.pathname;
    const method = (req.method ?? "GET").toUpperCase();

    // 1. Scanner probe guard
    if (isScannerProbePath(pathname)) {
      sendJson(req, res, 403, { error: "SCANNER_PROBE_BLOCKED", message: "Forbidden security probe path." });
      return;
    }

    // 2. CORS preflight
    if (method === "OPTIONS") {
      res.writeHead(204, buildCorsAndSecurityHeaders(req.headers.origin));
      res.end();
      return;
    }

    // 3. Static CISO UI assets (GET only)
    if (method === "GET" && Object.prototype.hasOwnProperty.call(STATIC_ALLOWLIST, pathname)) {
      const asset = STATIC_ALLOWLIST[pathname];
      sendStatic(req, res, asset.file, asset.contentType);
      return;
    }

    // 4. Health check (always fast & unthrottled)
    if (method === "GET" && pathname === "/health") {
      const integrity = caseManager.verifyIntegrity();
      sendJson(req, res, 200, {
        status: "ok",
        service: "soc-ops-platform",
        port: requestedPort,
        auditChainIntegrityOk: integrity.ok,
        auditChainLength: integrity.totalEntries,
        uptimeSec: Number(process.uptime().toFixed(1)),
        timestamp: new Date().toISOString(),
      });
      return;
    }

    // 5. Sliding-window rate limit for all API routes
    const clientIp = getRealClientIp(req.headers) ?? req.socket.remoteAddress ?? "127.0.0.1";
    const rl = checkRateLimit(clientIp, {
      bucket: rateLimitBucket,
      limit: rateLimitMax,
      windowMs: rateLimitWindowMs,
    });
    if (!rl.allowed) {
      sendJson(
        req,
        res,
        429,
        {
          error: "RATE_LIMIT_EXCEEDED",
          message: `Too many requests. Retry after ${rl.retryAfterSec}s.`,
          retryAfterSec: rl.retryAfterSec,
        },
        {
          "Retry-After": String(rl.retryAfterSec),
          "X-RateLimit-Limit": String(rl.limit),
          "X-RateLimit-Remaining": "0",
        },
      );
      return;
    }

    const rlHeaders = {
      "X-RateLimit-Limit": String(rl.limit),
      "X-RateLimit-Remaining": String(rl.remaining),
    };

    try {
      // --- OVERVIEW ---
      if (method === "GET" && pathname === "/api/soc/overview") {
        sendJson(
          req,
          res,
          200,
          {
            generatedAt: new Date().toISOString(),
            cases: caseManager.getMetrics(),
            compliance: complianceRoom.getComplianceMatrix(),
            sre: sreWatchdog.getStatus(),
            recentPlaybookRuns: playbookEngine.listRuns(8),
            quarantinedMcpServers: playbookEngine.getQuarantinedMcpServers(),
          },
          rlHeaders,
        );
        return;
      }

      // --- SOC CASE MANAGEMENT ---
      if (method === "GET" && pathname === "/api/soc/cases") {
        const statusFilter = parsedUrl.searchParams.get("status") ?? undefined;
        const severityFilter = parsedUrl.searchParams.get("severity") ?? undefined;
        sendJson(
          req,
          res,
          200,
          {
            metrics: caseManager.getMetrics(),
            cases: caseManager.listCases({ status: statusFilter, severity: severityFilter }),
          },
          rlHeaders,
        );
        return;
      }

      if (method === "POST" && pathname === "/api/soc/cases") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const title = typeof body.title === "string" ? body.title.trim() : "";
        if (!title) {
          sendJson(req, res, 400, { error: "MISSING_TITLE", message: "Field 'title' is required." }, rlHeaders);
          return;
        }
        const severityRaw = String(body.severity ?? "HIGH").toUpperCase() as CaseSeverity;
        const severity: CaseSeverity = VALID_SEVERITIES.has(severityRaw) ? severityRaw : "HIGH";
        const sourceRaw = String(body.source ?? "MANUAL_TICKET").toUpperCase() as CaseSource;
        const source: CaseSource = VALID_SOURCES.has(sourceRaw) ? sourceRaw : "MANUAL_TICKET";

        const created = caseManager.createCase({
          title,
          description: typeof body.description === "string" ? body.description : "",
          severity,
          source,
          category: typeof body.category === "string" && body.category.trim() ? body.category.trim() : "SECURITY_INCIDENT",
          assignee: typeof body.assignee === "string" ? body.assignee : undefined,
          detectedAt: typeof body.detectedAt === "string" ? body.detectedAt : undefined,
          indicators: Array.isArray(body.indicators) ? body.indicators.map(String) : undefined,
        });
        sendJson(req, res, 201, { ok: true, caseData: created }, rlHeaders);
        return;
      }

      const caseTransitionMatch = pathname.match(/^\/api\/soc\/cases\/([A-Za-z0-9_-]+)\/transition$/);
      if (method === "POST" && caseTransitionMatch) {
        const caseId = caseTransitionMatch[1];
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const toStatus = String(body.toStatus ?? "").toUpperCase() as CaseStatus;
        if (!VALID_STATUSES.has(toStatus)) {
          sendJson(
            req,
            res,
            400,
            { error: "INVALID_STATUS", message: "Field 'toStatus' must be a valid SOC CaseStatus." },
            rlHeaders,
          );
          return;
        }
        const result = caseManager.transitionCase(caseId, {
          toStatus,
          actor: typeof body.actor === "string" ? body.actor : undefined,
          note: typeof body.note === "string" ? body.note : undefined,
          assignee: typeof body.assignee === "string" ? body.assignee : undefined,
        });
        if (!result.ok) {
          sendJson(req, res, result.statusCode, { error: result.code, message: result.message }, rlHeaders);
          return;
        }
        sendJson(req, res, 200, { ok: true, caseData: result.caseData }, rlHeaders);
        return;
      }

      const caseNoteMatch = pathname.match(/^\/api\/soc\/cases\/([A-Za-z0-9_-]+)\/note$/);
      if (method === "POST" && caseNoteMatch) {
        const caseId = caseNoteMatch[1];
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const note = typeof body.note === "string" ? body.note.trim() : "";
        if (!note) {
          sendJson(req, res, 400, { error: "MISSING_NOTE", message: "Field 'note' is required." }, rlHeaders);
          return;
        }
        const actor = typeof body.actor === "string" && body.actor.trim() ? body.actor.trim() : "SOC-Analyst";
        const updated = caseManager.addNote(caseId, actor, note);
        if (!updated) {
          sendJson(req, res, 404, { error: "CASE_NOT_FOUND", message: `Case '${caseId}' not found.` }, rlHeaders);
          return;
        }
        sendJson(req, res, 200, { ok: true, caseData: updated }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/audit/verify") {
        sendJson(
          req,
          res,
          200,
          {
            integrity: caseManager.verifyIntegrity(),
            recentEntries: caseManager.getAuditEntries(25),
          },
          rlHeaders,
        );
        return;
      }

      // --- SOAR PLAYBOOKS ---
      if (method === "GET" && pathname === "/api/soc/playbooks") {
        sendJson(
          req,
          res,
          200,
          {
            standard: "NIST SP 800-61r3",
            totalPlaybooks: playbookEngine.listCatalog().length,
            playbooks: playbookEngine.listCatalog(),
            recentRuns: playbookEngine.listRuns(20),
            quarantinedMcpServers: playbookEngine.getQuarantinedMcpServers(),
          },
          rlHeaders,
        );
        return;
      }

      if (method === "GET" && pathname === "/api/soc/playbooks/runs") {
        const limit = Number(parsedUrl.searchParams.get("limit") || 30);
        sendJson(req, res, 200, { runs: playbookEngine.listRuns(limit) }, rlHeaders);
        return;
      }

      const playbookExecMatch = pathname.match(/^\/api\/soc\/playbooks\/(PB-\d{2})\/execute$/i);
      if (method === "POST" && playbookExecMatch) {
        const playbookId = playbookExecMatch[1].toUpperCase();
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const mode: "dryRun" | "live" = body.mode === "live" ? "live" : "dryRun";
        const result = await playbookEngine.execute(playbookId, {
          mode,
          caseId: typeof body.caseId === "string" && body.caseId.trim() ? body.caseId.trim() : undefined,
          actor: typeof body.actor === "string" ? body.actor : undefined,
          context: body.context && typeof body.context === "object" && !Array.isArray(body.context)
            ? (body.context as Record<string, unknown>)
            : undefined,
        });
        if (!result) {
          sendJson(req, res, 404, { error: "PLAYBOOK_NOT_FOUND", message: `Playbook '${playbookId}' not found.` }, rlHeaders);
          return;
        }
        sendJson(req, res, 200, { ok: true, run: result }, rlHeaders);
        return;
      }

      // --- COMPLIANCE EVIDENCE ROOM ---
      if (method === "GET" && pathname === "/api/soc/compliance/matrix") {
        sendJson(req, res, 200, complianceRoom.getComplianceMatrix(), rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/compliance/decree13-notice") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const input: Decree13NoticeInput = {
          incidentTitle: typeof body.incidentTitle === "string" ? body.incidentTitle : undefined,
          caseId: typeof body.caseId === "string" ? body.caseId : undefined,
          organizationName: typeof body.organizationName === "string" ? body.organizationName : undefined,
          dpoContactRole: typeof body.dpoContactRole === "string" ? body.dpoContactRole : undefined,
          detectedAt: typeof body.detectedAt === "string" ? body.detectedAt : undefined,
          incidentSummary: typeof body.incidentSummary === "string" ? body.incidentSummary : undefined,
          affectedDataCategories: Array.isArray(body.affectedDataCategories)
            ? body.affectedDataCategories.map(String)
            : undefined,
          estimatedAffectedSubjects:
            body.estimatedAffectedSubjects !== undefined ? Number(body.estimatedAffectedSubjects) : undefined,
          rootCause: typeof body.rootCause === "string" ? body.rootCause : undefined,
          containmentMeasures: Array.isArray(body.containmentMeasures) ? body.containmentMeasures.map(String) : undefined,
          processingPurpose: typeof body.processingPurpose === "string" ? body.processingPurpose : undefined,
        };
        const notice = complianceRoom.generateDecree13BreachNotice(input);
        sendJson(req, res, 200, { ok: true, notice }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/compliance/gate-summary") {
        sendJson(req, res, 200, complianceRoom.getPreDemoGateSummary(), rlHeaders);
        return;
      }

      // --- SRE WATCHDOG & DR DRILL ---
      if (method === "GET" && pathname === "/api/soc/sre/status") {
        const liveProbe = parsedUrl.searchParams.get("probe") === "1";
        const status = liveProbe ? await sreWatchdog.probeAll(900) : sreWatchdog.getStatus();
        sendJson(req, res, 200, status, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/sre/probe") {
        const status = await sreWatchdog.probeAll(900);
        sendJson(req, res, 200, { ok: true, status }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/dr/run-drill") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        // Reject malformed JSON / JSON null if body was sent; allow empty body
        parseJsonObjectBody(raw);
        const drill = sreWatchdog.runDisasterRecoveryDrill();
        sendJson(req, res, 200, { ok: drill.status === "PASSED", drill }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/dr/history") {
        sendJson(req, res, 200, { drills: sreWatchdog.getDrillHistory(20) }, rlHeaders);
        return;
      }

      // 404 Not Found
      sendJson(req, res, 404, { error: "ROUTE_NOT_FOUND", message: `Route ${method} ${pathname} not found.` }, rlHeaders);
    } catch (err) {
      if (err instanceof HttpSecurityError) {
        sendJson(req, res, err.statusCode, { error: err.code, message: err.message }, rlHeaders);
        return;
      }
      const safe = buildSafeClientError(err);
      sendJson(req, res, safe.statusCode, { error: safe.code, message: safe.message }, rlHeaders);
    }
  };

  const server = createServer((req, res) => {
    void handleRequest(req, res);
  });

  return new Promise<SocOpsServerHandle>((resolvePromise, rejectPromise) => {
    server.once("error", rejectPromise);
    server.listen(requestedPort, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : requestedPort;
      resolvePromise({
        server,
        port: actualPort,
        baseUrl: `http://${host}:${actualPort}`,
        caseManager,
        playbookEngine,
        complianceRoom,
        sreWatchdog,
        close: () =>
          new Promise<void>((resClose) => {
            caseManager.stopSseIngestion();
            sreWatchdog.stopPolling();
            server.close(() => resClose());
          }),
      });
    });
  });
}

const isMain =
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  const port = Number(process.env.SOC_OPS_PORT || 4004);
  void createSocOpsServer({
    port,
    host: "0.0.0.0",
    seedDemo: true,
    enableSse: true,
    enableSrePolling: true,
  }).then((handle) => {
    console.log(`[M5-SOC] Defensive SOC Ops & CISO Certification Hub listening on http://localhost:${handle.port}`);
    console.log(`[M5-SOC] UI: http://localhost:${handle.port}/  |  Health: http://localhost:${handle.port}/health`);
    const shutdown = async () => {
      await handle.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
  });
}
