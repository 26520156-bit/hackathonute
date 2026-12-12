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
  redactPiiForLlm,
  timingSafeStringEqual,
} from "@hackathon/security-core";
import { SocCaseManager, type CaseSeverity, type CaseSource, type CaseStatus } from "./case-manager";
import { SoarPlaybookEngine } from "./playbook-engine";
import { ComplianceEvidenceRoom, type Decree13NoticeInput } from "./compliance-evidence-room";
import { SreDrWatchdog, type MonitoredServiceConfig } from "./sre-dr-watchdog";
import {
  LuceneSyntaxError,
  SiemCorrelatorEngine,
  type SiemEventInput,
} from "../enterprise-sre-suite/siem-correlator";
import {
  EnvelopeKmsPkiManager,
  KmsError,
  type EnvelopeCiphertext,
  type SignedEd25519Certificate,
} from "../enterprise-sre-suite/kms-pki-manager";
import { auditProjectIaC } from "../enterprise-sre-suite/iac-policy-validator";
import { SyntheticSlaGate } from "../enterprise-sre-suite/synthetic-sla-gate";
import { BoardGovernanceExporter } from "../enterprise-sre-suite/board-governance-exporter";

/**
 * MÁY 5 (KHA) — DEFENSIVE SOC OPS PLATFORM V2.0 & ENTERPRISE SRE CONTROL PLANE (PORT 4004)
 * Tích hợp 8 trụ cột vận hành bảo mật phòng thủ cấp Doanh nghiệp:
 *   1. SOC Incident Case Manager (Crash-Safe WAL + SHA-256 Audit Chain + SSE)
 *   2. NIST SP 800-61r3 Defensive SOAR Playbook Runner (PB-01 .. PB-08)
 *   3. Legal Compliance Evidence Room (Nghị định 13 Form 03 72h, NHNN TT50/QĐ2345, NIST AI RMF, ISO 27001)
 *   4. SRE 4-Port Watchdog & Automated DR Backup/Restore Integrity Drill
 *   5. Multi-Service SIEM CEP Correlator (12 Rules) & Pure-TS Lucene Query Engine
 *   6. Hierarchical Envelope KMS (AES-256-GCM Rotation/Revocation) & Ed25519 PKI Signer
 *   7. Cloud Zero-Trust IaC Checkov Validator (38 Rules) & Synthetic SLA Gate (/metrics, /openapi.json)
 *   8. 4 Ed25519-Signed Board Governance Dossiers + Warm Calm CISO UI V2.0 (7 Tabs)
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = resolve(HERE, "public");
const MAX_BODY_BYTES = 512 * 1024;

export interface SocOpsServerOptions {
  port?: number;
  host?: string;
  noListen?: boolean;
  cacheDir?: string;
  governanceDir?: string;
  seedDemo?: boolean;
  enableSse?: boolean;
  enableSrePolling?: boolean;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  rateLimitBucket?: string;
  aiDefenseUrl?: string;
  antiScamUrl?: string;
  monitoredServices?: MonitoredServiceConfig[];
  adminToken?: string;
}

export interface SocOpsServerHandle {
  server: Server;
  port: number;
  baseUrl: string;
  caseManager: SocCaseManager;
  playbookEngine: SoarPlaybookEngine;
  complianceRoom: ComplianceEvidenceRoom;
  sreWatchdog: SreDrWatchdog;
  siemEngine: SiemCorrelatorEngine;
  kmsManager: EnvelopeKmsPkiManager;
  slaGate: SyntheticSlaGate;
  governanceExporter: BoardGovernanceExporter;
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

function sendText(
  req: IncomingMessage,
  res: ServerResponse,
  statusCode: number,
  body: string,
  contentType: string,
  extraHeaders?: Record<string, string>,
): void {
  const headers: Record<string, string> = {
    ...buildCorsAndSecurityHeaders(req.headers.origin),
    "Content-Type": contentType,
    ...(extraHeaders ?? {}),
  };
  res.writeHead(statusCode, headers);
  res.end(body);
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

function buildOpenApi31Spec(port: number): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "AI Defense & Anti-Scam — Defensive SOC Ops & Enterprise SRE Control Plane",
      version: "2.0.0",
      description:
        "NIST SP 800-61r3 SOAR Hub, Multi-Service SIEM CEP + Lucene Engine, AES-256-GCM Envelope KMS + Ed25519 PKI, Checkov IaC Validator, and Decree 13/NHNN/ISO27001 Governance Portal.",
    },
    servers: [{ url: `http://127.0.0.1:${port}`, description: "Local SOC Ops Control Plane" }],
    paths: {
      "/health": { get: { summary: "Service liveness & SHA-256 audit chain integrity" } },
      "/metrics": { get: { summary: "Prometheus exposition telemetry metrics" } },
      "/openapi.json": { get: { summary: "OpenAPI 3.1.0 machine specification" } },
      "/api/soc/overview": { get: { summary: "Consolidated CISO executive telemetry" } },
      "/api/soc/cases": { get: { summary: "List SOC incident cases" }, post: { summary: "Create PII-redacted SOC case" } },
      "/api/soc/playbooks": { get: { summary: "List 8 NIST SP 800-61r3 SOAR playbooks" } },
      "/api/soc/playbooks/{id}/execute": { post: { summary: "Execute SOAR playbook PB-01..PB-08" } },
      "/api/soc/compliance/matrix": { get: { summary: "Regulatory compliance matrix" } },
      "/api/soc/compliance/decree13-notice": { post: { summary: "Generate PII-free Decree 13 Form 03 (72h)" } },
      "/api/soc/dr/run-drill": { post: { summary: "Run automated DR Backup/Restore SHA-256 integrity drill" } },
      "/api/soc/siem/ingest": { post: { summary: "Ingest SIEM event & run 12 multi-service CEP rules" } },
      "/api/soc/siem/query": { post: { summary: "Execute Lucene log query across WAL events" } },
      "/api/soc/siem/correlations": { get: { summary: "List CEP correlation rules & triggered SEV-1 alerts" } },
      "/api/soc/kms/status": { get: { summary: "Envelope KMS keyring status & Ed25519 public key" } },
      "/api/soc/kms/rotate": { post: { summary: "Zero-downtime AES-256-GCM DEK rotation" } },
      "/api/soc/kms/encrypt": { post: { summary: "Encrypt plaintext using active AES-256-GCM DEK" } },
      "/api/soc/kms/decrypt": { post: { summary: "Decrypt multi-version AES-256-GCM envelope ciphertext" } },
      "/api/soc/kms/sign-certificate": { post: { summary: "Sign attestation payload with Ed25519 private key" } },
      "/api/soc/kms/verify-certificate": { post: { summary: "Verify Ed25519 signed certificate offline" } },
      "/api/soc/iac/audit": { get: { summary: "Run 38-rule Checkov-style Terraform/Docker/K8s IaC audit" } },
      "/api/soc/sla/synthetic": { get: { summary: "Evaluate 7+ port Synthetic SLA & Production Readiness Score" } },
      "/api/soc/governance/docs": { get: { summary: "List 4 Ed25519-signed Board Governance dossiers" } },
      "/api/soc/governance/download/{docId}": { get: { summary: "Download signed Governance dossier (.md or .sig.json)" } },
    },
  };
}

export function createSocOpsServer(options: SocOpsServerOptions = {}): Promise<SocOpsServerHandle> {
  const requestedPort = options.port ?? Number(process.env.SOC_OPS_PORT || 4004);
  const host = options.host ?? "127.0.0.1";
  const rateLimitMax = options.rateLimitMax ?? Number(process.env.SOC_RATE_LIMIT_MAX || 300);
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 60_000;
  const rateLimitBucket = options.rateLimitBucket ?? `soc-ops-${requestedPort}-${Date.now()}`;
  const configuredAdminToken = (options.adminToken ?? process.env.SOC_ADMIN_TOKEN ?? "").trim();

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

  const siemEngine = new SiemCorrelatorEngine({
    cacheDir: options.cacheDir,
    caseManager,
    seedDemo: options.seedDemo ?? true,
  });

  const kmsManager = new EnvelopeKmsPkiManager({
    cacheDir: options.cacheDir,
  });

  const slaGate = new SyntheticSlaGate();

  const governanceExporter = new BoardGovernanceExporter({
    kms: kmsManager,
    outputDir: options.governanceDir,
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

  let totalHttpRequests = 0;

  const extractAdminToken = (req: IncomingMessage): string | null => {
    const xSocTok = req.headers["x-soc-admin-token"];
    if (typeof xSocTok === "string") return xSocTok.trim();
    const xAdminTok = req.headers["x-admin-token"];
    if (typeof xAdminTok === "string") return xAdminTok.trim();
    const auth = req.headers.authorization;
    if (typeof auth === "string") {
      const m = auth.match(/^Bearer\s+(.+)$/i);
      return m ? m[1].trim() : "";
    }
    return null;
  };

  const UNPRIVILEGED_ROLES = new Set(["user", "viewer", "guest", "anonymous", "citizen"]);

  const enforceSocAdminAuth = (req: IncomingMessage, res: ServerResponse, rlHeaders: Record<string, string>, actionName: string): boolean => {
    const roleHeaderRaw = req.headers["x-role"];
    const roleVal = (Array.isArray(roleHeaderRaw) ? roleHeaderRaw[0] : roleHeaderRaw ?? "").trim().toLowerCase();
    if (roleVal && UNPRIVILEGED_ROLES.has(roleVal)) {
      siemEngine.ingest({
        service: "soc-ops",
        eventType: "ADMIN_RBAC_FORBIDDEN",
        severity: "HIGH",
        verdict: "BLOCK",
        riskScore: 86,
        message: `Unprivileged role '${roleVal}' attempted ${actionName}`,
      });
      sendJson(
        req,
        res,
        403,
        {
          error: "FORBIDDEN_ADMIN_ROLE",
          message: `Vai trò '${roleVal}' không có quyền quản trị để thực hiện '${actionName}'.`,
        },
        rlHeaders,
      );
      return false;
    }

    const supplied = extractAdminToken(req);
    const expected = configuredAdminToken || (process.env.SOC_ADMIN_TOKEN ?? "").trim();
    const requireAuthFlag = process.env.REQUIRE_ADMIN_AUTH === "1";
    const hasAuthHeader = supplied !== null;
    const mustEnforce = expected.length > 0 || requireAuthFlag || hasAuthHeader;
    if (!mustEnforce) return true;

    const targetSecret = expected || "soc-ciso-demo-2026";
    if (!supplied || !timingSafeStringEqual(supplied, targetSecret)) {
      siemEngine.ingest({
        service: "soc-ops",
        eventType: "ADMIN_TOKEN_REJECTED",
        severity: "HIGH",
        verdict: "BLOCK",
        riskScore: 88,
        message: `Unauthorized admin attempt on ${actionName}`,
      });
      sendJson(
        req,
        res,
        401,
        {
          error: "UNAUTHORIZED_ADMIN_TOKEN",
          message: `Thao tác quản trị '${actionName}' yêu cầu header X-SOC-Admin-Token / X-Admin-Token hoặc Authorization: Bearer hợp lệ.`,
        },
        rlHeaders,
      );
      return false;
    }
    return true;
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    totalHttpRequests += 1;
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

    // 4. Health, Prometheus /metrics & OpenAPI 3.1 /openapi.json (unthrottled telemetry)
    if (method === "GET" && pathname === "/health") {
      const integrity = caseManager.verifyIntegrity();
      sendJson(req, res, 200, {
        status: "ok",
        service: "soc-ops-platform",
        version: "2.0.0",
        port: requestedPort,
        auditChainIntegrityOk: integrity.ok,
        auditChainLength: integrity.totalEntries,
        siemEventsLoaded: siemEngine.getStats().totalEventsInMemory,
        kmsActiveDekVersion: kmsManager.getStatus().activeDekVersion,
        uptimeSec: Number(process.uptime().toFixed(1)),
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (method === "GET" && pathname === "/metrics") {
      const cm = caseManager.getMetrics();
      const siem = siemEngine.getStats();
      const kms = kmsManager.getStatus();
      const mem = process.memoryUsage();
      const lines = [
        "# HELP soc_http_requests_total Total HTTP requests served by SOC Ops Hub.",
        "# TYPE soc_http_requests_total counter",
        `soc_http_requests_total ${totalHttpRequests}`,
        "# HELP soc_cases_total Total SOC incident cases managed.",
        "# TYPE soc_cases_total gauge",
        `soc_cases_total ${cm.totalCases}`,
        "# HELP soc_audit_chain_entries Total SHA-256 sealed audit entries.",
        "# TYPE soc_audit_chain_entries gauge",
        `soc_audit_chain_entries ${cm.auditChainLength}`,
        "# HELP soc_siem_events_total Total SIEM events buffered in memory.",
        "# TYPE soc_siem_events_total gauge",
        `soc_siem_events_total ${siem.totalEventsInMemory}`,
        "# HELP soc_siem_correlations_total Total CEP multi-service correlation alerts fired.",
        "# TYPE soc_siem_correlations_total counter",
        `soc_siem_correlations_total ${siem.totalCorrelationsFired}`,
        "# HELP soc_kms_active_dek_version Current active AES-256-GCM DEK version.",
        "# TYPE soc_kms_active_dek_version gauge",
        `soc_kms_active_dek_version ${kms.activeDekVersion}`,
        "# HELP soc_process_resident_memory_bytes Process resident set size in bytes.",
        "# TYPE soc_process_resident_memory_bytes gauge",
        `soc_process_resident_memory_bytes ${mem.rss}`,
        "",
      ].join("\n");
      sendText(req, res, 200, lines, "text/plain; version=0.0.4; charset=utf-8");
      return;
    }

    if (method === "GET" && pathname === "/openapi.json") {
      sendJson(req, res, 200, buildOpenApi31Spec(requestedPort));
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
            siem: siemEngine.getStats(),
            kms: kmsManager.getStatus(),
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
        const keyword = (parsedUrl.searchParams.get("q") ?? "").trim().toLowerCase();
        let listed = caseManager.listCases({ status: statusFilter, severity: severityFilter });
        if (keyword) {
          listed = listed.filter(
            (c) =>
              c.caseId.toLowerCase().includes(keyword) ||
              c.title.toLowerCase().includes(keyword) ||
              c.category.toLowerCase().includes(keyword) ||
              c.description.toLowerCase().includes(keyword),
          );
        }
        sendJson(
          req,
          res,
          200,
          {
            metrics: caseManager.getMetrics(),
            cases: listed,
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
        const limitRaw = Number(parsedUrl.searchParams.get("limit") || 30);
        const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, Math.round(limitRaw))) : 30;
        sendJson(req, res, 200, { runs: playbookEngine.listRuns(limit) }, rlHeaders);
        return;
      }

      const playbookExecMatch = pathname.match(/^\/api\/soc\/playbooks\/(PB-\d{2})\/execute$/i);
      if (method === "POST" && playbookExecMatch) {
        const playbookId = playbookExecMatch[1].toUpperCase();
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const mode: "dryRun" | "live" = body.mode === "live" ? "live" : "dryRun";
        if (mode === "live" && !enforceSocAdminAuth(req, res, rlHeaders, `POST /api/soc/playbooks/${playbookId}/execute (live)`)) {
          return;
        }
        const result = await playbookEngine.execute(playbookId, {
          mode,
          caseId: typeof body.caseId === "string" && body.caseId.trim() ? body.caseId.trim() : undefined,
          actor: typeof body.actor === "string" ? body.actor : undefined,
          context:
            body.context && typeof body.context === "object" && !Array.isArray(body.context)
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
        if (!enforceSocAdminAuth(req, res, rlHeaders, "POST /api/soc/dr/run-drill")) return;
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        parseJsonObjectBody(raw);
        const drill = sreWatchdog.runDisasterRecoveryDrill();
        sendJson(req, res, 200, { ok: drill.status === "PASSED", drill }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/dr/history") {
        sendJson(req, res, 200, { drills: sreWatchdog.getDrillHistory(20) }, rlHeaders);
        return;
      }

      // =======================================================================
      // ENTERPRISE SRE SUITE V2.0 ROUTES: SIEM CEP, ENVELOPE KMS, IAC, SLA, GOVERNANCE
      // =======================================================================

      // --- 1. SIEM CEP CORRELATOR & LUCENE LOG EXPLORER ---
      if (method === "POST" && pathname === "/api/soc/siem/ingest") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        if (Array.isArray(body.events)) {
          const ingested = [];
          const correlations = [];
          for (const item of body.events.slice(0, 200)) {
            if (!item || typeof item !== "object" || Array.isArray(item)) continue;
            const resIngest = siemEngine.ingest(item as SiemEventInput);
            ingested.push(resIngest.event);
            correlations.push(...resIngest.triggeredCorrelations);
          }
          sendJson(
            req,
            res,
            201,
            { ok: true, ingestedCount: ingested.length, events: ingested, triggeredCorrelations: correlations },
            rlHeaders,
          );
          return;
        }
        if (typeof body.eventType !== "string" || !body.eventType.trim()) {
          sendJson(req, res, 400, { error: "MISSING_EVENT_TYPE", message: "Field 'eventType' is required." }, rlHeaders);
          return;
        }
        const out = siemEngine.ingest(body as unknown as SiemEventInput);
        sendJson(req, res, 201, { ok: true, ...out }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/siem/query") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const q = typeof body.query === "string" ? body.query : "*";
        const limitRaw = body.limit !== undefined ? Number(body.limit) : 100;
        const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(500, Math.round(limitRaw))) : 100;
        const result = siemEngine.query(q, limit);
        sendJson(req, res, 200, { ok: true, ...result }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/siem/correlations") {
        const limitRaw = Number(parsedUrl.searchParams.get("limit") || 50);
        const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, Math.round(limitRaw))) : 50;
        sendJson(
          req,
          res,
          200,
          {
            stats: siemEngine.getStats(),
            rules: siemEngine.listRules(),
            correlations: siemEngine.listCorrelations(limit),
          },
          rlHeaders,
        );
        return;
      }

      if (method === "POST" && pathname === "/api/soc/siem/simulate") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const scenRaw = String(body.scenario ?? "CORR-01").toUpperCase();
        const scenario: "CORR-01" | "CORR-02" | "CORR-03" =
          scenRaw === "CORR-02" ? "CORR-02" : scenRaw === "CORR-03" ? "CORR-03" : "CORR-01";
        const sim = siemEngine.simulateAttackChain(scenario);
        sendJson(req, res, 200, { ok: true, ...sim }, rlHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/soc/siem/export") {
        const fmt = (parsedUrl.searchParams.get("format") || "syslog").toLowerCase();
        const limitRaw = Number(parsedUrl.searchParams.get("limit") || 100);
        const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(500, Math.round(limitRaw))) : 100;
        const queried = siemEngine.query("*", limit);
        const events = queried.events;
        if (fmt === "json") {
          sendText(req, res, 200, JSON.stringify({ format: "SIEM_JSON", count: events.length, events }, null, 2), "application/json; charset=utf-8", {
            ...rlHeaders,
            "Content-Disposition": 'attachment; filename="trustshield-siem-events.json"',
          });
          return;
        }
        if (fmt === "cef") {
          const lines = events.map((ev) => {
            const sevNum = ev.severity === "CRITICAL" ? 10 : ev.severity === "HIGH" ? 8 : ev.severity === "MEDIUM" ? 5 : 3;
            const msg = redactPiiForLlm(String(ev.message || ev.eventType)).sanitizedText.replace(/[\r\n|]/g, " ");
            return `CEF:0|TrustShield|SOC-SIEM|2.0|${ev.eventType}|${msg}|${sevNum}|src=${ev.service} outcome=${ev.verdict} rt=${ev.timestamp}`;
          });
          sendText(req, res, 200, lines.join("\n") + "\n", "text/plain; charset=utf-8", {
            ...rlHeaders,
            "Content-Disposition": 'attachment; filename="trustshield-siem-events.cef"',
          });
          return;
        }
        // Default: RFC 5424 Syslog
        const lines = events.map((ev) => {
          const pri = ev.severity === "CRITICAL" ? 130 : ev.severity === "HIGH" ? 131 : ev.severity === "MEDIUM" ? 132 : 134;
          const msg = redactPiiForLlm(String(ev.message || ev.eventType)).sanitizedText.replace(/[\r\n]/g, " ");
          return `<${pri}>1 ${ev.timestamp} trustshield-soc ${ev.service} - ${ev.eventType} [meta verdict="${ev.verdict}" severity="${ev.severity}" riskScore="${ev.riskScore ?? 0}"] ${msg}`;
        });
        sendText(req, res, 200, lines.join("\n") + "\n", "text/plain; charset=utf-8", {
          ...rlHeaders,
          "Content-Disposition": 'attachment; filename="trustshield-siem-rfc5424.syslog"',
        });
        return;
      }

      // --- 2. ENVELOPE KMS (AES-256-GCM) & ED25519 PKI ---
      if (method === "GET" && pathname === "/api/soc/kms/status") {
        sendJson(req, res, 200, { ok: true, kms: kmsManager.getStatus() }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/rotate") {
        if (!enforceSocAdminAuth(req, res, rlHeaders, "POST /api/soc/kms/rotate")) return;
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const reason = typeof body.reason === "string" && body.reason.trim() ? body.reason.trim() : "CISO Zero-Downtime Rotation";
        const rotated = kmsManager.rotateKey(reason);
        sendJson(req, res, 200, { ok: true, ...rotated }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/revoke") {
        if (!enforceSocAdminAuth(req, res, rlHeaders, "POST /api/soc/kms/revoke")) return;
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const version = Number(body.version);
        if (!Number.isInteger(version) || version < 1) {
          sendJson(req, res, 400, { error: "INVALID_KEY_VERSION", message: "Field 'version' must be a positive integer." }, rlHeaders);
          return;
        }
        const revoked = kmsManager.revokeKey(version, typeof body.reason === "string" ? body.reason : undefined);
        sendJson(req, res, 200, { ok: true, revoked, status: kmsManager.getStatus() }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/encrypt") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        if (typeof body.plaintext !== "string") {
          sendJson(req, res, 400, { error: "MISSING_PLAINTEXT", message: "Field 'plaintext' (string) is required." }, rlHeaders);
          return;
        }
        const envelope = kmsManager.encrypt(body.plaintext, typeof body.aad === "string" ? body.aad : undefined);
        sendJson(req, res, 200, { ok: true, envelope }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/decrypt") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const envelope = (body.envelope ?? body) as EnvelopeCiphertext;
        const decrypted = kmsManager.decrypt(envelope);
        sendJson(req, res, 200, { ok: true, ...decrypted }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/reencrypt") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        if (Array.isArray(body.envelopes)) {
          const batch = kmsManager.reencryptBatch(body.envelopes as EnvelopeCiphertext[]);
          sendJson(req, res, 200, { ok: true, ...batch }, rlHeaders);
          return;
        }
        const envelope = (body.envelope ?? body) as EnvelopeCiphertext;
        const rewrapped = kmsManager.reencrypt(envelope);
        sendJson(req, res, 200, { ok: true, ...rewrapped }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/sign-certificate") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const subject =
          typeof body.subject === "string" && body.subject.trim()
            ? body.subject.trim()
            : "AI_DEFENSE_PRODUCTION_RELEASE_CERTIFICATE";
        const payload =
          body.payload && typeof body.payload === "object" && !Array.isArray(body.payload)
            ? (body.payload as Record<string, unknown>)
            : {
                platform: "AI Defense & Anti-Scam 2026",
                gateDecision: "PLATINUM_CERTIFIED",
                auditHeadHash: caseManager.verifyIntegrity().headHash,
                issuedBy: "M5-SOC-KMS-ED25519",
              };
        const certificate = kmsManager.signCertificate(payload, subject);
        sendJson(req, res, 200, { ok: true, certificate }, rlHeaders);
        return;
      }

      if (method === "POST" && pathname === "/api/soc/kms/verify-certificate") {
        const raw = await readLimitedBody(req, MAX_BODY_BYTES);
        const body = parseJsonObjectBody(raw);
        const cert = (body.certificate ?? body) as SignedEd25519Certificate;
        const overridePem = typeof body.publicKeyPem === "string" ? body.publicKeyPem : undefined;
        const verification = kmsManager.verifyCertificate(cert, overridePem);
        sendJson(req, res, 200, { ok: verification.valid, verification }, rlHeaders);
        return;
      }

      // --- 3. CLOUD IAC CHECKOV POLICY VALIDATOR ---
      if (method === "GET" && pathname === "/api/soc/iac/audit") {
        const report = auditProjectIaC(false);
        sendJson(req, res, 200, { ok: report.summary.failed === 0, audit: report }, rlHeaders);
        return;
      }

      // --- 4. SYNTHETIC 7+ PORT SLA REGRESSION GATE ---
      if (method === "GET" && pathname === "/api/soc/sla/synthetic") {
        const report = await slaGate.evaluate({
          samplesPerService: 2,
          timeoutMs: 450,
          persistBaseline: false,
        });
        sendJson(req, res, 200, { ok: report.regressionGate.passed, report }, rlHeaders);
        return;
      }

      // --- 5. BOARD GOVERNANCE ED25519 DOSSIERS ---
      if (method === "GET" && pathname === "/api/soc/governance/docs") {
        const docs = governanceExporter.listDocs();
        sendJson(
          req,
          res,
          200,
          {
            ok: true,
            totalDocs: docs.length,
            publicKeyPem: kmsManager.getStatus().ed25519.publicKeyPem,
            docs,
          },
          rlHeaders,
        );
        return;
      }

      const govDownloadMatch = pathname.match(/^\/api\/soc\/governance\/download\/([a-z0-9-]+)$/);
      if (method === "GET" && govDownloadMatch) {
        const docId = govDownloadMatch[1];
        const doc = governanceExporter.getDoc(docId);
        if (!doc) {
          sendJson(req, res, 404, { error: "GOVERNANCE_DOC_NOT_FOUND", message: `Document '${docId}' not found.` }, rlHeaders);
          return;
        }
        const fmt = parsedUrl.searchParams.get("format");
        if (fmt === "sig") {
          const sigName = `${doc.fileName.replace(/\.md$/, "")}.sig.json`;
          sendText(req, res, 200, JSON.stringify(doc.certificate, null, 2), "application/json; charset=utf-8", {
            ...rlHeaders,
            "Content-Disposition": `attachment; filename="${sigName}"`,
          });
          return;
        }
        sendText(req, res, 200, doc.markdown, "text/markdown; charset=utf-8", {
          ...rlHeaders,
          "Content-Disposition": `attachment; filename="${doc.fileName}"`,
        });
        return;
      }

      // 404 Not Found
      sendJson(req, res, 404, { error: "ROUTE_NOT_FOUND", message: `Route ${method} ${pathname} not found.` }, rlHeaders);
    } catch (err) {
      if (err instanceof HttpSecurityError) {
        sendJson(req, res, err.statusCode, { error: err.code, message: err.message }, rlHeaders);
        return;
      }
      if (err instanceof LuceneSyntaxError) {
        sendJson(req, res, 400, { error: "INVALID_LUCENE_QUERY", message: err.message }, rlHeaders);
        return;
      }
      if (err instanceof KmsError) {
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

  if (options?.noListen) {
    return Promise.resolve({
      server,
      port: requestedPort,
      baseUrl: `http://${host}:${requestedPort}`,
      caseManager,
      playbookEngine,
      complianceRoom,
      sreWatchdog,
      siemEngine,
      kmsManager,
      slaGate,
      governanceExporter,
      close: async () => {
        caseManager.stopSseIngestion();
        sreWatchdog.stopPolling();
      },
    });
  }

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
        siemEngine,
        kmsManager,
        slaGate,
        governanceExporter,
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
    console.log(`[M5-SOC] Defensive SOC Control Plane V2.0 listening on http://localhost:${handle.port}`);
    console.log(`[M5-SOC] UI: http://localhost:${handle.port}/ | Metrics: /metrics | OpenAPI: /openapi.json`);
    const shutdown = async () => {
      await handle.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
  });
}
