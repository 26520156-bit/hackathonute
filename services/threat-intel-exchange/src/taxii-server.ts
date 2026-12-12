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
  sha256HexSync,
} from "@hackathon/security-core";
import {
  type ExchangeCollectionId,
  TAXII_COLLECTIONS,
} from "./stix-seed-120.js";
import {
  type ConsensusStatus,
  ExchangeError,
  ThreatExchangeStore,
} from "./quorum-engine.js";
import {
  type ExportFormat,
  FeedFanoutManager,
  buildExchangeOpenApiSpec,
  exportExchangeFeed,
  renderExchangeDocsHtml,
  renderExchangePrometheusMetrics,
} from "./feed-fanout.js";
import {
  buildTaxiiLegalComplianceStatus,
  decorateStixWithVnRetentionPolicy,
} from "./legal-retention-policy.js";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Máy chủ chuẩn giao thức OASIS TAXII 2.1 (Content-Type: application/taxii+json;version=2.1),
 * tích hợp Byzantine Quorum API, Dispute Appeal, Webhook Fan-Out + DLQ, Export 5 định dạng,
 * SSE Stream, OpenAPI 3.1 /docs, Prometheus /metrics và giao diện Web dịu mắt.
 */

export const TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1";
const PUBLIC_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../public");
const VALID_COLLECTION_IDS = new Set<string>(TAXII_COLLECTIONS.map((c) => c.id));
const VALID_EXPORT_FORMATS = new Set<ExportFormat>([
  "stix",
  "csv",
  "nginx-deny",
  "dns-rpz",
  "cloudflare-waf",
]);

export interface ThreatExchangeServerOptions {
  port?: number;
  store?: ThreatExchangeStore;
  fanout?: FeedFanoutManager;
  rateLimitMax?: number;
  rateLimitWindowMs?: number;
  disableRateLimit?: boolean;
}

function getClientIp(req: IncomingMessage): string {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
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
  const baseHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
  res.writeHead(statusCode, {
    ...OWASP_SECURITY_HEADERS,
    ...baseHeaders,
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
  mediaType = "application/json; charset=utf-8",
  extraHeaders?: Record<string, string>,
): void {
  sendRaw(req, res, statusCode, mediaType, JSON.stringify(payload), extraHeaders);
}

function extractValueFromStixObject(obj: Record<string, unknown>): string {
  if (typeof obj.x_value === "string" && obj.x_value.trim().length >= 3) {
    return obj.x_value.trim();
  }
  if (typeof obj.pattern === "string") {
    const match = obj.pattern.match(/=\s*'([^']+)'/);
    if (match?.[1]) return match[1].trim();
  }
  if (typeof obj.name === "string" && obj.name.trim().length >= 3) {
    return obj.name.trim();
  }
  return "";
}

function readPublicAsset(fileName: string): string | null {
  try {
    return readFileSync(resolve(PUBLIC_DIR, fileName), "utf8");
  } catch {
    return null;
  }
}

export function createThreatExchangeServer(options: ThreatExchangeServerOptions = {}): {
  server: Server;
  store: ThreatExchangeStore;
  fanout: FeedFanoutManager;
} {
  const port = options.port ?? (Number(process.env.THREAT_EXCHANGE_PORT ?? process.env.PORT ?? 4007) || 4007);
  const store = options.store ?? new ThreatExchangeStore();
  const fanout = options.fanout ?? new FeedFanoutManager();
  const rateLimitMax = options.rateLimitMax ?? (Number(process.env.THREAT_EXCHANGE_RATE_LIMIT || 240) || 240);
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 60_000;
  const rateScope = `taxii-exchange-${port}-${Math.random().toString(36).slice(2, 8)}`;

  const server = createServer(async (req, res) => {
    const startedAt = performance.now();
    const method = (req.method ?? "GET").toUpperCase();
    const url = new URL(req.url ?? "/", `http://localhost:${port}`);
    const pathname = url.pathname;

    res.on("finish", () => {
      fanout.recordHttpRequest(Math.max(0.01, performance.now() - startedAt));
    });

    try {
      // 1. Scanner probe guard (403)
      if (isScannerProbePath(pathname)) {
        sendJson(req, res, 403, { error: "FORBIDDEN_PROBE_PATH", message: "Đường dẫn không được phép truy cập." });
        return;
      }

      // 2. CORS preflight
      if (method === "OPTIONS") {
        const corsHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
        res.writeHead(204, {
          ...OWASP_SECURITY_HEADERS,
          ...corsHeaders,
          "Access-Control-Allow-Headers":
            "Content-Type, Accept, Authorization, X-Exchange-Org, X-Exchange-Key, X-Exchange-Signature",
        });
        res.end();
        return;
      }

      // 3. Rate limiting (skip /health & SSE stream)
      if (!options.disableRateLimit && pathname !== "/health" && pathname !== "/api/exchange/stream") {
        const ip = getClientIp(req);
        const rl = checkRateLimit(ip, {
          bucket: rateScope,
          limit: rateLimitMax,
          windowMs: rateLimitWindowMs,
        });
        if (!rl.allowed) {
          sendJson(
            req,
            res,
            429,
            { error: "RATE_LIMITED", message: "Quá giới hạn tần suất truy vấn Sàn Tình Báo.", retryAfterSec: rl.retryAfterSec },
            "application/json; charset=utf-8",
            { "Retry-After": String(Math.max(1, rl.retryAfterSec)) },
          );
          return;
        }
      }

      // 4. Static Web UI (Warm Calm Light Mode + Soft Dark toggle)
      if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
        const html = readPublicAsset("index.html");
        if (!html) {
          sendJson(req, res, 500, { error: "UI_MISSING", message: "Không tìm thấy public/index.html" });
          return;
        }
        sendRaw(req, res, 200, "text/html; charset=utf-8", html);
        return;
      }
      if (method === "GET" && pathname === "/styles.css") {
        const css = readPublicAsset("styles.css");
        if (!css) {
          sendJson(req, res, 404, { error: "NOT_FOUND" });
          return;
        }
        sendRaw(req, res, 200, "text/css; charset=utf-8", css);
        return;
      }
      if (method === "GET" && pathname === "/app.js") {
        const js = readPublicAsset("app.js");
        if (!js) {
          sendJson(req, res, 404, { error: "NOT_FOUND" });
          return;
        }
        sendRaw(req, res, 200, "application/javascript; charset=utf-8", js);
        return;
      }

      // 5. Ops Endpoints: /health, /metrics, /openapi.json, /docs
      if (method === "GET" && pathname === "/health") {
        sendJson(req, res, 200, {
          status: "ok",
          service: "threat-intel-exchange",
          protocol: "OASIS-TAXII-2.1",
          stixVersion: "2.1",
          port,
          stats: store.getStats(),
          timestamp: new Date().toISOString(),
        });
        return;
      }
      if (method === "GET" && pathname === "/metrics") {
        sendRaw(
          req,
          res,
          200,
          "text/plain; version=0.0.4; charset=utf-8",
          renderExchangePrometheusMetrics(store, fanout),
        );
        return;
      }
      if (method === "GET" && pathname === "/openapi.json") {
        sendJson(req, res, 200, buildExchangeOpenApiSpec(port));
        return;
      }
      if (method === "GET" && pathname === "/docs") {
        sendRaw(req, res, 200, "text/html; charset=utf-8", renderExchangeDocsHtml());
        return;
      }

      // =========================================================================
      // 6. OASIS TAXII 2.1 PROTOCOL ENDPOINTS (application/taxii+json;version=2.1)
      // =========================================================================

      // GET /taxii2/ (Discovery)
      if (method === "GET" && (pathname === "/taxii2/" || pathname === "/taxii2")) {
        sendJson(
          req,
          res,
          200,
          {
            title: "VN National Inter-Bank Anti-Scam Threat Intelligence Exchange",
            description:
              "Sàn trao đổi tình báo chống lừa đảo liên ngân hàng quốc gia chuẩn OASIS TAXII 2.1 / STIX 2.1 tuân thủ Nghị định 13 (mô phỏng).",
            contact: "soc-exchange@trustshield-vn.local",
            default: "/taxii2/api1/",
            api_roots: ["/taxii2/api1/"],
          },
          TAXII_MEDIA_TYPE,
        );
        return;
      }

      // GET /taxii2/api1/ (API Root Metadata)
      if (method === "GET" && (pathname === "/taxii2/api1/" || pathname === "/taxii2/api1")) {
        sendJson(
          req,
          res,
          200,
          {
            title: "VN Banking & Telco Anti-Scam TAXII 2.1 API Root",
            description: "API Root cung cấp 4 bộ sưu tập chỉ báo lừa đảo Việt Nam 2026 kèm cơ chế đồng thuận Byzantine Quorum.",
            versions: [TAXII_MEDIA_TYPE],
            max_content_length: 1_048_576,
          },
          TAXII_MEDIA_TYPE,
        );
        return;
      }

      // GET /taxii2/api1/collections/
      if (method === "GET" && (pathname === "/taxii2/api1/collections/" || pathname === "/taxii2/api1/collections")) {
        sendJson(req, res, 200, { collections: TAXII_COLLECTIONS }, TAXII_MEDIA_TYPE);
        return;
      }

      // Match /taxii2/api1/collections/:id/ and /taxii2/api1/collections/:id/objects/
      const colMatch = pathname.match(/^\/taxii2\/api1\/collections\/([^/]+)(\/objects)?\/?$/);
      if (colMatch) {
        const collectionId = decodeURIComponent(colMatch[1]);
        const isObjectsRoute = Boolean(colMatch[2]);

        if (!VALID_COLLECTION_IDS.has(collectionId)) {
          sendJson(
            req,
            res,
            404,
            { title: "Collection Not Found", description: `Không tìm thấy bộ sưu tập TAXII '${collectionId}'.` },
            TAXII_MEDIA_TYPE,
          );
          return;
        }
        const typedCol = collectionId as ExchangeCollectionId;

        if (!isObjectsRoute && method === "GET") {
          const meta = TAXII_COLLECTIONS.find((c) => c.id === typedCol)!;
          sendJson(req, res, 200, meta, TAXII_MEDIA_TYPE);
          return;
        }

        if (isObjectsRoute && method === "GET") {
          const limitRaw = url.searchParams.get("limit");
          const parsedLimit = limitRaw ? Number.parseInt(limitRaw, 10) : 50;
          const safeLimit = Number.isFinite(parsedLimit) ? Math.max(1, Math.min(200, parsedLimit)) : 50;
          const nextCursor = url.searchParams.get("next") ?? undefined;
          const addedAfter = url.searchParams.get("added_after") ?? undefined;
          const matchType = url.searchParams.get("match[type]") ?? undefined;
          const matchId = url.searchParams.get("match[id]") ?? undefined;

          const listed = store.listIndicators({
            collectionId: typedCol,
            limit: safeLimit,
            nextCursor,
            addedAfter,
            matchType,
            matchId,
          });

          const extraHeaders: Record<string, string> = {};
          if (listed.items.length > 0) {
            extraHeaders["X-TAXII-Date-Added-First"] = listed.items[0].addedAt;
            extraHeaders["X-TAXII-Date-Added-Last"] = listed.items[listed.items.length - 1].addedAt;
          }

          sendJson(
            req,
            res,
            200,
            {
              more: listed.more,
              ...(listed.next ? { next: listed.next } : {}),
              objects: listed.items.map((i) =>
                decorateStixWithVnRetentionPolicy({
                  ...i.stix,
                  x_consensus_status: i.status,
                  x_effective_score: i.effectiveDecayedScore,
                  x_unique_orgs: i.uniqueOrgCount,
                }),
              ),
            },
            TAXII_MEDIA_TYPE,
            extraHeaders,
          );
          return;
        }

        if (isObjectsRoute && method === "POST") {
          const rawBody = await readLimitedBody(req, 1_048_576);
          const bodyObj = parseJsonObjectBody(rawBody);
          const orgId = typeof req.headers["x-exchange-org"] === "string" ? req.headers["x-exchange-org"] : undefined;
          const apiKey = typeof req.headers["x-exchange-key"] === "string" ? req.headers["x-exchange-key"] : undefined;
          const hmacSignature =
            typeof req.headers["x-exchange-signature"] === "string" ? req.headers["x-exchange-signature"] : undefined;

          const member = store.authenticateMember(orgId, apiKey, {
            allowDemoUnauth: false,
            hmacSignature,
            rawBody,
          });

          const objects = bodyObj.objects;
          if (!Array.isArray(objects) || objects.length === 0) {
            throw new ExchangeError(400, "INVALID_STIX_BUNDLE", "TAXII 2.1 POST yêu cầu mảng 'objects' chứa ít nhất 1 STIX 2.1 object.");
          }
          if (objects.length > 100) {
            throw new ExchangeError(400, "BUNDLE_TOO_LARGE", "Tối đa 100 STIX object trong một yêu cầu nạp TAXII.");
          }

          const successes: Array<{ id: string; status: string; score: number }> = [];
          const failures: Array<{ id: string; message: string }> = [];

          for (const rawItem of objects) {
            if (!rawItem || typeof rawItem !== "object" || Array.isArray(rawItem)) {
              failures.push({ id: "unknown", message: "STIX object không phải JSON object hợp lệ." });
              continue;
            }
            const item = rawItem as Record<string, unknown>;
            const val = extractValueFromStixObject(item);
            if (!val) {
              failures.push({ id: String(item.id ?? "unknown"), message: "Không trích xuất được giá trị chỉ báo từ pattern/x_value." });
              continue;
            }

            try {
              const result = store.submitIndicatorOrVote({
                collectionId: typedCol,
                member,
                value: val,
                name: typeof item.name === "string" ? item.name : undefined,
                description: typeof item.description === "string" ? item.description : undefined,
                pattern: typeof item.pattern === "string" ? item.pattern : undefined,
                note: `Nạp qua OASIS TAXII 2.1 từ ${member.name}`,
              });
              successes.push({
                id: result.view.stix.id,
                status: result.view.status,
                score: result.view.effectiveDecayedScore,
              });
              fanout.broadcastSse("quorum_vote", {
                indicatorId: result.view.stix.id,
                collectionId: typedCol,
                maskedDisplay: result.view.stix.x_masked_display,
                orgId: member.orgId,
                orgName: member.name,
                status: result.view.status,
                effectiveDecayedScore: result.view.effectiveDecayedScore,
                uniqueOrgCount: result.view.uniqueOrgCount,
              });
              if (result.newlyConfirmed) {
                await fanout.dispatchConfirmedIndicator(result.view);
              }
            } catch (err) {
              if (err instanceof ExchangeError && err.code === "WHITELIST_IMMUNE") {
                fanout.metrics.whitelistPoisonBlockedTotal += 1;
                fanout.broadcastSse("whitelist_poison_blocked", {
                  orgId: member.orgId,
                  attemptedValue: val,
                  message: err.message,
                });
                throw err; // Hard 403 reject on whitelist poisoning
              }
              if (err instanceof ExchangeError && err.code === "LAW91_ND13_RAW_PII_BLOCKED") {
                throw err; // Hard 422 reject on raw citizen PII leak attempt
              }
              failures.push({
                id: String(item.id ?? val),
                message: err instanceof Error ? err.message : String(err),
              });
            }
          }

          const nowIso = new Date().toISOString();
          const statusId = `status--${sha256HexSync(`${member.orgId}|${nowIso}|${successes.length}`).slice(0, 16)}`;
          sendJson(
            req,
            res,
            202,
            {
              id: statusId,
              status: "complete",
              request_timestamp: nowIso,
              total_count: objects.length,
              success_count: successes.length,
              successes,
              failure_count: failures.length,
              failures,
              pending_count: 0,
            },
            TAXII_MEDIA_TYPE,
          );
          return;
        }
      }

      // =========================================================================
      // 7. EXCHANGE CONSENSUS, DISPUTES, WEBHOOK FAN-OUT, EXPORT & SSE STREAM
      // =========================================================================

      if (method === "GET" && pathname === "/api/v1/taxii/legal-compliance-status") {
        const listed = store.listIndicators({ limit: 200 });
        const compliance = buildTaxiiLegalComplianceStatus({
          indicators: listed.items,
          disputes: store.listDisputes(),
          rawPiiSubmissionsBlocked: store.rawPiiSubmissionsBlocked,
        });
        sendJson(req, res, 200, { ok: true, data: compliance });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/stats") {
        sendJson(req, res, 200, {
          stats: store.getStats(),
          collections: TAXII_COLLECTIONS,
          subscriptionsCount: fanout.listSubscriptions().length,
          dlqCount: fanout.listDlq().length,
          replayedWalCount: store.replayedWalCount,
          corruptWalSkipped: store.corruptWalSkipped,
          auditIntegrity: store.getAuditChain().integrity,
        });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/members") {
        sendJson(req, res, 200, { members: store.listMembers() });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/indicators") {
        const col = url.searchParams.get("collection") ?? undefined;
        const status = url.searchParams.get("status") ?? undefined;
        const search = url.searchParams.get("search") ?? undefined;
        const limitRaw = url.searchParams.get("limit");
        const nextCursor = url.searchParams.get("next") ?? undefined;
        const simAgeDays = Number(url.searchParams.get("simulateAgeDays") ?? "0");
        const nowMs = Number.isFinite(simAgeDays) && simAgeDays > 0 ? Date.now() + simAgeDays * 86_400_000 : Date.now();

        const parsedLimit = limitRaw ? Number.parseInt(limitRaw, 10) : 60;
        const safeLimit = Number.isFinite(parsedLimit) ? Math.max(1, Math.min(200, parsedLimit)) : 60;
        const listed = store.listIndicators({
          collectionId: col && VALID_COLLECTION_IDS.has(col) ? (col as ExchangeCollectionId) : undefined,
          status: status ? (status as ConsensusStatus) : undefined,
          search,
          limit: safeLimit,
          nextCursor,
          nowMs,
        });
        sendJson(req, res, 200, {
          total: listed.total,
          more: listed.more,
          next: listed.next,
          items: listed.items,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/exchange/quorum/vote") {
        const rawBody = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody(rawBody);
        const orgId =
          (typeof body.orgId === "string" ? body.orgId : undefined) ??
          (typeof req.headers["x-exchange-org"] === "string" ? req.headers["x-exchange-org"] : undefined);
        const apiKey =
          (typeof body.apiKey === "string" ? body.apiKey : undefined) ??
          (typeof req.headers["x-exchange-key"] === "string" ? req.headers["x-exchange-key"] : undefined);
        const hmacSignature =
          typeof req.headers["x-exchange-signature"] === "string" ? req.headers["x-exchange-signature"] : undefined;
        const demoMode = body.demoMode === true;

        const member = store.authenticateMember(orgId, apiKey, {
          allowDemoUnauth: demoMode,
          hmacSignature,
          rawBody,
        });

        const collectionId = (typeof body.collectionId === "string" ? body.collectionId : "vn-banking-phishing") as ExchangeCollectionId;
        const value = typeof body.value === "string" ? body.value : "";

        try {
          const result = store.submitIndicatorOrVote({
            collectionId,
            member,
            value,
            name: typeof body.name === "string" ? body.name : undefined,
            description: typeof body.description === "string" ? body.description : undefined,
            pattern: typeof body.pattern === "string" ? body.pattern : undefined,
            note: typeof body.note === "string" ? body.note : undefined,
          });

          fanout.broadcastSse("quorum_vote", {
            indicatorId: result.view.stix.id,
            collectionId: result.view.collectionId,
            maskedDisplay: result.view.stix.x_masked_display,
            orgId: member.orgId,
            orgName: member.name,
            tier: member.tier,
            weight: member.weight,
            status: result.view.status,
            rawWeightedScore: result.view.rawWeightedScore,
            effectiveDecayedScore: result.view.effectiveDecayedScore,
            uniqueOrgCount: result.view.uniqueOrgCount,
          });

          let webhookDeliveries: unknown[] = [];
          if (result.newlyConfirmed) {
            webhookDeliveries = await fanout.dispatchConfirmedIndicator(result.view);
          }

          sendJson(req, res, 200, {
            ok: true,
            indicator: result.view,
            newlyConfirmed: result.newlyConfirmed,
            duplicateVote: result.duplicateVote,
            auditHash: result.auditHash,
            webhookDeliveries,
          });
          return;
        } catch (err) {
          if (err instanceof ExchangeError && err.code === "WHITELIST_IMMUNE") {
            fanout.metrics.whitelistPoisonBlockedTotal += 1;
            fanout.broadcastSse("whitelist_poison_blocked", {
              orgId: member.orgId,
              attemptedValue: value,
              message: err.message,
            });
          }
          throw err;
        }
      }

      if (method === "GET" && pathname === "/api/exchange/disputes") {
        sendJson(req, res, 200, {
          disputes: store.listDisputes(),
          auditIntegrity: store.getAuditChain().integrity,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/exchange/disputes") {
        const rawBody = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody(rawBody);
        const indicatorIdOrValue =
          (typeof body.indicatorIdOrValue === "string" ? body.indicatorIdOrValue : "") ||
          (typeof body.indicatorId === "string" ? body.indicatorId : "") ||
          (typeof body.value === "string" ? body.value : "");
        const submittedBy = typeof body.submittedBy === "string" ? body.submittedBy : "Ngân hàng thành viên";
        const reason = typeof body.reason === "string" ? body.reason : "Yêu cầu xem xét gỡ chặn do báo nhầm.";
        const actionRaw = typeof body.action === "string" ? body.action.toUpperCase() : "UNBLOCK";
        const action: "SUBMIT" | "UNBLOCK" | "REJECT" =
          actionRaw === "SUBMIT" || actionRaw === "REJECT" ? actionRaw : "UNBLOCK";

        const result = store.submitOrResolveDispute({
          indicatorIdOrValue,
          submittedBy,
          reason,
          action,
        });

        fanout.broadcastSse("dispute_resolved", {
          disputeId: result.dispute.disputeId,
          indicatorId: result.dispute.indicatorId,
          indicatorValue: result.dispute.indicatorValue,
          status: result.dispute.status,
          auditHash: result.dispute.auditHash,
        });

        sendJson(req, res, 200, { ok: true, ...result });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/subscriptions") {
        sendJson(req, res, 200, {
          subscriptions: fanout.listSubscriptions(),
          deliveries: fanout.listDeliveryLogs(),
          dlqCount: fanout.listDlq().length,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/exchange/subscriptions") {
        const rawBody = await readLimitedBody(req, 1_048_576);
        const body = parseJsonObjectBody(rawBody);
        const orgId = typeof body.orgId === "string" ? body.orgId : "partner-bank";
        const targetUrl =
          (typeof body.targetUrl === "string" ? body.targetUrl : "") ||
          (typeof body.callbackUrl === "string" ? body.callbackUrl : "");
        const secret = typeof body.secret === "string" ? body.secret : undefined;
        const collections = Array.isArray(body.collections)
          ? (body.collections.filter((c): c is ExchangeCollectionId => typeof c === "string") as ExchangeCollectionId[])
          : undefined;

        const sub = fanout.registerSubscription({ orgId, targetUrl, secret, collections });
        sendJson(req, res, 201, {
          ok: true,
          subscription: {
            subscriptionId: sub.subscriptionId,
            orgId: sub.orgId,
            targetUrl: sub.targetUrl,
            secret: sub.secret, // Trả 1 lần duy nhất lúc đăng ký để khách hàng cấu hình xác minh HMAC
            collections: sub.collections,
            createdAt: sub.createdAt,
          },
        });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/dlq") {
        sendJson(req, res, 200, { dlq: fanout.listDlq(), count: fanout.listDlq().length });
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/export") {
        const formatRaw = (url.searchParams.get("format") ?? "stix").toLowerCase() as ExportFormat;
        if (!VALID_EXPORT_FORMATS.has(formatRaw)) {
          throw new ExchangeError(
            400,
            "UNSUPPORTED_EXPORT_FORMAT",
            `Định dạng export '${formatRaw}' không hỗ trợ. Chọn: stix, csv, nginx-deny, dns-rpz, cloudflare-waf.`,
          );
        }
        const col = url.searchParams.get("collection") ?? undefined;
        const includeAll = url.searchParams.get("all") === "1";
        const download = url.searchParams.get("download") === "1";

        const exported = exportExchangeFeed(store, formatRaw, {
          onlyConfirmed: !includeAll,
          collectionId: col && VALID_COLLECTION_IDS.has(col) ? (col as ExchangeCollectionId) : undefined,
        });

        const extraHeaders: Record<string, string> = {
          "X-Exchange-Export-Count": String(exported.itemCount),
        };
        if (download) {
          extraHeaders["Content-Disposition"] = `attachment; filename="${exported.filename}"`;
        }
        sendRaw(req, res, 200, exported.contentType, exported.body, extraHeaders);
        return;
      }

      if (method === "GET" && pathname === "/api/exchange/stream") {
        const corsHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
        for (const [k, v] of Object.entries({ ...OWASP_SECURITY_HEADERS, ...corsHeaders })) {
          res.setHeader(k, v);
        }
        fanout.attachSseClient(req, res, store);
        return;
      }

      sendJson(req, res, 404, { error: "NOT_FOUND", message: `Không tìm thấy đường dẫn ${method} ${pathname}.` });
    } catch (err) {
      if (err instanceof HttpSecurityError) {
        sendJson(req, res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      if (err instanceof ExchangeError) {
        const media = pathname.startsWith("/taxii2") ? TAXII_MEDIA_TYPE : "application/json; charset=utf-8";
        sendJson(req, res, err.statusCode, { error: err.code, title: err.code, message: err.message, description: err.message }, media);
        return;
      }
      const safe = buildSafeClientError(err);
      sendJson(req, res, safe.statusCode, { error: safe.code, message: safe.message });
    }
  });

  return { server, store, fanout };
}
