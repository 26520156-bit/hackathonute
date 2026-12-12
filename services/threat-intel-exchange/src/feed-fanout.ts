import { createHmac, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { sha256HexSync } from "@hackathon/security-core";
import {
  type ExchangeCollectionId,
  TAXII_COLLECTIONS,
  deterministicUuid,
} from "./stix-seed-120.js";
import {
  ExchangeError,
  type IndicatorView,
  type ThreatExchangeStore,
} from "./quorum-engine.js";
import { decorateStixWithVnRetentionPolicy } from "./legal-retention-policy.js";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Bộ phân phối Feed đa định dạng (STIX 2.1, CSV, NGINX Deny, DNS RPZ, Cloudflare WAF),
 * Webhook Fan-Out ký HMAC-SHA256 kèm Retry Exponential Backoff + Dead Letter Queue (DLQ),
 * SSE Live Stream, Prometheus Metrics và OpenAPI 3.1.0 /docs.
 */

export type ExportFormat = "stix" | "csv" | "nginx-deny" | "dns-rpz" | "cloudflare-waf";

export interface WebhookSubscription {
  subscriptionId: string;
  orgId: string;
  targetUrl: string;
  secret: string;
  collections: ExchangeCollectionId[];
  createdAt: string;
  deliveredCount: number;
  failedCount: number;
}

export interface WebhookDeliveryLog {
  deliveryId: string;
  subscriptionId: string;
  targetUrl: string;
  indicatorId: string;
  attempts: number;
  status: "DELIVERED" | "DLQ";
  httpStatus: number | null;
  signature: string;
  lastError: string | null;
  completedAt: string;
}

export interface DlqEntry {
  dlqId: string;
  subscriptionId: string;
  orgId: string;
  targetUrl: string;
  indicatorId: string;
  attempts: number;
  lastError: string;
  payload: Record<string, unknown>;
  signature: string;
  failedAt: string;
}

export interface ExchangeSseEvent {
  id: string;
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export interface ExchangeMetricsSnapshot {
  requestsTotal: number;
  quorumConfirmationsTotal: number;
  whitelistPoisonBlockedTotal: number;
  webhookSuccessTotal: number;
  webhookDlqTotal: number;
  latencyBuckets: Record<string, number>;
  latencySumMs: number;
  latencyCount: number;
}

function validateWebhookUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new ExchangeError(400, "INVALID_WEBHOOK_URL", "URL webhook không hợp lệ.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ExchangeError(400, "UNSUPPORTED_WEBHOOK_PROTOCOL", "Webhook chỉ hỗ trợ giao thức http:// hoặc https://.");
  }
  const host = parsed.hostname.toLowerCase();
  if (host === "169.254.169.254" || host.startsWith("169.254.") || host === "metadata.google.internal") {
    throw new ExchangeError(403, "BLOCKED_METADATA_TARGET", "Chặn đăng ký webhook tới địa chỉ cloud metadata nội bộ.");
  }
  return parsed;
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function csvEscapeSafe(raw: string): string {
  const str = String(raw ?? "");
  // Chống CSV Formula Injection (=, +, -, @, \t, \r)
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function signWebhookPayload(secret: string, rawJson: string): string {
  return `sha256=${createHmac("sha256", secret).update(rawJson, "utf8").digest("hex")}`;
}

export class FeedFanoutManager {
  private readonly subscriptions = new Map<string, WebhookSubscription>();
  private readonly deliveryLogs: WebhookDeliveryLog[] = [];
  private readonly dlq: DlqEntry[] = [];
  private readonly sseClients = new Set<ServerResponse>();
  private readonly recentEvents: ExchangeSseEvent[] = [];
  private readonly baseBackoffMs: number;
  private readonly maxAttempts: number;
  private readonly webhookTimeoutMs: number;
  private eventSeq = 0;

  public readonly metrics: ExchangeMetricsSnapshot = {
    requestsTotal: 0,
    quorumConfirmationsTotal: 0,
    whitelistPoisonBlockedTotal: 0,
    webhookSuccessTotal: 0,
    webhookDlqTotal: 0,
    latencyBuckets: { "5": 0, "15": 0, "50": 0, "150": 0, "500": 0, "+Inf": 0 },
    latencySumMs: 0,
    latencyCount: 0,
  };

  constructor(options?: { baseBackoffMs?: number; maxAttempts?: number; webhookTimeoutMs?: number }) {
    this.baseBackoffMs = options?.baseBackoffMs ?? 150;
    this.maxAttempts = options?.maxAttempts ?? 3;
    this.webhookTimeoutMs = options?.webhookTimeoutMs ?? 1500;
  }

  recordHttpRequest(durationMs: number): void {
    this.metrics.requestsTotal += 1;
    this.metrics.latencyCount += 1;
    this.metrics.latencySumMs += durationMs;
    const thresholds = [5, 15, 50, 150, 500];
    for (const t of thresholds) {
      if (durationMs <= t) {
        this.metrics.latencyBuckets[String(t)] += 1;
      }
    }
    this.metrics.latencyBuckets["+Inf"] += 1;
  }

  registerSubscription(params: {
    orgId: string;
    targetUrl: string;
    secret?: string;
    collections?: ExchangeCollectionId[];
  }): WebhookSubscription {
    const parsed = validateWebhookUrl(params.targetUrl);
    const validCols = new Set(TAXII_COLLECTIONS.map((c) => c.id));
    const collections: ExchangeCollectionId[] =
      Array.isArray(params.collections) && params.collections.length > 0
        ? params.collections.filter((c): c is ExchangeCollectionId => validCols.has(c))
        : TAXII_COLLECTIONS.map((c) => c.id);

    const subscriptionId = `SUB-${randomBytes(5).toString("hex").toUpperCase()}`;
    const secret =
      typeof params.secret === "string" && params.secret.trim().length >= 8
        ? params.secret.trim()
        : `whsec_${randomBytes(18).toString("hex")}`;

    const sub: WebhookSubscription = {
      subscriptionId,
      orgId: params.orgId.trim().toLowerCase() || "partner-bank",
      targetUrl: parsed.toString(),
      secret,
      collections,
      createdAt: new Date().toISOString(),
      deliveredCount: 0,
      failedCount: 0,
    };
    this.subscriptions.set(subscriptionId, sub);
    return sub;
  }

  listSubscriptions(): Array<Omit<WebhookSubscription, "secret"> & { secretPreview: string }> {
    return Array.from(this.subscriptions.values()).map(({ secret, ...rest }) => ({
      ...rest,
      secretPreview: `${secret.slice(0, 6)}***${secret.slice(-4)}`,
    }));
  }

  listDlq(): DlqEntry[] {
    return [...this.dlq].reverse();
  }

  listDeliveryLogs(): WebhookDeliveryLog[] {
    return [...this.deliveryLogs].reverse().slice(0, 100);
  }

  broadcastSse(type: string, data: Record<string, unknown>): ExchangeSseEvent {
    this.eventSeq += 1;
    const evt: ExchangeSseEvent = {
      id: `evt-${Date.now()}-${this.eventSeq}`,
      type,
      timestamp: new Date().toISOString(),
      data,
    };
    this.recentEvents.push(evt);
    if (this.recentEvents.length > 40) {
      this.recentEvents.shift();
    }
    const frame = `id: ${evt.id}\nevent: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(frame);
      } catch {
        this.sseClients.delete(client);
      }
    }
    return evt;
  }

  attachSseClient(req: IncomingMessage, res: ServerResponse, store: ThreatExchangeStore): void {
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });

    this.sseClients.add(res);
    const snapshot = {
      id: `snap-${Date.now()}`,
      type: "snapshot",
      timestamp: new Date().toISOString(),
      data: {
        stats: store.getStats(),
        recentEvents: this.recentEvents.slice(-10),
        activeSubscribers: this.subscriptions.size,
      },
    };
    res.write(`event: snapshot\ndata: ${JSON.stringify(snapshot)}\n\n`);

    const timer = setInterval(() => {
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(timer);
        this.sseClients.delete(res);
      }
    }, 20_000);
    timer.unref();

    req.on("close", () => {
      clearInterval(timer);
      this.sseClients.delete(res);
    });
  }

  closeAllSse(): void {
    for (const client of this.sseClients) {
      try {
        client.end();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
  }

  /**
   * Đẩy Webhook ký HMAC-SHA256 (X-Exchange-Signature) tới toàn bộ tổ chức đăng ký
   * khi chỉ báo đạt ngưỡng CONFIRMED_MALICIOUS. Tự động Retry Exponential Backoff -> DLQ nếu thất bại.
   */
  async dispatchConfirmedIndicator(view: IndicatorView): Promise<WebhookDeliveryLog[]> {
    this.metrics.quorumConfirmationsTotal += 1;
    this.broadcastSse("indicator_confirmed", {
      indicatorId: view.stix.id,
      collectionId: view.collectionId,
      maskedDisplay: view.stix.x_masked_display,
      status: view.status,
      effectiveDecayedScore: view.effectiveDecayedScore,
      uniqueOrgCount: view.uniqueOrgCount,
      votes: view.votes.map((v) => ({ orgId: v.orgId, orgName: v.orgName, weight: v.weight })),
    });

    const targets = Array.from(this.subscriptions.values()).filter((s) =>
      s.collections.includes(view.collectionId),
    );
    if (targets.length === 0) return [];

    const payload: Record<string, unknown> = {
      event: "INDICATOR_CONFIRMED_MALICIOUS",
      exchange: "VN-National-Threat-Intel-Exchange-TAXII21",
      dispatchedAt: new Date().toISOString(),
      indicator: {
        id: view.stix.id,
        collectionId: view.collectionId,
        pattern: view.stix.pattern,
        maskedDisplay: view.stix.x_masked_display,
        status: view.status,
        effectiveDecayedScore: view.effectiveDecayedScore,
        uniqueOrgCount: view.uniqueOrgCount,
      },
      stixObject: view.stix,
    };
    const rawJson = JSON.stringify(payload);

    const results = await Promise.all(
      targets.map((sub) => this.deliverWithRetry(sub, view.stix.id, payload, rawJson)),
    );
    return results;
  }

  private async deliverWithRetry(
    sub: WebhookSubscription,
    indicatorId: string,
    payload: Record<string, unknown>,
    rawJson: string,
  ): Promise<WebhookDeliveryLog> {
    const signature = signWebhookPayload(sub.secret, rawJson);
    const deliveryId = `DLV-${randomBytes(5).toString("hex").toUpperCase()}`;
    let lastError = "Unknown webhook delivery error";
    let lastStatus: number | null = null;

    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), this.webhookTimeoutMs);
      try {
        const response = await fetch(sub.targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "X-Exchange-Signature": signature,
            "X-Exchange-Event": "INDICATOR_CONFIRMED_MALICIOUS",
            "X-Exchange-Delivery": deliveryId,
            "X-Exchange-Attempt": String(attempt),
          },
          body: rawJson,
          signal: controller.signal,
        });
        clearTimeout(timeout);
        lastStatus = response.status;
        if (response.ok) {
          sub.deliveredCount += 1;
          this.metrics.webhookSuccessTotal += 1;
          const log: WebhookDeliveryLog = {
            deliveryId,
            subscriptionId: sub.subscriptionId,
            targetUrl: sub.targetUrl,
            indicatorId,
            attempts: attempt,
            status: "DELIVERED",
            httpStatus: response.status,
            signature,
            lastError: null,
            completedAt: new Date().toISOString(),
          };
          this.deliveryLogs.push(log);
          this.broadcastSse("webhook_delivered", {
            deliveryId,
            subscriptionId: sub.subscriptionId,
            attempts: attempt,
            httpStatus: response.status,
          });
          return log;
        }
        lastError = `HTTP ${response.status} từ endpoint nhận webhook`;
      } catch (err) {
        clearTimeout(timeout);
        lastError = err instanceof Error ? err.message : String(err);
      }

      if (attempt < this.maxAttempts) {
        // Exponential Backoff: base * 2^(attempt - 1)
        const delay = this.baseBackoffMs * Math.pow(2, attempt - 1);
        await sleepMs(delay);
      }
    }

    // Đẩy vào Dead Letter Queue (DLQ) sau khi hết lượt thử lại
    sub.failedCount += 1;
    this.metrics.webhookDlqTotal += 1;
    const failedAt = new Date().toISOString();
    const dlqEntry: DlqEntry = {
      dlqId: `DLQ-${sha256HexSync(`${deliveryId}|${failedAt}`).slice(0, 10).toUpperCase()}`,
      subscriptionId: sub.subscriptionId,
      orgId: sub.orgId,
      targetUrl: sub.targetUrl,
      indicatorId,
      attempts: this.maxAttempts,
      lastError,
      payload,
      signature,
      failedAt,
    };
    this.dlq.push(dlqEntry);

    const log: WebhookDeliveryLog = {
      deliveryId,
      subscriptionId: sub.subscriptionId,
      targetUrl: sub.targetUrl,
      indicatorId,
      attempts: this.maxAttempts,
      status: "DLQ",
      httpStatus: lastStatus,
      signature,
      lastError,
      completedAt: failedAt,
    };
    this.deliveryLogs.push(log);
    this.broadcastSse("webhook_dlq", {
      dlqId: dlqEntry.dlqId,
      subscriptionId: sub.subscriptionId,
      attempts: this.maxAttempts,
      lastError,
    });
    return log;
  }
}

export function exportExchangeFeed(
  store: ThreatExchangeStore,
  format: ExportFormat,
  options?: { onlyConfirmed?: boolean; collectionId?: ExchangeCollectionId },
): { contentType: string; filename: string; body: string; itemCount: number } {
  const onlyConfirmed = options?.onlyConfirmed ?? true;
  const listed = store.listIndicators({
    collectionId: options?.collectionId,
    status: onlyConfirmed ? "CONFIRMED_MALICIOUS" : undefined,
    limit: 200,
  });
  const items = listed.items;
  const generatedAt = new Date().toISOString();

  if (format === "stix") {
    const bundle = {
      type: "bundle",
      id: deterministicUuid("bundle", `exchange-export:${items.length}:${options?.collectionId ?? "all"}`),
      spec_version: "2.1",
      objects: items.map((i) =>
        decorateStixWithVnRetentionPolicy({
          ...i.stix,
          x_consensus_status: i.status,
          x_effective_score: i.effectiveDecayedScore,
          x_unique_orgs: i.uniqueOrgCount,
        }),
      ),
    };
    return {
      contentType: "application/stix+json;version=2.1",
      filename: "vn-threat-exchange-stix21.json",
      body: JSON.stringify(bundle, null, 2),
      itemCount: items.length,
    };
  }

  if (format === "csv") {
    const header = "indicator_id,collection,kind,value,masked_display,status,effective_score,org_count,last_confirmed_at";
    const rows = items.map((i) =>
      [
        i.stix.id,
        i.collectionId,
        i.stix.x_indicator_kind,
        i.stix.x_value,
        i.stix.x_masked_display,
        i.status,
        i.effectiveDecayedScore.toFixed(4),
        String(i.uniqueOrgCount),
        i.lastConfirmedAt,
      ]
        .map(csvEscapeSafe)
        .join(","),
    );
    return {
      contentType: "text/csv; charset=utf-8",
      filename: "vn-threat-exchange.csv",
      body: [header, ...rows].join("\n"),
      itemCount: items.length,
    };
  }

  // Trích xuất tập tên miền hợp lệ cho NGINX / DNS RPZ / Cloudflare WAF
  const domainSet = new Set<string>();
  for (const i of items) {
    if (i.stix.x_indicator_kind === "domain") {
      const clean = i.stix.x_value.trim().toLowerCase();
      if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(clean)) {
        domainSet.add(clean);
      }
    } else if (i.stix.x_indicator_kind === "url") {
      try {
        const host = new URL(i.stix.x_value).hostname.toLowerCase();
        if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)) {
          domainSet.add(host);
        }
      } catch {
        // ignore invalid URL
      }
    }
  }
  const domains = Array.from(domainSet).sort();

  if (format === "nginx-deny") {
    const lines = [
      `# VN National Threat Intel Exchange (TAXII 2.1) — NGINX Blocklist`,
      `# Generated: ${generatedAt} | Confirmed Domains: ${domains.length}`,
      `map $http_host $vn_threat_exchange_blocked {`,
      `    default 0;`,
      ...domains.map((d) => `    ~*(^|\\.)${d.replace(/\./g, "\\.")}$ 1;`),
      `}`,
      ``,
      `# Usage inside server {} block:`,
      `# if ($vn_threat_exchange_blocked) { return 403 "Blocked by VN Threat Exchange"; }`,
    ];
    return {
      contentType: "text/plain; charset=utf-8",
      filename: "vn-threat-exchange-nginx-deny.conf",
      body: lines.join("\n"),
      itemCount: domains.length,
    };
  }

  if (format === "dns-rpz") {
    const serial = generatedAt.replace(/[-:TZ.]/g, "").slice(0, 10);
    const lines = [
      `; VN National Threat Intel Exchange (TAXII 2.1) — BIND9 DNS RPZ Zone`,
      `; Generated: ${generatedAt} | Confirmed Domains: ${domains.length}`,
      `$TTL 300`,
      `@ IN SOA rpz.vn-threat-exchange.local. soc.vn-threat-exchange.local. (${serial} 900 300 86400 300)`,
      `  IN NS localhost.`,
      ``,
      ...domains.flatMap((d) => [`${d} IN CNAME .`, `*.${d} IN CNAME .`]),
    ];
    return {
      contentType: "text/plain; charset=utf-8",
      filename: "vn-threat-exchange.rpz.zone",
      body: lines.join("\n"),
      itemCount: domains.length,
    };
  }

  // cloudflare-waf
  const quoted = domains.map((d) => `"${d}"`).join(" ");
  const wafPayload = {
    schema: "cloudflare-waf-ruleset/v1",
    generatedAt,
    description: "VN National Threat Intel Exchange — Confirmed Phishing & Malware Domains",
    domainCount: domains.length,
    rules: [
      {
        action: "block",
        description: "Block confirmed VN banking phishing & malware domains from TAXII 2.1 Exchange",
        enabled: true,
        expression: domains.length > 0 ? `(http.host in {${quoted}})` : `(http.host eq "never-match.invalid")`,
      },
    ],
  };
  return {
    contentType: "application/json; charset=utf-8",
    filename: "vn-threat-exchange-cloudflare-waf.json",
    body: JSON.stringify(wafPayload, null, 2),
    itemCount: domains.length,
  };
}

export function renderExchangePrometheusMetrics(
  store: ThreatExchangeStore,
  fanout: FeedFanoutManager,
): string {
  const stats = store.getStats();
  const mem = process.memoryUsage();
  const m = fanout.metrics;

  const lines: string[] = [
    "# HELP exchange_requests_total Total HTTP requests handled by Threat Intel Exchange (:4007).",
    "# TYPE exchange_requests_total counter",
    `exchange_requests_total ${m.requestsTotal}`,
    "# HELP exchange_indicators_total Current total indicators in TAXII 2.1 store.",
    "# TYPE exchange_indicators_total gauge",
    `exchange_indicators_total ${stats.totalIndicators}`,
    "# HELP exchange_indicators_by_status Indicators grouped by Byzantine Quorum consensus status.",
    "# TYPE exchange_indicators_by_status gauge",
    ...Object.entries(stats.byStatus).map(([status, count]) => `exchange_indicators_by_status{status="${status}"} ${count}`),
    "# HELP exchange_indicators_by_collection Indicators grouped by TAXII 2.1 collection.",
    "# TYPE exchange_indicators_by_collection gauge",
    ...Object.entries(stats.byCollection).map(([col, count]) => `exchange_indicators_by_collection{collection="${col}"} ${count}`),
    "# HELP exchange_quorum_confirmations_total Total indicators promoted to CONFIRMED_MALICIOUS via Quorum.",
    "# TYPE exchange_quorum_confirmations_total counter",
    `exchange_quorum_confirmations_total ${m.quorumConfirmationsTotal}`,
    "# HELP exchange_whitelist_poison_blocked_total Total attempts to poison Official VN Bank/Gov Whitelist blocked.",
    "# TYPE exchange_whitelist_poison_blocked_total counter",
    `exchange_whitelist_poison_blocked_total ${m.whitelistPoisonBlockedTotal}`,
    "# HELP exchange_webhook_deliveries_total Webhook fan-out deliveries by outcome.",
    "# TYPE exchange_webhook_deliveries_total counter",
    `exchange_webhook_deliveries_total{outcome="success"} ${m.webhookSuccessTotal}`,
    `exchange_webhook_deliveries_total{outcome="dlq"} ${m.webhookDlqTotal}`,
    "# HELP exchange_audit_chain_valid SHA-256 tamper-evident audit chain integrity (1=valid, 0=broken).",
    "# TYPE exchange_audit_chain_valid gauge",
    `exchange_audit_chain_valid ${stats.auditIntegrityOk ? 1 : 0}`,
    "# HELP exchange_request_duration_ms HTTP request latency histogram in milliseconds.",
    "# TYPE exchange_request_duration_ms histogram",
    ...Object.entries(m.latencyBuckets).map(([le, c]) => `exchange_request_duration_ms_bucket{le="${le}"} ${c}`),
    `exchange_request_duration_ms_sum ${m.latencySumMs.toFixed(2)}`,
    `exchange_request_duration_ms_count ${m.latencyCount}`,
    "# HELP process_resident_memory_bytes Resident set size in bytes.",
    "# TYPE process_resident_memory_bytes gauge",
    `process_resident_memory_bytes ${mem.rss}`,
  ];
  return `${lines.join("\n")}\n`;
}

export function buildExchangeOpenApiSpec(port: number): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "VN National Inter-Bank Threat Intelligence Exchange (OASIS TAXII 2.1 / STIX 2.1)",
      version: "1.0.0",
      description:
        "Sàn trao đổi tình báo chống lừa đảo liên ngân hàng chuẩn OASIS TAXII 2.1 / STIX 2.1 tích hợp Byzantine-Resistant Weighted Quorum Consensus, Official Whitelist Immunity, 30-Day Exponential Time-Decay, Dispute Appeal SHA-256 và Webhook Fan-Out HMAC-SHA256 + DLQ.",
    },
    servers: [{ url: `http://localhost:${port}`, description: "Local Threat Intel Exchange (:4007)" }],
    paths: {
      "/taxii2/": {
        get: {
          summary: "TAXII 2.1 Server Discovery",
          responses: { "200": { description: "TAXII Discovery Resource (application/taxii+json;version=2.1)" } },
        },
      },
      "/taxii2/api1/": {
        get: {
          summary: "TAXII 2.1 API Root Metadata",
          responses: { "200": { description: "API Root Resource" } },
        },
      },
      "/taxii2/api1/collections/": {
        get: {
          summary: "List 4 VN TAXII 2.1 Threat Collections",
          responses: { "200": { description: "Collections Resource" } },
        },
      },
      "/taxii2/api1/collections/{id}/objects/": {
        get: {
          summary: "Paginated STIX 2.1 Objects with added_after, match[type], limit, next cursor",
          parameters: [
            { name: "id", in: "path", required: true, schema: { type: "string" } },
            { name: "limit", in: "query", schema: { type: "integer" } },
            { name: "next", in: "query", schema: { type: "string" } },
            { name: "added_after", in: "query", schema: { type: "string", format: "date-time" } },
            { name: "match[type]", in: "query", schema: { type: "string" } },
          ],
          responses: { "200": { description: "TAXII Envelope containing STIX 2.1 objects" } },
        },
        post: {
          summary: "Submit STIX 2.1 Bundle (Member scrypt / HMAC auth, Whitelist Immunity, Crash-Safe WAL)",
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: {
            "202": { description: "TAXII 2.1 Status Resource" },
            "401": { description: "Unauthorized member key or HMAC signature" },
            "403": { description: "Official Whitelist Immunity rejected poisoning attempt" },
          },
        },
      },
      "/api/exchange/quorum/vote": {
        post: {
          summary: "Submit indicator or cast Byzantine Quorum consensus vote",
          responses: { "200": { description: "Updated IndicatorView & quorum transition state" } },
        },
      },
      "/api/exchange/disputes": {
        get: { summary: "List dispute appeals", responses: { "200": { description: "Dispute records" } } },
        post: { summary: "Submit or resolve false-positive dispute appeal with SHA-256 audit", responses: { "200": { description: "Dispute resolution" } } },
      },
      "/api/exchange/subscriptions": {
        get: { summary: "List Webhook Fan-Out subscribers", responses: { "200": { description: "Subscriptions" } } },
        post: { summary: "Register HMAC-SHA256 Webhook subscriber with retry + DLQ", responses: { "201": { description: "Created subscription" } } },
      },
      "/api/exchange/export": {
        get: {
          summary: "Export confirmed blocklist in stix, csv, nginx-deny, dns-rpz, or cloudflare-waf format",
          parameters: [{ name: "format", in: "query", schema: { enum: ["stix", "csv", "nginx-deny", "dns-rpz", "cloudflare-waf"] } }],
          responses: { "200": { description: "Exported feed payload" } },
        },
      },
      "/api/exchange/stream": {
        get: { summary: "Real-time Server-Sent Events (SSE) consensus & fan-out stream", responses: { "200": { description: "SSE event stream" } } },
      },
      "/metrics": {
        get: { summary: "Prometheus Text Exposition metrics", responses: { "200": { description: "Prometheus metrics" } } },
      },
      "/api/v1/taxii/legal-compliance-status": {
        get: { summary: "Public Law 91/2025 (ND13) PII Scrubber, VN_LOCALIZATION_ND53 & 72h Dispute SLA status", responses: { "200": { description: "Compliance status" } } },
      },
      "/health": {
        get: { summary: "Service healthcheck", responses: { "200": { description: "Healthy status" } } },
      },
    },
  };
}

export function renderExchangeDocsHtml(): string {
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>API Docs — Sàn Tình Báo Liên Ngân Hàng TAXII 2.1 (:4007)</title>
  <style>
    :root { --bg:#F6F7F9; --surface:#FFFFFF; --border:#E5E7EB; --ink:#111827; --muted:#4B5563; --accent:#1E4F8F; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }
    .wrap { max-width:980px; margin:0 auto; padding:28px 20px 56px; }
    .hdr { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:24px; }
    h1 { margin:0; font-size:22px; font-weight:600; }
    .sub { color:var(--muted); font-size:14px; margin-top:4px; }
    .btn { display:inline-block; padding:8px 14px; border-radius:8px; border:1px solid var(--border); background:var(--surface); color:var(--accent); text-decoration:none; font-size:13px; font-weight:500; cursor:pointer; }
    .btn:hover { background:#EEF3FA; }
    .card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:16px 18px; margin-bottom:14px; }
    .row { display:flex; align-items:center; gap:10px; flex-wrap:wrap; }
    .method { font-family:ui-monospace,Consolas,monospace; font-size:12px; font-weight:600; padding:3px 8px; border-radius:6px; background:#EEF3FA; color:var(--accent); }
    .method.post { background:#FEF3C7; color:#92400E; }
    .path { font-family:ui-monospace,Consolas,monospace; font-size:13px; font-weight:600; }
    .desc { color:var(--muted); font-size:13px; margin:6px 0 0; }
    pre { background:#F9FAFB; border:1px solid var(--border); border-radius:8px; padding:12px; font-size:12px; overflow:auto; max-height:280px; margin-top:12px; display:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hdr">
      <div>
        <h1>OASIS TAXII 2.1 &amp; Threat Exchange API Explorer</h1>
        <div class="sub">Đặc tả OpenAPI 3.1.0 — Cổng 4007 · Dữ liệu mô phỏng tuân thủ Nghị định 13</div>
      </div>
      <div class="row">
        <a class="btn" href="/">← Mở Giao diện Sàn Tình Báo</a>
        <a class="btn" href="/openapi.json" target="_blank">Tải openapi.json</a>
        <a class="btn" href="/metrics" target="_blank">Prometheus /metrics</a>
      </div>
    </div>
    <div id="endpoints"></div>
  </div>
  <script>
    const list = [
      ["GET", "/taxii2/", "Khám phá máy chủ chuẩn OASIS TAXII 2.1 (Discovery)"],
      ["GET", "/taxii2/api1/", "Thông tin API Root TAXII 2.1"],
      ["GET", "/taxii2/api1/collections/", "Danh sách 4 bộ sưu tập chỉ báo Việt Nam 2026"],
      ["GET", "/taxii2/api1/collections/vn-banking-phishing/objects/?limit=5", "Lấy gói STIX 2.1 có phân trang cursor"],
      ["GET", "/api/exchange/stats", "Thống kê tổng hợp đồng thuận Byzantine Quorum & chuỗi kiểm toán SHA-256"],
      ["GET", "/api/exchange/export?format=nginx-deny", "Xuất danh sách chặn trực tiếp cho NGINX"],
      ["GET", "/api/exchange/export?format=dns-rpz", "Xuất DNS Response Policy Zone (BIND9)"],
      ["GET", "/api/exchange/export?format=cloudflare-waf", "Xuất bộ luật Cloudflare WAF JSON"],
      ["GET", "/metrics", "Chỉ số giám sát Prometheus Text Exposition"]
    ];
    const root = document.getElementById("endpoints");
    list.forEach(([m, p, d], idx) => {
      const card = document.createElement("div");
      card.className = "card";
      card.innerHTML = '<div class="row"><span class="method">' + m + '</span><span class="path">' + p + '</span><button class="btn" style="margin-left:auto" data-url="' + p + '" data-idx="' + idx + '">Chạy thử</button></div><div class="desc">' + d + '</div><pre id="out-' + idx + '"></pre>';
      root.appendChild(card);
    });
    root.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-url]");
      if (!btn) return;
      const out = document.getElementById("out-" + btn.dataset.idx);
      out.style.display = "block";
      out.textContent = "Đang gọi " + btn.dataset.url + "...";
      try {
        const res = await fetch(btn.dataset.url, { headers: { Accept: "application/taxii+json;version=2.1, application/json" } });
        const txt = await res.text();
        out.textContent = "HTTP " + res.status + " (" + (res.headers.get("content-type") || "") + ")\\n\\n" + txt.slice(0, 4000);
      } catch (err) {
        out.textContent = "Lỗi: " + err.message;
      }
    });
  </script>
</body>
</html>`;
}
