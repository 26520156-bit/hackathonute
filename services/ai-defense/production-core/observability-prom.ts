import { randomBytes } from "node:crypto";

/**
 * OBSERVABILITY CHUẨN PRODUCTION: PROMETHEUS /metrics & W3C DISTRIBUTED TRACING (traceparent)
 *  - Xuất Prometheus Text Exposition Format v0.0.4 (# HELP, # TYPE, counters, histogram buckets)
 *  - Hỗ trợ W3C Trace Context (traceparent: 00-<traceId>-<spanId>-01) trên mọi request/response.
 */

const HISTOGRAM_BUCKETS_SEC = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1] as const;

const startedAtMs = Date.now();

const requestCounters = new Map<string, number>(); // route|verdict|tenant -> count
const attackCounters = new Map<string, number>(); // attackType|riskLevel -> count
const providerFailoverCounters = new Map<string, number>(); // from|to -> count
const soarAlertCounters = new Map<string, number>(); // channel|status -> count

let piiRedactedTotal = 0;
let streamKillSwitchTotal = 0;
let documentFilesScannedTotal = 0;

const latencyBucketCounts: number[] = new Array(HISTOGRAM_BUCKETS_SEC.length + 1).fill(0);
let latencySumSeconds = 0;
let latencySampleCount = 0;

export interface W3cTraceContext {
  traceparent: string;
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  sampled: boolean;
}

const TRACEPARENT_REGEX = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ZERO_TRACE_ID = "00000000000000000000000000000000";
const ZERO_SPAN_ID = "0000000000000000";

function escapePromLabel(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

function normalizeRouteLabel(rawPath: string): string {
  const clean = rawPath.split("?")[0] || "/";
  return clean.length > 80 ? clean.slice(0, 80) : clean;
}

/**
 * Phân tích W3C `traceparent` đầu vào hoặc khởi tạo chuỗi trace mới tuân thủ W3C Trace Context Level 1.
 */
export function resolveOrCreateTraceparent(
  incomingHeader: string | string[] | undefined,
): W3cTraceContext {
  const raw = Array.isArray(incomingHeader) ? incomingHeader[0] : incomingHeader;
  const trimmed = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  const match = TRACEPARENT_REGEX.exec(trimmed);

  const spanId = randomBytes(8).toString("hex");
  if (match && match[1] !== ZERO_TRACE_ID && match[2] !== ZERO_SPAN_ID) {
    const traceId = match[1];
    const parentSpanId = match[2];
    const flags = match[3];
    return {
      traceparent: `00-${traceId}-${spanId}-${flags}`,
      traceId,
      spanId,
      parentSpanId,
      sampled: (parseInt(flags, 16) & 1) === 1,
    };
  }

  const traceId = randomBytes(16).toString("hex");
  return {
    traceparent: `00-${traceId}-${spanId}-01`,
    traceId,
    spanId,
    parentSpanId: null,
    sampled: true,
  };
}

export function observePromRequest(params: {
  route: string;
  verdict?: string;
  tenant?: string;
  latencyMs: number;
}): void {
  const route = normalizeRouteLabel(params.route);
  const verdict = (params.verdict || "OK").toUpperCase();
  const tenant = (params.tenant || "default").slice(0, 48);
  const key = `${route}|${verdict}|${tenant}`;
  requestCounters.set(key, (requestCounters.get(key) ?? 0) + 1);

  const sec = Math.max(0, params.latencyMs / 1000);
  if (Number.isFinite(sec)) {
    latencySumSeconds += sec;
    latencySampleCount += 1;
    let placed = false;
    for (let i = 0; i < HISTOGRAM_BUCKETS_SEC.length; i += 1) {
      if (sec <= HISTOGRAM_BUCKETS_SEC[i]) {
        latencyBucketCounts[i] += 1;
        placed = true;
        break;
      }
    }
    if (!placed) {
      latencyBucketCounts[HISTOGRAM_BUCKETS_SEC.length] += 1;
    }
  }
}

export function observePromAttack(attackType: string, riskLevel: string): void {
  if (!attackType || attackType === "NONE") return;
  const key = `${attackType.toUpperCase()}|${riskLevel.toUpperCase()}`;
  attackCounters.set(key, (attackCounters.get(key) ?? 0) + 1);
}

export function observePromPiiRedacted(count: number): void {
  if (Number.isFinite(count) && count > 0) {
    piiRedactedTotal += Math.round(count);
  }
}

export function observePromStreamKillSwitch(count = 1): void {
  if (Number.isFinite(count) && count > 0) {
    streamKillSwitchTotal += Math.round(count);
  }
}

export function observePromProviderFailover(fromProvider: string, toProvider: string): void {
  const key = `${fromProvider}|${toProvider}`;
  providerFailoverCounters.set(key, (providerFailoverCounters.get(key) ?? 0) + 1);
}

export function observePromSoarAlert(channel: string, status: string): void {
  const key = `${channel.toLowerCase()}|${status.toLowerCase()}`;
  soarAlertCounters.set(key, (soarAlertCounters.get(key) ?? 0) + 1);
}

export function observePromDocumentScanned(count = 1): void {
  if (Number.isFinite(count) && count > 0) {
    documentFilesScannedTotal += Math.round(count);
  }
}

export function getStreamKillSwitchCount(): number {
  return streamKillSwitchTotal;
}

/**
 * Kết xuất văn bản Prometheus Text Exposition Format v0.0.4 cho route `GET /metrics`.
 */
export function renderPrometheusMetrics(): string {
  const lines: string[] = [];
  const mem = process.memoryUsage();
  const uptimeSec = Number(((Date.now() - startedAtMs) / 1000).toFixed(2));

  lines.push("# HELP aid_requests_total Total HTTP requests processed by AI Defense Gateway.");
  lines.push("# TYPE aid_requests_total counter");
  if (requestCounters.size === 0) {
    lines.push('aid_requests_total{route="/health",verdict="OK",tenant="default"} 0');
  } else {
    for (const [key, count] of requestCounters.entries()) {
      const [route, verdict, tenant] = key.split("|");
      lines.push(
        `aid_requests_total{route="${escapePromLabel(route)}",verdict="${escapePromLabel(verdict)}",tenant="${escapePromLabel(tenant)}"} ${count}`,
      );
    }
  }

  lines.push("# HELP aid_attacks_detected_total Total AI security attacks detected by OWASP/MITRE category.");
  lines.push("# TYPE aid_attacks_detected_total counter");
  if (attackCounters.size === 0) {
    lines.push('aid_attacks_detected_total{attack_type="NONE",risk_level="SAFE"} 0');
  } else {
    for (const [key, count] of attackCounters.entries()) {
      const [attackType, riskLevel] = key.split("|");
      lines.push(
        `aid_attacks_detected_total{attack_type="${escapePromLabel(attackType)}",risk_level="${escapePromLabel(riskLevel)}"} ${count}`,
      );
    }
  }

  lines.push("# HELP aid_pii_redacted_total Total PII & Decree 13/2023 sensitive entities redacted.");
  lines.push("# TYPE aid_pii_redacted_total counter");
  lines.push(`aid_pii_redacted_total ${piiRedactedTotal}`);

  lines.push("# HELP aid_stream_killswitch_total Total SSE LLM streams terminated mid-stream by Security Kill-Switch.");
  lines.push("# TYPE aid_stream_killswitch_total counter");
  lines.push(`aid_stream_killswitch_total ${streamKillSwitchTotal}`);

  lines.push("# HELP aid_documents_scanned_total Total binary/structured files scanned by real document DLP parser.");
  lines.push("# TYPE aid_documents_scanned_total counter");
  lines.push(`aid_documents_scanned_total ${documentFilesScannedTotal}`);

  lines.push("# HELP aid_provider_failovers_total Total upstream LLM provider failover transitions.");
  lines.push("# TYPE aid_provider_failovers_total counter");
  if (providerFailoverCounters.size === 0) {
    lines.push('aid_provider_failovers_total{from="none",to="offline-safe"} 0');
  } else {
    for (const [key, count] of providerFailoverCounters.entries()) {
      const [fromP, toP] = key.split("|");
      lines.push(
        `aid_provider_failovers_total{from="${escapePromLabel(fromP)}",to="${escapePromLabel(toP)}"} ${count}`,
      );
    }
  }

  lines.push("# HELP aid_soar_alerts_total Total SOAR incident notifications by channel and delivery status.");
  lines.push("# TYPE aid_soar_alerts_total counter");
  if (soarAlertCounters.size === 0) {
    lines.push('aid_soar_alerts_total{channel="generic",status="dry_run"} 0');
  } else {
    for (const [key, count] of soarAlertCounters.entries()) {
      const [channel, status] = key.split("|");
      lines.push(
        `aid_soar_alerts_total{channel="${escapePromLabel(channel)}",status="${escapePromLabel(status)}"} ${count}`,
      );
    }
  }

  lines.push("# HELP aid_request_duration_seconds Latency distribution of AI Defense Gateway requests in seconds.");
  lines.push("# TYPE aid_request_duration_seconds histogram");
  let cumulative = 0;
  for (let i = 0; i < HISTOGRAM_BUCKETS_SEC.length; i += 1) {
    cumulative += latencyBucketCounts[i];
    lines.push(`aid_request_duration_seconds_bucket{le="${HISTOGRAM_BUCKETS_SEC[i]}"} ${cumulative}`);
  }
  cumulative += latencyBucketCounts[HISTOGRAM_BUCKETS_SEC.length];
  lines.push(`aid_request_duration_seconds_bucket{le="+Inf"} ${cumulative}`);
  lines.push(`aid_request_duration_seconds_sum ${latencySumSeconds.toFixed(6)}`);
  lines.push(`aid_request_duration_seconds_count ${latencySampleCount}`);

  lines.push("# HELP process_resident_memory_bytes Resident set size (RSS) memory usage in bytes.");
  lines.push("# TYPE process_resident_memory_bytes gauge");
  lines.push(`process_resident_memory_bytes ${mem.rss}`);

  lines.push("# HELP process_heap_used_bytes V8 heap used memory in bytes.");
  lines.push("# TYPE process_heap_used_bytes gauge");
  lines.push(`process_heap_used_bytes ${mem.heapUsed}`);

  lines.push("# HELP aid_uptime_seconds AI Defense service uptime in seconds.");
  lines.push("# TYPE aid_uptime_seconds gauge");
  lines.push(`aid_uptime_seconds ${uptimeSec}`);

  return `${lines.join("\n")}\n`;
}
