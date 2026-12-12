import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { RiskLevel } from "@hackathon/contracts";
import { logStructuredSecurityEvent } from "@hackathon/security-core";
import { observePromSoarAlert } from "../production-core/observability-prom";
import { PersistentWalStore, type WalRecoveryReport } from "../production-core/persistent-wal-store";

/**
 * HỆ THỐNG CẢNH BÁO SOAR THỰC TẾ, EXPONENTIAL BACKOFF RETRY & PERSISTENT DEAD-LETTER QUEUE (DLQ)
 * Routes:
 *  - POST /api/v1/defense/prod/alerts/test
 *  - GET  /api/v1/defense/prod/alerts/queue
 *
 * Kênh vận hành doanh nghiệp:
 *  1. Slack Incoming Webhook (Block Kit JSON)
 *  2. Microsoft Teams Webhook (Adaptive Card 1.4)
 *  3. Telegram SOC Group Bot (MarkdownV2)
 *  4. Generic SOAR Webhook (ký chữ ký HMAC-SHA256 trong header `X-AID-Signature: sha256=...`)
 */

export type SoarChannel = "slack" | "teams" | "telegram" | "generic";

export interface SoarIncidentAlert {
  incidentId?: string;
  severity: RiskLevel;
  title: string;
  summary: string;
  attackType: string;
  riskScore: number;
  tenantId?: string;
  source?: string;
  auditHash?: string;
  traceId?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface SoarDispatchOptions {
  channels?: SoarChannel[];
  dryRun?: boolean;
  /** URL đích tùy chỉnh (chỉ chấp nhận http/https, chặn cloud metadata 169.254.169.254) */
  targetUrlOverride?: Partial<Record<SoarChannel, string>>;
  hmacSecretOverride?: string;
  /** Thời gian chờ backoff mặc định: 200ms -> 800ms -> 2000ms */
  retryDelaysMs?: number[];
  timeoutMs?: number;
}

export interface SoarDeliveryAttemptRecord {
  deliveryId: string;
  incidentId: string;
  channel: SoarChannel;
  status: "DELIVERED" | "DRY_RUN" | "DEAD_LETTERED";
  attempts: number;
  httpStatus: number | null;
  signatureHeader?: string;
  backoffScheduleUsedMs: number[];
  errorMessage?: string;
  createdAt: string;
  completedAt: string;
  payloadPreview: Record<string, unknown>;
}

export interface SoarDeadLetterEntry {
  deliveryId: string;
  incidentId: string;
  channel: SoarChannel;
  targetRedacted: string;
  attempts: number;
  lastError: string;
  failedAt: string;
  incident: SoarIncidentAlert;
}

interface PersistedSoarQueueState {
  dlq: SoarDeadLetterEntry[];
  recentDeliveries: SoarDeliveryAttemptRecord[];
  stats: {
    deliveredCount: number;
    dryRunCount: number;
    deadLetteredCount: number;
    totalRetriesPerformed: number;
  };
}

export interface SoarQueueSnapshot {
  stats: PersistedSoarQueueState["stats"];
  configuredChannels: Record<SoarChannel, boolean>;
  deadLetterQueueSize: number;
  deadLetterQueue: SoarDeadLetterEntry[];
  recentDeliveries: SoarDeliveryAttemptRecord[];
}

const DEFAULT_RETRY_DELAYS_MS = [200, 800, 2000] as const;
const MAX_RECENT_DELIVERIES = 50;
const MAX_DLQ_ENTRIES = 200;

const soarQueueWalStore = new PersistentWalStore<
  PersistedSoarQueueState,
  "RECORD_DELIVERY" | "PUSH_DLQ",
  { delivery?: SoarDeliveryAttemptRecord; dlqEntry?: SoarDeadLetterEntry; retriesUsed?: number }
>({
  namespace: "soar-alert-queue",
  compactThreshold: 80,
  initialState: () => ({
    dlq: [],
    recentDeliveries: [],
    stats: {
      deliveredCount: 0,
      dryRunCount: 0,
      deadLetteredCount: 0,
      totalRetriesPerformed: 0,
    },
  }),
  applyOp: (state, op, payload) => {
    if (op === "RECORD_DELIVERY" && payload.delivery) {
      state.recentDeliveries.unshift(payload.delivery);
      if (state.recentDeliveries.length > MAX_RECENT_DELIVERIES) {
        state.recentDeliveries.length = MAX_RECENT_DELIVERIES;
      }
      if (payload.delivery.status === "DELIVERED") state.stats.deliveredCount += 1;
      else if (payload.delivery.status === "DRY_RUN") state.stats.dryRunCount += 1;
      else if (payload.delivery.status === "DEAD_LETTERED") state.stats.deadLetteredCount += 1;
      state.stats.totalRetriesPerformed += Math.max(0, payload.retriesUsed ?? 0);
    } else if (op === "PUSH_DLQ" && payload.dlqEntry) {
      state.dlq.unshift(payload.dlqEntry);
      if (state.dlq.length > MAX_DLQ_ENTRIES) {
        state.dlq.length = MAX_DLQ_ENTRIES;
      }
    }
    return state;
  },
});

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function escapeTelegramMarkdownV2(input: string): string {
  return input.replace(/([_*\[\]()~`>#+\-=|{}.!\\])/g, "\\$1");
}

function redactWebhookUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.protocol}//${parsed.host}/***`;
  } catch {
    return "unconfigured";
  }
}

function isSafeWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    // Chặn SSRF tới Cloud Metadata (AWS/GCP/Azure/Alibaba)
    if (
      host === "169.254.169.254" ||
      host === "metadata.google.internal" ||
      host === "100.100.100.200"
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function signSoarWebhookPayload(rawBody: string, secret: string): string {
  const mac = createHmac("sha256", secret).update(rawBody, "utf8").digest("hex");
  return `sha256=${mac}`;
}

export function verifySoarWebhookSignature(
  rawBody: string,
  signatureHeader: string,
  secret: string,
): boolean {
  if (!signatureHeader || !secret) return false;
  const expected = signSoarWebhookPayload(rawBody, secret);
  const a = Buffer.from(signatureHeader.trim(), "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function buildSlackBlockKitPayload(incident: SoarIncidentAlert, incidentId: string): Record<string, unknown> {
  const badge = incident.severity === "CRITICAL" ? "🚨 CRITICAL" : "⚠️ HIGH";
  return {
    text: `[AI Defense SOC] ${badge}: ${incident.title}`,
    blocks: [
      {
        type: "header",
        text: {
          type: "plain_text",
          text: `${badge} — ${incident.title.slice(0, 120)}`,
          emoji: true,
        },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Incident ID:*\n\`${incidentId}\`` },
          { type: "mrkdwn", text: `*Attack Type:*\n\`${incident.attackType}\`` },
          { type: "mrkdwn", text: `*Risk Score:*\n*${incident.riskScore}/100* (${incident.severity})` },
          { type: "mrkdwn", text: `*Tenant:*\n${incident.tenantId ?? "default"}` },
        ],
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*Summary:*\n${incident.summary.slice(0, 500)}`,
        },
      },
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: `AI Defense Gateway :4001 | Audit SHA-256: \`${(incident.auditHash ?? "pending").slice(0, 16)}\` | Trace: \`${incident.traceId ?? "n/a"}\``,
          },
        ],
      },
    ],
  };
}

export function buildTeamsAdaptiveCardPayload(incident: SoarIncidentAlert, incidentId: string): Record<string, unknown> {
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body: [
            {
              type: "TextBlock",
              size: "Large",
              weight: "Bolder",
              color: incident.severity === "CRITICAL" ? "Attention" : "Warning",
              text: `[AI Defense SOC] ${incident.severity}: ${incident.title}`,
            },
            {
              type: "FactSet",
              facts: [
                { title: "Incident ID", value: incidentId },
                { title: "Attack Type", value: incident.attackType },
                { title: "Risk Score", value: `${incident.riskScore}/100` },
                { title: "Tenant", value: incident.tenantId ?? "default" },
                { title: "Audit SHA-256", value: (incident.auditHash ?? "pending").slice(0, 24) },
              ],
            },
            {
              type: "TextBlock",
              wrap: true,
              text: incident.summary,
            },
          ],
        },
      },
    ],
  };
}

export function buildTelegramMarkdownV2Payload(
  incident: SoarIncidentAlert,
  incidentId: string,
  chatId: string,
): Record<string, unknown> {
  const text = [
    `*\\[AI DEFENSE SOC — ${escapeTelegramMarkdownV2(incident.severity)}\\]*`,
    `*Sự cố:* ${escapeTelegramMarkdownV2(incident.title)}`,
    `*Mã:* \`${escapeTelegramMarkdownV2(incidentId)}\``,
    `*Loại tấn công:* \`${escapeTelegramMarkdownV2(incident.attackType)}\``,
    `*Điểm rủi ro:* *${incident.riskScore}/100*`,
    `*Chi tiết:* ${escapeTelegramMarkdownV2(incident.summary.slice(0, 400))}`,
    `*Audit Hash:* \`${escapeTelegramMarkdownV2((incident.auditHash ?? "pending").slice(0, 20))}\``,
  ].join("\n");

  return {
    chat_id: chatId || "SOC_DRY_RUN_CHAT",
    parse_mode: "MarkdownV2",
    text,
    disable_web_page_preview: true,
  };
}

export function buildGenericSoarPayload(incident: SoarIncidentAlert, incidentId: string): Record<string, unknown> {
  return {
    schemaVersion: "1.0.0",
    service: "ai-defense-gateway",
    incidentId,
    timestamp: new Date().toISOString(),
    severity: incident.severity,
    title: incident.title,
    summary: incident.summary,
    attackType: incident.attackType,
    riskScore: incident.riskScore,
    tenantId: incident.tenantId ?? "default",
    source: incident.source ?? "AI_DEFENSE_FIREWALL",
    auditHash: incident.auditHash ?? null,
    traceId: incident.traceId ?? null,
    metadata: incident.metadata ?? {},
  };
}

function resolveChannelTarget(
  channel: SoarChannel,
  overrides?: Partial<Record<SoarChannel, string>>,
): string | null {
  const overrideUrl = overrides?.[channel]?.trim();
  if (overrideUrl) return overrideUrl;

  if (channel === "slack") return process.env.SLACK_WEBHOOK_URL?.trim() || null;
  if (channel === "teams") return process.env.TEAMS_WEBHOOK_URL?.trim() || null;
  if (channel === "telegram") {
    const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
    if (!token) return null;
    return `https://api.telegram.org/bot${encodeURIComponent(token)}/sendMessage`;
  }
  return process.env.SOAR_WEBHOOK_URL?.trim() || null;
}

/**
 * Gửi cảnh báo sự cố tới 1 hoặc nhiều kênh SOAR kèm Exponential Backoff Retry (200ms -> 800ms -> 2s)
 * và lưu Dead-Letter Queue (DLQ) bền vững khi mọi lần thử đều thất bại.
 */
export async function dispatchSoarAlert(
  incident: SoarIncidentAlert,
  options: SoarDispatchOptions = {},
): Promise<{ incidentId: string; deliveries: SoarDeliveryAttemptRecord[] }> {
  const incidentId = incident.incidentId?.trim() || `inc-${randomBytes(5).toString("hex")}`;
  const channels: SoarChannel[] =
    options.channels && options.channels.length > 0 ? options.channels : ["slack", "teams", "telegram", "generic"];
  const retryDelays = options.retryDelaysMs ?? [...DEFAULT_RETRY_DELAYS_MS];
  const timeoutMs = Math.max(500, Math.min(10_000, options.timeoutMs ?? 2_500));
  const hmacSecret =
    options.hmacSecretOverride?.trim() ||
    process.env.SOAR_HMAC_SECRET?.trim() ||
    "ai-defense-soar-ephemeral-signing-key";

  const deliveries: SoarDeliveryAttemptRecord[] = [];

  for (const channel of channels) {
    const deliveryId = `dlv-${randomBytes(6).toString("hex")}`;
    const createdAt = new Date().toISOString();

    const payloadObj =
      channel === "slack"
        ? buildSlackBlockKitPayload(incident, incidentId)
        : channel === "teams"
          ? buildTeamsAdaptiveCardPayload(incident, incidentId)
          : channel === "telegram"
            ? buildTelegramMarkdownV2Payload(incident, incidentId, process.env.TELEGRAM_CHAT_ID?.trim() || "")
            : buildGenericSoarPayload(incident, incidentId);

    const rawBody = JSON.stringify(payloadObj);
    const signatureHeader = signSoarWebhookPayload(rawBody, hmacSecret);
    const targetUrl = resolveChannelTarget(channel, options.targetUrlOverride);

    if (options.dryRun || !targetUrl) {
      const record: SoarDeliveryAttemptRecord = {
        deliveryId,
        incidentId,
        channel,
        status: "DRY_RUN",
        attempts: 0,
        httpStatus: null,
        signatureHeader,
        backoffScheduleUsedMs: [],
        createdAt,
        completedAt: new Date().toISOString(),
        payloadPreview: payloadObj,
      };
      soarQueueWalStore.append("RECORD_DELIVERY", { delivery: record, retriesUsed: 0 });
      observePromSoarAlert(channel, "dry_run");
      deliveries.push(record);
      continue;
    }

    if (!isSafeWebhookUrl(targetUrl)) {
      const record: SoarDeliveryAttemptRecord = {
        deliveryId,
        incidentId,
        channel,
        status: "DEAD_LETTERED",
        attempts: 0,
        httpStatus: null,
        signatureHeader,
        backoffScheduleUsedMs: [],
        errorMessage: "BLOCKED_UNSAFE_WEBHOOK_URL (SSRF protection)",
        createdAt,
        completedAt: new Date().toISOString(),
        payloadPreview: payloadObj,
      };
      soarQueueWalStore.append("RECORD_DELIVERY", { delivery: record, retriesUsed: 0 });
      soarQueueWalStore.append("PUSH_DLQ", {
        dlqEntry: {
          deliveryId,
          incidentId,
          channel,
          targetRedacted: redactWebhookUrl(targetUrl),
          attempts: 0,
          lastError: record.errorMessage ?? "SSRF_BLOCKED",
          failedAt: record.completedAt,
          incident,
        },
      });
      observePromSoarAlert(channel, "dead_lettered");
      deliveries.push(record);
      continue;
    }

    // Thực thi gửi HTTP với Exponential Backoff Retry (tối đa 1 lần đầu + retryDelays.length lần thử lại)
    const maxAttempts = retryDelays.length + 1;
    const backoffUsed: number[] = [];
    let delivered = false;
    let lastHttpStatus: number | null = null;
    let lastError = "UNKNOWN_NETWORK_ERROR";
    let attemptsMade = 0;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      attemptsMade = attempt;
      try {
        const res = await fetch(targetUrl, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-aid-signature": signatureHeader,
            "x-aid-delivery-id": deliveryId,
            "x-aid-timestamp": createdAt,
            "x-aid-channel": channel,
          },
          body: rawBody,
          signal: AbortSignal.timeout(timeoutMs),
        });
        lastHttpStatus = res.status;
        if (res.ok) {
          delivered = true;
          break;
        }
        lastError = `HTTP ${res.status}`;
      } catch (err) {
        lastError = err instanceof Error ? err.message : "FETCH_FAILED";
      }

      if (attempt <= retryDelays.length) {
        const waitMs = retryDelays[attempt - 1];
        backoffUsed.push(waitMs);
        await sleepMs(waitMs);
      }
    }

    const completedAt = new Date().toISOString();
    const record: SoarDeliveryAttemptRecord = {
      deliveryId,
      incidentId,
      channel,
      status: delivered ? "DELIVERED" : "DEAD_LETTERED",
      attempts: attemptsMade,
      httpStatus: lastHttpStatus,
      signatureHeader,
      backoffScheduleUsedMs: backoffUsed,
      errorMessage: delivered ? undefined : lastError,
      createdAt,
      completedAt,
      payloadPreview: payloadObj,
    };

    soarQueueWalStore.append("RECORD_DELIVERY", {
      delivery: record,
      retriesUsed: Math.max(0, attemptsMade - 1),
    });

    if (!delivered) {
      soarQueueWalStore.append("PUSH_DLQ", {
        dlqEntry: {
          deliveryId,
          incidentId,
          channel,
          targetRedacted: redactWebhookUrl(targetUrl),
          attempts: attemptsMade,
          lastError,
          failedAt: completedAt,
          incident,
        },
      });
      observePromSoarAlert(channel, "dead_lettered");
      logStructuredSecurityEvent("WARN", "ai-defense", "SOAR_ALERT_MOVED_TO_DLQ", {
        deliveryId,
        channel,
        attempts: attemptsMade,
      });
    } else {
      observePromSoarAlert(channel, "delivered");
    }

    deliveries.push(record);
  }

  return { incidentId, deliveries };
}

export function getSoarAlertQueueSnapshot(): SoarQueueSnapshot {
  const state = soarQueueWalStore.getState();
  return {
    stats: { ...state.stats },
    configuredChannels: {
      slack: Boolean(process.env.SLACK_WEBHOOK_URL?.trim()),
      teams: Boolean(process.env.TEAMS_WEBHOOK_URL?.trim()),
      telegram: Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim() && process.env.TELEGRAM_CHAT_ID?.trim()),
      generic: Boolean(process.env.SOAR_WEBHOOK_URL?.trim()),
    },
    deadLetterQueueSize: state.dlq.length,
    deadLetterQueue: state.dlq.slice(0, 30),
    recentDeliveries: state.recentDeliveries.slice(0, 30),
  };
}

export function rehydrateSoarQueueStore(
  customStorageDir?: string,
): WalRecoveryReport<PersistedSoarQueueState> {
  return soarQueueWalStore.rehydrate(customStorageDir);
}
