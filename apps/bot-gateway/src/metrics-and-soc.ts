import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CircuitBreaker, logStructuredSecurityEvent, sha256HexSync } from "@hackathon/security-core";
import type { RiskLevel } from "@hackathon/contracts";

const DEFAULT_METRICS_PATH = join(fileURLToPath(new URL("..", import.meta.url)), ".cache", "bot-metrics.json");
const SOC_CONTROL_URL = process.env.SOC_CONTROL_URL ?? "http://localhost:4004";
const socBreaker = new CircuitBreaker("bot-soc-4004", 3, 10_000);

export interface PersistentBotMetrics {
  startedAt: string;
  updatedAt: string;
  messagesTotal: Record<string, number>;
  verdictsTotal: Record<string, number>;
  criticalAlertsTotal: number;
  wavDeepfakesDetectedTotal: number;
  telcoSpoofBlockedTotal: number;
  familyCascadesTotal: number;
  socEscalationsLiveTotal: number;
  socEscalationsFallbackTotal: number;
  latencySumMs: number;
  latencyCount: number;
}

function defaultMetrics(): PersistentBotMetrics {
  const now = new Date().toISOString();
  return {
    startedAt: now,
    updatedAt: now,
    messagesTotal: {
      TELEGRAM: 0,
      ZALO: 0,
      SLACK: 0,
      DISCORD: 0,
      MESSENGER: 0,
      TELCO_SMS: 0,
    },
    verdictsTotal: {
      BLOCK: 0,
      WARN: 0,
      ALLOW: 0,
      SANITIZE: 0,
      DROP_AT_CARRIER: 0,
      QUARANTINE_SMS: 0,
      DELIVER_WITH_WARNING: 0,
      DELIVER_CLEAN: 0,
    },
    criticalAlertsTotal: 0,
    wavDeepfakesDetectedTotal: 0,
    telcoSpoofBlockedTotal: 0,
    familyCascadesTotal: 0,
    socEscalationsLiveTotal: 0,
    socEscalationsFallbackTotal: 0,
    latencySumMs: 0,
    latencyCount: 0,
  };
}

class BotMetricsStore {
  private readonly filePath: string;
  private data: PersistentBotMetrics;
  private persistTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(filePath?: string) {
    this.filePath = filePath || process.env.BOT_METRICS_PATH || DEFAULT_METRICS_PATH;
    this.data = this.load();
    this.flushNow();
  }

  private load(): PersistentBotMetrics {
    try {
      if (existsSync(this.filePath)) {
        const raw = readFileSync(this.filePath, "utf8");
        const parsed = JSON.parse(raw) as Partial<PersistentBotMetrics>;
        const base = defaultMetrics();
        return {
          ...base,
          ...parsed,
          messagesTotal: { ...base.messagesTotal, ...(parsed.messagesTotal ?? {}) },
          verdictsTotal: { ...base.verdictsTotal, ...(parsed.verdictsTotal ?? {}) },
        };
      }
    } catch {
      // start fresh on corrupt file
    }
    return defaultMetrics();
  }

  public flushNow(): void {
    try {
      const dir = dirname(this.filePath);
      mkdirSync(dir, { recursive: true });
      this.data.updatedAt = new Date().toISOString();
      const tmp = `${this.filePath}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.data, null, 2), "utf8");
      renameSync(tmp, this.filePath);
    } catch {
      // non-fatal under restricted filesystem
    }
  }

  private schedulePersist(): void {
    if (this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      this.flushNow();
    }, 120);
    if (typeof this.persistTimer.unref === "function") {
      this.persistTimer.unref();
    }
  }

  public record(params: {
    platform: string;
    verdict: string;
    severity?: RiskLevel;
    latencyMs?: number;
    wavDeepfake?: boolean;
    telcoBlocked?: boolean;
    familyCascade?: boolean;
  }): void {
    const p = params.platform.toUpperCase();
    const v = params.verdict.toUpperCase();
    this.data.messagesTotal[p] = (this.data.messagesTotal[p] ?? 0) + 1;
    this.data.verdictsTotal[v] = (this.data.verdictsTotal[v] ?? 0) + 1;
    if (params.severity === "CRITICAL") this.data.criticalAlertsTotal += 1;
    if (params.wavDeepfake) this.data.wavDeepfakesDetectedTotal += 1;
    if (params.telcoBlocked) this.data.telcoSpoofBlockedTotal += 1;
    if (params.familyCascade) this.data.familyCascadesTotal += 1;
    if (typeof params.latencyMs === "number" && Number.isFinite(params.latencyMs)) {
      this.data.latencySumMs += Math.max(0, params.latencyMs);
      this.data.latencyCount += 1;
    }
    this.schedulePersist();
  }

  public recordSocEscalation(live: boolean): void {
    if (live) this.data.socEscalationsLiveTotal += 1;
    else this.data.socEscalationsFallbackTotal += 1;
    this.schedulePersist();
  }

  public getSnapshot(): PersistentBotMetrics {
    return {
      ...this.data,
      messagesTotal: { ...this.data.messagesTotal },
      verdictsTotal: { ...this.data.verdictsTotal },
    };
  }

  public renderPrometheusMetrics(extra: { familyGroups: number; familyAlerts: number }): string {
    const d = this.data;
    const avgLatency = d.latencyCount > 0 ? (d.latencySumMs / d.latencyCount).toFixed(2) : "0.00";
    const lines: string[] = [
      "# HELP bot_gateway_messages_total Total messages processed per channel",
      "# TYPE bot_gateway_messages_total counter",
      ...Object.entries(d.messagesTotal).map(
        ([channel, count]) => `bot_gateway_messages_total{channel="${channel}"} ${count}`,
      ),
      "# HELP bot_gateway_verdicts_total Total security verdicts emitted",
      "# TYPE bot_gateway_verdicts_total counter",
      ...Object.entries(d.verdictsTotal).map(
        ([verdict, count]) => `bot_gateway_verdicts_total{verdict="${verdict}"} ${count}`,
      ),
      "# HELP bot_gateway_critical_alerts_total Total CRITICAL alerts observed",
      "# TYPE bot_gateway_critical_alerts_total counter",
      `bot_gateway_critical_alerts_total ${d.criticalAlertsTotal}`,
      "# HELP bot_gateway_wav_deepfakes_total Total WAV deepfake audio threats flagged",
      "# TYPE bot_gateway_wav_deepfakes_total counter",
      `bot_gateway_wav_deepfakes_total ${d.wavDeepfakesDetectedTotal}`,
      "# HELP bot_gateway_telco_spoof_blocked_total Total Fake BTS brandname SMS blocked/quarantined",
      "# TYPE bot_gateway_telco_spoof_blocked_total counter",
      `bot_gateway_telco_spoof_blocked_total ${d.telcoSpoofBlockedTotal}`,
      "# HELP bot_gateway_family_cascades_total Total Dual-Phone Family Guardian alerts dispatched",
      "# TYPE bot_gateway_family_cascades_total counter",
      `bot_gateway_family_cascades_total ${d.familyCascadesTotal}`,
      "# HELP bot_gateway_soc_escalations_total Total CRITICAL tickets escalated asynchronously to SOC :4004",
      "# TYPE bot_gateway_soc_escalations_total counter",
      `bot_gateway_soc_escalations_total{mode="live"} ${d.socEscalationsLiveTotal}`,
      `bot_gateway_soc_escalations_total{mode="fallback"} ${d.socEscalationsFallbackTotal}`,
      "# HELP bot_gateway_avg_latency_ms Rolling average inspection latency in milliseconds",
      "# TYPE bot_gateway_avg_latency_ms gauge",
      `bot_gateway_avg_latency_ms ${avgLatency}`,
      "# HELP bot_gateway_family_groups_active Active Family Guardian groups",
      "# TYPE bot_gateway_family_groups_active gauge",
      `bot_gateway_family_groups_active ${extra.familyGroups}`,
      "# HELP bot_gateway_family_alerts_stored Stored Family Guardian cascade alerts",
      "# TYPE bot_gateway_family_alerts_stored gauge",
      `bot_gateway_family_alerts_stored ${extra.familyAlerts}`,
      "",
    ];
    return lines.join("\n");
  }
}

export const botMetrics = new BotMetricsStore();

/**
 * Non-blocking async CRITICAL escalation to SOC Control Plane (:4004/api/soc/cases)
 * wrapped inside a CircuitBreaker so bot responses stay <5ms even if :4004 is offline.
 */
export function escalateCriticalToSocAsync(params: {
  platform: string;
  category: string;
  riskScore: number;
  summary: string;
  auditHash?: string;
}): void {
  const ticketHash = params.auditHash || sha256HexSync(`soc:${params.platform}:${params.category}:${Date.now()}`);
  void socBreaker
    .execute(
      async () => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1100);
        try {
          const res = await fetch(`${SOC_CONTROL_URL}/api/soc/cases`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              title: `[BOT-GATEWAY ${params.platform}] ${params.category} (Risk ${params.riskScore}/100)`,
              severity: "CRITICAL",
              source: "bot-gateway-4003",
              platform: params.platform,
              summary: params.summary.slice(0, 260),
              evidenceSha256: ticketHash,
            }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`SOC HTTP ${res.status}`);
          botMetrics.recordSocEscalation(true);
        } finally {
          clearTimeout(timer);
        }
      },
      () => {
        botMetrics.recordSocEscalation(false);
        const snap = botMetrics.getSnapshot();
        if (snap.socEscalationsFallbackTotal === 1 || snap.socEscalationsFallbackTotal % 250 === 0) {
          logStructuredSecurityEvent("INFO", "bot-gateway", "soc_escalation_fallback_queued", {
            platform: params.platform,
            category: params.category,
            ticketHash,
            totalQueued: snap.socEscalationsFallbackTotal,
          });
        }
      },
    )
    .catch(() => undefined);
}
