import { EventEmitter } from "node:events";
import {
  appendAuditEntry,
  verifyAuditChain,
  type AuditChainEntry,
} from "@hackathon/security-core";

export interface ThreatStreamEvent {
  id: string;
  timestamp: string;
  source: "M2-SSE" | "M4-GATEWAY";
  eventKind: string;
  verdict: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  summary: string;
  auditHash: string;
  latencyMs: number;
}

export interface TelemetrySnapshot {
  totalRequests: number;
  blockedCount: number;
  warnedCount: number;
  allowedCount: number;
  fallbackCount: number;
  piiSavedCount: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  chainIntegrity: {
    ok: boolean;
    brokenAt: number | null;
    length: number;
    headHash: string;
  };
  recentEntries: AuditChainEntry[];
  recentAlerts: ThreatStreamEvent[];
}

class AuditTelemetryStore {
  private entries: AuditChainEntry[] = [];
  /** Mã băm của dòng cuối cùng đã bỏ bớt, để phần còn giữ vẫn kiểm được là nối đúng. */
  private anchor: string | undefined;
  private recentAlerts: ThreatStreamEvent[] = [];
  private latencies: number[] = [];
  private totalRequests = 0;
  private blockedCount = 0;
  private warnedCount = 0;
  private allowedCount = 0;
  private fallbackCount = 0;
  private piiSavedCount = 0;
  public readonly emitter = new EventEmitter();

  constructor() {
    this.emitter.setMaxListeners(50);
    this.record("SYSTEM_BOOT", {
      service: "web-dashboard",
      mode: "DUAL_PORTAL_PHASE2_READY",
      verdict: "ALLOW",
      latencyMs: 1,
      engine: "deterministic-rules-fallback",
    });
  }

  record(
    eventKind: string,
    summary: Record<string, string | number | boolean>,
  ): AuditChainEntry {
    const prev = this.entries.length > 0 ? this.entries[this.entries.length - 1] : null;
    const entry = appendAuditEntry(prev, eventKind, summary);
    this.entries.push(entry);

    if (this.entries.length > 200) {
      this.anchor = this.entries.at(-201)!.hash;
      this.entries = this.entries.slice(-200);
    }

    if (eventKind !== "SYSTEM_BOOT") {
      this.totalRequests += 1;
      const verdict = String(summary.verdict ?? "ALLOW");
      const isBlocked =
        verdict === "BLOCK" ||
        verdict === "DANGEROUS_PHISHING" ||
        verdict === "HIGH_FORGERY_RISK" ||
        verdict === "VERIFIED_FALSE_SCAM" ||
        verdict === "HOLD_GUARDIAN";
      const isWarned =
        verdict === "WARN" ||
        verdict === "SANITIZE" ||
        verdict === "SUSPICIOUS" ||
        verdict === "SUSPICIOUS_EDITED" ||
        verdict === "MISLEADING";

      if (isBlocked) {
        this.blockedCount += 1;
      } else if (isWarned) {
        this.warnedCount += 1;
      } else {
        this.allowedCount += 1;
      }

      if (summary.fallback === true || summary.engine === "deterministic-rules-fallback") {
        this.fallbackCount += 1;
      }

      const piiCount = Number(summary.piiCount ?? 0);
      if (Number.isFinite(piiCount) && piiCount > 0) {
        this.piiSavedCount += piiCount;
      }

      const latency = Number(summary.latencyMs ?? 0);
      if (Number.isFinite(latency)) {
        this.latencies.push(latency);
        if (this.latencies.length > 200) this.latencies.shift();
      }

      const severity: ThreatStreamEvent["severity"] = isBlocked
        ? "CRITICAL"
        : isWarned
          ? "HIGH"
          : "LOW";

      const alert: ThreatStreamEvent = {
        id: `evt-${entry.index}-${Date.now()}`,
        timestamp: entry.timestamp,
        source: "M4-GATEWAY",
        eventKind,
        verdict,
        severity,
        summary: String(
          summary.attackType ??
            summary.category ??
            summary.toolName ??
            summary.domain ??
            summary.fileName ??
            eventKind,
        ),
        auditHash: entry.hash,
        latencyMs: Number.isFinite(latency) ? latency : 0,
      };

      this.recentAlerts.unshift(alert);
      if (this.recentAlerts.length > 30) this.recentAlerts.pop();
      this.emitter.emit("threat", alert);
    }

    return entry;
  }

  verify(): { ok: boolean; brokenAt: number | null; length: number } {
    const result = verifyAuditChain(this.entries, this.anchor);
    return {
      ...result,
      length: this.entries.length,
    };
  }

  getSnapshot(limit = 25): TelemetrySnapshot {
    const sorted = [...this.latencies].sort((a, b) => a - b);
    const avgLatencyMs =
      sorted.length > 0
        ? Math.round(sorted.reduce((acc, v) => acc + v, 0) / sorted.length)
        : 0;
    const p95Idx = sorted.length > 0 ? Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95)) : 0;
    const p95LatencyMs = sorted.length > 0 ? Math.round(sorted[p95Idx]) : 0;

    const integrity = verifyAuditChain(this.entries, this.anchor);
    const head = this.entries[this.entries.length - 1];

    return {
      totalRequests: this.totalRequests,
      blockedCount: this.blockedCount,
      warnedCount: this.warnedCount,
      allowedCount: this.allowedCount,
      fallbackCount: this.fallbackCount,
      piiSavedCount: this.piiSavedCount,
      avgLatencyMs,
      p95LatencyMs,
      chainIntegrity: {
        ok: integrity.ok,
        brokenAt: integrity.brokenAt,
        length: this.entries.length,
        headHash: head ? head.hash : "0".repeat(64),
      },
      recentEntries: [...this.entries].reverse().slice(0, limit),
      recentAlerts: this.recentAlerts.slice(0, 12),
    };
  }
}

export const auditStore = new AuditTelemetryStore();
