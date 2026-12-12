import {
  appendAuditEntry,
  verifyAuditChain,
  type AuditChainEntry,
} from "@hackathon/security-core";

export interface TelemetrySnapshot {
  totalRequests: number;
  blockedCount: number;
  warnedCount: number;
  allowedCount: number;
  fallbackCount: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  chainIntegrity: {
    ok: boolean;
    brokenAt: number | null;
    length: number;
    headHash: string;
  };
  recentEntries: AuditChainEntry[];
}

class AuditTelemetryStore {
  private entries: AuditChainEntry[] = [];
  private latencies: number[] = [];
  private totalRequests = 0;
  private blockedCount = 0;
  private warnedCount = 0;
  private allowedCount = 0;
  private fallbackCount = 0;

  constructor() {
    this.record("SYSTEM_BOOT", {
      service: "web-dashboard",
      mode: "DUAL_PORTAL_READY",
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
      // Keep genesis continuity by capping UI view while keeping full verification chain up to 200
      this.entries = this.entries.slice(-200);
    }

    if (eventKind !== "SYSTEM_BOOT") {
      this.totalRequests += 1;
      const verdict = String(summary.verdict ?? "ALLOW");
      if (verdict === "BLOCK" || verdict === "DANGEROUS_PHISHING" || verdict === "HIGH_FORGERY_RISK" || verdict === "VERIFIED_FALSE_SCAM") {
        this.blockedCount += 1;
      } else if (verdict === "WARN" || verdict === "SANITIZE" || verdict === "SUSPICIOUS" || verdict === "SUSPICIOUS_EDITED" || verdict === "MISLEADING") {
        this.warnedCount += 1;
      } else {
        this.allowedCount += 1;
      }

      if (summary.fallback === true || summary.engine === "deterministic-rules-fallback") {
        this.fallbackCount += 1;
      }

      const latency = Number(summary.latencyMs ?? 0);
      if (Number.isFinite(latency)) {
        this.latencies.push(latency);
        if (this.latencies.length > 200) this.latencies.shift();
      }
    }

    return entry;
  }

  verify(): { ok: boolean; brokenAt: number | null; length: number } {
    const result = verifyAuditChain(this.entries);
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

    const integrity = verifyAuditChain(this.entries);
    const head = this.entries[this.entries.length - 1];

    return {
      totalRequests: this.totalRequests,
      blockedCount: this.blockedCount,
      warnedCount: this.warnedCount,
      allowedCount: this.allowedCount,
      fallbackCount: this.fallbackCount,
      avgLatencyMs,
      p95LatencyMs,
      chainIntegrity: {
        ok: integrity.ok,
        brokenAt: integrity.brokenAt,
        length: this.entries.length,
        headHash: head ? head.hash : "0".repeat(64),
      },
      recentEntries: [...this.entries].reverse().slice(0, limit),
    };
  }
}

export const auditStore = new AuditTelemetryStore();
