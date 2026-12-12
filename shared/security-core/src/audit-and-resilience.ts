import { canonicalJson, sha256HexSync } from "./sha256";

/**
 * Chuỗi Nhật ký Kiểm toán Băm Mật mã Bất biến (Tamper-Evident SHA-256 Hash Chain)
 * & Circuit Breaker chống treo LLM/OCR (< 50ms fallback).
 * Kế thừa từ trustpay-ai/lib/audit-chain.ts & lib/resilience/circuit-breaker.ts.
 */

export const AUDIT_GENESIS_HASH = "0".repeat(64);

export interface AuditChainEntry {
  index: number;
  timestamp: string;
  eventKind: string;
  summary: Record<string, string | number | boolean>;
  prevHash: string;
  hash: string;
}

export function appendAuditEntry(
  previous: AuditChainEntry | null,
  eventKind: string,
  summary: Record<string, string | number | boolean>,
  timestamp: string = new Date().toISOString(),
): AuditChainEntry {
  const base = {
    index: previous ? previous.index + 1 : 0,
    timestamp,
    eventKind,
    summary,
    prevHash: previous ? previous.hash : AUDIT_GENESIS_HASH,
  };
  const hash = sha256HexSync(canonicalJson(base));
  return { ...base, hash };
}

/** anchor: mã băm của dòng ngay trước dòng đầu tiên, khi chỉ còn giữ phần cuối của nhật ký. */
export function verifyAuditChain(entries: readonly AuditChainEntry[], anchor: string = AUDIT_GENESIS_HASH): {
  ok: boolean;
  brokenAt: number | null;
} {
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const expected = sha256HexSync(
      canonicalJson({
        index: e.index,
        timestamp: e.timestamp,
        eventKind: e.eventKind,
        summary: e.summary,
        prevHash: e.prevHash,
      }),
    );
    if (expected !== e.hash) return { ok: false, brokenAt: e.index };
    if (i === 0 && e.prevHash !== anchor) return { ok: false, brokenAt: e.index };
    if (i > 0 && e.prevHash !== entries[i - 1].hash) return { ok: false, brokenAt: e.index };
  }
  return { ok: true, brokenAt: null };
}

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

export class CircuitBreaker {
  private stateValue: CircuitState = "CLOSED";
  private failures = 0;
  private openedAt: number | null = null;

  constructor(
    private readonly name: string,
    private readonly failureThreshold = 4,
    private readonly coolDownMs = 30_000,
  ) {}

  async execute<T>(action: () => Promise<T>, fallback: (err?: unknown) => Promise<T> | T): Promise<T> {
    if (this.stateValue === "OPEN" && this.openedAt !== null) {
      if (Date.now() - this.openedAt >= this.coolDownMs) {
        this.stateValue = "HALF_OPEN";
      } else {
        return fallback(new Error(`CircuitBreaker '${this.name}' is OPEN`));
      }
    }
    try {
      const res = await action();
      this.failures = 0;
      this.openedAt = null;
      this.stateValue = "CLOSED";
      return res;
    } catch (err) {
      this.failures += 1;
      if (this.failures >= this.failureThreshold || this.stateValue === "HALF_OPEN") {
        this.stateValue = "OPEN";
        this.openedAt = Date.now();
      }
      return fallback(err);
    }
  }
}
