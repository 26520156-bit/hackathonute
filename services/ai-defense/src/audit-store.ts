import {
  appendAuditEntry,
  verifyAuditChain,
  type AuditChainEntry,
} from "@hackathon/security-core";
import { PersistentWalStore, type WalRecoveryReport } from "../production-core/persistent-wal-store";

/**
 * Chuỗi Nhật ký Kiểm toán Bất biến (Tamper-Evident SHA-256 Hash Chain)
 * Lưu bền vững bằng Crash-Safe Append-Only WAL + Atomic Snapshot để tắt/bật server
 * vẫn giữ nguyên 100% chuỗi băm SHA-256 kiểm chứng hợp lệ.
 */

const MAX_SNAPSHOT_RETURN_ENTRIES = 500;

const auditWalStore = new PersistentWalStore<AuditChainEntry[], "APPEND", AuditChainEntry>({
  namespace: "audit-chain",
  compactThreshold: 500,
  initialState: () => [],
  applyOp: (state, op, entry) => {
    if (op === "APPEND") {
      state.push(entry);
    }
    return state;
  },
});

export interface AuditLogSnapshot {
  totalEntries: number;
  verification: {
    ok: boolean;
    brokenAt: number | null;
  };
  stats: {
    blockedCount: number;
    sanitizedCount: number;
    allowedCount: number;
    factChecksCount: number;
    outputGuardsCount: number;
    rateLimitedCount: number;
  };
  entries: AuditChainEntry[];
}

export function recordAuditEvent(
  eventKind: string,
  summary: Record<string, string | number | boolean>,
): AuditChainEntry {
  const chain = auditWalStore.getState();
  const previous = chain.length > 0 ? chain[chain.length - 1] : null;
  const entry = appendAuditEntry(previous, eventKind, summary);
  auditWalStore.append("APPEND", entry);
  return entry;
}

export function getAuditLogSnapshot(limit = 100): AuditLogSnapshot {
  const auditChain = auditWalStore.getState();
  const verification = verifyAuditChain(auditChain);

  let blockedCount = 0;
  let sanitizedCount = 0;
  let allowedCount = 0;
  let factChecksCount = 0;
  let outputGuardsCount = 0;
  let rateLimitedCount = 0;

  for (const entry of auditChain) {
    const verdict = String(entry.summary.verdict ?? "");
    if (verdict === "BLOCK") blockedCount += 1;
    else if (verdict === "SANITIZE") sanitizedCount += 1;
    else if (verdict === "ALLOW") allowedCount += 1;

    if (entry.eventKind === "RAG_FACT_CHECK") factChecksCount += 1;
    else if (entry.eventKind === "OUTPUT_GUARD") outputGuardsCount += 1;
    else if (entry.eventKind === "RATE_LIMIT_EXCEEDED") rateLimitedCount += 1;
  }

  const safeLimit = Math.max(1, Math.min(limit, MAX_SNAPSHOT_RETURN_ENTRIES));
  const recentEntries = auditChain.slice(-safeLimit).reverse();

  return {
    totalEntries: auditChain.length,
    verification,
    stats: {
      blockedCount,
      sanitizedCount,
      allowedCount,
      factChecksCount,
      outputGuardsCount,
      rateLimitedCount,
    },
    entries: recentEntries,
  };
}

export function getFullAuditChain(): readonly AuditChainEntry[] {
  return auditWalStore.getState();
}

export function rehydrateAuditStore(customStorageDir?: string): WalRecoveryReport<AuditChainEntry[]> {
  return auditWalStore.rehydrate(customStorageDir);
}

export function compactAuditStore(): { compacted: boolean; lastSeq: number; snapshotSha256: string | null } {
  return auditWalStore.compact();
}

export function getAuditPersistenceStats() {
  return auditWalStore.getStats();
}

export function getAuditWalPath(): string {
  return auditWalStore.getWalPath();
}
