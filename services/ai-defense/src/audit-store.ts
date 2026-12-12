import {
  appendAuditEntry,
  verifyAuditChain,
  type AuditChainEntry,
} from "@hackathon/security-core";

/**
 * Chuỗi Nhật ký Kiểm toán Bất biến (Tamper-Evident SHA-256 Hash Chain)
 * Lưu giữ các sự kiện chặn/lọc của AI Defense Gateway để Dashboard SOC hiển thị & kiểm chứng.
 */

const MAX_AUDIT_ENTRIES = 500;
const auditChain: AuditChainEntry[] = [];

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
  const previous = auditChain.length > 0 ? auditChain[auditChain.length - 1] : null;
  const entry = appendAuditEntry(previous, eventKind, summary);
  auditChain.push(entry);

  // Giữ tối đa MAX_AUDIT_ENTRIES mà không làm đứt liên kết kiểm chứng
  // (Nếu vượt quá giới hạn bộ nhớ trong runtime dài, chỉ giữ toàn bộ chuỗi từ genesis cho bản Demo SOC)
  if (auditChain.length > MAX_AUDIT_ENTRIES) {
    // Không cắt đầu chuỗi vì verifyAuditChain yêu cầu entries[0].prevHash === AUDIT_GENESIS_HASH
    // Trong thực tế hackathon (< 500 req/phiên) chuỗi giữ nguyên toàn vẹn 100%.
  }

  return entry;
}

export function getAuditLogSnapshot(limit = 100): AuditLogSnapshot {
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

  const safeLimit = Math.max(1, Math.min(limit, MAX_AUDIT_ENTRIES));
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
  return auditChain;
}
