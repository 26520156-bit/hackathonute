import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendAuditEntry,
  canonicalJson,
  sha256HexSync,
  verifyAuditChain,
  type AuditChainEntry,
  sharedMap,
} from "@hackathon/security-core";

/**
 * CRASH-SAFE WAL PIN STORE CHO MCP SHA-256 SCHEMA PINS (.cache/mcp-pins.jsonl)
 * Ghim mã băm SHA-256 của từng công cụ MCP (serverId::toolName) xuống đĩa theo dạng append-only JSONL
 * kèm chữ ký toàn vẹn từng dòng (lineHash) -> phát hiện tức thì MCP Rug-Pull kể cả sau khi restart!
 */

export interface McpToolPinRecord {
  registryKey: string;
  serverId: string;
  toolName: string;
  schemaHash: string;
  descriptionPreview: string;
  pinnedAt: string;
}

interface McpPinWalLine {
  seq: number;
  ts: string;
  op: "PIN" | "UNPIN_SERVER";
  record?: McpToolPinRecord;
  serverId?: string;
  lineHash: string;
}

export interface McpPinRecoveryStats {
  pinFilePath: string;
  persistenceEnabled: boolean;
  replayedEntries: number;
  corruptedLinesSkipped: number;
  totalPinnedTools: number;
}

const DEFAULT_PIN_FILE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../.cache/mcp-pins.jsonl",
);

function computeLineHash(line: Omit<McpPinWalLine, "lineHash">): string {
  return sha256HexSync(canonicalJson(line));
}

export class McpPinWalStore {
  private pinFilePath: string;
  private persistenceEnabled: boolean;
  private pins = sharedMap<McpToolPinRecord>("mcp.pins");
  private lastSeq = 0;
  private lastRecovery: McpPinRecoveryStats;

  constructor(customPath?: string) {
    this.pinFilePath = this.resolvePath(customPath);
    this.persistenceEnabled = this.prepareParentDir(this.pinFilePath);
    this.lastRecovery = this.recoverFromDisk();
  }

  private resolvePath(customPath?: string): string {
    if (customPath) return resolve(customPath);
    const envPath = process.env.MCP_PIN_WAL_FILE?.trim();
    if (envPath) return resolve(envPath);
    return DEFAULT_PIN_FILE;
  }

  private prepareParentDir(filePath: string): boolean {
    if (process.env.MCP_PIN_PERSISTENCE === "0") return false;
    try {
      mkdirSync(dirname(filePath), { recursive: true });
      return true;
    } catch {
      try {
        const fallback = "/tmp/mcp-security-gateway/mcp-pins.jsonl";
        mkdirSync(dirname(fallback), { recursive: true });
        this.pinFilePath = fallback;
        return true;
      } catch {
        return false;
      }
    }
  }

  rehydrate(customPath?: string): McpPinRecoveryStats {
    if (customPath !== undefined) {
      this.pinFilePath = this.resolvePath(customPath);
      this.persistenceEnabled = this.prepareParentDir(this.pinFilePath);
    }
    this.pins.clear();
    this.lastSeq = 0;
    this.lastRecovery = this.recoverFromDisk();
    return { ...this.lastRecovery };
  }

  private recoverFromDisk(): McpPinRecoveryStats {
    let replayedEntries = 0;
    let corruptedLinesSkipped = 0;

    if (this.persistenceEnabled && existsSync(this.pinFilePath)) {
      try {
        const raw = readFileSync(this.pinFilePath, "utf8");
        for (const rawLine of raw.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line) continue;
          try {
            const parsed = JSON.parse(line) as McpPinWalLine;
            const { lineHash, ...rest } = parsed;
            if (typeof lineHash !== "string" || computeLineHash(rest) !== lineHash) {
              corruptedLinesSkipped += 1;
              continue;
            }
            if (parsed.op === "PIN" && parsed.record) {
              this.pins.set(parsed.record.registryKey, parsed.record);
            } else if (parsed.op === "UNPIN_SERVER" && parsed.serverId) {
              for (const [k, v] of this.pins.entries()) {
                if (v.serverId === parsed.serverId) this.pins.delete(k);
              }
            }
            this.lastSeq = Math.max(this.lastSeq, parsed.seq);
            replayedEntries += 1;
          } catch {
            corruptedLinesSkipped += 1;
          }
        }
      } catch {
        corruptedLinesSkipped += 1;
      }
    }

    return {
      pinFilePath: this.pinFilePath,
      persistenceEnabled: this.persistenceEnabled,
      replayedEntries,
      corruptedLinesSkipped,
      totalPinnedTools: this.pins.size,
    };
  }

  getPin(serverId: string, toolName: string): McpToolPinRecord | undefined {
    return this.pins.get(`${serverId}::${toolName}`);
  }

  listPins(): McpToolPinRecord[] {
    return Array.from(this.pins.values()).sort((a, b) =>
      a.registryKey.localeCompare(b.registryKey),
    );
  }

  pinTool(serverId: string, toolName: string, schemaHash: string, descriptionPreview: string): McpToolPinRecord {
    const record: McpToolPinRecord = {
      registryKey: `${serverId}::${toolName}`,
      serverId,
      toolName,
      schemaHash,
      descriptionPreview: descriptionPreview.slice(0, 140),
      pinnedAt: new Date().toISOString(),
    };
    this.pins.set(record.registryKey, record);
    this.appendWal({ op: "PIN", record });
    return record;
  }

  unpinServer(serverId: string): number {
    let removed = 0;
    for (const [k, v] of this.pins.entries()) {
      if (v.serverId === serverId) {
        this.pins.delete(k);
        removed += 1;
      }
    }
    this.appendWal({ op: "UNPIN_SERVER", serverId });
    return removed;
  }

  clearAllForTest(): void {
    this.pins.clear();
    this.lastSeq = 0;
    if (this.persistenceEnabled && existsSync(this.pinFilePath)) {
      try {
        writeFileSync(this.pinFilePath, "", "utf8");
      } catch {
        // ignore
      }
    }
  }

  getRecoveryStats(): McpPinRecoveryStats {
    return {
      ...this.lastRecovery,
      totalPinnedTools: this.pins.size,
    };
  }

  getPinFilePath(): string {
    return this.pinFilePath;
  }

  private appendWal(payload: { op: "PIN" | "UNPIN_SERVER"; record?: McpToolPinRecord; serverId?: string }): void {
    if (!this.persistenceEnabled) return;
    this.lastSeq += 1;
    const base: Omit<McpPinWalLine, "lineHash"> = {
      seq: this.lastSeq,
      ts: new Date().toISOString(),
      op: payload.op,
      ...(payload.record ? { record: payload.record } : {}),
      ...(payload.serverId ? { serverId: payload.serverId } : {}),
    };
    const envelope: McpPinWalLine = {
      ...base,
      lineHash: computeLineHash(base),
    };
    try {
      appendFileSync(this.pinFilePath, `${JSON.stringify(envelope)}\n`, "utf8");
    } catch {
      // keep running in-memory if storage becomes temporarily read-only
    }
  }
}

export class McpAuditTrail {
  private entries: AuditChainEntry[] = [];

  record(eventKind: string, summary: Record<string, string | number | boolean>): AuditChainEntry {
    const prev = this.entries.length > 0 ? this.entries[this.entries.length - 1] : null;
    const entry = appendAuditEntry(prev, eventKind, summary);
    this.entries.push(entry);
    return entry;
  }

  getSnapshot(limit = 50): {
    totalEntries: number;
    verification: { ok: boolean; brokenAt: number | null };
    entries: AuditChainEntry[];
  } {
    return {
      totalEntries: this.entries.length,
      verification: verifyAuditChain(this.entries),
      entries: this.entries.slice(-Math.max(1, Math.min(limit, 200))).reverse(),
    };
  }

  reset(): void {
    this.entries = [];
  }
}
