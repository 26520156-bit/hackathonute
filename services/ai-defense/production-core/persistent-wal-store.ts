import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, logStructuredSecurityEvent, sha256HexSync } from "@hackathon/security-core";

/**
 * CRASH-SAFE APPEND-ONLY WAL + ATOMIC SNAPSHOT STORE (Thuần TypeScript, 0 dependency ngoài)
 * Lưu bền vững trạng thái AI Defense (Audit Chain, Dynamic Policies, Salted scrypt API Keys,
 * MCP Schema Pins, SOAR DLQ) tại `services/ai-defense/.cache/prod-state/`.
 *
 * Cơ chế bảo toàn dữ liệu chuẩn Production:
 *  1. Mọi thay đổi đều ghi nối đuôi (append-only) vào `<namespace>.wal.ndjson` kèm SHA-256 từng dòng.
 *  2. Khi khởi động lại: nạp `<namespace>.snapshot.json` (xác thực SHA-256), sau đó replay các dòng
 *     WAL hợp lệ có `seq > snapshot.lastSeq`.
 *  3. Tự phục hồi khi file WAL có dòng bị cắt cụt / corrupt do mất điện: bỏ qua dòng hỏng,
 *     ghi nhận `corruptedLinesSkipped`, giữ nguyên 100% các bản ghi hợp lệ còn lại.
 *  4. Compaction tự động (write temp -> atomic rename -> truncate WAL) tránh phình ổ đĩa.
 */

export interface WalRecordEnvelope<TOp extends string = string, TPayload = unknown> {
  seq: number;
  ts: string;
  op: TOp;
  payload: TPayload;
  sha256: string;
}

export interface SnapshotEnvelope<TState> {
  namespace: string;
  lastSeq: number;
  savedAt: string;
  state: TState;
  sha256: string;
}

export interface WalRecoveryReport<TState> {
  namespace: string;
  state: TState;
  lastSeq: number;
  snapshotLoaded: boolean;
  walEntriesReplayed: number;
  corruptedLinesSkipped: number;
  storageDir: string;
  persistenceEnabled: boolean;
}

export interface PersistentWalStoreOptions<TState, TOp extends string, TPayload> {
  namespace: string;
  storageDir?: string;
  compactThreshold?: number;
  initialState: () => TState;
  applyOp: (state: TState, op: TOp, payload: TPayload) => TState;
  cloneState?: (state: TState) => TState;
}

const DEFAULT_STATE_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../.cache/prod-state",
);

export function resolveDefaultStateDir(): string {
  const envDir = process.env.AI_DEFENSE_STATE_DIR?.trim();
  if (envDir) return resolve(envDir);
  return DEFAULT_STATE_DIR;
}

function ensureWritableDir(primaryDir: string): { dir: string; writable: boolean } {
  if (process.env.AI_DEFENSE_PERSISTENCE === "0") {
    return { dir: primaryDir, writable: false };
  }
  try {
    mkdirSync(primaryDir, { recursive: true });
    return { dir: primaryDir, writable: true };
  } catch {
    // Fallback an toàn cho container readOnlyRootFilesystem (tmpfs tại /tmp)
    const fallback = "/tmp/ai-defense-prod-state";
    try {
      mkdirSync(fallback, { recursive: true });
      return { dir: fallback, writable: true };
    } catch {
      return { dir: primaryDir, writable: false };
    }
  }
}

function computeWalLineHash<TOp extends string, TPayload>(
  seq: number,
  ts: string,
  op: TOp,
  payload: TPayload,
): string {
  return sha256HexSync(canonicalJson({ seq, ts, op, payload }));
}

function computeSnapshotHash<TState>(
  namespace: string,
  lastSeq: number,
  savedAt: string,
  state: TState,
): string {
  return sha256HexSync(canonicalJson({ namespace, lastSeq, savedAt, state }));
}

export class PersistentWalStore<TState, TOp extends string = string, TPayload = unknown> {
  private readonly namespace: string;
  private readonly compactThreshold: number;
  private readonly initialStateFactory: () => TState;
  private readonly applyOp: (state: TState, op: TOp, payload: TPayload) => TState;
  private readonly cloneState: (state: TState) => TState;

  private storageDir: string;
  private persistenceEnabled: boolean;
  private state: TState;
  private lastSeq = 0;
  private walEntriesSinceCompact = 0;
  private lastRecovery: WalRecoveryReport<TState>;

  constructor(options: PersistentWalStoreOptions<TState, TOp, TPayload>) {
    this.namespace = options.namespace.replace(/[^a-zA-Z0-9_-]/g, "_");
    this.compactThreshold = Math.max(10, options.compactThreshold ?? 120);
    this.initialStateFactory = options.initialState;
    this.applyOp = options.applyOp;
    this.cloneState = options.cloneState ?? ((s) => structuredClone(s));

    const targetDir = options.storageDir ?? resolveDefaultStateDir();
    const resolved = ensureWritableDir(targetDir);
    this.storageDir = resolved.dir;
    this.persistenceEnabled = resolved.writable;
    this.state = this.initialStateFactory();
    this.lastRecovery = this.recoverFromDisk();
  }

  getWalPath(): string {
    return join(this.storageDir, `${this.namespace}.wal.ndjson`);
  }

  getSnapshotPath(): string {
    return join(this.storageDir, `${this.namespace}.snapshot.json`);
  }

  getState(): TState {
    return this.state;
  }

  getRecoveryReport(): WalRecoveryReport<TState> {
    return {
      ...this.lastRecovery,
      state: this.cloneState(this.state),
    };
  }

  getStats(): {
    namespace: string;
    storageDir: string;
    persistenceEnabled: boolean;
    lastSeq: number;
    walEntriesSinceCompact: number;
    corruptedLinesSkipped: number;
  } {
    return {
      namespace: this.namespace,
      storageDir: this.storageDir,
      persistenceEnabled: this.persistenceEnabled,
      lastSeq: this.lastSeq,
      walEntriesSinceCompact: this.walEntriesSinceCompact,
      corruptedLinesSkipped: this.lastRecovery.corruptedLinesSkipped,
    };
  }

  /**
   * Khôi phục lại từ thư mục bất kỳ (dùng cho test crash-recovery hoặc đổi state dir runtime).
   */
  rehydrate(customStorageDir?: string): WalRecoveryReport<TState> {
    if (customStorageDir !== undefined) {
      const resolved = ensureWritableDir(customStorageDir);
      this.storageDir = resolved.dir;
      this.persistenceEnabled = resolved.writable;
    }
    this.state = this.initialStateFactory();
    this.lastSeq = 0;
    this.walEntriesSinceCompact = 0;
    this.lastRecovery = this.recoverFromDisk();
    return this.getRecoveryReport();
  }

  private recoverFromDisk(): WalRecoveryReport<TState> {
    let snapshotLoaded = false;
    let walEntriesReplayed = 0;
    let corruptedLinesSkipped = 0;

    if (!this.persistenceEnabled) {
      return {
        namespace: this.namespace,
        state: this.state,
        lastSeq: 0,
        snapshotLoaded: false,
        walEntriesReplayed: 0,
        corruptedLinesSkipped: 0,
        storageDir: this.storageDir,
        persistenceEnabled: false,
      };
    }

    // Bước 1: Đọc & kiểm tra SHA-256 của Snapshot gần nhất
    const snapPath = this.getSnapshotPath();
    if (existsSync(snapPath)) {
      try {
        const rawSnap = readFileSync(snapPath, "utf8");
        const parsed = JSON.parse(rawSnap) as SnapshotEnvelope<TState>;
        const expectedHash = computeSnapshotHash(
          parsed.namespace,
          parsed.lastSeq,
          parsed.savedAt,
          parsed.state,
        );
        if (parsed.namespace === this.namespace && expectedHash === parsed.sha256) {
          this.state = parsed.state;
          this.lastSeq = parsed.lastSeq;
          snapshotLoaded = true;
        } else {
          corruptedLinesSkipped += 1;
          logStructuredSecurityEvent("WARN", "ai-defense", "WAL_SNAPSHOT_CHECKSUM_MISMATCH", {
            namespace: this.namespace,
          });
        }
      } catch {
        corruptedLinesSkipped += 1;
        logStructuredSecurityEvent("WARN", "ai-defense", "WAL_SNAPSHOT_CORRUPT_SKIPPED", {
          namespace: this.namespace,
        });
      }
    }

    // Bước 2: Replay từng dòng WAL có seq > lastSeq, bỏ qua an toàn các dòng hỏng/cắt cụt
    const walPath = this.getWalPath();
    if (existsSync(walPath)) {
      try {
        const rawWal = readFileSync(walPath, "utf8");
        const lines = rawWal.split(/\r?\n/);
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          try {
            const entry = JSON.parse(trimmed) as WalRecordEnvelope<TOp, TPayload>;
            if (
              typeof entry.seq !== "number" ||
              typeof entry.ts !== "string" ||
              typeof entry.op !== "string" ||
              typeof entry.sha256 !== "string"
            ) {
              corruptedLinesSkipped += 1;
              continue;
            }
            const expectedHash = computeWalLineHash(entry.seq, entry.ts, entry.op, entry.payload);
            if (expectedHash !== entry.sha256) {
              corruptedLinesSkipped += 1;
              continue;
            }
            if (entry.seq <= this.lastSeq) continue;

            this.state = this.applyOp(this.state, entry.op, entry.payload);
            this.lastSeq = entry.seq;
            walEntriesReplayed += 1;
            this.walEntriesSinceCompact += 1;
          } catch {
            corruptedLinesSkipped += 1;
          }
        }
      } catch {
        corruptedLinesSkipped += 1;
      }
    }

    return {
      namespace: this.namespace,
      state: this.state,
      lastSeq: this.lastSeq,
      snapshotLoaded,
      walEntriesReplayed,
      corruptedLinesSkipped,
      storageDir: this.storageDir,
      persistenceEnabled: true,
    };
  }

  /**
   * Ghi thao tác vào WAL (append-only + SHA-256) và cập nhật trạng thái trong RAM.
   */
  append(op: TOp, payload: TPayload): TState {
    const seq = this.lastSeq + 1;
    const ts = new Date().toISOString();
    const sha256 = computeWalLineHash(seq, ts, op, payload);
    const envelope: WalRecordEnvelope<TOp, TPayload> = { seq, ts, op, payload, sha256 };

    if (this.persistenceEnabled) {
      try {
        appendFileSync(this.getWalPath(), `${JSON.stringify(envelope)}\n`, "utf8");
      } catch {
        // Không làm treo luồng phục vụ nếu đĩa đầy/read-only
      }
    }

    this.state = this.applyOp(this.state, op, payload);
    this.lastSeq = seq;
    this.walEntriesSinceCompact += 1;

    if (this.persistenceEnabled && this.walEntriesSinceCompact >= this.compactThreshold) {
      this.compact();
    }

    return this.state;
  }

  /**
   * Nén WAL thành Snapshot nguyên tử (write temp -> rename atomic -> cắt ngắn WAL).
   */
  compact(): { compacted: boolean; lastSeq: number; snapshotSha256: string | null } {
    if (!this.persistenceEnabled) {
      return { compacted: false, lastSeq: this.lastSeq, snapshotSha256: null };
    }

    const savedAt = new Date().toISOString();
    const sha256 = computeSnapshotHash(this.namespace, this.lastSeq, savedAt, this.state);
    const snapshot: SnapshotEnvelope<TState> = {
      namespace: this.namespace,
      lastSeq: this.lastSeq,
      savedAt,
      state: this.state,
      sha256,
    };

    const snapPath = this.getSnapshotPath();
    const tmpPath = `${snapPath}.tmp.${process.pid}.${Date.now()}`;
    try {
      writeFileSync(tmpPath, JSON.stringify(snapshot), "utf8");
      renameSync(tmpPath, snapPath);
      writeFileSync(this.getWalPath(), "", "utf8");
      this.walEntriesSinceCompact = 0;
      return { compacted: true, lastSeq: this.lastSeq, snapshotSha256: sha256 };
    } catch {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
      return { compacted: false, lastSeq: this.lastSeq, snapshotSha256: null };
    }
  }
}
