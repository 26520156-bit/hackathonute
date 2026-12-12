import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, sha256HexSync } from "@hackathon/security-core";

/**
 * Crash-Safe Hash-Chained JSONL Write-Ahead Log (WAL) for Screen Guardian (:4012).
 *
 * Security & Privacy Invariants (Nghị định 13/2023/NĐ-CP):
 * - Every entry is cryptographically chained via SHA-256 (prevHash -> entryHash).
 * - Recovers cleanly across process restarts and ignores torn partial trailing lines.
 * - Supports SCREEN_GUARDIAN_WAL_PATH env override (Vercel /tmp or isolated test runs).
 * - Enforces ZERO raw face images & ZERO plaintext secrets before persisting to disk.
 */

export type GuardianWalEventKind =
  | "CONSENT_DECIDED"
  | "CONSENT_REVOKED"
  | "SCREEN_FRAME_ANALYZED"
  | "PII_SHARE_DECISION"
  | "FACE_ENROLLED"
  | "FACE_VERIFY_RESULT"
  | "PIN_CONFIGURED"
  | "PIN_ATTEMPT_STATE"
  | "PIN_RECOVERED"
  | "HOST_AGENT_PAIRED"
  | "HOST_AGENT_TELEMETRY"
  | "HOST_AGENT_DISCONNECTED";

export interface GuardianWalEntry {
  seq: number;
  kind: GuardianWalEventKind;
  timestamp: string;
  prevHash: string;
  entryHash: string;
  payload: Record<string, unknown>;
}

const GENESIS_HASH = "0".repeat(64);
const FORBIDDEN_RAW_KEYS = new Set([
  "rawImage",
  "faceImageBase64",
  "frameBase64",
  "imageBase64",
  "plaintextPin",
  "pin",
  "newPin",
  "rawCccd",
  "securityAnswer",
  "password",
]);

function assertZeroPlaintextPayload(obj: unknown, path = "payload"): void {
  if (!obj || typeof obj !== "object") return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      assertZeroPlaintextPayload(obj[i], `${path}[${i}]`);
    }
    return;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (FORBIDDEN_RAW_KEYS.has(k)) {
      throw new Error(`WAL privacy violation: forbidden raw field '${path}.${k}' must never be written to disk.`);
    }
    if (typeof v === "string" && /^data:image\/(jpeg|png|webp);base64,/i.test(v)) {
      throw new Error(`WAL privacy violation: raw base64 image detected in '${path}.${k}'.`);
    }
    if (v && typeof v === "object") {
      assertZeroPlaintextPayload(v, `${path}.${k}`);
    }
  }
}

export function resolveDefaultWalPath(): string {
  const override = (process.env.SCREEN_GUARDIAN_WAL_PATH ?? "").trim();
  if (override) return override;
  const appRoot = fileURLToPath(new URL("..", import.meta.url));
  return join(appRoot, ".cache", "screen-guardian-wal.jsonl");
}

export class GuardianWalStore {
  public readonly filePath: string;
  private entries: GuardianWalEntry[] = [];
  private lastHash: string = GENESIS_HASH;
  private seq = 0;

  constructor(customPath?: string) {
    this.filePath = customPath ?? resolveDefaultWalPath();
    this.ensureDirectory();
    this.loadFromDisk();
  }

  private ensureDirectory(): void {
    const dir = dirname(this.filePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
  }

  private computeEntryHash(
    seq: number,
    kind: GuardianWalEventKind,
    timestamp: string,
    prevHash: string,
    payload: Record<string, unknown>,
  ): string {
    return sha256HexSync(canonicalJson({ seq, kind, timestamp, prevHash, payload }));
  }

  private loadFromDisk(): void {
    this.entries = [];
    this.lastHash = GENESIS_HASH;
    this.seq = 0;

    if (!existsSync(this.filePath)) return;
    const raw = readFileSync(this.filePath, "utf8");
    const lines = raw.split(/\r?\n/);

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as GuardianWalEntry;
        if (
          typeof parsed.seq === "number" &&
          typeof parsed.kind === "string" &&
          typeof parsed.timestamp === "string" &&
          typeof parsed.prevHash === "string" &&
          typeof parsed.entryHash === "string" &&
          parsed.payload &&
          typeof parsed.payload === "object"
        ) {
          this.entries.push(parsed);
          this.seq = parsed.seq;
          this.lastHash = parsed.entryHash;
        }
      } catch {
        // Crash-recovery tolerance: safely ignore torn trailing line
      }
    }
  }

  public append(kind: GuardianWalEventKind, payload: Record<string, unknown>): GuardianWalEntry {
    assertZeroPlaintextPayload(payload);

    const nextSeq = this.seq + 1;
    const timestamp = new Date().toISOString();
    const prevHash = this.lastHash;
    const entryHash = this.computeEntryHash(nextSeq, kind, timestamp, prevHash, payload);

    const entry: GuardianWalEntry = {
      seq: nextSeq,
      kind,
      timestamp,
      prevHash,
      entryHash,
      payload,
    };

    this.ensureDirectory();
    appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, { encoding: "utf8" });

    this.entries.push(entry);
    this.seq = nextSeq;
    this.lastHash = entryHash;
    return entry;
  }

  public getAllEntries(): readonly GuardianWalEntry[] {
    return this.entries;
  }

  public getRecentEntries(limit = 50): GuardianWalEntry[] {
    const capped = Math.max(1, Math.min(200, limit));
    return this.entries.slice(-capped).reverse();
  }

  public getHeadHash(): string {
    return this.lastHash;
  }

  public verifyIntegrity(): {
    valid: boolean;
    totalEntries: number;
    headHash: string;
    firstBrokenSeq: number | null;
    reason: string;
  } {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      if (entry.seq !== i + 1) {
        return {
          valid: false,
          totalEntries: this.entries.length,
          headHash: this.lastHash,
          firstBrokenSeq: entry.seq,
          reason: `Sequence mismatch at index ${i}: expected ${i + 1}, got ${entry.seq}`,
        };
      }
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: this.entries.length,
          headHash: this.lastHash,
          firstBrokenSeq: entry.seq,
          reason: `Chain link broken at seq ${entry.seq}: prevHash mismatch`,
        };
      }
      const recomputed = this.computeEntryHash(
        entry.seq,
        entry.kind,
        entry.timestamp,
        entry.prevHash,
        entry.payload,
      );
      if (recomputed !== entry.entryHash) {
        return {
          valid: false,
          totalEntries: this.entries.length,
          headHash: this.lastHash,
          firstBrokenSeq: entry.seq,
          reason: `Tampering detected at seq ${entry.seq}: entryHash mismatch`,
        };
      }
      expectedPrev = entry.entryHash;
    }

    return {
      valid: true,
      totalEntries: this.entries.length,
      headHash: this.lastHash,
      firstBrokenSeq: null,
      reason: "Chuỗi kiểm toán SHA-256 nguyên vẹn 100%.",
    };
  }
}
