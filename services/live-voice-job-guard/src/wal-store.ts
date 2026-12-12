/**
 * Crash-Safe Append-Only WAL Store (Tuân thủ Luật 91/2025/QH15 kế thừa NĐ 13/2023)
 *
 * - Hỗ trợ biến môi trường VOICE_JOB_WAL_PATH (mặc định services/live-voice-job-guard/.cache/voice-job-wal.jsonl;
 *   tự chuyển sang /tmp khi UNIFIED_TMP_CACHE=1 hoặc môi trường Vercel Serverless).
 * - Chỉ lưu bản đã che sạch PII & tuyệt đối chặn ghi API Key xuống đĩa.
 * - Mỗi bản ghi gắn chuỗi băm mật mã SHA-256 chống sửa đổi (appendAuditEntry / verifyAuditChain).
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendAuditEntry,
  verifyAuditChain,
  type AuditChainEntry,
} from "../../../shared/security-core/src/index";
import { redactPiiStrict, scrubApiSecrets } from "./ai-provider-client";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_WAL_PATH = resolve(__dirname, "..", ".cache", "voice-job-wal.jsonl");

export interface RedactedCallTurnRecord {
  turnIndex: number;
  timestamp: string;
  captureMode: "EXTERNAL_MIC" | "INTERNAL_SYSTEM_AUDIO";
  redactedTranscript: string;
  safetyMeterScore: number;
  safetyLevel: "SAFE" | "CAUTION" | "DANGER_SCAM" | "CRITICAL_HANGUP";
  syntheticVoiceProbability: number;
  matchedStages: string[];
  providerUsed: string;
}

export interface StoredCallSession {
  sessionId: string;
  createdAt: string;
  updatedAt: string;
  captureMode: "EXTERNAL_MIC" | "INTERNAL_SYSTEM_AUDIO";
  peakScore: number;
  peakSafetyLevel: "SAFE" | "CAUTION" | "DANGER_SCAM" | "CRITICAL_HANGUP";
  peakDeepfakeScore: number;
  cumulativeStages: string[];
  turns: RedactedCallTurnRecord[];
}

export interface StoredJobScanSummary {
  scanId: string;
  timestamp: string;
  titleRedacted: string;
  riskScore: number;
  verdict: string;
  triggeredCount: number;
}

interface WalLinePayload {
  kind: "CALL_TURN" | "JOB_SCAN";
  sessionId?: string;
  turn?: RedactedCallTurnRecord;
  jobScan?: StoredJobScanSummary;
  audit: AuditChainEntry;
}

export class VoiceJobWalStore {
  private readonly walPath: string;
  private sessions = new Map<string, StoredCallSession>();
  private jobScans: StoredJobScanSummary[] = [];
  private auditChain: AuditChainEntry[] = [];
  private chainIntegrityOk = true;
  private chainBrokenAt: number | null = null;
  private dirEnsured = false;

  constructor(customPath?: string) {
    if (customPath) {
      this.walPath = customPath;
    } else if (process.env.VOICE_JOB_WAL_PATH?.trim()) {
      this.walPath = process.env.VOICE_JOB_WAL_PATH.trim();
    } else if (process.env.UNIFIED_TMP_CACHE === "1" || process.env.VERCEL === "1") {
      this.walPath = join(tmpdir(), "trustshield-voice-job-wal.jsonl");
    } else {
      this.walPath = DEFAULT_WAL_PATH;
    }
    this.reloadFromDisk();
  }

  getWalPath(): string {
    return this.walPath;
  }

  reloadFromDisk(): void {
    this.sessions.clear();
    this.jobScans = [];
    this.auditChain = [];
    this.chainIntegrityOk = true;
    this.chainBrokenAt = null;

    if (!existsSync(this.walPath)) return;

    const raw = readFileSync(this.walPath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (const line of lines) {
      try {
        const entry = JSON.parse(line) as WalLinePayload;
        if (entry.audit) {
          this.auditChain.push(entry.audit);
        }
        if (entry.kind === "CALL_TURN" && entry.sessionId && entry.turn) {
          this.applyCallTurnMemory(entry.sessionId, entry.turn);
        } else if (entry.kind === "JOB_SCAN" && entry.jobScan) {
          this.jobScans.unshift(entry.jobScan);
          if (this.jobScans.length > 100) this.jobScans.pop();
        }
      } catch {
        // Ignore truncated last line after abrupt crash
      }
    }

    const verified = verifyAuditChain(this.auditChain);
    this.chainIntegrityOk = verified.ok;
    this.chainBrokenAt = verified.brokenAt;
  }

  private applyCallTurnMemory(sessionId: string, turn: RedactedCallTurnRecord): StoredCallSession {
    const existing = this.sessions.get(sessionId);
    if (!existing) {
      const created: StoredCallSession = {
        sessionId,
        createdAt: turn.timestamp,
        updatedAt: turn.timestamp,
        captureMode: turn.captureMode,
        peakScore: turn.safetyMeterScore,
        peakSafetyLevel: turn.safetyLevel,
        peakDeepfakeScore: turn.syntheticVoiceProbability,
        cumulativeStages: [...turn.matchedStages],
        turns: [turn],
      };
      this.sessions.set(sessionId, created);
      if (this.sessions.size > 300) {
        const oldestKey = this.sessions.keys().next().value;
        if (oldestKey) this.sessions.delete(oldestKey);
      }
      return created;
    }

    existing.updatedAt = turn.timestamp;
    existing.captureMode = turn.captureMode;
    if (turn.safetyMeterScore >= existing.peakScore) {
      existing.peakScore = turn.safetyMeterScore;
      existing.peakSafetyLevel = turn.safetyLevel;
    }
    if (turn.syntheticVoiceProbability > existing.peakDeepfakeScore) {
      existing.peakDeepfakeScore = turn.syntheticVoiceProbability;
    }
    const stageSet = new Set([...existing.cumulativeStages, ...turn.matchedStages]);
    existing.cumulativeStages = Array.from(stageSet);
    existing.turns.push(turn);
    if (existing.turns.length > 40) existing.turns.shift();
    return existing;
  }

  private persistLine(payload: WalLinePayload, ephemeralKey?: string): void {
    const safeJson = scrubApiSecrets(JSON.stringify(payload), ephemeralKey);
    try {
      if (!this.dirEnsured) {
        mkdirSync(dirname(this.walPath), { recursive: true });
        this.dirEnsured = true;
      }
      appendFileSync(this.walPath, `${safeJson}\n`, "utf8");
    } catch {
      // Read-only filesystem fallback: keep in-memory state intact
    }
  }

  recordCallTurn(
    sessionId: string,
    turn: RedactedCallTurnRecord,
    ephemeralKey?: string,
  ): { session: StoredCallSession; auditHash: string } {
    const cleanTurn: RedactedCallTurnRecord = {
      ...turn,
      redactedTranscript: redactPiiStrict(turn.redactedTranscript, ephemeralKey).sanitizedText.slice(0, 600),
    };

    const session = this.applyCallTurnMemory(sessionId, cleanTurn);
    const prev = this.auditChain.length > 0 ? this.auditChain[this.auditChain.length - 1] : null;
    const audit = appendAuditEntry(prev, "LIVE_CALL_CHUNK_ANALYZED", {
      sessionId: sessionId.slice(0, 64),
      turnIndex: cleanTurn.turnIndex,
      captureMode: cleanTurn.captureMode,
      safetyScore: cleanTurn.safetyMeterScore,
      safetyLevel: cleanTurn.safetyLevel,
      deepfakeScore: cleanTurn.syntheticVoiceProbability,
    });
    this.auditChain.push(audit);

    this.persistLine(
      {
        kind: "CALL_TURN",
        sessionId,
        turn: cleanTurn,
        audit,
      },
      ephemeralKey,
    );

    return { session, auditHash: audit.hash };
  }

  recordJobScan(
    summary: StoredJobScanSummary,
    ephemeralKey?: string,
  ): { auditHash: string } {
    const cleanSummary: StoredJobScanSummary = {
      ...summary,
      titleRedacted: redactPiiStrict(summary.titleRedacted, ephemeralKey).sanitizedText.slice(0, 140),
    };
    this.jobScans.unshift(cleanSummary);
    if (this.jobScans.length > 100) this.jobScans.pop();

    const prev = this.auditChain.length > 0 ? this.auditChain[this.auditChain.length - 1] : null;
    const audit = appendAuditEntry(prev, "JOB_SCAM_ANALYZED", {
      scanId: cleanSummary.scanId,
      riskScore: cleanSummary.riskScore,
      verdict: cleanSummary.verdict,
      triggeredCount: cleanSummary.triggeredCount,
    });
    this.auditChain.push(audit);

    this.persistLine(
      {
        kind: "JOB_SCAN",
        jobScan: cleanSummary,
        audit,
      },
      ephemeralKey,
    );

    return { auditHash: audit.hash };
  }

  getSession(sessionId: string): StoredCallSession | null {
    return this.sessions.get(sessionId) ?? null;
  }

  listSessions(limit = 30): StoredCallSession[] {
    return Array.from(this.sessions.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, limit);
  }

  listRecentJobScans(limit = 20): StoredJobScanSummary[] {
    return this.jobScans.slice(0, limit);
  }

  getIntegrityStatus(): {
    ok: boolean;
    brokenAt: number | null;
    totalAuditEntries: number;
    totalSessions: number;
    latestHash: string;
  } {
    const verified = verifyAuditChain(this.auditChain);
    this.chainIntegrityOk = verified.ok;
    this.chainBrokenAt = verified.brokenAt;
    return {
      ok: this.chainIntegrityOk,
      brokenAt: this.chainBrokenAt,
      totalAuditEntries: this.auditChain.length,
      totalSessions: this.sessions.size,
      latestHash: this.auditChain.length > 0 ? this.auditChain[this.auditChain.length - 1].hash : "0".repeat(64),
    };
  }
}
