import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendAuditEntry,
  canonicalJson,
  redactPiiForLlm,
  sha256HexSync,
  verifyAuditChain,
  type AuditChainEntry,
} from "@hackathon/security-core";

/**
 * MÁY 5 (KHA) — SOC INCIDENT CASE MANAGEMENT ENGINE (CRASH-SAFE JSONL WAL + SHA-256 AUDIT CHAIN)
 * Quản lý vòng đời sự cố thực tế cho SOC ngân hàng/doanh nghiệp:
 *   OPEN -> TRIAGING -> CONTAINED -> RESOLVED -> POSTMORTEM_CLOSED
 * - Tự tính MTTD, MTTR, đếm ngược SLA (CRITICAL <= 15p, HIGH <= 60p, MEDIUM <= 240p, LOW <= 1440p).
 * - Lưu bền vững Crash-Safe vào `security-qa/.cache/soc-cases.jsonl` và niêm phong mọi thao tác bằng SHA-256 Hash Chain.
 * - Tự động lắng nghe luồng SSE từ M2 (:4001/api/v1/defense/stream) & M3 (:4002/api/v1/scam/stream) mở ticket khi gặp HIGH/CRITICAL.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CACHE_DIR = resolve(HERE, "../.cache");

export type CaseSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type CaseStatus = "OPEN" | "TRIAGING" | "CONTAINED" | "RESOLVED" | "POSTMORTEM_CLOSED";
export type CaseSource =
  | "AI_DEFENSE_SSE"
  | "ANTI_SCAM_SSE"
  | "MANUAL_TICKET"
  | "SOAR_PLAYBOOK"
  | "SRE_WATCHDOG";

export const SLA_MINUTES_BY_SEVERITY: Readonly<Record<CaseSeverity, number>> = {
  CRITICAL: 15,
  HIGH: 60,
  MEDIUM: 240,
  LOW: 1440,
};

const ALLOWED_TRANSITIONS: Readonly<Record<CaseStatus, readonly CaseStatus[]>> = {
  OPEN: ["TRIAGING", "CONTAINED", "RESOLVED"],
  TRIAGING: ["CONTAINED", "RESOLVED", "OPEN"],
  CONTAINED: ["RESOLVED", "TRIAGING", "POSTMORTEM_CLOSED"],
  RESOLVED: ["POSTMORTEM_CLOSED", "TRIAGING"],
  POSTMORTEM_CLOSED: [],
};

export interface CaseTimelineEvent {
  timestamp: string;
  actor: string;
  action: string;
  fromStatus?: CaseStatus;
  toStatus?: CaseStatus;
  note: string;
  auditHash: string;
}

export interface SocIncidentCase {
  caseId: string;
  title: string;
  description: string;
  severity: CaseSeverity;
  source: CaseSource;
  category: string;
  status: CaseStatus;
  assignee: string;
  detectedAt: string;
  openedAt: string;
  firstResponseAt: string | null;
  containedAt: string | null;
  resolvedAt: string | null;
  closedAt: string | null;
  slaMinutes: number;
  slaDeadlineAt: string;
  mttdMs: number;
  mttrMs: number | null;
  indicators: string[];
  linkedPlaybookRuns: string[];
  timeline: CaseTimelineEvent[];
}

export interface CreateCaseInput {
  title: string;
  description?: string;
  severity: CaseSeverity;
  source?: CaseSource;
  category?: string;
  assignee?: string;
  detectedAt?: string;
  indicators?: string[];
}

export interface TransitionCaseInput {
  toStatus: CaseStatus;
  actor?: string;
  note?: string;
  assignee?: string;
}

interface WalRecord {
  op: "CREATE_CASE" | "TRANSITION_CASE" | "ATTACH_PLAYBOOK" | "ADD_NOTE";
  timestamp: string;
  payload: Record<string, unknown>;
  auditEntry: AuditChainEntry;
}

export interface SocCaseMetrics {
  totalCases: number;
  openCount: number;
  byStatus: Record<CaseStatus, number>;
  bySeverity: Record<CaseSeverity, number>;
  avgMttdMs: number;
  avgMttrMs: number;
  slaBreachedCount: number;
  slaCompliancePct: number;
  auditChainLength: number;
  auditChainIntegrityOk: boolean;
  auditHeadHash: string | null;
  sseConnectedStreams: { aiDefense: boolean; antiScam: boolean };
}

export class SocCaseManager {
  private readonly cacheDir: string;
  private readonly walPath: string;
  private readonly cases = new Map<string, SocIncidentCase>();
  private readonly auditChain: AuditChainEntry[] = [];
  private walPayloadTamperedAt: number | null = null;
  private sequence = 0;
  private sseAbort: AbortController | null = null;
  private sseStatus = { aiDefense: false, antiScam: false };

  constructor(options?: { cacheDir?: string; seedDemo?: boolean }) {
    this.cacheDir = options?.cacheDir ?? process.env.SOC_CACHE_DIR ?? DEFAULT_CACHE_DIR;
    mkdirSync(this.cacheDir, { recursive: true });
    this.walPath = resolve(this.cacheDir, "soc-cases.jsonl");
    this.replayWal();

    if (options?.seedDemo && this.cases.size === 0) {
      this.seedDemoCases();
    }
  }

  public getWalPath(): string {
    return this.walPath;
  }

  private replayWal(): void {
    if (!existsSync(this.walPath)) return;
    const raw = readFileSync(this.walPath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (const line of lines) {
      let rec: WalRecord;
      try {
        rec = JSON.parse(line) as WalRecord;
      } catch {
        // Crash-safe WAL recovery: ignore truncated trailing partial line
        continue;
      }
      if (!rec || typeof rec !== "object" || !rec.auditEntry) continue;
      if (
        typeof rec.auditEntry.summary?.payloadSha256 === "string" &&
        this.walPayloadTamperedAt === null
      ) {
        const computedPayloadHash = sha256HexSync(canonicalJson(rec.payload));
        if (computedPayloadHash !== rec.auditEntry.summary.payloadSha256) {
          this.walPayloadTamperedAt = rec.auditEntry.index;
        }
      }
      this.auditChain.push(rec.auditEntry);
      this.applyWalRecord(rec);
    }
  }

  private applyWalRecord(rec: WalRecord): void {
    if (rec.op === "CREATE_CASE") {
      const raw = rec.payload.caseData as SocIncidentCase | undefined;
      if (raw && raw.caseId) {
        const c: SocIncidentCase = {
          ...raw,
          indicators: Array.isArray(raw.indicators) ? [...raw.indicators] : [],
          linkedPlaybookRuns: Array.isArray(raw.linkedPlaybookRuns) ? [...raw.linkedPlaybookRuns] : [],
          timeline: Array.isArray(raw.timeline) && raw.timeline.length > 0
            ? [...raw.timeline]
            : [
                {
                  timestamp: rec.timestamp,
                  actor: raw.source,
                  action: "CASE_OPENED",
                  toStatus: "OPEN",
                  note: `Incident opened with ${raw.severity} SLA (${raw.slaMinutes}m).`,
                  auditHash: rec.auditEntry.hash,
                },
              ],
        };
        this.cases.set(c.caseId, c);
        const num = Number(c.caseId.split("-").pop() || "0");
        if (Number.isFinite(num) && num > this.sequence) this.sequence = num;
      }
    } else if (rec.op === "TRANSITION_CASE") {
      const caseId = String(rec.payload.caseId ?? "");
      const target = this.cases.get(caseId);
      if (!target) return;
      const toStatus = rec.payload.toStatus as CaseStatus;
      const actor = String(rec.payload.actor ?? "SOC-Analyst");
      const note = String(rec.payload.note ?? "");
      const fromStatus = target.status;
      target.status = toStatus;
      if (typeof rec.payload.assignee === "string" && rec.payload.assignee.trim()) {
        target.assignee = rec.payload.assignee.trim();
      }
      if (!target.firstResponseAt && toStatus !== "OPEN") {
        target.firstResponseAt = rec.timestamp;
      }
      if (toStatus === "CONTAINED" && !target.containedAt) {
        target.containedAt = rec.timestamp;
        target.mttrMs = Math.max(0, new Date(rec.timestamp).getTime() - new Date(target.openedAt).getTime());
      }
      if (toStatus === "RESOLVED" && !target.resolvedAt) {
        target.resolvedAt = rec.timestamp;
        if (target.mttrMs === null) {
          target.mttrMs = Math.max(0, new Date(rec.timestamp).getTime() - new Date(target.openedAt).getTime());
        }
      }
      if (toStatus === "POSTMORTEM_CLOSED") {
        target.closedAt = rec.timestamp;
      }
      target.timeline.push({
        timestamp: rec.timestamp,
        actor,
        action: `STATUS_${fromStatus}_TO_${toStatus}`,
        fromStatus,
        toStatus,
        note,
        auditHash: rec.auditEntry.hash,
      });
    } else if (rec.op === "ATTACH_PLAYBOOK") {
      const caseId = String(rec.payload.caseId ?? "");
      const target = this.cases.get(caseId);
      if (!target) return;
      const runId = String(rec.payload.runId ?? "");
      const playbookId = String(rec.payload.playbookId ?? "");
      if (runId && !target.linkedPlaybookRuns.includes(runId)) {
        target.linkedPlaybookRuns.push(runId);
      }
      target.timeline.push({
        timestamp: rec.timestamp,
        actor: "SOAR-Engine",
        action: `PLAYBOOK_${playbookId}`,
        note: String(rec.payload.summary ?? `Executed ${playbookId} (${runId})`),
        auditHash: rec.auditEntry.hash,
      });
    } else if (rec.op === "ADD_NOTE") {
      const caseId = String(rec.payload.caseId ?? "");
      const target = this.cases.get(caseId);
      if (!target) return;
      target.timeline.push({
        timestamp: rec.timestamp,
        actor: String(rec.payload.actor ?? "SOC-Analyst"),
        action: "ANALYST_NOTE",
        note: String(rec.payload.note ?? ""),
        auditHash: rec.auditEntry.hash,
      });
    }
  }

  private persistWal(
    op: WalRecord["op"],
    eventKind: string,
    summary: Record<string, string | number | boolean>,
    payload: Record<string, unknown>,
    timestamp: string,
  ): WalRecord {
    const prev = this.auditChain.length > 0 ? this.auditChain[this.auditChain.length - 1] : null;
    const payloadSha256 = sha256HexSync(canonicalJson(payload));
    const auditEntry = appendAuditEntry(prev, eventKind, { ...summary, payloadSha256 }, timestamp);
    const rec: WalRecord = { op, timestamp, payload, auditEntry };
    appendFileSync(this.walPath, `${JSON.stringify(rec)}\n`, "utf8");
    this.auditChain.push(auditEntry);
    return rec;
  }

  public createCase(input: CreateCaseInput): SocIncidentCase {
    const now = new Date();
    const openedAt = now.toISOString();
    const detectedDate = input.detectedAt ? new Date(input.detectedAt) : new Date(now.getTime() - 1200);
    const detectedAt = Number.isNaN(detectedDate.getTime()) ? openedAt : detectedDate.toISOString();
    const mttdMs = Math.max(0, now.getTime() - new Date(detectedAt).getTime());

    const severity: CaseSeverity =
      input.severity === "CRITICAL" || input.severity === "HIGH" || input.severity === "MEDIUM" || input.severity === "LOW"
        ? input.severity
        : "HIGH";
    const slaMinutes = SLA_MINUTES_BY_SEVERITY[severity];
    const slaDeadlineAt = new Date(now.getTime() + slaMinutes * 60_000).toISOString();

    this.sequence += 1;
    const caseId = `SOC-2026-${String(this.sequence).padStart(4, "0")}`;
    const safeTitle = redactPiiForLlm(input.title || "Untitled Security Incident").sanitizedText.slice(0, 180);
    const safeDesc = redactPiiForLlm(input.description ?? "").sanitizedText.slice(0, 1200);
    const safeIndicators = (input.indicators ?? [])
      .slice(0, 20)
      .map((i) => redactPiiForLlm(String(i)).sanitizedText);

    const caseData: SocIncidentCase = {
      caseId,
      title: safeTitle,
      description: safeDesc,
      severity,
      source: input.source ?? "MANUAL_TICKET",
      category: input.category ?? "GENERAL_SECURITY_INCIDENT",
      status: "OPEN",
      assignee: input.assignee?.trim() || "SOC-Tier1-OnCall",
      detectedAt,
      openedAt,
      firstResponseAt: null,
      containedAt: null,
      resolvedAt: null,
      closedAt: null,
      slaMinutes,
      slaDeadlineAt,
      mttdMs,
      mttrMs: null,
      indicators: safeIndicators,
      linkedPlaybookRuns: [],
      timeline: [],
    };

    const rec = this.persistWal(
      "CREATE_CASE",
      "SOC_CASE_CREATED",
      {
        caseId,
        severity,
        source: caseData.source,
        category: caseData.category,
        slaMinutes,
      },
      { caseData },
      openedAt,
    );

    caseData.timeline.push({
      timestamp: openedAt,
      actor: caseData.source,
      action: "CASE_OPENED",
      toStatus: "OPEN",
      note: `Incident opened with ${severity} SLA (${slaMinutes}m).`,
      auditHash: rec.auditEntry.hash,
    });
    this.cases.set(caseId, caseData);
    return this.decorateCase(caseData);
  }

  public transitionCase(
    caseId: string,
    input: TransitionCaseInput,
  ): { ok: true; caseData: SocIncidentCase } | { ok: false; code: string; message: string; statusCode: number } {
    const existing = this.cases.get(caseId);
    if (!existing) {
      return { ok: false, code: "CASE_NOT_FOUND", message: `Case '${caseId}' not found.`, statusCode: 404 };
    }
    const allowed = ALLOWED_TRANSITIONS[existing.status] ?? [];
    if (!allowed.includes(input.toStatus)) {
      return {
        ok: false,
        code: "INVALID_STATE_TRANSITION",
        message: `Cannot transition case '${caseId}' from ${existing.status} to ${input.toStatus}. Allowed: [${allowed.join(", ")}].`,
        statusCode: 409,
      };
    }

    const nowIso = new Date().toISOString();
    const safeNote = redactPiiForLlm(input.note ?? `Transitioned to ${input.toStatus}`).sanitizedText.slice(0, 600);
    const actor = (input.actor ?? "SOC-Lead").trim().slice(0, 64);

    const rec = this.persistWal(
      "TRANSITION_CASE",
      "SOC_CASE_TRANSITIONED",
      {
        caseId,
        fromStatus: existing.status,
        toStatus: input.toStatus,
        actor,
      },
      {
        caseId,
        toStatus: input.toStatus,
        actor,
        note: safeNote,
        assignee: input.assignee,
      },
      nowIso,
    );
    this.applyWalRecord(rec);
    return { ok: true, caseData: this.decorateCase(existing) };
  }

  public attachPlaybookRun(caseId: string, playbookId: string, runId: string, summary: string): boolean {
    const existing = this.cases.get(caseId);
    if (!existing) return false;
    const nowIso = new Date().toISOString();
    const safeSummary = redactPiiForLlm(summary).sanitizedText.slice(0, 500);
    const rec = this.persistWal(
      "ATTACH_PLAYBOOK",
      "SOC_PLAYBOOK_ATTACHED",
      { caseId, playbookId, runId },
      { caseId, playbookId, runId, summary: safeSummary },
      nowIso,
    );
    this.applyWalRecord(rec);
    return true;
  }

  public addNote(caseId: string, actor: string, note: string): SocIncidentCase | null {
    const existing = this.cases.get(caseId);
    if (!existing) return null;
    const nowIso = new Date().toISOString();
    const safeNote = redactPiiForLlm(note).sanitizedText.slice(0, 800);
    const rec = this.persistWal(
      "ADD_NOTE",
      "SOC_CASE_NOTE",
      { caseId, actor: actor.slice(0, 64) },
      { caseId, actor: actor.slice(0, 64), note: safeNote },
      nowIso,
    );
    this.applyWalRecord(rec);
    return this.decorateCase(existing);
  }

  private decorateCase(c: SocIncidentCase): SocIncidentCase & { slaRemainingSec: number; slaBreached: boolean } {
    const nowMs = Date.now();
    const deadlineMs = new Date(c.slaDeadlineAt).getTime();
    const settled = c.status === "CONTAINED" || c.status === "RESOLVED" || c.status === "POSTMORTEM_CLOSED";
    const compareMs = settled && c.containedAt ? new Date(c.containedAt).getTime() : nowMs;
    const slaRemainingSec = Math.round((deadlineMs - compareMs) / 1000);
    const slaBreached = slaRemainingSec < 0;
    return { ...c, slaRemainingSec, slaBreached };
  }

  public listCases(filters?: { status?: string; severity?: string }): Array<SocIncidentCase & { slaRemainingSec: number; slaBreached: boolean }> {
    let arr = Array.from(this.cases.values()).map((c) => this.decorateCase(c));
    if (filters?.status && filters.status !== "ALL") {
      arr = arr.filter((c) => c.status === filters.status);
    }
    if (filters?.severity && filters.severity !== "ALL") {
      arr = arr.filter((c) => c.severity === filters.severity);
    }
    return arr.sort((a, b) => b.openedAt.localeCompare(a.openedAt));
  }

  public getCase(caseId: string): (SocIncidentCase & { slaRemainingSec: number; slaBreached: boolean }) | null {
    const found = this.cases.get(caseId);
    return found ? this.decorateCase(found) : null;
  }

  public verifyIntegrity(): { ok: boolean; brokenAt: number | null; totalEntries: number; headHash: string | null } {
    const check = verifyAuditChain(this.auditChain);
    const payloadOk = this.walPayloadTamperedAt === null;
    const ok = check.ok && payloadOk;
    const brokenAt = !check.ok ? check.brokenAt : this.walPayloadTamperedAt;
    return {
      ok,
      brokenAt,
      totalEntries: this.auditChain.length,
      headHash: this.auditChain.length > 0 ? this.auditChain[this.auditChain.length - 1].hash : null,
    };
  }

  public getAuditEntries(limit = 50): AuditChainEntry[] {
    return this.auditChain.slice(-Math.max(1, Math.min(500, limit)));
  }

  public getMetrics(): SocCaseMetrics {
    const all = this.listCases();
    const byStatus: Record<CaseStatus, number> = {
      OPEN: 0,
      TRIAGING: 0,
      CONTAINED: 0,
      RESOLVED: 0,
      POSTMORTEM_CLOSED: 0,
    };
    const bySeverity: Record<CaseSeverity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    let mttdSum = 0;
    let mttrSum = 0;
    let mttrCount = 0;
    let breached = 0;

    for (const c of all) {
      byStatus[c.status] += 1;
      bySeverity[c.severity] += 1;
      mttdSum += c.mttdMs;
      if (typeof c.mttrMs === "number") {
        mttrSum += c.mttrMs;
        mttrCount += 1;
      }
      if (c.slaBreached) breached += 1;
    }

    const integrity = this.verifyIntegrity();
    return {
      totalCases: all.length,
      openCount: byStatus.OPEN + byStatus.TRIAGING,
      byStatus,
      bySeverity,
      avgMttdMs: all.length > 0 ? Math.round(mttdSum / all.length) : 0,
      avgMttrMs: mttrCount > 0 ? Math.round(mttrSum / mttrCount) : 0,
      slaBreachedCount: breached,
      slaCompliancePct: all.length > 0 ? Number((((all.length - breached) / all.length) * 100).toFixed(2)) : 100,
      auditChainLength: integrity.totalEntries,
      auditChainIntegrityOk: integrity.ok,
      auditHeadHash: integrity.headHash,
      sseConnectedStreams: { ...this.sseStatus },
    };
  }

  /** Ingest an incoming SSE alert object; auto-opens a ticket when severity is HIGH or CRITICAL */
  public ingestSseAlert(source: "AI_DEFENSE_SSE" | "ANTI_SCAM_SSE", alert: Record<string, unknown>): SocIncidentCase | null {
    const rawLevel = String(alert.riskLevel ?? alert.severity ?? "LOW").toUpperCase();
    if (rawLevel !== "HIGH" && rawLevel !== "CRITICAL") return null;
    const severity: CaseSeverity = rawLevel === "CRITICAL" ? "CRITICAL" : "HIGH";
    const attackType = String(alert.attackType ?? alert.category ?? "LIVE_THREAT_EVENT");
    const summary = String(alert.summary ?? alert.message ?? `${attackType} detected via ${source}`);
    return this.createCase({
      title: `[AUTO-SSE] ${attackType}`,
      description: summary,
      severity,
      source,
      category: attackType,
      detectedAt: typeof alert.timestamp === "string" ? alert.timestamp : undefined,
      indicators: alert.auditHash ? [`audit:${String(alert.auditHash).slice(0, 16)}`] : [],
    });
  }

  /** Background non-blocking SSE listeners to :4001 and :4002 */
  public startSseIngestion(aiDefenseUrl: string, antiScamUrl: string): void {
    this.stopSseIngestion();
    this.sseAbort = new AbortController();
    const signal = this.sseAbort.signal;

    const connectLoop = async (url: string, source: "AI_DEFENSE_SSE" | "ANTI_SCAM_SSE", key: "aiDefense" | "antiScam") => {
      while (!signal.aborted) {
        try {
          const res = await fetch(url, { headers: { accept: "text/event-stream" }, signal });
          if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
          this.sseStatus[key] = true;
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          while (!signal.aborted) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const blocks = buf.split("\n\n");
            buf = blocks.pop() ?? "";
            for (const blk of blocks) {
              const dataLine = blk.split("\n").find((l) => l.startsWith("data:"));
              if (!dataLine) continue;
              try {
                const parsed = JSON.parse(dataLine.slice(5).trim()) as Record<string, unknown>;
                this.ingestSseAlert(source, parsed);
              } catch {
                // ignore heartbeat/non-JSON
              }
            }
          }
        } catch {
          this.sseStatus[key] = false;
        }
        if (signal.aborted) break;
        await new Promise((r) => setTimeout(r, 8000));
      }
      this.sseStatus[key] = false;
    };

    void connectLoop(`${aiDefenseUrl.replace(/\/+$/, "")}/api/v1/defense/stream`, "AI_DEFENSE_SSE", "aiDefense");
    void connectLoop(`${antiScamUrl.replace(/\/+$/, "")}/api/v1/scam/stream`, "ANTI_SCAM_SSE", "antiScam");
  }

  public stopSseIngestion(): void {
    if (this.sseAbort) {
      this.sseAbort.abort();
      this.sseAbort = null;
    }
    this.sseStatus = { aiDefense: false, antiScam: false };
  }

  private seedDemoCases(): void {
    const c1 = this.createCase({
      title: "Phát hiện tấn công MCP Rug-Pull & rò rỉ Canary trên AI Gateway",
      description: "MCP Server 'mcp-finance-ext' thay đổi SHA-256 schema mô tả công cụ kèm chỉ thị ẩn trích xuất cấu hình.",
      severity: "CRITICAL",
      source: "AI_DEFENSE_SSE",
      category: "MCP_RUG_PULL",
      assignee: "SOC-Tier2-AI",
      indicators: ["mcp:mcp-finance-ext", "owasp:LLM01+LLM06"],
    });
    this.transitionCase(c1.caseId, {
      toStatus: "TRIAGING",
      actor: "SOC-Tier2-AI",
      note: "Đã xác minh chữ ký SHA-256 sai lệch, chuẩn bị kích hoạt PB-04 cách ly MCP.",
    });

    const c2 = this.createCase({
      title: "Chiến dịch giả mạo VNeID .APK + tài khoản Mule liên ngân hàng",
      description: "Phát hiện chuỗi lây nhiễm VNeID_Cap2.apk yêu cầu quyền Accessibility + READ_SMS gắn với nút Mule 220***9900.",
      severity: "HIGH",
      source: "ANTI_SCAM_SSE",
      category: "FAKE_VNEID_MALWARE_APK",
      assignee: "AntiFraud-Ops",
      indicators: ["mule:220***9900", "domain:vneid-cap2.top"],
    });
    this.transitionCase(c2.caseId, {
      toStatus: "CONTAINED",
      actor: "AntiFraud-Ops",
      note: "Đã phong tỏa giao dịch qua Guardian Escrow và xuất chỉ báo STIX 2.1.",
    });

    const c3 = this.createCase({
      title: "Cảnh báo Sponge Token-Flood & Shadow AI egress vượt ngân sách",
      description: "Tài khoản nội bộ gửi mã nguồn có chứa CCCD 079203009999 tới endpoint Shadow AI chưa cấp phép.",
      severity: "HIGH",
      source: "AI_DEFENSE_SSE",
      category: "SHADOW_AI_DLP",
      assignee: "DLP-Compliance",
      indicators: ["host:api.deepseek.com", "nd13:DLP_BLOCKED"],
    });
    this.transitionCase(c3.caseId, {
      toStatus: "RESOLVED",
      actor: "DLP-Compliance",
      note: "Đã chặn outbound tại LLM Gateway, che PII tự động trước khi rời mạng nội bộ.",
    });
  }
}
