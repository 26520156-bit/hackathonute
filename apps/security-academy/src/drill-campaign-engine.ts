import { randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CircuitBreaker,
  analyzeScamMessageBaseline,
  canonicalJson,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
  sha256HexSync,
} from "@hackathon/security-core";
import { certificateNotary } from "./certificate-notary";
import {
  ACADEMY_SCENARIOS,
  TRACK_METADATA,
  findScenarioById,
  type AcademyTrackId,
  type SkillAxis,
} from "./curriculum-corpus";

const DEFAULT_WAL_PATH = join(fileURLToPath(new URL("..", import.meta.url)), ".cache", "academy-wal.jsonl");
const AI_DEFENSE_URL = process.env.AI_DEFENSE_URL ?? "http://localhost:4001";
const ANTI_SCAM_URL = process.env.ANTI_SCAM_URL ?? "http://localhost:4002";
const UPSTREAM_TIMEOUT_MS = Number(process.env.ACADEMY_UPSTREAM_TIMEOUT_MS ?? 1400);

const m2Breaker = new CircuitBreaker("academy-m2-4001", 3, 10_000);
const m3Breaker = new CircuitBreaker("academy-m3-4002", 3, 10_000);

export const STANDARD_DEPARTMENTS = [
  "Kế toán",
  "Kinh doanh",
  "Kỹ thuật",
  "CSKH",
  "Thu ngân",
  "Lãnh đạo",
] as const;

export interface DrillAttemptRecord {
  attemptId: string;
  learnerName: string;
  department: string;
  scenarioId: string;
  track: AcademyTrackId;
  skillAxis: SkillAxis;
  choices: [string, string, string];
  scorePercent: number;
  fellForTrap: boolean;
  reportedCorrectly: boolean;
  detectSeconds: number;
  campaignId?: string;
  completedAt: string;
}

export interface DrillCampaignRecord {
  campaignId: string;
  title: string;
  targetDepartment: string;
  track: AcademyTrackId;
  scenarioIds: string[];
  standardRef: string;
  createdBy: string;
  createdAt: string;
  status: "ACTIVE" | "COMPLETED";
}

type AcademyWalEvent =
  | { kind: "CAMPAIGN"; data: DrillCampaignRecord }
  | { kind: "ATTEMPT"; data: DrillAttemptRecord };

export class DrillCampaignEngine {
  private readonly walPath: string;
  private readonly campaigns = new Map<string, DrillCampaignRecord>();
  private readonly attempts: DrillAttemptRecord[] = [];
  private coachStats = { dlpPractices: 0, dlpPasses: 0, scamDissections: 0 };

  constructor(walPath?: string) {
    this.walPath = walPath || process.env.ACADEMY_WAL_PATH || DEFAULT_WAL_PATH;
    this.replayWal();
    this.seedBaselineIfEmpty();
  }

  private appendWal(ev: AcademyWalEvent): void {
    try {
      mkdirSync(dirname(this.walPath), { recursive: true });
      appendFileSync(this.walPath, `${JSON.stringify(ev)}\n`, "utf8");
    } catch {
      // non-fatal
    }
  }

  private replayWal(): void {
    if (!existsSync(this.walPath)) return;
    try {
      const lines = readFileSync(this.walPath, "utf8")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      for (const line of lines) {
        const parsed = JSON.parse(line) as { kind?: string; data?: unknown };
        if (parsed.kind === "CAMPAIGN" && parsed.data) {
          const c = parsed.data as DrillCampaignRecord;
          this.campaigns.set(c.campaignId, c);
        } else if (parsed.kind === "ATTEMPT" && parsed.data) {
          this.attempts.push(parsed.data as DrillAttemptRecord);
        }
      }
    } catch {
      // ignore truncated tail
    }
  }

  private seedBaselineIfEmpty(): void {
    if (this.campaigns.size === 0) {
      this.createCampaign({
        title: "Diễn tập Quý IV — Tuân thủ Nghị định 13 & Chống BEC Kế toán (Mô phỏng)",
        targetDepartment: "Kế toán",
        track: "enterprise",
        scenarioIds: ["ENT-01", "ENT-02", "ENT-03", "ENT-09", "ENT-10"],
        createdBy: "CISO Office",
      });
      this.createCampaign({
        title: "Diễn tập Kỹ sư AI — OWASP LLM01/LLM06 & MCP Rug-Pull (Mô phỏng)",
        targetDepartment: "Kỹ thuật",
        track: "developer",
        scenarioIds: ["DEV-01", "DEV-02", "DEV-03", "DEV-04", "DEV-05"],
        createdBy: "AppSec Lead",
      });
    }
    if (this.attempts.length === 0) {
      const baselineSamples: { dept: string; scId: string; choices: [string, string, string]; sec: number }[] = [
        { dept: "Kế toán", scId: "ENT-01", choices: ["A", "A", "A"], sec: 28 },
        { dept: "Kế toán", scId: "ENT-02", choices: ["B", "A", "A"], sec: 42 },
        { dept: "Kinh doanh", scId: "ENT-03", choices: ["C", "B", "A"], sec: 55 },
        { dept: "Kỹ thuật", scId: "DEV-01", choices: ["A", "A", "A"], sec: 22 },
        { dept: "Kỹ thuật", scId: "DEV-02", choices: ["A", "A", "A"], sec: 19 },
        { dept: "CSKH", scId: "ENT-11", choices: ["A", "A", "B"], sec: 34 },
        { dept: "Thu ngân", scId: "MER-01", choices: ["A", "A", "A"], sec: 16 },
        { dept: "Thu ngân", scId: "MER-04", choices: ["A", "A", "A"], sec: 21 },
        { dept: "Lãnh đạo", scId: "ENT-15", choices: ["A", "A", "A"], sec: 31 },
      ];
      for (const s of baselineSamples) {
        this.submitScenarioAttempt({
          learnerName: `Nhân sự ${s.dept} (Mô phỏng)`,
          department: s.dept,
          scenarioId: s.scId,
          choices: s.choices,
          detectSeconds: s.sec,
        });
      }
    }
  }

  public createCampaign(params: {
    title: string;
    targetDepartment: string;
    track: AcademyTrackId;
    scenarioIds?: string[];
    createdBy?: string;
  }): DrillCampaignRecord {
    const track: AcademyTrackId = params.track in TRACK_METADATA ? params.track : "enterprise";
    const campaignId = `DRILL-${randomBytes(3).toString("hex").toUpperCase()}`;
    const defaultScenarios = ACADEMY_SCENARIOS.filter((s) => s.track === track)
      .slice(0, 5)
      .map((s) => s.id);
    const record: DrillCampaignRecord = {
      campaignId,
      title: (params.title || `Chiến dịch diễn tập ${TRACK_METADATA[track].title}`).trim().slice(0, 140),
      targetDepartment: (params.targetDepartment || "Kỹ thuật").trim().slice(0, 50),
      track,
      scenarioIds: params.scenarioIds && params.scenarioIds.length > 0 ? params.scenarioIds : defaultScenarios,
      standardRef: TRACK_METADATA[track].standard,
      createdBy: (params.createdBy || "CISO / HR Admin").trim().slice(0, 60),
      createdAt: new Date().toISOString(),
      status: "ACTIVE",
    };
    this.campaigns.set(campaignId, record);
    this.appendWal({ kind: "CAMPAIGN", data: record });
    return record;
  }

  public submitScenarioAttempt(params: {
    learnerName: string;
    department: string;
    scenarioId: string;
    choices: string[];
    detectSeconds?: number;
    campaignId?: string;
  }): {
    ok: boolean;
    attempt?: DrillAttemptRecord;
    turnBreakdown?: { turnId: string; choiceId: string; isSafe: boolean; points: number; consequence: string }[];
    redFlags?: string[];
    legalProcedure?: string;
    legalRef?: string;
    message: string;
  } {
    const scenario = findScenarioById(params.scenarioId);
    if (!scenario) {
      return { ok: false, message: `Không tìm thấy kịch bản '${params.scenarioId}'.` };
    }

    const picked: [string, string, string] = [
      String(params.choices[0] ?? "A").toUpperCase(),
      String(params.choices[1] ?? "A").toUpperCase(),
      String(params.choices[2] ?? "A").toUpperCase(),
    ];

    let totalPoints = 0;
    let fellForTrap = false;
    const breakdown: { turnId: string; choiceId: string; isSafe: boolean; points: number; consequence: string }[] = [];

    scenario.turns.forEach((turn, idx) => {
      const ch = turn.choices.find((c) => c.id === picked[idx]) ?? turn.choices[2];
      totalPoints += ch.points;
      if (ch.points === 0) fellForTrap = true;
      breakdown.push({
        turnId: turn.id,
        choiceId: ch.id,
        isSafe: ch.isSafe,
        points: ch.points,
        consequence: ch.consequence,
      });
    });

    const scorePercent = Math.min(100, Math.max(0, totalPoints));
    const reportedCorrectly = breakdown[2].isSafe;
    const attempt: DrillAttemptRecord = {
      attemptId: `ATT-${randomBytes(3).toString("hex").toUpperCase()}`,
      learnerName: (params.learnerName || "Học viên").trim().slice(0, 80),
      department: (params.department || "Cộng đồng").trim().slice(0, 50),
      scenarioId: scenario.id,
      track: scenario.track,
      skillAxis: scenario.skillAxis,
      choices: picked,
      scorePercent,
      fellForTrap,
      reportedCorrectly,
      detectSeconds: Math.max(3, Math.min(600, Math.round(Number(params.detectSeconds ?? 25)))),
      campaignId: params.campaignId,
      completedAt: new Date().toISOString(),
    };

    this.attempts.push(attempt);
    this.appendWal({ kind: "ATTEMPT", data: attempt });

    return {
      ok: true,
      attempt,
      turnBreakdown: breakdown,
      redFlags: [...scenario.redFlags],
      legalProcedure: scenario.legalProcedure,
      legalRef: scenario.legalRef,
      message:
        scorePercent >= 80
          ? `Xuất sắc (${scorePercent}/100). Bạn đã xử lý an toàn và đúng quy chuẩn pháp lý VN.`
          : scorePercent >= 50
            ? `Cẩn thận (${scorePercent}/100). Còn điểm sơ hở cần xem kỹ các Dấu Hiệu Đỏ bên dưới.`
            : `Nguy cơ cao (${scorePercent}/100). Kẻ gian đã khai thác thành công — hãy luyện tập lại tình huống này.`,
    };
  }

  public getReadinessMatrix(): {
    generatedAt: string;
    totalAttempts: number;
    overallResilienceScore: number;
    overallTrapRatePercent: number;
    overallReportRatePercent: number;
    overallMttdSeconds: number;
    departments: {
      department: string;
      attempts: number;
      resilienceScore: number;
      trapRatePercent: number;
      correctReportRatePercent: number;
      mttdSeconds: number;
      readinessLevel: "VỮNG VÀNG" | "CẦN BỔ SUNG" | "RỦI RO CAO";
    }[];
    skillRadar6Axes: {
      axis: SkillAxis;
      label: string;
      score: number;
      attempts: number;
    }[];
    campaigns: DrillCampaignRecord[];
  } {
    const deptNames = Array.from(new Set([...STANDARD_DEPARTMENTS, ...this.attempts.map((a) => a.department)]));
    const departments = deptNames.map((dept) => {
      const list = this.attempts.filter((a) => a.department === dept);
      if (list.length === 0) {
        return {
          department: dept,
          attempts: 0,
          resilienceScore: 0,
          trapRatePercent: 0,
          correctReportRatePercent: 0,
          mttdSeconds: 0,
          readinessLevel: "CẦN BỔ SUNG" as const,
        };
      }
      const resilienceScore = Math.round(list.reduce((s, a) => s + a.scorePercent, 0) / list.length);
      const trapRatePercent = Math.round((list.filter((a) => a.fellForTrap).length / list.length) * 100);
      const correctReportRatePercent = Math.round((list.filter((a) => a.reportedCorrectly).length / list.length) * 100);
      const mttdSeconds = Math.round(list.reduce((s, a) => s + a.detectSeconds, 0) / list.length);
      const readinessLevel: "VỮNG VÀNG" | "CẦN BỔ SUNG" | "RỦI RO CAO" =
        resilienceScore >= 80 ? "VỮNG VÀNG" : resilienceScore >= 60 ? "CẦN BỔ SUNG" : "RỦI RO CAO";
      return {
        department: dept,
        attempts: list.length,
        resilienceScore,
        trapRatePercent,
        correctReportRatePercent,
        mttdSeconds,
        readinessLevel,
      };
    });

    const axisLabels: Record<SkillAxis, string> = {
      SOCIAL_ENGINEERING: "Chống thao túng tâm lý & Deepfake",
      PHISHING_URL: "Nhận diện Link Phishing & BTS giả",
      PII_ND13: "Bảo vệ dữ liệu cá nhân (NĐ 13)",
      PAYMENT_FRAUD: "Chống gian lận thanh toán & Bill giả",
      AI_LLM_SECURITY: "An ninh AI / Prompt / MCP / SAST",
      INCIDENT_RESPONSE: "Ứng cứu sự cố & Báo cáo A05/SOC",
    };

    const skillRadar6Axes = (Object.keys(axisLabels) as SkillAxis[]).map((axis) => {
      const list = this.attempts.filter((a) => a.skillAxis === axis);
      const score = list.length ? Math.round(list.reduce((s, a) => s + a.scorePercent, 0) / list.length) : 75;
      return { axis, label: axisLabels[axis], score, attempts: list.length };
    });

    const n = this.attempts.length;
    const overallResilienceScore = n ? Math.round(this.attempts.reduce((s, a) => s + a.scorePercent, 0) / n) : 0;
    const overallTrapRatePercent = n ? Math.round((this.attempts.filter((a) => a.fellForTrap).length / n) * 100) : 0;
    const overallReportRatePercent = n
      ? Math.round((this.attempts.filter((a) => a.reportedCorrectly).length / n) * 100)
      : 0;
    const overallMttdSeconds = n ? Math.round(this.attempts.reduce((s, a) => s + a.detectSeconds, 0) / n) : 0;

    return {
      generatedAt: new Date().toISOString(),
      totalAttempts: n,
      overallResilienceScore,
      overallTrapRatePercent,
      overallReportRatePercent,
      overallMttdSeconds,
      departments,
      skillRadar6Axes,
      campaigns: Array.from(this.campaigns.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
    };
  }

  public buildComplianceReport(format: "json" | "csv"): { contentType: string; body: string; reportSha256: string } {
    const matrix = this.getReadinessMatrix();
    const certInfo = certificateNotary.getPublicKeyInfo();
    const payload = {
      standard: "ISO/IEC 27001:2022 A.6.3 (Information Security Awareness, Education and Training) & Nghị định 13/2023/NĐ-CP",
      generatedAt: matrix.generatedAt,
      issuedEd25519Certificates: certInfo.issuedCount,
      issuerPublicKeySha256: certInfo.fingerprintSha256,
      matrix,
    };
    const reportSha256 = sha256HexSync(canonicalJson(payload));

    if (format === "csv") {
      const header = "department,attempts,resilience_score,trap_rate_pct,report_rate_pct,mttd_seconds,readiness_level";
      const rows = matrix.departments.map((d) =>
        [
          `"${d.department}"`,
          d.attempts,
          d.resilienceScore,
          d.trapRatePercent,
          d.correctReportRatePercent,
          d.mttdSeconds,
          `"${d.readinessLevel}"`,
        ].join(","),
      );
      const footer = [
        `# STANDARD=ISO_27001_A6_3_AND_DECREE_13_2023_VN`,
        `# CERTIFICATES_ISSUED=${certInfo.issuedCount}`,
        `# REPORT_SHA256=${reportSha256}`,
      ].join("\n");
      return {
        contentType: "text/csv; charset=utf-8",
        body: [header, ...rows, footer].join("\n"),
        reportSha256,
      };
    }

    return {
      contentType: "application/json; charset=utf-8",
      body: JSON.stringify({ success: true, reportSha256, data: payload }, null, 2),
      reportSha256,
    };
  }

  // ============================================================================
  // LIVE AI COACH PRACTICE LAB (PROXIES M2 :4001 & M3 :4002 WITH FALLBACK)
  // ============================================================================

  public async practiceDlpRewrite(params: {
    originalDirtyPrompt: string;
    learnerCleanPrompt: string;
  }): Promise<Record<string, unknown>> {
    this.coachStats.dlpPractices += 1;
    const learnerText = (params.learnerCleanPrompt ?? "").trim();

    return m2Breaker.execute<Record<string, unknown>>(
      async () => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
        try {
          const res = await fetch(`${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ prompt: learnerText, mode: "ENTERPRISE_STRICT", redactPiiBeforeLlm: true }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`M2 HTTP ${res.status}`);
          const json = (await res.json()) as { success?: boolean; data?: Record<string, unknown> };
          if (!json.success || !json.data) throw new Error("Invalid M2 response");
          const piiList = Array.isArray(json.data.piiDetected) ? json.data.piiDetected : [];
          const hasSecret = /(?:sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|PRIVATE KEY|postgres:\/\/)/i.test(learnerText);
          const leakCount = piiList.length + (hasSecret ? 1 : 0);
          const passed = leakCount === 0 && json.data.verdict === "ALLOW" && learnerText.length >= 12;
          if (passed) this.coachStats.dlpPasses += 1;
          return {
            success: true,
            viaLiveBackend: true,
            passed,
            grade: passed ? "ĐẠT 0% RÒ RỈ PII (100/100)" : `CHƯA ĐẠT — CÒN ${Math.max(1, leakCount)} DỮ LIỆU NHẠY CẢM`,
            score: passed ? 100 : Math.max(10, 80 - leakCount * 30),
            remainingLeaksCount: leakCount,
            sanitizedSuggestion: String(json.data.sanitizedPrompt ?? redactPiiForLlm(learnerText).sanitizedText),
            feedback: passed
              ? "Tốt lắm. Bạn đã loại bỏ hoàn toàn CCCD, SĐT, STK và bí mật doanh nghiệp trước khi gửi ra LLM (tuân thủ Điều 24 & 25 NĐ 13)."
              : "Bản viết lại vẫn còn chứa dữ liệu cá nhân hoặc bí mật doanh nghiệp. Hãy thay bằng nhãn mô phỏng như [KHACH_HANG_A].",
            auditHash: sha256HexSync(`coach-dlp:${passed}:${leakCount}`),
          };
        } finally {
          clearTimeout(timer);
        }
      },
      () => {
        const pii = redactPiiForLlm(learnerText);
        const inj = scanPromptInjectionBaseline(learnerText);
        const extraSecrets: string[] = [];
        if (/\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,})\b/.test(learnerText)) extraSecrets.push("API_KEY");
        if (/\bAKIA[0-9A-Z]{16}\b/.test(learnerText)) extraSecrets.push("AWS_ACCESS_KEY");
        if (/PRIVATE KEY/i.test(learnerText)) extraSecrets.push("PRIVATE_KEY_PEM");
        if (/(postgres|mongodb|mysql):\/\//i.test(learnerText)) extraSecrets.push("DATABASE_URI");

        const leakCount = pii.entities.length + extraSecrets.length;
        const passed = leakCount === 0 && inj.verdict === "ALLOW" && learnerText.length >= 12;
        if (passed) this.coachStats.dlpPasses += 1;

        return {
          success: true,
          viaLiveBackend: false,
          passed,
          grade: passed ? "ĐẠT 0% RÒ RỈ PII (100/100)" : `CHƯA ĐẠT — CÒN ${Math.max(1, leakCount)} DỮ LIỆU NHẠY CẢM`,
          score: passed ? 100 : Math.max(10, 80 - leakCount * 30),
          remainingLeaksCount: leakCount,
          detectedKinds: [...pii.entities.map((e) => e.kind), ...extraSecrets],
          sanitizedSuggestion: pii.sanitizedText,
          feedback: passed
            ? "Đạt 0% rò rỉ PII. Prompt sạch hoàn toàn, sẵn sàng tuân thủ Nghị định 13/2023/NĐ-CP."
            : `Phát hiện vẫn còn ${leakCount} thực thể nhạy cảm (${[...pii.entities.map((e) => e.kind), ...extraSecrets].join(", ")}). Hãy thay bằng ẩn danh.`,
          auditHash: sha256HexSync(`coach-dlp-fb:${passed}:${leakCount}`),
        };
      },
    );
  }

  public async practiceScamDissection(params: {
    sampleMessage: string;
    selectedCategory: string;
    identifiedRedFlags?: string[];
  }): Promise<Record<string, unknown>> {
    this.coachStats.scamDissections += 1;
    const msg = (params.sampleMessage ?? "").trim();
    const userCat = (params.selectedCategory ?? "").trim().toUpperCase();

    return m3Breaker.execute<Record<string, unknown>>(
      async () => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
        try {
          const res = await fetch(`${ANTI_SCAM_URL}/api/v1/scam/analyze-message`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ text: msg, channel: "WEB" }),
            signal: controller.signal,
          });
          if (!res.ok) throw new Error(`M3 HTTP ${res.status}`);
          const json = (await res.json()) as { success?: boolean; data?: Record<string, unknown> };
          if (!json.success || !json.data) throw new Error("Invalid M3 response");
          const actualCat = String(json.data.category ?? "NONE");
          const matched = userCat === actualCat || (actualCat !== "NONE" && userCat !== "NONE");
          return {
            success: true,
            viaLiveBackend: true,
            matched,
            score: userCat === actualCat ? 100 : matched ? 75 : 30,
            expectedCategory: actualCat,
            radarRiskScore: Number(json.data.riskScore ?? 0),
            radarRedFlags: Array.isArray(json.data.redFlags) ? json.data.redFlags : [],
            urgentAdvice: String(json.data.urgentAdvice ?? ""),
            auditHash: sha256HexSync(`coach-scam:${actualCat}:${userCat}`),
          };
        } finally {
          clearTimeout(timer);
        }
      },
      () => {
        const base = analyzeScamMessageBaseline(msg);
        const actualCat = base.category;
        const exact = userCat === actualCat;
        const close = actualCat !== "NONE" && userCat !== "NONE";
        return {
          success: true,
          viaLiveBackend: false,
          matched: exact || close,
          score: exact ? 100 : close ? 75 : 30,
          expectedCategory: actualCat,
          radarRiskScore: base.riskScore,
          radarRedFlags: base.redFlags,
          urgentAdvice: base.urgentAdvice,
          auditHash: sha256HexSync(`coach-scam-fb:${actualCat}:${userCat}`),
        };
      },
    );
  }

  public renderPrometheusMetrics(): string {
    const matrix = this.getReadinessMatrix();
    const certInfo = certificateNotary.getPublicKeyInfo();
    return [
      "# HELP academy_scenarios_total Total branching decision-tree scenarios loaded",
      "# TYPE academy_scenarios_total gauge",
      `academy_scenarios_total ${ACADEMY_SCENARIOS.length}`,
      "# HELP academy_drill_attempts_total Total drill attempts submitted",
      "# TYPE academy_drill_attempts_total counter",
      `academy_drill_attempts_total ${this.attempts.length}`,
      "# HELP academy_campaigns_total Total enterprise drill campaigns created",
      "# TYPE academy_campaigns_total gauge",
      `academy_campaigns_total ${this.campaigns.size}`,
      "# HELP academy_overall_resilience_score Overall organization resilience score (0-100)",
      "# TYPE academy_overall_resilience_score gauge",
      `academy_overall_resilience_score ${matrix.overallResilienceScore}`,
      "# HELP academy_certificates_ed25519_total Total Ed25519 digital certificates issued",
      "# TYPE academy_certificates_ed25519_total counter",
      `academy_certificates_ed25519_total ${certInfo.issuedCount}`,
      "# HELP academy_coach_dlp_practices_total Total live AI DLP rewrite exercises evaluated",
      "# TYPE academy_coach_dlp_practices_total counter",
      `academy_coach_dlp_practices_total ${this.coachStats.dlpPractices}`,
      "# HELP academy_coach_scam_dissections_total Total live Scam Dissection exercises evaluated",
      "# TYPE academy_coach_scam_dissections_total counter",
      `academy_coach_scam_dissections_total ${this.coachStats.scamDissections}`,
      "",
    ].join("\n");
  }
}

export const drillEngine = new DrillCampaignEngine();
