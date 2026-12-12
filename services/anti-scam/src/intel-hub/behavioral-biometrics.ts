import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { IntelInputError } from "./community-threat-registry";
import { verdictFromScore } from "./mule-velocity-shield";

/**
 * Phân tích hành vi nhập liệu bằng luật thống kê (độ lệch chuẩn, hệ số biến thiên CV, z-score).
 * Đây là rule-based statistical telemetry, không phải mô hình học máy hay định danh sinh trắc học.
 * Các ngưỡng là giá trị khởi đầu, cần hiệu chỉnh trên dữ liệu người dùng thật trước khi vận hành.
 */

const MIN_KEY_SAMPLES = 8;
const MAX_KEY_SAMPLES = 2000;
const ROBOTIC_STD_DEV_MS = 12;
const ROBOTIC_CV = 0.05;
const SUPERHUMAN_MEAN_MS = 25;
const BASELINE_Z_LIMIT = 3;
const PASTE_RATIO_LIMIT = 0.75;
const HESITATION_LIMIT_MS = 20_000;

export interface BehavioralRequest {
  /** Khoảng cách giữa các lần gõ phím. Client phải bỏ sự kiện giữ phím (event.repeat) vì chúng đều như máy. */
  interKeyIntervalsMs?: number[];
  /** Tỉ lệ ký tự được dán khi nhập STK / số tiền, 0 - 1. */
  pasteRatio?: number;
  /** Thời gian dừng trước khi bấm xác nhận. */
  hesitationMs?: number;
  activeCall?: boolean;
  callerInContacts?: boolean;
  webdriver?: boolean;
  remoteScreenShare?: boolean;
  /** Nhịp gõ quen thuộc của chính người dùng này, nếu client có. */
  baseline?: { meanMs: number; stdDevMs: number };
}

export type BehavioralPattern = "AUTOMATION_BOT" | "REMOTE_CONTROL" | "COERCION" | "NATURAL" | "INSUFFICIENT_DATA";

export interface BehavioralResponse {
  method: "RULE_BASED_STATISTICAL_TELEMETRY";
  pattern: BehavioralPattern;
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  signals: string[];
  stats: {
    sampleCount: number;
    meanMs: number | null;
    stdDevMs: number | null;
    coefficientOfVariation: number | null;
    baselineZScore: number | null;
  };
}

function readNumber(value: unknown, field: string, max: number): number | null {
  if (value === undefined) return null;
  if (typeof value !== "number" || !(value >= 0 && value <= max)) {
    throw new IntelInputError("INVALID_TELEMETRY", `Trường '${field}' phải là số từ 0 đến ${max}.`);
  }
  return value;
}

const round = (value: number) => Number(value.toFixed(3));

export function scoreBehavior(req: BehavioralRequest): BehavioralResponse {
  if (req === null || typeof req !== "object" || Array.isArray(req)) {
    throw new IntelInputError("INVALID_TELEMETRY", "Dữ liệu hành vi phải là object.");
  }
  for (const field of ["activeCall", "callerInContacts", "webdriver", "remoteScreenShare"] as const) {
    if (req[field] !== undefined && typeof req[field] !== "boolean") {
      throw new IntelInputError("INVALID_TELEMETRY", `Trường '${field}' phải là boolean.`);
    }
  }
  const intervals = req.interKeyIntervalsMs ?? [];
  if (!Array.isArray(intervals) || intervals.length > MAX_KEY_SAMPLES) {
    throw new IntelInputError("INVALID_TELEMETRY", `Trường 'interKeyIntervalsMs' phải là mảng tối đa ${MAX_KEY_SAMPLES} số.`);
  }
  intervals.forEach((ms) => readNumber(ms ?? null, "interKeyIntervalsMs[]", 600_000));
  const pasteRatio = readNumber(req.pasteRatio, "pasteRatio", 1);
  const hesitationMs = readNumber(req.hesitationMs, "hesitationMs", 86_400_000);

  const signals: string[] = [];
  const patterns = new Set<BehavioralPattern>();
  let score = 0;
  const add = (points: number, signal: string, pattern?: BehavioralPattern) => {
    score += points;
    signals.push(signal);
    if (pattern) patterns.add(pattern);
  };

  const enoughKeys = intervals.length >= MIN_KEY_SAMPLES;
  let mean: number | null = null;
  let stdDev: number | null = null;
  let cv: number | null = null;
  let z: number | null = null;
  if (intervals.length >= 2) {
    mean = intervals.reduce((sum, ms) => sum + ms, 0) / intervals.length;
    const center = mean;
    stdDev = Math.sqrt(intervals.reduce((sum, ms) => sum + (ms - center) ** 2, 0) / intervals.length);
    cv = mean > 0 ? stdDev / mean : 0;
  }
  if (enoughKeys && mean !== null && stdDev !== null && cv !== null) {
    if (stdDev < ROBOTIC_STD_DEV_MS || cv < ROBOTIC_CV) {
      add(65, `Nhịp gõ đều như máy: độ lệch chuẩn ${stdDev.toFixed(1)} ms, CV ${cv.toFixed(2)} trên ${intervals.length} phím.`, "AUTOMATION_BOT");
    }
    if (mean < SUPERHUMAN_MEAN_MS) {
      add(20, `Tốc độ gõ trung bình ${mean.toFixed(1)} ms/phím, nhanh hơn khả năng của người.`, "AUTOMATION_BOT");
    }
  }
  if (req.baseline !== undefined) {
    const baseMean = readNumber(req.baseline?.meanMs ?? null, "baseline.meanMs", 600_000)!;
    const baseStdDev = readNumber(req.baseline?.stdDevMs ?? null, "baseline.stdDevMs", 600_000)!;
    if (baseStdDev === 0) throw new IntelInputError("INVALID_TELEMETRY", "Trường 'baseline.stdDevMs' phải lớn hơn 0.");
    if (enoughKeys && mean !== null) {
      z = (mean - baseMean) / baseStdDev;
      if (Math.abs(z) > BASELINE_Z_LIMIT) add(20, `Nhịp gõ lệch ${Math.abs(z).toFixed(1)} độ lệch chuẩn so với thói quen của người dùng.`);
    }
  }
  if (req.webdriver) add(85, "Trình duyệt đang bị điều khiển tự động (webdriver).", "AUTOMATION_BOT");
  if (req.remoteScreenShare) add(65, "Màn hình đang được chia sẻ từ xa khi nhập lệnh.", "REMOTE_CONTROL");

  // Dán STK là thói quen bình thường; chỉ đáng ngờ khi đang nghe người lạ hướng dẫn.
  const strangerCall = req.activeCall === true && req.callerInContacts !== true;
  if (strangerCall && pasteRatio !== null && pasteRatio > PASTE_RATIO_LIMIT) {
    add(45, `Dán ${Math.round(pasteRatio * 100)}% nội dung khi đang gọi với số lạ: nghi bị hướng dẫn từng bước.`, "COERCION");
  }
  // Điểm thấp vì người lớn tuổi thường thao tác chậm.
  if (hesitationMs !== null && hesitationMs >= HESITATION_LIMIT_MS) {
    add(10, `Do dự ${Math.round(hesitationMs / 1000)} giây trước khi xác nhận.`, strangerCall ? "COERCION" : undefined);
  }

  const riskScore = clampRiskScore(score);
  const hasData = enoughKeys || pasteRatio !== null || hesitationMs !== null || req.webdriver !== undefined || req.remoteScreenShare !== undefined;
  const order: BehavioralPattern[] = ["AUTOMATION_BOT", "REMOTE_CONTROL", "COERCION"];
  return {
    method: "RULE_BASED_STATISTICAL_TELEMETRY",
    pattern: order.find((p) => patterns.has(p)) ?? (hasData ? "NATURAL" : "INSUFFICIENT_DATA"),
    verdict: verdictFromScore(riskScore),
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    signals,
    stats: {
      sampleCount: intervals.length,
      meanMs: mean === null ? null : round(mean),
      stdDevMs: stdDev === null ? null : round(stdDev),
      coefficientOfVariation: cv === null ? null : round(cv),
      baselineZScore: z === null ? null : round(z),
    },
  };
}
