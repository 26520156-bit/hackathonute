import type { ActionVerdict, RiskLevel, ScamCategory } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { IntelInputError, lookupIndicator } from "./community-threat-registry";

/**
 * Lá chắn chống chia nhỏ lệnh né sinh trắc học (QĐ 2345/QĐ-NHNN, Thông tư 50/2024/TT-NHNN)
 * và chống thao túng từ xa (cuộc gọi lạ, chia sẻ màn hình, Accessibility RAT).
 */

// Sinh trắc học áp dụng cho lệnh TRÊN 10 triệu, nên lệnh đúng 10.000.000đ vẫn né được.
export const BIOMETRIC_THRESHOLD_VND = 10_000_000;
// Lấy cả mốc đúng 20.000.000đ (>=) để không bỏ lọt biên.
const DAILY_BIOMETRIC_VND = 20_000_000;
export const VN_UTC_OFFSET_MS = 7 * 3_600_000;
const NEAR_THRESHOLD_MIN_VND = 6_000_000;
const SMURF_WINDOW_MS = 30 * 60_000;
const SMURF_TOTAL_VND = 15_000_000;
const BURST_WINDOW_MS = 10 * 60_000;
const BURST_COUNT = 3;
const WINDOW_SWITCH_LIMIT = 3;
const COOLING_OFF_SECONDS = 30;
const HOLD_SCORE = 65;
const MAX_HISTORY = 500;

export interface TransferRecord {
  amountVnd: number;
  timestamp: string;
}

export interface DeviceSessionSignals {
  activeCall?: boolean;
  /** true khi số đang gọi có trong danh bạ; bỏ trống được coi là số lạ. */
  callerInContacts?: boolean;
  windowSwitchCount?: number;
  screenSharing?: boolean;
  /** Dịch vụ Trợ năng KHÔNG tin cậy; client phải loại trừ TalkBack/VoiceOver của người khiếm thị. */
  untrustedAccessibilityService?: boolean;
}

export interface TransferEvaluateRequest {
  amountVnd: number;
  timestamp?: string;
  recipientAccount?: string;
  /** Các lệnh đã thực hiện trước lệnh đang xét; cần đủ lệnh trong ngày để tính mốc 20 triệu/ngày. */
  recentTransfers?: TransferRecord[];
  session?: DeviceSessionSignals;
}

export interface SignalGroup {
  points: number;
  signals: string[];
}

export interface TransferEvaluateResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  category: ScamCategory;
  smurfingDetected: boolean;
  remoteControlSuspected: boolean;
  nearThresholdCount30m: number;
  nearThresholdTotal30mVnd: number;
  transferCount10m: number;
  /** Tổng trong ngày theo giờ Việt Nam, gồm cả lệnh đang xét. */
  dailyTotalVnd: number;
  /** true: phải đối chiếu khuôn mặt với dữ liệu CCCD gắn chip / C06 trước khi thực hiện lệnh, kể cả khi verdict là ALLOW. */
  requireBiometricC06: boolean;
  biometricLegalBasis: string[];
  signals: string[];
  /** Điểm và lý do tách theo nhóm, để risk-fusion-engine giải thích từng yếu tố. */
  breakdown: { legalLimit: string[]; smurfing: SignalGroup; remoteControl: SignalGroup; threatIntel: SignalGroup };
  coolingOff: { active: boolean; seconds: number; until: string | null };
  guardianAlert: { required: boolean; message: string | null };
  advice: string;
}

function assertAmount(value: unknown): asserts value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new IntelInputError("INVALID_AMOUNT", "Số tiền 'amountVnd' phải là số nguyên dương (VND).");
  }
}

export function parseTime(value: unknown): number {
  const time = typeof value === "string" ? Date.parse(value) : Number.NaN;
  if (Number.isNaN(time)) throw new IntelInputError("INVALID_TIMESTAMP", "Thời gian phải là chuỗi ISO 8601 hợp lệ.");
  return time;
}

function readSession(raw: unknown): DeviceSessionSignals {
  if (raw === undefined) return {};
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new IntelInputError("INVALID_SESSION", "Trường 'session' phải là object.");
  }
  const session = raw as Record<string, unknown>;
  for (const key of ["activeCall", "callerInContacts", "screenSharing", "untrustedAccessibilityService"]) {
    if (session[key] !== undefined && typeof session[key] !== "boolean") {
      throw new IntelInputError("INVALID_SESSION", `Trường 'session.${key}' phải là boolean.`);
    }
  }
  const switches = session.windowSwitchCount;
  if (switches !== undefined && (typeof switches !== "number" || !Number.isFinite(switches) || switches < 0)) {
    throw new IntelInputError("INVALID_SESSION", "Trường 'session.windowSwitchCount' phải là số không âm.");
  }
  return session;
}

export const verdictFromScore = (score: number): ActionVerdict =>
  score >= 85 ? "BLOCK" : score >= HOLD_SCORE ? "HOLD_GUARDIAN" : score >= 35 ? "WARN" : "ALLOW";

const vnDay = (time: number) => Math.floor((time + VN_UTC_OFFSET_MS) / 86_400_000);

const vnd = (amount: number) => `${amount.toLocaleString("vi-VN")}đ`;

export function evaluateTransfer(req: TransferEvaluateRequest, now: Date = new Date()): TransferEvaluateResponse {
  assertAmount(req?.amountVnd);
  const history = req.recentTransfers ?? [];
  if (!Array.isArray(history) || history.length > MAX_HISTORY) {
    throw new IntelInputError("INVALID_HISTORY", `Trường 'recentTransfers' phải là mảng tối đa ${MAX_HISTORY} lệnh.`);
  }
  const session = readSession(req.session);
  const pendingAt = req.timestamp === undefined ? now.getTime() : parseTime(req.timestamp);
  const transfers = history.map((t) => {
    assertAmount(t?.amountVnd);
    return { amountVnd: t.amountVnd, at: parseTime(t.timestamp) };
  });
  transfers.push({ amountVnd: req.amountVnd, at: pendingAt });

  const within = (windowMs: number) => transfers.filter((t) => pendingAt - t.at <= windowMs);
  const isNear = (amount: number) => amount >= NEAR_THRESHOLD_MIN_VND && amount <= BIOMETRIC_THRESHOLD_VND;
  const near = within(SMURF_WINDOW_MS).filter((t) => isNear(t.amountVnd));
  const nearTotal = near.reduce((sum, t) => sum + t.amountVnd, 0);
  const burstCount = within(BURST_WINDOW_MS).length;

  const dailyTotal = transfers
    .filter((t) => vnDay(t.at) === vnDay(pendingAt))
    .reduce((sum, t) => sum + t.amountVnd, 0);

  const signals: string[] = [];
  const group = (): SignalGroup => ({ points: 0, signals: [] });
  const smurfing = group();
  const remoteControl = group();
  const threatIntel = group();
  const add = (target: SignalGroup, weight: number, signal: string) => {
    target.points += weight;
    target.signals.push(signal);
    signals.push(signal);
  };

  // Lệnh đang xét phải góp phần vào chuỗi chia nhỏ, tránh giữ oan lệnh nhỏ không liên quan.
  const smurfingDetected = isNear(req.amountVnd) && near.length >= 2 && nearTotal >= SMURF_TOTAL_VND;
  if (smurfingDetected) {
    add(smurfing, 65, `Smurfing: ${near.length} lệnh sát ngưỡng 10 triệu trong 30 phút, tổng ${vnd(nearTotal)}, né xác thực sinh trắc học.`);
  }
  if (burstCount >= BURST_COUNT) add(smurfing, 35, `Chuyển dồn dập: ${burstCount} lệnh trong 10 phút.`);

  // Vượt hạn mức là nghĩa vụ xác thực, không phải dấu hiệu lừa đảo, nên không cộng điểm rủi ro.
  const legalLimit: string[] = [];
  if (req.amountVnd > BIOMETRIC_THRESHOLD_VND) {
    legalLimit.push(
      `Lệnh ${vnd(req.amountVnd)} vượt 10.000.000đ/lần: phải xác thực sinh trắc học theo QĐ 2345/QĐ-NHNN và Thông tư 50/2024/TT-NHNN.`,
    );
  }
  if (dailyTotal >= DAILY_BIOMETRIC_VND) {
    legalLimit.push(
      `Tổng giao dịch trong ngày ${vnd(dailyTotal)} đạt mốc 20.000.000đ/ngày: phải xác thực sinh trắc học theo QĐ 2345/QĐ-NHNN và Thông tư 50/2024/TT-NHNN.`,
    );
  }
  const biometricLegalBasis = [...legalLimit];
  if (smurfingDetected) {
    biometricLegalBasis.push("Chính sách phòng ngừa của hệ thống: chuỗi lệnh có dấu hiệu chia nhỏ phải xác thực sinh trắc học dù chưa chạm hạn mức.");
  }
  const requireBiometricC06 = biometricLegalBasis.length > 0;

  const strangerCall = session.activeCall === true && session.callerInContacts !== true;
  const switches = session.windowSwitchCount ?? 0;
  if (strangerCall) add(remoteControl, 35, "Đang trong cuộc gọi với số lạ khi chuyển tiền.");
  if (switches >= WINDOW_SWITCH_LIMIT) {
    add(remoteControl, strangerCall ? 30 : 10, `Chuyển qua lại giữa các ứng dụng ${switches} lần trong phiên giao dịch.`);
  }
  if (session.screenSharing) add(remoteControl, 65, "Màn hình đang được chia sẻ, kẻ gian có thể thấy mật khẩu và OTP.");
  if (session.untrustedAccessibilityService) add(remoteControl, 65, "Ứng dụng không tin cậy đang giữ quyền Trợ năng (dấu hiệu RAT).");
  const remoteControlSuspected =
    session.screenSharing === true ||
    session.untrustedAccessibilityService === true ||
    (strangerCall && switches >= WINDOW_SWITCH_LIMIT);

  let recipientCategory: ScamCategory = "NONE";
  if (req.recipientAccount !== undefined) {
    const intel = lookupIndicator({ value: req.recipientAccount, kind: "BANK_ACCOUNT" });
    if (intel.verdict === "KNOWN_MALICIOUS" || intel.verdict === "SUSPECTED") {
      recipientCategory = intel.category;
      add(threatIntel, intel.verdict === "KNOWN_MALICIOUS" ? 85 : 40, `Tài khoản nhận ${intel.maskedValue} có ${intel.reportCount} báo cáo lừa đảo.`);
    }
  }

  const riskScore = clampRiskScore(smurfing.points + remoteControl.points + threatIntel.points);
  const locked = riskScore >= HOLD_SCORE;
  const verdict = verdictFromScore(riskScore);

  return {
    verdict,
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    category: smurfingDetected ? "MULE_SMURFING" : recipientCategory,
    smurfingDetected,
    remoteControlSuspected,
    nearThresholdCount30m: near.length,
    nearThresholdTotal30mVnd: nearTotal,
    transferCount10m: burstCount,
    dailyTotalVnd: dailyTotal,
    requireBiometricC06,
    biometricLegalBasis,
    signals,
    breakdown: { legalLimit, smurfing, remoteControl, threatIntel },
    coolingOff: {
      active: locked,
      seconds: locked ? COOLING_OFF_SECONDS : 0,
      until: locked ? new Date(now.getTime() + COOLING_OFF_SECONDS * 1000).toISOString() : null,
    },
    guardianAlert: {
      required: locked,
      message: locked
        ? `CẢNH BÁO NGƯỜI GIÁM HỘ: lệnh ${vnd(req.amountVnd)} đang bị giữ do nghi lừa đảo. Hãy gọi trực tiếp cho người thân trước khi đồng ý.`
        : null,
    },
    advice: locked
      ? "DỪNG LẠI 30 GIÂY: cúp máy, tắt chia sẻ màn hình, gọi người thân. Công an và ngân hàng không yêu cầu chia nhỏ lệnh chuyển tiền."
      : verdict === "WARN"
        ? "Có dấu hiệu bất thường. Hãy tự xác minh người nhận qua kênh khác trước khi chuyển."
        : requireBiometricC06
          ? "Chưa thấy dấu hiệu lừa đảo, nhưng phải xác thực khuôn mặt trước khi thực hiện lệnh này."
          : "Chưa phát hiện dấu hiệu chia nhỏ lệnh hoặc thao túng từ xa.",
  };
}
