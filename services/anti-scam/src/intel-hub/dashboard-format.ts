import type { ActionVerdict, RiskLevel, ScamCategory } from "@hackathon/contracts";
import { inspectPhishingUrl, isUnusableNumber, type VnNumberValidation, sharedMap } from "@hackathon/security-core";
import { type BehavioralPattern, scoreBehavior } from "./behavioral-biometrics";
import { type IndicatorKind, type IntelLookupResponse, IntelInputError, lookupIndicator, lookupOrExplain } from "./community-threat-registry";
import { createEvidenceDossier } from "./evidence-dossier";
import {
  createGuardianChallenge,
  decideGuardianChallenge,
  panicLockAccount,
  panicLockUnregisteredAccount,
} from "./guardian-escrow";
import {
  BIOMETRIC_THRESHOLD_VND,
  type TransferEvaluateResponse,
  type TransferRecord,
  VN_UTC_OFFSET_MS,
  evaluateTransfer,
} from "./mule-velocity-shield";
import { type GeoPoint, type RiskFactorId, assessRiskFusion } from "./risk-fusion-engine";

/**
 * Định dạng request/response của web-dashboard (M4: phase2, phase4, phase6-client.ts) cho Intel Hub.
 * Chỉ đổi tên trường và gọi lại hàm gốc; mọi luật phát hiện nằm ở các module còn lại.
 */

export interface DashboardLookupRequest {
  identifier: string;
  identifierType?: IndicatorKind | "AUTO";
}

export interface DashboardLookupResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  hashedIdentifier: string;
  maskedIdentifier: string;
  matchedInCommunityDb: boolean;
  reportCount: number;
  scamTags: string[];
  lastReportedAt?: string;
  advice: string;
  /** null với đường link và nội dung không phải số. */
  numberValidation: VnNumberValidation | null;
}

export interface DashboardTransferRequest {
  recipientAccount?: string;
  transfersVnd: number[];
  windowMinutes?: number;
}

export interface DashboardTransferResponse extends TransferEvaluateResponse {
  totalAmountVnd: number;
  transferCount: number;
  biometricThresholdVnd: number;
  recommendation: string;
}

export interface DashboardDossierRequest {
  victimName?: string;
  incidentTitle?: string;
  incidentSummary?: string;
  suspectAccount?: string;
  /** Ô nhập trên dashboard là "SĐT / Link đối tượng" nên có thể chứa URL. */
  suspectPhone?: string;
  suspectUrl?: string;
  lossAmountVnd?: number;
  channel?: string;
}

export interface DashboardDossierResponse {
  dossierId: string;
  authorityTarget: string;
  createdAt: string;
  evidenceSha256: string;
  maskedSuspectAccount: string | null;
  maskedSuspectPhone: string | null;
  markdownReport: string;
  structuredJson: Record<string, unknown>;
}

const MAX_WINDOW_MINUTES = 30 * 24 * 60;

const CATEGORY_LABEL: Record<ScamCategory, string | null> = {
  NONE: null,
  POLICE_GOV_IMPERSONATION: "Giả danh cơ quan nhà nước",
  FAKE_VNEID_MALWARE_APK: "VNeID giả / tệp APK độc hại",
  BANK_OTP_THEFT: "Chiếm đoạt OTP ngân hàng",
  TASK_COMMISSION_SCAM: "Lừa làm nhiệm vụ hưởng hoa hồng",
  FAKE_RECEIPT_FORGERY: "Biên lai giả",
  PHISHING_TYPOSQUATTING: "Link giả mạo",
  ROMANCE_INVESTMENT_SCAM: "Lừa tình cảm / đầu tư",
  MULE_SMURFING: "Tài khoản trung gian rửa tiền",
};

/** Số chắc chắn không dùng được thì không bao giờ được hiện như số bình thường. */
const isBadNumber = (intel: IntelLookupResponse) =>
  intel.verdict === "NO_RECORD" && intel.numberValidation !== null && isUnusableNumber(intel.numberValidation);

function actionFor(intel: IntelLookupResponse): ActionVerdict {
  if (intel.verdict === "KNOWN_MALICIOUS") return "BLOCK";
  // Báo cáo cộng đồng chưa xác minh chỉ đủ để cảnh báo.
  if (intel.verdict !== "NO_RECORD") return "WARN";
  if (isBadNumber(intel) || intel.numberValidation?.status === "INTERNATIONAL") return "WARN";
  return intel.riskScore >= 65 ? "BLOCK" : intel.riskScore >= 35 ? "WARN" : "ALLOW";
}

/**
 * Các ô nhập trên dashboard là chữ tự do. Trả null khi không nhận diện được thay vì lỗi 400, vì M4 coi
 * mọi 400 là M3 hỏng: chuyển sang dữ liệu dự phòng và sau 3 lần thì ngắt kết nối M3 trong 10 giây.
 */
function tryLookup(value: string, kind?: IndicatorKind, lookup = lookupIndicator): IntelLookupResponse | null {
  try {
    return lookup({ value, kind });
  } catch (err) {
    if (err instanceof IntelInputError && (err.code === "UNRECOGNIZED_INDICATOR" || err.code === "INVALID_VALUE")) return null;
    throw err;
  }
}

export function lookupForDashboard(req: DashboardLookupRequest): DashboardLookupResponse {
  if (typeof req.identifier !== "string") {
    throw new IntelInputError("INVALID_VALUE", "Trường 'identifier' phải là chuỗi.");
  }
  const intel = tryLookup(req.identifier, req.identifierType === "AUTO" ? undefined : req.identifierType, lookupOrExplain);
  if (!intel) {
    return {
      verdict: "WARN",
      riskScore: 0,
      riskLevel: "LOW",
      hashedIdentifier: "",
      maskedIdentifier: "(không nhận diện được)",
      matchedInCommunityDb: false,
      reportCount: 0,
      scamTags: ["Chưa tra cứu"],
      advice: "Chưa tra cứu được: hãy chỉ nhập số tài khoản (6-19 số), số điện thoại Việt Nam hoặc đường link.",
      numberValidation: null,
    };
  }
  const label = CATEGORY_LABEL[intel.category];
  return {
    verdict: actionFor(intel),
    riskScore: intel.riskScore,
    riskLevel: intel.riskLevel,
    hashedIdentifier: intel.indicatorHash,
    maskedIdentifier: intel.maskedValue,
    matchedInCommunityDb: intel.verdict !== "NO_RECORD",
    reportCount: intel.reportCount,
    // Dashboard hiển thị "Sạch" khi mảng rỗng, trong khi chưa có báo cáo không có nghĩa là sạch.
    scamTags: [
      label ?? (isBadNumber(intel) ? "Số không hợp lệ" : "Chưa có báo cáo"),
      ...(intel.note ? [intel.note] : []),
      ...(intel.source === "DEMO_SEED" ? ["Dữ liệu mẫu"] : []),
    ],
    ...(intel.lastSeen ? { lastReportedAt: intel.lastSeen } : {}),
    advice: intel.advice,
    numberValidation: intel.numberValidation,
  };
}

export function evaluateTransferForDashboard(req: DashboardTransferRequest, now: Date = new Date()): DashboardTransferResponse {
  const amounts = req.transfersVnd;
  if (!Array.isArray(amounts) || amounts.length === 0) {
    throw new IntelInputError("INVALID_HISTORY", "Trường 'transfersVnd' phải là mảng có ít nhất một số tiền.");
  }
  const windowMinutes = req.windowMinutes ?? 15;
  if (typeof windowMinutes !== "number" || !Number.isFinite(windowMinutes) || windowMinutes < 0) {
    throw new IntelInputError("INVALID_WINDOW", "Trường 'windowMinutes' phải là số phút không âm.");
  }
  const recipient = req.recipientAccount ? tryLookup(req.recipientAccount, "BANK_ACCOUNT") : null;
  // Dashboard chỉ gửi tổng thời gian: coi các lệnh cách đều nhau, lệnh cuối là lệnh đang xét.
  const stepMs = amounts.length > 1 ? (Math.min(windowMinutes, MAX_WINDOW_MINUTES) * 60_000) / (amounts.length - 1) : 0;
  const result = evaluateTransfer(
    {
      amountVnd: amounts[amounts.length - 1],
      recentTransfers: amounts.slice(0, -1).map((amountVnd, i) => ({
        amountVnd,
        timestamp: new Date(now.getTime() - stepMs * (amounts.length - 1 - i)).toISOString(),
      })),
      recipientAccount: recipient ? req.recipientAccount : undefined,
    },
    now,
  );
  // Dashboard chỉ hiển thị signals và recommendation, nên căn cứ sinh trắc học phải có mặt ở đây.
  const signals = [
    ...result.signals,
    ...result.biometricLegalBasis,
    ...(req.recipientAccount && !recipient ? ["Số tài khoản nhận không hợp lệ nên chưa tra được kho tình báo."] : []),
  ];
  return {
    ...result,
    signals: signals.length > 0 ? signals : [result.advice],
    totalAmountVnd: amounts.reduce((sum, amount) => sum + amount, 0),
    transferCount: amounts.length,
    biometricThresholdVnd: BIOMETRIC_THRESHOLD_VND,
    recommendation: result.requireBiometricC06
      ? `${result.advice} Yêu cầu xác thực khuôn mặt khớp dữ liệu CCCD gắn chip / C06.`
      : result.advice,
  };
}

export function createDossierForDashboard(req: DashboardDossierRequest, now: Date = new Date()): DashboardDossierResponse {
  for (const field of ["incidentTitle", "incidentSummary", "channel", "suspectAccount", "suspectPhone", "suspectUrl"] as const) {
    if (req[field] !== undefined && typeof req[field] !== "string") {
      throw new IntelInputError("INVALID_FIELD", `Trường '${field}' phải là chuỗi.`);
    }
  }
  const summary = req.incidentSummary ?? "";
  const url = req.suspectUrl || inspectPhishingUrl(summary).extractedUrl;
  const suspects = { account: req.suspectAccount, phone: req.suspectPhone, url: req.suspectUrl };
  const masked = (value?: string) => (value ? (tryLookup(value)?.maskedValue ?? "(không nhận diện được)") : null);
  const recognized = Object.values(suspects).filter((v): v is string => Boolean(v && tryLookup(v)));
  // Thông tin nghi phạm không tra cứu được vẫn phải nằm trong hồ sơ, không được âm thầm bỏ.
  const unrecognized = Object.values(suspects).filter((v) => v && !recognized.includes(v));
  const statement = summary.trim() || req.incidentTitle?.trim();

  const dossier = createEvidenceDossier(
    {
      victim: { fullName: req.victimName },
      narrative: [
        req.incidentTitle,
        req.channel && `Kênh tiếp cận: ${req.channel}`,
        unrecognized.length > 0 && `Thông tin khác về đối tượng: ${unrecognized.join("; ")}`,
        summary,
      ]
        .filter(Boolean)
        .join(". "),
      lossAmountVnd: typeof req.lossAmountVnd === "number" ? Math.round(req.lossAmountVnd) : req.lossAmountVnd,
      message: statement ? { text: statement, source: "VICTIM_STATEMENT" } : undefined,
      phishing: url ? { urlOrText: url } : undefined,
      suspectIndicators: recognized,
    },
    now,
  );
  return {
    dossierId: dossier.content.dossierId,
    authorityTarget: "Cục A05 / Cục C02 - Bộ Công an (bản nháp, người tố giác tự nộp)",
    createdAt: dossier.content.createdAt,
    evidenceSha256: dossier.seal.sealHash,
    maskedSuspectAccount: masked(req.suspectAccount),
    maskedSuspectPhone: masked(req.suspectPhone),
    markdownReport: dossier.markdown,
    structuredJson: { content: dossier.content, seal: dossier.seal },
  };
}

// ---------------------------------------------------------------------------
// M4 Phase 4: chấm điểm 7 yếu tố và người giám hộ
// ---------------------------------------------------------------------------

export interface DashboardFusionRequest {
  amountVnd: number;
  /** Gồm cả lệnh đang xét. */
  dailyCumulativeVnd?: number;
  isNewRecipient?: boolean;
  hourOfDay?: number;
  prevLat?: number;
  prevLng?: number;
  currLat?: number;
  currLng?: number;
  elapsedMinutes?: number;
  activeCallOrAccessibility?: boolean;
  recipientAccount?: string;
  /** Gồm cả lệnh đang xét. */
  recentTransferCount15m?: number;
}

export interface DashboardFusionResponse {
  verdict: ActionVerdict;
  totalRiskScore: number;
  riskLevel: RiskLevel;
  haversineDistanceKm: number;
  haversineSpeedKmh: number;
  requireBiometricC06: boolean;
  factors: { key: string; label: string; score: number; maxWeight: number; triggered: boolean; explanation: string }[];
  summary: string;
}

const DASHBOARD_FACTOR_KEY: Record<RiskFactorId, string> = {
  LEGAL_LIMIT: "QD2345_THRESHOLD",
  RECIPIENT_TRUST: "NEW_RECIPIENT",
  NIGHT_CURFEW: "LATE_NIGHT",
  IMPOSSIBLE_TRAVEL: "HAVERSINE_GPS",
  REMOTE_CONTROL: "ACTIVE_CALL_RAT",
  COMMUNITY_INTEL: "THREAT_INTEL",
  SMURFING_VELOCITY: "SMURFING_VELOCITY",
};

const FUSION_SUMMARY: Record<ActionVerdict, string> = {
  BLOCK: "CHẶN GIAO DỊCH: rủi ro nghiêm trọng, cần người giám hộ và chờ 30 giây.",
  HOLD_GUARDIAN: "TẠM GIỮ GIAO DỊCH: cần người giám hộ và chờ 30 giây.",
  WARN: "CẢNH BÁO: có dấu hiệu bất thường, hãy xác minh lại người nhận.",
  SANITIZE: "CẢNH BÁO: có dấu hiệu bất thường, hãy xác minh lại người nhận.",
  ALLOW: "Chưa phát hiện rủi ro đáng kể trong các dữ liệu đã gửi.",
};

const geoPoint = (latitude?: number, longitude?: number): GeoPoint | undefined =>
  latitude === undefined || longitude === undefined ? undefined : { latitude, longitude };

export function riskFusionForDashboard(req: DashboardFusionRequest, now: Date = new Date()): DashboardFusionResponse {
  const dayMs = 86_400_000;
  const vnMidnight = Math.floor((now.getTime() + VN_UTC_OFFSET_MS) / dayMs) * dayMs - VN_UTC_OFFSET_MS;
  const hour = req.hourOfDay;
  const at = hour !== undefined && Number.isInteger(hour) && hour >= 0 && hour <= 23 ? vnMidnight + hour * 3_600_000 : now.getTime();

  // Dashboard chỉ gửi tổng tiền và số lệnh: chia đều phần còn lại, coi như vừa diễn ra (trường hợp xấu nhất).
  const previousTotal = Math.max(0, Math.round((req.dailyCumulativeVnd ?? 0) - req.amountVnd) || 0);
  const burstCount = Math.min(50, Math.max(0, Math.floor((req.recentTransferCount15m ?? 1) - 1) || 0));
  const recentTransfers: TransferRecord[] =
    burstCount > 0
      ? Array.from({ length: burstCount }, () => ({
          amountVnd: Math.max(1, Math.floor(previousTotal / burstCount)),
          timestamp: new Date(at).toISOString(),
        }))
      : previousTotal > 0
        ? [{ amountVnd: previousTotal, timestamp: new Date(vnMidnight).toISOString() }]
        : [];
  const recipient = req.recipientAccount ? tryLookup(req.recipientAccount, "BANK_ACCOUNT") : null;
  const previous = geoPoint(req.prevLat, req.prevLng);
  const elapsedMs = Math.max(0, req.elapsedMinutes ?? 15) * 60_000;

  let result;
  try {
    result = assessRiskFusion(
      {
        amountVnd: req.amountVnd,
        timestamp: new Date(at).toISOString(),
        recipientAccount: recipient ? req.recipientAccount : undefined,
        recentTransfers,
        recipient: req.isNewRecipient === undefined ? undefined : { previousTransferCount: req.isNewRecipient ? 0 : 1 },
        currentLocation: geoPoint(req.currLat, req.currLng),
        previousSession: previous && { ...previous, timestamp: new Date(at - elapsedMs).toISOString() },
        // Một cờ gộp hai tín hiệu: tính theo mức nặng hơn.
        session: req.activeCallOrAccessibility === undefined ? undefined : { untrustedAccessibilityService: req.activeCallOrAccessibility },
      },
      now,
    );
  } catch (err) {
    if (!(err instanceof IntelInputError)) throw err;
    return {
      verdict: "WARN",
      totalRiskScore: 0,
      riskLevel: "LOW",
      haversineDistanceKm: 0,
      haversineSpeedKmh: 0,
      requireBiometricC06: false,
      factors: [],
      summary: `CHƯA CHẤM ĐIỂM: ${err.message}`,
    };
  }

  return {
    verdict: result.verdict,
    totalRiskScore: result.riskScore,
    riskLevel: result.riskLevel,
    haversineDistanceKm: result.travel?.distanceKm ?? 0,
    haversineSpeedKmh: result.travel?.speedKmh ?? 0,
    requireBiometricC06: result.requireBiometricC06,
    factors: result.factors.map((f, i) => ({
      key: DASHBOARD_FACTOR_KEY[f.id],
      label: `${i + 1}. ${f.name}`,
      score: f.points,
      maxWeight: f.maxPoints,
      triggered: f.status === "TRIGGERED",
      explanation:
        f.id === "REMOTE_CONTROL" && f.status === "TRIGGERED"
          ? "Đang có cuộc gọi lạ hoặc ứng dụng giữ quyền Trợ năng; dashboard không phân biệt nên tính theo mức nặng hơn."
          : f.reason,
    })),
    summary: FUSION_SUMMARY[result.verdict] + (result.requireBiometricC06 ? " Bắt buộc xác thực khuôn mặt C06." : ""),
  };
}

export interface DashboardGuardianResponse {
  status: string;
  ok: boolean;
  message: string;
  auditHash?: string;
  [field: string]: unknown;
}

// M4 dùng challengeId ngắn thay cho token đã ký; token chỉ nằm ở server.
const dashboardTokens = sharedMap<{ token: string; expiresAt: number }>("guardian.tokens");
const MAX_DASHBOARD_TOKENS = 10_000;
const FROZEN_CHALLENGE_ID = "KHOA-KHAN-CAP";

const GUARDIAN_STATUS: Record<string, string> = {
  PANIC_LOCKED: "PANIC_FROZEN_24H",
  PIN_LOCKED: "LOCKED_BRUTEFORCE",
  INVALID_PIN: "INVALID_PIN",
  INVALID_PIN_FORMAT: "INVALID_PIN",
  COOLING_OFF_ACTIVE: "COOLING_OFF",
  CHALLENGE_REPLAYED: "ALREADY_DECIDED",
  CHALLENGE_EXPIRED: "EXPIRED",
};

/**
 * M4 coi mọi mã 4xx là M3 hỏng và tự mở phiên giám hộ cục bộ, tức là bỏ qua khóa khẩn cấp và bộ đếm PIN thật.
 * Vì vậy mọi từ chối nghiệp vụ được trả trong data với ok = false.
 */
function guardianReply(run: () => DashboardGuardianResponse): DashboardGuardianResponse {
  try {
    return run();
  } catch (err) {
    if (!(err instanceof IntelInputError)) throw err;
    return { status: GUARDIAN_STATUS[err.code] ?? err.code, ok: false, message: err.message, ...err.details };
  }
}

export function guardianChallengeForDashboard(
  req: { account?: string; amountVnd?: number; guardianPhone?: string },
  now: Date = new Date(),
): DashboardGuardianResponse {
  const reply = guardianReply(() => {
    const created = createGuardianChallenge(
      { protectedAccount: req.account as string, amountVnd: req.amountVnd as number, requestHold: true },
      now,
    );
    const challenge = created.challenge!;
    for (const [id, saved] of dashboardTokens) if (saved.expiresAt <= now.getTime()) dashboardTokens.delete(id);
    if (dashboardTokens.size >= MAX_DASHBOARD_TOKENS) {
      throw new IntelInputError("TOO_MANY_CHALLENGES", "Hệ thống đang có quá nhiều phiên chờ duyệt, vui lòng thử lại sau.");
    }
    dashboardTokens.set(challenge.challengeId, { token: created.challengeToken!, expiresAt: Date.parse(challenge.expiresAt) });
    const phone = req.guardianPhone ? tryLookup(String(req.guardianPhone), "PHONE")?.maskedValue : undefined;
    return {
      status: "COOLING_OFF",
      ok: true,
      challengeId: challenge.challengeId,
      accountMasked: challenge.accountMasked,
      guardianPhoneMasked: phone ?? null,
      amountVnd: challenge.amountVnd,
      coolingOffSeconds: created.coolingOffSeconds,
      maxPinAttempts: 3,
      message: `Đã tạm giữ giao dịch ${created.coolingOffSeconds} giây. Người giám hộ${phone ? ` (${phone})` : ""} cần nhập PIN để duyệt.`,
    };
  });
  return reply.ok ? reply : { challengeId: reply.status === "PANIC_FROZEN_24H" ? FROZEN_CHALLENGE_ID : "", coolingOffSeconds: 0, ...reply };
}

export function guardianDecideForDashboard(
  req: { challengeId: string; decision: "APPROVE" | "REJECT"; pin: string },
  now: Date = new Date(),
): DashboardGuardianResponse {
  if (req.challengeId === FROZEN_CHALLENGE_ID) {
    return { status: "PANIC_FROZEN_24H", ok: false, message: "Tài khoản đang bị khóa khẩn cấp, không có lệnh nào để duyệt." };
  }
  const saved = dashboardTokens.get(req.challengeId);
  if (!saved) {
    return { status: "NOT_FOUND", ok: false, message: "Không tìm thấy phiên tạm giữ. Hãy bấm tạo lệnh tạm giữ 30 giây trước." };
  }
  return guardianReply(() => {
    const result = decideGuardianChallenge({ challengeToken: saved.token, decision: req.decision, pin: req.pin }, now);
    return {
      status: result.transferReleased ? "APPROVED" : "REJECTED",
      ok: true,
      message: result.transferReleased
        ? "Người giám hộ đã duyệt bằng PIN. Lệnh chuyển được giải phóng."
        : "Người giám hộ đã từ chối. Lệnh chuyển không được thực hiện.",
      auditHash: result.auditHash,
    };
  });
}

export function panicLockForDashboard(
  req: { account?: string; pin?: string; challengeId?: string; reason?: string },
  now: Date = new Date(),
): DashboardGuardianResponse {
  const reply = guardianReply(() => {
    const account = req.account as string;
    const lock = req.pin === undefined ? panicLockUnregisteredAccount(account, now) : panicLockAccount({ protectedAccount: account, pin: req.pin }, now);
    return {
      status: "PANIC_FROZEN_24H",
      ok: true,
      accountMasked: lock.accountMasked,
      lockedHours: 24,
      lockedUntil: lock.panicLockedUntil,
      freezeCode: `PANIC-${lock.auditHash.slice(0, 12).toUpperCase()}`,
      message: `KHÓA KHẨN CẤP 24 GIỜ: Anti-Scam từ chối mọi lệnh mới từ tài khoản ${lock.accountMasked} đến ${lock.panicLockedUntil}.`,
      auditHash: lock.auditHash,
    };
  });
  return reply.ok ? reply : { freezeCode: "CHƯA KHÓA", ...reply };
}

// ---------------------------------------------------------------------------
// M4 Phase 6: nhịp gõ phím trực tiếp
// ---------------------------------------------------------------------------

export interface DashboardBehaviorRequest {
  interKeyIntervalsMs?: (number | null)[];
  pasteDetected?: boolean;
  activeCallDetected?: boolean;
  fieldName?: string;
}

export interface DashboardBehaviorResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  behavioralProfile: string;
  metrics: {
    sampleCount: number;
    meanIntervalMs: number;
    stdDevMs: number;
    pasteDetected: boolean;
    activeCallDetected: boolean;
  };
  signals: string[];
}

const BEHAVIOR_PROFILE: Record<BehavioralPattern, string> = {
  AUTOMATION_BOT: "AUTOMATED_RAT_BOT_KEYSTROKES",
  REMOTE_CONTROL: "REMOTE_CONTROL_SESSION",
  COERCION: "COERCED_VICTIM_PASTE_IN_CALL",
  NATURAL: "ORGANIC_HUMAN_TYPING",
  INSUFFICIENT_DATA: "INSUFFICIENT_DATA",
};
const MAX_DASHBOARD_INTERVALS = 2_000;

export function behavioralScoreForDashboard(req: DashboardBehaviorRequest): DashboardBehaviorResponse {
  const raw = Array.isArray(req.interKeyIntervalsMs) ? req.interKeyIntervalsMs : [];
  // M4 ép kiểu bằng Number(), giá trị hỏng thành null khi qua JSON. Phiên gõ dài thì lấy phần mới nhất.
  const intervals = raw
    .filter((ms): ms is number => typeof ms === "number" && ms >= 0 && ms <= 600_000)
    .slice(-MAX_DASHBOARD_INTERVALS);
  const pasteDetected = req.pasteDetected === true;
  const activeCallDetected = req.activeCallDetected === true;
  const result = scoreBehavior({
    interKeyIntervalsMs: intervals,
    // M4 chỉ biết có dán hay không, không đo tỉ lệ.
    ...(pasteDetected ? { pasteRatio: 1 } : {}),
    activeCall: activeCallDetected,
  });
  return {
    verdict: result.verdict,
    riskScore: result.riskScore,
    riskLevel: result.riskLevel,
    behavioralProfile: BEHAVIOR_PROFILE[result.pattern],
    metrics: {
      sampleCount: intervals.length,
      meanIntervalMs: Number((result.stats.meanMs ?? 0).toFixed(1)),
      stdDevMs: Number((result.stats.stdDevMs ?? 0).toFixed(1)),
      pasteDetected,
      activeCallDetected,
    },
    signals:
      result.signals.length > 0
        ? result.signals
        : [
            result.pattern === "INSUFFICIENT_DATA"
              ? "Chưa đủ dữ liệu để kết luận, hãy gõ thêm (cần ít nhất 9 phím)."
              : "Không thấy dấu hiệu máy gõ hoặc bị hướng dẫn từng bước.",
          ],
  };
}
