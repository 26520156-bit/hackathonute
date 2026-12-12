import type { ActionVerdict, RiskLevel, ScamCategory } from "@hackathon/contracts";
import { inspectPhishingUrl } from "@hackathon/security-core";
import { type IndicatorKind, type IntelLookupResponse, IntelInputError, lookupIndicator } from "./community-threat-registry";
import { createEvidenceDossier } from "./evidence-dossier";
import { BIOMETRIC_THRESHOLD_VND, type TransferEvaluateResponse, evaluateTransfer } from "./mule-velocity-shield";

/**
 * Định dạng request/response của web-dashboard (M4, phase2-client.ts) cho 3 endpoint Intel Hub.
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

function actionFor(intel: IntelLookupResponse): ActionVerdict {
  if (intel.verdict === "KNOWN_MALICIOUS") return "BLOCK";
  // Báo cáo cộng đồng chưa xác minh chỉ đủ để cảnh báo.
  if (intel.verdict !== "NO_RECORD") return "WARN";
  return intel.riskScore >= 65 ? "BLOCK" : intel.riskScore >= 35 ? "WARN" : "ALLOW";
}

/**
 * Các ô nhập trên dashboard là chữ tự do. Trả null khi không nhận diện được thay vì lỗi 400, vì M4 coi
 * mọi 400 là M3 hỏng: chuyển sang dữ liệu dự phòng và sau 3 lần thì ngắt kết nối M3 trong 10 giây.
 */
function tryLookup(value: string, kind?: IndicatorKind): IntelLookupResponse | null {
  try {
    return lookupIndicator({ value, kind });
  } catch (err) {
    if (err instanceof IntelInputError && (err.code === "UNRECOGNIZED_INDICATOR" || err.code === "INVALID_VALUE")) return null;
    throw err;
  }
}

export function lookupForDashboard(req: DashboardLookupRequest): DashboardLookupResponse {
  if (typeof req.identifier !== "string") {
    throw new IntelInputError("INVALID_VALUE", "Trường 'identifier' phải là chuỗi.");
  }
  const intel = tryLookup(req.identifier, req.identifierType === "AUTO" ? undefined : req.identifierType);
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
      label ?? "Chưa có báo cáo",
      ...(intel.note ? [intel.note] : []),
      ...(intel.source === "DEMO_SEED" ? ["Dữ liệu mẫu"] : []),
    ],
    ...(intel.lastSeen ? { lastReportedAt: intel.lastSeen } : {}),
    advice: intel.advice,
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
