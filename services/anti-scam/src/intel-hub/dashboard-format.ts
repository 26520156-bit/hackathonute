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

export function lookupForDashboard(req: DashboardLookupRequest): DashboardLookupResponse {
  const kind = req.identifierType === "AUTO" ? undefined : req.identifierType;
  const intel = lookupIndicator({ value: req.identifier, kind });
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
  if (typeof windowMinutes !== "number" || !(windowMinutes >= 0 && windowMinutes <= 1440)) {
    throw new IntelInputError("INVALID_WINDOW", "Trường 'windowMinutes' phải từ 0 đến 1440 phút.");
  }
  // Dashboard chỉ gửi tổng thời gian: coi các lệnh cách đều nhau, lệnh cuối là lệnh đang xét.
  const stepMs = amounts.length > 1 ? (windowMinutes * 60_000) / (amounts.length - 1) : 0;
  const result = evaluateTransfer(
    {
      amountVnd: amounts[amounts.length - 1],
      recentTransfers: amounts.slice(0, -1).map((amountVnd, i) => ({
        amountVnd,
        timestamp: new Date(now.getTime() - stepMs * (amounts.length - 1 - i)).toISOString(),
      })),
      recipientAccount: req.recipientAccount || undefined,
    },
    now,
  );
  // Dashboard chỉ hiển thị signals và recommendation, nên căn cứ sinh trắc học phải có mặt ở đây.
  const signals = [...result.signals, ...result.biometricLegalBasis];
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
  const masked = (value?: string) => (value ? lookupIndicator({ value }).maskedValue : null);

  const dossier = createEvidenceDossier(
    {
      victim: { fullName: req.victimName },
      narrative: [req.incidentTitle, req.channel && `Kênh tiếp cận: ${req.channel}`, summary].filter(Boolean).join(". "),
      lossAmountVnd: req.lossAmountVnd,
      phishing: url ? { urlOrText: url } : undefined,
      suspectIndicators: [req.suspectAccount, req.suspectPhone, req.suspectUrl].filter((v): v is string => Boolean(v)),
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
