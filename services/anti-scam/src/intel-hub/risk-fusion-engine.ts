import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { type BehavioralRequest, scoreBehavior } from "./behavioral-biometrics";
import { IntelInputError, lookupIndicator } from "./community-threat-registry";
import {
  type TransferEvaluateRequest,
  VN_UTC_OFFSET_MS,
  evaluateTransfer,
  parseTime,
  verdictFromScore,
} from "./mule-velocity-shield";

/**
 * Hợp nhất 7 yếu tố rủi ro, giải thích được: điểm cuối = min(100, tổng điểm từng yếu tố).
 * Trọng số là luật do nhóm đặt ra, không phải mô hình học máy. Yếu tố 5, 6, 7 dùng lại điểm của
 * mule-velocity-shield nên kết quả ở đây không bao giờ nhẹ hơn endpoint evaluate-transfer.
 */

const LEGAL_LIMIT_POINTS = 10;
const NEW_RECIPIENT_POINTS = 15;
const CURFEW_POINTS = 15;
const CURFEW_END_HOUR = 5;
const TRAVEL_POINTS = 65;
const MAX_TRAVEL_SPEED_KMH = 800;
// Sai số GPS và định vị theo IP: dưới mức này không kết luận được là di chuyển.
const MIN_TRAVEL_DISTANCE_KM = 50;
const THREAT_INTEL_MAX_POINTS = 85;
const MAX_FACTOR_POINTS = 100;
const EARTH_RADIUS_KM = 6371;

export interface GeoPoint {
  latitude: number;
  longitude: number;
}

export interface RiskFusionRequest extends TransferEvaluateRequest {
  recipient?: { inTrustedContacts?: boolean; previousTransferCount?: number };
  currentLocation?: GeoPoint;
  previousSession?: GeoPoint & { timestamp: string };
  /** Tùy chọn: dữ liệu hành vi nhập liệu, gộp vào yếu tố 5. */
  behavior?: BehavioralRequest;
}

export type RiskFactorId =
  | "LEGAL_LIMIT"
  | "RECIPIENT_TRUST"
  | "NIGHT_CURFEW"
  | "IMPOSSIBLE_TRAVEL"
  | "REMOTE_CONTROL"
  | "COMMUNITY_INTEL"
  | "SMURFING_VELOCITY";

export interface RiskFactor {
  id: RiskFactorId;
  name: string;
  /** NO_DATA: client không gửi dữ liệu, nên 0 điểm ở đây không có nghĩa là an toàn. */
  status: "TRIGGERED" | "CLEAR" | "NO_DATA";
  points: number;
  maxPoints: number;
  reason: string;
}

export interface RiskFusionResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  /** Tổng điểm trước khi chặn trần 100. */
  rawScore: number;
  requireBiometricC06: boolean;
  factors: RiskFactor[];
  /** null khi thiếu vị trí của một trong hai phiên. */
  travel: { distanceKm: number; speedKmh: number } | null;
  explanation: string;
}

export function haversineKm(a: GeoPoint, b: GeoPoint): number {
  const rad = (deg: number) => (deg * Math.PI) / 180;
  const h =
    Math.sin(rad(b.latitude - a.latitude) / 2) ** 2 +
    Math.cos(rad(a.latitude)) * Math.cos(rad(b.latitude)) * Math.sin(rad(b.longitude - a.longitude) / 2) ** 2;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(h)));
}

function assertPoint(point: GeoPoint, field: string): void {
  const inRange = (v: unknown, max: number) => typeof v === "number" && Math.abs(v) <= max;
  if (point === null || typeof point !== "object" || !inRange(point.latitude, 90) || !inRange(point.longitude, 180)) {
    throw new IntelInputError("INVALID_LOCATION", `Trường '${field}' cần latitude (-90..90) và longitude (-180..180).`);
  }
}

type FactorResult = Omit<RiskFactor, "id" | "name" | "maxPoints">;

const triggered = (points: number, reason: string): FactorResult => ({ status: "TRIGGERED", points, reason });
const clear = (reason: string): FactorResult => ({ status: "CLEAR", points: 0, reason });
const noData = (reason: string): FactorResult => ({ status: "NO_DATA", points: 0, reason });

function checkRecipient(recipient: RiskFusionRequest["recipient"]): FactorResult {
  if (recipient === undefined) return noData("Chưa có thông tin người nhận là quen hay lạ.");
  const count = recipient?.previousTransferCount;
  if (
    recipient === null ||
    typeof recipient !== "object" ||
    (recipient.inTrustedContacts !== undefined && typeof recipient.inTrustedContacts !== "boolean") ||
    (count !== undefined && (!Number.isInteger(count) || count < 0))
  ) {
    throw new IntelInputError("INVALID_RECIPIENT", "Trường 'recipient' cần inTrustedContacts (boolean) và previousTransferCount (số nguyên >= 0).");
  }
  if (recipient.inTrustedContacts) return clear("Người nhận nằm trong danh bạ tin cậy.");
  if (count === undefined && recipient.inTrustedContacts === undefined) return noData("Chưa có thông tin người nhận là quen hay lạ.");
  return count ? clear("Đã từng chuyển cho người này trước đây.") : triggered(NEW_RECIPIENT_POINTS, "Lần đầu chuyển cho người này và không có trong danh bạ tin cậy.");
}

function checkCurfew(at: number): FactorResult {
  const local = new Date(at + VN_UTC_OFFSET_MS);
  const clock = local.toISOString().slice(11, 16);
  return local.getUTCHours() < CURFEW_END_HOUR
    ? triggered(CURFEW_POINTS, `Giao dịch lúc ${clock} giờ Việt Nam, trong khung 00:00-05:00.`)
    : clear(`Giao dịch lúc ${clock} giờ Việt Nam, ngoài khung 00:00-05:00.`);
}

function checkTravel(req: RiskFusionRequest, at: number): { result: FactorResult; travel: RiskFusionResponse["travel"] } {
  const { previousSession, currentLocation } = req;
  if (currentLocation !== undefined) assertPoint(currentLocation, "currentLocation");
  if (previousSession !== undefined) assertPoint(previousSession, "previousSession");
  if (!currentLocation || !previousSession) {
    return { result: noData("Thiếu vị trí của phiên hiện tại hoặc phiên trước."), travel: null };
  }

  const distance = haversineKm(previousSession, currentLocation);
  const hours = Math.max(1 / 3600, Math.abs(at - parseTime(previousSession.timestamp)) / 3_600_000);
  const speed = distance / hours;
  const summary = `Hai phiên cách nhau ${Math.round(distance)} km trong ${Math.round(hours * 60)} phút`;
  const impossible = distance >= MIN_TRAVEL_DISTANCE_KM && speed > MAX_TRAVEL_SPEED_KMH;
  const result = impossible
    ? triggered(TRAVEL_POINTS, `${summary} (${Math.round(speed)} km/h, vượt ${MAX_TRAVEL_SPEED_KMH} km/h): nghi tài khoản bị chiếm từ xa.`)
    : clear(`${summary}, di chuyển hợp lý.`);
  return { result, travel: { distanceKm: Math.round(distance), speedKmh: Math.round(speed) } };
}

export function assessRiskFusion(req: RiskFusionRequest, now: Date = new Date()): RiskFusionResponse {
  const shield = evaluateTransfer(req, now);
  const { legalLimit, remoteControl, threatIntel, smurfing } = shield.breakdown;
  const at = req.timestamp === undefined ? now.getTime() : parseTime(req.timestamp);
  const join = (signals: string[]) => signals.join(" ");
  const { result: travelFactor, travel } = checkTravel(req, at);

  const behavior = req.behavior === undefined ? null : scoreBehavior({ activeCall: req.session?.activeCall, callerInContacts: req.session?.callerInContacts, ...req.behavior });
  // Lấy mức cao hơn thay vì cộng: cuộc gọi lạ và chia sẻ màn hình có thể xuất hiện ở cả hai nguồn.
  const remotePoints = Math.min(MAX_FACTOR_POINTS, Math.max(remoteControl.points, behavior?.riskScore ?? 0));
  const smurfingPoints = Math.min(MAX_FACTOR_POINTS, smurfing.points);

  const intel =
    req.recipientAccount === undefined ? null : lookupIndicator({ value: req.recipientAccount, kind: "BANK_ACCOUNT" });

  const factors: RiskFactor[] = [
    {
      id: "LEGAL_LIMIT",
      name: "Ngưỡng pháp lý 10 triệu/lần và 20 triệu/ngày",
      maxPoints: LEGAL_LIMIT_POINTS,
      ...(legalLimit.length > 0
        ? triggered(LEGAL_LIMIT_POINTS, join(legalLimit))
        : clear("Chưa chạm mốc 10 triệu/lần và 20 triệu/ngày (tính trên các lệnh client gửi).")),
    },
    { id: "RECIPIENT_TRUST", name: "Người nhận lần đầu / danh bạ tin cậy", maxPoints: NEW_RECIPIENT_POINTS, ...checkRecipient(req.recipient) },
    { id: "NIGHT_CURFEW", name: "Khung giờ đêm khuya 00:00-05:00", maxPoints: CURFEW_POINTS, ...checkCurfew(at) },
    { id: "IMPOSSIBLE_TRAVEL", name: "Di chuyển bất khả thi (Haversine)", maxPoints: TRAVEL_POINTS, ...travelFactor },
    {
      id: "REMOTE_CONTROL",
      name: "Cuộc gọi lạ và điều khiển từ xa",
      maxPoints: MAX_FACTOR_POINTS,
      ...(remotePoints > 0
        ? triggered(remotePoints, join([...remoteControl.signals, ...(behavior?.signals ?? [])]))
        : req.session === undefined && (behavior === null || behavior.pattern === "INSUFFICIENT_DATA")
          ? noData("Client không gửi tín hiệu thiết bị.")
          : clear("Không có cuộc gọi lạ, chia sẻ màn hình hoặc quyền Trợ năng đáng ngờ.")),
    },
    {
      id: "COMMUNITY_INTEL",
      name: "Kho tình báo cộng đồng",
      maxPoints: THREAT_INTEL_MAX_POINTS,
      ...(intel === null
        ? noData("Không có số tài khoản nhận để tra cứu.")
        : threatIntel.points > 0
          ? triggered(threatIntel.points, join(threatIntel.signals))
          : clear(intel.advice)),
    },
    {
      id: "SMURFING_VELOCITY",
      name: "Chia nhỏ lệnh và tần suất chuyển",
      maxPoints: MAX_FACTOR_POINTS,
      ...(smurfingPoints > 0
        ? triggered(smurfingPoints, join(smurfing.signals))
        : req.recentTransfers === undefined
          ? noData("Client không gửi lịch sử lệnh gần đây.")
          : clear("Không thấy chuỗi lệnh sát ngưỡng hoặc dồn dập.")),
    },
  ];

  const rawScore = factors.reduce((sum, f) => sum + f.points, 0);
  const riskScore = clampRiskScore(rawScore);
  const top = factors.filter((f) => f.points > 0).sort((a, b) => b.points - a.points);
  const missing = factors.filter((f) => f.status === "NO_DATA").length;

  return {
    verdict: verdictFromScore(riskScore),
    riskScore,
    riskLevel: riskLevelFromScore(riskScore),
    rawScore,
    requireBiometricC06: shield.requireBiometricC06,
    factors,
    travel,
    explanation:
      (top.length > 0
        ? `${riskScore}/100 điểm: ${top.map((f) => `${f.name} (+${f.points})`).join("; ")}.`
        : "0/100 điểm: không yếu tố nào bị kích hoạt.") + (missing > 0 ? ` ${missing}/7 yếu tố chưa có dữ liệu.` : ""),
  };
}
