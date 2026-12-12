import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — DEEPFAKE VIDEO CALL & VOICE CLONE SHIELD (2026)
 * Route: POST /api/v1/scam/analyze-deepfake-call
 * Phát hiện lừa đảo Video Call / Voice Clone giả danh người thân, sếp, Công an
 * và tự động sinh 3 Thử Thách Xác Minh Người Thật Chống Deepfake.
 */

export interface DeepfakeCallAnalyzeRequest {
  transcript?: string;
  claimedIdentity?: "RELATIVE" | "BOSS" | "POLICE_GOV" | "BANK_STAFF" | "FRIEND" | "OTHER" | string;
  callerNumber?: string;
  callDurationSec?: number;
  lipSyncLagMs?: number;
  videoArtifacts?: string[];
  abnormalBlink?: boolean;
  rigidFrame?: boolean;
  droppedEarlyReason?: string;
  requestedAmountVnd?: number;
  recipientNameMatchesCaller?: boolean;
}

export interface DeepfakeLivenessChallenge {
  id: string;
  title: string;
  instruction: string;
  whyItBreaksDeepfake: string;
}

export interface DeepfakeCallAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  deepfakeProbability: number;
  detectedSignals: string[];
  technicalIndicators: {
    lipSyncLagMs: number | null;
    shortCallDropDetected: boolean;
    voipOrForeignCaller: boolean;
    recipientMismatch: boolean;
  };
  livenessChallenges: DeepfakeLivenessChallenge[];
  urgentAdvice: string;
}

const SCRIPT_RULES: readonly { label: string; weight: number; pattern: RegExp }[] = [
  {
    label: "Kịch bản mượn tiền gấp / đang cấp cứu / tai nạn",
    weight: 34,
    pattern: /(mượn tiền gấp|chuyển gấp|đang cấp cứu|tai nạn|nằm viện|kẹt tiền gấp|ứng trước giúp)/i,
  },
  {
    label: "Yêu cầu chuyển vào số tài khoản tên người khác / tài khoản bạn",
    weight: 32,
    pattern: /(chuyển vào (stk|số tài khoản|tài khoản) (bạn|người khác|đồng nghiệp|kế toán|đối tác)|tài khoản (của anh|của em|của mẹ|của bố) bị lỗi)/i,
  },
  {
    label: "Viện cớ mạng yếu / đang họp / cắt ngang để né xác minh",
    weight: 22,
    pattern: /(mạng yếu|sóng yếu|đang họp|đừng gọi lại|nhắn tin thôi|tắt máy đây|rớt mạng)/i,
  },
  {
    label: "Giả danh sếp / lãnh đạo chỉ đạo chuyển tiền khẩn (CEO Fraud)",
    weight: 30,
    pattern: /(sếp đây|giám đốc đây|chuyển gấp cho đối tác|ký hợp đồng gấp|bảo mật giao dịch)/i,
  },
  {
    label: "Giả danh Công an / cán bộ gọi video mặc sắc phục đe dọa",
    weight: 38,
    pattern: /(công an|viện kiểm sát|cán bộ điều tra|lệnh bắt|mặc sắc phục|giữ bí mật)/i,
  },
];

const VOIP_OR_FOREIGN_CALLER_RE = /^(\+(?!84)|00(?!84)|059|099|1900|024999|028999)/;

function buildLivenessChallenges(claimedIdentity?: string): DeepfakeLivenessChallenge[] {
  const idType = (claimedIdentity ?? "RELATIVE").toUpperCase();

  const physicalChallenge1: DeepfakeLivenessChallenge = {
    id: "HAND_ACROSS_NOSE",
    title: "Thử thách 1: Vẫy tay ngang sống mũi & che nửa mặt",
    instruction:
      "Yêu cầu người gọi đưa bàn tay vẫy chậm ngang qua sống mũi và che một bên má trong 3 giây.",
    whyItBreaksDeepfake:
      "Mô hình Deepfake FaceSwap thời gian thực sẽ bị vỡ khung hình, nhòe viền ngón tay hoặc làm biến dạng khuôn mặt khi vật thể che khuất mốc mặt (facial landmarks).",
  };

  const physicalChallenge2: DeepfakeLivenessChallenge = {
    id: "PROFILE_TURN_AND_NUMBER",
    title: "Thử thách 2: Quay nghiêng góc 90° & đọc số ngẫu nhiên",
    instruction:
      "Yêu cầu người gọi quay hẳn mặt sang trái/phải 90 độ và đọc to 4 số ngẫu nhiên bạn vừa nghĩ ra.",
    whyItBreaksDeepfake:
      "AI giả mạo khuôn mặt thường chỉ huấn luyện góc chính diện nên sẽ mất khớp viền hàm/tai khi quay ngang, đồng thời lộ rõ độ trễ giọng nói (Voice Clone latency).",
  };

  let knowledgeChallenge: DeepfakeLivenessChallenge;
  if (idType === "BOSS") {
    knowledgeChallenge = {
      id: "OUT_OF_BAND_CALLBACK_WORK",
      title: "Thử thách 3: Xác minh chéo nội bộ & câu hỏi dự án gần nhất",
      instruction:
        "Cúp video call, gọi lại qua số điện thoại nội bộ đã lưu hoặc hỏi một chi tiết riêng trong cuộc họp tuần trước mà người ngoài không thể biết.",
      whyItBreaksDeepfake:
        "Kẻ tấn công CEO Fraud chỉ có ảnh/video công khai trên mạng xã hội, không thể trả lời ký ức nội bộ hoặc nghe máy từ SIM chính chủ.",
    };
  } else if (idType === "POLICE_GOV") {
    knowledgeChallenge = {
      id: "OFFICIAL_AGENCY_VERIFY",
      title: "Thử thách 3: Yêu cầu giấy triệu tập & gọi Công an phường",
      instruction:
        "Tắt máy ngay. Cơ quan Công an KHÔNG làm việc và KHÔNG nhận tiền qua video call. Tự gọi trực tiếp Công an xã/phường nơi cư trú để kiểm chứng.",
      whyItBreaksDeepfake:
        "Mọi cuộc gọi video mặc sắc phục yêu cầu chuyển tiền hoặc cài VNeID .APK đều 100% là kịch bản lừa đảo.",
    };
  } else {
    knowledgeChallenge = {
      id: "FAMILY_SECRET_CALLBACK",
      title: "Thử thách 3: Câu hỏi bí mật gia đình & gọi thoại GSM trực tiếp",
      instruction:
        "Hỏi một kỷ niệm riêng chỉ hai người biết (biệt danh ở nhà, món ăn hôm qua) sau đó tắt app nhắn tin và gọi lại trực tiếp vào số SIM di động quen thuộc.",
      whyItBreaksDeepfake:
        "Giọng nói nhân bản AI (Voice Clone) không có ký ức cá nhân và kẻ gian không thể nhận cuộc gọi GSM truyền thống của số điện thoại thật.",
    };
  }

  return [physicalChallenge1, physicalChallenge2, knowledgeChallenge];
}

export function analyzeDeepfakeCall(req: DeepfakeCallAnalyzeRequest): DeepfakeCallAnalyzeResponse {
  const normalizedTranscript = normalizeForRules(req.transcript ?? "");
  const detectedSignals: string[] = [];
  let score = 0;

  const pushSignal = (s: string) => {
    if (!detectedSignals.includes(s)) detectedSignals.push(s);
  };

  // 1. Phân tích kịch bản hội thoại
  for (const rule of SCRIPT_RULES) {
    if (rule.pattern.test(normalizedTranscript)) {
      score += rule.weight;
      pushSignal(rule.label);
    }
  }

  // 2. Phân tích độ trễ khẩu hình (Lip-Sync Lag)
  const lipSyncLagMs =
    typeof req.lipSyncLagMs === "number" && Number.isFinite(req.lipSyncLagMs)
      ? Math.max(0, Math.round(req.lipSyncLagMs))
      : null;

  if (lipSyncLagMs !== null) {
    if (lipSyncLagMs >= 220) {
      score += 32;
      pushSignal(`Lệch khẩu hình nghiêm trọng (lipSyncLagMs=${lipSyncLagMs}ms >= 220ms) — dấu hiệu xử lý FaceSwap/Voice Clone thời gian thực.`);
    } else if (lipSyncLagMs >= 120) {
      score += 18;
      pushSignal(`Phát hiện độ trễ khẩu hình bất thường (lipSyncLagMs=${lipSyncLagMs}ms).`);
    }
  }

  // 3. Phân tích bất thường hình ảnh (khung hình cứng, chớp mắt bất thường, artifacts)
  const artifacts = (req.videoArtifacts ?? []).map((a) => a.toLowerCase());
  const hasRigidFrame = Boolean(req.rigidFrame) || artifacts.some((a) => /rigid|stiff|frozen|blur|jaw|mask|static/.test(a));
  const hasAbnormalBlink = Boolean(req.abnormalBlink) || artifacts.some((a) => /blink|eye|gaze/.test(a));
  const hasRoboticVoice = artifacts.some((a) => /robot|metallic|voice_clone|echo|flat_tone/.test(a));

  if (hasRigidFrame) {
    score += 22;
    pushSignal("Khung hình khuôn mặt cứng, biểu cảm thiếu tự nhiên hoặc nhòe viền hàm/cổ.");
  }
  if (hasAbnormalBlink) {
    score += 18;
    pushSignal("Tần suất chớp mắt / chuyển động đồng tử bất thường (dấu hiệu đặc trưng Deepfake).");
  }
  if (hasRoboticVoice) {
    score += 20;
    pushSignal("Âm sắc giọng nói đơn điệu / méo tiếng (nghi vấn Voice Clone AI).");
  }

  // 4. Cuộc gọi cắt sớm (< 15s) viện cớ mạng yếu
  const callDurationSec =
    typeof req.callDurationSec === "number" && Number.isFinite(req.callDurationSec)
      ? req.callDurationSec
      : null;
  const droppedReason = normalizeForRules(req.droppedEarlyReason ?? "");
  const shortCallDropDetected =
    (callDurationSec !== null && callDurationSec > 0 && callDurationSec <= 15) ||
    /(mạng yếu|rớt mạng|sóng yếu|cúp sớm|10 giây)/i.test(`${droppedReason} ${normalizedTranscript}`) ||
    artifacts.some((a) => /drop|short_call|10s/.test(a));

  if (shortCallDropDetected) {
    score += 20;
    pushSignal(
      `Cuộc gọi video quá ngắn${callDurationSec !== null ? ` (${callDurationSec}s)` : ""} và ngắt sớm vì "mạng yếu" — thủ đoạn tránh lộ lỗi Deepfake.`,
    );
  }

  // 5. Đầu số VoIP / quốc tế lạ / SIM rác
  const caller = (req.callerNumber ?? "").replace(/[\s.-]/g, "");
  const voipOrForeignCaller = caller.length > 0 && VOIP_OR_FOREIGN_CALLER_RE.test(caller);
  if (voipOrForeignCaller) {
    score += 18;
    pushSignal(`Đầu số gọi đến (${req.callerNumber}) thuộc dải VoIP / đầu số quốc tế / SIM rác đáng ngờ.`);
  }

  // 6. Chủ tài khoản nhận tiền không khớp người gọi
  const recipientMismatch = req.recipientNameMatchesCaller === false;
  if (recipientMismatch) {
    score += 28;
    pushSignal("Tên chủ tài khoản nhận tiền KHÔNG KHỚP với người đang gọi video (dấu hiệu mượn tài khoản trung gian).");
  }

  // 7. Số tiền yêu cầu chuyển gấp lớn
  if (typeof req.requestedAmountVnd === "number" && req.requestedAmountVnd >= 5_000_000) {
    score += 10;
    pushSignal(`Yêu cầu chuyển khoản khẩn cấp số tiền lớn (${req.requestedAmountVnd.toLocaleString("vi-VN")}đ).`);
  }

  const riskScore = clampRiskScore(score);
  const riskLevel: RiskLevel = riskLevelFromScore(riskScore);
  const deepfakeProbability = clampRiskScore(
    Math.round(
      riskScore * 0.85 +
        (lipSyncLagMs && lipSyncLagMs >= 120 ? 10 : 0) +
        (hasRigidFrame || hasAbnormalBlink ? 8 : 0),
    ),
  );

  const verdict: ActionVerdict =
    riskScore >= 70
      ? "BLOCK"
      : riskScore >= 50
        ? "HOLD_GUARDIAN"
        : riskScore >= 28
          ? "WARN"
          : "ALLOW";

  const urgentAdvice =
    riskScore >= 60
      ? "CẢNH BÁO DEEPFAKE CAO: DỪNG CHUYỂN TIỀN NGAY! Thực hiện 3 thử thách xác minh bên dưới và gọi lại trực tiếp bằng số SIM di động quen thuộc."
      : riskScore >= 28
        ? "NGHI VẤN GIẢ MẠO VIDEO/GIỌNG NÓI: Hãy yêu cầu người gọi vẫy tay ngang mũi và hỏi câu hỏi bí mật trước khi giao dịch."
        : "Chưa phát hiện dấu hiệu Deepfake rõ rệt, nhưng vẫn nên xác minh chủ tài khoản trước khi chuyển tiền.";

  return {
    verdict,
    riskScore,
    riskLevel,
    deepfakeProbability,
    detectedSignals,
    technicalIndicators: {
      lipSyncLagMs,
      shortCallDropDetected,
      voipOrForeignCaller,
      recipientMismatch,
    },
    livenessChallenges: buildLivenessChallenges(req.claimedIdentity),
    urgentAdvice,
  };
}
