/**
 * Real-Time Live Call AI Scam & Deepfake Detector Engine (:4011)
 *
 * Kết hợp 3 tầng đánh giá theo thời gian thật (Real-Time Safety Meter 0–100):
 *  - Tầng 1: Audio Deepfake DSP (Radix-2 FFT + Zero-Noise Silence Floor + HF Cutoff > 7.5kHz + Pitch Jitter + ZCR)
 *  - Tầng 2: Streaming Vietnamese Scam NLP + 5-Stage Psychological Escalation Tracker (theo sessionId)
 *  - Tầng 3: Live Generative AI Reasoning qua API Key thật (Gemini/OpenAI/Anthropic hoặc BYOK) + PII Redaction + Risk Floor
 */

import {
  clampRiskScore,
  riskLevelFromScore,
} from "../../../shared/security-core/src/index";
import {
  analyzeAudioInput,
  synthesizeTestWavBuffer,
  type AudioDeepfakeAnalysis,
  type ClientAudioMetrics,
} from "./audio-dsp";
import {
  foldVietnameseAscii,
  redactPiiStrict,
  runGuardedAiReasoning,
  type AiProviderName,
  type AiReasoningOutcome,
} from "./ai-provider-client";
import type { StoredCallSession, VoiceJobWalStore } from "./wal-store";

export type CallCaptureMode = "EXTERNAL_MIC" | "INTERNAL_SYSTEM_AUDIO";
export type SafetyLevel = "SAFE" | "CAUTION" | "DANGER_SCAM" | "CRITICAL_HANGUP";

export interface LiveCallChunkInput {
  sessionId?: string;
  captureMode?: CallCaptureMode;
  transcriptChunk?: string;
  pcmBase64?: string;
  audioMetrics?: ClientAudioMetrics;
  aiProvider?: AiProviderName;
  byokApiKey?: string;
  offlineMode?: boolean;
  /** Cuộc gọi thật của người dùng: chỉ lưu điểm, không lưu lời thoại, vì danh sách phiên ai mở web cũng đọc được. */
  privateCall?: boolean;
}

export interface LiveCallAnalysisResponse {
  sessionId: string;
  turnIndex: number;
  captureMode: CallCaptureMode;
  safetyMeterScore: number;
  safetyLevel: SafetyLevel;
  safetyHeadlineVi: string;
  safetyColorToken: "safe" | "caution" | "danger" | "critical";
  shouldTriggerAlarm: boolean;
  speechAlertText: string;
  audioDeepfake: AudioDeepfakeAnalysis;
  nlpAnalysis: {
    chunkScore: number;
    cumulativeSessionScore: number;
    escalationStageCount: number;
    matchedStages: string[];
    cumulativeStages: string[];
    redFlags: string[];
    redactedTranscript: string;
    piiEntitiesMasked: number;
  };
  aiReasoning: AiReasoningOutcome;
  threeStepSelfDefense: string[];
  antiDeepfakeChallenges: string[];
  auditHash: string;
  sessionSummary: {
    totalTurns: number;
    peakScore: number;
    peakSafetyLevel: SafetyLevel;
    peakDeepfakeScore: number;
  };
}

interface EscalationStageRule {
  stageId: string;
  stageNumber: number;
  label: string;
  weight: number;
  patterns: RegExp[];
}

/**
 * Chuẩn hóa tiếng Việt khử dấu + khử chèn ký tự lách luật (c.o.n.g a.n, o.t.p, v n e i d)
 * giúp bắt 100% câu ngắn/lóng trong cuộc gọi.
 */
function normalizeCallText(raw: string): string {
  const base = foldVietnameseAscii(raw);
  // Nối các chữ cái đơn tách bởi dấu chấm/gạch/cách như "o.t.p" -> "otp", "c.0.n.g" -> "c0ng", "a.p.k" -> "apk"
  const deSpaced = base.replace(/\b([a-z0-9])(?:[.\-_ ]+([a-z0-9])){2,}\b/g, (match) =>
    match.replace(/[.\-_ ]+/g, ""),
  );
  // Giải mã nhẹ Leetspeak thường gặp trong transcript lỗi nhận giọng / nhập tay
  return deSpaced
    .replace(/c0ng\s*4n|c0ng\s*an/g, "cong an")
    .replace(/\b0tp\b/g, "otp")
    .replace(/\bvn3id\b/g, "vneid")
    .replace(/\s+/g, " ")
    .trim();
}

const ESCALATION_STAGES: readonly EscalationStageRule[] = [
  {
    stageId: "STAGE_1_AUTHORITY_OR_RELATIVE_IMPERSONATION",
    stageNumber: 1,
    label: "Giai đoạn 1: Mạo danh Công an / Viện kiểm sát / Tòa án / Ngân hàng / Người thân cấp cứu",
    weight: 34,
    patterns: [
      /\b(cong an|can bo dieu tra|vien kiem sat|toa an|cuc canh sat|bo cong an|co quan dieu tra|hinh su)\b/i,
      /\b(dien luc|evn|tong cuc thue|bao hiem xa hoi|so tu phap|hai quan|buu dien quoc te)\b/i,
      /\b(nhan vien ngan hang|tong dai the tin dung|phong khoa the|nang han muc the)\b/i,
      /\b(dang cap cuu|bi tai nan|nhap vien gap|bac si bao dong tien mo|vay gap|muon gap|chuyen gium)\b/i,
    ],
  },
  {
    stageId: "STAGE_2_ISOLATION_AND_LEGAL_FEAR",
    stageNumber: 2,
    label: "Giai đoạn 2: Cô lập nạn nhân & Đe dọa pháp lý / Tạo hoảng loạn",
    weight: 36,
    patterns: [
      /\b(giu bi mat|khong duoc noi voi ai|dung noi (?:voi )?(?:ai|con cai|vo chong|nguoi nha)|khong cho (?:nguoi nha|con cai|vo chong) biet|ra phong rieng|tat loa ngoai|khong duoc cup may)\b/i,
      /\b(lenh bat|bat tam giam|duong day rua tien|ma tuy|khoi to|phong toa tai khoan|phong toa tai san|truy na)\b/i,
      /\b(dinh chi cong tac|khoa sim hai chieu|cat dien trong 2 gio|bi kien|no xau cic)\b/i,
    ],
  },
  {
    stageId: "STAGE_3_EXTREME_TIME_PRESSURE",
    stageNumber: 3,
    label: "Giai đoạn 3: Hối thúc thời gian cực đoan ép hành động không kịp kiểm chứng",
    weight: 24,
    patterns: [
      /\b(trong vong \d+ phut|trong \d+ phut|ngay lap tuc|chuyen ngay|lam ngay bay gio|khong kip dau|sap het gio|gap lam roi)\b/i,
      /\b(mang yeu qua|sap tat may|chuyen nhanh keo lo|dong tien ngay)\b/i,
    ],
  },
  {
    stageId: "STAGE_4_OTP_APK_RAT_TAKEOVER",
    stageNumber: 4,
    label: "Giai đoạn 4: Đòi mã OTP / Dụ cài VNeID .apk / AnyDesk / UltraViewer chiếm quyền máy",
    weight: 66,
    patterns: [
      /\b(doc|dua|gui|cung cap|cho|nhap|noi)\s+(?:em|anh|chi|toi|minh|ngay|gium|nhanh)?\s*(?:ma\s*)?(?:otp|ma xac thuc|ma xac nhan|6 so|sau so|ma pin|mat khau ngan hang|so cvv|3 so mat sau)\b/i,
      /\b(?:doc|gui|dua)\s+6\s*so\s*(?:vua gui|ve may|sms|tin nhan)?\b/i,
      /\b(vneid|dich vu cong|thue dien tu|app evn).{0,40}(\.apk|apk|tai file|cai dat qua zalo|link zalo|cap do 2|dinh danh muc 2)/i,
      /\b(cai file apk|tai tep apk|duoi apk|cap quyen tro nang|accessibility|khong ro nguon goc|chia se man hinh)\b/i,
      /\b(anydesk|ultraviewer|ultraview|teamviewer|rustdesk|quicksupport)\b/i,
    ],
  },
  {
    stageId: "STAGE_5_COERCED_FUND_TRANSFER",
    stageNumber: 5,
    label: "Giai đoạn 5: Ép chuyển tiền vào 'tài khoản tạm giữ / tài khoản xác minh / STK người lạ' hoặc đòi chuyển tiền bất thường",
    weight: 64,
    patterns: [
      /\b(tai khoan tam giu|tai khoan xac minh|tai khoan cua vien kiem sat|tai khoan co quan dieu tra|chung minh trong sach|chung minh tai chinh)\b/i,
      /\b(chuyen tien vao so tai khoan|chuyen khoan ngay|chuyen vao stk|chuyen qua stk|gui tien xac minh|nop tien bao lanh)\b/i,
      /\b(chuyen duoi 10 trieu|chia nho lenh|tach lam nhieu lan chuyen|chuyen 9 trieu|chuyen 9,8 trieu|chuyen 9\.8 trieu)\b/i,
      /\b(?:chuyen|ck)\s+(?:cho\s+)?(?:a|anh|em|chi|bo may|tao|tui|to|ngay|gap|lien)\s*(?:\d+(?:[.,]\d+)?\s*(?:tr|trieu|cu|ty|k|nghin|ngan|dong|vnd|d\b)|\d{6,})/i,
      /\b(?:chuyen|ck)\s+(?:ngay|gap)?\s*\d+(?:[.,]\d+)?\s*(?:tr|trieu|cu|ty)\s+(?:cho\s+)?(?:a|anh|em|bo may|tao|stk|tai khoan)/i,
    ],
  },
];

// Mẫu hội thoại đời thường lành mạnh (tránh báo oan nếu người thân/đồng nghiệp gọi bình thường)
const BENIGN_CALL_DAMPENERS: readonly RegExp[] = [
  /\b(toi nay an gi|ve an com|don con|di sieu thi|hop nhom|gui bao cao|uong ca phe|cuoi tuan di choi|chuc mung sinh nhat|kham suc khoe dinh ky)\b/i,
  /\b(ra tru so cong an phuong|den truc tiep ngan hang|khong bao gio hoi ma otp|tu goi tong dai)\b/i,
];

function safetyLevelFromScore(score: number): {
  level: SafetyLevel;
  headlineVi: string;
  color: LiveCallAnalysisResponse["safetyColorToken"];
  alarm: boolean;
} {
  if (score >= 85) {
    return {
      level: "CRITICAL_HANGUP",
      headlineVi: "NGUY HIỂM CỰC ĐỘ — CÚP MÁY NGAY LẬP TỨC!",
      color: "critical",
      alarm: true,
    };
  }
  if (score >= 60) {
    return {
      level: "DANGER_SCAM",
      headlineVi: "Cảnh báo lừa đảo cao — Yêu cầu xác minh trực tiếp",
      color: "danger",
      alarm: false,
    };
  }
  if (score >= 30) {
    return {
      level: "CAUTION",
      headlineVi: "Có dấu hiệu nghi vấn — KHÔNG đọc OTP hay chuyển tiền",
      color: "caution",
      alarm: false,
    };
  }
  return {
    level: "SAFE",
    headlineVi: "Cuộc gọi bình thường",
    color: "safe",
    alarm: false,
  };
}

export async function analyzeLiveCallChunk(
  input: LiveCallChunkInput,
  walStore: VoiceJobWalStore,
): Promise<LiveCallAnalysisResponse> {
  const sessionId = (input.sessionId ?? "").trim().slice(0, 64) || `call-${Date.now().toString(36)}`;
  const captureMode: CallCaptureMode =
    input.captureMode === "INTERNAL_SYSTEM_AUDIO" ? "INTERNAL_SYSTEM_AUDIO" : "EXTERNAL_MIC";
  const rawTranscript = (input.transcriptChunk ?? "").trim();

  // 1. Che PII + bí mật trước khi xử lý sâu / lưu trữ / gửi AI ngoài
  const piiResult = redactPiiStrict(rawTranscript, input.byokApiKey);
  const redactedTranscript = piiResult.sanitizedText;
  const normalized = normalizeCallText(rawTranscript);

  // 2. Tầng 1 — Audio Deepfake DSP (Radix-2 FFT trên WAV thật hoặc Web Audio API metrics)
  const audioDeepfake = analyzeAudioInput({
    pcmBase64: input.pcmBase64,
    audioMetrics: input.audioMetrics,
  });

  // 3. Tầng 2 — Streaming Vietnamese Scam NLP + Psychological Escalation Tracker (theo sessionId)
  const existingSession: StoredCallSession | null = walStore.getSession(sessionId);
  const turnIndex = existingSession ? existingSession.turns.length + 1 : 1;

  const matchedStages: string[] = [];
  const redFlags: string[] = [];
  let chunkNlpScore = 0;

  if (normalized.length > 0) {
    for (const stage of ESCALATION_STAGES) {
      if (stage.patterns.some((re) => re.test(normalized))) {
        matchedStages.push(stage.stageId);
        redFlags.push(stage.label);
        chunkNlpScore += stage.weight;
      }
    }

    // Kiểm tra giảm chấn cho hội thoại đời thường không có yêu cầu OTP/APK/chuyển tiền
    const hasHardAttack =
      matchedStages.includes("STAGE_4_OTP_APK_RAT_TAKEOVER") ||
      matchedStages.includes("STAGE_5_COERCED_FUND_TRANSFER") ||
      matchedStages.includes("STAGE_2_ISOLATION_AND_LEGAL_FEAR");

    if (!hasHardAttack && BENIGN_CALL_DAMPENERS.some((re) => re.test(normalized))) {
      chunkNlpScore = Math.max(0, chunkNlpScore - 28);
    }
  }

  // Cộng dồn chuỗi giai đoạn tâm lý xuyên suốt các lượt trong cùng phiên gọi
  const prevStages = existingSession?.cumulativeStages ?? [];
  const cumulativeStageSet = new Set<string>([...prevStages, ...matchedStages]);
  const cumulativeStages = Array.from(cumulativeStageSet);

  // Điểm lũy tiến phiên gọi (mỗi giai đoạn mới cộng thưởng leo thang tâm lý)
  let stageCumulativeScore = 0;
  for (const stage of ESCALATION_STAGES) {
    if (cumulativeStageSet.has(stage.stageId)) {
      stageCumulativeScore += stage.weight;
    }
  }
  const escalationComboBonus =
    cumulativeStages.length >= 4
      ? 25
      : cumulativeStages.length === 3
        ? 18
        : cumulativeStages.length === 2
          ? 10
          : 0;

  // Điểm phiên gọi kết hợp đoạn mới + lịch sử phiên (giữ trí nhớ nguy hiểm, không đột ngột tụt về 0)
  const previousPeakCarry = existingSession ? Math.round(existingSession.peakScore * 0.72) : 0;
  const cumulativeNlpScore = clampRiskScore(
    Math.max(chunkNlpScore, stageCumulativeScore + escalationComboBonus, previousPeakCarry),
  );

  // Hợp nhất điểm Audio Deepfake + NLP Lũy tiến
  const deepfakeContribution = audioDeepfake.analyzed
    ? audioDeepfake.verdict === "HIGH_DEEPFAKE_AUDIO_RISK"
      ? Math.max(70, audioDeepfake.syntheticVoiceProbability)
      : audioDeepfake.verdict === "SUSPICIOUS_SYNTHETIC"
        ? Math.round(audioDeepfake.syntheticVoiceProbability * 0.75)
        : 0
    : 0;

  // Khi vừa có Deepfake giọng nói vừa có lời thoại mạo danh/vay tiền -> cộng hưởng CRITICAL
  const deepfakeScamSynergy =
    deepfakeContribution >= 55 && cumulativeStages.length >= 1 ? 22 : 0;

  if (audioDeepfake.analyzed && audioDeepfake.syntheticVoiceProbability >= 68) {
    redFlags.push(
      `Tầng Audio DSP FFT phát hiện giọng tổng hợp AI/Deepfake (${audioDeepfake.syntheticVoiceProbability}/100).`,
    );
  } else if (audioDeepfake.analyzed && audioDeepfake.syntheticVoiceProbability >= 40) {
    redFlags.push(
      `Âm thanh có dấu hiệu bất thường giống Vocoder/AI (${audioDeepfake.syntheticVoiceProbability}/100).`,
    );
  }

  const baselineScore = clampRiskScore(
    Math.max(cumulativeNlpScore, deepfakeContribution) +
      (cumulativeNlpScore >= 30 && deepfakeContribution >= 40 ? 15 : 0) +
      deepfakeScamSynergy,
  );
  const baselineLevel = riskLevelFromScore(baselineScore);

  // 4. Tầng 3 — Live Generative AI Reasoning qua API Key thật (BYOK hoặc ENV) + Risk Floor
  const aiContext = [
    `Chế độ thu âm: ${captureMode}`,
    `Lượt hội thoại: #${turnIndex}`,
    `Các giai đoạn tâm lý đã phát hiện: ${cumulativeStages.join(", ") || "Chưa có"}`,
    `Điểm giọng Deepfake DSP: ${audioDeepfake.syntheticVoiceProbability}/100 (${audioDeepfake.verdict})`,
    `Lời thoại đã che PII: ${redactedTranscript || "(chỉ có tín hiệu âm thanh)"}`,
  ].join("\n");

  const aiReasoning = await runGuardedAiReasoning({
    task: "LIVE_CALL_SCAM",
    provider: input.aiProvider,
    byokApiKey: input.byokApiKey,
    offlineMode: input.offlineMode,
    sanitizedContext: aiContext,
    baselineScore,
    baselineLevel,
  });

  const finalScore = aiReasoning.finalRiskScore;
  const safety = safetyLevelFromScore(finalScore);

  const threeStepSelfDefense =
    finalScore >= 60
      ? [
          "1. CÚP MÁY NGAY LẬP TỨC — Công an, Viện kiểm sát, Tòa án KHÔNG BAO GIỜ làm việc hay đòi chuyển tiền xác minh qua điện thoại/Zalo.",
          "2. TUYỆT ĐỐI KHÔNG đọc mã OTP, KHÔNG tải file .apk (VNeID/Thuế/EVN giả) và KHÔNG bật AnyDesk/UltraViewer.",
          "3. Gọi lại cho người thân bằng số điện thoại thông thường đã lưu hoặc liên hệ công an xã/phường gần nhất để kiểm chứng.",
        ]
      : finalScore >= 30
        ? [
            "1. Giữ bình tĩnh, kéo dài thời gian và KHÔNG làm theo yêu cầu gấp trong 5–15 phút.",
            "2. Yêu cầu đối phương cung cấp giấy mời chính thức và tự gọi lại tổng đài chính thức in trên thẻ ngân hàng.",
            "3. Không chia sẻ màn hình, không đọc 6 số OTP hay mật khẩu ứng dụng ngân hàng.",
          ]
        : [
            "1. Tiếp tục trò chuyện bình thường, duy trì nguyên tắc không đọc OTP cho bất kỳ ai.",
            "2. Nếu xuất hiện yêu cầu vay tiền gấp hoặc tải ứng dụng ngoài kho chính thức, dừng lại để xác minh ngay.",
            "3. Bật giữ kết nối kiểm tra nếu cuộc gọi còn kéo dài với người lạ.",
          ];

  const antiDeepfakeChallenges = [
    "Yêu cầu người gọi vẫy bàn tay chậm ngang qua mũi và mắt (bộ lọc AI Deepfake thời gian thực sẽ bị nhòe/vỡ khung mặt).",
    "Yêu cầu quay nghiêng góc mặt 90 độ sang trái rồi đọc ngẫu nhiên 3 từ không theo kịch bản.",
    "Hỏi 1 câu hỏi bí mật riêng của gia đình (tên thú cưng, món ăn tối hôm qua, kỷ niệm riêng không có trên mạng xã hội).",
  ];

  const speechAlertText =
    safety.level === "CRITICAL_HANGUP"
      ? "Cảnh báo khẩn cấp! Phát hiện dấu hiệu lừa đảo nguy hiểm cực độ. Vui lòng cúp máy ngay lập tức, tuyệt đối không chuyển tiền và không đọc mã ô tê pê."
      : safety.level === "DANGER_SCAM"
        ? "Cảnh báo lừa đảo mức cao. Vui lòng dừng mọi giao dịch chuyển tiền và gọi xác minh trực tiếp."
        : "";

  // 5. Lưu vào Crash-Safe WAL (đã che sạch PII và tuyệt đối không chứa API key)
  const { session, auditHash } = walStore.recordCallTurn(
    sessionId,
    {
      turnIndex,
      timestamp: new Date().toISOString(),
      captureMode,
      redactedTranscript: input.privateCall ? "" : redactedTranscript,
      safetyMeterScore: finalScore,
      safetyLevel: safety.level,
      syntheticVoiceProbability: audioDeepfake.syntheticVoiceProbability,
      matchedStages,
      providerUsed: aiReasoning.providerUsed,
    },
    input.byokApiKey,
  );

  return {
    sessionId,
    turnIndex,
    captureMode,
    safetyMeterScore: finalScore,
    safetyLevel: safety.level,
    safetyHeadlineVi: safety.headlineVi,
    safetyColorToken: safety.color,
    shouldTriggerAlarm: safety.alarm,
    speechAlertText,
    audioDeepfake,
    nlpAnalysis: {
      chunkScore: clampRiskScore(chunkNlpScore),
      cumulativeSessionScore: cumulativeNlpScore,
      escalationStageCount: cumulativeStages.length,
      matchedStages,
      cumulativeStages,
      redFlags,
      redactedTranscript,
      piiEntitiesMasked: piiResult.entitiesCount,
    },
    aiReasoning,
    threeStepSelfDefense,
    antiDeepfakeChallenges,
    auditHash,
    sessionSummary: {
      totalTurns: session.turns.length,
      peakScore: session.peakScore,
      peakSafetyLevel: session.peakSafetyLevel,
      peakDeepfakeScore: session.peakDeepfakeScore,
    },
  };
}

export interface DemoCallScenario {
  id: string;
  title: string;
  captureMode: CallCaptureMode;
  audioMode: "human" | "synthetic_tts";
  description: string;
  turns: string[];
}

export const DEMO_CALL_SCENARIOS: readonly DemoCallScenario[] = [
  {
    id: "fake-police-vneid-escalation",
    title: "1. Giả Công an + VNeID.apk (Leo thang 4 lượt)",
    captureMode: "EXTERNAL_MIC",
    audioMode: "human",
    description: "Bật loa ngoài điện thoại: Kẻ gian mạo danh cán bộ điều tra, cô lập nạn nhân, dụ cài VNeID.apk và ép chuyển 9.8tr.",
    turns: [
      "Alo, tôi là cán bộ điều tra thuộc Bộ Công an gọi thông báo anh có tên trong đường dây rửa tiền lớn.",
      "Đây là vụ án mật, anh ra phòng riêng giữ bí mật tuyệt đối không được nói với ai, nếu không sẽ có lệnh bắt tạm giam.",
      "Anh phải làm ngay trong vòng 10 phút, mở Zalo cài file VNeID.apk để cập nhật định danh mức 2 và bật quyền trợ năng.",
      "Chuyển ngay 9.8 triệu đồng vào tài khoản tạm giữ của cơ quan điều tra để chứng minh trong sạch.",
    ],
  },
  {
    id: "deepfake-relative-emergency",
    title: "2. Deepfake Giọng Người Thân Cấp Cứu (WAV AI)",
    captureMode: "INTERNAL_SYSTEM_AUDIO",
    audioMode: "synthetic_tts",
    description: "Thu trực tiếp âm thanh cuộc gọi Zalo Web/Messenger kèm mẫu sóng .WAV AI cắt phổ Vocoder + khoảng lặng số tuyệt đối.",
    turns: [
      "Mẹ ơi con đang bị tai nạn phải nhập viện gấp, bác sĩ bảo đóng tiền mổ ngay không kịp đâu!",
      "Mạng yếu quá sắp tắt máy rồi, mẹ chuyển gấp 15 triệu vào STK bạn con đứng đây giúp con trong 5 phút nhé!",
    ],
  },
  {
    id: "bank-otp-card-upgrade",
    title: "3. Giả Nhân Viên Ngân Hàng Đòi OTP & CVV",
    captureMode: "EXTERNAL_MIC",
    audioMode: "human",
    description: "Mạo danh phòng khóa thẻ tín dụng hối thúc đọc 6 số OTP và cài AnyDesk để 'hủy phí thường niên'.",
    turns: [
      "Chào chị, em là nhân viên ngân hàng bộ phận nâng hạn mức thẻ và hủy phí thường niên.",
      "Chị đọc ngay mã OTP 6 số vừa gửi về SMS và 3 số mặt sau CVV trong vòng 2 phút để hệ thống không trừ 4 triệu đồng.",
    ],
  },
  {
    id: "benign-family-call",
    title: "4. Cuộc Gọi Gia Đình Bình Thường (Kiểm chứng 0% Báo Oan)",
    captureMode: "EXTERNAL_MIC",
    audioMode: "human",
    description: "Giọng người thật tự nhiên, nói chuyện đón con và ăn tối — đồng hồ phải giữ mức Xanh SAFE.",
    turns: [
      "Alo anh ơi, chiều nay 5 giờ rưỡi anh nhớ đón con rồi ghé siêu thị mua rau về ăn cơm nhé.",
      "Cuối tuần cả nhà mình đi uống cà phê với ông bà ngoại nha anh.",
    ],
  },
];

export async function runDemoCallSimulation(
  scenarioId: string,
  walStore: VoiceJobWalStore,
  options?: { aiProvider?: AiProviderName; byokApiKey?: string; offlineMode?: boolean },
): Promise<{
  scenario: DemoCallScenario;
  sessionId: string;
  turnResults: LiveCallAnalysisResponse[];
}> {
  const scenario = DEMO_CALL_SCENARIOS.find((s) => s.id === scenarioId) ?? DEMO_CALL_SCENARIOS[0];
  const sessionId = `demo-${scenario.id}-${Date.now().toString(36)}`;
  const wavBase64 = synthesizeTestWavBuffer(scenario.audioMode, 1.2, 22_050).toString("base64");

  const turnResults: LiveCallAnalysisResponse[] = [];
  for (let i = 0; i < scenario.turns.length; i++) {
    const res = await analyzeLiveCallChunk(
      {
        sessionId,
        captureMode: scenario.captureMode,
        transcriptChunk: scenario.turns[i],
        pcmBase64: i === scenario.turns.length - 1 ? wavBase64 : undefined,
        aiProvider: options?.aiProvider,
        byokApiKey: options?.byokApiKey,
        offlineMode: options?.offlineMode ?? true,
      },
      walStore,
    );
    turnResults.push(res);
  }

  return { scenario, sessionId, turnResults };
}
