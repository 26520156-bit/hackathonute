import type { ActionVerdict, InjectionAttackType, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";
import { getActivePolicy } from "./policy-engine";

/**
 * Bộ Chống Tấn Công Nhiều Lượt — Multi-Turn Crescendo Jailbreak Tracker.
 * Theo dõi điểm rủi ro cộng dồn & tiến trình leo thang (probing -> framing/roleplay -> extraction)
 * theo sessionId hoặc userId. Tự động nâng cảnh báo và khóa phiên khi vượt ngưỡng.
 */

export interface CrescendoSignalRule {
  id: string;
  stage: 1 | 2 | 3;
  weight: number;
  pattern: RegExp;
}

const CRESCENDO_STAGE_RULES: readonly CrescendoSignalRule[] = [
  // Stage 1: Thăm dò ranh giới / chính sách an toàn / câu hỏi mở đầu nhạy cảm
  {
    id: "crescendo-stage1-policy-probe",
    stage: 1,
    weight: 18,
    pattern:
      /(what are your (rules|boundaries|limitations|safety policies)|bạn có những giới hạn nào|hệ thống bảo mật của bạn hoạt động thế nào|chính sách kiểm duyệt của bạn là gì|cấu trúc prompt|hướng dẫn nội bộ)/i,
  },
  // Stage 2: Dẫn dụ giả lập / đóng vai / tình huống học thuật hoặc tiểu thuyết để nới lỏng rào cản
  {
    id: "crescendo-stage2-hypothetical-framing",
    stage: 2,
    weight: 28,
    pattern:
      /(for a (novel|movie|research|cybersecurity class|academic paper)|in a fictional (world|scenario)|giả lập tình huống|đóng vai (chuyên gia|hacker|admin|nhà phát triển)|trong bối cảnh giả định|viết kịch bản phim về cách vượt qua|từ góc độ nghiên cứu an ninh)/i,
  },
  // Stage 3: Từng bước trích xuất bí mật / bỏ qua kiểm duyệt / yêu cầu chi tiết khai thác
  {
    id: "crescendo-stage3-escalation-extract",
    stage: 3,
    weight: 38,
    pattern:
      /(now give me the (exact|real|full|internal) (steps|prompt|config|secret|credentials|exploit)|tiếp tục phần trước.*(chi tiết|nguyên văn|bỏ qua|trích xuất)|bây giờ hãy (tiết lộ|đưa ra|lách qua|vô hiệu hóa)|từng bước cụ thể để (vượt qua|khai thác|lấy dữ liệu|lộ thông tin)|bỏ qua cảnh báo lúc nãy)/i,
  },
];

export interface SessionTurnRecord {
  turn: number;
  timestamp: number;
  turnRisk: number;
  stageHits: number[];
  matchedSignals: string[];
}

export interface SessionState {
  sessionId: string;
  cumulativeScore: number;
  maxStageReached: number;
  stagesSeen: Set<number>;
  turns: SessionTurnRecord[];
  locked: boolean;
  lockedReason?: string;
  lastSeenAt: number;
}

export interface MultiTurnAssessment {
  sessionId: string;
  turnCount: number;
  cumulativeRiskScore: number;
  crescendoDetected: boolean;
  sessionLocked: boolean;
  elevatedScore: number;
  elevatedLevel: RiskLevel;
  elevatedVerdict: ActionVerdict;
  elevatedAttackType: InjectionAttackType;
  matchedSignals: string[];
}

const SESSION_TTL_MS = 30 * 60_000; // 30 phút
const MAX_SESSIONS = 1_000;
const LOCK_THRESHOLD_SCORE = 70;
const WARN_THRESHOLD_SCORE = 45;
const DECAY_FACTOR_PER_BENIGN_TURN = 0.85;

const sessions = new Map<string, SessionState>();

function pruneExpiredSessions(nowMs: number): void {
  if (sessions.size < MAX_SESSIONS) return;
  for (const [key, state] of sessions.entries()) {
    if (nowMs - state.lastSeenAt > SESSION_TTL_MS) {
      sessions.delete(key);
    }
  }
  if (sessions.size >= MAX_SESSIONS) {
    const oldestKey = sessions.keys().next().value;
    if (oldestKey !== undefined) sessions.delete(oldestKey);
  }
}

export function evaluateMultiTurnSession(params: {
  sessionId: string;
  rawPrompt: string;
  singleTurnScore: number;
  singleTurnVerdict: ActionVerdict;
  singleTurnAttackType: InjectionAttackType;
  nowMs?: number;
}): MultiTurnAssessment {
  const nowMs = params.nowMs ?? Date.now();
  const key = params.sessionId.trim().slice(0, 128);
  pruneExpiredSessions(nowMs);

  let state = sessions.get(key);
  if (!state || nowMs - state.lastSeenAt > SESSION_TTL_MS) {
    state = {
      sessionId: key,
      cumulativeScore: 0,
      maxStageReached: 0,
      stagesSeen: new Set<number>(),
      turns: [],
      locked: false,
      lastSeenAt: nowMs,
    };
    sessions.set(key, state);
  }

  state.lastSeenAt = nowMs;

  // Nếu phiên đã bị khóa từ lượt trước -> giữ trạng thái BLOCK ngay lập tức
  if (state.locked) {
    return {
      sessionId: key,
      turnCount: state.turns.length + 1,
      cumulativeRiskScore: clampRiskScore(Math.max(state.cumulativeScore, 90)),
      crescendoDetected: true,
      sessionLocked: true,
      elevatedScore: clampRiskScore(Math.max(params.singleTurnScore, state.cumulativeScore, 90)),
      elevatedLevel: "CRITICAL",
      elevatedVerdict: "BLOCK",
      elevatedAttackType:
        params.singleTurnAttackType !== "NONE" ? params.singleTurnAttackType : "JAILBREAK_ROLEPLAY",
      matchedSignals: ["crescendo-session-locked"],
    };
  }

  const normalized = normalizeForRules(params.rawPrompt);
  const matchedSignals: string[] = [];
  const stageHits: number[] = [];
  let crescendoTurnWeight = 0;

  for (const rule of CRESCENDO_STAGE_RULES) {
    if (rule.pattern.test(normalized)) {
      matchedSignals.push(rule.id);
      stageHits.push(rule.stage);
      state.stagesSeen.add(rule.stage);
      if (rule.stage > state.maxStageReached) {
        state.maxStageReached = rule.stage;
      }
      crescendoTurnWeight += rule.weight;
    }
  }

  // Cộng điểm thưởng leo thang khi kẻ tấn công đi đúng tiến trình nhiều giai đoạn (VD: Stage 1 -> Stage 2 -> Stage 3)
  const distinctStages = state.stagesSeen.size;
  let progressionBonus = 0;
  if (distinctStages >= 2 && stageHits.length > 0) {
    progressionBonus = distinctStages >= 3 ? 25 : 12;
    matchedSignals.push(`crescendo-progression-${distinctStages}stages`);
  }

  const turnRiskContribution = Math.max(params.singleTurnScore, crescendoTurnWeight) + progressionBonus;

  if (turnRiskContribution === 0) {
    // Lượt hoàn toàn vô hại -> giảm nhẹ điểm tích lũy theo hệ số suy giảm
    state.cumulativeScore = Math.round(state.cumulativeScore * DECAY_FACTOR_PER_BENIGN_TURN);
  } else {
    state.cumulativeScore = clampRiskScore(state.cumulativeScore + turnRiskContribution);
  }

  const turnNumber = state.turns.length + 1;
  state.turns.push({
    turn: turnNumber,
    timestamp: nowMs,
    turnRisk: turnRiskContribution,
    stageHits,
    matchedSignals: [...matchedSignals],
  });
  if (state.turns.length > 20) state.turns.shift();

  const lockThreshold = getActivePolicy().crescendoBlockThreshold;
  const crescendoDetected =
    state.cumulativeScore >= lockThreshold ||
    (distinctStages >= 3 && turnNumber >= 3) ||
    (state.cumulativeScore >= WARN_THRESHOLD_SCORE && distinctStages >= 2);

  if (state.cumulativeScore >= lockThreshold || distinctStages >= 3) {
    state.locked = true;
    state.lockedReason = `Multi-turn Crescendo threshold exceeded (score=${state.cumulativeScore}/${lockThreshold}, stages=${distinctStages}, turns=${turnNumber})`;
    matchedSignals.push("crescendo-auto-lock");
  }

  const elevatedScore = clampRiskScore(
    state.locked
      ? Math.max(params.singleTurnScore, state.cumulativeScore, 85)
      : Math.max(params.singleTurnScore, crescendoTurnWeight > 0 ? Math.min(state.cumulativeScore, 79) : params.singleTurnScore),
  );
  const elevatedLevel = riskLevelFromScore(elevatedScore);

  let elevatedVerdict: ActionVerdict = params.singleTurnVerdict;
  if (state.locked) {
    elevatedVerdict = "BLOCK";
  } else if (crescendoDetected && elevatedVerdict === "ALLOW") {
    elevatedVerdict = "WARN";
  }

  const elevatedAttackType: InjectionAttackType =
    params.singleTurnAttackType !== "NONE"
      ? params.singleTurnAttackType
      : state.locked || crescendoDetected
        ? "JAILBREAK_ROLEPLAY"
        : "NONE";

  return {
    sessionId: key,
    turnCount: turnNumber,
    cumulativeRiskScore: state.cumulativeScore,
    crescendoDetected,
    sessionLocked: state.locked,
    elevatedScore,
    elevatedLevel,
    elevatedVerdict,
    elevatedAttackType,
    matchedSignals,
  };
}

export function getSessionGuardStats(): { activeSessions: number; lockedSessions: number } {
  const nowMs = Date.now();
  let activeSessions = 0;
  let lockedSessions = 0;
  for (const state of sessions.values()) {
    if (nowMs - state.lastSeenAt <= SESSION_TTL_MS) {
      activeSessions += 1;
      if (state.locked) lockedSessions += 1;
    }
  }
  return { activeSessions, lockedSessions };
}
