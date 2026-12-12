import { createHmac, randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { type AuditChainEntry, appendAuditEntry, canonicalJson, sha256HexSync } from "@hackathon/security-core";
import { writeFileAtomic } from "./atomic-file";
import { IntelInputError, lookupIndicator } from "./community-threat-registry";
import { type RiskFusionRequest, type RiskFusionResponse, assessRiskFusion } from "./risk-fusion-engine";

/**
 * Người giám hộ đồng thuận cho lệnh chuyển tiền rủi ro cao và khóa khẩn cấp 24 giờ.
 * Challenge là token tự chứa, ký HMAC-SHA256: thời điểm mở khóa nằm trong phần đã ký và được so với
 * đồng hồ server, nên client không rút ngắn được 30 giây chờ.
 */

export type GuardianDecision = "APPROVE" | "REJECT" | "PANIC_LOCK";

export interface GuardianChallenge {
  challengeId: string;
  nonce: string;
  accountHash: string;
  accountMasked: string;
  recipientMasked: string | null;
  amountVnd: number;
  /** Ràng buộc quyết định với đúng lệnh này; đổi số tiền hoặc người nhận sẽ ra mã khác. */
  transferHash: string;
  riskScore: number;
  issuedAt: string;
  approvableAt: string;
  expiresAt: string;
}

export interface GuardianChallengeRequest extends RiskFusionRequest {
  protectedAccount: string;
}

export interface GuardianChallengeResponse {
  required: boolean;
  challengeToken: string | null;
  challenge: GuardianChallenge | null;
  coolingOffSeconds: number;
  assessment: RiskFusionResponse;
}

export interface GuardianDecideRequest {
  challengeToken: string;
  decision: GuardianDecision;
  pin: string;
}

export interface GuardianDecideResponse {
  decision: GuardianDecision;
  challengeId: string;
  transferHash: string;
  transferReleased: boolean;
  decidedAt: string;
  panicLockedUntil: string | null;
  auditHash: string;
}

export interface PanicLockRequest {
  protectedAccount: string;
  pin: string;
}

export interface PanicLockResponse {
  accountMasked: string;
  panicLockedUntil: string;
  auditHash: string;
}

export interface GuardedRiskFusionResponse extends RiskFusionResponse {
  panicLockedUntil: string | null;
}

const COOLING_OFF_MS = 30_000;
const CHALLENGE_TTL_MS = 10 * 60_000;
const MAX_PIN_FAILURES = 3;
const PIN_LOCKOUT_MS = 5 * 60_000;
const PANIC_LOCK_MS = 24 * 3_600_000;
const PIN_RE = /^\d{6}$/;

// Khóa mới mỗi lần chạy: sau restart mọi token cũ vô hiệu, nên mất tập nonce trong RAM không mở đường cho replay.
const SIGNING_KEY = randomBytes(32);
const hmac = (text: string) => createHmac("sha256", SIGNING_KEY).update(text).digest();

// shortcut: trạng thái nằm trong RAM của một tiến trình (riêng khóa khẩn cấp có lưu file), chuyển sang DB khi chạy nhiều instance.
const pinDigests = new Map<string, Buffer>();
const pinFailures = new Map<string, { count: number; lockedUntil: number }>();
const consumedNonces = new Map<string, number>();
const panicLocks = new Map<string, number>();
const auditChain: AuditChainEntry[] = [];

function audit(eventKind: string, accountHash: string, now: Date, extra: AuditChainEntry["summary"] = {}): string {
  const entry = appendAuditEntry(auditChain.at(-1) ?? null, eventKind, { accountHash, ...extra }, now.toISOString());
  auditChain.push(entry);
  return entry.hash;
}

export const getGuardianAuditChain = (): readonly AuditChainEntry[] => auditChain;

function resolveAccount(value: string): { hash: string; masked: string } {
  const { indicatorHash, maskedValue } = lookupIndicator({ value, kind: "BANK_ACCOUNT" });
  return { hash: indicatorHash, masked: maskedValue };
}

const pinDigest = (accountHash: string, pin: string) => hmac(`PIN|${accountHash}|${pin}`);

let sharedPin: string | null = null;

// shortcut: chưa có đăng ký PIN qua HTTP vì service chưa xác thực người gọi; mọi tài khoản chưa đăng ký dùng chung GUARDIAN_PIN.
function getSharedPin(): string {
  if (sharedPin === null) {
    const configured = process.env.GUARDIAN_PIN;
    if (configured && PIN_RE.test(configured)) {
      sharedPin = configured;
    } else {
      sharedPin = String(randomInt(1_000_000)).padStart(6, "0");
      console.warn(`[guardian] GUARDIAN_PIN chưa đặt hoặc không phải 6 chữ số. PIN tạm của lần chạy này: ${sharedPin}`);
    }
  }
  return sharedPin;
}

/** Đăng ký PIN riêng cho một tài khoản. Chỉ gọi từ backend đã xác thực người giám hộ. */
export function registerGuardianPin(protectedAccount: string, pin: string): void {
  if (!PIN_RE.test(pin)) throw new IntelInputError("INVALID_PIN_FORMAT", "PIN phải gồm đúng 6 chữ số.");
  const { hash } = resolveAccount(protectedAccount);
  pinDigests.set(hash, pinDigest(hash, pin));
}

/** Đếm lỗi theo tài khoản, không theo challenge, để tạo challenge mới không được thêm lượt thử. */
function verifyPin(accountHash: string, pin: unknown, now: Date): void {
  if (typeof pin !== "string" || !PIN_RE.test(pin)) {
    throw new IntelInputError("INVALID_PIN_FORMAT", "PIN phải gồm đúng 6 chữ số.");
  }
  const at = now.getTime();
  let state = pinFailures.get(accountHash);
  if (state && state.lockedUntil > at) {
    const seconds = Math.ceil((state.lockedUntil - at) / 1000);
    throw new IntelInputError("PIN_LOCKED", `Nhập sai PIN quá ${MAX_PIN_FAILURES} lần. Thử lại sau ${seconds} giây.`);
  }
  if (state && state.lockedUntil > 0) state = undefined;

  const expected = pinDigests.get(accountHash) ?? pinDigest(accountHash, getSharedPin());
  if (timingSafeEqual(pinDigest(accountHash, pin), expected)) {
    pinFailures.delete(accountHash);
    return;
  }

  const count = (state?.count ?? 0) + 1;
  const lockedOut = count >= MAX_PIN_FAILURES;
  pinFailures.set(accountHash, { count, lockedUntil: lockedOut ? at + PIN_LOCKOUT_MS : 0 });
  audit(lockedOut ? "GUARDIAN_PIN_LOCKED" : "GUARDIAN_PIN_FAILED", accountHash, now, { attempt: count });
  if (lockedOut) {
    throw new IntelInputError("PIN_LOCKED", `Nhập sai PIN ${MAX_PIN_FAILURES} lần. Đã khóa ${PIN_LOCKOUT_MS / 60_000} phút.`);
  }
  throw new IntelInputError("INVALID_PIN", `PIN không đúng. Còn ${MAX_PIN_FAILURES - count} lần thử.`);
}

function panicLockedUntil(accountHash: string, now: Date): string | null {
  const until = panicLocks.get(accountHash);
  if (until === undefined) return null;
  if (until > now.getTime()) return new Date(until).toISOString();
  panicLocks.delete(accountHash);
  return null;
}

function assertNotPanicLocked(accountHash: string, now: Date): void {
  const until = panicLockedUntil(accountHash, now);
  if (until) throw new IntelInputError("PANIC_LOCKED", `Tài khoản đang bị khóa khẩn cấp đến ${until}. Không nhận lệnh mới.`);
}

function activatePanicLock(accountHash: string, now: Date): string {
  const until = now.getTime() + PANIC_LOCK_MS;
  panicLocks.set(accountHash, until);
  savePanicLocks();
  return new Date(until).toISOString();
}

const sign = (payload: string) => hmac(`CHALLENGE|${payload}`);

function openToken(token: unknown): GuardianChallenge {
  const [payload, signature, ...rest] = typeof token === "string" && token.length <= 4096 ? token.split(".") : [];
  const provided = Buffer.from(signature ?? "", "base64url");
  const expected = sign(payload ?? "");
  if (!payload || rest.length > 0 || provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
    throw new IntelInputError("INVALID_CHALLENGE", "Challenge không hợp lệ hoặc đã bị sửa.");
  }
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as GuardianChallenge;
}

export function createGuardianChallenge(req: GuardianChallengeRequest, now: Date = new Date()): GuardianChallengeResponse {
  const account = resolveAccount(req.protectedAccount);
  assertNotPanicLocked(account.hash, now);
  const assessment = assessRiskFusion(req, now);
  if (assessment.verdict !== "HOLD_GUARDIAN" && assessment.verdict !== "BLOCK") {
    return { required: false, challengeToken: null, challenge: null, coolingOffSeconds: 0, assessment };
  }

  const recipient = req.recipientAccount === undefined ? null : resolveAccount(req.recipientAccount);
  const challenge: GuardianChallenge = {
    challengeId: crypto.randomUUID(),
    nonce: randomBytes(16).toString("hex"),
    accountHash: account.hash,
    accountMasked: account.masked,
    recipientMasked: recipient?.masked ?? null,
    amountVnd: req.amountVnd,
    transferHash: sha256HexSync(
      canonicalJson({ account: account.hash, recipient: recipient?.hash ?? null, amountVnd: req.amountVnd }),
    ),
    riskScore: assessment.riskScore,
    issuedAt: now.toISOString(),
    approvableAt: new Date(now.getTime() + COOLING_OFF_MS).toISOString(),
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
  };
  const payload = Buffer.from(canonicalJson(challenge), "utf8").toString("base64url");
  return {
    required: true,
    challengeToken: `${payload}.${sign(payload).toString("base64url")}`,
    challenge,
    coolingOffSeconds: COOLING_OFF_MS / 1000,
    assessment,
  };
}

export function decideGuardianChallenge(req: GuardianDecideRequest, now: Date = new Date()): GuardianDecideResponse {
  if (!["APPROVE", "REJECT", "PANIC_LOCK"].includes(req.decision)) {
    throw new IntelInputError("INVALID_DECISION", "Trường 'decision' phải là APPROVE, REJECT hoặc PANIC_LOCK.");
  }
  const challenge = openToken(req.challengeToken);
  const at = now.getTime();
  for (const [nonce, expiresAt] of consumedNonces) if (expiresAt <= at) consumedNonces.delete(nonce);

  if (Date.parse(challenge.expiresAt) <= at) {
    throw new IntelInputError("CHALLENGE_EXPIRED", "Challenge đã hết hạn, hãy tạo lại lệnh.");
  }
  if (consumedNonces.has(challenge.nonce)) {
    throw new IntelInputError("CHALLENGE_REPLAYED", "Challenge này đã được dùng để quyết định.");
  }
  // Chỉ APPROVE phải chờ: từ chối hoặc khóa khẩn cấp càng sớm càng an toàn.
  if (req.decision === "APPROVE") {
    assertNotPanicLocked(challenge.accountHash, now);
    const waitMs = Date.parse(challenge.approvableAt) - at;
    if (waitMs > 0) {
      throw new IntelInputError("COOLING_OFF_ACTIVE", `Chưa hết thời gian chờ bắt buộc, còn ${Math.ceil(waitMs / 1000)} giây.`);
    }
  }
  verifyPin(challenge.accountHash, req.pin, now);

  consumedNonces.set(challenge.nonce, Date.parse(challenge.expiresAt));
  const lockedUntil = req.decision === "PANIC_LOCK" ? activatePanicLock(challenge.accountHash, now) : null;
  return {
    decision: req.decision,
    challengeId: challenge.challengeId,
    transferHash: challenge.transferHash,
    transferReleased: req.decision === "APPROVE",
    decidedAt: now.toISOString(),
    panicLockedUntil: lockedUntil,
    auditHash: audit(`GUARDIAN_${req.decision}`, challenge.accountHash, now, {
      challengeId: challenge.challengeId,
      transferHash: challenge.transferHash,
    }),
  };
}

/** Không có API mở khóa sớm: kẻ gian ép nạn nhân hoặc người thân cũng không gỡ được trước 24 giờ. */
export function panicLockAccount(req: PanicLockRequest, now: Date = new Date()): PanicLockResponse {
  const account = resolveAccount(req.protectedAccount);
  verifyPin(account.hash, req.pin, now);
  return {
    accountMasked: account.masked,
    panicLockedUntil: activatePanicLock(account.hash, now),
    auditHash: audit("GUARDIAN_PANIC_LOCK", account.hash, now),
  };
}

/** Chấm điểm 7 yếu tố; nếu client gửi 'protectedAccount' đang bị khóa khẩn cấp thì luôn BLOCK. */
export function assessGuardedRiskFusion(
  req: RiskFusionRequest & { protectedAccount?: string },
  now: Date = new Date(),
): GuardedRiskFusionResponse {
  const result = assessRiskFusion(req, now);
  const until = req.protectedAccount === undefined ? null : panicLockedUntil(resolveAccount(req.protectedAccount).hash, now);
  return until === null
    ? { ...result, panicLockedUntil: null }
    : {
        ...result,
        verdict: "BLOCK",
        panicLockedUntil: until,
        explanation: `Tài khoản đang bị khóa khẩn cấp đến ${until}, mọi lệnh bị chặn. ${result.explanation}`,
      };
}

// Thư mục .cache/ đã nằm trong .gitignore.
const DEFAULT_LOCK_FILE = fileURLToPath(new URL("../../.cache/guardian-panic-locks.json", import.meta.url));
let lockFile: string | null = null;

/** Giữ khóa khẩn cấp qua restart. Chỉ server gọi; gọi lại là vô hại. */
export function enableGuardianPersistence(file: string = DEFAULT_LOCK_FILE): void {
  if (lockFile !== null) return;
  lockFile = file;
  getSharedPin();
  try {
    const saved: unknown = JSON.parse(readFileSync(file, "utf8"));
    if (!Array.isArray(saved)) throw new Error("not an array");
    for (const row of saved) {
      const [hash, until] = Array.isArray(row) ? row : [];
      if (typeof hash === "string" && Number.isFinite(until) && until > Date.now()) panicLocks.set(hash, until);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      console.warn("[guardian] KHÔNG đọc được danh sách khóa khẩn cấp: khóa đặt trước lần restart này không còn hiệu lực.");
    }
  }
}

function savePanicLocks(): void {
  if (lockFile === null) return;
  const active = [...panicLocks].filter(([, until]) => until > Date.now());
  try {
    writeFileAtomic(lockFile, JSON.stringify(active), true);
  } catch (err) {
    console.warn(`[guardian] không lưu được khóa khẩn cấp (${(err as NodeJS.ErrnoException).code}), khóa sẽ mất khi restart.`);
  }
}
