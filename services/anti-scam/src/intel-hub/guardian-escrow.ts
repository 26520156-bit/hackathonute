import { createHmac, randomBytes, randomInt, scryptSync, timingSafeEqual } from "node:crypto";
import { readFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type AuditChainEntry, appendAuditEntry, canonicalJson, sha256HexSync, verifyAuditChain } from "@hackathon/security-core";
import { writeFileAtomic } from "./atomic-file";
import { IntelInputError, keyedSeal, lookupIndicator } from "./community-threat-registry";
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
  /** Người dùng hoặc người thân chủ động yêu cầu giữ lệnh dù chưa bị cờ đỏ. */
  requestHold?: boolean;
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

export interface RegisterPinRequest {
  protectedAccount: string;
  newPin: string;
  /** PIN đang có hiệu lực: PIN cũ, hoặc GUARDIAN_PIN khi đăng ký lần đầu. */
  currentPin: string;
}

export interface RegisterPinResponse {
  accountMasked: string;
  registered: true;
  auditHash: string;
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

interface PinRecord {
  salt: string;
  digest: string;
}

/**
 * Hai bộ đếm riêng: nhập sai ở APPROVE không chặn được PANIC_LOCK. Nhập sai 3 lần ở chính PANIC_LOCK thì
 * tài khoản bị đóng băng trong lúc bộ đếm khóa, nên luôn đúng một trong hai: khóa khẩn cấp được, hoặc đã đóng băng.
 */
type PinScope = "DECIDE" | "PANIC";

// shortcut: dành cho một tiến trình, mỗi quyết định ghi lại cả file nhật ký; chuyển sang DB khi chạy nhiều instance.
const pinRecords = new Map<string, PinRecord>();
const pinFailures = new Map<string, { count: number; lockedUntil: number }>();
const consumedNonces = new Map<string, number>();
const panicLocks = new Map<string, number>();
const auditChain: AuditChainEntry[] = [];

function audit(eventKind: string, accountHash: string, now: Date, extra: AuditChainEntry["summary"] = {}): string {
  const entry = appendAuditEntry(auditChain.at(-1) ?? null, eventKind, { accountHash, ...extra }, now.toISOString());
  auditChain.push(entry);
  saveState("audit");
  return entry.hash;
}

export const getGuardianAuditChain = (): readonly AuditChainEntry[] => auditChain;

function resolveAccount(value: string): { hash: string; masked: string } {
  const { indicatorHash, maskedValue } = lookupIndicator({ value, kind: "BANK_ACCOUNT" });
  return { hash: indicatorHash, masked: maskedValue };
}

const hashPin = (pin: string, salt: string) => scryptSync(pin, Buffer.from(salt, "hex"), 32);

let sharedPin: string | null = null;

/** PIN dùng chung cho tài khoản demo chưa đăng ký PIN riêng. */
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

function assertPinFormat(pin: unknown): asserts pin is string {
  if (typeof pin !== "string" || !PIN_RE.test(pin)) {
    throw new IntelInputError("INVALID_PIN_FORMAT", "PIN phải gồm đúng 6 chữ số.");
  }
}

/** Đăng ký PIN riêng cho một tài khoản, băm scrypt với salt riêng. Chỉ gọi từ backend đã xác thực người giám hộ. */
export function registerGuardianPin(protectedAccount: string, pin: string): void {
  assertPinFormat(pin);
  // Ghi lúc này sẽ đè mất PIN của các tài khoản khác trong file hỏng.
  if (pinStoreBroken) throw new IntelInputError("PIN_STORE_UNAVAILABLE", "Kho PIN đang hỏng, chưa đăng ký được PIN mới.");
  const { hash } = resolveAccount(protectedAccount);
  const salt = randomBytes(16).toString("hex");
  const previous = pinRecords.get(hash);
  pinRecords.set(hash, { salt, digest: hashPin(pin, salt).toString("hex") });
  if (saveState("pins")) return;
  // Chỉ giữ trong RAM thì sau restart tài khoản sẽ quay về PIN dùng chung mà không ai biết.
  if (previous) pinRecords.set(hash, previous);
  else pinRecords.delete(hash);
  throw new IntelInputError("PIN_STORE_UNAVAILABLE", "Không lưu được PIN, PIN cũ vẫn có hiệu lực.");
}

/** Service chưa xác thực người gọi, nên phải chứng minh biết PIN hiện tại; nếu không ai cũng chiếm được quyền giám hộ. */
export function registerPinWithProof(req: RegisterPinRequest, now: Date = new Date()): RegisterPinResponse {
  const account = resolveAccount(req.protectedAccount);
  assertPinFormat(req.newPin);
  verifyPin(account.hash, req.currentPin, now, "DECIDE");
  registerGuardianPin(req.protectedAccount, req.newPin);
  return { accountMasked: account.masked, registered: true, auditHash: audit("GUARDIAN_PIN_REGISTERED", account.hash, now) };
}

function pinMatches(accountHash: string, pin: string): boolean {
  const record = pinRecords.get(accountHash);
  if (record) return timingSafeEqual(hashPin(pin, record.salt), Buffer.from(record.digest, "hex"));
  if (pinStoreBroken) {
    throw new IntelInputError("PIN_STORE_UNAVAILABLE", "Không đọc được kho PIN nên chưa xác thực được người giám hộ.");
  }
  return timingSafeEqual(hmac(pin), hmac(getSharedPin()));
}

/** Đếm lỗi theo tài khoản, không theo challenge, để tạo challenge mới không được thêm lượt thử. */
function verifyPin(accountHash: string, pin: unknown, now: Date, scope: PinScope): void {
  assertPinFormat(pin);
  const at = now.getTime();
  const key = `${scope}|${accountHash}`;
  let state = pinFailures.get(key);
  if (state && state.lockedUntil > at) {
    const seconds = Math.ceil((state.lockedUntil - at) / 1000);
    throw new IntelInputError("PIN_LOCKED", `Nhập sai PIN quá ${MAX_PIN_FAILURES} lần. Thử lại sau ${seconds} giây.`, {
      failedAttempts: state.count,
      lockedRemainingSec: seconds,
    });
  }
  if (state && state.lockedUntil > 0) state = undefined;

  if (pinMatches(accountHash, pin)) {
    pinFailures.delete(key);
    return;
  }

  const count = (state?.count ?? 0) + 1;
  const lockedOut = count >= MAX_PIN_FAILURES;
  pinFailures.set(key, { count, lockedUntil: lockedOut ? at + PIN_LOCKOUT_MS : 0 });
  audit(lockedOut ? "GUARDIAN_PIN_LOCKED" : "GUARDIAN_PIN_FAILED", accountHash, now, { attempt: count, scope });
  if (lockedOut) {
    const frozen = scope === "PANIC";
    if (frozen) freezeAccount(accountHash, at + PIN_LOCKOUT_MS);
    throw new IntelInputError(
      "PIN_LOCKED",
      `Nhập sai PIN ${MAX_PIN_FAILURES} lần. Đã khóa ${PIN_LOCKOUT_MS / 60_000} phút${frozen ? " và tạm đóng băng mọi lệnh chuyển trong thời gian này" : ""}.`,
      { failedAttempts: count, lockedRemainingSec: PIN_LOCKOUT_MS / 1000 },
    );
  }
  throw new IntelInputError("INVALID_PIN", `PIN không đúng. Còn ${MAX_PIN_FAILURES - count} lần thử.`, {
    failedAttempts: count,
    remainingAttempts: MAX_PIN_FAILURES - count,
  });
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

/** Không bao giờ rút ngắn khóa đang có. */
function freezeAccount(accountHash: string, until: number): string {
  const effective = Math.max(until, panicLocks.get(accountHash) ?? 0);
  panicLocks.set(accountHash, effective);
  saveState("locks");
  return new Date(effective).toISOString();
}

const activatePanicLock = (accountHash: string, now: Date) => freezeAccount(accountHash, now.getTime() + PANIC_LOCK_MS);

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
  if (assessment.verdict !== "HOLD_GUARDIAN" && assessment.verdict !== "BLOCK" && req.requestHold !== true) {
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
  if (req.decision === "APPROVE") assertNotPanicLocked(challenge.accountHash, now);
  verifyPin(challenge.accountHash, req.pin, now, req.decision === "PANIC_LOCK" ? "PANIC" : "DECIDE");
  // Chỉ APPROVE phải chờ: từ chối hoặc khóa khẩn cấp càng sớm càng an toàn.
  if (req.decision === "APPROVE") {
    const waitMs = Date.parse(challenge.approvableAt) - at;
    if (waitMs > 0) {
      throw new IntelInputError("COOLING_OFF_ACTIVE", `Chưa hết thời gian chờ bắt buộc, còn ${Math.ceil(waitMs / 1000)} giây.`, {
        coolingOffRemainingSec: Math.ceil(waitMs / 1000),
      });
    }
  }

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
  verifyPin(account.hash, req.pin, now, "PANIC");
  return {
    accountMasked: account.masked,
    panicLockedUntil: activatePanicLock(account.hash, now),
    auditHash: audit("GUARDIAN_PANIC_LOCK", account.hash, now, { pinVerified: true }),
  };
}

/**
 * Nút Panic Lock của dashboard không gửi PIN. Chỉ cho phép với tài khoản demo chưa đăng ký PIN riêng;
 * tài khoản đã đăng ký luôn cần PIN, nếu không người lạ biết số tài khoản là đóng băng được.
 */
export function panicLockUnregisteredAccount(protectedAccount: string, now: Date = new Date()): PanicLockResponse {
  const account = resolveAccount(protectedAccount);
  if (pinRecords.has(account.hash) || pinStoreBroken) {
    throw new IntelInputError("PIN_REQUIRED", "Tài khoản này đã đăng ký người giám hộ, cần nhập PIN để khóa khẩn cấp.");
  }
  return {
    accountMasked: account.masked,
    panicLockedUntil: activatePanicLock(account.hash, now),
    auditHash: audit("GUARDIAN_PANIC_LOCK", account.hash, now, { pinVerified: false }),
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
const DEFAULT_STATE_DIR = fileURLToPath(new URL("../../.cache", import.meta.url));
const STATE_FILES = {
  locks: "guardian-panic-locks.json",
  pins: "guardian-pins.json",
  audit: ".local-guardian-audit.json",
} as const;
type StateKind = keyof typeof STATE_FILES;

let stateDir: string | null = null;
let pinStoreBroken = false;
let auditSavePaused = false;

function serializeState(kind: StateKind): string {
  if (kind === "locks") return JSON.stringify([...panicLocks].filter(([, until]) => until > Date.now()));
  if (kind === "pins") return JSON.stringify([...pinRecords]);
  const entries = JSON.stringify(auditChain);
  return `{"seal":"${keyedSeal("GUARDIAN_AUDIT", entries)}","entries":${entries}}`;
}

function saveState(kind: StateKind): boolean {
  if (stateDir === null) return true;
  if (kind === "audit" && auditSavePaused) return false;
  try {
    writeFileAtomic(join(stateDir, STATE_FILES[kind]), serializeState(kind), true);
    return true;
  } catch (err) {
    console.warn(`[guardian] không lưu được ${STATE_FILES[kind]} (${(err as NodeJS.ErrnoException).code}), dữ liệu mới chỉ còn trong RAM.`);
    return false;
  }
}

/** null khi file chưa tồn tại; ném lỗi khi có file nhưng không đọc được. */
function readState(kind: StateKind): string | null {
  try {
    return readFileSync(join(stateDir!, STATE_FILES[kind]), "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

function loadLocks(): void {
  try {
    const rows = JSON.parse(readState("locks") ?? "[]") as [string, number][];
    for (const [hash, until] of rows) {
      if (typeof hash === "string" && Number.isFinite(until) && until > Date.now()) panicLocks.set(hash, until);
    }
  } catch {
    console.error("[guardian] KHÔNG đọc được danh sách khóa khẩn cấp: khóa đặt trước lần restart này không còn hiệu lực.");
  }
}

function loadPins(): void {
  try {
    const rows = JSON.parse(readState("pins") ?? "[]") as [string, PinRecord][];
    for (const [hash, record] of rows) {
      if (!/^[0-9a-f]{32}$/.test(record.salt) || !/^[0-9a-f]{64}$/.test(record.digest)) throw new Error("bad record");
      pinRecords.set(hash, { salt: record.salt, digest: record.digest });
    }
  } catch {
    // Không lùi về PIN dùng chung: tài khoản có PIN riêng sẽ bị hạ bảo mật mà không ai biết.
    pinStoreBroken = true;
    console.error("[guardian] KHÔNG đọc được kho PIN: từ chối xác thực mọi tài khoản cho tới khi sửa file và khởi động lại.");
  }
}

function loadAudit(now: Date): void {
  let text: string | null = null;
  let brokenAt: number | null = null;
  try {
    text = readState("audit");
    if (text === null) return;
    const entries = JSON.parse(text).entries as AuditChainEntry[];
    const chain = verifyAuditChain(entries);
    brokenAt = chain.brokenAt;
    auditChain.push(...entries);
    // So cả file: bắt được cả việc cắt bớt cuối chuỗi, thêm trường lạ hoặc tính lại chuỗi băm.
    if (chain.ok && text === serializeState("audit")) return;
  } catch {
    // Không phân tích được cũng là dấu hiệu bị sửa.
  }
  auditChain.length = 0;
  const file = join(stateDir!, STATE_FILES.audit);
  const evidence = `${file}.tampered-${now.getTime()}`;
  console.error(`[guardian] CẢNH BÁO: nhật ký quyết định đã bị sửa hoặc hỏng (mắt xích ${brokenAt ?? "không xác định"}). Giữ bản gốc tại ${evidence}`);
  try {
    renameSync(file, evidence);
  } catch (err) {
    auditSavePaused = true;
    console.error(`[guardian] không tách được file bằng chứng (${(err as NodeJS.ErrnoException).code}), ngừng ghi nhật ký xuống đĩa để không đè mất nó.`);
  }
  audit("AUDIT_TAMPER_DETECTED", "SYSTEM", now, { brokenAt: brokenAt ?? -1, fileSha256: sha256HexSync(text ?? "") });
}

/** Nạp khóa khẩn cấp, PIN và nhật ký đã lưu rồi bật tự động lưu. Chỉ server gọi; gọi lại là vô hại. */
export function enableGuardianPersistence(dir: string = DEFAULT_STATE_DIR): void {
  if (stateDir !== null) return;
  stateDir = dir;
  getSharedPin();
  loadLocks();
  loadPins();
  loadAudit(new Date());
}
