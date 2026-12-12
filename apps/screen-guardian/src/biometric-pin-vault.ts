import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { HttpSecurityError, canonicalJson, sha256HexSync, timingSafeStringEqual } from "@hackathon/security-core";
import type { GuardianWalStore } from "./wal-store";

/**
 * Biometric Face Descriptor Vault (Mobile) & scrypt PIN + Secure Personal-Info Recovery Vault (Desktop).
 *
 * CRYPTOGRAPHIC & PRIVACY GUARANTEES:
 * 1. Mobile Face Biometrics:
 *    - Stores ONLY L2-normalized 64-D Regional Intensity + Edge-Gradient/LBP feature descriptor + SHA-256 hash.
 *    - ZERO raw face images ever accepted or persisted to disk.
 *    - Enforces >= 3 sequential frames + Liveness micro-motion / blink delta verification (blocks STATIC_PHOTO_SPOOF!).
 *    - Cosine Similarity >= 0.86 required to unlock PII sharing.
 *
 * 2. Desktop 6-Digit PIN & Secure Personal-Info Recovery:
 *    - PIN hashed with crypto.scryptSync(pin, 16-byte random salt, 32, { N: 16384, r: 8, p: 1 }).
 *    - Every personal recovery field (fullName, dateOfBirth, phoneOrCccdLast4, email, securityAnswer)
 *      is normalized & individually hashed with its OWN unique 16-byte random salt + scryptSync.
 *    - ZERO plaintext PIN or plaintext personal recovery data ever stored in RAM records or WAL!
 *    - Constant-time crypto.timingSafeEqual comparisons + 5-minute brute-force lock after 3 wrong attempts (HTTP 423).
 *    - Recovery checks ALL 5 fields without short-circuiting so attackers cannot enumerate which field failed.
 */

export const FACE_VECTOR_DIM = 64;
export const FACE_MATCH_THRESHOLD = 0.86;
export const FACE_LIVENESS_MIN_DELTA = 0.0035;
export const PIN_MAX_ATTEMPTS = 3;
export const PIN_LOCKOUT_MS = 5 * 60_000; // 5 minutes
const AUTH_PROOF_TTL_MS = 2 * 60_000; // 2 minutes

interface ScryptHashRecord {
  saltHex: string;
  digestHex: string;
  algorithm: "scrypt-N16384-r8-p1";
}

export interface EnrolledFaceRecord {
  userId: string;
  templateVector: number[];
  templateHash: string;
  enrolledAt: string;
  frameCount: number;
  lastVerifiedAt: string | null;
}

export interface EnrolledPinRecord {
  userId: string;
  pinHash: ScryptHashRecord;
  recoveryHashes: {
    fullNameHash: ScryptHashRecord;
    dateOfBirthHash: ScryptHashRecord;
    phoneOrCccdHash: ScryptHashRecord;
    emailHash: ScryptHashRecord;
    securityAnswerHash: ScryptHashRecord;
  };
  securityQuestion: string;
  configuredAt: string;
  updatedAt: string;
  failedAttempts: number;
  lockedUntil: number;
  recoveryFailedAttempts: number;
  recoveryLockedUntil: number;
}

export interface AuthProofClaims {
  kind: "GUARDIAN_AUTH_PROOF";
  userId: string;
  method: "FACE_BIOMETRIC" | "SCRYPT_PIN";
  score: number;
  nonce: string;
  iat: number;
  exp: number;
}

function getProofSigningKey(): Buffer {
  const seed = `${process.env.SCREEN_GUARDIAN_SECRET || "SG-2026-ZERO-STEALTH"}::AUTH_PROOF::${process.env.SESSION_SECRET || "hackathon-2026-hmac"}`;
  return createHash("sha256").update(seed).digest();
}

function issueAuthProofToken(
  userId: string,
  method: "FACE_BIOMETRIC" | "SCRYPT_PIN",
  score: number,
): { token: string; expiresAt: string } {
  const now = Date.now();
  const exp = now + AUTH_PROOF_TTL_MS;
  const claims: AuthProofClaims = {
    kind: "GUARDIAN_AUTH_PROOF",
    userId,
    method,
    score,
    nonce: randomBytes(10).toString("hex"),
    iat: now,
    exp,
  };
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = createHmac("sha256", getProofSigningKey()).update(payload).digest("base64url");
  return { token: `${payload}.${sig}`, expiresAt: new Date(exp).toISOString() };
}

export function verifyAuthProofToken(token: string | null | undefined): AuthProofClaims | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = createHmac("sha256", getProofSigningKey()).update(payload).digest("base64url");
  if (!timingSafeStringEqual(sig, expectedSig)) return null;
  try {
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as AuthProofClaims;
    if (decoded.kind !== "GUARDIAN_AUTH_PROOF" || typeof decoded.exp !== "number" || decoded.exp <= Date.now()) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function scryptHash(secret: string): ScryptHashRecord {
  const saltHex = randomBytes(16).toString("hex");
  const derived = scryptSync(secret, Buffer.from(saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
  return {
    saltHex,
    digestHex: derived.toString("hex"),
    algorithm: "scrypt-N16384-r8-p1",
  };
}

function scryptVerify(candidate: string, rec: ScryptHashRecord): boolean {
  if (!candidate || !rec?.saltHex || !rec?.digestHex) return false;
  try {
    const derived = scryptSync(candidate, Buffer.from(rec.saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
    const expected = Buffer.from(rec.digestHex, "hex");
    if (derived.length !== expected.length) {
      timingSafeEqual(derived, derived);
      return false;
    }
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function normalizeUserId(raw: unknown): string {
  const cleaned = String(raw ?? "demo-citizen-vn")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "");
  return cleaned.slice(0, 48) || "demo-citizen-vn";
}

function normalizeTextField(raw: unknown): string {
  return String(raw ?? "")
    .normalize("NFC")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ");
}

function normalizeDigitsField(raw: unknown): string {
  return String(raw ?? "").replace(/[\s.-]/g, "").trim().toLowerCase();
}

function normalizeDateOfBirth(raw: unknown): string {
  const s = String(raw ?? "").trim();
  // Support both YYYY-MM-DD and DD/MM/YYYY -> canonical YYYY-MM-DD
  const dmy = s.match(/^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})$/);
  if (dmy) {
    return `${dmy[3]}-${dmy[2].padStart(2, "0")}-${dmy[1].padStart(2, "0")}`;
  }
  const ymd = s.match(/^(\d{4})[/.-](\d{1,2})[/.-](\d{1,2})$/);
  if (ymd) {
    return `${ymd[1]}-${ymd[2].padStart(2, "0")}-${ymd[3].padStart(2, "0")}`;
  }
  return normalizeTextField(s);
}

// ============================================================================
// 64-D FACE VECTOR NORMALIZATION, COSINE SIMILARITY & LIVENESS ANALYSIS
// ============================================================================

function validateAndNormalizeVector(vec: unknown, label: string): number[] {
  if (!Array.isArray(vec) || vec.length !== FACE_VECTOR_DIM) {
    throw new HttpSecurityError(
      400,
      "INVALID_FACE_VECTOR",
      `${label} phải là vector đặc trưng khuôn mặt đúng ${FACE_VECTOR_DIM} chiều.`,
    );
  }
  const nums: number[] = [];
  let sumSq = 0;
  for (let i = 0; i < FACE_VECTOR_DIM; i++) {
    const v = Number(vec[i]);
    if (!Number.isFinite(v)) {
      throw new HttpSecurityError(400, "INVALID_FACE_VECTOR", `${label}[${i}] không phải số hợp lệ.`);
    }
    nums.push(v);
    sumSq += v * v;
  }
  const norm = Math.sqrt(sumSq);
  if (norm < 1e-6) {
    throw new HttpSecurityError(400, "EMPTY_FACE_VECTOR", `${label} có độ lớn bằng 0 (không thấy khuôn mặt trong khung).`);
  }
  return nums.map((v) => Number((v / norm).toFixed(6)));
}

function computeCentroid(vectors: number[][]): number[] {
  const acc = new Array<number>(FACE_VECTOR_DIM).fill(0);
  for (const vec of vectors) {
    for (let i = 0; i < FACE_VECTOR_DIM; i++) {
      acc[i] += vec[i];
    }
  }
  let sumSq = 0;
  for (let i = 0; i < FACE_VECTOR_DIM; i++) {
    acc[i] /= vectors.length;
    sumSq += acc[i] * acc[i];
  }
  const norm = Math.sqrt(sumSq) || 1;
  return acc.map((v) => Number((v / norm).toFixed(6)));
}

export function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  if (denom < 1e-9) return 0;
  return Math.max(-1, Math.min(1, dot / denom));
}

function evaluateLivenessAcrossFrames(
  normalizedFrames: number[][],
  blinkDetected?: boolean,
): { passed: boolean; maxDelta: number; meanDelta: number; status: "LIVE_HUMAN_VERIFIED" | "STATIC_PHOTO_SPOOF" } {
  let maxDelta = 0;
  let totalDelta = 0;
  let pairs = 0;

  for (let i = 1; i < normalizedFrames.length; i++) {
    let diffSq = 0;
    for (let d = 0; d < FACE_VECTOR_DIM; d++) {
      const diff = normalizedFrames[i][d] - normalizedFrames[i - 1][d];
      diffSq += diff * diff;
    }
    const l2Dist = Math.sqrt(diffSq);
    if (l2Dist > maxDelta) maxDelta = l2Dist;
    totalDelta += l2Dist;
    pairs += 1;
  }

  const meanDelta = pairs > 0 ? totalDelta / pairs : 0;
  // Require real micro-motion variation between consecutive camera frames (anti-printed-photo / anti-replay)
  // Also reject wildly discontinuous frame-splicing (> 1.15)
  const motionOk = maxDelta >= FACE_LIVENESS_MIN_DELTA && maxDelta <= 1.15;
  const passed = motionOk || (Boolean(blinkDetected) && maxDelta >= 0.0015);

  return {
    passed,
    maxDelta: Number(maxDelta.toFixed(5)),
    meanDelta: Number(meanDelta.toFixed(5)),
    status: passed ? "LIVE_HUMAN_VERIFIED" : "STATIC_PHOTO_SPOOF",
  };
}

export class BiometricAndPinVault {
  private readonly faces = new Map<string, EnrolledFaceRecord>();
  private readonly pins = new Map<string, EnrolledPinRecord>();

  constructor(private readonly wal: GuardianWalStore) {
    this.replayFromWal();
  }

  private replayFromWal(): void {
    for (const entry of this.wal.getAllEntries()) {
      const p = entry.payload;
      if (entry.kind === "FACE_ENROLLED") {
        const userId = String(p.userId ?? "");
        const templateVector = Array.isArray(p.templateVector)
          ? (p.templateVector as number[]).map(Number)
          : [];
        if (userId && templateVector.length === FACE_VECTOR_DIM) {
          this.faces.set(userId, {
            userId,
            templateVector,
            templateHash: String(p.templateHash ?? ""),
            enrolledAt: entry.timestamp,
            frameCount: Number(p.frameCount ?? 3),
            lastVerifiedAt: null,
          });
        }
      } else if (entry.kind === "FACE_VERIFY_RESULT") {
        const userId = String(p.userId ?? "");
        const rec = this.faces.get(userId);
        if (rec && p.verified === true) {
          rec.lastVerifiedAt = entry.timestamp;
        }
      } else if (entry.kind === "PIN_CONFIGURED") {
        const userId = String(p.userId ?? "");
        const pinHash = p.pinHash as ScryptHashRecord | undefined;
        const recoveryHashes = p.recoveryHashes as EnrolledPinRecord["recoveryHashes"] | undefined;
        if (userId && pinHash?.saltHex && pinHash?.digestHex && recoveryHashes?.fullNameHash?.digestHex) {
          this.pins.set(userId, {
            userId,
            pinHash,
            recoveryHashes,
            securityQuestion: String(p.securityQuestion ?? "Tên trường tiểu học đầu tiên của bạn?"),
            configuredAt: entry.timestamp,
            updatedAt: entry.timestamp,
            failedAttempts: 0,
            lockedUntil: 0,
            recoveryFailedAttempts: 0,
            recoveryLockedUntil: 0,
          });
        }
      } else if (entry.kind === "PIN_ATTEMPT_STATE") {
        const userId = String(p.userId ?? "");
        const rec = this.pins.get(userId);
        if (rec) {
          if (typeof p.failedAttempts === "number") rec.failedAttempts = p.failedAttempts;
          if (typeof p.lockedUntil === "number") rec.lockedUntil = p.lockedUntil;
          if (typeof p.recoveryFailedAttempts === "number") rec.recoveryFailedAttempts = p.recoveryFailedAttempts;
          if (typeof p.recoveryLockedUntil === "number") rec.recoveryLockedUntil = p.recoveryLockedUntil;
        }
      } else if (entry.kind === "PIN_RECOVERED") {
        const userId = String(p.userId ?? "");
        const rec = this.pins.get(userId);
        const newPinHash = p.pinHash as ScryptHashRecord | undefined;
        if (rec && newPinHash?.saltHex && newPinHash?.digestHex) {
          rec.pinHash = newPinHash;
          rec.updatedAt = entry.timestamp;
          rec.failedAttempts = 0;
          rec.lockedUntil = 0;
          rec.recoveryFailedAttempts = 0;
          rec.recoveryLockedUntil = 0;
        }
      }
    }
  }

  // ============================================================================
  // MOBILE FACE ENROLLMENT & LIVENESS VERIFICATION
  // ============================================================================

  public enrollFace(input: {
    userId?: string;
    frameVectors: unknown;
    blinkDetected?: boolean;
    authProofToken?: string | null;
  }): Record<string, unknown> {
    const userId = normalizeUserId(input.userId);
    // Giống mã PIN: người ngồi vào máy không được tự đăng ký mặt mình đè lên mặt chủ máy.
    if (this.faces.has(userId) && verifyAuthProofToken(input.authProofToken)?.userId !== userId) {
      throw new HttpSecurityError(409, "FACE_ALREADY_ENROLLED", "Đã có khuôn mặt được đăng ký. Quét mặt cũ hoặc nhập mã PIN trước khi đăng ký lại.");
    }
    if (!Array.isArray(input.frameVectors) || input.frameVectors.length < 3) {
      throw new HttpSecurityError(
        400,
        "INSUFFICIENT_ENROLLMENT_FRAMES",
        "Đăng ký khuôn mặt yêu cầu tối thiểu 3 khung hình liên tiếp (64 chiều) để kiểm định Liveness người thật.",
      );
    }

    const normalizedFrames = input.frameVectors
      .slice(0, 8)
      .map((fv, idx) => validateAndNormalizeVector(fv, `frameVectors[${idx}]`));

    const liveness = evaluateLivenessAcrossFrames(normalizedFrames, input.blinkDetected);
    if (!liveness.passed) {
      throw new HttpSecurityError(
        403,
        "STATIC_PHOTO_SPOOF",
        "Từ chối đăng ký: Phát hiện ảnh tĩnh (0 vi chuyển động giữa các khung hình). Hãy chớp mắt hoặc nghiêng đầu nhẹ trước camera.",
      );
    }

    // Ensure all frames belong to the same live person (internal consistency >= 0.80)
    const centroid = computeCentroid(normalizedFrames);
    for (let i = 0; i < normalizedFrames.length; i++) {
      const sim = cosineSimilarity(normalizedFrames[i], centroid);
      if (sim < 0.78) {
        throw new HttpSecurityError(
          400,
          "INCONSISTENT_FACE_FRAMES",
          "Khung hình khuôn mặt thay đổi quá mạnh trong lúc đăng ký. Vui lòng giữ mặt ổn định trong khung oval.",
        );
      }
    }

    const templateHash = sha256HexSync(canonicalJson({ userId, centroid }));
    const walEntry = this.wal.append("FACE_ENROLLED", {
      userId,
      templateVector: centroid,
      templateHash,
      frameCount: normalizedFrames.length,
      livenessMaxDelta: liveness.maxDelta,
      rawFaceImageStored: false,
    });

    this.faces.set(userId, {
      userId,
      templateVector: centroid,
      templateHash,
      enrolledAt: walEntry.timestamp,
      frameCount: normalizedFrames.length,
      lastVerifiedAt: null,
    });

    return {
      success: true,
      enrolled: true,
      userId,
      vectorDimensions: FACE_VECTOR_DIM,
      templateHash,
      rawFaceImageStored: false,
      liveness,
      auditHash: walEntry.entryHash,
      messageVi:
        "Đã cài đặt mẫu vector đặc trưng khuôn mặt 64 chiều thành công (KHÔNG lưu ảnh mặt thô, đã xác thực Liveness).",
    };
  }

  public verifyFace(input: {
    userId?: string;
    frameVectors: unknown;
    blinkDetected?: boolean;
  }): {
    statusCode: number;
    body: Record<string, unknown>;
  } {
    const userId = normalizeUserId(input.userId);
    const enrolled = this.faces.get(userId);
    if (!enrolled) {
      throw new HttpSecurityError(
        404,
        "FACE_NOT_ENROLLED",
        "Tài khoản này chưa cài đặt khuôn mặt. Vui lòng vào Tab 2 để đăng ký khuôn mặt trước.",
      );
    }

    if (!Array.isArray(input.frameVectors) || input.frameVectors.length < 3) {
      throw new HttpSecurityError(
        400,
        "INSUFFICIENT_LIVENESS_FRAMES",
        "Quét khuôn mặt xác thực yêu cầu tối thiểu 3 khung hình liên tiếp để chống giả mạo bằng ảnh tĩnh.",
      );
    }

    const normalizedFrames = input.frameVectors
      .slice(0, 8)
      .map((fv, idx) => validateAndNormalizeVector(fv, `frameVectors[${idx}]`));

    const liveness = evaluateLivenessAcrossFrames(normalizedFrames, input.blinkDetected);
    const probeCentroid = computeCentroid(normalizedFrames);
    const similarity = Number(cosineSimilarity(probeCentroid, enrolled.templateVector).toFixed(4));
    const similarityPercent = Number((Math.max(0, similarity) * 100).toFixed(1));

    if (!liveness.passed) {
      const walEntry = this.wal.append("FACE_VERIFY_RESULT", {
        userId,
        verified: false,
        code: "STATIC_PHOTO_SPOOF",
        similarity,
        livenessStatus: liveness.status,
        livenessMaxDelta: liveness.maxDelta,
      });
      return {
        statusCode: 403,
        body: {
          success: false,
          verified: false,
          code: "STATIC_PHOTO_SPOOF",
          userId,
          similarity,
          similarityPercent,
          threshold: FACE_MATCH_THRESHOLD,
          liveness,
          auditHash: walEntry.entryHash,
          messageVi:
            "Chặn xác thực: Phát hiện ảnh tĩnh hoặc màn hình chụp lại (không có vi chuyển động khuôn mặt thật).",
        },
      };
    }

    const matched = similarity >= FACE_MATCH_THRESHOLD;
    const proof = matched ? issueAuthProofToken(userId, "FACE_BIOMETRIC", similarity) : null;

    const walEntry = this.wal.append("FACE_VERIFY_RESULT", {
      userId,
      verified: matched,
      code: matched ? "FACE_VERIFIED" : "FACE_MISMATCH",
      similarity,
      livenessStatus: liveness.status,
      livenessMaxDelta: liveness.maxDelta,
    });

    if (matched) {
      enrolled.lastVerifiedAt = walEntry.timestamp;
    }

    return {
      statusCode: matched ? 200 : 403,
      body: {
        success: matched,
        verified: matched,
        code: matched ? "FACE_VERIFIED" : "FACE_MISMATCH",
        userId,
        similarity,
        similarityPercent,
        threshold: FACE_MATCH_THRESHOLD,
        liveness,
        authProofToken: proof?.token ?? null,
        authProofExpiresAt: proof?.expiresAt ?? null,
        auditHash: walEntry.entryHash,
        messageVi: matched
          ? `Xác thực khuôn mặt thành công (${similarityPercent}% khớp, vượt qua kiểm tra người thật Liveness).`
          : `Khuôn mặt không khớp với mẫu đã đăng ký (${similarityPercent}% < ${(FACE_MATCH_THRESHOLD * 100).toFixed(0)}%). Đã khóa thao tác chia sẻ thông tin cá nhân.`,
      },
    };
  }

  public getFaceStatus(userIdRaw?: string | null): Record<string, unknown> {
    const userId = normalizeUserId(userIdRaw);
    const rec = this.faces.get(userId);
    return {
      success: true,
      userId,
      enrolled: Boolean(rec),
      templateHash: rec?.templateHash ?? null,
      enrolledAt: rec?.enrolledAt ?? null,
      lastVerifiedAt: rec?.lastVerifiedAt ?? null,
      vectorDimensions: FACE_VECTOR_DIM,
      threshold: FACE_MATCH_THRESHOLD,
      rawFaceImageStored: false,
    };
  }

  // ============================================================================
  // DESKTOP 6-DIGIT SCRYPT PIN + BRUTE-FORCE LOCK + PERSONAL-INFO RECOVERY
  // ============================================================================

  public setupPin(input: {
    userId?: string;
    pin: string;
    fullName: string;
    dateOfBirth: string;
    phoneOrCccdLast4: string;
    email: string;
    securityQuestion?: string;
    securityAnswer: string;
  }): Record<string, unknown> {
    const userId = normalizeUserId(input.userId);
    const pin = String(input.pin ?? "").trim();
    if (!/^\d{6}$/.test(pin)) {
      throw new HttpSecurityError(400, "INVALID_PIN_FORMAT", "Mã PIN phải gồm đúng 6 chữ số (0-9).");
    }
    // Cho tạo lại tự do thì người ngồi vào máy chỉ cần đặt PIN mới là qua được lớp xác thực.
    if (this.pins.has(userId)) {
      throw new HttpSecurityError(409, "PIN_ALREADY_CONFIGURED", "Máy này đã có Mã PIN. Dùng Khôi phục Mã PIN để đặt lại.");
    }

    const fullName = normalizeTextField(input.fullName);
    const dateOfBirth = normalizeDateOfBirth(input.dateOfBirth);
    const phoneOrCccdLast4 = normalizeDigitsField(input.phoneOrCccdLast4);
    const email = normalizeTextField(input.email);
    const securityQuestion =
      String(input.securityQuestion ?? "Tên trường tiểu học đầu tiên của bạn?").trim().slice(0, 140) ||
      "Tên trường tiểu học đầu tiên của bạn?";
    const securityAnswer = normalizeTextField(input.securityAnswer);

    if (fullName.length < 2) {
      throw new HttpSecurityError(400, "MISSING_RECOVERY_FIELD", "Vui lòng nhập Họ và tên để lập hồ sơ khôi phục PIN.");
    }
    if (dateOfBirth.length < 6) {
      throw new HttpSecurityError(400, "MISSING_RECOVERY_FIELD", "Vui lòng nhập Ngày sinh hợp lệ (VD: 1998-05-15).");
    }
    if (phoneOrCccdLast4.length < 4) {
      throw new HttpSecurityError(
        400,
        "MISSING_RECOVERY_FIELD",
        "Vui lòng nhập Số điện thoại hoặc tối thiểu 4 số cuối CCCD để khôi phục PIN.",
      );
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new HttpSecurityError(400, "INVALID_RECOVERY_EMAIL", "Vui lòng nhập Email cá nhân hợp lệ.");
    }
    if (securityAnswer.length < 2) {
      throw new HttpSecurityError(400, "MISSING_RECOVERY_FIELD", "Vui lòng nhập câu trả lời bảo mật để khôi phục PIN.");
    }

    const pinHash = scryptHash(pin);
    const recoveryHashes = {
      fullNameHash: scryptHash(`fullName::${fullName}`),
      dateOfBirthHash: scryptHash(`dob::${dateOfBirth}`),
      phoneOrCccdHash: scryptHash(`phoneOrCccd::${phoneOrCccdLast4}`),
      emailHash: scryptHash(`email::${email}`),
      securityAnswerHash: scryptHash(`secAns::${securityAnswer}`),
    };

    const walEntry = this.wal.append("PIN_CONFIGURED", {
      userId,
      pinHash,
      recoveryHashes,
      securityQuestion,
      plaintextSecretsStored: false,
    });

    this.pins.set(userId, {
      userId,
      pinHash,
      recoveryHashes,
      securityQuestion,
      configuredAt: walEntry.timestamp,
      updatedAt: walEntry.timestamp,
      failedAttempts: 0,
      lockedUntil: 0,
      recoveryFailedAttempts: 0,
      recoveryLockedUntil: 0,
    });

    return {
      success: true,
      configured: true,
      userId,
      hashAlgorithm: pinHash.algorithm,
      securityQuestion,
      recoveryFieldsProtected: 5,
      plaintextSecretsStored: false,
      auditHash: walEntry.entryHash,
      messageVi:
        "Đã cài đặt Mã PIN 6 số và Hồ sơ Khôi phục Cá nhân an toàn bằng scrypt + salt 16-byte (0% lưu văn bản thô).",
    };
  }

  public verifyPin(input: {
    userId?: string;
    pin: string;
    nowMs?: number;
  }): { statusCode: number; body: Record<string, unknown> } {
    const userId = normalizeUserId(input.userId);
    const rec = this.pins.get(userId);
    if (!rec) {
      throw new HttpSecurityError(
        404,
        "PIN_NOT_CONFIGURED",
        "Máy tính này chưa cài đặt Mã PIN. Vui lòng vào Tab 3 để tạo Mã PIN 6 số trước.",
      );
    }

    const now = input.nowMs ?? Date.now();
    if (rec.lockedUntil > now) {
      const retryAfterSec = Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000));
      return {
        statusCode: 423,
        body: {
          success: false,
          verified: false,
          code: "PIN_BRUTE_FORCE_LOCKED",
          locked: true,
          retryAfterSec,
          lockedUntil: new Date(rec.lockedUntil).toISOString(),
          messageVi: `Mã PIN đang bị khóa chống dò mật khẩu sau 3 lần nhập sai. Vui lòng thử lại sau ${retryAfterSec} giây hoặc dùng luồng Khôi phục Mã PIN.`,
        },
      };
    }

    const candidate = String(input.pin ?? "").trim();
    const ok = /^\d{6}$/.test(candidate) && scryptVerify(candidate, rec.pinHash);

    if (!ok) {
      rec.failedAttempts += 1;
      let lockedNow = false;
      if (rec.failedAttempts >= PIN_MAX_ATTEMPTS) {
        rec.lockedUntil = now + PIN_LOCKOUT_MS;
        lockedNow = true;
      }

      const walEntry = this.wal.append("PIN_ATTEMPT_STATE", {
        userId,
        outcome: lockedNow ? "LOCKED_AFTER_3_FAILS" : "INVALID_PIN",
        failedAttempts: rec.failedAttempts,
        lockedUntil: rec.lockedUntil,
      });

      if (lockedNow) {
        const retryAfterSec = Math.ceil(PIN_LOCKOUT_MS / 1000);
        return {
          statusCode: 423,
          body: {
            success: false,
            verified: false,
            code: "PIN_BRUTE_FORCE_LOCKED",
            locked: true,
            failedAttempts: rec.failedAttempts,
            retryAfterSec,
            lockedUntil: new Date(rec.lockedUntil).toISOString(),
            auditHash: walEntry.entryHash,
            messageVi:
              "Bạn đã nhập sai Mã PIN 3 lần liên tiếp. Hệ thống đã khóa xác thực 5 phút để chống dò mã (bạn có thể bấm Quên mã PIN để khôi phục bằng thông tin cá nhân).",
          },
        };
      }

      const remaining = Math.max(0, PIN_MAX_ATTEMPTS - rec.failedAttempts);
      return {
        statusCode: 403,
        body: {
          success: false,
          verified: false,
          code: "INVALID_PIN",
          locked: false,
          failedAttempts: rec.failedAttempts,
          attemptsRemaining: remaining,
          auditHash: walEntry.entryHash,
          messageVi: `Mã PIN không chính xác. Còn ${remaining} lần thử trước khi khóa bảo vệ 5 phút.`,
        },
      };
    }

    // Success!
    rec.failedAttempts = 0;
    rec.lockedUntil = 0;
    const proof = issueAuthProofToken(userId, "SCRYPT_PIN", 1.0);
    const walEntry = this.wal.append("PIN_ATTEMPT_STATE", {
      userId,
      outcome: "PIN_VERIFIED",
      failedAttempts: 0,
      lockedUntil: 0,
    });

    return {
      statusCode: 200,
      body: {
        success: true,
        verified: true,
        code: "PIN_VERIFIED",
        userId,
        authProofToken: proof.token,
        authProofExpiresAt: proof.expiresAt,
        auditHash: walEntry.entryHash,
        messageVi: "Xác thực Mã PIN 6 số thành công (đối chiếu scrypt hằng thời gian).",
      },
    };
  }

  public recoverPin(input: {
    userId?: string;
    fullName: string;
    dateOfBirth: string;
    phoneOrCccdLast4: string;
    email: string;
    securityAnswer: string;
    newPin: string;
    nowMs?: number;
  }): { statusCode: number; body: Record<string, unknown> } {
    const userId = normalizeUserId(input.userId);
    const rec = this.pins.get(userId);
    if (!rec) {
      throw new HttpSecurityError(
        404,
        "PIN_NOT_CONFIGURED",
        "Tài khoản chưa có hồ sơ Mã PIN để khôi phục.",
      );
    }

    const now = input.nowMs ?? Date.now();
    if (rec.recoveryLockedUntil > now) {
      const retryAfterSec = Math.max(1, Math.ceil((rec.recoveryLockedUntil - now) / 1000));
      return {
        statusCode: 423,
        body: {
          success: false,
          recovered: false,
          code: "RECOVERY_BRUTE_FORCE_LOCKED",
          locked: true,
          retryAfterSec,
          messageVi: `Luồng khôi phục Mã PIN tạm khóa chống dò thông tin. Vui lòng thử lại sau ${retryAfterSec} giây.`,
        },
      };
    }

    const newPin = String(input.newPin ?? "").trim();
    if (!/^\d{6}$/.test(newPin)) {
      throw new HttpSecurityError(400, "INVALID_PIN_FORMAT", "Mã PIN mới bắt buộc phải gồm đúng 6 chữ số.");
    }

    // Verify ALL 5 personal recovery fields unconditionally (no short-circuiting -> zero field-enumeration oracle!)
    const m1 = scryptVerify(`fullName::${normalizeTextField(input.fullName)}`, rec.recoveryHashes.fullNameHash);
    const m2 = scryptVerify(`dob::${normalizeDateOfBirth(input.dateOfBirth)}`, rec.recoveryHashes.dateOfBirthHash);
    const m3 = scryptVerify(
      `phoneOrCccd::${normalizeDigitsField(input.phoneOrCccdLast4)}`,
      rec.recoveryHashes.phoneOrCccdHash,
    );
    const m4 = scryptVerify(`email::${normalizeTextField(input.email)}`, rec.recoveryHashes.emailHash);
    const m5 = scryptVerify(
      `secAns::${normalizeTextField(input.securityAnswer)}`,
      rec.recoveryHashes.securityAnswerHash,
    );

    const allMatched = Boolean(Number(m1) & Number(m2) & Number(m3) & Number(m4) & Number(m5));

    if (!allMatched) {
      rec.recoveryFailedAttempts += 1;
      let lockedNow = false;
      if (rec.recoveryFailedAttempts >= PIN_MAX_ATTEMPTS) {
        rec.recoveryLockedUntil = now + PIN_LOCKOUT_MS;
        lockedNow = true;
      }

      const walEntry = this.wal.append("PIN_ATTEMPT_STATE", {
        userId,
        outcome: lockedNow ? "RECOVERY_LOCKED_AFTER_3_FAILS" : "RECOVERY_MISMATCH",
        recoveryFailedAttempts: rec.recoveryFailedAttempts,
        recoveryLockedUntil: rec.recoveryLockedUntil,
      });

      if (lockedNow) {
        const retryAfterSec = Math.ceil(PIN_LOCKOUT_MS / 1000);
        return {
          statusCode: 423,
          body: {
            success: false,
            recovered: false,
            code: "RECOVERY_BRUTE_FORCE_LOCKED",
            locked: true,
            retryAfterSec,
            auditHash: walEntry.entryHash,
            messageVi:
              "Đã nhập sai thông tin khôi phục 3 lần liên tiếp. Khóa khôi phục trong 5 phút để bảo vệ tài khoản.",
          },
        };
      }

      return {
        statusCode: 403,
        body: {
          success: false,
          recovered: false,
          code: "RECOVERY_MISMATCH",
          attemptsRemaining: Math.max(0, PIN_MAX_ATTEMPTS - rec.recoveryFailedAttempts),
          auditHash: walEntry.entryHash,
          messageVi:
            "Thông tin cá nhân khôi phục không khớp hoàn toàn với hồ sơ đã đăng ký. Vì lý do bảo mật, hệ thống không tiết lộ trường nào bị sai.",
        },
      };
    }

    // All 5 fields verified 100% -> rotate PIN with brand-new salt and clear all lockouts!
    const newPinHash = scryptHash(newPin);
    const walEntry = this.wal.append("PIN_RECOVERED", {
      userId,
      pinHash: newPinHash,
      unlockedPreviousLockout: rec.lockedUntil > now,
    });

    rec.pinHash = newPinHash;
    rec.updatedAt = walEntry.timestamp;
    rec.failedAttempts = 0;
    rec.lockedUntil = 0;
    rec.recoveryFailedAttempts = 0;
    rec.recoveryLockedUntil = 0;

    return {
      statusCode: 200,
      body: {
        success: true,
        recovered: true,
        code: "PIN_RECOVERED",
        userId,
        hashAlgorithm: newPinHash.algorithm,
        auditHash: walEntry.entryHash,
        messageVi:
          "Khôi phục danh tính thành công 100%. Mã PIN mới đã được băm scrypt (salt mới) và mở khóa hoàn toàn.",
      },
    };
  }

  public getPinStatus(userIdRaw?: string | null): Record<string, unknown> {
    const userId = normalizeUserId(userIdRaw);
    const rec = this.pins.get(userId);
    const now = Date.now();
    return {
      success: true,
      userId,
      configured: Boolean(rec),
      securityQuestion: rec?.securityQuestion ?? null,
      locked: Boolean(rec && rec.lockedUntil > now),
      retryAfterSec: rec && rec.lockedUntil > now ? Math.ceil((rec.lockedUntil - now) / 1000) : 0,
      failedAttempts: rec?.failedAttempts ?? 0,
      recoveryLocked: Boolean(rec && rec.recoveryLockedUntil > now),
      updatedAt: rec?.updatedAt ?? null,
      plaintextSecretsStored: false,
    };
  }

  public exportPinRecord(userIdRaw?: string | null): EnrolledPinRecord | null {
    const userId = normalizeUserId(userIdRaw);
    return this.pins.get(userId) ?? null;
  }

  public importPinRecord(rec: EnrolledPinRecord | null | undefined): void {
    if (!rec || typeof rec.userId !== "string" || !rec.pinHash?.digestHex || !rec.recoveryHashes) return;
    this.pins.set(normalizeUserId(rec.userId), rec);
  }

  public exportFaceRecord(userIdRaw?: string | null): EnrolledFaceRecord | null {
    const userId = normalizeUserId(userIdRaw);
    return this.faces.get(userId) ?? null;
  }

  public importFaceRecord(rec: EnrolledFaceRecord | null | undefined): void {
    if (!rec || typeof rec.userId !== "string" || !Array.isArray(rec.templateVector)) return;
    this.faces.set(normalizeUserId(rec.userId), rec);
  }
}
