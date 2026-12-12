import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { isValidLuhn } from "../enterprise-suite/dlp-document-scanner";

/**
 * KÉT TOKEN HÓA PII HAI CHIỀU MÃ HÓA AES-256-GCM — ZERO-LEAK REVERSIBLE VAULT
 * Giải quyết bài toán Zero-Leak LLM Gateway tuân thủ Nghị định 13/2023/NĐ-CP:
 *  - POST /api/v1/defense/tokenize-pii   : Thay CCCD/SĐT/STK/Email/Thẻ bằng bí danh có cấu trúc
 *    (<PII_CCCD_1>, <PII_PHONE_1>, <PII_BANK_1>, <PII_EMAIL_1>, <PII_CARD_1>), mã hóa bảng ánh xạ
 *    trong RAM bằng AES-256-GCM + IV ngẫu nhiên, gắn vaultSessionId tự hủy sau TTL 5 phút.
 *  - POST /api/v1/defense/detokenize-pii : Chỉ giải mã hoàn nguyên cho đúng phiên & chủ sở hữu hợp lệ.
 */

export interface TokenizePiiRequest {
  text: string;
  ownerUserId?: string;
  ttlSeconds?: number; // mặc định 300s (5 phút)
}

export interface TokenizePiiResponse {
  vaultSessionId: string;
  tokenizedText: string;
  tokensIssued: number;
  tokenTypes: Record<string, number>;
  encryptionAlgorithm: "AES-256-GCM";
  expiresAt: string;
  ttlSeconds: number;
}

export interface DetokenizePiiRequest {
  vaultSessionId: string;
  text: string;
  ownerUserId?: string;
  consumeOnce?: boolean;
}

export interface DetokenizePiiResponse {
  vaultSessionId: string;
  restoredText: string;
  tokensRestored: number;
  expiresAt: string;
}

export type DetokenizeResult =
  | { ok: true; data: DetokenizePiiResponse }
  | { ok: false; statusCode: number; code: string; message: string };

interface EncryptedVaultRecord {
  vaultSessionId: string;
  ownerUserId: string | null;
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
  tokenCount: number;
  createdAtMs: number;
  expiresAtMs: number;
}

const DEFAULT_TTL_SEC = 300; // 5 phút
const MIN_TTL_SEC = 5;
const MAX_TTL_SEC = 1_800;
const MAX_VAULT_SESSIONS = 1_000;

// Khóa AES-256 (32 bytes) chỉ tồn tại trong RAM phiên chạy hoặc đọc từ biến môi trường (64 hex chars)
const VAULT_MASTER_KEY: Buffer = (() => {
  const envHex = process.env.PII_VAULT_KEY_HEX?.trim();
  if (envHex && /^[0-9a-fA-F]{64}$/.test(envHex)) {
    return Buffer.from(envHex, "hex");
  }
  return randomBytes(32);
})();

const encryptedVaultStore = new Map<string, EncryptedVaultRecord>();

function purgeExpiredVaultSessions(nowMs = Date.now()): void {
  for (const [id, rec] of encryptedVaultStore.entries()) {
    if (nowMs >= rec.expiresAtMs) {
      encryptedVaultStore.delete(id);
    }
  }
  while (encryptedVaultStore.size >= MAX_VAULT_SESSIONS) {
    const oldest = encryptedVaultStore.keys().next().value;
    if (oldest === undefined) break;
    encryptedVaultStore.delete(oldest);
  }
}

function encryptMappingAes256Gcm(mapping: Record<string, string>): {
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
} {
  const iv = randomBytes(12); // Chuẩn NIST SP 800-38D: 96-bit IV cho GCM
  const cipher = createCipheriv("aes-256-gcm", VAULT_MASTER_KEY, iv);
  const plaintext = Buffer.from(JSON.stringify(mapping), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString("hex"),
    authTagHex: authTag.toString("hex"),
    ciphertextHex: encrypted.toString("hex"),
  };
}

function decryptMappingAes256Gcm(record: EncryptedVaultRecord): Record<string, string> {
  const iv = Buffer.from(record.ivHex, "hex");
  const authTag = Buffer.from(record.authTagHex, "hex");
  const ciphertext = Buffer.from(record.ciphertextHex, "hex");
  const decipher = createDecipheriv("aes-256-gcm", VAULT_MASTER_KEY, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString("utf8")) as Record<string, string>;
}

const AMOUNT_UNIT_AFTER = /^\s*(?:đ|₫|vnđ|vnd|dong|đồng|k\b|nghìn|ngàn|triệu|tr\b|usd|\$)/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const VN_PHONE_PLUS84_RE = /(?<!\d)\+84(?:3|5|7|8|9)\d{8}\b/g;
const BANK_CONTEXT_RE =
  /(\b(?:stk|số tài khoản|so tai khoan|account[_\s-]?(?:no|number)?|bank[_\s-]?acc)\s*[:=#]?\s*)(\d{8,19})\b/gi;

export function tokenizePiiWithAesVault(request: TokenizePiiRequest): TokenizePiiResponse {
  const nowMs = Date.now();
  purgeExpiredVaultSessions(nowMs);

  const rawText = typeof request.text === "string" ? request.text : "";
  const ttlSeconds =
    typeof request.ttlSeconds === "number" && Number.isFinite(request.ttlSeconds)
      ? Math.min(MAX_TTL_SEC, Math.max(MIN_TTL_SEC, Math.round(request.ttlSeconds)))
      : DEFAULT_TTL_SEC;

  const valueToAlias = new Map<string, string>();
  const aliasToValue: Record<string, string> = {};
  const counters: Record<string, number> = {};

  const allocateAlias = (kind: "EMAIL" | "CARD" | "CCCD" | "PHONE" | "BANK", original: string): string => {
    const existing = valueToAlias.get(original);
    if (existing) return existing;
    const nextIdx = (counters[kind] ?? 0) + 1;
    counters[kind] = nextIdx;
    const alias = `<PII_${kind}_${nextIdx}>`;
    valueToAlias.set(original, alias);
    aliasToValue[alias] = original;
    return alias;
  };

  let working = rawText;

  // 1. Email
  working = working.replace(EMAIL_RE, (match) => allocateAlias("EMAIL", match));

  // 2. Thẻ tín dụng hợp lệ Luhn
  working = working.replace(CARD_CANDIDATE_RE, (match, offset: number) => {
    const digits = match.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return match;
    const after = working.slice(offset + match.length, offset + match.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return match;
    if (!isValidLuhn(digits)) return match;
    return allocateAlias("CARD", match);
  });

  // 3. Số tài khoản ngân hàng (có ngữ cảnh STK)
  working = working.replace(BANK_CONTEXT_RE, (_, prefix: string, acc: string) => {
    return `${prefix}${allocateAlias("BANK", acc)}`;
  });

  // 4. SĐT VN đầu +84
  working = working.replace(VN_PHONE_PLUS84_RE, (match) => allocateAlias("PHONE", match));

  // 5. CCCD 12 số, SĐT VN 10 số, hoặc STK còn lại (không đụng số tiền giao dịch)
  working = working.replace(/\b\d{8,19}\b/g, (run: string, offset: number) => {
    const after = working.slice(offset + run.length, offset + run.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return run;

    if (run.length === 12 && run.startsWith("0")) {
      return allocateAlias("CCCD", run);
    }
    if (run.length === 10 && /^0(?:3|5|7|8|9)\d{8}$/.test(run)) {
      return allocateAlias("PHONE", run);
    }
    if (run.length >= 8 && run.length <= 19) {
      return allocateAlias("BANK", run);
    }
    return run;
  });

  const vaultSessionId = `vault-${randomUUID()}`;
  const expiresAtMs = nowMs + ttlSeconds * 1000;
  const encrypted = encryptMappingAes256Gcm(aliasToValue);

  encryptedVaultStore.set(vaultSessionId, {
    vaultSessionId,
    ownerUserId: request.ownerUserId?.trim() || null,
    ivHex: encrypted.ivHex,
    authTagHex: encrypted.authTagHex,
    ciphertextHex: encrypted.ciphertextHex,
    tokenCount: Object.keys(aliasToValue).length,
    createdAtMs: nowMs,
    expiresAtMs,
  });

  return {
    vaultSessionId,
    tokenizedText: working,
    tokensIssued: Object.keys(aliasToValue).length,
    tokenTypes: { ...counters },
    encryptionAlgorithm: "AES-256-GCM",
    expiresAt: new Date(expiresAtMs).toISOString(),
    ttlSeconds,
  };
}

export function detokenizePiiFromAesVault(request: DetokenizePiiRequest): DetokenizeResult {
  const nowMs = Date.now();
  purgeExpiredVaultSessions(nowMs);

  const sessionId = request.vaultSessionId?.trim();
  if (!sessionId) {
    return {
      ok: false,
      statusCode: 400,
      code: "MISSING_VAULT_SESSION",
      message: "vaultSessionId is required to detokenize PII.",
    };
  }

  const record = encryptedVaultStore.get(sessionId);
  if (!record || nowMs >= record.expiresAtMs) {
    encryptedVaultStore.delete(sessionId);
    return {
      ok: false,
      statusCode: 404,
      code: "VAULT_SESSION_NOT_FOUND_OR_EXPIRED",
      message: `Vault session '${sessionId}' does not exist or has expired (TTL auto-purged).`,
    };
  }

  // Kiểm soát quyền truy cập phiên (chặn giải mã chéo giữa các nhân viên/phiên khác nhau)
  if (record.ownerUserId && record.ownerUserId !== (request.ownerUserId?.trim() || "")) {
    return {
      ok: false,
      statusCode: 403,
      code: "VAULT_ACCESS_DENIED",
      message: "Access denied: ownerUserId does not match the vault session owner.",
    };
  }

  let mapping: Record<string, string>;
  try {
    mapping = decryptMappingAes256Gcm(record);
  } catch {
    return {
      ok: false,
      statusCode: 500,
      code: "VAULT_DECRYPT_INTEGRITY_ERROR",
      message: "AES-256-GCM authentication tag verification failed.",
    };
  }

  const inputText = typeof request.text === "string" ? request.text : "";
  let tokensRestored = 0;
  const restoredText = inputText.replace(/<PII_[A-Z]+_\d+>/g, (alias) => {
    const original = mapping[alias];
    if (original !== undefined) {
      tokensRestored += 1;
      return original;
    }
    return alias;
  });

  if (request.consumeOnce) {
    encryptedVaultStore.delete(sessionId);
  }

  return {
    ok: true,
    data: {
      vaultSessionId: sessionId,
      restoredText,
      tokensRestored,
      expiresAt: new Date(record.expiresAtMs).toISOString(),
    },
  };
}

export function getActiveVaultSessionsCount(): number {
  purgeExpiredVaultSessions();
  return encryptedVaultStore.size;
}
