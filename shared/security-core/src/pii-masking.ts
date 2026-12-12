import type { PiiEntityMatch, PiiKind } from "../../../contracts/types";
import { sha256HexSync } from "./sha256";

/**
 * Che giấu dữ liệu cá nhân (PII Masking & Prompt Redaction) tuân thủ Nghị định 13/2023/NĐ-CP.
 * Kế thừa và mở rộng từ trustpay-ai/lib/security/pii-masking.ts & prompt-redaction.ts.
 * Hỗ trợ: CCCD (12 số), SĐT VN (10 số), STK Ngân hàng (6-19 số), Email, API Key/Secret.
 */

export function maskCccd(value: string): string {
  const digits = value.replace(/\D/g, "");
  if (digits.length !== 12) return value;
  return `${digits.slice(0, 3)}******${digits.slice(9)}`;
}

export function maskPhone(value: string): string {
  const digits = value.replace(/\D/g, "").replace(/^84(?=\d{9}$)/, "0");
  if (digits.length !== 10 || !digits.startsWith("0")) return value;
  return `${digits.slice(0, 3)}***${digits.slice(7)}`;
}

export function maskAccountNumber(value: string): string {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 6 || digits.length > 19) return value;
  const masked = "*".repeat(Math.max(1, digits.length - 5));
  return `${digits.slice(0, 2)}${masked}${digits.slice(digits.length - 3)}`;
}

export function maskEmail(email: string): string {
  const idx = email.indexOf("@");
  if (idx <= 1) return "***@***";
  return `${email.slice(0, 2)}***${email.slice(idx)}`;
}

const AMOUNT_UNIT_AFTER = /^\s*(?:(?:đ|vnđ|vnd|dong|đồng|k|nghìn|ngàn|triệu|tr|củ)(?![A-Za-zÀ-ỹ0-9])|₫)/i;
const BANK_CONTEXT_BEFORE = /(?:stk|số\s*tài\s*khoản|so\s*tai\s*khoan|tài\s*khoản|tai\s*khoan|bank[_\s-]?acc(?:ount)?|account(?:\s*(?:no|number))?)\s*[:=#-]?\s*$/i;
const PHONE_CONTEXT_BEFORE = /(?:sđt|sdt|điện\s*thoại|dien\s*thoai|di\s*động|di\s*dong|phone|mobile|tel|hotline)\s*[:=#-]?\s*$/i;
const CARD_CONTEXT_BEFORE = /(?:thẻ|the|card|visa|mastercard|napas)\s*[:=#-]?\s*$/i;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const API_KEY_RE = /\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g;

/** Số di động viết có dấu cách, chấm, gạch hoặc +84. Không nhận "84.912.345.678" vì đó có thể là số tiền. */
const VN_PHONE_WRITTEN_RE = /(?<![\dA-Za-z])(?:\+84[ .-]?|0)[35789]\d(?:[ .-]?\d){7}(?!\d)/g;

/** replace nhận cách viết gốc và số 10 chữ số bắt đầu bằng 0. Số viết liền được bỏ qua để luật theo ngữ cảnh xử lý. */
export function replaceWrittenVnPhones(text: string, replace: (original: string, local: string) => string): string {
  return text.replace(VN_PHONE_WRITTEN_RE, (match) => {
    if (/^\d+$/.test(match)) return match;
    const digits = match.replace(/\D/g, "");
    return replace(match, digits.startsWith("84") ? `0${digits.slice(2)}` : digits);
  });
}

/** Số thẻ viết cách nhóm: 4-4-4-4 (NAPAS có thể thêm 3 số) hoặc 4-6-5 của Amex. Số viết liền do luật theo ngữ cảnh xử lý. */
const GROUPED_CARD_RE = /(?<![\dA-Za-z])(?<!\d[.,-])(?:\d{4}([ .-])\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|3[47]\d{2}([ .-])\d{6}\2\d{5})(?![.,-]?\d)/g;

function isValidVnCccd(digits: string): boolean {
  if (digits.length !== 12 || !digits.startsWith("0")) return false;
  const provinceCode = Number(digits.slice(0, 3));
  return provinceCode >= 1 && provinceCode <= 96;
}

function isLikelyCardNumber(digits: string): boolean {
  if (digits.length !== 16) return false;
  return /^(?:4\d{15}|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|35(?:2[89]|[3-8]\d)\d{12}|6(?:011|5\d{2}|2\d{2})\d{12}|9704\d{12})$/.test(digits);
}

export interface RedactionOutput {
  sanitizedText: string;
  entities: PiiEntityMatch[];
}

export function redactPiiForLlm(input: string | null | undefined): RedactionOutput {
  const raw = input ?? "";
  if (!raw) return { sanitizedText: "", entities: [] };

  const tally = new Map<string, PiiEntityMatch>();
  const record = (kind: PiiKind, maskedValue: string) => {
    const key = `${kind}:${maskedValue}`;
    const existing = tally.get(key);
    if (existing) existing.count += 1;
    else tally.set(key, { kind, maskedValue, count: 1 });
  };

  // 1. Che API Keys / Cloud Secrets trước tiên
  let working = raw.replace(API_KEY_RE, (match) => {
    const masked = `${match.slice(0, 4)}***REDACTED_KEY***`;
    record("API_KEY", masked);
    return masked;
  });

  // 2. Che Email
  working = working.replace(EMAIL_RE, (match) => {
    const masked = maskEmail(match);
    record("EMAIL", masked);
    return masked;
  });

  working = working.replace(GROUPED_CARD_RE, (match, _sep1: string, _sep2: string, offset: number) => {
    const digits = match.replace(/\D/g, "");
    const known = digits.length === 15 || isLikelyCardNumber(digits.slice(0, 16));
    if (!known && !CARD_CONTEXT_BEFORE.test(working.slice(Math.max(0, offset - 28), offset))) return match;
    const masked = `${digits.slice(0, 4)}${"*".repeat(digits.length - 8)}${digits.slice(-4)}`;
    record("CARD_NUMBER", masked);
    return masked;
  });

  working = replaceWrittenVnPhones(working, (_original, local) => {
    const masked = maskPhone(local);
    record("PHONE", masked);
    return masked;
  });

  // 3. Che CCCD / SĐT / STK nhưng giữ nguyên số tiền giao dịch
  working = working.replace(/\d{6,}/g, (run: string, offset: number) => {
    const after = working.slice(offset + run.length, offset + run.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return run;

    const before = working.slice(Math.max(0, offset - 28), offset);
    const hasBankCtx = BANK_CONTEXT_BEFORE.test(before);
    const hasPhoneCtx = PHONE_CONTEXT_BEFORE.test(before);
    const hasCardCtx = CARD_CONTEXT_BEFORE.test(before);

    if (hasBankCtx && run.length >= 6 && run.length <= 19) {
      const masked = maskAccountNumber(run);
      record("BANK_ACCOUNT", masked);
      return masked;
    }
    if (run.length === 12 && isValidVnCccd(run)) {
      const masked = maskCccd(run);
      record("CCCD", masked);
      return masked;
    }
    if (
      run.length === 10 &&
      (/^0(?:3|5|7|8|9)\d{8}$/.test(run) || /^0600000\d{3}$/.test(run) || (hasPhoneCtx && run.startsWith("0")))
    ) {
      const masked = maskPhone(run);
      record("PHONE", masked);
      return masked;
    }
    if (run.length === 16 && (isLikelyCardNumber(run) || hasCardCtx)) {
      const masked = `${run.slice(0, 4)}********${run.slice(12)}`;
      record("CARD_NUMBER", masked);
      return masked;
    }
    if (run.length <= 19) {
      const masked = maskAccountNumber(run);
      record("BANK_ACCOUNT", masked);
      return masked;
    }
    return run;
  });

  return {
    sanitizedText: working,
    entities: Array.from(tally.values()),
  };
}

export function hashSensitivePayload(text: string): string {
  return sha256HexSync(text);
}
