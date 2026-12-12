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
  const digits = value.replace(/\D/g, "");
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
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const API_KEY_RE = /\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g;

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

  // 3. Che CCCD / SĐT / STK nhưng giữ nguyên số tiền giao dịch
  working = working.replace(/\d{6,}/g, (run: string, offset: number) => {
    const after = working.slice(offset + run.length, offset + run.length + 8);
    if (AMOUNT_UNIT_AFTER.test(after)) return run;

    if (run.length === 12) {
      const masked = maskCccd(run);
      record("CCCD", masked);
      return masked;
    }
    if (run.length === 10 && run.startsWith("0")) {
      const masked = maskPhone(run);
      record("PHONE", masked);
      return masked;
    }
    if (run.length === 16) {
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
