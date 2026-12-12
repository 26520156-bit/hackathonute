import { createHash, createHmac } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { redactPiiForLlm } from "./pii-masking";
import { timingSafeStringEqual } from "./service-auth";

/**
 * Bộ tiện ích Hardening HTTP dùng chung toàn Monorepo (@hackathon/security-core):
 *  - parseJsonObjectBody() : Chặn JSON null / primitive / array (vá ADV-M2-01, ADV-M3-01, ADV-M4-01) & Prototype Pollution
 *  - readLimitedBody()     : Cắt luồng đọc ngay khi vượt ngưỡng (1MB JSON / 6MB ảnh) -> HTTP 413
 *  - validateUploadMagicBytes() : Kiểm định Magic Bytes thật (JPEG/PNG/WebP/PDF) chặn .svg/.html/.exe/.sh/.js giả đuôi .png
 *  - logStructuredSecurityEvent(): Ghi log JSON có cấu trúc, tự ẩn PII & không bao giờ in secret/PIN/stack
 *  - buildSafeClientError() : Chuẩn hóa lỗi trả client, tuyệt đối không lộ stack trace hay đường dẫn ổ đĩa
 */

export class HttpSecurityError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "HttpSecurityError";
  }
}

const POISONED_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function stripPrototypePollution(value: unknown, depth = 0): unknown {
  if (depth > 16 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripPrototypePollution(item, depth + 1));
  }
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (POISONED_KEYS.has(k)) continue;
    clean[k] = stripPrototypePollution(v, depth + 1);
  }
  return clean;
}

/**
 * Đọc request body với giới hạn byte cứng chống DoS tràn RAM.
 * Vượt ngưỡng lập tức ném HttpSecurityError(413, "PAYLOAD_TOO_LARGE").
 */
export async function readLimitedBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<string> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string") {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.resume();
      throw new HttpSecurityError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${Math.round(maxBytes / 1024)}KB limit.`,
      );
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      req.resume();
      throw new HttpSecurityError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${Math.round(maxBytes / 1024)}KB limit.`,
      );
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Parse JSON nghiêm ngặt: chỉ chấp nhận JSON Object thuần (chặn null, array, primitive)
 * và loại bỏ các khóa Prototype Pollution (__proto__, constructor, prototype).
 */
export function parseJsonObjectBody<T extends object = Record<string, unknown>>(
  rawBody: string,
): T {
  const trimmed = rawBody.trim();
  if (!trimmed) return {} as T;

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new HttpSecurityError(400, "INVALID_JSON", "Request body must be valid JSON.");
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpSecurityError(
      400,
      "INVALID_JSON_OBJECT",
      "Request body must be a JSON object (null, arrays, and primitives are rejected).",
    );
  }

  return stripPrototypePollution(parsed) as T;
}

export type VerifiedMediaKind = "image/jpeg" | "image/png" | "image/webp" | "application/pdf";

export type UploadMagicValidationResult =
  | { ok: true; detectedMime: VerifiedMediaKind | null; byteLength: number }
  | { ok: false; statusCode: 400 | 415; code: string; message: string };

const BLOCKED_EXTENSIONS_RE = /\.(html?|xhtml|svgz?|exe|dll|bat|cmd|sh|bash|zsh|ps1|vbs|js|mjs|cjs|jsx|ts|tsx|php|jsp|asp|aspx|jar|msi|scr|com|pif|hta)$/i;
const BLOCKED_MIME_RE = /(text\/html|image\/svg|application\/javascript|text\/javascript|application\/x-msdownload|application\/x-sh|application\/x-executable|application\/x-httpd-php)/i;
const ALLOWED_MIME_SET = new Set(["image/jpeg", "image/jpg", "image/png", "image/webp", "application/pdf"]);

function detectMagicBytes(buf: Buffer): VerifiedMediaKind | null {
  if (buf.length < 4) return null;
  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A (chấp nhận 4 byte đầu 89 50 4E 47)
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return "image/png";
  }
  // WebP: RIFF....WEBP
  if (
    buf.length >= 12 &&
    buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
    buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50
  ) {
    return "image/webp";
  }
  // PDF: %PDF (25 50 44 46)
  if (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) {
    return "application/pdf";
  }
  return null;
}

function containsDangerousActiveHeader(buf: Buffer): string | null {
  // Windows PE/EXE (MZ)
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return "PE/EXE executable signature (MZ)";
  // Linux ELF
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return "ELF binary executable signature";
  }
  const headText = buf.subarray(0, Math.min(buf.length, 512)).toString("utf8").trimStart().toLowerCase();
  if (headText.startsWith("#!/")) return "Shell script shebang (#!/)";
  if (headText.includes("<svg") || headText.includes("<html") || headText.includes("<!doctype html")) {
    return "HTML/SVG active markup payload";
  }
  if (headText.includes("<script") || headText.includes("<?php") || headText.includes("javascript:")) {
    return "Embedded script payload";
  }
  return null;
}

/**
 * Kiểm định file upload theo cả phần mở rộng, MIME khai báo và Magic Bytes thực tế.
 * Chỉ chấp nhận JPEG (FF D8 FF), PNG (89 50 4E 47), WebP (RIFF..WEBP), PDF (25 50 44 46).
 * Chặn cứng .html, .svg, .exe, .sh, .js kể cả khi đổi đuôi thành .png/.jpg!
 */
export function validateUploadMagicBytes(params: {
  base64?: string;
  mimeType?: string;
  fileName?: string;
  allowEmpty?: boolean;
}): UploadMagicValidationResult {
  const fileName = (params.fileName ?? "").trim();
  const declaredMime = (params.mimeType ?? "").trim().toLowerCase();

  if (fileName && BLOCKED_EXTENSIONS_RE.test(fileName)) {
    return {
      ok: false,
      statusCode: 415,
      code: "UNSUPPORTED_MEDIA_TYPE",
      message: `Định dạng tệp bị cấm vì lý do bảo mật (${fileName.slice(-24)}). Chỉ cho phép JPEG, PNG, WebP hoặc PDF.`,
    };
  }

  if (declaredMime && (BLOCKED_MIME_RE.test(declaredMime) || !ALLOWED_MIME_SET.has(declaredMime))) {
    return {
      ok: false,
      statusCode: 415,
      code: "UNSUPPORTED_MEDIA_TYPE",
      message: `MIME type '${declaredMime.slice(0, 40)}' không được phép. Chỉ chấp nhận image/jpeg, image/png, image/webp, application/pdf.`,
    };
  }

  const rawB64 = (params.base64 ?? "").trim();
  if (!rawB64) {
    if (params.allowEmpty) return { ok: true, detectedMime: null, byteLength: 0 };
    return {
      ok: false,
      statusCode: 400,
      code: "EMPTY_UPLOAD_PAYLOAD",
      message: "Thiếu nội dung tệp upload (imageBase64).",
    };
  }

  // Kiểm tra tiền tố data URI nếu có (chặn data:image/svg+xml hoặc data:text/html)
  const dataUriMatch = rawB64.match(/^data:([^;]+);base64,/i);
  if (dataUriMatch) {
    const uriMime = dataUriMatch[1].trim().toLowerCase();
    if (BLOCKED_MIME_RE.test(uriMime) || !ALLOWED_MIME_SET.has(uriMime)) {
      return {
        ok: false,
        statusCode: 415,
        code: "UNSUPPORTED_MEDIA_TYPE",
        message: `Data URI MIME '${uriMime.slice(0, 40)}' không được phép.`,
      };
    }
  }

  const cleaned = rawB64.replace(/^data:[^;]+;base64,/i, "").replace(/\s+/g, "");
  let buf: Buffer;
  try {
    buf = Buffer.from(cleaned, "base64");
  } catch {
    return {
      ok: false,
      statusCode: 400,
      code: "INVALID_BASE64",
      message: "Chuỗi Base64 của tệp upload không hợp lệ.",
    };
  }

  const activeThreat = containsDangerousActiveHeader(buf);
  if (activeThreat) {
    return {
      ok: false,
      statusCode: 415,
      code: "SPOOFED_MALICIOUS_UPLOAD",
      message: `Tệp upload bị từ chối: phát hiện ${activeThreat} giả mạo định dạng ảnh/tài liệu.`,
    };
  }

  const detectedMime = detectMagicBytes(buf);
  if (!detectedMime) {
    return {
      ok: false,
      statusCode: 415,
      code: "INVALID_MAGIC_BYTES",
      message: "Magic Bytes tệp không khớp chuẩn JPEG (FF D8 FF), PNG (89 50 4E 47), WebP (RIFF..WEBP) hoặc PDF (%PDF).",
    };
  }

  return { ok: true, detectedMime, byteLength: buf.length };
}

const SENSITIVE_LOG_KEY_RE = /(pin|password|passwd|secret|token|apikey|api_key|authorization|cookie|privatekey|stack)/i;

/**
 * Structured JSON Security Logger — tự động lọc khóa nhạy cảm & che PII theo Nghị định 13/2023.
 */
export function logStructuredSecurityEvent(
  level: "INFO" | "WARN" | "ERROR",
  service: string,
  event: string,
  fields: Record<string, string | number | boolean | null | undefined> = {},
): void {
  const safeFields: Record<string, string | number | boolean | null> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    if (SENSITIVE_LOG_KEY_RE.test(k)) {
      safeFields[k] = "[REDACTED]";
    } else if (typeof v === "string") {
      safeFields[k] = redactPiiForLlm(v).sanitizedText.slice(0, 240);
    } else {
      safeFields[k] = v;
    }
  }

  const record = {
    timestamp: new Date().toISOString(),
    level,
    service,
    event,
    ...safeFields,
  };
  const line = JSON.stringify(record);
  if (level === "ERROR") process.stderr.write(`${line}\n`);
  else process.stdout.write(`${line}\n`);
}

/**
 * Chuẩn hóa lỗi an toàn trả cho client — KHÔNG BAO GIỜ lộ stack trace, đường dẫn ổ đĩa hay lỗi hệ thống.
 */
export function buildSafeClientError(err: unknown): {
  statusCode: number;
  code: string;
  message: string;
} {
  if (err instanceof HttpSecurityError) {
    return { statusCode: err.statusCode, code: err.code, message: err.message };
  }
  if (err instanceof SyntaxError) {
    return {
      statusCode: 400,
      code: "INVALID_JSON",
      message: "Request body is not valid JSON.",
    };
  }
  if (err instanceof Error && err.message === "PAYLOAD_TOO_LARGE") {
    return {
      statusCode: 413,
      code: "PAYLOAD_TOO_LARGE",
      message: "Request payload exceeds server limit.",
    };
  }
  return {
    statusCode: 500,
    code: "INTERNAL_ERROR",
    message: "An internal server error occurred. Please contact support with your requestId.",
  };
}

function getStateCookieSigningKey(scope: string): Buffer {
  const seed = `${process.env.SESSION_SECRET || "hackathon-2026-hmac"}::${process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL"}::${process.env.INTEL_HASH_PEPPER || "hackathon2026-demo-pepper-secret"}::${scope}`;
  return createHash("sha256").update(seed).digest();
}

/**
 * Parse HTTP Cookie header into a key/value map safely.
 */
export function parseCookieHeader(cookieHeader: string | string[] | undefined): Record<string, string> {
  const raw = Array.isArray(cookieHeader) ? cookieHeader.join("; ") : cookieHeader ?? "";
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

/**
 * Sign compact JSON state into an HMAC-SHA256 base64url token for stateless serverless persistence.
 */
export function signCookieState(scope: string, data: unknown, ttlMs = 24 * 60 * 60_000): string {
  const envelope = { exp: Date.now() + ttlMs, data };
  const payload = Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url");
  const sig = createHmac("sha256", getStateCookieSigningKey(scope)).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

/**
 * Verify and decode an HMAC-SHA256 signed state cookie token.
 */
export function verifyCookieState<T>(scope: string, token: string | null | undefined): T | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;
  const expected = createHmac("sha256", getStateCookieSigningKey(scope)).update(payload).digest("base64url");
  if (!timingSafeStringEqual(sig, expected)) return null;
  try {
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      exp?: number;
      data?: T;
    };
    if (typeof decoded.exp !== "number" || decoded.exp <= Date.now()) return null;
    return decoded.data ?? null;
  } catch {
    return null;
  }
}

/**
 * Build a hardened HttpOnly SameSite=Lax Set-Cookie header value.
 */
export function buildStateCookieHeader(name: string, value: string, maxAgeSec = 86400): string {
  const secure = process.env.VERCEL === "1" ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure}`;
}
