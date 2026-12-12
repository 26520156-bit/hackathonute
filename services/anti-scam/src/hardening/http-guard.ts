import { createHash } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { isIP } from "node:net";
import { HttpSecurityError, isOriginAllowed } from "@hackathon/security-core";

const LOOPBACK = ["127.0.0.1", "::1", "::ffff:127.0.0.1"];

const listFromEnv = (name: string): string[] =>
  (process.env[name] ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);

const headerOf = (req: IncomingMessage, name: string): string | undefined => {
  const value = req.headers[name];
  return (Array.isArray(value) ? value[0] : value)?.trim();
};

/** `new URL("//")` ném lỗi: để lọt ra khỏi handler async là cả tiến trình dừng. */
export function parseRequestUrl(rawUrl: string | undefined): URL {
  const raw = rawUrl ?? "/";
  if (raw.startsWith("/") && !raw.startsWith("//") && raw.length <= 2048) {
    try {
      return new URL(raw, "http://localhost");
    } catch {
      // Rơi xuống lỗi 400 bên dưới.
    }
  }
  throw new HttpSecurityError(400, "INVALID_URL", "Đường dẫn yêu cầu không hợp lệ.");
}

/**
 * Địa chỉ dùng để giới hạn tốc độ. Header X-Forwarded-For do client tự viết, nên chỉ đọc khi kết nối đến từ
 * proxy đã khai trong TRUSTED_PROXY_IPS (mặc định: loopback ở máy dev, không ai ở production).
 * Trên Vercel, cổng api/index.ts gọi thẳng trong tiến trình với địa chỉ 127.0.0.1, và Vercel luôn ghi đè header này bằng IP thật.
 */
export function clientIpOf(req: IncomingMessage): string {
  const peer = req.socket.remoteAddress ?? "unknown";
  const configured = listFromEnv("TRUSTED_PROXY_IPS");
  const trustLoopback = process.env.NODE_ENV !== "production" || process.env.VERCEL === "1";
  const trusted = configured.length > 0 ? configured : trustLoopback ? LOOPBACK : [];
  if (!trusted.includes(peer.toLowerCase())) return peer;

  const cfIp = process.env.TRUST_CF_HEADERS === "1" ? headerOf(req, "cf-connecting-ip") : undefined;
  // Phần tử cuối do chính proxy của mình ghi; các phần tử đứng trước là lời khai của client.
  const forwarded = cfIp ?? headerOf(req, "x-forwarded-for")?.split(",").at(-1)?.trim();
  return forwarded && isIP(forwarded) ? forwarded : peer;
}

/** Trang do chính service này phục vụ (/mobile, /docs, /sdk/demo-bank) có Origin trùng Host. */
function isOwnPage(req: IncomingMessage, origin: string): boolean {
  const host = headerOf(req, "host")?.toLowerCase();
  if (!host || (origin !== `http://${host}` && origin !== `https://${host}`)) return false;
  // Chỉ nhận tên máy đã biết: nếu không, tên miền của kẻ tấn công trỏ về 127.0.0.1 (DNS rebinding) cũng "trùng Host".
  const hostname = host.replace(/:\d+$/, "");
  return ["localhost", "127.0.0.1", "[::1]", ...listFromEnv("ALLOWED_HOSTS")].includes(hostname);
}

/** Trang web lạ không được bắt trình duyệt của nạn nhân gọi các thao tác ghi, ví dụ khóa khẩn cấp tài khoản. */
export function assertTrustedWrite(req: IncomingMessage): void {
  const origin = headerOf(req, "origin")?.toLowerCase();
  if (!origin || req.method === "GET" || req.method === "HEAD") return; // gọi giữa các service không có Origin
  if (!isOriginAllowed(origin) && !isOwnPage(req, origin)) {
    throw new HttpSecurityError(403, "CORS_ORIGIN_FORBIDDEN", "Origin không được phép theo chính sách CORS.");
  }
  if (!/^application\/json\b/i.test(headerOf(req, "content-type") ?? "")) {
    throw new HttpSecurityError(415, "UNSUPPORTED_MEDIA_TYPE", "Yêu cầu từ trình duyệt phải có content-type application/json.");
  }
}

/** CSP riêng cho từng trang HTML: chỉ chạy đúng các đoạn script có trong trang, không cần 'unsafe-inline'. */
export function htmlHeaders(html: string, base: Record<string, string>): Record<string, string> {
  // Trình duyệt đổi CRLF thành LF trước khi băm, nên ta cũng phải đổi (git trên Windows lưu tệp với CRLF).
  const hashes = [...html.replaceAll("\r\n", "\n").matchAll(/<script>([\s\S]*?)<\/script>/g)].map(
    ([, code]) => `'sha256-${createHash("sha256").update(code).digest("base64")}'`,
  );
  return {
    ...base,
    "content-type": "text/html; charset=utf-8",
    "Content-Security-Policy": [
      "default-src 'self'",
      `script-src 'self' ${hashes.join(" ")}`.trim(),
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: blob:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join("; "),
  };
}
