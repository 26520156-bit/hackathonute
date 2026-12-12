/**
 * Sliding-Window Rate Limiter & Edge Scanner/Bot Protection.
 * Kế thừa từ trustpay-ai/lib/security/rate-limit.ts, cloudflare.ts & proxy.ts.
 */

export interface RateLimitConfig {
  bucket: string;
  limit: number;
  windowMs?: number;
}

export interface RateLimitVerdict {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSec: number;
}

const DEFAULT_WINDOW_MS = 60_000;
const MAX_BUCKETS = 2_000;
const store = new Map<string, number[]>();

const SCANNER_PROBE_PATTERNS: readonly RegExp[] = [
  /^\/\.env(?:\.|$|\/)/i,
  /^\/\.git(?:\/|$)/i,
  /^\/\.aws(?:\/|$)/i,
  /^\/\.ssh(?:\/|$)/i,
  /^\/wp-admin(?:\/|$)/i,
  /^\/wp-login\.php$/i,
  /^\/phpmyadmin(?:\/|$)/i,
  /^\/vendor\/phpunit(?:\/|$)/i,
  /^\/actuator(?:\/|$)/i,
];

export function isScannerProbePath(pathname: string): boolean {
  const normalized = pathname.trim();
  if (!normalized || normalized.startsWith("/.well-known/")) return false;
  return SCANNER_PROBE_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function getRealClientIp(headers: Headers | Record<string, string | string[] | undefined>): string | null {
  const read = (name: string): string | undefined => {
    if (headers instanceof Headers) return headers.get(name) ?? undefined;
    const val = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(val) ? val[0] : val;
  };

  if (process.env.TRUST_CF_HEADERS === "1") {
    const cfIp = read("cf-connecting-ip")?.trim();
    if (cfIp) return cfIp.slice(0, 64);
  }
  const xff = read("x-forwarded-for")?.split(",")[0]?.trim();
  if (xff) return xff.slice(0, 64);
  const realIp = read("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 64);
  return null;
}

export function checkRateLimit(
  clientIp: string | null,
  config: RateLimitConfig,
  nowMs: number = Date.now(),
): RateLimitVerdict {
  const windowMs = config.windowMs ?? DEFAULT_WINDOW_MS;
  if (!clientIp) {
    return { allowed: true, limit: config.limit, remaining: config.limit, retryAfterSec: 0 };
  }

  const key = `${config.bucket}:${clientIp}`;
  const cutoff = nowMs - windowMs;
  const existing = (store.get(key) ?? []).filter((ts) => ts > cutoff);

  if (existing.length >= config.limit) {
    const oldest = existing[0] ?? nowMs;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
    store.set(key, existing);
    return { allowed: false, limit: config.limit, remaining: 0, retryAfterSec };
  }

  existing.push(nowMs);
  if (!store.has(key) && store.size >= MAX_BUCKETS) {
    const oldestKey = store.keys().next().value;
    if (oldestKey !== undefined) store.delete(oldestKey);
  }
  store.set(key, existing);

  return {
    allowed: true,
    limit: config.limit,
    remaining: Math.max(0, config.limit - existing.length),
    retryAfterSec: 0,
  };
}

export const OWASP_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cache-Control": "no-store",
};
