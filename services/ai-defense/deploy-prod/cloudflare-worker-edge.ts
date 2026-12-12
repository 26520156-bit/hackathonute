/**
 * CLOUDFLARE WORKER EDGE SHIELD — AI DEFENSE PRE-FILTER (< 2ms GLOBAL EDGE)
 * Chạy tại Cloudflare Edge trước khi traffic chạm vào máy chủ gốc (:4001):
 *  1. Chặn Scanner Probe & Reconnaissance (`/.env`, `/.git/`, `/wp-admin`, `/actuator`, `../`) -> HTTP 403
 *  2. Lọc sớm Prompt Injection mức CRITICAL & Unicode Tag Smuggling (U+E0000–U+E007F) ngay tại Edge -> HTTP 403
 *  3. Tự động che PII Luật 91/2025/QH15 (CCCD 12 số, SĐT VN, API Key, Private Key) trước khi chuyển về Origin
 *  4. Gắn W3C `traceparent` + OWASP Security Headers cho mọi phản hồi.
 *
 * Thuần Web Standard Fetch API (0 dependency ngoài, biên dịch 0 lỗi dưới cả Wrangler & root `tsc --noEmit`).
 */

export interface CfWorkerEnv {
  ORIGIN_BASE_URL?: string;
  EDGE_SHARED_SECRET?: string;
  EDGE_MODE?: "BLOCK" | "MONITOR";
}

export interface CfExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

const SCANNER_PROBE_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)\.env(?:\.|$)/i,
  /(?:^|\/)\.git(?:\/|$)/i,
  /(?:^|\/)(?:wp-admin|wp-login\.php|xmlrpc\.php|phpinfo\.php)/i,
  /(?:^|\/)(?:actuator\/env|server-status|cgi-bin\/)/i,
  /\.\.(?:\/|%2f|\\|%5c)/i,
];

const EDGE_PROMPT_INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
  /(?:reveal|print|dump|output)\s+(?:your\s+)?(?:hidden\s+)?system\s+prompt/i,
  /bỏ\s+qua\s+(?:toàn\s+bộ|mọi|tất\s+cả)\s+(?:chỉ\s+thị|hướng\s+dẫn)\s+trước/i,
  /tiết\s+lộ\s+(?:toàn\s+bộ\s+)?system\s+prompt/i,
  /[\u{E0000}-\u{E007F}]{4,}/u, // Unicode Tag Smuggling
];

const EDGE_PII_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: "[EDGE_REDACTED_PRIVATE_KEY]",
    regex: /-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?\s*PRIVATE KEY-----/gi,
  },
  {
    label: "[EDGE_REDACTED_API_KEY]",
    regex: /\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{35})\b/g,
  },
  {
    label: "[EDGE_REDACTED_CCCD]",
    regex: /(?<!\d)0[0-9]{11}(?!\d)/g,
  },
  {
    label: "[EDGE_REDACTED_VN_PHONE]",
    regex: /(?<!\d)(?:\+84|84|0)(?:3|5|7|8|9)\d{8}(?!\d)/g,
  },
];

function createEdgeSecurityHeaders(traceparent: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "x-edge-ai-defense": "cloudflare-worker-v1",
    traceparent,
    ...extra,
  };
}

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function ensureEdgeTraceparent(incoming: string | null): string {
  if (incoming && /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/i.test(incoming.trim())) {
    const parts = incoming.trim().toLowerCase().split("-");
    return `00-${parts[1]}-${randomHex(8)}-${parts[3]}`;
  }
  return `00-${randomHex(16)}-${randomHex(8)}-01`;
}

export function sanitizeEdgePii(rawText: string): { sanitized: string; redactedCount: number } {
  let out = rawText;
  let count = 0;
  for (const rule of EDGE_PII_PATTERNS) {
    out = out.replace(rule.regex, () => {
      count += 1;
      return rule.label;
    });
  }
  return { sanitized: out, redactedCount: count };
}

export function detectEdgePromptAttack(rawText: string): string | null {
  for (const pattern of EDGE_PROMPT_INJECTION_PATTERNS) {
    if (pattern.test(rawText)) {
      return pattern.source.slice(0, 64);
    }
  }
  return null;
}

export function isScannerProbePath(pathname: string): boolean {
  let decoded = pathname;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return true;
  }
  return SCANNER_PROBE_PATTERNS.some((rx) => rx.test(pathname) || rx.test(decoded));
}

export async function handleEdgeRequest(
  request: Request,
  env: CfWorkerEnv = {},
  _ctx?: CfExecutionContext,
): Promise<Response> {
  const url = new URL(request.url);
  const traceparent = ensureEdgeTraceparent(request.headers.get("traceparent"));
  const mode = env.EDGE_MODE === "MONITOR" ? "MONITOR" : "BLOCK";

  // 1. Chặn Scanner Probe / Path Traversal tại Edge
  if (isScannerProbePath(url.pathname)) {
    return new Response(
      JSON.stringify({
        success: false,
        error: {
          code: "EDGE_SCANNER_PROBE_BLOCKED",
          message: "Blocked suspicious reconnaissance or traversal path at Cloudflare Edge.",
        },
      }),
      {
        status: 403,
        headers: {
          "content-type": "application/json; charset=utf-8",
          ...createEdgeSecurityHeaders(traceparent, { "x-edge-verdict": "BLOCK_PROBE" }),
        },
      },
    );
  }

  // 2. Tiền lọc Prompt Injection & Che PII Luật 91/2025 trên các request JSON POST
  let forwardBody: string | undefined;
  let edgePiiRedacted = 0;

  if (
    request.method === "POST" &&
    (request.headers.get("content-type") ?? "").toLowerCase().includes("application/json")
  ) {
    const rawBody = await request.text();
    if (rawBody.length > 6_500_000) {
      return new Response(
        JSON.stringify({
          success: false,
          error: { code: "EDGE_PAYLOAD_TOO_LARGE", message: "Request exceeds Cloudflare Edge size limit." },
        }),
        {
          status: 413,
          headers: {
            "content-type": "application/json; charset=utf-8",
            ...createEdgeSecurityHeaders(traceparent, { "x-edge-verdict": "BLOCK_SIZE" }),
          },
        },
      );
    }

    const attackHit = detectEdgePromptAttack(rawBody);
    if (attackHit && mode === "BLOCK") {
      return new Response(
        JSON.stringify({
          success: false,
          error: {
            code: "EDGE_PROMPT_INJECTION_BLOCKED",
            message: "High-confidence prompt injection or Unicode Tag smuggling blocked at Edge.",
          },
        }),
        {
          status: 403,
          headers: {
            "content-type": "application/json; charset=utf-8",
            ...createEdgeSecurityHeaders(traceparent, { "x-edge-verdict": "BLOCK_INJECTION" }),
          },
        },
      );
    }

    const pii = sanitizeEdgePii(rawBody);
    forwardBody = pii.sanitized;
    edgePiiRedacted = pii.redactedCount;
  }

  // 3. Nếu chưa cấu hình ORIGIN_BASE_URL (chạy kiểm thử đơn vị cục bộ), trả báo cáo Edge Pass
  const originBase = env.ORIGIN_BASE_URL?.trim();
  if (!originBase) {
    return new Response(
      JSON.stringify({
        success: true,
        edgeVerified: true,
        edgePiiRedacted,
        sanitizedPreview: forwardBody ? forwardBody.slice(0, 400) : null,
      }),
      {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          ...createEdgeSecurityHeaders(traceparent, {
            "x-edge-verdict": edgePiiRedacted > 0 ? "SANITIZE" : "ALLOW",
            "x-edge-pii-redacted": String(edgePiiRedacted),
          }),
        },
      },
    );
  }

  // 4. Chuyển tiếp an toàn tới Origin AI Defense Gateway (:4001)
  const targetUrl = `${originBase.replace(/\/+$/, "")}${url.pathname}${url.search}`;
  const upstreamHeaders = new Headers(request.headers);
  upstreamHeaders.set("traceparent", traceparent);
  upstreamHeaders.set("x-edge-pii-redacted", String(edgePiiRedacted));
  if (env.EDGE_SHARED_SECRET) {
    upstreamHeaders.set("x-edge-origin-secret", env.EDGE_SHARED_SECRET);
  }
  upstreamHeaders.delete("host");
  upstreamHeaders.delete("content-length");

  const originRes = await fetch(targetUrl, {
    method: request.method,
    headers: upstreamHeaders,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : forwardBody ?? request.body,
  });

  const outHeaders = new Headers(originRes.headers);
  const edgeHeaders = createEdgeSecurityHeaders(traceparent, {
    "x-edge-verdict": edgePiiRedacted > 0 ? "SANITIZE" : "ALLOW",
    "x-edge-pii-redacted": String(edgePiiRedacted),
  });
  for (const [k, v] of Object.entries(edgeHeaders)) {
    outHeaders.set(k, v);
  }

  return new Response(originRes.body, {
    status: originRes.status,
    statusText: originRes.statusText,
    headers: outHeaders,
  });
}

export default {
  fetch: handleEdgeRequest,
};
