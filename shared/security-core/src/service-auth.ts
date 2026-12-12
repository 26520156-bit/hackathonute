import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

/**
 * Xác thực nội bộ giữa các Microservices & Phiên Dashboard (HMAC-SHA256 Constant-Time).
 * Kế thừa từ trustpay-ai/vibesquad-v2/server/auth.ts.
 */

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

function getSigningKey(): Buffer {
  const material = `${process.env.TEAM_PASSCODE || "HACKATHON2026"}::${process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL"}::${process.env.SESSION_SECRET || "hackathon-2026-hmac"}`;
  return createHash("sha256").update(material).digest();
}

export function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function verifyInternalServiceToken(candidate: string | null | undefined): boolean {
  const expected = (process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL").trim();
  if (!candidate) return false;
  return timingSafeStringEqual(candidate.trim(), expected);
}

export function issueSessionToken(role: "enterprise-admin" | "citizen" = "enterprise-admin"): {
  token: string;
  expiresAt: string;
} {
  const exp = Date.now() + SESSION_TTL_MS;
  const nonce = randomBytes(12).toString("hex");
  const payload = Buffer.from(JSON.stringify({ exp, nonce, role }), "utf8").toString("base64url");
  const sig = createHmac("sha256", getSigningKey()).update(payload).digest("base64url");
  return {
    token: `${payload}.${sig}`,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifySessionToken(token: string | null | undefined): {
  valid: boolean;
  role?: string;
  expiresAt?: string;
} {
  if (!token) return { valid: false };
  const parts = token.trim().split(".");
  if (parts.length !== 2) return { valid: false };
  const [payload, providedSig] = parts;
  const expectedSig = createHmac("sha256", getSigningKey()).update(payload).digest("base64url");
  if (!timingSafeStringEqual(providedSig, expectedSig)) return { valid: false };

  try {
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
      exp?: number;
      role?: string;
    };
    if (typeof decoded.exp !== "number" || decoded.exp <= Date.now()) return { valid: false };
    return { valid: true, role: decoded.role, expiresAt: new Date(decoded.exp).toISOString() };
  } catch {
    return { valid: false };
  }
}

/**
 * Băm mật khẩu / PIN / API token bằng scryptSync với salt ngẫu nhiên 16-byte (chuẩn NIST/OWASP).
 */
export function hashSecretWithScrypt(
  secret: string,
  existingSaltHex?: string,
): { saltHex: string; digestHex: string; algorithm: "scrypt-N16384-r8-p1" } {
  const saltHex = existingSaltHex ?? randomBytes(16).toString("hex");
  const derived = scryptSync(secret, Buffer.from(saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
  return {
    saltHex,
    digestHex: derived.toString("hex"),
    algorithm: "scrypt-N16384-r8-p1",
  };
}

/**
 * Xác thực secret chống Timing Attack bằng scryptSync + crypto.timingSafeEqual.
 */
export function verifySecretWithScrypt(
  candidate: string,
  saltHex: string,
  expectedDigestHex: string,
): boolean {
  if (!candidate || !saltHex || !expectedDigestHex) return false;
  try {
    const derived = scryptSync(candidate, Buffer.from(saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
    const expected = Buffer.from(expectedDigestHex, "hex");
    if (derived.length !== expected.length) {
      timingSafeEqual(derived, derived);
      return false;
    }
    return timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/**
 * Sinh Set-Cookie phiên an toàn đủ 3 cờ: HttpOnly + SameSite + Secure (trên HTTPS/Production) + Max-Age.
 */
export function buildSecureSessionCookie(
  cookieName: string,
  token: string,
  options?: { maxAgeSeconds?: number; sameSite?: "Strict" | "Lax"; isHttps?: boolean },
): string {
  const safeName = cookieName.replace(/[^A-Za-z0-9_-]/g, "") || "aid_session";
  const maxAge = Math.max(60, Math.min(86_400, Math.round(options?.maxAgeSeconds ?? 3600)));
  const sameSite = options?.sameSite ?? "Lax";
  const requireSecure = options?.isHttps === true || process.env.NODE_ENV === "production";
  const parts = [
    `${safeName}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${maxAge}`,
    "HttpOnly",
    `SameSite=${sameSite}`,
  ];
  if (requireSecure) parts.push("Secure");
  return parts.join("; ");
}

export interface AdminAuthDecision {
  authorized: boolean;
  statusCode?: 401 | 403;
  code?: string;
  message?: string;
  principalRole?: string;
}

const NON_ADMIN_ROLES = new Set(["user", "citizen", "guest", "viewer", "anonymous", "member"]);

/**
 * Kiểm soát quyền Quản trị (RBAC) chống leo thang đặc quyền cho route Admin
 * (PUT /policies, POST /tenants/issue-key, GET /attacker-profiles).
 * - Từ chối 403 ngay lập tức nếu request mang x-role: user/citizen/guest hoặc Bearer role không phải enterprise-admin.
 * - Khi REQUIRE_ADMIN_AUTH=1 hoặc NODE_ENV=production: bắt buộc X-Admin-Token hoặc Bearer enterprise-admin hợp lệ.
 */
export function verifyAdminAuthorization(
  headers: Record<string, string | string[] | undefined>,
): AdminAuthDecision {
  const read = (name: string): string | undefined => {
    const v = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(v) ? v[0]?.trim() : v?.trim();
  };

  // 1. Chặn cứng nếu caller khai báo vai trò không phải admin (chống leo thang đặc quyền)
  const declaredRole = read("x-role")?.toLowerCase();
  if (declaredRole && NON_ADMIN_ROLES.has(declaredRole)) {
    return {
      authorized: false,
      statusCode: 403,
      code: "FORBIDDEN_ADMIN_REQUIRED",
      message: `Vai trò '${declaredRole}' không có quyền thực hiện thao tác quản trị hệ thống.`,
    };
  }

  // 2. Xác thực X-Admin-Token / X-Hub-Token hằng thời gian
  const adminToken = read("x-admin-token") ?? read("x-hub-token");
  const expectedAdminToken = (
    process.env.ADMIN_API_TOKEN ||
    process.env.HUB_SECRET_TOKEN ||
    "AID-HUB-2026-INTERNAL"
  ).trim();

  if (adminToken) {
    if (timingSafeStringEqual(adminToken, expectedAdminToken)) {
      return { authorized: true, principalRole: "enterprise-admin" };
    }
    return {
      authorized: false,
      statusCode: 403,
      code: "INVALID_ADMIN_TOKEN",
      message: "Admin token không hợp lệ.",
    };
  }

  // 3. Xác thực Bearer Session Token (phải còn hạn exp & role === enterprise-admin)
  const authHeader = read("authorization");
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    const bearer = authHeader.replace(/^Bearer\s+/i, "").trim();
    const session = verifySessionToken(bearer);
    if (!session.valid) {
      return {
        authorized: false,
        statusCode: 401,
        code: "INVALID_OR_EXPIRED_SESSION",
        message: "Phiên đăng nhập không hợp lệ hoặc đã hết hạn.",
      };
    }
    if (session.role !== "enterprise-admin") {
      return {
        authorized: false,
        statusCode: 403,
        code: "FORBIDDEN_ADMIN_REQUIRED",
        message: `Vai trò '${session.role ?? "unknown"}' không có quyền quản trị.`,
      };
    }
    return { authorized: true, principalRole: session.role };
  }

  // 3b. Xác thực phiên quản trị qua HttpOnly Cookie `aid_session` (dùng cho trình duyệt Dashboard)
  const cookieHeader = read("cookie");
  if (cookieHeader) {
    const match = /(?:^|;\s*)aid_session=([^;]+)/.exec(cookieHeader);
    if (match?.[1]) {
      let decodedCookie = match[1].trim();
      try {
        decodedCookie = decodeURIComponent(decodedCookie);
      } catch {
        // giữ nguyên nếu không phải percent-encoded
      }
      const cookieSession = verifySessionToken(decodedCookie);
      if (cookieSession.valid) {
        if (cookieSession.role !== "enterprise-admin") {
          return {
            authorized: false,
            statusCode: 403,
            code: "FORBIDDEN_ADMIN_REQUIRED",
            message: `Vai trò '${cookieSession.role ?? "unknown"}' không có quyền quản trị.`,
          };
        }
        return { authorized: true, principalRole: cookieSession.role };
      }
    }
  }

  // 4. Ở Production hoặc khi bật REQUIRE_ADMIN_AUTH=1 -> bắt buộc phải có chứng thực Admin
  const strictRequired =
    process.env.REQUIRE_ADMIN_AUTH === "1" || process.env.NODE_ENV === "production";
  if (strictRequired) {
    return {
      authorized: false,
      statusCode: 401,
      code: "ADMIN_AUTH_REQUIRED",
      message: "Yêu cầu xác thực quản trị (X-Admin-Token hoặc Bearer enterprise-admin).",
    };
  }

  // Local demo compatibility khi không bật REQUIRE_ADMIN_AUTH và không có x-role user
  return { authorized: true, principalRole: "local-demo-admin" };
}
