import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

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
