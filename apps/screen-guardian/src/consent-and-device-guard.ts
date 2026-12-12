import { createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import {
  HttpSecurityError,
  SENSITIVE_LABEL_VI,
  canonicalJson,
  detectSensitive,
  maskSensitive,
  redactPiiForLlm,
  sha256HexSync,
  timingSafeStringEqual,
  type SensitiveKind,
  sharedMap,
  sharedValue,
} from "@hackathon/security-core";
import type { GuardianWalStore } from "./wal-store";

/**
 * Consent Ledger (ALLOW / DENY), Short-Lived HMAC Consent Tokens,
 * Device Classifier (MOBILE_PHONE vs DESKTOP_LAPTOP), and Opt-In Host Companion Agent Pairing.
 *
 * ZERO STEALTH POLICY:
 * - Screen capture, camera biometrics, PII form guard, and host agent MUST receive explicit ALLOW.
 * - Any DENY or revoke immediately invalidates tokens and causes HTTP 403 CONSENT_REQUIRED.
 */

export type ConsentScope =
  | "SCREEN_CAPTURE"
  | "FACE_CAMERA"
  | "PII_FORM_GUARD"
  | "LOCAL_HOST_AGENT";

export const ALL_CONSENT_SCOPES: readonly ConsentScope[] = [
  "SCREEN_CAPTURE",
  "FACE_CAMERA",
  "PII_FORM_GUARD",
  "LOCAL_HOST_AGENT",
] as const;

export type DeviceType = "MOBILE_PHONE" | "DESKTOP_LAPTOP";
export type ConsentDecision = "ALLOW" | "DENY";

export interface ConsentTokenClaims {
  tokenId: string;
  sessionId: string;
  userId: string;
  deviceType: DeviceType;
  scopes: ConsentScope[];
  iat: number;
  exp: number;
}

export interface SessionConsentState {
  sessionId: string;
  userId: string;
  deviceType: DeviceType;
  decisions: Record<ConsentScope, ConsentDecision | "UNSET">;
  activeTokenId: string | null;
  tokenExpiresAt: string | null;
  revoked: boolean;
  updatedAt: string;
  lastAuditHash: string;
}

export interface PairedHostAgent {
  agentId: string;
  sessionId: string;
  userId: string;
  hostName: string;
  platform: string;
  agentVersion: string;
  connectedAt: string;
  lastHeartbeatAt: string;
  active: boolean;
  alertsCount: number;
  recentEvents: {
    eventId: string;
    timestamp: string;
    category: string;
    severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    summary: string;
    redactedPreview: string;
    auditHash: string;
  }[];
}

interface PendingPairingCode {
  code: string;
  sessionId: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  used: boolean;
}

const CONSENT_TTL_MS = 30 * 60_000; // 30 minutes
const PAIRING_CODE_TTL_MS = 5 * 60_000; // 5 minutes
const HOST_AGENT_TOKEN_TTL_MS = 60 * 60_000; // 60 minutes

function getGuardianSigningKey(): Buffer {
  const seed = `${process.env.SCREEN_GUARDIAN_SECRET || "SG-2026-ZERO-STEALTH"}::${process.env.SESSION_SECRET || "hackathon-2026-hmac"}::${process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL"}`;
  return createHash("sha256").update(seed).digest();
}

function signClaims<T extends object>(claims: T): string {
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = createHmac("sha256", getGuardianSigningKey()).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifySignedClaims<T extends { exp?: number }>(token: string | null | undefined): T | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = createHmac("sha256", getGuardianSigningKey()).update(payload).digest("base64url");
  if (!timingSafeStringEqual(sig, expectedSig)) return null;
  try {
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as T;
    if (typeof decoded.exp !== "number" || decoded.exp <= Date.now()) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function detectDeviceProfile(
  userAgent: string | null | undefined,
  overrideMode?: string | null,
): {
  deviceType: DeviceType;
  detectedFromUa: DeviceType;
  overrideApplied: boolean;
  requiredAuthMethod: "FACE_BIOMETRIC" | "SCRYPT_PIN";
  labelVi: string;
  guidanceVi: string;
} {
  const ua = (userAgent ?? "").toLowerCase();
  const isMobileUa =
    /(android|iphone|ipad|ipod|mobile|windows phone|blackberry|opera mini|iemobile)/i.test(ua);
  const detectedFromUa: DeviceType = isMobileUa ? "MOBILE_PHONE" : "DESKTOP_LAPTOP";

  let deviceType: DeviceType = detectedFromUa;
  let overrideApplied = false;
  const normOverride = (overrideMode ?? "").trim().toUpperCase();
  if (normOverride === "MOBILE_PHONE" || normOverride === "DESKTOP_LAPTOP") {
    deviceType = normOverride;
    overrideApplied = normOverride !== detectedFromUa;
  }

  const requiredAuthMethod = deviceType === "MOBILE_PHONE" ? "FACE_BIOMETRIC" : "SCRYPT_PIN";
  return {
    deviceType,
    detectedFromUa,
    overrideApplied,
    requiredAuthMethod,
    labelVi:
      deviceType === "MOBILE_PHONE"
        ? "Điện thoại di động (Bảo vệ bằng Quét Khuôn Mặt + Liveness)"
        : "Máy tính / Laptop (Bảo vệ bằng Mã PIN 6 số scrypt + Khôi phục)",
    guidanceVi:
      deviceType === "MOBILE_PHONE"
        ? "Khi phát hiện nhập CCCD, mật khẩu hoặc OTP trên màn hình, hệ thống sẽ yêu cầu quét khuôn mặt thật (chống ảnh tĩnh) trước khi cho phép chia sẻ."
        : "Khi phát hiện nhập CCCD, mật khẩu hoặc OTP trên máy tính, hệ thống sẽ yêu cầu nhập Mã PIN 6 số đã thiết lập (khóa 5 phút sau 3 lần sai, có luồng khôi phục PIN khi quên).",
  };
}

function normalizeUserId(raw: unknown): string {
  const cleaned = String(raw ?? "demo-citizen-vn")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "");
  return cleaned.slice(0, 48) || "demo-citizen-vn";
}

function normalizeSessionId(raw: unknown): string {
  const cleaned = String(raw ?? "")
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, "");
  return cleaned.slice(0, 64) || `sg-sess-${randomBytes(6).toString("hex")}`;
}

export class ConsentAndDeviceGuard {
  private readonly sessions = sharedMap<SessionConsentState>("screen.sessions");
  private readonly revokedTokenIds = new Set<string>();
  private readonly revokedSessions = new Set<string>();
  private readonly pairingCodes = sharedMap<PendingPairingCode>("screen.pairingCodes");
  private readonly hostAgents = sharedMap<PairedHostAgent>("screen.hostAgents");
  private readonly revokedAgentIds = new Set<string>();
  private readonly eventListeners = new Set<(event: string, data: Record<string, unknown>) => void>();

  constructor(private readonly wal: GuardianWalStore) {
    this.replayFromWal();
    sharedValue("screen.revokedTokenIds", () => [...this.revokedTokenIds], (ids) => {
      this.revokedTokenIds.clear();
      for (const id of ids) this.revokedTokenIds.add(id);
    });
    sharedValue("screen.revokedSessions", () => [...this.revokedSessions], (ids) => {
      this.revokedSessions.clear();
      for (const id of ids) this.revokedSessions.add(id);
    });
    sharedValue("screen.revokedAgentIds", () => [...this.revokedAgentIds], (ids) => {
      this.revokedAgentIds.clear();
      for (const id of ids) this.revokedAgentIds.add(id);
    });
  }

  public subscribe(listener: (event: string, data: Record<string, unknown>) => void): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  public emit(event: string, data: Record<string, unknown>): void {
    for (const fn of this.eventListeners) {
      try {
        fn(event, data);
      } catch {
        // isolate SSE listener errors
      }
    }
  }

  private replayFromWal(): void {
    for (const entry of this.wal.getAllEntries()) {
      const p = entry.payload;
      if (entry.kind === "CONSENT_DECIDED") {
        const sessionId = String(p.sessionId ?? "");
        if (!sessionId) continue;
        const decisions = (p.decisions ?? {}) as Record<ConsentScope, ConsentDecision | "UNSET">;
        this.revokedSessions.delete(sessionId);
        this.sessions.set(sessionId, {
          sessionId,
          userId: String(p.userId ?? "demo-citizen-vn"),
          deviceType: p.deviceType === "MOBILE_PHONE" ? "MOBILE_PHONE" : "DESKTOP_LAPTOP",
          decisions: {
            SCREEN_CAPTURE: decisions.SCREEN_CAPTURE ?? "UNSET",
            FACE_CAMERA: decisions.FACE_CAMERA ?? "UNSET",
            PII_FORM_GUARD: decisions.PII_FORM_GUARD ?? "UNSET",
            LOCAL_HOST_AGENT: decisions.LOCAL_HOST_AGENT ?? "UNSET",
          },
          activeTokenId: typeof p.activeTokenId === "string" ? p.activeTokenId : null,
          tokenExpiresAt: typeof p.tokenExpiresAt === "string" ? p.tokenExpiresAt : null,
          revoked: false,
          updatedAt: entry.timestamp,
          lastAuditHash: entry.entryHash,
        });
      } else if (entry.kind === "CONSENT_REVOKED") {
        const sessionId = String(p.sessionId ?? "");
        const tokenId = typeof p.tokenId === "string" ? p.tokenId : null;
        if (tokenId) this.revokedTokenIds.add(tokenId);
        if (sessionId) {
          this.revokedSessions.add(sessionId);
          const existing = this.sessions.get(sessionId);
          if (existing) {
            if (existing.activeTokenId) this.revokedTokenIds.add(existing.activeTokenId);
            existing.revoked = true;
            existing.activeTokenId = null;
            existing.tokenExpiresAt = null;
            existing.decisions = {
              SCREEN_CAPTURE: "DENY",
              FACE_CAMERA: "DENY",
              PII_FORM_GUARD: "DENY",
              LOCAL_HOST_AGENT: "DENY",
            };
            existing.updatedAt = entry.timestamp;
            existing.lastAuditHash = entry.entryHash;
          }
        }
      } else if (entry.kind === "HOST_AGENT_PAIRED") {
        const agentId = String(p.agentId ?? "");
        if (!agentId) continue;
        this.revokedAgentIds.delete(agentId);
        this.hostAgents.set(agentId, {
          agentId,
          sessionId: String(p.sessionId ?? ""),
          userId: String(p.userId ?? "demo-citizen-vn"),
          hostName: String(p.hostName ?? "local-workstation"),
          platform: String(p.platform ?? "win32"),
          agentVersion: String(p.agentVersion ?? "1.0.0"),
          connectedAt: entry.timestamp,
          lastHeartbeatAt: entry.timestamp,
          active: true,
          alertsCount: 0,
          recentEvents: [],
        });
      } else if (entry.kind === "HOST_AGENT_DISCONNECTED") {
        const agentId = String(p.agentId ?? "");
        if (agentId) {
          this.revokedAgentIds.add(agentId);
          const agent = this.hostAgents.get(agentId);
          if (agent) agent.active = false;
        }
      }
    }
  }

  public decideConsent(input: {
    sessionId?: string;
    userId?: string;
    deviceType?: string;
    decision: string;
    scopes?: unknown;
    userAgent?: string | null;
    reason?: string;
  }): {
    success: true;
    sessionId: string;
    userId: string;
    deviceType: DeviceType;
    decision: ConsentDecision;
    allowedScopes: ConsentScope[];
    deniedScopes: ConsentScope[];
    decisions: Record<ConsentScope, ConsentDecision | "UNSET">;
    consentToken: string | null;
    tokenExpiresAt: string | null;
    auditHash: string;
    messageVi: string;
  } {
    const decisionUpper = String(input.decision ?? "").trim().toUpperCase();
    if (decisionUpper !== "ALLOW" && decisionUpper !== "DENY") {
      throw new HttpSecurityError(
        400,
        "INVALID_CONSENT_DECISION",
        "Trường 'decision' bắt buộc phải là 'ALLOW' hoặc 'DENY'.",
      );
    }
    const decision = decisionUpper as ConsentDecision;

    const sessionId = normalizeSessionId(input.sessionId);
    const userId = normalizeUserId(input.userId);
    const detected = detectDeviceProfile(input.userAgent, input.deviceType);

    const requestedScopesRaw = Array.isArray(input.scopes) ? input.scopes : ALL_CONSENT_SCOPES;
    const requestedScopes: ConsentScope[] = [];
    for (const s of requestedScopesRaw) {
      const upper = String(s ?? "").trim().toUpperCase() as ConsentScope;
      if ((ALL_CONSENT_SCOPES as readonly string[]).includes(upper) && !requestedScopes.includes(upper)) {
        requestedScopes.push(upper);
      }
    }
    if (requestedScopes.length === 0) {
      throw new HttpSecurityError(
        400,
        "INVALID_CONSENT_SCOPES",
        `Cần chọn ít nhất 1 phạm vi quyền hợp lệ: ${ALL_CONSENT_SCOPES.join(", ")}.`,
      );
    }

    const prev = this.sessions.get(sessionId);
    const decisions: Record<ConsentScope, ConsentDecision | "UNSET"> = prev
      ? { ...prev.decisions }
      : {
          SCREEN_CAPTURE: "UNSET",
          FACE_CAMERA: "UNSET",
          PII_FORM_GUARD: "UNSET",
          LOCAL_HOST_AGENT: "UNSET",
        };

    // Revoke superseded token so older broader scope tokens cannot be reused after a DENY
    if (prev?.activeTokenId) {
      this.revokedTokenIds.add(prev.activeTokenId);
    }

    for (const scope of requestedScopes) {
      decisions[scope] = decision;
    }

    const allowedScopes = ALL_CONSENT_SCOPES.filter((s) => decisions[s] === "ALLOW");
    const deniedScopes = ALL_CONSENT_SCOPES.filter((s) => decisions[s] === "DENY");

    let consentToken: string | null = null;
    let activeTokenId: string | null = null;
    let tokenExpiresAt: string | null = null;

    if (allowedScopes.length > 0) {
      const now = Date.now();
      const exp = now + CONSENT_TTL_MS;
      activeTokenId = `ctok_${randomBytes(10).toString("hex")}`;
      tokenExpiresAt = new Date(exp).toISOString();
      const claims: ConsentTokenClaims = {
        tokenId: activeTokenId,
        sessionId,
        userId,
        deviceType: detected.deviceType,
        scopes: allowedScopes,
        iat: now,
        exp,
      };
      consentToken = signClaims(claims);
      this.revokedSessions.delete(sessionId);
    } else {
      this.revokedSessions.add(sessionId);
    }

    const walEntry = this.wal.append("CONSENT_DECIDED", {
      sessionId,
      userId,
      deviceType: detected.deviceType,
      decision,
      requestedScopes,
      decisions,
      activeTokenId,
      tokenExpiresAt,
      reason: String(input.reason ?? "").trim().slice(0, 140),
    });

    const state: SessionConsentState = {
      sessionId,
      userId,
      deviceType: detected.deviceType,
      decisions,
      activeTokenId,
      tokenExpiresAt,
      revoked: allowedScopes.length === 0,
      updatedAt: walEntry.timestamp,
      lastAuditHash: walEntry.entryHash,
    };
    this.sessions.set(sessionId, state);

    this.emit("consent_updated", {
      sessionId,
      userId,
      decision,
      allowedScopes,
      deniedScopes,
      auditHash: walEntry.entryHash,
      timestamp: walEntry.timestamp,
    });

    return {
      success: true,
      sessionId,
      userId,
      deviceType: detected.deviceType,
      decision,
      allowedScopes,
      deniedScopes,
      decisions,
      consentToken,
      tokenExpiresAt,
      auditHash: walEntry.entryHash,
      messageVi:
        decision === "ALLOW"
          ? `Đã ghi nhận CẤP PHÉP (ALLOW) cho ${requestedScopes.join(", ")} (hiệu lực 30 phút, có thể thu hồi tức thì).`
          : `Đã ghi nhận TỪ CHỐI (DENY) cho ${requestedScopes.join(", ")}. Hệ thống tuyệt đối không thu thập dữ liệu thuộc quyền bị từ chối.`,
    };
  }

  public revokeConsent(input: {
    sessionId?: string;
    consentToken?: string;
    reason?: string;
  }): {
    success: true;
    sessionId: string;
    revoked: true;
    disconnectedAgents: number;
    auditHash: string;
    messageVi: string;
  } {
    let sessionId = (input.sessionId ?? "").trim();
    let tokenId: string | null = null;

    if (input.consentToken) {
      const claims = verifySignedClaims<ConsentTokenClaims>(input.consentToken);
      if (claims) {
        if (!sessionId) sessionId = claims.sessionId;
        tokenId = claims.tokenId;
        this.revokedTokenIds.add(claims.tokenId);
      }
    }

    if (!sessionId) {
      throw new HttpSecurityError(400, "MISSING_SESSION_ID", "Cần cung cấp sessionId hoặc consentToken để thu hồi quyền.");
    }

    const existing = this.sessions.get(sessionId);
    if (existing?.activeTokenId) {
      this.revokedTokenIds.add(existing.activeTokenId);
      tokenId = tokenId ?? existing.activeTokenId;
    }
    this.revokedSessions.add(sessionId);

    // Also disconnect any paired host agents tied to this session
    let disconnectedAgents = 0;
    for (const agent of this.hostAgents.values()) {
      if (agent.sessionId === sessionId && agent.active) {
        agent.active = false;
        this.revokedAgentIds.add(agent.agentId);
        disconnectedAgents += 1;
      }
    }

    const walEntry = this.wal.append("CONSENT_REVOKED", {
      sessionId,
      tokenId,
      disconnectedAgents,
      reason: String(input.reason ?? "User triggered instant revoke").trim().slice(0, 140),
    });

    if (existing) {
      existing.revoked = true;
      existing.activeTokenId = null;
      existing.tokenExpiresAt = null;
      existing.decisions = {
        SCREEN_CAPTURE: "DENY",
        FACE_CAMERA: "DENY",
        PII_FORM_GUARD: "DENY",
        LOCAL_HOST_AGENT: "DENY",
      };
      existing.updatedAt = walEntry.timestamp;
      existing.lastAuditHash = walEntry.entryHash;
    }

    this.emit("consent_revoked", {
      sessionId,
      disconnectedAgents,
      auditHash: walEntry.entryHash,
      timestamp: walEntry.timestamp,
    });

    return {
      success: true,
      sessionId,
      revoked: true,
      disconnectedAgents,
      auditHash: walEntry.entryHash,
      messageVi:
        "Đã TẮT & THU HỒI toàn bộ quyền truy cập ngay lập tức. Mọi yêu cầu quay màn hình hoặc kết nối agent sẽ bị chặn cứng (HTTP 403).",
    };
  }

  public requireConsent(
    token: string | null | undefined,
    requiredScope: ConsentScope,
  ): ConsentTokenClaims {
    const claims = verifySignedClaims<ConsentTokenClaims>(token);
    if (!claims) {
      throw new HttpSecurityError(
        403,
        "CONSENT_REQUIRED",
        `Thiếu hoặc hết hạn Consent Token hợp lệ. Vui lòng cấp phép tường minh ALLOW cho quyền ${requiredScope}.`,
      );
    }
    if (this.revokedTokenIds.has(claims.tokenId) || this.revokedSessions.has(claims.sessionId)) {
      throw new HttpSecurityError(
        403,
        "CONSENT_REQUIRED",
        "Quyền giám sát đã bị người dùng thu hồi hoặc từ chối (DENY). Vui lòng cấp phép ALLOW lại nếu muốn tiếp tục.",
      );
    }
    const session = this.sessions.get(claims.sessionId);
    if (session && (session.revoked || session.decisions[requiredScope] !== "ALLOW")) {
      throw new HttpSecurityError(
        403,
        "CONSENT_REQUIRED",
        `Quyền ${requiredScope} hiện không ở trạng thái ALLOW.`,
      );
    }
    if (!claims.scopes.includes(requiredScope)) {
      throw new HttpSecurityError(
        403,
        "CONSENT_REQUIRED",
        `Consent Token hiện tại không bao gồm phạm vi quyền ${requiredScope}.`,
      );
    }
    return claims;
  }

  public getSessionStatus(sessionId: string | null | undefined): SessionConsentState | null {
    const sid = (sessionId ?? "").trim();
    if (!sid) return null;
    return this.sessions.get(sid) ?? null;
  }

  // ============================================================================
  // OPT-IN HOST COMPANION AGENT PAIRING & TELEMETRY
  // ============================================================================

  public createHostPairingCode(consentToken: string | null | undefined): {
    success: true;
    pairingCode: string;
    sessionId: string;
    expiresAt: string;
    ttlSeconds: number;
    cliCommand: string;
    auditHash: string;
  } {
    const claims = this.requireConsent(consentToken, "LOCAL_HOST_AGENT");
    const now = Date.now();
    // Cleanup expired codes
    for (const [k, item] of this.pairingCodes.entries()) {
      if (item.expiresAt <= now || item.used) this.pairingCodes.delete(k);
    }

    const code = String(randomInt(100_000, 999_999));
    const expiresAt = now + PAIRING_CODE_TTL_MS;
    this.pairingCodes.set(code, {
      code,
      sessionId: claims.sessionId,
      userId: claims.userId,
      createdAt: now,
      expiresAt,
      used: false,
    });

    const auditHash = sha256HexSync(
      canonicalJson({ action: "PAIRING_CODE_ISSUED", sessionId: claims.sessionId, expiresAt }),
    );
    this.emit("host_pairing_issued", {
      sessionId: claims.sessionId,
      expiresAt: new Date(expiresAt).toISOString(),
      auditHash,
    });

    return {
      success: true,
      pairingCode: code,
      sessionId: claims.sessionId,
      expiresAt: new Date(expiresAt).toISOString(),
      ttlSeconds: Math.round(PAIRING_CODE_TTL_MS / 1000),
      cliCommand: `npx.cmd tsx apps/screen-guardian/companion/host-guardian-agent.ts --code=${code}`,
      auditHash,
    };
  }

  public pairHostAgent(input: {
    pairingCode: string;
    hostName?: string;
    platform?: string;
    agentVersion?: string;
  }): {
    success: true;
    agentId: string;
    agentToken: string;
    sessionId: string;
    hostName: string;
    expiresAt: string;
    auditHash: string;
  } {
    const provided = String(input.pairingCode ?? "").trim();
    if (!/^\d{6}$/.test(provided)) {
      throw new HttpSecurityError(400, "INVALID_PAIRING_CODE", "Mã ghép nối phải gồm đúng 6 chữ số.");
    }

    let matched: PendingPairingCode | null = null;
    for (const pending of this.pairingCodes.values()) {
      if (timingSafeStringEqual(pending.code, provided)) {
        matched = pending;
      }
    }

    if (!matched || matched.used || matched.expiresAt <= Date.now()) {
      throw new HttpSecurityError(
        403,
        "PAIRING_CODE_INVALID_OR_EXPIRED",
        "Mã ghép nối 6 chữ số không hợp lệ, đã sử dụng hoặc hết hạn 5 phút.",
      );
    }

    if (this.revokedSessions.has(matched.sessionId)) {
      throw new HttpSecurityError(
        403,
        "CONSENT_REQUIRED",
        "Phiên cấp phép LOCAL_HOST_AGENT đã bị người dùng thu hồi.",
      );
    }

    matched.used = true;
    this.pairingCodes.delete(matched.code);

    const agentId = `hagent_${randomBytes(6).toString("hex")}`;
    const hostName = String(input.hostName ?? "local-workstation")
      .trim()
      .replace(/[^a-zA-Z0-9._-]/g, "")
      .slice(0, 64) || "local-workstation";
    const platform = String(input.platform ?? process.platform).trim().slice(0, 32);
    const agentVersion = String(input.agentVersion ?? "1.0.0").trim().slice(0, 24);
    const exp = Date.now() + HOST_AGENT_TOKEN_TTL_MS;

    const agentToken = signClaims({
      kind: "HOST_AGENT",
      agentId,
      sessionId: matched.sessionId,
      userId: matched.userId,
      exp,
    });

    const walEntry = this.wal.append("HOST_AGENT_PAIRED", {
      agentId,
      sessionId: matched.sessionId,
      userId: matched.userId,
      hostName,
      platform,
      agentVersion,
    });

    const record: PairedHostAgent = {
      agentId,
      sessionId: matched.sessionId,
      userId: matched.userId,
      hostName,
      platform,
      agentVersion,
      connectedAt: walEntry.timestamp,
      lastHeartbeatAt: walEntry.timestamp,
      active: true,
      alertsCount: 0,
      recentEvents: [],
    };
    this.hostAgents.set(agentId, record);

    this.emit("host_agent_connected", {
      agentId,
      sessionId: matched.sessionId,
      hostName,
      platform,
      timestamp: walEntry.timestamp,
      auditHash: walEntry.entryHash,
    });

    return {
      success: true,
      agentId,
      agentToken,
      sessionId: matched.sessionId,
      hostName,
      expiresAt: new Date(exp).toISOString(),
      auditHash: walEntry.entryHash,
    };
  }

  public ingestHostTelemetry(
    agentToken: string | null | undefined,
    input: {
      category?: string;
      windowTitle?: string;
      url?: string;
      clipboardSample?: string;
      detectedTypes?: unknown;
      cpuLoadPercent?: number;
    },
  ): {
    success: true;
    agentId: string;
    severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    piiDetected: boolean;
    detectedTypes: string[];
    redactedPreview: string;
    adviceVi: string;
    auditHash: string;
  } {
    const claims = verifySignedClaims<{
      kind?: string;
      agentId: string;
      sessionId: string;
      userId: string;
      exp: number;
    }>(agentToken);

    if (!claims || claims.kind !== "HOST_AGENT") {
      throw new HttpSecurityError(401, "INVALID_AGENT_TOKEN", "Agent token không hợp lệ hoặc đã hết hạn.");
    }
    if (this.revokedAgentIds.has(claims.agentId) || this.revokedSessions.has(claims.sessionId)) {
      throw new HttpSecurityError(403, "AGENT_DISCONNECTED", "Host Companion Agent đã bị ngắt kết nối khẩn cấp.");
    }

    const agent = this.hostAgents.get(claims.agentId);
    if (!agent || !agent.active) {
      throw new HttpSecurityError(403, "AGENT_DISCONNECTED", "Host Companion Agent không còn hoạt động.");
    }

    const category = String(input.category ?? "HEARTBEAT").trim().toUpperCase().slice(0, 40);
    const combinedRaw = [input.windowTitle ?? "", input.url ?? "", input.clipboardSample ?? ""]
      .filter(Boolean)
      .join(" | ");

    // Che ngay khi nhận, kể cả khi agent đã che ở máy người dùng (Luật 91/2025/QH15).
    const redacted = redactPiiForLlm(maskSensitive(combinedRaw));
    // Agent chỉ gửi loại dữ liệu đã nhận ra, không gửi giá trị. Loại lạ bị bỏ để nhật ký không chứa chữ tùy ý.
    const reported = Array.isArray(input.detectedTypes) ? input.detectedTypes.filter((t): t is SensitiveKind => typeof t === "string" && t in SENSITIVE_LABEL_VI) : [];
    const detectedTypes = [...new Set<string>([...redacted.entities.map((e) => e.kind), ...detectSensitive(combinedRaw).map((h) => h.kind), ...reported])];
    const suspiciousUrl =
      /(vietcombamk|vneid-capnhat|mbbank-verify|chinhphu-xacthuc|\.(top|xyz|tk|ml)\b|http:\/\/\d{1,3}\.)/i.test(
        combinedRaw,
      );
    const suspiciousLogin = /(đăng nhập|login|verify|otp|mật khẩu|cccd|chuyển khoản)/i.test(combinedRaw);

    let severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" = "LOW";
    let adviceVi = "Host Companion Agent đang giám sát trạng thái thiết bị bình thường.";

    if (category === "REMOTE_CONTROL_DURING_LOGIN") {
      severity = "CRITICAL";
      adviceVi = "Dừng lại. Phần mềm điều khiển từ xa đang chạy trong lúc mở trang đăng nhập. Tắt nó trước khi nhập bất cứ gì.";
    } else if (suspiciousUrl || (detectedTypes.length > 0 && suspiciousLogin)) {
      severity = "CRITICAL";
      adviceVi =
        "Dừng lại — Phát hiện dữ liệu cá nhân (PII) trên clipboard hoặc cửa sổ đăng nhập khả nghi. Kiểm tra lại cửa sổ trước khi dán thông tin.";
    } else if (detectedTypes.length > 0) {
      severity = "HIGH";
      adviceVi =
        "Cẩn thận — Clipboard/cửa sổ hiện tại có chứa dữ liệu nhạy cảm (đã che ký tự giữa). Không dán vào trang web lạ.";
    } else if (suspiciousLogin) {
      severity = "MEDIUM";
      adviceVi = "Phát hiện cửa sổ đăng nhập/xác thực — hãy kiểm tra kỹ tên miền HTTPS trước khi nhập mật khẩu.";
    }

    const walEntry = this.wal.append("HOST_AGENT_TELEMETRY", {
      agentId: claims.agentId,
      sessionId: claims.sessionId,
      category,
      severity,
      detectedTypes,
      redactedPreview: redacted.sanitizedText.slice(0, 180),
      cpuLoadPercent: Number.isFinite(Number(input.cpuLoadPercent)) ? Number(input.cpuLoadPercent) : undefined,
    });

    agent.lastHeartbeatAt = walEntry.timestamp;
    if (severity === "HIGH" || severity === "CRITICAL") {
      agent.alertsCount += 1;
    }
    agent.recentEvents.unshift({
      eventId: `hevt_${walEntry.seq}`,
      timestamp: walEntry.timestamp,
      category,
      severity,
      summary: adviceVi,
      redactedPreview: redacted.sanitizedText.slice(0, 160),
      auditHash: walEntry.entryHash,
    });
    if (agent.recentEvents.length > 25) agent.recentEvents.length = 25;

    this.emit("host_alert", {
      agentId: agent.agentId,
      hostName: agent.hostName,
      sessionId: agent.sessionId,
      category,
      severity,
      detectedTypes,
      redactedPreview: redacted.sanitizedText.slice(0, 160),
      adviceVi,
      timestamp: walEntry.timestamp,
      auditHash: walEntry.entryHash,
    });

    return {
      success: true,
      agentId: agent.agentId,
      severity,
      piiDetected: detectedTypes.length > 0,
      detectedTypes,
      redactedPreview: redacted.sanitizedText.slice(0, 180),
      adviceVi,
      auditHash: walEntry.entryHash,
    };
  }

  public disconnectHostAgent(input: { agentId?: string; sessionId?: string; reason?: string }): {
    success: true;
    disconnectedCount: number;
    auditHash: string;
    messageVi: string;
  } {
    const targetAgentId = (input.agentId ?? "").trim();
    const targetSessionId = (input.sessionId ?? "").trim();
    if (!targetAgentId && !targetSessionId) {
      throw new HttpSecurityError(400, "MISSING_TARGET", "Cần cung cấp agentId hoặc sessionId để ngắt kết nối.");
    }

    let disconnectedCount = 0;
    const affectedIds: string[] = [];
    for (const agent of this.hostAgents.values()) {
      const matchesAgent = targetAgentId && agent.agentId === targetAgentId;
      const matchesSession = targetSessionId && agent.sessionId === targetSessionId;
      if ((matchesAgent || matchesSession) && agent.active) {
        agent.active = false;
        this.revokedAgentIds.add(agent.agentId);
        affectedIds.push(agent.agentId);
        disconnectedCount += 1;
      }
    }

    const walEntry = this.wal.append("HOST_AGENT_DISCONNECTED", {
      agentId: targetAgentId || affectedIds[0] || "all",
      affectedIds,
      sessionId: targetSessionId || null,
      disconnectedCount,
      reason: String(input.reason ?? "User emergency disconnect").trim().slice(0, 140),
    });

    this.emit("host_agent_disconnected", {
      affectedIds,
      sessionId: targetSessionId || null,
      disconnectedCount,
      timestamp: walEntry.timestamp,
      auditHash: walEntry.entryHash,
    });

    return {
      success: true,
      disconnectedCount,
      auditHash: walEntry.entryHash,
      messageVi:
        disconnectedCount > 0
          ? `Đã ngắt kết nối khẩn cấp ${disconnectedCount} Host Companion Agent và thu hồi token.`
          : "Không có Host Companion Agent nào đang hoạt động cho phiên này.",
    };
  }

  public listHostAgents(sessionId?: string | null): PairedHostAgent[] {
    const all = Array.from(this.hostAgents.values());
    if (sessionId && sessionId.trim()) {
      return all.filter((a) => a.sessionId === sessionId.trim());
    }
    return all;
  }
}
