import { randomInt, randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { RiskLevel } from "@hackathon/contracts";
import { canonicalJson, redactPiiForLlm, sha256HexSync } from "@hackathon/security-core";
import type { BotPlatform, BotStreamEvent } from "./types";

const DEFAULT_CACHE_FILE = join(
  fileURLToPath(new URL("..", import.meta.url)),
  ".cache",
  "family-links.json",
);

export interface FamilyMemberRecord {
  memberHash: string;
  maskedLabel: string;
  platform: BotPlatform;
  role: "GUARDIAN" | "ELDER";
  joinedAt: string;
}

export interface FamilyGroupRecord {
  groupId: string;
  familyName: string;
  createdAt: string;
  guardians: FamilyMemberRecord[];
  elders: FamilyMemberRecord[];
  panicLockedUntil?: string | null;
}

export interface PendingPairCode {
  code: string;
  groupId: string;
  familyName: string;
  expiresAtMs: number;
}

export interface FamilyCascadeAlert {
  alertId: string;
  groupId: string;
  familyName: string;
  elderMaskedLabel: string;
  platform: BotPlatform;
  riskScore: number;
  riskLevel: RiskLevel;
  category: string;
  summaryMasked: string;
  incidentSha256: string;
  notifiedGuardianCount: number;
  createdAt: string;
}

interface PersistedState {
  version: 1;
  groups: FamilyGroupRecord[];
  pendingCodes: PendingPairCode[];
  alerts: FamilyCascadeAlert[];
}

export class FamilyGuardianHub {
  private readonly storePath: string;
  private groups = new Map<string, FamilyGroupRecord>();
  private pendingCodes = new Map<string, PendingPairCode>();
  private elderToGroup = new Map<string, string>();
  private alerts: FamilyCascadeAlert[] = [];
  private recentStreamEvents: BotStreamEvent[] = [];
  public readonly emitter = new EventEmitter();

  constructor(customStorePath?: string) {
    this.storePath = customStorePath ?? process.env.FAMILY_STORE_PATH ?? DEFAULT_CACHE_FILE;
    this.emitter.setMaxListeners(100);
    this.loadFromDisk();
  }

  public hashChatIdentity(platform: BotPlatform, chatId: string): string {
    return sha256HexSync(`VN_FAMILY_ND13_2026:${platform}:${chatId.trim()}`);
  }

  private maskLabel(raw: string): string {
    const clean = redactPiiForLlm(raw.trim()).sanitizedText;
    return clean.slice(0, 48) || "Thành viên Gia đình";
  }

  private loadFromDisk(): void {
    try {
      if (!existsSync(this.storePath)) return;
      const raw = readFileSync(this.storePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedState>;

      this.groups.clear();
      this.pendingCodes.clear();
      this.elderToGroup.clear();
      this.alerts = Array.isArray(parsed.alerts) ? parsed.alerts.slice(0, 100) : [];

      for (const g of parsed.groups ?? []) {
        this.groups.set(g.groupId, g);
        for (const e of g.elders ?? []) {
          this.elderToGroup.set(e.memberHash, g.groupId);
        }
      }

      const now = Date.now();
      for (const p of parsed.pendingCodes ?? []) {
        if (p.expiresAtMs > now) {
          this.pendingCodes.set(p.code, p);
        }
      }
    } catch {
      // Corrupt cache ignored gracefully; fresh store initialized on next write
    }
  }

  private persistAtomic(): void {
    const dir = dirname(this.storePath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const payload: PersistedState = {
      version: 1,
      groups: Array.from(this.groups.values()),
      pendingCodes: Array.from(this.pendingCodes.values()).filter((p) => p.expiresAtMs > Date.now()),
      alerts: this.alerts.slice(0, 100),
    };
    const tmpPath = `${this.storePath}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(payload, null, 2), "utf8");
    renameSync(tmpPath, this.storePath);
  }

  public emitBotEvent(event: BotStreamEvent): void {
    this.recentStreamEvents.unshift(event);
    if (this.recentStreamEvents.length > 40) this.recentStreamEvents.pop();
    this.emitter.emit("bot_event", event);
  }

  public getRecentEvents(limit = 20): BotStreamEvent[] {
    return this.recentStreamEvents.slice(0, limit);
  }

  public createPairingCode(params: {
    guardianChatId: string;
    guardianName?: string;
    platform: BotPlatform;
    familyName?: string;
    ttlMs?: number;
  }): {
    groupId: string;
    code: string;
    familyName: string;
    expiresAt: string;
    expiresInSeconds: number;
  } {
    const guardianHash = this.hashChatIdentity(params.platform, params.guardianChatId);
    const guardianLabel = this.maskLabel(params.guardianName || "Con (Người Giám Hộ)");

    // Reuse existing group for guardian if present, or create a new family group
    let group = Array.from(this.groups.values()).find((g) =>
      g.guardians.some((m) => m.memberHash === guardianHash),
    );

    if (!group) {
      const groupId = `FAM-${Date.now().toString(36).toUpperCase()}-${randomInt(100, 999)}`;
      group = {
        groupId,
        familyName: this.maskLabel(params.familyName || "Gia đình An Toàn VN"),
        createdAt: new Date().toISOString(),
        guardians: [
          {
            memberHash: guardianHash,
            maskedLabel: guardianLabel,
            platform: params.platform,
            role: "GUARDIAN",
            joinedAt: new Date().toISOString(),
          },
        ],
        elders: [],
        panicLockedUntil: null,
      };
      this.groups.set(groupId, group);
    }

    const code = String(randomInt(100_000, 999_999));
    const ttl = Math.max(50, Math.min(3_600_000, Number(params.ttlMs ?? 10 * 60 * 1000)));
    const expiresAtMs = Date.now() + ttl;

    this.pendingCodes.set(code, {
      code,
      groupId: group.groupId,
      familyName: group.familyName,
      expiresAtMs,
    });
    this.persistAtomic();

    return {
      groupId: group.groupId,
      code,
      familyName: group.familyName,
      expiresAt: new Date(expiresAtMs).toISOString(),
      expiresInSeconds: Math.max(1, Math.round(ttl / 1000)),
    };
  }

  public exportPairingSnapshot(code: string): { pending: PendingPairCode; group: FamilyGroupRecord } | null {
    const pending = this.pendingCodes.get(code.replace(/\D/g, ""));
    if (!pending) return null;
    const group = this.groups.get(pending.groupId);
    if (!group) return null;
    return { pending, group };
  }

  public importPairingSnapshot(snapshot: { pending?: PendingPairCode; group?: FamilyGroupRecord } | null | undefined): void {
    if (!snapshot?.pending?.code || !snapshot?.group?.groupId) return;
    if (snapshot.pending.expiresAtMs > Date.now()) {
      this.pendingCodes.set(snapshot.pending.code, snapshot.pending);
    }
    if (!this.groups.has(snapshot.group.groupId)) {
      this.groups.set(snapshot.group.groupId, snapshot.group);
    }
  }

  public joinWithCode(params: {
    code: string;
    elderChatId: string;
    elderName?: string;
    platform: BotPlatform;
  }):
    | { ok: true; groupId: string; familyName: string; guardianCount: number; message: string }
    | { ok: false; reason: "INVALID_CODE" | "EXPIRED_CODE"; message: string } {
    const cleanCode = params.code.replace(/\D/g, "");
    const pending = this.pendingCodes.get(cleanCode);
    if (!pending) {
      return {
        ok: false,
        reason: "INVALID_CODE",
        message: "Mã ghép nối 6 chữ số không tồn tại. Vui lòng nhờ Con tạo mã mới bằng lệnh /family pair.",
      };
    }

    if (Date.now() > pending.expiresAtMs) {
      this.pendingCodes.delete(cleanCode);
      this.persistAtomic();
      return {
        ok: false,
        reason: "EXPIRED_CODE",
        message: "Mã ghép nối 6 chữ số đã hết hạn (quá 10 phút). Vui lòng tạo mã mới!",
      };
    }

    const group = this.groups.get(pending.groupId);
    if (!group) {
      return { ok: false, reason: "INVALID_CODE", message: "Nhóm gia đình không tồn tại." };
    }

    const elderHash = this.hashChatIdentity(params.platform, params.elderChatId);
    const elderLabel = this.maskLabel(params.elderName || "Ba/Mẹ (Người được bảo vệ)");

    if (!group.elders.some((e) => e.memberHash === elderHash)) {
      group.elders.push({
        memberHash: elderHash,
        maskedLabel: elderLabel,
        platform: params.platform,
        role: "ELDER",
        joinedAt: new Date().toISOString(),
      });
    }
    this.elderToGroup.set(elderHash, group.groupId);
    this.pendingCodes.delete(cleanCode);
    this.persistAtomic();

    this.emitBotEvent({
      id: `pair-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "FAMILY_HUB",
      eventType: "FAMILY_PAIRED",
      severity: "LOW",
      verdict: "ALLOW",
      riskScore: 0,
      title: `Vòng Tay Gia Đình đã kết nối (${group.familyName})`,
      detail: `${elderLabel} đã liên kết thành công với ${group.guardians.length} Người Giám Hộ.`,
      groupId: group.groupId,
      viaLiveBackend: true,
      latencyMs: 1,
    });

    return {
      ok: true,
      groupId: group.groupId,
      familyName: group.familyName,
      guardianCount: group.guardians.length,
      message: `✅ ĐÃ KẾT NỐI VÒNG TAY GIA ĐÌNH '${group.familyName}'! Khi Ba/Mẹ gặp tin nhắn/link/bill lừa đảo, điện thoại Con sẽ nhận cảnh báo khẩn cấp ngay lập tức.`,
    };
  }

  public triggerCascadeIfLinked(params: {
    platform: BotPlatform;
    senderChatId: string;
    riskScore: number;
    riskLevel: RiskLevel;
    category: string;
    rawSnippet: string;
    explicitGroupId?: string;
  }): FamilyCascadeAlert | null {
    if (params.riskLevel !== "HIGH" && params.riskLevel !== "CRITICAL" && params.riskScore < 60) {
      return null;
    }

    const senderHash = this.hashChatIdentity(params.platform, params.senderChatId);
    const groupId = params.explicitGroupId ?? this.elderToGroup.get(senderHash);
    if (!groupId) return null;

    const group = this.groups.get(groupId);
    if (!group) return null;

    const elder = group.elders.find((e) => e.memberHash === senderHash) ?? group.elders[0];
    const summaryMasked = redactPiiForLlm(params.rawSnippet).sanitizedText.slice(0, 220);
    const alertId = `FALERT-${Date.now().toString(36).toUpperCase()}`;
    const createdAt = new Date().toISOString();
    const incidentSha256 = sha256HexSync(
      canonicalJson({
        alertId,
        groupId,
        platform: params.platform,
        riskScore: params.riskScore,
        category: params.category,
        summaryMasked,
        createdAt,
      }),
    );

    const alert: FamilyCascadeAlert = {
      alertId,
      groupId,
      familyName: group.familyName,
      elderMaskedLabel: elder?.maskedLabel ?? "Ba/Mẹ",
      platform: params.platform,
      riskScore: params.riskScore,
      riskLevel: params.riskLevel,
      category: params.category,
      summaryMasked,
      incidentSha256,
      notifiedGuardianCount: group.guardians.length,
      createdAt,
    };

    this.alerts.unshift(alert);
    if (this.alerts.length > 100) this.alerts.pop();
    this.persistAtomic();

    this.emitBotEvent({
      id: alertId,
      timestamp: createdAt,
      platform: "FAMILY_HUB",
      eventType: "FAMILY_CASCADE_ALERT",
      severity: params.riskLevel,
      verdict: "BLOCK",
      riskScore: params.riskScore,
      title: `🚨 CẢNH BÁO GIA ĐÌNH KHẨN CẤP (${group.familyName})`,
      detail: `${alert.elderMaskedLabel} vừa nhận dấu hiệu ${params.category} (${params.riskScore}/100) trên ${params.platform}! Gọi kiểm tra ngay!`,
      groupId,
      incidentSha256,
      viaLiveBackend: true,
      latencyMs: 1,
    });

    return alert;
  }

  public recordPanicLock(groupId: string | undefined, lockedUntil: string, freezeCode: string): void {
    if (groupId && this.groups.has(groupId)) {
      this.groups.get(groupId)!.panicLockedUntil = lockedUntil;
      this.persistAtomic();
    }
    this.emitBotEvent({
      id: freezeCode,
      timestamp: new Date().toISOString(),
      platform: "FAMILY_HUB",
      eventType: "PANIC_LOCK_TRIGGERED",
      severity: "CRITICAL",
      verdict: "BLOCK",
      riskScore: 100,
      title: `🔒 PANIC LOCK 24H ĐÃ KÍCH HOẠT (${freezeCode})`,
      detail: `Tài khoản người thân đã được đóng băng khẩn cấp đến ${lockedUntil}.`,
      groupId,
      incidentSha256: sha256HexSync(`${freezeCode}:${lockedUntil}`),
      viaLiveBackend: true,
      latencyMs: 1,
    });
  }

  public getAlerts(groupId?: string): FamilyCascadeAlert[] {
    return groupId ? this.alerts.filter((a) => a.groupId === groupId) : this.alerts.slice(0, 50);
  }

  public getGroupsSummary(): FamilyGroupRecord[] {
    return Array.from(this.groups.values());
  }

  public getStorePath(): string {
    return this.storePath;
  }
}

export const familyHub = new FamilyGuardianHub();
