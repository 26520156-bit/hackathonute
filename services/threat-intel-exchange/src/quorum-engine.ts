import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type AuditChainEntry,
  appendAuditEntry,
  sha256HexSync,
  verifyAuditChain,
} from "@hackathon/security-core";
import {
  type ExchangeCollectionId,
  type StixIndicatorObject,
  TAXII_COLLECTIONS,
  buildSeedStixIndicators,
  deterministicUuid,
} from "./stix-seed-120.js";
import { scanRawCitizenPiiForStix } from "./legal-retention-policy.js";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Động cơ Đồng thuận Đa Tổ Chức Chống Đầu Độc (Byzantine-Resistant Weighted Quorum Consensus),
 * Official Whitelist Immunity, Exponential Time-Decay (chu kỳ bán rã 30 ngày),
 * Dispute Appeal (khiếu nại gỡ chặn kèm SHA-256 Audit Chain) và Crash-Safe WAL (.cache/taxii-wal.jsonl).
 */

export class ExchangeError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ExchangeError";
  }
}

export type MemberTier = "SOC_GOV" | "BANK_TIER1" | "TELCO" | "COMMUNITY_VERIFIED";
export type ConsensusStatus =
  | "UNVERIFIED"
  | "SUSPICIOUS"
  | "CONFIRMED_MALICIOUS"
  | "EXPIRED_DECAYED"
  | "DISPUTED_UNBLOCKED";

export interface MemberOrg {
  orgId: string;
  name: string;
  tier: MemberTier;
  weight: number;
  salt: Buffer;
  keyDerived: Buffer;
  hmacSecret: Buffer;
}

export interface QuorumVote {
  orgId: string;
  orgName: string;
  tier: MemberTier;
  weight: number;
  votedAt: string;
  note?: string;
}

export interface DisputeRecord {
  disputeId: string;
  indicatorId: string;
  indicatorValue: string;
  submittedBy: string;
  reason: string;
  status: "SUBMITTED" | "RESOLVED_UNBLOCKED" | "REJECTED_MALICIOUS";
  createdAt: string;
  resolvedAt: string | null;
  auditHash: string;
}

export interface ExchangeIndicatorRecord {
  stix: StixIndicatorObject;
  addedAt: string;
  lastConfirmedAt: string;
  votes: QuorumVote[];
  rawWeightedScore: number;
  status: ConsensusStatus;
  disputeId: string | null;
}

export interface IndicatorView {
  stix: StixIndicatorObject;
  collectionId: ExchangeCollectionId;
  addedAt: string;
  lastConfirmedAt: string;
  votes: QuorumVote[];
  uniqueOrgCount: number;
  rawWeightedScore: number;
  effectiveDecayedScore: number;
  ageDays: number;
  status: ConsensusStatus;
  disputeId: string | null;
}

const TIER_WEIGHTS: Readonly<Record<MemberTier, number>> = {
  SOC_GOV: 0.5,
  BANK_TIER1: 0.45,
  TELCO: 0.3,
  COMMUNITY_VERIFIED: 0.15,
};

const QUORUM_CONFIRM_SCORE = 0.85;
const QUORUM_CONFIRM_MIN_ORGS = 2;
const QUORUM_SUSPICIOUS_SCORE = 0.35;
const HALF_LIFE_DAYS = 30;
const SCRYPT_OPTS = { N: 16_384, r: 8, p: 1 } as const;

/** Danh sách trắng bất biến — KHÔNG BAO GIỜ bị đầu độc đưa vào blocklist */
export const OFFICIAL_IMMUNE_DOMAINS: ReadonlySet<string> = new Set([
  "vietcombank.com.vn",
  "vietinbank.vn",
  "bidv.com.vn",
  "techcombank.com",
  "techcombank.com.vn",
  "mbbank.com.vn",
  "acb.com.vn",
  "acb.vn",
  "vpbank.com.vn",
  "tpb.vn",
  "tpbank.vn",
  "agribank.com.vn",
  "sacombank.com.vn",
  "sacombank.vn",
  "vib.com.vn",
  "hdbank.com.vn",
  "shb.com.vn",
  "ocb.com.vn",
  "msb.com.vn",
  "seabank.com.vn",
  "momo.vn",
  "zalopay.vn",
  "vnpay.vn",
  "vneid.gov.vn",
  "bocongan.gov.vn",
  "mps.gov.vn",
  "dichvucong.gov.vn",
  "gdt.gov.vn",
  "thuedientu.gdt.gov.vn",
  "evn.com.vn",
  "baohiemxahoi.gov.vn",
  "shopee.vn",
  "giaohangtietkiem.vn",
  "ghtk.vn",
  "ghn.vn",
  "viettelpost.com.vn",
  "vnpost.vn",
  "jtexpress.vn",
  "spx.vn",
]);

function extractDomainFromValue(value: string): string | null {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return null;
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      return new URL(trimmed).hostname.toLowerCase().replace(/^www\./, "");
    }
  } catch {
    // ignore
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx >= 0) {
    return trimmed.slice(atIdx + 1).replace(/^www\./, "");
  }
  const hostOnly = trimmed.split(/[/?#]/)[0].replace(/^www\./, "");
  return hostOnly.includes(".") ? hostOnly : null;
}

export function isOfficialWhitelistedValue(valueOrPattern: string): string | null {
  // Bóc giá trị bên trong STIX pattern `[domain-name:value = '...']` nếu truyền cả pattern
  const patternMatch = valueOrPattern.match(/=\s*'([^']+)'/);
  const target = patternMatch ? patternMatch[1] : valueOrPattern;
  const host = extractDomainFromValue(target);
  if (!host) return null;

  for (const official of OFFICIAL_IMMUNE_DOMAINS) {
    if (host === official || host.endsWith(`.${official}`)) {
      return official;
    }
  }
  return null;
}

/** Chu kỳ bán rã theo hàm mũ 30 ngày: score * 0.5^(ageDays / 30) */
export function computeDecayedScore(rawScore: number, lastConfirmedIso: string, nowMs: number = Date.now()): {
  effectiveScore: number;
  ageDays: number;
} {
  const lastMs = Date.parse(lastConfirmedIso);
  const ageDays = Number.isFinite(lastMs) ? Math.max(0, (nowMs - lastMs) / 86_400_000) : 0;
  const effectiveScore = Number((rawScore * Math.pow(0.5, ageDays / HALF_LIFE_DAYS)).toFixed(4));
  return { effectiveScore, ageDays: Number(ageDays.toFixed(2)) };
}

export function deriveConsensusStatus(
  rawScore: number,
  uniqueOrgs: number,
  lastConfirmedIso: string,
  disputedUnblocked: boolean,
  nowMs: number = Date.now(),
): { status: ConsensusStatus; effectiveScore: number; ageDays: number } {
  const { effectiveScore, ageDays } = computeDecayedScore(rawScore, lastConfirmedIso, nowMs);
  if (disputedUnblocked) {
    return { status: "DISPUTED_UNBLOCKED", effectiveScore: 0, ageDays };
  }
  if (uniqueOrgs >= QUORUM_CONFIRM_MIN_ORGS && effectiveScore >= QUORUM_CONFIRM_SCORE) {
    return { status: "CONFIRMED_MALICIOUS", effectiveScore, ageDays };
  }
  if (effectiveScore >= QUORUM_SUSPICIOUS_SCORE) {
    return { status: "SUSPICIOUS", effectiveScore, ageDays };
  }
  if (rawScore >= QUORUM_SUSPICIOUS_SCORE && effectiveScore < QUORUM_SUSPICIOUS_SCORE && ageDays >= 30) {
    return { status: "EXPIRED_DECAYED", effectiveScore, ageDays };
  }
  return { status: "UNVERIFIED", effectiveScore, ageDays };
}

const DEFAULT_WAL_FILE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../.cache/taxii-wal.jsonl",
);

const DEMO_ORG_SEEDS: ReadonlyArray<[string, string, MemberTier, string]> = [
  ["vcb", "Vietcombank SOC", "BANK_TIER1", "vcb-demo-key-2026"],
  ["mbbank", "MBBank Anti-Fraud", "BANK_TIER1", "mbbank-demo-key-2026"],
  ["tcb", "Techcombank FraudOps", "BANK_TIER1", "tcb-demo-key-2026"],
  ["bidv", "BIDV Cyber Defense", "BANK_TIER1", "bidv-demo-key-2026"],
  ["vietinbank", "VietinBank SOC", "BANK_TIER1", "vietinbank-demo-key-2026"],
  ["acb", "ACB Security Center", "BANK_TIER1", "acb-demo-key-2026"],
  ["viettel", "Viettel Telecom Anti-Scam", "TELCO", "viettel-demo-key-2026"],
  ["vnpt", "VNPT / VinaPhone Shield", "TELCO", "vnpt-demo-key-2026"],
  ["mobifone", "MobiFone Cyber Guard", "TELCO", "mobifone-demo-key-2026"],
  ["ncsc", "NCSC Việt Nam (Mô phỏng)", "SOC_GOV", "ncsc-demo-key-2026"],
  ["a05-soc", "Trung tâm Chống Lừa đảo SOC (Mô phỏng)", "SOC_GOV", "a05-demo-key-2026"],
  ["citizen-verified-1", "Cộng đồng Xác thực #1", "COMMUNITY_VERIFIED", "citizen1-demo-key-2026"],
  ["citizen-verified-2", "Cộng đồng Xác thực #2", "COMMUNITY_VERIFIED", "citizen2-demo-key-2026"],
];

type WalEvent =
  | { op: "UPSERT_INDICATOR"; record: ExchangeIndicatorRecord }
  | { op: "DISPUTE"; dispute: DisputeRecord };

export class ThreatExchangeStore {
  private readonly members = new Map<string, MemberOrg>();
  private readonly records = new Map<string, ExchangeIndicatorRecord>();
  private readonly valueIndex = new Map<string, string>(); // collection:lowerValue -> indicatorId
  private readonly disputes = new Map<string, DisputeRecord>();
  private readonly auditChain: AuditChainEntry[] = [];
  private readonly walFile: string;
  public replayedWalCount = 0;
  public corruptWalSkipped = 0;
  public rawPiiSubmissionsBlocked = 0;

  constructor(walFile: string = DEFAULT_WAL_FILE) {
    this.walFile = walFile;
    this.initMembers();
    this.loadSeedIndicators();
    this.replayWal();
  }

  private initMembers(): void {
    for (const [orgId, name, tier, rawKey] of DEMO_ORG_SEEDS) {
      const salt = randomBytes(16);
      const keyDerived = scryptSync(rawKey, salt, 32, SCRYPT_OPTS);
      const hmacSecret = Buffer.from(`${orgId}-hmac-secret-2026`, "utf8");
      this.members.set(orgId, { orgId, name, tier, weight: TIER_WEIGHTS[tier], salt, keyDerived, hmacSecret });
    }
  }

  private loadSeedIndicators(): void {
    const baseIso = new Date(Date.now() - 130 * 3_600_000).toISOString();
    const seeds = buildSeedStixIndicators(baseIso);
    const vcb = this.members.get("vcb")!;
    const mbbank = this.members.get("mbbank")!;
    const ncsc = this.members.get("ncsc")!;
    const viettel = this.members.get("viettel")!;

    for (let i = 0; i < seeds.length; i++) {
      const stix = seeds[i];
      const votes: QuorumVote[] =
        i % 12 === 0
          ? [{ orgId: viettel.orgId, orgName: viettel.name, tier: viettel.tier, weight: viettel.weight, votedAt: stix.created, note: "Phát hiện ban đầu từ nhà mạng (mô phỏng)" }]
          : i % 12 === 6
            ? [{ orgId: vcb.orgId, orgName: vcb.name, tier: vcb.tier, weight: vcb.weight, votedAt: stix.created, note: "Đang chờ tổ chức thứ 2 đồng thuận (mô phỏng)" }]
            : [
                { orgId: vcb.orgId, orgName: vcb.name, tier: vcb.tier, weight: vcb.weight, votedAt: stix.created, note: "Xác nhận từ ngân hàng Tier-1 (mô phỏng)" },
                { orgId: mbbank.orgId, orgName: mbbank.name, tier: mbbank.tier, weight: mbbank.weight, votedAt: stix.created, note: "Đối chiếu liên ngân hàng (mô phỏng)" },
                { orgId: ncsc.orgId, orgName: ncsc.name, tier: ncsc.tier, weight: ncsc.weight, votedAt: stix.created, note: "Đồng thuận SOC (mô phỏng)" },
              ];
      const rawScore = Number(votes.reduce((s, v) => s + v.weight, 0).toFixed(4));
      const derived = deriveConsensusStatus(rawScore, votes.length, stix.modified, false);

      const rec: ExchangeIndicatorRecord = {
        stix,
        addedAt: stix.created,
        lastConfirmedAt: stix.modified,
        votes,
        rawWeightedScore: rawScore,
        status: derived.status,
        disputeId: null,
      };
      this.records.set(stix.id, rec);
      this.valueIndex.set(`${stix.x_collection_id}:${stix.x_value.toLowerCase()}`, stix.id);
    }
  }

  private appendWal(evt: WalEvent): void {
    try {
      mkdirSync(dirname(this.walFile), { recursive: true });
      appendFileSync(this.walFile, `${JSON.stringify(evt)}\n`, "utf8");
    } catch {
      // Keep running in RAM if disk unavailable
    }
  }

  private replayWal(): void {
    if (!existsSync(this.walFile)) return;
    try {
      const lines = readFileSync(this.walFile, "utf8").split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const evt = JSON.parse(trimmed) as WalEvent;
          if (evt.op === "UPSERT_INDICATOR" && evt.record?.stix?.id) {
            this.records.set(evt.record.stix.id, evt.record);
            this.valueIndex.set(
              `${evt.record.stix.x_collection_id}:${evt.record.stix.x_value.toLowerCase()}`,
              evt.record.stix.id,
            );
            this.replayedWalCount += 1;
          } else if (evt.op === "DISPUTE" && evt.dispute?.disputeId) {
            this.disputes.set(evt.dispute.disputeId, evt.dispute);
            this.replayedWalCount += 1;
          } else {
            this.corruptWalSkipped += 1;
          }
        } catch {
          this.corruptWalSkipped += 1;
        }
      }
    } catch {
      // ignore
    }
  }

  private recordAudit(eventKind: string, summary: AuditChainEntry["summary"]): string {
    const entry = appendAuditEntry(this.auditChain.at(-1) ?? null, eventKind, summary);
    this.auditChain.push(entry);
    return entry.hash;
  }

  getAuditChain(): { entries: readonly AuditChainEntry[]; integrity: { ok: boolean; brokenAt: number | null } } {
    return { entries: this.auditChain, integrity: verifyAuditChain(this.auditChain) };
  }

  listMembers(): Array<{ orgId: string; name: string; tier: MemberTier; weight: number }> {
    return Array.from(this.members.values()).map(({ orgId, name, tier, weight }) => ({ orgId, name, tier, weight }));
  }

  authenticateMember(
    orgId: string | undefined,
    apiKey: string | undefined,
    options?: { allowDemoUnauth?: boolean; hmacSignature?: string; rawBody?: string },
  ): MemberOrg {
    const id = (orgId ?? "").trim().toLowerCase();
    const member = this.members.get(id);
    if (!member) {
      throw new ExchangeError(401, "UNKNOWN_MEMBER_ORG", `Tổ chức thành viên '${id || "(trống)"}' không tồn tại trong hệ thống liên ngân hàng.`);
    }

    // 1. Ưu tiên xác thực chữ ký HMAC-SHA256 nếu header X-Exchange-Signature được gửi kèm
    if (options?.hmacSignature && typeof options.rawBody === "string") {
      const provided = options.hmacSignature.trim().replace(/^sha256=/i, "");
      const expected = createHmac("sha256", member.hmacSecret).update(options.rawBody, "utf8").digest("hex");
      const provBuf = Buffer.from(provided, "utf8");
      const expBuf = Buffer.from(expected, "utf8");
      if (provBuf.length === expBuf.length && timingSafeEqual(provBuf, expBuf)) {
        return member;
      }
      throw new ExchangeError(401, "INVALID_HMAC_SIGNATURE", `Chữ ký HMAC-SHA256 của tổ chức '${id}' không hợp lệ.`);
    }

    if (options?.allowDemoUnauth && !apiKey) {
      return member;
    }
    if (!apiKey || typeof apiKey !== "string") {
      throw new ExchangeError(401, "MISSING_API_KEY", "Thiếu khóa xác thực thành viên X-Exchange-Key hoặc chữ ký X-Exchange-Signature.");
    }
    const candidate = scryptSync(apiKey, member.salt, 32, SCRYPT_OPTS);
    if (candidate.length !== member.keyDerived.length || !timingSafeEqual(candidate, member.keyDerived)) {
      throw new ExchangeError(401, "INVALID_API_KEY", `Khóa xác thực scrypt của tổ chức '${id}' không hợp lệ.`);
    }
    return member;
  }

  toView(rec: ExchangeIndicatorRecord, nowMs: number = Date.now()): IndicatorView {
    const derived = deriveConsensusStatus(
      rec.rawWeightedScore,
      rec.votes.length,
      rec.lastConfirmedAt,
      rec.status === "DISPUTED_UNBLOCKED",
      nowMs,
    );
    return {
      stix: rec.stix,
      collectionId: rec.stix.x_collection_id,
      addedAt: rec.addedAt,
      lastConfirmedAt: rec.lastConfirmedAt,
      votes: rec.votes,
      uniqueOrgCount: rec.votes.length,
      rawWeightedScore: rec.rawWeightedScore,
      effectiveDecayedScore: derived.effectiveScore,
      ageDays: derived.ageDays,
      status: derived.status,
      disputeId: rec.disputeId,
    };
  }

  listIndicators(params: {
    collectionId?: ExchangeCollectionId;
    addedAfter?: string;
    matchType?: string;
    matchId?: string;
    status?: ConsensusStatus;
    search?: string;
    limit?: number;
    nextCursor?: string;
    nowMs?: number;
  } = {}): { items: IndicatorView[]; total: number; more: boolean; next: string | null } {
    const nowMs = params.nowMs ?? Date.now();
    const addedAfterMs = params.addedAfter ? Date.parse(params.addedAfter) : Number.NaN;
    const searchLower = (params.search ?? "").trim().toLowerCase();

    let all = Array.from(this.records.values()).map((r) => this.toView(r, nowMs));

    if (params.collectionId) {
      all = all.filter((v) => v.collectionId === params.collectionId);
    }
    if (Number.isFinite(addedAfterMs)) {
      all = all.filter((v) => Date.parse(v.addedAt) > addedAfterMs);
    }
    if (params.matchType) {
      all = all.filter((v) => v.stix.type === params.matchType);
    }
    if (params.matchId) {
      all = all.filter((v) => v.stix.id === params.matchId);
    }
    if (params.status) {
      all = all.filter((v) => v.status === params.status);
    }
    if (searchLower) {
      all = all.filter(
        (v) =>
          v.stix.name.toLowerCase().includes(searchLower) ||
          v.stix.pattern.toLowerCase().includes(searchLower) ||
          v.stix.x_value.toLowerCase().includes(searchLower) ||
          v.stix.x_masked_display.toLowerCase().includes(searchLower),
      );
    }

    // Sắp xếp mới nhất trước (hoặc theo addedAt tăng dần cho TAXII pagination ổn định)
    all.sort((a, b) => Date.parse(a.addedAt) - Date.parse(b.addedAt) || a.stix.id.localeCompare(b.stix.id));

    const total = all.length;
    const offset = params.nextCursor ? Math.max(0, Number.parseInt(params.nextCursor, 10) || 0) : 0;
    const limit = Math.min(200, Math.max(1, params.limit ?? 50));
    const slice = all.slice(offset, offset + limit);
    const nextOffset = offset + slice.length;
    const more = nextOffset < total;

    return {
      items: slice,
      total,
      more,
      next: more ? String(nextOffset) : null,
    };
  }

  /**
   * Nạp chỉ báo mới hoặc bỏ phiếu đồng thuận Byzantine Quorum từ một tổ chức thành viên.
   * Tự động khóa cứng tên miền Chính phủ/Ngân hàng trong OFFICIAL_IMMUNE_DOMAINS chống đầu độc!
   */
  submitIndicatorOrVote(params: {
    collectionId: ExchangeCollectionId;
    member: MemberOrg;
    value: string;
    indicatorKind?: StixIndicatorObject["x_indicator_kind"];
    name?: string;
    description?: string;
    pattern?: string;
    note?: string;
    now?: Date;
  }): { view: IndicatorView; newlyConfirmed: boolean; duplicateVote: boolean; auditHash: string } {
    if (!TAXII_COLLECTIONS.some((c) => c.id === params.collectionId)) {
      throw new ExchangeError(404, "COLLECTION_NOT_FOUND", `Bộ sưu tập TAXII '${params.collectionId}' không tồn tại.`);
    }

    const rawValue = (params.value ?? "").trim();
    if (!rawValue || rawValue.length < 3) {
      throw new ExchangeError(400, "INVALID_INDICATOR_VALUE", "Giá trị chỉ báo phải có ít nhất 3 ký tự.");
    }
    if (rawValue.length > 512) {
      throw new ExchangeError(400, "INDICATOR_TOO_LONG", "Giá trị chỉ báo vượt quá giới hạn tối đa 512 ký tự.");
    }
    if (/[<>]|\bjavascript\s*:|\bon(?:error|load|click|mouseover)\s*=/i.test(rawValue)) {
      throw new ExchangeError(
        400,
        "INVALID_INDICATOR_XSS",
        "Từ chối chỉ báo chứa thẻ HTML/JavaScript không hợp lệ (chống XSS).",
      );
    }
    if (/(?:'|")\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)|\b(?:union\s+select|drop\s+table|delete\s+from|insert\s+into)\b|;\s*--/i.test(rawValue)) {
      throw new ExchangeError(
        400,
        "INVALID_INDICATOR_SQLI",
        "Từ chối chỉ báo chứa chuỗi tiêm lệnh SQL không hợp lệ (chống SQLi).",
      );
    }

    // 1. Official Whitelist Immunity Guard (chống báo oan/đầu độc Vietcombank, VNeID, Bộ Công an...)
    const whitelisted =
      isOfficialWhitelistedValue(rawValue) ??
      (params.pattern ? isOfficialWhitelistedValue(params.pattern) : null);
    if (whitelisted) {
      this.recordAudit("EXCHANGE_WHITELIST_POISON_BLOCKED", {
        orgId: params.member.orgId,
        protectedDomain: whitelisted,
      });
      throw new ExchangeError(
        403,
        "WHITELIST_IMMUNE",
        `TỪ CHỐI ĐẦU ĐỘC DỮ LIỆU: Tên miền chính thức '${whitelisted}' thuộc danh sách trắng bất biến, không bao giờ được phép đưa vào blocklist!`,
      );
    }

    // 1b. Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 & NĐ 356/2025 (kế thừa NĐ 13/2023): Chặn PII công dân thô trước khi nạp STIX 2.1!
    const piiScan = scanRawCitizenPiiForStix({
      value: rawValue,
      name: params.name,
      description: params.description,
      collectionId: params.collectionId,
    });
    if (piiScan.hasRawCitizenPii) {
      this.rawPiiSubmissionsBlocked += 1;
      this.recordAudit("EXCHANGE_RAW_PII_STIX_BLOCKED", {
        orgId: params.member.orgId,
        collectionId: params.collectionId,
        violationsCount: piiScan.violations.length,
      });
      throw new ExchangeError(
        422,
        "LAW91_ND13_RAW_PII_BLOCKED",
        `CHẶN RÒ RỈ PII CÔNG DÂN (Luật 91/2025 & NĐ 356/2025 — kế thừa NĐ 13): Không được phát tán CCCD/SĐT/họ tên thật chưa băm ra STIX 2.1 (${piiScan.violations[0]}).`,
      );
    }

    // 1c. Chặn dãy số SĐT giả/STK dạng rõ (ví dụ 0123456789 hoặc STK chưa băm) nộp nhầm vào bộ sưu tập tên miền/URL
    if (/^\d{8,19}$/.test(rawValue)) {
      throw new ExchangeError(
        400,
        "RAW_NUMERIC_NEEDS_HASH",
        `Chỉ báo dạng dãy số thô '${rawValue.slice(0, 4)}***' không hợp lệ cho tên miền/URL. Theo Luật 91/2025/QH15, SĐT/STK nghi lừa đảo phải được băm SHA-256 (64 ký tự hex) trước khi chia sẻ trên STIX 2.1.`,
      );
    }

    const now = params.now ?? new Date();
    const nowIso = now.toISOString();
    const key = `${params.collectionId}:${rawValue.toLowerCase()}`;
    const existingId = this.valueIndex.get(key);

    if (existingId && this.records.has(existingId)) {
      const rec = this.records.get(existingId)!;
      if (rec.status === "DISPUTED_UNBLOCKED") {
        throw new ExchangeError(
          409,
          "INDICATOR_DISPUTED_UNBLOCKED",
          "Chỉ báo này đã được giải quyết khiếu nại và gỡ chặn minh bạch.",
        );
      }
      const prevStatus = this.toView(rec, now.getTime()).status;
      const alreadyVoted = rec.votes.some((v) => v.orgId === params.member.orgId);

      if (!alreadyVoted) {
        rec.votes.push({
          orgId: params.member.orgId,
          orgName: params.member.name,
          tier: params.member.tier,
          weight: params.member.weight,
          votedAt: nowIso,
          note: params.note,
        });
        rec.rawWeightedScore = Number(rec.votes.reduce((s, v) => s + v.weight, 0).toFixed(4));
      }
      rec.lastConfirmedAt = nowIso;
      rec.stix.modified = nowIso;
      const updated = this.toView(rec, now.getTime());
      rec.status = updated.status;
      rec.stix.confidence = Math.min(99, Math.max(30, Math.round(updated.effectiveDecayedScore * 100)));

      this.appendWal({ op: "UPSERT_INDICATOR", record: rec });
      const auditHash = this.recordAudit("EXCHANGE_QUORUM_VOTE", {
        indicatorId: rec.stix.id,
        orgId: params.member.orgId,
        status: rec.status,
        rawScore: rec.rawWeightedScore,
      });

      return {
        view: updated,
        newlyConfirmed: prevStatus !== "CONFIRMED_MALICIOUS" && updated.status === "CONFIRMED_MALICIOUS",
        duplicateVote: alreadyVoted,
        auditHash,
      };
    }

    // Tạo chỉ báo STIX 2.1 mới
    const kind: StixIndicatorObject["x_indicator_kind"] =
      params.indicatorKind ??
      (rawValue.startsWith("http")
        ? "url"
        : rawValue.includes("@")
          ? "email"
          : /^[a-f0-9]{64}$/i.test(rawValue)
            ? params.collectionId === "vn-vneid-malware-apks"
              ? "apk_sha256"
              : "mule_account_hash"
            : "domain");

    const pattern =
      params.pattern && params.pattern.startsWith("[") && params.pattern.endsWith("]")
        ? params.pattern
        : kind === "url"
          ? `[url:value = '${rawValue}']`
          : kind === "email"
            ? `[email-addr:value = '${rawValue}']`
            : kind === "apk_sha256"
              ? `[file:hashes.'SHA-256' = '${rawValue}']`
              : kind === "mule_account_hash"
                ? `[x-vn-mule-account:sha256_hash = '${rawValue}']`
                : `[domain-name:value = '${rawValue}']`;

    const stixId = deterministicUuid("indicator", `${params.collectionId}:${rawValue.toLowerCase()}`);
    const vote: QuorumVote = {
      orgId: params.member.orgId,
      orgName: params.member.name,
      tier: params.member.tier,
      weight: params.member.weight,
      votedAt: nowIso,
      note: params.note,
    };

    const stix: StixIndicatorObject = {
      type: "indicator",
      spec_version: "2.1",
      id: stixId,
      created: nowIso,
      modified: nowIso,
      name: params.name?.trim() || `Chỉ báo ${kind}: ${rawValue.slice(0, 64)}`,
      description: params.description?.trim() || `Báo cáo từ ${params.member.name} vào bộ sưu tập ${params.collectionId}.`,
      indicator_types: ["malicious-activity"],
      pattern,
      pattern_type: "stix",
      valid_from: nowIso,
      confidence: Math.min(99, Math.max(20, Math.round(params.member.weight * 100))),
      labels: [params.collectionId, params.member.tier.toLowerCase()],
      x_collection_id: params.collectionId,
      x_indicator_kind: kind,
      x_value: rawValue,
      x_masked_display: rawValue.length > 48 ? `${rawValue.slice(0, 20)}...` : rawValue,
      x_simulated: true,
    };

    const derived = deriveConsensusStatus(params.member.weight, 1, nowIso, false, now.getTime());
    const rec: ExchangeIndicatorRecord = {
      stix,
      addedAt: nowIso,
      lastConfirmedAt: nowIso,
      votes: [vote],
      rawWeightedScore: params.member.weight,
      status: derived.status,
      disputeId: null,
    };

    this.records.set(stix.id, rec);
    this.valueIndex.set(key, stix.id);
    this.appendWal({ op: "UPSERT_INDICATOR", record: rec });
    const auditHash = this.recordAudit("EXCHANGE_INDICATOR_CREATED", {
      indicatorId: stix.id,
      orgId: params.member.orgId,
      status: rec.status,
      rawScore: rec.rawWeightedScore,
    });

    return {
      view: this.toView(rec, now.getTime()),
      newlyConfirmed: false, // 1 nguồn đơn lẻ không bao giờ đủ xác nhận CONFIRMED_MALICIOUS!
      duplicateVote: false,
      auditHash,
    };
  }

  /** Khiếu nại minh bạch gỡ chặn cho tài khoản/tên miền bị báo nhầm kèm dấu vết SHA-256 */
  submitOrResolveDispute(params: {
    indicatorIdOrValue: string;
    submittedBy: string;
    reason: string;
    action?: "SUBMIT" | "UNBLOCK" | "REJECT";
    now?: Date;
  }): { dispute: DisputeRecord; indicator: IndicatorView } {
    const query = (params.indicatorIdOrValue ?? "").trim();
    if (!query) throw new ExchangeError(400, "INVALID_DISPUTE", "Thiếu indicatorIdOrValue.");

    let target: ExchangeIndicatorRecord | undefined = this.records.get(query);
    if (!target) {
      for (const rec of this.records.values()) {
        if (rec.stix.x_value.toLowerCase() === query.toLowerCase()) {
          target = rec;
          break;
        }
      }
    }
    if (!target) {
      throw new ExchangeError(404, "INDICATOR_NOT_FOUND", `Không tìm thấy chỉ báo '${query}' để xử lý khiếu nại.`);
    }

    const now = params.now ?? new Date();
    const nowIso = now.toISOString();
    const action = params.action ?? "UNBLOCK";
    const status: DisputeRecord["status"] =
      action === "UNBLOCK"
        ? "RESOLVED_UNBLOCKED"
        : action === "REJECT"
          ? "REJECTED_MALICIOUS"
          : "SUBMITTED";

    const disputeId = `DSP-${sha256HexSync(`${target.stix.id}|${nowIso}|${params.submittedBy}`).slice(0, 10).toUpperCase()}`;
    const auditHash = this.recordAudit(`EXCHANGE_DISPUTE_${status}`, {
      disputeId,
      indicatorId: target.stix.id,
      submittedBy: params.submittedBy.slice(0, 48),
      action,
    });

    const dispute: DisputeRecord = {
      disputeId,
      indicatorId: target.stix.id,
      indicatorValue: target.stix.x_masked_display,
      submittedBy: params.submittedBy || "Ngân hàng thành viên",
      reason: params.reason || "Khiếu nại xác minh báo nhầm tài khoản hợp pháp.",
      status,
      createdAt: nowIso,
      resolvedAt: action === "SUBMIT" ? null : nowIso,
      auditHash,
    };

    this.disputes.set(disputeId, dispute);
    target.disputeId = disputeId;
    if (action === "UNBLOCK") {
      target.status = "DISPUTED_UNBLOCKED";
      target.stix.modified = nowIso;
      this.appendWal({ op: "UPSERT_INDICATOR", record: target });
    }
    this.appendWal({ op: "DISPUTE", dispute });

    return { dispute, indicator: this.toView(target, now.getTime()) };
  }

  listDisputes(): DisputeRecord[] {
    return Array.from(this.disputes.values()).reverse();
  }

  getStats(nowMs: number = Date.now()): {
    totalIndicators: number;
    byStatus: Record<ConsensusStatus, number>;
    byCollection: Record<ExchangeCollectionId, number>;
    disputeCount: number;
    memberOrgCount: number;
    auditEntries: number;
    auditIntegrityOk: boolean;
  } {
    const byStatus: Record<ConsensusStatus, number> = {
      UNVERIFIED: 0,
      SUSPICIOUS: 0,
      CONFIRMED_MALICIOUS: 0,
      EXPIRED_DECAYED: 0,
      DISPUTED_UNBLOCKED: 0,
    };
    const byCollection: Record<ExchangeCollectionId, number> = {
      "vn-banking-phishing": 0,
      "vn-mule-accounts-hashed": 0,
      "vn-vneid-malware-apks": 0,
      "vn-bec-crypto-scams": 0,
    };

    for (const rec of this.records.values()) {
      const view = this.toView(rec, nowMs);
      byStatus[view.status] += 1;
      byCollection[view.collectionId] += 1;
    }

    return {
      totalIndicators: this.records.size,
      byStatus,
      byCollection,
      disputeCount: this.disputes.size,
      memberOrgCount: this.members.size,
      auditEntries: this.auditChain.length,
      auditIntegrityOk: verifyAuditChain(this.auditChain).ok,
    };
  }
}
