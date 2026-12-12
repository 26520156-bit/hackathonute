import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { PersistentWalStore, type WalRecoveryReport } from "../production-core/persistent-wal-store";

/**
 * QUẢN TRỊ ĐA KHÁCH HÀNG (MULTI-TENANT RBAC) & API KEY SCRYPT CÓ SALT
 * Routes:
 *  - POST /api/v1/defense/omega/tenants/issue-key
 *  - GET  /api/v1/defense/omega/tenants/usage
 * Nguyên tắc Zero-Plaintext-Secret:
 *  - Khóa cấp phát dạng `aid_live_<slug>_<24hex>` chỉ hiển thị ĐÚNG 1 LẦN khi cấp.
 *  - Trong bộ nhớ chỉ lưu `saltHex` (16 bytes ngẫu nhiên) + `scryptHashHex` (32 bytes, scryptSync)
 *    và xác thực bằng `crypto.timingSafeEqual` chống Timing Side-Channel Attack.
 *  - Cách ly hạn mức RPM (sliding window 60s) và ngân sách Token (USD/VNĐ) riêng từng doanh nghiệp.
 */

export type TenantRole = "SOC_ADMIN" | "MODEL_AUDITOR" | "COMPLIANCE_OFFICER" | "DEVSECOPS" | "GATEWAY_USER";

export interface TenantConfig {
  tenantId: string;
  displayName: string;
  tier: "ENTERPRISE_BANK" | "GOVERNMENT_CRITICAL" | "STANDARD_ENTERPRISE";
  rpmLimit: number;
  tokenBudgetUsd: number;
  allowedRoles: TenantRole[];
}

export interface IssueTenantKeyRequest {
  tenantId: string;
  role?: TenantRole;
  label?: string;
  scopes?: string[];
}

export interface StoredApiKeyRecord {
  keyId: string;
  tenantId: string;
  keyPrefix: string; // chỉ giữ tiền tố hiển thị an toàn, KHÔNG lưu khóa thô
  role: TenantRole;
  label: string;
  scopes: string[];
  saltHex: string;
  scryptHashHex: string;
  hashAlgorithm: "scrypt-N16384-r8-p1";
  createdAt: string;
  lastUsedAt: string | null;
  revoked: boolean;
}

export interface IssueTenantKeyResponse {
  keyId: string;
  tenantId: string;
  role: TenantRole;
  label: string;
  scopes: string[];
  /** Khóa thô chỉ trả về 1 lần duy nhất tại thời điểm khởi tạo */
  apiKeyOnce: string;
  keyPrefix: string;
  hashAlgorithm: "scrypt-N16384-r8-p1";
  warning: string;
  createdAt: string;
}

export interface TenantAuthVerification {
  authenticated: boolean;
  reason?: string;
  tenantId?: string;
  role?: TenantRole;
  keyId?: string;
  rpmRemaining?: number;
  budgetRemainingUsd?: number;
}

export interface TenantUsageItem {
  tenantId: string;
  displayName: string;
  tier: TenantConfig["tier"];
  rpmLimit: number;
  requestsLastMinute: number;
  totalRequests: number;
  totalTokensConsumed: number;
  estimatedSpendUsd: number;
  estimatedSpendVnd: number;
  tokenBudgetUsd: number;
  budgetUtilizationPct: number;
  issuedKeys: Array<{
    keyId: string;
    keyPrefix: string;
    role: TenantRole;
    label: string;
    scopes: string[];
    hashAlgorithm: "scrypt-N16384-r8-p1";
    createdAt: string;
    lastUsedAt: string | null;
    revoked: boolean;
  }>;
}

export interface TenantUsageSnapshot {
  totalTenants: number;
  totalIssuedKeys: number;
  plaintextKeysStoredInMemory: 0;
  tenants: TenantUsageItem[];
}

const USD_TO_VND = 25_400;
const COST_PER_1K_TOKENS_USD = 0.004;

const DEFAULT_TENANTS: readonly TenantConfig[] = [
  {
    tenantId: "FintechBank-VN",
    displayName: "Ngân hàng Số FintechBank Việt Nam",
    tier: "ENTERPRISE_BANK",
    rpmLimit: 120,
    tokenBudgetUsd: 250,
    allowedRoles: ["SOC_ADMIN", "MODEL_AUDITOR", "COMPLIANCE_OFFICER", "DEVSECOPS", "GATEWAY_USER"],
  },
  {
    tenantId: "GovPortal-VN",
    displayName: "Cổng Dịch vụ Công Quốc gia (GovPortal-VN)",
    tier: "GOVERNMENT_CRITICAL",
    rpmLimit: 90,
    tokenBudgetUsd: 150,
    allowedRoles: ["SOC_ADMIN", "COMPLIANCE_OFFICER", "MODEL_AUDITOR", "GATEWAY_USER"],
  },
  {
    tenantId: "EnterpriseAI-Demo",
    displayName: "Doanh nghiệp AI Demo (Hackathon Sandbox)",
    tier: "STANDARD_ENTERPRISE",
    rpmLimit: 60,
    tokenBudgetUsd: 50,
    allowedRoles: ["SOC_ADMIN", "DEVSECOPS", "GATEWAY_USER"],
  },
];

interface TenantRuntimeUsage {
  config: TenantConfig;
  recentRequestTimestamps: number[];
  totalRequests: number;
  totalTokensConsumed: number;
  estimatedSpendUsd: number;
}

interface PersistedTenantRbacState {
  keys: Record<string, StoredApiKeyRecord>;
  usage: Record<string, { totalRequests: number; totalTokensConsumed: number; estimatedSpendUsd: number }>;
}

type TenantWalPayload =
  | { kind: "ISSUE_KEY"; record: StoredApiKeyRecord }
  | {
      kind: "CHARGE_USAGE";
      tenantId: string;
      keyId: string;
      tokens: number;
      addedCostUsd: number;
      lastUsedAt: string;
    };

const tenantStore = new Map<string, TenantRuntimeUsage>();
const apiKeyStore = new Map<string, StoredApiKeyRecord>(); // keyId -> hashed record

function initDefaultTenants(): void {
  tenantStore.clear();
  for (const cfg of DEFAULT_TENANTS) {
    tenantStore.set(cfg.tenantId, {
      config: cfg,
      recentRequestTimestamps: [],
      totalRequests: 0,
      totalTokensConsumed: 0,
      estimatedSpendUsd: 0,
    });
  }
}

const tenantRbacWalStore = new PersistentWalStore<
  PersistedTenantRbacState,
  "ISSUE_KEY" | "CHARGE_USAGE",
  TenantWalPayload
>({
  namespace: "tenant-rbac",
  compactThreshold: 120,
  initialState: () => ({ keys: {}, usage: {} }),
  applyOp: (state, _op, payload) => {
    if (payload.kind === "ISSUE_KEY") {
      state.keys[payload.record.keyId] = { ...payload.record, scopes: [...payload.record.scopes] };
    } else if (payload.kind === "CHARGE_USAGE") {
      const existing = state.usage[payload.tenantId] ?? {
        totalRequests: 0,
        totalTokensConsumed: 0,
        estimatedSpendUsd: 0,
      };
      existing.totalRequests += 1;
      existing.totalTokensConsumed += payload.tokens;
      existing.estimatedSpendUsd = Number((existing.estimatedSpendUsd + payload.addedCostUsd).toFixed(6));
      state.usage[payload.tenantId] = existing;
      const keyRec = state.keys[payload.keyId];
      if (keyRec) keyRec.lastUsedAt = payload.lastUsedAt;
    }
    return state;
  },
});

function syncRuntimeFromWal(): void {
  initDefaultTenants();
  apiKeyStore.clear();
  const persisted = tenantRbacWalStore.getState();
  for (const record of Object.values(persisted.keys)) {
    apiKeyStore.set(record.keyId, { ...record, scopes: [...record.scopes] });
  }
  for (const [tenantId, stats] of Object.entries(persisted.usage)) {
    const runtime = tenantStore.get(tenantId);
    if (runtime) {
      runtime.totalRequests = stats.totalRequests;
      runtime.totalTokensConsumed = stats.totalTokensConsumed;
      runtime.estimatedSpendUsd = stats.estimatedSpendUsd;
    }
  }
}

syncRuntimeFromWal();

function deriveScryptHash(rawKey: string, saltHex: string): Buffer {
  return scryptSync(rawKey, Buffer.from(saltHex, "hex"), 32, { N: 16384, r: 8, p: 1 });
}

export function issueTenantApiKey(
  request: IssueTenantKeyRequest,
): { ok: true; data: IssueTenantKeyResponse } | { ok: false; code: string; message: string; statusCode: number } {
  const tenantId = request.tenantId?.trim();
  if (!tenantId) {
    return { ok: false, statusCode: 400, code: "MISSING_TENANT_ID", message: "tenantId is required." };
  }

  const tenant = tenantStore.get(tenantId);
  if (!tenant) {
    return {
      ok: false,
      statusCode: 404,
      code: "TENANT_NOT_FOUND",
      message: `Unknown tenant '${tenantId}'. Available tenants: ${Array.from(tenantStore.keys()).join(", ")}.`,
    };
  }

  const role: TenantRole = request.role ?? "GATEWAY_USER";
  if (!tenant.config.allowedRoles.includes(role)) {
    return {
      ok: false,
      statusCode: 403,
      code: "ROLE_NOT_ALLOWED_FOR_TENANT",
      message: `Role '${role}' is not allowed for tenant '${tenantId}'.`,
    };
  }

  const slug = tenantId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 10);
  const secretHex = randomBytes(16).toString("hex");
  const rawApiKey = `aid_live_${slug}_${secretHex}`;
  const keyId = `key-${randomBytes(6).toString("hex")}`;
  const keyPrefix = `${rawApiKey.slice(0, 18)}***`;
  const saltHex = randomBytes(16).toString("hex");
  const scryptHashHex = deriveScryptHash(rawApiKey, saltHex).toString("hex");

  const defaultScopes: Record<TenantRole, string[]> = {
    SOC_ADMIN: ["defense:*", "siem:export", "policy:write", "honeypot:read"],
    MODEL_AUDITOR: ["model:scan", "rag:audit", "compliance:read"],
    COMPLIANCE_OFFICER: ["compliance:read", "audit:read", "dlp:scan"],
    DEVSECOPS: ["code:scan", "prompt:sast", "tool:inspect"],
    GATEWAY_USER: ["prompt:inspect", "chat:proxy", "vault:use"],
  };

  const scopes =
    Array.isArray(request.scopes) && request.scopes.length > 0
      ? request.scopes.filter((s): s is string => typeof s === "string").slice(0, 15)
      : defaultScopes[role];

  const createdAt = new Date().toISOString();
  const label = (request.label?.trim() || `${tenantId}-${role}`).slice(0, 80);

  // CHỈ lưu bản băm scrypt + salt, tuyệt đối KHÔNG lưu rawApiKey (ghi bền vững vào WAL)
  const record: StoredApiKeyRecord = {
    keyId,
    tenantId,
    keyPrefix,
    role,
    label,
    scopes,
    saltHex,
    scryptHashHex,
    hashAlgorithm: "scrypt-N16384-r8-p1",
    createdAt,
    lastUsedAt: null,
    revoked: false,
  };
  apiKeyStore.set(keyId, record);
  tenantRbacWalStore.append("ISSUE_KEY", { kind: "ISSUE_KEY", record });

  return {
    ok: true,
    data: {
      keyId,
      tenantId,
      role,
      label,
      scopes,
      apiKeyOnce: rawApiKey,
      keyPrefix,
      hashAlgorithm: "scrypt-N16384-r8-p1",
      warning: "Lưu lại API Key ngay bây giờ. Hệ thống chỉ lưu bản băm scrypt có salt và không thể hiển thị lại khóa này.",
      createdAt,
    },
  };
}

export function authenticateAndChargeTenantKey(
  rawApiKey: string,
  estimatedTokens = 250,
  requiredTenantId?: string,
): TenantAuthVerification {
  const candidate = rawApiKey?.trim();
  if (!candidate || !candidate.startsWith("aid_live_")) {
    return { authenticated: false, reason: "INVALID_KEY_FORMAT" };
  }

  let matchedRecord: StoredApiKeyRecord | null = null;
  for (const record of apiKeyStore.values()) {
    if (record.revoked) continue;
    // Kiểm tra nhanh tiền tố trước khi chạy scrypt để tối ưu độ trễ
    const prefixBase = record.keyPrefix.replace(/\*\*\*$/, "");
    if (!candidate.startsWith(prefixBase)) continue;

    const derived = deriveScryptHash(candidate, record.saltHex);
    const stored = Buffer.from(record.scryptHashHex, "hex");
    if (derived.length === stored.length && timingSafeEqual(derived, stored)) {
      matchedRecord = record;
      break;
    }
  }

  if (!matchedRecord) {
    return { authenticated: false, reason: "INVALID_OR_REVOKED_API_KEY" };
  }

  if (requiredTenantId && matchedRecord.tenantId !== requiredTenantId) {
    return {
      authenticated: false,
      reason: `CROSS_TENANT_ACCESS_DENIED (key belongs to ${matchedRecord.tenantId}, target=${requiredTenantId})`,
    };
  }

  const tenant = tenantStore.get(matchedRecord.tenantId);
  if (!tenant) {
    return { authenticated: false, reason: "TENANT_MISSING" };
  }

  const nowMs = Date.now();
  const cutoff = nowMs - 60_000;
  tenant.recentRequestTimestamps = tenant.recentRequestTimestamps.filter((ts) => ts > cutoff);

  if (tenant.recentRequestTimestamps.length >= tenant.config.rpmLimit) {
    return {
      authenticated: false,
      reason: `TENANT_RPM_LIMIT_EXCEEDED (${tenant.config.rpmLimit}/min)`,
      tenantId: matchedRecord.tenantId,
      role: matchedRecord.role,
      keyId: matchedRecord.keyId,
      rpmRemaining: 0,
    };
  }

  const addedCostUsd = Number(((estimatedTokens / 1000) * COST_PER_1K_TOKENS_USD).toFixed(6));
  if (tenant.estimatedSpendUsd + addedCostUsd > tenant.config.tokenBudgetUsd) {
    return {
      authenticated: false,
      reason: `TENANT_TOKEN_BUDGET_EXCEEDED ($${tenant.config.tokenBudgetUsd})`,
      tenantId: matchedRecord.tenantId,
      role: matchedRecord.role,
      keyId: matchedRecord.keyId,
      budgetRemainingUsd: 0,
    };
  }

  const lastUsedAt = new Date(nowMs).toISOString();
  tenant.recentRequestTimestamps.push(nowMs);
  tenant.totalRequests += 1;
  tenant.totalTokensConsumed += estimatedTokens;
  tenant.estimatedSpendUsd = Number((tenant.estimatedSpendUsd + addedCostUsd).toFixed(6));
  matchedRecord.lastUsedAt = lastUsedAt;
  tenantRbacWalStore.append("CHARGE_USAGE", {
    kind: "CHARGE_USAGE",
    tenantId: matchedRecord.tenantId,
    keyId: matchedRecord.keyId,
    tokens: estimatedTokens,
    addedCostUsd,
    lastUsedAt,
  });

  return {
    authenticated: true,
    tenantId: matchedRecord.tenantId,
    role: matchedRecord.role,
    keyId: matchedRecord.keyId,
    rpmRemaining: Math.max(0, tenant.config.rpmLimit - tenant.recentRequestTimestamps.length),
    budgetRemainingUsd: Number(
      Math.max(0, tenant.config.tokenBudgetUsd - tenant.estimatedSpendUsd).toFixed(6),
    ),
  };
}

export function getTenantUsageSnapshot(filterTenantId?: string): TenantUsageSnapshot {
  const nowMs = Date.now();
  const cutoff = nowMs - 60_000;
  const tenants: TenantUsageItem[] = [];

  for (const runtime of tenantStore.values()) {
    if (filterTenantId && runtime.config.tenantId !== filterTenantId) continue;
    runtime.recentRequestTimestamps = runtime.recentRequestTimestamps.filter((ts) => ts > cutoff);

    const keysForTenant = Array.from(apiKeyStore.values())
      .filter((k) => k.tenantId === runtime.config.tenantId)
      .map((k) => ({
        keyId: k.keyId,
        keyPrefix: k.keyPrefix,
        role: k.role,
        label: k.label,
        scopes: [...k.scopes],
        hashAlgorithm: k.hashAlgorithm,
        createdAt: k.createdAt,
        lastUsedAt: k.lastUsedAt,
        revoked: k.revoked,
      }));

    const budgetUtil = Number(
      Math.min(100, (runtime.estimatedSpendUsd / runtime.config.tokenBudgetUsd) * 100).toFixed(2),
    );

    tenants.push({
      tenantId: runtime.config.tenantId,
      displayName: runtime.config.displayName,
      tier: runtime.config.tier,
      rpmLimit: runtime.config.rpmLimit,
      requestsLastMinute: runtime.recentRequestTimestamps.length,
      totalRequests: runtime.totalRequests,
      totalTokensConsumed: runtime.totalTokensConsumed,
      estimatedSpendUsd: runtime.estimatedSpendUsd,
      estimatedSpendVnd: Math.round(runtime.estimatedSpendUsd * USD_TO_VND),
      tokenBudgetUsd: runtime.config.tokenBudgetUsd,
      budgetUtilizationPct: budgetUtil,
      issuedKeys: keysForTenant,
    });
  }

  return {
    totalTenants: tenants.length,
    totalIssuedKeys: tenants.reduce((acc, t) => acc + t.issuedKeys.length, 0),
    plaintextKeysStoredInMemory: 0,
    tenants,
  };
}

export function inspectHashedKeyStoreForAudit(): Array<{
  keyId: string;
  tenantId: string;
  saltHex: string;
  scryptHashHex: string;
}> {
  return Array.from(apiKeyStore.values()).map((r) => ({
    keyId: r.keyId,
    tenantId: r.tenantId,
    saltHex: r.saltHex,
    scryptHashHex: r.scryptHashHex,
  }));
}

export function rehydrateTenantRbacStore(
  customStorageDir?: string,
): WalRecoveryReport<PersistedTenantRbacState> {
  const report = tenantRbacWalStore.rehydrate(customStorageDir);
  syncRuntimeFromWal();
  return report;
}

export function compactTenantRbacStore(): { compacted: boolean; lastSeq: number; snapshotSha256: string | null } {
  return tenantRbacWalStore.compact();
}

export function getTenantRbacPersistenceStats() {
  return tenantRbacWalStore.getStats();
}
