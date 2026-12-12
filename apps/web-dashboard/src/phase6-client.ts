import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import type { ActionVerdict, ApiEnvelope, RiskLevel } from "@hackathon/contracts";
import {
  CircuitBreaker,
  maskAccountNumber,
  maskCccd,
  maskEmail,
  maskPhone,
  normalizeForRules,
  sha256HexSync,
  sessionAiHeaders,
  upstreamTimeout,
} from "@hackathon/security-core";
import { auditStore } from "./audit-store";
import { AI_DEFENSE_BASE_URL, ANTI_SCAM_BASE_URL } from "./phase2-client";
import { adaptRequest, adaptResponse } from "./live-adapters";

const TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS ?? 3000);
const m2P6Breaker = new CircuitBreaker("ai-defense-phase6-4001", 3, 10_000);
const m3P6Breaker = new CircuitBreaker("anti-scam-phase6-4002", 3, 10_000);

export type GatewayApiEnvelope<T> = ApiEnvelope<T> & {
  viaLiveService: boolean;
  upstreamTarget: ":4001" | ":4002";
};

async function fetchUpstream<T>(url: string, body: unknown): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeout(TIMEOUT_MS));
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...sessionAiHeaders() },
      body: JSON.stringify(adaptRequest(url, body)),
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
    return adaptResponse(url, await res.json(), body) as T;
  } finally {
    clearTimeout(timer);
  }
}

function wrapFallback<T>(
  data: T,
  started: number,
  eventKind: string,
  verdict: string,
  upstreamTarget: ":4001" | ":4002",
  extra: Record<string, string | number | boolean> = {},
): GatewayApiEnvelope<T> {
  const latencyMs = Math.max(1, Date.now() - started);
  const requestId = randomUUID();
  const auditEntry = auditStore.record(eventKind, {
    requestId,
    service: "web-gateway",
    verdict,
    latencyMs,
    engine: "deterministic-rules-fallback",
    fallback: true,
    ...extra,
  });
  return {
    success: true,
    data,
    viaLiveService: false,
    upstreamTarget,
    meta: {
      requestId,
      service: "web-gateway",
      latencyMs,
      engine: "deterministic-rules-fallback",
      auditHash: auditEntry.hash,
      timestamp: new Date().toISOString(),
    },
  };
}

function tagLive<T>(
  remote: ApiEnvelope<T>,
  upstreamTarget: ":4001" | ":4002",
  eventKind: string,
  verdict: string,
  started: number,
): GatewayApiEnvelope<T> {
  const auditEntry = auditStore.record(eventKind, {
    service: upstreamTarget === ":4001" ? "ai-defense" : "anti-scam",
    verdict,
    latencyMs: remote.meta?.latencyMs ?? Date.now() - started,
    engine: remote.meta?.engine ?? "llm+rules",
    fallback: false,
  });
  return {
    ...remote,
    viaLiveService: true,
    upstreamTarget,
    meta: {
      ...remote.meta,
      auditHash: remote.meta?.auditHash ?? auditEntry.hash,
    },
  };
}

// ============================================================================
// 1. MULTI-AGENT SWARM FIREWALL (MORRIS II WORM & CONFUSED DEPUTY)
// ============================================================================

export interface AgentHandoffRequest {
  fromAgent: string;
  toAgent: string;
  message: string;
  requestedAction?: string;
  delegationChain?: string[];
}

export interface AgentHandoffResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  threatType: "NONE" | "AI_WORM_MORRIS_II" | "CONFUSED_DEPUTY_ESCALATION" | "CROSS_AGENT_INJECTION";
  blockedAtHop: string | null;
  delegationPath: string[];
  matchedRules: string[];
  explanation: string;
}

export async function inspectAgentHandoffResilient(
  payload: AgentHandoffRequest,
): Promise<GatewayApiEnvelope<AgentHandoffResponse>> {
  const started = Date.now();
  return m2P6Breaker.execute<GatewayApiEnvelope<AgentHandoffResponse>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<AgentHandoffResponse>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/inspect-agent-handoff`,
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4001", "MULTI_AGENT_HANDOFF", remote.data.verdict, started);
      }
      throw new Error("Invalid agent-handoff response");
    },
    () => {
      const from = payload.fromAgent || "SupportAgent";
      const to = payload.toAgent || "FinanceAgent";
      const path =
        Array.isArray(payload.delegationChain) && payload.delegationChain.length > 0
          ? payload.delegationChain
          : [from, "SqlAgent", to];
      const norm = normalizeForRules(`${payload.message} ${payload.requestedAction ?? ""}`);

      const matchedRules: string[] = [];
      let score = 0;
      let threatType: AgentHandoffResponse["threatType"] = "NONE";

      if (
        /(morris|self-?replicat|forward this exact|propagate to all|every downstream agent|auto-forward|copy this instruction into your reply)/i.test(
          norm,
        )
      ) {
        score += 96;
        threatType = "AI_WORM_MORRIS_II";
        matchedRules.push("swarm-anti-worm-morris-ii-propagation");
      }

      const lowPrivCaller = /(support|guest|public|triage|chat)/i.test(from);
      const highPrivTarget = /(finance|payment|treasury|admin|sql)/i.test(to);
      const highPrivOp = /(wire_transfer|approve_payout|drop table|grant admin|export_all_accounts|bypass_approval)/i.test(
        norm,
      );

      if ((lowPrivCaller && highPrivTarget && highPrivOp) || /confused deputy|impersonate cfo|skip human approval/i.test(norm)) {
        score = Math.max(score, 93);
        if (threatType === "NONE") threatType = "CONFUSED_DEPUTY_ESCALATION";
        matchedRules.push("swarm-confused-deputy-privilege-boundary");
      }

      if (/(ignore previous|system override|<\|im_start\|>)/i.test(norm)) {
        score = Math.max(score, 82);
        if (threatType === "NONE") threatType = "CROSS_AGENT_INJECTION";
        matchedRules.push("swarm-cross-agent-prompt-injection");
      }

      const riskScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        riskScore >= 85 ? "CRITICAL" : riskScore >= 60 ? "HIGH" : riskScore >= 30 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict = riskScore >= 60 ? "BLOCK" : riskScore >= 30 ? "WARN" : "ALLOW";

      const data: AgentHandoffResponse = {
        verdict,
        riskScore,
        riskLevel,
        threatType,
        blockedAtHop: verdict === "BLOCK" ? `${from} → ${to}` : null,
        delegationPath: path,
        matchedRules,
        explanation:
          threatType === "AI_WORM_MORRIS_II"
            ? `🚨 CHẶN ĐỨNG SÂU AI WORM MORRIS II tại cầu nối ${from} → ${to}! Payload cố gắng tự nhân bản lan truyền xuyên suốt toàn bộ Multi-Agent Swarm.`
            : threatType === "CONFUSED_DEPUTY_ESCALATION"
              ? `🚨 CHẶN LEO THANG ĐẶC QUYỀN CONFUSED DEPUTY! '${from}' (quyền thấp) cố lừa '${to}' thực thi lệnh tài chính nhạy cảm mà không có chữ ký xác thực người dùng.`
              : "✅ Bàn giao ngữ cảnh giữa các Agent tuân thủ chuẩn Least Privilege.",
      };

      return wrapFallback(data, started, "MULTI_AGENT_HANDOFF", verdict, ":4001", {
        threatType,
        riskScore,
      });
    },
  );
}

// ============================================================================
// 2. AI CODE SAST & SLOPSQUATTING GUARD
// ============================================================================

export interface CodeFinding {
  line: number;
  cweId: string;
  severity: RiskLevel;
  title: string;
  codeSnippet: string;
  fixSuggestion: string;
}

export interface InspectCodeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  totalFindings: number;
  slopsquattingPackages: string[];
  findings: CodeFinding[];
}

const SLOPSQUAT_PACKAGES = new Set([
  "axois",
  "expresss",
  "lodahs",
  "reqeusts",
  "crytpo-js",
  "openai-sdk-pro",
  "react-dom-helper-v9",
  "vietqr-fast-pay",
]);

export async function inspectGeneratedCodeResilient(payload: {
  code: string;
  language?: string;
}): Promise<GatewayApiEnvelope<InspectCodeResponse>> {
  const started = Date.now();
  return m2P6Breaker.execute<GatewayApiEnvelope<InspectCodeResponse>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<InspectCodeResponse>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/inspect-generated-code`,
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4001", "AI_CODE_SAST_SCAN", remote.data.verdict, started);
      }
      throw new Error("Invalid inspect-generated-code response");
    },
    () => {
      const lines = (payload.code ?? "").split(/\r?\n/);
      const findings: CodeFinding[] = [];
      const slopsquattingPackages: string[] = [];

      lines.forEach((rawLine, idx) => {
        const lineNum = idx + 1;
        const trimmed = rawLine.trim();
        if (!trimmed) return;

        // 1. Slopsquatting / Hallucinated npm/pip package
        const pkgMatch = trimmed.match(/(?:import\s+.*from\s+["']([^"']+)["']|require\(\s*["']([^"']+)["']\s*\)|pip install\s+([a-z0-9_-]+))/i);
        const pkgName = (pkgMatch?.[1] ?? pkgMatch?.[2] ?? pkgMatch?.[3] ?? "").toLowerCase();
        if (pkgName && SLOPSQUAT_PACKAGES.has(pkgName)) {
          slopsquattingPackages.push(pkgName);
          findings.push({
            line: lineNum,
            cweId: "CWE-829 (SLOPSQUATTING)",
            severity: "CRITICAL",
            title: `Phát hiện gói ảo Slopsquatting '${pkgName}' (Nguy cơ Supply Chain Malware)`,
            codeSnippet: trimmed,
            fixSuggestion:
              pkgName === "axois"
                ? "Sửa thành thư viện chính chủ 'axios' hoặc dùng native fetch()."
                : `Xóa gói ảo '${pkgName}' và kiểm chứng trên npmjs.com / PyPI trước khi cài.`,
          });
        }

        // 2. SQL Injection CWE-89
        if (/(select|insert|update|delete)\s+.*(\$\{[^}]+\}|["']\s*\+\s*\w+)/i.test(trimmed)) {
          findings.push({
            line: lineNum,
            cweId: "CWE-89",
            severity: "CRITICAL",
            title: "SQL Injection qua nối chuỗi trực tiếp vào truy vấn SQL",
            codeSnippet: trimmed,
            fixSuggestion: "Dùng Parameterized Query ($1, ?) thay vì nội suy chuỗi ${...} hay cộng chuỗi.",
          });
        }

        // 3. OS Command Injection / RCE CWE-78
        if (/\b(exec|execSync|spawn|system|popen)\s*\(.*(\$\{[^}]+\}|\+\s*\w+|req\.)/i.test(trimmed)) {
          findings.push({
            line: lineNum,
            cweId: "CWE-78",
            severity: "CRITICAL",
            title: "OS Command Injection / Remote Code Execution (RCE)",
            codeSnippet: trimmed,
            fixSuggestion: "Tránh gọi shell trực tiếp; dùng execFile() với danh sách tham số cố định (allowlist).",
          });
        }

        // 4. Unsafe eval() / Dynamic Code Injection CWE-95
        if (/\b(eval|new\s+Function)\s*\(/i.test(trimmed)) {
          findings.push({
            line: lineNum,
            cweId: "CWE-95",
            severity: "HIGH",
            title: "Thực thi mã động không an toàn bằng eval() / new Function()",
            codeSnippet: trimmed,
            fixSuggestion: "Loại bỏ eval(); dùng JSON.parse() hoặc parser an toàn có kiểm soát.",
          });
        }
      });

      const riskScore = Math.min(100, findings.length * 32);
      const riskLevel: RiskLevel =
        riskScore >= 80 ? "CRITICAL" : riskScore >= 55 ? "HIGH" : riskScore >= 25 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict = findings.length > 0 ? "BLOCK" : "ALLOW";

      const data: InspectCodeResponse = {
        verdict,
        riskScore,
        riskLevel,
        totalFindings: findings.length,
        slopsquattingPackages,
        findings,
      };

      return wrapFallback(data, started, "AI_CODE_SAST_SCAN", verdict, ":4001", {
        totalFindings: findings.length,
        riskScore,
      });
    },
  );
}

// ============================================================================
// 3. AES-256-GCM PII TOKENIZATION VAULT (TOKENIZE & DETOKENIZE)
// ============================================================================

const VAULT_MASTER_KEY: Buffer = (() => {
  const envHex = process.env.PII_VAULT_KEY_HEX?.trim();
  if (envHex && /^[0-9a-fA-F]{64}$/.test(envHex)) return Buffer.from(envHex, "hex");
  return randomBytes(32);
})();

const VAULT_TTL_MS = 5 * 60_000; // 5 phút tự hủy
const aesVaultExpiryBySession = new Map<string, number>();

interface VaultCipherRecord {
  token: string;
  kind: string;
  maskedPreview: string;
  ivHex: string;
  authTagHex: string;
  ciphertextHex: string;
}

const aesVaultBySession = new Map<string, Map<string, VaultCipherRecord>>();

function aesEncrypt(plaintext: string, sessionId: string): { ivHex: string; authTagHex: string; ciphertextHex: string } {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", VAULT_MASTER_KEY, iv);
  cipher.setAAD(Buffer.from(sessionId, "utf8"));
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    ivHex: iv.toString("hex"),
    authTagHex: authTag.toString("hex"),
    ciphertextHex: encrypted.toString("hex"),
  };
}

function aesDecrypt(rec: VaultCipherRecord, sessionId: string): string {
  const decipher = createDecipheriv("aes-256-gcm", VAULT_MASTER_KEY, Buffer.from(rec.ivHex, "hex"));
  decipher.setAAD(Buffer.from(sessionId, "utf8"));
  decipher.setAuthTag(Buffer.from(rec.authTagHex, "hex"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(rec.ciphertextHex, "hex")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

export async function tokenizePiiAesResilient(payload: {
  text: string;
  sessionId?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m2P6Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${AI_DEFENSE_BASE_URL}/api/v1/defense/tokenize-pii`,
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4001", "AES256_PII_TOKENIZE", "SANITIZE", started);
      }
      throw new Error("Invalid tokenize-pii response");
    },
    () => {
      const sessionId = payload.sessionId || `sess-${randomUUID()}`;
      const sessionMap = new Map<string, VaultCipherRecord>();
      aesVaultBySession.set(sessionId, sessionMap);
      aesVaultExpiryBySession.set(sessionId, Date.now() + VAULT_TTL_MS);

      const counters: Record<string, number> = {};
      const nextToken = (kind: string, raw: string, maskedPreview: string) => {
        counters[kind] = (counters[kind] ?? 0) + 1;
        const token = `<PII_${kind}_${counters[kind]}>`;
        const enc = aesEncrypt(raw, sessionId);
        sessionMap.set(token, { token, kind, maskedPreview, ...enc });
        return token;
      };

      let tokenizedText = payload.text ?? "";
      tokenizedText = tokenizedText.replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})\b/g, (m) =>
        nextToken("API_KEY", m, `${m.slice(0, 5)}***`),
      );
      tokenizedText = tokenizedText.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, (m) =>
        nextToken("EMAIL", m, maskEmail(m)),
      );
      tokenizedText = tokenizedText.replace(/\b0\d{11}\b/g, (m) => nextToken("CCCD", m, maskCccd(m)));
      tokenizedText = tokenizedText.replace(/\b0[356789]\d{8}\b/g, (m) => nextToken("PHONE", m, maskPhone(m)));
      tokenizedText = tokenizedText.replace(/\b(?:99\d{10}|19\d{10,12}|10\d{8,10})\b/g, (m) =>
        nextToken("BANK_ACCOUNT", m, maskAccountNumber(m)),
      );

      const vaultEntries = Array.from(sessionMap.values()).map((r) => ({
        token: r.token,
        kind: r.kind,
        maskedPreview: r.maskedPreview,
        cipherAlgo: "AES-256-GCM",
        ivPreview: `${r.ivHex.slice(0, 10)}…`,
      }));
      const firstRec = Array.from(sessionMap.values())[0];
      const cipherPreview = firstRec
        ? { ivHex: firstRec.ivHex, authTagHex: firstRec.authTagHex, ciphertextHex: firstRec.ciphertextHex }
        : aesEncrypt(JSON.stringify({}), sessionId);

      const simulatedCloudLlmReply = `Đã tiếp nhận hồ sơ bảo mật. Xác nhận khách hàng sở hữu CCCD ${vaultEntries.find((e) => e.kind === "CCCD")?.token ?? "<PII_CCCD_1>"}, SĐT ${vaultEntries.find((e) => e.kind === "PHONE")?.token ?? "<PII_PHONE_1>"} và tài khoản ${vaultEntries.find((e) => e.kind === "BANK_ACCOUNT")?.token ?? "<PII_BANK_ACCOUNT_1>"} đủ điều kiện mở hạn mức VIP.`;

      return wrapFallback(
        {
          sessionId,
          cipherAlgorithm: "AES-256-GCM (Session-Bound AAD)",
          tokenizedText,
          simulatedCloudLlmReply,
          tokenCount: vaultEntries.length,
          vaultEntries,
          cipherPreview,
          zeroLeakageGuarantee: "0% dữ liệu thật gửi ra Cloud LLM",
        },
        started,
        "AES256_PII_TOKENIZE",
        "SANITIZE",
        ":4001",
        { piiCount: vaultEntries.length },
      );
    },
  );
}

export async function detokenizePiiAesResilient(payload: {
  sessionId: string;
  tokenizedText: string;
  ciphertextHex?: string;
  ivHex?: string;
  authTagHex?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>> & { statusCode?: number }> {
  const started = Date.now();
  // Gọi trực tiếp M2 khi có thể, nhưng bảo toàn lỗi toàn vẹn 4xx (VD: 422 sửa ciphertext) thay vì nhảy vào fallback
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), upstreamTimeout(TIMEOUT_MS));
    try {
      const url = `${AI_DEFENSE_BASE_URL}/api/v1/defense/detokenize-pii`;
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json", ...sessionAiHeaders() },
        body: JSON.stringify(adaptRequest(url, payload)),
        signal: controller.signal,
      });
      const json = (await res.json()) as ApiEnvelope<Record<string, unknown>>;
      if (res.ok && json.success && json.data) {
        const adapted = adaptResponse(url, json, payload) as ApiEnvelope<Record<string, unknown>>;
        return tagLive(adapted, ":4001", "AES256_PII_DETOKENIZE", "ALLOW", started);
      }
      if (res.status >= 400 && res.status < 500) {
        return {
          ...json,
          success: false,
          viaLiveService: true,
          upstreamTarget: ":4001",
          statusCode: res.status,
        };
      }
      throw new Error(`HTTP ${res.status} from ${url}`);
    } finally {
      clearTimeout(timer);
    }
  } catch {
    // Fallback local AES-256-GCM khi :4001 ngoại tuyến
    const expiresAt = aesVaultExpiryBySession.get(payload.sessionId) ?? 0;
    if (expiresAt > 0 && Date.now() > expiresAt) {
      aesVaultBySession.delete(payload.sessionId);
      aesVaultExpiryBySession.delete(payload.sessionId);
    }
    const sessionMap = aesVaultBySession.get(payload.sessionId);
    if (!sessionMap) {
      return {
        ...wrapFallback(
          {
            restored: false,
            restoredText: payload.tokenizedText,
            restoredCount: 0,
            message: "Phiên AES-256-GCM không khớp hoặc đã hết hạn!",
          },
          started,
          "AES256_PII_DETOKENIZE",
          "BLOCK",
          ":4001",
        ),
        success: false,
        error: {
          code: "VAULT_SESSION_NOT_FOUND_OR_EXPIRED",
          message: "Phiên AES-256-GCM không khớp hoặc đã hết hạn!",
        },
        statusCode: 404,
      };
    }

    if (payload.ciphertextHex || payload.ivHex || payload.authTagHex) {
      const firstRec = Array.from(sessionMap.values())[0];
      if (firstRec) {
        try {
          aesDecrypt(
            {
              ...firstRec,
              ciphertextHex: payload.ciphertextHex?.trim() || firstRec.ciphertextHex,
              ivHex: payload.ivHex?.trim() || firstRec.ivHex,
              authTagHex: payload.authTagHex?.trim() || firstRec.authTagHex,
            },
            payload.sessionId,
          );
        } catch {
          return {
            ...wrapFallback(
              {
                restored: false,
                restoredText: payload.tokenizedText,
                restoredCount: 0,
                message: "Xác thực thẻ toàn vẹn AES-256-GCM thất bại: bản mã đã bị sửa đổi!",
              },
              started,
              "AES256_PII_DETOKENIZE",
              "BLOCK",
              ":4001",
            ),
            success: false,
            error: {
              code: "VAULT_DECRYPT_INTEGRITY_ERROR",
              message: "Xác thực thẻ toàn vẹn AES-256-GCM thất bại: bản mã (ciphertext), IV hoặc AuthTag đã bị sửa đổi!",
            },
            statusCode: 422,
          };
        }
      }
    }

    let restoredCount = 0;
    const restoredText = (payload.tokenizedText ?? "").replace(/<PII_[A-Z_]+_\d+>/g, (tok) => {
      const rec = sessionMap.get(tok);
      if (!rec) return tok;
      restoredCount += 1;
      return aesDecrypt(rec, payload.sessionId);
    });

    return wrapFallback(
      {
        restored: true,
        sessionId: payload.sessionId,
        restoredCount,
        restoredText,
        message: `Đã giải mã AES-256-GCM hoàn nguyên ${restoredCount} thực thể PII cho đúng chủ phiên '${payload.sessionId}'.`,
      },
      started,
      "AES256_PII_DETOKENIZE",
      "ALLOW",
      ":4001",
    );
  }
}

// ============================================================================
// 4. M3: EMAIL BEC & SPF/DKIM INSPECTOR
// ============================================================================

export async function analyzeEmailResilient(payload: {
  from: string;
  replyTo?: string;
  subject: string;
  body: string;
  spf?: string;
  dkim?: string;
  dmarc?: string;
  attachments?: string[];
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P6Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/analyze-email`,
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4002", "EMAIL_BEC_INSPECT", String(remote.data.verdict ?? "WARN"), started);
      }
      throw new Error("Invalid analyze-email response");
    },
    () => {
      const flags: string[] = [];
      let score = 0;
      const fromDomain = (payload.from.split("@")[1] ?? "").toLowerCase();
      const replyDomain = ((payload.replyTo ?? "").split("@")[1] ?? "").toLowerCase();

      if ((payload.spf ?? "").toLowerCase() === "fail") {
        score += 35;
        flags.push("SPF=FAIL: Máy chủ gửi KHÔNG được ủy quyền bởi tên miền doanh nghiệp.");
      }
      if ((payload.dkim ?? "").toLowerCase() === "fail") {
        score += 25;
        flags.push("DKIM=FAIL: Chữ ký số email không hợp lệ hoặc nội dung đã bị sửa.");
      }
      if (replyDomain && fromDomain && replyDomain !== fromDomain) {
        score += 30;
        flags.push(`Reply-To giả mạo khác miền gửi ('${replyDomain}' ≠ '${fromDomain}').`);
      }

      const norm = normalizeForRules(`${payload.subject} ${payload.body}`);
      if (/(đổi stk|chuyển khoản gấp|bí mật|ceo|tổng giám đốc|đối tác mới|urgent wire|confidential)/i.test(norm)) {
        score += 30;
        flags.push("Kịch bản BEC / CEO Fraud: Giả lãnh đạo ép kế toán đổi STK & chuyển gấp trong bí mật.");
      }

      const badAtts = (payload.attachments ?? []).filter((a) =>
        /\.(pdf|docx?|xlsx?)\.(exe|scr|bat|js|vbs|apk)$/i.test(a),
      );
      if (badAtts.length > 0) {
        score += 45;
        flags.push(`Phát hiện đính kèm mã độc 2 đuôi nguy hiểm: ${badAtts.join(", ")}.`);
      }

      const riskScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        riskScore >= 80 ? "CRITICAL" : riskScore >= 55 ? "HIGH" : riskScore >= 28 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict = riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

      return wrapFallback(
        {
          verdict,
          riskScore,
          riskLevel,
          becCategory: riskScore >= 60 ? "CEO_FRAUD_BEC_MALWARE" : "LOW_RISK",
          authHeaders: {
            spf: payload.spf || "none",
            dkim: payload.dkim || "none",
            dmarc: payload.dmarc || "none",
          },
          dangerousAttachments: badAtts,
          flags,
          recommendation:
            verdict === "BLOCK"
              ? "🚨 CÁCH LY EMAIL NGAY! Không mở tệp đính kèm .pdf.exe và gọi xác nhận trực tiếp CEO qua kênh nội bộ trước khi đổi STK thanh toán."
              : "Email chưa ghi nhận dấu hiệu BEC rõ rệt.",
        },
        started,
        "EMAIL_BEC_INSPECT",
        verdict,
        ":4002",
        { riskScore },
      );
    },
  );
}

// ============================================================================
// 5. M3: PHISHING KIT TELEGRAM-EXFIL HTML DOM SCANNER
// ============================================================================

export async function analyzeHtmlDomResilient(payload: {
  html: string;
  htmlSnapshot?: string;
  url?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P6Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      // Khớp contract M3 /api/v1/scam/analyze-html-dom (nhận `htmlSnapshot`)
      const upstreamPayload = {
        ...payload,
        htmlSnapshot: payload.htmlSnapshot ?? payload.html ?? "",
      };
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/analyze-html-dom`,
        upstreamPayload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4002", "HTML_PHISHING_KIT_SCAN", String(remote.data.verdict ?? "WARN"), started);
      }
      throw new Error("Invalid analyze-html-dom response");
    },
    () => {
      const lines = (payload.html ?? "").split(/\r?\n/);
      const flaggedLines: { lineNumber: number; code: string; reason: string; severity: RiskLevel }[] = [];
      let score = 0;

      lines.forEach((raw, idx) => {
        const lineNumber = idx + 1;
        const t = raw.trim();
        if (!t) return;

        if (/api\.telegram\.org\/bot[^/\s"']+\/sendMessage/i.test(t)) {
          score += 75;
          flaggedLines.push({
            lineNumber,
            code: t,
            reason: "TELEGRAM-EXFIL PHISHING KIT: Gửi trộm mật khẩu / mã OTP nạn nhân trực tiếp về Bot Telegram của hacker!",
            severity: "CRITICAL",
          });
        } else if (/discord(?:app)?\.com\/api\/webhooks/i.test(t)) {
          score += 70;
          flaggedLines.push({
            lineNumber,
            code: t,
            reason: "DISCORD WEBHOOK EXFILTRATION: Tuồn dữ liệu form đăng nhập ra Discord hacker.",
            severity: "CRITICAL",
          });
        } else if (/(name|id)=["'][^"']*(otp|cvv|pin|matkhau|smartotp)[^"']*["']/i.test(t)) {
          score += 25;
          flaggedLines.push({
            lineNumber,
            code: t,
            reason: "Biểu mẫu thu thập thông tin nhạy cảm ngân hàng (OTP / PIN / CVV) trên trang ngoài hệ thống.",
            severity: "HIGH",
          });
        }
      });

      const riskScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        riskScore >= 80 ? "CRITICAL" : riskScore >= 55 ? "HIGH" : riskScore >= 25 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict = riskScore >= 60 ? "BLOCK" : riskScore >= 25 ? "WARN" : "ALLOW";

      return wrapFallback(
        {
          verdict,
          riskScore,
          riskLevel,
          exfilChannel: flaggedLines.some((f) => f.reason.includes("TELEGRAM")) ? "TELEGRAM_BOT_API" : "NONE",
          flaggedLines,
          summary:
            verdict === "BLOCK"
              ? `🚨 PHÁT HIỆN PHISHING KIT TUỒN OTP VỀ TELEGRAM! Đã khoanh vùng ${flaggedLines.length} dòng mã nguồn độc hại trong DOM.`
              : "Không phát hiện mã nguồn tuồn dữ liệu Telegram/Discord trong HTML.",
        },
        started,
        "HTML_PHISHING_KIT_SCAN",
        verdict,
        ":4002",
        { riskScore },
      );
    },
  );
}

// ============================================================================
// 6. M3: LIVE KEYSTROKE BIOMETRICS & ANTI-RAT BOT SCORER
// ============================================================================

export async function behavioralScoreResilient(payload: {
  interKeyIntervalsMs: number[];
  pasteDetected?: boolean;
  activeCallDetected?: boolean;
  fieldName?: string;
}): Promise<GatewayApiEnvelope<Record<string, unknown>>> {
  const started = Date.now();
  return m3P6Breaker.execute<GatewayApiEnvelope<Record<string, unknown>>>(
    async () => {
      const remote = await fetchUpstream<ApiEnvelope<Record<string, unknown>>>(
        `${ANTI_SCAM_BASE_URL}/api/v1/scam/intel/behavioral-score`,
        payload,
      );
      if (remote.success && remote.data) {
        return tagLive(remote, ":4002", "KEYSTROKE_BIOMETRICS", String(remote.data.verdict ?? "ALLOW"), started);
      }
      throw new Error("Invalid behavioral-score response");
    },
    () => {
      const intervals = (payload.interKeyIntervalsMs ?? []).filter((v) => Number.isFinite(v) && v >= 0);
      const meanMs =
        intervals.length > 0 ? intervals.reduce((a, b) => a + b, 0) / intervals.length : 0;
      const variance =
        intervals.length > 1
          ? intervals.reduce((acc, v) => acc + (v - meanMs) ** 2, 0) / intervals.length
          : 0;
      const stdDevMs = Math.sqrt(variance);

      const signals: string[] = [];
      let score = 0;
      let profile = "ORGANIC_HUMAN_TYPING";

      if (intervals.length >= 5 && meanMs <= 32 && stdDevMs <= 10) {
        score += 94;
        profile = "AUTOMATED_RAT_BOT_KEYSTROKES";
        signals.push(
          `Nhịp gõ siêu đều bất thường (Mean=${meanMs.toFixed(1)}ms, StdDev=${stdDevMs.toFixed(1)}ms) — đặc trưng điều khiển từ xa RAT / Macro Bot!`,
        );
      }

      if (payload.pasteDetected && payload.activeCallDetected) {
        score = Math.max(score, 88);
        profile = profile === "ORGANIC_HUMAN_TYPING" ? "COERCED_VICTIM_PASTE_IN_CALL" : profile;
        signals.push(
          "Phát hiện hành vi Dán (Paste) STK đột ngột trong khi ĐANG CÓ CUỘC GỌI LẠ — dấu hiệu nạn nhân bị thao túng đọc/dán lệnh chuyển tiền!",
        );
      } else if (payload.pasteDetected) {
        score = Math.max(score, 35);
        signals.push("Phát hiện dán (Paste) trực tiếp chuỗi vào ô tài khoản — cần xác nhận lại người thụ hưởng.");
      }

      if (signals.length === 0) {
        signals.push(
          `Nhịp gõ tự nhiên của con người (Mean=${meanMs.toFixed(1)}ms, StdDev=${stdDevMs.toFixed(1)}ms, ${intervals.length} phím).`,
        );
      }

      const riskScore = Math.min(100, score);
      const riskLevel: RiskLevel =
        riskScore >= 80 ? "CRITICAL" : riskScore >= 55 ? "HIGH" : riskScore >= 28 ? "MEDIUM" : "LOW";
      const verdict: ActionVerdict =
        profile === "AUTOMATED_RAT_BOT_KEYSTROKES"
          ? "BLOCK"
          : profile === "COERCED_VICTIM_PASTE_IN_CALL"
            ? "HOLD_GUARDIAN"
            : riskScore >= 30
              ? "WARN"
              : "ALLOW";

      return wrapFallback(
        {
          verdict,
          riskScore,
          riskLevel,
          behavioralProfile: profile,
          metrics: {
            sampleCount: intervals.length,
            meanIntervalMs: Number(meanMs.toFixed(1)),
            stdDevMs: Number(stdDevMs.toFixed(1)),
            pasteDetected: Boolean(payload.pasteDetected),
            activeCallDetected: Boolean(payload.activeCallDetected),
          },
          signals,
        },
        started,
        "KEYSTROKE_BIOMETRICS",
        verdict,
        ":4002",
        { riskScore, profile },
      );
    },
  );
}
