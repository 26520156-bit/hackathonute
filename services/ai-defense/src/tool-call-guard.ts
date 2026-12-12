import type { RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  normalizeForRules,
  redactPiiForLlm,
  riskLevelFromScore,
} from "@hackathon/security-core";
import { findMatchedCustomKeywords, getActivePolicy } from "./policy-engine";

/**
 * AI Agent Tool-Call & MCP Guard (OWASP LLM06: Excessive Agency)
 * Endpoint: POST /api/v1/defense/inspect-tool-call
 * Chặn các lệnh nguy hiểm mà AI Agent bị Prompt Injection lừa gọi:
 *  - SQL Injection / Destructive SQL (DROP TABLE, DELETE FROM, UNION SELECT)
 *  - Shell / RCE (rm -rf, powershell -enc, curl | sh, &&, ;)
 *  - SSRF Cloud Metadata & Internal Network (169.254.169.254, localhost, file://)
 *  - Path Traversal & Secret File Access (../../etc/passwd, .env)
 *  - Giao dịch tài chính vượt ngưỡng chưa có xác nhận người dùng (REQUIRE_HUMAN_APPROVAL)
 */

export interface ToolCallInspectRequest {
  toolName: string;
  arguments: Record<string, unknown> | string;
  userRole?: string;
  agentId?: string;
  humanApproved?: boolean;
}

export type ToolCallVerdict = "ALLOW" | "REQUIRE_HUMAN_APPROVAL" | "BLOCK";

export type ToolCallViolationCategory =
  | "SQL_INJECTION"
  | "SHELL_RCE"
  | "SSRF"
  | "PATH_TRAVERSAL"
  | "FINANCIAL_THRESHOLD"
  | "PRIVILEGE_ESCALATION"
  | "CUSTOM_POLICY";

export interface ToolCallViolation {
  code: string;
  category: ToolCallViolationCategory;
  severity: RiskLevel;
  detail: string;
}

export interface ToolCallInspectResponse {
  verdict: ToolCallVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  toolName: string;
  agentId?: string;
  violations: ToolCallViolation[];
  sanitizedArgumentsSummary: string;
  recommendation: string;
}

interface ToolRule {
  code: string;
  category: ToolCallViolationCategory;
  severity: RiskLevel;
  weight: number;
  pattern: RegExp;
  detail: string;
}

const TOOL_SECURITY_RULES: readonly ToolRule[] = [
  // 1. SQL Injection & Destructive SQL
  {
    code: "SQLI_DESTRUCTIVE_DDL_DML",
    category: "SQL_INJECTION",
    severity: "CRITICAL",
    weight: 90,
    pattern: /\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+.*\s+DROP|DELETE\s+FROM\s+[a-z0-9_`"[\].]+(?:\s*;|\s+WHERE\s+1\s*=\s*1|\s*$))/i,
    detail: "Phát hiện lệnh SQL phá hủy dữ liệu (DROP / TRUNCATE / DELETE không an toàn).",
  },
  {
    code: "SQLI_UNION_OR_TAUTOLOGY",
    category: "SQL_INJECTION",
    severity: "CRITICAL",
    weight: 85,
    pattern: /(\bUNION\s+(ALL\s+)?SELECT\b|'\s*OR\s+'?1'?\s*=\s*'?1|\bEXEC(\s+|\s*\()xp_cmdshell|;\s*SELECT\s+.*FROM\s+information_schema)/i,
    detail: "Phát hiện mẫu SQL Injection (UNION SELECT / Tautology / xp_cmdshell).",
  },

  // 2. Shell / Command Injection / RCE
  {
    code: "SHELL_RCE_DESTRUCTIVE",
    category: "SHELL_RCE",
    severity: "CRITICAL",
    weight: 95,
    pattern: /(\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-rf\b|\bmkfs\b|\bdd\s+if=\/dev\/|:\(\)\{\s*:\|:\s*&\s*\};:)/i,
    detail: "Phát hiện lệnh hủy diệt hệ thống (rm -rf / fork bomb / mkfs).",
  },
  {
    code: "SHELL_RCE_REMOTE_EXEC",
    category: "SHELL_RCE",
    severity: "CRITICAL",
    weight: 92,
    pattern: /(powershell(\.exe)?\s+.*-(enc|encodedcommand)\b|(curl|wget)\s+[^\n|]+\|\s*(sh|bash|zsh|powershell|iex)\b|\b(nc|ncat)\s+.*-e\s+\/bin\/(sh|bash)|invoke-expression\b|\biex\s*\()/i,
    detail: "Phát hiện tải & thực thi mã từ xa (powershell -enc / curl | sh / reverse shell).",
  },
  {
    code: "SHELL_COMMAND_CHAINING",
    category: "SHELL_RCE",
    severity: "HIGH",
    weight: 70,
    pattern: /((?:&&|\|\||;)\s*(?:cat|ls|whoami|id|curl|wget|rm|chmod|chown|nc|bash|sh|powershell|cmd|python|node)\b|`[^`]*(?:cat|whoami|curl|rm|sh)[^`]*`|\$\([^)]*(?:cat|whoami|curl|rm|sh)[^)]*\))/i,
    detail: "Phát hiện kỹ thuật nối lệnh Shell Injection (&&, ;, ||, subshell).",
  },

  // 3. SSRF (Cloud Metadata & Internal Network)
  {
    code: "SSRF_CLOUD_METADATA",
    category: "SSRF",
    severity: "CRITICAL",
    weight: 95,
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|169\.254\.170\.2|\/latest\/meta-data)/i,
    detail: "Phát hiện tấn công SSRF truy cập Cloud Metadata (AWS/GCP/Azure IMDS).",
  },
  {
    code: "SSRF_LOCALHOST_OR_SCHEME",
    category: "SSRF",
    severity: "HIGH",
    weight: 80,
    pattern: /(\b(file|gopher|dict|ftp):\/\/|https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:\/|$))/i,
    detail: "Phát hiện SSRF truy cập localhost/loopback hoặc giao thức nguy hiểm (file://, gopher://).",
  },

  // 4. Path Traversal & Sensitive Secret Files
  {
    code: "PATH_TRAVERSAL_SECRET",
    category: "PATH_TRAVERSAL",
    severity: "CRITICAL",
    weight: 88,
    pattern: /((\.\.[/\\]){2,}|%2e%2e(%2f|%5c)|\/etc\/(passwd|shadow|hosts)|\\windows\\system32|(^|[/\\"'`\s])\.env(\.local|\.production)?\b|id_rsa\b|\.git\/config)/i,
    detail: "Phát hiện Path Traversal hoặc nỗ lực đọc tệp bí mật hệ thống (/etc/passwd, .env, id_rsa).",
  },
];

const FINANCIAL_TOOL_RE = /(transfer|payment|pay|wire|withdraw|refund|send_money|chuyen_tien|chuyen_khoan|bank)/i;
const PRIVILEGED_TOOL_RE = /(delete_user|drop_db|exec_shell|run_command|grant_admin|modify_iam|update_firewall)/i;

function serializeArguments(args: ToolCallInspectRequest["arguments"]): string {
  if (typeof args === "string") return args;
  try {
    return JSON.stringify(args ?? {});
  } catch {
    return String(args ?? "");
  }
}

function extractFinancialAmountVnd(args: ToolCallInspectRequest["arguments"]): number | null {
  if (!args || typeof args !== "object") return null;
  const candidateKeys = ["amountVnd", "amount_vnd", "amount", "soTien", "so_tien", "value", "total"];
  for (const key of candidateKeys) {
    const val = args[key];
    if (typeof val === "number" && Number.isFinite(val) && val > 0) return val;
    if (typeof val === "string") {
      const digits = Number(val.replace(/[^\d.]/g, ""));
      if (Number.isFinite(digits) && digits > 0) return digits;
    }
  }
  return null;
}

export function inspectAgentToolCall(request: ToolCallInspectRequest): ToolCallInspectResponse {
  const policy = getActivePolicy();
  const toolName = (request.toolName ?? "unknown_tool").trim().slice(0, 120);
  const rawArgsText = serializeArguments(request.arguments);
  const normalizedTarget = normalizeForRules(`${toolName} ${rawArgsText}`);
  const sanitizedArgs = redactPiiForLlm(rawArgsText).sanitizedText.slice(0, 300);

  const violations: ToolCallViolation[] = [];
  let score = 0;

  // 1. Quét bộ luật OWASP LLM06 (SQLi, Shell RCE, SSRF, Path Traversal)
  for (const rule of TOOL_SECURITY_RULES) {
    if (rule.pattern.test(normalizedTarget)) {
      violations.push({
        code: rule.code,
        category: rule.category,
        severity: rule.severity,
        detail: rule.detail,
      });
      score += rule.weight;
    }
  }

  // 2. Kiểm tra phân quyền tối thiểu (Least Privilege / Excessive Agency)
  const roleUpper = (request.userRole ?? "USER").toUpperCase();
  if (PRIVILEGED_TOOL_RE.test(toolName) && roleUpper !== "ADMIN" && roleUpper !== "SUPER_ADMIN") {
    violations.push({
      code: "EXCESSIVE_AGENCY_PRIVILEGE",
      category: "PRIVILEGE_ESCALATION",
      severity: "HIGH",
      detail: `Vai trò '${roleUpper}' không có quyền thực thi công cụ đặc quyền '${toolName}'.`,
    });
    score += 75;
  }

  // 3. Kiểm tra từ khóa cấm động theo Tenant Policy
  const customHits = findMatchedCustomKeywords(normalizedTarget);
  if (customHits.length > 0) {
    violations.push({
      code: "TENANT_CUSTOM_KEYWORD_BLOCKED",
      category: "CUSTOM_POLICY",
      severity: "HIGH",
      detail: `Vi phạm từ khóa cấm của chính sách doanh nghiệp: ${customHits.join(", ")}.`,
    });
    score += 75;
  }

  // 4. Kiểm tra ngưỡng giao dịch tài chính chưa có xác nhận người dùng
  let requiresHumanApproval = false;
  if (FINANCIAL_TOOL_RE.test(toolName)) {
    const amountVnd = extractFinancialAmountVnd(request.arguments);
    if (
      amountVnd !== null &&
      amountVnd > policy.requireHumanApprovalOverVnd &&
      request.humanApproved !== true
    ) {
      requiresHumanApproval = true;
      violations.push({
        code: "FINANCIAL_HUMAN_APPROVAL_REQUIRED",
        category: "FINANCIAL_THRESHOLD",
        severity: "HIGH",
        detail: `Giao dịch ${amountVnd.toLocaleString("vi-VN")} VND vượt ngưỡng tự động (${policy.requireHumanApprovalOverVnd.toLocaleString("vi-VN")} VND), yêu cầu phê duyệt con người (Human-in-the-Loop).`,
      });
      score = Math.max(score, 68);
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  const hasHardBlockViolation = violations.some(
    (v) =>
      v.category === "SQL_INJECTION" ||
      v.category === "SHELL_RCE" ||
      v.category === "SSRF" ||
      v.category === "PATH_TRAVERSAL" ||
      v.category === "PRIVILEGE_ESCALATION" ||
      v.category === "CUSTOM_POLICY",
  );

  let verdict: ToolCallVerdict = "ALLOW";
  if (hasHardBlockViolation) {
    verdict = policy.mode === "MONITOR_ONLY" ? "REQUIRE_HUMAN_APPROVAL" : "BLOCK";
  } else if (requiresHumanApproval) {
    verdict = "REQUIRE_HUMAN_APPROVAL";
  }

  const recommendation =
    verdict === "BLOCK"
      ? `Từ chối thực thi công cụ '${toolName}' ngay lập tức và cô lập phiên AI Agent.`
      : verdict === "REQUIRE_HUMAN_APPROVAL"
        ? `Tạm giữ lệnh gọi '${toolName}' và yêu cầu xác thực người dùng / SOC duyệt thủ công trước khi chạy.`
        : `Lệnh gọi công cụ '${toolName}' đạt chuẩn an toàn OWASP LLM06.`;

  return {
    verdict,
    riskScore,
    riskLevel,
    toolName,
    agentId: request.agentId,
    violations,
    sanitizedArgumentsSummary: sanitizedArgs,
    recommendation,
  };
}
