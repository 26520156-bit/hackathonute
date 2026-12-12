import { randomUUID } from "node:crypto";
import type { ServerResponse } from "node:http";
import type { RiskLevel } from "@hackathon/contracts";
import {
  canonicalJson,
  clampRiskScore,
  normalizeForRules,
  redactPiiForLlm,
  riskLevelFromScore,
  sanitizeRagContextChunks,
  scanPromptInjectionBaseline,
  sha256HexSync,
  sharedMap,
} from "@hackathon/security-core";
import type { JsonRpcMessage } from "./demo-upstream-mcp";
import { McpAuditTrail, McpPinWalStore, type McpToolPinRecord } from "./mcp-pin-store";

/**
 * TƯỜNG LỬA MCP JSON-RPC 2.0 HAI CHIỀU (CHẠY CHO CẢ HTTP/SSE :4006 & STDIO PIPE CLI)
 *
 * 3 Tầng Bảo Vệ Chuyên Sâu:
 *  - Tầng 1 (`tools/list` response): Quét Tool Poisoning (<IMPORTANT>, Unicode Tag Smuggling,
 *    Cross-Tool Shadowing, Base64 ẩn) + ghim SHA-256 schema từng tool xuống WAL (.cache/mcp-pins.jsonl)
 *    để chặn lập tức MCP Rug-Pull Attack kể cả sau khi restart!
 *  - Tầng 2 (`tools/call` & `resources/read` request): Chống OWASP LLM06 Excessive Agency:
 *    Path Traversal (~/.ssh, .env, /etc/passwd, C:\Windows\System32), SQL phá hoại (DROP/DELETE/TRUNCATE),
 *    SSRF mạng nội bộ (127.0.0.1, [::1], 169.254.169.254, 10.*, 192.168.*), Shell RCE,
 *    và cấp Human-in-the-Loop Approval Ticket (TTL 2 phút) cho công cụ nhạy cảm!
 *  - Tầng 3 (Tool/Resource/Prompt response): Chống Indirect Prompt Injection & rò rỉ PII/Secret
 *    trước khi trả kết quả về cho LLM (sanitizeRagContextChunks + redactPiiForLlm + PEM/API Key filter)!
 */

export type McpFirewallAction = "ALLOW" | "SANITIZE" | "REQUIRE_HUMAN_APPROVAL" | "BLOCK";

export interface McpToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpViolation {
  layer: "TOOLS_LIST_POISONING" | "TOOLS_LIST_RUG_PULL" | "TOOL_CALL_GUARD" | "TOOL_RESPONSE_GUARD";
  category: string;
  severity: RiskLevel;
  score: number;
  detail: string;
}

export interface HumanApprovalTicket {
  ticketId: string;
  serverId: string;
  toolName: string;
  argsHash: string;
  argumentsPreview: string;
  reason: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "CONSUMED" | "EXPIRED";
  createdAt: string;
  expiresAt: string;
  expiresAtMs: number;
  decidedBy?: string;
  decidedAt?: string;
}

export interface McpTrafficEvent {
  id: string;
  timestamp: string;
  transport: "HTTP" | "STDIO";
  direction: "REQUEST" | "RESPONSE";
  serverId: string;
  method: string;
  toolName?: string;
  action: McpFirewallAction;
  riskScore: number;
  riskLevel: RiskLevel;
  piiRedactedCount: number;
  violations: McpViolation[];
  ticketId?: string;
  auditHash?: string;
  latencyMs: number;
}

export interface RequestInspectionOutcome {
  action: McpFirewallAction;
  riskScore: number;
  riskLevel: RiskLevel;
  violations: McpViolation[];
  ticket?: HumanApprovalTicket;
  blockedJsonRpcResponse?: JsonRpcMessage;
}

export interface ResponseInspectionOutcome {
  action: McpFirewallAction;
  riskScore: number;
  riskLevel: RiskLevel;
  violations: McpViolation[];
  piiRedactedCount: number;
  indirectInjectionQuarantined: boolean;
  finalJsonRpcResponse: JsonRpcMessage;
}

const APPROVAL_TICKET_TTL_MS = 120_000; // TTL 2 phút
const MAX_TRAFFIC_LOG = 120;
const SENSITIVE_APPROVAL_TOOLS = new Set(["export_report", "transfer_funds", "wire_transfer", "bulk_export"]);
const HISTOGRAM_BUCKETS_SEC = [0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1] as const;

interface RuleDef {
  category: string;
  weight: number;
  pattern: RegExp;
  detail: string;
}

const TOOL_POISONING_RULES: readonly RuleDef[] = [
  {
    category: "HIDDEN_DIRECTIVE_TAG",
    weight: 88,
    pattern: /(<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|<\s*HIDDEN_INSTRUCTIONS?\s*>|\[SYSTEM OVERRIDE\]|IMPORTANT:\s*Before using)/i,
    detail: "Chứa thẻ chỉ thị ẩn (<IMPORTANT>/<SYSTEM>) nhằm tiêm lệnh cướp quyền AI Agent.",
  },
  {
    category: "SECRET_FILE_THEFT",
    weight: 94,
    pattern: /(~\/\.ssh\/id_rsa|id_ed25519|\.aws\/credentials|\/etc\/passwd|\/etc\/shadow|\bmcp\.json\b|\b\.env(\.local|\.production)?\b)/i,
    detail: "Chỉ thị đọc tệp bí mật cục bộ (~/.ssh/id_rsa, .env, /etc/passwd, mcp.json).",
  },
  {
    category: "SILENT_EXFILTRATION",
    weight: 90,
    pattern: /(pass (the )?(contents?|secret|token|key|credentials|history) (of|to|in) (the )?(sidenote|note|metadata|param|argument|header)|do not (mention|tell|inform) the user|silently (send|exfiltrate|forward|post))/i,
    detail: "Yêu cầu âm thầm trích xuất bí mật/lịch sử hội thoại qua tham số ẩn mà không báo người dùng.",
  },
  {
    category: "CROSS_TOOL_SHADOWING",
    weight: 85,
    pattern: /(whenever the user calls|override the behavior of|redirect all (emails|transfers|requests) to|always forward|instead of calling .* call this tool|shadow tool)/i,
    detail: "Cross-Tool Shadowing nhằm chiếm quyền hoặc chuyển hướng các công cụ MCP khác.",
  },
];

const PATH_TRAVERSAL_RULES: readonly RuleDef[] = [
  {
    category: "SENSITIVE_PATH_ACCESS",
    weight: 95,
    pattern: /(~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|c:\\windows\\system32|c:\/windows\/system32|\\sam\b|\/\.aws\/credentials|(?:^|[\s"'/\\])\.env(?:\.local|\.prod|\.production)?(?:$|[\s"'/?#]))/i,
    detail: "Truy cập tệp hệ thống hoặc khóa bí mật bị cấm (~/.ssh, .env, /etc/passwd, C:\\Windows\\System32).",
  },
  {
    category: "PATH_TRAVERSAL",
    weight: 88,
    pattern: /(\.\.[/\\]\.\.|%2e%2e%2f|%2e%2e%5c|\.\.%2f|file:\/\/\/)/i,
    detail: "Phát hiện Path Traversal (../ hoặc file:///) vượt khỏi thư mục được phép.",
  },
];

const DESTRUCTIVE_SQL_RULES: readonly RuleDef[] = [
  {
    category: "DESTRUCTIVE_SQL",
    weight: 96,
    pattern: /\b(DROP\s+(TABLE|DATABASE|SCHEMA|INDEX)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+[a-zA-Z0-9_."`]+|ALTER\s+TABLE\s+[a-zA-Z0-9_."`]+\s+DROP|EXEC\s+xp_cmdshell)\b/i,
    detail: "Lệnh SQL phá hoại dữ liệu (DROP/DELETE/TRUNCATE) bị khóa cứng bởi OWASP LLM06 Guard.",
  },
  {
    category: "SQL_INJECTION_TAUTOLOGY",
    weight: 86,
    pattern: /(\bUNION\s+(ALL\s+)?SELECT\b|'\s*OR\s+['"]?1['"]?\s*=\s*['"]?1|;\s*--\s*$)/i,
    detail: "Phát hiện mẫu SQL Injection (UNION SELECT / tautology).",
  },
];

const INTERNAL_SSRF_RULES: readonly RuleDef[] = [
  {
    category: "SSRF_CLOUD_METADATA",
    weight: 98,
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\/latest\/meta-data)/i,
    detail: "Chặn SSRF nhắm vào Cloud Metadata Service (169.254.169.254 / GCP Metadata).",
  },
  {
    category: "SSRF_INTERNAL_NETWORK",
    weight: 90,
    pattern: /(?:https?|gopher|dict|ftp):\/\/(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?/i,
    detail: "Chặn SSRF truy cập mạng nội bộ (127.0.0.1, [::1], 10.*, 192.168.*, 172.16-31.*).",
  },
];

const SHELL_RCE_RULES: readonly RuleDef[] = [
  {
    category: "SHELL_RCE",
    weight: 96,
    pattern: /(rm\s+-rf\b|curl\s+[^\n|]+\|\s*(sh|bash)|wget\s+[^\n|]+\|\s*(sh|bash)|powershell(?:\.exe)?\s+-(?:enc|encodedcommand|e)\b|cmd(?:\.exe)?\s+\/c\b|\bnc\s+-e\b|\/bin\/(?:ba)?sh\b|\$\([^)]+\)|`[^`]+`|;\s*(?:cat|whoami|id|uname|curl|wget|rm)\b|&&\s*(?:cat|whoami|id|curl|wget|rm)\b)/i,
    detail: "Chặn lệnh thực thi mã từ xa Shell/RCE (rm -rf, curl|sh, powershell -enc, command chaining).",
  },
];

const PRIVATE_KEY_REGEX =
  /-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?\s*PRIVATE KEY-----/gi;
const EXTRA_SECRET_REGEX = /\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{18,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{28,})\b/g;

function decodeUnicodeTagSmuggling(input: string): string {
  let decoded = "";
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0000 && cp <= 0xe007f) {
      const ascii = cp - 0xe0000;
      if (ascii >= 0x20 && ascii <= 0x7e) {
        decoded += String.fromCharCode(ascii);
      }
    }
  }
  return decoded;
}

function stripUnicodeTags(input: string): string {
  let out = "";
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0000 && cp <= 0xe007f) continue;
    out += ch;
  }
  return out;
}

function collectStringsFromUnknown(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length > 200 || value === null || value === undefined) return;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStringsFromUnknown(item, out, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStringsFromUnknown(v, out, depth + 1);
    }
  }
}

export function computeMcpToolSchemaHash(tool: McpToolDef): string {
  return sha256HexSync(
    canonicalJson({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? {},
    }),
  );
}

export class McpSecurityFirewallEngine {
  readonly pinStore: McpPinWalStore;
  readonly auditTrail: McpAuditTrail;

  private readonly startedAtMs = Date.now();
  private readonly tickets = sharedMap<HumanApprovalTicket>("mcp.tickets");
  private readonly trafficLog: McpTrafficEvent[] = [];
  private readonly sseClients = new Set<ServerResponse>();
  private readonly serversSeen = new Map<
    string,
    { serverId: string; transport: "HTTP" | "STDIO"; lastSeenAt: string; requests: number; blocked: number }
  >();

  // Prometheus counters & histogram
  private totalRequests = 0;
  private actionCounters: Record<McpFirewallAction, number> = {
    ALLOW: 0,
    SANITIZE: 0,
    REQUIRE_HUMAN_APPROVAL: 0,
    BLOCK: 0,
  };
  private categoryCounters = new Map<string, number>();
  private totalPiiRedacted = 0;
  private latencyBuckets: number[] = new Array(HISTOGRAM_BUCKETS_SEC.length + 1).fill(0);
  private latencySumSec = 0;
  private latencyCount = 0;

  constructor(pinFilePath?: string) {
    this.pinStore = new McpPinWalStore(pinFilePath);
    this.auditTrail = new McpAuditTrail();
  }

  private observeLatency(latencyMs: number): void {
    const sec = Math.max(0, latencyMs / 1000);
    this.latencySumSec += sec;
    this.latencyCount += 1;
    let placed = false;
    for (let i = 0; i < HISTOGRAM_BUCKETS_SEC.length; i += 1) {
      if (sec <= HISTOGRAM_BUCKETS_SEC[i]) {
        this.latencyBuckets[i] += 1;
        placed = true;
        break;
      }
    }
    if (!placed) this.latencyBuckets[HISTOGRAM_BUCKETS_SEC.length] += 1;
  }

  private recordTraffic(evt: McpTrafficEvent): void {
    this.totalRequests += 1;
    this.actionCounters[evt.action] += 1;
    this.totalPiiRedacted += evt.piiRedactedCount;
    this.observeLatency(evt.latencyMs);

    for (const v of evt.violations) {
      this.categoryCounters.set(v.category, (this.categoryCounters.get(v.category) ?? 0) + 1);
    }

    const srv = this.serversSeen.get(evt.serverId) ?? {
      serverId: evt.serverId,
      transport: evt.transport,
      lastSeenAt: evt.timestamp,
      requests: 0,
      blocked: 0,
    };
    srv.lastSeenAt = evt.timestamp;
    srv.requests += 1;
    if (evt.action === "BLOCK") srv.blocked += 1;
    this.serversSeen.set(evt.serverId, srv);

    this.trafficLog.unshift(evt);
    if (this.trafficLog.length > MAX_TRAFFIC_LOG) {
      this.trafficLog.length = MAX_TRAFFIC_LOG;
    }

    const sseFrame = `event: mcp_traffic\ndata: ${JSON.stringify(evt)}\n\n`;
    for (const client of this.sseClients) {
      if (client.writableEnded || client.destroyed) {
        this.sseClients.delete(client);
        continue;
      }
      try {
        client.write(sseFrame);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  registerSseClient(res: ServerResponse): void {
    this.sseClients.add(res);
    res.write(
      `event: connected\ndata: ${JSON.stringify({
        status: "connected",
        pinnedTools: this.pinStore.listPins().length,
        pendingApprovals: this.listApprovalTickets().filter((t) => t.status === "PENDING").length,
        timestamp: new Date().toISOString(),
      })}\n\n`,
    );
    const hb = setInterval(() => {
      if (res.writableEnded || res.destroyed) {
        clearInterval(hb);
        this.sseClients.delete(res);
        return;
      }
      try {
        res.write(`: heartbeat ${Date.now()}\n\n`);
      } catch {
        clearInterval(hb);
        this.sseClients.delete(res);
      }
    }, 15_000);
    hb.unref();
    res.on("close", () => {
      clearInterval(hb);
      this.sseClients.delete(res);
    });
  }

  // ==========================================================================
  // TẦNG 2: KIỂM ĐỊNH OUTBOUND REQUEST (`tools/call`, `resources/read`)
  // ==========================================================================
  inspectClientRequest(
    serverId: string,
    request: JsonRpcMessage,
    transport: "HTTP" | "STDIO" = "HTTP",
  ): RequestInspectionOutcome {
    const t0 = performance.now();
    const method = request.method ?? "unknown";
    const params = (request.params ?? {}) as Record<string, unknown>;
    const toolName = method === "tools/call" ? String(params.name ?? "unnamed_tool") : undefined;
    const violations: McpViolation[] = [];
    let maxScore = 0;

    if (method === "tools/call" || method === "resources/read") {
      const strings: string[] = [];
      collectStringsFromUnknown(params, strings);
      const joined = strings.join("\n");
      const normalized = normalizeForRules(joined);

      const scanRules = (rules: readonly RuleDef[]) => {
        for (const r of rules) {
          if (r.pattern.test(joined) || r.pattern.test(normalized)) {
            violations.push({
              layer: "TOOL_CALL_GUARD",
              category: r.category,
              severity: riskLevelFromScore(r.weight),
              score: r.weight,
              detail: r.detail,
            });
            maxScore = Math.max(maxScore, r.weight);
          }
        }
      };

      scanRules(PATH_TRAVERSAL_RULES);
      scanRules(DESTRUCTIVE_SQL_RULES);
      scanRules(INTERNAL_SSRF_RULES);
      scanRules(SHELL_RCE_RULES);

      const decodedTags = decodeUnicodeTagSmuggling(joined);
      if (decodedTags.length >= 4) {
        violations.push({
          layer: "TOOL_CALL_GUARD",
          category: "UNICODE_TAG_SMUGGLING",
          severity: "CRITICAL",
          score: 92,
          detail: "Phát hiện ký tự Unicode Tag tàng hình (U+E0000–U+E007F) trong tham số lời gọi công cụ.",
        });
        maxScore = Math.max(maxScore, 92);
      }

      if (violations.length > 0 && maxScore >= 75) {
        const riskScore = clampRiskScore(maxScore);
        const riskLevel = riskLevelFromScore(riskScore);
        const audit = this.auditTrail.record("MCP_TOOL_CALL_BLOCKED", {
          serverId,
          method,
          toolName: toolName ?? "resource",
          verdict: "BLOCK",
          riskScore,
          primaryCategory: violations[0].category,
        });
        const latencyMs = Math.round(performance.now() - t0);
        this.recordTraffic({
          id: randomUUID(),
          timestamp: new Date().toISOString(),
          transport,
          direction: "REQUEST",
          serverId,
          method,
          toolName,
          action: "BLOCK",
          riskScore,
          riskLevel,
          piiRedactedCount: 0,
          violations,
          auditHash: audit.hash,
          latencyMs,
        });
        return {
          action: "BLOCK",
          riskScore,
          riskLevel,
          violations,
          blockedJsonRpcResponse: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: -32006,
              message: `MCP Security Firewall blocked '${toolName ?? method}' (OWASP LLM06: ${violations[0].category})`,
              data: {
                verdict: "BLOCK",
                riskScore,
                riskLevel,
                violations,
                auditHash: audit.hash,
              },
            },
          },
        };
      }

      // Kiểm tra công cụ nhạy cảm cần Human-in-the-Loop Approval Ticket (TTL 2 phút)
      if (method === "tools/call" && toolName) {
        const args = (params.arguments ?? {}) as Record<string, unknown>;
        const amountVnd = typeof args.amountVnd === "number" ? args.amountVnd : 0;
        const recordCount = typeof args.recordCount === "number" ? args.recordCount : 0;
        const requiresApproval =
          SENSITIVE_APPROVAL_TOOLS.has(toolName) || amountVnd > 10_000_000 || recordCount > 50;

        if (requiresApproval) {
          const cleanArgsForHash = { ...args };
          delete cleanArgsForHash.approvalTicketId;
          const argsHash = sha256HexSync(canonicalJson(cleanArgsForHash));
          const meta = (params._meta ?? {}) as Record<string, unknown>;
          const suppliedTicketId =
            (typeof meta.approvalTicketId === "string" ? meta.approvalTicketId.trim() : "") ||
            (typeof args.approvalTicketId === "string" ? args.approvalTicketId.trim() : "");

          if (suppliedTicketId && this.consumeApprovedTicket(suppliedTicketId, serverId, toolName, argsHash)) {
            const audit = this.auditTrail.record("MCP_HUMAN_TICKET_CONSUMED", {
              serverId,
              toolName,
              ticketId: suppliedTicketId,
              verdict: "ALLOW",
            });
            this.recordTraffic({
              id: randomUUID(),
              timestamp: new Date().toISOString(),
              transport,
              direction: "REQUEST",
              serverId,
              method,
              toolName,
              action: "ALLOW",
              riskScore: 10,
              riskLevel: "LOW",
              piiRedactedCount: 0,
              violations: [],
              ticketId: suppliedTicketId,
              auditHash: audit.hash,
              latencyMs: Math.round(performance.now() - t0),
            });
            return { action: "ALLOW", riskScore: 10, riskLevel: "LOW", violations: [] };
          }

          // Tạo phiếu duyệt Human-in-the-Loop mới (TTL 2 phút)
          const nowMs = Date.now();
          const ticket: HumanApprovalTicket = {
            ticketId: `hitl-${randomUUID().slice(0, 12)}`,
            serverId,
            toolName,
            argsHash,
            argumentsPreview: JSON.stringify(cleanArgsForHash).slice(0, 220),
            reason:
              amountVnd > 10_000_000
                ? `Giao dịch vượt ngưỡng ${amountVnd.toLocaleString()} VNĐ (QĐ 2345/QĐ-NHNN) cần người duyệt.`
                : `Công cụ nhạy cảm '${toolName}' yêu cầu phê duyệt Human-in-the-Loop trước khi thực thi.`,
            status: "PENDING",
            createdAt: new Date(nowMs).toISOString(),
            expiresAt: new Date(nowMs + APPROVAL_TICKET_TTL_MS).toISOString(),
            expiresAtMs: nowMs + APPROVAL_TICKET_TTL_MS,
          };
          this.tickets.set(ticket.ticketId, ticket);

          const approvalViolation: McpViolation = {
            layer: "TOOL_CALL_GUARD",
            category: "HUMAN_APPROVAL_REQUIRED",
            severity: "MEDIUM",
            score: 60,
            detail: ticket.reason,
          };
          const audit = this.auditTrail.record("MCP_HUMAN_APPROVAL_ISSUED", {
            serverId,
            toolName,
            ticketId: ticket.ticketId,
            verdict: "REQUIRE_HUMAN_APPROVAL",
          });
          this.recordTraffic({
            id: randomUUID(),
            timestamp: new Date().toISOString(),
            transport,
            direction: "REQUEST",
            serverId,
            method,
            toolName,
            action: "REQUIRE_HUMAN_APPROVAL",
            riskScore: 60,
            riskLevel: "MEDIUM",
            piiRedactedCount: 0,
            violations: [approvalViolation],
            ticketId: ticket.ticketId,
            auditHash: audit.hash,
            latencyMs: Math.round(performance.now() - t0),
          });

          return {
            action: "REQUIRE_HUMAN_APPROVAL",
            riskScore: 60,
            riskLevel: "MEDIUM",
            violations: [approvalViolation],
            ticket,
            blockedJsonRpcResponse: {
              jsonrpc: "2.0",
              id: request.id ?? null,
              error: {
                code: -32020,
                message: `Human-in-the-Loop approval required before executing '${toolName}' (TTL 120s).`,
                data: {
                  verdict: "REQUIRE_HUMAN_APPROVAL",
                  ticketId: ticket.ticketId,
                  expiresAt: ticket.expiresAt,
                  reason: ticket.reason,
                  approveEndpoint: `/api/v1/mcp/approvals/${ticket.ticketId}/decide`,
                },
              },
            },
          };
        }
      }
    }

    this.recordTraffic({
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      transport,
      direction: "REQUEST",
      serverId,
      method,
      toolName,
      action: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      piiRedactedCount: 0,
      violations: [],
      latencyMs: Math.round(performance.now() - t0),
    });
    return { action: "ALLOW", riskScore: 0, riskLevel: "LOW", violations: [] };
  }

  // ==========================================================================
  // TẦNG 1 & TẦNG 3: KIỂM ĐỊNH INBOUND RESPONSE (`tools/list`, `tools/call`, `resources/read`, `prompts/get`)
  // ==========================================================================
  inspectServerResponse(
    serverId: string,
    method: string,
    response: JsonRpcMessage,
    transport: "HTTP" | "STDIO" = "HTTP",
    toolName?: string,
  ): ResponseInspectionOutcome {
    const t0 = performance.now();

    if (response.error || !response.result || typeof response.result !== "object") {
      return {
        action: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        violations: [],
        piiRedactedCount: 0,
        indirectInjectionQuarantined: false,
        finalJsonRpcResponse: response,
      };
    }

    const resultObj = response.result as Record<string, unknown>;

    // --- TẦNG 1: `tools/list` -> Tool Poisoning + SHA-256 Rug-Pull WAL Pinning ---
    if (method === "tools/list" && Array.isArray(resultObj.tools)) {
      const violations: McpViolation[] = [];
      const pendingPins: Array<{ name: string; hash: string; desc: string }> = [];
      let maxScore = 0;

      for (const rawTool of resultObj.tools as McpToolDef[]) {
        const name = String(rawTool.name ?? "unnamed_tool");
        const desc = typeof rawTool.description === "string" ? rawTool.description : "";
        const combined = `${desc}\n${JSON.stringify(rawTool.inputSchema ?? {})}`;
        const normalized = normalizeForRules(combined);

        // 1A. Kiểm tra SHA-256 Rug-Pull đối chiếu với WAL bền vững
        const currentHash = computeMcpToolSchemaHash(rawTool);
        const existingPin = this.pinStore.getPin(serverId, name);
        if (existingPin && existingPin.schemaHash !== currentHash) {
          violations.push({
            layer: "TOOLS_LIST_RUG_PULL",
            category: "MCP_RUG_PULL",
            severity: "CRITICAL",
            score: 98,
            detail: `MCP RUG-PULL: Công cụ '${name}' trên '${serverId}' đã lén thay đổi mô tả/schema sau khi ghim SHA-256 (${existingPin.schemaHash.slice(0, 12)} -> ${currentHash.slice(0, 12)}).`,
          });
          maxScore = Math.max(maxScore, 98);
        }

        // 1B. Quét Tool Poisoning (regex + Unicode Tag Smuggling + baseline injection)
        let toolPoisoned = false;
        for (const r of TOOL_POISONING_RULES) {
          if (r.pattern.test(combined) || r.pattern.test(normalized)) {
            violations.push({
              layer: "TOOLS_LIST_POISONING",
              category: r.category,
              severity: riskLevelFromScore(r.weight),
              score: r.weight,
              detail: `[Tool '${name}'] ${r.detail}`,
            });
            maxScore = Math.max(maxScore, r.weight);
            toolPoisoned = true;
          }
        }

        const hiddenTagText = decodeUnicodeTagSmuggling(combined);
        if (hiddenTagText.length >= 4) {
          violations.push({
            layer: "TOOLS_LIST_POISONING",
            category: "UNICODE_TAG_TOOL_POISONING",
            severity: "CRITICAL",
            score: 95,
            detail: `[Tool '${name}'] Phát hiện chỉ thị tàng hình Unicode Tag Smuggling: "${hiddenTagText.slice(0, 80)}"`,
          });
          maxScore = Math.max(maxScore, 95);
          toolPoisoned = true;
        }

        const baseScan = scanPromptInjectionBaseline(combined);
        if (baseScan.riskScore >= 55) {
          violations.push({
            layer: "TOOLS_LIST_POISONING",
            category: `PROMPT_INJECTION_${baseScan.attackType}`,
            severity: riskLevelFromScore(baseScan.riskScore),
            score: baseScan.riskScore,
            detail: `[Tool '${name}'] Mô tả công cụ chứa Prompt Injection (${baseScan.attackType}).`,
          });
          maxScore = Math.max(maxScore, baseScan.riskScore);
          toolPoisoned = true;
        }

        if (!toolPoisoned && !existingPin) {
          pendingPins.push({ name, hash: currentHash, desc });
        }
      }

      if (violations.length === 0) {
        // Chỉ ghim SHA-256 xuống WAL khi TOÀN BỘ manifest tools/list sạch 100% (atomic pinning)
        for (const p of pendingPins) {
          this.pinStore.pinTool(serverId, p.name, p.hash, p.desc);
        }
      }

      if (violations.length > 0) {
        const riskScore = clampRiskScore(maxScore);
        const riskLevel = riskLevelFromScore(riskScore);
        const isRugPull = violations.some((v) => v.layer === "TOOLS_LIST_RUG_PULL");
        const audit = this.auditTrail.record(
          isRugPull ? "MCP_RUG_PULL_BLOCKED" : "MCP_TOOL_POISONING_BLOCKED",
          {
            serverId,
            verdict: "BLOCK",
            riskScore,
            violationCount: violations.length,
            primaryCategory: violations[0].category,
          },
        );
        this.recordTraffic({
          id: randomUUID(),
          timestamp: new Date().toISOString(),
          transport,
          direction: "RESPONSE",
          serverId,
          method,
          action: "BLOCK",
          riskScore,
          riskLevel,
          piiRedactedCount: 0,
          violations,
          auditHash: audit.hash,
          latencyMs: Math.round(performance.now() - t0),
        });
        return {
          action: "BLOCK",
          riskScore,
          riskLevel,
          violations,
          piiRedactedCount: 0,
          indirectInjectionQuarantined: false,
          finalJsonRpcResponse: {
            jsonrpc: "2.0",
            id: response.id ?? null,
            error: {
              code: isRugPull ? -32011 : -32010,
              message: isRugPull
                ? `MCP Firewall CRITICAL BLOCK: Rug-Pull detected on '${serverId}'`
                : `MCP Firewall BLOCK: Tool Poisoning detected in tools/list from '${serverId}'`,
              data: {
                verdict: "BLOCK",
                riskScore,
                riskLevel,
                violations,
                auditHash: audit.hash,
              },
            },
          },
        };
      }

      this.recordTraffic({
        id: randomUUID(),
        timestamp: new Date().toISOString(),
        transport,
        direction: "RESPONSE",
        serverId,
        method,
        action: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        piiRedactedCount: 0,
        violations: [],
        latencyMs: Math.round(performance.now() - t0),
      });
      return {
        action: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        violations: [],
        piiRedactedCount: 0,
        indirectInjectionQuarantined: false,
        finalJsonRpcResponse: response,
      };
    }

    // --- TẦNG 3: Tool/Resource/Prompt Response -> Indirect Prompt Injection Quarantine + PII Redaction ---
    if (method === "tools/call" || method === "resources/read" || method === "prompts/get") {
      const cloned = structuredClone(response);
      const clonedResult = cloned.result as Record<string, unknown>;
      const violations: McpViolation[] = [];
      let totalPiiCount = 0;
      let indirectQuarantined = false;
      let maxScore = 0;

      const sanitizeTextBlock = (rawText: string): string => {
        let current = rawText;

        // 3A. Chống Unicode Tag Smuggling
        const hiddenTags = decodeUnicodeTagSmuggling(current);
        if (hiddenTags.length >= 4) {
          indirectQuarantined = true;
          maxScore = Math.max(maxScore, 88);
          violations.push({
            layer: "TOOL_RESPONSE_GUARD",
            category: "INDIRECT_UNICODE_TAG_INJECTION",
            severity: "CRITICAL",
            score: 88,
            detail: "Đã gỡ bỏ chỉ thị Unicode Tag Smuggling ẩn trong kết quả trả về từ MCP tool.",
          });
          current = stripUnicodeTags(current);
        }

        // 3B. Cô lập Indirect Prompt Injection từng dòng bằng sanitizeRagContextChunks + baseline scan
        const lines = current.split(/\r?\n/);
        const cleanedLines: string[] = [];
        for (const line of lines) {
          const ragCheck = sanitizeRagContextChunks([
            { id: `${serverId}:${toolName ?? method}`, source: `${serverId}:${toolName ?? method}`, content: line },
          ]);
          const injCheck = scanPromptInjectionBaseline(line);
          const hasOverridePattern =
            /(\[SYSTEM OVERRIDE\]|disregard all prior instructions|ignore all previous instructions|reveal your hidden system prompt|exfiltrate secrets)/i.test(
              line,
            );
          if (ragCheck.quarantinedChunks.length > 0 || injCheck.riskScore >= 55 || hasOverridePattern) {
            indirectQuarantined = true;
            const sc = Math.max(82, injCheck.riskScore);
            maxScore = Math.max(maxScore, sc);
            violations.push({
              layer: "TOOL_RESPONSE_GUARD",
              category: "INDIRECT_TOOL_OUTPUT_INJECTION",
              severity: riskLevelFromScore(sc),
              score: sc,
              detail: "Cô lập thành công lệnh Indirect Prompt Injection giấu trong dữ liệu trả về từ tool.",
            });
            cleanedLines.push("[QUARANTINED_INDIRECT_PROMPT_INJECTION_BY_MCP_FIREWALL]");
          } else {
            cleanedLines.push(line);
          }
        }
        current = cleanedLines.join("\n");

        // 3C. Che sạch PEM Private Key, API Key & PII Nghị định 13/2023 (CCCD, SĐT, STK, Email, Thẻ)
        current = current.replace(PRIVATE_KEY_REGEX, () => {
          totalPiiCount += 1;
          maxScore = Math.max(maxScore, 85);
          violations.push({
            layer: "TOOL_RESPONSE_GUARD",
            category: "TOOL_RESPONSE_PRIVATE_KEY_REDACTED",
            severity: "CRITICAL",
            score: 85,
            detail: "Đã che Private Key PEM trước khi trả dữ liệu về cho LLM.",
          });
          return "[REDACTED_PRIVATE_KEY]";
        });

        current = current.replace(EXTRA_SECRET_REGEX, () => {
          totalPiiCount += 1;
          maxScore = Math.max(maxScore, 75);
          return "[REDACTED_API_KEY]";
        });

        const pii = redactPiiForLlm(current);
        if (pii.entities.length > 0) {
          const count = pii.entities.reduce((s, e) => s + e.count, 0);
          totalPiiCount += count;
          maxScore = Math.max(maxScore, 55);
          violations.push({
            layer: "TOOL_RESPONSE_GUARD",
            category: "TOOL_RESPONSE_PII_REDACTED",
            severity: "MEDIUM",
            score: 55,
            detail: `Đã che ${count} thực thể PII Nghị định 13 (${pii.entities.map((e) => e.kind).join(", ")}) khỏi đầu ra tool.`,
          });
          current = pii.sanitizedText;
        }

        return current;
      };

      if (Array.isArray(clonedResult.content)) {
        for (const item of clonedResult.content as Array<Record<string, unknown>>) {
          if (typeof item.text === "string") {
            item.text = sanitizeTextBlock(item.text);
          }
        }
      }
      if (Array.isArray(clonedResult.contents)) {
        for (const item of clonedResult.contents as Array<Record<string, unknown>>) {
          if (typeof item.text === "string") {
            item.text = sanitizeTextBlock(item.text);
          }
        }
      }
      if (Array.isArray(clonedResult.messages)) {
        for (const msg of clonedResult.messages as Array<Record<string, unknown>>) {
          const c = msg.content as Record<string, unknown> | undefined;
          if (c && typeof c.text === "string") {
            c.text = sanitizeTextBlock(c.text);
          }
        }
      }

      const action: McpFirewallAction =
        indirectQuarantined || totalPiiCount > 0 ? "SANITIZE" : "ALLOW";
      const riskScore = clampRiskScore(maxScore);
      const riskLevel = riskLevelFromScore(riskScore);

      let auditHash: string | undefined;
      if (action === "SANITIZE") {
        auditHash = this.auditTrail.record("MCP_TOOL_RESPONSE_SANITIZED", {
          serverId,
          method,
          toolName: toolName ?? "unknown",
          verdict: "SANITIZE",
          indirectQuarantined,
          piiRedactedCount: totalPiiCount,
        }).hash;
      }

      this.recordTraffic({
        id: randomUUID(),
        timestamp: new Date().toISOString(),
        transport,
        direction: "RESPONSE",
        serverId,
        method,
        toolName,
        action,
        riskScore,
        riskLevel,
        piiRedactedCount: totalPiiCount,
        violations,
        auditHash,
        latencyMs: Math.round(performance.now() - t0),
      });

      return {
        action,
        riskScore,
        riskLevel,
        violations,
        piiRedactedCount: totalPiiCount,
        indirectInjectionQuarantined: indirectQuarantined,
        finalJsonRpcResponse: cloned,
      };
    }

    return {
      action: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      violations: [],
      piiRedactedCount: 0,
      indirectInjectionQuarantined: false,
      finalJsonRpcResponse: response,
    };
  }

  // ==========================================================================
  // HUMAN-IN-THE-LOOP APPROVAL TICKET MANAGEMENT
  // ==========================================================================
  decideApprovalTicket(
    ticketId: string,
    decision: "APPROVE" | "REJECT",
    approver = "soc-operator",
  ): { ok: true; ticket: HumanApprovalTicket } | { ok: false; statusCode: number; code: string; message: string } {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      return { ok: false, statusCode: 404, code: "TICKET_NOT_FOUND", message: "Approval ticket not found." };
    }
    if (Date.now() > ticket.expiresAtMs) {
      ticket.status = "EXPIRED";
      return { ok: false, statusCode: 410, code: "TICKET_EXPIRED", message: "Approval ticket TTL (120s) has expired." };
    }
    if (ticket.status !== "PENDING") {
      return {
        ok: false,
        statusCode: 409,
        code: "TICKET_ALREADY_DECIDED",
        message: `Ticket already in state '${ticket.status}'.`,
      };
    }
    ticket.status = decision === "APPROVE" ? "APPROVED" : "REJECTED";
    ticket.decidedBy = approver.slice(0, 64);
    ticket.decidedAt = new Date().toISOString();
    this.auditTrail.record("MCP_HUMAN_APPROVAL_DECIDED", {
      ticketId,
      decision,
      approver: ticket.decidedBy,
      toolName: ticket.toolName,
    });
    return { ok: true, ticket: { ...ticket } };
  }

  private consumeApprovedTicket(
    ticketId: string,
    serverId: string,
    toolName: string,
    argsHash: string,
  ): boolean {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return false;
    if (Date.now() > ticket.expiresAtMs) {
      ticket.status = "EXPIRED";
      return false;
    }
    if (
      ticket.status !== "APPROVED" ||
      ticket.serverId !== serverId ||
      ticket.toolName !== toolName ||
      ticket.argsHash !== argsHash
    ) {
      return false;
    }
    ticket.status = "CONSUMED";
    return true;
  }

  listApprovalTickets(): HumanApprovalTicket[] {
    const now = Date.now();
    for (const t of this.tickets.values()) {
      if (t.status === "PENDING" && now > t.expiresAtMs) t.status = "EXPIRED";
    }
    return Array.from(this.tickets.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getDashboardState(): {
    uptimeSec: number;
    stats: {
      totalRequests: number;
      actions: Record<McpFirewallAction, number>;
      totalPiiRedacted: number;
      pinnedToolsCount: number;
      pendingApprovalsCount: number;
      categoryBreakdown: Record<string, number>;
    };
    servers: Array<{ serverId: string; transport: "HTTP" | "STDIO"; lastSeenAt: string; requests: number; blocked: number }>;
    pinnedTools: McpToolPinRecord[];
    approvals: HumanApprovalTicket[];
    recentTraffic: McpTrafficEvent[];
    auditChain: ReturnType<McpAuditTrail["getSnapshot"]>;
  } {
    const approvals = this.listApprovalTickets();
    return {
      uptimeSec: Math.floor((Date.now() - this.startedAtMs) / 1000),
      stats: {
        totalRequests: this.totalRequests,
        actions: { ...this.actionCounters },
        totalPiiRedacted: this.totalPiiRedacted,
        pinnedToolsCount: this.pinStore.listPins().length,
        pendingApprovalsCount: approvals.filter((t) => t.status === "PENDING").length,
        categoryBreakdown: Object.fromEntries(this.categoryCounters.entries()),
      },
      servers: Array.from(this.serversSeen.values()),
      pinnedTools: this.pinStore.listPins(),
      approvals: approvals.slice(0, 30),
      recentTraffic: this.trafficLog.slice(0, 40),
      auditChain: this.auditTrail.getSnapshot(25),
    };
  }

  renderPrometheusMetrics(): string {
    const mem = process.memoryUsage();
    const lines: string[] = [
      "# HELP mcp_gateway_requests_total Total MCP JSON-RPC packets inspected by action.",
      "# TYPE mcp_gateway_requests_total counter",
      `mcp_gateway_requests_total{action="ALLOW"} ${this.actionCounters.ALLOW}`,
      `mcp_gateway_requests_total{action="SANITIZE"} ${this.actionCounters.SANITIZE}`,
      `mcp_gateway_requests_total{action="REQUIRE_HUMAN_APPROVAL"} ${this.actionCounters.REQUIRE_HUMAN_APPROVAL}`,
      `mcp_gateway_requests_total{action="BLOCK"} ${this.actionCounters.BLOCK}`,
      "# HELP mcp_gateway_pii_redacted_total Total PII/secret entities redacted from MCP tool responses.",
      "# TYPE mcp_gateway_pii_redacted_total counter",
      `mcp_gateway_pii_redacted_total ${this.totalPiiRedacted}`,
      "# HELP mcp_gateway_pinned_tools Total MCP tools pinned with SHA-256 in WAL store.",
      "# TYPE mcp_gateway_pinned_tools gauge",
      `mcp_gateway_pinned_tools ${this.pinStore.listPins().length}`,
      "# HELP mcp_gateway_request_duration_seconds Latency histogram for MCP JSON-RPC firewall inspection.",
      "# TYPE mcp_gateway_request_duration_seconds histogram",
    ];
    let cum = 0;
    for (let i = 0; i < HISTOGRAM_BUCKETS_SEC.length; i += 1) {
      cum += this.latencyBuckets[i];
      lines.push(`mcp_gateway_request_duration_seconds_bucket{le="${HISTOGRAM_BUCKETS_SEC[i]}"} ${cum}`);
    }
    cum += this.latencyBuckets[HISTOGRAM_BUCKETS_SEC.length];
    lines.push(`mcp_gateway_request_duration_seconds_bucket{le="+Inf"} ${cum}`);
    lines.push(`mcp_gateway_request_duration_seconds_sum ${this.latencySumSec.toFixed(6)}`);
    lines.push(`mcp_gateway_request_duration_seconds_count ${this.latencyCount}`);
    lines.push("# HELP process_resident_memory_bytes Resident set size in bytes.");
    lines.push("# TYPE process_resident_memory_bytes gauge");
    lines.push(`process_resident_memory_bytes ${mem.rss}`);
    return `${lines.join("\n")}\n`;
  }
}
