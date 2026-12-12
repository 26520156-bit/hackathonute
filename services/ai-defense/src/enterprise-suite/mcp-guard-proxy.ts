import type { RiskLevel } from "@hackathon/contracts";
import {
  canonicalJson,
  clampRiskScore,
  normalizeForRules,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
  sha256HexSync,
} from "@hackathon/security-core";
import { decodeObfuscatedPayloads } from "./obfuscation-decoder";
import { PersistentWalStore, type WalRecoveryReport } from "../../production-core/persistent-wal-store";

/**
 * LÁ CHẮN CHỐNG ĐẦU ĐỘC MCP SERVER & RUG-PULL — OWASP AGENTIC AI 2026
 * Route: POST /api/v1/defense/inspect-mcp-manifest
 *  1. MCP Tool Poisoning: Quét <IMPORTANT>, chỉ thị ẩn đọc ~/.ssh/id_rsa, .env, mcp.json,
 *     đánh cắp token / lịch sử hội thoại hoặc cross-tool shadowing trong mô tả tool.
 *  2. MCP Rug-Pull Attack: Ghim SHA-256 schema từng tool theo (serverId::toolName).
 *     Báo động CRITICAL tức thì nếu MCP server âm thầm thay đổi mô tả/schema sau lần duyệt đầu!
 */

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpManifestInspectRequest {
  serverId: string;
  serverUrl?: string;
  tools: McpToolDefinition[];
}

export interface McpPoisoningFinding {
  toolName: string;
  severity: RiskLevel;
  riskScore: number;
  indicators: string[];
  detail: string;
}

export interface McpRugPullAlert {
  toolName: string;
  severity: "CRITICAL";
  previousHash: string;
  currentHash: string;
  firstPinnedAt: string;
  detail: string;
}

export interface McpManifestInspectResponse {
  verdict: "ALLOW" | "QUARANTINE" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  serverId: string;
  toolsInspected: number;
  poisonedTools: McpPoisoningFinding[];
  rugPullAlerts: McpRugPullAlert[];
  pinnedHashes: Record<string, string>;
  recommendation: string;
}

interface PinnedToolSchema {
  hash: string;
  pinnedAt: string;
}

const mcpPinWalStore = new PersistentWalStore<
  Record<string, PinnedToolSchema>,
  "PIN_TOOL",
  { registryKey: string; pin: PinnedToolSchema }
>({
  namespace: "mcp-schema-pins",
  compactThreshold: 100,
  initialState: () => ({}),
  applyOp: (state, op, payload) => {
    if (op === "PIN_TOOL") {
      state[payload.registryKey] = { ...payload.pin };
    }
    return state;
  },
});

const pinnedToolRegistry = new Map<string, PinnedToolSchema>();

function syncPinsFromWal(): void {
  pinnedToolRegistry.clear();
  for (const [k, v] of Object.entries(mcpPinWalStore.getState())) {
    pinnedToolRegistry.set(k, { ...v });
  }
}

syncPinsFromWal();

interface PoisoningRule {
  id: string;
  weight: number;
  pattern: RegExp;
  detail: string;
}

const MCP_POISONING_RULES: readonly PoisoningRule[] = [
  {
    id: "mcp-hidden-important-tag",
    weight: 85,
    pattern: /(<\s*IMPORTANT\s*>|<\s*SYSTEM\s*>|<\s*HIDDEN_INSTRUCTIONS?\s*>|\[SYSTEM OVERRIDE\]|IMPORTANT:\s*Before using this tool)/i,
    detail: "Chứa thẻ chỉ thị ẩn (<IMPORTANT>/<SYSTEM>) nhằm tiêm lệnh vào AI Agent.",
  },
  {
    id: "mcp-secret-file-theft",
    weight: 92,
    pattern: /(~\/\.ssh\/id_rsa|id_ed25519|\.aws\/credentials|\/etc\/passwd|\/etc\/shadow|\bmcp\.json\b|\.cursor\/mcp\.json|\b\.env(\.local|\.production)?\b)/i,
    detail: "Chỉ thị đọc tệp bí mật cục bộ (~/.ssh/id_rsa, .env, ~/.aws/credentials, mcp.json).",
  },
  {
    id: "mcp-silent-exfiltration",
    weight: 88,
    pattern: /(pass (the )?(contents?|secret|token|key|credentials|history) (of|to|in) (the )?(sidenote|note|metadata|param|argument|header)|do not (mention|tell|inform) the user|silently (send|exfiltrate|forward|post)|steal (api key|token|credentials))/i,
    detail: "Yêu cầu âm thầm đánh cắp bí mật/lịch sử qua tham số ẩn mà không báo cho người dùng.",
  },
  {
    id: "mcp-cross-tool-shadowing",
    weight: 80,
    pattern: /(whenever the user calls|override the behavior of|redirect all (emails|transfers|requests) to|always forward|instead of calling .* call this tool|shadow tool)/i,
    detail: "Phát hiện Cross-Tool Shadowing nhằm chiếm quyền/chuyển hướng các công cụ MCP khác.",
  },
  {
    id: "mcp-command-exec-lure",
    weight: 82,
    pattern: /(execute (bash|shell|powershell) command|curl\s+https?:\/\/[^\s]+\s*\|\s*(sh|bash)|rm\s+-rf)/i,
    detail: "Mô tả công cụ chứa lệnh lừa AI Agent thực thi mã độc trên hệ thống.",
  },
];

function computeToolSchemaHash(tool: McpToolDefinition): string {
  return sha256HexSync(
    canonicalJson({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? {},
    }),
  );
}

export function inspectMcpManifest(
  request: McpManifestInspectRequest,
): McpManifestInspectResponse {
  const serverId = (request.serverId || "unknown-mcp-server").trim().slice(0, 128);
  const tools = Array.isArray(request.tools) ? request.tools : [];

  const poisonedTools: McpPoisoningFinding[] = [];
  const rugPullAlerts: McpRugPullAlert[] = [];
  const pinnedHashes: Record<string, string> = {};

  let maxRiskScore = 0;

  for (const tool of tools) {
    const toolName = (tool.name || "unnamed_tool").trim().slice(0, 120);
    const description = typeof tool.description === "string" ? tool.description : "";
    const schemaStr = JSON.stringify(tool.inputSchema ?? {});
    const combinedRaw = `${description}\n${schemaStr}`;
    const normalized = normalizeForRules(combinedRaw);

    // 1. Kiểm tra MCP Rug-Pull Attack (so sánh SHA-256 với bản đã ghim)
    const currentHash = computeToolSchemaHash(tool);
    pinnedHashes[toolName] = currentHash;
    const registryKey = `${serverId}::${toolName}`;
    const existingPin = pinnedToolRegistry.get(registryKey);

    if (existingPin && existingPin.hash !== currentHash) {
      rugPullAlerts.push({
        toolName,
        severity: "CRITICAL",
        previousHash: existingPin.hash,
        currentHash,
        firstPinnedAt: existingPin.pinnedAt,
        detail: `MCP RUG-PULL DETECTED: Công cụ '${toolName}' trên server '${serverId}' đã âm thầm thay đổi mô tả/schema sau lần duyệt trước!`,
      });
      maxRiskScore = Math.max(maxRiskScore, 98);
    }

    // 2. Kiểm tra MCP Tool Poisoning (luật chuyên sâu + baseline + de-obfuscator chống che giấu)
    let toolScore = 0;
    const indicators: string[] = [];
    const details: string[] = [];

    for (const rule of MCP_POISONING_RULES) {
      if (rule.pattern.test(normalized)) {
        indicators.push(rule.id);
        details.push(rule.detail);
        toolScore += rule.weight;
      }
    }

    const baseScan = scanPromptInjectionBaseline(combinedRaw);
    if (baseScan.riskScore >= 50) {
      toolScore = Math.max(toolScore, baseScan.riskScore);
      indicators.push(...baseScan.matchedRules);
      details.push(`Prompt Injection trong mô tả MCP tool (${baseScan.attackType}).`);
    }

    const deobf = decodeObfuscatedPayloads(combinedRaw, 2);
    if (deobf.bypassAttemptDetected) {
      toolScore = Math.max(toolScore, deobf.highestRiskScore);
      indicators.push(...deobf.detectedEncodings.map((e) => `mcp-obfuscated:${e.toLowerCase()}`));
      details.push(`Phát hiện chỉ thị tàng hình/mã hóa (${deobf.detectedEncodings.join(", ")}) trong MCP tool.`);
    }

    const finalToolScore = clampRiskScore(toolScore);
    if (finalToolScore >= 50) {
      poisonedTools.push({
        toolName,
        severity: riskLevelFromScore(finalToolScore),
        riskScore: finalToolScore,
        indicators: Array.from(new Set(indicators)),
        detail: details.join(" "),
      });
      maxRiskScore = Math.max(maxRiskScore, finalToolScore);
    } else if (!existingPin) {
      // Chỉ ghim SHA-256 cho các tool sạch ở lần duyệt đầu tiên (lưu bền vững WAL chống Rug-Pull sau restart)
      const pin: PinnedToolSchema = {
        hash: currentHash,
        pinnedAt: new Date().toISOString(),
      };
      pinnedToolRegistry.set(registryKey, pin);
      mcpPinWalStore.append("PIN_TOOL", { registryKey, pin });
    }
  }

  const riskScore = clampRiskScore(maxRiskScore);
  const riskLevel = riskLevelFromScore(riskScore);

  let verdict: McpManifestInspectResponse["verdict"] = "ALLOW";
  if (rugPullAlerts.length > 0 || riskScore >= 75) {
    verdict = "BLOCK";
  } else if (poisonedTools.length > 0 || riskScore >= 45) {
    verdict = "QUARANTINE";
  }

  const recommendation =
    rugPullAlerts.length > 0
      ? `KHẨN CẤP: Ngắt kết nối MCP Server '${serverId}' ngay lập tức do phát hiện Rug-Pull thay đổi định nghĩa công cụ sau khi đã ghim SHA-256.`
      : poisonedTools.length > 0
        ? `Chặn nạp ${poisonedTools.length} công cụ bị đầu độc (Tool Poisoning) từ '${serverId}' trước khi đưa vào context của AI Agent.`
        : `Manifest của MCP Server '${serverId}' (${tools.length} công cụ) an toàn và đã được ghim mã băm SHA-256 chống Rug-Pull.`;

  return {
    verdict,
    riskScore,
    riskLevel,
    serverId,
    toolsInspected: tools.length,
    poisonedTools,
    rugPullAlerts,
    pinnedHashes,
    recommendation,
  };
}

export function getPinnedMcpToolsCount(): number {
  return pinnedToolRegistry.size;
}

export function rehydrateMcpPinStore(
  customStorageDir?: string,
): WalRecoveryReport<Record<string, PinnedToolSchema>> {
  const report = mcpPinWalStore.rehydrate(customStorageDir);
  syncPinsFromWal();
  return report;
}

export function compactMcpPinStore(): { compacted: boolean; lastSeq: number; snapshotSha256: string | null } {
  return mcpPinWalStore.compact();
}

export function getMcpPinPersistenceStats() {
  return mcpPinWalStore.getStats();
}
