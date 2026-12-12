import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import type { JsonRpcMessage } from "../src/demo-upstream-mcp";
import { McpSecurityFirewallEngine } from "../src/mcp-proxy-core";

/**
 * REAL STDIO PIPE FIREWALL CLI CHO BẤT KỲ MCP SERVER NÀO (Antigravity / Claude Desktop / Cursor)
 * Cách dùng:
 *   npx tsx services/mcp-security-gateway/cli/mcp-shield-proxy.ts -- npx tsx services/mcp-security-gateway/src/demo-upstream-mcp.ts
 *   npx tsx services/mcp-security-gateway/cli/mcp-shield-proxy.ts --server-id prod-docs --pin-file .cache/pins.jsonl -- node server.js
 *
 * Nguyên tắc STDIO tinh khiết:
 *  - `process.stdout` CHỈ chứa JSON-RPC 2.0 thuần túy (1 dòng = 1 gói tin) gửi về MCP Client.
 *  - Mọi nhật ký bảo mật đều ghi ra `process.stderr` để không bao giờ làm hỏng khung giao thức MCP.
 */

interface PendingRequestMeta {
  method: string;
  toolName?: string;
}

export function parseCliArgs(argv: readonly string[]): {
  serverId: string;
  pinFile?: string;
  command: string;
  commandArgs: string[];
} {
  let serverId = "stdio-mcp-server";
  let pinFile: string | undefined;
  const separatorIdx = argv.indexOf("--");

  const flagSlice = separatorIdx >= 0 ? argv.slice(0, separatorIdx) : [];
  const cmdSlice = separatorIdx >= 0 ? argv.slice(separatorIdx + 1) : argv;

  for (let i = 0; i < flagSlice.length; i += 1) {
    if (flagSlice[i] === "--server-id" && flagSlice[i + 1]) {
      serverId = flagSlice[i + 1];
      i += 1;
    } else if (flagSlice[i] === "--pin-file" && flagSlice[i + 1]) {
      pinFile = flagSlice[i + 1];
      i += 1;
    }
  }

  const [command, ...commandArgs] = cmdSlice;
  if (!command) {
    throw new Error(
      "Usage: mcp-shield-proxy [--server-id <id>] [--pin-file <path>] -- <upstream-cmd> [args...]",
    );
  }

  return { serverId, pinFile, command, commandArgs };
}

export function runStdioPipeFirewall(argv: readonly string[]): void {
  const { serverId, pinFile, command, commandArgs } = parseCliArgs(argv);
  const firewall = new McpSecurityFirewallEngine(pinFile);
  const pendingById = new Map<string, PendingRequestMeta>();

  const resolvedCommand =
    process.platform === "win32" && (command === "npx" || command === "npm")
      ? `${command}.cmd`
      : command;

  const child = spawn(resolvedCommand, commandArgs, {
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });

  process.stderr.write(
    `[mcp-shield-proxy] Active STDIO Firewall wrapping '${command} ${commandArgs.join(" ")}' (serverId=${serverId}, pins=${firewall.pinStore.listPins().length})\n`,
  );

  // Chuyển tiếp stderr của tiến trình con sang stderr của proxy
  child.stderr.on("data", (chunk: Buffer) => {
    process.stderr.write(chunk);
  });

  // Luồng Client -> Firewall -> Upstream MCP Child
  const clientRl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  clientRl.on("line", (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;

    let msg: JsonRpcMessage;
    try {
      msg = JSON.parse(line) as JsonRpcMessage;
    } catch {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON-RPC frame" } })}\n`,
      );
      return;
    }

    const inspection = firewall.inspectClientRequest(serverId, msg, "STDIO");
    if (inspection.blockedJsonRpcResponse) {
      process.stderr.write(
        `[mcp-shield-proxy] BLOCKED outbound ${msg.method ?? "unknown"} (${inspection.action}, risk=${inspection.riskScore})\n`,
      );
      process.stdout.write(`${JSON.stringify(inspection.blockedJsonRpcResponse)}\n`);
      return;
    }

    if (msg.id !== undefined && msg.id !== null && msg.method) {
      const params = (msg.params ?? {}) as Record<string, unknown>;
      pendingById.set(String(msg.id), {
        method: msg.method,
        toolName: msg.method === "tools/call" ? String(params.name ?? "") : undefined,
      });
    }

    child.stdin.write(`${JSON.stringify(msg)}\n`);
  });

  clientRl.on("close", () => {
    child.stdin.end();
  });

  // Luồng Upstream MCP Child -> Firewall -> MCP Client
  const upstreamRl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  upstreamRl.on("line", (rawLine) => {
    const line = rawLine.trim();
    if (!line) return;

    let resp: JsonRpcMessage;
    try {
      resp = JSON.parse(line) as JsonRpcMessage;
    } catch {
      return;
    }

    const reqKey = resp.id !== undefined && resp.id !== null ? String(resp.id) : "";
    const meta = reqKey ? pendingById.get(reqKey) : undefined;
    if (reqKey) pendingById.delete(reqKey);

    if (!meta) {
      process.stdout.write(`${JSON.stringify(resp)}\n`);
      return;
    }

    const inspected = firewall.inspectServerResponse(
      serverId,
      meta.method,
      resp,
      "STDIO",
      meta.toolName,
    );
    if (inspected.action !== "ALLOW") {
      process.stderr.write(
        `[mcp-shield-proxy] ${inspected.action} inbound ${meta.method} (risk=${inspected.riskScore}, piiRedacted=${inspected.piiRedactedCount})\n`,
      );
    }
    process.stdout.write(`${JSON.stringify(inspected.finalJsonRpcResponse)}\n`);
  });

  child.on("exit", (code) => {
    process.exit(code ?? 0);
  });

  child.on("error", (err) => {
    process.stderr.write(`[mcp-shield-proxy] Child spawn error: ${err.message}\n`);
    process.exit(1);
  });
}

const isMain =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase();

if (isMain) {
  runStdioPipeFirewall(process.argv.slice(2));
}
