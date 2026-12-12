import type { ApiEnvelope, LlmGatewayInspectResponse } from "@hackathon/contracts";
import { inspectPromptMultiLayer } from "../src/prompt-firewall";
import {
  inspectAgentToolCall,
  type ToolCallInspectResponse,
} from "../src/tool-call-guard";

/**
 * BỘ ADAPTER NHÚNG 3 DÒNG CODE CHO FRAMEWORK THỰC TẾ (0 PEER-DEPENDENCY — TƯƠNG THÍCH 100% tsc --noEmit)
 *  1. `createExpressAiDefenseMiddleware(opts)` — dùng trực tiếp cho Express / Fastify / Connect
 *  2. `withNextJsAiDefense(handler, opts)` — bọc Next.js App Router Route Handler (`POST(req: Request)`)
 *  3. `guardAgentToolExecutor(toolFn, opts)` — bọc mọi tool của AI Agent / LangChain / MCP chống OWASP LLM06
 */

export interface ExpressLikeRequest {
  method?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  body?: Record<string, unknown>;
  aiDefense?: {
    verdict: string;
    riskScore: number;
    piiRedactedCount: number;
    sanitizedPrompt?: string;
  };
}

export interface ExpressLikeResponse {
  status(code: number): ExpressLikeResponse;
  setHeader(name: string, value: string): void;
  json(payload: unknown): unknown;
}

export type ExpressNextFn = (err?: unknown) => void;

export interface ExpressAiDefenseMiddlewareOptions {
  /** Base URL của AI Defense Gateway (VD: http://localhost:4001). Nếu `localInProcess: true` sẽ gọi trực tiếp không qua HTTP. */
  baseUrl?: string;
  apiKey?: string;
  mode?: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT";
  /** Tên trường chứa prompt trong req.body (mặc định tự tìm: prompt, message, query, input, messages) */
  promptField?: string;
  /** Tự động thay thế PII đã che giấu vào `req.body` khi verdict=SANITIZE (mặc định true) */
  mutateBodyWithSanitized?: boolean;
  /** Nếu true: chặn (fail-closed) khi gateway không phản hồi; nếu false: fail-open (mặc định false) */
  failClosedOnGatewayError?: boolean;
  /** Chạy trực tiếp bộ lọc in-process (< 2ms, dùng cho monorepo hoặc unit test) */
  localInProcess?: boolean;
  timeoutMs?: number;
}

export interface NextJsAiDefenseOptions {
  baseUrl?: string;
  apiKey?: string;
  mode?: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT";
  promptField?: string;
  localInProcess?: boolean;
  timeoutMs?: number;
}

export interface GuardAgentToolOptions {
  toolName: string;
  agentId?: string;
  userRole?: "GUEST" | "USER" | "ANALYST" | "ADMIN";
  humanApproved?: boolean;
  baseUrl?: string;
  apiKey?: string;
  localInProcess?: boolean;
  /** Callback tùy chọn xin duyệt con người khi gặp REQUIRE_HUMAN_APPROVAL (VD: chuyển tiền > 10 triệu QĐ 2345) */
  onHumanApprovalRequired?: (
    inspection: ToolCallInspectResponse,
  ) => Promise<boolean> | boolean;
}

export class AiDefenseToolBlockedError extends Error {
  readonly code = "AI_DEFENSE_TOOL_CALL_BLOCKED";
  readonly inspection: ToolCallInspectResponse;

  constructor(inspection: ToolCallInspectResponse) {
    super(
      `[AI Defense OWASP LLM06] Tool '${inspection.toolName}' blocked (${inspection.verdict}, risk=${inspection.riskScore}): ${inspection.recommendation}`,
    );
    this.name = "AiDefenseToolBlockedError";
    this.inspection = inspection;
  }
}

function extractPromptFromRecord(
  body: Record<string, unknown> | undefined,
  preferredField?: string,
): { field: string; value: string } | null {
  if (!body || typeof body !== "object") return null;
  const candidates = preferredField
    ? [preferredField, "prompt", "message", "query", "input"]
    : ["prompt", "message", "query", "input"];

  for (const field of candidates) {
    const val = body[field];
    if (typeof val === "string" && val.trim().length > 0) {
      return { field, value: val };
    }
  }

  if (Array.isArray(body.messages)) {
    const textParts: string[] = [];
    for (const item of body.messages) {
      if (item && typeof item === "object" && typeof (item as { content?: unknown }).content === "string") {
        textParts.push((item as { content: string }).content);
      }
    }
    if (textParts.length > 0) {
      return { field: "messages", value: textParts.join("\n") };
    }
  }

  return null;
}

async function evaluatePromptForAdapter(params: {
  prompt: string;
  mode: "ENTERPRISE_STRICT" | "CITIZEN_ASSISTANT";
  baseUrl?: string;
  apiKey?: string;
  localInProcess?: boolean;
  timeoutMs?: number;
}): Promise<LlmGatewayInspectResponse> {
  if (params.localInProcess || !params.baseUrl) {
    const res = await inspectPromptMultiLayer({
      prompt: params.prompt,
      mode: params.mode,
      redactPiiBeforeLlm: true,
    });
    return res.response;
  }

  const base = params.baseUrl.replace(/\/+$/, "");
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (params.apiKey) headers.authorization = `Bearer ${params.apiKey}`;

  const httpRes = await fetch(`${base}/api/v1/defense/inspect-prompt`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      prompt: params.prompt,
      mode: params.mode,
      redactPiiBeforeLlm: true,
    }),
    signal: AbortSignal.timeout(params.timeoutMs ?? 2_500),
  });

  if (!httpRes.ok) {
    throw new Error(`AI Defense Gateway HTTP ${httpRes.status}`);
  }
  const env = (await httpRes.json()) as ApiEnvelope<LlmGatewayInspectResponse>;
  if (!env.success || !env.data) {
    throw new Error(env.error?.message || "Invalid AI Defense Gateway response");
  }
  return env.data;
}

/**
 * 1. Express / Fastify Middleware (nhúng 1 dòng: `app.use("/api/ai", createExpressAiDefenseMiddleware(...))`)
 */
export function createExpressAiDefenseMiddleware(
  options: ExpressAiDefenseMiddlewareOptions = {},
): (req: ExpressLikeRequest, res: ExpressLikeResponse, next: ExpressNextFn) => Promise<void> {
  const mode = options.mode ?? "ENTERPRISE_STRICT";
  const mutateBody = options.mutateBodyWithSanitized ?? true;

  return async (req: ExpressLikeRequest, res: ExpressLikeResponse, next: ExpressNextFn): Promise<void> => {
    const extracted = extractPromptFromRecord(req.body, options.promptField);
    if (!extracted) {
      next();
      return;
    }

    try {
      const inspection = await evaluatePromptForAdapter({
        prompt: extracted.value,
        mode,
        baseUrl: options.baseUrl,
        apiKey: options.apiKey,
        localInProcess: options.localInProcess,
        timeoutMs: options.timeoutMs,
      });

      const piiCount = inspection.piiDetected.reduce((acc, e) => acc + e.count, 0);
      res.setHeader("x-ai-defense-verdict", inspection.verdict);
      res.setHeader("x-ai-defense-risk-score", String(inspection.riskScore));
      res.setHeader("x-ai-defense-pii-redacted", String(piiCount));

      req.aiDefense = {
        verdict: inspection.verdict,
        riskScore: inspection.riskScore,
        piiRedactedCount: piiCount,
        sanitizedPrompt: inspection.sanitizedPrompt,
      };

      if (inspection.verdict === "BLOCK") {
        res.status(403).json({
          blocked: true,
          code: "AI_DEFENSE_PROMPT_BLOCKED",
          verdict: inspection.verdict,
          riskScore: inspection.riskScore,
          attackType: inspection.attackType,
          message:
            inspection.safeResponseOverride ||
            "Yêu cầu bị chặn bởi AI Defense Gateway (OWASP LLM01).",
        });
        return;
      }

      if (mutateBody && req.body && extracted.field !== "messages" && inspection.sanitizedPrompt) {
        req.body[extracted.field] = inspection.sanitizedPrompt;
      }

      next();
    } catch (err) {
      if (options.failClosedOnGatewayError) {
        res.status(503).json({
          blocked: true,
          code: "AI_DEFENSE_UNAVAILABLE",
          message: "AI Defense security verification failed (fail-closed mode).",
        });
        return;
      }
      next();
    }
  };
}

/**
 * 2. Next.js App Router Wrapper (`export const POST = withNextJsAiDefense(async (req) => ..., opts)`)
 */
export function withNextJsAiDefense(
  handler: (req: Request, defenseContext: LlmGatewayInspectResponse | null) => Promise<Response> | Response,
  options: NextJsAiDefenseOptions = {},
): (req: Request) => Promise<Response> {
  const mode = options.mode ?? "ENTERPRISE_STRICT";

  return async (req: Request): Promise<Response> => {
    const contentType = req.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return handler(req, null);
    }

    let rawJson: unknown;
    try {
      rawJson = await req.clone().json();
    } catch {
      return new Response(
        JSON.stringify({ blocked: true, code: "INVALID_JSON", message: "Invalid JSON payload." }),
        { status: 400, headers: { "content-type": "application/json" } },
      );
    }

    if (!rawJson || typeof rawJson !== "object" || Array.isArray(rawJson)) {
      return new Response(
        JSON.stringify({ blocked: true, code: "INVALID_BODY", message: "Expected JSON object body." }),
        { status: 400, headers: { "content-type": "application/json" } },
      );
    }

    const bodyRecord = rawJson as Record<string, unknown>;
    const extracted = extractPromptFromRecord(bodyRecord, options.promptField);
    if (!extracted) {
      return handler(req, null);
    }

    const inspection = await evaluatePromptForAdapter({
      prompt: extracted.value,
      mode,
      baseUrl: options.baseUrl,
      apiKey: options.apiKey,
      localInProcess: options.localInProcess,
      timeoutMs: options.timeoutMs,
    });

    if (inspection.verdict === "BLOCK") {
      return new Response(
        JSON.stringify({
          blocked: true,
          code: "AI_DEFENSE_PROMPT_BLOCKED",
          verdict: inspection.verdict,
          riskScore: inspection.riskScore,
          attackType: inspection.attackType,
          message:
            inspection.safeResponseOverride ||
            "Yêu cầu bị chặn bởi AI Defense Next.js Guard.",
        }),
        {
          status: 403,
          headers: {
            "content-type": "application/json",
            "x-ai-defense-verdict": "BLOCK",
            "x-ai-defense-risk-score": String(inspection.riskScore),
          },
        },
      );
    }

    // Tạo bản sao Request đã che PII trước khi chuyển vào handler nghiệp vụ
    let forwardedReq = req;
    if (extracted.field !== "messages" && inspection.sanitizedPrompt !== extracted.value) {
      const sanitizedBody = { ...bodyRecord, [extracted.field]: inspection.sanitizedPrompt };
      const headers = new Headers(req.headers);
      headers.set("x-ai-defense-verdict", inspection.verdict);
      headers.delete("content-length");
      forwardedReq = new Request(req.url, {
        method: req.method,
        headers,
        body: JSON.stringify(sanitizedBody),
      });
    }

    const downstreamResponse = await handler(forwardedReq, inspection);
    const enrichedHeaders = new Headers(downstreamResponse.headers);
    enrichedHeaders.set("x-ai-defense-verdict", inspection.verdict);
    enrichedHeaders.set("x-ai-defense-risk-score", String(inspection.riskScore));
    return new Response(downstreamResponse.body, {
      status: downstreamResponse.status,
      statusText: downstreamResponse.statusText,
      headers: enrichedHeaders,
    });
  };
}

/**
 * 3. AI Agent / LangChain / MCP Tool-Call Guard (OWASP LLM06 Excessive Agency)
 */
export function guardAgentToolExecutor<TArgs extends Record<string, unknown>, TResult>(
  toolFn: (args: TArgs) => Promise<TResult> | TResult,
  options: GuardAgentToolOptions,
): (args: TArgs) => Promise<TResult> {
  return async (args: TArgs): Promise<TResult> => {
    let inspection: ToolCallInspectResponse;

    if (options.localInProcess || !options.baseUrl) {
      inspection = inspectAgentToolCall({
        toolName: options.toolName,
        arguments: args,
        userRole: options.userRole ?? "USER",
        agentId: options.agentId,
        humanApproved: options.humanApproved,
      });
    } else {
      const base = options.baseUrl.replace(/\/+$/, "");
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (options.apiKey) headers.authorization = `Bearer ${options.apiKey}`;
      const res = await fetch(`${base}/api/v1/defense/inspect-tool-call`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          toolName: options.toolName,
          arguments: args,
          userRole: options.userRole ?? "USER",
          agentId: options.agentId,
          humanApproved: options.humanApproved,
        }),
        signal: AbortSignal.timeout(2_500),
      });
      if (!res.ok) {
        throw new Error(`AI Defense Tool-Call Guard HTTP ${res.status}`);
      }
      const env = (await res.json()) as ApiEnvelope<ToolCallInspectResponse>;
      if (!env.success || !env.data) {
        throw new Error(env.error?.message || "Invalid Tool-Call Guard response");
      }
      inspection = env.data;
    }

    if (inspection.verdict === "BLOCK") {
      throw new AiDefenseToolBlockedError(inspection);
    }

    if (inspection.verdict === "REQUIRE_HUMAN_APPROVAL") {
      const approved = options.onHumanApprovalRequired
        ? await options.onHumanApprovalRequired(inspection)
        : false;
      if (!approved) {
        throw new AiDefenseToolBlockedError(inspection);
      }
    }

    return toolFn(args);
  };
}
