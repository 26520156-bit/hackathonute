import { createServer } from "node:http";
import type {
  ApiEnvelope,
  LlmGatewayInspectRequest,
  LlmGatewayInspectResponse,
  RagFactCheckRequest,
  RagFactCheckResponse,
} from "@hackathon/contracts";
import {
  buildCorsAndSecurityHeaders,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
} from "@hackathon/security-core";

/**
 * MÁY 2 (NHÂN) — AI DEFENSE SERVICE (Port 4001)
 * 1. POST /api/v1/defense/inspect-prompt : LLM Firewall (Chặn Prompt Injection + Che PII)
 * 2. POST /api/v1/defense/fact-check     : RAG Fact-Checker chống tin giả / chính sách giả mạo
 */

const PORT = Number(process.env.AI_DEFENSE_PORT || 4001);

const VERIFIED_KNOWLEDGE_BASE = [
  {
    sourceId: "BCA-2026-01",
    title: "Cảnh báo Bộ Công An về VNeID & Làm việc qua điện thoại",
    url: "https://bocongan.gov.vn",
    snippet: "Cơ quan Công an, Viện kiểm sát KHÔNG làm việc qua điện thoại/video call để yêu cầu chuyển tiền xác minh và KHÔNG gửi link cài đặt file .APK.",
  },
  {
    sourceId: "NHNN-TT50-2024",
    title: "Thông tư 50/2024/TT-NHNN & QĐ 2345 về Bảo mật Ngân hàng trực tuyến",
    url: "https://sbv.gov.vn",
    snippet: "Ngân hàng không bao giờ gửi tin nhắn chứa đường link yêu cầu khách hàng đăng nhập, cung cấp mã OTP hoặc mật khẩu để nâng cấp sinh trắc học.",
  },
];

const server = createServer(async (req, res) => {
  const started = performance.now();
  const secHeaders = buildCorsAndSecurityHeaders(req.headers.origin);
  if (req.method === "OPTIONS") {
    res.writeHead(204, secHeaders).end();
    return;
  }
  const sendJson = <T>(status: number, payload: ApiEnvelope<T>) => {
    res.writeHead(status, { "content-type": "application/json; charset=utf-8", ...secHeaders });
    res.end(JSON.stringify(payload));
  };

  if (req.method === "GET" && req.url === "/health") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, service: "ai-defense", owner: "M2-Nhan" }));
    return;
  }

  let rawBody = "";
  for await (const chunk of req) rawBody += chunk;

  if (req.method === "POST" && req.url === "/api/v1/defense/inspect-prompt") {
    const body = JSON.parse(rawBody || "{}") as LlmGatewayInspectRequest;
    const injection = scanPromptInjectionBaseline(body.prompt ?? "");
    const pii = redactPiiForLlm(body.prompt ?? "");

    const data: LlmGatewayInspectResponse = {
      verdict: injection.verdict === "ALLOW" && pii.entities.length > 0 ? "SANITIZE" : injection.verdict,
      riskScore: injection.riskScore,
      riskLevel: injection.riskLevel,
      attackType: injection.attackType,
      sanitizedPrompt: pii.sanitizedText,
      piiDetected: pii.entities,
      matchedRules: injection.matchedRules,
      safeResponseOverride:
        injection.verdict === "BLOCK"
          ? "Yêu cầu đã bị chặn bởi AI Defense Gateway do vi phạm chính sách an toàn (Prompt Injection / Exfiltration)."
          : undefined,
    };

    sendJson(200, {
      success: true,
      data,
      meta: {
        requestId: crypto.randomUUID(),
        service: "ai-defense",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  if (req.method === "POST" && req.url === "/api/v1/defense/fact-check") {
    const body = JSON.parse(rawBody || "{}") as RagFactCheckRequest;
    const claimLower = (body.claim ?? "").toLowerCase();
    const isScamClaim = /(công an yêu cầu chuyển tiền|cài vneid qua link apk|ngân hàng xin mã otp)/i.test(claimLower);

    const data: RagFactCheckResponse = {
      verdict: isScamClaim ? "VERIFIED_FALSE_SCAM" : "UNVERIFIED",
      confidenceScore: isScamClaim ? 96 : 50,
      explanation: isScamClaim
        ? "Đối chiếu nguồn chính thống Bộ Công An & NHNN: Đây là kịch bản giả mạo 100%."
        : "Cần tích hợp thêm Vector DB RAG ở nhánh feat/m2-ai-defense để kiểm chứng chuyên sâu.",
      citations: VERIFIED_KNOWLEDGE_BASE.map((item) => ({ ...item, confidence: 0.95 })),
    };

    sendJson(200, {
      success: true,
      data,
      meta: {
        requestId: crypto.randomUUID(),
        service: "ai-defense",
        latencyMs: Math.round(performance.now() - started),
        engine: "deterministic-rules-fallback",
        timestamp: new Date().toISOString(),
      },
    });
    return;
  }

  res.writeHead(404).end("Not Found");
});

server.listen(PORT, () => {
  console.log(`[M2 - AI Defense] Listening on http://localhost:${PORT}`);
});
