# AI Defense Enterprise Gateway — Quickstart Integration (3-Line Drop-in)

Cổng **AI Defense Gateway (`:4001`)** hỗ trợ nhúng trực tiếp vào ứng dụng doanh nghiệp Việt Nam chỉ với 3 dòng mã mà không cần cài thêm thư viện nặng.

---

## 1. Express / Fastify Middleware (Chặn Prompt Injection & Che PII NĐ13 tự động)

```ts
import express from "express";
import { createExpressAiDefenseMiddleware } from "@hackathon/ai-defense/integrations/framework-middlewares";

const app = express();
app.use(express.json());
app.use("/api/ai", createExpressAiDefenseMiddleware({ baseUrl: "http://localhost:4001", mode: "ENTERPRISE_STRICT" }));
```

- Khi prompt sạch nhưng chứa CCCD / SĐT / STK ngân hàng: Middleware tự che PII (`[REDACTED_CCCD]`) ngay trong `req.body.prompt` trước khi chuyển tiếp xuống controller LLM và gắn header `x-ai-defense-verdict: SANITIZE`.
- Khi phát hiện Prompt Injection / Jailbreak: Middleware tự chặn trả về **HTTP 403** kèm mã lỗi chuẩn.

---

## 2. Next.js App Router (`app/api/chat/route.ts`)

```ts
import { withNextJsAiDefense } from "@hackathon/ai-defense/integrations/framework-middlewares";

export const POST = withNextJsAiDefense(async (req, defense) => {
  const { prompt } = await req.json(); // Đã được làm sạch PII 100%
  return Response.json({ ok: true, verdict: defense?.verdict, cleanPrompt: prompt });
}, { baseUrl: "http://localhost:4001" });
```

---

## 3. AI Agent / LangChain / MCP Tool-Call Guard (OWASP LLM06)

```ts
import { guardAgentToolExecutor } from "@hackathon/ai-defense/integrations/framework-middlewares";

const safeRunSql = guardAgentToolExecutor(
  async (args: { query: string }) => db.query(args.query),
  { toolName: "run_sql", userRole: "ANALYST", baseUrl: "http://localhost:4001" },
);

// Lệnh `DROP TABLE users;` hoặc `curl http://169.254.169.254/...` sẽ bị chặn trước khi chạm vào DB/OS!
```

---

## 4. OpenAI Drop-in Streaming SSE Proxy (Kèm Mid-Stream Security Kill-Switch)

Chỉ cần đổi `baseURL` của OpenAI SDK sang `http://localhost:4001/v1`:

```ts
const res = await fetch("http://localhost:4001/v1/chat/completions", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    model: "gemini-2.0-flash",
    stream: true,
    messages: [{ role: "user", content: "Tóm tắt Quyết định 2345/QĐ-NHNN về sinh trắc học" }],
  }),
});
```

- Tự động định tuyến failover: **Gemini → OpenAI → Anthropic Claude → Ollama Local → Offline Safe Engine**.
- Tự động kích hoạt **Mid-Stream Security Kill-Switch** nếu luồng token bắt đầu rò rỉ Canary Token, Private Key, Markdown Exfiltration hoặc PII thô.
