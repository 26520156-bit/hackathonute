import { PROVIDERS } from "./llm-providers";

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const json = (schema: object, description: string) => ({ description, content: { "application/json": { schema } } });
const errors = {
  "400": json(ref("Error"), "Yêu cầu sai: JSON hỏng, JSON null, thiếu message, chế độ lạ"),
  "413": json(ref("Error"), "Nội dung quá lớn"),
  "429": json(ref("Error"), "Gọi quá nhanh. Xem header Retry-After"),
};
const keyHeader = {
  name: "X-AI-Api-Key", in: "header", required: false, schema: { type: "string" },
  description: "Khóa của người dùng. Chỉ dùng cho yêu cầu này, không lưu và không ghi log.",
};
const sessionParam = { name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } };

export function buildOpenApi(port: number) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Trợ lý AI an ninh mạng và chống lừa đảo",
      version: "1.0.0",
      description: "Hỏi đáp nhiều lượt bằng tiếng Việt và tiếng Anh. Mỗi tin nhắn được che thông tin cá nhân, lọc prompt injection và đối chiếu với công cụ an ninh trước khi AI trả lời.",
    },
    servers: [{ url: `http://localhost:${port}` }],
    paths: {
      "/api/v1/assistant/chat": {
        post: {
          summary: "Hỏi và nhận câu trả lời trọn vẹn dạng JSON",
          parameters: [keyHeader],
          requestBody: { required: true, content: { "application/json": { schema: ref("ChatRequest") } } },
          responses: { "200": json(ref("ChatResult"), "Câu trả lời kèm bằng chứng"), ...errors },
        },
      },
      "/api/v1/assistant/chat/stream": {
        post: {
          summary: "Hỏi và nhận câu trả lời theo luồng SSE",
          description: "Thứ tự sự kiện: session, guard, tool (mỗi công cụ một lần), headline, provider, token, note, done. Có lỗi giữa chừng thì gửi sự kiện error.",
          parameters: [keyHeader],
          requestBody: { required: true, content: { "application/json": { schema: ref("ChatRequest") } } },
          responses: { "200": { description: "Luồng sự kiện", content: { "text/event-stream": { schema: { type: "string" } } } }, ...errors },
        },
      },
      "/api/v1/assistant/providers": {
        get: { summary: "Danh sách nhà cung cấp AI và nơi nào máy chủ đã có khóa", responses: { "200": { description: "Không bao giờ trả về khóa" } } },
      },
      "/api/v1/assistant/provider/test": {
        post: {
          summary: "Kiểm tra khóa và model bằng một câu hỏi rất ngắn",
          parameters: [keyHeader],
          requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["provider"], properties: { provider: { type: "string", enum: PROVIDERS.map((p) => p.id) }, model: { type: "string" } } } } } },
          responses: { "200": { description: "ok true kèm độ trễ, hoặc ok false kèm lý do" }, ...errors },
        },
      },
      "/api/v1/assistant/sessions/{id}": {
        get: { summary: "Đọc lại một cuộc trò chuyện đã che thông tin cá nhân", parameters: [sessionParam], responses: { "200": { description: "Các lượt đã lưu" }, "404": json(ref("Error"), "Không có cuộc trò chuyện này") } },
        delete: { summary: "Xóa cuộc trò chuyện khỏi bộ nhớ và khỏi đĩa", parameters: [sessionParam], responses: { "200": { description: "Đã xóa" }, "404": json(ref("Error"), "Không có cuộc trò chuyện này") } },
      },
      "/api/v1/assistant/sessions/{id}/export": {
        get: { summary: "Tải biên bản tư vấn dạng Markdown", parameters: [sessionParam], responses: { "200": { description: "Tệp .md", content: { "text/markdown": { schema: { type: "string" } } } } } },
      },
      "/health": { get: { summary: "Tình trạng dịch vụ", responses: { "200": { description: "Đang chạy" } } } },
      "/metrics": { get: { summary: "Số liệu dạng Prometheus", responses: { "200": { description: "Văn bản" } } } },
    },
    components: {
      schemas: {
        ChatRequest: {
          type: "object",
          required: ["message"],
          properties: {
            message: { type: "string", minLength: 1, maxLength: 8000 },
            mode: { type: "string", enum: ["scam", "security"], default: "scam" },
            language: { type: "string", enum: ["auto", "vi", "en"], default: "auto" },
            sessionId: { type: "string", format: "uuid", description: "Bỏ trống để bắt đầu cuộc mới" },
            provider: { type: "string", enum: ["auto", "offline", ...PROVIDERS.map((p) => p.id)], default: "auto" },
            model: { type: "string" },
          },
        },
        ChatResult: {
          type: "object",
          properties: {
            sessionId: { type: "string" },
            answer: { type: "string" },
            headline: { type: ["object", "null"], properties: { text: { type: "string" }, tone: { enum: ["danger", "warn", "safe"] }, risk: { type: "integer" } } },
            blocked: { type: "boolean" },
            provider: { type: "string" },
            model: { type: ["string", "null"] },
            guard: { type: "object", description: "Bản tin nhắn đã che và điểm injection" },
            evidence: { type: "array", items: { type: "object", description: "Công cụ đã chạy, điểm rủi ro, nguồn live hoặc local" } },
            notes: { type: "array", items: { type: "object" } },
            latencyMs: { type: "integer" },
          },
        },
        Error: { type: "object", properties: { success: { const: false }, error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" } } } } },
      },
    },
  };
}

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] as string);

export function renderDocs(port: number): string {
  const spec = buildOpenApi(port);
  const rows = Object.entries(spec.paths).flatMap(([path, methods]) =>
    Object.entries(methods as Record<string, { summary: string; description?: string }>).map(
      ([method, op]) =>
        `<section class="doc-op"><h2><code>${method.toUpperCase()} ${esc(path)}</code></h2><p>${esc(op.summary)}.</p>${op.description ? `<p>${esc(op.description)}</p>` : ""}</section>`,
    ),
  );
  const sample = `curl -N http://localhost:${port}/api/v1/assistant/chat/stream \\
  -H "content-type: application/json" \\
  -d '{"mode":"scam","message":"Có người xưng công an bảo tôi chuyển tiền"}'`;
  return `<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tài liệu API, trợ lý an ninh mạng</title><link rel="stylesheet" href="styles.css"></head>
<body class="doc-page"><main>
<h1>Tài liệu API</h1>
<p>${esc(spec.info.description)} Bản máy đọc được: <a href="openapi.json">openapi.json</a>. Quay lại <a href="./">khung chat</a>.</p>
<pre><code>${esc(sample)}</code></pre>
${rows.join("\n")}
</main></body></html>`;
}
