/**
 * OpenAPI 3.1.0 Specification, Interactive /docs Explorer & Prometheus /metrics (:4011)
 */

export interface VoiceJobTelemetry {
  requestsTotal: number;
  callsAnalyzedTotal: number;
  scamCallsFlaggedTotal: number;
  criticalHangupAlertsTotal: number;
  jobsAnalyzedTotal: number;
  jobScamsFlaggedTotal: number;
  traffickingAlertsTotal: number;
  latencyBucketsMs: Record<string, number>;
  latencySumMs: number;
  latencyCount: number;
  startedAtMs: number;
}

export function createTelemetryState(): VoiceJobTelemetry {
  return {
    requestsTotal: 0,
    callsAnalyzedTotal: 0,
    scamCallsFlaggedTotal: 0,
    criticalHangupAlertsTotal: 0,
    jobsAnalyzedTotal: 0,
    jobScamsFlaggedTotal: 0,
    traffickingAlertsTotal: 0,
    latencyBucketsMs: { "5": 0, "15": 0, "50": 0, "150": 0, "500": 0, "+Inf": 0 },
    latencySumMs: 0,
    latencyCount: 0,
    startedAtMs: Date.now(),
  };
}

export function observeLatency(t: VoiceJobTelemetry, ms: number): void {
  t.latencyCount += 1;
  t.latencySumMs += ms;
  for (const bound of [5, 15, 50, 150, 500]) {
    if (ms <= bound) t.latencyBucketsMs[String(bound)] += 1;
  }
  t.latencyBucketsMs["+Inf"] += 1;
}

export function renderPrometheusMetrics(t: VoiceJobTelemetry, walEntries: number): string {
  const mem = process.memoryUsage();
  const uptimeSec = Math.round((Date.now() - t.startedAtMs) / 1000);
  const lines = [
    "# HELP voice_job_requests_total Total HTTP requests handled by Live Voice & Job Guard (:4011)",
    "# TYPE voice_job_requests_total counter",
    `voice_job_requests_total ${t.requestsTotal}`,
    "# HELP voice_job_calls_analyzed_total Total real-time call chunks analyzed",
    "# TYPE voice_job_calls_analyzed_total counter",
    `voice_job_calls_analyzed_total ${t.callsAnalyzedTotal}`,
    "# HELP voice_job_scam_calls_flagged_total Total call chunks flagged DANGER_SCAM or CRITICAL_HANGUP",
    "# TYPE voice_job_scam_calls_flagged_total counter",
    `voice_job_scam_calls_flagged_total ${t.scamCallsFlaggedTotal}`,
    "# HELP voice_job_critical_hangup_total Total CRITICAL_HANGUP emergency alerts",
    "# TYPE voice_job_critical_hangup_total counter",
    `voice_job_critical_hangup_total ${t.criticalHangupAlertsTotal}`,
    "# HELP voice_job_jobs_analyzed_total Total Vietnamese job postings analyzed",
    "# TYPE voice_job_jobs_analyzed_total counter",
    `voice_job_jobs_analyzed_total ${t.jobsAnalyzedTotal}`,
    "# HELP voice_job_job_scams_flagged_total Total job postings flagged HIGH_JOB_SCAM_RISK or CRITICAL",
    "# TYPE voice_job_job_scams_flagged_total counter",
    `voice_job_job_scams_flagged_total ${t.jobScamsFlaggedTotal}`,
    "# HELP voice_job_trafficking_alerts_total Total red alerts for cross-border human trafficking job traps",
    "# TYPE voice_job_trafficking_alerts_total counter",
    `voice_job_trafficking_alerts_total ${t.traffickingAlertsTotal}`,
    "# HELP voice_job_wal_audit_entries Total tamper-evident SHA-256 WAL audit records",
    "# TYPE voice_job_wal_audit_entries gauge",
    `voice_job_wal_audit_entries ${walEntries}`,
    "# HELP voice_job_request_duration_ms Request latency histogram in milliseconds",
    "# TYPE voice_job_request_duration_ms histogram",
    `voice_job_request_duration_ms_bucket{le="5"} ${t.latencyBucketsMs["5"]}`,
    `voice_job_request_duration_ms_bucket{le="15"} ${t.latencyBucketsMs["15"]}`,
    `voice_job_request_duration_ms_bucket{le="50"} ${t.latencyBucketsMs["50"]}`,
    `voice_job_request_duration_ms_bucket{le="150"} ${t.latencyBucketsMs["150"]}`,
    `voice_job_request_duration_ms_bucket{le="500"} ${t.latencyBucketsMs["500"]}`,
    `voice_job_request_duration_ms_bucket{le="+Inf"} ${t.latencyBucketsMs["+Inf"]}`,
    `voice_job_request_duration_ms_sum ${t.latencySumMs.toFixed(2)}`,
    `voice_job_request_duration_ms_count ${t.latencyCount}`,
    "# HELP voice_job_uptime_seconds Process uptime in seconds",
    "# TYPE voice_job_uptime_seconds gauge",
    `voice_job_uptime_seconds ${uptimeSec}`,
    "# HELP process_resident_memory_bytes Resident set size in bytes",
    "# TYPE process_resident_memory_bytes gauge",
    `process_resident_memory_bytes ${mem.rss}`,
  ];
  return `${lines.join("\n")}\n`;
}

export function buildOpenApiSpec(port: number): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "TrustShield.ai — Live Voice & Job Scam Guard API",
      version: "1.0.0",
      description:
        "Dịch vụ bảo vệ cuộc gọi thời gian thực (Micro ngoài + Âm thanh hệ thống/Tab + FFT Deepfake WAV + 5-Stage NLP + BYOK AI API Key) và động cơ nhận diện 12 nhóm lừa đảo tuyển dụng Việt Nam (ML Logistic Regression 160 mẫu + Salary Z-Score 25 vị trí + MST Mod-11).",
    },
    servers: [{ url: `http://localhost:${port}`, description: "Local Service (:4011)" }],
    paths: {
      "/health": {
        get: { summary: "Trạng thái sức khỏe dịch vụ & chuỗi WAL SHA-256", responses: { "200": { description: "OK" } } },
      },
      "/metrics": {
        get: { summary: "Chỉ số Prometheus Text Exposition", responses: { "200": { description: "text/plain" } } },
      },
      "/api/v1/voice-job/ai-status": {
        get: { summary: "Trạng thái cấu hình nhà cung cấp AI (không bao giờ lộ API key)", responses: { "200": { description: "OK" } } },
      },
      "/api/v1/voice-job/live-call/analyze-chunk": {
        post: {
          summary: "Phân tích đoạn âm thanh .WAV / Web Audio & lời thoại cuộc gọi thời gian thực",
          parameters: [
            {
              name: "X-AI-Api-Key",
              in: "header",
              required: false,
              schema: { type: "string" },
              description: "BYOK API Key tùy chọn (Gemini / OpenAI / Anthropic) — chỉ giữ RAM phiên, tuyệt đối không lưu đĩa.",
            },
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    sessionId: { type: "string" },
                    captureMode: { type: "string", enum: ["EXTERNAL_MIC", "INTERNAL_SYSTEM_AUDIO"] },
                    transcriptChunk: { type: "string" },
                    pcmBase64: { type: "string", description: "Tệp RIFF/WAVE .wav mã hóa Base64 (tùy chọn)" },
                    aiProvider: { type: "string", enum: ["auto", "gemini", "openai", "anthropic", "offline"] },
                    offlineMode: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Kết quả phân tích 3 tầng + Safety Meter 0–100" } },
        },
      },
      "/api/v1/voice-job/live-call/sessions": {
        get: { summary: "Danh sách phiên gọi gần nhất: điểm và nhãn, không có lời thoại", responses: { "200": { description: "OK" } } },
      },
      "/api/v1/voice-job/live-call/sessions/{id}": {
        get: {
          summary: "Chi tiết phiên gọi theo sessionId",
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { "200": { description: "OK" }, "404": { description: "Session not found" } },
        },
      },
      "/api/v1/voice-job/meet/face-check": {
        post: {
          summary: "Soi khuôn mặt trong cuộc gọi video từ ảnh JPEG ghép 4 khung hình: có vẻ thật, nghi giả, chưa chắc, không có mặt. Không lưu ảnh",
          responses: { "200": { description: "OK" }, "403": { description: "Chưa đồng ý" }, "415": { description: "Không phải ảnh JPEG" } },
        },
      },
      "/api/v1/voice-job/live-call/simulate-demo": {
        post: {
          summary: "Chạy nhanh 1 trong 4 kịch bản mô phỏng cuộc gọi (kèm WAV tổng hợp thật)",
          responses: { "200": { description: "OK" } },
        },
      },
      "/api/v1/voice-job/job-scam/analyze": {
        post: {
          summary: "Phân tích lừa đảo tuyển dụng 12 mẫu VN + ML Logistic Regression + Salary Z-Score + MST Mod-11",
          responses: { "200": { description: "Kết quả định lượng rủi ro & Checklist 5 bước" } },
        },
      },
      "/api/v1/voice-job/job-scam/samples": {
        get: { summary: "Danh sách 6 tin tuyển dụng mẫu Việt Nam để thử nhanh", responses: { "200": { description: "OK" } } },
      },
    },
  };
}

export function renderDocsHtml(): string {
  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>API Docs — Live Voice &amp; Job Scam Guard (:4011)</title>
  <style>
    body { margin:0; background:#fafaf8; color:#111827; font-family:'Segoe UI',Inter,system-ui,sans-serif; line-height:1.55; }
    .wrap { max-width:980px; margin:0 auto; padding:28px 20px 56px; }
    header { display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #e6e4df; padding-bottom:16px; margin-bottom:24px; }
    h1 { margin:0; font-size:24px; }
    a { color:#1e4f8f; text-decoration:none; font-weight:600; }
    .card { background:#fff; border:1px solid #e6e4df; border-radius:12px; padding:18px; margin-bottom:16px; }
    .method { display:inline-block; padding:2px 8px; border-radius:6px; font-size:12px; font-weight:700; margin-right:8px; }
    .get { background:#ecfdf5; color:#047857; }
    .post { background:#eef4ff; color:#1e4f8f; }
    code { font-family:Consolas,monospace; font-size:13px; background:#f3f4f6; padding:2px 6px; border-radius:5px; }
    button { background:#1e4f8f; color:#fff; border:none; border-radius:8px; padding:9px 14px; font-weight:600; cursor:pointer; margin-top:10px; }
    pre { background:#0f172a; color:#e2e8f0; padding:14px; border-radius:8px; overflow:auto; font-size:12.5px; max-height:320px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>OpenAPI Explorer — Live Voice &amp; Job Scam Guard (:4011)</h1>
        <div style="color:#4b5563;font-size:14px">OpenAPI 3.1.0 · Zero External Runtime Dependencies · BYOK AI Key Ready</div>
      </div>
      <div style="display:flex;gap:14px">
        <a href="/">Mở giao diện chính</a>
        <a href="/openapi.json">openapi.json</a>
        <a href="/metrics">Prometheus /metrics</a>
      </div>
    </header>

    <div class="card">
      <div><span class="method post">POST</span><code>/api/v1/voice-job/live-call/analyze-chunk</code></div>
      <p>Phân tích đoạn âm thanh .WAV (Radix-2 FFT) + lời thoại lũy tiến 5 giai đoạn + tùy chọn header <code>X-AI-Api-Key</code>.</p>
      <button type="button" id="btnTryCall">Chạy thử API Live Call</button>
    </div>

    <div class="card">
      <div><span class="method post">POST</span><code>/api/v1/voice-job/job-scam/analyze</code></div>
      <p>Nhận diện 12 nhóm Job Scam VN, Salary Anomaly Z-Score 25 vị trí, ML Logistic Regression 160 mẫu &amp; kiểm định MST Mod-11.</p>
      <button type="button" id="btnTryJob">Chạy thử API Job Scam</button>
    </div>

    <div class="card">
      <div><span class="method get">GET</span><code>/health</code> · <code>/api/v1/voice-job/live-call/sessions</code> · <code>/api/v1/voice-job/job-scam/samples</code></div>
      <button type="button" id="btnTryHealth">Kiểm tra /health</button>
    </div>

    <div class="card">
      <strong>Phản hồi JSON trực tiếp:</strong>
      <pre id="docsOutput">Bấm một nút "Chạy thử" ở trên để gọi trực tiếp API :4011.</pre>
    </div>
  </div>
  <script>
    const out = document.getElementById("docsOutput");
    async function run(url, opts) {
      out.textContent = "Đang gọi " + url + "...";
      try {
        const res = await fetch(url, opts);
        const data = await res.json();
        out.textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        out.textContent = "Lỗi: " + String(e);
      }
    }
    document.getElementById("btnTryHealth").onclick = () => run("/health");
    document.getElementById("btnTryCall").onclick = () => run("/api/v1/voice-job/live-call/analyze-chunk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sessionId: "docs-demo-1",
        captureMode: "EXTERNAL_MIC",
        transcriptChunk: "Tôi là cán bộ điều tra Bộ Công an, anh giữ bí mật tuyệt đối, cài VNeID.apk và chuyển 9.8 triệu vào tài khoản tạm giữ ngay!",
        offlineMode: true
      })
    });
    document.getElementById("btnTryJob").onclick = () => run("/api/v1/voice-job/job-scam/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jobTitle: "CTV chốt đơn Shopee tại nhà",
        companyName: "Shopee Partner",
        taxCode: "0123456789",
        salaryText: "45 triệu/tháng",
        contactChannel: "TELEGRAM",
        contactEmailOrLink: "https://shopee-donhang.top/app.apk",
        description: "Làm nhiệm vụ chốt đơn Shopee hoa hồng 20%, không cần kinh nghiệm, đóng phí 500k nhận gói VIP.",
        offlineMode: true
      })
    });
  </script>
</body>
</html>`;
}
