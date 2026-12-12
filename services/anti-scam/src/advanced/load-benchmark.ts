/**
 * MÁY 3 (QUÂN) — 500-REQUEST CONCURRENT LOAD BENCHMARK (:4002)
 * Chạy: npx tsx services/anti-scam/src/advanced/load-benchmark.ts
 * Bắn 500 request đồng thời vào tất cả endpoint Anti-Scam (:4002),
 * đo TPS (req/s), độ trễ trung bình & P95 để đưa vào slide thuyết trình Ban Giám Khảo.
 */

const BASE_URL = (process.env.BENCH_URL ?? "http://localhost:4002").replace(/\/$/, "");
const TOTAL_REQUESTS = Number(process.env.BENCH_TOTAL ?? 500);
const CONCURRENCY = Number(process.env.BENCH_CONCURRENCY ?? 50);

interface BenchCase {
  name: string;
  method: "GET" | "POST";
  path: string;
  body?: Record<string, unknown>;
}

const SAMPLE_PNG_B64 = Buffer.concat([
  Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x01, 0x90,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]),
  Buffer.from("tEXtSoftware\0Adobe Photoshop Vietcombank FT2601234567", "ascii"),
  Buffer.alloc(1200, 0x33),
]).toString("base64");

const BENCH_CASES: readonly BenchCase[] = [
  {
    name: "analyze-message",
    method: "POST",
    path: "/api/v1/scam/analyze-message",
    body: {
      channel: "VOICE_TRANSCRIPT",
      text: "Công an thông báo anh có lệnh bắt rửa tiền, giữ bí mật tuyệt đối, trong 10 phút tải VNeID.apk tại https://vneid.login-verify.top/app.apk và chuyển tiền!",
    },
  },
  {
    name: "analyze-url",
    method: "POST",
    path: "/api/v1/scam/analyze-url",
    body: {
      urlOrText: "https://vietcombank.login-verify.top/xacminh?redirect=https%3A%2F%2Fxn--vitcombank-9sa.xyz%2Fvneid.apk",
    },
  },
  {
    name: "analyze-receipt",
    method: "POST",
    path: "/api/v1/scam/analyze-receipt",
    body: {
      fileName: "bill-gia.png",
      mimeType: "image/png",
      imageBase64: SAMPLE_PNG_B64,
      claimedAmountVnd: 5000000,
      noteText: "Em chuyển 500.000đ rồi hoàn gấp giúp em",
    },
  },
  {
    name: "inspect-vietqr",
    method: "POST",
    path: "/api/v1/scam/inspect-vietqr",
    body: {
      qrPayload: "https://vneid.login-verify.top/nhan-hoan-thue.apk",
    },
  },
  {
    name: "analyze-deepfake-call",
    method: "POST",
    path: "/api/v1/scam/analyze-deepfake-call",
    body: {
      claimedIdentity: "RELATIVE",
      callerNumber: "+85598765432",
      callDurationSec: 9,
      lipSyncLagMs: 260,
      rigidFrame: true,
      abnormalBlink: true,
      requestedAmountVnd: 20000000,
      recipientNameMatchesCaller: false,
      transcript: "Mẹ ơi con đang cấp cứu mượn tiền gấp chuyển vào STK bạn con nhé, mạng yếu quá!",
    },
  },
  {
    name: "analyze-apk",
    method: "POST",
    path: "/api/v1/scam/analyze-apk",
    body: {
      fileName: "VNeID_Update_2026.apk",
      packageName: "com.gov.vneid.pro",
      downloadUrl: "https://vneid.verify-id.top/VNeID_Update_2026.apk",
      permissions: [
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.READ_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
      ],
    },
  },
  {
    name: "format-bot-reply",
    method: "POST",
    path: "/api/v1/scam/format-bot-reply",
    body: {
      kind: "deepfake",
      result: {
        riskScore: 95,
        riskLevel: "CRITICAL",
        detectedSignals: ["Lệch khẩu hình 260ms", "Cúp máy sau 9 giây vì mạng yếu"],
      },
    },
  },
  {
    name: "metrics",
    method: "GET",
    path: "/api/v1/scam/metrics",
  },
  {
    name: "demo-scenarios",
    method: "GET",
    path: "/api/v1/scam/demo-scenarios",
  },
];

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function runBenchmark(): Promise<void> {
  const latencies: number[] = [];
  const perEndpoint = new Map<string, { ok: number; fail: number; times: number[] }>();
  for (const c of BENCH_CASES) perEndpoint.set(c.name, { ok: 0, fail: 0, times: [] });

  let okCount = 0;
  let failCount = 0;
  let cursor = 0;

  const wallStart = performance.now();

  const worker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= TOTAL_REQUESTS) break;

      const testCase = BENCH_CASES[idx % BENCH_CASES.length];
      // Mô phỏng nhiều người dân truy cập đồng thời qua các IP khác nhau để không chạm per-IP rate limit
      const simIp = `10.${Math.floor(idx / 250) % 255}.${Math.floor(idx / 10) % 255}.${(idx % 250) + 1}`;
      const t0 = performance.now();

      try {
        const res = await fetch(`${BASE_URL}${testCase.path}`, {
          method: testCase.method,
          headers: {
            "content-type": "application/json",
            "x-forwarded-for": simIp,
          },
          body: testCase.body ? JSON.stringify(testCase.body) : undefined,
        });
        await res.text();
        const elapsed = performance.now() - t0;
        const stat = perEndpoint.get(testCase.name)!;
        if (res.ok) {
          okCount += 1;
          stat.ok += 1;
          latencies.push(elapsed);
          stat.times.push(elapsed);
        } else {
          failCount += 1;
          stat.fail += 1;
        }
      } catch {
        failCount += 1;
        perEndpoint.get(testCase.name)!.fail += 1;
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, TOTAL_REQUESTS) }, () => worker()));

  const wallMs = performance.now() - wallStart;
  const sorted = [...latencies].sort((a, b) => a - b);
  const avgMs = sorted.length > 0 ? sorted.reduce((a, b) => a + b, 0) / sorted.length : 0;
  const p50Ms = percentile(sorted, 50);
  const p95Ms = percentile(sorted, 95);
  const p99Ms = percentile(sorted, 99);
  const maxMs = sorted.length > 0 ? sorted[sorted.length - 1] : 0;
  const tps = wallMs > 0 ? (TOTAL_REQUESTS / (wallMs / 1000)) : 0;

  console.log("=== M3 ANTI-SCAM ENGINE (:4002) — 500-REQ LOAD BENCHMARK ===");
  console.log(`Target      : ${BASE_URL}`);
  console.log(`Total Reqs  : ${TOTAL_REQUESTS} (Concurrency=${CONCURRENCY})`);
  console.log(`Succeeded   : ${okCount} | Failed: ${failCount}`);
  console.log(`Wall Time   : ${wallMs.toFixed(1)} ms`);
  console.log(`Throughput  : ${tps.toFixed(1)} TPS (req/s)`);
  console.log(
    `Latency     : Avg=${avgMs.toFixed(2)}ms | P50=${p50Ms.toFixed(2)}ms | P95=${p95Ms.toFixed(2)}ms | P99=${p99Ms.toFixed(2)}ms | Max=${maxMs.toFixed(2)}ms`,
  );
  console.log("--- Per-Endpoint Breakdown ---");
  for (const [name, stat] of perEndpoint.entries()) {
    const s = [...stat.times].sort((a, b) => a - b);
    const eAvg = s.length > 0 ? s.reduce((a, b) => a + b, 0) / s.length : 0;
    const eP95 = percentile(s, 95);
    console.log(
      `  ${name.padEnd(22)} ok=${String(stat.ok).padEnd(3)} fail=${String(stat.fail).padEnd(3)} avg=${eAvg.toFixed(2)}ms p95=${eP95.toFixed(2)}ms`,
    );
  }
}

runBenchmark().catch((err) => {
  console.error("Benchmark failed:", err);
  process.exit(1);
});
