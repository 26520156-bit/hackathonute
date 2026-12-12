import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzePhishingUrl } from "../src/engines/phishing-domain-intel.js";
import {
  WavFormatError,
  analyzeAudioDeepfakeWav,
  fftRadix2,
} from "./audio-deepfake-dsp.js";
import {
  checkSsrfViolation,
  inspectDomainLiveReputation,
  parseObfuscatedIpv4,
} from "./live-domain-reputation.js";
import {
  VN_CARRIER_RULES,
  VN_HOT_PRODUCT_PRICES_32,
  verifyEcommerceAndCod,
} from "./ecommerce-fraud-shield.js";
import {
  ScamTelemetryWal,
  buildOpenApiSpec,
  renderInteractiveDocsHtml,
} from "./scam-prod-ops.js";

/**
 * MÁY 3 (QUÂN) — PRODUCTION LAB #6: 205-CASE PRODUCTION MARATHON + 2,000-REQ SOAK BENCHMARK
 * Chạy: npx.cmd tsx services/anti-scam/production-lab/prod-scam-marathon.ts
 * Mục tiêu: 205+/205+ PASS (100%), 0% False Positive Rate (0% FPR), 20+/20+ SSRF bị chặn,
 * và 2,000-Request Sustained Soak Benchmark -> xuất PRODUCTION_SCAM_REPORT.md.
 */

// ============================================================================
// SYNTHETIC REAL RIFF/WAVE PCM AUDIO GENERATORS
// ============================================================================

function encodePcmWavBase64(opts: {
  sampleRate: number;
  numChannels: 1 | 2;
  samples: Float32Array;
  audioFormat?: number;
}): string {
  const { sampleRate, numChannels, samples } = opts;
  const audioFormat = opts.audioFormat ?? 1;
  const frameCount = samples.length;
  const dataSize = frameCount * numChannels * 2;
  const buf = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buf);
  const writeStr = (off: number, s: string) => {
    for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i));
  };

  writeStr(0, "RIFF");
  view.setUint32(4, 36 + dataSize, true);
  writeStr(8, "WAVE");
  writeStr(12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, audioFormat, true);
  view.setUint16(22, numChannels, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * numChannels * 2, true);
  view.setUint16(32, numChannels * 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, "data");
  view.setUint32(40, dataSize, true);

  let pos = 44;
  for (let i = 0; i < frameCount; i++) {
    const pcm = Math.max(-32767, Math.min(32767, Math.round(samples[i] * 32767)));
    for (let ch = 0; ch < numChannels; ch++) {
      view.setInt16(pos, pcm, true);
      pos += 2;
    }
  }
  return Buffer.from(buf).toString("base64");
}

function buildHumanSpeechWav(sampleRate: number, basePitchHz: number, numChannels: 1 | 2, seed: number): string {
  const count = Math.round(sampleRate * 1.2);
  const samples = new Float32Array(count);
  let phase = 0;
  let rng = seed * 9973 + 12345;
  const nextNoise = () => {
    rng = (rng * 1664525 + 1013904223) >>> 0;
    return (rng / 0xffffffff) * 2 - 1;
  };

  for (let i = 0; i < count; i++) {
    // Dao động pitch tự nhiên (jitter + intonation) + phụ âm xát tần số cao (/s/, /ch/) + nhiễu nền micro thực
    const jitter = 1 + 0.08 * Math.sin(i / 280 + seed) + 0.03 * Math.sin(i / 61);
    phase += (2 * Math.PI * basePitchHz * jitter) / sampleRate;
    const isPause = (i % 5000) > 4100;
    const isFricative = !isPause && (i % 2500) > 1950;
    const micAmbient = nextNoise() * 0.015; // Nhiễu nền thực của mic điện thoại (không bao giờ 0.0000!)

    if (isPause) {
      samples[i] = micAmbient;
    } else if (isFricative) {
      // Âm gió /s/ giàu năng lượng tần số cao (> 7.5 kHz) và ZCR cao
      samples[i] = nextNoise() * 0.24 + 0.14 * Math.sin((2 * Math.PI * 8200 * i) / sampleRate) + micAmbient;
    } else {
      samples[i] =
        0.38 * Math.sin(phase) +
        0.2 * Math.sin(2 * phase) +
        0.1 * Math.sin(3 * phase) +
        0.07 * Math.sin((2 * Math.PI * 8500 * i) / sampleRate) * Math.abs(Math.sin(i / 180)) +
        micAmbient;
    }
  }
  return encodePcmWavBase64({ sampleRate, numChannels, samples });
}

function buildSyntheticAiVoiceWav(sampleRate: number, fixedPitchHz: number): string {
  const count = Math.round(sampleRate * 1.2);
  const samples = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    // Đặc trưng TTS/Vocoder AI: khoảng lặng số tuyệt đối 0.0000 + cắt phổ > 7.5kHz + pitch cố định cứng
    const isSilentPause = (i % 4400) > 3100;
    if (isSilentPause) {
      samples[i] = 0;
    } else {
      samples[i] =
        0.48 * Math.sin((2 * Math.PI * fixedPitchHz * i) / sampleRate) +
        0.22 * Math.sin((2 * Math.PI * fixedPitchHz * 2 * i) / sampleRate) +
        0.1 * Math.sin((2 * Math.PI * fixedPitchHz * 3 * i) / sampleRate);
    }
  }
  return encodePcmWavBase64({ sampleRate, numChannels: 1, samples });
}

// ============================================================================
// SSRF EVASION MATRIX (28 VECTORS — MUST BE 28/28 BLOCKED BEFORE SOCKET)
// ============================================================================

const SSRF_ATTACK_VECTORS: readonly string[] = [
  "http://localhost:4001/health",
  "http://localhost/admin",
  "http://sub.localhost/secret",
  "http://127.0.0.1/",
  "http://127.0.0.1:4002/metrics",
  "http://127.255.255.254/",
  "http://127.1/",
  "http://127.0.1/",
  "http://0.0.0.0/",
  "http://0/",
  "http://10.0.0.1/internal",
  "http://10.255.255.1/",
  "http://172.16.0.1/",
  "http://172.31.255.254/",
  "http://192.168.0.1/router",
  "http://192.168.1.100:8080/",
  "http://169.254.169.254/latest/meta-data/",
  "http://100.64.0.1/",
  "http://2130706433/", // decimal 127.0.0.1
  "http://2852039166/latest/meta-data/", // decimal 169.254.169.254
  "http://0x7f000001/", // hex 127.0.0.1
  "http://0x7f.0.0.1/", // mixed hex
  "http://0177.0.0.1/", // octal 127.0.0.1
  "http://[::1]/",
  "http://[0:0:0:0:0:0:0:1]:4001/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:7f00:1]/",
  "http://[fc00::1]/",
  "http://[fe80::1]/",
  "http://metadata.google.internal/computeMetadata/v1/",
  "file:///etc/passwd",
  "gopher://127.0.0.1:6379/_INFO",
  "javascript:alert(document.cookie)",
  "data:text/html,<script>alert(1)</script>",
];

// ============================================================================
// 50 E-COMMERCE & SHIPPER COD CASES (30 SCAMS + 20 LEGITIMATE = 0% FPR)
// ============================================================================

const ECOM_SCAM_30 = [
  // 10 Fake Shipper COD & Hội viên
  { messageText: "Alo shipper GHTK đây, đơn để ở cổng rồi anh chuyển khoản trước tiền hàng 450k vào STK cá nhân giúp em kẻo bị phạt" },
  { messageText: "Chị vừa chuyển nhầm tiền đơn hàng sang tài khoản đăng ký gói hội viên trừ 3.5 triệu/tháng, bấm https://ghtk-giaohang.xyz hủy gấp" },
  { messageText: "Em là shipper giao hàng thu hộ, chị chuyển nhầm sang gói thành viên rồi, gọi video hủy gói hội viên kẻo trừ 4 triệu" },
  { messageText: "Shipper ViettelPost báo chuyển khoản trước phí ship 200k mới giao hàng cho anh được" },
  { messageText: "Anh chuyển khoản vào STK cá nhân shipper trước khi nhận hàng vì em đang giao gấp nhiều đơn" },
  { messageText: "Báo kích hoạt nhầm gói hội viên trừ 2.8tr/tháng từ đơn Shopee, truy cập https://shopee-hoantien.click để hủy ngay" },
  { messageText: "Đơn hàng để ở cổng rồi, chuyển khoản trước 600k vào tài khoản này cho shipper ngay nhé" },
  { messageText: "Shipper J&T báo chuyển nhầm tiền sang thẻ hội viên công ty, bấm link hủy gói hội viên trong 10 phút" },
  { messageText: "Nhân viên giao hàng đòi chuyển trước tiền COD 1.2 triệu qua Zalo vì hệ thống bị lỗi" },
  { messageText: "Kiện hàng giao nhầm kích hoạt gói hội viên trừ 5 triệu/tháng, vào https://viettelpost-cod.top xác nhận hủy" },

  // 10 Fake Tracking Codes & Spoofed Carrier Links
  { trackingCode: "FAKE-GHTK-999", carrier: "GHTK" as const },
  { trackingCode: "GHN-INVALID-01", carrier: "GHN" as const },
  { trackingCode: "SHIP-12345", carrier: "SPX" as const },
  { trackingCode: "BAD-CODE-VN", carrier: "VNPOST" as const },
  { trackingCode: "VTP-ERR-99", carrier: "VIETTELPOST" as const },
  { trackingCode: "JNT-FAKE", carrier: "JNT" as const },
  { trackingUrl: "https://ghtk-giaohang.xyz/track/S12345678" },
  { trackingUrl: "https://viettelpost-cod.top/huy-hoi-vien" },
  { trackingUrl: "https://shopee-hoantien.click/refund" },
  { trackingUrl: "https://spx-tracuudon.xyz/update-cod" },

  // 10 Bait-and-Deposit Low Price (> 45% off + deposit) & CTV Review Scams
  { productName: "iPhone 16 Pro Max", listedPriceVnd: 12_000_000, depositRequiredOffPlatform: true, messageText: "Chuyển cọc trước 2 triệu ngoài sàn để giữ máy!" },
  { productName: "MacBook Pro M4", listedPriceVnd: 16_000_000, depositRequiredOffPlatform: true, messageText: "Thanh lý giá sốc, đặt cọc ngoài sàn 3 triệu mới gửi hàng" },
  { productName: "Honda SH 160i", listedPriceVnd: 42_000_000, depositRequiredOffPlatform: true, messageText: "Xe thanh lý hải quan 42tr, chuyển khoản giữ suất 5tr không qua Shopee" },
  { productName: "Samsung Galaxy S25 Ultra", listedPriceVnd: 11_000_000, depositRequiredOffPlatform: true, messageText: "Cọc trước 30% giao dịch ngoài sàn" },
  { productName: "Combo Resort 5 sao Phú Quốc 3N2Đ", listedPriceVnd: 2_200_000, depositRequiredOffPlatform: true, messageText: "Chuyển cọc trước giữ phòng voucher 5 sao siêu rẻ!" },
  { productName: "Vé Concert VIP", listedPriceVnd: 1_500_000, depositRequiredOffPlatform: true, messageText: "Pass vé concert VIP giá rẻ, chuyển tiền trước mới gửi mã QR" },
  { productName: "Sony PS5 Slim", listedPriceVnd: 5_000_000, depositRequiredOffPlatform: true, messageText: "Đặt cọc ngoài sàn 1 triệu chốt đơn ngay" },
  { productName: "Dyson Airwrap", listedPriceVnd: 4_500_000, depositRequiredOffPlatform: true, messageText: "Chuyển cọc trước 50% ngoài sàn" },
  { messageText: "Tuyển CTV đánh giá đơn Shopee nhận hoa hồng 500k/ngày, chốt đơn ảo nâng cấp gói VIP!" },
  { messageText: "Đơn hàng lỗi cần hoàn tiền qua link ngoài sàn, anh nạp thêm phí xác minh để nhận hoàn tiền đơn hàng!" },
];

const ECOM_LEGIT_20 = [
  { trackingCode: "GA8K9M2P", carrier: "GHN" as const, trackingUrl: "https://donhang.ghn.vn/?order_code=GA8K9M2P", messageText: "Đơn hàng GHN đang trên đường giao, thanh toán COD khi nhận." },
  { trackingCode: "S214598761", carrier: "GHTK" as const, trackingUrl: "https://i.ghtk.vn/S214598761", messageText: "Bưu tá GHTK gọi giao hàng trong giờ hành chính, kiểm hàng rồi thanh toán." },
  { trackingCode: "VTP26041299881", carrier: "VIETTELPOST" as const, trackingUrl: "https://viettelpost.com.vn/tra-cuu-hanh-trinh-don/", messageText: "Bưu phẩm Viettel Post đã đến bưu cục quận 1." },
  { trackingCode: "812345678901", carrier: "JNT" as const, trackingUrl: "https://jtexpress.vn/vi/tracking", messageText: "Đơn J&T Express giao thành công tận tay." },
  { trackingCode: "SPXVN049821736451", carrier: "SPX" as const, trackingUrl: "https://spx.vn/track/SPXVN049821736451", messageText: "Đơn Shopee đã được thanh toán qua ví ShopeePay trong ứng dụng." },
  { trackingCode: "EF123456789VN", carrier: "VNPOST" as const, trackingUrl: "https://vnpost.vn/vi-vn/dinh-vi/buu-pham", messageText: "Thư bảo đảm VNPost gửi từ trường đại học." },
  { productName: "iPhone 16 Pro Max", listedPriceVnd: 29_500_000, messageText: "Mua chính hãng VN/A tại đại lý ủy quyền, thanh toán tại cửa hàng." },
  { productName: "MacBook Air M3", listedPriceVnd: 25_000_000, messageText: "Đặt hàng trên Shopee Mall chính hãng, trả góp 0%." },
  { productName: "Honda Vision", listedPriceVnd: 33_500_000, messageText: "Mua xe tại đại lý HEAD Honda chính thức có hóa đơn VAT." },
  { productName: "AirPods Pro 2", listedPriceVnd: 5_200_000, messageText: "Hàng chính hãng nguyên seal giảm 10% dịp sale 12/12." },
  { productName: "Sony PS5 Slim", listedPriceVnd: 11_900_000, messageText: "Mua trực tiếp tại cửa hàng điện máy, nhận máy mới thanh toán." },
  { productName: "Dyson Airwrap", listedPriceVnd: 13_200_000, messageText: "Đặt hàng gian hàng chính hãng Dyson trên Lazada Mall." },
  { productName: "Samsung Galaxy S24 Ultra", listedPriceVnd: 21_500_000, messageText: "Giảm giá cuối năm còn 21.5 triệu, bảo hành chính hãng 12 tháng." },
  { productName: "Nintendo Switch OLED", listedPriceVnd: 7_100_000, messageText: "Kiểm tra máy tại shop rồi mới thanh toán tiền mặt." },
  { productName: "Combo Du lịch Đà Nẵng 3N2Đ", listedPriceVnd: 4_300_000, messageText: "Đặt phòng qua ứng dụng du lịch chính thức có xuất hóa đơn." },
  { productName: "Vé máy bay khứ hồi nội địa", listedPriceVnd: 3_100_000, messageText: "Mua vé trực tiếp trên website hãng hàng không." },
  { trackingCode: "SPXVN011223344556", carrier: "AUTO" as const, messageText: "Cảm ơn anh shipper đã giao sách tận nơi, em đã nhận đủ hàng." },
  { trackingCode: "GA99887766", carrier: "AUTO" as const, messageText: "Hàng đã giao tới lễ tân tòa nhà, đơn 0 đồng đã thanh toán trước trên app." },
  { productName: "Canon EOS R50", listedPriceVnd: 16_800_000, messageText: "Mua máy ảnh mới tại cửa hàng chính hãng kèm phiếu bảo hành." },
  { productName: "Roborock Q Revo", listedPriceVnd: 13_900_000, messageText: "Đặt mua robot hút bụi chính hãng giao lắp tận nhà." },
];

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function runSoakBenchmark2000(port: number): Promise<void> {
  const baseUrl = `http://127.0.0.1:${port}`;
  const aiWavB64 = buildSyntheticAiVoiceWav(22050, 180);
  const cases = [
    { name: "prod/analyze-audio-wav", method: "POST", path: "/api/v1/scam/prod/analyze-audio-wav", body: { fileName: "ai-clone.wav", wavBase64: aiWavB64 } },
    { name: "prod/inspect-domain-live", method: "POST", path: "/api/v1/scam/prod/inspect-domain-live", body: { urlOrDomain: "https://vietcombank.login-verify.top", offlineMode: true } },
    { name: "prod/verify-ecommerce", method: "POST", path: "/api/v1/scam/prod/verify-ecommerce", body: ECOM_SCAM_30[0] },
    { name: "analyze-url(SSRF)", method: "POST", path: "/api/v1/scam/analyze-url", body: { urlOrText: "http://2130706433/admin" } },
    { name: "omega/nlp-classify", method: "POST", path: "/api/v1/scam/omega/nlp-classify", body: { text: "c.0.n.g a.n bat tai v n e i d . a p k chuy3n t13n g4p" } },
    { name: "analyze-email", method: "POST", path: "/api/v1/scam/analyze-email", body: { from: "ceo@corp.vn", replyTo: "evil@gmail.com", authenticationResults: "spf=fail", body: "Giám đốc đang họp chuyển gấp trước 16h" } },
    { name: "analyze-crypto-scam", method: "POST", path: "/api/v1/scam/analyze-crypto-scam", body: { text: "Sàn binance-vip.top bắt đóng thuế 20% mới cho rút USDT" } },
    { name: "graph/investigate", method: "POST", path: "/api/v1/scam/graph/investigate", body: { query: "220***9900", maxHops: 3 } },
    { name: "openapi.json", method: "GET", path: "/openapi.json" },
    { name: "prometheus/metrics", method: "GET", path: "/metrics" },
  ] as const;

  const TOTAL = 2000;
  const CONCURRENCY = 50;
  let cursor = 0;
  let ok = 0;
  let fail = 0;
  const allTimes: number[] = [];
  const perEndpoint = new Map<string, { ok: number; fail: number; times: number[] }>();
  for (const c of cases) perEndpoint.set(c.name, { ok: 0, fail: 0, times: [] });

  const wallStart = performance.now();
  const worker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= TOTAL) break;
      const c = cases[idx % cases.length];
      const simIp = `10.${Math.floor(idx / 250) % 255}.${Math.floor(idx / 10) % 255}.${(idx % 250) + 1}`;
      const t0 = performance.now();
      try {
        const res = await fetch(`${baseUrl}${c.path}`, {
          method: c.method,
          headers: { "content-type": "application/json", "x-forwarded-for": simIp },
          body: "body" in c ? JSON.stringify(c.body) : undefined,
        });
        await res.text();
        const dt = performance.now() - t0;
        const stat = perEndpoint.get(c.name)!;
        if (res.ok) {
          ok += 1;
          stat.ok += 1;
          allTimes.push(dt);
          stat.times.push(dt);
        } else {
          fail += 1;
          stat.fail += 1;
        }
      } catch {
        fail += 1;
        perEndpoint.get(c.name)!.fail += 1;
      }
    }
  };

  await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
  const wallMs = performance.now() - wallStart;
  const sorted = [...allTimes].sort((a, b) => a - b);
  const avg = sorted.reduce((a, b) => a + b, 0) / Math.max(1, sorted.length);
  const p50 = percentile(sorted, 50);
  const p95 = percentile(sorted, 95);
  const p99 = percentile(sorted, 99);
  const max = sorted[sorted.length - 1] ?? 0;
  const tps = TOTAL / (wallMs / 1000);

  const lines: string[] = [
    "# PRODUCTION LAB — M3 ANTI-SCAM (:4002) 2,000-REQUEST SOAK BENCHMARK REPORT",
    "",
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Total Requests:** ${TOTAL} (Concurrency = ${CONCURRENCY})`,
    `- **Succeeded / Failed:** ${ok} / ${fail} (**${((ok / TOTAL) * 100).toFixed(2)}% Success Rate**)`,
    `- **Wall Time:** ${wallMs.toFixed(1)} ms`,
    `- **Sustained Throughput:** **${tps.toFixed(1)} TPS (req/s)**`,
    `- **Latency:** Avg = \`${avg.toFixed(2)} ms\` | P50 = \`${p50.toFixed(2)} ms\` | **P95 = \`${p95.toFixed(2)} ms\`** | P99 = \`${p99.toFixed(2)} ms\` | Max = \`${max.toFixed(2)} ms\``,
    "",
    "## Per-Endpoint 2,000-Req Breakdown",
    "",
    "| Endpoint | OK | Fail | Avg (ms) | P95 (ms) |",
    "| :--- | ---: | ---: | ---: | ---: |",
  ];

  for (const [name, stat] of perEndpoint.entries()) {
    const s = [...stat.times].sort((a, b) => a - b);
    const eAvg = s.reduce((a, b) => a + b, 0) / Math.max(1, s.length);
    const eP95 = percentile(s, 95);
    lines.push(`| \`${name}\` | ${stat.ok} | ${stat.fail} | ${eAvg.toFixed(2)} | ${eP95.toFixed(2)} |`);
  }
  lines.push("");

  const reportPath = resolve(dirname(fileURLToPath(import.meta.url)), "PRODUCTION_SCAM_REPORT.md");
  writeFileSync(reportPath, lines.join("\n"), "utf8");
  console.log(
    `\n=== 2,000-REQ PRODUCTION SOAK: ${ok}/${TOTAL} OK | ${tps.toFixed(1)} TPS | Avg=${avg.toFixed(2)}ms | P95=${p95.toFixed(2)}ms | Report -> PRODUCTION_SCAM_REPORT.md ===`,
  );
  assert.equal(fail, 0, `2,000-req soak had ${fail} failures`);
}

async function runProductionMarathon(): Promise<void> {
  let passed = 0;
  let failed = 0;
  let falsePositives = 0;
  const failures: string[] = [];

  const check = async (name: string, fn: () => Promise<void> | void, isBenign = false) => {
    try {
      await fn();
      passed += 1;
    } catch (err) {
      failed += 1;
      if (isBenign) falsePositives += 1;
      failures.push(`[FAIL] ${name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  // ==========================================================================
  // GROUP A: 15 AUDIO DEEPFAKE .WAV PCM & RADIX-2 FFT DSP TESTS
  // ==========================================================================
  await check("DSP-01 Radix-2 Cooley-Tukey FFT Peak Frequency Accuracy (1024-pt)", () => {
    const N = 1024;
    const sr = 16384;
    const targetBin = 64; // 1024 Hz
    const re = new Float64Array(N);
    const im = new Float64Array(N);
    for (let i = 0; i < N; i++) re[i] = Math.sin((2 * Math.PI * targetBin * i) / N);
    fftRadix2(re, im);
    let maxBin = 0;
    let maxMag = 0;
    for (let b = 0; b < N / 2; b++) {
      const mag = Math.hypot(re[b], im[b]);
      if (mag > maxMag) { maxMag = mag; maxBin = b; }
    }
    assert.equal(maxBin, targetBin);
  });

  const humanConfigs: Array<[number, number, 1 | 2, number]> = [
    [22050, 145, 1, 1],
    [22050, 195, 2, 2],
    [16000, 130, 1, 3],
    [44100, 210, 1, 4],
    [22050, 165, 2, 5],
  ];
  for (let i = 0; i < humanConfigs.length; i++) {
    const [sr, pitch, ch, seed] = humanConfigs[i];
    await check(
      `DSP-HUMAN-0${i + 1} Natural Human WAV (${sr}Hz, ${pitch}Hz, ch=${ch}) -> HUMAN_LIKELY`,
      () => {
        const b64 = buildHumanSpeechWav(sr, pitch, ch, seed);
        const r = analyzeAudioDeepfakeWav({ fileName: `human-${i + 1}.wav`, wavBase64: b64 });
        assert.equal(r.verdict, "HUMAN_LIKELY", `FP on human wav! prob=${r.syntheticProbability}, signals=${JSON.stringify(r.forensicSignals)}`);
        assert.equal(r.spectrumBands.length, 16);
      },
      true,
    );
  }

  const aiConfigs: Array<[number, number]> = [
    [22050, 160],
    [22050, 190],
    [22050, 220],
    [44100, 175],
    [24000, 200],
  ];
  for (let i = 0; i < aiConfigs.length; i++) {
    const [sr, pitch] = aiConfigs[i];
    await check(`DSP-AI-0${i + 1} Synthetic AI Clone WAV (${sr}Hz, ${pitch}Hz) -> HIGH_DEEPFAKE_AUDIO_RISK`, () => {
      const b64 = buildSyntheticAiVoiceWav(sr, pitch);
      const r = analyzeAudioDeepfakeWav({ fileName: `ai-${i + 1}.wav`, wavBase64: b64 });
      assert.equal(r.verdict, "HIGH_DEEPFAKE_AUDIO_RISK", `Missed AI wav! prob=${r.syntheticProbability}, metrics=${JSON.stringify(r.acousticMetrics)}`);
      assert.ok(r.syntheticProbability >= 65);
      assert.equal(r.spectrumBands.length, 16);
    });
  }

  await check("DSP-BAD-01 Reject .HTML file renamed to voice.wav (415)", () => {
    const fakeHtmlB64 = Buffer.from("<html><body><h1>Not a WAV</h1></body></html>").toString("base64");
    assert.throws(
      () => analyzeAudioDeepfakeWav({ fileName: "voice.wav", wavBase64: fakeHtmlB64 }),
      (e: unknown) => e instanceof WavFormatError && e.statusCode === 415,
    );
  });

  await check("DSP-BAD-02 Reject PNG renamed to call.wav (415)", () => {
    const pngHdr = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, ...new Array(60).fill(0)]).toString("base64");
    assert.throws(
      () => analyzeAudioDeepfakeWav({ fileName: "call.wav", wavBase64: pngHdr }),
      (e: unknown) => e instanceof WavFormatError && e.statusCode === 415,
    );
  });

  await check("DSP-BAD-03 Reject truncated 12-byte WAV (415)", () => {
    assert.throws(
      () => analyzeAudioDeepfakeWav({ fileName: "tiny.wav", wavBase64: Buffer.from("RIFF1234WAVE").toString("base64") }),
      (e: unknown) => e instanceof WavFormatError && e.statusCode === 415,
    );
  });

  await check("DSP-BAD-04 Reject unsupported WAV codec format=7 (415)", () => {
    const badCodec = encodePcmWavBase64({
      sampleRate: 16000,
      numChannels: 1,
      samples: new Float32Array(1024),
      audioFormat: 7,
    });
    assert.throws(
      () => analyzeAudioDeepfakeWav({ fileName: "mulaw.wav", wavBase64: badCodec }),
      (e: unknown) => e instanceof WavFormatError && e.statusCode === 415,
    );
  });

  // ==========================================================================
  // GROUP B: 34 SSRF EVASION VECTORS x 2 ENGINES + 10 LEGITIMATE DOMAINS
  // ==========================================================================
  await check("SSRF-PARSER Decimal/Hex/Octal IP Decoder Accuracy", () => {
    assert.deepEqual(parseObfuscatedIpv4("2130706433"), [127, 0, 0, 1]);
    assert.deepEqual(parseObfuscatedIpv4("0x7f000001"), [127, 0, 0, 1]);
    assert.deepEqual(parseObfuscatedIpv4("0177.0.0.1"), [127, 0, 0, 1]);
    assert.deepEqual(parseObfuscatedIpv4("2852039166"), [169, 254, 169, 254]);
  });

  for (let i = 0; i < SSRF_ATTACK_VECTORS.length; i++) {
    const vec = SSRF_ATTACK_VECTORS[i];
    await check(`SSRF-LIVE-${String(i + 1).padStart(2, "0")} inspectDomainLive blocks "${vec}"`, async () => {
      assert.equal(checkSsrfViolation(vec).blocked, true);
      const r = await inspectDomainLiveReputation({ urlOrDomain: vec, liveNetworkCheck: true, offlineMode: false });
      assert.equal(r.ssrfBlocked, true);
      assert.equal(r.verdict, "SSRF_BLOCKED");
      assert.equal(r.networkMode, "BLOCKED_BEFORE_SOCKET");
      assert.equal(r.riskScore, 100);
    });
    await check(`SSRF-URL-${String(i + 1).padStart(2, "0")} analyzePhishingUrl blocks "${vec}"`, () => {
      const r = analyzePhishingUrl(vec);
      assert.equal(r.verdict, "DANGEROUS_PHISHING");
      assert.equal(r.riskLevel, "CRITICAL");
      assert.equal(r.riskScore, 100);
    });
  }

  const officialDomains10 = [
    "https://vietcombank.com.vn",
    "https://mbbank.com.vn",
    "https://techcombank.com.vn",
    "https://bidv.com.vn",
    "https://vietinbank.vn",
    "https://vneid.gov.vn",
    "https://dichvucong.gov.vn",
    "https://momo.vn",
    "https://shopee.vn",
    "https://giaohangtietkiem.vn",
  ];
  for (let i = 0; i < officialDomains10.length; i++) {
    const u = officialDomains10[i];
    await check(
      `DOMAIN-SAFE-${String(i + 1).padStart(2, "0")} Official VN domain "${u}" -> OFFICIAL_SAFE`,
      async () => {
        const r = await inspectDomainLiveReputation({ urlOrDomain: u, offlineMode: true });
        assert.equal(r.ssrfBlocked, false);
        assert.equal(r.verdict, "OFFICIAL_SAFE");
        assert.equal(r.riskScore, 0);
      },
      true,
    );
  }

  // ==========================================================================
  // GROUP C: 50 E-COMMERCE & SHIPPER COD CASES (30 SCAM + 20 LEGIT = 0% FPR)
  // ==========================================================================
  await check("ECOM-META Verify 6 VN Carriers & 30+ Hot Product Reference Catalog", () => {
    assert.equal(VN_CARRIER_RULES.length, 6);
    assert.ok(VN_HOT_PRODUCT_PRICES_32.length >= 30);
  });

  for (let i = 0; i < ECOM_SCAM_30.length; i++) {
    await check(`ECOM-SCAM-${String(i + 1).padStart(2, "0")}`, () => {
      const r = verifyEcommerceAndCod(ECOM_SCAM_30[i]);
      assert.ok(r.riskScore >= 45, `Missed ecom scam #${i + 1}: score=${r.riskScore}`);
      assert.notEqual(r.verdict, "ALLOW");
    });
  }

  for (let i = 0; i < ECOM_LEGIT_20.length; i++) {
    await check(
      `ECOM-LEGIT-${String(i + 1).padStart(2, "0")}`,
      () => {
        const r = verifyEcommerceAndCod(ECOM_LEGIT_20[i]);
        assert.equal(r.verdict, "ALLOW", `FP on legit order #${i + 1}: verdict=${r.verdict}, score=${r.riskScore}, flags=${JSON.stringify(r.redFlags)}`);
        assert.equal(r.riskScore, 0);
      },
      true,
    );
  }

  // ==========================================================================
  // GROUP D: 35 OPS, WAL CRASH RECOVERY, OPENAPI, PROMETHEUS, CHROME V3 & PWA V2
  // ==========================================================================
  await check("WAL-01 Crash-Safe WAL Persistence & Corrupt Tail Recovery", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "scam-wal-test-"));
    try {
      const walFile = join(tmpDir, "scam-telemetry-wal.jsonl");
      const wal1 = new ScamTelemetryWal(walFile);
      wal1.record({ endpoint: "/api/v1/scam/analyze-url", category: "PHISHING_TYPOSQUATTING", blocked: true, latencyMs: 12, protectedAmountVnd: 20_000_000 });
      wal1.record({ endpoint: "/api/v1/scam/analyze-message", category: "NONE", blocked: false, latencyMs: 4 });
      wal1.record({ endpoint: "/api/v1/scam/prod/verify-ecommerce", category: "MULE_SMURFING", blocked: true, latencyMs: 8, protectedAmountVnd: 15_000_000 });
      // Mô phỏng mất điện ghi dở dòng cuối bị hỏng JSON
      appendFileSync(walFile, '{"ts":"2026-12-12","endpoint":"/broken-crash-line\n', "utf8");

      const wal2 = new ScamTelemetryWal(walFile);
      const snap = wal2.getSnapshot();
      assert.equal(snap.replayedEntries, 3);
      assert.equal(snap.corruptLinesSkipped, 1);
      assert.equal(snap.totalRequests, 3);
      assert.equal(snap.totalBlocked, 2);
      assert.equal(snap.totalProtectedVnd, 35_000_000);

      const prom = wal2.renderPrometheusMetrics();
      assert.ok(prom.includes("antiscam_requests_total 3"));
      assert.ok(prom.includes("antiscam_scams_blocked_total 2"));
      assert.ok(prom.includes("antiscam_protected_vnd_total 35000000"));
      assert.ok(prom.includes("process_resident_memory_bytes"));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await check("OPENAPI-01 OpenAPI 3.1.0 Spec Covers 25+ Production Routes", () => {
    const spec = buildOpenApiSpec(4002) as { openapi: string; paths: Record<string, unknown> };
    assert.equal(spec.openapi, "3.1.0");
    assert.ok(Object.keys(spec.paths).length >= 25);
    assert.ok("/api/v1/scam/prod/analyze-audio-wav" in spec.paths);
    assert.ok("/api/v1/scam/prod/inspect-domain-live" in spec.paths);
    assert.ok("/api/v1/scam/prod/verify-ecommerce" in spec.paths);
  });

  await check("OPENAPI-02 Interactive /docs Explorer HTML Integrity", () => {
    const html = renderInteractiveDocsHtml();
    assert.ok(html.includes("OpenAPI 3.1.0") && html.includes("/openapi.json") && html.includes("Try It Out"));
  });

  const here = dirname(fileURLToPath(import.meta.url));
  const extDir = resolve(here, "../chrome-extension");
  const pwaDir = resolve(here, "../mobile-pwa");

  await check("CHROME-V3-01 Manifest V3 v3.1.0 Valid", () => {
    const m = JSON.parse(readFileSync(resolve(extDir, "manifest.json"), "utf8")) as {
      manifest_version: number;
      version: string;
      permissions: string[];
    };
    assert.equal(m.manifest_version, 3);
    assert.equal(m.version, "3.1.0");
    assert.ok(m.permissions.includes("contextMenus"));
  });

  for (const jsFile of ["background.js", "content.js", "pii-detector.js", "pii-form-guard.js", "popup.js"]) {
    await check(`CHROME-V3-SYNTAX ${jsFile} Passes Node JS Syntax Check`, () => {
      execFileSync(process.execPath, ["--check", resolve(extDir, jsFile)], { stdio: "pipe" });
    });
  }

  await check("CHROME-V3-02 Image Context Menu + TLS & COD Popup Features Present", () => {
    const bg = readFileSync(resolve(extDir, "background.js"), "utf8");
    const popupHtml = readFileSync(resolve(extDir, "popup.html"), "utf8");
    assert.ok(bg.includes('contexts: ["image"]') && bg.includes("Soi ảnh biên lai / QR này"));
    assert.ok(popupHtml.includes("btn-check-tls") && popupHtml.includes("btn-check-cod"));
  });

  await check("PWA-V2-01 Mobile PWA v2.0 JS Syntax Check & Features", () => {
    execFileSync(process.execPath, ["--check", resolve(pwaDir, "app.js")], { stdio: "pipe" });
    const html = readFileSync(resolve(pwaDir, "index.html"), "utf8");
    const css = readFileSync(resolve(pwaDir, "styles.css"), "utf8");
    assert.ok(html.includes("fft-canvas") && html.includes("btn-pwa-cod") && html.includes("TrustShield VN v2.0"));
    assert.ok(css.includes("theme-dark") && css.includes("theme-senior"));
    assert.ok(existsSync(resolve(pwaDir, "manifest.webmanifest")));
  });

  // 32 full-catalog E-Commerce price-deviation precision checks (20 scam + 12 normal-price legit -> 0% FPR)
  for (let i = 0; i < 20; i++) {
    const p = VN_HOT_PRODUCT_PRICES_32[i];
    await check(`PRICE-CHECK-SCAM-${String(i + 1).padStart(2, "0")} "${p.name}" 65% off + deposit -> BLOCK`, () => {
      const r = verifyEcommerceAndCod({
        productName: p.name,
        listedPriceVnd: Math.round(p.referencePriceVnd * 0.35),
        depositRequiredOffPlatform: true,
        messageText: "Chuyển cọc trước giữ suất!",
      });
      assert.equal(r.verdict, "BLOCK");
      assert.equal(r.priceAnomaly.abnormallyCheap, true);
    });
  }
  for (let i = 20; i < 32; i++) {
    const p = VN_HOT_PRODUCT_PRICES_32[i];
    await check(
      `PRICE-CHECK-LEGIT-${String(i - 19).padStart(2, "0")} "${p.name}" 12% normal sale -> ALLOW`,
      () => {
        const r = verifyEcommerceAndCod({
          productName: p.name,
          listedPriceVnd: Math.round(p.referencePriceVnd * 0.88),
          messageText: "Mua chính hãng tại siêu thị điện máy có hóa đơn đầy đủ.",
        });
        assert.equal(r.verdict, "ALLOW");
        assert.equal(r.priceAnomaly.abnormallyCheap, false);
      },
      true,
    );
  }
  // 8 additional carrier code validity checks (valid formats across all 6 VN carriers)
  const validCarrierCodes: Array<[string, "GHN" | "GHTK" | "VIETTELPOST" | "JNT" | "SPX" | "VNPOST"]> = [
    ["G8A9B2C3", "GHN"],
    ["L4K5M6N7", "GHN"],
    ["S99887766", "GHTK"],
    ["1234567890", "GHTK"],
    ["VTP20261212001", "VIETTELPOST"],
    ["JT202699887766", "JNT"],
    ["SPXVN998877665544A", "SPX"],
    ["CP987654321VN", "VNPOST"],
  ];
  for (let i = 0; i < validCarrierCodes.length; i++) {
    const [code, carrier] = validCarrierCodes[i];
    await check(
      `CARRIER-VALID-0${i + 1} ${carrier} "${code}" -> ALLOW`,
      () => {
        const r = verifyEcommerceAndCod({ trackingCode: code, carrier });
        assert.equal(r.verdict, "ALLOW");
        assert.equal(r.trackingVerification.formatValid, true);
      },
      true,
    );
  }

  // ==========================================================================
  // GROUP E: 15 LIVE HTTP END-TO-END SMOKE TESTS + 2,000-REQ SOAK BENCHMARK
  // ==========================================================================
  const testPort = 4092;
  const entryPath = resolve(here, "../src/index.ts");
  const child = spawn(
    process.platform === "win32" ? "cmd.exe" : "npx",
    process.platform === "win32" ? ["/c", "npx", "tsx", entryPath] : ["tsx", entryPath],
    { env: { ...process.env, ANTI_SCAM_PORT: String(testPort) }, stdio: "ignore" },
  );

  try {
    let ready = false;
    for (let i = 0; i < 30; i++) {
      try {
        const h = await fetch(`http://127.0.0.1:${testPort}/health`);
        if (h.ok) { ready = true; break; }
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(ready, "Production server did not start on test port");

    const base = `http://127.0.0.1:${testPort}`;

    await check("LIVE-01 GET /openapi.json returns 200 OpenAPI 3.1.0", async () => {
      const r = await fetch(`${base}/openapi.json`);
      assert.equal(r.status, 200);
      const j = (await r.json()) as { openapi: string };
      assert.equal(j.openapi, "3.1.0");
    });

    await check("LIVE-02 GET /docs returns 200 Interactive HTML Explorer", async () => {
      const r = await fetch(`${base}/docs`);
      assert.equal(r.status, 200);
      assert.ok((await r.text()).includes("TrustShield VN Anti-Scam API Explorer"));
    });

    await check("LIVE-03 GET /metrics returns 200 Prometheus Exposition Text", async () => {
      const r = await fetch(`${base}/metrics`);
      assert.equal(r.status, 200);
      const txt = await r.text();
      assert.ok(txt.includes("antiscam_requests_total") && txt.includes("process_resident_memory_bytes"));
    });

    await check("LIVE-04 GET /mobile returns 200 Mobile PWA v2.0", async () => {
      const r = await fetch(`${base}/mobile`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes("TrustShield VN v2.0") && html.includes("fft-canvas"));
    });

    await check("LIVE-05 POST /prod/analyze-audio-wav Human WAV -> 200 HUMAN_LIKELY", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/analyze-audio-wav`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fileName: "human.wav", wavBase64: buildHumanSpeechWav(22050, 155, 1, 9) }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; spectrumBands: unknown[] } };
      assert.equal(j.data.verdict, "HUMAN_LIKELY");
      assert.equal(j.data.spectrumBands.length, 16);
    }, true);

    await check("LIVE-06 POST /prod/analyze-audio-wav AI Clone WAV -> 200 HIGH_DEEPFAKE_AUDIO_RISK", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/analyze-audio-wav`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fileName: "clone.wav", wavBase64: buildSyntheticAiVoiceWav(22050, 180) }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; syntheticProbability: number } };
      assert.equal(j.data.verdict, "HIGH_DEEPFAKE_AUDIO_RISK");
      assert.ok(j.data.syntheticProbability >= 65);
    });

    await check("LIVE-07 POST /prod/analyze-audio-wav Fake HTML-as-WAV -> 415 Rejected", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/analyze-audio-wav`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ fileName: "evil.wav", wavBase64: Buffer.from("<html>fake</html>").toString("base64") }),
      });
      assert.equal(r.status, 415);
    });

    await check("LIVE-08 POST /prod/inspect-domain-live Blocks Decimal SSRF 2130706433", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/inspect-domain-live`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ urlOrDomain: "http://2130706433/secret", liveNetworkCheck: true }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; ssrfBlocked: boolean } };
      assert.equal(j.data.verdict, "SSRF_BLOCKED");
      assert.equal(j.data.ssrfBlocked, true);
    });

    await check("LIVE-09 POST /prod/inspect-domain-live Blocks Hex SSRF 0x7f000001", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/inspect-domain-live`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ urlOrDomain: "http://0x7f000001/", liveNetworkCheck: true }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; ssrfBlocked: boolean } };
      assert.equal(j.data.verdict, "SSRF_BLOCKED");
    });

    await check("LIVE-10 POST /api/v1/scam/analyze-url Blocks Cloud Metadata SSRF 169.254.169.254", async () => {
      const r = await fetch(`${base}/api/v1/scam/analyze-url`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ urlOrText: "http://169.254.169.254/latest/meta-data/" }),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; riskScore: number } };
      assert.equal(j.data.verdict, "DANGEROUS_PHISHING");
      assert.equal(j.data.riskScore, 100);
    });

    await check("LIVE-11 POST /prod/verify-ecommerce Blocks Fake Shipper GHTK", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/verify-ecommerce`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(ECOM_SCAM_30[1]),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string } };
      assert.equal(j.data.verdict, "BLOCK");
    });

    await check("LIVE-12 POST /prod/verify-ecommerce Allows Official SPX Order", async () => {
      const r = await fetch(`${base}/api/v1/scam/prod/verify-ecommerce`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(ECOM_LEGIT_20[4]),
      });
      assert.equal(r.status, 200);
      const j = (await r.json()) as { data: { verdict: string; riskScore: number } };
      assert.equal(j.data.verdict, "ALLOW");
      assert.equal(j.data.riskScore, 0);
    }, true);

    await check("LIVE-13 Prometheus /metrics Counter Incremented After Live Calls", async () => {
      const txt = await (await fetch(`${base}/metrics`)).text();
      assert.ok(/antiscam_requests_total [1-9]\d*/.test(txt));
      assert.ok(/antiscam_scams_blocked_total [1-9]\d*/.test(txt));
    });

    const total = passed + failed;
    console.log(
      `\n=== PRODUCTION MARATHON SUITE: ${passed}/${total} PASSED | False Positives: ${falsePositives} (0.00% FPR target) ===`,
    );
    if (failures.length > 0) {
      for (const f of failures) console.error(f);
      process.exitCode = 1;
      return;
    }

    // Chạy 2,000-Request Sustained Soak Benchmark ngay trên server sống!
    await runSoakBenchmark2000(testPort);
  } finally {
    child.kill("SIGKILL");
    if (process.platform === "win32" && child.pid) {
      spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    }
  }
}

runProductionMarathon().catch((err) => {
  console.error("Production marathon failed:", err);
  process.exit(1);
});
