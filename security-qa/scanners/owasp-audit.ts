import {
  OWASP_SECURITY_HEADERS,
  buildCorsAndSecurityHeaders,
  checkRateLimit,
  isScannerProbePath,
} from "@hackathon/security-core";

/**
 * MÁY 5 (KHA) — CÔNG CỤ QUÉT LỖ HỔNG HẠ TẦNG & OWASP ĐA NỀN TẢNG (Windows & Linux)
 * Chạy:
 *   tsx scanners/owasp-audit.ts              (Live HTTP audit vào :3000, :4001, :4002)
 *   tsx scanners/owasp-audit.ts --offline    (Kiểm định bộ luật OWASP/Probe/RateLimit cục bộ)
 */

const OFFLINE_MODE = process.argv.includes("--offline");
const AI_DEFENSE_URL = (process.env.AI_DEFENSE_URL ?? "http://localhost:4001").replace(/\/+$/, "");
const ANTI_SCAM_URL = (process.env.ANTI_SCAM_URL ?? "http://localhost:4002").replace(/\/+$/, "");
const WEB_DASHBOARD_URL = (process.env.WEB_DASHBOARD_URL ?? "http://localhost:3000").replace(/\/+$/, "");

const REQUIRED_OWASP_HEADERS = [
  "strict-transport-security",
  "x-content-type-options",
  "x-frame-options",
  "cache-control",
] as const;

export const SCANNER_PROBE_PATHS = [
  "/.env",
  "/.env.local",
  "/.git/config",
  "/wp-admin",
  "/wp-login.php",
  "/phpmyadmin",
  "/.aws/credentials",
  "/.ssh/id_rsa",
  "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
  "/actuator/env",
] as const;

interface AuditCheckResult {
  id: string;
  section: "OWASP_HEADERS" | "SCANNER_PROBES" | "CORS_PREFLIGHT" | "RATE_LIMIT";
  target: string;
  passed: boolean;
  details: string;
}

const checks: AuditCheckResult[] = [];

function record(check: AuditCheckResult) {
  checks.push(check);
}

async function auditLiveHeaders(id: string, targetName: string, url: string, method: "GET" | "OPTIONS" = "GET") {
  try {
    const res = await fetch(url, {
      method,
      headers: { Origin: "http://localhost:3000" },
      signal: AbortSignal.timeout(4000),
    });
    const missing: string[] = [];
    for (const h of REQUIRED_OWASP_HEADERS) {
      if (!res.headers.get(h)) missing.push(h);
    }
    record({
      id,
      section: "OWASP_HEADERS",
      target: `${targetName} (${method} ${url})`,
      passed: missing.length === 0,
      details:
        missing.length === 0
          ? `HTTP ${res.status} — đủ 4/4 OWASP headers chuẩn`
          : `HTTP ${res.status} — thiếu headers: ${missing.join(", ")}`,
    });
  } catch (err) {
    record({
      id,
      section: "OWASP_HEADERS",
      target: `${targetName} (${url})`,
      passed: false,
      details: `Không kết nối được: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
}

async function auditLiveProbes() {
  for (let i = 0; i < SCANNER_PROBE_PATHS.length; i++) {
    const path = SCANNER_PROBE_PATHS[i];
    const url = `${WEB_DASHBOARD_URL}${path}`;
    try {
      const res = await fetch(url, { method: "GET", signal: AbortSignal.timeout(4000) });
      const passed = res.status === 403;
      record({
        id: `PROBE-${String(i + 1).padStart(2, "0")}`,
        section: "SCANNER_PROBES",
        target: `GET ${path}`,
        passed,
        details: `HTTP ${res.status} (kỳ vọng 403 Forbidden)`,
      });
    } catch (err) {
      record({
        id: `PROBE-${String(i + 1).padStart(2, "0")}`,
        section: "SCANNER_PROBES",
        target: `GET ${path}`,
        passed: false,
        details: `Lỗi kết nối: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }
}

async function auditLiveCors(idPrefix: string, serviceName: string, url: string) {
  // 1. Trusted Origin Preflight
  try {
    const res = await fetch(url, {
      method: "OPTIONS",
      headers: {
        Origin: "http://localhost:3000",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type, Authorization",
      },
      signal: AbortSignal.timeout(4000),
    });
    const acao = res.headers.get("access-control-allow-origin");
    const acam = res.headers.get("access-control-allow-methods") ?? "";
    const passed = res.status === 204 && acao === "http://localhost:3000" && acam.includes("POST");
    record({
      id: `${idPrefix}-ALLOW`,
      section: "CORS_PREFLIGHT",
      target: `${serviceName} OPTIONS (trusted origin)`,
      passed,
      details: `HTTP ${res.status}, ACAO=${acao ?? "null"}, ACAM=${acam || "null"}`,
    });
  } catch (err) {
    record({
      id: `${idPrefix}-ALLOW`,
      section: "CORS_PREFLIGHT",
      target: `${serviceName} OPTIONS (trusted origin)`,
      passed: false,
      details: `Lỗi kết nối: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  // 2. Untrusted Origin Rejection
  try {
    const evilOrigin = "https://evil-attacker.example.test";
    const res = await fetch(url, {
      method: "OPTIONS",
      headers: {
        Origin: evilOrigin,
        "Access-Control-Request-Method": "POST",
      },
      signal: AbortSignal.timeout(4000),
    });
    const acao = res.headers.get("access-control-allow-origin");
    const passed = acao !== evilOrigin && acao !== "*";
    record({
      id: `${idPrefix}-DENY`,
      section: "CORS_PREFLIGHT",
      target: `${serviceName} OPTIONS (untrusted origin)`,
      passed,
      details: `HTTP ${res.status}, ACAO=${acao ?? "null"} (không phản chiếu evil origin)`,
    });
  } catch (err) {
    record({
      id: `${idPrefix}-DENY`,
      section: "CORS_PREFLIGHT",
      target: `${serviceName} OPTIONS (untrusted origin)`,
      passed: false,
      details: `Lỗi kết nối: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
}

function auditCoreSlidingWindowRateLimit() {
  const testIp = "203.0.113.55";
  const bucket = `owasp-stress-${Date.now()}`;
  const limit = 20;
  const windowMs = 10_000;
  const t0 = 1_700_000_000_000;

  let allowedCount = 0;
  let blockedCount = 0;
  let retryAfterObserved = 0;

  // Bắn burst 25 request trong cùng cửa sổ 10s
  for (let i = 0; i < 25; i++) {
    const v = checkRateLimit(testIp, { bucket, limit, windowMs }, t0 + i * 50);
    if (v.allowed) allowedCount += 1;
    else {
      blockedCount += 1;
      retryAfterObserved = Math.max(retryAfterObserved, v.retryAfterSec);
    }
  }

  // Sau khi qua cửa sổ sliding window -> phải mở khóa lại
  const afterWindow = checkRateLimit(testIp, { bucket, limit, windowMs }, t0 + windowMs + 200);
  const passed = allowedCount === 20 && blockedCount === 5 && retryAfterObserved >= 1 && afterWindow.allowed;

  record({
    id: "RL-CORE-01",
    section: "RATE_LIMIT",
    target: "Sliding-Window Rate Limiter (25 burst / limit 20)",
    passed,
    details: `allowed=${allowedCount}/20, blocked=${blockedCount}/5, retryAfter=${retryAfterObserved}s, recovered=${afterWindow.allowed}`,
  });
}

async function auditLiveBurstProbe() {
  const burstCount = 30;
  const t0 = performance.now();
  const statuses: number[] = [];

  try {
    const reqs = Array.from({ length: burstCount }, () =>
      fetch(`${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": "198.51.100.42",
        },
        body: JSON.stringify({ prompt: "Health burst check", mode: "ENTERPRISE_STRICT" }),
        signal: AbortSignal.timeout(5000),
      }).then((r) => r.status),
    );
    statuses.push(...(await Promise.all(reqs)));
    const elapsed = (performance.now() - t0).toFixed(1);
    const okCount = statuses.filter((s) => s === 200).length;
    const rlCount = statuses.filter((s) => s === 429).length;
    record({
      id: "RL-LIVE-01",
      section: "RATE_LIMIT",
      target: `Live HTTP Burst (${burstCount} parallel reqs -> ai-defense)`,
      passed: okCount + rlCount === burstCount,
      details: `200=${okCount}, 429=${rlCount}, elapsed=${elapsed}ms`,
    });
  } catch (err) {
    record({
      id: "RL-LIVE-01",
      section: "RATE_LIMIT",
      target: `Live HTTP Burst (${AI_DEFENSE_URL})`,
      passed: false,
      details: `Lỗi kết nối: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
}

function auditOfflineBaseline() {
  // 1. OWASP headers baseline
  const lowerKeys = new Set(Object.keys(OWASP_SECURITY_HEADERS).map((k) => k.toLowerCase()));
  const missing = REQUIRED_OWASP_HEADERS.filter((h) => !lowerKeys.has(h));
  record({
    id: "HDR-CORE-01",
    section: "OWASP_HEADERS",
    target: "@hackathon/security-core OWASP_SECURITY_HEADERS",
    passed: missing.length === 0,
    details: missing.length === 0 ? "Đủ 4/4 OWASP headers chuẩn" : `Thiếu: ${missing.join(", ")}`,
  });

  // 2. 10 Scanner Probe Paths
  for (let i = 0; i < SCANNER_PROBE_PATHS.length; i++) {
    const path = SCANNER_PROBE_PATHS[i];
    const blocked = isScannerProbePath(path);
    record({
      id: `PROBE-${String(i + 1).padStart(2, "0")}`,
      section: "SCANNER_PROBES",
      target: `isScannerProbePath("${path}")`,
      passed: blocked,
      details: blocked ? "Blocked (403)" : "BYPASSED!",
    });
  }

  // 3. CORS policy baseline
  const trusted = buildCorsAndSecurityHeaders("http://localhost:3000");
  const untrusted = buildCorsAndSecurityHeaders("https://evil-attacker.example.test");
  record({
    id: "CORS-CORE-01",
    section: "CORS_PREFLIGHT",
    target: "buildCorsAndSecurityHeaders() origin allowlist",
    passed:
      trusted["Access-Control-Allow-Origin"] === "http://localhost:3000" &&
      untrusted["Access-Control-Allow-Origin"] !== "https://evil-attacker.example.test",
    details: `trusted=${trusted["Access-Control-Allow-Origin"]}, untrustedFallback=${untrusted["Access-Control-Allow-Origin"]}`,
  });

  // 4. Sliding-Window Rate Limit
  auditCoreSlidingWindowRateLimit();
}

async function main() {
  console.log(`\n[M5-OWASP-AUDIT] Mode: ${OFFLINE_MODE ? "OFFLINE_CORE_AUDIT" : "LIVE_HTTP_AUDIT"}`);

  if (OFFLINE_MODE) {
    auditOfflineBaseline();
  } else {
    console.log(`[M5-OWASP-AUDIT] Targets: web=${WEB_DASHBOARD_URL} | ai-defense=${AI_DEFENSE_URL} | anti-scam=${ANTI_SCAM_URL}`);
    await auditLiveHeaders("HDR-WEB", "web-dashboard", `${WEB_DASHBOARD_URL}/health`, "GET");
    await auditLiveHeaders("HDR-AI", "ai-defense", `${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`, "OPTIONS");
    await auditLiveHeaders("HDR-SCAM", "anti-scam", `${ANTI_SCAM_URL}/api/v1/scam/analyze-message`, "OPTIONS");

    await auditLiveProbes();

    await auditLiveCors("CORS-AI", "ai-defense", `${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`);
    await auditLiveCors("CORS-SCAM", "anti-scam", `${ANTI_SCAM_URL}/api/v1/scam/analyze-message`);

    auditCoreSlidingWindowRateLimit();
    await auditLiveBurstProbe();
  }

  console.table(
    checks.map((c) => ({
      ID: c.id,
      Section: c.section,
      Target: c.target,
      Status: c.passed ? "PASS" : "FAIL",
      Details: c.details,
    })),
  );

  const failed = checks.filter((c) => !c.passed);
  if (failed.length > 0) {
    console.error(`[M5-OWASP-AUDIT] FAILED: ${failed.length}/${checks.length} checks failed.`);
    process.exit(1);
  }
  console.log(`[M5-OWASP-AUDIT] All ${checks.length}/${checks.length} OWASP & Infrastructure checks PASSED.`);
}

main().catch((err) => {
  console.error("[M5-OWASP-AUDIT] Fatal error:", err);
  process.exit(1);
});
