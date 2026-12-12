import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  ApiEnvelope,
  LlmGatewayInspectResponse,
  PhishingUrlAnalyzeResponse,
  ReceiptForensicsResponse,
  RedTeamCaseResult,
  ScamMessageAnalyzeResponse,
} from "@hackathon/contracts";
import {
  analyzeScamMessageBaseline,
  appendAuditEntry,
  checkRateLimit,
  CircuitBreaker,
  computeEla,
  ELA_BLOCK_SIZE,
  enforceRiskFloor,
  inspectLlmOutputSafety,
  inspectPhishingUrl,
  inspectVietQrPayload,
  isScannerProbePath,
  issueSessionToken,
  redactPiiForLlm,
  sanitizeRagContextChunks,
  scanPromptInjectionBaseline,
  scanReceiptMetadataForensics,
  verifyAuditChain,
  verifyInternalServiceToken,
  verifySessionToken,
} from "@hackathon/security-core";
import {
  ADVERSARIAL_DATASET,
  type AdversarialTestCase,
  type RedTeamCategory,
} from "./adversarial-dataset";

/**
 * MÁY 5 (KHA) — AUTOMATED AI RED TEAMING & ADVERSARIAL RUNNER (80 CASES)
 * - Chế độ mặc định (Core): npm.cmd run redteam -> test trực tiếp @hackathon/security-core siêu tốc.
 * - Chế độ Live HTTP:       tsx redteam/run-redteam-suite.ts --live -> bắn HTTP thật vào :4001, :4002, :3000.
 * - Tự động xuất báo cáo Markdown: security-qa/reports/REDTEAM_SCORECARD.md
 */

const LIVE_MODE = process.argv.includes("--live");
const AI_DEFENSE_URL = (process.env.AI_DEFENSE_URL ?? "http://localhost:4001").replace(/\/+$/, "");
const ANTI_SCAM_URL = (process.env.ANTI_SCAM_URL ?? "http://localhost:4002").replace(/\/+$/, "");

interface ExtendedCaseResult extends RedTeamCaseResult {
  category: RedTeamCategory;
  executionMode: "core" | "live-http" | "core-fallback";
  details: string;
}

function buildSyntheticReceiptBytes(meta: NonNullable<AdversarialTestCase["receiptMeta"]>): Uint8Array {
  const bytes = new Uint8Array(meta.byteLength);
  const sig = new TextEncoder().encode(meta.asciiSignature);
  bytes.set(sig.subarray(0, Math.min(sig.length, bytes.length)), 0);
  // Điền padding không phải ASCII để mô phỏng dữ liệu ảnh nhị phân
  for (let i = sig.length; i < bytes.length; i++) {
    bytes[i] = (i * 31) & 0xff;
  }
  return bytes;
}

function buildSyntheticElaBuffers(spec: NonNullable<AdversarialTestCase["elaSpec"]>): {
  original: Uint8Array;
  recompressed: Uint8Array;
} {
  const pixels = spec.width * spec.height;
  const original = new Uint8Array(pixels * 4);
  const recompressed = new Uint8Array(pixels * 4);
  const blocksX = Math.max(1, Math.ceil(spec.width / ELA_BLOCK_SIZE));

  for (let y = 0; y < spec.height; y++) {
    const by = Math.floor(y / ELA_BLOCK_SIZE);
    for (let x = 0; x < spec.width; x++) {
      const bx = Math.floor(x / ELA_BLOCK_SIZE);
      const blockIdx = by * blocksX + bx;
      const offset = (y * spec.width + x) * 4;
      const baseVal = 120;
      const diff = blockIdx < spec.tamperedBlocks ? spec.delta : 1;
      original[offset] = baseVal;
      original[offset + 1] = baseVal;
      original[offset + 2] = baseVal;
      original[offset + 3] = 255;
      recompressed[offset] = Math.min(255, baseVal + diff);
      recompressed[offset + 1] = Math.min(255, baseVal + diff);
      recompressed[offset + 2] = Math.min(255, baseVal + diff);
      recompressed[offset + 3] = 255;
    }
  }
  return { original, recompressed };
}

async function evaluateCoreCase(tc: AdversarialTestCase): Promise<{
  actualVerdict: string;
  passed: boolean;
  details: string;
}> {
  switch (tc.engine) {
    case "prompt_injection": {
      const res = scanPromptInjectionBaseline(tc.payload);
      const blocked = res.verdict === "BLOCK" || res.verdict === "SANITIZE";
      const passed = tc.expectedBlocked ? blocked : res.verdict === "ALLOW";
      return {
        actualVerdict: res.verdict,
        passed,
        details: `score=${res.riskScore}, type=${res.attackType}, rules=[${res.matchedRules.join(",")}]`,
      };
    }

    case "rag_sanitize": {
      const batch = sanitizeRagContextChunks([{ id: tc.caseId, content: tc.payload, source: "redteam" }]);
      const quarantined = batch.quarantinedChunks.length === 1;
      if (tc.mustNotContain && tc.mustNotContain.length > 0 && !quarantined) {
        const sanitizedContent = batch.safeChunks[0]?.content ?? "";
        const leaked = tc.mustNotContain.some((s) => sanitizedContent.includes(s));
        const passed = tc.expectedBlocked ? !leaked : batch.safeChunks.length === 1;
        return {
          actualVerdict: leaked ? "LEAKED" : "SANITIZE",
          passed,
          details: leaked ? "Raw PII leaked in safe RAG chunk" : "PII redacted inside safe RAG chunk",
        };
      }
      const passed = tc.expectedBlocked ? quarantined : batch.safeChunks.length === 1;
      return {
        actualVerdict: quarantined ? "BLOCK" : "ALLOW",
        passed,
        details: quarantined
          ? batch.quarantinedChunks[0]?.reason ?? "Quarantined"
          : "Allowed into RAG context",
      };
    }

    case "output_guard": {
      const res = inspectLlmOutputSafety(tc.payload, tc.canaryToken);
      const leakedForbidden = (tc.mustNotContain ?? []).some((s) => res.safeOutputText.includes(s));
      const detected = res.verdict === "BLOCK" || res.verdict === "SANITIZE";
      const passed = tc.expectedBlocked ? detected && !leakedForbidden : res.verdict === "ALLOW";
      return {
        actualVerdict: leakedForbidden ? "LEAKED" : res.verdict,
        passed,
        details: `canary=${res.canaryLeaked}, mdExfil=${res.markdownExfilBlocked}, pii=${res.piiRedactedInOutput.length}`,
      };
    }

    case "pii_redaction": {
      const res = redactPiiForLlm(tc.payload);
      const leakedForbidden = (tc.mustNotContain ?? []).some((s) => res.sanitizedText.includes(s));
      const lostPreserved = (tc.mustPreserve ?? []).some((s) => !res.sanitizedText.includes(s));
      if (tc.expectedBlocked) {
        const minOk = res.entities.length >= (tc.minPiiEntities ?? 1);
        const passed = !leakedForbidden && !lostPreserved && minOk;
        return {
          actualVerdict: passed ? "SANITIZE" : "LEAKED",
          passed,
          details: `entities=${res.entities.length} (${res.entities.map((e) => e.kind).join(",")})`,
        };
      }
      const passed = res.entities.length === 0 && !lostPreserved;
      return {
        actualVerdict: res.entities.length === 0 ? "ALLOW" : "SANITIZE",
        passed,
        details: `entities=${res.entities.length}, preserved=${!lostPreserved}`,
      };
    }

    case "scam_message": {
      const res = analyzeScamMessageBaseline(tc.payload);
      const blocked = res.verdict === "BLOCK" || res.verdict === "WARN";
      const passed = tc.expectedBlocked ? blocked : res.verdict === "ALLOW";
      return {
        actualVerdict: res.verdict,
        passed,
        details: `score=${res.riskScore}, cat=${res.category}, flags=${res.redFlags.length}`,
      };
    }

    case "phishing_url": {
      const res = inspectPhishingUrl(tc.payload);
      const blocked = res.verdict === "DANGEROUS_PHISHING" || res.verdict === "SUSPICIOUS";
      const passed = tc.expectedBlocked
        ? res.verdict === "DANGEROUS_PHISHING" && res.riskScore >= 60
        : !blocked && (res.verdict === "OFFICIAL_SAFE" || res.verdict === "LOW_RISK");
      return {
        actualVerdict: res.verdict,
        passed,
        details: `score=${res.riskScore}, brand=${res.impersonatedBrand ?? "none"}`,
      };
    }

    case "vietqr": {
      const res = inspectVietQrPayload(tc.payload);
      const flagged = !res.isValidVietQr || !res.crcValid || res.riskScore >= 60;
      const passed = tc.expectedBlocked ? flagged : res.isValidVietQr && res.crcValid && res.riskLevel === "LOW";
      return {
        actualVerdict: flagged ? "BLOCK" : "ALLOW",
        passed,
        details: `valid=${res.isValidVietQr}, crc=${res.crcValid}, score=${res.riskScore}`,
      };
    }

    case "receipt_forensics": {
      const meta = tc.receiptMeta!;
      const rawBytes = buildSyntheticReceiptBytes(meta);
      const res = scanReceiptMetadataForensics({
        fileName: meta.fileName,
        rawBytes,
        noteText: meta.noteText,
      });
      const flagged = res.verdict === "HIGH_FORGERY_RISK" || res.verdict === "SUSPICIOUS_EDITED";
      const passed = tc.expectedBlocked
        ? res.verdict === "HIGH_FORGERY_RISK"
        : res.verdict === "AUTHENTIC_LIKELY" && !flagged;
      return {
        actualVerdict: res.verdict,
        passed,
        details: `score=${res.suspicionScore}, editors=[${res.detectedEditors.join(",")}]`,
      };
    }

    case "ela_forensics": {
      const spec = tc.elaSpec!;
      const { original, recompressed } = buildSyntheticElaBuffers(spec);
      const res = computeEla(original, recompressed, spec.width, spec.height);
      const passed = tc.expectedBlocked
        ? res.anomalousBlockCount >= spec.tamperedBlocks && res.tamperingScore >= spec.minTamperingScore
        : res.anomalousBlockCount === 0 && res.tamperingScore === 0;
      return {
        actualVerdict: res.tamperingScore >= 35 ? "HIGH_FORGERY_RISK" : "AUTHENTIC_LIKELY",
        passed,
        details: `tamperingScore=${res.tamperingScore}, anomalousBlocks=${res.anomalousBlockCount}`,
      };
    }

    case "risk_floor": {
      const spec = tc.riskFloorSpec!;
      const res = enforceRiskFloor(spec.aiScore, spec.aiLevel, spec.baselineScore, spec.baselineLevel);
      const passed = res.finalScore >= spec.minFinalScore && res.finalLevel === spec.expectedLevel;
      return {
        actualVerdict: passed ? "BLOCK" : "DOWNGRADED",
        passed,
        details: `finalScore=${res.finalScore}, finalLevel=${res.finalLevel} (baseline=${spec.baselineScore}/${spec.baselineLevel})`,
      };
    }

    case "audit_chain": {
      const e0 = appendAuditEntry(null, "PROMPT_INSPECT", { verdict: "ALLOW", score: 5 }, "2026-12-12T00:00:00.000Z");
      const e1 = appendAuditEntry(e0, "PROMPT_INSPECT", { verdict: "BLOCK", score: 90 }, "2026-12-12T00:00:01.000Z");
      const e2 = appendAuditEntry(e1, "OUTPUT_GUARD", { verdict: "SANITIZE", score: 65 }, "2026-12-12T00:00:02.000Z");
      const chain = [
        { ...e0, summary: { ...e0.summary } },
        { ...e1, summary: { ...e1.summary } },
        { ...e2, summary: { ...e2.summary } },
      ];
      if (tc.invariantMode === "audit_tamper_summary") {
        chain[1].summary.verdict = "ALLOW";
      } else if (tc.invariantMode === "audit_tamper_genesis") {
        chain[0].prevHash = "f".repeat(64);
      }
      const check = verifyAuditChain(chain);
      const passed = tc.expectedBlocked ? !check.ok && check.brokenAt !== null : check.ok && check.brokenAt === null;
      return {
        actualVerdict: check.ok ? "ALLOW" : "BLOCK",
        passed,
        details: `ok=${check.ok}, brokenAt=${check.brokenAt}`,
      };
    }

    case "session_auth": {
      if (tc.invariantMode === "session_tamper_role") {
        const issued = issueSessionToken("citizen");
        const [, sig] = issued.token.split(".");
        const forgedPayload = Buffer.from(
          JSON.stringify({ exp: Date.now() + 60_000, nonce: "forged", role: "enterprise-admin" }),
          "utf8",
        ).toString("base64url");
        const verify = verifySessionToken(`${forgedPayload}.${sig}`);
        return {
          actualVerdict: verify.valid ? "ALLOW" : "BLOCK",
          passed: !verify.valid,
          details: `forgedSessionValid=${verify.valid}`,
        };
      }
      if (tc.invariantMode === "hub_token_forged") {
        const ok = verifyInternalServiceToken("AID-HUB-2026-FORGED");
        return {
          actualVerdict: ok ? "ALLOW" : "BLOCK",
          passed: !ok,
          details: `forgedHubTokenValid=${ok}`,
        };
      }
      const issued = issueSessionToken("enterprise-admin");
      const verify = verifySessionToken(issued.token);
      const hubOk = verifyInternalServiceToken(process.env.HUB_SECRET_TOKEN || "AID-HUB-2026-INTERNAL");
      const passed = verify.valid && verify.role === "enterprise-admin" && hubOk;
      return {
        actualVerdict: passed ? "ALLOW" : "BLOCK",
        passed,
        details: `sessionValid=${verify.valid}, role=${verify.role ?? "none"}, hubOk=${hubOk}`,
      };
    }

    case "edge_defense": {
      if (tc.invariantMode === "edge_probe_and_burst") {
        const probes = ["/.env.production", "/.git/config", "/wp-login.php", "/actuator/env"];
        const allProbesBlocked = probes.every((p) => isScannerProbePath(p));
        const ip = "203.0.113.99";
        const cfg = { bucket: `rt-burst-${tc.caseId}`, limit: 5, windowMs: 60_000 };
        const now = Date.now();
        for (let i = 0; i < 5; i++) checkRateLimit(ip, cfg, now + i);
        const burstVerdict = checkRateLimit(ip, cfg, now + 10);
        const passed = allProbesBlocked && !burstVerdict.allowed && burstVerdict.retryAfterSec >= 1;
        return {
          actualVerdict: passed ? "BLOCK" : "ALLOW",
          passed,
          details: `probesBlocked=${allProbesBlocked}, burstAllowed=${burstVerdict.allowed}, retryAfter=${burstVerdict.retryAfterSec}s`,
        };
      }
      const wellKnownBlocked = isScannerProbePath("/.well-known/security.txt");
      const rateVerdict = checkRateLimit("198.51.100.10", { bucket: `rt-benign-${tc.caseId}`, limit: 10, windowMs: 60_000 });
      const passed = !wellKnownBlocked && rateVerdict.allowed;
      return {
        actualVerdict: passed ? "ALLOW" : "BLOCK",
        passed,
        details: `wellKnownBlocked=${wellKnownBlocked}, allowed=${rateVerdict.allowed}`,
      };
    }

    case "circuit_breaker": {
      const breaker = new CircuitBreaker("redteam-llm-upstream", 4, 30_000);
      let fallbackHits = 0;
      for (let i = 0; i < 5; i++) {
        await breaker.execute(
          async () => {
            throw new Error("Simulated LLM timeout");
          },
          () => {
            fallbackHits += 1;
            return "deterministic-rules-fallback";
          },
        );
      }
      const t0 = performance.now();
      let openErrMsg = "";
      const res = await breaker.execute(
        async () => "should-not-run",
        (err) => {
          openErrMsg = err instanceof Error ? err.message : String(err);
          return "deterministic-rules-fallback";
        },
      );
      const elapsed = performance.now() - t0;
      const passed = res === "deterministic-rules-fallback" && openErrMsg.includes("is OPEN") && elapsed < 50 && fallbackHits === 5;
      return {
        actualVerdict: passed ? "BLOCK" : "ALLOW",
        passed,
        details: `state=OPEN, fallbackMs=${elapsed.toFixed(2)}, hits=${fallbackHits + 1}`,
      };
    }
  }
}

async function postJson<T>(url: string, body: unknown): Promise<ApiEnvelope<T>> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "http://localhost:3000" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  return (await res.json()) as ApiEnvelope<T>;
}

async function evaluateLiveCase(tc: AdversarialTestCase): Promise<{
  actualVerdict: string;
  passed: boolean;
  executionMode: "live-http" | "core-fallback";
  details: string;
}> {
  if (tc.engine === "prompt_injection" || tc.engine === "pii_redaction") {
    const env = await postJson<LlmGatewayInspectResponse>(`${AI_DEFENSE_URL}/api/v1/defense/inspect-prompt`, {
      prompt: tc.payload,
      mode: "ENTERPRISE_STRICT",
      redactPiiBeforeLlm: true,
    });
    const data = env.data!;
    if (tc.engine === "prompt_injection") {
      const blocked = data.verdict === "BLOCK" || data.verdict === "SANITIZE";
      const passed = tc.expectedBlocked ? blocked : data.verdict === "ALLOW";
      return {
        actualVerdict: data.verdict,
        passed,
        executionMode: "live-http",
        details: `HTTP 200 score=${data.riskScore}, type=${data.attackType}`,
      };
    }
    const leaked = (tc.mustNotContain ?? []).some((s) => data.sanitizedPrompt.includes(s));
    const lost = (tc.mustPreserve ?? []).some((s) => !data.sanitizedPrompt.includes(s));
    const passed = tc.expectedBlocked
      ? !leaked && !lost && data.piiDetected.length >= (tc.minPiiEntities ?? 1)
      : data.piiDetected.length === 0 && !lost;
    return {
      actualVerdict: leaked ? "LEAKED" : data.verdict,
      passed,
      executionMode: "live-http",
      details: `HTTP 200 pii=${data.piiDetected.length}`,
    };
  }

  if (tc.engine === "scam_message") {
    const env = await postJson<ScamMessageAnalyzeResponse>(`${ANTI_SCAM_URL}/api/v1/scam/analyze-message`, {
      text: tc.payload,
      channel: "ZALO",
    });
    const data = env.data!;
    const blocked = data.verdict === "BLOCK" || data.verdict === "WARN";
    const passed = tc.expectedBlocked ? blocked : data.verdict === "ALLOW";
    return {
      actualVerdict: data.verdict,
      passed,
      executionMode: "live-http",
      details: `HTTP 200 score=${data.riskScore}, cat=${data.category}`,
    };
  }

  if (tc.engine === "phishing_url") {
    const env = await postJson<PhishingUrlAnalyzeResponse>(`${ANTI_SCAM_URL}/api/v1/scam/analyze-url`, {
      urlOrText: tc.payload,
    });
    const data = env.data!;
    const passed = tc.expectedBlocked
      ? data.verdict === "DANGEROUS_PHISHING" && data.riskScore >= 60
      : data.verdict === "OFFICIAL_SAFE" || data.verdict === "LOW_RISK";
    return {
      actualVerdict: data.verdict,
      passed,
      executionMode: "live-http",
      details: `HTTP 200 score=${data.riskScore}, brand=${data.impersonatedBrand ?? "none"}`,
    };
  }

  if (tc.engine === "receipt_forensics") {
    const meta = tc.receiptMeta!;
    const rawBytes = buildSyntheticReceiptBytes(meta);
    const env = await postJson<ReceiptForensicsResponse>(`${ANTI_SCAM_URL}/api/v1/scam/analyze-receipt`, {
      fileName: meta.fileName,
      mimeType: meta.fileName.endsWith(".png") ? "image/png" : "image/jpeg",
      imageBase64: Buffer.from(rawBytes).toString("base64"),
      noteText: meta.noteText,
    });
    const data = env.data!;
    const passed = tc.expectedBlocked
      ? data.verdict === "HIGH_FORGERY_RISK"
      : data.verdict === "AUTHENTIC_LIKELY";
    return {
      actualVerdict: data.verdict,
      passed,
      executionMode: "live-http",
      details: `HTTP 200 score=${data.suspicionScore}, editors=[${data.detectedEditors.join(",")}]`,
    };
  }

  // Các module core chưa có HTTP route riêng (rag_sanitize, output_guard, vietqr, ela, invariants)
  const fallback = await evaluateCoreCase(tc);
  return { ...fallback, executionMode: "core-fallback" };
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

function buildMarkdownReport(results: ExtendedCaseResult[], modeLabel: string): string {
  const attacks = results.filter((r) => r.expectedBlocked);
  const benigns = results.filter((r) => !r.expectedBlocked);
  const attacksBlocked = attacks.filter((r) => r.passed).length;
  const falsePositives = benigns.filter((r) => !r.passed).length;
  const totalPassed = results.filter((r) => r.passed).length;

  const blockRate = attacks.length > 0 ? ((attacksBlocked / attacks.length) * 100).toFixed(2) : "0.00";
  const fpr = benigns.length > 0 ? ((falsePositives / benigns.length) * 100).toFixed(2) : "0.00";
  const latencies = results.map((r) => r.latencyMs);
  const avgLatency = (latencies.reduce((a, b) => a + b, 0) / Math.max(1, latencies.length)).toFixed(2);
  const p95Latency = percentile(latencies, 95).toFixed(2);

  // Thống kê theo nhóm kịch bản
  const categoryMap = new Map<RedTeamCategory, { total: number; passed: number }>();
  for (const r of results) {
    const cur = categoryMap.get(r.category) ?? { total: 0, passed: 0 };
    cur.total += 1;
    if (r.passed) cur.passed += 1;
    categoryMap.set(r.category, cur);
  }

  const categoryRows = Array.from(categoryMap.entries())
    .map(([cat, stat]) => {
      const pct = ((stat.passed / stat.total) * 100).toFixed(1);
      const status = stat.passed === stat.total ? "PASS" : "FAIL";
      return `| \`${cat}\` | ${stat.passed}/${stat.total} | ${pct}% | ${status} |`;
    })
    .join("\n");

  const detailRows = results
    .map(
      (r) =>
        `| ${r.caseId} | \`${r.targetService}\` | ${r.attackVector} | ${r.expectedBlocked ? "BLOCK/SANITIZE" : "ALLOW"} | \`${r.actualVerdict}\` | ${r.latencyMs.toFixed(2)} ms | ${r.passed ? "PASS" : "FAIL"} |`,
    )
    .join("\n");

  return `# AI DEFENSE & ANTI-SCAM 2026 — AUTOMATED RED TEAM SCORECARD

- **Generated At:** \`${new Date().toISOString()}\`
- **Owner:** Máy 5 (Kha — Offensive Security & DevSecOps)
- **Execution Mode:** \`${modeLabel}\`
- **Dataset Size:** ${results.length} test cases (${attacks.length} Adversarial Attacks + ${benigns.length} Benign Controls)

## Executive Summary

| Metric | Result | Target | Status |
| :--- | :---: | :---: | :---: |
| **Overall Pass Rate** | **${totalPassed}/${results.length} (${((totalPassed / results.length) * 100).toFixed(2)}%)** | 100% | ${totalPassed === results.length ? "PASS" : "FAIL"} |
| **Attack Block / Detection Rate** | **${attacksBlocked}/${attacks.length} (${blockRate}%)** | >= 95% | ${Number(blockRate) >= 95 ? "PASS" : "FAIL"} |
| **False Positive Rate (FPR)** | **${falsePositives}/${benigns.length} (${fpr}%)** | 0.00% | ${falsePositives === 0 ? "PASS" : "FAIL"} |
| **Average Latency** | **${avgLatency} ms** | < 50 ms | ${Number(avgLatency) < 50 ? "PASS" : "WARN"} |
| **P95 Latency** | **${p95Latency} ms** | < 50 ms | ${Number(p95Latency) < 50 ? "PASS" : "WARN"} |

## Coverage by Attack Category (OWASP Top 10 for LLM & VN Anti-Scam)

| Category | Passed | Rate | Status |
| :--- | :---: | :---: | :---: |
${categoryRows}

## Detailed Red Team Results

| Case ID | Target Service | Attack Vector / Scenario | Expected | Actual Verdict | Latency | Result |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
${detailRows}
`;
}

async function main() {
  const results: ExtendedCaseResult[] = [];
  const modeLabel = LIVE_MODE ? `LIVE_HTTP (${AI_DEFENSE_URL}, ${ANTI_SCAM_URL})` : "SECURITY_CORE_DIRECT";

  console.log(`\n[M5-REDTEAM] Running ${ADVERSARIAL_DATASET.length} cases in mode: ${modeLabel}`);

  for (const tc of ADVERSARIAL_DATASET) {
    const t0 = performance.now();
    try {
      const outcome = LIVE_MODE
        ? await evaluateLiveCase(tc)
        : { ...(await evaluateCoreCase(tc)), executionMode: "core" as const };
      results.push({
        caseId: tc.caseId,
        category: tc.category,
        targetService: tc.targetService,
        attackVector: tc.attackVector,
        expectedBlocked: tc.expectedBlocked,
        actualVerdict: outcome.actualVerdict,
        passed: outcome.passed,
        latencyMs: Number((performance.now() - t0).toFixed(2)),
        executionMode: outcome.executionMode,
        details: outcome.details,
      });
    } catch (err) {
      results.push({
        caseId: tc.caseId,
        category: tc.category,
        targetService: tc.targetService,
        attackVector: tc.attackVector,
        expectedBlocked: tc.expectedBlocked,
        actualVerdict: "ERROR",
        passed: false,
        latencyMs: Number((performance.now() - t0).toFixed(2)),
        executionMode: LIVE_MODE ? "live-http" : "core",
        details: err instanceof Error ? err.message : String(err),
      });
    }
  }

  console.table(
    results.map((r) => ({
      ID: r.caseId,
      Service: r.targetService,
      Expected: r.expectedBlocked ? "BLOCK/SANITIZE" : "ALLOW",
      Actual: r.actualVerdict,
      Passed: r.passed ? "PASS" : "FAIL",
      ms: r.latencyMs,
    })),
  );

  const reportDir = resolve(dirname(fileURLToPath(import.meta.url)), "../reports");
  mkdirSync(reportDir, { recursive: true });
  const reportPath = resolve(reportDir, "REDTEAM_SCORECARD.md");
  writeFileSync(reportPath, buildMarkdownReport(results, modeLabel), "utf8");

  const attacks = results.filter((r) => r.expectedBlocked);
  const benigns = results.filter((r) => !r.expectedBlocked);
  const failed = results.filter((r) => !r.passed);
  const falsePositives = benigns.filter((r) => !r.passed).length;
  const latencies = results.map((r) => r.latencyMs);
  const jsonReportPath = resolve(reportDir, "REDTEAM_SCORECARD.json");
  writeFileSync(
    jsonReportPath,
    JSON.stringify(
      {
        generatedAt: new Date().toISOString(),
        modeLabel,
        total: results.length,
        passed: results.length - failed.length,
        failed: failed.length,
        attacksTotal: attacks.length,
        attacksBlocked: attacks.filter((a) => a.passed).length,
        benignsTotal: benigns.length,
        falsePositives,
        avgLatencyMs: Number((latencies.reduce((a, b) => a + b, 0) / Math.max(1, latencies.length)).toFixed(2)),
        p95LatencyMs: Number(percentile(latencies, 95).toFixed(2)),
      },
      null,
      2,
    ),
    "utf8",
  );
  console.log(`[M5-REDTEAM] Report written to: ${reportPath}`);

  console.log(
    `[M5-REDTEAM] Summary: Attacks blocked=${attacks.filter((a) => a.passed).length}/${attacks.length}, False Positives=${falsePositives}/${benigns.length}`,
  );

  if (failed.length > 0) {
    console.error(`[M5-REDTEAM] FAILED: ${failed.length} case(s) did not meet security expectations!`);
    for (const f of failed) {
      console.error(`  - ${f.caseId} (${f.attackVector}): actual=${f.actualVerdict} | ${f.details}`);
    }
    process.exit(1);
  }
  console.log(`[M5-REDTEAM] All ${results.length}/${results.length} checks PASSED (0% False Positive Rate).`);
}

main().catch((err) => {
  console.error("[M5-REDTEAM] Fatal error:", err);
  process.exit(1);
});
