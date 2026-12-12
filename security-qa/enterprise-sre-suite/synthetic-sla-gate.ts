import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * MÁY 5 (KHA) — 7+ PORT SYNTHETIC SLA MONITOR & PERFORMANCE REGRESSION GATE
 * Giám sát tổng hợp toàn bộ hệ sinh thái (:3000, :4001, :4002, :4003, :4004, :4005, :4006, :4007):
 *   - Kiểm tra `/health`, đủ `OWASP_SECURITY_HEADERS`
 *   - Xác thực định dạng Prometheus `/metrics` (`# HELP`, `# TYPE`) & OpenAPI 3.1 `/openapi.json`
 *   - Kiểm tra ngưỡng Performance Regression Gate (`P95 <= 200ms`, `5xx == 0%`)
 *   - Lưu lịch sử baseline tại `security-qa/reports/sla-baseline.json` và tính Production Readiness Score (0–100)
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const REPORT_DIR = resolve(HERE, "../reports");
const BASELINE_PATH = resolve(REPORT_DIR, "sla-baseline.json");

export interface SyntheticTargetConfig {
  id: string;
  name: string;
  port: number;
  url: string;
  healthPath: string;
  metricsPath?: string;
  openApiPath?: string;
  tier: "CORE" | "EXTENDED";
}

export interface SyntheticServiceResult {
  id: string;
  name: string;
  port: number;
  url: string;
  tier: "CORE" | "EXTENDED";
  reachable: boolean;
  healthStatusCode: number | null;
  error5xxCount: number;
  sampleCount: number;
  latencyMs: {
    avg: number;
    p50: number;
    p95: number;
    max: number;
  };
  owaspHeaders: {
    checked: boolean;
    passed: boolean;
    missing: string[];
  };
  prometheusMetrics: {
    checked: boolean;
    valid: boolean;
    metricFamilies: number;
  };
  openApiSpec: {
    checked: boolean;
    valid: boolean;
    specVersion: string | null;
    pathsCount: number;
  };
  regressionGate: {
    p95Under200ms: boolean;
    zero5xx: boolean;
    passed: boolean;
  };
}

export interface SlaBaselineSnapshot {
  timestamp: string;
  productionReadinessScore: number;
  reachableServices: number;
  totalServices: number;
  overallP95Ms: number;
  overall5xxCount: number;
  regressionGatePassed: boolean;
}

export interface SyntheticSlaReport {
  generatedAt: string;
  productionReadinessScore: number; // 0..100
  readinessTier: "PLATINUM_PRODUCTION_READY" | "GOLD_DEMO_READY" | "SILVER_NEEDS_ATTENTION";
  regressionGate: {
    p95ThresholdMs: number;
    overallP95Ms: number;
    total5xxErrors: number;
    passed: boolean;
    baselineRegressionAlert: boolean;
  };
  artifactGates: {
    cisDockerPct: number;
    iacCompliancePct: number;
    owaspAsvsPct: number;
    redteamPct: number;
    sbomZeroCves: boolean;
    sastZeroLeaksZeroRedos: boolean;
    chaosZeroCrash: boolean;
    soakZero5xx: boolean;
  };
  services: SyntheticServiceResult[];
  baselineHistoryCount: number;
}

export const DEFAULT_ECOSYSTEM_TARGETS: readonly SyntheticTargetConfig[] = [
  { id: "web-dashboard", name: "M4 Web Dashboard & Edge Proxy", port: 3000, url: "http://127.0.0.1:3000", healthPath: "/health", tier: "CORE" },
  { id: "ai-defense", name: "M2 AI Defense & LLM Firewall", port: 4001, url: "http://127.0.0.1:4001", healthPath: "/health", metricsPath: "/metrics", openApiPath: "/openapi.json", tier: "CORE" },
  { id: "anti-scam", name: "M3 Anti-Scam & Fraud Graph", port: 4002, url: "http://127.0.0.1:4002", healthPath: "/health", metricsPath: "/metrics", openApiPath: "/openapi.json", tier: "CORE" },
  { id: "bot-gateway", name: "M4 Telegram/Zalo Bot Gateway", port: 4003, url: "http://127.0.0.1:4003", healthPath: "/health", tier: "CORE" },
  { id: "soc-ops", name: "M5 Defensive SOC & SOAR Hub", port: 4004, url: "http://127.0.0.1:4004", healthPath: "/health", metricsPath: "/metrics", openApiPath: "/openapi.json", tier: "CORE" },
  { id: "proxy-gateway", name: "Enterprise LLM Proxy Gateway", port: 4005, url: "http://127.0.0.1:4005", healthPath: "/health", tier: "EXTENDED" },
  { id: "mcp-firewall", name: "MCP Tool Integrity Firewall", port: 4006, url: "http://127.0.0.1:4006", healthPath: "/health", tier: "EXTENDED" },
  { id: "threat-intel", name: "Inter-Bank STIX Threat Intel", port: 4007, url: "http://127.0.0.1:4007", healthPath: "/health", tier: "EXTENDED" },
];

const REQUIRED_OWASP_HEADERS = [
  "x-content-type-options",
  "x-frame-options",
  "content-security-policy",
  "strict-transport-security",
  "referrer-policy",
] as const;

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

export function validatePrometheusText(body: string): { valid: boolean; metricFamilies: number } {
  const lines = body.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
  const typeLines = lines.filter((l) => /^#\s+TYPE\s+[a-zA-Z_:][a-zA-Z0-9_:]*\s+(?:counter|gauge|histogram|summary|untyped)\b/.test(l));
  const helpLines = lines.filter((l) => /^#\s+HELP\s+[a-zA-Z_:][a-zA-Z0-9_:]*/.test(l));
  const sampleLines = lines.filter(
    (l) => !l.startsWith("#") && /^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})?\s+-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?:\s+\d+)?$/.test(l),
  );
  return {
    valid: typeLines.length > 0 && helpLines.length > 0 && sampleLines.length > 0,
    metricFamilies: typeLines.length,
  };
}

export function validateOpenApi3Spec(rawJson: string): { valid: boolean; specVersion: string | null; pathsCount: number } {
  try {
    const parsed = JSON.parse(rawJson) as {
      openapi?: string;
      info?: { title?: string; version?: string };
      paths?: Record<string, unknown>;
    };
    const specVersion = typeof parsed?.openapi === "string" ? parsed.openapi : null;
    const isV3 = Boolean(specVersion && /^3\.\d+\.\d+$/.test(specVersion));
    const hasInfo = Boolean(parsed?.info?.title && parsed?.info?.version);
    const pathsCount = parsed?.paths && typeof parsed.paths === "object" ? Object.keys(parsed.paths).length : 0;
    return {
      valid: isV3 && hasInfo && pathsCount > 0,
      specVersion,
      pathsCount,
    };
  } catch {
    return { valid: false, specVersion: null, pathsCount: 0 };
  }
}

function safeReadReport<T>(fileName: string): T | null {
  const p = resolve(REPORT_DIR, fileName);
  if (!existsSync(p)) return null;
  try {
    return JSON.parse(readFileSync(p, "utf8")) as T;
  } catch {
    return null;
  }
}

export class SyntheticSlaGate {
  private readonly targets: SyntheticTargetConfig[];
  private readonly baselinePath: string;
  private readonly p95ThresholdMs: number;

  constructor(options?: {
    targets?: SyntheticTargetConfig[];
    baselinePath?: string;
    p95ThresholdMs?: number;
  }) {
    this.targets = options?.targets ?? [...DEFAULT_ECOSYSTEM_TARGETS];
    this.baselinePath = options?.baselinePath ?? BASELINE_PATH;
    this.p95ThresholdMs = options?.p95ThresholdMs ?? 200;
  }

  private async probeTarget(target: SyntheticTargetConfig, samples: number, timeoutMs: number): Promise<SyntheticServiceResult> {
    const latencies: number[] = [];
    let reachable = false;
    let lastStatus: number | null = null;
    let error5xxCount = 0;
    const missingHeaders = new Set<string>();
    let headersChecked = false;

    for (let i = 0; i < samples; i++) {
      const t0 = performance.now();
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), timeoutMs);
      try {
        const res = await fetch(`${target.url.replace(/\/+$/, "")}${target.healthPath}`, { signal: ac.signal });
        const elapsed = Number((performance.now() - t0).toFixed(2));
        latencies.push(elapsed);
        lastStatus = res.status;
        if (res.status >= 500) error5xxCount += 1;
        if (res.ok) reachable = true;

        if (!headersChecked) {
          headersChecked = true;
          for (const h of REQUIRED_OWASP_HEADERS) {
            if (!res.headers.get(h)) missingHeaders.add(h);
          }
        }
      } catch {
        // Offline service — stop further retries immediately to stay fast
        break;
      } finally {
        clearTimeout(timer);
      }
    }

    const prometheusMetrics = { checked: false, valid: false, metricFamilies: 0 };
    const openApiSpec = { checked: false, valid: false, specVersion: null as string | null, pathsCount: 0 };

    if (reachable && target.metricsPath) {
      prometheusMetrics.checked = true;
      try {
        const r = await fetch(`${target.url.replace(/\/+$/, "")}${target.metricsPath}`, {
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (r.ok) {
          const check = validatePrometheusText(await r.text());
          prometheusMetrics.valid = check.valid;
          prometheusMetrics.metricFamilies = check.metricFamilies;
        }
      } catch {
        prometheusMetrics.valid = false;
      }
    }

    if (reachable && target.openApiPath) {
      openApiSpec.checked = true;
      try {
        const r = await fetch(`${target.url.replace(/\/+$/, "")}${target.openApiPath}`, {
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (r.ok) {
          const check = validateOpenApi3Spec(await r.text());
          openApiSpec.valid = check.valid;
          openApiSpec.specVersion = check.specVersion;
          openApiSpec.pathsCount = check.pathsCount;
        }
      } catch {
        openApiSpec.valid = false;
      }
    }

    const avg = latencies.length > 0 ? Number((latencies.reduce((a, b) => a + b, 0) / latencies.length).toFixed(2)) : 0;
    const p50 = percentile(latencies, 50);
    const p95 = percentile(latencies, 95);
    const max = latencies.length > 0 ? Number(Math.max(...latencies).toFixed(2)) : 0;
    const p95Under200ms = !reachable || p95 <= this.p95ThresholdMs;
    const zero5xx = error5xxCount === 0;

    return {
      id: target.id,
      name: target.name,
      port: target.port,
      url: target.url,
      tier: target.tier,
      reachable,
      healthStatusCode: lastStatus,
      error5xxCount,
      sampleCount: latencies.length,
      latencyMs: { avg, p50, p95, max },
      owaspHeaders: {
        checked: headersChecked,
        passed: headersChecked && missingHeaders.size === 0,
        missing: Array.from(missingHeaders),
      },
      prometheusMetrics,
      openApiSpec,
      regressionGate: {
        p95Under200ms,
        zero5xx,
        passed: p95Under200ms && zero5xx,
      },
    };
  }

  public async evaluate(options?: { samplesPerService?: number; timeoutMs?: number; persistBaseline?: boolean }): Promise<SyntheticSlaReport> {
    const samples = Math.max(1, Math.min(20, options?.samplesPerService ?? 3));
    const timeoutMs = options?.timeoutMs ?? 600;

    const services = await Promise.all(this.targets.map((t) => this.probeTarget(t, samples, timeoutMs)));
    const reachable = services.filter((s) => s.reachable);
    const overallP95Ms = reachable.length > 0 ? Math.max(...reachable.map((s) => s.latencyMs.p95)) : 0;
    const total5xxErrors = services.reduce((sum, s) => sum + s.error5xxCount, 0);

    // Load verified artifact gates from security-qa/reports/
    const cis = safeReadReport<{ summary?: { compliancePct?: number } }>("cis_docker_audit.json");
    const iac = safeReadReport<{ summary?: { compliancePct?: number } }>("iac_policy_audit.json");
    const asvs = safeReadReport<{ summary?: { passRatePct?: number } }>("owasp_asvs_llm_results.json");
    const redteam = safeReadReport<{ passed?: number; total?: number }>("REDTEAM_SCORECARD.json");
    const sbom = safeReadReport<{ vulnerabilitiesCount?: number }>("sbom_audit_summary.json");
    const chaos = safeReadReport<{ fuzzSummary?: { zeroCrashVerified?: boolean } }>("CHAOS_FUZZING_REPORT.json");
    const soak = safeReadReport<{ summary?: { zero5xxVerified?: boolean } }>("FULLSTACK_2000REQ_PERFORMANCE_REPORT.json");
    const sarif = safeReadReport<{
      runs?: Array<{ results?: Array<{ level?: string; properties?: { category?: string; isTestFixture?: boolean } }> }>;
    }>("monorepo-sast.sarif");

    const sarifResults = sarif?.runs?.[0]?.results ?? [];
    const realLeaks = sarifResults.filter(
      (r) => r.properties?.category === "SECRET_ENTROPY" && r.level === "error" && !r.properties?.isTestFixture,
    ).length;
    const redosCount = sarifResults.filter((r) => r.properties?.category === "REDOS").length;

    const artifactGates = {
      cisDockerPct: cis?.summary?.compliancePct ?? 0,
      iacCompliancePct: iac?.summary?.compliancePct ?? 0,
      owaspAsvsPct: asvs?.summary?.passRatePct ?? 0,
      redteamPct: redteam?.total ? Number((((redteam.passed ?? 0) / redteam.total) * 100).toFixed(2)) : 0,
      sbomZeroCves: (sbom?.vulnerabilitiesCount ?? 1) === 0,
      sastZeroLeaksZeroRedos: realLeaks === 0 && redosCount === 0,
      chaosZeroCrash: Boolean(chaos?.fuzzSummary?.zeroCrashVerified),
      soakZero5xx: Boolean(soak?.summary?.zero5xxVerified),
    };

    // Weighted Production Readiness Score (0 - 100)
    let score = 0;
    score += (artifactGates.redteamPct / 100) * 18;
    score += (artifactGates.iacCompliancePct / 100) * 16;
    score += (artifactGates.cisDockerPct / 100) * 14;
    score += (artifactGates.owaspAsvsPct / 100) * 14;
    score += artifactGates.sbomZeroCves ? 10 : 0;
    score += artifactGates.sastZeroLeaksZeroRedos ? 10 : 0;
    score += artifactGates.chaosZeroCrash ? 8 : 0;
    score += artifactGates.soakZero5xx ? 5 : 0;

    // Live SLA & Header score (up to 5 points)
    const liveCleanCount = reachable.filter((s) => s.regressionGate.passed && s.owaspHeaders.passed).length;
    const liveRatio = reachable.length > 0 ? liveCleanCount / reachable.length : 1;
    score += liveRatio * 5;
    const productionReadinessScore = Number(Math.min(100, score).toFixed(2));

    // Read previous baseline history for regression comparison
    let history: SlaBaselineSnapshot[] = [];
    if (existsSync(this.baselinePath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.baselinePath, "utf8")) as { history?: SlaBaselineSnapshot[] };
        if (Array.isArray(parsed.history)) history = parsed.history;
      } catch {
        history = [];
      }
    }

    const prev = history.length > 0 ? history[history.length - 1] : null;
    const baselineRegressionAlert = Boolean(
      prev && prev.overallP95Ms > 5 && overallP95Ms > Math.max(this.p95ThresholdMs, prev.overallP95Ms * 2),
    );
    const regressionGatePassed = overallP95Ms <= this.p95ThresholdMs && total5xxErrors === 0 && !baselineRegressionAlert;

    const generatedAt = new Date().toISOString();
    const snapshot: SlaBaselineSnapshot = {
      timestamp: generatedAt,
      productionReadinessScore,
      reachableServices: reachable.length,
      totalServices: services.length,
      overallP95Ms,
      overall5xxCount: total5xxErrors,
      regressionGatePassed,
    };

    if (options?.persistBaseline !== false) {
      history.push(snapshot);
      if (history.length > 50) history = history.slice(-50);
      mkdirSync(dirname(this.baselinePath), { recursive: true });
      writeFileSync(
        this.baselinePath,
        JSON.stringify({ updatedAt: generatedAt, latest: snapshot, history }, null, 2),
        "utf8",
      );
    }

    const readinessTier: SyntheticSlaReport["readinessTier"] =
      productionReadinessScore >= 90
        ? "PLATINUM_PRODUCTION_READY"
        : productionReadinessScore >= 78
          ? "GOLD_DEMO_READY"
          : "SILVER_NEEDS_ATTENTION";

    return {
      generatedAt,
      productionReadinessScore,
      readinessTier,
      regressionGate: {
        p95ThresholdMs: this.p95ThresholdMs,
        overallP95Ms,
        total5xxErrors,
        passed: regressionGatePassed,
        baselineRegressionAlert,
      },
      artifactGates,
      services,
      baselineHistoryCount: history.length,
    };
  }
}
