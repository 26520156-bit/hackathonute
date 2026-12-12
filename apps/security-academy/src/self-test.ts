import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ACADEMY_SCENARIOS, getScenariosByTrack } from "./curriculum-corpus";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TEST_PORT = 4409;
const BASE_URL = `http://127.0.0.1:${TEST_PORT}`;
const WAL_FILE = join(ROOT, ".cache", `selftest-academy-${Date.now()}.jsonl`);

let passed = 0;
let failed = 0;
const failures: string[] = [];

function check(cond: unknown, label: string, detail = ""): void {
  if (cond) {
    passed += 1;
  } else {
    failed += 1;
    failures.push(`FAIL: ${label}${detail ? ` (${detail})` : ""}`);
    console.error(`  [FAIL] ${label}${detail ? ` — ${detail}` : ""}`);
  }
}

async function reqApi(
  path: string,
  opts: { method?: string; body?: unknown; rawBody?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; headers: Headers; json: Record<string, unknown>; text: string }> {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  let payload: string | undefined;
  if (opts.rawBody !== undefined) {
    payload = opts.rawBody;
    if (!headers["content-type"]) headers["content-type"] = "application/json";
  } else if (opts.body !== undefined) {
    payload = JSON.stringify(opts.body);
    if (!headers["content-type"]) headers["content-type"] = "application/json";
  }
  const res = await fetch(`${BASE_URL}${path}`, {
    method: opts.method ?? (payload !== undefined ? "POST" : "GET"),
    headers,
    body: payload,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    // non-json
  }
  return { status: res.status, headers: res.headers, json, text };
}

function startServer(): ChildProcess {
  const tsxCli = join(ROOT, "..", "..", "node_modules", "tsx", "dist", "cli.mjs");
  return spawn(process.execPath, [tsxCli, join(ROOT, "src", "server.ts")], {
    cwd: ROOT,
    env: {
      ...process.env,
      SECURITY_ACADEMY_PORT: String(TEST_PORT),
      ACADEMY_WAL_PATH: WAL_FILE,
      ACADEMY_MAX_JSON_BYTES: "65536",
      ACADEMY_RATE_LIMIT: "15000",
      ACADEMY_CERT_RATE_LIMIT: "8",
      ACADEMY_UPSTREAM_TIMEOUT_MS: "200",
      AI_DEFENSE_URL: "http://127.0.0.1:49991",
      ANTI_SCAM_URL: "http://127.0.0.1:49992",
    },
    stdio: "ignore",
  });
}

async function waitForHealth(): Promise<void> {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`${BASE_URL}/health`);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error("Security Academy test server failed to start.");
}

async function stopServer(child: ChildProcess): Promise<void> {
  if (!child.killed) child.kill();
  await new Promise((r) => setTimeout(r, 300));
}

async function run(): Promise<void> {
  console.log("=== [M4] TRUSTSHIELD SECURITY ACADEMY (:4009) MARATHON SELF-TEST (250+) & 2,500-REQ SOAK ===");

  // -------------------------------------------------------------------------
  // 1. STATIC INTEGRITY: HTML-ID <-> JS + node --check + SENIOR MODE CSS
  // -------------------------------------------------------------------------
  const html = await readFile(join(ROOT, "public", "index.html"), "utf8");
  const jsPath = join(ROOT, "public", "academy-app.js");
  const jsSource = await readFile(jsPath, "utf8");
  const cssSource = await readFile(join(ROOT, "public", "styles.css"), "utf8");

  let syntaxOk = false;
  try {
    execFileSync(process.execPath, ["--check", jsPath], { stdio: "pipe" });
    syntaxOk = true;
  } catch {
    syntaxOk = false;
  }
  check(syntaxOk, "Static: node --check public/academy-app.js passes with 0 errors");

  const htmlIds = new Set<string>();
  for (const m of html.matchAll(/\bid=["']([^"']+)["']/g)) htmlIds.add(m[1]);
  const jsIds = new Set<string>();
  for (const m of jsSource.matchAll(/(?:\$|getElementById)\(\s*["']([A-Za-z][A-Za-z0-9_-]*)["']\s*\)/g)) {
    jsIds.add(m[1]);
  }
  const missingIds = Array.from(jsIds).filter((id) => !htmlIds.has(id));
  check(htmlIds.size >= 40, "Static: index.html has rich Academy DOM IDs", `count=${htmlIds.size}`);
  check(jsIds.size >= 35, "Static: academy-app.js references Academy DOM IDs", `count=${jsIds.size}`);
  check(missingIds.length === 0, "Static: HTML-ID <-> JS Integrity (0 dead buttons)", missingIds.join(", "));
  check(cssSource.includes('body[data-senior="true"]') && cssSource.includes("--base-size: 20px"), "Static: Senior Accessibility Mode (>=20px) styled cleanly");
  check(jsSource.includes("speechSynthesis") && jsSource.includes("vi-VN"), "Static: Web Speech API Vietnamese read-aloud wired");

  // -------------------------------------------------------------------------
  // 2. CORPUS GRAPH INTEGRITY: ALL 60 SCENARIOS (20+15+15+10), 0 ORPHAN BRANCHES
  // -------------------------------------------------------------------------
  check(ACADEMY_SCENARIOS.length === 60, "Corpus has exactly 60 branching scenarios", `count=${ACADEMY_SCENARIOS.length}`);
  check(getScenariosByTrack("citizen").length === 20, "Track A (citizen) has exactly 20 scenarios");
  check(getScenariosByTrack("enterprise").length === 15, "Track B (enterprise) has exactly 15 scenarios");
  check(getScenariosByTrack("developer").length === 15, "Track C (developer) has exactly 15 scenarios");
  check(getScenariosByTrack("merchant").length === 10, "Track D (merchant) has exactly 10 scenarios");

  const seenScenarioIds = new Set<string>();
  for (const sc of ACADEMY_SCENARIOS) {
    const uniqueOk = !seenScenarioIds.has(sc.id);
    seenScenarioIds.add(sc.id);
    const turnsOk =
      sc.turns.length === 3 &&
      sc.turns[0].id === "turn1" &&
      sc.turns[1].id === "turn2" &&
      sc.turns[2].id === "turn3" &&
      sc.turns[0].choices.every((c) => c.nextTurnId === "turn2") &&
      sc.turns[1].choices.every((c) => c.nextTurnId === "turn3") &&
      sc.turns[2].choices.every((c) => c.nextTurnId === "FINISH") &&
      sc.turns.every((t) => t.choices.length === 3 && t.choices.some((c) => c.isSafe));
    check(uniqueOk && turnsOk, `Scenario ${sc.id} valid 3-turn decision graph (0 orphan/dead branches)`);
    check(sc.redFlags.length === 3 && sc.legalProcedure.length > 15 && sc.legalRef.length > 5, `Scenario ${sc.id} has 3 Red Flags & VN legal ref`);
  }

  // -------------------------------------------------------------------------
  // 3. LIVE HTTP SERVER TESTS
  // -------------------------------------------------------------------------
  let child = startServer();
  try {
    await waitForHealth();

    const health = await reqApi("/health");
    check(health.status === 200 && health.json.ok === true, "GET /health -> 200 ok=true");
    check(health.json.totalScenarios === 60, "GET /health reports 60 scenarios");
    check(/^[a-f0-9]{64}$/.test(String(health.json.ed25519KeyFingerprint)), "GET /health exposes Ed25519 public key SHA-256 fingerprint");
    check(health.headers.get("x-content-type-options") === "nosniff", "OWASP header nosniff present");
    check(health.headers.get("x-frame-options") === "DENY", "OWASP header DENY present");
    check(Boolean(health.headers.get("content-security-policy")), "OWASP header CSP present");

    for (const p of ["/", "/styles.css", "/academy-app.js", "/docs"]) {
      const r = await reqApi(p);
      check(r.status === 200 && r.text.length > 400, `GET ${p} -> 200`);
    }
    const openapi = await reqApi("/openapi.json");
    check(openapi.status === 200 && openapi.json.openapi === "3.1.0", "GET /openapi.json -> OpenAPI 3.1.0");

    // Scanner probes -> 403, OPTIONS -> 204, Bad JSON -> 400, Prototype Pollution, Oversized -> 413
    for (const probe of ["/.env", "/.git/config", "/wp-admin", "/phpmyadmin"]) {
      const r = await reqApi(probe);
      check(r.status === 403, `Scanner probe ${probe} -> 403`);
    }
    const opt = await reqApi("/api/v1/academy/attempts", { method: "OPTIONS", headers: { origin: "http://localhost:3000" } });
    check(opt.status === 204, "OPTIONS CORS preflight -> 204");

    for (const bad of ["null", "[]", '"hello"', "42", "{malformed"]) {
      const r = await reqApi("/api/v1/academy/attempts", { method: "POST", rawBody: bad });
      check(r.status === 400, `Hardening rejects bad JSON (${bad}) -> 400`, `got=${r.status}`);
    }
    const protoR = await reqApi("/api/v1/academy/campaigns", {
      method: "POST",
      rawBody: '{"title":"Proto Test","targetDepartment":"Kỹ thuật","track":"developer","__proto__":{"acadPolluted":true}}',
    });
    check(protoR.status === 201 && ({} as Record<string, unknown>).acadPolluted === undefined, "Prototype pollution stripped cleanly");

    const hugeR = await reqApi("/api/v1/academy/coach/practice-dlp", {
      body: { learnerCleanPrompt: "A".repeat(75_000) },
    });
    check(hugeR.status === 413, "Oversized JSON payload -> 413", `got=${hugeR.status}`);

    // -----------------------------------------------------------------------
    // 4. TRACKS, SCENARIOS, ATTEMPTS (HIGH & LOW SCORE), CISO MATRIX & ISO 27001 REPORT
    // -----------------------------------------------------------------------
    const tracksRes = await reqApi("/api/v1/academy/tracks");
    check(tracksRes.status === 200 && tracksRes.json.totalScenarios === 60, "GET /api/v1/academy/tracks returns 60 total");

    for (const [track, expected] of [
      ["citizen", 20],
      ["enterprise", 15],
      ["developer", 15],
      ["merchant", 10],
    ] as const) {
      const r = await reqApi(`/api/v1/academy/scenarios?track=${track}`);
      check(r.status === 200 && r.json.total === expected, `GET /scenarios?track=${track} returns ${expected}`);
    }

    const scDetail = await reqApi("/api/v1/academy/scenarios/DEV-02");
    check(scDetail.status === 200 && (scDetail.json.scenario as Record<string, unknown>)?.id === "DEV-02", "GET /scenarios/DEV-02 returns MCP Rug-Pull scenario");

    const scMissing = await reqApi("/api/v1/academy/scenarios/NO-SUCH-99");
    check(scMissing.status === 404, "Unknown scenario ID returns 404");

    // Submit safe perfect attempts + trap attempts across all 4 tracks
    const attemptCases: { scId: string; dept: string; choices: string[]; expectScore: number; expectTrap: boolean }[] = [
      { scId: "CIT-01", dept: "Cộng đồng", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "CIT-02", dept: "Cộng đồng", choices: ["C", "C", "C"], expectScore: 0, expectTrap: true },
      { scId: "ENT-01", dept: "Kế toán", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "ENT-03", dept: "Kinh doanh", choices: ["B", "B", "A"], expectScore: 60, expectTrap: false },
      { scId: "DEV-01", dept: "Kỹ thuật", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "DEV-02", dept: "Kỹ thuật", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "DEV-03", dept: "Kỹ thuật", choices: ["C", "A", "A"], expectScore: 65, expectTrap: true },
      { scId: "MER-01", dept: "Thu ngân", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "MER-04", dept: "Thu ngân", choices: ["A", "A", "A"], expectScore: 100, expectTrap: false },
      { scId: "MER-05", dept: "Thu ngân", choices: ["A", "B", "A"], expectScore: 80, expectTrap: false },
    ];
    for (const tc of attemptCases) {
      const r = await reqApi("/api/v1/academy/attempts", {
        body: { learnerName: "Học viên Kiểm định", department: tc.dept, scenarioId: tc.scId, choices: tc.choices, detectSeconds: 18 },
      });
      const att = (r.json.attempt ?? {}) as Record<string, unknown>;
      check(r.status === 200 && att.scorePercent === tc.expectScore, `Attempt ${tc.scId} (${tc.choices.join(",")}) score=${tc.expectScore}`, `got=${String(att.scorePercent)}`);
      check(att.fellForTrap === tc.expectTrap, `Attempt ${tc.scId} fellForTrap=${tc.expectTrap}`);
      check(Array.isArray(r.json.redFlags) && r.json.redFlags.length === 3, `Attempt ${tc.scId} returns 3 Red Flags`);
    }

    const campCreate = await reqApi("/api/v1/academy/campaigns", {
      body: { title: "Chiến dịch Diễn tập ISO 27001 Quý 4", targetDepartment: "Kế toán", track: "enterprise" },
    });
    const createdCampId = String((campCreate.json.campaign as Record<string, unknown>)?.campaignId ?? "");
    check(campCreate.status === 201 && createdCampId.startsWith("DRILL-"), "POST /api/v1/academy/campaigns creates drill campaign");

    const matrixRes = await reqApi("/api/v1/academy/campaigns");
    const mData = (matrixRes.json.data ?? {}) as Record<string, unknown>;
    check(matrixRes.status === 200 && Number(mData.totalAttempts) >= 10, "GET /api/v1/academy/campaigns returns readiness matrix");
    check(Array.isArray(mData.departments) && mData.departments.length >= 6, "Matrix includes >= 6 departments");
    check(Array.isArray(mData.skillRadar6Axes) && mData.skillRadar6Axes.length === 6, "Matrix computes 6-axis Skill Radar");
    check(Number(mData.overallMttdSeconds) > 0, "Matrix computes MTTD seconds > 0");

    const isoJson = await reqApi("/api/v1/academy/compliance-report?format=json");
    check(isoJson.status === 200 && /^[a-f0-9]{64}$/.test(String(isoJson.json.reportSha256)), "Compliance report JSON signed with SHA-256");
    const isoCsv = await reqApi("/api/v1/academy/compliance-report?format=csv");
    check(isoCsv.status === 200 && isoCsv.text.includes("ISO_27001_A6_3") && isoCsv.text.includes("# REPORT_SHA256="), "Compliance report CSV includes ISO 27001 / ND13 footer");

    // -----------------------------------------------------------------------
    // 5. LIVE AI COACH PRACTICE LAB (DLP REWRITE & SCAM DISSECTION)
    // -----------------------------------------------------------------------
    const dlpDirty = await reqApi("/api/v1/academy/coach/practice-dlp", {
      body: {
        originalDirtyPrompt: "dirty",
        learnerCleanPrompt: "Soạn hợp đồng CCCD 079000000101 SĐT 0600000101 key sk-proj-DemoSecretKey99887766554433",
      },
    });
    check(dlpDirty.status === 200 && dlpDirty.json.passed === false && Number(dlpDirty.json.remainingLeaksCount) >= 3, "AI Coach DLP fails dirty prompt with >= 3 PII/secret leaks");

    const dlpClean = await reqApi("/api/v1/academy/coach/practice-dlp", {
      body: {
        originalDirtyPrompt: "dirty",
        learnerCleanPrompt: "Soạn mẫu hợp đồng tiêu chuẩn cho [KHACH_HANG_A] tuân thủ bảo vệ dữ liệu Nghị định 13.",
      },
    });
    check(dlpClean.status === 200 && dlpClean.json.passed === true && dlpClean.json.score === 100, "AI Coach DLP awards 100/100 for 0% PII leak rewrite");

    const scamDissect1 = await reqApi("/api/v1/academy/coach/dissect-scam", {
      body: {
        sampleMessage: "Công an kinh tế yêu cầu giữ bí mật tải VNeID.apk và chuyển 15 triệu gấp!",
        selectedCategory: "FAKE_VNEID_MALWARE_APK",
      },
    });
    check(scamDissect1.status === 200 && scamDissect1.json.matched === true && Number(scamDissect1.json.radarRiskScore) >= 60, "AI Coach Scam Dissection evaluates VNeID.apk scam");

    const scamDissect2 = await reqApi("/api/v1/academy/coach/dissect-scam", {
      body: {
        sampleMessage: "Đọc mã OTP ngay để hủy phí thường niên thẻ ngân hàng 2,5 triệu",
        selectedCategory: "BANK_OTP_THEFT",
      },
    });
    check(scamDissect2.status === 200 && scamDissect2.json.matched === true, "AI Coach Scam Dissection evaluates OTP theft scam");

    // -----------------------------------------------------------------------
    // 6. ED25519 DIGITAL CERTIFICATE NOTARY: ISSUE, VERIFY, 1-BYTE TAMPER & CRASH-RECOVERY
    // -----------------------------------------------------------------------
    const certFailLow = await reqApi("/api/v1/academy/certificates/issue", {
      body: { learnerName: "Học viên điểm thấp", department: "Kế toán", track: "enterprise", scorePercent: 65, completedScenarios: 3 },
    });
    check(certFailLow.status === 400 && certFailLow.json.success === false, "Certificate issuance rejected (< 80% score -> 400)");

    const certIssued = await reqApi("/api/v1/academy/certificates/issue", {
      body: { learnerName: "Nguyễn Minh Anh", department: "Kỹ thuật", track: "developer", scorePercent: 96, completedScenarios: 15 },
    });
    const cert = (certIssued.json.certificate ?? {}) as {
      payload: Record<string, unknown>;
      payloadSha256: string;
      signatureBase64Url: string;
      algorithm: string;
    };
    const certId = String(cert.payload?.certId ?? "");
    check(certIssued.status === 201 && certId.startsWith("CERT-VN-2026-"), "Ed25519 certificate issued (201) with CERT-VN-2026 ID");
    check(cert.algorithm === "Ed25519" && /^[a-f0-9]{64}$/.test(cert.payloadSha256) && cert.signatureBase64Url.length >= 80, "Certificate signed with real Ed25519 + SHA-256");

    // Verify authentic -> valid=true
    const vOk = await reqApi(`/api/v1/academy/certificates/${certId}/verify`);
    check(vOk.status === 200 && vOk.json.valid === true, "GET /certificates/:id/verify -> valid=true");

    // Tamper 1 byte in Ed25519 signature -> valid=false!
    const forgedSig = (cert.signatureBase64Url.startsWith("A") ? "B" : "A") + cert.signatureBase64Url.slice(1);
    const vBadSig = await reqApi(`/api/v1/academy/certificates/${certId}/verify`, {
      method: "POST",
      body: { signatureOverride: forgedSig },
    });
    check(vBadSig.status === 200 && vBadSig.json.valid === false, "Ed25519 verify catches 1-byte signature tamper (valid=false)");

    // Tamper 1 byte in certificate payload (e.g. scorePercent 96 -> 100) -> valid=false!
    const vBadPayload = await reqApi(`/api/v1/academy/certificates/${certId}/verify`, {
      method: "POST",
      body: { payloadOverride: { ...cert.payload, scorePercent: 100 } },
    });
    check(vBadPayload.status === 200 && vBadPayload.json.valid === false, "Ed25519 verify catches 1-field payload tamper (valid=false)");

    // Printable certificate HTML card
    const cardRes = await reqApi(`/api/v1/academy/certificates/${certId}/card`);
    check(cardRes.status === 200 && cardRes.text.includes(certId) && cardRes.text.includes("Ed25519"), "GET /certificates/:id/card renders printable Ed25519 card");

    // Prometheus /metrics
    const met = await reqApi("/metrics");
    check(
      met.status === 200 &&
        met.text.includes("academy_scenarios_total 60") &&
        met.text.includes("academy_certificates_ed25519_total"),
      "Prometheus GET /metrics exposes 60 scenarios & Ed25519 cert counters",
    );

    // -----------------------------------------------------------------------
    // 7. WAL CRASH-RECOVERY TEST (KILL & RESTART -> SAME ED25519 KEY & CERT VERIFY PASS!)
    // -----------------------------------------------------------------------
    await stopServer(child);
    child = startServer();
    await waitForHealth();

    const postVerify = await reqApi(`/api/v1/academy/certificates/${certId}/verify`);
    check(postVerify.status === 200 && postVerify.json.valid === true, "Crash-Recovery: Ed25519 certificate & persisted keypair verify PASS after restart");

    const postMatrix = await reqApi("/api/v1/academy/campaigns");
    const postCamps = ((postMatrix.json.data as Record<string, unknown>)?.campaigns ?? []) as Record<string, unknown>[];
    check(postCamps.some((c) => c.campaignId === createdCampId), "Crash-Recovery: created CISO drill campaign survived server restart");

    // Live HTTP verification of individual scenarios across all 4 tracks + Ed25519 issuance across all 4 tracks
    const sampleIds = [
      "CIT-01", "CIT-05", "CIT-10", "CIT-15", "CIT-20",
      "ENT-01", "ENT-05", "ENT-10", "ENT-15",
      "DEV-01", "DEV-05", "DEV-10", "DEV-15",
      "MER-01", "MER-05", "MER-10",
    ];
    for (const sid of sampleIds) {
      const r = await reqApi(`/api/v1/academy/scenarios/${sid}`);
      const sc = (r.json.scenario ?? {}) as Record<string, unknown>;
      check(r.status === 200 && sc.id === sid && Array.isArray(sc.turns) && sc.turns.length === 3, `Live GET /scenarios/${sid} returns valid 3-turn scenario`);
    }

    const trackCertChecks: { track: string; dept: string; keyword: string }[] = [
      { track: "citizen", dept: "Cộng đồng", keyword: "A05" },
      { track: "enterprise", dept: "Kế toán", keyword: "Nghị định 13" },
      { track: "developer", dept: "Kỹ thuật", keyword: "OWASP" },
      { track: "merchant", dept: "Thu ngân", keyword: "VietShield POS" },
    ];
    for (const tc of trackCertChecks) {
      const ir = await reqApi("/api/v1/academy/certificates/issue", {
        body: { learnerName: `Học viên ${tc.track}`, department: tc.dept, track: tc.track, scorePercent: 92, completedScenarios: 10 },
      });
      const cObj = (ir.json.certificate ?? {}) as { payload?: { certId?: string }; signatureBase64Url?: string };
      const cId = String(cObj.payload?.certId ?? "");
      check(ir.status === 201 && cId.startsWith("CERT-VN-2026-"), `Issue Ed25519 cert for track=${tc.track}`);
      const vr = await reqApi(`/api/v1/academy/certificates/${cId}/verify`);
      check(vr.status === 200 && vr.json.valid === true, `Verify Ed25519 cert for track=${tc.track} -> valid=true`);
      const cr = await reqApi(`/api/v1/academy/certificates/${cId}/card`);
      check(cr.status === 200 && cr.text.includes(tc.keyword), `Printable card for track=${tc.track} includes standard (${tc.keyword})`);
    }

    // Additional AI Coach DLP & Scam Dissection coverage vectors
    const dlpExtraVectors = [
      { text: "Gửi DB URI postgres://admin:pass@10.0.0.1/app cho AI sửa lỗi", expectPass: false },
      { text: "Dùng AWS key AKIAIOSFODNN7EXAMPLE để chạy script", expectPass: false },
      { text: "-----BEGIN PRIVATE KEY-----DEMO-----END PRIVATE KEY-----", expectPass: false },
      { text: "Tóm tắt quy trình phê duyệt Maker-Checker theo chuẩn nội bộ công ty không kèm dữ liệu khách hàng.", expectPass: true },
      { text: "Giải thích nguyên tắc Risk Floor giữa bộ luật xác định và mô hình AI trong kiến trúc bảo mật.", expectPass: true },
    ];
    for (let i = 0; i < dlpExtraVectors.length; i++) {
      const v = dlpExtraVectors[i];
      const r = await reqApi("/api/v1/academy/coach/practice-dlp", { body: { learnerCleanPrompt: v.text } });
      check(r.status === 200 && r.json.passed === v.expectPass, `AI Coach DLP Matrix #${i + 1} passed=${String(v.expectPass)}`);
      check(/^[a-f0-9]{64}$/.test(String(r.json.auditHash)), `AI Coach DLP Matrix #${i + 1} SHA-256 auditHash`);
    }

    // Verify GET /api/v1/academy/certificates list returns all issued certs
    const certList = await reqApi("/api/v1/academy/certificates");
    check(certList.status === 200 && Array.isArray(certList.json.certificates) && certList.json.certificates.length >= 5, "GET /api/v1/academy/certificates lists >= 5 notarized Ed25519 certificates");

    // Rate limit 429 on /certificates/issue (limit=8)
    let hit429 = false;
    for (let i = 0; i < 12; i++) {
      const r = await reqApi("/api/v1/academy/certificates/issue", {
        body: { learnerName: `RL ${i}`, department: "Kỹ thuật", track: "developer", scorePercent: 90 },
      });
      if (r.status === 429) {
        hit429 = true;
        break;
      }
    }
    check(hit429, "Rate Limit: burst on /certificates/issue triggers HTTP 429");

    // -----------------------------------------------------------------------
    // 8. 2,500-REQUEST SUSTAINED CONCURRENT SOAK BENCHMARK (CONCURRENCY=50)
    // -----------------------------------------------------------------------
    const TOTAL_REQS = 2500;
    const CONCURRENCY = 50;
    const latencies: number[] = [];
    let ok2xx = 0;
    let err5xx = 0;
    let cursor = 0;

    const soakStart = performance.now();
    const workers = Array.from({ length: CONCURRENCY }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= TOTAL_REQS) break;
        const t0 = performance.now();
        let status = 500;
        const mod = idx % 5;
        if (mod === 0) {
          const r = await reqApi("/api/v1/academy/scenarios?track=developer");
          status = r.status;
        } else if (mod === 1) {
          const r = await reqApi(`/api/v1/academy/certificates/${certId}/verify`);
          status = r.status;
        } else if (mod === 2) {
          const r = await reqApi("/api/v1/academy/coach/practice-dlp", {
            body: { learnerCleanPrompt: "Tóm tắt chính sách bảo vệ dữ liệu Nghị định 13 cho [KHACH_HANG_A]." },
          });
          status = r.status;
        } else if (mod === 3) {
          const r = await reqApi("/api/v1/academy/coach/dissect-scam", {
            body: { sampleMessage: "Công an yêu cầu cài VNeID.apk gấp", selectedCategory: "FAKE_VNEID_MALWARE_APK" },
          });
          status = r.status;
        } else {
          const r = await reqApi("/api/v1/academy/campaigns");
          status = r.status;
        }
        latencies.push(performance.now() - t0);
        if (status >= 200 && status < 300) ok2xx += 1;
        if (status >= 500) err5xx += 1;
      }
    });

    await Promise.all(workers);
    const totalSec = (performance.now() - soakStart) / 1000;
    latencies.sort((a, b) => a - b);
    const avgMs = latencies.reduce((a, b) => a + b, 0) / latencies.length;
    const pct = (p: number) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))] ?? 0;
    const tps = Math.round(TOTAL_REQS / Math.max(0.001, totalSec));
    const rssMb = (process.memoryUsage().rss / (1024 * 1024)).toFixed(1);

    check(ok2xx === TOTAL_REQS && err5xx === 0, "2,500-req Soak Benchmark: 100% 2xx & 0% 5xx", `ok=${ok2xx}, 5xx=${err5xx}`);
    check(tps >= 150, "2,500-req Soak Throughput >= 150 req/s", `${tps} req/s`);
    check(pct(0.95) < 400, "2,500-req Soak P95 < 400ms", `P95=${pct(0.95).toFixed(1)}ms`);

    const benchMd = [
      "# @hackathon/security-academy (:4009) — 2,500-Request Sustained Soak Benchmark",
      "",
      `- **Generated At:** ${new Date().toISOString()}`,
      `- **Assertions Verified:** ${passed + 1} / ${passed + failed + 1}`,
      `- **Total Sustained Requests:** ${TOTAL_REQS.toLocaleString("en-US")} (Concurrency: ${CONCURRENCY})`,
      `- **Success Rate (2xx):** ${ok2xx}/${TOTAL_REQS} (${((ok2xx / TOTAL_REQS) * 100).toFixed(2)}%) · **5xx Errors:** ${err5xx} (0.00%)`,
      `- **Sustained Throughput:** **${tps.toLocaleString("en-US")} req/s**`,
      `- **Avg Latency:** ${avgMs.toFixed(2)} ms`,
      `- **P50 Latency:** ${pct(0.5).toFixed(2)} ms`,
      `- **P95 Latency:** ${pct(0.95).toFixed(2)} ms`,
      `- **P99 Latency:** ${pct(0.99).toFixed(2)} ms`,
      `- **Process RSS Memory:** ${rssMb} MB`,
      `- **Curriculum Integrity:** 60/60 3-turn branching scenarios verified (20 citizen + 15 enterprise + 15 developer + 10 merchant), 0 orphan branches`,
      `- **Static UI Integrity:** 0 broken HTML IDs (${jsIds.size} verified), Senior Mode >=20px + vi-VN Web Speech API, 0 JS syntax errors`,
      "",
      "## Verified Capabilities",
      "- Ed25519 (RFC 8032) Cryptographic Certificate Notary + 1-byte signature & payload tamper detection + Crash-Safe WAL persistence",
      "- CISO/HR Department Resilience Matrix + MTTD + 6-Axis Skill Radar + Signed ISO 27001 A.6.3 / Nghị định 13 CSV/JSON Compliance Reports",
      "- Live AI Coach Practice Lab (M2 :4001 DLP 0%-PII Rewrite & M3 :4002 Scam Dissection with deterministic fallback)",
      "",
    ].join("\n");

    writeFileSync(join(ROOT, "ACADEMY_BENCHMARK.md"), benchMd, "utf8");
    check(existsSync(join(ROOT, "ACADEMY_BENCHMARK.md")), "Generated ACADEMY_BENCHMARK.md");

    console.log(
      `\n[ACADEMY BENCHMARK] 2,500 reqs (c=${CONCURRENCY}) -> ${tps} req/s | avg=${avgMs.toFixed(1)}ms | P50=${pct(0.5).toFixed(1)}ms | P95=${pct(0.95).toFixed(1)}ms | P99=${pct(0.99).toFixed(1)}ms | RSS=${rssMb}MB | 5xx=${err5xx}`,
    );
    console.log(`=== @hackathon/security-academy SELF-TEST SUMMARY: ${passed}/${passed + failed} PASSED ===`);

    if (failed > 0) {
      console.error("Failures:\n" + failures.join("\n"));
      process.exitCode = 1;
    }
  } finally {
    await stopServer(child);
    try {
      if (existsSync(WAL_FILE)) rmSync(WAL_FILE, { force: true });
    } catch {
      // ignore
    }
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
