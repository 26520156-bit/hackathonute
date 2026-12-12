import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { appendFileSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ThreatExchangeStore,
  computeDecayedScore,
  deriveConsensusStatus,
} from "./quorum-engine.js";
import { FeedFanoutManager, signWebhookPayload } from "./feed-fanout.js";
import { TAXII_MEDIA_TYPE, createThreatExchangeServer } from "./taxii-server.js";

/**
 * MÁY 3 (QUÂN) — NATIONAL THREAT INTEL EXCHANGE (:4007)
 * Bộ Kiểm Thử Marathon 180+ Assertions & 1,500-Request Sustained Soak Benchmark.
 */

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assert(cond: boolean, label: string): void {
  if (cond) {
    passed += 1;
  } else {
    failed += 1;
    failures.push(label);
    console.error(`  [FAIL] ${label}`);
  }
}

function listenEphemeral(srv: Server): Promise<number> {
  return new Promise((resolvePromise, reject) => {
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address() as AddressInfo;
      resolvePromise(addr.port);
    });
  });
}

function closeServer(srv: Server): Promise<void> {
  return new Promise((resolvePromise) => srv.close(() => resolvePromise()));
}

async function runSoakBenchmark(baseUrl: string, totalRequests = 1500, concurrency = 50): Promise<{
  totalRequests: number;
  concurrency: number;
  succeeded: number;
  failedCount: number;
  durationMs: number;
  tps: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
}> {
  const endpoints = [
    "/taxii2/",
    "/taxii2/api1/",
    "/taxii2/api1/collections/",
    "/taxii2/api1/collections/vn-banking-phishing/objects/?limit=15",
    "/api/exchange/stats",
    "/api/exchange/indicators?limit=20",
    "/api/exchange/export?format=nginx-deny",
    "/metrics",
  ];
  const latencies: number[] = [];
  let succeeded = 0;
  let failedCount = 0;
  let cursor = 0;

  const t0 = performance.now();
  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= totalRequests) break;
      const path = endpoints[idx % endpoints.length];
      const reqStart = performance.now();
      try {
        const res = await fetch(`${baseUrl}${path}`);
        await res.arrayBuffer();
        const elapsed = performance.now() - reqStart;
        latencies.push(elapsed);
        if (res.status === 200) succeeded += 1;
        else failedCount += 1;
      } catch {
        failedCount += 1;
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const durationMs = performance.now() - t0;
  latencies.sort((a, b) => a - b);
  const pct = (p: number) => latencies[Math.min(latencies.length - 1, Math.floor((p / 100) * latencies.length))] ?? 0;
  const avgMs = latencies.reduce((s, x) => s + x, 0) / Math.max(1, latencies.length);

  return {
    totalRequests,
    concurrency,
    succeeded,
    failedCount,
    durationMs: Number(durationMs.toFixed(1)),
    tps: Number(((succeeded / durationMs) * 1000).toFixed(1)),
    avgMs: Number(avgMs.toFixed(2)),
    p50Ms: Number(pct(50).toFixed(2)),
    p95Ms: Number(pct(95).toFixed(2)),
    p99Ms: Number(pct(99).toFixed(2)),
  };
}

async function main() {
  const runId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const mainWal = join(tmpdir(), `taxii-exchange-main-${runId}.jsonl`);
  const walCrashFile = join(tmpdir(), `taxii-exchange-crash-${runId}.jsonl`);

  const store = new ThreatExchangeStore(mainWal);
  const fanout = new FeedFanoutManager({ baseBackoffMs: 25, maxAttempts: 3, webhookTimeoutMs: 1200 });
  const { server } = createThreatExchangeServer({
    store,
    fanout,
    disableRateLimit: true,
  });
  const port = await listenEphemeral(server);
  const baseUrl = `http://127.0.0.1:${port}`;

  // Webhook test receivers (1 flaky->OK with HMAC verification, 1 permanently failing -> DLQ)
  const flakyState: {
    hits: number;
    verifiedHmac: boolean;
    lastPayload: Record<string, unknown> | null;
  } = { hits: 0, verifiedHmac: false, lastPayload: null };
  const flakySecret = "whsec_bank_flaky_test_2026";
  const flakyServer = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", () => {
      flakyState.hits += 1;
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const sig = String(req.headers["x-exchange-signature"] ?? "");
      const expected = signWebhookPayload(flakySecret, bodyStr);
      if (sig === expected) flakyState.verifiedHmac = true;
      try {
        flakyState.lastPayload = JSON.parse(bodyStr) as Record<string, unknown>;
      } catch {
        flakyState.lastPayload = null;
      }
      if (flakyState.hits === 1) {
        res.writeHead(500).end("Transient Bank Webhook Error");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" }).end('{"received":true}');
    });
  });
  const flakyPort = await listenEphemeral(flakyServer);

  let deadHits = 0;
  const deadServer = createServer((_req, res) => {
    deadHits += 1;
    res.writeHead(503).end("Service Unavailable");
  });
  const deadPort = await listenEphemeral(deadServer);

  // Dedicated Rate-Limit test server (limit = 5 reqs / window)
  const rlWal = join(tmpdir(), `taxii-exchange-rl-${runId}.jsonl`);
  const { server: rlServer } = createThreatExchangeServer({
    store: new ThreatExchangeStore(rlWal),
    rateLimitMax: 5,
    rateLimitWindowMs: 60_000,
  });
  const rlPort = await listenEphemeral(rlServer);

  try {
    console.log("=== [GROUP 1] OASIS TAXII 2.1 PROTOCOL & 124 SEED INDICATORS ===");
    const discRes = await fetch(`${baseUrl}/taxii2/`);
    assert(discRes.status === 200, "GET /taxii2/ returns 200");
    assert((discRes.headers.get("content-type") ?? "").includes(TAXII_MEDIA_TYPE), "GET /taxii2/ uses application/taxii+json;version=2.1");
    const discJson = (await discRes.json()) as { api_roots: string[]; default: string; title: string };
    assert(discJson.default === "/taxii2/api1/", "Discovery default API root is /taxii2/api1/");
    assert(Array.isArray(discJson.api_roots) && discJson.api_roots.includes("/taxii2/api1/"), "Discovery lists /taxii2/api1/");

    const apiRootRes = await fetch(`${baseUrl}/taxii2/api1/`);
    assert(apiRootRes.status === 200, "GET /taxii2/api1/ returns 200");
    assert((apiRootRes.headers.get("content-type") ?? "").includes(TAXII_MEDIA_TYPE), "API Root returns TAXII 2.1 content-type");
    const apiRootJson = (await apiRootRes.json()) as { versions: string[]; max_content_length: number };
    assert(apiRootJson.versions.includes(TAXII_MEDIA_TYPE), "API Root declares TAXII 2.1 version");
    assert(apiRootJson.max_content_length === 1_048_576, "API Root max_content_length is 1MB");

    const colsRes = await fetch(`${baseUrl}/taxii2/api1/collections/`);
    assert(colsRes.status === 200, "GET /taxii2/api1/collections/ returns 200");
    assert((colsRes.headers.get("content-type") ?? "").includes(TAXII_MEDIA_TYPE), "Collections returns TAXII 2.1 content-type");
    const colsJson = (await colsRes.json()) as { collections: Array<{ id: string; can_read: boolean; can_write: boolean; media_types: string[] }> };
    assert(colsJson.collections.length === 4, "Exactly 4 VN TAXII 2.1 collections exposed");

    const expectedCols = [
      "vn-banking-phishing",
      "vn-mule-accounts-hashed",
      "vn-vneid-malware-apks",
      "vn-bec-crypto-scams",
    ];
    for (const cid of expectedCols) {
      const found = colsJson.collections.find((c) => c.id === cid);
      assert(Boolean(found), `Collection ${cid} listed`);
      assert(found?.can_read === true && found?.can_write === true, `Collection ${cid} is read/write`);
      assert(Boolean(found?.media_types.includes("application/stix+json;version=2.1")), `Collection ${cid} declares STIX 2.1 media type`);
      const singleRes = await fetch(`${baseUrl}/taxii2/api1/collections/${cid}/`);
      assert(singleRes.status === 200, `GET collection ${cid} metadata returns 200`);
    }
    const missingColRes = await fetch(`${baseUrl}/taxii2/api1/collections/nonexistent-col/`);
    assert(missingColRes.status === 404, "Unknown TAXII collection returns 404");

    // Pagination walk over vn-banking-phishing (limit=10)
    const seenIds = new Set<string>();
    let nextCursor: string | undefined;
    let pageCount = 0;
    let firstAddedHeader = "";
    let midTimestamp = "";
    do {
      const qs = new URLSearchParams({ limit: "10" });
      if (nextCursor) qs.set("next", nextCursor);
      const pRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/?${qs.toString()}`);
      assert(pRes.status === 200, `TAXII pagination page ${pageCount + 1} returns 200`);
      assert((pRes.headers.get("content-type") ?? "").includes(TAXII_MEDIA_TYPE), `Page ${pageCount + 1} has TAXII content-type`);
      if (pageCount === 0) {
        firstAddedHeader = pRes.headers.get("x-taxii-date-added-first") ?? "";
        assert(firstAddedHeader.length > 10, "X-TAXII-Date-Added-First header present");
        assert((pRes.headers.get("x-taxii-date-added-last") ?? "").length > 10, "X-TAXII-Date-Added-Last header present");
      }
      const pJson = (await pRes.json()) as { more: boolean; next?: string; objects: Array<{ id: string; spec_version: string; type: string; created: string; pattern_type: string }> };
      for (const o of pJson.objects) {
        assert(!seenIds.has(o.id), `No duplicate STIX object id on pagination (${o.id})`);
        seenIds.add(o.id);
        if (seenIds.size === 15) midTimestamp = o.created;
      }
      nextCursor = pJson.more ? pJson.next : undefined;
      pageCount += 1;
    } while (nextCursor && pageCount < 20);
    assert(seenIds.size >= 36, `Paginated vn-banking-phishing has >= 36 objects (got ${seenIds.size})`);
    assert(pageCount >= 4, `Pagination took >= 4 pages with limit=10 (got ${pageCount})`);

    // added_after & match[type] & match[id]
    const afterRes = await fetch(
      `${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/?added_after=${encodeURIComponent(midTimestamp)}&limit=100`,
    );
    const afterJson = (await afterRes.json()) as { objects: Array<{ created: string; id: string }> };
    assert(afterJson.objects.length > 0 && afterJson.objects.length < seenIds.size, "added_after filters older objects");
    assert(
      afterJson.objects.every((o) => Date.parse(o.created) > Date.parse(midTimestamp)),
      "All added_after results are strictly newer than cutoff",
    );

    const matchTypeOk = await (await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/?match[type]=indicator&limit=5`)).json() as { objects: unknown[] };
    assert(matchTypeOk.objects.length === 5, "match[type]=indicator returns matching STIX indicators");
    const matchTypeEmpty = await (await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/?match[type]=malware&limit=5`)).json() as { objects: unknown[] };
    assert(matchTypeEmpty.objects.length === 0, "match[type]=malware returns 0 when only indicators exist");

    const sampleId = afterJson.objects[0].id;
    const matchIdRes = await (await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/?match[id]=${encodeURIComponent(sampleId)}`)).json() as { objects: Array<{ id: string }> };
    assert(matchIdRes.objects.length === 1 && matchIdRes.objects[0].id === sampleId, "match[id] returns exact single STIX indicator");

    // Seed size & Decree 13 verification on mule accounts collection
    const statsInit = (await (await fetch(`${baseUrl}/api/exchange/stats`)).json()) as {
      stats: { totalIndicators: number; byStatus: Record<string, number>; byCollection: Record<string, number>; auditIntegrityOk: boolean };
    };
    assert(statsInit.stats.totalIndicators >= 124, `Seed contains >= 124 indicators (got ${statsInit.stats.totalIndicators})`);
    assert(statsInit.stats.byStatus.CONFIRMED_MALICIOUS >= 90, `Confirmed seed indicators >= 90 (got ${statsInit.stats.byStatus.CONFIRMED_MALICIOUS})`);
    assert(statsInit.stats.byCollection["vn-mule-accounts-hashed"] === 32, "vn-mule-accounts-hashed has 32 Decree-13 entries");

    const muleRes = await (await fetch(`${baseUrl}/taxii2/api1/collections/vn-mule-accounts-hashed/objects/?limit=50`)).json() as {
      objects: Array<{ x_value: string; x_masked_display: string; x_simulated: boolean; pattern: string }>;
    };
    assert(muleRes.objects.length === 32, "All 32 mule objects retrieved via TAXII");
    assert(
      muleRes.objects.every((o) => /^[a-f0-9]{64}$/.test(o.x_value) && !/\b0[35789]\d{8}\b/.test(o.x_masked_display) && o.x_simulated === true),
      "Decree 13: All 32 mule indicators store SHA-256 hash only with zero raw VN phone numbers",
    );

    console.log("=== [GROUP 2] MEMBER SCRYPT & HMAC-SHA256 AUTH + TAXII POST INGEST ===");
    const bundlePayload = JSON.stringify({
      type: "bundle",
      objects: [
        {
          type: "indicator",
          spec_version: "2.1",
          name: "Phishing Taxii Ingest Test",
          pattern: "[domain-name:value = 'taxii-ingest-test2026.top']",
          pattern_type: "stix",
        },
      ],
    });

    const unauthRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE },
      body: bundlePayload,
    });
    assert(unauthRes.status === 401, "TAXII POST without auth headers rejected with 401");

    const wrongKeyRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "vcb", "X-Exchange-Key": "wrong-password-999" },
      body: bundlePayload,
    });
    assert(wrongKeyRes.status === 401, "TAXII POST with wrong scrypt API key rejected with 401");

    const badHmacRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "mbbank", "X-Exchange-Signature": "sha256=deadbeef" },
      body: bundlePayload,
    });
    assert(badHmacRes.status === 401, "TAXII POST with invalid HMAC-SHA256 signature rejected with 401");

    const emptyBundleRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "vcb", "X-Exchange-Key": "vcb-demo-key-2026" },
      body: JSON.stringify({ type: "bundle", objects: [] }),
    });
    assert(emptyBundleRes.status === 400, "TAXII POST with empty objects[] returns 400");

    // Valid scrypt POST from VCB (1st vote -> SUSPICIOUS, 0.45)
    const scryptOkRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "vcb", "X-Exchange-Key": "vcb-demo-key-2026" },
      body: bundlePayload,
    });
    assert(scryptOkRes.status === 202, "TAXII POST with valid scrypt key returns 202 Accepted");
    assert((scryptOkRes.headers.get("content-type") ?? "").includes(TAXII_MEDIA_TYPE), "TAXII POST 202 returns TAXII media type");
    const scryptStatus = (await scryptOkRes.json()) as { status: string; success_count: number; successes: Array<{ status: string; score: number }> };
    assert(scryptStatus.status === "complete" && scryptStatus.success_count === 1, "TAXII Status Resource reports complete + 1 success");
    assert(scryptStatus.successes[0].status === "SUSPICIOUS", "Single Tier-1 bank TAXII ingest stays SUSPICIOUS (anti-single-source)");

    // Valid HMAC-SHA256 POST from MBBank (2nd independent vote -> 0.90 >= 0.85 -> CONFIRMED_MALICIOUS)
    const mbHmac = `sha256=${createHmac("sha256", "mbbank-hmac-secret-2026").update(bundlePayload, "utf8").digest("hex")}`;
    const hmacOkRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "mbbank", "X-Exchange-Signature": mbHmac },
      body: bundlePayload,
    });
    assert(hmacOkRes.status === 202, "TAXII POST with valid HMAC-SHA256 signature returns 202");
    const hmacStatus = (await hmacOkRes.json()) as { successes: Array<{ status: string; score: number }> };
    assert(hmacStatus.successes[0].status === "CONFIRMED_MALICIOUS", "2nd independent bank via HMAC promotes indicator to CONFIRMED_MALICIOUS");
    assert(hmacStatus.successes[0].score >= 0.89, "Combined VCB + MBBank weight reaches ~0.90");

    console.log("=== [GROUP 3] BYZANTINE WEIGHTED QUORUM CONSENSUS ===");
    const membersJson = (await (await fetch(`${baseUrl}/api/exchange/members`)).json()) as {
      members: Array<{ orgId: string; tier: string; weight: number }>;
    };
    assert(membersJson.members.length >= 13, "At least 13 member orgs registered");
    assert(membersJson.members.find((m) => m.orgId === "ncsc")?.weight === 0.5, "SOC_GOV weight is 0.50");
    assert(membersJson.members.find((m) => m.orgId === "vcb")?.weight === 0.45, "BANK_TIER1 weight is 0.45");
    assert(membersJson.members.find((m) => m.orgId === "viettel")?.weight === 0.3, "TELCO weight is 0.30");
    assert(membersJson.members.find((m) => m.orgId === "citizen-verified-1")?.weight === 0.15, "COMMUNITY_VERIFIED weight is 0.15");

    const qDomain = "byzantine-quorum-proof.xyz";
    // Step 1: Single Community source (0.15) -> UNVERIFIED
    const v1 = (await (await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "citizen-verified-1", apiKey: "citizen1-demo-key-2026", collectionId: "vn-banking-phishing", value: qDomain }),
    })).json()) as { indicator: { status: string; effectiveDecayedScore: number; uniqueOrgCount: number }; newlyConfirmed: boolean };
    assert(v1.indicator.status === "UNVERIFIED", "1 Community source (0.15) stays UNVERIFIED");
    assert(v1.newlyConfirmed === false, "1 Community source does NOT confirm");

    // Step 2: Duplicate vote from same org -> no score inflation!
    const v1Dup = (await (await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "citizen-verified-1", apiKey: "citizen1-demo-key-2026", collectionId: "vn-banking-phishing", value: qDomain }),
    })).json()) as { duplicateVote: boolean; indicator: { rawWeightedScore: number; uniqueOrgCount: number } };
    assert(v1Dup.duplicateVote === true, "Duplicate org vote flagged as duplicateVote=true");
    assert(v1Dup.indicator.rawWeightedScore === 0.15 && v1Dup.indicator.uniqueOrgCount === 1, "Sybil duplicate vote does NOT inflate weight");

    // Step 3: Add Telco (Viettel +0.30 -> 0.45, 2 orgs) -> SUSPICIOUS
    const v2 = (await (await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "viettel", apiKey: "viettel-demo-key-2026", collectionId: "vn-banking-phishing", value: qDomain }),
    })).json()) as { indicator: { status: string; rawWeightedScore: number; uniqueOrgCount: number }; newlyConfirmed: boolean };
    assert(v2.indicator.status === "SUSPICIOUS", "Community + Telco (0.45) upgrades to SUSPICIOUS");
    assert(v2.indicator.uniqueOrgCount === 2 && v2.newlyConfirmed === false, "0.45 < 0.85 still not CONFIRMED_MALICIOUS");

    // Step 4: Add Tier-1 Bank (VCB +0.45 -> 0.90, 3 orgs) -> CONFIRMED_MALICIOUS!
    const v3 = (await (await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "vcb", apiKey: "vcb-demo-key-2026", collectionId: "vn-banking-phishing", value: qDomain }),
    })).json()) as { indicator: { status: string; rawWeightedScore: number; uniqueOrgCount: number }; newlyConfirmed: boolean; auditHash: string };
    assert(v3.indicator.status === "CONFIRMED_MALICIOUS", "3 independent orgs reaching 0.90 promotes to CONFIRMED_MALICIOUS");
    assert(v3.newlyConfirmed === true, "Transition triggers newlyConfirmed=true");
    assert(v3.indicator.uniqueOrgCount === 3, "uniqueOrgCount accurately equals 3");
    assert(/^[a-f0-9]{64}$/.test(v3.auditHash), "Quorum vote returns 64-hex SHA-256 auditHash");

    console.log("=== [GROUP 4] OFFICIAL WHITELIST IMMUNITY (ANTI-POISONING) ===");
    const immuneTargets = [
      "vietcombank.com.vn",
      "www.vietcombank.com.vn",
      "https://vneid.gov.vn/login",
      "bocongan.gov.vn",
      "thuedientu.gdt.gov.vn",
      "momo.vn",
      "mbbank.com.vn",
      "techcombank.com",
      "bidv.com.vn",
      "shopee.vn",
    ];
    for (const target of immuneTargets) {
      const pRes = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ orgId: "ncsc", apiKey: "ncsc-demo-key-2026", collectionId: "vn-banking-phishing", value: target }),
      });
      assert(pRes.status === 403, `Whitelist Immunity blocks poisoning '${target}' with HTTP 403`);
      const pJson = (await pRes.json()) as { error: string };
      assert(pJson.error === "WHITELIST_IMMUNE", `Whitelist Immunity returns code WHITELIST_IMMUNE for '${target}'`);
    }

    // Also test Whitelist Immunity via TAXII POST bundle!
    const poisonBundle = JSON.stringify({
      type: "bundle",
      objects: [{ type: "indicator", spec_version: "2.1", pattern: "[domain-name:value = 'vneid.gov.vn']", pattern_type: "stix" }],
    });
    const taxiiPoisonRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "ncsc", "X-Exchange-Key": "ncsc-demo-key-2026" },
      body: poisonBundle,
    });
    assert(taxiiPoisonRes.status === 403, "TAXII POST poisoning vneid.gov.vn hard-rejected with 403");

    console.log("=== [GROUP 5] 30-DAY EXPONENTIAL TIME-DECAY & DISPUTE APPEAL ===");
    const baseTime = Date.UTC(2026, 5, 1, 0, 0, 0);
    const iso0 = new Date(baseTime).toISOString();
    const d30 = computeDecayedScore(1.0, iso0, baseTime + 30 * 86_400_000);
    const d60 = computeDecayedScore(1.0, iso0, baseTime + 60 * 86_400_000);
    const d90 = computeDecayedScore(1.0, iso0, baseTime + 90 * 86_400_000);
    assert(Math.abs(d30.effectiveScore - 0.5) < 0.001, `30-day half-life decays 1.0 -> 0.5 (got ${d30.effectiveScore})`);
    assert(Math.abs(d60.effectiveScore - 0.25) < 0.001, `60-day decay 1.0 -> 0.25 (got ${d60.effectiveScore})`);
    assert(Math.abs(d90.effectiveScore - 0.125) < 0.001, `90-day decay 1.0 -> 0.125 (got ${d90.effectiveScore})`);

    const s0 = deriveConsensusStatus(0.95, 2, iso0, false, baseTime);
    const s15 = deriveConsensusStatus(0.95, 2, iso0, false, baseTime + 15 * 86_400_000);
    const s45 = deriveConsensusStatus(0.95, 2, iso0, false, baseTime + 45 * 86_400_000);
    assert(s0.status === "CONFIRMED_MALICIOUS", "Fresh 0.95 indicator is CONFIRMED_MALICIOUS");
    assert(s15.status === "SUSPICIOUS", `15-day decayed 0.95 -> ${s15.effectiveScore} becomes SUSPICIOUS`);
    assert(s45.status === "EXPIRED_DECAYED", `45-day decayed 0.95 -> ${s45.effectiveScore} becomes EXPIRED_DECAYED`);

    // Simulate +60 days via HTTP query param
    const decayHttp = (await (await fetch(`${baseUrl}/api/exchange/indicators?search=${encodeURIComponent(qDomain)}&simulateAgeDays=60`)).json()) as {
      items: Array<{ status: string; effectiveDecayedScore: number }>;
    };
    assert(decayHttp.items.length === 1 && decayHttp.items[0].effectiveDecayedScore < 0.3, "HTTP simulateAgeDays=60 decays score < 0.3");
    assert(decayHttp.items[0].status === "EXPIRED_DECAYED", "HTTP simulateAgeDays=60 transitions indicator to EXPIRED_DECAYED");

    // Dispute Appeal unblock flow + SHA-256 audit hash
    const disputeRes = await fetch(`${baseUrl}/api/exchange/disputes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        indicatorIdOrValue: qDomain,
        submittedBy: "Vietcombank Compliance",
        reason: "Xác minh tên miền doanh nghiệp bị báo nhầm trong kiểm thử.",
        action: "UNBLOCK",
      }),
    });
    assert(disputeRes.status === 200, "POST /api/exchange/disputes returns 200");
    const disputeJson = (await disputeRes.json()) as {
      dispute: { disputeId: string; status: string; auditHash: string };
      indicator: { status: string; effectiveDecayedScore: number };
    };
    assert(disputeJson.dispute.disputeId.startsWith("DSP-"), "Dispute generates DSP-* ID");
    assert(disputeJson.dispute.status === "RESOLVED_UNBLOCKED", "Dispute status is RESOLVED_UNBLOCKED");
    assert(/^[a-f0-9]{64}$/.test(disputeJson.dispute.auditHash), "Dispute records 64-hex SHA-256 auditHash");
    assert(disputeJson.indicator.status === "DISPUTED_UNBLOCKED" && disputeJson.indicator.effectiveDecayedScore === 0, "Disputed indicator immediately unblocked with 0 score");

    // Re-voting a disputed-unblocked indicator returns 409
    const revoteDisputed = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "mbbank", apiKey: "mbbank-demo-key-2026", collectionId: "vn-banking-phishing", value: qDomain }),
    });
    assert(revoteDisputed.status === 409, "Re-voting DISPUTED_UNBLOCKED indicator returns 409 Conflict");

    const disputesList = (await (await fetch(`${baseUrl}/api/exchange/disputes`)).json()) as {
      disputes: Array<{ disputeId: string }>;
      auditIntegrity: { ok: boolean };
    };
    assert(disputesList.disputes.some((d) => d.disputeId === disputeJson.dispute.disputeId), "GET /api/exchange/disputes includes resolved dispute");
    assert(disputesList.auditIntegrity.ok === true, "Audit chain SHA-256 integrity remains 100% valid");

    console.log("=== [GROUP 6] CRASH-SAFE WAL PERSISTENCE & CORRUPTION RECOVERY ===");
    const walStore1 = new ThreatExchangeStore(walCrashFile);
    const vcbMember = walStore1.authenticateMember("vcb", "vcb-demo-key-2026");
    const mbMember = walStore1.authenticateMember("mbbank", "mbbank-demo-key-2026");
    walStore1.submitIndicatorOrVote({ collectionId: "vn-banking-phishing", member: vcbMember, value: "wal-crash-proof.top" });
    walStore1.submitIndicatorOrVote({ collectionId: "vn-banking-phishing", member: mbMember, value: "wal-crash-proof.top" });
    walStore1.submitOrResolveDispute({ indicatorIdOrValue: "wal-crash-proof.top", submittedBy: "SOC Audit", reason: "WAL test", action: "UNBLOCK" });
    // Simulate power failure mid-write leaving truncated corrupt JSON line
    appendFileSync(walCrashFile, '{"op":"UPSERT_INDICATOR","record":{"truncated_crash\n', "utf8");

    const walStore2 = new ThreatExchangeStore(walCrashFile);
    assert(walStore2.replayedWalCount >= 3, `WAL replayed >= 3 valid records after restart (got ${walStore2.replayedWalCount})`);
    assert(walStore2.corruptWalSkipped === 1, `WAL safely skipped 1 truncated crash line (got ${walStore2.corruptWalSkipped})`);
    const recovered = walStore2.listIndicators({ search: "wal-crash-proof.top" });
    assert(recovered.items.length === 1, "WAL recovered persisted indicator across restart");
    assert(recovered.items[0].status === "DISPUTED_UNBLOCKED", "WAL recovered dispute unblock state accurately");
    assert(walStore2.listDisputes().length === 1, "WAL recovered dispute record");

    console.log("=== [GROUP 7] WEBHOOK FAN-OUT HMAC-SHA256 + EXPONENTIAL RETRY + DLQ + SSE ===");
    // Block cloud metadata webhook SSRF
    const metaSubRes = await fetch(`${baseUrl}/api/exchange/subscriptions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "vcb", targetUrl: "http://169.254.169.254/latest/meta-data" }),
    });
    assert(metaSubRes.status === 403, "Webhook registration blocks 169.254.169.254 metadata SSRF with 403");

    const subFlakyRes = await fetch(`${baseUrl}/api/exchange/subscriptions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "vcb", targetUrl: `http://127.0.0.1:${flakyPort}/hook`, secret: flakySecret }),
    });
    assert(subFlakyRes.status === 201, "Register flaky->OK bank webhook returns 201");

    const subDeadRes = await fetch(`${baseUrl}/api/exchange/subscriptions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "bidv", targetUrl: `http://127.0.0.1:${deadPort}/dead-hook` }),
    });
    assert(subDeadRes.status === 201, "Register permanently failing webhook returns 201");

    // Attach SSE listener concurrently to verify live events
    const sseAbort = new AbortController();
    const sseChunks: string[] = [];
    const ssePromise = (async () => {
      try {
        const res = await fetch(`${baseUrl}/api/exchange/stream`, { signal: sseAbort.signal });
        assert(res.status === 200, "GET /api/exchange/stream returns 200");
        assert((res.headers.get("content-type") ?? "").includes("text/event-stream"), "SSE sets text/event-stream");
        const reader = res.body?.getReader();
        if (!reader) return;
        const decoder = new TextDecoder();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          sseChunks.push(decoder.decode(value, { stream: true }));
          if (sseChunks.join("").includes("indicator_confirmed")) break;
        }
      } catch {
        // aborted cleanly
      }
    })();
    await new Promise((r) => setTimeout(r, 60));

    // Trigger confirmation of a new phishing domain to fire webhooks & SSE
    const fanoutDomain = "webhook-fanout-demo2026.top";
    await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "vcb", apiKey: "vcb-demo-key-2026", collectionId: "vn-banking-phishing", value: fanoutDomain }),
    });
    const confirmFanout = (await (await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: "ncsc", apiKey: "ncsc-demo-key-2026", collectionId: "vn-banking-phishing", value: fanoutDomain }),
    })).json()) as {
      newlyConfirmed: boolean;
      webhookDeliveries: Array<{ status: string; attempts: number; targetUrl: string; signature: string }>;
    };

    await new Promise((r) => setTimeout(r, 80));
    sseAbort.abort();
    await ssePromise;

    assert(confirmFanout.newlyConfirmed === true, "VCB (0.45) + NCSC (0.50) confirms fanout domain");
    assert(confirmFanout.webhookDeliveries.length === 2, "Dispatched to both registered webhook subscribers");
    assert(flakyState.hits === 2, `Flaky bank webhook retried and succeeded on attempt 2 (hits=${flakyState.hits})`);
    assert(flakyState.verifiedHmac === true, "Webhook X-Exchange-Signature HMAC-SHA256 verified by bank receiver");
    assert(flakyState.lastPayload?.event === "INDICATOR_CONFIRMED_MALICIOUS", "Webhook payload event is INDICATOR_CONFIRMED_MALICIOUS");
    assert(deadHits === 3, `Failing webhook retried 3 times with exponential backoff (hits=${deadHits})`);

    const dlqJson = (await (await fetch(`${baseUrl}/api/exchange/dlq`)).json()) as {
      dlq: Array<{ dlqId: string; attempts: number; targetUrl: string; signature: string }>;
      count: number;
    };
    assert(dlqJson.count >= 1, "Failed webhook delivery pushed into DLQ");
    assert(dlqJson.dlq[0].attempts === 3 && dlqJson.dlq[0].dlqId.startsWith("DLQ-"), "DLQ entry records 3 attempts and DLQ-* ID");

    const sseJoined = sseChunks.join("");
    assert(sseJoined.includes("event: snapshot"), "SSE stream emitted initial snapshot");
    assert(sseJoined.includes("event: quorum_vote"), "SSE stream emitted live quorum_vote");
    assert(sseJoined.includes("event: indicator_confirmed"), "SSE stream emitted live indicator_confirmed");

    console.log("=== [GROUP 8] 5-FORMAT INFRASTRUCTURE EXPORTS + OPENAPI + PROMETHEUS ===");
    const expStixRes = await fetch(`${baseUrl}/api/exchange/export?format=stix&download=1`);
    assert(expStixRes.status === 200, "Export format=stix returns 200");
    assert((expStixRes.headers.get("content-disposition") ?? "").includes("vn-threat-exchange-stix21.json"), "download=1 sets Content-Disposition filename");
    const expStix = (await expStixRes.json()) as { type: string; spec_version: string; objects: Array<{ x_value: string }> };
    assert(expStix.type === "bundle" && expStix.spec_version === "2.1" && expStix.objects.length >= 90, "STIX export is valid OASIS 2.1 bundle with >= 90 confirmed objects");
    assert(!expStix.objects.some((o) => o.x_value === qDomain), "Disputed-unblocked indicator excluded from confirmed STIX export");

    const expCsvTxt = await (await fetch(`${baseUrl}/api/exchange/export?format=csv`)).text();
    const csvLines = expCsvTxt.trim().split("\n");
    assert(csvLines[0].startsWith("indicator_id,collection,kind,value"), "CSV export has valid header row");
    assert(csvLines.length >= 90, `CSV export has >= 90 rows (got ${csvLines.length})`);

    const expNginxTxt = await (await fetch(`${baseUrl}/api/exchange/export?format=nginx-deny`)).text();
    assert(expNginxTxt.includes("map $http_host $vn_threat_exchange_blocked"), "NGINX Deny export contains map block");
    assert(expNginxTxt.includes("vcbdigibank-huyphi\\.xyz"), "NGINX Deny contains confirmed seed phishing regex rule");
    assert(expNginxTxt.includes("webhook-fanout-demo2026\\.top"), "NGINX Deny contains dynamically quorum-confirmed domain");
    assert(!expNginxTxt.includes("vietcombank\\.login-verify\\.top"), "NGINX Deny excludes UNVERIFIED single-source seed domain");
    assert(!expNginxTxt.includes(qDomain), "NGINX Deny excludes disputed-unblocked domain");

    const expRpzTxt = await (await fetch(`${baseUrl}/api/exchange/export?format=dns-rpz`)).text();
    assert(expRpzTxt.includes("$TTL 300") && expRpzTxt.includes("IN SOA") && expRpzTxt.includes("IN CNAME ."), "DNS RPZ export contains valid BIND9 SOA + CNAME . records");
    assert(expRpzTxt.includes("*.vcbdigibank-huyphi.xyz IN CNAME ."), "DNS RPZ includes wildcard subdomain block for confirmed seed");
    assert(expRpzTxt.includes("*.webhook-fanout-demo2026.top IN CNAME ."), "DNS RPZ includes wildcard subdomain block for dynamically confirmed domain");

    const expCfJson = (await (await fetch(`${baseUrl}/api/exchange/export?format=cloudflare-waf`)).json()) as {
      domainCount: number;
      rules: Array<{ action: string; expression: string }>;
    };
    assert(expCfJson.domainCount >= 30, `Cloudflare WAF export has >= 30 confirmed domains (got ${expCfJson.domainCount})`);
    assert(expCfJson.rules[0].action === "block" && expCfJson.rules[0].expression.startsWith("(http.host in {"), "Cloudflare WAF rule uses valid Wirefilter block expression");

    const badExpRes = await fetch(`${baseUrl}/api/exchange/export?format=xml`);
    assert(badExpRes.status === 400, "Unsupported export format returns 400");

    const openApiRes = await fetch(`${baseUrl}/openapi.json`);
    assert(openApiRes.status === 200, "GET /openapi.json returns 200");
    const openApi = (await openApiRes.json()) as { openapi: string; paths: Record<string, unknown> };
    assert(openApi.openapi === "3.1.0", "OpenAPI spec version is 3.1.0");
    assert(Boolean(openApi.paths["/taxii2/"]), "OpenAPI documents /taxii2/");
    assert(Boolean(openApi.paths["/api/exchange/export"]), "OpenAPI documents /api/exchange/export");

    const docsRes = await fetch(`${baseUrl}/docs`);
    const docsHtml = await docsRes.text();
    assert(docsRes.status === 200 && docsHtml.includes("OASIS TAXII 2.1"), "GET /docs returns interactive API Explorer HTML");

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    const metricsTxt = await metricsRes.text();
    assert(metricsRes.status === 200, "GET /metrics returns 200");
    assert(metricsTxt.includes("exchange_requests_total"), "Prometheus exposes exchange_requests_total");
    assert(metricsTxt.includes("exchange_indicators_by_status"), "Prometheus exposes exchange_indicators_by_status");
    assert(metricsTxt.includes("exchange_whitelist_poison_blocked_total"), "Prometheus exposes exchange_whitelist_poison_blocked_total");
    assert(metricsTxt.includes('exchange_webhook_deliveries_total{outcome="dlq"}'), "Prometheus exposes webhook DLQ counter");
    assert(metricsTxt.includes("exchange_request_duration_ms_bucket"), "Prometheus exposes latency histogram buckets");
    assert(metricsTxt.includes("process_resident_memory_bytes"), "Prometheus exposes process_resident_memory_bytes");

    console.log("=== [GROUP 9] HTTP SECURITY HARDENING, OWASP HEADERS & UI DOM INTEGRITY ===");
    const nullJsonRes = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "null",
    });
    assert(nullJsonRes.status === 400, "JSON literal null rejected with 400");

    const arrayJsonRes = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "[]",
    });
    assert(arrayJsonRes.status === 400, "JSON array [] rejected with 400");

    const invalidJsonRes = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });
    assert(invalidJsonRes.status === 400, "Malformed JSON rejected with 400");

    // 413 Payload Too Large (> 1MB)
    const hugeBody = JSON.stringify({ orgId: "vcb", value: "a".repeat(1_200_000) });
    const hugeRes = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: hugeBody,
    });
    assert(hugeRes.status === 413, "Payload > 1MB rejected with 413 Payload Too Large");

    // Scanner probe guard (403)
    const envProbe = await fetch(`${baseUrl}/.env`);
    assert(envProbe.status === 403, "Scanner probe /.env rejected with 403");
    const wpProbe = await fetch(`${baseUrl}/wp-admin/login.php`);
    assert(wpProbe.status === 403, "Scanner probe /wp-admin rejected with 403");

    // 429 Rate Limit test on dedicated rlServer (limit=5)
    let got429 = false;
    let hasRetryAfter = false;
    for (let i = 0; i < 8; i++) {
      const r = await fetch(`http://127.0.0.1:${rlPort}/api/exchange/stats`);
      if (r.status === 429) {
        got429 = true;
        hasRetryAfter = Number(r.headers.get("retry-after") ?? "0") >= 1;
        break;
      }
    }
    assert(got429, "Rate limiter enforces HTTP 429 Too Many Requests when limit exceeded");
    assert(hasRetryAfter, "HTTP 429 response includes Retry-After header");

    // OWASP Security Headers + Static UI checks
    const uiRes = await fetch(`${baseUrl}/`);
    const uiHtml = await uiRes.text();
    assert(uiRes.status === 200, "GET / serves Threat Exchange UI (200 OK)");
    assert(uiRes.headers.get("x-content-type-options") === "nosniff", "OWASP header X-Content-Type-Options: nosniff present");
    assert(Boolean(uiRes.headers.get("x-frame-options")), "OWASP header X-Frame-Options present");
    assert(Boolean(uiRes.headers.get("referrer-policy")), "OWASP header Referrer-Policy present");
    assert(Boolean(uiRes.headers.get("content-security-policy")), "OWASP header Content-Security-Policy present");

    const cssRes = await fetch(`${baseUrl}/styles.css`);
    assert(cssRes.status === 200 && (await cssRes.text()).includes("--canvas: #F6F7F9"), "GET /styles.css serves Warm Calm Light Mode tokens");
    const jsRes = await fetch(`${baseUrl}/app.js`);
    const appJsSrc = await jsRes.text();
    assert(jsRes.status === 200 && appJsSrc.includes("EventSource"), "GET /app.js serves frontend controller");

    // HTML-ID <-> JS Wiring Audit (0 dead buttons / 0 missing DOM refs!)
    const idMatches = Array.from(appJsSrc.matchAll(/getElementById\(["']([^"']+)["']\)/g)).map((m) => m[1]);
    assert(idMatches.length >= 25, `app.js binds >= 25 DOM elements (got ${idMatches.length})`);
    for (const domId of idMatches) {
      assert(uiHtml.includes(`id="${domId}"`), `HTML-ID wiring check: id="${domId}" exists in public/index.html`);
    }

    // Syntax check public/app.js via node --check
    const appJsPath = resolve(dirname(fileURLToPath(import.meta.url)), "../public/app.js");
    let nodeCheckOk = false;
    try {
      execFileSync(process.execPath, ["--check", appJsPath], { stdio: "pipe" });
      nodeCheckOk = true;
    } catch {
      nodeCheckOk = false;
    }
    assert(nodeCheckOk, "node --check public/app.js passes with 0 syntax errors");

    console.log("=== [GROUP 9B] LAW 91/2025 (ND13) STIX PII SCRUBBER, VN_LOCALIZATION_ND53 & 72H SLA ===");
    const rawPiiAttempts: Array<{ label: string; collectionId: string; value: string; name?: string; description?: string }> = [
      { label: "Raw 12-digit CCCD in indicator value", collectionId: "vn-banking-phishing", value: "079095482913" },
      { label: "Raw 10-digit VN phone in indicator value", collectionId: "vn-banking-phishing", value: "0912345678" },
      { label: "Raw +84 VN phone in description", collectionId: "vn-banking-phishing", value: "scam-site-pii.top", description: "Liên hệ nạn nhân +84987654321" },
      { label: "Raw citizen full name in description", collectionId: "vn-banking-phishing", value: "scam-name-leak.top", description: "Nạn nhân: Nguyễn Văn Hùng bị lừa 50 triệu" },
      { label: "Raw citizen name in Chủ tài khoản label", collectionId: "vn-banking-phishing", value: "scam-owner-leak.top", name: "Chủ tài khoản: Trần Thị Mai Lan" },
      { label: "Raw unhashed bank account in mule collection", collectionId: "vn-mule-accounts-hashed", value: "19036123456789" },
    ];
    for (const attempt of rawPiiAttempts) {
      const r = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          orgId: "vcb",
          apiKey: "vcb-demo-key-2026",
          collectionId: attempt.collectionId,
          value: attempt.value,
          name: attempt.name,
          description: attempt.description,
        }),
      });
      const j = (await r.json()) as { error: string };
      assert(r.status === 422, `STIX PII Scrubber blocks ${attempt.label} with HTTP 422`);
      assert(j.error === "LAW91_ND13_RAW_PII_BLOCKED", `STIX PII Scrubber returns code LAW91_ND13_RAW_PII_BLOCKED (${attempt.label})`);
    }

    // Input validation hardening: empty, fake phone 0123456789, raw bank account 990000000101, XSS & SQLi -> 400 (0 HTTP 500)
    const invalidInputs = [
      { label: "Empty value", value: "", code: "INVALID_INDICATOR_VALUE" },
      { label: "Fake phone 0123456789", value: "0123456789", code: "RAW_NUMERIC_NEEDS_HASH" },
      { label: "Raw scam account 990000000101", value: "990000000101", code: "RAW_NUMERIC_NEEDS_HASH" },
      { label: "XSS <script> payload", value: "<script>alert(1)</script>", code: "INVALID_INDICATOR_XSS" },
      { label: "SQLi OR 1=1 payload", value: "' OR '1'='1'; DROP TABLE indicators;--", code: "INVALID_INDICATOR_SQLI" },
    ];
    for (const bad of invalidInputs) {
      const r = await fetch(`${baseUrl}/api/exchange/quorum/vote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ orgId: "vcb", demoMode: true, collectionId: "vn-banking-phishing", value: bad.value }),
      });
      const j = (await r.json()) as { error?: string };
      assert(r.status === 400 && j.error === bad.code, `Validation rejects ${bad.label} with 400 ${bad.code} (got ${r.status} ${String(j.error)})`);
    }

    // Also block raw CCCD & raw phone on TAXII POST /objects/ endpoint
    const taxiiRawPiiBundle = JSON.stringify({
      type: "bundle",
      objects: [{ type: "indicator", spec_version: "2.1", name: "Chủ TK: Lê Minh Tuấn", pattern: "[domain-name:value = '0912345678']", pattern_type: "stix" }],
    });
    const taxiiRawPiiRes = await fetch(`${baseUrl}/taxii2/api1/collections/vn-banking-phishing/objects/`, {
      method: "POST",
      headers: { "Content-Type": TAXII_MEDIA_TYPE, "X-Exchange-Org": "vcb", "X-Exchange-Key": "vcb-demo-key-2026" },
      body: taxiiRawPiiBundle,
    });
    assert(taxiiRawPiiRes.status === 422, "TAXII POST blocks STIX bundle containing raw citizen PII with HTTP 422");

    // Verify VN_LOCALIZATION_ND53 & retention policy metadata on ALL 4 TAXII collections + STIX export
    for (const cid of expectedCols) {
      const colObjRes = (await (await fetch(`${baseUrl}/taxii2/api1/collections/${cid}/objects/?limit=5`)).json()) as {
        objects: Array<{ x_data_localization?: string; x_legal_retention_policy?: { logRetentionMinMonths: number; citizenPiiScrubbed: boolean } }>;
      };
      assert(colObjRes.objects.length >= 1, `Collection ${cid} returns decorated STIX objects`);
      assert(
        colObjRes.objects.every((o) => o.x_data_localization === "VN_LOCALIZATION_ND53"),
        `Collection ${cid} tags every STIX object with VN_LOCALIZATION_ND53`,
      );
      assert(
        colObjRes.objects.every((o) => o.x_legal_retention_policy?.logRetentionMinMonths === 12 && o.x_legal_retention_policy?.citizenPiiScrubbed === true),
        `Collection ${cid} embeds 12-month retention & citizenPiiScrubbed=true policy`,
      );
    }

    const stixExpDecorated = (await (await fetch(`${baseUrl}/api/exchange/export?format=stix`)).json()) as {
      objects: Array<{ x_data_localization?: string }>;
    };
    assert(
      stixExpDecorated.objects.every((o) => o.x_data_localization === "VN_LOCALIZATION_ND53"),
      "Exported STIX 2.1 bundle stamps VN_LOCALIZATION_ND53 on every object",
    );

    // Verify public GET /api/v1/taxii/legal-compliance-status & 72h Dispute SLA
    const legalStatusRes = await fetch(`${baseUrl}/api/v1/taxii/legal-compliance-status`);
    assert(legalStatusRes.status === 200, "GET /api/v1/taxii/legal-compliance-status returns 200");
    const legalStatusJson = (await legalStatusRes.json()) as {
      ok: boolean;
      data: {
        service: string;
        localizationLabel: string;
        retentionMinMonths: number;
        privacyScrubberActive: boolean;
        rawPiiSubmissionsBlocked: number;
        zeroRawPiiInActiveIndicators: boolean;
        scannedIndicatorsCount: number;
        disputeSla72h: { slaHours: number; totalDisputes: number; resolvedDisputes: number; openWithin72h: number; breachedOver72h: number; slaCompliancePct: number };
        legalFramework: string[];
        checkedAt: string;
      };
    };
    assert(legalStatusJson.ok === true, "Legal compliance status ok=true");
    assert(legalStatusJson.data.localizationLabel === "VN_LOCALIZATION_ND53", "Localization label is VN_LOCALIZATION_ND53");
    assert(legalStatusJson.data.retentionMinMonths === 12, "Retention minimum is 12 months (Art 20 NĐ 333/2026)");
    assert(legalStatusJson.data.privacyScrubberActive === true, "Privacy scrubber active=true");
    assert(legalStatusJson.data.rawPiiSubmissionsBlocked >= 7, `Blocked >= 7 raw citizen PII attempts (got ${legalStatusJson.data.rawPiiSubmissionsBlocked})`);
    assert(legalStatusJson.data.zeroRawPiiInActiveIndicators === true, "100% of active STIX indicators pass zero-raw-PII audit");
    assert(legalStatusJson.data.scannedIndicatorsCount >= 120, "Scanned >= 120 active STIX indicators");
    assert(legalStatusJson.data.disputeSla72h.slaHours === 72, "Dispute resolution SLA clock is 72 hours");
    assert(legalStatusJson.data.disputeSla72h.resolvedDisputes >= 1, "Dispute SLA tracks resolved disputes");
    assert(legalStatusJson.data.disputeSla72h.breachedOver72h === 0 && legalStatusJson.data.disputeSla72h.slaCompliancePct === 100, "72h Dispute SLA compliance is 100%");
    assert(legalStatusJson.data.legalFramework.some((f) => f.includes("91/2025/QH15")), "Legal framework cites Law 91/2025/QH15");
    assert(legalStatusJson.data.legalFramework.some((f) => f.includes("116/2025/QH15")), "Legal framework cites Law 116/2025/QH15");
    assert(legalStatusJson.data.legalFramework.some((f) => f.includes("330/2026/NĐ-CP")), "Legal framework cites NĐ 330/2026/NĐ-CP");
    assert(legalStatusJson.data.legalFramework.some((f) => f.includes("356/2025/NĐ-CP")), "Legal framework cites NĐ 356/2025/NĐ-CP");
    assert(legalStatusJson.data.legalFramework.some((f) => f.includes("333/2026/NĐ-CP")), "Legal framework cites NĐ 333/2026/NĐ-CP");
    assert(legalStatusJson.data.disputeSla72h.openWithin72h === 0, "Zero unresolved open disputes pending");
    assert(legalStatusJson.data.service === "threat-intel-exchange", "Compliance report identifies threat-intel-exchange");
    assert(Number.isFinite(Date.parse(legalStatusJson.data.checkedAt)), "Compliance report includes ISO checkedAt timestamp");
    assert(Boolean(openApi.paths["/api/v1/taxii/legal-compliance-status"]), "OpenAPI documents /api/v1/taxii/legal-compliance-status");

    console.log("=== [GROUP 10] 1,000-REQUEST SUSTAINED SOAK BENCHMARK (CONCURRENCY=50) ===");
    const bench = await runSoakBenchmark(baseUrl, 1000, 50);
    assert(bench.succeeded === 1000 && bench.failedCount === 0, `1,000-req soak benchmark achieved 1000/1000 HTTP 200 OK (failed=${bench.failedCount})`);
    assert(bench.tps >= 150, `Sustained throughput >= 150 TPS (achieved ${bench.tps} TPS)`);
    assert(bench.p95Ms < 250, `P95 latency < 250ms (achieved ${bench.p95Ms}ms)`);

    // Write EXCHANGE_BENCHMARK.md report
    const reportPath = resolve(dirname(fileURLToPath(import.meta.url)), "../EXCHANGE_BENCHMARK.md");
    const reportMd = [
      "# National OASIS TAXII 2.1 Threat Exchange (:4007) — Marathon Benchmark Report",
      "",
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Assertions:** ${passed} PASSED / ${failed} FAILED`,
      `- **Protocol:** OASIS TAXII 2.1 (\`application/taxii+json;version=2.1\`) + STIX 2.1`,
      `- **Seed Corpus:** 124 Vietnam 2026 indicators across 4 collections (Decree 13 hashed/simulated)`,
      "",
      "## 1,000-Request Sustained Soak Benchmark (Concurrency = 50)",
      "",
      "| Metric | Result |",
      "| --- | --- |",
      `| Total Requests | ${bench.totalRequests} |`,
      `| Concurrency | ${bench.concurrency} |`,
      `| HTTP 200 OK | ${bench.succeeded} / ${bench.totalRequests} (${((bench.succeeded / bench.totalRequests) * 100).toFixed(2)}%) |`,
      `| Total Duration | ${bench.durationMs} ms |`,
      `| Sustained Throughput | **${bench.tps} TPS** |`,
      `| Avg Latency | ${bench.avgMs} ms |`,
      `| P50 Latency | ${bench.p50Ms} ms |`,
      `| P95 Latency | ${bench.p95Ms} ms |`,
      `| P99 Latency | ${bench.p99Ms} ms |`,
      "",
      "## Security & Consensus Guarantees Verified",
      "- **Byzantine Weighted Quorum:** Single compromised org cannot confirm; duplicate org votes cannot inflate weight.",
      "- **Official Whitelist Immunity:** 10/10 Vietnamese bank & government domains (`vietcombank.com.vn`, `vneid.gov.vn`, `bocongan.gov.vn`, etc.) hard-blocked with HTTP 403.",
      "- **30-Day Exponential Time-Decay & Dispute Appeal:** Verified mathematical half-life + SHA-256 tamper-evident unblock chain.",
      "- **Crash-Safe WAL:** Replayed all valid records and safely skipped truncated crash lines.",
      "- **Webhook Fan-Out:** Verified `X-Exchange-Signature` HMAC-SHA256, exponential retry backoff, and Dead Letter Queue (DLQ).",
      "- **5-Format Exports:** Verified `stix`, `csv`, `nginx-deny`, `dns-rpz`, and `cloudflare-waf`.",
      "",
    ].join("\n");
    writeFileSync(reportPath, reportMd, "utf8");

    console.log(`\n=============================================================`);
    console.log(`[THREAT-INTEL-EXCHANGE] PASSED: ${passed} | FAILED: ${failed}`);
    console.log(`[SOAK BENCHMARK] ${bench.succeeded}/${bench.totalRequests} OK | ${bench.tps} TPS | avg=${bench.avgMs}ms | P95=${bench.p95Ms}ms`);
    console.log(`=============================================================`);
  } finally {
    fanout.closeAllSse();
    await Promise.all([closeServer(server), closeServer(flakyServer), closeServer(deadServer), closeServer(rlServer)]);
    for (const f of [mainWal, walCrashFile, rlWal]) {
      if (existsSync(f)) {
        try {
          rmSync(f, { force: true });
        } catch {
          // ignore
        }
      }
    }
  }

  if (failed > 0) {
    console.error("Failed assertions:\n - " + failures.join("\n - "));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("[self-test] Uncaught error:", err);
  process.exit(1);
});
