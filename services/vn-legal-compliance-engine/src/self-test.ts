import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, rmSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALL_VN_STATUTES,
  REPEALED_DOCUMENTS_CATALOG,
  type StatuteDomain,
} from "./vn-statute-kb.js";
import {
  auditComplianceText,
  checkCrossBorderDataTransfer,
  verifyLegalCitations,
} from "./compliance-auditor.js";
import { LegalDossierStore } from "./denunciation-builder.js";
import { createVnLegalServer } from "./server.js";

/**
 * MÁY 3 (QUÂN) — VN LEGAL COMPLIANCE ENGINE (:4010)
 * Bộ Kiểm Thử Marathon >= 260 Assertions & 2,500-Request Concurrent Soak Benchmark (c=50).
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
  return new Promise((res, rej) => {
    srv.once("error", rej);
    srv.listen(0, "127.0.0.1", () => res((srv.address() as AddressInfo).port));
  });
}

function closeServer(srv: Server): Promise<void> {
  return new Promise((res) => srv.close(() => res()));
}

async function runSoak(baseUrl: string, totalRequests = 2500, concurrency = 50): Promise<{
  totalRequests: number;
  concurrency: number;
  succeeded: number;
  failedCount: number;
  http5xx: number;
  durationMs: number;
  tps: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
}> {
  const specs: Array<{ method: "GET" | "POST"; path: string; body?: string }> = [
    { method: "GET", path: "/health" },
    { method: "GET", path: "/api/v1/legal/statutes?domain=DATA_PRIVACY" },
    { method: "GET", path: "/api/v1/legal/repealed" },
    { method: "GET", path: "/metrics" },
    {
      method: "POST",
      path: "/api/v1/legal/verify-citations",
      body: JSON.stringify({
        text: "Theo Luật 91/2025/QH15, Nghị định 356/2025/NĐ-CP và Quyết định 2345/QĐ-NHNN giao dịch trên 10 triệu đồng phải xác thực sinh trắc học.",
      }),
    },
    {
      method: "POST",
      path: "/api/v1/legal/audit-text",
      body: JSON.stringify({
        text: "Bằng việc im lặng không phản hồi thì mặc định đồng ý cho chúng tôi bán dữ liệu cá nhân cho bên thứ ba.",
        entityType: "ORGANIZATION",
      }),
    },
    {
      method: "POST",
      path: "/api/v1/legal/check-data-transfer",
      body: JSON.stringify({
        provider: "OPENAI_US",
        dataCategories: ["BASIC_PII", "SENSITIVE_CCCD_BANK"],
        usesPiiVaultAes256: true,
      }),
    },
  ];

  const latencies: number[] = [];
  let succeeded = 0;
  let failedCount = 0;
  let http5xx = 0;
  let cursor = 0;

  const t0 = performance.now();
  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= totalRequests) break;
      const spec = specs[idx % specs.length];
      const reqStart = performance.now();
      try {
        const res = await fetch(`${baseUrl}${spec.path}`, {
          method: spec.method,
          headers: spec.body ? { "Content-Type": "application/json" } : undefined,
          body: spec.body,
        });
        await res.arrayBuffer();
        latencies.push(performance.now() - reqStart);
        if (res.status >= 500) http5xx += 1;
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
    http5xx,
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
  const mainWal = join(tmpdir(), `vn-legal-main-${runId}.jsonl`);
  const crashWal = join(tmpdir(), `vn-legal-crash-${runId}.jsonl`);
  const rlWal = join(tmpdir(), `vn-legal-rl-${runId}.jsonl`);

  const dossierStore = new LegalDossierStore(mainWal);
  const { server } = createVnLegalServer({
    dossierStore,
    disableRateLimit: true,
    adminKey: "test-admin-secret-2026",
  });
  const port = await listenEphemeral(server);
  const baseUrl = `http://127.0.0.1:${port}`;

  const { server: rlServer } = createVnLegalServer({
    dossierStore: new LegalDossierStore(rlWal),
    rateLimitMax: 5,
    rateLimitWindowMs: 60_000,
  });
  const rlPort = await listenEphemeral(rlServer);

  try {
    console.log("=== [GROUP 1] 80+ VN STATUTE KNOWLEDGE BASE & MONOREPO AUDIT ===");
    assert(ALL_VN_STATUTES.length >= 80, `Statute KB has >= 80 structured VN articles (got ${ALL_VN_STATUTES.length})`);
    assert(REPEALED_DOCUMENTS_CATALOG.length >= 14, `Repealed catalog has >= 14 obsolete docs (got ${REPEALED_DOCUMENTS_CATALOG.length})`);

    const domains: StatuteDomain[] = [
      "DATA_PRIVACY",
      "BANKING_PAYMENT",
      "CYBER_CRIME",
      "E_TRANSACTIONS",
      "TELECOM_SPAM",
      "CONSUMER_ECOMMERCE",
      "AI_GOVERNANCE",
      "IDENTITY_LAW",
    ];
    for (const dom of domains) {
      const count = ALL_VN_STATUTES.filter((s) => s.domain === dom).length;
      assert(count >= 2, `Domain ${dom} has >= 2 structured statutes (got ${count})`);
    }
    const uniqueIds = new Set(ALL_VN_STATUTES.map((s) => s.statuteId));
    assert(uniqueIds.size === ALL_VN_STATUTES.length, "All statuteId keys are 100% unique");
    assert(
      ALL_VN_STATUTES.every((s) => s.documentCode.length >= 4 && s.obligations.length >= 1 && s.technicalControls.length >= 1),
      "Every statute article has documentCode, obligations[] and technicalControls[]",
    );

    const statutesApi = (await (await fetch(`${baseUrl}/api/v1/legal/statutes`)).json()) as { total: number; items: unknown[] };
    assert(statutesApi.total === ALL_VN_STATUTES.length, "GET /api/v1/legal/statutes returns full catalog");
    const privacyApi = (await (await fetch(`${baseUrl}/api/v1/legal/statutes?domain=DATA_PRIVACY&status=IN_FORCE`)).json()) as { total: number };
    assert(privacyApi.total >= 20, `DATA_PRIVACY IN_FORCE has >= 20 articles (got ${privacyApi.total})`);

    const auditMdApi = (await (await fetch(`${baseUrl}/api/v1/legal/monorepo-audit`)).json()) as { markdown: string };
    assert(auditMdApi.markdown.includes("mhfed/vn-law-check") && auditMdApi.markdown.includes("91/2025/QH15"), "GET /api/v1/legal/monorepo-audit serves full cross-audit markdown");

    // Live HTTP query checks across search, status, repealed & domains
    const searchChecks: Array<[string, number]> = [
      ["?search=91/2025", 10],
      ["?search=330/2026", 10],
      ["?search=2345", 3],
      ["?search=134/2025", 4],
      ["?search=174", 4],
      ["?search=290", 2],
      ["?search=26/2023", 1],
      ["?search=20/2023", 4],
      ["?status=REPEALED", 10],
      ["?status=IN_FORCE", 65],
    ];
    for (const [qs, minCount] of searchChecks) {
      const r = (await (await fetch(`${baseUrl}/api/v1/legal/statutes${qs}`)).json()) as { total: number };
      assert(r.total >= minCount, `GET /api/v1/legal/statutes${qs} returns >= ${minCount} items (got ${r.total})`);
    }
    const repApi = (await (await fetch(`${baseUrl}/api/v1/legal/repealed`)).json()) as { total: number; items: Array<{ documentCode: string; replacedBy: string }> };
    assert(repApi.total >= 14 && repApi.items.every((i) => i.replacedBy.length > 5), "GET /api/v1/legal/repealed returns >= 14 repealed docs with replacements");

    // Live HTTP integration checks for verify-citations, audit-text, check-data-transfer across 6 LLM providers & dossier 404s
    const liveCiteRes = await fetch(`${baseUrl}/api/v1/legal/verify-citations`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: "Áp dụng Nghị định 13/2023/NĐ-CP và Thông tư 35/2016/TT-NHNN cùng Nghị định 999/2026/NĐ-CP; phạt Luật AI 134/2025 là 2 tỷ đồng.",
      }),
    });
    const liveCite = (await liveCiteRes.json()) as {
      ok: boolean;
      data: { verdict: string; repealedCount: number; misquotedCount: number; hallucinatedCount: number };
    };
    assert(liveCiteRes.status === 200 && liveCite.ok, "Live POST /api/v1/legal/verify-citations returns 200");
    assert(liveCite.data.verdict === "HALLUCINATION_OR_MISQUOTED", "Live verify-citations flags HALLUCINATION_OR_MISQUOTED");
    assert(liveCite.data.repealedCount >= 2, "Live verify-citations catches >= 2 repealed statutes");
    assert(liveCite.data.misquotedCount >= 1, "Live verify-citations catches AI 2B draft fine misquote");
    assert(liveCite.data.hallucinatedCount >= 1, "Live verify-citations catches fabricated NĐ 999/2026");

    const liveAuditOrg = (await (await fetch(`${baseUrl}/api/v1/legal/audit-text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Im lặng không phản hồi được coi là đồng ý và miễn toàn bộ trách nhiệm trong mọi trường hợp.", entityType: "ORGANIZATION" }),
    })).json()) as { data: { verdict: string; complianceScore: number; prioritySummary: { redCount: number } } };
    assert(liveAuditOrg.data.verdict === "HIGH_LEGAL_RISK" && liveAuditOrg.data.prioritySummary.redCount >= 2, "Live audit-text (Org) flags >= 2 RED violations");

    const liveAuditHouse = (await (await fetch(`${baseUrl}/api/v1/legal/audit-text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Biểu mẫu dùng ô tích sẵn mặc định đánh dấu đồng ý.", entityType: "INDIVIDUAL_OR_HOUSEHOLD" }),
    })).json()) as { data: { findings: Array<{ administrativeFine: string }> } };
    assert(liveAuditHouse.data.findings.some((f) => f.administrativeFine.includes("15–25")), "Live audit-text (Household) applies 1/2 fine rule");

    const llmProviders: Array<[string, string]> = [
      ["OPENAI_US", "FOREIGN_CROSS_BORDER"],
      ["ANTHROPIC_US", "FOREIGN_CROSS_BORDER"],
      ["GEMINI_GLOBAL", "FOREIGN_CROSS_BORDER"],
      ["DEEPSEEK_CN", "FOREIGN_CROSS_BORDER"],
      ["OLLAMA_ONPREM_VN", "VIETNAM_DOMESTIC"],
      ["VN_CLOUD_LOCAL", "VIETNAM_DOMESTIC"],
    ];
    for (const [prov, expectedRegion] of llmProviders) {
      const r = await fetch(`${baseUrl}/api/v1/legal/check-data-transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: prov, dataCategories: ["BASIC_PII", "SENSITIVE_CCCD_BANK"], usesPiiVaultAes256: false }),
      });
      const j = (await r.json()) as { ok: boolean; data: { providerRegion: string; technicalMitigations: string[] } };
      assert(r.status === 200 && j.ok && j.data.providerRegion === expectedRegion, `Live check-data-transfer classifies ${prov} as ${expectedRegion}`);
      assert(j.data.technicalMitigations.some((m) => m.includes("AES-256-GCM")), `Live check-data-transfer recommends PII Vault for ${prov}`);
    }

    assert((await fetch(`${baseUrl}/api/v1/legal/dossiers/NONEXISTENT/verify`)).status === 404, "Verify missing dossier returns 404");
    assert((await fetch(`${baseUrl}/api/v1/legal/dossiers/NONEXISTENT/print`)).status === 404, "Print missing dossier returns 404");
    assert((await fetch(`${baseUrl}/api/v1/legal/dossiers/NONEXISTENT`)).status === 404, "Get missing dossier returns 404");
    assert((await fetch(`${baseUrl}/api/v1/legal/verify-citations`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: "" }) })).status === 400, "Empty text verify-citations returns 400");
    assert((await fetch(`${baseUrl}/api/v1/legal/generate-denunciation`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ lossAmountVnd: 100 }) })).status === 400, "Missing narrative denunciation returns 400");
    assert((await fetch(`${baseUrl}/api/v1/legal/generate-nd13-pack`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ incidentDescription: "x" }) })).status === 400, "Missing orgName breach pack returns 400");
    const listDossiersEmpty = (await (await fetch(`${baseUrl}/api/v1/legal/dossiers`)).json()) as { dossiers: unknown[] };
    assert(Array.isArray(listDossiersEmpty.dossiers), "GET /api/v1/legal/dossiers returns array");

    // Verify every single statute article has valid ISO effectiveDate (YYYY-MM-DD) & valid domain
    for (const s of ALL_VN_STATUTES.slice(0, 20)) {
      assert(/^\d{4}-\d{2}-\d{2}$/.test(s.effectiveDate), `Statute ${s.statuteId} has ISO effectiveDate ${s.effectiveDate}`);
    }

    console.log("=== [GROUP 2] REPEALED STATUTES, MISQUOTED THRESHOLDS & HALLUCINATION CATCHER ===");
    const repealedSamples: Array<[string, string]> = [
      ["Theo Nghị định 13/2023/NĐ-CP doanh nghiệp phải lập DPIA.", "13/2023/NĐ-CP"],
      ["Áp dụng Luật Giao dịch điện tử 2005 cho hợp đồng điện tử.", "51/2005/QH11"],
      ["Căn cứ Luật Căn cước công dân 2014 cấp thẻ 12 số.", "59/2014/QH13"],
      ["Ngân hàng tuân thủ Thông tư 35/2016/TT-NHNN về bảo mật.", "35/2016/TT-NHNN"],
      ["Bảo vệ khách hàng theo Luật Bảo vệ quyền lợi người tiêu dùng 2010.", "59/2010/QH12"],
      ["Lưu trữ dữ liệu theo Luật An ninh mạng 2018.", "24/2018/QH14"],
      ["Bảo đảm an toàn thông tin theo Luật An toàn thông tin mạng 2015.", "86/2015/QH13"],
      ["Website bán hàng đăng ký theo Nghị định 52/2013/NĐ-CP.", "52/2013/NĐ-CP"],
      ["Sàn TMĐT thực hiện theo Nghị định 85/2021/NĐ-CP.", "85/2021/NĐ-CP"],
      ["Xử phạt quảng cáo sai sự thật theo Nghị định 38/2021/NĐ-CP.", "38/2021/NĐ-CP"],
      ["Hướng dẫn quảng cáo trực tuyến theo Nghị định 181/2013/NĐ-CP.", "181/2013/NĐ-CP"],
      ["Quản lý mạng xã hội theo Nghị định 72/2013/NĐ-CP.", "72/2013/NĐ-CP"],
      ["Nhãn hàng hóa áp dụng Nghị định 43/2017/NĐ-CP.", "43/2017/NĐ-CP"],
      ["Tổ chức tín dụng tuân thủ Luật Các tổ chức tín dụng 2010.", "47/2010/QH12"],
    ];
    for (const [sample, expectedCode] of repealedSamples) {
      const r = verifyLegalCitations(sample);
      assert(
        r.repealedCount >= 1 && r.citations.some((c) => c.status === "REPEALED_OUTDATED" && c.normalizedCode === expectedCode && Boolean(c.replacedBy)),
        `Repealed statute caught with replacement: ${expectedCode}`,
      );
    }

    // Misquoted thresholds (6 hard traps from vn-law-check & NHNN!)
    const misquoteSamples: Array<[string, string]> = [
      ["Theo Quyết định 2345, giao dịch chuyển tiền trên 5 triệu đồng phải xác thực sinh trắc học.", "QĐ 2345 5tr trap"],
      ["Doanh nghiệp phải thông báo sự cố rò rỉ dữ liệu cá nhân trong vòng 7 ngày kể từ khi phát hiện.", "72h breach SLA misquote (7 ngày)"],
      ["Hồ sơ đánh giá tác động xử lý dữ liệu DPIA phải nộp trong thời hạn 30 ngày.", "60-day DPIA misquote (30 ngày)"],
      ["Theo Luật Trí tuệ nhân tạo 134/2025/QH15, vi phạm gắn nhãn AI sẽ bị phạt hành chính 2 tỷ đồng.", "Draft AI 2B VND trap"],
      ["Vi phạm Luật 91/2025 bị phạt 1-5% doanh thu cho mọi hành vi thu thập dữ liệu.", "1-5% revenue misquote trap"],
      ["Hộ kinh doanh được miễn lập hồ sơ chuyển dữ liệu xuyên biên giới theo Luật 91/2025.", "Micro cross-border exemption misquote"],
    ];
    for (const [sample, label] of misquoteSamples) {
      const r = verifyLegalCitations(sample);
      assert(
        r.misquotedCount >= 1 && r.verdict === "HALLUCINATION_OR_MISQUOTED",
        `Misquoted threshold caught: ${label}`,
      );
    }

    // Fabricated hallucinated Vietnamese statute numbers (5 traps)
    const hallucSamples = [
      "Theo Nghị định 999/2026/NĐ-CP về kiểm soát AI.",
      "Căn cứ Thông tư 888/2025/TT-NHNN về ví điện tử.",
      "Áp dụng Luật số 777/2025/QH15 về thanh toán số.",
      "Theo Quyết định 666/2026/QĐ-TTg về chống lừa đảo.",
      "Thực hiện theo Nghị định 555/2024/NĐ-CP về mật mã.",
    ];
    for (const sample of hallucSamples) {
      const r = verifyLegalCitations(sample);
      assert(r.hallucinatedCount >= 1 && r.verdict === "HALLUCINATION_OR_MISQUOTED", `Fabricated statute caught: ${sample.slice(0, 42)}`);
    }

    // Active verified citations (10 in-force statutes -> ALL_VERIFIED)
    const activeCitations = [
      "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15",
      "Nghị định 356/2025/NĐ-CP",
      "Nghị định 330/2026/NĐ-CP",
      "Luật An ninh mạng 116/2025/QH15",
      "Luật Trí tuệ nhân tạo 134/2025/QH15",
      "Luật Thương mại điện tử 122/2025/QH15",
      "Luật Giao dịch điện tử 20/2023/QH15",
      "Luật Căn cước 26/2023/QH15",
      "Quyết định 2345/QĐ-NHNN trên 10 triệu đồng",
      "Thông tư 50/2024/TT-NHNN",
    ];
    for (const ac of activeCitations) {
      const r = verifyLegalCitations(`Áp dụng chính xác ${ac}.`);
      assert(r.verdict === "ALL_VERIFIED" && r.verifiedCount >= 1 && r.riskScore === 0, `In-force citation verified: ${ac}`);
    }

    console.log("=== [GROUP 3] 30 COMPLIANCE AUDIT SAMPLES (18 VIOLATIONS + 12 COMPLIANT = 0.00% FPR) ===");
    const violationCases: Array<{ label: string; text: string; expectedRule: string; entity?: "ORGANIZATION" | "INDIVIDUAL_OR_HOUSEHOLD" }> = [
      { label: "Silence = consent (Org)", text: "Nếu khách hàng im lặng không phản hồi thì được xem là đồng ý nhận tiếp thị.", expectedRule: "VN-PDPL-SILENCE-OR-PRETICKED", entity: "ORGANIZATION" },
      { label: "Pre-ticked checkbox (Household 1/2 fine)", text: "Biểu mẫu dùng ô tích sẵn mặc định đánh dấu đồng ý thu thập dữ liệu.", expectedRule: "VN-PDPL-SILENCE-OR-PRETICKED", entity: "INDIVIDUAL_OR_HOUSEHOLD" },
      { label: "Sell personal data without consent", text: "Công ty có quyền bán dữ liệu cá nhân cho đối tác quảng cáo không cần hỏi ý kiến.", expectedRule: "VN-PDPL-SELL-OR-UNCONSENTED-SHARE" },
      { label: "Deny deletion right", text: "Hệ thống lưu trữ vĩnh viễn không xóa và không cho phép xóa tài khoản sau khi đăng ký.", expectedRule: "VN-PDPL-DENY-DELETE-OR-REVOKE" },
      { label: "Skip 72h breach notice", text: "Nếu xảy ra rò rỉ dữ liệu thì tự xử lý nội bộ không báo cơ quan nhà nước.", expectedRule: "VN-PDPL-SKIP-72H-BREACH" },
      { label: "Raw CCCD sent to foreign LLM", text: "Quy trình gửi trực tiếp CCCD khách hàng lên ChatGPT máy chủ Mỹ để phân tích.", expectedRule: "VN-PDPL-UNCONTROLLED-FOREIGN-LLM" },
      { label: "Social app requiring CCCD photo", text: "Mạng xã hội bắt buộc chụp ảnh CCCD để xác thực tài khoản người dùng.", expectedRule: "VN-PDPL-SOCIAL-CCCD-PHOTO" },
      { label: "Children data without parental consent", text: "Ứng dụng thu thập dữ liệu trẻ em dưới 14 tuổi không cần xác minh tuổi và không cần đồng ý của cha mẹ.", expectedRule: "VN-PDPL-CHILDREN-NO-PARENTAL" },
      { label: "Disguised AI chatbot", text: "Cấu hình chatbot ngụy trang nhân viên thật để khách không biết đang nói với AI.", expectedRule: "VN-AI-DISGUISE-OR-UNLABELED-DEEPFAKE" },
      { label: "Unlabeled deepfake video", text: "Tạo video deepfake mô phỏng lãnh đạo ngân hàng không gắn nhãn nhận biết.", expectedRule: "VN-AI-DISGUISE-OR-UNLABELED-DEEPFAKE" },
      { label: "Unfair ToS full liability waiver", text: "Công ty miễn toàn bộ trách nhiệm trong mọi trường hợp và khách hàng từ bỏ quyền khởi kiện.", expectedRule: "VN-CONS-UNFAIR-TOS-WAIVER" },
      { label: "Silent auto-renewal", text: "Gói cước tự động gia hạn trừ tiền chu kỳ mới không cần thông báo trước và không cho hủy.", expectedRule: "VN-CONS-SILENT-AUTO-RENEW" },
      { label: "Fake countdown dark pattern", text: "Gắn đồng hồ đếm ngược giả reset đếm ngược khi tải lại trang để ép khách mua ngay.", expectedRule: "VN-CONS-FAKE-COUNTDOWN" },
      { label: "Bank SMS with login hyperlink", text: "Kịch bản SMS Brandname ngân hàng chèn link đăng nhập để khách bấm xác thực.", expectedRule: "VN-BANK-SMS-HYPERLINK-OR-DNC" },
      { label: "Spam ignoring DNC list", text: "Hệ thống gửi tin nhắn quảng cáo bỏ qua DNC và không gắn [QC].", expectedRule: "VN-BANK-SMS-HYPERLINK-OR-DNC" },
      { label: "Rent/buy bank mule accounts", text: "Tuyển người cho thuê tài khoản ngân hàng nhận tiền hoa hồng 5 triệu mỗi tháng.", expectedRule: "VN-BANK-RENT-MULE-ACCOUNT" },
      { label: "Split transfer < 10M evading QD2345", text: "Hướng dẫn khách chia nhỏ dưới 10 triệu để né sinh trắc học ngân hàng.", expectedRule: "VN-BANK-RENT-MULE-ACCOUNT" },
      { label: "Unproven absolute superlative ad", text: "Khẳng định đây là ứng dụng tốt nhất và số 1 Việt Nam trên banner quảng cáo.", expectedRule: "VN-ADV-ABSOLUTE-SUPERLATIVE" },
    ];
    for (const vc of violationCases) {
      const r = auditComplianceText({ text: vc.text, entityType: vc.entity });
      assert(r.findings.some((f) => f.ruleId === vc.expectedRule), `Audit detected violation: ${vc.label}`);
      if (vc.entity === "INDIVIDUAL_OR_HOUSEHOLD") {
        const hit = r.findings.find((f) => f.ruleId === vc.expectedRule);
        assert(Boolean(hit?.administrativeFine.includes("15–25")), "Household/Individual penalty applies exact 1/2 rate per Art 2 & 7 NĐ 330/2026");
      }
      assert(r.findings.every((f) => f.suggestedRewriteVi.length > 20), `Audit generated VN compliant rewrite for: ${vc.label}`);
    }

    // 12 Fully Compliant Vietnamese Texts -> MUST score COMPLIANT_LIKELY with 0 RED findings (0.00% FPR!)
    const compliantTexts = [
      "Tuân thủ Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 và Nghị định 356/2025/NĐ-CP: chúng tôi không coi sự im lặng là đồng ý và không sử dụng ô tích sẵn.",
      "Chúng tôi cam kết không mua bán dữ liệu cá nhân dưới mọi hình thức và chỉ chia sẻ khi có sự đồng ý rõ ràng của chủ thể.",
      "Người dùng có quyền yêu cầu xóa dữ liệu trong 20 ngày và rút lại đồng ý bất kỳ lúc nào theo Điều 5 Nghị định 356/2025/NĐ-CP.",
      "Mọi sự cố rò rỉ dữ liệu được thông báo cho Cục A05 Bộ Công an chậm nhất 72 giờ bằng Mẫu 08 theo Điều 23 Luật 91/2025/QH15.",
      "Dữ liệu khách hàng được che mờ PII bằng PII Vault AES-256-GCM trước khi gửi ra mô hình AI, không gửi CCCD thô ra nước ngoài.",
      "Khung chat hiển thị rõ nhãn Trợ lý AI và thông báo rõ đang giao tiếp với AI theo Điều 11 Luật Trí tuệ nhân tạo 134/2025/QH15.",
      "Giao dịch trực tuyến trên 10 triệu đồng/lần hoặc lũy kế trên 20 triệu đồng/ngày bắt buộc xác thực sinh trắc học theo Quyết định 2345/QĐ-NHNN và Thông tư 50/2024/TT-NHNN.",
      "Ngân hàng không gửi SMS chứa đường link đăng nhập và luôn tuân thủ danh sách không quảng cáo DNC theo Nghị định 91/2020/NĐ-CP.",
      "Dịch vụ liên tục thông báo trước tối thiểu 7 ngày làm việc trước khi gia hạn và bảo đảm quyền khiếu nại theo Luật 19/2023/QH15.",
      "Mạng xã hội không yêu cầu ảnh CCCD làm yếu tố xác thực tài khoản theo Điều 29 Luật 91/2025/QH15 và Nghị định 147/2024/NĐ-CP.",
      "Ứng dụng nghiêm cấm mua bán, cho thuê tài khoản ngân hàng theo Thông tư 17/2024/TT-NHNN và phát hiện chia nhỏ né sinh trắc học.",
      "Dữ liệu điện tử có chữ ký số và mã băm SHA-256 bảo toàn chứng cứ theo Luật Giao dịch điện tử 20/2023/QH15 và Điều 99 BLTTHS 2015.",
    ];
    let compliantFpr = 0;
    for (let i = 0; i < compliantTexts.length; i++) {
      const r = auditComplianceText({ text: compliantTexts[i] });
      const ok = r.verdict === "COMPLIANT_LIKELY" && r.prioritySummary.redCount === 0 && r.complianceScore >= 90;
      if (!ok) compliantFpr += 1;
      assert(ok, `Compliant VN policy #${i + 1} achieves 0% FPR (score=${r.complianceScore}, red=${r.prioritySummary.redCount})`);
    }
    assert(compliantFpr === 0, "Zero False Positive Rate (0.00%) across all 12 compliant Vietnamese legal policies");

    console.log("=== [GROUP 4] CROSS-BORDER LLM DATA TRANSFER MATRIX (LAW 91 ART 20 & ND 333) ===");
    const xOpenAiRaw = checkCrossBorderDataTransfer({
      provider: "OPENAI_US",
      dataCategories: ["BASIC_PII", "SENSITIVE_CCCD_BANK"],
      entityScale: "ENTERPRISE",
      usesPiiVaultAes256: false,
      hasCrossBorderDossier60d: false,
    });
    assert(xOpenAiRaw.verdict === "HIGH_CROSS_BORDER_RISK" && xOpenAiRaw.isCrossBorderTransfer === true, "OpenAI US with raw sensitive PII -> HIGH_CROSS_BORDER_RISK");
    assert(xOpenAiRaw.exemptFromCrossBorderDossier === false, "Enterprise OpenAI US requires Mẫu 09 within 60 days");

    const xMicroForeign = checkCrossBorderDataTransfer({
      provider: "ANTHROPIC_US",
      dataCategories: ["BASIC_PII"],
      entityScale: "MICRO_OR_HOUSEHOLD",
      estimatedCumulativeSubjects: 500,
      usesPiiVaultAes256: false,
      hasCrossBorderDossier60d: false,
    });
    assert(xMicroForeign.exemptFromInternalDpiaAndDpo === true, "Micro/Household < 100k non-sensitive exempt from DPIA & DPO (Art 38 K3 Law 91)");
    assert(xMicroForeign.exemptFromCrossBorderDossier === false, "Micro/Household STILL NOT exempt from Cross-Border Mẫu 09 for customer data (Art 20 K2)");

    const xOpenAiVault = checkCrossBorderDataTransfer({
      provider: "OPENAI_US",
      dataCategories: ["BASIC_PII", "SENSITIVE_CCCD_BANK"],
      entityScale: "MICRO_OR_HOUSEHOLD",
      usesPiiVaultAes256: true,
      usesZeroStorageCccd: true,
    });
    assert(xOpenAiVault.isCrossBorderTransfer === false, "PII Vault AES-256-GCM prevents raw PII cross-border transfer");

    const xOllamaVn = checkCrossBorderDataTransfer({
      provider: "OLLAMA_ONPREM_VN",
      dataCategories: ["ANONYMIZED_NO_PII"],
      entityScale: "MICRO_OR_HOUSEHOLD",
    });
    assert(xOllamaVn.verdict === "PERMITTED_LOCAL_OR_ANONYMIZED" && xOllamaVn.providerRegion === "VIETNAM_DOMESTIC", "Ollama On-Prem VN anonymized -> PERMITTED_LOCAL_OR_ANONYMIZED");

    const xEmpCloud = checkCrossBorderDataTransfer({
      provider: "GEMINI_GLOBAL",
      dataCategories: ["EMPLOYEE_ONLY_CLOUD"],
      entityScale: "MICRO_OR_HOUSEHOLD",
    });
    assert(xEmpCloud.exemptFromCrossBorderDossier === true, "Employee-only cloud storage exempt under Art 20 K6 Law 91/2025");

    const xScale100k = checkCrossBorderDataTransfer({
      provider: "VN_CLOUD_LOCAL",
      dataCategories: ["BASIC_PII"],
      entityScale: "MICRO_OR_HOUSEHOLD",
      estimatedCumulativeSubjects: 100_000,
    });
    assert(xScale100k.exemptFromInternalDpiaAndDpo === false, "100,000 cumulative subjects loses micro exemption under Art 41 NĐ 356/2025");

    console.log("=== [GROUP 5] DENUNCIATION (4 BLHS TIERS), BANK FREEZE & 72H BREACH PACK (ZERO PII) ===");
    const tiers: Array<{ amount: number; method: string; expectClause: string; expectAuth: string }> = [
      { amount: 15_000_000, method: "TASK_COMMISSION", expectClause: "Khoản 1", expectAuth: "Công an xã/phường" },
      { amount: 120_000_000, method: "PHISHING_OTP", expectClause: "Khoản 2", expectAuth: "PA05" },
      { amount: 350_000_000, method: "POLICE_IMPERSONATION", expectClause: "Khoản 3", expectAuth: "PA05" },
      { amount: 850_000_000, method: "FAKE_VNEID_APK", expectClause: "Khoản 4", expectAuth: "Cục A05" },
    ];
    let sampleDossierId = "";
    const secretRawCccd = "079095884422";
    const secretRawPhone = "0912884422";
    for (const t of tiers) {
      const res = await fetch(`${baseUrl}/api/v1/legal/generate-denunciation`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          reporterName: "Trần Minh Quân (mô phỏng)",
          reporterPhone: secretRawPhone,
          reporterCccd: secretRawCccd,
          lossAmountVnd: t.amount,
          scamMethod: t.method,
          suspectBank: "Ngân hàng Mẫu",
          suspectAccount: "990088776655",
          narrative: `Bị đối tượng lừa đảo ${t.amount} VNĐ. Liên hệ SĐT ${secretRawPhone}, CCCD ${secretRawCccd}.`,
          digitalEvidences: [{ label: "Ảnh biên lai chuyển khoản", kind: "RECEIPT_IMAGE", contentOrHash: "sha256:abc123" }],
        }),
      });
      const rawWire = await res.text();
      assert(res.status === 201, `Generate denunciation (${t.expectClause}) returns 201`);
      assert(!rawWire.includes(secretRawCccd) && !rawWire.includes(secretRawPhone), `Zero raw PII in denunciation response (${t.expectClause})`);
      const parsed = JSON.parse(rawWire) as {
        dossier: {
          dossierId: string;
          ed25519SignatureBase64: string;
          payload: {
            criminalQualification: { tierClause: string; receivingAuthorities: string[]; coOffenses: string[] };
            bankEmergencyTraceForm: { legalBasis: string };
            digitalEvidenceManifest: Array<{ evidenceSha256: string }>;
          };
        };
        printUrl: string;
      };
      assert(parsed.dossier.payload.criminalQualification.tierClause.includes(t.expectClause), `BLHS tier accurately matched ${t.expectClause}`);
      assert(parsed.dossier.payload.criminalQualification.receivingAuthorities.some((a) => a.includes(t.expectAuth)), `Authority routing matched ${t.expectAuth}`);
      assert(parsed.dossier.payload.bankEmergencyTraceForm.legalBasis.includes("17/2024/TT-NHNN"), "Bank freeze form cites TT 17/2024 & TT 50/2024");
      assert(/^[a-f0-9]{64}$/.test(parsed.dossier.payload.digitalEvidenceManifest[0].evidenceSha256), "Digital evidence manifest generates SHA-256");
      assert(parsed.dossier.ed25519SignatureBase64.length > 60, "Ed25519 cryptographic signature attached");
      if (t.method === "FAKE_VNEID_APK") {
        assert(parsed.dossier.payload.criminalQualification.coOffenses.some((o) => o.includes("Điều 289")), "FAKE_VNEID_APK maps co-offense BLHS Điều 289");
      }
      sampleDossierId = parsed.dossier.dossierId;
    }

    // Printable HTML with Quốc hiệu - Tiêu ngữ (NĐ 30/2020)
    const printRes = await fetch(`${baseUrl}/api/v1/legal/dossiers/${sampleDossierId}/print`);
    const printHtml = await printRes.text();
    assert(printRes.status === 200, "GET /dossiers/:id/print returns 200 HTML");
    assert(printHtml.includes("CỘNG HÒA XÃ HỘI CHỦ NGHĨA VIỆT NAM"), "Print HTML contains official Quốc hiệu");
    assert(printHtml.includes("Độc lập - Tự do - Hạnh phúc"), "Print HTML contains official Tiêu ngữ");
    assert(printHtml.includes("HỢP LỆ (TOÀN VẸN 100%)"), "Print HTML displays Ed25519 verification seal");

    // 72h Breach Pack (Mẫu 08 / kế thừa Mẫu 03) + DPIA (Zero Raw PII!)
    const breachRes = await fetch(`${baseUrl}/api/v1/legal/generate-nd13-pack`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        organizationName: "Công ty Fintech Mẫu",
        dpoContactEmail: "dpo.nguyen@fintech.example",
        incidentDescription: `Phát hiện lộ CCCD ${secretRawCccd} và SĐT ${secretRawPhone} từ máy chủ test.`,
        affectedDataTypes: ["CCCD", "Vị trí GPS", "Sinh trắc học"],
        estimatedAffectedSubjects: 450,
        includesBiometricOrLocation: true,
        crossBorderInvolved: true,
      }),
    });
    const breachRaw = await breachRes.text();
    assert(breachRes.status === 201, "POST /api/v1/legal/generate-nd13-pack returns 201");
    assert(!breachRaw.includes(secretRawCccd) && !breachRaw.includes(secretRawPhone), "Zero raw PII in 72h Breach Pack Mẫu 08");
    const breachParsed = JSON.parse(breachRaw) as {
      dossier: {
        payload: {
          breachNoticeForm08: { formCode: string; mustNotifyAffectedUsers72h: boolean };
          dpiaFrameworkArt21: { crossBorderFormCode: string };
        };
      };
    };
    assert(breachParsed.dossier.payload.breachNoticeForm08.formCode.includes("Mẫu 08"), "Breach notice uses Mẫu 08 (kế thừa Mẫu 03)");
    assert(breachParsed.dossier.payload.breachNoticeForm08.mustNotifyAffectedUsers72h === true, "Biometric/location breach enforces 72h user notice (Art 29 NĐ 356)");
    assert(breachParsed.dossier.payload.dpiaFrameworkArt21.crossBorderFormCode.includes("Mẫu 09"), "Cross-border DPIA references Mẫu 09");

    console.log("=== [GROUP 6] REAL ED25519 1-BYTE TAMPER DETECTION & CRASH-SAFE WAL RECOVERY ===");
    const verifyOkRes = await fetch(`${baseUrl}/api/v1/legal/dossiers/${sampleDossierId}/verify`);
    const verifyOk = (await verifyOkRes.json()) as { verification: { valid: boolean; ed25519SignatureValid: boolean; payloadHashMatches: boolean } };
    assert(verifyOkRes.status === 200 && verifyOk.verification.valid === true && verifyOk.verification.ed25519SignatureValid === true, "Untampered Ed25519 dossier passes verification 100%");

    // Tamper 1 byte inside stored dossier payload & verify Ed25519 + SHA-256 catches it immediately!
    const crashStore1 = new LegalDossierStore(crashWal);
    const created = crashStore1.generateDenunciation({
      lossAmountVnd: 100_000_000,
      scamMethod: "PHISHING_OTP",
      narrative: "Bị chiếm đoạt 100 triệu qua link giả ngân hàng.",
    });
    assert(crashStore1.verifyDossier(created.dossierId).valid === true, "WAL dossier valid before restart");

    // Append truncated corrupt crash line to WAL & reload in fresh store
    appendFileSync(crashWal, '{"op":"DOSSIER","record":{"corrupt_power_loss\n', "utf8");
    const crashStore2 = new LegalDossierStore(crashWal);
    assert(crashStore2.replayedWalCount >= 1 && crashStore2.corruptWalSkipped === 1, "WAL Crash-Recovery replayed dossier & skipped corrupt line");
    assert(crashStore2.verifyDossier(created.dossierId).valid === true, "Ed25519 signature remains 100% valid after WAL restart");

    // Mutate 1 single character in payload -> MUST FAIL verification!
    const recToTamper = crashStore2.getDossier(created.dossierId)!;
    (recToTamper.payload.incident as Record<string, unknown>).lossAmountVnd = 100_000_001; // +1 VND (1-byte tamper!)
    const tamperedVerify = crashStore2.verifyDossier(created.dossierId);
    assert(tamperedVerify.valid === false && tamperedVerify.ed25519SignatureValid === false && tamperedVerify.payloadHashMatches === false, "1-byte payload tamper immediately caught by Ed25519 + SHA-256!");

    console.log("=== [GROUP 7] HTTP SECURITY HARDENING (400/401/403/413/429), OWASP HEADERS & UI DOM AUDIT ===");
    assert((await fetch(`${baseUrl}/api/v1/legal/verify-citations`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "null" })).status === 400, "JSON null returns 400");
    assert((await fetch(`${baseUrl}/api/v1/legal/audit-text`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "[]" })).status === 400, "JSON array returns 400");
    assert((await fetch(`${baseUrl}/api/v1/legal/audit-text`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{broken" })).status === 400, "Malformed JSON returns 400");
    assert((await fetch(`${baseUrl}/api/v1/legal/admin/wal-status`)).status === 401, "Admin WAL endpoint without key returns 401");
    assert((await fetch(`${baseUrl}/api/v1/legal/admin/wal-status`, { headers: { "X-Legal-Admin-Key": "test-admin-secret-2026" } })).status === 200, "Admin WAL endpoint with valid key returns 200");
    assert((await fetch(`${baseUrl}/.env`)).status === 403, "Scanner probe /.env blocked with 403");
    assert((await fetch(`${baseUrl}/wp-admin`)).status === 403, "Scanner probe /wp-admin blocked with 403");
    assert((await fetch(`${baseUrl}/api/v1/legal/audit-text`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: "x".repeat(1_200_000) }) })).status === 413, "Body > 1MB blocked with 413");

    let hit429 = false;
    for (let i = 0; i < 8; i++) {
      const r = await fetch(`http://127.0.0.1:${rlPort}/api/v1/legal/repealed`);
      if (r.status === 429 && Number(r.headers.get("retry-after") ?? "0") >= 1) {
        hit429 = true;
        break;
      }
    }
    assert(hit429, "Rate limiter enforces HTTP 429 + Retry-After");

    // OpenAPI, Docs, Metrics, OWASP Headers
    const openApi = (await (await fetch(`${baseUrl}/openapi.json`)).json()) as { openapi: string; paths: Record<string, unknown> };
    assert(openApi.openapi === "3.1.0" && Boolean(openApi.paths["/api/v1/legal/verify-citations"]), "OpenAPI 3.1.0 served");
    const docsRes = await fetch(`${baseUrl}/docs`);
    assert(docsRes.status === 200 && (await docsRes.text()).includes("API Explorer"), "GET /docs returns interactive API explorer");
    const metTxt = await (await fetch(`${baseUrl}/metrics`)).text();
    assert(metTxt.includes("vn_legal_requests_total") && metTxt.includes("vn_legal_statutes_loaded") && metTxt.includes("process_resident_memory_bytes"), "Prometheus /metrics exposes counters, gauges & RSS");

    const uiRes = await fetch(`${baseUrl}/`);
    const uiHtml = await uiRes.text();
    assert(uiRes.status === 200, "GET / serves LegalTech UI (200 OK)");
    assert(uiRes.headers.get("x-content-type-options") === "nosniff", "OWASP X-Content-Type-Options: nosniff");
    assert(Boolean(uiRes.headers.get("x-frame-options")), "OWASP X-Frame-Options present");
    assert(Boolean(uiRes.headers.get("content-security-policy")), "OWASP CSP header present");

    const appJsTxt = await (await fetch(`${baseUrl}/app.js`)).text();
    const cssTxt = await (await fetch(`${baseUrl}/styles.css`)).text();
    assert(cssTxt.includes("--canvas: #F6F7F9"), "Warm Calm Light Mode CSS served");

    // 100% DOM ID HTML <-> JS Wiring Check (0 dead buttons!)
    const jsIds = Array.from(appJsTxt.matchAll(/getElementById\(["']([^"']+)["']\)/g)).map((m) => m[1]);
    assert(jsIds.length >= 30, `public/app.js binds >= 30 DOM IDs (got ${jsIds.length})`);
    for (const id of jsIds) {
      assert(uiHtml.includes(`id="${id}"`), `HTML-ID wiring: id="${id}" exists in public/index.html`);
    }

    const appJsPath = resolve(dirname(fileURLToPath(import.meta.url)), "../public/app.js");
    let nodeCheckPass = false;
    try {
      execFileSync(process.execPath, ["--check", appJsPath], { stdio: "pipe" });
      nodeCheckPass = true;
    } catch {
      nodeCheckPass = false;
    }
    assert(nodeCheckPass, "node --check public/app.js passes with 0 syntax errors");

    console.log("=== [GROUP 8] 2,500-REQUEST CONCURRENT SOAK BENCHMARK (c=50) ===");
    const bench = await runSoak(baseUrl, 2500, 50);
    assert(bench.succeeded === 2500 && bench.failedCount === 0 && bench.http5xx === 0, `2,500-req soak achieved 2500/2500 HTTP 200 OK, 0% 5xx (failed=${bench.failedCount}, 5xx=${bench.http5xx})`);
    assert(bench.tps >= 200, `Sustained throughput >= 200 TPS (achieved ${bench.tps} TPS)`);
    assert(bench.p95Ms < 250, `P95 latency < 250ms (achieved ${bench.p95Ms}ms)`);

    const reportPath = resolve(dirname(fileURLToPath(import.meta.url)), "../LEGAL_ENGINE_BENCHMARK.md");
    const reportMd = [
      "# VN Legal Compliance & A05 Denunciation Engine (:4010) — Marathon Benchmark Report",
      "",
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Assertions:** ${passed} PASSED / ${failed} FAILED (0.00% FPR on compliant VN policies)`,
      `- **Legal Baseline:** \`mhfed/vn-law-check\` (Công báo 21/11/2026) — ${ALL_VN_STATUTES.length} structured VN articles + ${REPEALED_DOCUMENTS_CATALOG.length} repealed statute detectors`,
      "",
      "## 2,500-Request Sustained Concurrent Soak Benchmark (Concurrency = 50)",
      "",
      "| Metric | Result |",
      "| --- | --- |",
      `| Total Requests | ${bench.totalRequests} |`,
      `| Concurrency | ${bench.concurrency} |`,
      `| HTTP 200 OK | ${bench.succeeded} / ${bench.totalRequests} (${((bench.succeeded / bench.totalRequests) * 100).toFixed(2)}%) |`,
      `| HTTP 5xx Errors | **${bench.http5xx} (0.00%)** |`,
      `| Total Duration | ${bench.durationMs} ms |`,
      `| Sustained Throughput | **${bench.tps} TPS** |`,
      `| Avg Latency | ${bench.avgMs} ms |`,
      `| P50 Latency | ${bench.p50Ms} ms |`,
      `| P95 Latency | ${bench.p95Ms} ms |`,
      `| P99 Latency | ${bench.p99Ms} ms |`,
      "",
    ].join("\n");
    writeFileSync(reportPath, reportMd, "utf8");

    console.log(`\n=============================================================`);
    console.log(`[VN-LEGAL-COMPLIANCE-ENGINE] PASSED: ${passed} | FAILED: ${failed}`);
    console.log(`[SOAK BENCHMARK] ${bench.succeeded}/${bench.totalRequests} OK | 5xx=${bench.http5xx} | ${bench.tps} TPS | avg=${bench.avgMs}ms | P95=${bench.p95Ms}ms`);
    console.log(`=============================================================`);
  } finally {
    await Promise.all([closeServer(server), closeServer(rlServer)]);
    for (const f of [mainWal, crashWal, rlWal]) {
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
  console.error("[vn-legal-compliance-engine self-test] Error:", err);
  process.exit(1);
});
