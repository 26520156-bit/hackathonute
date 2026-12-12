import { fileURLToPath } from "node:url";
/** Chạy từ thư mục gốc: npx tsx services/anti-scam/src/self-test.ts */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ApiEnvelope } from "@hackathon/contracts";
import { appendAuditEntry, canonicalJson, isUnusableNumber, validateVnNumber, verifyAuditChain } from "@hackathon/security-core";
import {
  type BehavioralRequest,
  type DashboardBehaviorResponse,
  type DashboardDossierResponse,
  type DashboardFusionResponse,
  type DashboardGuardianResponse,
  type DashboardLookupResponse,
  type DashboardTransferResponse,
  type EvidenceDossier,
  type EvidenceDossierRequest,
  type FederationPackage,
  type FlowPattern,
  type IntelLookupResponse,
  type GuardedRiskFusionResponse,
  type GuardianChallengeResponse,
  type GuardianDecision,
  type IntelReportResponse,
  type LedgerTransaction,
  type RiskFactorId,
  type RiskFusionRequest,
  type SealBatchResponse,
  type TransferEvaluateResponse,
  type VerifyProofRequest,
  type VerifyProofResponse,
  INTEL_HUB_ROUTES,
  IntelInputError,
  SEED_INDICATORS,
  analyzeLedger,
  assessGuardedRiskFusion,
  assessRiskFusion,
  behavioralScoreForDashboard,
  bloomFpr,
  buildFederationPackage,
  buildMerkleTree,
  computeItemToken,
  createDossierForDashboard,
  createEvidenceDossier,
  createGuardianChallenge,
  currentEpoch,
  decideGuardianChallenge,
  dumpRegistry,
  enableGuardianPersistence,
  enableRegistryPersistence,
  evaluateTransfer,
  evaluateTransferForDashboard,
  federationStats,
  getGuardianAuditChain,
  guardianChallengeForDashboard,
  guardianDecideForDashboard,
  handleIntelHubRequest,
  handleIntelHubRoute,
  haversineKm,
  intelHubHttpStatus,
  lookupForDashboard,
  lookupIndicator,
  merkleLeafHash,
  optimalBloomParameters,
  panicLockAccount,
  panicLockForDashboard,
  publishFilter,
  queryFederation,
  registerGuardianPin,
  registerPinWithProof,
  riskFusionForDashboard,
  scoreBehavior,
  sealBatch,
  reportIndicator,
  verifyEvidenceDossier,
  verifyInclusion,
  verifyProof,
} from "./intel-hub/index";

// Bật trước với file tạm để bộ test không chạm vào dữ liệu demo thật.
const cacheDir = mkdtempSync(join(tmpdir(), "intel-hub-test-"));
enableRegistryPersistence(join(cacheDir, "main.json"));
process.env.GUARDIAN_PIN = "135790";
enableGuardianPersistence(join(cacheDir, "guardian-main"));
process.once("exit", () => rmSync(cacheDir, { recursive: true, force: true }));

/** Nạp một bản module mới, RAM trống như khi server khởi động lại. */
let restarts = 0;
const restartRegistry = (file: string) => {
  const url = `./intel-hub/community-threat-registry.ts?restart=${++restarts}`;
  return (import(url) as Promise<typeof import("./intel-hub/community-threat-registry")>).then((registry) => {
    registry.enableRegistryPersistence(file);
    return registry;
  });
};

const NOW = new Date("2026-12-12T03:00:00.000Z");
const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000).toISOString();
const rejects = (fn: () => unknown, code: string) =>
  assert.throws(fn, (err: unknown) => err instanceof IntelInputError && err.code === code);

const sampleDossier: EvidenceDossierRequest = {
  victim: {
    fullName: "Nguyễn Văn An",
    phone: "+84 912 345 678",
    cccd: "079203012345",
    accountNumber: "19036123456789",
    email: "an.nguyen@example.com",
  },
  narrative: "Tôi là nguyễn văn an, SĐT 0912 345 678 đồng ý chuyển 9.900.000đ từ STK 19036123456789.",
  lossAmountVnd: 19_400_000,
  message: {
    text: "Công an thông báo Nguyễn Văn An, CCCD 079 203 012 345, gọi 0912.345.678, cài https://vneid-capnhat.xyz/app.apk",
    channel: "ZALO",
    receivedAt: minutesAgo(60),
  },
  phishing: { urlOrText: "https://vneid-capnhat.xyz/app.apk?sdt=0912345678", accessedAt: minutesAgo(50) },
  receipt: {
    result: {
      verdict: "HIGH_FORGERY_RISK",
      suspicionScore: 80,
      riskLevel: "HIGH",
      detectedEditors: ["Canva"],
      elaTamperingScore: 72,
      ocrExtracted: { recipientAccountMasked: null },
      forensicSignals: ["Phát hiện dấu vết Canva trong EXIF."],
    },
    fileName: "bill-0912345678.jpg",
    receivedAt: minutesAgo(40),
  },
  transfer: {
    amountVnd: 9_900_000,
    timestamp: minutesAgo(5),
    recipientAccount: "990000000101",
    recentTransfers: [{ amountVnd: 9_500_000, timestamp: minutesAgo(15) }],
  },
  suspectIndicators: ["990000000101"],
};

const later = (seconds: number) => new Date(NOW.getTime() + seconds * 1000);
const PIN = "246810";
const WRONG_PIN = "000000";
let accountSeq = 0;
/** Mỗi test một tài khoản riêng để trạng thái khóa không ảnh hưởng nhau. */
const newAccount = () => {
  const account = String(880_000_000_000 + ++accountSeq);
  registerGuardianPin(account, PIN);
  return account;
};
const riskyTransfer = { amountVnd: 9_900_000, recipientAccount: "123456789012", session: { screenSharing: true } };
const openChallenge = (protectedAccount: string, now = NOW) => {
  const res = createGuardianChallenge({ protectedAccount, ...riskyTransfer }, now);
  assert.ok(res.required && res.challengeToken && res.challenge);
  return { token: res.challengeToken, challenge: res.challenge };
};
const decide = (challengeToken: string, decision: GuardianDecision, seconds: number, pin = PIN) =>
  decideGuardianChallenge({ challengeToken, decision, pin }, later(seconds));

/** Bản module guardian mới, RAM trống như khi server khởi động lại. */
const restartGuardian = async (dir: string) => {
  const url = `./intel-hub/guardian-escrow.ts?restart=${++restarts}`;
  const mod = (await import(url)) as typeof import("./intel-hub/guardian-escrow");
  mod.enableGuardianPersistence(dir);
  return mod;
};

/** Server M3 dùng chung cho các test gọi client thật của M4 (client đọc ANTI_SCAM_URL một lần khi nạp). */
let contractServer: Server | null = null;
const startContractServer = async () => {
  if (contractServer) return;
  contractServer = createServer(async (req, res) => {
    let rawBody = "";
    for await (const chunk of req) rawBody += chunk;
    handleIntelHubRequest(req, res, { pathname: req.url ?? "/", rawBody, secHeaders: {} });
  });
  await new Promise<void>((resolve) => contractServer!.listen(0, "127.0.0.1", resolve));
  process.env.ANTI_SCAM_URL = `http://127.0.0.1:${(contractServer.address() as AddressInfo).port}`;
};
const m4Client = (name: string) => new URL(`../../../apps/web-dashboard/src/${name}`, import.meta.url);

const HANOI = { latitude: 21.0278, longitude: 105.8342 };
const HCMC = { latitude: 10.8231, longitude: 106.6297 };
const fuse = (req: Partial<RiskFusionRequest>) => assessRiskFusion({ amountVnd: 1_000_000, ...req }, NOW);
const factor = (req: Partial<RiskFusionRequest>, id: RiskFactorId) => fuse(req).factors.find((f) => f.id === id)!;

/** Bộ sinh số giả ngẫu nhiên có hạt giống, để lỗi fuzz tái hiện được. */
const seededRandom = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
};
const syntheticAccounts = (prefix: string, count: number) =>
  Array.from({ length: count }, (_, i) => ({ value: `${prefix}${String(i * 7_919).padStart(10, "0")}`, kind: "BANK_ACCOUNT" as const }));

/** Dữ liệu lá của bộ vector kiểm thử Merkle trong dự án Certificate Transparency. */
const CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"].map((hex) => Buffer.from(hex, "hex"));
const CT_ROOTS = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];
const ctTree = (size: number) => buildMerkleTree(CT_LEAVES.slice(0, size).map(merkleLeafHash));
const flipBit = (hex: string, bit: number) => {
  const bytes = Buffer.from(hex, "hex");
  bytes[bit >> 3] ^= 1 << (bit & 7);
  return bytes.toString("hex");
};

const T0 = NOW.getTime();
let txSeq = 0;
/** Tài khoản viết tắt: "A" thành một số tài khoản giả cố định. */
const acct = (name: string) => `86${Buffer.from(name.padEnd(4, "_")).reduce((n, b) => n * 256 + b, 0).toString().padStart(10, "0")}`;
const tx = (from: string, to: string, million: number, minute: number): LedgerTransaction => ({
  id: `tx-${++txSeq}`, fromAccount: acct(from), toAccount: acct(to), amountVnd: Math.round(million * 1_000_000), timestampMs: T0 + Math.round(minute * 60_000),
});
const patternsOf = (transactions: LedgerTransaction[]): FlowPattern[] => [...new Set(analyzeLedger({ transactions }).findings.map((f) => f.pattern))].sort();
const payroll = (company: string, staff: number, million: number, minute = 0) =>
  Array.from({ length: staff }, (_, i) => tx(company, `e${i}`, million, minute + i * 0.05));

const postHttp = async (name: string, body: unknown) => {
  await startContractServer();
  const res = await fetch(`${process.env.ANTI_SCAM_URL}/api/v1/scam/intel/${name}`, { method: "POST", body: JSON.stringify(body) });
  return { status: res.status, json: (await res.json()) as ApiEnvelope<any> };
};

const tests: [string, () => void | Promise<void>][] = [
  ["đóng gói: intel-hub nằm trong bản build cho Vercel", async () => {
    const { build } = await import("esbuild");
    const { metafile } = await build({ entryPoints: [fileURLToPath(new URL("./index.ts", import.meta.url))], bundle: true, platform: "node", format: "cjs", write: false, metafile: true, logLevel: "silent" });
    assert.ok(Object.keys(metafile.inputs).some((file) => file.endsWith("intel-hub/guardian-escrow.ts")), "thiếu intel-hub: web sẽ rơi sang bản dự phòng");
  }],
  ["registry: >= 40 mẫu, tra cứu được hết, không lưu số thô", () => {
    assert.ok(SEED_INDICATORS.length >= 40);
    const dump = dumpRegistry();
    for (const [kind, value] of SEED_INDICATORS) {
      const hit = lookupIndicator({ value });
      assert.notEqual(hit.verdict, "NO_RECORD", value);
      assert.equal(hit.kind, kind);
      if (kind !== "URL") {
        assert.ok(!dump.includes(value), `lộ số thô ${value}`);
        assert.ok(hit.maskedValue.includes("***"));
      }
    }
  }],
  ["registry: các cách viết khác nhau ra cùng một mã băm", () => {
    const hash = lookupIndicator({ value: "0600000101" }).indicatorHash;
    for (const value of ["+84 600 000 101", "060.000.0101", "84600000101", "0600-000-101"]) {
      assert.equal(lookupIndicator({ value }).indicatorHash, hash, value);
    }
    assert.equal(lookupIndicator({ value: "9900 0000 0101" }).verdict, "KNOWN_MALICIOUS");
    for (const value of ["https://www.VNEID-capnhat.example/tai?x=1", "login.vneid-capnhat.example"]) {
      assert.equal(lookupIndicator({ value }).verdict, "KNOWN_MALICIOUS", value);
    }
  }],
  ["registry: không có báo cáo thì không khẳng định an toàn; link lạ vẫn bị soi", () => {
    const clean = lookupIndicator({ value: "190366110077" });
    assert.equal(clean.verdict, "NO_RECORD");
    assert.match(clean.advice, /KHÔNG có nghĩa là an toàn/);
    const url = lookupIndicator({ value: "https://vietcombank-login.xyz" });
    assert.equal(url.verdict, "NO_RECORD");
    assert.ok(url.riskScore >= 60);
  }],
  ["kho số: phân biệt số thật, số đã thu hồi, số giả lập, số nước ngoài", () => {
    const of = (value: string, kind?: "PHONE" | "BANK_ACCOUNT") => validateVnNumber(value, kind ?? "AUTO")!;
    const cases: [string, string, string, string | null][] = [
      ["0123456789", "RETIRED_PREFIX", "MOBILE", null],
      ["01234567890", "RETIRED_PREFIX", "MOBILE", null],
      ["0168 234 5671", "RETIRED_PREFIX", "MOBILE", null],
      ["0000000000", "SYNTHETIC_FAKE", "UNKNOWN", null],
      ["1111111111", "SYNTHETIC_FAKE", "BANK_ACCOUNT", null],
      ["0987654321", "SYNTHETIC_FAKE", "UNKNOWN", null],
      ["1234567890", "SYNTHETIC_FAKE", "BANK_ACCOUNT", null],
      ["0981234568", "VALID", "MOBILE", "Viettel"],
      ["0912 345 671", "VALID", "MOBILE", "VinaPhone"],
      ["+84 903 456 712", "VALID", "MOBILE", "MobiFone"],
      ["0084981234568", "VALID", "MOBILE", "Viettel"],
      ["0561234568", "VALID", "MOBILE", "Vietnamobile"],
      ["0991234568", "VALID", "MOBILE", "Gmobile"],
      ["0871234568", "VALID", "MOBILE", "ITelecom (mạng ảo)"],
      ["0551234568", "VALID", "MOBILE", "Wintel (mạng ảo)"],
      ["0777123456", "VALID", "MOBILE", "VNSKY (mạng ảo trên MobiFone)"],
      ["0775123456", "VALID", "MOBILE", "FPT (mạng ảo trên MobiFone)"],
      ["0771234568", "VALID", "MOBILE", "MobiFone"],
      ["02438253531", "VALID", "LANDLINE", "Hà Nội"],
      ["02838292929", "VALID", "LANDLINE", "TP. Hồ Chí Minh"],
      ["02363822222", "VALID", "LANDLINE", "Đà Nẵng"],
      ["0243825353", "INVALID_FORMAT", "LANDLINE", null],
      ["02171234567", "INVALID_FORMAT", "LANDLINE", null],
      ["0600000101", "INVALID_FORMAT", "UNKNOWN", null],
      ["0311234567", "INVALID_FORMAT", "UNKNOWN", null],
      ["1900545413", "VALID", "HOTLINE", "Tổng đài tính cước 1900"],
      ["113", "VALID", "EMERGENCY", "Công an"],
      ["12345", "INVALID_FORMAT", "UNKNOWN", null],
      ["+855971234567", "INTERNATIONAL", "INTERNATIONAL", "Campuchia"],
      ["00639171234567", "INTERNATIONAL", "INTERNATIONAL", "Philippines"],
      ["+12025550123", "INTERNATIONAL", "INTERNATIONAL", "Mỹ hoặc Canada"],
      ["19036688999901", "UNVERIFIABLE", "BANK_ACCOUNT", null],
    ];
    for (const [value, status, type, carrier] of cases) {
      const v = of(value);
      assert.deepEqual([v.status, v.detectedType, v.carrierOrProvince], [status, type, carrier], `${value}: ${JSON.stringify(v)}`);
      assert.equal(v.validFormat, !isUnusableNumber(v), value);
      assert.equal(v.existsInVnNumberingPlan === true, v.status === "VALID", value);
    }
    assert.match(of("0123456789").explanation, /thu hồi từ năm 2018/);
    assert.match(of("0981234568").explanation, /Viettel.*91\/2025\/QH15/);
    assert.match(of("+855971234567").explanation, /cúp máy/);
    assert.ok(!/cúp máy/.test(of("+12025550123").explanation));
    assert.equal(of("0981234568", "BANK_ACCOUNT").detectedType, "BANK_ACCOUNT");
    assert.equal(of("19036688999901", "PHONE").status, "INVALID_FORMAT");
    assert.equal(validateVnNumber("https://vietcombank.com.vn"), null);
    assert.equal(validateVnNumber("xin chào"), null);
  }],
  ["tra cứu: số không tồn tại không bao giờ ra kết quả bình thường, số lừa đảo vẫn bị chặn", () => {
    for (const identifier of ["0123456789", "0000000000", "1111111111", "12345", "0600999888"]) {
      const r = lookupForDashboard({ identifier });
      assert.deepEqual([r.verdict, r.matchedInCommunityDb, r.scamTags[0]], ["WARN", false, "Số không hợp lệ"], identifier);
      assert.equal(r.advice, r.numberValidation?.explanation);
    }
    const good = lookupForDashboard({ identifier: "0981234568" });
    assert.deepEqual([good.verdict, good.numberValidation?.carrierOrProvince], ["ALLOW", "Viettel"]);
    const foreign = lookupForDashboard({ identifier: "+855971234567" });
    assert.deepEqual([foreign.verdict, foreign.numberValidation?.countryCode], ["WARN", "+855"]);
    assert.ok(!JSON.stringify(foreign).includes("855971234567"), "số nước ngoài cũng phải được che");
    for (const [kind, value] of SEED_INDICATORS.filter(([k]) => k !== "URL")) {
      const r = lookupForDashboard({ identifier: value, identifierType: kind });
      assert.ok(r.matchedInCommunityDb && r.verdict !== "ALLOW" && r.scamTags[0] !== "Số không hợp lệ", value);
    }
    assert.equal(lookupForDashboard({ identifier: "0987654321", identifierType: "BANK_ACCOUNT" }).numberValidation?.status, "SYNTHETIC_FAKE");
    assert.equal(lookupForDashboard({ identifier: "https://bit.ly/khac" }).numberValidation, null);
  }],
  ["registry: chặn báo cáo trùng, tăng tin cậy theo số người báo, có trần chống đầu độc", () => {
    const report = (reporterId: string) =>
      reportIndicator({ value: "0611111222", kind: "PHONE", category: "BANK_OTP_THEFT", reporterId });
    const first = report("user-0");
    assert.equal(first.accepted, true);
    assert.equal(first.indicator.verdict, "REPORTED_UNVERIFIED");
    const again = report("user-0");
    assert.deepEqual([again.accepted, again.duplicate, again.indicator.reportCount], [false, true, 1]);
    for (let i = 1; i < 60; i++) report(`user-${i}`);
    const many = lookupIndicator({ value: "0611111222" });
    assert.equal(many.reportCount, 60);
    assert.equal(many.verdict, "SUSPECTED");
    assert.ok(!dumpRegistry().includes("0611111222") && !dumpRegistry().includes("user-0"));
  }],
  ["registry: từ chối dữ liệu sai, tên miền chính thức, đuôi công cộng, số mơ hồ", () => {
    const base = { category: "PHISHING_TYPOSQUATTING", reporterId: "u" } as const;
    rejects(() => reportIndicator({ ...base, value: "https://www.vietcombank.com.vn/x" }), "OFFICIAL_DOMAIN");
    rejects(() => reportIndicator({ ...base, value: "com.vn" }), "INVALID_VALUE");
    rejects(() => reportIndicator({ ...base, value: "0611111333" }), "AMBIGUOUS_KIND");
    rejects(() => reportIndicator({ ...base, value: "0611111333", kind: "PHONE", reporterId: "" }), "INVALID_REPORTER");
    rejects(() => lookupIndicator({ value: "xin chào" }), "UNRECOGNIZED_INDICATOR");
    reportIndicator({ ...base, value: "https://bit.ly/lua-dao" });
    assert.equal(lookupIndicator({ value: "https://bit.ly/lua-dao" }).reportCount, 1);
    assert.equal(lookupIndicator({ value: "https://bit.ly/khac" }).reportCount, 0);
  }],
  ["persistence: báo cáo còn nguyên sau restart, vẫn chặn trùng, file không có số thô", async () => {
    const file = join(cacheDir, "restart.json");
    const report = { value: "0611111444", kind: "PHONE", category: "BANK_OTP_THEFT", reporterId: "demo-user" } as const;
    const before = await restartRegistry(file);
    assert.equal(before.reportIndicator(report).accepted, true);
    before.reportIndicator({ ...report, value: "990000000101", kind: "BANK_ACCOUNT" });
    before.flushRegistry();
    assert.deepEqual(readdirSync(cacheDir).filter((f) => f.includes(".tmp")), []);
    const saved = readFileSync(file, "utf8");
    for (const raw of ["0611111444", "990000000101", "demo-user"]) assert.ok(!saved.includes(raw), `lộ ${raw}`);

    const after = await restartRegistry(file);
    assert.notEqual(after, before);
    assert.equal(after.lookupIndicator(report).reportCount, 1);
    assert.equal(after.reportIndicator(report).duplicate, true);
    // Mẫu có sẵn: 47 báo cáo mẫu + 1 báo cáo mới, không bị cộng dồn sai hoặc mất độ tin cậy.
    const seed = after.lookupIndicator({ value: "990000000101" });
    assert.deepEqual([seed.reportCount, seed.verdict], [48, "KNOWN_MALICIOUS"]);
  }],
  ["persistence: tự lưu không cần gọi flush", async () => {
    const file = join(cacheDir, "debounce.json");
    const registry = await restartRegistry(file);
    registry.reportIndicator({ value: "tu-luu.example", category: "PHISHING_TYPOSQUATTING", reporterId: "u" });
    for (let i = 0; i < 40 && !existsSync(file); i++) await new Promise((resolve) => setTimeout(resolve, 50));
    assert.ok(readFileSync(file, "utf8").includes("tu-luu.example"));
  }],
  ["persistence: không ghi được hoặc file hỏng thì vẫn chạy", async () => {
    const readOnly = await restartRegistry(join(cacheDir, "khong-ton-tai", "x.json"));
    const report = { value: "khong-ghi.example", category: "PHISHING_TYPOSQUATTING", reporterId: "u" } as const;
    assert.equal(readOnly.reportIndicator(report).accepted, true);
    readOnly.flushRegistry();
    assert.equal(readOnly.lookupIndicator(report).reportCount, 1);

    for (const content of ["{hỏng", "null", '{"records":{}}']) {
      const file = join(cacheDir, "broken.json");
      writeFileSync(file, content);
      const registry = await restartRegistry(file);
      assert.equal(registry.lookupIndicator({ value: "0600000101" }).verdict, "KNOWN_MALICIOUS");
      assert.equal(readFileSync(`${file}.corrupt`, "utf8"), content);
    }
    const file = join(cacheDir, "bad-rows.json");
    writeFileSync(file, JSON.stringify({ records: [null, 1, { key: "x" }] }));
    assert.equal((await restartRegistry(file)).lookupIndicator({ value: "0600000101" }).verdict, "KNOWN_MALICIOUS");
  }],

  ["shield: chia nhỏ lệnh sát 10 triệu bị giữ và đếm ngược 30 giây", () => {
    const r = evaluateTransfer(
      { amountVnd: 9_900_000, recentTransfers: [{ amountVnd: 9_500_000, timestamp: minutesAgo(20) }] },
      NOW,
    );
    assert.equal(r.smurfingDetected, true);
    assert.equal(r.verdict, "HOLD_GUARDIAN");
    assert.equal(r.category, "MULE_SMURFING");
    assert.deepEqual(r.coolingOff, { active: true, seconds: 30, until: "2026-12-12T03:00:30.000Z" });
    assert.equal(r.guardianAlert.required, true);
  }],
  ["shield: biên cửa sổ 30 phút, tổng 15 triệu, ngưỡng 6 và 10 triệu", () => {
    const smurf = (amountVnd: number, previous: number, minutes: number) =>
      evaluateTransfer({ amountVnd, recentTransfers: [{ amountVnd: previous, timestamp: minutesAgo(minutes) }] }, NOW)
        .smurfingDetected;
    assert.equal(smurf(7_500_000, 7_500_000, 30), true);
    assert.equal(smurf(7_500_000, 7_500_000, 31), false);
    assert.equal(smurf(7_500_000, 7_499_999, 5), false);
    assert.equal(smurf(10_000_000, 6_000_000, 5), true);
    assert.equal(smurf(10_000_001, 9_000_000, 5), false);
    assert.equal(smurf(9_900_000, 5_999_999, 5), false);
  }],
  ["shield: giao dịch thường được phép, dồn dập chỉ cảnh báo", () => {
    assert.equal(evaluateTransfer({ amountVnd: 9_900_000 }, NOW).verdict, "ALLOW");
    const burst = evaluateTransfer(
      {
        amountVnd: 50_000,
        recentTransfers: [
          { amountVnd: 30_000, timestamp: minutesAgo(2) },
          { amountVnd: 40_000, timestamp: minutesAgo(9) },
        ],
      },
      NOW,
    );
    assert.deepEqual([burst.transferCount10m, burst.verdict, burst.coolingOff.active], [3, "WARN", false]);
  }],
  ["shield: tín hiệu thao túng từ xa và tài khoản mule", () => {
    const run = (session: object) => evaluateTransfer({ amountVnd: 2_000_000, session }, NOW);
    assert.equal(run({ activeCall: true }).verdict, "WARN");
    assert.equal(run({ activeCall: true, callerInContacts: true }).verdict, "ALLOW");
    assert.equal(run({ activeCall: true, windowSwitchCount: 4 }).verdict, "HOLD_GUARDIAN");
    assert.equal(run({ screenSharing: true }).remoteControlSuspected, true);
    assert.equal(run({ untrustedAccessibilityService: true }).coolingOff.active, true);
    assert.equal(run({ screenSharing: true, activeCall: true }).verdict, "BLOCK");
    assert.equal(evaluateTransfer({ amountVnd: 500_000, recipientAccount: "990000000101" }, NOW).verdict, "BLOCK");
  }],
  ["shield: mốc 20 triệu/ngày và 10 triệu/lần bắt buộc sinh trắc học C06", () => {
    // NOW là 10:00 giờ Việt Nam; các lệnh cách xa nhau nên không dính luật chia nhỏ 30 phút.
    const day = (amountVnd: number, ...previous: [number, number][]) =>
      evaluateTransfer(
        { amountVnd, recentTransfers: previous.map(([amount, minutes]) => ({ amountVnd: amount, timestamp: minutesAgo(minutes) })) },
        NOW,
      );
    const reached = day(5_000_000, [9_000_000, 300], [6_000_000, 120]);
    assert.deepEqual([reached.dailyTotalVnd, reached.requireBiometricC06, reached.smurfingDetected], [20_000_000, true, false]);
    assert.equal(reached.verdict, "ALLOW");
    assert.match(reached.advice, /xác thực khuôn mặt/);
    assert.equal(reached.biometricLegalBasis.length, 1);
    assert.match(reached.biometricLegalBasis[0], /20\.000\.000đ\/ngày.*2345\/QĐ-NHNN.*50\/2024\/TT-NHNN/);

    const below = day(4_999_999, [9_000_000, 300], [6_000_000, 120]);
    assert.deepEqual([below.requireBiometricC06, below.biometricLegalBasis], [false, []]);

    // 00:00 giờ Việt Nam là 600 phút trước NOW: lệnh lúc 23:59 hôm qua không được tính.
    assert.equal(day(5_000_000, [15_000_000, 600]).requireBiometricC06, true);
    assert.equal(day(5_000_000, [15_000_000, 601]).requireBiometricC06, false);

    assert.equal(day(10_000_000).requireBiometricC06, false);
    assert.match(day(10_000_001).biometricLegalBasis[0], /10\.000\.000đ\/lần/);
    const smurf = day(8_000_000, [8_000_000, 5]);
    assert.deepEqual([smurf.requireBiometricC06, smurf.verdict], [true, "HOLD_GUARDIAN"]);
  }],
  ["shield: từ chối dữ liệu sai", () => {
    for (const amountVnd of [0, -1, 1.5, Number.NaN, "9000000" as unknown as number]) {
      rejects(() => evaluateTransfer({ amountVnd }), "INVALID_AMOUNT");
    }
    rejects(() => evaluateTransfer({ amountVnd: 1, timestamp: "hôm qua" }), "INVALID_TIMESTAMP");
    rejects(
      () => evaluateTransfer({ amountVnd: 1, session: { screenSharing: "false" as unknown as boolean } }),
      "INVALID_SESSION",
    );
  }],

  ["guardian: lệnh an toàn không cần duyệt, lệnh cờ đỏ tạo challenge chờ 30 giây", () => {
    const account = newAccount();
    const safe = createGuardianChallenge({ protectedAccount: account, amountVnd: 100_000 }, NOW);
    assert.deepEqual([safe.required, safe.challengeToken], [false, null]);
    const { challenge } = openChallenge(account);
    assert.equal(challenge.approvableAt, later(30).toISOString());
    assert.ok(!JSON.stringify(challenge).includes(account), "lộ số tài khoản");
  }],
  ["guardian: smurfing, cuộc gọi lạ + chuyển app, tài khoản mule đều tạo challenge", () => {
    const account = newAccount();
    const required = (req: object) => createGuardianChallenge({ protectedAccount: account, amountVnd: 9_000_000, ...req }, NOW).required;
    assert.equal(required({ recentTransfers: [{ amountVnd: 9_000_000, timestamp: minutesAgo(5) }] }), true);
    assert.equal(required({ session: { activeCall: true, windowSwitchCount: 5 } }), true);
    assert.equal(required({ recipientAccount: "990000000101" }), true);
  }],
  ["guardian: APPROVE sớm bị chặn tới đúng giây thứ 30 dù PIN đúng, không tiêu nonce; PIN sai vẫn bị đếm", () => {
    const { token } = openChallenge(newAccount());
    for (const seconds of [0, 1, 29.999]) rejects(() => decide(token, "APPROVE", seconds), "COOLING_OFF_ACTIVE");
    rejects(() => decide(token, "APPROVE", 5, WRONG_PIN), "INVALID_PIN");
    const approved = decide(token, "APPROVE", 30);
    assert.deepEqual([approved.decision, approved.transferReleased], ["APPROVE", true]);
  }],
  ["guardian: REJECT được phép ngay, lệnh không được giải phóng", () => {
    const { token } = openChallenge(newAccount());
    assert.equal(decide(token, "REJECT", 1).transferReleased, false);
    rejects(() => decide(token, "APPROVE", 31), "CHALLENGE_REPLAYED");
  }],
  ["guardian: dùng lại challenge đã quyết định bị từ chối (replay nonce)", () => {
    const { token } = openChallenge(newAccount());
    decide(token, "APPROVE", 31);
    for (const decision of ["APPROVE", "REJECT", "PANIC_LOCK"] as const) {
      rejects(() => decide(token, decision, 32), "CHALLENGE_REPLAYED");
    }
  }],
  ["guardian: challenge hết hạn sau 10 phút, kể cả khi nonce đã dùng và bị dọn", () => {
    const account = newAccount();
    const first = openChallenge(account).token;
    const used = openChallenge(account).token;
    decide(used, "APPROVE", 31);
    rejects(() => decide(first, "APPROVE", 600), "CHALLENGE_EXPIRED");
    rejects(() => decide(used, "APPROVE", 601), "CHALLENGE_EXPIRED");
  }],
  ["guardian: sửa nội dung hoặc chữ ký challenge bị phát hiện", () => {
    const { token, challenge } = openChallenge(newAccount());
    const [payload, signature] = token.split(".");
    const forge = (changes: object) =>
      `${Buffer.from(JSON.stringify({ ...challenge, ...changes })).toString("base64url")}.${signature}`;
    const forged = [
      forge({ approvableAt: NOW.toISOString() }), forge({ amountVnd: 1 }), forge({ nonce: "0".repeat(32) }),
      payload, `${payload}.`, `${payload}.AAAA`, `${token}.x`, "", ".", `${payload}.${"A".repeat(43)}`,
    ];
    for (const bad of forged) rejects(() => decide(bad, "APPROVE", 31), "INVALID_CHALLENGE");
    rejects(() => decide(undefined as unknown as string, "APPROVE", 31), "INVALID_CHALLENGE");
  }],
  ["guardian: sai PIN 3 lần bị khóa 5 phút, PIN đúng cũng không qua được", () => {
    const { token } = openChallenge(newAccount());
    rejects(() => decide(token, "APPROVE", 31, WRONG_PIN), "INVALID_PIN");
    rejects(() => decide(token, "APPROVE", 32, WRONG_PIN), "INVALID_PIN");
    rejects(() => decide(token, "APPROVE", 33, WRONG_PIN), "PIN_LOCKED");
    rejects(() => decide(token, "APPROVE", 34), "PIN_LOCKED");
    rejects(() => decide(token, "APPROVE", 33 + 299), "PIN_LOCKED");
    assert.equal(decide(token, "APPROVE", 33 + 300).transferReleased, true);
  }],
  ["guardian: tạo challenge mới hoặc đổi quyết định không được thêm lượt thử PIN", () => {
    const account = newAccount();
    rejects(() => decide(openChallenge(account).token, "REJECT", 1, WRONG_PIN), "INVALID_PIN");
    rejects(() => decide(openChallenge(account).token, "APPROVE", 2, WRONG_PIN), "INVALID_PIN");
    rejects(() => decide(openChallenge(account).token, "REJECT", 3, WRONG_PIN), "PIN_LOCKED");
    // Khóa theo tài khoản: người khác không bị ảnh hưởng.
    assert.equal(decide(openChallenge(newAccount()).token, "REJECT", 4).decision, "REJECT");
  }],
  ["guardian: nhập đúng xóa bộ đếm sai; hết khóa thì đếm lại từ đầu", () => {
    const account = newAccount();
    const attempt = (seconds: number, pin: string) => decide(openChallenge(account).token, "REJECT", seconds, pin);
    rejects(() => attempt(1, WRONG_PIN), "INVALID_PIN");
    rejects(() => attempt(2, WRONG_PIN), "INVALID_PIN");
    attempt(3, PIN);
    rejects(() => attempt(4, WRONG_PIN), "INVALID_PIN");
    rejects(() => attempt(5, WRONG_PIN), "INVALID_PIN");
    rejects(() => attempt(6, WRONG_PIN), "PIN_LOCKED");
    rejects(() => attempt(306, WRONG_PIN), "INVALID_PIN");
  }],
  ["guardian: PIN sai định dạng bị từ chối; tài khoản chưa đăng ký dùng GUARDIAN_PIN", () => {
    const account = newAccount();
    for (const pin of ["", "12345", "1234567", "abcdef", "24681０", 246810, null]) {
      rejects(() => panicLockAccount({ protectedAccount: account, pin: pin as string }, NOW), "INVALID_PIN_FORMAT");
    }
    rejects(() => registerGuardianPin(account, "1234"), "INVALID_PIN_FORMAT");
    const unregistered = openChallenge("870000000001").token;
    rejects(() => decide(unregistered, "REJECT", 1, PIN), "INVALID_PIN");
    assert.equal(decide(unregistered, "REJECT", 2, "135790").decision, "REJECT");
  }],
  ["guardian: Panic Lock 24h chặn mọi lệnh mới và lệnh đang chờ duyệt", () => {
    const account = newAccount();
    const pending = openChallenge(account).token;
    const lock = panicLockAccount({ protectedAccount: account, pin: PIN }, later(10));
    assert.equal(lock.panicLockedUntil, later(10 + 86_400).toISOString());
    const small = { protectedAccount: account, amountVnd: 1_000 };
    rejects(() => createGuardianChallenge(small, later(11)), "PANIC_LOCKED");
    rejects(() => decide(pending, "APPROVE", 60), "PANIC_LOCKED");
    const fused = assessGuardedRiskFusion(small, later(11));
    assert.deepEqual([fused.verdict, fused.panicLockedUntil], ["BLOCK", lock.panicLockedUntil]);
    rejects(() => createGuardianChallenge(small, later(10 + 86_399)), "PANIC_LOCKED");
    assert.equal(createGuardianChallenge(small, later(10 + 86_400)).required, false);
    assert.equal(createGuardianChallenge({ ...small, protectedAccount: newAccount() }, later(11)).required, false);
  }],
  ["guardian: quyết định PANIC_LOCK từ challenge kích hoạt khóa không cần chờ 30 giây", () => {
    const account = newAccount();
    const result = decide(openChallenge(account).token, "PANIC_LOCK", 1);
    assert.deepEqual([result.transferReleased, result.panicLockedUntil], [false, later(1 + 86_400).toISOString()]);
    rejects(() => openChallenge(account, later(2)), "PANIC_LOCKED");
  }],
  ["guardian: khóa khẩn cấp còn hiệu lực sau restart, challenge cũ thì vô hiệu", async () => {
    const dir = join(cacheDir, "guardian-restart");
    const account = "870000000002";
    const before = await restartGuardian(dir);
    const { challengeToken } = before.createGuardianChallenge({ protectedAccount: account, ...riskyTransfer });
    before.panicLockAccount({ protectedAccount: account, pin: "135790" });
    assert.ok(!readFileSync(join(dir, "guardian-panic-locks.json"), "utf8").includes(account));
    const after = await restartGuardian(dir);
    rejects(() => after.createGuardianChallenge({ protectedAccount: account, amountVnd: 1_000 }), "PANIC_LOCKED");
    rejects(() => after.decideGuardianChallenge({ challengeToken: challengeToken!, decision: "REJECT", pin: "135790" }), "INVALID_CHALLENGE");
  }],
  ["guardian: mọi quyết định và lần sai PIN nằm trong chuỗi băm, sửa là lộ", () => {
    const account = newAccount();
    const start = getGuardianAuditChain().length;
    const approved = decide(openChallenge(account).token, "APPROVE", 31);
    decide(openChallenge(account).token, "REJECT", 32);
    rejects(() => decide(openChallenge(account).token, "REJECT", 33, WRONG_PIN), "INVALID_PIN");
    const locked = decide(openChallenge(account).token, "PANIC_LOCK", 34);
    const chain = getGuardianAuditChain();
    assert.deepEqual(chain.slice(start).map((e) => e.eventKind), [
      "GUARDIAN_APPROVE", "GUARDIAN_REJECT", "GUARDIAN_PIN_FAILED", "GUARDIAN_PANIC_LOCK",
    ]);
    assert.deepEqual([chain[start].hash, chain.at(-1)!.hash], [approved.auditHash, locked.auditHash]);
    assert.equal(verifyAuditChain(chain).ok, true);
    assert.ok(chain.every((e) => Object.values(e.summary).every((v) => ![account, PIN, WRONG_PIN].includes(String(v)))));
    const tampered = structuredClone([...chain]);
    tampered[start].eventKind = "GUARDIAN_REJECT";
    assert.equal(verifyAuditChain(tampered).ok, false);
  }],
  ["guardian DoS: sai PIN 3 lần ở APPROVE chỉ khóa APPROVE, PANIC_LOCK vẫn dùng được ngay", () => {
    const account = newAccount();
    const { token } = openChallenge(account);
    for (const code of ["INVALID_PIN", "INVALID_PIN", "PIN_LOCKED"]) rejects(() => decide(token, "APPROVE", 31, WRONG_PIN), code);
    rejects(() => decide(token, "APPROVE", 32), "PIN_LOCKED");
    const lock = panicLockAccount({ protectedAccount: account, pin: PIN }, later(33));
    assert.equal(lock.panicLockedUntil, later(33 + 86_400).toISOString());
    // Hết 5 phút khóa PIN thì lệnh cũ vẫn bị khóa khẩn cấp chặn.
    rejects(() => decide(token, "APPROVE", 400), "PANIC_LOCKED");
  }],
  ["guardian DoS: PANIC_LOCK từ challenge cũng không bị bộ đếm APPROVE chặn", () => {
    const account = newAccount();
    const { token } = openChallenge(account);
    for (const code of ["INVALID_PIN", "INVALID_PIN", "PIN_LOCKED"]) rejects(() => decide(token, "REJECT", 1, WRONG_PIN), code);
    assert.equal(decide(token, "PANIC_LOCK", 2).decision, "PANIC_LOCK");
  }],
  ["guardian DoS: phá chính PANIC_LOCK bằng PIN sai thì tài khoản tự đóng băng, tiền không ra được", () => {
    const account = newAccount();
    const { token } = openChallenge(account);
    const panic = (seconds: number, pin: string) => panicLockAccount({ protectedAccount: account, pin }, later(seconds));
    for (const code of ["INVALID_PIN", "INVALID_PIN", "PIN_LOCKED"]) rejects(() => panic(1, WRONG_PIN), code);
    rejects(() => panic(2, PIN), "PIN_LOCKED");
    rejects(() => decide(token, "APPROVE", 31), "PANIC_LOCKED");
    rejects(() => openChallenge(account, later(300)), "PANIC_LOCKED");
    // Đúng lúc hết đóng băng thì PANIC_LOCK dùng lại được: không có khoảng hở.
    assert.equal(panic(301, PIN).panicLockedUntil, later(301 + 86_400).toISOString());
  }],
  ["guardian DoS: nhập sai PIN không rút ngắn được khóa 24 giờ đang có", () => {
    const account = newAccount();
    const until = panicLockAccount({ protectedAccount: account, pin: PIN }, NOW).panicLockedUntil;
    for (let i = 0; i < 3; i++) assert.throws(() => panicLockAccount({ protectedAccount: account, pin: WRONG_PIN }, later(5)));
    assert.equal(assessGuardedRiskFusion({ protectedAccount: account, amountVnd: 1 }, later(3600)).panicLockedUntil, until);
  }],
  ["PIN: scrypt cách ly tài khoản A và B, cùng PIN vẫn khác salt và mã băm", async () => {
    const dir = join(cacheDir, "guardian-pins");
    const mod = await restartGuardian(dir);
    const [a, b, c] = ["870000000011", "870000000012", "870000000013"];
    mod.registerGuardianPin(a, "111222");
    mod.registerGuardianPin(b, "333444");
    mod.registerGuardianPin(c, "111222");
    const panic = (account: string, pin: string) => mod.panicLockAccount({ protectedAccount: account, pin });
    rejects(() => panic(a, "333444"), "INVALID_PIN");
    rejects(() => panic(b, "111222"), "INVALID_PIN");
    rejects(() => panic(a, "135790"), "INVALID_PIN"); // PIN dùng chung hết hiệu lực sau khi đăng ký
    panic(b, "333444");
    const text = readFileSync(join(dir, "guardian-pins.json"), "utf8");
    const rows = JSON.parse(text) as [string, { salt: string; digest: string }][];
    assert.equal(new Set(rows.flatMap(([, r]) => [r.salt, r.digest])).size, 6);
    for (const raw of ["111222", "333444", a, b, c]) assert.ok(!text.includes(`"${raw}"`), raw);
  }],
  ["PIN: PIN riêng còn sau restart; kho PIN hỏng thì từ chối, không lùi về PIN dùng chung", async () => {
    const dir = join(cacheDir, "guardian-pins-restart");
    const account = "870000000021";
    (await restartGuardian(dir)).registerGuardianPin(account, "111222");
    const after = await restartGuardian(dir);
    rejects(() => after.panicLockAccount({ protectedAccount: account, pin: "135790" }), "INVALID_PIN");
    assert.ok(after.panicLockAccount({ protectedAccount: account, pin: "111222" }).panicLockedUntil);

    writeFileSync(join(dir, "guardian-pins.json"), "{hỏng");
    const broken = await restartGuardian(dir);
    rejects(() => broken.panicLockAccount({ protectedAccount: "870000000022", pin: "135790" }), "PIN_STORE_UNAVAILABLE");
    rejects(() => broken.panicLockUnregisteredAccount("870000000022"), "PIN_REQUIRED");
    rejects(() => broken.registerGuardianPin("870000000022", "111222"), "PIN_STORE_UNAVAILABLE");
    assert.equal(readFileSync(join(dir, "guardian-pins.json"), "utf8"), "{hỏng");
  }],
  ["PIN: đăng ký phải biết PIN hiện tại, đoán sai bị khóa, đổi PIN vô hiệu PIN cũ", () => {
    const account = "870000000031";
    const register = (currentPin: string, newPin: string, seconds = 0) =>
      registerPinWithProof({ protectedAccount: account, currentPin, newPin }, later(seconds));
    rejects(() => register(WRONG_PIN, "111222"), "INVALID_PIN");
    rejects(() => register("135790", "12"), "INVALID_PIN_FORMAT");
    const done = register("135790", "111222");
    assert.equal(done.registered, true);
    assert.ok(!JSON.stringify(done).includes(account));
    rejects(() => register("135790", "999999"), "INVALID_PIN");
    assert.equal(register("111222", "555666").registered, true);
    for (const code of ["INVALID_PIN", "INVALID_PIN", "PIN_LOCKED"]) rejects(() => register("111222", "999999"), code);
  }],
  ["PIN: không lưu được xuống đĩa thì báo lỗi và giữ PIN cũ", async () => {
    const blocker = join(cacheDir, "not-a-dir");
    writeFileSync(blocker, "");
    const mod = await restartGuardian(join(blocker, "x")).catch(() => null);
    assert.ok(mod, "không có quyền đọc/ghi cũng không được làm sập server");
    assert.throws(() => mod.registerGuardianPin("870000000041", "111222"));
  }],
  ["audit: chuỗi nhật ký còn nguyên sau restart và nối tiếp đúng", async () => {
    const dir = join(cacheDir, "guardian-audit");
    const before = await restartGuardian(dir);
    before.panicLockUnregisteredAccount("870000000051");
    before.panicLockUnregisteredAccount("870000000052");
    const after = await restartGuardian(dir);
    assert.deepEqual(after.getGuardianAuditChain(), before.getGuardianAuditChain());
    after.panicLockUnregisteredAccount("870000000053");
    const chain = after.getGuardianAuditChain();
    assert.deepEqual([chain.length, chain[2].prevHash, verifyAuditChain(chain).ok], [3, chain[1].hash, true]);
  }],
  ["audit: sửa 1 byte ở bất kỳ đâu trong file đều bị phát hiện và giữ lại bằng chứng", async () => {
    const source = join(cacheDir, "guardian-audit-src");
    const mod = await restartGuardian(source);
    for (const n of [1, 2, 3]) mod.panicLockUnregisteredAccount(`87000000006${n}`);
    const name = ".local-guardian-audit.json";
    const original = readFileSync(join(source, name), "utf8");
    const flip = (i: number) => original.slice(0, i) + (original[i] === "1" ? "2" : "1") + original.slice(i + 1);
    const { entries } = JSON.parse(original) as { entries: object[] };
    const cases: [string, string][] = [
      ...[0, 12, 80, 150, Math.floor(original.length / 2), original.length - 70, original.length - 1].map(
        (i): [string, string] => [`byte ${i}`, flip(i)],
      ),
      ["thêm khoảng trắng", `${original} `],
      ["cắt mắt xích cuối", original.replace(JSON.stringify(entries), JSON.stringify(entries.slice(0, -1)))],
      ["thêm trường lạ", original.replace('"eventKind"', '"x":1,"eventKind"')],
      ["xóa trắng", ""],
    ];
    for (const [label, content] of cases) {
      assert.notEqual(content, original, label);
      const dir = mkdtempSync(join(cacheDir, "tamper-"));
      writeFileSync(join(dir, name), content);
      const chain = (await restartGuardian(dir)).getGuardianAuditChain();
      assert.deepEqual(chain.map((e) => e.eventKind), ["AUDIT_TAMPER_DETECTED"], label);
      const kept = readdirSync(dir).find((f) => f.includes(".tampered-"));
      assert.ok(kept, label);
      assert.equal(readFileSync(join(dir, kept), "utf8"), content, label);
    }
  }],
  ["audit: tính lại toàn bộ chuỗi băm vẫn bị lộ vì dấu niêm phong có khóa", async () => {
    const dir = join(cacheDir, "guardian-audit-forged");
    (await restartGuardian(dir)).panicLockUnregisteredAccount("870000000071");
    const file = join(dir, ".local-guardian-audit.json");
    const saved = JSON.parse(readFileSync(file, "utf8")) as { seal: string };
    const forged = appendAuditEntry(null, "GUARDIAN_APPROVE", { accountHash: "x" });
    assert.equal(verifyAuditChain([forged]).ok, true);
    writeFileSync(file, JSON.stringify({ seal: saved.seal, entries: [forged] }));
    assert.equal((await restartGuardian(dir)).getGuardianAuditChain()[0].eventKind, "AUDIT_TAMPER_DETECTED");
  }],

  ["behavior: bot gõ đều 8 ms bị BLOCK, bot chậm đều tăm tắp bị giữ", () => {
    const bot = scoreBehavior({ interKeyIntervalsMs: Array(20).fill(8) });
    assert.deepEqual([bot.pattern, bot.verdict, bot.stats.stdDevMs], ["AUTOMATION_BOT", "BLOCK", 0]);
    const slowBot = scoreBehavior({ interKeyIntervalsMs: Array.from({ length: 20 }, (_, i) => 1000 + (i % 2 ? 30 : -30)) });
    assert.deepEqual([slowBot.pattern, slowBot.verdict, slowBot.stats.coefficientOfVariation], ["AUTOMATION_BOT", "HOLD_GUARDIAN", 0.03]);
    assert.equal(scoreBehavior({ webdriver: true }).verdict, "BLOCK");
    assert.equal(scoreBehavior({ remoteScreenShare: true }).pattern, "REMOTE_CONTROL");
  }],
  ["behavior: người lớn tuổi dán nhanh trong cuộc gọi lạ bị cảnh báo COERCION", () => {
    const coached: BehavioralRequest = { pasteRatio: 0.95, activeCall: true, hesitationMs: 25_000 };
    const r = scoreBehavior(coached);
    assert.deepEqual([r.pattern, r.verdict], ["COERCION", "WARN"]);
    assert.equal(scoreBehavior({ ...coached, callerInContacts: true }).verdict, "ALLOW");
    assert.equal(scoreBehavior({ pasteRatio: 0.75, activeCall: true }).riskScore, 0);
    assert.equal(scoreBehavior({ pasteRatio: 1 }).pattern, "NATURAL");
  }],
  ["behavior: người gõ tự nhiên, kể cả chậm, được ALLOW; ít dữ liệu thì không kết luận", () => {
    const human = [142, 98, 210, 175, 88, 320, 130, 160, 245, 115, 190, 105];
    const r = scoreBehavior({ interKeyIntervalsMs: human, pasteRatio: 0, hesitationMs: 2_000, activeCall: false });
    assert.deepEqual([r.pattern, r.verdict, r.riskScore], ["NATURAL", "ALLOW", 0]);
    assert.equal(scoreBehavior({ interKeyIntervalsMs: human.map((ms) => ms * 5), hesitationMs: 40_000 }).verdict, "ALLOW");
    for (const req of [{}, { interKeyIntervalsMs: [8, 8, 8, 8, 8, 8, 8] }]) {
      assert.deepEqual([scoreBehavior(req).pattern, scoreBehavior(req).riskScore], ["INSUFFICIENT_DATA", 0]);
    }
  }],
  ["behavior: z-score so với thói quen, dữ liệu sai bị từ chối", () => {
    const human = [142, 98, 210, 175, 88, 320, 130, 160];
    const z = (meanMs: number) => scoreBehavior({ interKeyIntervalsMs: human, baseline: { meanMs, stdDevMs: 20 } });
    assert.ok(Math.abs(z(165).stats.baselineZScore!) < 0.1 && z(165).riskScore === 0);
    assert.deepEqual([z(400).riskScore, z(400).stats.baselineZScore! < -3], [20, true]);
    const bad = [
      { interKeyIntervalsMs: [1, null] }, { interKeyIntervalsMs: [-1] }, { interKeyIntervalsMs: "x" }, { interKeyIntervalsMs: Array(2001).fill(1) },
      { pasteRatio: 1.1 }, { pasteRatio: Number.NaN }, { hesitationMs: "5" }, { webdriver: "true" },
      { baseline: { meanMs: 100, stdDevMs: 0 } }, { baseline: {} }, { baseline: null },
    ];
    for (const req of bad) rejects(() => scoreBehavior(req as unknown as BehavioralRequest), "INVALID_TELEMETRY");
  }],
  ["behavior: gộp tùy chọn vào yếu tố 5, vẫn đủ 7 yếu tố, không cộng trùng tín hiệu", () => {
    const plain = fuse({ session: { screenSharing: true } });
    const both = fuse({ session: { screenSharing: true }, behavior: { remoteScreenShare: true } });
    assert.deepEqual([both.factors.length, both.riskScore], [7, plain.riskScore]);
    const bot = { behavior: { interKeyIntervalsMs: Array(20).fill(8) } };
    assert.deepEqual([fuse(bot).verdict, factor(bot, "REMOTE_CONTROL").points], ["BLOCK", 85]);
    assert.equal(factor({ behavior: {} }, "REMOTE_CONTROL").status, "NO_DATA");
    // Cuộc gọi khai báo ở session được dùng cho phân tích dán.
    assert.equal(factor({ session: { activeCall: true }, behavior: { pasteRatio: 1 } }, "REMOTE_CONTROL").points, 45);
    assert.ok(both.factors.every((f) => f.points <= f.maxPoints));
  }],

  ["fusion: đủ 7 yếu tố, tổng điểm khớp, thiếu dữ liệu không bị coi là an toàn", () => {
    const empty = fuse({});
    assert.equal(empty.factors.length, 7);
    assert.equal(empty.verdict, "ALLOW");
    assert.equal(empty.factors.filter((f) => f.status === "NO_DATA").length, 5);
    assert.match(empty.explanation, /5\/7 yếu tố chưa có dữ liệu/);
    const all = fuse({
      amountVnd: 9_900_000,
      timestamp: "2026-12-12T01:00:00+07:00",
      recentTransfers: [{ amountVnd: 9_900_000, timestamp: "2026-12-12T00:50:00+07:00" }, { amountVnd: 9_900_000, timestamp: "2026-12-12T00:55:00+07:00" }],
      recipient: { inTrustedContacts: false, previousTransferCount: 0 },
      currentLocation: HANOI,
      previousSession: { ...HCMC, timestamp: "2026-12-12T00:50:00+07:00" },
      session: { activeCall: true, screenSharing: true },
      recipientAccount: "990000000101",
    });
    assert.ok(all.factors.every((f) => f.status === "TRIGGERED" && f.points > 0 && f.reason), JSON.stringify(all.factors));
    assert.equal(all.rawScore, all.factors.reduce((sum, f) => sum + f.points, 0));
    assert.deepEqual([all.riskScore, all.verdict, all.riskLevel], [100, "BLOCK", "CRITICAL"]);
  }],
  ["fusion: Haversine đúng khoảng cách thật", () => {
    assert.ok(Math.abs(haversineKm(HANOI, HCMC) - 1138) < 10, String(haversineKm(HANOI, HCMC)));
    assert.equal(haversineKm(HANOI, HANOI), 0);
    assert.ok(Math.abs(haversineKm({ latitude: 0, longitude: 179.5 }, { latitude: 0, longitude: -179.5 }) - 111.2) < 1);
    assert.ok(Math.abs(haversineKm({ latitude: 90, longitude: 0 }, { latitude: -90, longitude: 0 }) - 20_015) < 1);
  }],
  ["fusion: bay khoảng 1.200 km trong 10 phút báo đỏ và cần người giám hộ", () => {
    // 10,8 độ vĩ tuyến xấp xỉ 1.200 km.
    const far = { latitude: HANOI.latitude - 10.8, longitude: HANOI.longitude };
    const req = { currentLocation: HANOI, previousSession: { ...far, timestamp: minutesAgo(10) } };
    assert.ok(Math.abs(haversineKm(HANOI, far) - 1200) < 5);
    const result = fuse(req);
    assert.deepEqual([result.riskLevel, result.verdict], ["HIGH", "HOLD_GUARDIAN"]);
    assert.match(factor(req, "IMPOSSIBLE_TRAVEL").reason, /720\d km\/h/);
    assert.equal(createGuardianChallenge({ protectedAccount: newAccount(), amountVnd: 1_000_000, ...req }, NOW).required, true);
  }],
  ["fusion: chuyến bay thật, sai số GPS và thứ tự thời gian đảo không gây lỗi", () => {
    const travel = (from: { latitude: number; longitude: number }, minutes: number) =>
      factor({ currentLocation: HANOI, previousSession: { ...from, timestamp: minutesAgo(minutes) } }, "IMPOSSIBLE_TRAVEL").status;
    assert.equal(travel(HCMC, 120), "CLEAR");
    assert.equal(travel(HCMC, 80), "TRIGGERED");
    assert.equal(travel({ latitude: 21.05, longitude: 105.9 }, 0), "CLEAR");
    assert.equal(travel(HCMC, 0), "TRIGGERED");
    assert.equal(travel(HCMC, -10), "TRIGGERED");
    for (const latitude of [91, Number.NaN, "21" as unknown as number]) {
      rejects(() => fuse({ currentLocation: { latitude, longitude: 0 } }), "INVALID_LOCATION");
    }
  }],
  ["fusion: giới nghiêm 00:00-05:00 theo giờ Việt Nam, không theo giờ máy chủ", () => {
    const status = (timestamp: string) => factor({ timestamp }, "NIGHT_CURFEW").status;
    assert.equal(status("2026-12-11T16:59:59Z"), "CLEAR"); // 23:59:59
    assert.equal(status("2026-12-11T17:00:00Z"), "TRIGGERED"); // 00:00:00
    assert.equal(status("2026-12-11T21:59:59Z"), "TRIGGERED"); // 04:59:59
    assert.equal(status("2026-12-11T22:00:00Z"), "CLEAR"); // 05:00:00
    assert.equal(status("2026-12-12T02:00:00Z"), "CLEAR"); // 09:00 Việt Nam, 02:00 UTC
    assert.match(factor({ timestamp: "2026-12-11T17:00:00Z" }, "NIGHT_CURFEW").reason, /lúc 00:00/);
  }],
  ["fusion: người nhận lần đầu bị cộng điểm, danh bạ tin cậy và người quen thì không", () => {
    const status = (recipient: RiskFusionRequest["recipient"]) => factor({ recipient }, "RECIPIENT_TRUST").status;
    assert.equal(status({ inTrustedContacts: false, previousTransferCount: 0 }), "TRIGGERED");
    assert.equal(status({ inTrustedContacts: false, previousTransferCount: 3 }), "CLEAR");
    assert.equal(status({ inTrustedContacts: true }), "CLEAR");
    assert.equal(status({}), "NO_DATA");
    rejects(() => fuse({ recipient: { previousTransferCount: -1 } }), "INVALID_RECIPIENT");
  }],
  ["fusion: ngưỡng pháp lý chỉ là yếu tố nhẹ; danh bạ tin cậy không xóa được tín hiệu nặng", () => {
    const legal = fuse({ amountVnd: 10_000_001 });
    assert.deepEqual([legal.riskScore, legal.verdict, legal.requireBiometricC06], [10, "ALLOW", true]);
    assert.equal(fuse({ amountVnd: 10_000_000 }).riskScore, 0);
    assert.equal(fuse({ recipientAccount: "990000000101", recipient: { inTrustedContacts: true } }).verdict, "BLOCK");
  }],
  ["fusion: không bao giờ nhẹ hơn endpoint evaluate-transfer", () => {
    const cases: RiskFusionRequest[] = [
      { amountVnd: 9_000_000, recentTransfers: [{ amountVnd: 9_000_000, timestamp: minutesAgo(5) }] },
      { amountVnd: 1_000, session: { activeCall: true } },
      { amountVnd: 1_000, session: { untrustedAccessibilityService: true } },
      { amountVnd: 1_000, recipientAccount: "990000001414" },
      { amountVnd: 30_000_000 },
    ];
    for (const req of cases) {
      assert.ok(assessRiskFusion(req, NOW).riskScore >= evaluateTransfer(req, NOW).riskScore, JSON.stringify(req));
    }
  }],

  ["dossier: che toàn bộ PII ở JSON và Markdown, giữ số tiền", () => {
    const d = createEvidenceDossier(sampleDossier, NOW);
    const text = JSON.stringify(d).toLowerCase();
    const leaks = [
      "nguyễn văn an", "0912345678", "912 345 678", "0912.345.678", "079203012345", "079 203 012 345",
      "19036123456789", "an.nguyen@example.com", "990000000101",
    ];
    for (const raw of leaks) assert.ok(!text.includes(raw), `lộ PII: ${raw}`);
    assert.ok(d.content.narrative?.includes("9.900.000đ"), d.content.narrative ?? "");
    assert.equal(d.content.victim.phone, "091***678");
    assert.ok(d.markdown.includes("N\\*\\*\\* V\\*\\*\\* A\\*\\*\\*"));
    assert.ok(!/https?:\/\//.test(d.markdown), "link còn bấm được");
    // Giá trị sai định dạng không che được thì phải ẩn hẳn.
    const odd = createEvidenceDossier({ victim: { phone: "12345", cccd: "07920301" }, message: { text: "x" } }, NOW);
    assert.deepEqual([odd.content.victim.phone, odd.content.victim.cccd], ["***", "***"]);
  }],
  ["dossier: đủ bằng chứng, căn cứ pháp lý, dòng thời gian tăng dần", () => {
    const { content, markdown } = createEvidenceDossier(sampleDossier, NOW);
    assert.deepEqual(content.evidence.map((e) => e.kind), [
      "SCAM_MESSAGE", "TYPOSQUATTING_URL", "RECEIPT_EXIF_ELA", "SMURFING_TRANSFER", "THREAT_INTEL_MATCH",
    ]);
    assert.ok(markdown.includes("Điều 174") && markdown.includes("Điều 290"));
    const times = content.timeline.map((t) => Date.parse(t.timestamp));
    assert.deepEqual(times, [...times].sort((a, b) => a - b));
    rejects(() => createEvidenceDossier({}), "NO_EVIDENCE");
  }],
  ["dossier: sửa bất kỳ phần nào đều bị phát hiện", () => {
    const original = createEvidenceDossier(sampleDossier, NOW);
    assert.equal(verifyEvidenceDossier(original, original.seal.sealHash), true);
    const tampered = (edit: (d: EvidenceDossier) => void) => {
      const copy = structuredClone(original);
      edit(copy);
      return verifyEvidenceDossier(copy, original.seal.sealHash);
    };
    assert.equal(tampered((d) => { d.content.lossAmountVnd = 1; }), false);
    assert.equal(tampered((d) => { d.content.evidence[0].riskScore = 0; }), false);
    assert.equal(tampered((d) => { d.seal.auditChain[0].summary.kind = "X"; }), false);
    assert.equal(tampered((d) => { d.markdown += "x"; }), false);
    assert.equal(verifyEvidenceDossier(createEvidenceDossier(sampleDossier, NOW), original.seal.sealHash), false);
  }],
  ["dossier: nội dung kẻ gian không chèn được link, ảnh, HTML", () => {
    const { markdown } = createEvidenceDossier(
      { message: { text: "![x](https://evil.example/a) <img src=x>\n# Tiêu đề giả" } },
      NOW,
    );
    assert.ok(!markdown.includes("![x](") && !/(?<!\\)<img/.test(markdown) && !markdown.includes("\n# Tiêu đề giả"));
  }],

  ["router: 4 endpoint trả đúng ApiEnvelope", () => {
    const post = <T>(name: string, body: unknown) => {
      const res = handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, JSON.stringify(body)) as ApiEnvelope<T>;
      assert.equal(res.success, true, JSON.stringify(res.error));
      assert.equal(intelHubHttpStatus(res), 200);
      assert.equal(res.meta.service, "anti-scam");
      assert.ok(res.data && res.meta.requestId && res.meta.timestamp);
      return { data: res.data, meta: res.meta };
    };
    assert.equal(post<IntelLookupResponse>("lookup", { value: "0600000101" }).data.verdict, "KNOWN_MALICIOUS");
    const reported = post<IntelReportResponse>("report", {
      value: "lua-dao-moi.example",
      category: "PHISHING_TYPOSQUATTING",
      reporterId: "router-test",
    });
    assert.equal(reported.data.accepted, true);
    assert.equal(post<TransferEvaluateResponse>("evaluate-transfer", { amountVnd: 100_000 }).data.verdict, "ALLOW");
    const dossier = post<EvidenceDossier>("evidence-dossier", sampleDossier);
    assert.equal(dossier.meta.auditHash, dossier.data.seal.sealHash);
    // Hồ sơ vẫn kiểm chứng được sau khi đi qua mạng.
    assert.equal(verifyEvidenceDossier(JSON.parse(JSON.stringify(dossier.data))), true);
  }],
  ["dashboard: 3 endpoint nhận và trả đúng định dạng của web-dashboard", () => {
    const post = <T>(name: string, body: unknown) => {
      const res = handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, JSON.stringify(body)) as ApiEnvelope<T>;
      assert.equal(res.success, true, JSON.stringify(res.error));
      return { data: res.data!, meta: res.meta };
    };
    // Ba số mẫu có sẵn trên giao diện phải ra kết quả từ M3.
    for (const identifier of ["19038889990011", "1029384756", "0987654321"]) {
      const { data } = post<DashboardLookupResponse>("lookup", { identifier, identifierType: "AUTO" });
      assert.deepEqual([data.verdict, data.matchedInCommunityDb], ["BLOCK", true], identifier);
      assert.ok(data.scamTags.includes("Dữ liệu mẫu") && data.hashedIdentifier && data.lastReportedAt);
      assert.ok(!JSON.stringify(data).includes(identifier));
    }
    const unknown = post<DashboardLookupResponse>("lookup", { identifier: "190366110077" }).data;
    assert.deepEqual([unknown.verdict, unknown.matchedInCommunityDb, unknown.scamTags], ["ALLOW", false, ["Chưa có báo cáo"]]);
    assert.equal(post<DashboardLookupResponse>("lookup", { identifier: "https://vietcombank-login.xyz" }).data.verdict, "BLOCK");

    const transfer = post<DashboardTransferResponse>("evaluate-transfer", {
      recipientAccount: "", transfersVnd: [9_800_000, 9_500_000, 9_900_000], windowMinutes: 10,
    }).data;
    assert.deepEqual(
      [transfer.smurfingDetected, transfer.totalAmountVnd, transfer.transferCount, transfer.biometricThresholdVnd],
      [true, 29_200_000, 3, 10_000_000],
    );
    assert.match(transfer.recommendation, /xác thực khuôn mặt/);

    const dossier = post<DashboardDossierResponse>("evidence-dossier", {
      victimName: "Nguyễn Văn An",
      incidentTitle: "Giả danh Công an",
      incidentSummary: "Gửi link https://vneid-capdo2.top/VNeID.apk, chuyển vào tài khoản 19038889990011.",
      suspectAccount: "19038889990011",
      suspectPhone: "0987654321",
      lossAmountVnd: 29_200_000,
      channel: "ZALO / BANK_TRANSFER",
    });
    assert.deepEqual([dossier.data.maskedSuspectAccount, dossier.data.maskedSuspectPhone], ["19*********011", "098***321"]);
    assert.equal(dossier.meta.auditHash, dossier.data.evidenceSha256);
    const { content, seal } = dossier.data.structuredJson as unknown as Pick<EvidenceDossier, "content" | "seal">;
    assert.equal(verifyEvidenceDossier({ content, seal, markdown: dossier.data.markdownReport }, dossier.data.evidenceSha256), true);
    assert.ok(content.evidence.some((e) => e.kind === "TYPOSQUATTING_URL"));
    for (const raw of ["Nguyễn Văn An", "19038889990011", "0987654321"]) assert.ok(!JSON.stringify(dossier.data).includes(raw), raw);
  }],
  ["dashboard: luật 20 triệu/ngày hiện trong signals, dữ liệu sai bị từ chối", () => {
    const daily = evaluateTransferForDashboard({ transfersVnd: [5_000_000, 5_000_000, 5_000_000, 5_000_000], windowMinutes: 300 }, NOW);
    assert.deepEqual([daily.smurfingDetected, daily.dailyTotalVnd, daily.requireBiometricC06], [false, 20_000_000, true]);
    assert.ok(daily.signals.some((s) => s.includes("20.000.000đ/ngày")));
    rejects(() => evaluateTransferForDashboard({ transfersVnd: [] }), "INVALID_HISTORY");
    rejects(() => evaluateTransferForDashboard({ transfersVnd: [1, null as unknown as number] }), "INVALID_AMOUNT");
    rejects(() => evaluateTransferForDashboard({ transfersVnd: [1], windowMinutes: -5 }), "INVALID_WINDOW");
  }],
  ["dashboard: ô nhập tự do không nhận diện được vẫn có kết quả sống, không khẳng định an toàn", () => {
    for (const identifier of ["", "abc", "STK của anh Nam"]) {
      const r = lookupForDashboard({ identifier });
      assert.deepEqual([r.verdict, r.scamTags], ["WARN", ["Chưa tra cứu"]], identifier);
    }
    const transfer = evaluateTransferForDashboard({ recipientAccount: "chưa rõ", transfersVnd: [9_000_000, 9_000_000], windowMinutes: 10 }, NOW);
    assert.equal(transfer.verdict, "HOLD_GUARDIAN");
    assert.ok(transfer.signals.some((s) => s.includes("chưa tra được")));

    const dossier = createDossierForDashboard({
      incidentTitle: "Giả danh shipper", incidentSummary: "Bị dụ đọc mã OTP", suspectPhone: "không nhớ số", lossAmountVnd: 1_500_000.4,
    }, NOW);
    assert.equal(dossier.maskedSuspectPhone, "(không nhận diện được)");
    assert.match(dossier.markdownReport, /không nhớ số/);
    assert.match(dossier.markdownReport, /Lời trình bày của người tố giác/);
    assert.match(dossier.markdownReport, /1\.500\.000đ/);
  }],
  ["dashboard: client thật của M4 nhận dữ liệu sống từ M3 cho cả 3 route", async (): Promise<void> => {
    const clientUrl = m4Client("phase2-client.ts");
    assert.ok(existsSync(clientUrl), "không thấy client của M4");
    await startContractServer();
    {
      const client = (await import(clientUrl.href)) as Record<string, (body: unknown) => Promise<ApiEnvelope<Record<string, unknown>>>>;
      const calls: [string, unknown, string[]][] = [
        ["intelLookupResilient", { identifier: "19038889990011", identifierType: "AUTO" },
          ["hashedIdentifier", "maskedIdentifier", "matchedInCommunityDb", "reportCount", "scamTags", "advice"]],
        ["intelLookupResilient", { identifier: "abc", identifierType: "AUTO" }, ["hashedIdentifier", "scamTags"]],
        ["evaluateTransferResilient", { recipientAccount: "sai", transfersVnd: [9_800_000, 9_500_000], windowMinutes: 15 },
          ["totalAmountVnd", "transferCount", "smurfingDetected", "biometricThresholdVnd", "signals", "recommendation"]],
        ["generateEvidenceDossierResilient", { incidentTitle: "Tố giác", incidentSummary: "", lossAmountVnd: 0 },
          ["dossierId", "authorityTarget", "createdAt", "evidenceSha256", "markdownReport", "structuredJson"]],
      ];
      for (const [name, body, fields] of calls) {
        const res = await client[name](body);
        assert.equal(res.meta.service, "anti-scam", `${name} rơi về fallback của M4: ${JSON.stringify(body)}`);
        for (const field of fields) assert.notEqual(res.data?.[field], undefined, `${name} thiếu ${field}`);
      }
    }
  }],
  ["dashboard P4: risk-fusion theo mẫu mặc định của giao diện ra đủ 7 yếu tố và đúng trường", () => {
    const form = {
      amountVnd: 29_500_000, dailyCumulativeVnd: 39_000_000, isNewRecipient: true, hourOfDay: 2,
      prevLat: 10.7769, prevLng: 106.7009, currLat: 21.0285, currLng: 105.8542, elapsedMinutes: 15,
      activeCallOrAccessibility: true, recipientAccount: "990000000101", recentTransferCount15m: 3,
    };
    const r = riskFusionForDashboard(form, NOW);
    assert.deepEqual([r.verdict, r.totalRiskScore, r.riskLevel, r.requireBiometricC06], ["BLOCK", 100, "CRITICAL", true]);
    assert.deepEqual(r.factors.map((f) => f.key), [
      "QD2345_THRESHOLD", "NEW_RECIPIENT", "LATE_NIGHT", "HAVERSINE_GPS", "ACTIVE_CALL_RAT", "THREAT_INTEL", "SMURFING_VELOCITY",
    ]);
    assert.ok(r.factors.every((f) => f.triggered && f.score > 0 && f.score <= f.maxWeight && f.label && f.explanation), JSON.stringify(r.factors));
    assert.ok(Math.abs(r.haversineDistanceKm - 1145) < 10 && r.haversineSpeedKmh > 4000);

    const calm = riskFusionForDashboard({
      ...form, amountVnd: 500_000, dailyCumulativeVnd: 500_000, isNewRecipient: false, hourOfDay: 10, currLat: 10.785, currLng: 106.705,
      activeCallOrAccessibility: false, recipientAccount: "123456789012", recentTransferCount15m: 1,
    }, NOW);
    assert.deepEqual([calm.verdict, calm.totalRiskScore, calm.factors.some((f) => f.triggered)], ["ALLOW", 0, false]);
  }],
  ["dashboard P4: giờ, lũy kế ngày và số lệnh được quy đổi đúng ở biên", () => {
    const run = (req: object, now = NOW) => riskFusionForDashboard({ amountVnd: 1_000_000, ...req }, now);
    const hit = (req: object, key: string, now = NOW) => run(req, now).factors.find((f) => f.key === key)!.triggered;
    assert.deepEqual([0, 4, 5, 23].map((hourOfDay) => hit({ hourOfDay }, "LATE_NIGHT")), [true, true, false, false]);
    assert.equal(hit({ dailyCumulativeVnd: 20_000_000 }, "QD2345_THRESHOLD"), true);
    assert.equal(hit({ dailyCumulativeVnd: 19_999_999 }, "QD2345_THRESHOLD"), false);
    // 00:05 giờ Việt Nam: lũy kế trong ngày vẫn được tính.
    assert.equal(hit({ dailyCumulativeVnd: 20_000_000 }, "QD2345_THRESHOLD", new Date("2026-12-11T17:05:00Z")), true);
    assert.deepEqual([2, 3].map((n) => hit({ recentTransferCount15m: n }, "SMURFING_VELOCITY")), [false, true]);
    for (const bad of [{ amountVnd: 0 }, { amountVnd: null }, { isNewRecipient: true, currLat: 99, currLng: 0 }]) {
      const r = run(bad);
      assert.deepEqual([r.verdict, r.factors.length], ["WARN", 0]);
      assert.match(r.summary, /CHƯA CHẤM ĐIỂM/);
    }
    assert.equal(run({ recipientAccount: "không rõ" }).factors.length, 7);
  }],
  ["dashboard P4: tạm giữ, sai PIN 3 lần, chờ 30 giây, duyệt, dùng lại", () => {
    const open = (account: string) => guardianChallengeForDashboard({ account, amountVnd: 29_500_000, guardianPhone: "0600000101" }, NOW);
    const send = (challengeId: unknown, decision: "APPROVE" | "REJECT", pin: string, seconds: number) =>
      guardianDecideForDashboard({ challengeId: String(challengeId), decision, pin }, later(seconds));
    const c = open(newAccount());
    assert.deepEqual([c.status, c.ok, c.coolingOffSeconds, c.guardianPhoneMasked], ["COOLING_OFF", true, 30, "060***101"]);
    assert.ok(!("challengeToken" in c));
    assert.equal(send(c.challengeId, "APPROVE", PIN, 5).status, "COOLING_OFF");
    assert.equal(send(c.challengeId, "APPROVE", PIN, 30).status, "APPROVED");
    assert.equal(send(c.challengeId, "APPROVE", PIN, 31).status, "ALREADY_DECIDED");

    const bad = open(newAccount()).challengeId;
    const first = send(bad, "APPROVE", WRONG_PIN, 1);
    assert.deepEqual([first.status, first.failedAttempts, first.remainingAttempts], ["INVALID_PIN", 1, 2]);
    send(bad, "APPROVE", WRONG_PIN, 2);
    const locked = send(bad, "APPROVE", WRONG_PIN, 3);
    assert.deepEqual([locked.status, locked.ok, locked.lockedRemainingSec], ["LOCKED_BRUTEFORCE", false, 300]);
    assert.equal(send(open(newAccount()).challengeId, "REJECT", PIN, 1).status, "REJECTED");
    for (const id of ["", "GRD-LOCAL", undefined]) assert.equal(send(id, "APPROVE", PIN, 31).status, "NOT_FOUND");
  }],
  ["dashboard P4: Panic Lock không PIN chỉ cho tài khoản chưa đăng ký, khóa rồi thì không tạo được phiên mới", () => {
    const registered = newAccount();
    const refused = panicLockForDashboard({ account: registered }, NOW);
    assert.deepEqual([refused.status, refused.ok, refused.freezeCode], ["PIN_REQUIRED", false, "CHƯA KHÓA"]);
    assert.equal(createGuardianChallenge({ protectedAccount: registered, amountVnd: 1_000 }, NOW).required, false);
    assert.equal(panicLockForDashboard({ account: registered, pin: PIN }, NOW).ok, true);

    const demo = "870000000081";
    const lock = panicLockForDashboard({ account: demo, reason: "x" }, NOW);
    assert.deepEqual([lock.status, lock.ok, lock.lockedUntil], ["PANIC_FROZEN_24H", true, later(86_400).toISOString()]);
    assert.ok(!JSON.stringify(lock).includes(demo));
    assert.equal(getGuardianAuditChain().at(-1)!.summary.pinVerified, false);
    const again = guardianChallengeForDashboard({ account: demo, amountVnd: 1 }, later(60));
    assert.deepEqual([again.status, again.ok], ["PANIC_FROZEN_24H", false]);
    assert.equal(guardianDecideForDashboard({ challengeId: String(again.challengeId), decision: "APPROVE", pin: "135790" }, later(95)).status, "PANIC_FROZEN_24H");
    for (const account of ["", "abc", undefined]) assert.equal(panicLockForDashboard({ account }, NOW).ok, false);
  }],
  ["router: route mới và định dạng M4 Phase 4 đi qua HTTP route đúng nhánh", () => {
    const post = (name: string, body: unknown) => {
      const res = handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, JSON.stringify(body))!;
      return { status: intelHubHttpStatus(res), res };
    };
    assert.equal(post("behavioral-score", { interKeyIntervalsMs: Array(20).fill(8) }).status, 200);
    assert.equal(post("behavioral-score", { pasteRatio: 2 }).status, 400);
    const account = "870000000091";
    const body = { protectedAccount: account, currentPin: "135790", newPin: "777888" };
    assert.equal(post("guardian/register-pin", { ...body, currentPin: undefined }).status, 400);
    assert.equal(post("guardian/register-pin", { ...body, currentPin: "999999" }).status, 401);
    assert.equal(post("guardian/register-pin", body).status, 200);
    assert.ok("totalRiskScore" in (post("risk-fusion", { amountVnd: 1, isNewRecipient: false }).res.data as DashboardFusionResponse));
    assert.ok("riskScore" in (post("risk-fusion", { amountVnd: 1 }).res.data as GuardedRiskFusionResponse));
    // Lỗi nghiệp vụ theo định dạng dashboard phải là 200, nếu không M4 tự mở phiên cục bộ và bỏ qua khóa thật.
    for (const [name, payload] of [
      ["guardian/challenge", { account: "abc", amountVnd: 1 }],
      ["guardian/decide", { challengeId: "", decision: "APPROVE", pin: "" }],
      ["guardian/panic-lock", { account }],
    ] as const) {
      const { status, res } = post(name, payload);
      assert.deepEqual([status, (res.data as DashboardGuardianResponse).ok], [200, false], name);
    }
  }],
  ["router: guardian và risk-fusion chạy qua HTTP route với mã trạng thái đúng", () => {
    const post = (name: string, body: unknown) => {
      const res = handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, JSON.stringify(body))!;
      return { status: intelHubHttpStatus(res), res };
    };
    const account = newAccount();
    const fusion = post("risk-fusion", { amountVnd: 1_000_000, session: { screenSharing: true } });
    assert.equal((fusion.res.data as GuardedRiskFusionResponse).factors.length, 7);

    const { challengeToken } = post("guardian/challenge", { protectedAccount: account, ...riskyTransfer }).res.data as GuardianChallengeResponse;
    // Thời gian trong body không được dùng để vượt 30 giây chờ.
    const early = post("guardian/decide", { challengeToken, decision: "APPROVE", pin: PIN, now: "2099-01-01T00:00:00Z", timestamp: "2099-01-01T00:00:00Z" });
    assert.deepEqual([early.status, early.res.error?.code], [425, "COOLING_OFF_ACTIVE"]);
    assert.equal(post("guardian/decide", { challengeToken: "x.y", decision: "REJECT", pin: PIN }).status, 401);
    assert.equal(post("guardian/decide", { challengeToken, decision: "REJECT", pin: WRONG_PIN }).status, 401);
    const rejected = post("guardian/decide", { challengeToken, decision: "REJECT", pin: PIN });
    assert.deepEqual([rejected.status, rejected.res.meta.auditHash], [200, getGuardianAuditChain().at(-1)!.hash]);
    assert.equal(post("guardian/decide", { challengeToken, decision: "REJECT", pin: PIN }).status, 409);
    assert.equal(post("guardian/panic-lock", { protectedAccount: account, pin: PIN }).status, 200);
    assert.equal(post("guardian/challenge", { protectedAccount: account, amountVnd: 1 }).status, 423);
    for (let i = 0; i < 2; i++) post("guardian/panic-lock", { protectedAccount: account, pin: WRONG_PIN });
    assert.equal(post("guardian/panic-lock", { protectedAccount: account, pin: WRONG_PIN }).status, 429);
  }],
  ["router: lỗi đầu vào không làm sập và có mã HTTP đúng", () => {
    const status = (method: string, name: string, body: string) =>
      intelHubHttpStatus(handleIntelHubRoute(method, `/api/v1/scam/intel/${name}`, body)!);
    assert.equal(handleIntelHubRoute("POST", "/api/v1/scam/analyze-url", "{}"), null);
    assert.equal(handleIntelHubRoute("POST", "/api/v1/scam/intel/constructor", "{}"), null);
    assert.equal(status("GET", "lookup", ""), 405);
    assert.equal(status("POST", "lookup", "x".repeat(300_000)), 413);
    for (const name of ["lookup", "report", "evaluate-transfer", "evidence-dossier"]) {
      for (const body of ["", "{", "null", "[]", "1", "{}"]) assert.equal(status("POST", name, body), 400, `${name} ${body}`);
    }
    const badBodies: [string, object][] = [
      ["evaluate-transfer", { amountVnd: 1, recentTransfers: [null] }],
      ["evaluate-transfer", { amountVnd: 1, session: null }],
      ["lookup", { identifier: 123 }],
      ["evaluate-transfer", { transfersVnd: "x" }],
      ["risk-fusion", {}],
      ["risk-fusion", { amountVnd: 1, recipient: null }],
      ["risk-fusion", { amountVnd: 1, currentLocation: { latitude: 91, longitude: 0 } }],
      ["risk-fusion", { amountVnd: 1, protectedAccount: "x" }],
      ["guardian/challenge", { amountVnd: 1 }],
      ["guardian/challenge", { protectedAccount: "880000000999" }],
      ["guardian/decide", {}],
      ["guardian/panic-lock", { protectedAccount: "880000000999" }],
      ["guardian/panic-lock", { protectedAccount: "880000000999", pin: 246810 }],
      ["evidence-dossier", { incidentSummary: 1 }],
      ["evidence-dossier", { message: "x" }],
      ["evidence-dossier", { victim: { phone: 912345678 }, message: { text: "x" } }],
      ["evidence-dossier", { receipt: {} }],
      ["evidence-dossier", { suspectIndicators: [null] }],
    ];
    for (const [name, body] of badBodies) assert.equal(status("POST", name, JSON.stringify(body)), 400, JSON.stringify(body));
  }],
  ["router: adapter HTTP cho server ghi đúng status, header và body", async () => {
    const server = createServer((req, res) => {
      const handled = handleIntelHubRequest(req, res, {
        pathname: req.url ?? "/",
        rawBody: '{"value":"0600000101"}',
        secHeaders: { "x-test": "1" },
      });
      if (!handled) res.writeHead(404).end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1/scam/intel`;
      const ok = await fetch(`${base}/lookup`, { method: "POST" });
      assert.deepEqual([ok.status, ok.headers.get("x-test")], [200, "1"]);
      assert.equal(((await ok.json()) as ApiEnvelope<IntelLookupResponse>).data?.verdict, "KNOWN_MALICIOUS");
      assert.equal((await fetch(`${base}/lookup`)).status, 405);
      assert.equal((await fetch(`${base}/khong-co`, { method: "POST" })).status, 404);
    } finally {
      server.closeAllConnections();
      server.close();
    }
  }],

  // ------------------------------------------------------------------ Bloom liên ngân hàng
  ["bloom: công thức m, k đúng toán học và đạt mục tiêu FPR", () => {
    for (const [n, p] of [[1, 0.001], [100, 0.001], [500, 0.001], [10_000, 0.001], [500, 0.0001]]) {
      const { bitSize, hashCount, theoreticalFpr } = optimalBloomParameters(n, p);
      const ideal = (-n * Math.log(p)) / Math.LN2 ** 2;
      assert.ok(bitSize >= ideal && bitSize <= ideal * 1.02 + 16, `m=${bitSize} ideal=${ideal}`);
      assert.equal(hashCount, Math.round((ideal / n) * Math.LN2));
      assert.ok(theoreticalFpr <= p && bitSize % 8 === 0);
    }
    // n = 500, p = 0.001: m xấp xỉ 7.189 bit, k = 10.
    assert.equal(optimalBloomParameters(500).hashCount, 10);
    assert.ok(Math.abs(optimalBloomParameters(500).bitSize - 7_189) < 30);
  }],
  ["bloom: tham số vô lý hoặc FPR lỏng hơn 0.001 bị từ chối", () => {
    for (const n of [0, -1, 1.5, Number.NaN, 1e9]) rejects(() => optimalBloomParameters(n), "INVALID_FILTER");
    for (const p of [0, -0.1, 0.0011, 1, Number.NaN]) rejects(() => optimalBloomParameters(100, p), "INVALID_FILTER");
    rejects(() => buildFederationPackage("BANK_A", [], NOW), "INVALID_FILTER");
    rejects(() => buildFederationPackage("bank a", syntheticAccounts("88", 1), NOW), "INVALID_BANK");
  }],
  ["bloom: 500 phần tử có 0 bỏ sót; 2.000 phần tử ngoài tập có FPR thực nghiệm < 0.005", () => {
    const members = syntheticAccounts("88", 500);
    const outsiders = syntheticAccounts("77", 2_000);
    publishFilter(buildFederationPackage("BANK_STAT", members, later(1)), later(1));
    const baseline = federationStats(later(2)).banks.length;
    assert.equal(baseline, 4);
    const matches = (item: { value: string; kind: "BANK_ACCOUNT" }) => queryFederation(item, later(2)).matchedBankCount;
    assert.equal(members.filter((m) => matches(m) === 0).length, 0, "có phần tử bị bỏ sót");
    const falsePositives = outsiders.reduce((n, o) => n + matches(o), 0);
    // Đếm trên cả 4 bộ lọc: 8.000 phép thử độc lập.
    assert.ok(falsePositives / (outsiders.length * baseline) < 0.005, `FPR=${falsePositives / (outsiders.length * baseline)}`);
  }],
  ["bloom: mật độ bit và FPR đo được khớp lý thuyết", () => {
    const pkg = buildFederationPackage("BANK_B", syntheticAccounts("85", 2_000), NOW);
    let ones = 0;
    for (const byte of Buffer.from(pkg.bloomBase64, "base64")) ones += byte.toString(2).split("1").length - 1;
    const fill = ones / pkg.bitSize;
    assert.ok(Math.abs(fill - (1 - Math.exp((-pkg.hashCount * pkg.itemCount) / pkg.bitSize))) < 0.01, `fill=${fill}`);
    assert.ok(fill ** pkg.hashCount <= 0.001 && bloomFpr(pkg.itemCount, pkg.bitSize, pkg.hashCount) <= 0.001);
  }],
  ["bloom: danh sách rất ngắn vẫn dựng được và được hub chấp nhận", () => {
    for (let n = 1; n <= 40; n++) {
      const pkg = buildFederationPackage(`TINY_${n}`, syntheticAccounts(`84${n % 10}`, n), NOW);
      assert.ok(publishFilter(pkg, NOW).estimatedFpr <= 0.001, `n=${n}`);
    }
  }],
  ["bloom: danh sách ngắn được nâng lên 8.192 bit để FPR thực nghiệm không vượt 0.001", async () => {
    // Trước đây bộ lọc 14 phần tử chỉ 216 bit có FPR đo được khoảng 0,0035 dù công thức báo 0,0008.
    const url = `./intel-hub/cross-bank-psi.ts?restart=${++restarts}`;
    const mod = (await import(url)) as typeof import("./intel-hub/cross-bank-psi");
    const pkg = mod.buildFederationPackage("BANK_SMALL", syntheticAccounts("76", 14), NOW);
    assert.equal(pkg.bitSize, 8_192);
    mod.publishFilter(pkg, NOW);
    // 4 bộ lọc ngắn x 5.000 số ngoài tập = 20.000 phép thử, mức 0.001 tương ứng 20 lần trùng.
    const hits = syntheticAccounts("75", 5_000).reduce((n, o) => n + mod.queryFederation(o, NOW).matchedBankCount, 0);
    assert.equal(mod.federationStats(NOW).banks.length, 4);
    assert.ok(hits <= 4, `${hits} lần trùng`);
  }],
  ["bloom: gói gửi đi không chứa số thô, phần tử trùng chỉ tính một lần", () => {
    const item = { value: "880000001234", kind: "BANK_ACCOUNT" as const };
    const pkg = buildFederationPackage("BANK_C", [item, item, { ...item, value: "8800 0000 1234" }], NOW);
    assert.equal(pkg.itemCount, 1);
    assert.ok(!JSON.stringify(pkg).includes("1234\"") && !Buffer.from(pkg.bloomBase64, "base64").includes(item.value));
    assert.ok(!JSON.stringify(queryFederation(item, NOW)).includes(item.value));
  }],
  ["bloom: chữ ký giả hoặc sửa bất kỳ trường nào đều bị chặn", () => {
    const pkg = buildFederationPackage("BANK_D", syntheticAccounts("83", 20), NOW);
    const forged: Partial<Record<keyof FederationPackage, unknown>>[] = [
      { bankId: "BANK_E" }, { epoch: pkg.epoch + 1 }, { issuedAtMs: pkg.issuedAtMs + 1 }, { itemCount: 21 }, { hashCount: 1 },
      { bitSize: pkg.bitSize + 8 }, { bloomBase64: Buffer.alloc(pkg.bitSize / 8, 255).toString("base64") },
      { hmacSignature: flipBit(pkg.hmacSignature, 0) }, { hmacSignature: "" }, { hmacSignature: undefined }, { hmacSignature: pkg.hmacSignature.slice(2) },
    ];
    for (const change of forged) {
      rejects(() => publishFilter({ ...pkg, ...change } as FederationPackage, NOW), "INVALID_SIGNATURE");
    }
    rejects(() => publishFilter({ ...pkg, extra: 1 } as FederationPackage, NOW), "INVALID_SIGNATURE");
    assert.equal(publishFilter(pkg, NOW).accepted, true);
  }],
  ["bloom: gửi lại gói cũ trong epoch bị từ chối, gói mới hơn thay thế được", () => {
    const first = buildFederationPackage("BANK_F", syntheticAccounts("82", 5), later(10));
    const second = buildFederationPackage("BANK_F", syntheticAccounts("82", 6), later(20));
    publishFilter(second, later(30));
    rejects(() => publishFilter(first, later(31)), "FILTER_REPLAYED");
    rejects(() => publishFilter(second, later(32)), "FILTER_REPLAYED");
    assert.equal(queryFederation(syntheticAccounts("82", 6)[5], later(33)).matchedBankCount >= 1, true);
  }],
  ["bloom: khóa vòng theo epoch, gói và token epoch cũ không dùng được", () => {
    const item = { value: "880000009999", kind: "BANK_ACCOUNT" as const };
    const nextWeek = new Date(T0 + 7 * 86_400_000);
    const pkg = buildFederationPackage("BANK_G", [item], NOW);
    publishFilter(pkg, NOW);
    rejects(() => publishFilter(pkg, nextWeek), "STALE_EPOCH");
    const epoch = currentEpoch(NOW);
    assert.notEqual(computeItemToken(item.value, item.kind, epoch), computeItemToken(item.value, item.kind, epoch + 1));
    assert.equal(queryFederation(item, NOW).matchedBankCount >= 1, true);
    rejects(() => queryFederation({ itemToken: computeItemToken(item.value, item.kind, epoch), epoch }, nextWeek), "STALE_EPOCH");
    // Sang epoch mới bộ lọc cũ bị loại, chỉ còn ngân hàng mô phỏng tự phát hành lại.
    assert.deepEqual(federationStats(nextWeek).banks.map((b) => b.bankId), ["SIM_VCB", "SIM_MBB", "SIM_TCB"]);
  }],
  ["bloom: thành viên hợp lệ gửi bộ lọc bật gần hết bit bị chặn dù chữ ký đúng", async () => {
    // Nạp module với khóa liên minh biết trước để tự ký một gói độc hại.
    process.env.FEDERATION_MASTER_KEY = "test-master-key";
    const url = `./intel-hub/cross-bank-psi.ts?restart=${++restarts}`;
    const mod = (await import(url)) as typeof import("./intel-hub/cross-bank-psi");
    delete process.env.FEDERATION_MASTER_KEY;
    const { createHmac } = await import("node:crypto");
    const sign = (pkg: Omit<FederationPackage, "hmacSignature">) => {
      const key = createHmac("sha256", "test-master-key").update(`BANK|${pkg.bankId}`).digest();
      return { ...pkg, hmacSignature: createHmac("sha256", key).update(`FEDERATION_FILTER|${canonicalJson(pkg)}`).digest("hex") };
    };
    const { hmacSignature: _drop, ...honest } = mod.buildFederationPackage("BANK_EVIL", syntheticAccounts("81", 100), NOW);
    assert.equal(mod.publishFilter(sign(honest), NOW).accepted, true);
    const next = { ...honest, issuedAtMs: honest.issuedAtMs + 1 };
    const bytes = honest.bitSize / 8;
    const attack = (change: Partial<typeof next>, code: string) => rejects(() => mod.publishFilter(sign({ ...next, ...change }), later(1)), code);
    attack({ bloomBase64: Buffer.alloc(bytes, 255).toString("base64") }, "POISONED_FILTER");
    attack({ bloomBase64: Buffer.alloc(bytes, 255).toString("base64"), itemCount: 1_000_000 }, "POISONED_FILTER");
    attack({ bloomBase64: Buffer.alloc(bytes).toString("base64") }, "POISONED_FILTER");
    attack({ itemCount: 1 }, "POISONED_FILTER");
    attack({ bloomBase64: "AAAA" }, "INVALID_FILTER");
    attack({ hashCount: 33 }, "INVALID_FILTER");
    attack({ bitSize: 8_191 }, "INVALID_FILTER");
    attack({ bitSize: 1_024, bloomBase64: Buffer.alloc(128, 1).toString("base64") }, "INVALID_FILTER");
    attack({ issuedAtMs: T0 + 86_400_000 }, "INVALID_FILTER");
  }],
  ["bloom: ngân hàng khác khóa không ký thay được cho nhau", () => {
    const a = buildFederationPackage("BANK_H", syntheticAccounts("80", 3), NOW);
    const b = buildFederationPackage("BANK_I", syntheticAccounts("80", 3), NOW);
    assert.notEqual(a.hmacSignature, b.hmacSignature);
    rejects(() => publishFilter({ ...a, hmacSignature: b.hmacSignature }, NOW), "INVALID_SIGNATURE");
  }],
  ["bloom: truy vấn bằng token cho cùng kết quả mà hub không thấy số thô", () => {
    const item = { value: "990000000101", kind: "BANK_ACCOUNT" as const };
    const epoch = currentEpoch(NOW);
    const raw = queryFederation(item, NOW);
    const blind = queryFederation({ itemToken: computeItemToken(item.value, item.kind, epoch), epoch }, NOW);
    assert.ok(raw.matchedBankCount >= 2);
    assert.deepEqual([blind.matchedBankCount, blind.verdict], [raw.matchedBankCount, "HOLD_GUARDIAN"]);
    for (const itemToken of ["x", "A".repeat(64), 5]) rejects(() => queryFederation({ itemToken: itemToken as string, epoch }, NOW), "INVALID_VALUE");
  }],
  ["bloom: kết quả không nêu tên ngân hàng, không khẳng định an toàn, không tự BLOCK", () => {
    const hit = queryFederation({ value: "0600000101", kind: "PHONE" }, NOW);
    assert.ok(hit.matchedBankCount >= 1 && hit.verdict !== "BLOCK");
    assert.ok(hit.falsePositiveProbability > 0 && hit.falsePositiveProbability < 0.1);
    assert.ok(!/SIM_|BANK_/.test(JSON.stringify(hit)));
    const miss = queryFederation({ value: "123456789012", kind: "BANK_ACCOUNT" }, NOW);
    assert.deepEqual([miss.verdict, miss.matchedBankCount, miss.falsePositiveProbability], ["ALLOW", 0, 0]);
    assert.match(miss.advice, /KHÔNG có nghĩa là an toàn/);
    // Cùng dãy số nhưng khác loại là định danh khác.
    assert.equal(queryFederation({ value: "0600000101", kind: "BANK_ACCOUNT" }, NOW).matchedBankCount, 0);
    rejects(() => queryFederation({ value: "0600000101" }, NOW), "INVALID_KIND");
  }],
  ["bloom: một phép truy vấn chạy ở mức micro giây, không phụ thuộc số phần tử", () => {
    queryFederation({ value: "990000000101", kind: "BANK_ACCOUNT" }, NOW);
    const times = Array.from({ length: 200 }, () => queryFederation({ value: "990000000101", kind: "BANK_ACCOUNT" }, NOW).lookupMicros).sort((a, b) => a - b);
    assert.ok(times[100] < 2_000, `trung vị ${times[100]} micro giây`);
  }],

  // ------------------------------------------------------------------ Cây Merkle RFC 6962
  ["merkle: gốc cây khớp 8 vector chuẩn của Certificate Transparency", () => {
    CT_ROOTS.forEach((root, i) => assert.equal(ctTree(i + 1).root.toString("hex"), root, `n=${i + 1}`));
    assert.equal(buildMerkleTree([]).root.toString("hex"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  }],
  ["merkle: mọi lá của mọi cỡ cây 1-70 đều có bằng chứng đúng", () => {
    for (let size = 1; size <= 70; size++) {
      const data = Array.from({ length: size }, (_, i) => Buffer.from(`leaf-${i}`));
      const { root, auditPaths } = buildMerkleTree(data.map(merkleLeafHash));
      data.forEach((leaf, i) => {
        assert.ok(auditPaths[i].length <= Math.ceil(Math.log2(size)), "auditPath dài quá log2(n)");
        assert.equal(verifyInclusion(leaf, i, size, auditPaths[i], root), true, `size=${size} i=${i}`);
      });
    }
  }],
  ["merkle second-preimage: ghép hai mã băm con làm lá giả bị từ chối", () => {
    const leaves = CT_LEAVES.slice(0, 4).map(merkleLeafHash);
    const { root, auditPaths } = buildMerkleTree(leaves);
    // Nút trong bên trái = H(0x01 || l0 || l1). Kẻ tấn công nộp (l0 || l1) như một "lá" của cây 2 phần tử.
    const fakeLeaf = Buffer.concat([leaves[0], leaves[1]]);
    const rightSubtree = auditPaths[0][1];
    for (const [index, size] of [[0, 2], [0, 4], [1, 2], [0, 3]]) {
      assert.equal(verifyInclusion(fakeLeaf, index, size, [rightSubtree], root), false);
    }
    // Thêm sẵn tiền tố 0x01 vào dữ liệu cũng không qua được vì luôn bị băm kèm 0x00.
    assert.equal(verifyInclusion(Buffer.concat([Buffer.from([1]), fakeLeaf]), 0, 2, [rightSubtree], root), false);
    // Nếu không có phân tách miền thì đòn này thành công: chứng minh test thực sự kiểm tra đúng lỗ hổng.
    const plain = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
    const naive = [Buffer.from("a"), Buffer.from("b"), Buffer.from("c"), Buffer.from("d")].map((d) => plain(d));
    const naiveRoot = plain(plain(naive[0], naive[1]), plain(naive[2], naive[3]));
    assert.ok(plain(plain(Buffer.concat([naive[0], naive[1]])), plain(naive[2], naive[3])).equals(naiveRoot));
  }],
  ["merkle: lật từng bit của gốc và của mọi nút anh em đều bị từ chối", () => {
    const { root, auditPaths } = ctTree(7);
    const path = auditPaths[4].map((h) => h.toString("hex"));
    const check = (p: string[], r: string) => verifyInclusion(CT_LEAVES[4], 4, 7, p.map((h) => Buffer.from(h, "hex")), Buffer.from(r, "hex"));
    assert.equal(check(path, root.toString("hex")), true);
    for (let bit = 0; bit < 256; bit++) {
      assert.equal(check(path, flipBit(root.toString("hex"), bit)), false);
      path.forEach((_, i) => assert.equal(check(path.map((h, j) => (i === j ? flipBit(h, bit) : h)), root.toString("hex")), false));
    }
  }],
  ["merkle: lật từng bit của dữ liệu lá đều bị từ chối", () => {
    const { root, auditPaths } = ctTree(8);
    for (let bit = 0; bit < CT_LEAVES[7].length * 8; bit++) {
      const leaf = Buffer.from(flipBit(CT_LEAVES[7].toString("hex"), bit), "hex");
      assert.equal(verifyInclusion(leaf, 7, 8, auditPaths[7], root), false);
    }
  }],
  ["merkle: sai vị trí, sai cỡ cây, thiếu, thừa hoặc đảo auditPath đều bị từ chối", () => {
    const { root, auditPaths } = ctTree(7);
    const leaf = CT_LEAVES[2];
    const path = auditPaths[2];
    assert.equal(verifyInclusion(leaf, 2, 7, path, root), true);
    for (let i = 0; i < 7; i++) if (i !== 2) assert.equal(verifyInclusion(leaf, i, 7, path, root), false);
    for (const size of [0, 1, 2, 3, 4, 9, 16, -1, 1.5, Number.NaN, Infinity]) assert.equal(verifyInclusion(leaf, 2, size, path, root), false, String(size));
    for (const bad of [path.slice(1), path.slice(0, -1), [...path, path[0]], [...path].reverse(), [], [path[0].subarray(1), ...path.slice(1)]]) {
      assert.equal(verifyInclusion(leaf, 2, 7, bad, root), false);
    }
    for (const index of [-1, 7, 0.5, Number.NaN]) assert.equal(verifyInclusion(leaf, index, 7, path, root), false);
  }],
  ["notary: niêm phong lô, mỗi hồ sơ tự kiểm chứng được, không phụ thuộc thứ tự trường JSON", () => {
    const records = Array.from({ length: 9 }, (_, i) => ({ caseId: `VU-${i}`, lossVnd: i * 1_000_000 }));
    const batch = sealBatch({ records }, NOW);
    assert.deepEqual([batch.treeSize, batch.proofs.length], [9, 9]);
    records.forEach((record, i) => {
      const result = verifyProof({ record, ...batch.proofs[i] });
      assert.deepEqual(result, { valid: true, inclusionValid: true, rootSealed: true, batchId: batch.batchId, sealedAt: NOW.toISOString() });
    });
    assert.equal(verifyProof({ ...batch.proofs[3], record: { lossVnd: 3_000_000, caseId: "VU-3" } }).valid, true);
  }],
  ["notary: sửa hồ sơ, salt, hoặc dùng bằng chứng của hồ sơ khác đều không hợp lệ", () => {
    const records = [{ a: 1 }, { a: 2 }, { a: 3 }];
    const { proofs } = sealBatch({ records }, NOW);
    const check = (change: Partial<VerifyProofRequest>) => verifyProof({ record: records[0], ...proofs[0], ...change }).valid;
    assert.equal(check({}), true);
    assert.equal(check({ record: { a: 2 } }), false);
    assert.equal(check({ record: { a: 1, b: null } }), false);
    assert.equal(check({ record: { a: "1" } }), false);
    assert.equal(check({ salt: flipBit(proofs[0].salt, 0) }), false);
    assert.equal(check({ ...proofs[1] }), false);
    assert.equal(check({ merkleRoot: flipBit(proofs[0].merkleRoot, 255) }), false);
    assert.equal(check({ auditPath: proofs[0].auditPath.map((h) => flipBit(h, 7)) }), false);
  }],
  ["notary: cây tự dựng đúng toán học nhưng không do hub niêm phong thì không hợp lệ", () => {
    const record = { forged: true };
    const salt = "0".repeat(64);
    const root = merkleLeafHash(Buffer.from(canonicalJson({ record, salt }))).toString("hex");
    const r = verifyProof({ record, salt, leafIndex: 0, treeSize: 1, auditPath: [], merkleRoot: root });
    assert.deepEqual([r.inclusionValid, r.rootSealed, r.valid], [true, false, false]);
  }],
  ["notary: bằng chứng không lộ hồ sơ bên cạnh, kể cả khi đoán đúng nội dung", () => {
    const secret = { stk: "880000001111", soTien: 5_000_000 };
    const { proofs } = sealBatch({ records: [{ mine: true }, secret] }, NOW);
    const mine = JSON.stringify(proofs[0]);
    assert.ok(!mine.includes("880000001111"));
    // Không có salt của hồ sơ bên cạnh thì băm thử nội dung đoán đúng cũng không khớp nút anh em.
    const guesses = [canonicalJson(secret), canonicalJson({ record: secret }), canonicalJson({ record: secret, salt: proofs[0].salt })];
    for (const guess of guesses) assert.notEqual(merkleLeafHash(Buffer.from(guess)).toString("hex"), proofs[0].auditPath[0]);
    const twice = sealBatch({ records: [secret, secret] }, NOW);
    assert.notEqual(twice.proofs[0].auditPath[0], twice.proofs[1].auditPath[0]);
  }],
  ["notary: niêm phong nhật ký quyết định giám hộ, người giám hộ kiểm chứng bằng auditHash", () => {
    const approved = decide(openChallenge(newAccount()).token, "APPROVE", 31);
    const batch = sealBatch({ source: "GUARDIAN_DECISIONS" }, NOW);
    const mine = batch.proofs.find((p) => p.record?.auditHash === approved.auditHash);
    assert.ok(mine);
    assert.equal(verifyProof({ ...mine, record: { auditHash: approved.auditHash } }).valid, true);
    assert.ok(!JSON.stringify(batch).includes("accountHash"));
  }],
  ["notary: gốc cây còn sau restart; sửa file thì mất hiệu lực và giữ bằng chứng", async () => {
    const path = join(cacheDir, "notary", "log.json");
    const restart = async () => {
      const url = `./intel-hub/merkle-evidence-notary.ts?restart=${++restarts}`;
      const mod = (await import(url)) as typeof import("./intel-hub/merkle-evidence-notary");
      mod.enableNotaryPersistence(path);
      return mod;
    };
    const record = { caseId: "VU-1", hoTen: "Nguyễn Văn An" };
    const { proofs } = (await restart()).sealBatch({ records: [record, { x: 1 }] });
    assert.equal((await restart()).verifyProof({ record, ...proofs[0] }).valid, true);
    const saved = readFileSync(path, "utf8");
    assert.ok(!saved.includes("Nguyễn") && !saved.includes(proofs[0].salt), "file chỉ được chứa gốc cây");
    writeFileSync(path, saved.replace(proofs[0].merkleRoot, flipBit(proofs[0].merkleRoot, 3)));
    const after = await restart();
    assert.equal(after.verifyProof({ record, ...proofs[0] }).valid, false);
    assert.equal(after.getNotaryLog()[0].eventKind, "AUDIT_TAMPER_DETECTED");
    assert.ok(readdirSync(join(cacheDir, "notary")).some((f) => f.includes(".tampered-")));
  }],
  ["notary: lô rỗng, quá lớn, sai kiểu và bằng chứng sai định dạng bị từ chối", () => {
    for (const records of [[], undefined, "x", {}, Array(513).fill(1)]) rejects(() => sealBatch({ records: records as unknown[] }, NOW), "INVALID_BATCH");
    rejects(() => sealBatch({ source: "ALL" as "RECORDS" }, NOW), "INVALID_SOURCE");
    const good = { record: 1, ...sealBatch({ records: [1, 2] }, NOW).proofs[0] };
    const bad: object[] = [
      { record: undefined }, { salt: "" }, { salt: good.salt.toUpperCase() + "0" }, { auditPath: null }, { auditPath: ["zz"] }, { auditPath: Array(65).fill(good.salt) },
      { merkleRoot: 1 }, { leafIndex: "0" }, { treeSize: null }, { leafIndex: 1e400 },
    ];
    for (const change of bad) rejects(() => verifyProof({ ...good, ...change } as VerifyProofRequest), "INVALID_PROOF");
  }],
  ["notary: lô tối đa 512 hồ sơ niêm phong dưới 1 giây, auditPath chỉ 9 nút", () => {
    const started = performance.now();
    const batch = sealBatch({ records: Array.from({ length: 512 }, (_, i) => ({ i })) }, NOW);
    assert.ok(performance.now() - started < 1_000);
    assert.ok(batch.proofs.every((p) => p.auditPath.length === 9));
    assert.equal(verifyProof({ ...batch.proofs[511], record: { i: 511 } }).valid, true);
  }],

  // ------------------------------------------------------------------ Race condition guardian
  ["race: 20 APPROVE đồng thời qua HTTP cùng một token, đúng 1 lệnh được duyệt", async () => {
    const { token } = openChallenge(newAccount(), new Date(Date.now() - 31_000));
    const before = getGuardianAuditChain().length;
    const results = await Promise.all(Array.from({ length: 20 }, () => postHttp("guardian/decide", { challengeToken: token, decision: "APPROVE", pin: PIN })));
    assert.equal(results.filter((r) => r.status === 200 && r.json.data.transferReleased).length, 1);
    assert.equal(results.filter((r) => r.status === 409 && r.json.error?.code === "CHALLENGE_REPLAYED").length, 19);
    const added = getGuardianAuditChain().slice(before).filter((e) => e.eventKind === "GUARDIAN_APPROVE");
    assert.equal(added.length, 1);
  }],
  ["race: 20 APPROVE đồng thời theo định dạng M4 cùng challengeId, đúng 1 lệnh được duyệt", async () => {
    const { challengeId } = guardianChallengeForDashboard({ account: newAccount(), amountVnd: 5_000_000 }, new Date(Date.now() - 31_000));
    const results = await Promise.all(Array.from({ length: 20 }, () => postHttp("guardian/decide", { challengeId, decision: "APPROVE", pin: PIN })));
    const statuses = results.map((r) => r.json.data.status);
    assert.deepEqual([statuses.filter((x) => x === "APPROVED").length, statuses.filter((x) => x === "ALREADY_DECIDED").length], [1, 19]);
  }],
  ["race: APPROVE, REJECT và PANIC_LOCK tranh nhau một challenge, chỉ một quyết định có hiệu lực", async () => {
    const { token } = openChallenge(newAccount(), new Date(Date.now() - 31_000));
    const kinds = Array.from({ length: 21 }, (_, i) => (["REJECT", "APPROVE", "PANIC_LOCK"] as const)[i % 3]);
    const results = await Promise.all(kinds.map((decision) => postHttp("guardian/decide", { challengeToken: token, decision, pin: PIN })));
    assert.equal(results.filter((r) => r.status === 200).length, 1);
  }],
  ["race: 20 PIN sai gửi cùng lúc chỉ được tính 3 lượt đoán", async () => {
    const account = newAccount();
    const { token } = openChallenge(account, new Date(Date.now() - 31_000));
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => postHttp("guardian/decide", { challengeToken: token, decision: "APPROVE", pin: String(100_000 + i) })),
    );
    assert.equal(results.filter((r) => r.json.error?.code === "INVALID_PIN").length, 2);
    assert.equal(results.filter((r) => r.json.error?.code === "PIN_LOCKED").length, 18);
    assert.equal((await postHttp("guardian/decide", { challengeToken: token, decision: "APPROVE", pin: PIN })).status, 429);
  }],
  ["race: chuỗi nhật ký vẫn toàn vẹn sau khi ghi đồng thời", async () => {
    const tokens = Array.from({ length: 15 }, () => openChallenge(newAccount(), new Date(Date.now() - 31_000)).token);
    await Promise.all(tokens.map((challengeToken) => postHttp("guardian/decide", { challengeToken, decision: "REJECT", pin: PIN })));
    const chain = getGuardianAuditChain();
    assert.equal(verifyAuditChain(chain).ok, true);
    assert.equal(new Set(chain.map((e) => e.index)).size, chain.length);
    const onDisk = JSON.parse(readFileSync(join(cacheDir, "guardian-main", ".local-guardian-audit.json"), "utf8")) as { entries: unknown[] };
    assert.equal(onDisk.entries.length, chain.length);
  }],
  ["race: 20 báo cáo trùng gửi đồng thời chỉ tính một người báo", async () => {
    const body = { value: "dong-thoi.example", category: "PHISHING_TYPOSQUATTING", reporterId: "race" };
    const results = await Promise.all(Array.from({ length: 20 }, () => postHttp("report", body)));
    assert.equal(results.filter((r) => r.json.data.accepted).length, 1);
    assert.equal(lookupIndicator({ value: body.value }).reportCount, 1);
  }],

  // ------------------------------------------------------------------ Đồ thị dòng tiền
  ["flow FAN_IN_HUB: 4 nguồn dồn về rồi đẩy đi bị phát hiện, tài khoản được che", () => {
    const ledger = [tx("a", "M", 5, 0), tx("b", "M", 5, 5), tx("c", "M", 5, 10), tx("d", "M", 5, 15), tx("M", "X", 18, 40)];
    const r = analyzeLedger({ transactions: ledger });
    assert.deepEqual(r.findings.map((f) => [f.pattern, f.severity, f.totalVnd]), [["FAN_IN_HUB", "HIGH", 20_000_000]]);
    assert.equal(r.verdict, "HOLD_GUARDIAN");
    assert.equal(r.freezeCandidates.length, 1);
    assert.equal(r.freezeCandidates[0].accountHash, lookupIndicator({ value: acct("M"), kind: "BANK_ACCOUNT" }).indicatorHash);
    for (const name of ["a", "M", "X"]) assert.ok(!JSON.stringify(r).includes(acct(name)), "lộ số tài khoản thô");
  }],
  ["flow FAN_IN_HUB: biên 4 nguồn và cửa sổ 30 phút", () => {
    const ledger = (sources: number, gap: number) => [
      ...Array.from({ length: sources }, (_, i) => tx(`s${i}`, "M", 5, i * gap)), tx("M", "X", sources * 5, sources * gap + 10),
    ];
    assert.deepEqual(patternsOf(ledger(4, 10)), ["FAN_IN_HUB"]);
    assert.deepEqual(patternsOf(ledger(3, 10)), []);
    assert.deepEqual(patternsOf(ledger(4, 10.1)), []);
    // Một người gửi 4 lần không phải 4 nguồn.
    assert.deepEqual(patternsOf([0, 5, 10, 15].map((m) => tx("a", "M", 5, m)).concat(tx("M", "X", 20, 40))), []);
  }],
  ["flow 0 báo nhầm: cửa hàng đông khách chỉ được ghi nhận, kể cả khi hoàn tiền", () => {
    const customers = Array.from({ length: 12 }, (_, i) => tx(`k${i}`, "SHOP", 3, i));
    const r = analyzeLedger({ transactions: customers });
    assert.deepEqual([r.findings.length, r.verdict, r.freezeCandidates.length, r.observations.length], [0, "ALLOW", 0, 1]);
    assert.deepEqual(patternsOf([...customers, ...customers.map((c, i) => tx(`k${i}`, "SHOP2", 1, 20 + i))]), []);
    // Hoàn tiền một phần hoặc hoàn cho khách cũ cũng không phải trung chuyển.
    assert.deepEqual(patternsOf([tx("k1", "SHOP3", 20, 0), tx("k2", "SHOP3", 20, 10), tx("SHOP3", "k1", 18, 12)]), []);
    const refunds = customers.map((_, i) => tx("SHOP", `k${i}`, 3, 13 + i * 0.1));
    assert.deepEqual(patternsOf([...customers, ...refunds]), []);
  }],
  ["flow RAPID_PASS_THROUGH: từ 80% trong dưới 5 phút, đúng ở cả hai biên", () => {
    const pass = (out: number, minute: number) => patternsOf([tx("V", "M", 100, 0), tx("M", "X", out, minute)]);
    assert.deepEqual(pass(80, 4.99), ["RAPID_PASS_THROUGH"]);
    assert.deepEqual(pass(79.9, 4), []);
    assert.deepEqual(pass(100, 5), []);
    assert.deepEqual(pass(100, -1), [], "tiền ra trước khi vào không phải chuyển tiếp");
    assert.deepEqual(patternsOf([tx("V", "M", 100, 0), tx("M", "X", 30, 1), tx("M", "Y", 30, 2), tx("M", "Z", 25, 3)]), ["RAPID_PASS_THROUGH"]);
    assert.deepEqual(patternsOf([tx("V", "M", 4.9, 0), tx("M", "X", 4.9, 1)]), [], "khoản sinh hoạt nhỏ");
  }],
  ["flow RAPID_PASS_THROUGH: một lần đơn lẻ chỉ cảnh báo, nhiều tầng thì đề xuất phong tỏa", () => {
    const single = analyzeLedger({ transactions: [tx("V", "M", 50, 0), tx("M", "X", 50, 2)] });
    assert.deepEqual([single.verdict, single.freezeCandidates.length, single.reviewAccounts.length], ["WARN", 0, 1]);
    const layered = analyzeLedger({ transactions: [tx("V", "M1", 50, 0), tx("M1", "M2", 49, 2), tx("M2", "M3", 48, 4), tx("M3", "X", 47, 6)] });
    assert.deepEqual([layered.findings.length, layered.freezeCandidates.length, layered.reviewAccounts.length], [3, 3, 0]);
    assert.equal(layered.verdict, "BLOCK");
  }],
  ["flow RAPID_PASS_THROUGH: một khoản ra không bị tính trùng cho nhiều khoản vào", () => {
    // Nhận 3 khoản 10 triệu nhưng chỉ chuyển đi 10 triệu: chỉ 1 khoản được coi là chuyển tiếp.
    const r = analyzeLedger({ transactions: [tx("a", "M", 10, 0), tx("b", "M", 10, 1), tx("c", "M", 10, 2), tx("M", "X", 10, 3)] });
    assert.deepEqual(r.findings.map((f) => f.totalVnd), [10_000_000]);
  }],
  ["flow RAPID_PASS_THROUGH: giả hoàn tiền nhiều hơn số đã nhận vẫn bị tính phần vượt", () => {
    const ledger = [tx("BOSS", "M", 1, 0), tx("V", "M", 100, 10), tx("M", "BOSS", 95, 12)];
    const r = analyzeLedger({ transactions: ledger });
    assert.deepEqual(r.findings.map((f) => [f.pattern, f.totalVnd]), [["RAPID_PASS_THROUGH", 94_000_000]]);
  }],
  ["flow SMURFING_SPLIT: tách 6-9,99 triệu qua trung gian rồi gom về một nơi", () => {
    const split = (million: number, relays = 4) => [
      ...Array.from({ length: relays }, (_, i) => tx("V", `m${i}`, million, i)),
      ...Array.from({ length: relays }, (_, i) => tx(`m${i}`, "BOSS", million * 0.95, 20 + i)),
    ];
    const r = analyzeLedger({ transactions: split(9.9) });
    const finding = r.findings.find((f) => f.pattern === "SMURFING_SPLIT")!;
    assert.deepEqual([finding.totalVnd, finding.moneyPath.length], [39_600_000, 3]);
    assert.ok(r.freezeCandidates.some((a) => a.accountHash === lookupIndicator({ value: acct("BOSS"), kind: "BANK_ACCOUNT" }).indicatorHash));
    assert.ok(!r.freezeCandidates.some((a) => a.accountHash === lookupIndicator({ value: acct("V"), kind: "BANK_ACCOUNT" }).indicatorHash), "nguồn có thể là nạn nhân");
    const has = (ledger: LedgerTransaction[]) => patternsOf(ledger).includes("SMURFING_SPLIT");
    assert.deepEqual([has(split(6)), has(split(5.99)), has(split(9.999999)), has(split(10)), has(split(9, 2)), has(split(9, 3))], [true, false, true, false, false, true]);
  }],
  ["flow SMURFING_SPLIT: trung gian tỏa ra nhiều nơi khác nhau vẫn bị phát hiện", () => {
    const ledger = Array.from({ length: 5 }, (_, i) => [tx("V", `m${i}`, 9, i), tx(`m${i}`, `x${i}`, 8.9, i + 30)]).flat();
    assert.deepEqual(patternsOf(ledger), ["SMURFING_SPLIT"]);
  }],
  ["flow CIRCULAR_WASH: A -> B -> C -> A bị phát hiện đúng một lần với đường đi đầy đủ", () => {
    const r = analyzeLedger({ transactions: [tx("A", "B", 100, 0), tx("B", "C", 98, 10), tx("C", "A", 96, 20)] });
    assert.deepEqual(r.findings.map((f) => [f.pattern, f.severity]), [["CIRCULAR_WASH", "HIGH"]]);
    const path = r.findings[0].moneyPath;
    assert.deepEqual([path.length, path[0]], [4, path[3]]);
    assert.equal(r.freezeCandidates.length, 3);
  }],
  ["flow CIRCULAR_WASH: sai thứ tự thời gian, hao hụt lớn, hoàn tiền 2 chiều không phải vòng rửa tiền", () => {
    assert.deepEqual(patternsOf([tx("A", "B", 100, 20), tx("B", "C", 98, 10), tx("C", "A", 96, 0)]), []);
    assert.deepEqual(patternsOf([tx("A", "B", 100, 0), tx("B", "C", 98, 10), tx("C", "A", 60, 20)]), []);
    assert.deepEqual(patternsOf([tx("A", "B", 100, 0), tx("B", "A", 100, 60)]), []);
    assert.deepEqual(patternsOf([tx("A", "B", 4, 0), tx("B", "C", 4, 10), tx("C", "A", 4, 20)]), []);
    assert.deepEqual(patternsOf([tx("A", "B", 100, 0), tx("B", "C", 98, 10), tx("C", "A", 96, 1_441)]), []);
    assert.deepEqual(patternsOf([tx("A", "A", 100, 0)]), []);
  }],
  ["flow CIRCULAR_WASH: tìm được vòng 6 chặng, vòng 7 chặng nằm ngoài giới hạn", () => {
    const ring = (n: number) => Array.from({ length: n }, (_, i) => tx(`r${i}`, `r${(i + 1) % n}`, 50, i * 8));
    assert.deepEqual(patternsOf(ring(6)), ["CIRCULAR_WASH"]);
    assert.deepEqual(patternsOf(ring(7)), []);
  }],
  ["flow 0 báo nhầm: công ty chi lương cho 50 nhân viên ở mọi mức lương", () => {
    for (const million of [5, 6, 8, 9.99, 15, 30]) {
      const r = analyzeLedger({ transactions: payroll("CTY", 50, million) });
      assert.deepEqual([r.findings.length, r.verdict], [0, "ALLOW"], `lương ${million} triệu`);
    }
  }],
  ["flow 0 báo nhầm: công ty nhận vốn hoặc thu tiền khách rồi chi lương ngay", () => {
    assert.deepEqual(patternsOf([tx("ME", "CTY", 400, 0), ...payroll("CTY", 50, 8, 1)]), []);
    const sales = Array.from({ length: 6 }, (_, i) => tx(`kh${i}`, "CTY", 70, i));
    assert.deepEqual(patternsOf([...sales, ...payroll("CTY", 50, 8, 7)]), []);
  }],
  ["flow: vài nhân viên trả tiền nhà ngay khi nhận lương không bị đề xuất phong tỏa", () => {
    const ledger = [...payroll("CTY", 50, 8), tx("e1", "nha1", 7, 3), tx("e2", "nha2", 7, 3), tx("e3", "nha3", 7, 3)];
    const r = analyzeLedger({ transactions: ledger });
    assert.ok(!r.findings.some((f) => f.pattern !== "RAPID_PASS_THROUGH"));
    assert.deepEqual([r.verdict, r.freezeCandidates.length], ["WARN", 0]);
  }],
  ["flow: giả dạng chi lương nhưng người nhận đồng loạt gom về một nơi vẫn bị phát hiện", () => {
    const ledger = [...payroll("GIA", 20, 8), ...Array.from({ length: 20 }, (_, i) => tx(`e${i}`, "BOSS", 7.9, 10 + i * 0.1))];
    assert.ok(patternsOf(ledger).includes("SMURFING_SPLIT"));
  }],
  ["flow 0 báo nhầm: hoàn tiền đầy đủ, trả nợ và chi tiêu thường ngày", () => {
    assert.deepEqual(patternsOf([tx("KH", "SHOP", 20, 0), tx("SHOP", "KH", 20, 2)]), []);
    const random = seededRandom(7);
    const daily = Array.from({ length: 300 }, (_, i) => tx(`u${Math.floor(random() * 80)}`, `v${Math.floor(random() * 80)}`, 0.05 + random() * 2, i * 9));
    const r = analyzeLedger({ transactions: daily });
    assert.deepEqual([r.findings.length, r.verdict], [0, "ALLOW"]);
  }],
  ["flow: kết quả không phụ thuộc thứ tự giao dịch gửi lên", () => {
    const ledger = [tx("A", "B", 100, 0), tx("B", "C", 98, 2), tx("C", "A", 96, 4), tx("V", "M", 50, 1), tx("M", "X", 50, 3)];
    const normalize = (transactions: LedgerTransaction[]) => JSON.stringify(analyzeLedger({ transactions }).findings.map((f) => [f.pattern, f.severity, f.totalVnd]).sort());
    assert.equal(normalize([...ledger].reverse()), normalize(ledger));
  }],
  ["flow: sổ cái dày đặc không làm treo server và báo rõ khi dừng sớm", () => {
    const random = seededRandom(11);
    const dense = Array.from({ length: 2_500 }, (_, i) => tx(`n${Math.floor(random() * 25)}`, `n${Math.floor(random() * 25)}`, 8 + random(), i * 0.01));
    const hubs = [
      ...Array.from({ length: 1_200 }, (_, i) => tx("V", `h${i % 3}`, 9, i * 0.001)), ...Array.from({ length: 1_200 }, (_, i) => tx(`h${i % 3}`, `z${i}`, 9, 2 + i * 0.001)),
    ];
    for (const transactions of [dense, hubs]) {
      const started = performance.now();
      const r = analyzeLedger({ transactions });
      assert.ok(performance.now() - started < 3_000, `${performance.now() - started} ms`);
      assert.ok(r.findings.length <= 100);
    }
    assert.equal(analyzeLedger({ transactions: dense }).searchTruncated, true);
  }],
  ["flow: sổ cái sai định dạng bị từ chối", () => {
    const good = tx("a", "b", 1, 0);
    const bad: [object, string][] = [
      [{ id: "" }, "INVALID_LEDGER"], [{ id: "<script>" }, "INVALID_LEDGER"], [{ amountVnd: 0 }, "INVALID_AMOUNT"], [{ amountVnd: 1.5 }, "INVALID_AMOUNT"],
      [{ amountVnd: "1" }, "INVALID_AMOUNT"], [{ timestampMs: -1 }, "INVALID_TIMESTAMP"], [{ timestampMs: "2026" }, "INVALID_TIMESTAMP"],
      [{ fromAccount: "abc" }, "UNRECOGNIZED_INDICATOR"], [{ toAccount: null }, "UNRECOGNIZED_INDICATOR"],
    ];
    for (const [change, code] of bad) rejects(() => analyzeLedger({ transactions: [{ ...good, ...change }] }), code);
    rejects(() => analyzeLedger({ transactions: [good, good] }), "INVALID_LEDGER");
    for (const transactions of [[], null, "x", [null], Array(5_001).fill(good)]) rejects(() => analyzeLedger({ transactions } as never), "INVALID_LEDGER");
  }],

  // ------------------------------------------------------------------ M4 Phase 6 và HTTP
  ["dashboard P6: bot 8 ms, dán trong cuộc gọi, gõ tự nhiên ra đúng profile và metrics", () => {
    const bot = behavioralScoreForDashboard({ interKeyIntervalsMs: [8, 8, 8, 9, 8, 8, 8, 8], pasteDetected: false, activeCallDetected: false });
    assert.deepEqual([bot.verdict, bot.behavioralProfile], ["BLOCK", "AUTOMATED_RAT_BOT_KEYSTROKES"]);
    assert.deepEqual(bot.metrics, { sampleCount: 8, meanIntervalMs: 8.1, stdDevMs: 0.3, pasteDetected: false, activeCallDetected: false });
    const coerced = behavioralScoreForDashboard({ interKeyIntervalsMs: [], pasteDetected: true, activeCallDetected: true });
    assert.deepEqual([coerced.verdict, coerced.behavioralProfile], ["WARN", "COERCED_VICTIM_PASTE_IN_CALL"]);
    const human = behavioralScoreForDashboard({ interKeyIntervalsMs: [142, 98, 210, 175, 88, 320, 130, 160], pasteDetected: false, activeCallDetected: true });
    assert.deepEqual([human.verdict, human.behavioralProfile, human.signals.length], ["ALLOW", "ORGANIC_HUMAN_TYPING", 1]);
  }],
  ["dashboard P6: mảng rỗng, giá trị hỏng, phiên gõ rất dài vẫn có kết quả", () => {
    const run = (interKeyIntervalsMs: unknown) => behavioralScoreForDashboard({ interKeyIntervalsMs: interKeyIntervalsMs as number[], pasteDetected: false, activeCallDetected: false });
    for (const value of [[], null, "x", [null, "8", -1, 1e9], [8, 8]]) assert.deepEqual([run(value).behavioralProfile, run(value).verdict], ["INSUFFICIENT_DATA", "ALLOW"]);
    const long = run(Array.from({ length: 5_000 }, (_, i) => (i < 3_000 ? 120 + (i % 7) * 30 : 8)));
    assert.deepEqual([long.metrics.sampleCount, long.verdict], [2_000, "BLOCK"]);
  }],
  ["http: cả 16 route của intel-hub trả 200 với payload hợp lệ, API gốc giữ nguyên định dạng", async () => {
    const account = "870000000101";
    const pkg = buildFederationPackage("BANK_HTTP", syntheticAccounts("79", 3), new Date());
    const sealed = sealBatch({ records: [{ a: 1 }] });
    const payloads: Record<string, unknown> = {
      lookup: { value: "0600000101" },
      report: { value: "http-route.example", category: "PHISHING_TYPOSQUATTING", reporterId: "http" },
      "evaluate-transfer": { amountVnd: 1_000_000 },
      "evidence-dossier": { message: { text: "Công an yêu cầu chuyển ngay" } },
      "behavioral-score": { interKeyIntervalsMs: Array(10).fill(8) },
      "risk-fusion": { amountVnd: 1_000_000 },
      "guardian/challenge": { protectedAccount: account, ...riskyTransfer },
      "guardian/decide": { challengeToken: openChallenge(newAccount(), new Date()).token, decision: "REJECT", pin: PIN },
      "guardian/register-pin": { protectedAccount: account, currentPin: "135790", newPin: "777888" },
      "guardian/panic-lock": { protectedAccount: account, pin: "777888" },
      "federation/publish-filter": pkg,
      "federation/query-psi": { value: "990000000101", kind: "BANK_ACCOUNT" },
      "notary/seal-batch": { records: [{ a: 1 }, { b: 2 }] },
      "notary/verify-proof": { record: { a: 1 }, ...sealed.proofs[0] },
      "flow/analyze-ledger": { transactions: [tx("A", "B", 100, 0), tx("B", "C", 98, 2), tx("C", "A", 96, 4)] },
    };
    assert.equal(INTEL_HUB_ROUTES.length, 16);
    assert.deepEqual(INTEL_HUB_ROUTES.filter((r) => r.startsWith("POST ")).map((r) => r.slice(5)).sort(), Object.keys(payloads).sort());
    const data: Record<string, any> = {};
    for (const [name, body] of Object.entries(payloads)) {
      const { status, json } = await postHttp(name, body);
      assert.deepEqual([status, json.success, json.meta.service], [200, true, "anti-scam"], `${name}: ${JSON.stringify(json.error)}`);
      data[name] = json.data;
    }
    assert.equal(data["behavioral-score"].pattern, "AUTOMATION_BOT");
    assert.equal((data["notary/seal-batch"] as SealBatchResponse).treeSize, 2);
    assert.equal((data["notary/verify-proof"] as VerifyProofResponse).valid, true);
    const stats = await fetch(`${process.env.ANTI_SCAM_URL}/api/v1/scam/intel/federation/stats`);
    const json = (await stats.json()) as ApiEnvelope<ReturnType<typeof federationStats>>;
    assert.ok(stats.status === 200 && json.data!.banks.filter((b) => b.simulated).length === 3 && json.data!.limitation);
  }],
  ["http: sai phương thức trả 405 ở mọi route, mã lỗi mật mã đúng", async () => {
    for (const route of INTEL_HUB_ROUTES) {
      const [method, name] = route.split(" ");
      const envelope = handleIntelHubRoute(method === "GET" ? "POST" : "GET", `/api/v1/scam/intel/${name}`, "{}")!;
      assert.equal(intelHubHttpStatus(envelope), 405, route);
    }
    const pkg = buildFederationPackage("BANK_BAD", syntheticAccounts("78", 3), new Date());
    assert.equal((await postHttp("federation/publish-filter", { ...pkg, itemCount: 9 })).status, 401);
    assert.equal((await postHttp("federation/publish-filter", pkg)).status, 200);
    assert.equal((await postHttp("federation/publish-filter", pkg)).status, 409);
    assert.equal((await postHttp("notary/verify-proof", {})).status, 400);
  }],
  ["fuzz: 4.000 body ngẫu nhiên trên mọi route POST không gây lỗi 500", () => {
    const random = seededRandom(20_261_212);
    const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)];
    const fields = [
      "value", "kind", "identifier", "category", "reporterId", "amountVnd", "timestamp", "recentTransfers", "session", "recipientAccount", "transfersVnd", "windowMinutes",
      "message", "victim", "narrative", "receipt", "transfer", "suspectIndicators", "incidentTitle", "incidentSummary", "suspectPhone", "interKeyIntervalsMs", "pasteRatio",
      "baseline", "pasteDetected", "currentLocation", "previousSession", "behavior", "recipient", "hourOfDay", "prevLat", "prevLng", "currLat", "currLng", "elapsedMinutes",
      "recentTransferCount15m", "dailyCumulativeVnd", "account", "protectedAccount", "pin", "challengeToken", "challengeId", "decision", "currentPin", "newPin", "bankId", "epoch",
      "itemToken", "hmacSignature", "bloomBase64", "records", "source", "record", "salt", "auditPath", "merkleRoot", "leafIndex", "treeSize", "transactions", "__proto__", "constructor",
    ];
    const scalars = [
      null, true, false, 0, -1, 1.5, 1e308, Number.MAX_SAFE_INTEGER, 9_900_000, "", " ", "a", "0600000101", "990000000101", "https://x.example/a?b", "http://[::1]", "//", "%00", "\u0000",
      "2026-12-12T00:00:00Z", "2026-13-45", "999999999999999999999", "\ud800", "𝟘𝟡𝟙𝟚", "BANK_ACCOUNT", "URL", "APPROVE", "a.b", "a.b.c", "135790", "x".repeat(3_000), "0".repeat(64),
    ];
    const generate = (depth: number): unknown => {
      const roll = random();
      if (depth === 0 || roll < 0.6) return pick(scalars);
      if (roll < 0.8) return Array.from({ length: Math.floor(random() * 4) }, () => generate(depth - 1));
      return Object.fromEntries(Array.from({ length: Math.floor(random() * 5) }, () => [pick([...fields, "text", "id", "latitude", "longitude", "meanMs", "stdDevMs", "result"]), generate(depth - 1)]));
    };
    const routes = INTEL_HUB_ROUTES.filter((r) => r.startsWith("POST ")).map((r) => r.slice(5));
    for (let i = 0; i < 4_000; i++) {
      const name = routes[i % routes.length];
      const body = JSON.stringify(Object.fromEntries(Array.from({ length: 1 + Math.floor(random() * 8) }, () => [pick(fields), generate(3)])));
      const res = handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, body)!;
      assert.notEqual(res.error?.code, "INTERNAL_ERROR", `${name} ${body.slice(0, 400)}`);
      assert.ok(res.success || (res.error!.code && res.error!.message));
    }
  }],
  ["fuzz: JSON hỏng và lồng rất sâu không làm sập tiến trình", () => {
    for (const body of ["[".repeat(100_000), '{"a":'.repeat(40_000), "\u0000", "{\"a\":1}}", "NaN", `{"records":${"[".repeat(50_000)}${"]".repeat(50_000)}}`]) {
      for (const name of ["lookup", "notary/seal-batch", "federation/publish-filter", "flow/analyze-ledger"]) {
        const status = intelHubHttpStatus(handleIntelHubRoute("POST", `/api/v1/scam/intel/${name}`, body)!);
        assert.ok([400, 413].includes(status), `${name}: ${status}`);
      }
    }
  }],
];

const phase4Url = m4Client("phase4-client.ts");
if (existsSync(phase4Url)) {
  tests.push(["dashboard P4: client thật của M4 nhận dữ liệu sống cho risk-fusion và guardian/*", async () => {
    await startContractServer();
    const client = (await import(phase4Url.href)) as Record<string, (body: unknown) => Promise<ApiEnvelope<Record<string, any>>>>;
    const call = async (name: string, body: unknown) => {
      const res = await client[name](body);
      assert.equal(res.meta.service, "anti-scam", `${name} rơi về fallback của M4: ${JSON.stringify(body)}`);
      return res.data!;
    };
    const fusion = await call("riskFusionResilient", { amountVnd: 29_500_000, isNewRecipient: true, activeCallOrAccessibility: true });
    assert.equal(fusion.factors.length, 7);
    await call("riskFusionResilient", { amountVnd: 0, isNewRecipient: false, activeCallOrAccessibility: false });
    const account = "870000000095";
    const { challengeId } = await call("createGuardianChallengeResilient", { account, amountVnd: 29_500_000, guardianPhone: "0600000101" });
    const decision = (pin: string, kind = "APPROVE") => call("decideGuardianChallengeResilient", { challengeId, decision: kind, pin });
    assert.equal((await decision("135790")).status, "COOLING_OFF");
    const statuses: string[] = [];
    for (let i = 0; i < 4; i++) statuses.push((await decision(WRONG_PIN)).status);
    assert.deepEqual(statuses, ["INVALID_PIN", "INVALID_PIN", "LOCKED_BRUTEFORCE", "LOCKED_BRUTEFORCE"]);
    assert.equal((await call("guardianPanicLockResilient", { challengeId, account, reason: "x" })).status, "PANIC_FROZEN_24H");
    assert.equal((await call("createGuardianChallengeResilient", { account, amountVnd: 1 })).status, "PANIC_FROZEN_24H");
  }]);
} else {
  console.log("SKIP  dashboard P4: chưa có apps/web-dashboard/src/phase4-client.ts trên nhánh này");
}

const phase6Url = m4Client("phase6-client.ts");
if (existsSync(phase6Url)) {
  tests.push(["dashboard P6: client thật của M4 nhận dữ liệu sống cho behavioral-score", async () => {
    await startContractServer();
    const client = (await import(phase6Url.href)) as {
      behavioralScoreResilient(body: unknown): Promise<ApiEnvelope<DashboardBehaviorResponse> & { viaLiveService: boolean }>;
    };
    const bodies = [
      { interKeyIntervalsMs: [8, 8, 8, 9, 8, 8, 8, 8], pasteDetected: false, activeCallDetected: false },
      { interKeyIntervalsMs: [], pasteDetected: true, activeCallDetected: true, fieldName: "recipient_account" },
      { interKeyIntervalsMs: [Number.NaN, 120], pasteDetected: false, activeCallDetected: false },
    ];
    const profiles: string[] = [];
    for (const body of bodies) {
      const res = await client.behavioralScoreResilient(body);
      assert.deepEqual([res.viaLiveService, res.meta.service], [true, "anti-scam"], JSON.stringify(body));
      profiles.push(res.data!.behavioralProfile);
    }
    assert.deepEqual(profiles, ["AUTOMATED_RAT_BOT_KEYSTROKES", "COERCED_VICTIM_PASTE_IN_CALL", "INSUFFICIENT_DATA"]);
  }]);
} else {
  console.log("SKIP  dashboard P6: chưa có apps/web-dashboard/src/phase6-client.ts trên nhánh này");
}

/** Giả API Claude đúng luật hiện hành: model đã ngừng trả 404, gửi temperature trả 400, khối suy nghĩ có thể đứng trước chữ. */
async function withFakeClaude(reply: object, run: (calls: Array<Record<string, any>>) => Promise<void>): Promise<void> {
  const realFetch = globalThis.fetch;
  const names = ["GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ANTHROPIC_SCAM_MODEL", "ANTHROPIC_VISION_MODEL"];
  const saved = names.map((n) => process.env[n]);
  names.forEach((n) => delete process.env[n]);
  process.env.ANTHROPIC_API_KEY = "sk-ant-test-khong-that";
  const calls: Array<Record<string, any>> = [];
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    assert.equal(String(url), "https://api.anthropic.com/v1/messages");
    const body = JSON.parse(String(init?.body));
    calls.push({ ...body, version: new Headers(init?.headers).get("anthropic-version") });
    if (/claude-(?:2|3|sonnet-4|opus-4-[01])/.test(body.model)) return new Response("{}", { status: 404 });
    if (["temperature", "top_p", "top_k"].some((k) => k in body)) return new Response("{}", { status: 400 });
    return Response.json({ content: [{ type: "thinking", thinking: "" }, { type: "text", text: `Kết quả: ${JSON.stringify(reply)}` }] });
  }) as typeof fetch;
  try {
    await run(calls);
  } finally {
    globalThis.fetch = realFetch;
    names.forEach((n, i) => (saved[i] === undefined ? delete process.env[n] : (process.env[n] = saved[i])));
  }
}

tests.push(["Claude dự phòng: chấm tin nhắn bằng model còn phục vụ, không gửi tham số bị từ chối", async () => {
  const { analyzeMessageAndVoice, getAntiScamAiStatus } = await import("./engines/message-voice-radar.js");
  await withFakeClaude({ riskScore: 91, riskLevel: "CRITICAL", category: "BANK_OTP_THEFT", redFlags: ["Cờ từ Claude"], urgentAdvice: "Dừng lại" }, async (calls) => {
    const out = await analyzeMessageAndVoice({ text: "Alo, số 0912345678 đây, tí nữa gặp nhé", channel: "SMS" });
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.model, "claude-haiku-5-5");
    assert.ok(!JSON.stringify(calls[0]).includes("0912345678"), "số điện thoại phải được che trước khi gửi");
    assert.equal(out.engine, "llm+rules");
    assert.equal(out.data.riskScore, 91);
    assert.ok(out.data.redFlags.some((f) => f.includes("Cờ từ Claude")), JSON.stringify(out.data.redFlags));
    assert.equal(getAntiScamAiStatus().providers.find((p) => p.provider === "anthropic")?.model, "claude-haiku-5-5");
    process.env.ANTHROPIC_SCAM_MODEL = "claude-opus-5-5";
    await analyzeMessageAndVoice({ text: "Alo, tí nữa gặp nhé bạn", channel: "SMS" });
    assert.deepEqual([calls[1]!.model, "thinking" in calls[1]!], ["claude-opus-5-5", false], "model tự chọn không nhận tham số riêng của Haiku");
  });
}]);

tests.push(["Claude dự phòng: đọc ảnh biên lai bằng model còn phục vụ", async () => {
  const { analyzeReceiptForensics, getVisionAiStatus } = await import("./engines/vision-receipt-forensics.js");
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
  await withFakeClaude({ bankName: "Vietcombank", amountVnd: 1234567, aiSuspicionScore: 88, aiRiskLevel: "CRITICAL", visualForgerySignals: ["Lệch phông chữ"] }, async (calls) => {
    const out = await analyzeReceiptForensics({ fileName: "bien-lai.png", mimeType: "image/png", imageBase64: png });
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.model, "claude-haiku-5-5");
    assert.equal(calls[0]!.messages[0].content[0].source.media_type, "image/png");
    assert.equal(out.engine, "llm+rules");
    assert.equal(out.data.ocrExtracted.amountVnd, 1234567);
    assert.equal(getVisionAiStatus().providers.find((p) => p.provider === "anthropic")?.model, "claude-haiku-5-5");
  });
}]);

tests.push(["Khóa phiên qua header: đọc tin nhắn và ảnh biên lai bằng đúng hãng, khóa không lộ", async () => {
  // Máy chủ tự mở cổng khi được nạp; bài này cần cổng riêng.
  process.env.DISABLE_AUTO_LISTEN = "1";
  const { server } = await import("./index.js");
  const realFetch = globalThis.fetch;
  const listening = server.listening ? server : await new Promise<typeof server>((ok) => server.listen(0, "127.0.0.1", () => ok(server)));
  const base = `http://127.0.0.1:${(listening.address() as { port: number }).port}`;
  const key = `AIza${"k".repeat(35)}`;
  const calls: Array<{ url: string; key: string | null; body: any }> = [];
  let reply: object = {};
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    if (String(url).startsWith(base)) return realFetch(url, init);
    calls.push({ url: String(url), key: new Headers(init?.headers).get("x-goog-api-key"), body: JSON.parse(String(init?.body)) });
    return Response.json({ candidates: [{ content: { parts: [{ text: JSON.stringify(reply) }] } }] });
  }) as typeof fetch;
  const post = async (path: string, body: object, headers: Record<string, string> = {}) =>
    (await realFetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) })).json() as Promise<any>;
  try {
    reply = { riskScore: 88, riskLevel: "CRITICAL", category: "BANK_OTP_THEFT", redFlags: ["Cờ từ Gemini"], urgentAdvice: "Dừng lại" };
    const message = await post("/api/v1/scam/analyze-message", { text: "Em ơi gọi lại số 0912345678 nhé", channel: "ZALO" }, { "x-ai-api-key": key, "x-ai-provider": "gemini" });
    assert.equal(message.meta.engine, "llm+rules");
    assert.ok(JSON.stringify(message.data.redFlags).includes("Cờ từ Gemini"));
    assert.ok(calls[0]!.key === key && !calls[0]!.url.includes(key) && !JSON.stringify(calls[0]!.body).includes("0912345678"));
    assert.ok(!JSON.stringify(message).includes(key), "khóa không được quay lại trình duyệt");

    reply = { bankName: "Vietcombank", amountVnd: 777000, aiSuspicionScore: 20, aiRiskLevel: "LOW", visualForgerySignals: [] };
    const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    const receipt = await post("/api/v1/scam/analyze-receipt", { fileName: "bill.png", mimeType: "image/png", imageBase64: png }, { "x-ai-api-key": key });
    assert.equal(receipt.data.ocrExtracted.amountVnd, 777000, JSON.stringify(receipt).slice(0, 300));
    assert.ok(calls[1]!.body.contents[0].parts.some((p: any) => p.inline_data?.data === png), "ảnh thật phải được gửi đi");

    const count = calls.length;
    assert.equal((await post("/api/v1/scam/analyze-message", { text: "Tối nay ăn gì", channel: "SMS" })).meta.engine, "deterministic-rules-fallback");
    assert.equal(calls.length, count, "yêu cầu không kèm khóa thì không gọi AI");
  } finally {
    globalThis.fetch = realFetch;
    server.closeAllConnections();
    server.close();
  }
}]);

tests.push(["Tiện ích trình duyệt: canh ô nhập mặc định tắt, không gửi dữ liệu, danh sách tên miền khớp lõi", async () => {
  const { OFFICIAL_VN_DOMAINS } = await import("@hackathon/security-core");
  const read = (file: string) => readFileSync(new URL(`../chrome-extension/${file}`, import.meta.url), "utf8");
  const manifest = JSON.parse(read("manifest.json")) as { permissions: string[]; content_scripts: { js: string[] }[] };
  assert.deepEqual(manifest.content_scripts[0]!.js, ["pii-detector.js", "pii-form-guard.js", "content.js"], "bộ nhận diện phải nạp trước lớp canh");
  assert.ok(manifest.permissions.includes("storage"));
  const guard = read("pii-form-guard.js");
  const listed = [...guard.slice(guard.indexOf("VERIFIED_DOMAINS = ["), guard.indexOf("];", guard.indexOf("VERIFIED_DOMAINS = ["))).matchAll(/"([a-z0-9.-]+)"/g)].map((m) => m[1]!);
  assert.deepEqual([...new Set(listed)].sort(), [...new Set(OFFICIAL_VN_DOMAINS.flatMap((d) => d.domains))].sort());
  assert.ok(!/fetch\(|XMLHttpRequest|sendMessage|sendBeacon/.test(guard), "lớp canh không được gửi gì ra khỏi trang");
  const injected = read("styles.css").replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{/g);
  for (const [, selector] of injected) assert.ok(selector!.split(",").every((s) => /vn-ai-shield|^\s*(?:@|from|to|\d)/.test(s)), `styles.css chèn vào mọi trang nên không được có "${selector!.trim()}"`);
  for (const file of ["pii-form-guard.js", "popup.js"]) assert.match(read(file), /piiShield: "DENY"/, `${file}: chưa chọn thì là DENY`);
}]);

let failed = 0;
for (const [name, run] of tests) {
  try {
    await run();
    console.log(`PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`FAIL  ${name}\n`, err);
  }
}

if (contractServer) {
  (contractServer as Server).closeAllConnections();
  (contractServer as Server).close();
}

// Engines được viết song song: chỉ kiểm tra nạp được, lỗi ở đó không làm hỏng kết quả intel-hub.
const enginesDir = new URL("./engines/", import.meta.url);
const engineFiles = existsSync(enginesDir) ? readdirSync(enginesDir).filter((f) => f.endsWith(".ts")) : [];
if (engineFiles.length === 0) console.log("SKIP  engines: chưa có file");
for (const file of engineFiles) {
  try {
    const mod = (await import(new URL(file, enginesDir).href)) as Record<string, unknown>;
    console.log(`LOAD  engines/${file}: ${Object.keys(mod).join(", ") || "(không export)"}`);
    if (typeof mod.analyzePhishingUrl === "function") {
      const result = mod.analyzePhishingUrl("https://vietcombank-login.xyz") as { riskScore?: number };
      console.log(`      liên thông analyzePhishingUrl: riskScore=${result.riskScore}`);
    }
  } catch (err) {
    console.warn(`WARN  engines/${file} chưa sẵn sàng: ${err instanceof Error ? err.message : err}`);
  }
}

console.log(`\n${tests.length - failed}/${tests.length} nhóm kiểm thử intel-hub đạt`);
process.exitCode = failed > 0 ? 1 : 0;
