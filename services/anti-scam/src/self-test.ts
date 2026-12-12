/** Chạy từ thư mục gốc: npx tsx services/anti-scam/src/self-test.ts */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ApiEnvelope } from "@hackathon/contracts";
import { appendAuditEntry, verifyAuditChain } from "@hackathon/security-core";
import {
  type BehavioralRequest,
  type DashboardDossierResponse,
  type DashboardFusionResponse,
  type DashboardGuardianResponse,
  type DashboardLookupResponse,
  type DashboardTransferResponse,
  type EvidenceDossier,
  type EvidenceDossierRequest,
  type IntelLookupResponse,
  type GuardedRiskFusionResponse,
  type GuardianChallengeResponse,
  type GuardianDecision,
  type IntelReportResponse,
  type RiskFactorId,
  type RiskFusionRequest,
  type TransferEvaluateResponse,
  IntelInputError,
  SEED_INDICATORS,
  assessGuardedRiskFusion,
  assessRiskFusion,
  createDossierForDashboard,
  createEvidenceDossier,
  createGuardianChallenge,
  decideGuardianChallenge,
  dumpRegistry,
  enableGuardianPersistence,
  enableRegistryPersistence,
  evaluateTransfer,
  evaluateTransferForDashboard,
  getGuardianAuditChain,
  guardianChallengeForDashboard,
  guardianDecideForDashboard,
  handleIntelHubRequest,
  handleIntelHubRoute,
  haversineKm,
  intelHubHttpStatus,
  lookupForDashboard,
  lookupIndicator,
  panicLockAccount,
  panicLockForDashboard,
  registerGuardianPin,
  registerPinWithProof,
  riskFusionForDashboard,
  scoreBehavior,
  reportIndicator,
  verifyEvidenceDossier,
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

const tests: [string, () => void | Promise<void>][] = [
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
    const clean = lookupIndicator({ value: "123456789012" });
    assert.equal(clean.verdict, "NO_RECORD");
    assert.match(clean.advice, /KHÔNG có nghĩa là an toàn/);
    const url = lookupIndicator({ value: "https://vietcombank-login.xyz" });
    assert.equal(url.verdict, "NO_RECORD");
    assert.ok(url.riskScore >= 60);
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
    const unknown = post<DashboardLookupResponse>("lookup", { identifier: "123456789012" }).data;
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
