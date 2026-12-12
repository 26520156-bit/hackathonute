/** Chạy từ thư mục gốc: npx tsx services/anti-scam/src/self-test.ts */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ApiEnvelope } from "@hackathon/contracts";
import { verifyAuditChain } from "@hackathon/security-core";
import {
  type DashboardDossierResponse,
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
  handleIntelHubRequest,
  handleIntelHubRoute,
  haversineKm,
  intelHubHttpStatus,
  lookupForDashboard,
  lookupIndicator,
  panicLockAccount,
  registerGuardianPin,
  reportIndicator,
  verifyEvidenceDossier,
} from "./intel-hub/index";

// Bật trước với file tạm để bộ test không chạm vào dữ liệu demo thật.
const cacheDir = mkdtempSync(join(tmpdir(), "intel-hub-test-"));
enableRegistryPersistence(join(cacheDir, "main.json"));
process.env.GUARDIAN_PIN = "135790";
enableGuardianPersistence(join(cacheDir, "locks", "main.json"));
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
  ["guardian: APPROVE sớm bị chặn tới đúng giây thứ 30, không tốn lượt PIN và không tiêu nonce", () => {
    const { token } = openChallenge(newAccount());
    for (const seconds of [0, 1, 29.999]) rejects(() => decide(token, "APPROVE", seconds), "COOLING_OFF_ACTIVE");
    for (let i = 0; i < 5; i++) rejects(() => decide(token, "APPROVE", 5, WRONG_PIN), "COOLING_OFF_ACTIVE");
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
  ["guardian: tạo challenge mới hoặc đổi endpoint không được thêm lượt thử PIN", () => {
    const account = newAccount();
    rejects(() => decide(openChallenge(account).token, "REJECT", 1, WRONG_PIN), "INVALID_PIN");
    rejects(() => panicLockAccount({ protectedAccount: account, pin: WRONG_PIN }, later(2)), "INVALID_PIN");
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
    const file = join(cacheDir, "locks", "restart.json");
    const restart = async () => {
      const url = `./intel-hub/guardian-escrow.ts?restart=${++restarts}`;
      const mod = (await import(url)) as typeof import("./intel-hub/guardian-escrow");
      mod.enableGuardianPersistence(file);
      return mod;
    };
    const account = "870000000002";
    const before = await restart();
    const { challengeToken } = before.createGuardianChallenge({ protectedAccount: account, ...riskyTransfer });
    before.panicLockAccount({ protectedAccount: account, pin: "135790" });
    assert.ok(!readFileSync(file, "utf8").includes(account));
    const after = await restart();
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
    const clientUrl = new URL("../../../apps/web-dashboard/src/phase2-client.ts", import.meta.url);
    assert.ok(existsSync(clientUrl), "không thấy client của M4");
    const server = createServer(async (req, res) => {
      let rawBody = "";
      for await (const chunk of req) rawBody += chunk;
      handleIntelHubRequest(req, res, { pathname: req.url ?? "/", rawBody, secHeaders: {} });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      process.env.ANTI_SCAM_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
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
    } finally {
      server.closeAllConnections();
      server.close();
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
