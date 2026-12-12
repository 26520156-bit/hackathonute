/**
 * Kiểm tra phòng thủ cho M3 Anti-Scam (:4002): SSRF, tranh chấp đồng thời, biên đầu vào, header và CORS, SDK, extension.
 * Chạy:  npx tsx security-qa/tests/test_m3_hardening_audit.ts [--monorepo]
 * --monorepo: kiểm header và CORS ở cả 9 service khác, thay vì chỉ M2 và M4.
 * Chỉ gọi 127.0.0.1: bộ test tự bật server ở cổng riêng, không đụng server đang chạy và không gửi gì ra Internet.
 */
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import vm from "node:vm";
import { checkSsrfViolation, inspectDomainLiveReputation } from "../../services/anti-scam/production-lab/live-domain-reputation";
import { TrustGuardSDK, hmacSha256Hex } from "../../services/anti-scam/sdk/trustguard-sdk";
import { SCHEMA_ROUTES } from "../../services/anti-scam/src/hardening/request-schema";

const ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "../..");
const M3_DIR = join(ROOT, "services/anti-scam");
const PIN = "413579";
const API = "/api/v1/scam/";

let passed = 0;
const failures: string[] = [];

async function test(name: string, run: () => unknown): Promise<void> {
  try {
    await run();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (err) {
    failures.push(name);
    console.log(`FAIL  ${name}\n      ${(err as Error).message.split("\n").slice(0, 4).join(" ")}`);
  }
}

const sleep = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

interface Server {
  base: string;
  port: number;
  child: ChildProcess;
  isAlive: () => boolean;
}

const running: ChildProcess[] = [];
process.once("exit", () => running.forEach((child) => child.kill("SIGKILL")));

async function startServer(dir: string, entry: string, portEnv: string, port: number, env: Record<string, string> = {}): Promise<Server> {
  const child = spawn(process.execPath, ["--import", "tsx", entry], {
    cwd: join(ROOT, dir),
    env: {
      ...process.env,
      NODE_ENV: "",
      GEMINI_API_KEY: "",
      GUARDIAN_PIN: PIN,
      AI_DEFENSE_URL: "http://127.0.0.1:9",
      ANTI_SCAM_URL: "http://127.0.0.1:9",
      [portEnv]: String(port),
      PORT: String(port),
      ...env,
    },
    stdio: "ignore",
  });
  running.push(child);
  const server = { base: `http://127.0.0.1:${port}`, port, child, isAlive: () => child.exitCode === null && child.signalCode === null };
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${server.base}/health`)).ok) return server;
    } catch {
      // Chưa lên.
    }
    if (!server.isAlive()) break;
    await sleep(150);
  }
  throw new Error(`Không bật được ${dir} ở cổng ${port}`);
}

/** Trạng thái của test nằm ở thư mục tạm, không đụng tới PIN và nhật ký thật trong services/anti-scam/.cache. */
const stateRoot = mkdtempSync(join(tmpdir(), "m3-state-"));
process.once("exit", () => rmSync(stateRoot, { recursive: true, force: true, maxRetries: 5 }));

const startM3 = (port: number, env: Record<string, string> = {}) =>
  startServer("services/anti-scam", "src/index.ts", "ANTI_SCAM_PORT", port, { ANTI_SCAM_STATE_DIR: join(stateRoot, "dev"), ...env });

// Ở máy dev, M3 tin X-Forwarded-For từ loopback; mỗi lần gọi dùng một địa chỉ để không chạm giới hạn tốc độ.
let ipCounter = 0;
const nextIp = () => `10.77.${(++ipCounter >> 8) & 255}.${ipCounter & 255}`;

interface Reply {
  status: number;
  text: string;
  json: any;
  headers: Headers;
  ms: number;
}

async function post(server: Server, path: string, body: unknown, headers: Record<string, string> = {}): Promise<Reply> {
  const started = performance.now();
  const res = await fetch(`${server.base}${path.startsWith("/") ? path : API + path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": nextIp(), ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    // Không phải JSON.
  }
  return { status: res.status, text, json, headers: res.headers, ms: performance.now() - started };
}

/** Gửi nguyên văn một yêu cầu HTTP: fetch tự sửa các URL hỏng nên không dùng được. */
function rawRequest(port: number, text: string, waitMs = 1_500): Promise<string> {
  return new Promise((done) => {
    let received = "";
    const socket = connect(port, "127.0.0.1", () => socket.write(text));
    const finish = () => {
      socket.destroy();
      done(received);
    };
    socket.on("data", (chunk) => (received += chunk));
    socket.on("error", finish);
    socket.on("close", finish);
    setTimeout(finish, waitMs);
  });
}

const randomAccount = () => `97${Math.floor(Math.random() * 1e10).toString().padStart(10, "0")}`;
const repeat = (unit: string, length: number) => unit.repeat(Math.ceil(length / unit.length)).slice(0, length);

// ---------------------------------------------------------------------------------------------- 1. SSRF
const SSRF_TARGETS = [
  "http://127.0.0.1", "http://127.0.0.1:4001/health", "http://localhost", "http://LOCALHOST:80", "http://localhost.", "http://foo.localhost",
  "http://127.1", "http://2130706433", "http://0x7f000001", "http://0x7f.0.0.1", "http://0177.0.0.1", "http://0.0.0.0",
  "http://10.0.0.1", "http://10.255.255.254", "http://172.16.0.1", "http://172.31.255.255", "http://192.168.1.1", "http://100.64.0.1",
  "http://169.254.169.254/latest/meta-data/", "http://169.254.0.1", "http://metadata.google.internal", "http://224.0.0.1",
  "http://198.18.0.1", "http://192.0.2.10",
  "http://[::1]", "http://[::]", "http://[0:0:0:0:0:0:0:1]", "http://[::ffff:127.0.0.1]", "http://[::ffff:7f00:1]", "http://[0:0:0:0:0:ffff:7f00:1]",
  "http://[::127.0.0.1]", "http://[64:ff9b::7f00:1]", "http://[2002:7f00:1::]", "http://[fc00::1]", "http://[fd12:3456::1]", "http://[fe80::1]",
  "http://vietcombank.com.vn@127.0.0.1/", "http://127.0.0.1#@vietcombank.com.vn", "http://%31%32%37.0.0.1", "http://１２７.0.0.1",
  "file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO", "dict://127.0.0.1:11211/", "ftp://127.0.0.1/", "ldap://127.0.0.1/", "netdoc:///etc/passwd",
  "sftp://example.com/", "jar:http://127.0.0.1!/", "ws://127.0.0.1/",
];
const PUBLIC_TARGETS = [
  "https://vietcombank.com.vn", "http://8.8.8.8", "https://vneid.gov.vn/login", "172.32.0.1", "http://192.169.1.1", "https://[2606:4700::1111]/",
  "https://local-news.example.com", "vietcombamk-verify.top",
];

async function ssrfTests(): Promise<void> {
  await test(`SSRF: chặn ${SSRF_TARGETS.length} cách viết địa chỉ nội bộ và giao thức nguy hiểm`, () => {
    assert.deepEqual(SSRF_TARGETS.filter((url) => !checkSsrfViolation(url).blocked), []);
  });
  await test(`SSRF: không chặn nhầm ${PUBLIC_TARGETS.length} địa chỉ công khai`, () => {
    assert.deepEqual(PUBLIC_TARGETS.filter((url) => checkSsrfViolation(url).blocked), []);
  });
  await test("SSRF: mọi đích nội bộ dừng trước khi mở socket, kể cả khi yêu cầu tra mạng thật", async () => {
    for (const urlOrDomain of SSRF_TARGETS) {
      const result = await inspectDomainLiveReputation({ urlOrDomain, liveNetworkCheck: true });
      assert.equal(result.networkMode, "BLOCKED_BEFORE_SOCKET", urlOrDomain);
      assert.equal(result.dns, null);
    }
  });
  await test("SSRF: địa chỉ nội bộ giấu sau một đoạn chữ vẫn bị chặn", async () => {
    for (const urlOrDomain of ["xem giúp http://127.0.0.1:4001/admin", "link: http://169.254.169.254/latest", "a b http://10.0.0.5/"]) {
      const result = await inspectDomainLiveReputation({ urlOrDomain, liveNetworkCheck: true });
      assert.deepEqual([result.verdict, result.networkMode], ["SSRF_BLOCKED", "BLOCKED_BEFORE_SOCKET"], urlOrDomain);
    }
  });
}

// ---------------------------------------------------------------------------------------------- 2. Đồng thời và dò PIN
async function raceTests(m3: Server): Promise<void> {
  const newChallenge = async () => {
    const reply = await post(m3, "intel/guardian/challenge", { protectedAccount: randomAccount(), amountVnd: 30_000_000, requestHold: true });
    assert.equal(reply.status, 200, reply.text);
    return reply.json.data.challengeToken as string;
  };
  await test("Đồng thời: 40 quyết định cùng lúc trên một challenge, chỉ đúng một lần được nhận", async () => {
    const challengeToken = await newChallenge();
    const replies = await Promise.all(
      Array.from({ length: 40 }, () => post(m3, "intel/guardian/decide", { challengeToken, decision: "REJECT", pin: PIN })),
    );
    assert.equal(replies.filter((r) => r.status === 200).length, 1);
    assert.equal(replies.filter((r) => r.json.error?.code === "CHALLENGE_REPLAYED").length, 39);
  });
  await test("Đồng thời: 30 PIN sai cùng lúc chỉ được thử đúng 3 lần, sau đó PIN đúng cũng bị khóa", async () => {
    const challengeToken = await newChallenge();
    const replies = await Promise.all(
      Array.from({ length: 30 }, (_, i) =>
        post(m3, "intel/guardian/decide", { challengeToken, decision: "REJECT", pin: String(100_000 + i) })),
    );
    assert.equal(replies.filter((r) => r.json.error?.code === "INVALID_PIN").length, 2);
    assert.equal(replies.filter((r) => r.json.error?.code === "PIN_LOCKED").length, 28);
    const correct = await post(m3, "intel/guardian/decide", { challengeToken, decision: "REJECT", pin: PIN });
    assert.equal(correct.json.error.code, "PIN_LOCKED");
  });
  await test("Đồng thời: duyệt trước khi hết 30 giây chờ luôn bị từ chối", async () => {
    const challengeToken = await newChallenge();
    const replies = await Promise.all(
      Array.from({ length: 10 }, () => post(m3, "intel/guardian/decide", { challengeToken, decision: "APPROVE", pin: PIN })),
    );
    assert.ok(replies.every((r) => r.json.error?.code === "COOLING_OFF_ACTIVE"));
  });
  await test("Đồng thời: một người báo cáo gửi 25 lần cùng lúc chỉ tính một báo cáo", async () => {
    const value = `kiem-thu-${Date.now()}.example`;
    const replies = await Promise.all(
      Array.from({ length: 25 }, () => post(m3, "intel/report", { value, category: "PHISHING_TYPOSQUATTING", reporterId: "cung-mot-nguoi" })),
    );
    assert.equal(replies.filter((r) => r.json.data?.accepted).length, 1);
    assert.equal((await post(m3, "intel/lookup", { value })).json.data.reportCount, 1);
  });
  await test("Khóa ghi: tiến trình thứ hai không ghi đè được trạng thái; chủ cũ chết đột ngột thì khóa được thu hồi", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m3-lock-"));
    const file = join(dir, ".cache", "state.json");
    const moduleUrl = pathToFileURL(join(M3_DIR, "src/intel-hub/atomic-file.ts")).href;
    const { writeFileAtomic } = (await import(moduleUrl)) as typeof import("../../services/anti-scam/src/intel-hub/atomic-file");
    const script = `import(${JSON.stringify(moduleUrl)}).then((m) => { m.writeFileAtomic(${JSON.stringify(file)}, "chu", true); console.log("ready"); setInterval(() => {}, 1000); });`;
    const owner = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { cwd: ROOT, stdio: ["ignore", "pipe", "inherit"] });
    running.push(owner);
    try {
      await new Promise((ready) => owner.stdout!.once("data", ready));
      assert.throws(() => writeFileAtomic(file, "ke chen ngang", true), (err: NodeJS.ErrnoException) => err.code === "ELOCKED");
      assert.equal(readFileSync(file, "utf8"), "chu");
      owner.kill("SIGKILL");
      await new Promise((gone) => owner.once("exit", gone));
      writeFileAtomic(file, "chu moi", true);
      assert.equal(readFileSync(file, "utf8"), "chu moi");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}

// ---------------------------------------------------------------------------------------------- 3. Biên đầu vào
const BROKEN_URLS = ["//", "//[", "///", "http://[::1", "//evil.example/%", "/" + "a".repeat(4_000)];
const WRONG_TYPES: unknown[] = [5, true, [], {}, [[]], { toString: 1 }, { length: 1e9 }, -1, 1e308];
/** Mỗi chuỗi từng làm treo ít nhất một API khi dài 200 KB. */
const SLOW_PATTERNS = ["a.", "1.", "a-", "xn--", "<iframe ", "<input ", "<form ", "<title ", "api.telegram.org/bot", "công an ", "http://"];
const TEXT_FIELDS: [route: string, field: string, max: number, base?: Record<string, unknown>][] = [
  ["analyze-message", "text", 10_000],
  ["analyze-url", "urlOrText", 4_096],
  ["analyze-receipt", "noteText", 2_000],
  ["analyze-receipt-deep", "noteText", 2_000],
  ["analyze-apk", "downloadUrl", 4_096],
  ["analyze-crypto-scam", "text", 10_000],
  ["analyze-email", "body", 10_000, { from: "a@b.example" }],
  ["analyze-html-dom", "htmlSnapshot", 250_000],
  ["omega/nlp-classify", "text", 10_000],
  ["prod/verify-ecommerce", "messageText", 10_000],
  ["prod/inspect-domain-live", "urlOrDomain", 4_096],
  ["v3/correlate-killchain", "messageText", 10_000],
  ["v3/inspect-brand-55", "urlOrDomain", 4_096],
];

async function boundaryTests(m3: Server): Promise<void> {
  await test("Biên: đường dẫn hỏng trả 400, không làm dừng tiến trình", async () => {
    for (const target of BROKEN_URLS) {
      const reply = await rawRequest(m3.port, `GET ${target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`);
      assert.match(reply, /^HTTP\/1\.1 400 /, target.slice(0, 40));
      assert.ok(m3.isAlive(), `tiến trình dừng vì ${target.slice(0, 40)}`);
    }
  });
  await test(`Biên: sai kiểu dữ liệu ở ${SCHEMA_ROUTES.length} API không bao giờ thành lỗi 500`, async () => {
    const spec = (await (await fetch(`${m3.base}/openapi.json`)).json()) as any;
    let checked = 0;
    for (const route of SCHEMA_ROUTES) {
      const sample = spec.paths[route]?.post?.requestBody?.content?.["application/json"]?.example ?? {};
      for (const field of Object.keys(sample)) {
        for (const value of WRONG_TYPES) {
          const reply = await post(m3, route, { ...sample, [field]: value });
          checked += 1;
          assert.ok(reply.status < 500, `${route} .${field} = ${JSON.stringify(value)} -> ${reply.status}`);
        }
      }
    }
    assert.ok(checked > 300, `mới thử ${checked} trường hợp`);
  });
  await test("Biên: chuỗi vượt trần bị từ chối bằng lỗi 400 nêu rõ tên trường", async () => {
    for (const [route, field, max, base] of TEXT_FIELDS) {
      const reply = await post(m3, route, { ...base, [field]: "a".repeat(max + 1) });
      assert.deepEqual([reply.status, reply.json.error.code], [400, "INVALID_FIELD"], route);
      assert.ok(reply.json.error.message.includes(field));
    }
  });
  await test("Biên: chuỗi độc dài đúng mức trần không làm máy chủ chậm quá 1,5 giây (ReDoS)", async () => {
    for (const [route, field, max, base] of TEXT_FIELDS) {
      for (const pattern of SLOW_PATTERNS) {
        const reply = await post(m3, route, { ...base, [field]: repeat(pattern, max) });
        assert.ok(reply.ms < 1_500, `${route} với "${pattern}" mất ${Math.round(reply.ms)} ms`);
        assert.ok(reply.status < 500, `${route} với "${pattern}" -> ${reply.status}`);
      }
    }
  });
  await test("Biên: PDF 3 MB toàn từ khóa mở đầu không làm máy chủ treo (ReDoS)", async () => {
    for (const pattern of ["stream\n", "<Producer", "<xmp:CreatorTool", "stream\nx\nendstream\n"]) {
      const pdfBase64 = Buffer.from(`%PDF-1.7\n${repeat(pattern, 3_000_000)}`).toString("base64");
      const reply = await post(m3, "v2/analyze-pdf-document", { pdfBase64 });
      assert.ok(reply.ms < 3_000 && reply.status === 200, `"${pattern.trim()}" mất ${Math.round(reply.ms)} ms, mã ${reply.status}`);
    }
  });
  await test("Biên: JSON lồng sâu, JSON không phải object và khóa __proto__", async () => {
    const nested = `${"[".repeat(50_000)}1${"]".repeat(50_000)}`;
    const bodies: [route: string, body: string][] = [
      ["intel/lookup", `{"value":${nested}}`],
      ["analyze-message", `{"text":"x","z":${nested}}`],
      ["analyze-message", "null"],
      ["analyze-message", "[]"],
      ["analyze-message", "{"],
    ];
    for (const [route, body] of bodies) assert.ok((await post(m3, route, body)).status < 500, route);
    const polluted = await post(m3, "analyze-message", '{"text":"chào","__proto__":{"channel":"HACK"},"constructor":{"prototype":{"x":1}}}');
    assert.equal(polluted.status, 200);
    assert.ok(m3.isAlive());
  });
  await test("Biên: số tiền vô lý bị từ chối, không lọt vào số liệu thống kê", async () => {
    const body = { callerClaim: "x", transcript: "công an bắt chuyển tiền gấp", requestedAmountVnd: 1e300 };
    assert.equal((await post(m3, "analyze-deepfake-call", body)).status, 400);
  });
}

// ---------------------------------------------------------------------------------------------- 4. Header, CORS, CSRF
const REQUIRED_HEADERS = [
  "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "strict-transport-security", "cache-control",
];

async function headerTests(m3: Server): Promise<void> {
  const get = (path: string, headers: Record<string, string> = {}) =>
    fetch(`${m3.base}${path}`, { headers: { "x-forwarded-for": nextIp(), ...headers } });
  await test("Header: đủ bộ header bảo vệ ở trang, API, lỗi 400, 403 và 404", async () => {
    const replies = [
      await get("/health"),
      await get("/mobile"),
      await get("/sdk/trustguard.js"),
      await get("/khong-co"),
      await get("/.env"),
      await post(m3, "analyze-message", "null"),
      await post(m3, "analyze-message", {}, { origin: "https://evil.example" }),
    ];
    for (const reply of replies) for (const name of REQUIRED_HEADERS) assert.ok(reply.headers.get(name), `thiếu ${name} (mã ${reply.status})`);
  });
  await test("CSP: trang HTML không cho script nội tuyến lạ, chỉ cho đúng script có hash", async () => {
    for (const path of ["/mobile", "/docs", "/sdk/demo-bank"]) {
      const csp = (await get(path)).headers.get("content-security-policy")!;
      const scripts = csp.split(";").find((part) => part.trim().startsWith("script-src"))!;
      assert.ok(!scripts.includes("unsafe-inline") && !scripts.includes("unsafe-eval"), `${path}: ${scripts}`);
      for (const rule of ["object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"]) assert.ok(csp.includes(rule), `${path} thiếu ${rule}`);
    }
  });
  await test("CORS: chỉ origin trong danh sách được cấp quyền, không bao giờ là '*'", async () => {
    for (const origin of ["https://evil.example", "null", "http://localhost:3000.evil.example", "http://evil.localhost:3000"]) {
      assert.equal((await get("/health", { origin })).headers.get("access-control-allow-origin"), null, origin);
    }
    assert.equal((await get("/health", { origin: "http://localhost:3000" })).headers.get("access-control-allow-origin"), "http://localhost:3000");
  });
  await test("CSRF: trang lạ không gọi được thao tác ghi, kể cả yêu cầu text/plain không cần preflight", async () => {
    const account = randomAccount();
    for (const origin of ["https://evil.example", "null"]) {
      const reply = await post(m3, "intel/guardian/panic-lock", { account }, { origin, "content-type": "text/plain" });
      assert.deepEqual([reply.status, reply.json.error.code], [403, "CORS_ORIGIN_FORBIDDEN"], origin);
    }
    const state = await post(m3, "intel/risk-fusion", { amountVnd: 1_000, protectedAccount: account });
    assert.equal(state.json.data.panicLockedUntil, null);
  });
  await test("CSRF: origin hợp lệ nhưng gửi form hoặc text vẫn bị từ chối", async () => {
    for (const type of ["text/plain", "application/x-www-form-urlencoded"]) {
      assert.equal((await post(m3, "analyze-url", { urlOrText: "x" }, { origin: "http://localhost:3000", "content-type": type })).status, 415);
    }
  });
  await test("CORS: trang của chính M3 gọi được API; tên miền lạ trỏ về 127.0.0.1 (DNS rebinding) thì không", async () => {
    const request = (host: string) =>
      rawRequest(m3.port, `POST ${API}analyze-url HTTP/1.1\r\nHost: ${host}\r\nOrigin: http://${host}\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{"urlOrText":"x"}`);
    assert.match(await request(`localhost:${m3.port}`), /^HTTP\/1\.1 200 /);
    assert.match(await request(`evil.example:${m3.port}`), /^HTTP\/1\.1 403 /);
  });
  await test("Lỗi: không lộ stack trace, đường dẫn ổ đĩa hay tên thư viện", async () => {
    const replies = [
      await post(m3, "analyze-message", "{bad"),
      await post(m3, "khong-co", {}),
      await post(m3, "v2/analyze-pdf-document", { pdfBase64: "!!!" }),
      await post(m3, "prod/analyze-audio-wav", { wavBase64: "AAAA" }),
      await post(m3, "intel/lookup", "null"),
    ];
    for (const { text } of replies) assert.doesNotMatch(text, /node_modules|at \w+ \(|[A-Z]:\\\\|\/app\/|\.ts:\d+/);
  });
  await test("Dò tệp nhạy cảm: .env, .git, mã nguồn và bản sao lưu không tải được", async () => {
    const paths = ["/.env", "/.env.local", "/.git/config", "/package.json", "/src/index.ts", "/..%2f..%2f.env", "/mobile/..%2f..%2fpackage.json", "/sdk/../package.json", "/.cache/guardian-pins.json", "/backup.zip"];
    for (const path of paths) assert.ok([403, 404].includes((await get(path)).status), path);
  });
}

// ---------------------------------------------------------------------------------------------- 5. Luồng SSE và chế độ production
async function streamTests(m3: Server): Promise<void> {
  await test("SSE: số điện thoại trong tên tệp biên lai được che trước khi phát cho mọi người nghe", async () => {
    const listening = rawRequest(m3.port, `GET ${API}stream HTTP/1.1\r\nHost: x\r\n\r\n`, 1_500);
    await sleep(300);
    const reply = await post(m3, "analyze-receipt", { fileName: "bill-gia.png 0912345678", claimedAmountVnd: 5_000_000, noteText: "Em chuyển 500.000đ rồi hoàn gấp" });
    assert.ok(reply.text.includes("0912345678"), "câu trả lời không còn trích tên tệp, cần đổi mẫu thử");
    const stream = await listening;
    assert.ok(stream.includes("event: scam_blocked"));
    assert.ok(!stream.includes("0912345678"));
  });
  await test("SSE: một địa chỉ chỉ mở được 50 luồng", async () => {
    const sockets = Array.from({ length: 70 }, () => {
      const socket = connect(m3.port, "127.0.0.1", () => socket.write(`GET ${API}stream HTTP/1.1\r\nHost: x\r\n\r\n`));
      socket.on("error", () => {});
      return socket;
    });
    await sleep(1_000);
    const { sseSubscribers } = (await (await fetch(`${m3.base}/health`)).json()) as { sseSubscribers: number };
    sockets.forEach((socket) => socket.destroy());
    assert.equal(sseSubscribers, 50);
  });
}

async function productionTests(): Promise<void> {
  const env = { NODE_ENV: "production", ADMIN_API_TOKEN: "token-chi-dung-trong-test", INTEL_HASH_PEPPER: "", ANTI_SCAM_STATE_DIR: join(stateRoot, "prod") };
  const prod = await startM3(4_972, env);
  await test("Production: đổi X-Forwarded-For liên tục không vượt được giới hạn tốc độ", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 110; i++) statuses.push((await post(prod, "analyze-url", { urlOrText: "x" })).status);
    assert.equal(statuses.filter((s) => s === 200).length, 90);
    assert.equal(statuses.filter((s) => s === 429).length, 20);
  });
  await test("Production: /metrics cần token quản trị; /health không lộ cấu hình AI", async () => {
    assert.equal((await fetch(`${prod.base}/metrics`)).status, 401);
    assert.equal((await fetch(`${prod.base}/metrics`, { headers: { "x-admin-token": "AID-HUB-2026-INTERNAL" } })).status, 403);
    assert.equal((await fetch(`${prod.base}/metrics`, { headers: { "x-admin-token": env.ADMIN_API_TOKEN } })).status, 200);
    assert.ok(!("geminiEnabled" in ((await (await fetch(`${prod.base}/health`)).json()) as object)));
  });
  await test("Production: chỉ biết số tài khoản thì không đóng băng được tài khoản của người khác", async () => {
    const reply = await post(prod, "intel/guardian/panic-lock", { account: randomAccount() });
    assert.deepEqual([reply.json.data.ok, reply.json.data.status], [false, "PIN_REQUIRED"]);
  });
  await test("Production: tắt đột ngột rồi bật lại, khóa khẩn cấp còn hiệu lực và nhật ký không bị coi là hỏng", async () => {
    const account = randomAccount();
    const locked = await post(prod, "intel/guardian/panic-lock", { protectedAccount: account, pin: PIN });
    assert.equal(locked.status, 200, locked.text);
    const exited = new Promise((gone) => prod.child.once("exit", gone));
    prod.child.kill("SIGKILL");
    await exited;
    const restarted = await startM3(4_973, env);
    const state = await post(restarted, "intel/risk-fusion", { amountVnd: 1_000, protectedAccount: account });
    restarted.child.kill("SIGKILL");
    assert.ok(state.json.data.panicLockedUntil, "khóa khẩn cấp mất sau khi khởi động lại");
    assert.deepEqual(readdirSync(env.ANTI_SCAM_STATE_DIR).filter((name) => name.includes("tampered")), []);
  });
  await test("Vercel: mỗi người dùng có hạn mức riêng dù cổng gọi từ 127.0.0.1", async () => {
    const vercel = await startM3(4_974, { ...env, VERCEL: "1", ANTI_SCAM_STATE_DIR: join(stateRoot, "vercel") });
    const call = async (ip: string) => (await post(vercel, "analyze-url", { urlOrText: "x" }, { "x-forwarded-for": ip })).status;
    const sameUser: number[] = [];
    for (let i = 0; i < 100; i++) sameUser.push(await call("203.0.113.7"));
    assert.equal(sameUser.filter((s) => s === 429).length, 10);
    assert.equal(await call("203.0.113.8"), 200);
    vercel.child.kill("SIGKILL");
  });
  prod.child.kill("SIGKILL");
}

// ---------------------------------------------------------------------------------------------- 6. SDK
async function sdkTests(): Promise<void> {
  const sdk = TrustGuardSDK.init({ apiBase: "http://127.0.0.1:9", appId: "ngan-hang", timeoutMs: 500 });
  const token = sdk.createSignedDecisionToken({
    action: "PRE_TRANSFER", verdict: "BLOCK", riskScore: 95, riskLevel: "CRITICAL", coolingOffSec: 15, subjectDigest: "x",
  });
  await test("SDK: HMAC-SHA256 tự viết cho cùng kết quả với node:crypto", () => {
    for (const [key, message] of [["", ""], ["khoa", "nội dung tiếng Việt"], ["k".repeat(64), "a".repeat(200)], ["k".repeat(131), "b".repeat(55)]]) {
      assert.equal(hmacSha256Hex(key, message), createHmac("sha256", key).update(message).digest("hex"));
    }
  });
  await test("SDK: sửa trường hiển thị của token bị phát hiện, không chỉ khi sửa phần đã ký", () => {
    assert.equal(sdk.verifyDecisionToken(token), true);
    const changes = [{ verdict: "ALLOW" as const }, { riskScore: 0 }, { riskLevel: "LOW" as const }, { coolingOffSec: 0 }, { expiresAt: "2099-01-01T00:00:00.000Z" }];
    for (const change of changes) assert.equal(sdk.verifyDecisionToken({ ...token, ...change }), false, JSON.stringify(change));
  });
  await test("SDK: token hết hạn, token của ứng dụng khác hoặc phiên khác không dùng được", () => {
    assert.equal(sdk.verifyDecisionToken(token, Date.parse(token.expiresAt) + 1), false);
    assert.equal(TrustGuardSDK.init({ appId: "ngan-hang" }).verifyDecisionToken(token), false);
    const a = TrustGuardSDK.init({ appId: "a", signingKey: "chung" });
    const b = TrustGuardSDK.init({ appId: "b", signingKey: "chung" });
    const fromA = a.createSignedDecisionToken({ action: "PRE_TRANSFER", verdict: "ALLOW", riskScore: 0, riskLevel: "LOW", coolingOffSec: 0, subjectDigest: "" });
    assert.equal(b.verifyDecisionToken(fromA), false);
  });
  await test("SDK: máy chủ không trả lời thì cảnh báo, không bao giờ kết luận an toàn", async () => {
    const guard = await sdk.preTransferGuard({ amountVnd: 1_000_000, recipientAccount: "990000000101", transferNote: "tien nha" });
    assert.equal(guard.verdict, "WARN");
    assert.doesNotMatch(guard.urgentAdvice, /an toàn/i);
    assert.equal((await sdk.inspectReceipt({ fileName: "a.jpg" })).decisionToken.verdict, "WARN");
    assert.equal((await sdk.inspectVietQr("000201")).decisionToken.verdict, "WARN");
  });
}

// ---------------------------------------------------------------------------------------------- 7. Mã chạy ở trình duyệt
const readM3 = (path: string) => readFileSync(join(M3_DIR, path), "utf8");

/** Chạy nguyên văn background.js với chrome và fetch giả, trả về hàm gửi tin và danh sách URL đã tải. */
function loadExtension(contentType = "image/png") {
  const fetched: { url: string; options: RequestInit }[] = [];
  let onMessage: (msg: unknown, sender: { id: string }, reply: (value: unknown) => void) => unknown = () => false;
  let onMenu: (info: Record<string, string>, tab: { id: number }) => Promise<void> = async () => {};
  const listener = { addListener: () => {} };
  const context = vm.createContext({
    URL, AbortSignal, Blob, btoa, console,
    fetch: async (url: string, options: RequestInit) => {
      fetched.push({ url, options });
      if (url.startsWith("http://localhost:400")) return new Response(JSON.stringify({ success: true, data: {} }));
      return new Response(new Uint8Array([1, 2, 3]), { headers: { "content-type": contentType } });
    },
    chrome: {
      runtime: { id: "chinh-extension", onInstalled: listener, onMessage: { addListener: (fn: typeof onMessage) => (onMessage = fn) } },
      contextMenus: { onClicked: { addListener: (fn: typeof onMenu) => (onMenu = fn) } },
      tabs: { sendMessage: () => {} },
    },
  });
  vm.runInContext(readM3("chrome-extension/background.js"), context);
  return {
    fetched,
    send: (msg: unknown, id = "chinh-extension") => onMessage(msg, { id }, () => {}),
    scanImage: (srcUrl: string) => onMenu({ menuItemId: "vn-ai-shield-scan-image", srcUrl }, { id: 1 }),
  };
}

async function clientTests(): Promise<void> {
  await test("Extension: không tải hộ ảnh từ mạng nội bộ", async () => {
    const urls = ["http://192.168.1.1/logo.png", "http://127.0.0.1:8080/a.png", "http://2130706433/a.png", "http://router/a.png", "http://nas.local/a.png", "http://[::1]/a.png", "http://169.254.169.254/latest", "http://10.1.2.3/a.png"];
    for (const url of urls) {
      const extension = loadExtension();
      await extension.scanImage(url);
      assert.ok(extension.fetched.every((f) => f.url.startsWith("http://localhost:4002/")), url);
    }
  });
  await test("Extension: tải ảnh công khai không kèm cookie, không theo chuyển hướng, chỉ nhận đúng kiểu ảnh", async () => {
    const ok = loadExtension();
    await ok.scanImage("https://cdn.example/bill.png");
    assert.deepEqual([ok.fetched[0].options.credentials, ok.fetched[0].options.redirect], ["omit", "error"]);
    assert.ok(JSON.parse(String(ok.fetched[1].options.body)).imageBase64.length > 0);
    const html = loadExtension("text/html");
    await html.scanImage("https://cdn.example/trang-rieng-tu");
    assert.ok(!JSON.parse(String(html.fetched[1].options.body)).imageBase64);
  });
  await test("Extension: bỏ qua tin từ extension khác, cắt độ dài tin từ trang web", () => {
    const extension = loadExtension();
    extension.send({ type: "ANALYZE_URL", url: "https://a.example" }, "ke-la");
    assert.equal(extension.fetched.length, 0);
    extension.send({ type: "ANALYZE_MESSAGE", text: "a".repeat(1_000_000) });
    assert.equal(JSON.parse(String(extension.fetched[0].options.body)).text.length, 10_000);
  });
  await test("Extension: trang lừa đảo không tự khai được địa chỉ ngân hàng qua thẻ meta demo", () => {
    assert.match(readM3("chrome-extension/content.js"), /const demoUrlMeta = isLocalDemo \?/);
  });
  await test("Extension: CSP không cho script ngoài", () => {
    const csp = JSON.parse(readM3("chrome-extension/manifest.json")).content_security_policy.extension_pages as string;
    assert.match(csp, /script-src 'self';/);
    assert.ok(!csp.includes("unsafe-eval"));
  });
  await test("Client: không gán HTML từ dữ liệu, không còn khóa ký cứng, không nhận postMessage", () => {
    const files = [
      "chrome-extension/background.js", "chrome-extension/content.js", "chrome-extension/popup.js", "mobile-pwa/app.js",
      "sdk/trustguard.js", "sdk/trustguard-sdk.ts", "sdk/demo-bank-host.html", "production-lab/scam-prod-ops.ts",
    ];
    for (const file of files) {
      const source = readM3(file);
      assert.doesNotMatch(source, /\.innerHTML\s*\+?=|insertAdjacentHTML|document\.write\(/, file);
      assert.doesNotMatch(source, /DEMO_KEY|AIza[0-9A-Za-z_-]{30}/, file);
      assert.doesNotMatch(source, /addEventListener\(["']message["']/, `${file}: có bộ nhận postMessage thì phải kiểm tra origin`);
    }
  });
  await test("Khóa Gemini nằm trong header, không nằm trong URL", () => {
    for (const file of ["src/engines/message-voice-radar.ts", "src/engines/vision-receipt-forensics.ts"]) {
      assert.doesNotMatch(readM3(file), /[?&]key=/, file);
      assert.match(readM3(file), /"x-goog-api-key"/, file);
    }
  });
}

// ---------------------------------------------------------------------------------------------- 8. Toàn hệ thống
const OTHER_SERVICES: [name: string, dir: string, entry: string, portEnv: string][] = [
  ["M2 ai-defense", "services/ai-defense", "src/index.ts", "AI_DEFENSE_PORT"],
  ["M4 web-dashboard", "apps/web-dashboard", "src/server.ts", "WEB_DASHBOARD_PORT"],
  ["M4 bot-gateway", "apps/bot-gateway", "src/server.ts", "BOT_GATEWAY_PORT"],
  ["M4 enterprise-sandbox", "apps/enterprise-sandbox", "src/server.ts", "ENTERPRISE_SANDBOX_PORT"],
  ["M4 merchant-pos-shield", "apps/merchant-pos-shield", "src/server.ts", "MERCHANT_POS_PORT"],
  ["M4 security-academy", "apps/security-academy", "src/server.ts", "SECURITY_ACADEMY_PORT"],
  ["mcp-security-gateway", "services/mcp-security-gateway", "src/index.ts", "MCP_GATEWAY_PORT"],
  ["threat-intel-exchange", "services/threat-intel-exchange", "src/index.ts", "THREAT_EXCHANGE_PORT"],
  ["vn-legal-compliance-engine", "services/vn-legal-compliance-engine", "src/index.ts", "VN_LEGAL_PORT"],
];

async function systemTests(all: boolean): Promise<void> {
  for (const [i, [name, dir, entry, portEnv]] of OTHER_SERVICES.slice(0, all ? undefined : 2).entries()) {
    const server = await startServer(dir, entry, portEnv, 4_980 + i);
    await test(`${name}: đủ header bảo vệ, không cấp CORS cho trang lạ`, async () => {
      const reply = await fetch(`${server.base}/health`, { headers: { origin: "https://evil.example" } });
      for (const header of ["content-security-policy", "x-content-type-options", "x-frame-options"]) assert.ok(reply.headers.get(header), header);
      assert.equal(reply.headers.get("access-control-allow-origin"), null);
    });
    server.child.kill("SIGKILL");
  }
}

const m3 = await startM3(4_971);
await ssrfTests();
await raceTests(m3);
await boundaryTests(m3);
await headerTests(m3);
await streamTests(m3);
m3.child.kill("SIGKILL");
await productionTests();
await sdkTests();
await clientTests();
await systemTests(process.argv.includes("--monorepo"));

console.log(`\n=== M3 HARDENING AUDIT: ${passed}/${passed + failures.length} PASSED ===`);
failures.forEach((name) => console.log(`FAIL  ${name}`));
process.exit(failures.length > 0 ? 1 : 0);
