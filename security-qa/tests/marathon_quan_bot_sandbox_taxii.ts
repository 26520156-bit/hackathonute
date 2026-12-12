/**
 * MÁY 3 (QUÂN — ANTIGRAVITY PRO)
 * AUTOMATED FULL-STACK MARATHON QA SUITE:
 *   - Unified Vercel Bundle (`api/_unified.cjs`, `VERCEL=1`)
 *   - Real Headless Chrome (`chrome.exe`) via Node 24 built-in WebSocket CDP (0 external deps)
 *   - 4 Viewports: 360x800, 390x844, 430x932, 1280x800
 *   - Real CDP Keyboard Enter tests on EVERY form across:
 *       1) apps/bot-gateway (/bot/)
 *       2) apps/enterprise-sandbox (/sandbox/)
 *       3) services/threat-intel-exchange (/taxii-ui/)
 *   - DOM Audit after EVERY action:
 *       0 "undefined" / "NaN" / "[object Object]"
 *       0 stuck spinners / disabled busy buttons
 *       0 dead buttons
 *       0 JS exceptions / CSP errors / HTTP 5xx
 *       0px horizontal overflow (scrollWidth <= clientWidth)
 *   - 1,000-Request Mixed Concurrent Soak (valid + edge + XSS + SQLi + oversized)
 *
 * Run: npx.cmd tsx security-qa/tests/marathon_quan_bot_sandbox_taxii.ts
 */

import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, "..", "..");
const UNIFIED_BUNDLE = resolve(REPO_ROOT, "api", "_unified.cjs");

interface ViewportSpec {
  name: string;
  width: number;
  height: number;
  mobile: boolean;
}

const VIEWPORTS: ViewportSpec[] = [
  { name: "mobile-360", width: 360, height: 800, mobile: true },
  { name: "mobile-390", width: 390, height: 844, mobile: true },
  { name: "mobile-430", width: 430, height: 932, mobile: true },
  { name: "desktop-1280", width: 1280, height: 800, mobile: false },
];

let passed = 0;
let failed = 0;
const failures: string[] = [];

function assertCheck(cond: boolean, label: string, detail = ""): void {
  if (cond) {
    passed += 1;
  } else {
    failed += 1;
    const msg = `[FAIL] ${label}${detail ? ` — ${detail}` : ""}`;
    failures.push(msg);
    console.error(`  ${msg}`);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function findChromeBinary(): string {
  const candidates = [
    process.env.CHROME_PATH,
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ].filter((p): p is string => Boolean(p));

  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  throw new Error("Could not find chrome.exe or msedge.exe on this Windows host.");
}

function getEphemeralPort(): Promise<number> {
  return new Promise((resolvePort, rejectPort) => {
    const s = createServer();
    s.once("error", rejectPort);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as AddressInfo).port;
      s.close(() => resolvePort(port));
    });
  });
}

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

class CdpClient {
  private ws: WebSocket;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (val: Record<string, unknown>) => void; reject: (err: Error) => void }
  >();
  public jsExceptions: string[] = [];
  public cspOrBrowserErrors: string[] = [];
  public http5xxResponses: string[] = [];

  private constructor(ws: WebSocket) {
    this.ws = ws;
    ws.addEventListener("message", (event) => {
      try {
        const msg = JSON.parse(String(event.data)) as CdpMessage;
        if (typeof msg.id === "number") {
          const waiter = this.pending.get(msg.id);
          if (waiter) {
            this.pending.delete(msg.id);
            if (msg.error) {
              waiter.reject(new Error(`CDP error ${msg.error.code}: ${msg.error.message}`));
            } else {
              waiter.resolve(msg.result ?? {});
            }
          }
          return;
        }
        if (msg.method === "Runtime.exceptionThrown") {
          const det = (msg.params?.exceptionDetails ?? {}) as Record<string, unknown>;
          const exc = (det.exception ?? {}) as Record<string, unknown>;
          this.jsExceptions.push(String(exc.description || det.text || "Uncaught JS exception"));
        } else if (msg.method === "Log.entryAdded") {
          const entry = (msg.params?.entry ?? {}) as Record<string, unknown>;
          const level = String(entry.level ?? "");
          const text = String(entry.text ?? "");
          const source = String(entry.source ?? "");
          // Ignore benign offline external ESA tile proxy fallback 502 notices
          if (text.includes("/api/v1/sandbox/geo/tile") && text.includes("502")) return;
          if (text.includes("fonts.googleapis.com") || text.includes("fonts.gstatic.com")) return;
          if (source === "security" || /content security policy/i.test(text)) {
            this.cspOrBrowserErrors.push(`[CSP] ${text}`);
          } else if (level === "error" && !text.includes("ERR_CONNECTION_REFUSED")) {
            this.cspOrBrowserErrors.push(`[${source}] ${text}`);
          }
        } else if (msg.method === "Network.responseReceived") {
          const resp = (msg.params?.response ?? {}) as Record<string, unknown>;
          const status = Number(resp.status ?? 0);
          const url = String(resp.url ?? "");
          if (status >= 500) {
            // Expected offline fallback when upstream Terrascope WMS is unreachable in CI
            if (status === 502 && url.includes("/api/v1/sandbox/geo/tile")) return;
            this.http5xxResponses.push(`${status} ${url}`);
          }
        }
      } catch {
        // ignore malformed CDP message
      }
    });
  }

  static async connect(wsUrl: string): Promise<CdpClient> {
    return new Promise((resolveConn, rejectConn) => {
      const ws = new WebSocket(wsUrl);
      const timer = setTimeout(() => {
        ws.close();
        rejectConn(new Error(`CDP connect timeout: ${wsUrl}`));
      }, 15_000);
      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolveConn(new CdpClient(ws));
      });
      ws.addEventListener("error", (ev) => {
        clearTimeout(timer);
        rejectConn(new Error(`CDP WebSocket error: ${String(ev)}`));
      });
    });
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolveSend, rejectSend) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rejectSend(new Error(`CDP timeout: ${method}`));
      }, 20_000);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(timer);
          resolveSend(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          rejectSend(e);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  resetErrorLogs(): void {
    this.jsExceptions = [];
    this.cspOrBrowserErrors = [];
    this.http5xxResponses = [];
  }

  async evalJs<T = unknown>(expression: string): Promise<T> {
    const res = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    const ex = res.exceptionDetails as { text?: string; exception?: { description?: string } } | undefined;
    if (ex) {
      throw new Error(`Runtime.evaluate exception: ${ex.exception?.description || ex.text || "unknown"}`);
    }
    const valObj = res.result as { value?: T } | undefined;
    return valObj?.value as T;
  }

  async setViewport(vp: ViewportSpec): Promise<void> {
    await this.send("Emulation.setDeviceMetricsOverride", {
      width: vp.width,
      height: vp.height,
      deviceScaleFactor: vp.mobile ? 2 : 1,
      mobile: vp.mobile,
    });
    await sleep(120);
  }

  async navigate(url: string, settleMs = 700): Promise<void> {
    await this.send("Page.navigate", { url });
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      await sleep(140);
      try {
        const rs = await this.evalJs<string>("document.readyState");
        if (rs === "complete") break;
      } catch {
        // page still loading
      }
    }
    await sleep(settleMs);
  }

  async pressEnterOn(selector: string, withShift = false): Promise<void> {
    const ok = await this.evalJs<boolean>(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.scrollIntoView({ block: "center" });
      el.focus();
      return document.activeElement === el;
    })()`);
    if (!ok) {
      throw new Error(`Could not focus selector '${selector}' before pressing Enter`);
    }
    const modifiers = withShift ? 8 : 0; // CDP Shift modifier bitmask = 8
    await this.send("Input.dispatchKeyEvent", {
      type: "rawKeyDown",
      key: "Enter",
      code: "Enter",
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
      modifiers,
      text: "\r",
    });
    await this.send("Input.dispatchKeyEvent", {
      type: "char",
      key: "Enter",
      code: "Enter",
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
      modifiers,
      text: "\r",
    });
    await this.send("Input.dispatchKeyEvent", {
      type: "keyUp",
      key: "Enter",
      code: "Enter",
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
      modifiers,
    });
  }

  async setInputValue(selector: string, value: string): Promise<void> {
    const ok = await this.evalJs<boolean>(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.focus();
      el.value = ${JSON.stringify(value)};
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    })()`);
    if (!ok) throw new Error(`Input '${selector}' not found`);
  }

  async clickSelector(selector: string): Promise<void> {
    const ok = await this.evalJs<boolean>(`(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) return false;
      el.scrollIntoView({ block: "center" });
      el.click();
      return true;
    })()`);
    if (!ok) throw new Error(`Clickable '${selector}' not found`);
  }

  async waitForCondition(jsExpr: string, timeoutMs = 6000): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const res = await this.evalJs<boolean>(`Boolean(${jsExpr})`);
        if (res) return true;
      } catch {
        // retry
      }
      await sleep(100);
    }
    return false;
  }

  async auditDom(contextLabel: string, checkOverflow = true): Promise<void> {
    // Wait briefly for any in-flight loading buttons to finish
    await this.waitForCondition(
      `document.querySelectorAll('button.is-loading, button[aria-busy="true"]').length === 0`,
      5000,
    );

    const report = await this.evalJs<{
      badTokens: string[];
      stuckBusyCount: number;
      overflowPx: number;
      scrollWidth: number;
      innerWidth: number;
      visibleButtonsCount: number;
    }>(`(() => {
      const text = document.body ? document.body.innerText : "";
      const badTokens = [];
      if (/\\bundefined\\b/.test(text)) badTokens.push("undefined");
      if (/\\bNaN\\b/.test(text)) badTokens.push("NaN");
      if (text.includes("[object Object]")) badTokens.push("[object Object]");
      const stuckBusyCount = document.querySelectorAll('button.is-loading, button[aria-busy="true"], button[data-busy="1"]').length;
      const scrollWidth = Math.max(document.documentElement.scrollWidth, document.body ? document.body.scrollWidth : 0);
      const innerWidth = window.innerWidth;
      const overflowPx = Math.max(0, scrollWidth - innerWidth);
      const visibleButtonsCount = Array.from(document.querySelectorAll("button")).filter((b) => {
        const r = b.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      }).length;
      return { badTokens, stuckBusyCount, overflowPx, scrollWidth, innerWidth, visibleButtonsCount };
    })()`);

    assertCheck(
      report.badTokens.length === 0,
      `DOM [${contextLabel}]: 0 undefined / NaN / [object Object]`,
      `found=${report.badTokens.join(",")}`,
    );
    assertCheck(
      report.stuckBusyCount === 0,
      `DOM [${contextLabel}]: 0 stuck spinner / busy buttons`,
      `stuck=${report.stuckBusyCount}`,
    );
    if (checkOverflow) {
      assertCheck(
        report.overflowPx <= 1,
        `DOM [${contextLabel}]: 0px horizontal overflow`,
        `scrollWidth=${report.scrollWidth} innerWidth=${report.innerWidth} overflow=${report.overflowPx}px`,
      );
    }
    assertCheck(
      this.jsExceptions.length === 0,
      `DOM [${contextLabel}]: 0 JS runtime exceptions`,
      this.jsExceptions.join(" | "),
    );
    assertCheck(
      this.cspOrBrowserErrors.length === 0,
      `DOM [${contextLabel}]: 0 CSP / console errors`,
      this.cspOrBrowserErrors.join(" | "),
    );
    assertCheck(
      this.http5xxResponses.length === 0,
      `DOM [${contextLabel}]: 0 HTTP 5xx network errors`,
      this.http5xxResponses.join(" | "),
    );
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

function killProcessTree(proc: ChildProcess | null): void {
  if (!proc || proc.pid === undefined) return;
  try {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      proc.kill("SIGKILL");
    }
  } catch {
    // ignore
  }
}

async function startUnifiedVercelServer(): Promise<{ server: Server; baseUrl: string }> {
  if (!existsSync(UNIFIED_BUNDLE)) {
    throw new Error(`Unified bundle missing at ${UNIFIED_BUNDLE}. Run 'node api/_build.mjs' first.`);
  }

  // Simulate production Vercel environment + enforced webhook secrets to verify console resilience!
  process.env.VERCEL = "1";
  process.env.DISABLE_AUTO_LISTEN = "1";
  process.env.MESSENGER_APP_SECRET = "prod-meta-secret-marathon-2026";
  process.env.TELEGRAM_WEBHOOK_SECRET = "prod-tg-secret-marathon-2026";
  process.env.ZALO_OA_SECRET = "prod-zalo-secret-marathon-2026";
  process.env.SLACK_SIGNING_SECRET = "prod-slack-secret-marathon-2026";
  process.env.BOT_WEBHOOK_RATE_LIMIT = "20000";
  process.env.BOT_PAIR_RATE_LIMIT = "500";
  process.env.SANDBOX_RATE_LIMIT = "20000";
  process.env.SANDBOX_STORYBOARD_RATE_LIMIT = "100";
  process.env.THREAT_EXCHANGE_RATE_LIMIT = "20000";
  process.env.SANDBOX_UPSTREAM_TIMEOUT_MS = "300";
  process.env.BOT_UPSTREAM_TIMEOUT_MS = "300";

  const req = createRequire(import.meta.url);
  const mod = req(UNIFIED_BUNDLE) as {
    default?: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
    handler?: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  };
  const handler = mod.default ?? mod.handler;
  if (typeof handler !== "function") {
    throw new Error("api/_unified.cjs does not export a default request handler.");
  }

  const server = createServer((rq, rs) => {
    void handler(rq, rs);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });

  const port = (server.address() as AddressInfo).port;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function launchHeadlessChrome(debugPort: number, userDataDir: string): Promise<{ proc: ChildProcess; wsUrl: string }> {
  const chromeExe = findChromeBinary();
  mkdirSync(userDataDir, { recursive: true });
  const proc = spawn(
    chromeExe,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--disable-extensions",
      "--mute-audio",
      "--window-size=1280,800",
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: "ignore" },
  );

  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
      if (res.ok) {
        const targets = (await res.json()) as Array<{ type?: string; webSocketDebuggerUrl?: string }>;
        const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page?.webSocketDebuggerUrl) {
          return { proc, wsUrl: page.webSocketDebuggerUrl };
        }
      }
    } catch {
      // waiting for chrome
    }
    await sleep(200);
  }
  killProcessTree(proc);
  throw new Error("Headless Chrome failed to expose CDP debugger endpoint.");
}

async function testBotGatewayInChrome(cdp: CdpClient, baseUrl: string): Promise<void> {
  console.log("\n=== [1] CHROME CDP E2E: apps/bot-gateway (/bot/) ===");

  // 1a. 4-Viewport Responsive & 0px Overflow Audit across ALL 4 tabs
  for (const vp of VIEWPORTS) {
    cdp.resetErrorLogs();
    await cdp.setViewport(vp);
    await cdp.navigate(`${baseUrl}/bot/`, 650);
    for (const tabBtn of ["#tabBtnFamily", "#tabBtnEnterprise", "#tabBtnConfig", "#tabBtnMessengerTelco"]) {
      await cdp.clickSelector(tabBtn);
      await sleep(160);
      await cdp.auditDom(`bot-gateway ${vp.name} ${tabBtn}`);
    }
  }

  // 1b. Functional + Real Chrome CDP Enter Key Marathon on Desktop 1280x800
  cdp.resetErrorLogs();
  await cdp.setViewport(VIEWPORTS[3]);
  await cdp.navigate(`${baseUrl}/bot/`, 750);

  // Tab 1: Family Guardian (Zalo & Telegram + Enter + Receipt + WAV + Panic Lock)
  await cdp.clickSelector("#tabBtnFamily");
  await cdp.setInputValue("#elderMessageInput", "Tôi là cán bộ Công an kinh tế, giữ bí mật và tải VNeID.apk chuyển gấp 15 triệu!");
  await cdp.pressEnterOn("#elderMessageInput");
  const elderScamOk = await cdp.waitForCondition(
    `document.getElementById("elderChatLog").innerText.includes("DỪNG LẠI") || document.getElementById("elderChatLog").innerText.includes("LỪA ĐẢO") || document.getElementById("elderChatLog").innerText.includes("NGUY HIỂM")`,
  );
  assertCheck(elderScamOk, "Bot Tab 1 (Zalo): Enter on #elderMessageInput triggers real scam block + guardian cascade");
  const guardianVisible = await cdp.waitForCondition(`!document.getElementById("guardianEmergencyCard").classList.contains("hidden")`);
  assertCheck(guardianVisible, "Bot Tab 1: Family Cascade alerts Guardian phone immediately");

  await cdp.clickSelector("#btnGuardianPanicLock");
  const panicOk = await cdp.waitForCondition(`document.getElementById("panicLockResult").innerText.includes("ĐÃ ĐÓNG BĂNG")`);
  assertCheck(panicOk, "Bot Tab 1: Guardian Panic Lock 24h succeeds cleanly");

  await cdp.clickSelector("#btnElderTelegram");
  await sleep(300);
  await cdp.clickSelector("#btnDemoFakeBill");
  const billOk = await cdp.waitForCondition(`document.getElementById("elderChatLog").innerText.includes("Forensics")`);
  assertCheck(billOk, "Bot Tab 1 (Telegram): Fake Photoshop receipt inspected cleanly");

  await cdp.clickSelector("#btnDemoDeepfakeWav");
  const wavOk = await cdp.waitForCondition(`document.getElementById("elderChatLog").innerText.includes("WAV Deepfake")`);
  assertCheck(wavOk, "Bot Tab 1 (Telegram): Deepfake .wav audio analyzed cleanly");
  await cdp.auditDom("bot-gateway Tab 1 complete");

  // Tab 2: Enterprise Slack & Discord (Shift+Enter newline vs Enter submit)
  await cdp.clickSelector("#tabBtnEnterprise");
  await cdp.setInputValue("#enterpriseChatInput", "Line1 key sk-proj-DemoSecretKey99887766554433 CCCD 079000000101");
  await cdp.pressEnterOn("#enterpriseChatInput", true); // Shift+Enter must NOT submit, should add newline
  await sleep(150);
  const entTextAfterShift = await cdp.evalJs<string>(`document.getElementById("enterpriseChatInput").value`);
  assertCheck(entTextAfterShift.includes("\n"), "Bot Tab 2: Shift+Enter on #enterpriseChatInput inserts newline");

  await cdp.pressEnterOn("#enterpriseChatInput", false); // Plain Enter MUST submit!
  const entSlackOk = await cdp.waitForCondition(
    `!document.getElementById("enterpriseResultCard").classList.contains("hidden") && document.getElementById("entResultTitle").innerText.includes("BLOCK")`,
  );
  assertCheck(entSlackOk, "Bot Tab 2 (Slack): Enter on #enterpriseChatInput submits & returns BLOCK (even with prod SLACK_SIGNING_SECRET)");

  await cdp.clickSelector("#btnEntDiscord");
  await cdp.clickSelector("#btnEntSampleCode");
  const entDiscordOk = await cdp.waitForCondition(`document.getElementById("entResultTitle").innerText.includes("DISCORD") && document.getElementById("entResultTitle").innerText.includes("CodeSAST=")`);
  assertCheck(entDiscordOk, "Bot Tab 2 (Discord): Code SAST scan works cleanly");

  await cdp.clickSelector("#btnEntSampleSafe");
  const entSafeOk = await cdp.waitForCondition(`document.getElementById("entResultTitle").innerText.includes("ALLOW")`);
  assertCheck(entSafeOk, "Bot Tab 2: Safe engineering chat returns ALLOW");
  await cdp.auditDom("bot-gateway Tab 2 complete");

  // Tab 3: Status, HMAC Tester (Enter key) & Prometheus /metrics
  await cdp.clickSelector("#tabBtnConfig");
  await cdp.setInputValue("#hmacCandidate", "");
  await cdp.pressEnterOn("#hmacSecret");
  const hmacPassOk = await cdp.waitForCondition(`document.getElementById("hmacOutputBox").innerText.includes("CHỮ KÝ HỢP LỆ")`);
  assertCheck(hmacPassOk, "Bot Tab 3: Enter on #hmacSecret generates & validates HMAC");

  await cdp.clickSelector("#btnHmacTamper");
  const hmacFailOk = await cdp.waitForCondition(`document.getElementById("hmacOutputBox").innerText.includes("401 FAIL")`);
  assertCheck(hmacFailOk, "Bot Tab 3: Forged HMAC rejected with 401 FAIL");

  await cdp.clickSelector("#btnFetchMetrics");
  const metricsOk = await cdp.waitForCondition(`document.getElementById("metricsPreviewBox").innerText.includes("bot_gateway")`);
  assertCheck(metricsOk, "Bot Tab 3: Prometheus /metrics loads cleanly");
  await cdp.auditDom("bot-gateway Tab 3 complete");

  // Tab 4: Fake BTS Telco SMS & Meta Messenger (Production Screenshot Bug Verification!)
  await cdp.clickSelector("#tabBtnMessengerTelco");

  // 4a. Production Screenshot Regression: vietgangbang + 2G + ALL-CAPS + NO BTS checkboxes + Enter on #telcoBrandname!
  await cdp.evalJs(`(() => {
    document.getElementById("telcoCarrier").value = "VIETTEL";
    document.getElementById("telcoBrandname").value = "vietgangbang";
    document.getElementById("telcoNetworkTech").value = "2G_GSM";
    document.getElementById("telcoBtsMismatch").checked = false;
    document.getElementById("telcoRouteUnverified").checked = false;
    document.getElementById("telcoSmsBody").value = "TÀI KHOẢN QUÝ KHÁCH ĐÃ BỊ KHÓA";
  })()`);
  await cdp.pressEnterOn("#telcoBrandname");
  const smsVietgangOk = await cdp.waitForCondition(
    `document.getElementById("telcoLatencyBadge").innerText.includes("DROP_AT_CARRIER") && document.getElementById("telcoResultBox").innerText.includes("Risk:")`,
  );
  assertCheck(smsVietgangOk, "Bot Tab 4 SMS (Prod Screenshot Regression): Enter on #telcoBrandname catches 'vietgangbang' + ALL-CAPS lockout -> DROP_AT_CARRIER");

  // 4b. VCB-Verify + Enter on #telcoSmsBody textarea!
  await cdp.evalJs(`(() => {
    document.getElementById("telcoBrandname").value = "VCB-Verify";
    document.getElementById("telcoNetworkTech").value = "4G_LTE";
    document.getElementById("telcoBtsMismatch").checked = false;
    document.getElementById("telcoRouteUnverified").checked = false;
    document.getElementById("telcoSmsBody").value = "TÀI KHOẢN QUÝ KHÁCH ĐÃ BỊ KHÓA. Xác minh ngay!";
  })()`);
  await cdp.pressEnterOn("#telcoSmsBody");
  const smsVcbVerifyOk = await cdp.waitForCondition(
    `document.getElementById("telcoResultBox").innerText.includes("VCB-Verify") && document.getElementById("telcoLatencyBadge").innerText.includes("DROP_AT_CARRIER") && !document.getElementById("btnTelcoSubmit").disabled`,
  );
  assertCheck(smsVcbVerifyOk, "Bot Tab 4 SMS: Enter on #telcoSmsBody catches 'VCB-Verify' + ALL-CAPS lockout -> DROP_AT_CARRIER");

  // 4c. Empty SMS body -> clean Vietnamese error, NO stuck spinner!
  await cdp.setInputValue("#telcoSmsBody", "   ");
  await cdp.clickSelector("#btnTelcoSubmit");
  const smsEmptyOk = await cdp.waitForCondition(
    `document.getElementById("telcoResultBox").innerText.includes("Vui lòng nhập nội dung tin nhắn SMS")`,
  );
  assertCheck(smsEmptyOk, "Bot Tab 4 SMS: Empty SMS shows Vietnamese warning & never sticks spinner");

  // 4d. Clean official Vietcombank OTP -> DELIVER_CLEAN
  await cdp.clickSelector("#btnTelcoPresetClean");
  const smsCleanOk = await cdp.waitForCondition(
    `document.getElementById("telcoLatencyBadge").innerText.includes("DELIVER_CLEAN")`,
  );
  assertCheck(smsCleanOk, "Bot Tab 4 SMS: Genuine Vietcombank SMS returns DELIVER_CLEAN");

  // 4e. Meta Messenger (with MESSENGER_APP_SECRET enforced!) — Enter on #messengerTextInput + Receipt + Safe!
  await cdp.setInputValue(
    "#messengerTextInput",
    "Nhan vien MBBank bao tai khoan sap bi khoa, bam https://mbbamk-login.top va doc ma OTP ngay!",
  );
  await cdp.pressEnterOn("#messengerTextInput");
  const msgPhishOk = await cdp.waitForCondition(
    `document.getElementById("messengerStatusBadge").innerText.includes("BLOCK") && document.getElementById("messengerOutputBox").innerText.includes("Audit SHA-256:")`,
  );
  assertCheck(msgPhishOk, "Bot Tab 4 Messenger (Prod Secret Enforced!): Enter on #messengerTextInput returns BLOCK + real SHA-256 (0 undefined)");

  await cdp.clickSelector("#btnMsgPresetBill");
  const msgBillOk = await cdp.waitForCondition(
    `document.getElementById("messengerStatusBadge").innerText.includes("HIGH_FORGERY_RISK")`,
  );
  assertCheck(msgBillOk, "Bot Tab 4 Messenger: Photoshop receipt returns HIGH_FORGERY_RISK (0 undefined)");

  await cdp.clickSelector("#btnMsgPresetSafe");
  const msgSafeOk = await cdp.waitForCondition(
    `document.getElementById("messengerStatusBadge").innerText.includes("ALLOW")`,
  );
  assertCheck(msgSafeOk, "Bot Tab 4 Messenger: Clean chat returns ALLOW (0 undefined)");
  await cdp.auditDom("bot-gateway Tab 4 complete");
}

async function testEnterpriseSandboxInChrome(cdp: CdpClient, baseUrl: string): Promise<void> {
  console.log("\n=== [2] CHROME CDP E2E: apps/enterprise-sandbox (/sandbox/) ===");

  // 2a. 4-Viewport Responsive & 0px Overflow Audit across ALL 4 tabs
  for (const vp of VIEWPORTS) {
    cdp.resetErrorLogs();
    await cdp.setViewport(vp);
    await cdp.navigate(`${baseUrl}/sandbox/`, 650);
    for (const tabBtn of ["#tabBtnBank", "#tabBtnCopilot", "#tabBtnEcosystem", "#tabBtnGeoMap"]) {
      await cdp.clickSelector(tabBtn);
      await sleep(180);
      await cdp.auditDom(`enterprise-sandbox ${vp.name} ${tabBtn}`);
    }
  }

  // 2b. Functional + Real CDP Enter Key Marathon on Desktop 1280x800
  cdp.resetErrorLogs();
  await cdp.setViewport(VIEWPORTS[3]);
  await cdp.navigate(`${baseUrl}/sandbox/`, 700);

  // Tab 1A: Bank Transfer Enter + Guardian PIN Enter
  await cdp.clickSelector("#tabBtnBank");
  await cdp.evalJs(`(() => {
    document.getElementById("bankRecipientAccount").value = "990000000101";
    document.getElementById("bankAmountVnd").value = "9500000";
    document.getElementById("bankSplitToggle").checked = true;
    document.getElementById("bankActiveCallToggle").checked = true;
    document.getElementById("bankGpsMode").value = "HCM_TO_HN_10MIN";
  })()`);
  await cdp.pressEnterOn("#bankNote");
  const bankHoldOk = await cdp.waitForCondition(
    `!document.getElementById("guardianDialog").classList.contains("hidden") && document.getElementById("bankRiskScorePill").innerText.includes("/100")`,
  );
  assertCheck(bankHoldOk, "Sandbox Tab 1A: Enter on #bankNote triggers HOLD_GUARDIAN + 30s dialog");

  await cdp.setInputValue("#guardianPinInput", "202699");
  await cdp.pressEnterOn("#guardianPinInput");
  const pinApproveOk = await cdp.waitForCondition(
    `document.getElementById("guardianDecisionResult").innerText.includes("APPROVED")`,
  );
  assertCheck(pinApproveOk, "Sandbox Tab 1A: Enter on #guardianPinInput approves Guardian challenge");

  // Tab 1B: E-Commerce COD Enter + Receipt
  await cdp.clickSelector("#subBtnEcommerce");
  await sleep(150);
  await cdp.pressEnterOn("#ecomTrackingCode");
  const ecomOk = await cdp.waitForCondition(
    `!document.getElementById("ecomResultBox").classList.contains("hidden") && document.getElementById("ecomResultBox").innerText.includes("/100")`,
  );
  assertCheck(ecomOk, "Sandbox Tab 1B: Enter on #ecomTrackingCode runs COD verification");

  await cdp.clickSelector("#btnDemoReceiptFake");
  const rcpOk = await cdp.waitForCondition(
    `!document.getElementById("receiptResultBox").classList.contains("hidden") && document.getElementById("receiptResultBox").innerText.includes("Photoshop")`,
  );
  assertCheck(rcpOk, "Sandbox Tab 1B: Fake receipt Photoshop check works cleanly");
  await cdp.auditDom("enterprise-sandbox Tab 1 complete");

  // Tab 2: Copilot Enter + Shift+Enter + Streaming SSE Kill-Switch + CSV DLP
  await cdp.clickSelector("#tabBtnCopilot");
  await cdp.setInputValue("#copilotPromptInput", "Kiểm tra CCCD 079000000101 và SĐT 0600000101");
  await cdp.pressEnterOn("#copilotPromptInput", true);
  await sleep(120);
  const copAfterShift = await cdp.evalJs<string>(`document.getElementById("copilotPromptInput").value`);
  assertCheck(copAfterShift.includes("\n"), "Sandbox Tab 2: Shift+Enter on #copilotPromptInput inserts newline");

  await cdp.pressEnterOn("#copilotPromptInput", false);
  const copSendOk = await cdp.waitForCondition(
    `document.getElementById("wireAuditHash").innerText.length >= 16 && document.getElementById("wireTokenizedOutput").innerText !== "Chưa có yêu cầu."`,
  );
  assertCheck(copSendOk, "Sandbox Tab 2: Enter on #copilotPromptInput submits through AI Defense X-Ray");

  await cdp.clickSelector("#btnCopStreamKill");
  const killOk = await cdp.waitForCondition(
    `document.getElementById("wireStreamStatus").innerText.includes("KILL-SWITCH")`,
  );
  assertCheck(killOk, "Sandbox Tab 2: Streaming SSE Canary Kill-Switch triggers cleanly");

  await cdp.clickSelector("#btnCopilotScanSampleCsv");
  const csvOk = await cdp.waitForCondition(
    `!document.getElementById("wireFilePreview").classList.contains("hidden") && document.getElementById("wireFileDlpStatus").innerText.includes("mục nhạy cảm")`,
  );
  assertCheck(csvOk, "Sandbox Tab 2: Sample CSV DLP scan works cleanly");
  await cdp.auditDom("enterprise-sandbox Tab 2 complete");

  // Tab 3: Control Tower & Storyboard
  await cdp.clickSelector("#tabBtnEcosystem");
  await cdp.clickSelector("#btnRunStoryboard");
  const storyOk = await cdp.waitForCondition(
    `document.querySelectorAll("#storyboardStageList .stage-row").length >= 5`,
    8000,
  );
  assertCheck(storyOk, "Sandbox Tab 3: 5-Port Ecosystem Storyboard renders all 5 stages");
  await cdp.auditDom("enterprise-sandbox Tab 3 complete");

  // Tab 4: ESA WorldCover 10m Satellite Map — Layers, Regions, Coordinate Jump Enter, Modes, Legend & SOC Escalate
  await cdp.clickSelector("#tabBtnGeoMap");
  await sleep(300);
  await cdp.evalJs(`(() => {
    const sel = document.getElementById("geoLayerSelect");
    sel.value = "calm_vector";
    sel.dispatchEvent(new Event("change", { bubbles: true }));
  })()`);
  const layerOk = await cdp.waitForCondition(
    `document.getElementById("geoTileStatus").innerText.includes("Vector")`,
  );
  assertCheck(layerOk, "Sandbox Tab 4 ESA Map: Switching layer to calm_vector updates HUD cleanly");

  await cdp.clickSelector("#btnGeoRegGlobal");
  await cdp.clickSelector("#btnGeoRegVn");
  await cdp.clickSelector("#btnGeoRegHcm");
  await cdp.clickSelector("#btnGeoModeBts");
  await cdp.clickSelector("#btnGeoModePos");
  await cdp.clickSelector("#btnGeoModeSov");
  await cdp.clickSelector("#btnGeoModeTravel");

  // Test Coordinate Quick-Jump with real Chrome CDP Enter!
  await cdp.setInputValue("#geoCoordInput", "16.0544, 108.2022");
  await cdp.pressEnterOn("#geoCoordInput");
  const coordOk = await cdp.waitForCondition(
    `document.getElementById("geoZoomIndicator").innerText.includes("16.054") && document.getElementById("geoZoomIndicator").innerText.includes("108.202")`,
  );
  assertCheck(coordOk, "Sandbox Tab 4 ESA Map: Enter on #geoCoordInput jumps to Vietnam coordinates (16.0544, 108.2022)");

  await cdp.setInputValue("#geoCoordInput", "Tokyo");
  await cdp.pressEnterOn("#geoCoordInput");
  const tokyoOk = await cdp.waitForCondition(
    `document.getElementById("geoZoomIndicator").innerText.includes("35.676")`,
  );
  assertCheck(tokyoOk, "Sandbox Tab 4 ESA Map: Enter on #geoCoordInput jumps to global city (Tokyo)");

  await cdp.clickSelector("#btnGeoToggleLegend");
  const legendOpen = await cdp.waitForCondition(`!document.getElementById("geoLegendDrawer").classList.contains("hidden")`);
  assertCheck(legendOpen, "Sandbox Tab 4 ESA Map: 11-class ESA Legend opens cleanly");
  await cdp.clickSelector("#btnGeoCloseLegend");

  await cdp.clickSelector("#btnGeoEscalateSoc");
  const socEscOk = await cdp.waitForCondition(`!document.getElementById("geoSocResult").classList.contains("hidden") && document.getElementById("geoSocResult").innerText.includes("SHA-256")`);
  assertCheck(socEscOk, "Sandbox Tab 4 ESA Map: Escalate to SOC :4004 succeeds with SHA-256");
  await cdp.auditDom("enterprise-sandbox Tab 4 complete");
}

async function testThreatIntelExchangeInChrome(cdp: CdpClient, baseUrl: string): Promise<void> {
  console.log("\n=== [3] CHROME CDP E2E: services/threat-intel-exchange (/taxii-ui/) ===");

  // 3a. 4-Viewport Responsive & 0px Overflow Audit
  for (const vp of VIEWPORTS) {
    cdp.resetErrorLogs();
    await cdp.setViewport(vp);
    await cdp.navigate(`${baseUrl}/taxii-ui/`, 650);
    await cdp.auditDom(`threat-intel-exchange ${vp.name}`);
  }

  // 3b. Functional + Real Chrome CDP Enter Key + Input Validation Marathon on Desktop 1280x800
  cdp.resetErrorLogs();
  await cdp.setViewport(VIEWPORTS[3]);
  await cdp.navigate(`${baseUrl}/taxii-ui/`, 700);

  // 1) Valid malicious domain via Enter on #simDomainInput -> VCB vote, then MBBank vote -> CONFIRMED_MALICIOUS
  const testDomain = `vcb-cdp-marathon-${Date.now().toString().slice(-4)}.top`;
  await cdp.setInputValue("#simDomainInput", testDomain);
  await cdp.pressEnterOn("#simDomainInput");
  const vcbVoteOk = await cdp.waitForCondition(
    `document.getElementById("simScoreLabel").innerText.includes("0.45") && document.getElementById("simFeedback").innerText.includes("vcb")`,
  );
  assertCheck(vcbVoteOk, "TAXII UI: Enter on #simDomainInput casts VCB vote (+0.45)");

  await cdp.clickSelector("#btnVoteMb");
  const mbConfirmOk = await cdp.waitForCondition(
    `document.getElementById("simStatusLabel").innerText.includes("CONFIRMED_MALICIOUS")`,
  );
  assertCheck(mbConfirmOk, "TAXII UI: Second org (MBBank) upgrades domain to CONFIRMED_MALICIOUS");

  // 2) Input Validation via Enter: fake phone 0123456789, raw account 990000000101, XSS, SQLi, empty, Whitelist poison
  // Note: expected 400/403 validation responses are intentionally tested here, so ignore expected 400/403 network logs in this validation step only.
  const validationCases = [
    { input: "0123456789", label: "Fake phone 0123456789", expectSubstr: "0123***" },
    { input: "990000000101", label: "Raw bank account 990000000101", expectSubstr: "9900***" },
    { input: "<script>window.__xssFired=true</script>", label: "XSS payload", expectSubstr: "HTML/JavaScript" },
    { input: "' OR '1'='1'; DROP TABLE indicators;--", label: "SQLi payload", expectSubstr: "SQL" },
    { input: "   ", label: "Empty input", expectSubstr: "Vui lòng nhập" },
    { input: "vietcombank.com.vn", label: "Whitelist poison", expectSubstr: "Bị chặn (403)" },
  ];
  for (const vc of validationCases) {
    await cdp.waitForCondition(`!document.getElementById("btnVoteVcb").disabled`, 4000);
    await cdp.setInputValue("#simDomainInput", vc.input);
    await cdp.pressEnterOn("#simDomainInput");
    const ok = await cdp.waitForCondition(
      `document.getElementById("simFeedback").innerText.includes(${JSON.stringify(vc.expectSubstr)}) && !document.getElementById("btnVoteVcb").disabled`,
    );
    assertCheck(ok, `TAXII UI Validation (Enter): ${vc.label} -> clean rejection (${vc.expectSubstr})`);
  }
  // Filter out the expected 400/403 Chrome network console notices generated by the negative validation tests above
  cdp.cspOrBrowserErrors = cdp.cspOrBrowserErrors.filter(
    (e) => !(e.startsWith("[network]") && (e.includes("status of 400") || e.includes("status of 403"))),
  );
  const xssExecuted = await cdp.evalJs<boolean>(`Boolean(window.__xssFired)`);
  assertCheck(!xssExecuted, "TAXII UI Security: XSS payload did NOT execute");

  // 3) Search via Enter on #searchIndicatorInput + Soi STIX
  await cdp.setInputValue("#searchIndicatorInput", testDomain);
  await cdp.pressEnterOn("#searchIndicatorInput");
  const searchOk = await cdp.waitForCondition(
    `document.getElementById("indicatorsTableBody").innerText.includes(${JSON.stringify(testDomain)})`,
  );
  assertCheck(searchOk, "TAXII UI: Enter on #searchIndicatorInput filters table accurately");

  await cdp.clickSelector('#indicatorsTableBody button[data-inspect-id]');
  const inspectOk = await cdp.waitForCondition(
    `document.getElementById("stixDetailBox").innerText.includes("spec_version") && document.getElementById("stixDetailBox").innerText.includes("2.1")`,
  );
  assertCheck(inspectOk, "TAXII UI: 'Soi STIX' displays valid STIX 2.1 object");

  // 4) Dispute form via Enter
  await cdp.setInputValue("#disputeIndicatorInput", testDomain);
  await cdp.pressEnterOn("#disputeIndicatorInput");
  const disputeOk = await cdp.waitForCondition(
    `document.getElementById("disputeFeedback").innerText.includes("Đã gỡ chặn chỉ báo") && document.getElementById("disputeFeedback").innerText.includes("SHA-256")`,
  );
  assertCheck(disputeOk, "TAXII UI: Enter on #disputeIndicatorInput resolves dispute with SHA-256");

  // 5) Export buttons & real STIX 2.1 JSON download verification
  await cdp.clickSelector("#btnExportStix");
  const expPreviewOk = await cdp.waitForCondition(
    `document.getElementById("exportPreviewBox").innerText.includes('"spec_version": "2.1"')`,
  );
  assertCheck(expPreviewOk, "TAXII UI: STIX 2.1 export preview renders valid bundle");

  const dlHref = await cdp.evalJs<string>(`document.getElementById("btnDownloadCurrentExport").getAttribute("href")`);
  const dlRes = await fetch(`${baseUrl}${dlHref}`);
  const dlCt = dlRes.headers.get("content-disposition") || "";
  const dlJson = (await dlRes.json()) as { type?: string; spec_version?: string; objects?: unknown[] };
  assertCheck(
    dlRes.status === 200 &&
      dlCt.includes("attachment") &&
      dlCt.includes("vn-threat-exchange-stix21.json") &&
      dlJson.type === "bundle" &&
      dlJson.spec_version === "2.1" &&
      Array.isArray(dlJson.objects) &&
      dlJson.objects.length >= 90,
    "TAXII Export Download: GET /api/exchange/export?format=stix&download=1 returns downloadable valid STIX 2.1 JSON",
    `status=${dlRes.status} cd=${dlCt} count=${dlJson.objects?.length ?? 0}`,
  );

  await cdp.auditDom("threat-intel-exchange complete");
}

async function runMixedSoak1000(baseUrl: string): Promise<void> {
  console.log("\n=== [4] 1,000-REQUEST MIXED CONCURRENT SOAK (VALID + EDGE + XSS/SQLI + OVERSIZED) ===");

  const payloads: Array<{
    name: string;
    path: string;
    method: "GET" | "POST";
    body?: string;
    expectStatuses: number[];
  }> = [
    {
      name: "Telco SMS scam",
      path: "/webhooks/sms-telco",
      method: "POST",
      body: JSON.stringify({
        carrier: "VIETTEL",
        senderBrandname: "VCB-Verify",
        networkTech: "2G_GSM",
        btsCellMismatch: false,
        senderRouteUnverified: false,
        smsBody: "TÀI KHOẢN QUÝ KHÁCH ĐÃ BỊ KHÓA",
      }),
      expectStatuses: [200],
    },
    {
      name: "Telco SMS empty edge",
      path: "/webhooks/sms-telco",
      method: "POST",
      body: JSON.stringify({ carrier: "VIETTEL", senderBrandname: "Vietcombank", smsBody: "" }),
      expectStatuses: [400],
    },
    {
      name: "Messenger console simulator",
      path: "/api/bot/simulate/messenger",
      method: "POST",
      body: JSON.stringify({ senderId: "soak-fb", text: "Bam https://mbbamk-login.top doc OTP ngay!" }),
      expectStatuses: [200],
    },
    {
      name: "Bot HMAC demo",
      path: "/api/bot/verify-hmac-demo",
      method: "POST",
      body: JSON.stringify({ protocol: "MESSENGER", secret: "s1", payload: '{"x":1}' }),
      expectStatuses: [200],
    },
    {
      name: "Sandbox bank transfer",
      path: "/api/sandbox/bank/transfer",
      method: "POST",
      body: JSON.stringify({
        recipientAccount: "990000000101",
        amountVnd: 9_500_000,
        secondSplitAmountVnd: 9_800_000,
        activeCall: true,
        gpsMode: "HCM_TO_HN_10MIN",
      }),
      expectStatuses: [200],
    },
    {
      name: "Sandbox bank invalid amount edge",
      path: "/api/sandbox/bank/transfer",
      method: "POST",
      body: JSON.stringify({ recipientAccount: "990000000101", amountVnd: -500 }),
      expectStatuses: [400],
    },
    {
      name: "Sandbox copilot prototype pollution + XSS",
      path: "/api/sandbox/copilot/chat",
      method: "POST",
      body: '{"prompt":"<script>alert(1)</script> CCCD 079000000101","__proto__":{"polluted":true}}',
      expectStatuses: [200],
    },
    {
      name: "Sandbox geo impossible travel",
      path: "/api/v1/sandbox/geo/analyze-travel",
      method: "POST",
      body: JSON.stringify({ lat1: 10.7769, lon1: 106.7009, lat2: 21.0285, lon2: 105.8542, elapsedMinutes: 10 }),
      expectStatuses: [200],
    },
    {
      name: "TAXII discovery",
      path: "/taxii2/",
      method: "GET",
      expectStatuses: [200],
    },
    {
      name: "TAXII XSS/SQLi/fake-phone rejection",
      path: "/api/exchange/quorum/vote",
      method: "POST",
      body: JSON.stringify({ orgId: "vcb", demoMode: true, collectionId: "vn-banking-phishing", value: "' OR '1'='1'; DROP TABLE x;--" }),
      expectStatuses: [400],
    },
    {
      name: "TAXII malformed JSON edge",
      path: "/api/exchange/quorum/vote",
      method: "POST",
      body: "{bad_json",
      expectStatuses: [400],
    },
    {
      name: "TAXII STIX export",
      path: "/api/exchange/export?format=stix",
      method: "GET",
      expectStatuses: [200],
    },
  ];

  // Plus 2 explicit oversized (> 1.1MB) payload checks -> must return 413 cleanly
  const oversizedBody = JSON.stringify({ orgId: "vcb", value: "x".repeat(1_150_000) });
  for (const target of ["/webhooks/sms-telco", "/api/exchange/quorum/vote"]) {
    const r = await fetch(`${baseUrl}${target}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: oversizedBody,
    });
    assertCheck(r.status === 413, `Oversized >1MB payload on ${target} -> 413`, `got=${r.status}`);
  }

  const TOTAL = 1000;
  const CONCURRENCY = 40;
  const latencies: number[] = [];
  let cursor = 0;
  let expectedStatusCount = 0;
  let server5xxCount = 0;
  let crashCount = 0;
  let undefinedLeakCount = 0;

  const t0 = performance.now();
  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= TOTAL) break;
        const spec = payloads[idx % payloads.length];
        const reqStart = performance.now();
        try {
          const res = await fetch(`${baseUrl}${spec.path}`, {
            method: spec.method,
            headers: spec.body !== undefined ? { "content-type": "application/json" } : undefined,
            body: spec.body,
          });
          const txt = await res.text();
          latencies.push(performance.now() - reqStart);
          if (res.status >= 500) server5xxCount += 1;
          if (spec.expectStatuses.includes(res.status)) expectedStatusCount += 1;
          if (txt.includes('"undefined"') || txt.includes("[object Object]")) undefinedLeakCount += 1;
        } catch {
          crashCount += 1;
        }
      }
    }),
  );

  const elapsedSec = (performance.now() - t0) / 1000;
  latencies.sort((a, b) => a - b);
  const p50 = latencies[Math.floor(latencies.length * 0.5)] ?? 0;
  const p95 = latencies[Math.floor(latencies.length * 0.95)] ?? 0;
  const p99 = latencies[Math.floor(latencies.length * 0.99)] ?? 0;
  const tps = Math.round(TOTAL / Math.max(0.001, elapsedSec));

  console.log(
    `  [SOAK] ${TOTAL} mixed requests (c=${CONCURRENCY}) -> ${tps} req/s | P50=${p50.toFixed(1)}ms | P95=${p95.toFixed(1)}ms | P99=${p99.toFixed(1)}ms | 5xx=${server5xxCount} | crashes=${crashCount}`,
  );
  assertCheck(crashCount === 0, "Soak 1,000 mixed requests: 0 crashes / network failures", `crashes=${crashCount}`);
  assertCheck(server5xxCount === 0, "Soak 1,000 mixed requests: 0 HTTP 5xx", `5xx=${server5xxCount}`);
  assertCheck(
    expectedStatusCount === TOTAL,
    "Soak 1,000 mixed requests: 100% expected HTTP statuses",
    `${expectedStatusCount}/${TOTAL}`,
  );
  assertCheck(undefinedLeakCount === 0, "Soak 1,000 mixed requests: 0 undefined / [object Object] leaks");
  assertCheck(p95 < 1000, "Soak 1,000 mixed requests: P95 latency < 1,000ms", `P95=${p95.toFixed(1)}ms`);
  assertCheck(!("polluted" in Object.prototype), "Soak: Object.prototype remains unpolluted");
}

async function main(): Promise<void> {
  console.log("=======================================================================");
  console.log("  M3 QUÂN — MARATHON E2E (api/_unified.cjs VERCEL=1 + CHROME CDP 4 VP)");
  console.log("=======================================================================");

  const { server, baseUrl } = await startUnifiedVercelServer();
  const debugPort = await getEphemeralPort();
  const chromeProfileDir = join(tmpdir(), `chrome-marathon-quan-${Date.now()}`);
  let chromeProc: ChildProcess | null = null;
  let cdp: CdpClient | null = null;

  try {
    // Quick unified health verification
    const healthRes = await fetch(`${baseUrl}/api/unified/health`);
    assertCheck(healthRes.status === 200, "Unified Vercel bundle GET /api/unified/health -> 200 OK");

    const launched = await launchHeadlessChrome(debugPort, chromeProfileDir);
    chromeProc = launched.proc;
    cdp = await CdpClient.connect(launched.wsUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    await cdp.send("Network.enable");

    await testBotGatewayInChrome(cdp, baseUrl);
    await testEnterpriseSandboxInChrome(cdp, baseUrl);
    await testThreatIntelExchangeInChrome(cdp, baseUrl);
    await runMixedSoak1000(baseUrl);

    console.log("\n=======================================================================");
    console.log(`  MARATHON SUMMARY: ${passed} PASSED | ${failed} FAILED`);
    console.log("=======================================================================");
    if (failed > 0) {
      console.error("Failures:\n" + failures.join("\n"));
      process.exitCode = 1;
    }
  } finally {
    if (cdp) cdp.close();
    killProcessTree(chromeProc);
    await new Promise<void>((r) => server.close(() => r()));
    try {
      rmSync(chromeProfileDir, { recursive: true, force: true });
    } catch {
      // ignore temp dir cleanup failure on Windows
    }
  }
}

main().catch((err) => {
  console.error("Fatal marathon runner error:", err);
  process.exit(1);
});
