import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Automated Embed Header, Mobile Super-App PWA & Demo Bank SDK QA Suite (0 external dependencies).
 *
 * Verifies:
 * 1. Rebuilds `api/_unified.cjs` via `node api/_build.mjs` and boots it with `VERCEL=1` on a random port.
 * 2. Audits raw HTTP headers across all 14 embed paths + root `/`:
 *    - Exact single `x-frame-options: SAMEORIGIN` (0 duplicates, 0 `DENY`) on all 14 embed paths.
 *    - CSP contains `frame-ancestors 'self'` (no `'none'`, no `*`) and device Permissions-Policy.
 *    - Root `/` keeps strict `x-frame-options: DENY` + `frame-ancestors 'none'`.
 *    - Zero hardcoded `http://localhost:4002` in `/mobile/app.js` and `/sdk/demo-bank?embed=1`.
 * 3. Launches real headless Chrome/Edge via CDP on 390x844 (iPhone) & 1280x800 (Desktop) + standalone 360/390/430:
 *    - Opens `/#app-mobile` & `/#app-sdk`, confirms real inner DOM loads inside both iframes.
 *    - Confirms 0 `"This content is blocked"`, 0 CSP violations, 0 JS errors, 0px horizontal overflow.
 *    - Interactively verifies theme postMessage sync, NLP scanner, Police scam cooling-off, Normal transfer ALLOW,
 *      and SHA-256 Decision Token verify + tamper rejection.
 */

const TESTS_DIR = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = resolve(TESTS_DIR, "..", "..");

interface CheckRow {
  name: string;
  passed: boolean;
  detail: string;
}

const checks: CheckRow[] = [];

function assertCheck(name: string, cond: boolean, detail: string): void {
  checks.push({ name, passed: cond, detail });
  console.log(`[${cond ? "PASS" : "FAIL"}] ${name} — ${detail}`);
}

interface RawHttpResult {
  statusCode: number;
  rawHeaders: string[];
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function rawHttpGet(
  port: number,
  path: string,
  extraHeaders: Record<string, string> = {},
): Promise<RawHttpResult> {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "GET",
        headers: {
          host: `127.0.0.1:${port}`,
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolveReq({
            statusCode: res.statusCode ?? 0,
            rawHeaders: res.rawHeaders,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", rejectReq);
    req.setTimeout(15_000, () => {
      req.destroy(new Error(`HTTP timeout on ${path}`));
    });
    req.end();
  });
}

function getAllRawHeaderValues(rawHeaders: string[], targetNameLower: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] ?? "").toLowerCase() === targetNameLower) {
      values.push(rawHeaders[i + 1] ?? "");
    }
  }
  return values;
}

function findChromiumBinary(): string | null {
  const candidates = [
    process.env.CHROME_PATH ?? "",
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return null;
}

async function waitForHttp(url: string, timeoutMs = 12_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function stopProc(proc: ChildProcess | null): Promise<void> {
  if (!proc || proc.killed || proc.exitCode !== null) return;
  const done = new Promise<void>((resolveStop) => {
    proc.once("exit", () => resolveStop());
    setTimeout(() => resolveStop(), 2500);
  });
  proc.kill();
  await done;
}

class MiniCdpClient {
  private ws!: WebSocket;
  private nextId = 1;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  public consoleErrors: string[] = [];
  public pageExceptions: string[] = [];
  public cspOrFrameErrors: string[] = [];

  resetLogs(): void {
    this.consoleErrors = [];
    this.pageExceptions = [];
    this.cspOrFrameErrors = [];
  }

  async connect(wsUrl: string): Promise<void> {
    await new Promise<void>((resolveConn, rejectConn) => {
      const ws = new WebSocket(wsUrl);
      this.ws = ws;
      ws.addEventListener("open", () => resolveConn());
      ws.addEventListener("error", () => rejectConn(new Error(`CDP WebSocket error: ${wsUrl}`)));
      ws.addEventListener("message", (evt) => {
        try {
          const msg = JSON.parse(String(evt.data)) as {
            id?: number;
            method?: string;
            params?: Record<string, unknown>;
            result?: unknown;
            error?: { message?: string };
          };
          if (typeof msg.id === "number") {
            const h = this.pending.get(msg.id);
            if (h) {
              this.pending.delete(msg.id);
              if (msg.error) h.reject(new Error(msg.error.message || "CDP error"));
              else h.resolve(msg.result);
            }
          } else if (msg.method === "Runtime.consoleAPICalled") {
            const p = msg.params ?? {};
            if (p.type === "error") {
              const args = Array.isArray(p.args) ? p.args : [];
              const text = args
                .map((a: Record<string, unknown>) => String(a.value ?? a.description ?? ""))
                .join(" ");
              this.consoleErrors.push(text);
              if (/content security policy|x-frame-options|frame-ancestors|refused to frame|refused to display/i.test(text)) {
                this.cspOrFrameErrors.push(text);
              }
            }
          } else if (msg.method === "Runtime.exceptionThrown") {
            const details = (msg.params?.exceptionDetails ?? {}) as Record<string, unknown>;
            const ex = (details.exception ?? {}) as Record<string, unknown>;
            this.pageExceptions.push(String(ex.description ?? details.text ?? "Uncaught exception"));
          } else if (msg.method === "Log.entryAdded") {
            const entry = (msg.params?.entry ?? {}) as Record<string, unknown>;
            const text = String(entry.text ?? "");
            if (entry.level === "error") {
              if (/content security policy|x-frame-options|frame-ancestors|refused to frame|refused to display/i.test(text)) {
                this.cspOrFrameErrors.push(`LOG: ${text}`);
              } else if (!/ERR_CONNECTION_REFUSED/i.test(text)) {
                this.consoleErrors.push(`LOG: ${text}`);
              }
            }
          }
        } catch {
          // ignore malformed CDP event
        }
      });
    });
  }

  send<T = Record<string, unknown>>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolveSend, rejectSend) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rejectSend(new Error(`CDP timeout on ${method}`));
      }, 15_000);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(timer);
          resolveSend(v as T);
        },
        reject: (e) => {
          clearTimeout(timer);
          rejectSend(e);
        },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs<T = unknown>(expression: string): Promise<T> {
    const res = await this.send<{
      result?: { value?: T };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (res.exceptionDetails) {
      throw new Error(
        `Eval error: ${res.exceptionDetails.exception?.description ?? res.exceptionDetails.text ?? "unknown"}`,
      );
    }
    return res.result?.value as T;
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function runHeadlessChromeChecks(baseUrl: string): Promise<void> {
  const browserBin = findChromiumBinary();
  assertCheck(
    "Headless Chrome/Edge binary located",
    Boolean(browserBin),
    browserBin ?? "Chrome/Edge executable not found",
  );
  if (!browserBin) return;

  const cdpPort = 9359 + Math.floor(Math.random() * 100);
  const userDataDir = join(tmpdir(), `trustshield-embed-qa-${Date.now()}`);
  mkdirSync(userDataDir, { recursive: true });

  const browser = spawn(
    browserBin,
    [
      "--headless=new",
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${userDataDir}`,
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "about:blank",
    ],
    { stdio: "ignore" },
  );

  let cdp: MiniCdpClient | null = null;
  try {
    await waitForHttp(`http://127.0.0.1:${cdpPort}/json/version`, 15_000);
    const listRes = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
    const targets = (await listRes.json()) as { type: string; webSocketDebuggerUrl?: string }[];
    const pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error("No debuggable Chromium page target found");
    }

    cdp = new MiniCdpClient();
    await cdp.connect(pageTarget.webSocketDebuggerUrl);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");
    await cdp.send("Network.enable");

    const mainViewports = [
      { label: "390x844 (iPhone)", width: 390, height: 844, mobile: true },
      { label: "1280x800 (Desktop)", width: 1280, height: 800, mobile: false },
    ];

    for (const vp of mainViewports) {
      // Navigate to about:blank so each viewport performs a fresh full page & iframe mount
      await cdp.send("Page.navigate", { url: "about:blank" });
      await new Promise((r) => setTimeout(r, 150));

      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: vp.width,
        height: vp.height,
        deviceScaleFactor: vp.mobile ? 2 : 1,
        mobile: vp.mobile,
      });
      await cdp.send("Emulation.setUserAgentOverride", {
        userAgent: vp.mobile
          ? "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
          : "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
      });

      // ---- 1. /#app-mobile ----
      cdp.resetLogs();
      await cdp.send("Page.navigate", { url: `${baseUrl}/#app-mobile` });
      await new Promise((r) => setTimeout(r, 1200));

      const mobileEmbedAudit = await cdp.evalJs<{
        foundIframe: boolean;
        iframeSrc: string;
        hasScrHome: boolean;
        bankCount: number;
        has113: boolean;
        hasA05: boolean;
        hasBlockedText: boolean;
        parentOverflowPx: number;
        iframeOverflowPx: number;
        themeSyncOk: boolean;
        nlpScanOk: boolean;
      }>(`(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        let frame = null;
        for (let i = 0; i < 40; i++) {
          frame = document.querySelector('.tool[data-tool="app-mobile"] iframe.embed-frame');
          if (frame && frame.contentDocument && frame.contentDocument.getElementById('scr-home')) break;
          await wait(150);
        }
        const doc = frame && frame.contentDocument ? frame.contentDocument : null;
        const bodyText = doc && doc.body ? doc.body.innerText || '' : '';
        const hasScrHome = Boolean(doc && doc.getElementById('scr-home'));
        const bankCount = doc ? doc.querySelectorAll('#bank-hotlines .bank-item a[href^="tel:"]').length : 0;
        const has113 = Boolean(doc && doc.querySelector('a[href="tel:113"]'));
        const hasA05 = Boolean(doc && doc.querySelector('a[href="tel:0692194053"]'));
        const hasBlockedText = /this content is blocked|refused to connect/i.test(bodyText) || /this content is blocked/i.test(document.body.innerText || '');

        const parentOverflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
        const iframeOverflowPx = doc
          ? Math.max(0, doc.documentElement.scrollWidth - doc.documentElement.clientWidth)
          : 999;

        let themeSyncOk = false;
        let nlpScanOk = false;
        if (doc && frame && frame.contentWindow) {
          frame.contentWindow.postMessage({ type: 'trustshield-theme', theme: 'dark' }, window.location.origin);
          await wait(120);
          const isDark = doc.body.classList.contains('theme-dark') && Boolean(doc.querySelector('.mode-btn[data-theme="dark"].active'));
          frame.contentWindow.postMessage({ type: 'trustshield-theme', theme: 'light' }, window.location.origin);
          await wait(120);
          const isLight = doc.body.classList.contains('theme-light') && Boolean(doc.querySelector('.mode-btn[data-theme="light"].active'));
          themeSyncOk = isDark && isLight;

          const nlpNav = doc.querySelector('.nav-btn[data-screen="scr-nlp"]');
          const nlpBtn = doc.getElementById('btn-nlp-scan');
          if (nlpNav && nlpBtn) {
            nlpNav.click();
            nlpBtn.click();
            for (let k = 0; k < 25; k++) {
              const outText = (doc.getElementById('nlp-output')?.textContent || '');
              if (/LỪA ĐẢO|AN TOÀN/i.test(outText)) {
                nlpScanOk = /LỪA ĐẢO/i.test(outText);
                break;
              }
              await wait(120);
            }
          }
        }

        return {
          foundIframe: Boolean(frame),
          iframeSrc: frame ? frame.getAttribute('src') || '' : '',
          hasScrHome,
          bankCount,
          has113,
          hasA05,
          hasBlockedText,
          parentOverflowPx,
          iframeOverflowPx,
          themeSyncOk,
          nlpScanOk,
        };
      })()`);

      assertCheck(
        `Chrome /#app-mobile @ ${vp.label}: iframe loads #scr-home + 15 banks + 113/A05`,
        mobileEmbedAudit.foundIframe &&
          mobileEmbedAudit.hasScrHome &&
          mobileEmbedAudit.bankCount === 15 &&
          mobileEmbedAudit.has113 &&
          mobileEmbedAudit.hasA05 &&
          !mobileEmbedAudit.hasBlockedText,
        `src=${mobileEmbedAudit.iframeSrc} scrHome=${mobileEmbedAudit.hasScrHome} banks=${mobileEmbedAudit.bankCount} blocked=${mobileEmbedAudit.hasBlockedText}`,
      );
      assertCheck(
        `Chrome /#app-mobile @ ${vp.label}: 0px horizontal overflow (parent & iframe)`,
        mobileEmbedAudit.parentOverflowPx === 0 && mobileEmbedAudit.iframeOverflowPx === 0,
        `parentOverflow=${mobileEmbedAudit.parentOverflowPx}px iframeOverflow=${mobileEmbedAudit.iframeOverflowPx}px`,
      );
      assertCheck(
        `Chrome /#app-mobile @ ${vp.label}: postMessage theme sync & Teencode NLP scan`,
        mobileEmbedAudit.themeSyncOk && mobileEmbedAudit.nlpScanOk,
        `themeSync=${mobileEmbedAudit.themeSyncOk} nlpScan=${mobileEmbedAudit.nlpScanOk}`,
      );
      assertCheck(
        `Chrome /#app-mobile @ ${vp.label}: 0 CSP / Console / JS errors`,
        cdp.cspOrFrameErrors.length === 0 && cdp.consoleErrors.length === 0 && cdp.pageExceptions.length === 0,
        [...cdp.cspOrFrameErrors, ...cdp.consoleErrors, ...cdp.pageExceptions].join(" | ") || "clean",
      );

      // ---- 2. /#app-sdk ----
      cdp.resetLogs();
      await cdp.send("Page.navigate", { url: `${baseUrl}/#app-sdk` });
      await new Promise((r) => setTimeout(r, 1200));

      const sdkEmbedAudit = await cdp.evalJs<{
        foundIframe: boolean;
        iframeSrc: string;
        hasVietTrust: boolean;
        hasBlockedText: boolean;
        parentOverflowPx: number;
        iframeOverflowPx: number;
        themeSyncOk: boolean;
        policeBlockedOk: boolean;
        tokenVerifyOk: boolean;
        tamperDetectedOk: boolean;
        normalApprovedOk: boolean;
      }>(`(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        let frame = null;
        for (let i = 0; i < 40; i++) {
          frame = document.querySelector('.tool[data-tool="app-sdk"] iframe.embed-frame');
          if (frame && frame.contentDocument && frame.contentDocument.getElementById('btn-confirm')) break;
          await wait(150);
        }
        const doc = frame && frame.contentDocument ? frame.contentDocument : null;
        const bodyText = doc && doc.body ? doc.body.innerText || '' : '';
        const hasVietTrust = /VietTrust Digibank/i.test(bodyText) && Boolean(doc && doc.getElementById('btn-confirm'));
        const hasBlockedText = /this content is blocked|refused to connect/i.test(bodyText) || /this content is blocked/i.test(document.body.innerText || '');

        const parentOverflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
        const iframeOverflowPx = doc
          ? Math.max(0, doc.documentElement.scrollWidth - doc.documentElement.clientWidth)
          : 999;

        let themeSyncOk = false;
        let policeBlockedOk = false;
        let tokenVerifyOk = false;
        let tamperDetectedOk = false;
        let normalApprovedOk = false;

        if (doc && frame && frame.contentWindow) {
          // Theme sync check
          frame.contentWindow.postMessage({ type: 'trustshield-theme', theme: 'dark' }, window.location.origin);
          await wait(120);
          const isDark = doc.documentElement.getAttribute('data-theme') === 'dark';
          frame.contentWindow.postMessage({ type: 'trustshield-theme', theme: 'light' }, window.location.origin);
          await wait(120);
          const isLight = doc.documentElement.getAttribute('data-theme') === 'light';
          themeSyncOk = isDark && isLight;

          // Scenario 1: Police scam 9.8tr -> cooling-off overlay + valid SHA-256 token + tamper detection
          const policeTab = doc.querySelector('.tab-btn[data-scenario="police"]');
          if (policeTab) {
            policeTab.click();
            await wait(60);
          }
          const confirmBtn = doc.getElementById('btn-confirm');
          const overlay = doc.getElementById('shield-overlay');
          const verifyPill = doc.getElementById('verify-pill');
          const tamperBtn = doc.getElementById('btn-tamper');
          const cancelBtn = doc.getElementById('btn-cancel-safe');
          if (confirmBtn && overlay && verifyPill && tamperBtn && cancelBtn) {
            confirmBtn.click();
            for (let k = 0; k < 30; k++) {
              if (overlay.classList.contains('open') && verifyPill.classList.contains('status-ok')) break;
              await wait(120);
            }
            policeBlockedOk = overlay.classList.contains('open');
            tokenVerifyOk = verifyPill.classList.contains('status-ok') && /SHA-256 VERIFIED/i.test(verifyPill.textContent || '');
            tamperBtn.click();
            await wait(80);
            tamperDetectedOk = verifyPill.classList.contains('status-bad') && /GIẢ MẠO/i.test(verifyPill.textContent || '');
            cancelBtn.click();
            await wait(80);

            // Scenario 2: Normal transfer -> approved ALLOW + valid SHA-256 token
            const normalTab = doc.querySelector('.tab-btn[data-scenario="normal"]');
            if (normalTab) {
              normalTab.click();
              await wait(60);
              confirmBtn.click();
              for (let k = 0; k < 30; k++) {
                const logTxt = doc.getElementById('live-log')?.textContent || '';
                if (/GIAO DỊCH AN TOÀN/i.test(logTxt) && verifyPill.classList.contains('status-ok')) {
                  normalApprovedOk = !overlay.classList.contains('open');
                  break;
                }
                await wait(120);
              }
            }
          }
        }

        return {
          foundIframe: Boolean(frame),
          iframeSrc: frame ? frame.getAttribute('src') || '' : '',
          hasVietTrust,
          hasBlockedText,
          parentOverflowPx,
          iframeOverflowPx,
          themeSyncOk,
          policeBlockedOk,
          tokenVerifyOk,
          tamperDetectedOk,
          normalApprovedOk,
        };
      })()`);

      assertCheck(
        `Chrome /#app-sdk @ ${vp.label}: iframe loads VietTrust Digibank SDK (0 blocked)`,
        sdkEmbedAudit.foundIframe && sdkEmbedAudit.hasVietTrust && !sdkEmbedAudit.hasBlockedText,
        `src=${sdkEmbedAudit.iframeSrc} vietTrust=${sdkEmbedAudit.hasVietTrust} blocked=${sdkEmbedAudit.hasBlockedText}`,
      );
      assertCheck(
        `Chrome /#app-sdk @ ${vp.label}: 0px horizontal overflow (parent & iframe)`,
        sdkEmbedAudit.parentOverflowPx === 0 && sdkEmbedAudit.iframeOverflowPx === 0,
        `parentOverflow=${sdkEmbedAudit.parentOverflowPx}px iframeOverflow=${sdkEmbedAudit.iframeOverflowPx}px`,
      );
      assertCheck(
        `Chrome /#app-sdk @ ${vp.label}: theme sync + Police BLOCK + Normal ALLOW + SHA-256 verify/tamper`,
        sdkEmbedAudit.themeSyncOk &&
          sdkEmbedAudit.policeBlockedOk &&
          sdkEmbedAudit.tokenVerifyOk &&
          sdkEmbedAudit.tamperDetectedOk &&
          sdkEmbedAudit.normalApprovedOk,
        `theme=${sdkEmbedAudit.themeSyncOk} police=${sdkEmbedAudit.policeBlockedOk} sig=${sdkEmbedAudit.tokenVerifyOk} tamper=${sdkEmbedAudit.tamperDetectedOk} normal=${sdkEmbedAudit.normalApprovedOk}`,
      );
      assertCheck(
        `Chrome /#app-sdk @ ${vp.label}: 0 CSP / Console / JS errors`,
        cdp.cspOrFrameErrors.length === 0 && cdp.consoleErrors.length === 0 && cdp.pageExceptions.length === 0,
        [...cdp.cspOrFrameErrors, ...cdp.consoleErrors, ...cdp.pageExceptions].join(" | ") || "clean",
      );
    }

    // ---- 3. Standalone /mobile overflow & 5-screen interactive audit across 360px, 390px, 430px ----
    for (const width of [360, 390, 430]) {
      await cdp.send("Page.navigate", { url: "about:blank" });
      await new Promise((r) => setTimeout(r, 120));
      cdp.resetLogs();
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width,
        height: 844,
        deviceScaleFactor: 2,
        mobile: true,
      });
      await cdp.send("Page.navigate", { url: `${baseUrl}/mobile` });
      await new Promise((r) => setTimeout(r, 900));

      const standalone = await cdp.evalJs<{
        overflowPx: number;
        screensWork: boolean;
        billLabOk: boolean;
        codOk: boolean;
        wavFftOk: boolean;
        dojoOk: boolean;
      }>(`(async () => {
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const overflowPx = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
        const ids = ['scr-home', 'scr-nlp', 'scr-forensics', 'scr-deepfake', 'scr-dojo'];
        let screensWork = true;
        let maxOverflow = overflowPx;

        for (const id of ids) {
          const btn = document.querySelector('.nav-btn[data-screen="' + id + '"]');
          if (!btn) { screensWork = false; break; }
          btn.click();
          const active = document.getElementById(id)?.classList.contains('active');
          if (!active) { screensWork = false; break; }
          maxOverflow = Math.max(maxOverflow, Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth));
        }

        // Interactive smoke across Bill Lab, COD, WAV FFT & Dojo 20 (run on 390px)
        let billLabOk = true;
        let codOk = true;
        let wavFftOk = true;
        let dojoOk = true;

        if (${width} === 390) {
          billLabOk = false;
          codOk = false;
          wavFftOk = false;
          dojoOk = false;

          document.querySelector('.nav-btn[data-screen="scr-forensics"]')?.click();
          document.querySelector('[data-bill-sample="ps_dqt"]')?.click();
          for (let i = 0; i < 25; i++) {
            if (/Binary Forensics/i.test(document.getElementById('forensics-output')?.textContent || '')) {
              billLabOk = true;
              break;
            }
            await wait(120);
          }

          document.querySelector('[data-cod-sample="fake_shipper"]')?.click();
          document.getElementById('btn-pwa-cod')?.click();
          for (let i = 0; i < 25; i++) {
            if (/\\/100/.test(document.getElementById('pwa-cod-output')?.textContent || '')) {
              codOk = true;
              break;
            }
            await wait(120);
          }

          document.querySelector('.nav-btn[data-screen="scr-deepfake"]')?.click();
          document.querySelector('[data-wav-sample="ai_clone"]')?.click();
          for (let i = 0; i < 25; i++) {
            if (/AI Clone:/i.test(document.getElementById('wav-output')?.textContent || '')) {
              wavFftOk = true;
              break;
            }
            await wait(120);
          }

          document.querySelector('.nav-btn[data-screen="scr-dojo"]')?.click();
          for (let i = 0; i < 25; i++) {
            const opt = document.querySelector('#dojo-container .dojo-opt');
            if (opt) {
              opt.click();
              document.getElementById('btn-grade-dojo')?.click();
              break;
            }
            await wait(120);
          }
          for (let i = 0; i < 25; i++) {
            if (/SHA-256:/i.test(document.getElementById('dojo-result')?.textContent || '')) {
              dojoOk = true;
              break;
            }
            await wait(120);
          }
          maxOverflow = Math.max(maxOverflow, Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth));
        }

        return { overflowPx: maxOverflow, screensWork, billLabOk, codOk, wavFftOk, dojoOk };
      })()`);

      assertCheck(
        `Chrome standalone /mobile @ ${width}px: 0px overflow across all 5 screens & 0 errors`,
        standalone.overflowPx === 0 &&
          standalone.screensWork &&
          standalone.billLabOk &&
          standalone.codOk &&
          standalone.wavFftOk &&
          standalone.dojoOk &&
          cdp.cspOrFrameErrors.length === 0 &&
          cdp.consoleErrors.length === 0 &&
          cdp.pageExceptions.length === 0,
        `overflow=${standalone.overflowPx}px screens=${standalone.screensWork} bill=${standalone.billLabOk} cod=${standalone.codOk} wav=${standalone.wavFftOk} dojo=${standalone.dojoOk} errs=${cdp.consoleErrors.length + cdp.pageExceptions.length}`,
      );
    }
  } finally {
    cdp?.close();
    await stopProc(browser);
    try {
      rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup lock on Windows
    }
  }
}

async function main(): Promise<void> {
  console.log("=== TrustShield.ai — Embed Header, Mobile PWA & Banking SDK QA Suite ===\n");

  // 1. Build api/_unified.cjs
  execFileSync(process.execPath, [join(REPO_ROOT, "api", "_build.mjs")], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });

  // 2. Boot api/_unified.cjs in VERCEL=1 mode on a random local port
  process.env.VERCEL = "1";
  const req = createRequire(import.meta.url);
  const unifiedMod = req(join(REPO_ROOT, "api", "_unified.cjs")) as {
    default?: (r: IncomingMessage, s: ServerResponse) => Promise<void>;
  };
  const handler = unifiedMod.default;
  if (typeof handler !== "function") {
    throw new Error("api/_unified.cjs did not export default handler");
  }

  const server = createServer((incoming, outgoing) => {
    void handler(incoming, outgoing);
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`\n[Gateway] Unified bundle booted in VERCEL=1 mode at ${baseUrl}\n`);

  try {
    // Health check
    const healthRes = await rawHttpGet(port, "/api/unified/health");
    const healthJson = JSON.parse(healthRes.body) as {
      success?: boolean;
      totalServices?: number;
      healthyServices?: number;
    };
    assertCheck(
      "Unified /api/unified/health reports all services healthy",
      healthRes.statusCode === 200 &&
        healthJson.success === true &&
        Number(healthJson.healthyServices) > 0 &&
        healthJson.healthyServices === healthJson.totalServices,
      `status=${healthRes.statusCode} healthy=${healthJson.healthyServices}/${healthJson.totalServices}`,
    );

    // 3. Audit ALL 14 embed paths
    const embedPaths = [
      "/mobile?embed=1",
      "/sdk/demo-bank?embed=1",
      "/pos/?embed=1",
      "/academy/?embed=1",
      "/legal/?embed=1",
      "/bot/?embed=1",
      "/soc/?embed=1",
      "/sandbox/?embed=1",
      "/mcp-ui/?embed=1",
      "/taxii-ui/?embed=1",
      "/assistant/?embed=1",
      "/voice-job/?embed=1",
      "/guardian/?embed=1",
      "/offline.html",
    ];

    for (const path of embedPaths) {
      const res = await rawHttpGet(port, path, { "sec-fetch-dest": "iframe" });
      const xfoValues = getAllRawHeaderValues(res.rawHeaders, "x-frame-options");
      const cspValues = getAllRawHeaderValues(res.rawHeaders, "content-security-policy");
      const permValues = getAllRawHeaderValues(res.rawHeaders, "permissions-policy");
      const csp = cspValues.join("; ");
      const hasSingleSameOrigin =
        xfoValues.length === 1 &&
        xfoValues[0].trim().toUpperCase() === "SAMEORIGIN" &&
        !/DENY/i.test(xfoValues[0]);
      const hasSelfAncestors =
        /frame-ancestors\s+'self'/i.test(csp) &&
        !/frame-ancestors\s+'none'/i.test(csp) &&
        !/frame-ancestors\s+\*/i.test(csp);
      const hasPermissions =
        permValues.length === 1 && /camera=\(self\)/i.test(permValues[0]) && /microphone=\(self\)/i.test(permValues[0]);

      assertCheck(
        `Embed headers ${path}`,
        res.statusCode === 200 && hasSingleSameOrigin && hasSelfAncestors && hasPermissions,
        `status=${res.statusCode} xfo=[${xfoValues.join(",")}] cspSelf=${hasSelfAncestors} permSelf=${hasPermissions}`,
      );
    }

    // 4. Root `/` must keep strict DENY & frame-ancestors 'none'
    const rootRes = await rawHttpGet(port, "/");
    const rootXfo = getAllRawHeaderValues(rootRes.rawHeaders, "x-frame-options");
    const rootCsp = getAllRawHeaderValues(rootRes.rawHeaders, "content-security-policy").join("; ");
    assertCheck(
      "Root / preserves X-Frame-Options: DENY & frame-ancestors 'none'",
      rootRes.statusCode === 200 &&
        rootXfo.length === 1 &&
        rootXfo[0].trim().toUpperCase() === "DENY" &&
        /frame-ancestors\s+'none'/i.test(rootCsp),
      `status=${rootRes.statusCode} xfo=[${rootXfo.join(",")}] hasNone=${/frame-ancestors\s+'none'/i.test(rootCsp)}`,
    );

    // 5. Verify zero hardcoded http://localhost:4002 in /mobile/app.js & /sdk/demo-bank?embed=1
    const mobileJsRes = await rawHttpGet(port, "/mobile/app.js");
    const demoBankRes = await rawHttpGet(port, "/sdk/demo-bank?embed=1");
    const trustguardJsRes = await rawHttpGet(port, "/sdk/trustguard.js");
    assertCheck(
      "/mobile/app.js has 0 hardcoded http://localhost:4002",
      mobileJsRes.statusCode === 200 && !/localhost:4002/i.test(mobileJsRes.body),
      `status=${mobileJsRes.statusCode} bytes=${mobileJsRes.body.length}`,
    );
    assertCheck(
      "/sdk/demo-bank?embed=1 uses window.location.origin (0 hardcoded http://localhost:4002)",
      demoBankRes.statusCode === 200 &&
        !/http:\/\/localhost:4002/i.test(demoBankRes.body) &&
        demoBankRes.body.includes("window.location.origin") &&
        demoBankRes.body.includes("trustshield-theme"),
      `status=${demoBankRes.statusCode} hasOrigin=${demoBankRes.body.includes("window.location.origin")}`,
    );
    assertCheck(
      "/sdk/trustguard.js resolves location.origin on HTTP/HTTPS",
      trustguardJsRes.statusCode === 200 &&
        trustguardJsRes.body.includes("location.protocol.startsWith(\"http\")") &&
        trustguardJsRes.body.includes("location.origin"),
      `status=${trustguardJsRes.statusCode}`,
    );

    // 6. Real headless Chrome verification on /#app-mobile, /#app-sdk & standalone /mobile
    await runHeadlessChromeChecks(baseUrl);
  } finally {
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }

  const passed = checks.filter((c) => c.passed).length;
  const failed = checks.length - passed;
  console.log(`\n=== SUMMARY: ${passed}/${checks.length} PASS (${failed} FAIL) ===`);
  if (failed > 0) {
    process.exit(1);
  }
  process.exit(0);
}

main().catch((err) => {
  console.error("[FATAL]", err);
  process.exit(1);
});
