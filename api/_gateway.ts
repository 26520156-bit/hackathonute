import { EventEmitter } from "node:events";
import { mkdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { withSessionAiKey } from "../shared/security-core/src/session-ai-key";
import { sharedStateCookie, sharedStateMode, syncSharedState } from "../shared/security-core/src/shared-state";

/**
 * TRUSTSHIELD.AI — UNIFIED 11-IN-1 VERCEL SERVERLESS GATEWAY & SINGLE-PORT LAUNCHER
 * Hợp thể toàn bộ 11 ứng dụng/dịch vụ của Monorepo Hackathon 2026 vào 1 URL duy nhất:
 *   /            -> Web Dashboard Chính (:3000)
 *   /landing     -> Trang Giới Thiệu Điện Ảnh Vesper + Video Nền (:3000)
 *   /hub         -> Trung Tâm Điều Phối 11 Sản Phẩm (1 Click)
 *   /ai-defense/ -> AI Defense Gateway (:4001) + /api/v1/defense/* + /v1/chat/completions
 *   /anti-scam/  -> Anti-Scam Multimodal (:4002) + /api/v1/scam/* + /mobile + /sdk/demo-bank
 *   /bot/        -> Multi-Channel Bot Gateway (:4003) + /api/v1/bot/* + /webhook/*
 *   /soc/        -> Defensive SOC Ops & SIEM/KMS (:4004) + /api/v1/soc/*
 *   /sandbox/    -> Enterprise Live Sandbox (:4005) + /api/v1/sandbox/*
 *   /mcp-ui/     -> MCP Security Gateway (:4006) + /api/v1/mcp/* + /mcp
 *   /taxii-ui/   -> National OASIS TAXII 2.1 Exchange (:4007) + /api/v1/taxii/* + /taxii2/*
 *   /pos/        -> VietShield Merchant POS Shield (:4008) + /api/v1/pos/* + /widget/*
 *   /academy/    -> TrustShield Security Academy (:4009) + /api/v1/academy/*
 *   /legal/      -> VN Legal Compliance Engine (:4010) + /api/v1/legal/*
 */

type PortKey =
  | 3000
  | 4001
  | 4002
  | 4003
  | 4004
  | 4005
  | 4006
  | 4007
  | 4008
  | 4009
  | 4010
  | 4011
  | 4012
  | 4013;

interface MountSpec {
  prefix: string;
  port: PortKey;
  name: string;
  badge: string;
  summary: string;
  entryPath: string;
}

const UI_MOUNTS: readonly MountSpec[] = [
  {
    prefix: "/assistant",
    port: 4013,
    name: "Trợ Lý AI An Ninh & Chống Lừa Đảo",
    badge: "AI Chat · API Key · Tool-Calling",
    summary: "Hội thoại tự nhiên kết hợp API Key AI thật (Gemini/OpenAI/Anthropic/Groq), SSE streaming & tự động gọi công cụ bảo mật.",
    entryPath: "/assistant/",
  },
  {
    prefix: "/voice-job",
    port: 4011,
    name: "Ghi Âm Cuộc Gọi AI & Job Scam Guard",
    badge: "Live Mic/Call · FFT · Job ML",
    summary: "Ghi âm cuộc gọi 2 chế độ (Micro ngoài & Âm thanh máy) nhận diện Deepfake/Lừa đảo theo thời gian thực + 12 mẫu Job Scam VN.",
    entryPath: "/voice-job/",
  },
  {
    prefix: "/guardian",
    port: 4012,
    name: "Live Screen Guardian & Sinh Trắc Học",
    badge: "ALLOW/DENY · Quét Mặt · PIN",
    summary: "Quay màn hình thời gian thực có cấp phép rõ ràng, cảnh báo nhập PII nhạy cảm + Quét khuôn mặt (Điện thoại) / PIN & Khôi phục (PC).",
    entryPath: "/guardian/",
  },
  {
    prefix: "/pos",
    port: 4008,
    name: "VietShield POS Shield",
    badge: "POS · VietQR · Loa IPN",
    summary: "Chống bill chuyển khoản giả, dán đè mica VietQR & loa báo biến động số dư cho hộ kinh doanh.",
    entryPath: "/pos/",
  },
  {
    prefix: "/academy",
    port: 4009,
    name: "TrustShield Academy",
    badge: "60 Kịch Bản · Ed25519",
    summary: "Phòng diễn tập chống lừa đảo & AI Security có chế độ người cao tuổi + chứng chỉ số Ed25519.",
    entryPath: "/academy/",
  },
  {
    prefix: "/legal",
    port: 4010,
    name: "VN Legal Compliance Engine",
    badge: "144 Điều Luật · Đơn A05",
    summary: "Kiểm định tuân thủ pháp luật VN (vn-law-check), săn AI dẫn luật ảo & soạn đơn tố giác BLTTHS.",
    entryPath: "/legal/",
  },
  {
    prefix: "/soc",
    port: 4004,
    name: "Defensive SOC Ops & SIEM",
    badge: "SOC · KMS · IaC · DPIA",
    summary: "Trung tâm điều hành SOC V2, tương quan SIEM CEP/Lucene, Envelope KMS AES-256 & 8 Playbook SOAR.",
    entryPath: "/soc/",
  },
  {
    prefix: "/sandbox",
    port: 4005,
    name: "Enterprise Live Sandbox",
    badge: "Ngân Hàng · Copilot · 10 Cổng",
    summary: "Trải nghiệm trực tiếp app ngân hàng VietSafe, Copilot X-Quang đường truyền & Control Tower 10 cổng.",
    entryPath: "/sandbox/",
  },
  {
    prefix: "/mcp-ui",
    port: 4006,
    name: "MCP Security Gateway",
    badge: "JSON-RPC · Rug-Pull Guard",
    summary: "Tường lửa chặn MCP Tool Poisoning, Rug-Pull, OWASP LLM06 & quy trình phê duyệt HITL.",
    entryPath: "/mcp-ui/",
  },
  {
    prefix: "/taxii-ui",
    port: 4007,
    name: "National TAXII 2.1 Exchange",
    badge: "STIX 2.1 · Byzantine Quorum",
    summary: "Sàn trao đổi tình báo liên ngân hàng chống đầu độc dữ liệu, tuân thủ Nghị định 13.",
    entryPath: "/taxii-ui/",
  },
  {
    prefix: "/bot",
    port: 4003,
    name: "Multi-Channel Bot Gateway",
    badge: "Telegram · Zalo · BTS SMS",
    summary: "Cổng Bot đa kênh Telegram/Zalo/Messenger/Slack, chặn SMS BTS giả & Vòng tay Gia đình 2 điện thoại.",
    entryPath: "/bot/",
  },
  {
    prefix: "/ai-defense",
    port: 4001,
    name: "AI Defense Gateway API",
    badge: "LLM Proxy · Hybrid RAG · DLP",
    summary: "OpenAPI Explorer, tường lửa Prompt Injection, Streaming SSE Kill-Switch & Policy-as-Code DSL.",
    entryPath: "/ai-defense/docs",
  },
  {
    prefix: "/anti-scam",
    port: 4002,
    name: "Anti-Scam & Forensics API",
    badge: "PWA Mobile · FFT WAV · PDF",
    summary: "Giám định biên lai DQT/ELA, FFT giọng nói Deepfake, PDF lệnh bắt giả, 55-Brand & Mobile PWA.",
    entryPath: "/mobile",
  },
];

const LOCALHOST_REWRITES: ReadonlyArray<[RegExp, string]> = [
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4001\/docs/gi, "/ai-defense/docs"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4001/gi, "/ai-defense"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4002\/mobile/gi, "/mobile"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4002\/sdk/gi, "/sdk"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4002\/docs/gi, "/anti-scam/docs"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4002/gi, "/anti-scam"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4003/gi, "/bot/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4004/gi, "/soc/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4005/gi, "/sandbox/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4006/gi, "/mcp-ui/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4007/gi, "/taxii-ui/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4008/gi, "/pos/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4009/gi, "/academy/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4010/gi, "/legal/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4011/gi, "/voice-job/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4012/gi, "/guardian/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):4013/gi, "/assistant/"],
  [/https?:\/\/(?:localhost|127\.0\.0\.1):3000/gi, ""],
];

let serversMap: Map<PortKey, Server> | null = null;
let initPromise: Promise<Map<PortKey, Server>> | null = null;
let fetchPatched = false;

function configureRuntimeEnv(): string {
  process.env.DISABLE_AUTO_LISTEN = "1";
  // PIN mẫu nằm trong mã nguồn công khai nên chỉ dùng khi chạy trên máy. Trên Vercel phải đặt biến GUARDIAN_PIN.
  if (process.env.VERCEL !== "1") process.env.GUARDIAN_PIN ||= "202699";
  process.env.OWNER_PIN ||= "202688";
  process.env.INTEL_HASH_PEPPER ||= "hackathon2026-demo-pepper-secret";

  const cacheRoot = join(tmpdir(), "trustshield-unified-cache");
  if (process.env.VERCEL === "1" || process.env.UNIFIED_TMP_CACHE === "1") {
    try {
      mkdirSync(cacheRoot, { recursive: true });
    } catch {
      // ignore if already exists
    }
    process.env.AI_DEFENSE_STATE_DIR ||= join(cacheRoot, "ai-defense");
    process.env.HYBRID_RAG_WAL_FILE ||= join(cacheRoot, "hybrid-rag-wal.jsonl");
    process.env.MCP_PIN_WAL_FILE ||= join(cacheRoot, "mcp-pins-wal.jsonl");
    process.env.FAMILY_STORE_PATH ||= join(cacheRoot, "family-links.json");
    process.env.BOT_METRICS_PATH ||= join(cacheRoot, "bot-metrics.json");
    process.env.POS_WAL_PATH ||= join(cacheRoot, "pos-shield-wal.jsonl");
    process.env.ACADEMY_WAL_PATH ||= join(cacheRoot, "academy-wal.jsonl");
    process.env.SOC_CACHE_DIR ||= join(cacheRoot, "soc-ops");
    process.env.VOICE_JOB_WAL_PATH ||= join(cacheRoot, "voice-job-wal.jsonl");
    process.env.SCREEN_GUARDIAN_WAL_PATH ||= join(cacheRoot, "screen-guardian-wal.jsonl");
    process.env.ASSISTANT_WAL_PATH ||= join(cacheRoot, "assistant-wal.jsonl");
  }

  const baseOrigins = new Set(
    (process.env.CORS_ALLOWED_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
  if (process.env.VERCEL_URL) baseOrigins.add(`https://${process.env.VERCEL_URL}`);
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) {
    baseOrigins.add(`https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`);
  }
  process.env.CORS_ALLOWED_ORIGINS = Array.from(baseOrigins).join(",");

  return cacheRoot;
}

function ensureHostAllowedInCors(req: IncomingMessage): void {
  const host = req.headers.host?.trim();
  if (!host) return;
  const current = process.env.CORS_ALLOWED_ORIGINS || "";
  const httpsOrigin = `https://${host}`;
  const httpOrigin = `http://${host}`;
  const parts = current.split(",").map((s) => s.trim()).filter(Boolean);
  let changed = false;
  if (!parts.includes(httpsOrigin)) {
    parts.push(httpsOrigin);
    changed = true;
  }
  if (!parts.includes(httpOrigin)) {
    parts.push(httpOrigin);
    changed = true;
  }
  if (changed) {
    process.env.CORS_ALLOWED_ORIGINS = parts.join(",");
  }
}

interface CapturedHttpResponse {
  statusCode: number;
  headers: Record<string, string | string[]>;
  body: Buffer;
}

/**
 * Điều phối HTTP request nội bộ thẳng vào instance `http.Server` mà không cần mở cổng TCP.
 */
function dispatchInProcess(
  targetServer: Server,
  reqUrl: string,
  method: string,
  reqHeaders: Record<string, string | string[] | undefined>,
  bodyBuffer?: Buffer,
): Promise<CapturedHttpResponse> {
  return new Promise<CapturedHttpResponse>((resolve, reject) => {
    const stream = new PassThrough();
    const fakeReq = Object.assign(stream, {
      url: reqUrl,
      method: method.toUpperCase(),
      headers: Object.fromEntries(
        Object.entries(reqHeaders)
          .filter(([, v]) => v !== undefined)
          .map(([k, v]) => [k.toLowerCase(), v]),
      ) as Record<string, string | string[]>,
      httpVersion: "1.1",
      httpVersionMajor: 1,
      httpVersionMinor: 1,
      socket: { remoteAddress: "127.0.0.1", encrypted: false },
      connection: { remoteAddress: "127.0.0.1" },
    }) as unknown as IncomingMessage;

    const chunks: Buffer[] = [];
    const outHeaders = new Map<string, string | string[]>();
    let statusCode = 200;
    let headersSent = false;
    let writableEnded = false;
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      writableEnded = true;
      const headersObj: Record<string, string | string[]> = {};
      for (const [k, v] of outHeaders.entries()) headersObj[k] = v;
      resolve({ statusCode, headers: headersObj, body: Buffer.concat(chunks) });
    };

    const emitter = new EventEmitter();
    const fakeRes = Object.assign(emitter, {
      get statusCode() {
        return statusCode;
      },
      set statusCode(code: number) {
        statusCode = code;
      },
      get headersSent() {
        return headersSent;
      },
      get writableEnded() {
        return writableEnded;
      },
      setHeader(name: string, value: string | number | readonly string[]) {
        const key = name.toLowerCase();
        outHeaders.set(key, Array.isArray(value) ? [...value] : String(value));
        return fakeRes;
      },
      getHeader(name: string) {
        return outHeaders.get(name.toLowerCase());
      },
      getHeaders() {
        const obj: Record<string, string | string[]> = {};
        for (const [k, v] of outHeaders.entries()) obj[k] = v;
        return obj;
      },
      removeHeader(name: string) {
        outHeaders.delete(name.toLowerCase());
      },
      hasHeader(name: string) {
        return outHeaders.has(name.toLowerCase());
      },
      flushHeaders() {
        headersSent = true;
      },
      writeHead(
        code: number,
        statusMessageOrHeaders?: string | Record<string, string | number | readonly string[]>,
        maybeHeaders?: Record<string, string | number | readonly string[]>,
      ) {
        statusCode = code;
        const hdrs =
          typeof statusMessageOrHeaders === "object" && statusMessageOrHeaders !== null
            ? statusMessageOrHeaders
            : maybeHeaders;
        if (hdrs) {
          for (const [k, v] of Object.entries(hdrs)) {
            if (v === undefined) continue;
            outHeaders.set(k.toLowerCase(), Array.isArray(v) ? [...v] : String(v));
          }
        }
        headersSent = true;
        return fakeRes;
      },
      write(chunk: string | Uint8Array, encoding?: BufferEncoding | (() => void), cb?: () => void) {
        headersSent = true;
        if (typeof chunk === "string") {
          const enc = typeof encoding === "string" ? encoding : "utf8";
          chunks.push(Buffer.from(chunk, enc));
        } else if (chunk) {
          chunks.push(Buffer.from(chunk));
        }
        const callback = typeof encoding === "function" ? encoding : cb;
        if (callback) callback();
        const ct = String(outHeaders.get("content-type") ?? "");
        if (ct.includes("text/event-stream")) {
          // Tránh treo kết nối SSE khi được gọi qua in-process fetch
          finish();
        }
        return true;
      },
      end(chunk?: string | Uint8Array | (() => void), encoding?: BufferEncoding | (() => void), cb?: () => void) {
        if (typeof chunk === "string") {
          const enc = typeof encoding === "string" ? encoding : "utf8";
          chunks.push(Buffer.from(chunk, enc));
        } else if (chunk && typeof chunk !== "function") {
          chunks.push(Buffer.from(chunk));
        }
        headersSent = true;
        finish();
        emitter.emit("finish");
        emitter.emit("close");
        const callback =
          typeof chunk === "function" ? chunk : typeof encoding === "function" ? encoding : cb;
        if (callback) callback();
        return fakeRes;
      },
    }) as unknown as ServerResponse;

    try {
      targetServer.emit("request", fakeReq, fakeRes);
      if (bodyBuffer && bodyBuffer.length > 0) {
        stream.end(bodyBuffer);
      } else {
        stream.end();
      }
    } catch (err) {
      if (!settled) {
        settled = true;
        reject(err);
      }
    }
  });
}

function installInternalFetchBridge(registry: Map<PortKey, Server>): void {
  if (fetchPatched) return;
  fetchPatched = true;
  const nativeFetch = globalThis.fetch.bind(globalThis);

  globalThis.fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    let parsed: URL | null = null;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return nativeFetch(input, init);
    }

    const host = parsed.hostname.toLowerCase();
    const portNum = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80)) as PortKey;
    const targetServer =
      (host === "localhost" || host === "127.0.0.1") && registry.has(portNum)
        ? registry.get(portNum)
        : undefined;

    if (!targetServer) {
      return nativeFetch(input, init);
    }

    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const hdrObj: Record<string, string> = {};
    const applyHeaders = (src?: HeadersInit) => {
      if (!src) return;
      const h = new Headers(src);
      h.forEach((value, key) => {
        hdrObj[key.toLowerCase()] = value;
      });
    };
    if (input instanceof Request) applyHeaders(input.headers);
    applyHeaders(init?.headers);
    hdrObj["host"] = `localhost:${portNum}`;

    let bodyBuf: Buffer | undefined;
    const rawBody = init?.body;
    if (rawBody !== undefined && rawBody !== null) {
      if (typeof rawBody === "string") {
        bodyBuf = Buffer.from(rawBody, "utf8");
      } else if (rawBody instanceof ArrayBuffer) {
        bodyBuf = Buffer.from(rawBody);
      } else if (ArrayBuffer.isView(rawBody)) {
        bodyBuf = Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
      } else if (rawBody instanceof URLSearchParams) {
        bodyBuf = Buffer.from(rawBody.toString(), "utf8");
      } else if (typeof Blob !== "undefined" && rawBody instanceof Blob) {
        bodyBuf = Buffer.from(await rawBody.arrayBuffer());
      } else {
        bodyBuf = Buffer.from(String(rawBody), "utf8");
      }
      hdrObj["content-length"] = String(bodyBuf.length);
    } else if (input instanceof Request && method !== "GET" && method !== "HEAD") {
      const ab = await input.clone().arrayBuffer();
      if (ab.byteLength > 0) {
        bodyBuf = Buffer.from(ab);
        hdrObj["content-length"] = String(bodyBuf.length);
      }
    }

    const captured = await dispatchInProcess(
      targetServer,
      `${parsed.pathname}${parsed.search}`,
      method,
      hdrObj,
      bodyBuf,
    );

    const responseHeaders = new Headers();
    for (const [k, v] of Object.entries(captured.headers)) {
      if (Array.isArray(v)) {
        for (const item of v) responseHeaders.append(k, item);
      } else {
        responseHeaders.set(k, v);
      }
    }

    const bodyInit =
      captured.statusCode === 204 || captured.statusCode === 304
        ? null
        : new Uint8Array(captured.body);
    return new Response(bodyInit, { status: captured.statusCode, headers: responseHeaders });
  };
}

async function ensureInitialized(): Promise<Map<PortKey, Server>> {
  if (serversMap) return serversMap;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    const cacheRoot = configureRuntimeEnv();
    const useTmpWal = process.env.VERCEL === "1" || process.env.UNIFIED_TMP_CACHE === "1";

    const [
      aiDefenseMod,
      antiScamMod,
      webDashboardMod,
      botGatewayMod,
      socOpsMod,
      sandboxMod,
      mcpMod,
      taxiiMod,
      taxiiStoreMod,
      posMod,
      academyMod,
      legalMod,
      legalStoreMod,
      voiceJobMod,
      screenGuardianMod,
      assistantMod,
    ] = await Promise.all([
      import("../services/ai-defense/src/index"),
      import("../services/anti-scam/src/index"),
      import("../apps/web-dashboard/src/server"),
      import("../apps/bot-gateway/src/server"),
      import("../security-qa/soc-ops-platform/server"),
      import("../apps/enterprise-sandbox/src/server"),
      import("../services/mcp-security-gateway/src/index"),
      import("../services/threat-intel-exchange/src/taxii-server"),
      import("../services/threat-intel-exchange/src/quorum-engine"),
      import("../apps/merchant-pos-shield/src/server"),
      import("../apps/security-academy/src/server"),
      import("../services/vn-legal-compliance-engine/src/server"),
      import("../services/vn-legal-compliance-engine/src/denunciation-builder"),
      import("../services/live-voice-job-guard/src/server"),
      import("../apps/screen-guardian/src/server"),
      import("../apps/ai-security-assistant/src/server"),
    ]);

    const socHandle = await socOpsMod.createSocOpsServer({
      port: 4004,
      noListen: true,
      seedDemo: true,
      enableSse: false,
      enableSrePolling: false,
      cacheDir: useTmpWal ? join(cacheRoot, "soc-ops") : undefined,
      governanceDir: useTmpWal ? join(cacheRoot, "soc-governance") : undefined,
    });

    const taxiiStore = useTmpWal
      ? new taxiiStoreMod.ThreatExchangeStore(join(cacheRoot, "taxii-wal.jsonl"))
      : undefined;
    const taxiiHandle = taxiiMod.createThreatExchangeServer({ port: 4007, store: taxiiStore });

    const legalStore = useTmpWal
      ? new legalStoreMod.LegalDossierStore(join(cacheRoot, "vn-legal-wal.jsonl"))
      : undefined;
    const legalHandle = legalMod.createVnLegalServer({ port: 4010, dossierStore: legalStore });

    const mcpHandle = mcpMod.createMcpSecurityGatewayServer();

    const registry = new Map<PortKey, Server>([
      [3000, webDashboardMod.server],
      [4001, aiDefenseMod.createAiDefenseServer()],
      [4002, antiScamMod.server],
      [4003, botGatewayMod.server],
      [4004, socHandle.server],
      [4005, sandboxMod.server],
      [4006, mcpHandle.server],
      [4007, taxiiHandle.server],
      [4008, posMod.server],
      [4009, academyMod.server],
      [4010, legalHandle.server],
      [4011, voiceJobMod.server],
      [4012, screenGuardianMod.server],
      [4013, assistantMod.server],
    ]);

    installInternalFetchBridge(registry);
    serversMap = registry;
    return registry;
  })();

  return initPromise;
}

function resolveRouteTarget(pathname: string): {
  port: PortKey;
  rewrittenPath: string;
  mountPrefix: string | null;
} {
  // 1. Direct unique API & sub-feature prefixes (không cần đổi đường dẫn)
  if (pathname.startsWith("/api/v1/defense") || pathname.startsWith("/v1/chat/completions")) {
    return { port: 4001, rewrittenPath: pathname, mountPrefix: null };
  }
  if (
    pathname.startsWith("/api/v1/scam") ||
    pathname.startsWith("/api/v1/intel") ||
    pathname === "/mobile" ||
    pathname.startsWith("/mobile/") ||
    pathname === "/sdk" ||
    pathname.startsWith("/sdk/")
  ) {
    return { port: 4002, rewrittenPath: pathname, mountPrefix: null };
  }
  if (
    pathname.startsWith("/api/v1/bot") ||
    pathname.startsWith("/api/bot/") ||
    pathname === "/webhook" ||
    pathname.startsWith("/webhook/") ||
    pathname === "/webhooks" ||
    pathname.startsWith("/webhooks/")
  ) {
    return { port: 4003, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/soc") || pathname.startsWith("/api/soc/")) {
    return { port: 4004, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/sandbox") || pathname.startsWith("/api/sandbox/")) {
    return { port: 4005, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/mcp") || pathname === "/mcp") {
    return { port: 4006, rewrittenPath: pathname, mountPrefix: null };
  }
  if (
    pathname.startsWith("/api/v1/taxii") ||
    pathname.startsWith("/api/exchange/") ||
    pathname === "/taxii2" ||
    pathname.startsWith("/taxii2/")
  ) {
    return { port: 4007, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/pos") || pathname === "/widget" || pathname.startsWith("/widget/")) {
    return { port: 4008, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/academy")) {
    return { port: 4009, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/legal")) {
    return { port: 4010, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/voice-job")) {
    return { port: 4011, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/guardian")) {
    return { port: 4012, rewrittenPath: pathname, mountPrefix: null };
  }
  if (pathname.startsWith("/api/v1/assistant")) {
    return { port: 4013, rewrittenPath: pathname, mountPrefix: null };
  }

  // 2. Mounted UI prefixes (/pos/, /academy/, /legal/, /soc/, /sandbox/, /mcp-ui/, /taxii-ui/, /bot/, /ai-defense/, /anti-scam/)
  for (const mount of UI_MOUNTS) {
    if (pathname === mount.prefix || pathname.startsWith(`${mount.prefix}/`)) {
      const stripped = pathname.slice(mount.prefix.length) || "/";
      return { port: mount.port, rewrittenPath: stripped, mountPrefix: mount.prefix };
    }
  }

  // 3. Default -> Web Dashboard (:3000) gồm /, /landing, /api/*, static assets
  return { port: 3000, rewrittenPath: pathname, mountPrefix: null };
}

function rewriteHtmlForUnifiedHost(
  html: string,
  mountPrefix: string | null,
  originalPath: string,
  isEmbed: boolean,
): string {
  let out = html;

  // Trên /landing, mọi nút đều dẫn thẳng vào ĐÚNG 1 Web App hợp nhất tại /
  if (originalPath === "/landing") {
    out = out
      .replace(/https?:\/\/(?:localhost|127\.0\.0\.1):4006/gi, "/#app-mcp")
      .replace(/https?:\/\/(?:localhost|127\.0\.0\.1):4004/gi, "/#app-soc");
  }

  // Chuyển mọi link http://localhost:400x thành đường dẫn hợp thể trên cùng tên miền
  for (const [pattern, replacement] of LOCALHOST_REWRITES) {
    out = out.replace(pattern, replacement);
  }

  // Với các app con gắn dưới prefix (vd /pos/), chuyển đường dẫn static root-relative (/styles.css -> /pos/styles.css)
  if (mountPrefix) {
    out = out.replace(
      /\b(href|src)=["']\/([^"'/?#]+\.(?:css|js|svg|png|ico|woff2|webmanifest)|docs|openapi\.json|metrics)["']/gi,
      (_m, attr: string, asset: string) => `${attr}="${mountPrefix}/${asset}"`,
    );
    out = out.replace(
      /\bfetch\(\s*["']\/(openapi\.json|metrics)["']\s*\)/gi,
      (_m, asset: string) => `fetch("${mountPrefix}/${asset}")`,
    );
  }

  // Mọi app con dùng chung khóa AI của phiên. Đứng đầu <head> để lời gọi API đầu tiên cũng có khóa.
  if (mountPrefix || isEmbed) {
    out = out.replace(/<head[^>]*>/i, (head) => `${head}\n<script src="/ai-key-sync.js"></script>`);
  }

  // Khi nhúng liền mạch vào 1 Web App duy nhất (?embed=1): dùng file cùng nguồn /__embed-* để giữ 100% CSP strict (0 unsafe-inline)
  if (isEmbed && out.includes("</head>")) {
    const embedHead = `<link rel="stylesheet" href="/__embed-style.css" />
<script src="/__embed-sync.js" defer></script>`;
    out = out.replace("</head>", `${embedHead}\n</head>`);
  }

  // Chỉ hiện nút quay về trang chính nếu mở lẻ 1 app con (KHÔNG hiện trên /, /landing hoặc ?embed=1)
  if (!isEmbed && originalPath !== "/" && originalPath !== "/landing" && out.includes("</body>")) {
    const bottomOffset = originalPath === "/mobile" || originalPath === "/mobile/" ? "78px" : "16px";
    const switcher = `
<a href="/" title="Quay về TrustShield.ai — Ứng Dụng Hợp Nhất" style="position:fixed;right:12px;bottom:${bottomOffset};z-index:9999;display:inline-flex;align-items:center;gap:8px;padding:8px 13px;border-radius:999px;background:#111827;color:#f9fafb;border:1px solid rgba(255,255,255,.16);font:500 12.5px/1 Inter,system-ui,sans-serif;text-decoration:none;box-shadow:0 8px 24px rgba(0,0,0,.18)">
  <span style="width:7px;height:7px;border-radius:999px;background:#10b981;display:inline-block"></span>
  <span>Về Ứng Dụng Tổng</span>
</a>`;
    out = out.replace("</body>", `${switcher}\n</body>`);
  }

  return out;
}

function renderUnifiedHubHtml(): string {
  const cards = UI_MOUNTS.map(
    (m) => `
      <a class="card" href="${m.entryPath}">
        <div class="card-top">
          <span class="badge">${m.badge}</span>
          <span class="port">:${m.port}</span>
        </div>
        <h3>${m.name}</h3>
        <p>${m.summary}</p>
        <span class="cta">Mở ứng dụng →</span>
      </a>`,
  ).join("");

  return `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>TrustShield.ai — Trung Tâm Hợp Thể 11 Dịch Vụ (Hackathon 2026)</title>
  <style>
    :root { --bg:#fafaf8; --surface:#ffffff; --ink:#111827; --muted:#4b5563; --line:#e5e7eb; --accent:#0f172a; --ok:#059669; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { font-family:Inter,"Be Vietnam Pro",system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--ink); line-height:1.55; padding:32px 20px 64px; }
    .wrap { max-width:1160px; margin:0 auto; }
    .top { display:flex; flex-wrap:wrap; align-items:flex-end; justify-content:space-between; gap:16px; padding-bottom:24px; border-bottom:1px solid var(--line); margin-bottom:28px; }
    .eyebrow { display:inline-flex; align-items:center; gap:8px; font-size:12px; font-weight:600; color:var(--ok); background:#ecfdf5; border:1px solid #a7f3d0; padding:5px 11px; border-radius:999px; margin-bottom:12px; }
    .dot { width:7px; height:7px; border-radius:999px; background:var(--ok); }
    h1 { font-size:clamp(26px,3.2vw,36px); letter-spacing:-0.03em; font-weight:700; }
    .sub { color:var(--muted); max-width:660px; margin-top:6px; font-size:15px; }
    .actions { display:flex; flex-wrap:wrap; gap:10px; }
    .btn { display:inline-flex; align-items:center; gap:8px; padding:10px 16px; border-radius:8px; font-size:14px; font-weight:600; text-decoration:none; border:1px solid var(--line); background:var(--surface); color:var(--ink); transition:transform .16s ease,border-color .16s ease,box-shadow .16s ease; }
    .btn:hover { transform:translateY(-1px); border-color:#9ca3af; box-shadow:0 4px 12px rgba(0,0,0,.06); }
    .btn-primary { background:var(--accent); color:#fff; border-color:var(--accent); }
    .btn-primary:hover { background:#1e293b; border-color:#1e293b; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(310px,1fr)); gap:16px; }
    .card { display:flex; flex-direction:column; gap:10px; padding:20px; border-radius:12px; background:var(--surface); border:1px solid var(--line); text-decoration:none; color:inherit; transition:transform .18s cubic-bezier(.16,1,.3,1),border-color .18s ease,box-shadow .18s ease; }
    .card:hover { transform:translateY(-2px); border-color:#94a3b8; box-shadow:0 10px 24px rgba(15,23,42,.06); }
    .card-top { display:flex; justify-content:space-between; align-items:center; gap:8px; }
    .badge { font-size:11.5px; font-weight:600; color:#334155; background:#f1f5f9; border:1px solid #e2e8f0; padding:3px 9px; border-radius:6px; }
    .port { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#64748b; }
    .card h3 { font-size:17px; letter-spacing:-0.015em; }
    .card p { font-size:13.5px; color:var(--muted); flex:1; }
    .cta { font-size:13px; font-weight:600; color:#0f172a; margin-top:4px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <div class="eyebrow"><span class="dot"></span> 11/11 Dịch Vụ Hợp Thể — 1 Tên Miền Duy Nhất</div>
        <h1>TrustShield.ai — Hệ Sinh Thái AI Defense &amp; Anti-Scam 2026</h1>
        <p class="sub">Toàn bộ 11 sản phẩm cho Doanh nghiệp, Hộ kinh doanh, Cơ quan SOC &amp; Người dân Việt Nam chạy liền mạch trên cùng một hạ tầng duy nhất.</p>
      </div>
      <div class="actions">
        <a class="btn btn-primary" href="/">Mở Bảng Điều Khiển Chính</a>
        <a class="btn" href="/landing">Xem Trang Landing Điện Ảnh</a>
        <a class="btn" href="/api/unified/health">JSON Health 11 Dịch Vụ</a>
      </div>
    </div>
    <div class="grid">${cards}</div>
  </div>
</body>
</html>`;
}

async function readIncomingBody(req: IncomingMessage): Promise<Buffer | undefined> {
  const method = (req.method ?? "GET").toUpperCase();
  if (method === "GET" || method === "HEAD") return undefined;

  const maybeParsed = (req as IncomingMessage & { body?: unknown }).body;
  if (req.readableEnded && maybeParsed !== undefined) {
    if (Buffer.isBuffer(maybeParsed)) return maybeParsed;
    if (typeof maybeParsed === "string") return Buffer.from(maybeParsed, "utf8");
    return Buffer.from(JSON.stringify(maybeParsed), "utf8");
  }

  const chunks: Buffer[] = [];
  let total = 0;
  const maxBytes = 7 * 1024 * 1024;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("PAYLOAD_TOO_LARGE");
    }
    chunks.push(buf);
  }
  return chunks.length > 0 ? Buffer.concat(chunks) : undefined;
}

const EMBED_PERMISSIONS_POLICY =
  "camera=(self), microphone=(self), display-capture=(self), geolocation=(self), payment=(), usb=()";

const DEFAULT_EMBED_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; font-src 'self' data: https://fonts.gstatic.com; media-src 'self' blob: data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; frame-ancestors 'self'; base-uri 'self'; object-src 'none'";

function normalizeHeaders(
  raw: Record<string, string | string[] | undefined>,
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    const lk = key.trim().toLowerCase();
    if (!lk || lk === "content-length" || lk === "transfer-encoding") continue;
    out[lk] = Array.isArray(value) ? [...value] : value;
  }
  return out;
}

function ensureCspFrameAncestors(
  existingCsp: string | string[] | undefined,
  policy: "'self'" | "'none'",
): string {
  const raw = Array.isArray(existingCsp) ? existingCsp.join("; ") : String(existingCsp ?? "").trim();
  if (!raw) {
    return policy === "'self'"
      ? DEFAULT_EMBED_CSP
      : DEFAULT_EMBED_CSP.replace("frame-ancestors 'self'", "frame-ancestors 'none'");
  }
  if (/\bframe-ancestors\b/i.test(raw)) {
    return raw.replace(/\bframe-ancestors\s+[^;]+/gi, `frame-ancestors ${policy}`);
  }
  return `${raw.replace(/;?\s*$/, "")}; frame-ancestors ${policy}`;
}

function escapeHtmlText(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sendEmbedErrorPage(
  res: ServerResponse,
  statusCode: number,
  pathname: string,
  detail: string,
): void {
  const safePath = escapeHtmlText(pathname);
  const safeDetail = escapeHtmlText(detail);
  const html = `<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <title>TrustShield.ai — Mô-đun đang khởi động lại (${statusCode})</title>
  <style>
    :root{--bg:#f8fafc;--card:#ffffff;--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--accent:#059669}
    @media (prefers-color-scheme: dark){:root{--bg:#0b1120;--card:#111827;--ink:#f8fafc;--muted:#94a3b8;--line:#1e293b;--accent:#10b981}}
    *{box-sizing:border-box;margin:0;padding:0}
    body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--bg);color:var(--ink);font-family:Inter,system-ui,-apple-system,sans-serif}
    .card{max-width:460px;width:100%;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px;box-shadow:0 12px 32px rgba(15,23,42,.08);text-align:center}
    .code{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;color:#b45309;background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.35);margin-bottom:12px}
    h1{font-size:18px;line-height:1.35;margin-bottom:8px}
    p{font-size:13.5px;color:var(--muted);line-height:1.55;margin-bottom:16px;word-break:break-word}
    .path{font-family:ui-monospace,SFMono-Regular,monospace;font-size:12px;opacity:.85}
    .btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:10px 18px;border-radius:10px;background:var(--accent);color:#fff;font-weight:700;font-size:13.5px;text-decoration:none}
  </style>
</head>
<body>
  <main class="card">
    <div class="code">HTTP ${statusCode}</div>
    <h1>Mô-đun tạm thời chưa phản hồi</h1>
    <p>${safeDetail}<br /><span class="path">${safePath}</span></p>
    <a class="btn" href="">Thử tải lại</a>
  </main>
</body>
</html>`;

  res.writeHead(statusCode, {
    "content-type": "text/html; charset=utf-8",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "content-security-policy":
      "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": EMBED_PERMISSIONS_POLICY,
    "cache-control": "no-store",
  });
  res.end(html);
}

export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  // Khởi tạo trước khi gắn khóa AI, để bộ hẹn giờ nền của các dịch vụ không giữ khóa của người gọi đầu tiên.
  // Khởi tạo lỗi thì handleRequest gọi lại và tự trả trang lỗi.
  await ensureInitialized().catch(() => undefined);
  await withSessionAiKey(req.headers, () => handleRequest(req, res));
}

/** Việc cần nhiều bước thì trạng thái phải theo người dùng sang máy khác. Phần sau là tên nhóm trong sharedMap. */
const SHARED_STATE_ROUTES: ReadonlyArray<readonly [RegExp, string]> = [
  [/\/scam\/intel\/|\/bot\/family\//, "guardian"],
  [/\/(?:de)?tokenize-pii$/, "vault"],
  [/\/api\/(?:v1\/)?bot\/|\/webhooks?\//, "family"],
  [/\/api\/v1\/pos\//, "pos"],
  [/\/voice-job\/live-call\//, "calls"],
  [/\/api\/v1\/assistant\//, "assistant"],
  [/\/api\/v1\/guardian\//, "screen"],
  [/\/api\/v1\/legal\//, "legal"],
  [/\/api\/v1\/mcp\/|\/mcp$/, "mcp"],
  [/\/api\/v1\/academy\/certificates/, "academy"],
];

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const secFetchDest = String(req.headers["sec-fetch-dest"] ?? "").trim().toLowerCase();
  const isIframeDest = secFetchDest === "iframe";

  try {
    ensureHostAllowedInCors(req);
    const registry = await ensureInitialized();
    const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
    const pathname = parsedUrl.pathname;
    const isEmbed = parsedUrl.searchParams.get("embed") === "1";
    const isRootPage = pathname === "/" || pathname === "/index.html";

    // 1. Unified Hub, Embed static helpers & Health endpoints
    if (req.method === "GET" && pathname === "/__embed-style.css") {
      res.writeHead(200, {
        "content-type": "text/css; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "public, max-age=300",
      });
      res.end("html,body{scroll-behavior:smooth}body{margin:0!important;padding-bottom:24px!important}\n");
      return;
    }

    if (req.method === "GET" && pathname === "/__embed-sync.js") {
      res.writeHead(200, {
        "content-type": "application/javascript; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "public, max-age=300",
      });
      res.end(
        'window.addEventListener("message",function(ev){if(ev.origin!==window.location.origin)return;if(ev.data&&ev.data.type==="trustshield-theme"){var t=ev.data.theme==="dark"?"dark":"light";document.documentElement.setAttribute("data-theme",t);if(document.body&&document.body.classList)document.body.classList.toggle("dark",t==="dark");}});\n',
      );
      return;
    }

    if (req.method === "GET" && pathname === "/hub") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "content-security-policy": ensureCspFrameAncestors(undefined, "'none'"),
        "referrer-policy": "strict-origin-when-cross-origin",
      });
      res.end(renderUnifiedHubHtml());
      return;
    }

    if (req.method === "GET" && pathname === "/api/unified/health") {
      const checks = await Promise.all(
        Array.from(registry.entries()).map(async ([port, srv]) => {
          const started = performance.now();
          const healthPath = port === 3000 ? "/health" : "/health";
          try {
            const r = await dispatchInProcess(srv, healthPath, "GET", { host: `localhost:${port}` });
            return {
              port,
              ok: r.statusCode >= 200 && r.statusCode < 400,
              statusCode: r.statusCode,
              latencyMs: Math.round(performance.now() - started),
            };
          } catch {
            return {
              port,
              ok: false,
              statusCode: 500,
              latencyMs: Math.round(performance.now() - started),
              error: "SERVICE_HEALTH_CHECK_FAILED",
            };
          }
        }),
      );
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          success: true,
          mode: process.env.VERCEL === "1" ? "vercel-unified-11-in-1" : "local-unified-11-in-1",
          totalServices: checks.length,
          sharedState: sharedStateMode(),
          healthyServices: checks.filter((c) => c.ok).length,
          services: checks,
        }),
      );
      return;
    }

    // 2. Redirect bare sub-app mounts (/pos -> /pos/) so relative links work cleanly
    for (const mount of UI_MOUNTS) {
      if (pathname === mount.prefix && req.method === "GET") {
        res.writeHead(302, {
          location: `${mount.prefix}/${parsedUrl.search}`,
          "x-content-type-options": "nosniff",
          "x-frame-options": "SAMEORIGIN",
        });
        res.end();
        return;
      }
    }

    const { port, rewrittenPath, mountPrefix } = resolveRouteTarget(pathname);
    const targetServer = registry.get(port);
    if (!targetServer) {
      if (isEmbed || isIframeDest) {
        sendEmbedErrorPage(res, 502, pathname, "Dịch vụ đích hiện không sẵn sàng. Vui lòng thử tải lại.");
        return;
      }
      res.writeHead(502, {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      });
      res.end(JSON.stringify({ success: false, error: "TARGET_SERVICE_UNAVAILABLE" }));
      return;
    }

    const sharedGroups = SHARED_STATE_ROUTES.filter(([route]) => route.test(pathname)).map(([, group]) => group);
    await syncSharedState(sharedGroups, false, req.headers.cookie);

    // 3. Cho phép truyền thẳng stream SSE nếu client kết nối /stream hoặc /events
    if (pathname.endsWith("/stream") || pathname.endsWith("/events")) {
      if (req.method === "POST") {
        // Trả lời từng chữ vẫn phải lưu phiên trước khi đóng, vì Vercel dừng máy ngay sau đó.
        const end = res.end.bind(res) as (...args: unknown[]) => ServerResponse;
        res.end = ((...args: unknown[]) => {
          void syncSharedState(sharedGroups, true).then(() => end(...args));
          return res;
        }) as typeof res.end;
      }
      req.url = `${rewrittenPath}${parsedUrl.search}`;
      targetServer.emit("request", req, res);
      return;
    }

    const bodyBuf = await readIncomingBody(req);
    const captured = await dispatchInProcess(
      targetServer,
      `${rewrittenPath}${parsedUrl.search}`,
      req.method ?? "GET",
      req.headers,
      bodyBuf,
    );
    await syncSharedState(sharedGroups, true);
    const stateCookie = sharedStateCookie(sharedGroups, req.headers.cookie);
    if (stateCookie) captured.headers["set-cookie"] = [captured.headers["set-cookie"] ?? [], stateCookie].flat();

    const isServerError =
      captured.statusCode === 500 || captured.statusCode === 502 || captured.statusCode === 503;
    if (isServerError && (isEmbed || isIframeDest) && !pathname.startsWith("/api/")) {
      sendEmbedErrorPage(
        res,
        captured.statusCode,
        pathname,
        "Mô-đun vừa trả về lỗi máy chủ tạm thời. Bấm nút bên dưới để tải lại.",
      );
      return;
    }

    // Chuẩn hóa toàn bộ khóa header về chữ thường (deduplicate case-insensitive) tránh trùng X-Frame-Options
    const outHeaders = normalizeHeaders(captured.headers);

    const ct = String(outHeaders["content-type"] ?? "").toLowerCase();
    const isSubApp = port !== 3000;
    const isOfflineFallback = pathname === "/offline.html";
    const allowSameOriginEmbed = !isRootPage && (isSubApp || isOfflineFallback || isEmbed || isIframeDest);

    let finalBody = captured.body;
    if (ct.includes("text/html")) {
      if (allowSameOriginEmbed) {
        // Cho phép nhúng cùng nguồn an toàn (SAMEORIGIN + frame-ancestors 'self') & cấp quyền thiết bị cho 'self'
        outHeaders["x-frame-options"] = "SAMEORIGIN";
        outHeaders["content-security-policy"] = ensureCspFrameAncestors(
          outHeaders["content-security-policy"],
          "'self'",
        );
        outHeaders["permissions-policy"] = EMBED_PERMISSIONS_POLICY;
      } else if (isRootPage) {
        // Giữ chặt chống Clickjacking trên trang gốc /
        outHeaders["x-frame-options"] = "DENY";
        outHeaders["content-security-policy"] = ensureCspFrameAncestors(
          outHeaders["content-security-policy"],
          "'none'",
        );
      }

      const rewrittenHtml = rewriteHtmlForUnifiedHost(
        captured.body.toString("utf8"),
        mountPrefix,
        pathname,
        isEmbed,
      );
      finalBody = Buffer.from(rewrittenHtml, "utf8");
    }

    res.writeHead(captured.statusCode, outHeaders);
    res.end(finalBody);
  } catch (err) {
    if (!res.writableEnded) {
      const isTooLarge = err instanceof Error && err.message === "PAYLOAD_TOO_LARGE";
      const reqUrl = req.url ?? "/";
      const reqIsEmbed = /[?&]embed=1(?:&|$)/.test(reqUrl) || isIframeDest;
      if (!isTooLarge && reqIsEmbed) {
        sendEmbedErrorPage(
          res,
          500,
          reqUrl.split("?")[0] || "/",
          "Cổng hợp thể vừa gặp sự cố tạm thời khi tải mô-đun này.",
        );
        return;
      }
      res.writeHead(isTooLarge ? 413 : 500, {
        "content-type": "application/json; charset=utf-8",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
      });
      res.end(
        JSON.stringify({
          success: false,
          error: isTooLarge ? "PAYLOAD_TOO_LARGE" : "UNIFIED_GATEWAY_ERROR",
          message: isTooLarge
            ? "Request payload exceeds gateway limit."
            : "Internal gateway error.",
        }),
      );
    }
  }
}

// Chế độ chạy local hợp thể 1 cổng duy nhất: npx.cmd tsx api/index.ts
const isMain =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase();

if (isMain) {
  const PORT = Number(process.env.UNIFIED_PORT || process.env.PORT || 3000);
  void ensureInitialized().then((reg) => {
    const unifiedServer = createServer((req, res) => {
      void handler(req, res);
    });
    unifiedServer.listen(PORT, () => {
      console.log(
        `[TrustShield Unified 11-in-1 Gateway] Running ${reg.size} services on http://localhost:${PORT} (Hub: /hub | Landing: /landing | Health: /api/unified/health)`,
      );
    });
  });
}
