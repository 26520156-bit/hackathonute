import { existsSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { resolve } from "node:path";

type GatewayHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>;

let cachedHandler: GatewayHandler | null = null;

async function loadHandler(): Promise<GatewayHandler> {
  if (cachedHandler) return cachedHandler;

  const baseDir = typeof __dirname !== "undefined" ? __dirname : resolve(process.cwd(), "api");
  const bundlePath = resolve(baseDir, "_unified.cjs");

  if (typeof require === "function" && existsSync(bundlePath)) {
    const mod = require(bundlePath) as { default?: GatewayHandler; handler?: GatewayHandler };
    const fn = mod.default ?? mod.handler;
    if (typeof fn === "function") {
      cachedHandler = fn;
      return fn;
    }
  }

  // Computed specifier keeps @vercel/nft from tracing raw workspace .ts files directly.
  const devGatewaySpecifier = ["./", "_gateway"].join("");
  const mod = (await import(devGatewaySpecifier)) as { default: GatewayHandler };
  cachedHandler = mod.default;
  return cachedHandler;
}

export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const fn = await loadHandler();
  await fn(req, res);
}

// Local standalone unified launcher: npx.cmd tsx api/index.ts
if (
  process.env.VERCEL !== "1" &&
  process.argv[1] &&
  /[\\/]api[\\/]index\.[cm]?[jt]s$/i.test(process.argv[1])
) {
  const PORT = Number(process.env.UNIFIED_PORT || process.env.PORT || 3000);
  void loadHandler().then((fn) => {
    const unifiedServer = createServer((req, res) => {
      void fn(req, res);
    });
    unifiedServer.listen(PORT, () => {
      console.log(
        `[TrustShield Unified 11-in-1 Gateway] Running on http://localhost:${PORT} (Hub: /hub | Landing: /landing | Health: /api/unified/health)`,
      );
    });
  });
}
