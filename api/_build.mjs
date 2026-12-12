import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { build } from "esbuild";

const REPO_ROOT = process.cwd();
const ENTRY_POINT = resolve(REPO_ROOT, "api/_gateway.ts");
const OUT_FILE = resolve(REPO_ROOT, "api/_unified.cjs");
const STATIC_DIR = resolve(REPO_ROOT, ".vercel-static");

/**
 * Replaces `import.meta.url` per source file with a runtime helper anchored to the repo/task root
 * so every service's `new URL("../public", import.meta.url)` and `dirname(fileURLToPath(import.meta.url))`
 * continues to resolve the exact included static assets inside Vercel's `/var/task` Lambda bundle.
 */
const rewriteImportMetaUrlPlugin = {
  name: "rewrite-import-meta-url",
  setup(pluginBuild) {
    pluginBuild.onLoad({ filter: /\.tsx?$/ }, (args) => {
      const source = readFileSync(args.path, "utf8");
      if (!source.includes("import.meta.url")) {
        return null;
      }
      const relPosix = relative(REPO_ROOT, args.path).replace(/\\/g, "/");
      const patched = source.replace(/\bimport\.meta\.url\b/g, `__tsFileUrl(${JSON.stringify(relPosix)})`);
      const loader = args.path.endsWith(".tsx") ? "tsx" : "ts";
      return { contents: patched, loader };
    });
  },
};

const bannerJs = [
  "const __tsRoot = (() => {",
  '  const fs = require("node:fs");',
  '  const path = require("node:path");',
  '  const fromApi = path.resolve(__dirname, "..");',
  '  if (fs.existsSync(path.join(fromApi, "apps"))) return fromApi;',
  "  return process.cwd();",
  "})();",
  'const __tsFileUrl = (rel) => require("node:url").pathToFileURL(require("node:path").resolve(__tsRoot, rel)).href;',
].join("\n");

async function main() {
  const started = Date.now();
  await build({
    entryPoints: [ENTRY_POINT],
    outfile: OUT_FILE,
    bundle: true,
    platform: "node",
    format: "cjs",
    target: "node22",
    tsconfig: resolve(REPO_ROOT, "tsconfig.json"),
    sourcemap: false,
    minify: false,
    keepNames: true,
    banner: { js: bannerJs },
    plugins: [rewriteImportMetaUrlPlugin],
    logLevel: "info",
  });

  mkdirSync(STATIC_DIR, { recursive: true });
  writeFileSync(resolve(STATIC_DIR, "robots.txt"), "User-agent: *\nAllow: /\n", "utf8");

  const sizeKb = (statSync(OUT_FILE).size / 1024).toFixed(1);
  console.log(`[build:vercel] Bundled api/_unified.cjs (${sizeKb} KB) in ${Date.now() - started}ms`);
}

main().catch((err) => {
  console.error("[build:vercel] Build failed:", err);
  process.exit(1);
});
