import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, extname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

/**
 * MÁY 5 (KHA) — MONOREPO SAST, SECRET LEAK & ReDoS HUNTER (READ-ONLY)
 * Quét toàn bộ mã nguồn .ts, .js, .html, .json, .yml trên cả 5 máy:
 *   1. ReDoS Hunter: Trích xuất RegExp -> kiểm tra định lượng lồng nhau & chạy đo thời gian thực trên chuỗi 20KB (cảnh báo > 15ms, sandbox VM timeout 50ms).
 *   2. Secret & Shannon Entropy Scanner (H > 4.5 + chữ ký API Key / Private Key / DB Password) — phân biệt bí mật thật vs mẫu test.
 *   3. Dangerous Sink Hunter: eval(), new Function(), innerHTML, JSON.parse thiếu guard !== null, SQL/Shell nối chuỗi.
 * Xuất đồng thời:
 *   - security-qa/reports/monorepo-sast.sarif (GitHub Code Scanning SARIF 2.1.0)
 *   - security-qa/reports/MONOREPO_SAST_AUDIT.md
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = resolve(HERE, "../..");
const REPORT_DIR = resolve(HERE, "../reports");

const SCAN_ROOTS = ["contracts", "shared", "services", "apps", "security-qa"];
const ALLOWED_EXTS = new Set([".ts", ".js", ".html", ".json", ".yml", ".yaml"]);
const SKIP_DIRS = new Set(["node_modules", "dist", ".next", ".git", "reports", "offensive-arsenal", "coverage"]);

export type SastSeverity = "error" | "warning" | "note";

export interface SastRuleMeta {
  id: string;
  name: string;
  shortDescription: string;
  cwe: string;
  defaultLevel: SastSeverity;
}

export interface SastFinding {
  ruleId: string;
  level: SastSeverity;
  category: "REDOS" | "SECRET_ENTROPY" | "DANGEROUS_SINK";
  file: string; // POSIX relative path
  workspace: string;
  line: number;
  snippet: string;
  message: string;
  metric?: string;
  isTestFixture: boolean;
}

const RULES: readonly SastRuleMeta[] = [
  {
    id: "M5-REDOS-001",
    name: "CatastrophicOrPolynomialReDoS",
    shortDescription: "Regular expression exhibits slow backtracking (>15ms on 20KB input) or nested/polynomial quantifier structure.",
    cwe: "CWE-1333",
    defaultLevel: "error",
  },
  {
    id: "M5-SEC-001",
    name: "HardcodedSecretPattern",
    shortDescription: "Hardcoded API key, PEM private key, or credential URI detected in source code.",
    cwe: "CWE-798",
    defaultLevel: "error",
  },
  {
    id: "M5-SEC-002",
    name: "HighEntropySecretString",
    shortDescription: "High Shannon entropy (>4.5) secret-like literal detected outside known fixture/hash constants.",
    cwe: "CWE-798",
    defaultLevel: "warning",
  },
  {
    id: "M5-SINK-001",
    name: "DynamicCodeExecutionSink",
    shortDescription: "Use of eval() or new Function() enables arbitrary code execution if reached by untrusted input.",
    cwe: "CWE-95",
    defaultLevel: "error",
  },
  {
    id: "M5-SINK-002",
    name: "DomXssInnerHtmlSink",
    shortDescription: "Assignment to innerHTML / outerHTML / dangerouslySetInnerHTML without verified DOM sanitization.",
    cwe: "CWE-79",
    defaultLevel: "warning",
  },
  {
    id: "M5-SINK-003",
    name: "UnguardedJsonParseNull",
    shortDescription: "JSON.parse() result used without verifying non-null plain object (typeof x === 'object' && x !== null).",
    cwe: "CWE-476",
    defaultLevel: "warning",
  },
  {
    id: "M5-SINK-004",
    name: "DynamicSqlOrShellConcat",
    shortDescription: "Potential SQL or OS command string concatenation / template interpolation.",
    cwe: "CWE-89",
    defaultLevel: "error",
  },
];

function walkFiles(dir: string, out: string[]): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (SKIP_DIRS.has(name)) continue;
    const full = resolve(dir, name);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      walkFiles(full, out);
    } else if (st.isFile()) {
      const ext = extname(name).toLowerCase();
      if (ALLOWED_EXTS.has(ext) && name !== "package-lock.json") {
        out.push(full);
      }
    }
  }
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function classifyWorkspace(relPosix: string): string {
  if (relPosix.startsWith("contracts/")) return "M1-contracts";
  if (relPosix.startsWith("shared/")) return "M1-security-core";
  if (relPosix.startsWith("services/ai-defense/")) return "M2-ai-defense";
  if (relPosix.startsWith("services/anti-scam/")) return "M3-anti-scam";
  if (relPosix.startsWith("apps/web-dashboard/")) return "M4-web-dashboard";
  if (relPosix.startsWith("security-qa/")) return "M5-security-qa";
  return "other";
}

function isTestOrFixtureFile(relPosix: string): boolean {
  return /(self-test|test-suite|adversarial-dataset|live-3server-pentest|chaos-fuzzer|genetic-mutation-fuzzer|sast-redos-hunter|demo-scenarios|test-phishing-page|e2e-smoke-test|owasp-audit|ai-code-guard|dlp-document-scanner|html-phishing-dom-analyzer|bec-email-forensics|crypto-scam-inspector|prompt-sast-hardener|ai-honeypot|redteam-arena)/i.test(
    relPosix,
  );
}

const REDOS_20KB_A = `${"a".repeat(20_000)}!`;
const REDOS_20KB_B = `${"B".repeat(20_000)}!`;
const REDOS_20KB_NUM = `${"1".repeat(20_000)}@`;

function benchmarkRegexInVm(pattern: string, flags: string): { elapsedMs: number; timedOut: boolean } {
  const safeFlags = flags.replace(/[^gimsuy]/g, "");
  const sandbox = {
    pattern,
    safeFlags,
    inputs: [REDOS_20KB_A, REDOS_20KB_B, REDOS_20KB_NUM],
    maxMs: 0,
  };
  const code = `
    const re = new RegExp(pattern, safeFlags);
    for (const s of inputs) {
      re.lastIndex = 0;
      const t0 = Date.now();
      re.test(s);
      const dt = Date.now() - t0;
      if (dt > maxMs) maxMs = dt;
    }
  `;
  const t0 = performance.now();
  try {
    vm.runInNewContext(code, sandbox, { timeout: 60 });
    return { elapsedMs: Number((performance.now() - t0).toFixed(2)), timedOut: false };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("timed out")) {
      return { elapsedMs: 60, timedOut: true };
    }
    return { elapsedMs: 0, timedOut: false };
  }
}

const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*{]/;
const POLYNOMIAL_UNANCHORED_PREFIX_RE = /(?:^|\|)\[[^\]]+\][+*]\\?\./;

const SECRET_PATTERNS: readonly { name: string; re: RegExp }[] = [
  { name: "OpenAI/Stripe-like Secret Key", re: /\b(?:sk-[A-Za-z0-9_-]{18,}|sk_live_[A-Za-z0-9]{16,})\b/ },
  { name: "Google Gemini API Key", re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { name: "AWS Access Key ID", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "GitHub Personal Token", re: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { name: "Private Key PEM Header", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "Hardcoded DB Password URI", re: /\b(?:postgres|mongodb|mysql):\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+/i },
];

const PLACEHOLDER_HINT_RE = /(fake|dummy|test|example|sample|demo|placeholder|honey|canary|redacted|simulated|redteam|mock|abcdef|123456|000000|xxxx)/i;

function scanFile(absPath: string, findings: SastFinding[], stats: { regexCount: number; slowRegexCount: number }): void {
  const relPosix = relative(ROOT_DIR, absPath).replace(/\\/g, "/");
  const workspace = classifyWorkspace(relPosix);
  const ext = extname(absPath).toLowerCase();
  const isFixture = isTestOrFixtureFile(relPosix);
  const content = readFileSync(absPath, "utf8");
  const lines = content.split(/\r?\n/);

  // 1. ReDoS Hunter (only on .ts / .js)
  if (ext === ".ts" || ext === ".js") {
    const regexLiteralRe = /(?:^|[=(,:!&|?\s])\/((?:\\\/|[^/\r\n])+)\/([gimsuy]*)/g;
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) continue;
      if (trimmed.includes("http://") || trimmed.includes("https://")) {
        // Only inspect explicit regex assignment or .test/.match lines when URL appears
        if (!/(\.test\(|\.match\(|=\s*\/|pattern:\s*\/|re:\s*\/)/i.test(trimmed)) continue;
      }

      regexLiteralRe.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regexLiteralRe.exec(rawLine)) !== null) {
        const pat = m[1];
        const flags = m[2] ?? "";
        if (!pat || pat.length < 4 || pat.startsWith("*") || pat.startsWith("/")) continue;
        // Skip TypeScript path/import strings or HTML closing tags
        if (/^[a-z0-9_.-]+$/i.test(pat)) continue;

        stats.regexCount += 1;
        const hasNestedQuantifier = NESTED_QUANTIFIER_RE.test(pat);
        const hasPolynomialPrefix = POLYNOMIAL_UNANCHORED_PREFIX_RE.test(pat);
        const bench = benchmarkRegexInVm(pat, flags);

        if (bench.timedOut || bench.elapsedMs > 15 || (hasNestedQuantifier && bench.elapsedMs > 5)) {
          stats.slowRegexCount += 1;
          findings.push({
            ruleId: "M5-REDOS-001",
            level: bench.timedOut || bench.elapsedMs > 30 ? "error" : "warning",
            category: "REDOS",
            file: relPosix,
            workspace,
            line: i + 1,
            snippet: trimmed.slice(0, 120),
            message: `ReDoS backtracking risk detected (${bench.timedOut ? ">60ms VM timeout" : `${bench.elapsedMs}ms`} on 20KB probe${hasNestedQuantifier ? ", nested quantifier" : ""}${hasPolynomialPrefix ? ", unanchored polynomial prefix" : ""}).`,
            metric: bench.timedOut ? ">60ms (TIMEOUT)" : `${bench.elapsedMs}ms`,
            isTestFixture: isFixture,
          });
        }
      }
    }
  }

  // 2. Secret & Shannon Entropy Scanner
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

    // 2a. Explicit secret signatures
    for (const sp of SECRET_PATTERNS) {
      const hit = rawLine.match(sp.re);
      if (hit) {
        const matched = hit[0];
        const looksDummy = isFixture || PLACEHOLDER_HINT_RE.test(matched) || PLACEHOLDER_HINT_RE.test(rawLine);
        findings.push({
          ruleId: "M5-SEC-001",
          level: looksDummy ? "note" : "error",
          category: "SECRET_ENTROPY",
          file: relPosix,
          workspace,
          line: i + 1,
          snippet: trimmed.slice(0, 110),
          message: looksDummy
            ? `Synthetic test/demo ${sp.name} fixture detected (non-production).`
            : `Potential real hardcoded ${sp.name} detected! Rotate immediately and load from env.`,
          metric: looksDummy ? "FIXTURE" : "REAL_SECRET_RISK",
          isTestFixture: looksDummy,
        });
      }
    }

    // 2b. High Shannon Entropy (> 4.5) on quoted secret-like tokens in non-HTML/non-JSON code
    if ((ext === ".ts" || ext === ".js") && !isFixture) {
      const quotedRe = /["'`]([A-Za-z0-9+/=_-]{24,80})["'`]/g;
      let qm: RegExpExecArray | null;
      while ((qm = quotedRe.exec(rawLine)) !== null) {
        const candidate = qm[1];
        // Ignore hex-only hashes, URLs, CSS/Unicode strings, pure uppercase constants, or placeholder values
        if (/^[0-9a-f]{32,64}$/i.test(candidate)) continue;
        if (/^[A-Z0-9_]+$/.test(candidate)) continue;
        if (candidate.includes("/") && !candidate.includes("=")) continue;
        if (PLACEHOLDER_HINT_RE.test(candidate) || PLACEHOLDER_HINT_RE.test(rawLine)) continue;
        // Require character class diversity (upper + lower + digit) typical of real tokens
        if (!(/[a-z]/.test(candidate) && /[A-Z]/.test(candidate) && /\d/.test(candidate))) continue;

        const entropy = shannonEntropy(candidate);
        if (entropy > 4.5) {
          findings.push({
            ruleId: "M5-SEC-002",
            level: "warning",
            category: "SECRET_ENTROPY",
            file: relPosix,
            workspace,
            line: i + 1,
            snippet: trimmed.slice(0, 110),
            message: `High Shannon entropy literal (H=${entropy.toFixed(2)} > 4.5, len=${candidate.length}) — verify not a real secret.`,
            metric: `H=${entropy.toFixed(2)}`,
            isTestFixture: false,
          });
        }
      }
    }
  }

  // 3. Dangerous Sinks (.ts / .js / .html)
  if (ext === ".ts" || ext === ".js" || ext === ".html") {
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      // 3a. eval() / new Function()
      if (/\b(?:eval\s*\(|new\s+Function\s*\()/.test(rawLine) && !/["'`][^"'`]*eval\s*\(/.test(rawLine) && !/\/.*eval/.test(rawLine)) {
        findings.push({
          ruleId: "M5-SINK-001",
          level: isFixture ? "note" : "error",
          category: "DANGEROUS_SINK",
          file: relPosix,
          workspace,
          line: i + 1,
          snippet: trimmed.slice(0, 110),
          message: "Dynamic code execution sink (`eval` / `new Function`) detected.",
          isTestFixture: isFixture,
        });
      }

      // 3b. innerHTML / outerHTML / dangerouslySetInnerHTML
      if (
        (/\.\s*(?:innerHTML|outerHTML)\s*[+]?=/.test(rawLine) || /\bdangerouslySetInnerHTML\b/.test(rawLine)) &&
        !/["'`][^"'`]*dangerouslySetInnerHTML/.test(rawLine)
      ) {
        // Check if nearby lines use esc()/escapeHtml() sanitizer
        const contextWindow = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join("\n");
        const hasEscapeHelper = /\b(esc|escapeHtml|sanitizeHtml|textContent)\b/.test(contextWindow);
        findings.push({
          ruleId: "M5-SINK-002",
          level: isFixture ? "note" : hasEscapeHelper ? "note" : "warning",
          category: "DANGEROUS_SINK",
          file: relPosix,
          workspace,
          line: i + 1,
          snippet: trimmed.slice(0, 110),
          message: hasEscapeHelper
            ? "DOM innerHTML sink present (escape helper observed nearby — verify all interpolated fields are escaped)."
            : "DOM XSS sink (`innerHTML`/`dangerouslySetInnerHTML`) without visible escaping helper nearby.",
          isTestFixture: isFixture,
        });
      }

      // 3c. JSON.parse without non-null object guard in server request body readers
      if (/\bJSON\.parse\s*\(/.test(rawLine) && /(index|server)\.ts$/.test(relPosix)) {
        const afterWindow = lines.slice(i, Math.min(lines.length, i + 10)).join("\n");
        const hasNullObjectGuard =
          /(===?\s*null|!==?\s*null)/.test(afterWindow) && /typeof\s+\w+\s*[!=]==?\s*["']object["']/.test(afterWindow);
        if (!hasNullObjectGuard && /(rawBody|raw\b|body\b)/i.test(rawLine)) {
          findings.push({
            ruleId: "M5-SINK-003",
            level: "warning",
            category: "DANGEROUS_SINK",
            file: relPosix,
            workspace,
            line: i + 1,
            snippet: trimmed.slice(0, 110),
            message:
              "HTTP request `JSON.parse()` lacks explicit `typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)` guard — JSON literal `null` can trigger TypeError/500 or unhandled crash.",
            isTestFixture: false,
          });
        }
      }

      // 3d. SQL or Shell dynamic concatenation
      if (
        (/\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{/.test(rawLine) ||
          /["'`](?:SELECT|INSERT|UPDATE|DELETE)\s+.+["'`]\s*\+\s*\w+/i.test(rawLine)) &&
        !isFixture
      ) {
        findings.push({
          ruleId: "M5-SINK-004",
          level: "error",
          category: "DANGEROUS_SINK",
          file: relPosix,
          workspace,
          line: i + 1,
          snippet: trimmed.slice(0, 110),
          message: "Dynamic SQL or OS Shell string interpolation/concatenation detected.",
          isTestFixture: false,
        });
      }
    }
  }
}

function buildSarif(findings: SastFinding[]) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "M5-Monorepo-SAST-ReDoS-Hunter",
            version: "3.0.0",
            informationUri: "https://github.com/26520156-bit/hackathonute",
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.shortDescription },
              defaultConfiguration: { level: r.defaultLevel },
              properties: { tags: ["security", r.cwe] },
            })),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.level,
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
          properties: {
            workspace: f.workspace,
            category: f.category,
            isTestFixture: f.isTestFixture,
            ...(f.metric ? { metric: f.metric } : {}),
          },
        })),
      },
    ],
  };
}

function renderMarkdown(
  filesScanned: number,
  regexCount: number,
  findings: SastFinding[],
  generatedAt: string,
): string {
  const realErrors = findings.filter((f) => f.level === "error" && !f.isTestFixture);
  const realWarnings = findings.filter((f) => f.level === "warning" && !f.isTestFixture);
  const fixtureNotes = findings.filter((f) => f.level === "note" || f.isTestFixture);
  const realSecretLeaks = findings.filter((f) => f.category === "SECRET_ENTROPY" && f.level === "error" && !f.isTestFixture);
  const redosFindings = findings.filter((f) => f.category === "REDOS");

  const wsMap = new Map<string, { errors: number; warnings: number; notes: number }>();
  for (const f of findings) {
    const cur = wsMap.get(f.workspace) ?? { errors: 0, warnings: 0, notes: 0 };
    if (f.level === "error" && !f.isTestFixture) cur.errors += 1;
    else if (f.level === "warning" && !f.isTestFixture) cur.warnings += 1;
    else cur.notes += 1;
    wsMap.set(f.workspace, cur);
  }
  const wsRows = Array.from(wsMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([ws, c]) => `| \`${ws}\` | ${c.errors} | ${c.warnings} | ${c.notes} |`)
    .join("\n");

  const redosRows =
    redosFindings.length === 0
      ? "> Không phát hiện RegExp nào vượt ngưỡng >15ms trên chuỗi độc 20KB."
      : `| File | Line | 20KB Timing | Workspace | Detail |\n| :--- | :---: | :---: | :--- | :--- |\n${redosFindings
          .map((r) => `| \`${r.file}\` | L${r.line} | **${r.metric ?? ">15ms"}** | \`${r.workspace}\` | ${r.message} |`)
          .join("\n")}`;

  const actionableFindings = [...realErrors, ...realWarnings];
  const actionableRows =
    actionableFindings.length === 0
      ? "> 0 phát hiện mức Error/Warning trong mã nguồn production."
      : `| Rule | Level | Workspace | Location | Message |\n| :--- | :---: | :--- | :--- | :--- |\n${actionableFindings
          .slice(0, 60)
          .map((f) => `| \`${f.ruleId}\` | **${f.level.toUpperCase()}** | \`${f.workspace}\` | \`${f.file}:L${f.line}\` | ${f.message.replace(/\|/g, "\\|")} |`)
          .join("\n")}`;

  return `# MONOREPO SAST, SECRET LEAK & ReDoS SECURITY AUDIT REPORT

- **Generated At:** \`${generatedAt}\`
- **Owner:** Máy 5 (Kha — Principal Offensive Security & DevSecOps)
- **Mode:** Read-Only Full Monorepo Scan (\`contracts/\`, \`shared/\`, \`services/\`, \`apps/\`, \`security-qa/\`)
- **SARIF Output:** \`security-qa/reports/monorepo-sast.sarif\` (GitHub Code Scanning SARIF 2.1.0)

## Executive Summary

| Metric | Value | Status |
| :--- | :---: | :---: |
| **Source Files Scanned** | **${filesScanned}** (\`.ts\`, \`.js\`, \`.html\`, \`.json\`, \`.yml\`) | COMPLETE |
| **RegExp Expressions Benchmarked (20KB Probe)** | **${regexCount}** | COMPLETE |
| **Real Hardcoded Production Secrets** | **${realSecretLeaks.length}** | ${realSecretLeaks.length === 0 ? "PASS (0 LEAKS)" : "FAIL"} |
| **ReDoS Backtracking Findings (>15ms on 20KB)** | **${redosFindings.length}** | ${redosFindings.length === 0 ? "PASS" : "ADVISORY LOGGED"} |
| **Production SAST Errors (non-fixture)** | **${realErrors.length}** | ${realErrors.length === 0 ? "PASS" : "ACTIONABLE"} |
| **Production SAST Warnings (non-fixture)** | **${realWarnings.length}** | REVIEW |
| **Test/Fixture Informational Notes** | **${fixtureNotes.length}** | INFO |

## Findings by Machine / Workspace

| Workspace | Production Errors | Production Warnings | Informational / Fixture Notes |
| :--- | :---: | :---: | :---: |
${wsRows || "| *(all clean)* | 0 | 0 | 0 |"}

## 1. Empirical ReDoS Hunter Results (20KB Hostile String Benchmark)

${redosRows}

## 2. Secret & Shannon Entropy (>4.5) Attestation

- **Real Production Secret Leaks:** **${realSecretLeaks.length}** (Verified safe to push to public GitHub repository).
- **Synthetic Demo/Test Fixtures Identified:** ${findings.filter((f) => f.category === "SECRET_ENTROPY" && f.isTestFixture).length} (fake keys/PII inside self-tests & red-team datasets).

## 3. Actionable Production SAST Findings (Errors & Warnings)

${actionableRows}
`;
}

function main() {
  console.log("\n[M5-SAST] Starting read-only Monorepo SAST, Secret Entropy & ReDoS Hunt across 5 workspaces...");
  const files: string[] = [];
  for (const root of SCAN_ROOTS) {
    walkFiles(resolve(ROOT_DIR, root), files);
  }
  files.sort();

  const findings: SastFinding[] = [];
  const stats = { regexCount: 0, slowRegexCount: 0 };

  for (const f of files) {
    scanFile(f, findings, stats);
  }

  const generatedAt = new Date().toISOString();
  const sarif = buildSarif(findings);
  const md = renderMarkdown(files.length, stats.regexCount, findings, generatedAt);

  mkdirSync(REPORT_DIR, { recursive: true });
  const sarifPath = resolve(REPORT_DIR, "monorepo-sast.sarif");
  const mdPath = resolve(REPORT_DIR, "MONOREPO_SAST_AUDIT.md");
  writeFileSync(sarifPath, JSON.stringify(sarif, null, 2), "utf8");
  writeFileSync(mdPath, md, "utf8");

  const realSecretLeaks = findings.filter((f) => f.category === "SECRET_ENTROPY" && f.level === "error" && !f.isTestFixture);
  const redosCount = findings.filter((f) => f.category === "REDOS").length;
  const prodErrors = findings.filter((f) => f.level === "error" && !f.isTestFixture).length;
  const prodWarnings = findings.filter((f) => f.level === "warning" && !f.isTestFixture).length;

  console.log(`[M5-SAST] Scanned ${files.length} files, benchmarked ${stats.regexCount} RegExps against 20KB ReDoS probes.`);
  console.log(
    `[M5-SAST] Summary: RealSecrets=${realSecretLeaks.length}, ReDoS=${redosCount}, ProdErrors=${prodErrors}, ProdWarnings=${prodWarnings}, TotalSarifResults=${findings.length}`,
  );
  console.log(`[M5-SAST] Reports written:\n  - ${sarifPath}\n  - ${mdPath}\n`);

  if (realSecretLeaks.length > 0) {
    console.error("[M5-SAST] CRITICAL: Real hardcoded secret(s) detected!");
    for (const s of realSecretLeaks) {
      console.error(`  - ${s.file}:L${s.line} ${s.message}`);
    }
    process.exit(1);
  }
}

main();
