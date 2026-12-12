import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { RiskLevel } from "@hackathon/contracts";
import { auditAndHardenSystemPrompt } from "../src/advanced-defense/prompt-sast-hardener";
import { scanEnterpriseDocumentDlp } from "../src/enterprise-suite/dlp-document-scanner";

/**
 * CÔNG CỤ DÒNG LỆNH DEVSECOPS CHO CI/CD — aid-scan CLI
 * Cách chạy:
 *   npx.cmd tsx services/ai-defense/cli/aid-scan.ts <file-or-dir> [--json]
 * Tự động quét mã nguồn & cấu hình phát hiện:
 *  - Lộ API Key, RSA/SSH Private Key, DB Connection URI, JWT, Thẻ tín dụng Luhn, PII (DLP Scanner)
 *  - System Prompt yếu dễ bị Prompt Injection (Prompt SAST Hardener hạng D/F)
 * Trả exit code 1 nếu phát hiện lỗi CRITICAL (chặn merge GitHub Actions CI/CD).
 */

export interface CiCdFileFinding {
  filePath: string;
  category: "DLP_SECRET" | "DLP_PII" | "WEAK_SYSTEM_PROMPT";
  severity: RiskLevel;
  code: string;
  detail: string;
}

export interface CiCdScanReport {
  targetPath: string;
  scannedAt: string;
  filesScanned: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  passedCiGate: boolean;
  exitCode: 0 | 1;
  findings: CiCdFileFinding[];
}

const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", ".next", "build", "coverage"]);
const SCANNABLE_EXTENSIONS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".env", ".yaml", ".yml",
  ".txt", ".md", ".prompt", ".py", ".go", ".java", ".cs", ".sql", ".ini", ".toml", ".cfg",
]);
const MAX_FILE_BYTES = 512 * 1024;

function collectFiles(targetPath: string): string[] {
  const abs = resolve(targetPath);
  const stat = statSync(abs);
  if (stat.isFile()) return [abs];

  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        const ext = extname(entry.name).toLowerCase();
        const isDotEnv = entry.name.toLowerCase().startsWith(".env");
        if (SCANNABLE_EXTENSIONS.has(ext) || isDotEnv) {
          const full = join(dir, entry.name);
          try {
            if (statSync(full).size <= MAX_FILE_BYTES) out.push(full);
          } catch {
            // ignore unreadable file
          }
        }
      }
    }
  };
  walk(abs);
  return out;
}

function extractEmbeddedSystemPrompts(content: string): string[] {
  const prompts: string[] = [];
  const patterns: readonly RegExp[] = [
    /(?:systemPrompt|system_prompt|systemInstruction|SYSTEM_PROMPT)\s*[:=]\s*["'`]([\s\S]{15,1200}?)["'`]/g,
    /role\s*:\s*["']system["']\s*,\s*content\s*:\s*["'`]([\s\S]{15,1200}?)["'`]/g,
  ];

  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      const candidate = m[1]?.trim();
      if (candidate && candidate.length >= 15) {
        prompts.push(candidate);
      }
    }
  }
  return prompts;
}

export function scanPathForCiCd(targetPath: string): CiCdScanReport {
  const files = collectFiles(targetPath);
  const findings: CiCdFileFinding[] = [];

  for (const filePath of files) {
    let content: string;
    try {
      content = readFileSync(filePath, "utf8");
    } catch {
      continue;
    }

    // 1. Quét DLP (API Key, Private Key, DB URI, JWT, Thẻ Luhn, CCCD/PII)
    const dlp = scanEnterpriseDocumentDlp({ content, fileName: filePath });
    for (const f of dlp.findings) {
      findings.push({
        filePath,
        category: f.nd13Category === "INFRASTRUCTURE_SECRET" ? "DLP_SECRET" : "DLP_PII",
        severity: f.severity,
        code: f.type,
        detail: `${f.type} x${f.count} (${f.maskedSamples.join(", ")}) — ${f.legalReference}`,
      });
    }

    // 2. Quét Prompt SAST trên các System Prompt nhúng trong mã nguồn / file .prompt
    const embeddedPrompts = extractEmbeddedSystemPrompts(content);
    if (extname(filePath).toLowerCase() === ".prompt" && content.trim().length >= 15) {
      embeddedPrompts.push(content.trim());
    }

    for (const sp of embeddedPrompts) {
      const sast = auditAndHardenSystemPrompt({ systemPrompt: sp, injectCanary: false });
      if (sast.securityGrade === "F" || sast.securityGrade === "D") {
        findings.push({
          filePath,
          category: "WEAK_SYSTEM_PROMPT",
          severity: sast.securityGrade === "F" ? "CRITICAL" : "HIGH",
          code: `PROMPT_SAST_GRADE_${sast.securityGrade}`,
          detail: `System Prompt đạt hạng ${sast.securityGrade} (${sast.securityScore}/100, ${sast.findings.length} lỗ hổng: ${sast.findings.map((x) => x.id).join(", ")})`,
        });
      }
    }
  }

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  for (const item of findings) {
    if (item.severity === "CRITICAL") criticalCount += 1;
    else if (item.severity === "HIGH") highCount += 1;
    else if (item.severity === "MEDIUM") mediumCount += 1;
  }

  const passedCiGate = criticalCount === 0;
  return {
    targetPath: resolve(targetPath),
    scannedAt: new Date().toISOString(),
    filesScanned: files.length,
    criticalCount,
    highCount,
    mediumCount,
    passedCiGate,
    exitCode: passedCiGate ? 0 : 1,
    findings,
  };
}

function renderTerminalReport(report: CiCdScanReport): string {
  const statusBanner = report.passedCiGate
    ? "PASS (0 CRITICAL FINDINGS)"
    : `FAIL — BLOCK CI/CD MERGE (${report.criticalCount} CRITICAL FINDINGS)`;

  const lines: string[] = [
    "",
    "======================================================================",
    "  [aid-scan] AI DEFENSE DEVSECOPS CI/CD SECURITY SCANNER",
    "======================================================================",
    `  Target        : ${report.targetPath}`,
    `  Files Scanned : ${report.filesScanned}`,
    `  Severity      : CRITICAL=${report.criticalCount} | HIGH=${report.highCount} | MEDIUM=${report.mediumCount}`,
    `  CI/CD Gate    : ${statusBanner}`,
    "----------------------------------------------------------------------",
  ];

  if (report.findings.length === 0) {
    lines.push("  No secrets, PII leaks, or weak System Prompts detected.");
  } else {
    for (const f of report.findings) {
      lines.push(`  [${f.severity.padEnd(8)}] ${f.code} (${f.category})`);
      lines.push(`     File   : ${f.filePath}`);
      lines.push(`     Detail : ${f.detail}`);
    }
  }
  lines.push("======================================================================\n");
  return lines.join("\n");
}

const isMainCli =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url).toLowerCase() === resolve(process.argv[1]).toLowerCase();

if (isMainCli) {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const targetArg = args.find((a) => !a.startsWith("--")) || ".";

  try {
    const report = scanPathForCiCd(targetArg);
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(renderTerminalReport(report));
    }
    process.exit(report.exitCode);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonMode) {
      console.log(JSON.stringify({ error: msg, passedCiGate: false, exitCode: 1 }));
    } else {
      console.error(`[aid-scan] Error scanning '${targetArg}': ${msg}`);
    }
    process.exit(1);
  }
}
