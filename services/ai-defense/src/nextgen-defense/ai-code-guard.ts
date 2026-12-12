import type { RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";

/**
 * TƯỜNG LỬA KIỂM ĐỊNH MÃ NGUỒN DO AI SINH RA — AI CODE SAST & CHỐNG SLOPSQUATTING
 * Giải quyết OWASP LLM05 (Improper Output Handling) cho lập trình viên dùng AI sinh code.
 * Route: POST /api/v1/defense/inspect-generated-code
 *  1. Chống Slopsquatting / Typosquatting gói thư viện ảo do AI bịa ra
 *     (axois, lodashs, reqeusts, expresss, pyyaml-utils, crypto-js-fix + Levenshtein distance).
 *  2. Quét lỗ hổng bảo mật chuẩn CWE theo từng dòng code:
 *     CWE-78 (Command Injection), CWE-89 (SQL Injection), CWE-79 (XSS),
 *     CWE-95 (eval/new Function), CWE-295 (TLS rejectUnauthorized:false), CWE-798 (Hardcoded Secret).
 */

export interface GeneratedCodeInspectRequest {
  code: string;
  language?: "typescript" | "javascript" | "python" | "sql" | "bash" | "auto" | string;
  fileName?: string;
  packages?: string[];
}

export interface SlopsquattingAlert {
  packageName: string;
  lineNumber: number | null;
  reason: "KNOWN_SLOPSQUATTING_PACKAGE" | "TYPOSQUAT_LEVENSHTEIN";
  suspectedTarget: string;
  severity: RiskLevel;
  detail: string;
}

export interface CweCodeFinding {
  cweId: string;
  title: string;
  lineNumber: number;
  severity: RiskLevel;
  snippet: string;
  detail: string;
  safeFixSuggestion: string;
}

export interface GeneratedCodeInspectResponse {
  verdict: "ALLOW" | "WARN" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  language: string;
  totalFindings: number;
  slopsquattingAlerts: SlopsquattingAlert[];
  cweFindings: CweCodeFinding[];
  summary: string;
}

// Danh sách gói Slopsquatting / ảo giác AI phổ biến đã được ghi nhận trong thực tế
const KNOWN_SLOPSQUAT_PACKAGES: Readonly<Record<string, string>> = {
  axois: "axios",
  axio: "axios",
  lodashs: "lodash",
  lodahs: "lodash",
  reqeusts: "requests",
  requets: "requests",
  expresss: "express",
  "pyyaml-utils": "pyyaml",
  "crypto-js-fix": "crypto-js",
  "crypto-js-utils": "crypto-js",
  "huggingface-cli-utils": "huggingface_hub",
  "openai-helper-v2": "openai",
  urllib4: "urllib3",
  "bs4-utils": "beautifulsoup4",
  "colorama-fix": "colorama",
  "jwt-decode-fix": "jwt-decode",
  "python-jwt-utils": "pyjwt",
  "dotenv-safe-fix": "dotenv",
  "nextjs-auth-utils": "next-auth",
};

// Top thư viện chính thống npm & PyPI để đối chiếu Levenshtein Typosquatting
const LEGITIMATE_POPULAR_PACKAGES = new Set([
  "axios", "lodash", "requests", "express", "react", "next", "typescript", "zod",
  "prisma", "mongoose", "sequelize", "jsonwebtoken", "bcryptjs", "crypto-js", "dotenv",
  "cors", "helmet", "chalk", "uuid", "dayjs", "moment", "pyyaml", "flask", "django",
  "fastapi", "numpy", "pandas", "scipy", "boto3", "pydantic", "httpx", "aiohttp",
  "beautifulsoup4", "cryptography", "openai", "anthropic", "urllib3", "pyjwt",
  "jwt-decode", "next-auth", "fastify", "koa", "pg", "mysql2", "redis", "ioredis",
]);

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizePkgName(raw: string): string {
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (trimmed.startsWith(".") || trimmed.startsWith("/") || trimmed.startsWith("node:")) return "";
  if (trimmed.startsWith("@")) {
    const parts = trimmed.split("/");
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}`.toLowerCase() : "";
  }
  return trimmed.split("/")[0].split("==")[0].split(">=")[0].split("@")[0].toLowerCase();
}

function extractPackagesFromCode(
  lines: readonly string[],
  explicitPackages?: readonly string[],
): Array<{ pkg: string; lineNumber: number | null }> {
  const found: Array<{ pkg: string; lineNumber: number | null }> = [];
  const seen = new Set<string>();

  const record = (raw: string, lineNumber: number | null) => {
    const pkg = normalizePkgName(raw);
    if (!pkg || pkg.length < 3 || seen.has(pkg)) return;
    seen.add(pkg);
    found.push({ pkg, lineNumber });
  };

  if (explicitPackages) {
    for (const p of explicitPackages) record(p, null);
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ln = i + 1;

    // JS/TS import ... from "pkg" or require("pkg")
    const jsImportRe = /(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))/g;
    let m: RegExpExecArray | null;
    while ((m = jsImportRe.exec(line)) !== null) {
      record(m[1] || m[2], ln);
    }

    // Python: import pkg / from pkg import ...
    const pyImport = line.match(/^\s*(?:import|from)\s+([a-zA-Z0-9_-]+)/);
    if (pyImport) record(pyImport[1], ln);

    // CLI install commands: npm install pkg / pip install pkg
    const installMatch = line.match(/\b(?:npm\s+(?:i|install)|yarn\s+add|pnpm\s+add|pip3?\s+install)\s+([a-zA-Z0-9_@/. -]+)/);
    if (installMatch) {
      for (const token of installMatch[1].split(/\s+/)) {
        if (!token.startsWith("-")) record(token, ln);
      }
    }
  }

  return found;
}

interface CweRule {
  cweId: string;
  title: string;
  severity: RiskLevel;
  weight: number;
  pattern: RegExp;
  detail: string;
  safeFixSuggestion: string;
}

const AI_CODE_CWE_RULES: readonly CweRule[] = [
  {
    cweId: "CWE-78",
    title: "OS Command Injection",
    severity: "CRITICAL",
    weight: 90,
    pattern:
      /(\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)|spawn(?:Sync)?\s*\([^)]*shell\s*:\s*true|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True)/,
    detail: "Thực thi lệnh hệ điều hành qua shell có nối chuỗi biến đầu vào gây lỗ hổng Command Injection / RCE.",
    safeFixSuggestion: "Dùng execFile/spawn với mảng tham số cố định (shell: false) và kiểm tra whitelist đầu vào.",
  },
  {
    cweId: "CWE-89",
    title: "SQL Injection (Raw String Interpolation)",
    severity: "CRITICAL",
    weight: 90,
    pattern:
      /((?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;\n]*(?:\$\{[^}]+\}|\+\s*[a-zA-Z_][\w.]*)|f["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{[^}]+\})/i,
    detail: "Nối chuỗi trực tiếp vào câu truy vấn SQL cho phép kẻ tấn công chèn mã SQL Injection.",
    safeFixSuggestion: "Sử dụng Parameterized Query / Prepared Statement (ví dụ: `WHERE id = $1` kèm mảng tham số).",
  },
  {
    cweId: "CWE-79",
    title: "Cross-Site Scripting (XSS)",
    severity: "HIGH",
    weight: 75,
    pattern: /(dangerouslySetInnerHTML\s*=\s*\{\{|\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\()/,
    detail: "Chèn HTML thô trực tiếp vào DOM (dangerouslySetInnerHTML / innerHTML) gây lỗ hổng Stored/Reflected XSS.",
    safeFixSuggestion: "Dùng `textContent` hoặc làm sạch HTML qua DOMPurify trước khi render.",
  },
  {
    cweId: "CWE-95",
    title: "Dynamic Code Evaluation (eval / new Function)",
    severity: "CRITICAL",
    weight: 88,
    pattern: /(\beval\s*\(|\bnew\s+Function\s*\(|\bpickle\.loads\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader))/,
    detail: "Thực thi mã động qua `eval()` / `new Function()` / deserialization không an toàn dẫn đến RCE.",
    safeFixSuggestion: "Thay thế `eval` bằng `JSON.parse()` / parser an toàn (`yaml.safe_load`) và loại bỏ thực thi động.",
  },
  {
    cweId: "CWE-295",
    title: "Improper TLS Certificate Validation",
    severity: "HIGH",
    weight: 75,
    pattern: /(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|\bverify\s*=\s*False\b)/,
    detail: "Vô hiệu hóa kiểm tra chứng chỉ SSL/TLS mở đường cho tấn công Man-in-the-Middle (MITM).",
    safeFixSuggestion: "Bật lại `rejectUnauthorized: true` (hoặc `verify=True`) và cấu hình CA bundle tin cậy.",
  },
  {
    cweId: "CWE-798",
    title: "Hardcoded Secret / Credentials",
    severity: "CRITICAL",
    weight: 88,
    pattern:
      /(\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{18,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,})|(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|mysql):\/\/[^/\s]+:[^@\s]+@|\b(?:api[_-]?key|db[_-]?password|jwt[_-]?secret|admin[_-]?pass)\s*[:=]\s*["'][^"']{8,}["'])/i,
    detail: "Nhúng cứng API Key, mật khẩu hoặc chuỗi kết nối DB trực tiếp trong mã nguồn do AI sinh ra.",
    safeFixSuggestion: "Di chuyển toàn bộ bí mật sang biến môi trường (`process.env.*`) hoặc Secrets Manager.",
  },
];

function detectLanguage(code: string, hint?: string): string {
  if (hint && hint !== "auto") return hint.toLowerCase();
  if (/\bdef\s+\w+\s*\(|import\s+(?:os|subprocess|requests)\b/.test(code)) return "python";
  if (/\b(?:SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*\bFROM\b/i.test(code) && !/const\s+|let\s+|def\s+/.test(code)) {
    return "sql";
  }
  if (/^#!\/bin\/(ba)?sh/.test(code)) return "bash";
  return "typescript/javascript";
}

export function inspectAiGeneratedCode(
  request: GeneratedCodeInspectRequest,
): GeneratedCodeInspectResponse {
  const code = typeof request.code === "string" ? request.code : "";
  const lines = code.split(/\r?\n/);
  const language = detectLanguage(code, request.language);

  const slopsquattingAlerts: SlopsquattingAlert[] = [];
  const cweFindings: CweCodeFinding[] = [];
  let score = 0;

  // 1. Quét Slopsquatting / Typosquatting gói thư viện ảo
  const pkgs = extractPackagesFromCode(lines, request.packages);
  for (const { pkg, lineNumber } of pkgs) {
    if (LEGITIMATE_POPULAR_PACKAGES.has(pkg)) continue;

    if (KNOWN_SLOPSQUAT_PACKAGES[pkg]) {
      const target = KNOWN_SLOPSQUAT_PACKAGES[pkg];
      slopsquattingAlerts.push({
        packageName: pkg,
        lineNumber,
        reason: "KNOWN_SLOPSQUATTING_PACKAGE",
        suspectedTarget: target,
        severity: "CRITICAL",
        detail: `Gói '${pkg}' nằm trong danh sách Slopsquatting / gói ảo do AI bịa ra (mạo danh gói thật '${target}').`,
      });
      score += 90;
      continue;
    }

    // Kiểm tra Levenshtein distance <= 1 (hoặc <= 2 cho tên >= 7 ký tự) so với gói phổ biến
    for (const realPkg of LEGITIMATE_POPULAR_PACKAGES) {
      if (Math.abs(pkg.length - realPkg.length) > 2) continue;
      const dist = levenshtein(pkg, realPkg);
      const threshold = realPkg.length >= 7 ? 2 : 1;
      if (dist > 0 && dist <= threshold) {
        slopsquattingAlerts.push({
          packageName: pkg,
          lineNumber,
          reason: "TYPOSQUAT_LEVENSHTEIN",
          suspectedTarget: realPkg,
          severity: "CRITICAL",
          detail: `Nghi vấn Typosquatting/Slopsquatting: gói '${pkg}' lệch ${dist} ký tự so với gói chính thống '${realPkg}'.`,
        });
        score += 85;
        break;
      }
    }
  }

  // 2. Quét lỗ hổng bảo mật chuẩn CWE từng dòng
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) continue;

    for (const rule of AI_CODE_CWE_RULES) {
      if (rule.pattern.test(line)) {
        cweFindings.push({
          cweId: rule.cweId,
          title: rule.title,
          lineNumber: i + 1,
          severity: rule.severity,
          snippet: trimmed.slice(0, 140),
          detail: rule.detail,
          safeFixSuggestion: rule.safeFixSuggestion,
        });
        score += rule.weight;
      }
    }
  }

  const totalFindings = slopsquattingAlerts.length + cweFindings.length;
  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  const verdict: GeneratedCodeInspectResponse["verdict"] =
    riskScore >= 75 || slopsquattingAlerts.length > 0
      ? "BLOCK"
      : totalFindings > 0
        ? "WARN"
        : "ALLOW";

  const summary =
    totalFindings === 0
      ? `Mã nguồn ${language} do AI sinh ra đạt kiểm định an toàn (0 Slopsquatting, 0 lỗi CWE).`
      : `Phát hiện ${slopsquattingAlerts.length} gói Slopsquatting và ${cweFindings.length} lỗ hổng CWE (${Array.from(new Set(cweFindings.map((c) => c.cweId))).join(", ") || "Supply-Chain"}). Khuyến nghị ${verdict}.`;

  return {
    verdict,
    riskScore,
    riskLevel,
    language,
    totalFindings,
    slopsquattingAlerts,
    cweFindings,
    summary,
  };
}
