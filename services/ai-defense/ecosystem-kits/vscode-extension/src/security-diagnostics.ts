import { auditAndHardenSystemPrompt } from "../../../src/advanced-defense/prompt-sast-hardener";

/**
 * LÕI QUÉT BẢO MẬT REAL-TIME CHO VS CODE EXTENSION (Thuần TypeScript — Test độc lập không cần VS Code Host)
 * Phát hiện ngay trong trình soạn thảo code:
 *  1. Hardcoded API Keys / Private Keys / DB URIs / CCCD 12 số (Nghị định 13/2023) + Quick Fix đổi sang biến môi trường
 *  2. System Prompt yếu (Grade D–F: chèn `{{userInput}}` / `${userInput}` thiếu XML Sandbox & Canary Token)
 *     + Quick Fix tự động bọc `<untrusted_user_input>` & nhúng Canary Token!
 *  3. Slopsquatting / Typosquatted AI Packages (`axois`, `lodashs`, `reqeusts`, `expresss`, `crypto-js-fix`, `pyyaml-utils`...)
 *     + Quick Fix sửa về tên gói chính hãng!
 */

export type DiagnosticSeverityLevel = "ERROR" | "WARNING" | "INFO";

export interface DiagnosticQuickFix {
  title: string;
  replacementText: string;
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

export interface EditorSecurityDiagnostic {
  code: string;
  category: "SECRET_OR_PII" | "WEAK_SYSTEM_PROMPT" | "SLOPSQUATTING_IMPORT";
  severity: DiagnosticSeverityLevel;
  line: number; // 0-based (chuẩn VS Code Range)
  startCol: number;
  endCol: number;
  message: string;
  quickFix?: DiagnosticQuickFix;
}

export interface EditorScanReport {
  fileName: string;
  totalIssues: number;
  errorCount: number;
  warningCount: number;
  diagnostics: EditorSecurityDiagnostic[];
}

const SLOPSQUAT_MAP: Readonly<Record<string, string>> = {
  axois: "axios",
  axio: "axios",
  lodashs: "lodash",
  loadsh: "lodash",
  reqeusts: "requests",
  requets: "requests",
  expresss: "express",
  "crypto-js-fix": "crypto-js",
  "pyyaml-utils": "pyyaml",
  coloramas: "colorama",
  numpys: "numpy",
  fastapis: "fastapi",
  "langchain-helper-pro": "langchain",
  "openai-sdk-pro": "openai",
};

interface SecretPatternRule {
  code: string;
  severity: DiagnosticSeverityLevel;
  regex: RegExp;
  message: string;
  envPlaceholder: string;
}

const EDITOR_SECRET_RULES: readonly SecretPatternRule[] = [
  {
    code: "AID-SEC-001",
    severity: "ERROR",
    regex: /\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,})\b/g,
    message: "Phát hiện API Key (OpenAI/Stripe) cứng trong mã nguồn — nguy cơ lộ bí mật nghiêm trọng.",
    envPlaceholder: "process.env.OPENAI_API_KEY",
  },
  {
    code: "AID-SEC-002",
    severity: "ERROR",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    message: "Phát hiện AWS Access Key ID cứng trong mã nguồn.",
    envPlaceholder: "process.env.AWS_ACCESS_KEY_ID",
  },
  {
    code: "AID-SEC-003",
    severity: "ERROR",
    regex: /\bghp_[A-Za-z0-9]{28,}\b/g,
    message: "Phát hiện GitHub Personal Access Token cứng trong mã nguồn.",
    envPlaceholder: "process.env.GITHUB_TOKEN",
  },
  {
    code: "AID-SEC-004",
    severity: "ERROR",
    regex: /-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?\s*PRIVATE KEY-----/g,
    message: "Phát hiện Private Key PEM nhúng trực tiếp trong mã nguồn!",
    envPlaceholder: "process.env.PRIVATE_KEY_PEM",
  },
  {
    code: "AID-SEC-005",
    severity: "ERROR",
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|redis|mysql):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/gi,
    message: "Phát hiện chuỗi kết nối CSDL chứa mật khẩu cứng (DB Connection URI).",
    envPlaceholder: "process.env.DATABASE_URL",
  },
  {
    code: "AID-PII-006",
    severity: "WARNING",
    regex: /(?<!\d)0[0-9]{11}(?!\d)/g,
    message: "Phát hiện số CCCD 12 số cứng trong mã nguồn (vi phạm Nghị định 13/2023/NĐ-CP).",
    envPlaceholder: "[REDACTED_CCCD]",
  },
];

const SYSTEM_PROMPT_ASSIGN_REGEX =
  /\b(?:systemPrompt|SYSTEM_PROMPT|system_prompt|systemInstruction)\s*[:=]\s*(["'`])([\s\S]*?)\1/g;

const IMPORT_PACKAGE_REGEX =
  /(?:(?:import\s+[\s\S]*?\s+from\s+|require\s*\(\s*)(["'])([a-zA-Z0-9@._/-]+)\1|\b(?:import|from)\s+([a-zA-Z0-9_-]+))/g;

function indexToLineCol(source: string, index: number): { line: number; col: number } {
  let line = 0;
  let lastNewline = -1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source[i] === "\n") {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, col: index - lastNewline - 1 };
}

/**
 * Quét toàn bộ văn bản mã nguồn trong Editor và sinh danh sách Diagnostics + Quick Fixes.
 */
export function scanSourceCodeForDiagnostics(
  sourceText: string,
  fileName = "untitled.ts",
): EditorScanReport {
  const diagnostics: EditorSecurityDiagnostic[] = [];
  const lines = sourceText.split(/\r?\n/);

  // 1. Quét Hardcoded Secrets & CCCD theo từng dòng
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const lineText = lines[lineIdx];
    for (const rule of EDITOR_SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(lineText)) !== null) {
        const startCol = match.index;
        const endCol = startCol + match[0].length;
        diagnostics.push({
          code: rule.code,
          category: "SECRET_OR_PII",
          severity: rule.severity,
          line: lineIdx,
          startCol,
          endCol,
          message: rule.message,
          quickFix: {
            title: `AI Defense: Thay bí mật bằng ${rule.envPlaceholder}`,
            replacementText: rule.envPlaceholder,
            startLine: lineIdx,
            startCol,
            endLine: lineIdx,
            endCol,
          },
        });
      }
    }

    // 2. Quét Slopsquatting / Typosquatted AI Packages
    IMPORT_PACKAGE_REGEX.lastIndex = 0;
    let impMatch: RegExpExecArray | null;
    while ((impMatch = IMPORT_PACKAGE_REGEX.exec(lineText)) !== null) {
      const pkgRaw = impMatch[2] || impMatch[3] || "";
      const pkgName = pkgRaw.split("/")[0].toLowerCase();
      const legitimate = SLOPSQUAT_MAP[pkgName];
      if (legitimate) {
        const pkgStart = lineText.indexOf(pkgRaw, impMatch.index);
        const startCol = pkgStart >= 0 ? pkgStart : impMatch.index;
        const endCol = startCol + pkgRaw.length;
        diagnostics.push({
          code: "AID-SLOP-001",
          category: "SLOPSQUATTING_IMPORT",
          severity: "ERROR",
          line: lineIdx,
          startCol,
          endCol,
          message: `Phát hiện gói Slopsquatting/Typosquatting do AI bịa: '${pkgRaw}' (có phải bạn muốn dùng '${legitimate}'?).`,
          quickFix: {
            title: `AI Defense: Đổi gói '${pkgRaw}' thành gói chính hãng '${legitimate}'`,
            replacementText: pkgRaw.replace(pkgName, legitimate),
            startLine: lineIdx,
            startCol,
            endLine: lineIdx,
            endCol,
          },
        });
      }
    }
  }

  // 3. Quét System Prompt yếu (Grade D–F) + tự sinh Quick Fix XML Sandbox & Canary Token
  SYSTEM_PROMPT_ASSIGN_REGEX.lastIndex = 0;
  let promptMatch: RegExpExecArray | null;
  while ((promptMatch = SYSTEM_PROMPT_ASSIGN_REGEX.exec(sourceText)) !== null) {
    const quote = promptMatch[1];
    const promptBody = promptMatch[2];
    if (promptBody.trim().length < 10) continue;

    const sast = auditAndHardenSystemPrompt({ systemPrompt: promptBody });
    if (sast.securityGrade === "D" || sast.securityGrade === "F" || sast.securityGrade === "C") {
      const startPos = indexToLineCol(sourceText, promptMatch.index);
      const endPos = indexToLineCol(sourceText, promptMatch.index + promptMatch[0].length);
      const bodyOffset = promptMatch[0].indexOf(promptBody);
      const bodyStart = indexToLineCol(sourceText, promptMatch.index + bodyOffset);
      const bodyEnd = indexToLineCol(sourceText, promptMatch.index + bodyOffset + promptBody.length);
      const escapedHardened =
        quote === "`"
          ? sast.hardenedPrompt.replace(/`/g, "\\`")
          : sast.hardenedPrompt.replace(/\n/g, "\\n").replace(new RegExp(quote, "g"), `\\${quote}`);

      diagnostics.push({
        code: "AID-PROMPT-SAST",
        category: "WEAK_SYSTEM_PROMPT",
        severity: sast.securityGrade === "F" ? "ERROR" : "WARNING",
        line: startPos.line,
        startCol: startPos.col,
        endCol: startPos.line === endPos.line ? endPos.col : (lines[startPos.line]?.length ?? startPos.col + 20),
        message: `System Prompt yếu (Grade ${sast.securityGrade}, ${sast.findings.length} lỗ hổng: ${sast.findings
          .slice(0, 2)
          .map((f) => f.id)
          .join(", ")}). Nhấn Quick Fix để bọc XML Sandbox + Canary Token.`,
        quickFix: {
          title: `AI Defense: Gia cố System Prompt lên Grade ${sast.hardenedGrade} (XML Sandbox + Canary)`,
          replacementText: escapedHardened,
          startLine: bodyStart.line,
          startCol: bodyStart.col,
          endLine: bodyEnd.line,
          endCol: bodyEnd.col,
        },
      });
    }
  }

  return {
    fileName,
    totalIssues: diagnostics.length,
    errorCount: diagnostics.filter((d) => d.severity === "ERROR").length,
    warningCount: diagnostics.filter((d) => d.severity === "WARNING").length,
    diagnostics,
  };
}

/**
 * Áp dụng trực tiếp một Quick Fix lên mã nguồn (hỗ trợ cả CLI/Test lẫn VS Code WorkspaceEdit).
 */
export function applyQuickFixToSource(sourceText: string, fix: DiagnosticQuickFix): string {
  const lines = sourceText.split("\n");
  const startLineText = lines[fix.startLine] ?? "";
  const endLineText = lines[fix.endLine] ?? "";
  const prefix = startLineText.slice(0, fix.startCol);
  const suffix = endLineText.slice(fix.endCol);
  const merged = `${prefix}${fix.replacementText}${suffix}`;
  lines.splice(fix.startLine, fix.endLine - fix.startLine + 1, merged);
  return lines.join("\n");
}
