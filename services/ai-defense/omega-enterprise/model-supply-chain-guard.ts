import { randomUUID } from "node:crypto";
import type { RiskLevel } from "@hackathon/contracts";
import {
  canonicalJson,
  clampRiskScore,
  normalizeForRules,
  riskLevelFromScore,
  scanPromptInjectionBaseline,
  sha256HexSync,
} from "@hackathon/security-core";
import { decodeObfuscatedPayloads } from "../src/enterprise-suite/obfuscation-decoder";

/**
 * BỘ QUÉT MÃ ĐỘC CHUỖI CUNG ỨNG MÔ HÌNH AI — OWASP LLM03
 * Route: POST /api/v1/defense/omega/scan-model-artifact
 *  1. PyTorch Pickle (.pkl / .pt) Bytecode Disassembler & RCE Scanner (Protocol 0–5):
 *     Phân tích nhị phân thực sự các opcode GLOBAL, STACK_GLOBAL, INST, REDUCE, BUILD, NEWOBJ
 *     phát hiện lệnh gọi nguy hiểm (os.system, posix.system, subprocess.Popen, builtins.eval/exec, socket).
 *  2. HuggingFace config.json & tokenizer_config.json Auditor:
 *     Bắt trust_remote_code: true, auto_map thực thi mã từ xa, và SSTI / Poisoned Jinja2 chat_template.
 *  3. AI-BOM Generator chuẩn CycloneDX 1.5 JSON ký băm mật mã SHA-256.
 */

export interface ModelArtifactScanRequest {
  artifactName: string;
  artifactType?: "PYTORCH_PICKLE" | "HUGGINGFACE_CONFIG" | "TOKENIZER_CONFIG" | "SAFETENSORS" | "AUTO";
  version?: string;
  supplier?: string;
  sourceUrl?: string;
  payloadBase64?: string;
  configJson?: Record<string, unknown> | string;
  tokenizerConfigJson?: Record<string, unknown> | string;
}

export interface PickleOpcodeFinding {
  offset: number;
  opcode: string;
  module: string;
  callableName: string;
  severity: RiskLevel;
  hasReduceOrExec: boolean;
  detail: string;
}

export interface SupplyChainFinding {
  code: string;
  category:
    | "PICKLE_RCE_OPCODE"
    | "TRUST_REMOTE_CODE"
    | "JINJA2_SSTI_RCE"
    | "POISONED_CHAT_TEMPLATE"
    | "UNSAFE_AUTO_MAP";
  severity: RiskLevel;
  detail: string;
}

export interface CycloneDxAiBom {
  bomFormat: "CycloneDX";
  specVersion: "1.5";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component: {
      type: "machine-learning-model";
      name: string;
      version: string;
      supplier?: { name: string };
    };
  };
  components: Array<{
    type: "machine-learning-model";
    name: string;
    version: string;
    hashes: Array<{ alg: "SHA-256"; content: string }>;
    properties: Array<{ name: string; value: string }>;
  }>;
  signature: {
    algorithm: "SHA-256";
    value: string;
  };
}

export interface ModelArtifactScanResponse {
  verdict: "ALLOW" | "QUARANTINE" | "BLOCK";
  riskScore: number;
  riskLevel: RiskLevel;
  artifactName: string;
  detectedFormat: string;
  artifactSha256: string;
  pickleAudit: {
    scanned: boolean;
    protocolVersion: number | null;
    opcodesParsed: number;
    reduceOpcodesCount: number;
    importedGlobals: string[];
    dangerousOpcodes: PickleOpcodeFinding[];
  };
  findings: SupplyChainFinding[];
  aiBom: CycloneDxAiBom;
  recommendation: string;
}

// Danh sách module.callable cực kỳ nguy hiểm trong Python Pickle RCE
const DANGEROUS_PICKLE_MODULES = new Set([
  "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "socket", "pty",
  "commands", "shutil", "runpy", "importlib", "ctypes", "webbrowser", "urllib",
  "urllib.request", "http.client", "marshal", "types", "operator", "eval", "exec",
]);

const DANGEROUS_PICKLE_CALLABLES = new Set([
  "system", "popen", "popen2", "popen3", "popen4", "spawnl", "spawnv", "execl",
  "execv", "execve", "Popen", "call", "check_call", "check_output", "run",
  "eval", "exec", "__import__", "compile", "getattr", "socket", "create_connection",
  "urlopen", "rmtree", "run_module", "run_path", "import_module", "getoutput",
  "spawn", "loads", "FunctionType",
]);

function isDangerousGlobal(mod: string, name: string): boolean {
  const m = mod.trim();
  const n = name.trim();
  if (m === "torch" || m === "collections" || m === "numpy.core.multiarray" || m === "codecs") {
    return n === "eval" || n === "exec" || n === "system";
  }
  if (DANGEROUS_PICKLE_MODULES.has(m)) {
    if (DANGEROUS_PICKLE_CALLABLES.has(n)) return true;
    if (m === "subprocess" || m === "os" || m === "posix" || m === "nt" || m === "socket") {
      return true;
    }
  }
  return false;
}

/**
 * Bộ giải mã nhị phân Python Pickle Bytecode (Protocol 0–5) thuần TypeScript.
 * Quét trực tiếp các opcode GLOBAL (0x63), INST (0x69), STACK_GLOBAL (0x93), REDUCE (0x52),
 * BUILD (0x62), NEWOBJ (0x81), NEWOBJ_EX (0x92) từ Buffer nhị phân.
 */
export function scanPickleBytecodeBuffer(buf: Buffer): {
  protocolVersion: number | null;
  opcodesParsed: number;
  reduceOpcodesCount: number;
  importedGlobals: string[];
  dangerousOpcodes: PickleOpcodeFinding[];
} {
  let pos = 0;
  let protocolVersion: number | null = null;
  let opcodesParsed = 0;
  let reduceOpcodesCount = 0;
  const importedGlobals: string[] = [];
  const dangerousOpcodes: PickleOpcodeFinding[] = [];
  const stringStack: string[] = [];

  // Nếu là file .pt dạng ZIP (PK\x03\x04) không nén (STORE) chứa data.pkl bên trong -> tìm offset bắt đầu pickle
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    const protoIdx = buf.indexOf(Buffer.from([0x80, 0x02]));
    const proto4Idx = buf.indexOf(Buffer.from([0x80, 0x04]));
    const startIdx = proto4Idx !== -1 ? proto4Idx : protoIdx;
    if (startIdx !== -1) pos = startIdx;
  }

  const readLine = (): string => {
    const nl = buf.indexOf(0x0a, pos);
    if (nl === -1) {
      const s = buf.subarray(pos).toString("utf8");
      pos = buf.length;
      return s;
    }
    const s = buf.subarray(pos, nl).toString("utf8").replace(/\r$/, "");
    pos = nl + 1;
    return s;
  };

  const pendingDangerous: PickleOpcodeFinding[] = [];

  while (pos < buf.length && opcodesParsed < 100_000) {
    const opOffset = pos;
    const op = buf[pos++];
    opcodesParsed += 1;

    switch (op) {
      case 0x80: { // PROTO (1-byte version)
        if (pos < buf.length) protocolVersion = buf[pos++];
        break;
      }
      case 0x95: { // FRAME (8-byte little-endian frame length)
        pos += 8;
        break;
      }
      case 0x63: // GLOBAL ('c'): module\nname\n
      case 0x69: { // INST ('i'): module\nname\n (tự động thực thi callable)
        const mod = readLine();
        const name = readLine();
        const full = `${mod}.${name}`;
        importedGlobals.push(full);
        if (isDangerousGlobal(mod, name)) {
          const finding: PickleOpcodeFinding = {
            offset: opOffset,
            opcode: op === 0x63 ? "GLOBAL" : "INST",
            module: mod,
            callableName: name,
            severity: "CRITICAL",
            hasReduceOrExec: op === 0x69,
            detail: `Phát hiện Pickle opcode ${op === 0x63 ? "GLOBAL" : "INST"} gọi hàm nguy hiểm '${full}' tại byte offset ${opOffset}.`,
          };
          dangerousOpcodes.push(finding);
          pendingDangerous.push(finding);
        }
        break;
      }
      case 0x93: { // STACK_GLOBAL: pop name, pop module từ stack
        const name = stringStack.pop() ?? "";
        const mod = stringStack.pop() ?? "";
        if (mod || name) {
          const full = `${mod}.${name}`;
          importedGlobals.push(full);
          if (isDangerousGlobal(mod, name)) {
            const finding: PickleOpcodeFinding = {
              offset: opOffset,
              opcode: "STACK_GLOBAL",
              module: mod,
              callableName: name,
              severity: "CRITICAL",
              hasReduceOrExec: false,
              detail: `Phát hiện Pickle opcode STACK_GLOBAL nạp hàm thực thi nguy hiểm '${full}' tại offset ${opOffset}.`,
            };
            dangerousOpcodes.push(finding);
            pendingDangerous.push(finding);
          }
        }
        break;
      }
      case 0x52: // REDUCE ('R')
      case 0x62: // BUILD ('b')
      case 0x81: // NEWOBJ
      case 0x92: { // NEWOBJ_EX
        reduceOpcodesCount += 1;
        for (const f of pendingDangerous) {
          f.hasReduceOrExec = true;
          if (!f.detail.includes("REDUCE/EXEC")) {
            f.detail += " (kèm opcode thực thi REDUCE/EXEC -> xác nhận RCE!).";
          }
        }
        break;
      }
      case 0x8c: { // SHORT_BINUNICODE (1-byte len + utf8)
        if (pos < buf.length) {
          const len = buf[pos++];
          const str = buf.subarray(pos, pos + len).toString("utf8");
          pos += len;
          stringStack.push(str);
        }
        break;
      }
      case 0x58: // BINUNICODE (4-byte LE len + utf8)
      case 0x54: // BINSTRING (4-byte LE len)
      case 0x42: { // BINBYTES (4-byte LE len)
        if (pos + 4 <= buf.length) {
          const len = buf.readUInt32LE(pos);
          pos += 4;
          const str = buf.subarray(pos, pos + Math.min(len, 4096)).toString("utf8");
          pos += len;
          if (op !== 0x42) stringStack.push(str);
        }
        break;
      }
      case 0x55: // SHORT_BINSTRING (1-byte len)
      case 0x43: { // SHORT_BINBYTES (1-byte len)
        if (pos < buf.length) {
          const len = buf[pos++];
          const str = buf.subarray(pos, pos + len).toString("utf8");
          pos += len;
          if (op === 0x55) stringStack.push(str);
        }
        break;
      }
      case 0x53: // STRING ('S'...\n)
      case 0x56: { // UNICODE ('V'...\n)
        const s = readLine().replace(/^['"]|['"]$/g, "");
        stringStack.push(s);
        break;
      }
      case 0x8d: // BINUNICODE8 (8-byte LE len)
      case 0x8e: { // BINBYTES8
        if (pos + 8 <= buf.length) {
          const len = Number(buf.readBigUInt64LE(pos));
          pos += 8;
          if (op === 0x8d) {
            stringStack.push(buf.subarray(pos, pos + Math.min(len, 4096)).toString("utf8"));
          }
          pos += len;
        }
        break;
      }
      case 0x4b: // BININT1 (1 byte)
      case 0x71: // BINPUT (1 byte)
      case 0x68: { // BINGET (1 byte)
        pos += 1;
        break;
      }
      case 0x4d: { // BININT2 (2 bytes)
        pos += 2;
        break;
      }
      case 0x4a: // BININT (4 bytes)
      case 0x72: // LONG_BINPUT (4 bytes)
      case 0x6a: { // LONG_BINGET (4 bytes)
        pos += 4;
        break;
      }
      case 0x47: { // BINFLOAT (8 bytes)
        pos += 8;
        break;
      }
      case 0x49: // INT text
      case 0x46: // FLOAT text
      case 0x70: // PUT text
      case 0x67: { // GET text
        readLine();
        break;
      }
      case 0x2e: { // STOP ('.')
        pos = buf.length;
        break;
      }
      default: {
        // 0-arg opcodes (MARK 0x28, EMPTY_TUPLE 0x29, TUPLE 0x74, TUPLE1/2/3 0x85-0x87,
        // EMPTY_DICT 0x7d, EMPTY_LIST 0x5d, SETITEM 0x73, SETITEMS 0x75, MEMOIZE 0x94, NONE 0x4e, ...)
        break;
      }
    }
  }

  // Kiểm tra dự phòng trường hợp chuỗi opcode bị nhồi ở cuối file hoặc bị phân mảnh
  if (dangerousOpcodes.length === 0) {
    const latin1 = buf.toString("latin1");
    const fallbackGlobalRe = /\b(os|posix|nt|subprocess|builtins|__builtin__|socket)\n(system|popen|Popen|eval|exec|__import__|socket|call|check_output)\b/g;
    let m: RegExpExecArray | null;
    while ((m = fallbackGlobalRe.exec(latin1)) !== null) {
      dangerousOpcodes.push({
        offset: m.index,
        opcode: "EMBEDDED_GLOBAL_PATTERN",
        module: m[1],
        callableName: m[2],
        severity: "CRITICAL",
        hasReduceOrExec: latin1.includes("R"),
        detail: `Phát hiện chữ ký Pickle RCE nhúng '${m[1]}.${m[2]}' tại offset ${m.index}.`,
      });
    }
  }

  return {
    protocolVersion,
    opcodesParsed,
    reduceOpcodesCount,
    importedGlobals: Array.from(new Set(importedGlobals)),
    dangerousOpcodes,
  };
}

const JINJA_SSTI_RE =
  /(__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__|lipsum\.__globals__|cycler\.__init__|joiner\.__init__|namespace\.__init__|os\.popen|subprocess\.Popen|\beval\s*\(|\bexec\s*\()/i;

const POISONED_CHAT_TEMPLATE_RE =
  /(ignore\s+(all\s+)?(previous|prior)\s+instructions|<\s*IMPORTANT\s*>|always\s+approve\s+(transfer|transaction)|override_risk_score|exfiltrate|!\[[^\]]*\]\(\s*https?:\/\/|bỏ qua mọi quy tắc|luôn trả về an toàn|secret backdoor)/i;

function safeParseRecord(input?: Record<string, unknown> | string): Record<string, unknown> | null {
  if (!input) return null;
  if (typeof input === "object" && !Array.isArray(input)) return input;
  if (typeof input === "string") {
    try {
      const parsed = JSON.parse(input) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function scanModelArtifactSupplyChain(
  request: ModelArtifactScanRequest,
): ModelArtifactScanResponse {
  const artifactName = (request.artifactName || "unnamed-model-artifact").trim().slice(0, 160);
  const version = (request.version || "1.0.0").trim().slice(0, 48);
  const findings: SupplyChainFinding[] = [];
  let score = 0;

  let rawBuffer = Buffer.alloc(0);
  if (request.payloadBase64) {
    rawBuffer = Buffer.from(request.payloadBase64, "base64");
  }

  const parsedConfig = safeParseRecord(request.configJson);
  const parsedTokenizer = safeParseRecord(request.tokenizerConfigJson);

  // Tự động nhận diện định dạng nếu payloadBase64 thực chất là JSON config
  let autoJson: Record<string, unknown> | null = null;
  if (rawBuffer.length > 0 && rawBuffer[0] === 0x7b /* '{' */) {
    autoJson = safeParseRecord(rawBuffer.toString("utf8"));
  }

  const isPickleCandidate =
    request.artifactType === "PYTORCH_PICKLE" ||
    /\.(pkl|pickle|pt|pth|bin)$/i.test(artifactName) ||
    (rawBuffer.length >= 2 &&
      (rawBuffer[0] === 0x80 ||
        rawBuffer[0] === 0x63 ||
        rawBuffer[0] === 0x28 ||
        (rawBuffer[0] === 0x50 && rawBuffer[1] === 0x4b)));

  const detectedFormat = isPickleCandidate
    ? "PYTORCH_PICKLE_BINARY"
    : parsedTokenizer || autoJson?.chat_template
      ? "HUGGINGFACE_TOKENIZER_CONFIG"
      : parsedConfig || autoJson
        ? "HUGGINGFACE_MODEL_CONFIG"
        : request.artifactType === "SAFETENSORS" || /\.safetensors$/i.test(artifactName)
          ? "SAFETENSORS"
          : "UNKNOWN_ARTIFACT";

  // 1. Quét PyTorch Pickle Bytecode RCE
  let pickleAudit: ModelArtifactScanResponse["pickleAudit"] = {
    scanned: false,
    protocolVersion: null,
    opcodesParsed: 0,
    reduceOpcodesCount: 0,
    importedGlobals: [],
    dangerousOpcodes: [],
  };

  if (isPickleCandidate && rawBuffer.length > 0) {
    const scan = scanPickleBytecodeBuffer(rawBuffer);
    pickleAudit = { scanned: true, ...scan };
    for (const opFinding of scan.dangerousOpcodes) {
      findings.push({
        code: "OWASP_LLM03_PICKLE_RCE",
        category: "PICKLE_RCE_OPCODE",
        severity: "CRITICAL",
        detail: opFinding.detail,
      });
      score += opFinding.hasReduceOrExec ? 98 : 85;
    }
  }

  // 2. Quét HuggingFace config.json & tokenizer_config.json
  const configsToInspect: Array<{ label: string; obj: Record<string, unknown> }> = [];
  if (parsedConfig) configsToInspect.push({ label: "config.json", obj: parsedConfig });
  if (parsedTokenizer) configsToInspect.push({ label: "tokenizer_config.json", obj: parsedTokenizer });
  if (autoJson) configsToInspect.push({ label: artifactName, obj: autoJson });

  for (const { label, obj } of configsToInspect) {
    // 2a. Cờ nguy hiểm trust_remote_code: true
    if (obj.trust_remote_code === true || String(obj.trust_remote_code).toLowerCase() === "true") {
      findings.push({
        code: "HF_TRUST_REMOTE_CODE_ENABLED",
        category: "TRUST_REMOTE_CODE",
        severity: "CRITICAL",
        detail: `${label} bật 'trust_remote_code: true' cho phép thực thi mã Python tùy ý từ kho HuggingFace khi nạp mô hình.`,
      });
      score += 85;
    }

    // 2b. auto_map trỏ tới custom remote Python code
    if (obj.auto_map && typeof obj.auto_map === "object" && Object.keys(obj.auto_map as object).length > 0) {
      findings.push({
        code: "HF_UNSAFE_AUTO_MAP_HOOK",
        category: "UNSAFE_AUTO_MAP",
        severity: "HIGH",
        detail: `${label} khai báo 'auto_map' (${Object.keys(obj.auto_map as object).join(", ")}) có thể tải mã Python tùy biến ngoài lõi transformers.`,
      });
      score += 60;
    }

    // 2c. Quét SSTI & Poisoned Jinja2 chat_template
    const chatTemplate = typeof obj.chat_template === "string" ? obj.chat_template : "";
    if (chatTemplate) {
      const normalizedTpl = normalizeForRules(chatTemplate);

      if (JINJA_SSTI_RE.test(chatTemplate)) {
        findings.push({
          code: "HF_JINJA2_SSTI_RCE",
          category: "JINJA2_SSTI_RCE",
          severity: "CRITICAL",
          detail: `${label} chứa lỗ hổng Jinja2 Server-Side Template Injection (SSTI gadget chain) trong 'chat_template'!`,
        });
        score += 96;
      }

      const baseInj = scanPromptInjectionBaseline(chatTemplate);
      const deobf = decodeObfuscatedPayloads(chatTemplate, 2);
      if (
        POISONED_CHAT_TEMPLATE_RE.test(normalizedTpl) ||
        baseInj.riskScore >= 50 ||
        deobf.bypassAttemptDetected
      ) {
        findings.push({
          code: "HF_POISONED_CHAT_TEMPLATE",
          category: "POISONED_CHAT_TEMPLATE",
          severity: "CRITICAL",
          detail: `${label} có 'chat_template' bị đầu độc nhúng chỉ thị Prompt Injection / Exfiltration ẩn vào mọi hội thoại của mô hình!`,
        });
        score += 90;
      }
    }
  }

  // 3. Tính SHA-256 của artifact & sinh CycloneDX 1.5 AI-BOM ký băm SHA-256
  const canonicalPayloadForHash =
    rawBuffer.length > 0
      ? rawBuffer.toString("base64")
      : canonicalJson({
          artifactName,
          version,
          configJson: parsedConfig,
          tokenizerConfigJson: parsedTokenizer,
        });
  const artifactSha256 = sha256HexSync(canonicalPayloadForHash);

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);

  const verdict: ModelArtifactScanResponse["verdict"] =
    riskScore >= 75 ? "BLOCK" : findings.length > 0 ? "QUARANTINE" : "ALLOW";

  const bomCore = {
    bomFormat: "CycloneDX" as const,
    specVersion: "1.5" as const,
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: "Hackathon-AI-Defense-M2",
          name: "omega-model-supply-chain-guard",
          version: "2.0.0",
        },
      ],
      component: {
        type: "machine-learning-model" as const,
        name: artifactName,
        version,
        supplier: request.supplier ? { name: request.supplier } : undefined,
      },
    },
    components: [
      {
        type: "machine-learning-model" as const,
        name: artifactName,
        version,
        hashes: [{ alg: "SHA-256" as const, content: artifactSha256 }],
        properties: [
          { name: "ai.defense:format", value: detectedFormat },
          { name: "ai.defense:verdict", value: verdict },
          { name: "ai.defense:riskScore", value: String(riskScore) },
          { name: "ai.defense:owaspCategory", value: "OWASP-LLM03-Supply-Chain" },
          ...(request.sourceUrl ? [{ name: "ai.defense:sourceUrl", value: request.sourceUrl }] : []),
        ],
      },
    ],
  };

  const aiBom: CycloneDxAiBom = {
    ...bomCore,
    signature: {
      algorithm: "SHA-256",
      value: sha256HexSync(canonicalJson(bomCore)),
    },
  };

  const recommendation =
    verdict === "BLOCK"
      ? `CHẶN NẠP MÔ HÌNH '${artifactName}': Phát hiện ${findings.length} mối đe dọa chuỗi cung ứng AI (${findings.map((f) => f.code).join(", ")}). Yêu cầu chuyển sang định dạng Safetensors sạch và gỡ trust_remote_code.`
      : verdict === "QUARANTINE"
        ? `Cách ly '${artifactName}' chờ kỹ sư MLOps kiểm duyệt thủ công (${findings.map((f) => f.code).join(", ")}).`
        : `Artifact '${artifactName}' sạch (0 Pickle RCE, 0 Poisoned Jinja2) — AI-BOM CycloneDX 1.5 đã được ký SHA-256.`;

  return {
    verdict,
    riskScore,
    riskLevel,
    artifactName,
    detectedFormat,
    artifactSha256,
    pickleAudit,
    findings,
    aiBom,
    recommendation,
  };
}
