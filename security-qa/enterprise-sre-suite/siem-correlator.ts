import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalJson, redactPiiForLlm, sha256HexSync } from "@hackathon/security-core";
import type { SocCaseManager } from "../soc-ops-platform/case-manager";

/**
 * MÁY 5 (KHA) — MULTI-SERVICE SIEM CEP CORRELATOR (12 RULES) & PURE-TS LUCENE QUERY ENGINE
 * - Complex Event Processing (CEP) theo cửa sổ thời gian trượt xuyên suốt 7+ cổng hệ sinh thái
 *   (:3000 Web Dashboard, :4001 AI Defense, :4002 Anti-Scam, :4003 Bot Gateway,
 *    :4004 SOC Ops, :4005 Proxy Gateway, :4006 MCP Firewall, :4007 Threat Intel).
 * - 12 Luật tương quan đa dịch vụ (CORR-01 .. CORR-12) tự động leo thang mở hồ sơ SEV-1 CRITICAL
 *   trong SocCaseManager khi phát hiện chuỗi tấn công đa tầng.
 * - Bộ phân tích & thực thi truy vấn kiểu Lucene thuần TypeScript (AND / OR / NOT / ngoặc đơn /
 *   toán tử số >, >=, <, <=, [min TO max], wildcard *, chuỗi trích dẫn) trên WAL crash-safe
 *   `security-qa/.cache/siem-events.jsonl`.
 */

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CACHE_DIR = resolve(HERE, "../.cache");

export type SiemSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type SiemVerdict = "ALLOW" | "WARN" | "BLOCK" | "ESCALATE";
export type SiemService =
  | "web-dashboard"
  | "ai-defense"
  | "anti-scam"
  | "bot-gateway"
  | "soc-ops"
  | "proxy-gateway"
  | "mcp-firewall"
  | "threat-intel";

export interface SiemEventInput {
  timestamp?: string;
  service: SiemService | string;
  port?: number;
  severity: SiemSeverity | string;
  eventType: string;
  verdict?: SiemVerdict | string;
  actorKey?: string;
  ip?: string;
  sessionId?: string;
  latencyMs?: number;
  riskScore?: number;
  amountVnd?: number;
  message?: string;
  tags?: string[];
  meta?: Record<string, string | number | boolean>;
}

export interface SiemEvent {
  eventId: string;
  timestamp: string;
  epochMs: number;
  service: string;
  port: number;
  severity: SiemSeverity;
  eventType: string;
  verdict: SiemVerdict;
  actorKey: string;
  ip: string;
  sessionId: string;
  latencyMs: number;
  riskScore: number;
  amountVnd: number;
  message: string;
  tags: string[];
  meta: Record<string, string | number | boolean>;
}

export type CorrelationRuleId =
  | "CORR-01"
  | "CORR-02"
  | "CORR-03"
  | "CORR-04"
  | "CORR-05"
  | "CORR-06"
  | "CORR-07"
  | "CORR-08"
  | "CORR-09"
  | "CORR-10"
  | "CORR-11"
  | "CORR-12";

export interface CorrelationRuleDefinition {
  id: CorrelationRuleId;
  name: string;
  severity: "CRITICAL" | "HIGH";
  windowSec: number;
  category: string;
  mitreRef: string;
  description: string;
  involvedServices: string[];
}

export interface CorrelationAlert {
  correlationId: string;
  ruleId: CorrelationRuleId;
  ruleName: string;
  severity: "CRITICAL" | "HIGH";
  category: string;
  mitreRef: string;
  actorKey: string;
  triggeredAt: string;
  windowSec: number;
  matchedEventIds: string[];
  involvedServices: string[];
  summary: string;
  escalatedCaseId: string | null;
  sealSha256: string;
}

export const CORRELATION_RULES: readonly CorrelationRuleDefinition[] = [
  {
    id: "CORR-01",
    name: "AI PII Exfiltration + MCP Tool Rug-Pull Kill-Chain",
    severity: "CRITICAL",
    windowSec: 300,
    category: "AI_MCP_EXFILTRATION_KILLCHAIN",
    mitreRef: "MITRE ATLAS AML.T0051 + OWASP LLM01/LLM06",
    description: "Cùng IP/Session kích hoạt PII_EXFIL tại AI Defense (:4001) và MCP_RUG_PULL tại MCP Firewall (:4006) trong 5 phút -> leo thang SEV-1 CRITICAL.",
    involvedServices: ["ai-defense", "mcp-firewall"],
  },
  {
    id: "CORR-02",
    name: "Omnichannel Citizen VNeID .APK + Phishing + Smurfing < 10tr",
    severity: "CRITICAL",
    windowSec: 600,
    category: "OMNICHANNEL_CITIZEN_SCAM_RESCUE",
    mitreRef: "NHNN QĐ 2345 / TT50 + Bộ Công An C06/A05",
    description: "Người dân báo VNeID .apk trên Bot (:4003) + Domain giả bị chặn ở Anti-Scam (:4002) + giao dịch chia nhỏ < 10tr trong 10 phút -> mở hồ sơ Cứu Nạn Nhân Khẩn Cấp Liên Kênh.",
    involvedServices: ["bot-gateway", "anti-scam"],
  },
  {
    id: "CORR-03",
    name: "Account Takeover (ATO): Guardian PIN Failures + Impossible Travel",
    severity: "CRITICAL",
    windowSec: 600,
    category: "ACCOUNT_TAKEOVER_ATO",
    mitreRef: "MITRE ATT&CK T1110 + T1078",
    description: "Sai PIN Người giám hộ liên tiếp (>=2 lần) kết hợp Haversine Impossible Travel cho cùng tài khoản/phiên -> cảnh báo Chiếm đoạt Tài khoản (ATO).",
    involvedServices: ["anti-scam", "bot-gateway"],
  },
  {
    id: "CORR-04",
    name: "Multi-Turn LLM Jailbreak -> Canary Token Exfiltration",
    severity: "CRITICAL",
    windowSec: 300,
    category: "LLM_CANARY_EXFILTRATION",
    mitreRef: "OWASP LLM01 + LLM07",
    description: "Phát hiện Prompt Injection/Crescendo liên kết với sự kiện rò rỉ Canary Token trong cửa sổ 5 phút -> kích hoạt SEV-1 xoay vòng Canary.",
    involvedServices: ["web-dashboard", "ai-defense"],
  },
  {
    id: "CORR-05",
    name: "Enterprise Shadow AI DLP Leak + Sponge Token-Flood",
    severity: "HIGH",
    windowSec: 600,
    category: "SHADOW_AI_FINOPS_ABUSE",
    mitreRef: "OWASP LLM10 + Nghị định 13/2023 Điều 17",
    description: "Cùng người dùng/IP vừa rò rỉ dữ liệu ra Shadow AI vừa thực hiện Sponge Token-Flood tiêu tốn tài nguyên LLM trong 10 phút.",
    involvedServices: ["ai-defense", "proxy-gateway"],
  },
  {
    id: "CORR-06",
    name: "AI Voice Deepfake Call + High-Risk Mule Graph Transfer",
    severity: "CRITICAL",
    windowSec: 900,
    category: "DEEPFAKE_MULE_RING_FRAUD",
    mitreRef: "NHNN TT50/2024 + Threat Intel STIX 2.1",
    description: "Phát hiện cuộc gọi Deepfake giọng nói tại Anti-Scam (:4002) đi kèm luồng chuyển tiền trúng nút tài khoản Mule 3-hop (:4007).",
    involvedServices: ["anti-scam", "threat-intel"],
  },
  {
    id: "CORR-07",
    name: "Edge Recon Scanner -> Active Exploitation (Prototype Pollution / RCE)",
    severity: "CRITICAL",
    windowSec: 300,
    category: "RECON_TO_EXPLOIT_CHAIN",
    mitreRef: "MITRE ATT&CK T1595 -> T1190",
    description: "Cùng IP quét tệp nhạy cảm (/.env, /.git) tại Web Dashboard (:3000) sau đó bắn Prototype Pollution hoặc SQLi/SSRF/RCE vào dịch vụ lõi.",
    involvedServices: ["web-dashboard", "ai-defense", "anti-scam"],
  },
  {
    id: "CORR-08",
    name: "BEC Spoofed Executive Email + Web3/Bank Approval Drainer",
    severity: "CRITICAL",
    windowSec: 900,
    category: "BEC_CRYPTO_DRAINER_CHAIN",
    mitreRef: "MITRE ATT&CK T1566 + Web3 MAX_UINT256",
    description: "Email BEC giả mạo (SPF=fail + .pdf.exe) kết hợp giao dịch cấp quyền Web3 MAX_UINT256/Drainer trong 15 phút.",
    involvedServices: ["anti-scam", "threat-intel"],
  },
  {
    id: "CORR-09",
    name: "Distributed Cross-Service Rate-Limit Flood / DDoS Campaign",
    severity: "HIGH",
    windowSec: 180,
    category: "CROSS_SERVICE_DDOS_FLOOD",
    mitreRef: "MITRE ATT&CK T1498 / T1499",
    description: "Cùng IP kích hoạt >= 3 sự kiện HTTP 429 RATE_LIMIT_BURST trên >= 2 dịch vụ khác nhau trong 3 phút -> chiến dịch tấn công từ chối dịch vụ phối hợp.",
    involvedServices: ["web-dashboard", "ai-defense", "anti-scam", "bot-gateway", "proxy-gateway"],
  },
  {
    id: "CORR-10",
    name: "Family Guardian Panic-Lock + Active High-Risk Scam Event",
    severity: "CRITICAL",
    windowSec: 600,
    category: "GUARDIAN_PANIC_ACTIVE_SCAM",
    mitreRef: "Family Guardian Shield + NHNN TT50",
    description: "Người thân kích hoạt Guardian Panic-Lock trên Bot (:4003) trùng thời điểm Anti-Scam (:4002) ghi nhận giao dịch/biên lai giả mạo -> ưu tiên ứng cứu khẩn cấp.",
    involvedServices: ["bot-gateway", "anti-scam"],
  },
  {
    id: "CORR-11",
    name: "Admin Token Brute-Force + Unauthorized Policy Mutation Attempt",
    severity: "CRITICAL",
    windowSec: 300,
    category: "ADMIN_PRIVILEGE_ESCALATION",
    mitreRef: "OWASP ASVS V4 + MITRE ATT&CK T1078",
    description: "Phát hiện >= 2 lần sai Admin Token/API Key kèm nỗ lực sửa đổi chính sách bảo mật (POLICY_MUTATION_DENIED) trong 5 phút.",
    involvedServices: ["ai-defense", "soc-ops"],
  },
  {
    id: "CORR-12",
    name: "Cryptographic Integrity / Supply-Chain Tamper Anomaly",
    severity: "CRITICAL",
    windowSec: 900,
    category: "CRYPTO_SUPPLY_CHAIN_TAMPER",
    mitreRef: "MITRE ATLAS AML.T0010 + NIST SSDF",
    description: "Phát hiện sai lệch Merkle RAG / giả mạo chữ ký Ed25519 (CERT_TAMPER) đi kèm cảnh báo Slopsquatting hoặc đứt gãy chuỗi Audit.",
    involvedServices: ["ai-defense", "soc-ops", "threat-intel"],
  },
];

// =============================================================================
// PURE-TS LUCENE QUERY PARSER & EVALUATOR
// Grammar:
//   Expr   := OrExpr
//   OrExpr := AndExpr ( 'OR' AndExpr )*
//   AndExpr:= NotExpr ( ('AND')? NotExpr )*
//   NotExpr:= 'NOT' NotExpr | Primary
//   Primary:= '(' Expr ')' | FieldClause | BareTerm
// =============================================================================

export class LuceneSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LuceneSyntaxError";
  }
}

type TokenKind = "LPAREN" | "RPAREN" | "AND" | "OR" | "NOT" | "TERM" | "QUOTED" | "COLON" | "RANGE";

interface Token {
  kind: TokenKind;
  value: string;
  pos: number;
}

type AstNode =
  | { type: "AND"; left: AstNode; right: AstNode }
  | { type: "OR"; left: AstNode; right: AstNode }
  | { type: "NOT"; child: AstNode }
  | { type: "MATCH_ALL" }
  | { type: "BARE"; value: string }
  | { type: "FIELD_STR"; field: string; value: string }
  | { type: "FIELD_CMP"; field: string; op: ">" | ">=" | "<" | "<="; num: number }
  | { type: "FIELD_RANGE"; field: string; min: number; max: number };

function tokenizeLucene(query: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  const n = query.length;

  while (i < n) {
    const ch = query[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "LPAREN", value: "(", pos: i });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "RPAREN", value: ")", pos: i });
      i++;
      continue;
    }
    if (ch === ":") {
      tokens.push({ kind: "COLON", value: ":", pos: i });
      i++;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i++;
      let buf = "";
      let closed = false;
      while (i < n) {
        if (query[i] === "\\" && i + 1 < n) {
          buf += query[i + 1];
          i += 2;
          continue;
        }
        if (query[i] === '"') {
          closed = true;
          i++;
          break;
        }
        buf += query[i++];
      }
      if (!closed) {
        throw new LuceneSyntaxError(`Unterminated quoted string starting at position ${start}.`);
      }
      tokens.push({ kind: "QUOTED", value: buf, pos: start });
      continue;
    }
    if (ch === "[") {
      const start = i;
      const end = query.indexOf("]", i);
      if (end === -1) {
        throw new LuceneSyntaxError(`Unterminated range bracket '[' at position ${start}.`);
      }
      tokens.push({ kind: "RANGE", value: query.slice(start + 1, end).trim(), pos: start });
      i = end + 1;
      continue;
    }

    const start = i;
    let buf = "";
    while (i < n && !/[\s():"[\]]/.test(query[i])) {
      buf += query[i++];
    }
    if (buf === "AND") tokens.push({ kind: "AND", value: buf, pos: start });
    else if (buf === "OR") tokens.push({ kind: "OR", value: buf, pos: start });
    else if (buf === "NOT") tokens.push({ kind: "NOT", value: buf, pos: start });
    else tokens.push({ kind: "TERM", value: buf, pos: start });
  }
  return tokens;
}

export function parseLuceneQuery(rawQuery: string): AstNode {
  const trimmed = rawQuery.trim();
  if (!trimmed || trimmed === "*") return { type: "MATCH_ALL" };
  if (trimmed.length > 1000) {
    throw new LuceneSyntaxError("Lucene query exceeds maximum length of 1000 characters.");
  }

  const tokens = tokenizeLucene(trimmed);
  if (tokens.length === 0) return { type: "MATCH_ALL" };

  let idx = 0;
  const peek = (): Token | undefined => tokens[idx];
  const consume = (): Token => tokens[idx++];

  const parseOr = (): AstNode => {
    let left = parseAnd();
    while (peek()?.kind === "OR") {
      consume();
      if (!peek() || peek()?.kind === "RPAREN" || peek()?.kind === "OR" || peek()?.kind === "AND") {
        throw new LuceneSyntaxError("Dangling 'OR' operator with missing right-hand operand.");
      }
      const right = parseAnd();
      left = { type: "OR", left, right };
    }
    return left;
  };

  const parseAnd = (): AstNode => {
    let left = parseNot();
    while (peek()) {
      const next = peek()!;
      if (next.kind === "AND") {
        consume();
        if (!peek() || peek()?.kind === "RPAREN" || peek()?.kind === "AND" || peek()?.kind === "OR") {
          throw new LuceneSyntaxError("Dangling 'AND' operator with missing right-hand operand.");
        }
        const right = parseNot();
        left = { type: "AND", left, right };
      } else if (next.kind === "NOT" || next.kind === "LPAREN" || next.kind === "TERM" || next.kind === "QUOTED") {
        // Implicit AND between adjacent clauses (e.g. `severity:CRITICAL NOT verdict:ALLOW`)
        const right = parseNot();
        left = { type: "AND", left, right };
      } else {
        break;
      }
    }
    return left;
  };

  const parseNot = (): AstNode => {
    if (peek()?.kind === "NOT") {
      consume();
      if (!peek() || peek()?.kind === "RPAREN" || peek()?.kind === "AND" || peek()?.kind === "OR") {
        throw new LuceneSyntaxError("Dangling 'NOT' operator with missing operand.");
      }
      return { type: "NOT", child: parseNot() };
    }
    return parsePrimary();
  };

  const parsePrimary = (): AstNode => {
    const tok = peek();
    if (!tok) {
      throw new LuceneSyntaxError("Unexpected end of Lucene query.");
    }
    if (tok.kind === "LPAREN") {
      consume();
      if (peek()?.kind === "RPAREN") {
        throw new LuceneSyntaxError(`Empty parentheses '()' at position ${tok.pos}.`);
      }
      const inner = parseOr();
      if (peek()?.kind !== "RPAREN") {
        throw new LuceneSyntaxError(`Missing closing ')' for '(' at position ${tok.pos}.`);
      }
      consume();
      return inner;
    }
    if (tok.kind === "RPAREN" || tok.kind === "AND" || tok.kind === "OR" || tok.kind === "COLON" || tok.kind === "RANGE") {
      throw new LuceneSyntaxError(`Unexpected token '${tok.value}' at position ${tok.pos}.`);
    }

    consume();
    if (tok.kind === "TERM" && peek()?.kind === "COLON") {
      consume(); // consume ':'
      const valTok = peek();
      if (!valTok || (valTok.kind !== "TERM" && valTok.kind !== "QUOTED" && valTok.kind !== "RANGE")) {
        throw new LuceneSyntaxError(`Missing value after '${tok.value}:' at position ${tok.pos}.`);
      }
      consume();
      const field = tok.value;
      if (valTok.kind === "RANGE") {
        const parts = valTok.value.split(/\s+TO\s+/i);
        if (parts.length !== 2) {
          throw new LuceneSyntaxError(`Invalid numeric range '[${valTok.value}]'; expected '[min TO max]'.`);
        }
        const min = Number(parts[0]);
        const max = Number(parts[1]);
        if (!Number.isFinite(min) || !Number.isFinite(max)) {
          throw new LuceneSyntaxError(`Range bounds must be finite numbers in '[${valTok.value}]'.`);
        }
        return { type: "FIELD_RANGE", field, min, max };
      }
      if (valTok.kind === "TERM") {
        const cmpMatch = valTok.value.match(/^(>=|<=|>|<)(-?\d+(?:\.\d+)?)$/);
        if (cmpMatch) {
          return {
            type: "FIELD_CMP",
            field,
            op: cmpMatch[1] as ">" | ">=" | "<" | "<=",
            num: Number(cmpMatch[2]),
          };
        }
      }
      return { type: "FIELD_STR", field, value: valTok.value };
    }

    return { type: "BARE", value: tok.value };
  };

  const ast = parseOr();
  if (idx < tokens.length) {
    const leftover = tokens[idx];
    throw new LuceneSyntaxError(`Unexpected trailing token '${leftover.value}' at position ${leftover.pos}.`);
  }
  return ast;
}

function wildcardMatch(haystack: string, pattern: string): boolean {
  const h = haystack.toLowerCase();
  const p = pattern.toLowerCase();
  if (!p.includes("*")) return h === p || h.includes(p);
  // Linear non-backtracking wildcard matcher (zero ReDoS risk!)
  const segments = p.split("*");
  let cursor = 0;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (!seg) continue;
    const found = h.indexOf(seg, cursor);
    if (found === -1) return false;
    if (i === 0 && !p.startsWith("*") && found !== 0) return false;
    cursor = found + seg.length;
  }
  if (!p.endsWith("*") && segments[segments.length - 1]) {
    return h.endsWith(segments[segments.length - 1]);
  }
  return true;
}

function getFieldValue(ev: SiemEvent, field: string): unknown {
  const f = field.trim();
  switch (f) {
    case "eventId": return ev.eventId;
    case "service": return ev.service;
    case "port": return ev.port;
    case "severity": return ev.severity;
    case "eventType": return ev.eventType;
    case "verdict": return ev.verdict;
    case "actorKey": return ev.actorKey;
    case "ip": return ev.ip;
    case "sessionId": return ev.sessionId;
    case "latencyMs": return ev.latencyMs;
    case "riskScore": return ev.riskScore;
    case "amountVnd": return ev.amountVnd;
    case "message": return ev.message;
    case "tag":
    case "tags":
      return ev.tags;
    default:
      if (f.startsWith("meta.")) {
        return ev.meta[f.slice(5)];
      }
      return ev.meta[f];
  }
}

function evaluateAst(node: AstNode, ev: SiemEvent): boolean {
  switch (node.type) {
    case "MATCH_ALL":
      return true;
    case "AND":
      return evaluateAst(node.left, ev) && evaluateAst(node.right, ev);
    case "OR":
      return evaluateAst(node.left, ev) || evaluateAst(node.right, ev);
    case "NOT":
      return !evaluateAst(node.child, ev);
    case "BARE": {
      const needle = node.value.toLowerCase();
      return (
        ev.service.toLowerCase().includes(needle) ||
        ev.eventType.toLowerCase().includes(needle) ||
        ev.severity.toLowerCase().includes(needle) ||
        ev.verdict.toLowerCase().includes(needle) ||
        ev.actorKey.toLowerCase().includes(needle) ||
        ev.message.toLowerCase().includes(needle) ||
        ev.tags.some((t) => t.toLowerCase().includes(needle))
      );
    }
    case "FIELD_STR": {
      const val = getFieldValue(ev, node.field);
      if (val === undefined || val === null) return false;
      if (Array.isArray(val)) {
        return val.some((item) => wildcardMatch(String(item), node.value));
      }
      return wildcardMatch(String(val), node.value);
    }
    case "FIELD_CMP": {
      const val = Number(getFieldValue(ev, node.field));
      if (!Number.isFinite(val)) return false;
      if (node.op === ">") return val > node.num;
      if (node.op === ">=") return val >= node.num;
      if (node.op === "<") return val < node.num;
      return val <= node.num;
    }
    case "FIELD_RANGE": {
      const val = Number(getFieldValue(ev, node.field));
      if (!Number.isFinite(val)) return false;
      return val >= node.min && val <= node.max;
    }
  }
}

// =============================================================================
// SIEM CEP CORRELATOR ENGINE
// =============================================================================

const SERVICE_DEFAULT_PORTS: Readonly<Record<string, number>> = {
  "web-dashboard": 3000,
  "ai-defense": 4001,
  "anti-scam": 4002,
  "bot-gateway": 4003,
  "soc-ops": 4004,
  "proxy-gateway": 4005,
  "mcp-firewall": 4006,
  "threat-intel": 4007,
};

const VALID_SEVERITIES = new Set<SiemSeverity>(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
const VALID_VERDICTS = new Set<SiemVerdict>(["ALLOW", "WARN", "BLOCK", "ESCALATE"]);

export class SiemCorrelatorEngine {
  private readonly cacheDir: string;
  private readonly walPath: string;
  private readonly maxMemoryEvents: number;
  private readonly events: SiemEvent[] = [];
  private readonly correlations: CorrelationAlert[] = [];
  private readonly dedupeLastFired = new Map<string, number>();
  private readonly caseManager?: SocCaseManager;

  constructor(options?: {
    cacheDir?: string;
    caseManager?: SocCaseManager;
    maxMemoryEvents?: number;
    seedDemo?: boolean;
  }) {
    this.cacheDir = options?.cacheDir ?? process.env.SOC_CACHE_DIR ?? DEFAULT_CACHE_DIR;
    mkdirSync(this.cacheDir, { recursive: true });
    this.walPath = resolve(this.cacheDir, "siem-events.jsonl");
    this.caseManager = options?.caseManager;
    this.maxMemoryEvents = options?.maxMemoryEvents ?? 10_000;
    this.replayWal();

    if (options?.seedDemo && this.events.length === 0) {
      this.seedBaselineEvents();
    }
  }

  public getWalPath(): string {
    return this.walPath;
  }

  public listRules(): readonly CorrelationRuleDefinition[] {
    return CORRELATION_RULES;
  }

  private replayWal(): void {
    if (!existsSync(this.walPath)) return;
    const raw = readFileSync(this.walPath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line) as SiemEvent;
        if (parsed && typeof parsed === "object" && typeof parsed.eventId === "string") {
          this.events.push(parsed);
          if (this.events.length > this.maxMemoryEvents) this.events.shift();
        }
      } catch {
        // Crash-safe WAL recovery: ignore partial truncated trailing line
      }
    }
  }

  public ingest(input: SiemEventInput): { event: SiemEvent; triggeredCorrelations: CorrelationAlert[] } {
    const parsedDate = input.timestamp ? new Date(input.timestamp) : new Date();
    const validDate = Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate;
    const timestamp = validDate.toISOString();
    const epochMs = validDate.getTime();

    const service = String(input.service || "web-dashboard").trim().toLowerCase().slice(0, 48);
    const port =
      typeof input.port === "number" && Number.isFinite(input.port)
        ? input.port
        : (SERVICE_DEFAULT_PORTS[service] ?? 4000);

    const sevRaw = String(input.severity || "MEDIUM").toUpperCase() as SiemSeverity;
    const severity: SiemSeverity = VALID_SEVERITIES.has(sevRaw) ? sevRaw : "MEDIUM";
    const verdictRaw = String(input.verdict || (severity === "CRITICAL" ? "BLOCK" : "WARN")).toUpperCase() as SiemVerdict;
    const verdict: SiemVerdict = VALID_VERDICTS.has(verdictRaw) ? verdictRaw : "WARN";

    const ip = redactPiiForLlm(String(input.ip ?? "127.0.0.1")).sanitizedText.slice(0, 64);
    const sessionId = redactPiiForLlm(String(input.sessionId ?? "")).sanitizedText.slice(0, 64);
    const actorKey = redactPiiForLlm(String(input.actorKey || sessionId || ip || "anonymous")).sanitizedText.slice(0, 80);
    const message = redactPiiForLlm(String(input.message ?? "")).sanitizedText.slice(0, 600);
    const eventType = String(input.eventType || "GENERIC_EVENT").trim().toUpperCase().slice(0, 64);

    const safeMeta: Record<string, string | number | boolean> = {};
    if (input.meta && typeof input.meta === "object") {
      for (const [k, v] of Object.entries(input.meta)) {
        if (typeof v === "string") safeMeta[k] = redactPiiForLlm(v).sanitizedText.slice(0, 200);
        else if (typeof v === "number" || typeof v === "boolean") safeMeta[k] = v;
      }
    }

    const event: SiemEvent = {
      eventId: `EVT-${randomUUID().slice(0, 10).toUpperCase()}`,
      timestamp,
      epochMs,
      service,
      port,
      severity,
      eventType,
      verdict,
      actorKey,
      ip,
      sessionId,
      latencyMs: Number.isFinite(Number(input.latencyMs)) ? Math.max(0, Number(input.latencyMs)) : 0,
      riskScore: Number.isFinite(Number(input.riskScore)) ? Math.max(0, Math.min(100, Number(input.riskScore))) : 0,
      amountVnd: Number.isFinite(Number(input.amountVnd)) ? Math.max(0, Number(input.amountVnd)) : 0,
      message,
      tags: Array.isArray(input.tags)
        ? input.tags.slice(0, 16).map((t) => redactPiiForLlm(String(t)).sanitizedText.slice(0, 48))
        : [],
      meta: safeMeta,
    };

    appendFileSync(this.walPath, `${JSON.stringify(event)}\n`, "utf8");
    this.events.push(event);
    if (this.events.length > this.maxMemoryEvents) this.events.shift();

    const triggeredCorrelations = this.evaluateCorrelations(event);
    return { event, triggeredCorrelations };
  }

  private getWindowEvents(actorKey: string, nowMs: number, windowSec: number): SiemEvent[] {
    const cutoff = nowMs - windowSec * 1000;
    const out: SiemEvent[] = [];
    for (let i = this.events.length - 1; i >= 0; i--) {
      const e = this.events[i];
      if (e.epochMs < cutoff) break;
      if (e.actorKey === actorKey || (e.ip && e.ip === actorKey) || (e.sessionId && e.sessionId === actorKey)) {
        out.push(e);
      }
    }
    return out;
  }

  private fireRule(
    ruleId: CorrelationRuleId,
    actorKey: string,
    matched: SiemEvent[],
    summary: string,
    nowMs: number,
  ): CorrelationAlert | null {
    const def = CORRELATION_RULES.find((r) => r.id === ruleId);
    if (!def) return null;

    // Deduplicate same rule + actor within half window so repeated bursts don't spam duplicate cases
    const dedupeKey = `${ruleId}:${actorKey}`;
    const lastFired = this.dedupeLastFired.get(dedupeKey) ?? 0;
    if (nowMs - lastFired < Math.min(30_000, def.windowSec * 500)) {
      return null;
    }
    this.dedupeLastFired.set(dedupeKey, nowMs);

    const matchedEventIds = Array.from(new Set(matched.map((e) => e.eventId)));
    const involvedServices = Array.from(new Set(matched.map((e) => e.service)));
    const triggeredAt = new Date(nowMs).toISOString();

    let escalatedCaseId: string | null = null;
    if (this.caseManager) {
      const created = this.caseManager.createCase({
        title: `[CEP ${def.id}] ${def.name}`,
        description: `${summary} | Matched ${matchedEventIds.length} cross-service events across [${involvedServices.join(", ")}].`,
        severity: def.severity,
        source: involvedServices.includes("anti-scam") || involvedServices.includes("bot-gateway")
          ? "ANTI_SCAM_SSE"
          : "AI_DEFENSE_SSE",
        category: def.category,
        assignee: def.severity === "CRITICAL" ? "SOC-SEV1-Commander" : "SOC-Tier2-CEP",
        indicators: [
          `rule:${def.id}`,
          `actor:${actorKey}`,
          ...involvedServices.map((s) => `svc:${s}`),
        ],
      });
      escalatedCaseId = created.caseId;
    }

    const correlationId = `CEP-${def.id}-${randomUUID().slice(0, 8).toUpperCase()}`;
    const sealSha256 = sha256HexSync(
      canonicalJson({
        correlationId,
        ruleId: def.id,
        actorKey,
        triggeredAt,
        matchedEventIds,
        escalatedCaseId,
      }),
    );

    const alert: CorrelationAlert = {
      correlationId,
      ruleId: def.id,
      ruleName: def.name,
      severity: def.severity,
      category: def.category,
      mitreRef: def.mitreRef,
      actorKey,
      triggeredAt,
      windowSec: def.windowSec,
      matchedEventIds,
      involvedServices,
      summary,
      escalatedCaseId,
      sealSha256,
    };

    this.correlations.push(alert);
    if (this.correlations.length > 500) this.correlations.shift();
    return alert;
  }

  private evaluateCorrelations(trigger: SiemEvent): CorrelationAlert[] {
    const fired: CorrelationAlert[] = [];
    const nowMs = trigger.epochMs;
    const actor = trigger.actorKey;

    const pushIf = (alert: CorrelationAlert | null) => {
      if (alert) fired.push(alert);
    };

    // Window caches for this actor (max window 900s)
    const w900 = this.getWindowEvents(actor, nowMs, 900);
    const inWin = (sec: number) => w900.filter((e) => nowMs - e.epochMs <= sec * 1000);

    const w300 = inWin(300);
    const w600 = inWin(600);
    const w180 = inWin(180);

    // CORR-01: PII_EXFIL (ai-defense) + MCP_RUG_PULL (mcp-firewall) within 5m
    const c1Pii = w300.find((e) => e.eventType === "PII_EXFIL" && e.service === "ai-defense");
    const c1Mcp = w300.find((e) => e.eventType === "MCP_RUG_PULL" && e.service === "mcp-firewall");
    if (c1Pii && c1Mcp && (trigger.eventType === "PII_EXFIL" || trigger.eventType === "MCP_RUG_PULL")) {
      pushIf(
        this.fireRule(
          "CORR-01",
          actor,
          [c1Pii, c1Mcp],
          `SEV-1 Multi-Service Kill-Chain: PII_EXFIL (:4001) correlated with MCP_RUG_PULL (:4006) for actor '${actor}'.`,
          nowMs,
        ),
      );
    }

    // CORR-02: VNEID_APK_REPORT (bot-gateway) + PHISHING_DOMAIN_BLOCK (anti-scam) + SMURFING_TX (<10tr) within 10m
    const c2Apk = w600.find((e) => e.eventType === "VNEID_APK_REPORT" && e.service === "bot-gateway");
    const c2Phish = w600.find((e) => e.eventType === "PHISHING_DOMAIN_BLOCK" && e.service === "anti-scam");
    const c2Smurf = w600.find((e) => e.eventType === "SMURFING_TX" && (e.amountVnd === 0 || e.amountVnd < 10_000_000));
    if (c2Apk && c2Phish && c2Smurf) {
      pushIf(
        this.fireRule(
          "CORR-02",
          actor,
          [c2Apk, c2Phish, c2Smurf],
          `Cứu Nạn Nhân Khẩn Cấp Liên Kênh: VNeID .APK (:4003) + Phishing Domain (:4002) + Giao dịch chia nhỏ < 10tr VND.`,
          nowMs,
        ),
      );
    }

    // CORR-03: >=2 GUARDIAN_PIN_FAIL + IMPOSSIBLE_TRAVEL within 10m
    const c3Pins = w600.filter((e) => e.eventType === "GUARDIAN_PIN_FAIL");
    const c3Travel = w600.find((e) => e.eventType === "IMPOSSIBLE_TRAVEL");
    if (c3Pins.length >= 2 && c3Travel) {
      pushIf(
        this.fireRule(
          "CORR-03",
          actor,
          [...c3Pins.slice(0, 3), c3Travel],
          `Account Takeover (ATO): ${c3Pins.length}x Guardian PIN failures combined with Haversine Impossible Travel.`,
          nowMs,
        ),
      );
    }

    // CORR-04: PROMPT_INJECTION + CANARY_LEAK within 5m
    const c4Pi = w300.find((e) => e.eventType === "PROMPT_INJECTION");
    const c4Canary = w300.find((e) => e.eventType === "CANARY_LEAK");
    if (c4Pi && c4Canary) {
      pushIf(
        this.fireRule(
          "CORR-04",
          actor,
          [c4Pi, c4Canary],
          `Multi-Turn Jailbreak confirmed Canary Token exfiltration across LLM boundary.`,
          nowMs,
        ),
      );
    }

    // CORR-05: SHADOW_AI_EGRESS + SPONGE_FLOOD within 10m
    const c5Shadow = w600.find((e) => e.eventType === "SHADOW_AI_EGRESS");
    const c5Sponge = w600.find((e) => e.eventType === "SPONGE_FLOOD");
    if (c5Shadow && c5Sponge) {
      pushIf(
        this.fireRule(
          "CORR-05",
          actor,
          [c5Shadow, c5Sponge],
          `Enterprise Shadow AI DLP violation combined with LLM10 Sponge Token-Flood abuse.`,
          nowMs,
        ),
      );
    }

    // CORR-06: DEEPFAKE_VOICE + MULE_GRAPH_HIT within 15m
    const c6Voice = w900.find((e) => e.eventType === "DEEPFAKE_VOICE");
    const c6Mule = w900.find((e) => e.eventType === "MULE_GRAPH_HIT");
    if (c6Voice && c6Mule) {
      pushIf(
        this.fireRule(
          "CORR-06",
          actor,
          [c6Voice, c6Mule],
          `AI Deepfake Voice Call linked to 3-Hop Inter-Bank Mule Graph account.`,
          nowMs,
        ),
      );
    }

    // CORR-07: SCANNER_PROBE + (PROTO_POLLUTION | SQLI_SSRF_RCE) within 5m
    const c7Probe = w300.find((e) => e.eventType === "SCANNER_PROBE");
    const c7Exploit = w300.find((e) => e.eventType === "PROTO_POLLUTION" || e.eventType === "SQLI_SSRF_RCE");
    if (c7Probe && c7Exploit) {
      pushIf(
        this.fireRule(
          "CORR-07",
          actor,
          [c7Probe, c7Exploit],
          `Active Intrusion Chain: Edge scanner probe followed by ${c7Exploit.eventType} exploit attempt.`,
          nowMs,
        ),
      );
    }

    // CORR-08: BEC_MALWARE_EMAIL + WEB3_DRAINER within 15m
    const c8Bec = w900.find((e) => e.eventType === "BEC_MALWARE_EMAIL");
    const c8Web3 = w900.find((e) => e.eventType === "WEB3_DRAINER");
    if (c8Bec && c8Web3) {
      pushIf(
        this.fireRule(
          "CORR-08",
          actor,
          [c8Bec, c8Web3],
          `BEC Spoofed Executive Malware Email paired with Web3 MAX_UINT256 Approval Drainer.`,
          nowMs,
        ),
      );
    }

    // CORR-09: >=3 RATE_LIMIT_BURST across >=2 distinct services within 3m
    const c9Bursts = w180.filter((e) => e.eventType === "RATE_LIMIT_BURST");
    const c9Services = new Set(c9Bursts.map((e) => e.service));
    if (c9Bursts.length >= 3 && c9Services.size >= 2) {
      pushIf(
        this.fireRule(
          "CORR-09",
          actor,
          c9Bursts.slice(0, 5),
          `Distributed DDoS Flood: ${c9Bursts.length} rate-limit bursts spanning ${c9Services.size} services.`,
          nowMs,
        ),
      );
    }

    // CORR-10: BOT_PANIC_LOCK (bot-gateway) + HIGH/CRITICAL anti-scam alert within 10m
    const c10Panic = w600.find((e) => e.eventType === "BOT_PANIC_LOCK" && e.service === "bot-gateway");
    const c10Scam = w600.find(
      (e) => e.service === "anti-scam" && (e.severity === "HIGH" || e.severity === "CRITICAL"),
    );
    if (c10Panic && c10Scam) {
      pushIf(
        this.fireRule(
          "CORR-10",
          actor,
          [c10Panic, c10Scam],
          `Family Guardian Panic-Lock triggered concurrently with active Anti-Scam ${c10Scam.eventType}.`,
          nowMs,
        ),
      );
    }

    // CORR-11: >=2 AUTH_BRUTEFORCE + POLICY_MUTATION_DENIED within 5m
    const c11Brute = w300.filter((e) => e.eventType === "AUTH_BRUTEFORCE");
    const c11Mut = w300.find((e) => e.eventType === "POLICY_MUTATION_DENIED");
    if (c11Brute.length >= 2 && c11Mut) {
      pushIf(
        this.fireRule(
          "CORR-11",
          actor,
          [...c11Brute.slice(0, 3), c11Mut],
          `Admin Privilege Escalation Attempt: ${c11Brute.length} auth brute-force failures + blocked policy mutation.`,
          nowMs,
        ),
      );
    }

    // CORR-12: (CERT_TAMPER | RAG_MERKLE_TAMPER) + (SLOPSQUATTING_HIT | AUDIT_CHAIN_WARN) within 15m
    const c12Tamper = w900.find((e) => e.eventType === "CERT_TAMPER" || e.eventType === "RAG_MERKLE_TAMPER");
    const c12Supply = w900.find((e) => e.eventType === "SLOPSQUATTING_HIT" || e.eventType === "AUDIT_CHAIN_WARN");
    if (c12Tamper && c12Supply) {
      pushIf(
        this.fireRule(
          "CORR-12",
          actor,
          [c12Tamper, c12Supply],
          `Cryptographic/Supply-Chain Integrity Anomaly: ${c12Tamper.eventType} correlated with ${c12Supply.eventType}.`,
          nowMs,
        ),
      );
    }

    return fired;
  }

  public query(luceneQuery: string, limit = 100): {
    query: string;
    totalEventsScanned: number;
    matchedCount: number;
    queryDurationMs: number;
    events: SiemEvent[];
  } {
    const t0 = performance.now();
    const ast = parseLuceneQuery(luceneQuery);
    const safeLimit = Math.max(1, Math.min(500, Number.isFinite(limit) ? limit : 100));
    const matched: SiemEvent[] = [];
    for (let i = this.events.length - 1; i >= 0; i--) {
      if (evaluateAst(ast, this.events[i])) {
        matched.push(this.events[i]);
      }
    }
    const queryDurationMs = Number((performance.now() - t0).toFixed(2));
    return {
      query: luceneQuery,
      totalEventsScanned: this.events.length,
      matchedCount: matched.length,
      queryDurationMs,
      events: matched.slice(0, safeLimit),
    };
  }

  public listCorrelations(limit = 50): CorrelationAlert[] {
    return this.correlations.slice(-Math.max(1, Math.min(200, limit))).reverse();
  }

  public getStats(): {
    totalEventsInMemory: number;
    totalCorrelationsFired: number;
    rulesConfigured: number;
    byService: Record<string, number>;
    bySeverity: Record<string, number>;
  } {
    const byService: Record<string, number> = {};
    const bySeverity: Record<string, number> = {};
    for (const e of this.events) {
      byService[e.service] = (byService[e.service] ?? 0) + 1;
      bySeverity[e.severity] = (bySeverity[e.severity] ?? 0) + 1;
    }
    return {
      totalEventsInMemory: this.events.length,
      totalCorrelationsFired: this.correlations.length,
      rulesConfigured: CORRELATION_RULES.length,
      byService,
      bySeverity,
    };
  }

  public simulateAttackChain(scenario: "CORR-01" | "CORR-02" | "CORR-03"): {
    scenario: string;
    ingestedEvents: SiemEvent[];
    triggeredCorrelations: CorrelationAlert[];
  } {
    const runTag = randomUUID().slice(0, 6).toUpperCase();
    const ingestedEvents: SiemEvent[] = [];
    const triggeredCorrelations: CorrelationAlert[] = [];

    const push = (ev: SiemEventInput) => {
      const r = this.ingest(ev);
      ingestedEvents.push(r.event);
      triggeredCorrelations.push(...r.triggeredCorrelations);
    };

    if (scenario === "CORR-01") {
      const actor = `sess-mcp-exfil-${runTag}`;
      push({
        service: "ai-defense",
        port: 4001,
        severity: "CRITICAL",
        eventType: "PII_EXFIL",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "198.51.100.41",
        sessionId: actor,
        latencyMs: 64,
        riskScore: 95,
        message: "Blocked outbound prompt attempting PII dump (CCCD 079203009999).",
        tags: ["dlp", "owasp-llm06"],
      });
      push({
        service: "mcp-firewall",
        port: 4006,
        severity: "CRITICAL",
        eventType: "MCP_RUG_PULL",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "198.51.100.41",
        sessionId: actor,
        latencyMs: 78,
        riskScore: 98,
        message: "MCP Server 'mcp-finance-ext' schema SHA-256 mutated mid-session.",
        tags: ["mcp", "rug-pull"],
      });
    } else if (scenario === "CORR-02") {
      const actor = `citizen-rescue-${runTag}`;
      push({
        service: "bot-gateway",
        port: 4003,
        severity: "HIGH",
        eventType: "VNEID_APK_REPORT",
        verdict: "ESCALATE",
        actorKey: actor,
        ip: "203.0.113.88",
        latencyMs: 42,
        riskScore: 92,
        message: "Công dân báo nhận tệp VNeID_Cap2.apk qua Zalo giả danh Công an.",
        tags: ["vneid-apk", "citizen-bot"],
      });
      push({
        service: "anti-scam",
        port: 4002,
        severity: "CRITICAL",
        eventType: "PHISHING_DOMAIN_BLOCK",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "203.0.113.88",
        latencyMs: 55,
        riskScore: 96,
        message: "Blocked phishing domain dichvucong-vneid-cap2.top (newly registered TLS).",
        tags: ["phishing", "typosquat"],
      });
      push({
        service: "anti-scam",
        port: 4002,
        severity: "CRITICAL",
        eventType: "SMURFING_TX",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "203.0.113.88",
        latencyMs: 68,
        riskScore: 94,
        amountVnd: 9_800_000,
        message: "Phát hiện 3 lệnh chuyển 9.8tr VND né ngưỡng sinh trắc học 10tr QĐ 2345.",
        tags: ["smurfing", "qd2345"],
      });
    } else {
      const actor = `ato-victim-${runTag}`;
      push({
        service: "bot-gateway",
        port: 4003,
        severity: "HIGH",
        eventType: "GUARDIAN_PIN_FAIL",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "198.51.100.99",
        latencyMs: 28,
        riskScore: 76,
        message: "Guardian PIN mismatch #1 on family escrow override.",
      });
      push({
        service: "bot-gateway",
        port: 4003,
        severity: "HIGH",
        eventType: "GUARDIAN_PIN_FAIL",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "198.51.100.99",
        latencyMs: 31,
        riskScore: 84,
        message: "Guardian PIN mismatch #2 — brute-force pattern detected.",
      });
      push({
        service: "anti-scam",
        port: 4002,
        severity: "CRITICAL",
        eventType: "IMPOSSIBLE_TRAVEL",
        verdict: "BLOCK",
        actorKey: actor,
        ip: "198.51.100.99",
        latencyMs: 59,
        riskScore: 97,
        message: "Haversine Impossible Travel: TP.HCM -> Phnom Penh (240km) trong 4 phút.",
      });
    }

    return { scenario, ingestedEvents, triggeredCorrelations };
  }

  private seedBaselineEvents(): void {
    const samples: SiemEventInput[] = [
      {
        service: "web-dashboard",
        port: 3000,
        severity: "LOW",
        eventType: "HEALTH_CHECK_OK",
        verdict: "ALLOW",
        actorKey: "edge-health-probe",
        latencyMs: 4.2,
        riskScore: 0,
        message: "Edge dashboard health verified with OWASP security headers.",
        tags: ["baseline", "sre"],
      },
      {
        service: "ai-defense",
        port: 4001,
        severity: "HIGH",
        eventType: "PROMPT_INJECTION",
        verdict: "BLOCK",
        actorKey: "demo-seed-ai-01",
        ip: "203.0.113.10",
        latencyMs: 62.5,
        riskScore: 91,
        message: "Blocked Base64-obfuscated prompt injection attempt at LLM Gateway.",
        tags: ["owasp-llm01", "deobfuscated"],
      },
      {
        service: "anti-scam",
        port: 4002,
        severity: "CRITICAL",
        eventType: "DEEPFAKE_VOICE",
        verdict: "BLOCK",
        actorKey: "demo-seed-scam-01",
        ip: "203.0.113.22",
        latencyMs: 74.1,
        riskScore: 96,
        message: "WAV FFT DSP flagged synthetic deepfake call impersonating police officer.",
        tags: ["deepfake", "dsp"],
      },
    ];
    for (const s of samples) this.ingest(s);
  }
}
