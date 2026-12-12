import { sharedMap } from "@hackathon/security-core";
import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { open, rename, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { AssistantMode, Lang } from "./text-guard";

/**
 * Bước 5: bộ nhớ nhiều lượt. Mọi chữ vào đây đã che thông tin cá nhân. Mỗi lượt là một dòng trong
 * tệp WAL kèm mã kiểm tra, nên dòng ghi dở khi mất điện bị nhận ra và bỏ qua khi khởi động lại.
 */

export interface TurnEvidence {
  tool: string;
  label: string;
  source: "live" | "local";
  riskScore: number | null;
  summary: string;
}

/** Những gì cần nhớ để hiểu câu hỏi nối tiếp như "rồi sao nữa" hay "cho code mẫu". */
export interface TurnContext {
  topic: string | null;
  risk: number;
  flags: string[];
  bank: string | null;
}

export interface SessionTurn {
  at: string;
  mode: AssistantMode;
  lang: Lang;
  user: string;
  assistant: string;
  provider: string;
  blocked: boolean;
  headline: string | null;
  evidence: TurnEvidence[];
  context: TurnContext;
}

export interface Session {
  id: string;
  createdAt: number;
  lastSeen: number;
  turns: SessionTurn[];
}

interface WalRecord {
  t: "turn" | "del";
  sid: string;
  turn?: SessionTurn;
}

const MAX_TURNS = 30;
const DEFAULT_MAX_SESSIONS = 2_000;
const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;
const COMPACT_AT_BYTES = 8 * 1024 * 1024;

const APP_DIR = fileURLToPath(new URL("..", import.meta.url));
export const SESSION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function defaultWalPath(): string {
  if (process.env.ASSISTANT_WAL_PATH) return process.env.ASSISTANT_WAL_PATH;
  // Vercel chỉ cho ghi vào thư mục tạm.
  return process.env.VERCEL
    ? join(tmpdir(), "ai-security-assistant", "assistant-wal.jsonl")
    : join(APP_DIR, ".cache", "assistant-wal.jsonl");
}

const checksum = (json: string) => createHash("sha256").update(json).digest("hex").slice(0, 16);
const encode = (record: WalRecord) => {
  const json = JSON.stringify(record);
  return `${checksum(json)} ${json}\n`;
};

function decode(line: string): WalRecord | null {
  if (line[16] !== " ") return null;
  const json = line.slice(17);
  if (checksum(json) !== line.slice(0, 16)) return null;
  try {
    return JSON.parse(json) as WalRecord;
  } catch {
    return null;
  }
}

export class SessionStore {
  private readonly sessions = sharedMap<Session>("assistant.sessions");
  private pending: string[] = [];
  private chain: Promise<void> = Promise.resolve();
  private scheduled: Promise<void> | null = null;
  private bytes = 0;
  readonly recovery = { turns: 0, skippedLines: 0 };
  /** false khi ổ đĩa từ chối ghi: chat vẫn chạy nhưng lịch sử chỉ còn trong bộ nhớ. */
  durable = true;

  constructor(
    readonly walPath: string = defaultWalPath(),
    private readonly maxSessions = DEFAULT_MAX_SESSIONS,
    private readonly ttlMs = DEFAULT_TTL_MS,
  ) {
    this.recover();
  }

  get size(): number {
    return this.sessions.size;
  }

  create(): Session {
    const now = Date.now();
    this.evict(now);
    const session: Session = { id: randomUUID(), createdAt: now, lastSeen: now, turns: [] };
    this.sessions.set(session.id, session);
    return session;
  }

  get(id: string): Session | null {
    const session = this.sessions.get(id);
    if (!session) return null;
    if (Date.now() - session.lastSeen > this.ttlMs) {
      this.sessions.delete(id);
      return null;
    }
    return session;
  }

  /** Trả về khi dòng đã nằm trên đĩa. Phiên bị xóa trong lúc AI đang trả lời thì không ghi lại. */
  async append(id: string, turn: SessionTurn): Promise<boolean> {
    const session = this.sessions.get(id);
    if (!session) return false;
    session.turns.push(turn);
    if (session.turns.length > MAX_TURNS) session.turns.splice(0, session.turns.length - MAX_TURNS);
    session.lastSeen = Date.now();
    // Đưa về cuối Map để phiên lâu không dùng bị loại trước.
    this.sessions.delete(id);
    this.sessions.set(id, session);
    await this.write(encode({ t: "turn", sid: id, turn }));
    return true;
  }

  /** Xóa phiên và viết lại tệp, để nội dung cũ thật sự biến mất khỏi đĩa. */
  async remove(id: string): Promise<boolean> {
    const existed = this.sessions.delete(id);
    if (existed) {
      await this.write(encode({ t: "del", sid: id }));
      await this.compact();
    }
    return existed;
  }

  async flush(): Promise<void> {
    while (this.scheduled) await this.scheduled;
    await this.chain;
  }

  compact(): Promise<void> {
    return this.enqueue(async () => {
      this.pending = [];
      const lines: string[] = [];
      for (const s of this.sessions.values()) for (const turn of s.turns) lines.push(encode({ t: "turn", sid: s.id, turn }));
      const data = lines.join("");
      const tmp = `${this.walPath}.${process.pid}.tmp`;
      const file = await open(tmp, "w", 0o600);
      try {
        await file.writeFile(data);
        await file.datasync();
      } finally {
        await file.close();
      }
      await rename(tmp, this.walPath);
      this.bytes = Buffer.byteLength(data);
    });
  }

  /** Gộp mọi dòng đến trong cùng một nhịp vào một lần ghi xuống đĩa. */
  private write(line: string): Promise<void> {
    this.pending.push(line);
    this.scheduled ??= this.enqueue(async () => {
      this.scheduled = null;
      const data = this.pending.join("");
      this.pending = [];
      if (!data) return;
      const file = await open(this.walPath, "a", 0o600);
      try {
        await file.appendFile(data);
        await file.datasync();
      } finally {
        await file.close();
      }
      this.bytes += Buffer.byteLength(data);
    });
    const done = this.scheduled;
    if (this.bytes > COMPACT_AT_BYTES) {
      this.bytes = 0;
      void this.compact();
    }
    return done;
  }

  private enqueue(job: () => Promise<void>): Promise<void> {
    this.chain = this.chain.then(job).then(
      () => {
        this.durable = true;
      },
      () => {
        this.scheduled = null;
        this.durable = false;
      },
    );
    return this.chain;
  }

  private evict(now: number): void {
    for (const [id, s] of this.sessions) {
      if (this.sessions.size < this.maxSessions && now - s.lastSeen <= this.ttlMs) break;
      this.sessions.delete(id);
    }
  }

  private recover(): void {
    let raw = "";
    try {
      mkdirSync(dirname(this.walPath), { recursive: true });
      raw = readFileSync(this.walPath, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") this.durable = false;
      return;
    }
    this.bytes = Buffer.byteLength(raw);
    const now = Date.now();
    for (const line of raw.split("\n")) {
      if (!line) continue;
      const record = decode(line);
      if (!record) {
        this.recovery.skippedLines += 1;
        continue;
      }
      if (record.t === "del") {
        this.sessions.delete(record.sid);
        continue;
      }
      if (!record.turn || !SESSION_ID_RE.test(record.sid)) continue;
      const at = Date.parse(record.turn.at) || now;
      if (now - at > this.ttlMs) continue;
      const session = this.sessions.get(record.sid) ?? { id: record.sid, createdAt: at, lastSeen: at, turns: [] };
      session.turns.push(record.turn);
      if (session.turns.length > MAX_TURNS) session.turns.shift();
      session.lastSeen = at;
      this.sessions.delete(record.sid);
      this.sessions.set(record.sid, session);
      this.recovery.turns += 1;
    }
    // Dòng dở ở cuối tệp sẽ dính vào dòng ghi tiếp theo, nên dọn ngay.
    if (raw && (this.recovery.skippedLines > 0 || !raw.endsWith("\n"))) void this.compact();
  }

  async walBytes(): Promise<number> {
    try {
      return (await stat(this.walPath)).size;
    } catch {
      return 0;
    }
  }
}

// ---------------------------------------------------------------------------
// Xuất biên bản tư vấn
// ---------------------------------------------------------------------------

const quote = (text: string) => text.split("\n").map((line) => `> ${line}`).join("\n");

export function exportMarkdown(session: Session, lang: Lang): string {
  const vi = lang === "vi";
  const when = (iso: string) =>
    new Date(iso).toLocaleString(vi ? "vi-VN" : "en-GB", { timeZone: "Asia/Ho_Chi_Minh", hour12: false });
  const out = [
    vi ? "# Biên bản tư vấn an ninh mạng" : "# Security advice record",
    "",
    vi
      ? `Mã cuộc trò chuyện: ${session.id}. Số lượt: ${session.turns.length}. Giờ Việt Nam.`
      : `Conversation id: ${session.id}. Turns: ${session.turns.length}. Vietnam time.`,
    "",
    vi
      ? "Trợ lý AI soạn nội dung này để bạn lưu lại và đưa cho ngân hàng hoặc công an khi cần. Đây không phải văn bản pháp lý. Thông tin cá nhân đã được che."
      : "An AI assistant wrote this record for you to keep or share with your bank or the police. It is not a legal document. Personal details are masked.",
  ];
  session.turns.forEach((turn, i) => {
    out.push("", `## ${vi ? "Lượt" : "Turn"} ${i + 1}, ${when(turn.at)}`, "", vi ? "**Bạn hỏi**" : "**You asked**", "", quote(turn.user), "");
    if (turn.evidence.length) {
      out.push(vi ? "**Đã kiểm tra**" : "**Checks run**", "");
      for (const e of turn.evidence) {
        const score = e.riskScore === null ? "" : vi ? `, rủi ro ${e.riskScore}/100` : `, risk ${e.riskScore}/100`;
        out.push(`- ${e.label}${score}: ${e.summary.replace(/\s+/g, " ")}`);
      }
      out.push("");
    }
    out.push(vi ? "**Trợ lý trả lời**" : "**Assistant answered**", "");
    if (turn.headline) out.push(`**${turn.headline}**`, "");
    out.push(turn.assistant);
  });
  return `${out.join("\n")}\n`;
}
