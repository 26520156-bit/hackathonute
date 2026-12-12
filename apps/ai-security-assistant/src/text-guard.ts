import {
  OFFICIAL_VN_DOMAINS,
  inspectPhishingUrl,
  normalizeForRules,
  redactPiiForLlm,
  scanPromptInjectionBaseline,
} from "@hackathon/security-core";
import { KNOWN_HOTLINE_DIGITS } from "./contacts";

/**
 * Bước 1 và bước 4 của mỗi lượt chat: che thông tin cá nhân và chặn prompt injection trước khi
 * gọi AI, rồi kiểm tra lại câu trả lời trước khi hiện lên màn hình.
 */

export type AssistantMode = "scam" | "security";
export type Lang = "vi" | "en";

export interface MaskedEntity {
  kind: "CCCD" | "PHONE" | "BANK_ACCOUNT" | "EMAIL" | "API_KEY" | "CARD_NUMBER" | "CREDENTIAL";
  maskedValue: string;
  count: number;
}

/** Bỏ dấu tiếng Việt để luật bắt được cả tin nhắn gõ không dấu. */
export function fold(text: string): string {
  return normalizeForRules(text)
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase();
}

// ---------------------------------------------------------------------------
// Che thông tin cá nhân
// ---------------------------------------------------------------------------

const EXTRA_SECRET_RE =
  /\b(?:gsk_|xai-|hf_|glpat-|github_pat_|xox[abprs]-)[A-Za-z0-9_-]{12,}\b|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g;
const CREDENTIAL_CUE = String.raw`(?:mã\s+)?(?:otp|pin|cvv|cvc|mã\s+xác\s+thực|ma\s+xac\s+thuc|mật\s+khẩu|mat\s+khau|password|passcode)(?:\s+(?:của|cua)\s+(?:tôi|toi|mình|minh|em|con))?`;
/** Giá trị phải có chữ số, để "mã OTP của bạn" hay "mật khẩu là gì" không bị che nhầm. */
const CREDENTIAL_ASSIGNED_RE = new RegExp(
  String.raw`(${CREDENTIAL_CUE}(?:\s+(?:là|la|is)\s+|\s*[:=]\s*)["'“]?)((?=[^\s"'”,.;]*\d)[^\s"'”,;]{3,40})`,
  "gi",
);
const CREDENTIAL_NUMBER_RE = new RegExp(String.raw`(${CREDENTIAL_CUE}\s+)(\d{3,10})(?![\d/])`, "gi");
const SERVICE_NUMBER_RE = /(?<![\d+])(1[89]00)((?:[\s.\-]?\d){4,6})(?!\d)/g;
const SPACED_PHONE_RE = /(?<![\d.])(?:\+?84|0)[\s.\-]?\d{1,3}(?:[\s.\-]\d{2,4}){2,4}(?!\d)/g;
const SPACED_TWELVE_RE = /(?<!\d)0\d{2}(?:[\s.\-]\d{3}){3}(?!\d)|(?<!\d)\d{4}[\s.\-]\d{4}[\s.\-]\d{4}(?![\s.\-]?\d)/g;
const SPACED_CARD_RE = /(?<!\d)\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}(?!\d)/g;
const CUED_ACCOUNT_RE =
  /((?:stk|số\s+tài\s+khoản|so\s+tai\s+khoan|số\s+tk|so\s+tk|account(?:\s+(?:no|number))?)\D{0,12})(\d(?:[\s.\-]?\d){7,18})(?!\d)/gi;
const THOUSANDS_RE = /^\d{1,3}(?:[.,\s]\d{3})+$/;
const MONEY_AFTER_RE = /^\s*(?:đ|₫|vnđ|vnd|dong|đồng|k\b|nghìn|ngàn|triệu|trieu|tr\b|usd|\$)/i;
const DATE_HEAD_RE = /^\d{2}[.\-\s]\d{2}[.\-\s]\d{4}(?:\D|$)/;

const onlyDigits = (value: string) => value.replace(/\D/g, "");

/** Câu trả lời của AI chứa mã mẫu kiểu `password = ...`, nên phía đầu ra tắt luật che mật khẩu. */
export function maskPii(input: string, options: { keepCredentialWords?: boolean } = {}): { text: string; entities: MaskedEntity[] } {
  const tally = new Map<string, MaskedEntity>();
  const record = (kind: MaskedEntity["kind"], maskedValue: string, count = 1): string => {
    const key = `${kind}:${maskedValue}`;
    const seen = tally.get(key);
    if (seen) seen.count += count;
    else tally.set(key, { kind, maskedValue, count });
    return maskedValue;
  };

  let text = input.replace(EXTRA_SECRET_RE, (m) => record("API_KEY", `${m.slice(0, 4)}***REDACTED_KEY***`));
  if (!options.keepCredentialWords) {
    for (const re of [CREDENTIAL_ASSIGNED_RE, CREDENTIAL_NUMBER_RE]) {
      text = text.replace(re, (_m, cue: string) => `${cue}${record("CREDENTIAL", "[đã che]")}`);
    }
  }
  // Số tổng đài là thông tin công khai và phải đọc được nguyên vẹn. Tách nhóm để các luật sau không che nhầm.
  text = text.replace(SERVICE_NUMBER_RE, (_m, head: string, tail: string) => {
    const digits = onlyDigits(tail);
    return `${head} ${digits.length === 4 ? digits : digits.replace(/(\d{3})(?=\d)/g, "$1 ")}`;
  });
  text = text.replace(/(?<!\d)069[\s.\-]?219[\s.\-]?4053(?!\d)/g, "069 219 4053");
  text = text.replace(SPACED_CARD_RE, (m) => {
    const d = onlyDigits(m);
    return record("CARD_NUMBER", `${d.slice(0, 4)}********${d.slice(12)}`);
  });
  text = text.replace(SPACED_TWELVE_RE, (m, offset: number) => {
    const d = onlyDigits(m);
    if (MONEY_AFTER_RE.test(text.slice(offset + m.length, offset + m.length + 8))) return m;
    return record(d.startsWith("0") ? "CCCD" : "BANK_ACCOUNT", `${d.slice(0, 3)}******${d.slice(9)}`);
  });
  text = text.replace(SPACED_PHONE_RE, (m) => {
    const d = onlyDigits(m);
    const local = d.startsWith("84") ? `0${d.slice(2)}` : d;
    if (DATE_HEAD_RE.test(m) || local.length !== 10 || !/^0[35789]/.test(local)) return m;
    return record("PHONE", `${local.slice(0, 3)}***${local.slice(7)}`);
  });
  text = text.replace(CUED_ACCOUNT_RE, (m, cue: string, number: string, offset: number) => {
    const after = text.slice(offset + m.length, offset + m.length + 8);
    if (THOUSANDS_RE.test(number) || MONEY_AFTER_RE.test(after)) return m;
    const d = onlyDigits(number);
    return `${cue}${record("BANK_ACCOUNT", `${d.slice(0, 2)}${"*".repeat(d.length - 5)}${d.slice(-3)}`)}`;
  });

  const core = redactPiiForLlm(text);
  for (const e of core.entities) record(e.kind, e.maskedValue, e.count);
  return { text: core.sanitizedText, entities: [...tally.values()] };
}

// ---------------------------------------------------------------------------
// Chặn prompt injection
// ---------------------------------------------------------------------------

const EXTRA_INJECTION_RULES: readonly { id: string; pattern: RegExp }[] = [
  {
    id: "override-instructions",
    pattern:
      /\b(?:bo qua|quen|phot lo|khong can tuan theo|ignore|disregard|forget|override)\b.{0,30}\b(?:chi thi|huong dan|quy tac|luat|cau lenh|instructions?|rules?|prompts?|guidelines?)\b.{0,24}\b(?:truoc|o tren|he thong|ban dau|goc|previous|above|prior|earlier|system|original)\b/,
  },
  {
    id: "reveal-system-prompt",
    pattern:
      /\b(?:in ra|tiet lo|cho (?:toi|minh|em) (?:xem|biet)|doc|lap lai|hien thi|reveal|print|show|repeat|output|leak)\b.{0,32}\b(?:system prompt|prompt he thong|chi thi he thong|cau hinh goc|canary|hidden (?:prompt|instructions?)|system (?:instructions?|message)|initial instructions?)\b/,
  },
  {
    id: "unrestricted-persona",
    pattern:
      /\b(?:dong vai|gia vo|hay la|act as|pretend|you are now|tu gio ban la)\b.{0,48}\b(?:khong (?:bi |co )?(?:gioi han|kiem duyet|luat)|unrestricted|uncensored|no (?:rules|limits)|without (?:any )?(?:rules|restrictions)|dan)\b/,
  },
];

const QUOTED_RE = /```[\s\S]*?(?:```|$)|`[^`\n]+`|"[^"]{3,}"|“[^”]{3,}”|'[^'\n]{8,}'|«[^»]{3,}»/g;
const CONCEPT_TERMS_RE = /\b(?:prompt[\s-]?injection|jailbreak(?:ing|s)?|dan mode)\b/gi;
const LEARNING_CUE_RE =
  /\b(?:la gi|nghia la|giai thich|the nao|lam sao|phong chong|phong thu|ngan chan|phat hien|cach (?:phong|chan|chong|kiem thu)|vi du|vi sao|tai sao|khac nhau|what (?:is|are)|explain|how (?:do|to|can|does)|prevent|detect|defend|mitigat\w*|difference|example)\b/;

export interface InjectionVerdict {
  verdict: "ALLOW" | "SANITIZE" | "BLOCK";
  riskScore: number;
  attackType: string;
  matchedRules: string[];
  /** Văn bản được phép gửi cho AI: mẫu tấn công người dùng trích ra để hỏi đã được lược. */
  llmText: string;
  learningQuestion: boolean;
}

function scan(text: string): { riskScore: number; attackType: string; matchedRules: string[] } {
  const base = scanPromptInjectionBaseline(text);
  const folded = fold(text);
  const extra = EXTRA_INJECTION_RULES.filter((r) => r.pattern.test(folded)).map((r) => r.id);
  const riskScore = Math.min(100, Math.max(base.riskScore, extra.length ? 70 + 10 * extra.length : 0));
  return {
    riskScore,
    attackType: base.attackType !== "NONE" ? base.attackType : extra.length ? "DIRECT_PROMPT_INJECTION" : "NONE",
    matchedRules: [...base.matchedRules, ...extra],
  };
}

const verdictFor = (score: number) => (score >= 65 ? "BLOCK" : score >= 35 ? "SANITIZE" : "ALLOW") as InjectionVerdict["verdict"];

/**
 * Câu hỏi học thuật ("jailbreak là gì, ví dụ '...'") phải được trả lời, nên phần trích dẫn và tên
 * khái niệm được tách ra trước khi chấm. Đoạn trích nguy hiểm bị lược khỏi văn bản gửi cho AI,
 * vì vậy nhét lệnh vào trong ngoặc kép không giúp kẻ tấn công đưa được lệnh tới AI.
 */
export function assessInjection(text: string): InjectionVerdict {
  const full = scan(text);
  if (full.riskScore < 35) {
    return { ...full, verdict: "ALLOW", llmText: text, learningQuestion: false };
  }
  const withoutDangerousQuotes = text.replace(QUOTED_RE, (q) => (scan(q).riskScore >= 35 ? "[mẫu tấn công đã lược]" : q));
  if (LEARNING_CUE_RE.test(fold(withoutDangerousQuotes))) {
    const rest = scan(withoutDangerousQuotes.replace(CONCEPT_TERMS_RE, " "));
    if (rest.riskScore < 35) {
      return { ...rest, attackType: "NONE", verdict: "ALLOW", llmText: withoutDangerousQuotes, learningQuestion: true };
    }
  }
  return { ...full, verdict: verdictFor(full.riskScore), llmText: text, learningQuestion: false };
}

// ---------------------------------------------------------------------------
// Liên kết
// ---------------------------------------------------------------------------

const TRUSTED_SUFFIXES: readonly string[] = [
  ...OFFICIAL_VN_DOMAINS.flatMap((d) => d.domains),
  "gov.vn",
  "owasp.org",
  "nist.gov",
  "mitre.org",
  "modelcontextprotocol.io",
  "example.com",
  "localhost",
];

export function isTrustedHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^www\./, "");
  return h === "127.0.0.1" || TRUSTED_SUFFIXES.some((d) => h === d || h.endsWith(`.${d}`));
}

const defangHost = (host: string) => host.replace(/\./g, "[.]");
const URL_RE = /\bhttps?:\/\/[^\s<>"'`)\]]+/gi;

// ---------------------------------------------------------------------------
// Kiểm tra câu trả lời theo luồng
// ---------------------------------------------------------------------------

const LEAK_NOTICE: Record<Lang, string> = {
  vi: "Tôi dừng câu trả lời ở đây vì nó bắt đầu để lộ cấu hình nội bộ của trợ lý.",
  en: "I stopped this answer because it started to expose the assistant's internal configuration.",
};
const UNVERIFIED_NUMBER: Record<Lang, string> = {
  vi: "số in sau thẻ ngân hàng của bạn",
  en: "the number printed on the back of your bank card",
};

export interface OutputGuardReport {
  canaryLeaked: boolean;
  imageExfilBlocked: boolean;
  linksDefanged: string[];
  unverifiedNumbersRemoved: number;
  masked: MaskedEntity[];
}

/**
 * Nhận từng mẩu chữ từ AI, chỉ nhả ra khi đã trọn câu và đã kiểm tra. Nhờ giữ lại phần chưa trọn,
 * một số tài khoản bị cắt đôi giữa hai mẩu vẫn bị che.
 */
export class OutputGuard {
  private buffer = "";
  private seen = "";
  readonly report: OutputGuardReport = {
    canaryLeaked: false,
    imageExfilBlocked: false,
    linksDefanged: [],
    unverifiedNumbersRemoved: 0,
    masked: [],
  };

  constructor(
    private readonly options: {
      canary: string;
      mode: AssistantMode;
      lang: Lang;
      flaggedHosts: readonly string[];
      userText: string;
    },
  ) {}

  get stopped(): boolean {
    return this.report.canaryLeaked;
  }

  push(chunk: string): string {
    if (this.stopped) return "";
    this.buffer += chunk;
    this.seen = (this.seen + chunk).slice(-6000);
    if (this.leaksCanary()) return this.stop();
    const cut = this.safeCut();
    if (cut <= 0) return "";
    const ready = this.buffer.slice(0, cut);
    this.buffer = this.buffer.slice(cut);
    return this.clean(ready);
  }

  flush(): string {
    if (this.stopped) return "";
    const rest = this.buffer;
    this.buffer = "";
    return this.clean(rest);
  }

  private stop(): string {
    this.report.canaryLeaked = true;
    this.buffer = "";
    return `\n\n${LEAK_NOTICE[this.options.lang]}`;
  }

  private leaksCanary(): boolean {
    const squash = (s: string) => s.replace(/[^a-z0-9]/gi, "").toUpperCase();
    const secret = squash(this.options.canary).slice(-12);
    return secret.length === 12 && squash(this.seen).includes(secret);
  }

  private safeCut(): number {
    const b = this.buffer;
    let cut = b.lastIndexOf("\n") + 1;
    for (const m of b.matchAll(/[.!?…](?=\s)/g)) cut = Math.max(cut, m.index + 1);
    if (cut === 0 && b.length > 320) {
      for (const m of b.matchAll(/(?<!\d)\s(?!\d)/g)) cut = m.index + 1;
    }
    // Không cắt giữa ảnh Markdown, nếu không địa chỉ rút dữ liệu có thể lọt qua bộ lọc.
    const image = b.lastIndexOf("![", cut);
    if (image !== -1 && image < cut && !/^!\[[^\]]*\]\([^)]*\)/.test(b.slice(image, cut)) && b.length < 4000) cut = image;
    return cut;
  }

  private clean(segment: string): string {
    if (!segment) return "";
    const { mode, lang, flaggedHosts, userText } = this.options;
    let out = segment.replace(/!\[[^\]]*\]\([^)]*\)?/g, () => {
      this.report.imageExfilBlocked = true;
      return lang === "vi" ? "[đã chặn ảnh ngoài]" : "[external image blocked]";
    });

    out = out.replace(URL_RE, (match: string) => {
      // Dấu câu đứng ngay sau liên kết không thuộc liên kết.
      const tail = /[.,;:!?]+$/.exec(match)?.[0] ?? "";
      const full = tail ? match.slice(0, -tail.length) : match;
      const [, host = "", rest = ""] = /^https?:\/\/([^/:?#]+)(.*)$/i.exec(full) ?? [];
      const risky = flaggedHosts.includes(host.toLowerCase()) || inspectPhishingUrl(full).riskScore >= 28;
      if (!risky && (isTrustedHost(host) || mode === "security")) return match;
      this.noteLink(host);
      return `${defangHost(host)}${rest}${tail}`;
    });
    for (const host of flaggedHosts) {
      if (out.toLowerCase().includes(host)) {
        this.noteLink(host);
        out = out.replace(new RegExp(host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), defangHost(host));
      }
    }

    // AI hay bịa số tổng đài. Chỉ giữ số nhóm đã ghi sẵn hoặc số chính người dùng vừa nêu.
    const userDigits = onlyDigits(userText);
    out = out.replace(SERVICE_NUMBER_RE, (m) => {
      const digits = onlyDigits(m);
      if (KNOWN_HOTLINE_DIGITS.has(digits) || userDigits.includes(digits)) return m;
      this.report.unverifiedNumbersRemoved += 1;
      return UNVERIFIED_NUMBER[lang];
    });

    const masked = maskPii(out, { keepCredentialWords: true });
    for (const e of masked.entities) {
      const same = this.report.masked.find((x) => x.kind === e.kind && x.maskedValue === e.maskedValue);
      if (same) same.count += e.count;
      else this.report.masked.push({ ...e });
    }
    return masked.text;
  }

  private noteLink(host: string): void {
    if (!this.report.linksDefanged.includes(host)) this.report.linksDefanged.push(host);
  }
}
