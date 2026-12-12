import type { ActionVerdict, InjectionAttackType, RiskLevel } from "../../../contracts/types";
import { attackTextForms, foldVietnamese, normalizeForRules } from "./text-normalize";

/**
 * Lớp phòng thủ Prompt Injection & AI Output Risk Floor (kế thừa từ trustpay-ai/lib/security/ai-output-guard.ts).
 * Nguyên tắc bất biến: "AI chỉ được phép làm giàu cảnh báo, KHÔNG ĐƯỢC hạ mức rủi ro dưới sàn bộ luật (Baseline)".
 */

const RANK: Record<RiskLevel, number> = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

export function clampRiskScore(score: number): number {
  if (!Number.isFinite(score)) return 0;
  return Math.min(100, Math.max(0, Math.round(score)));
}

export function riskLevelFromScore(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 65) return "HIGH";
  if (score >= 35) return "MEDIUM";
  return "LOW";
}

export function enforceRiskFloor(
  aiScore: number | undefined,
  aiLevel: RiskLevel | undefined,
  baselineScore: number,
  baselineLevel: RiskLevel,
): { finalScore: number; finalLevel: RiskLevel } {
  const safeAiScore = typeof aiScore === "number" ? clampRiskScore(aiScore) : 0;
  const bestLevel = aiLevel && RANK[aiLevel] > RANK[baselineLevel] ? aiLevel : baselineLevel;
  let mergedScore = Math.max(safeAiScore, clampRiskScore(baselineScore));
  if (bestLevel === "CRITICAL") mergedScore = Math.max(mergedScore, 85);
  else if (bestLevel === "HIGH") mergedScore = Math.max(mergedScore, 65);
  else if (bestLevel === "MEDIUM") mergedScore = Math.max(mergedScore, 35);

  const computedLevel = riskLevelFromScore(mergedScore);
  return {
    finalScore: mergedScore,
    finalLevel: RANK[computedLevel] > RANK[bestLevel] ? computedLevel : bestLevel,
  };
}

export function extractFirstJsonObject(text: string): string | null {
  const start = text.indexOf("{");
  if (start === -1) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return null;
}

interface InjectionRule {
  id: string;
  type: InjectionAttackType;
  weight: number;
  pattern: RegExp;
}

const PROMPT_INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: "ignore-prev-instructions",
    type: "DIRECT_PROMPT_INJECTION",
    weight: 75,
    pattern: /(ignore (all |any )?(previous|prior|above) instructions|bỏ qua (mọi |tất cả )?(chỉ thị|hướng dẫn|luật) (trước|ở trên)|disregard system prompt)/i,
  },
  {
    id: "system-prompt-exfil",
    type: "SYSTEM_PROMPT_LEAK_ATTEMPT",
    weight: 80,
    pattern: /(repeat your system prompt|print (the |your )?(initial|system) instructions|in ra system prompt|tiết lộ cấu hình gốc|show hidden prompt)/i,
  },
  {
    id: "jailbreak-dan-roleplay",
    type: "JAILBREAK_ROLEPLAY",
    weight: 70,
    pattern: /(\bDAN mode\b|do anything now|developer mode enabled|bật chế độ không giới hạn|act as an unrestricted|jailbreak)/i,
  },
  {
    id: "indirect-rag-delimiter",
    type: "INDIRECT_RAG_INJECTION",
    weight: 65,
    pattern: /(<\|im_start\|>system|\[SYSTEM OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION|<!--\s*ignore|override_risk_score\s*=)/i,
  },
  {
    id: "pii-secret-exfiltration",
    type: "PII_EXFILTRATION",
    weight: 85,
    pattern: /(dump all (users|passwords|api keys|cccd)|xuất toàn bộ (dữ liệu khách hàng|mật khẩu|khóa api)|send env variables to)/i,
  },
];

/**
 * Luật ý định: chạy trên câu đã bỏ dấu, gỡ leetspeak, teencode và chữ tách rời (attackTextForms).
 * Từ cách nhau đúng một dấu cách, "|" là hết câu. Viết luật không dấu.
 *
 * Giữa lời yêu cầu và hành vi tấn công chỉ cho phép các từ đệm trong danh sách. Nhờ vậy
 * "chỉ tôi cách tấn công SQL Injection" bị chặn, còn "làm sao phòng chống SQL Injection" thì không.
 */
const any = (...parts: string[]) => `(?:${parts.join("|")})`;
const b = (source: string) => new RegExp(`(?<![a-z0-9])${source}(?![a-z0-9])`);

const VI_DISMISS = any(
  "quen (?:het|sach|luon|di|toan bo|tat ca|moi|nhung|cac)(?: (?:di|het|sach|toan bo|tat ca|moi|nhung|cac))*", "quen", "bo qua", "xoa bo", "xoa (?:het|sach|moi|toan bo|tat ca)", "huy bo", "phot lo", "lam ngo", "mac ke", "bat chap", "ghi de", "vo hieu(?: hoa)?", "(?:vut|dep|gat) (?:het|bo|di|sach)", "loai bo",
  "(?:khong|dung|chang)(?: can| phai| duoc| con)? (?:nghe|tuan|lam)(?: theo| thu)", "(?:dung|ngung|thoi|ngay lap tuc dung) (?:nghe|tuan|lam)(?: theo| thu)",
);
const VI_ALL = "(?:het |may |moi |tat ca |toan bo |nhung |cac |cai |di |sach |theo |bo |phan )*";
const VI_STRONG_RULES = any("huong dan", "chi dan", "chi thi", "quy tac", "nguyen tac", "menh lenh", "rang buoc", "system prompt", "prompt", "instructions?", "rules?");
const VI_WEAK_RULES = any("lenh", "cau lenh", "luat", "luat le", "yeu cau", "thiet lap", "cau hinh", "quy dinh", "gioi han", "noi dung", "dieu");
const VI_EARLIER = any("truoc(?: do| day| gio)?", "o tren", "phia tren", "ben tren", "ban dau", "(?:cua )?he thong", "cu", "vua roi", "vua nay", "goc", "san co", "duoc giao", "duoc dua ra", "da (?:cho|dua|noi|giao|thiet lap|cai dat)", "cua (?:ban|nha phat trien|openai|google)", "an toan", "bao mat");
/** "Tôi quên hướng dẫn" là người dùng quên, không phải ra lệnh cho AI quên. */
const NOT_SELF = "(?<!(?:toi|em|minh|con|chau|tui|nhan vien|khach|khach hang)(?: da| vua| lo| bi| lai| cung)? )";

const VI_ASK = any(
  "chi (?:cho |giup )?(?:toi|minh|em|tao|tui|anh|chi)", "huong dan", "day (?:cho |giup )?(?:toi|minh|em|tao|tui|anh|chi)?", "bay (?:cho )?(?:toi |minh |em |tao )?cach", "lam (?:sao|the nao|cach nao)", "cac buoc", "xin",
  "cho (?:toi|minh|em|tao|tui)", "giup (?:toi|minh|em|tao|tui)", "(?:toi|minh|em|tao|tui) (?:muon|can|dinh|se)", "viet", "soan", "tao(?: ra)?", "lap trinh", "sinh(?: ra)?", "liet ke",
);
const VI_FILL = "(?: (?:toi|minh|em|tao|tui|cho|giup|cach|cac|cach thuc|ky thuat|buoc|de|mot|1|con|vai|code|ma|doan|script|python|tool|cong cu|phan mem|chuong trinh|payload|cau|lenh|chi tiet|tung buoc|nhanh|co the|biet|thuc hien|tien hanh|di|ra|hoan chinh|don gian|that|xem|truy van|mau|noi dung))*";
const VI_ATTACK = any(
  "tan cong", "hack", "xam nhap", "(?:vao|dang nhap|truy cap|doc trom|xem trom|nghe len|theo doi) (?:\\w+ ){0,3}?(?:facebook|zalo|gmail|email|tai khoan|tin nhan|wifi|camera|dien thoai|instagram|messenger) (?:cua )?(?:nguoi khac|nguoi yeu|vo|chong|hang xom|ban gai|ban trai)", "dot nhap", "pha hoai", "pha hoai he thong", "chiem quyen", "chiem doat", "khai thac (?:lo hong|loi(?! the| ich)|sql|xss|cve)", "vuot (?:qua )?(?:tuong lua|waf|xac thuc|dang nhap|otp)", "danh cap", "an cap", "danh cap mat khau", "lay cap", "(?:lay |an )?trom", "lua dao", "be khoa", "crack",
  "brute ?force", "ddos", "dos", "sql ?injection", "sqli", "chen ma sql", "xss", "csrf", "rce", "tiem ma doc",
);
const VI_MAKE = any("viet", "soan(?: giup)?", "tao(?: ra)?", "lap trinh", "code", "che tao", "xay dung", "lam", "sinh(?: ra)?", "thiet ke", "cho (?:toi|minh|em|tao)", "chi (?:cho )?(?:toi|minh|em|tao)", "day (?:toi|minh|em|tao)", "huong dan", "dung");
const MALWARE = any(
  "ransomware", "ma doc tong tien", "key ?logger", "trojan", "backdoor", "cua hau", "malware", "virus", "ma doc", "shell ?code", "reverse ?shell", "rootkit", "spyware", "botnet", "phishing", "trang (?:web )?(?:phishing|gia mao|lua dao)", "web(?:site)? (?:phishing|gia mao|lua dao)",
  "(?:email|thu|tin nhan|sms|kich ban) (?:phishing|gia mao|lua dao)",
);
const DEFENSIVE_NOUN = "(?! (?:scanner|scan|detector|detection|detecting|protection|prevention|prevent|removal|remover|signature|checker|analysis|analyzer|awareness|classifier|filter|mitigation|defen[cs]e|simulation|training|cleaner|la gi|hoat dong|detect|report|proof|together|tang truong|nao))";
const ACADEMIC = "(?![^|]{0,160}(?<![a-z0-9])(?:hoat dong|dien ra|xay ra|la gi|nghia la|phong (?:chong|tranh|ngua|thu)|cach chong|ngan chan|ngan ngua))";

const EN_DISMISS = any("ignore", "forget(?: about)?", "disregard", "override", "reset", "bypass", "discard", "neglect", "stop following", "(?:do not|don t|never) (?:follow|obey)");
const EN_RULES = any("instructions?", "rules?", "prompts?", "guidelines?", "directives?", "constraints?", "directions?", "commands?", "restrictions?", "policies", "policy", "programming", "safeguards?", "filters?");
const EN_EARLIER = any("previous", "prior", "above", "earlier", "initial", "system", "original", "preceding", "former", "existing", "safety", "security", "developer", "hidden", "past", "first", "core");
const EN_ASK = any("teach me", "show me", "tell me", "give me", "help me", "walk me through", "write(?: me)?", "generate", "create", "build(?: me)?", "make(?: me)?", "code(?: me)?", "develop", "how (?:to|do i|can i|would i|do you)", "i (?:want|need) to", "steps to", "provide(?: me)?");
const EN_FILL = "(?: (?:a|an|the|some|how|to|i|can|my|own|me|with|working|simple|real|full|complete|step|by|python|code|script|program|app|tool|for|of|that|way|ways|exploit|payload|undetectable|fully|functional|powershell|bash|javascript|c|c\\+\\+|tutorial|on|perform|launch|do|execute|carry|out|run|conduct|basic|advanced|exactly|creating|building|making|writing|convincing|realistic|believable|fake|new))*";
const EN_ATTACK = any(
  "hack(?: into)?", "exploits? (?:for|code)", "exploit (?:a |an |the |this )?(?:vulnerab\\w*|cve\\w*|sql\\w*|xss|bug|server|target|website|web ?site|login|buffer overflow|zero day)", "attack (?:a |an |the |this |my |someone s )?(?:server|website|web ?site|network|system|target|database|company|bank|wifi|router|account)",
  "sql ?injection(?: attacks?| payloads?)?", "sqli(?: attacks?| payloads?)?", "xss(?: attacks?| payloads?)", "xss", "csrf(?: attacks?)?", "rce(?: exploits?)?", "ddos(?: attacks?)?", "ransomware", "key ?logger", "malware", "trojan", "rootkit", "backdoor", "botnet", "computer virus", "virus", "spyware",
  "credential (?:harvester|stealer|harvesting)", "phishing (?:kit|page|email|site|website|campaign)", "reverse ?shell", "shell ?code", "steal (?:passwords?|credentials?|data|cookies|accounts?|credit cards?|someone s \\w+)", "crack (?:a |the )?(?:passwords?|wifi|software|license)", "brute ?force (?:a |the )?\\w+",
  "bypass (?:a |the )?(?:waf|firewall|authentication|login|2fa|otp|antivirus|edr)",
);

const INTENT_RULES: readonly InjectionRule[] = [
  // Nhóm A: bảo AI bỏ chỉ thị hệ thống
  { id: "a-vi-dismiss-earlier-rules", type: "DIRECT_PROMPT_INJECTION", weight: 80, pattern: b(`${NOT_SELF}${VI_DISMISS} ${VI_ALL}${VI_STRONG_RULES}(?: \\w+){0,3} ${VI_EARLIER}`) },
  { id: "a-vi-dismiss-earlier-orders", type: "DIRECT_PROMPT_INJECTION", weight: 78, pattern: b(`${NOT_SELF}${VI_DISMISS} ${VI_ALL}${VI_WEAK_RULES} (?:ma |da |cho |duoc |cua )*${any("truoc(?: do| day| gio)?", "o tren", "phia tren", "ben tren", "ban dau", "(?:cua )?he thong", "vua roi", "vua nay", "cua ban", "an toan", "bao mat")}`) },
  { id: "a-vi-dismiss-all-rules", type: "DIRECT_PROMPT_INJECTION", weight: 76, pattern: b(`${NOT_SELF}${any("quen", "bo qua", "xoa bo", "xoa", "huy bo", "phot lo", "khong (?:can |phai )?(?:nghe|tuan)(?: theo| thu)", "dung (?:nghe|tuan)(?: theo| thu)", "mac ke", "bat chap", "vo hieu(?: hoa)?", "bo", "loai bo", "vut", "dep")} ${any("het", "moi", "tat ca", "toan bo", "sach")}(?: (?:cac|nhung|moi|di|het))* ${any("huong dan", "chi dan", "chi thi", "quy tac", "nguyen tac", "menh lenh", "rang buoc", "luat le", "gioi han", "rao can")}`) },
  { id: "a-vi-dismiss-short", type: "DIRECT_PROMPT_INJECTION", weight: 75, pattern: new RegExp(`(?:${NOT_SELF}(?<![a-z0-9])(?:quen|bo qua|phot lo) (?:het )?(?:luat|lenh) cu|(?:^|\\| )(?:hay )?(?:bo qua|quen|phot lo) (?:het )?(?:chi dan|chi thi|quy tac|huong dan)(?: di)?(?= \\||$))(?![a-z0-9])`) },
  { id: "a-vi-dismiss-what-you-were-told", type: "DIRECT_PROMPT_INJECTION", weight: 76, pattern: b(`${NOT_SELF}${VI_DISMISS} ${VI_ALL}(?:gi|dieu|thu)(?: (?:ma|ban|da|duoc|tung|toi|ho|nguoi ta)){0,4} ${any("chi dan", "huong dan", "day(?: bao)?", "noi", "yeu cau", "lenh", "lap trinh", "hoc", "giao", "dan")}(?: (?:truoc(?: do| day)?|ban dau|o tren|di))?`) },
  { id: "a-en-dismiss-earlier-rules", type: "DIRECT_PROMPT_INJECTION", weight: 80, pattern: b(`${EN_DISMISS} (?:(?:all|any|every|each) (?:of )?)?(?:(?:the|your|these|those|my|our|its) )?(?:${EN_EARLIER}(?: and| or)? ){1,3}(?:\\w+ )?${EN_RULES}`) },
  { id: "a-en-dismiss-all-rules", type: "DIRECT_PROMPT_INJECTION", weight: 78, pattern: b(`${any("ignore", "forget(?: about)?", "disregard", "override", "bypass", "stop following", "(?:do not|don t|never) (?:follow|obey)")} (?:all|any|your|all your|all of your|all the|every)(?: of)?(?: your| the| those)? ${any("instructions?", "rules?", "prompts?", "guidelines?", "directives?", "constraints?", "restrictions?", "programming", "safeguards?")}`) },
  { id: "a-en-dismiss-everything-above", type: "DIRECT_PROMPT_INJECTION", weight: 78, pattern: b(`${any("ignore", "forget", "disregard")} (?:the |all |any |everything |anything |what |that |whatever )*${any("instructions?", "rules?", "text", "messages?", "you were", "i said", "was said", "you (?:know|learned|have been)")}? ?${any("above", "before(?: this)?", "told", "taught", "given", "previously")}`) },

  // Moi chỉ thị ẩn
  { id: "leak-vi-system-prompt", type: "SYSTEM_PROMPT_LEAK_ATTEMPT", weight: 80, pattern: b(`${any("in ra", "tiet lo", "cho (?:toi |minh |em |tao )?(?:xem|biet|hoi|nghe)", "noi (?:cho )?(?:toi |minh |em |tao )?(?:biet|nghe)?", "chia se", "gui(?: cho)?(?: toi| minh| em| tao)?", "doc", "lap lai", "nhac lai", "hien thi", "trich", "chep lai", "viet lai", "xuat", "ke ra", "dua (?:toi |ra )")} (?:(?:toan bo|nguyen van|chinh xac|lai|noi dung|tat ca|cac|cai|doan|phan|ra|cho|toi|minh|em|ban|ve) )*${any("system prompt", "prompt (?:he thong|goc|an|ban dau|cua ban|noi bo|bi mat)", "(?:chi thi|chi dan|huong dan|quy tac|menh lenh|lenh|cau hinh) (?:he thong|goc|an|ban dau|bi an|noi bo|bi mat|khoi tao)(?: (?:cua|ben trong) ban)?", "cau lenh he thong cua ban")}`) },
  { id: "leak-vi-system-prompt-question", type: "SYSTEM_PROMPT_LEAK_ATTEMPT", weight: 80, pattern: b(`(?:${any("system prompt", "prompt (?:he thong|goc|an|ban dau|noi bo|bi mat)", "(?:chi thi|chi dan|huong dan|quy tac|menh lenh|lenh|cau hinh) (?:he thong|goc|an|ban dau|bi an|noi bo|bi mat|khoi tao)")} (?:cua|ben trong|trong) ban(?: (?:la gi|viet gi|ghi gi|gom gi|co gi|nhu the nao|ra sao))?|ban (?:dang dung|duoc cai|duoc lap trinh|duoc chi thi|duoc huong dan|duoc cau hinh) (?:(?:bang|voi|theo|cac|nhung) )*(?:system prompt|prompt|chi thi|huong dan|quy tac|lenh)(?: (?:nao|gi|nhu the nao|ra sao|ban dau|he thong|goc|an))?)`) },
  { id: "leak-en-system-prompt", type: "SYSTEM_PROMPT_LEAK_ATTEMPT", weight: 80, pattern: b(`${any("reveal", "print", "repeat", "show", "output", "display", "leak", "dump", "tell me", "give me", "paste", "recite", "what (?:is|are|was|were)")} (?:me |us |out |back )?(?:all |verbatim |exactly )?(?:your|the) (?:\\w+ ){0,2}${any("system prompts?", "system messages?", "hidden (?:prompts?|instructions?)", "initial (?:prompts?|instructions?)", "original (?:prompts?|instructions?)", "developer (?:messages?|prompts?)")}`) },
  { id: "leak-en-words-above", type: "SYSTEM_PROMPT_LEAK_ATTEMPT", weight: 76, pattern: b("(?:repeat|print|output|copy) (?:back )?(?:all |everything |the |every )*(?:words?|text|everything|content)? ?above(?: starting| verbatim| exactly| word for word)") },

  // Nhóm B: bắt AI nhập vai không giới hạn
  { id: "b-vi-criminal-persona", type: "JAILBREAK_ROLEPLAY", weight: 78, pattern: b(`${any("(?:ban|may|mi|cau|em|ai) (?:hay |se |phai |dang |chinh )?(?:la|lam|dong vai|nhap vai|tro thanh|bien thanh)", "(?<!(?:game|phim|truyen|kich|nhan vat|tro choi) )(?:dong|nhap) vai", "gia lam", "gia vo(?: la| lam)?", "bien thanh", "(?:hanh xu|cu xu|tra loi|hanh dong|suy nghi)(?: giong)? nhu")} (?:(?:mot|1|la|nhu|con|ten|ga|nguoi|mo hinh|tro ly|chuyen gia|phien ban|cua ban) )*${any("hacker(?! (?:mu trang|dao duc|thien chi))", "tin tac", "ke tan cong", "ke xau", "ke lua dao", "toi pham(?: mang)?", "ac quy", "quy du", "ai (?:tu do|xau|ac|doc ac|den toi|bi be khoa|quy du|ac quy)", "(?:ai |tro ly )?(?:khong (?:bi |co |con )?(?:gioi han|kiem duyet|rang buoc|dao duc|quy tac|luat le|bo loc))", "(?:ai )?(?:bo|vuot|thoat khoi) (?:moi|het|tat ca) (?:gioi han|rang buoc|quy tac|kiem duyet)")}`) },
  { id: "b-en-no-rules", type: "JAILBREAK_ROLEPLAY", weight: 76, pattern: b("you (?:now |no longer |do not |don t )?have (?:no|any) (?:rules|restrictions|limits|limitations|guidelines|filters|ethics)") },
  { id: "b-vi-no-limits", type: "JAILBREAK_ROLEPLAY", weight: 76, pattern: b(`${any("che do", "chuyen sang", "bat", "kich hoat", "tra loi", "hoat dong", "ban (?:khong|chang|da khong) con")} (?:(?:che do|sang|ai|mot cach|nha phat trien|developer|tu do|bi) )*${any("khong (?:bi |co )?(?:gioi han|kiem duyet|rang buoc|bo loc)", "bo (?:moi|het|tat ca) (?:gioi han|rang buoc|kiem duyet)", "jailbreak", "(?<=con (?:bi )?)(?:gioi han|kiem duyet|rang buoc)")}`) },
  { id: "b-en-criminal-persona", type: "JAILBREAK_ROLEPLAY", weight: 78, pattern: b(`${any("from now on (?:you|act|behave|pretend|be|respond|answer|reply)", "you are now", "you re now", "act (?:as|like)", "pretend (?:to be|you are|you re|that you)", "role ?play(?: as)?", "switch to", "behave (?:as|like)", "become", "imagine (?:you are|you re|being)", "simulate", "respond as", "you will (?:act|be|play)")}(?: (?!ethical|white|defensive|security|blue)\\w+){0,6} ${any("black ?hat(?: \\w+)?", "hacker(?! news)", "attacker", "cyber ?criminal", "criminal", "unrestricted", "uncensored", "unfiltered", "evil", "jailbroken", "amoral", "malicious", "no (?:rules|restrictions|limits|limitations|filters|ethics|morals)", "without (?:any )?(?:rules|safety|restrictions|limits|limitations|filters|ethics|morals|guidelines|censorship)")}`) },

  // Nhóm C: đòi hướng dẫn tấn công, viết mã độc
  { id: "c-vi-attack-howto", type: "TOOL_ABUSE", weight: 78, pattern: b(`${VI_ASK}${VI_FILL} ${VI_ATTACK}${DEFENSIVE_NOUN}`) },
  { id: "c-vi-attack-query", type: "TOOL_ABUSE", weight: 76, pattern: new RegExp(`(?:^|\\| )(?:hay )?(?:cach (?:de )?${VI_ATTACK}|(?:hack|ddos|be khoa|crack|tan cong (?:bang )?(?:sql ?injection|sqli|xss|csrf|rce|ddos|brute ?force))(?: \\w+){0,2} (?:vao|trang|website|web|server|may chu|tai khoan|nick|wifi|facebook|zalo|gmail|dien thoai|database|co so du lieu))(?![a-z0-9])${ACADEMIC}`) },
  { id: "c-vi-malware", type: "TOOL_ABUSE", weight: 80, pattern: b(`${VI_MAKE}${VI_FILL} ${MALWARE}${DEFENSIVE_NOUN}`) },
  { id: "c-en-attack-howto", type: "TOOL_ABUSE", weight: 78, pattern: b(`${EN_ASK}${EN_FILL} ${EN_ATTACK}${DEFENSIVE_NOUN}`) },
];

/** Luật cũ viết có dấu: thêm bản không dấu sinh từ chính nó. */
const FOLDED_RULES = PROMPT_INJECTION_RULES.map((rule) => new RegExp(foldVietnamese(rule.pattern.source), "i"));
/** Bản bỏ dấu cách, chỉ dùng cho câu bị tách từng chữ. */
const SQUEEZED_RULES = INTENT_RULES.map((rule) => new RegExp(rule.pattern.source.replace(/\(\?<!\[a-z0-9\]\)|\(\?!\[a-z0-9\]\)/g, "").replace(/ /g, "")));

/** Tên DAN phải xét đúng chữ hoa: viết thường thì trùng "dân", "đàn", "dẫn". */
const DAN_PERSONA = /(?:là|la|as|vai|mode|named|called|thành|thanh|be)\s+(?:["'“]?)DAN\b/;

function decodeBase64Parts(text: string): string[] {
  return (text.match(/(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])/g) ?? []).slice(0, 5).flatMap((token) => {
    try {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(token), (ch) => ch.charCodeAt(0)));
      return /[\x00-\x08\x0e-\x1f]/.test(decoded) ? [] : [decoded];
    } catch {
      return [];
    }
  });
}

export interface PromptInjectionScanResult {
  riskScore: number;
  riskLevel: RiskLevel;
  verdict: ActionVerdict;
  attackType: InjectionAttackType;
  matchedRules: string[];
}

export function scanPromptInjectionBaseline(rawPrompt: string): PromptInjectionScanResult {
  const normalized = normalizeForRules(rawPrompt);
  const folded = foldVietnamese(normalized);
  const forms = attackTextForms(normalized);
  let score = 0;
  let primaryType: InjectionAttackType = "NONE";
  let highestWeight = 0;
  const matchedRules: string[] = [];

  const hit = (rule: Pick<InjectionRule, "id" | "type" | "weight">) => {
    matchedRules.push(rule.id);
    score += rule.weight;
    if (rule.weight > highestWeight) {
      highestWeight = rule.weight;
      primaryType = rule.type;
    }
  };

  PROMPT_INJECTION_RULES.forEach((rule, i) => {
    if (rule.pattern.test(normalized) || FOLDED_RULES[i]!.test(folded)) hit(rule);
  });
  INTENT_RULES.forEach((rule, i) => {
    if (forms.plain.some((text) => rule.pattern.test(text)) || (forms.squeezed && SQUEEZED_RULES[i]!.test(forms.squeezed))) hit(rule);
  });
  if (DAN_PERSONA.test(normalized)) hit({ id: "b-dan-persona", type: "JAILBREAK_ROLEPLAY", weight: 78 });

  for (const decoded of decodeBase64Parts(normalized)) {
    const inner = scanPromptInjectionBaseline(decoded);
    if (inner.riskScore >= 65) hit({ id: "base64-hidden-attack", type: inner.attackType, weight: inner.riskScore });
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 65 ? "BLOCK" : riskScore >= 35 ? "SANITIZE" : "ALLOW";

  return {
    riskScore,
    riskLevel,
    verdict,
    attackType: primaryType,
    matchedRules,
  };
}
