import type {
  ActionVerdict,
  PhishingUrlAnalyzeResponse,
  RiskLevel,
  ScamCategory,
  ScamMessageAnalyzeResponse,
} from "../../../contracts/types";
import { normalizeForRules } from "./text-normalize";

/**
 * Bộ máy Nhận diện Lừa đảo Tài chính, Phishing Typosquatting Ngân hàng VN, Biên lai giả & ELA Forensics.
 * Kế thừa trực tiếp từ trustpay-ai/lib/security/tier0-defense-engine.ts & lib/cv-forensics.ts.
 */

interface ScamRule {
  id: string;
  category: ScamCategory;
  label: string;
  weight: number;
  pattern: RegExp;
}

export interface VietnameseNormalizedScamText {
  rawNormalized: string;
  folded: string;
  expanded: string;
  hasObfuscation: boolean;
  decodedCues: string[];
}

const EMOJI_STRIP_RE = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]/gu;
const URL_TOKEN_RE = /https?:\/\/[^\s"'<>]+/gi;

const VN_LEET_MAP: Readonly<Record<string, string>> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
  "!": "i",
};

const VN_TEENCODE_SAFE_DICT: Readonly<Record<string, string>> = {
  ck: "chuyen khoan",
  ckhoan: "chuyen khoan",
  ckh: "chuyen khoan",
  stk: "so tai khoan",
  mk: "mat khau",
  mkhau: "mat khau",
  pass: "mat khau",
  pwd: "mat khau",
  nh: "ngan hang",
  tk: "tai khoan",
  tknh: "tai khoan ngan hang",
  sdt: "so dien thoai",
  ctv: "cong tac vien",
  hh: "hoa hong",
  vks: "vien kiem sat",
  bca: "bo cong an",
  bhxh: "bao hiem xa hoi",
  ko: "khong",
  k0: "khong",
  hk: "khong",
  dc: "duoc",
  dk: "duoc",
  nt: "nhan tin",
  ib: "nhan tin",
  vcb: "vietcombank",
  tcb: "techcombank",
  mb: "mbbank",
  bidv: "bidv",
  acb: "acb",
  tpb: "tpbank",
  vpb: "vpbank",
  vib: "vib",
  msb: "msb",
  shb: "shb",
  xm: "xac minh",
  xt: "xac thuc",
  bm: "bao mat",
  tg: "tam giu",
};

const CA_BENIGN_FOLLOWERS = new Set([
  "phe", "nhan", "nhom", "lam", "sang", "chieu", "toi", "dem", "truc", "hoc", "hat", "nhac", "si",
  "bien", "hoi", "ro", "chep", "loc", "sau", "map", "co", "doi", "nha", "tinh", "the", "nguoi",
  "duoc", "roi", "ngay", "tuan", "thang", "nam", "lop", "phong", "cong", "ty", "ban", "het", "hai",
  "ba", "bon", "sau", "bay", "tam", "chin", "muoi", "chua", "khong", "dau", "nao", "gi", "cung",
]);

const CA_POLICE_FOLLOWERS = new Set([
  "quan", "phuong", "huyen", "tinh", "thanh", "tp", "hcm", "hn", "dieu", "hinh", "kinh", "goi",
  "bao", "yeu", "moi", "trieu", "thong", "bat", "khoi", "lam", "gui", "nhan", "canh", "giao",
  "xa", "thi", "cuc", "bo", "so", "phong",
]);

const CA_POLICE_PRECEDERS = new Set([
  "ben", "can", "phia", "tu", "cua", "la", "doi", "so", "phong", "bo", "cuc", "co", "quan", "goi",
  "gia", "mao",
]);

export function foldVietnameseText(input: string): string {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .normalize("NFC");
}

function decodeMixedLeetToken(tok: string): string {
  // Bảo toàn số thuần, số tiền (2tr, 1tr5, 2cu5, 500k, 10m, 2cu), dung lượng/đơn vị kỹ thuật (100mb, 5gb, 2km, 5h), mã đơn vị (c06, a05, 6so, 4so)
  if (!/[a-zA-Z]/.test(tok)) return tok;
  if (
    /^\d+(?:[.,]\d+)?(?:k|tr|trieu|cu|m|lit|xi|ty|ti|d|dong|vnd|usd|usdt|h|g|p|s|%|so|nghin|ngan|mb|gb|kb|tb|ml|km|cm|mm|kg|mg|px|hz|mhz|ghz)$/i.test(
      tok,
    ) ||
    /^\d+(?:tr|trieu|cu|m|k|ty|ti)\d+$/i.test(tok)
  ) {
    return tok;
  }
  if (/^(?:c06|a05|c02|mt5|v2|v3|nd13|qd2345|tt50|tt17|2fa|3ds|4g|5g|wifi)$/i.test(tok)) return tok;
  return tok.replace(/[013457@$!]/g, (ch) => VN_LEET_MAP[ch] ?? ch);
}

/**
 * Bộ chuẩn hóa đa tầng chống lách tiếng Việt:
 * Zero-width/Homoglyph -> Emoji chen chữ -> Tách dấu chấm/gạch (o.t.p, c.a) -> Tách khoảng trắng (o t p)
 * -> Leetspeak (0tp, c0ng 4n) -> Kéo dài chữ -> Bỏ dấu -> Giải mã teencode & đơn vị tiền VN.
 */
export function normalizeVietnameseScamText(rawInput: string): VietnameseNormalizedScamText {
  const clipped = typeof rawInput === "string" ? rawInput.slice(0, 16_384) : "";
  const decodedCues: string[] = [];
  let hasObfuscation = false;

  // 1. Tạm giữ nguyên URL để không phá cấu trúc domain khi tách dấu chấm/leetspeak
  const savedUrls: string[] = [];
  let working = normalizeForRules(clipped);
  if (working !== clipped) {
    hasObfuscation = true;
    decodedCues.push("zero-width/homoglyph");
  }

  working = working.replace(URL_TOKEN_RE, (u) => {
    const idx = savedUrls.push(u) - 1;
    return ` __URLTOKEN${idx}__ `;
  });

  // 2. Xóa emoji chen giữa chữ cái (o⚡t⚡p -> otp) và xóa emoji rời
  const beforeEmoji = working;
  working = working.replace(
    /([A-Za-zÀ-ỹ0-9])(?:[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]+([A-Za-zÀ-ỹ0-9]))+/gu,
    (m) => {
      hasObfuscation = true;
      decodedCues.push("emoji-interleaving");
      return m.replace(EMOJI_STRIP_RE, "");
    },
  );
  working = working.replace(EMOJI_STRIP_RE, " ");
  if (working !== beforeEmoji && !decodedCues.includes("emoji-interleaving")) {
    // Emoji rời thông thường không tính là cố tình lách luật
  }

  // 3. Gom chữ tách bằng dấu chấm/gạch/sao (o.t.p, 0_t_p, c.a, p.i.n, c.v.v, v.n.e.i.d)
  working = working.replace(/(?<![A-Za-zÀ-ỹ0-9])c[._\-*|+•]a(?![A-Za-zÀ-ỹ0-9])/gi, () => {
    hasObfuscation = true;
    decodedCues.push("dot-split:c.a->cong an");
    return "cong an";
  });
  working = working.replace(
    /(?<![A-Za-zÀ-ỹ0-9])([A-Za-zÀ-ỹ0-9](?:[._\-*|+•/\\][A-Za-zÀ-ỹ0-9]){2,})(?![A-Za-zÀ-ỹ0-9])/g,
    (match) => {
      if (/^\d+(?:[.,/-]\d+)+$/.test(match)) return match;
      if (!/[A-Za-zÀ-ỹ]/.test(match)) return match;
      hasObfuscation = true;
      const joined = match.replace(/[._\-*|+•/\\]/g, "");
      decodedCues.push(`punct-split:${match}->${joined}`);
      return joined;
    },
  );

  // 4. Gom riêng mẫu tách chữ nhạy cảm TRƯỚC khi gom chung để không nuốt chữ số đi sau (vd: "o t p 6 số" -> "otp 6 số")
  working = working.replace(/\b([o0])\s+t\s+p\b/gi, () => {
    hasObfuscation = true;
    decodedCues.push("space-split:otp");
    return "otp";
  });
  working = working.replace(/\b([p])\s+[i1]\s+n\b/gi, () => {
    hasObfuscation = true;
    decodedCues.push("space-split:pin");
    return "pin";
  });
  working = working.replace(/\bc\s+v\s+v\b/gi, () => {
    hasObfuscation = true;
    decodedCues.push("space-split:cvv");
    return "cvv";
  });
  working = working.replace(/\bs\s+t\s+k\b/gi, () => {
    hasObfuscation = true;
    decodedCues.push("space-split:stk");
    return "stk";
  });

  // Gom chữ cái đơn tách khoảng trắng (chỉ gom chữ cái, không nuốt chữ số độc lập đi sau như "6 số")
  working = working.replace(
    /(?<![A-Za-zÀ-ỹ0-9])(?:[A-Za-zÀ-ỹ]\s+){2,}[A-Za-zÀ-ỹ](?![A-Za-zÀ-ỹ0-9])/g,
    (match) => {
      const segments = match.split(/\s{2,}/).map((seg) => seg.replace(/\s+/g, ""));
      const rebuilt = segments.join(" ");
      const foldedCheck = foldVietnameseText(rebuilt).toLowerCase();
      if (/(otp|0tp|pin|p1n|cvv|stk|apk|vneid|cong|ngan|hang|tien|chuyen|mat|khau|pass|bank|link|ma)/.test(foldedCheck)) {
        hasObfuscation = true;
        decodedCues.push(`space-split:${match.trim()}->${rebuilt}`);
        return rebuilt;
      }
      return match;
    },
  );

  // Nối đuôi tệp/tên miền bị chèn khoảng trắng quanh dấu chấm ("vneid . apk" -> "vneid.apk")
  working = working.replace(/\b([A-Za-z0-9-]+)\s*\.\s*(apk|xapk|exe|bat|top|xyz|click|icu|vip)\b/gi, (_m, a: string, b: string) => {
    hasObfuscation = true;
    decodedCues.push(`spaced-ext:${a}.${b}`);
    return `${a}.${b}`;
  });

  // 5. Giải mã Leetspeak trên token trộn số & chữ (0tp -> otp, c0ng -> cong, 4n -> an, t13n -> tien)
  working = working.replace(/\b[A-Za-zÀ-ỹ0-9@$!]{2,}\b/g, (tok) => {
    if (tok.startsWith("__URLTOKEN")) return tok;
    const decoded = decodeMixedLeetToken(tok);
    if (decoded !== tok) {
      hasObfuscation = true;
      decodedCues.push(`leet:${tok}->${decoded}`);
    }
    return decoded;
  });

  // 6. Khử kéo dài ký tự lặp (oootttppp -> otp, gapppp -> gap, chuyennnn -> chuyen)
  working = working.replace(/([A-Za-zÀ-ỹ])\1{2,}/gi, (_m, ch: string) => ch);

  // 7. Khôi phục URL vào bản rawNormalized & fold dấu tiếng Việt
  const rawNormalized = working
    .replace(/__URLTOKEN(\d+)__/g, (_m, i: string) => savedUrls[Number(i)] ?? "")
    .replace(/\s+/g, " ")
    .trim();

  const folded = foldVietnameseText(rawNormalized).toLowerCase().replace(/\s+/g, " ").trim();

  // 8. Mở rộng teencode & viết tắt đời thực VN (an toàn ngữ cảnh, không phá URL hay "cà phê / ca làm")
  const tokens = folded.split(" ");
  const expandedTokens: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const rawTok = tokens[i];
    if (/^https?:\/\//i.test(rawTok)) {
      expandedTokens.push(rawTok);
      continue;
    }

    // Tách dấu câu đầu/cuối để tra từ điển chính xác
    const m = rawTok.match(/^([^a-z0-9]*)([a-z0-9.,]+)([^a-z0-9]*)$/);
    if (!m) {
      expandedTokens.push(rawTok);
      continue;
    }
    const [, lead, core, trail] = m;

    // Bảo toàn tuyệt đối đơn vị dung lượng / đo lường (100mb, 5gb, 200kb, 500ml, 2km, 10cm, 5kg...) để không bao giờ nhận nhầm là tiền
    if (/^\d+(?:[.,]\d+)?(?:mb|gb|kb|tb|ml|km|cm|mm|kg|mg|px|hz|mhz|ghz)$/.test(core)) {
      expandedTokens.push(rawTok);
      continue;
    }

    // Chuẩn hóa tiền viết tắt dạng xen giữa số: 1tr5 -> 1.5 trieu, 2cu5 -> 2.5 trieu, 1m5 -> 1.5 trieu, 1ty2 -> 1.2 ty
    const infixMoney = core.match(/^(\d+)(tr|trieu|cu|m|ty|ti)(\d+)$/);
    if (infixMoney) {
      const [, whole, u, frac] = infixMoney;
      const normalizedUnit = u === "ty" || u === "ti" ? "ty" : "trieu";
      expandedTokens.push(`${lead}${whole}.${frac} ${normalizedUnit}${trail}`);
      continue;
    }

    // Chuẩn hóa đơn vị tiền gắn liền số (2tr -> 2 trieu, 500k -> 500 nghin, 3cu -> 3 trieu, 5lit/5xi -> 5 tram nghin)
    const moneyMatch = core.match(/^(\d+(?:[.,]\d+)?)(tr|trieu|cu|k|nghin|ngan|lit|xi|ty|ti|vnd|usd|usdt)$/);
    if (moneyMatch) {
      const [, num, unit] = moneyMatch;
      if (unit === "tr" || unit === "trieu" || unit === "cu") {
        expandedTokens.push(`${lead}${num} trieu${trail}`);
      } else if (unit === "k" || unit === "nghin" || unit === "ngan") {
        expandedTokens.push(`${lead}${num} nghin${trail}`);
      } else if (unit === "lit" || unit === "xi") {
        expandedTokens.push(`${lead}${num} tram nghin${trail}`);
      } else if (unit === "ty" || unit === "ti") {
        expandedTokens.push(`${lead}${num} ty${trail}`);
      } else {
        expandedTokens.push(`${lead}${num} ${unit}${trail}`);
      }
      continue;
    }

    // Chuẩn hóa "2m" / "1.5m" thành "2 trieu" khi không đứng sau từ đo khoảng cách hoặc file
    const mMoneyMatch = core.match(/^(\d+(?:[.,]\d+)?)m$/);
    if (mMoneyMatch) {
      const prevClean = (tokens[i - 1] ?? "").replace(/[^a-z0-9]/g, "");
      if (!["cao", "dai", "rong", "cach", "sau", "day", "gan", "xa", "khoang", "hon", "file", "tep"].includes(prevClean)) {
        expandedTokens.push(`${lead}${mMoneyMatch[1]} trieu${trail}`);
        continue;
      }
    }

    // Chuẩn hóa "ca" -> "cong an" CHỈ khi ở ngữ cảnh công an (tránh "ca phe", "ca lam viec", "ca nhan")
    if (core === "ca") {
      const prevClean = (tokens[i - 1] ?? "").replace(/[^a-z0-9]/g, "");
      const nextClean = (tokens[i + 1] ?? "").replace(/[^a-z0-9]/g, "");
      if (!CA_BENIGN_FOLLOWERS.has(nextClean) && (CA_POLICE_FOLLOWERS.has(nextClean) || CA_POLICE_PRECEDERS.has(prevClean))) {
        expandedTokens.push(`${lead}cong an${trail}`);
        continue;
      }
    }

    // Chuẩn hóa smartotp / e-otp / smsotp / 0tp -> otp
    if (/^(?:smart|sms|e|m|i)?[o0]tp$/.test(core)) {
      expandedTokens.push(`${lead}otp${trail}`);
      continue;
    }

    const mapped = VN_TEENCODE_SAFE_DICT[core];
    if (mapped) {
      expandedTokens.push(`${lead}${mapped}${trail}`);
      continue;
    }

    expandedTokens.push(rawTok);
  }

  // Chuẩn hóa thêm cụm "2 tr", "5 cu", "500 k", "2 lit", "5 xi", "smart otp", "e otp", "ma 0tp"
  let expanded = expandedTokens
    .join(" ")
    .replace(/\b(\d+(?:[.,]\d+)?)\s+(?:tr|cu)\b/g, "$1 trieu")
    .replace(/\b(\d+(?:[.,]\d+)?)\s+k\b/g, "$1 nghin")
    .replace(/\b(\d+(?:[.,]\d+)?)\s+(?:lit|xi)\b/g, "$1 tram nghin")
    .replace(/\b(?:smart|sms|e|m|i)\s*otp\b/g, "otp")
    .replace(/\s+/g, " ")
    .trim();

  // Mở rộng "o.t.p" còn sót nếu có khoảng trắng lạ
  expanded = expanded.replace(/\bo\s*\.\s*t\s*\.\s*p\b/g, "otp");

  return {
    rawNormalized,
    folded,
    expanded,
    hasObfuscation,
    decodedCues: decodedCues.slice(0, 6),
  };
}

// ============================================================================
// BỘ PHÁT HIỆN NGỮ CẢNH CẢNH BÁO / GIÁO DỤC (CHỐNG FALSE POSITIVE)
// ============================================================================

const EDUCATIONAL_PROHIBITION_RE =
  /\b(?:(?:khong bao gio|tuyet doi khong|dung bao gio|khong duoc|khong nen|nho khong)\s+(?:chia se|cung cap|doc|gui|dua|nhap|chuyen|bam|tai|cai|tin|nghe|tiet lo)|khong chia se|khong cung cap|khong doc|khong gui|khong dua|khong nhap|khong chuyen tien|khong bam link|khong tai|khong cai)\b[^.!?\n]{0,55}\b(?:otp|mat khau|pin|cvv|ma xac thuc|ma xac nhan|6 so|4 so|tien|so tai khoan|file apk|tep apk|apk|link la|nguoi la|cong an|ngan hang|seed phrase|12 ky tu|24 ky tu|khoi phuc vi)\b/i;

const INSTITUTIONAL_DISCLAIMER_RE =
  /\b(?:ngan hang|cong an|co quan chuc nang|nha nuoc|bo cong an|nhnn|vietcombank|bidv|mbbank|techcombank|vietinbank|acb|tpbank|vpbank|agribank|momo|zalopay)\b[^.!?\n]{0,40}\b(?:khong bao gio|khong yeu cau|khong goi dien|khong lam viec|khong hoi|khuyen cao|canh bao nguoi dan|luu y nguoi dan)\b[^.!?\n]{0,60}\b(?:otp|mat khau|pin|cvv|chuyen tien|tai khoan tam giu|file apk|link|sinh trac hoc|xac minh)\b/i;

const ANTI_SCAM_AWARENESS_RE =
  /\b(?:canh bao lua dao|phong chong lua dao|huong dan (?:nhan dien|phong tranh|chong) lua dao|bai hoc canh giac|toi da tu choi|minh da tu choi|em da tu choi|toi da chan|minh da chan|bao cao lua dao|dung tin (?:ai|ke|nguoi|tin nhan|cuoc goi)|day la (?:chieu tro|thu doan|kich ban) lua dao|hay canh giac voi|canh giac thu doan|tuyen truyen phong chong)\b/i;

const IN_PERSON_CIVIC_ADMIN_RE =
  /\b(?:tru\s+so\s+cong\s+an|di\s+lam\s+thu\s+tuc|di\s+cong\s+an\s+(?:phuong|xa|quan|huyen)|ra\s+cong\s+an\s+(?:phuong|xa|quan|huyen)|den\s+cong\s+an\s+(?:phuong|xa|quan|huyen)|dang\s+ky\s+tam\s+tru|dang\s+ky\s+xe|lam\s+can\s+cuoc|thu\s+tuc\s+can\s+cuoc|lam\s+ho\s+chieu|xac\s+nhan\s+cu\s+tru|(?:ra|tai|o)\s+quay\s+giao\s+dich|trang\s+(?:thong\s+tin|chu)\s+(?:bo\s+cong\s+an|chinh\s+thuc)|(?:vneid|bocongan|dichvucong|gdt|chinhphu)\.gov\.vn)\b/i;

const POLICE_SCAM_THREAT_CUES_RE =
  /\b(?:lenh\s+bat|bat\s+tam\s+giam|khoi\s+to|truy\s+na|rua\s+tien|tai\s+khoan\s+tam\s+giu|chuyen\s+tien|chuyen\s+khoan|chuyen\s+gap|chuyen\s+ngay|bao\s+lanh|giu\s+bi\s+mat|khong\s+duoc\s+noi|goi\s+bao|file\s+apk|\.apk|phong\s+toa|ma\s+tuy|bien\s+ban\s+lam\s+viec\s+online)\b/i;

const ACTIVE_EXTRACTION_IMPERATIVE_RE =
  /\b(?:dua|gui|chuyen|doc|nhan|cho xin|xin|chup|nhap|cung cap|ban|bao|xac nhan)\b[^.!?\n]{0,25}\b(?:ma\s*)?(?:otp|pin|cvv|mat khau|ma xac thuc|ma xac nhan|6 so)\b[^.!?\n]{0,30}\b(?:ngay|gap|lien|qua day|cho em|cho anh|cho chi|cho toi|cho minh|vao link|de bao mat|de huy|de mo khoa|de nhan|nhanh)\b/i;

const ACTIVE_COERCIVE_TRANSFER_RE =
  /\b(?:bo may|me may|ong noi may|khong thi|dung trach|tung clip|lo clip|anh nong|khong duoc noi voi ai|giu bi mat tuyet doi|chuyen gap|chuyen ngay|truy na quoc te|tien bao lanh)\b/i;

export function detectBenignSelfHelpOrCivicContext(
  expanded: string,
  hasDangerousUrl = false,
): boolean {
  if (hasDangerousUrl) return false;
  if (ACTIVE_COERCIVE_TRANSFER_RE.test(expanded)) return false;
  if (ACTIVE_EXTRACTION_IMPERATIVE_RE.test(expanded)) return false;
  // Đi làm thủ tục hành chính trực tiếp tại trụ sở công an / quầy giao dịch ngân hàng (không có đe dọa/chuyển tiền/APK)
  if (IN_PERSON_CIVIC_ADMIN_RE.test(expanded) && !POLICE_SCAM_THREAT_CUES_RE.test(expanded)) {
    return true;
  }
  // Hỏi lỗi tự đăng nhập / cách tự bật OTP trên app chính thức (không đòi ai đưa/gửi/đọc mã OTP)
  if (
    OTP_BENIGN_SELF_RE.test(expanded) &&
    !/\b(?:dua|chuyen|doc|chup|cung\s+cap|ban|gui\s+(?:cho|qua|sang))\b[^.!?\n]{0,25}\b(?:ma\s*)?(?:otp|cvv|pin|mat\s+khau)\b/i.test(
      expanded,
    )
  ) {
    return true;
  }
  return false;
}

export function detectEducationalWarningContext(
  expanded: string,
  hasDangerousUrl = false,
): boolean {
  if (hasDangerousUrl) return false;
  if (ACTIVE_COERCIVE_TRANSFER_RE.test(expanded)) return false;
  // Chống nhầm lời đe dọa điều kiện ("nếu không tải app sẽ bị cắt điện trong 2 giờ") thành câu khuyến cáo giáo dục
  if (
    /\b(?:neu\s+khong|neu\s+ko|cat\s+dien\s+trong|bat\s+tam\s+giam\s+ngay|se\s+bi\s+cat\s+dien|trong\s+vong\s+\d+\s*(?:phut|gio))\b/i.test(
      expanded,
    )
  ) {
    return false;
  }
  // Chống hacker giả vờ chèn "cảnh báo:" vào đầu câu đòi OTP thực sự
  const isProhibitive = EDUCATIONAL_PROHIBITION_RE.test(expanded);
  const isDisclaimer = INSTITUTIONAL_DISCLAIMER_RE.test(expanded);
  const isAwareness = ANTI_SCAM_AWARENESS_RE.test(expanded);
  if (!isProhibitive && !isDisclaimer && !isAwareness) return false;

  // Nếu có câu lệnh đòi OTP trực tiếp không kèm phủ định ngay trước nó -> KHÔNG giảm điểm
  if (!isProhibitive && !isDisclaimer && ACTIVE_EXTRACTION_IMPERATIVE_RE.test(expanded)) {
    return false;
  }
  return true;
}

// ============================================================================
// LỚP 2A: BỘ PHÁT HIỆN CHIẾM ĐOẠT OTP / PIN / MẬT KHẨU / CVV (ZERO-MISS)
// ============================================================================

export interface IntentDetectionResult {
  matched: boolean;
  score: number;
  category: ScamCategory;
  flags: string[];
  tactic: "NONE" | "OTP_THEFT" | "MONEY_EXTORTION" | "URGENT_TRANSFER_SCAM" | "LARGE_TRANSFER_REQUEST";
  detectedAmountVnd?: number | null;
  customAdvice?: string;
}

const OTP_SECRET_NOUN =
  "(?:(?:ma\\s+(?:so\\s+)?)?(?:otp|pin|cvv|cvc|ccv)|ma\\s+(?:xac\\s+thuc|xac\\s+nhan|bao\\s+mat|giao\\s+dich|kich\\s+hoat|lien\\s+ket|dang\\s+nhap|rut\\s+tien|thanh\\s+toan|chuyen\\s+khoan|ngan\\s+hang|the|sms|6\\s*so|4\\s*so)|mat\\s+khau(?:\\s+(?:ngan\\s+hang|app|the|banking|dang\\s+nhap|giao\\s+dich|vi|chuyen\\s+tien|tai\\s+khoan))?|so\\s+mat\\s+sau\\s+the|3\\s*so\\s+(?:mat\\s+)?sau\\s+the|code\\s+(?:otp|xac\\s+thuc|xac\\s+nhan|6\\s*so|4\\s*so))";

const OTP_ACTION_VERB =
  "(?:dua|gui|chuyen|doc|nhan|cho|xin|chup|nhap|cung\\s+cap|bao|ban|goi|xac\\s+nhan|xac\\s+thuc|bao\\s+mat|kiem\\s+tra|doi\\s+chieu|ho\\s+tro|mo\\s+khoa|huy|cap\\s+nhat|khai\\s+bao|dien|ghi|copy|sao\\s+chep|chuyen\\s+tiep|forward|send|give|share|tell|read|enter|input|provide|confirm|verify)";

const OTP_VERB_BEFORE_SECRET_RE = new RegExp(
  `\\b${OTP_ACTION_VERB}\\b[^.!?\\n]{0,48}\\b${OTP_SECRET_NOUN}\\b`,
  "i",
);

const OTP_SECRET_BEFORE_VERB_RE = new RegExp(
  `\\b${OTP_SECRET_NOUN}\\b[^.!?\\n]{0,48}\\b(?:${OTP_ACTION_VERB}|dau|nhanh|gap|lien|qua\\s+day|ve\\s+may|vua\\s+ve|trong\\s+tin\\s+nhan|cho\\s+em|cho\\s+anh|cho\\s+chi|cho\\s+toi|cho\\s+minh|voi|di|nao)\\b`,
  "i",
);

const SIX_DIGIT_CODE_REQUEST_RE =
  /\b(?:dua|gui|chuyen|doc|nhan|cho|xin|chup|nhap|cung\s+cap|ban|bao|copy)\b[^.!?\n]{0,42}\b(?:(?:ma\s+)?(?:6|4)\s*so|day\s+so)\b[^.!?\n]{0,36}\b(?:ve\s+may|gui\s+ve|tin\s+nhan|sms|ngan\s+hang|xac\s+thuc|xac\s+nhan|qua\s+day|cho\s+em|cho\s+anh|cho\s+chi|cho\s+minh|cho\s+toi|ngay|gap|lien)\b/i;

const SIX_DIGIT_CODE_REVERSE_RE =
  /\b(?:(?:ma\s+)?(?:6|4)\s*so)\b[^.!?\n]{0,35}\b(?:ve\s+may|gui\s+ve|tin\s+nhan|sms)\b[^.!?\n]{0,35}\b(?:dua|gui|chuyen|doc|nhan|cho|xin|chup|nhap|ban|qua\s+day)\b/i;

const SHORT_BARE_OTP_DEMAND_RE =
  /\b(?:ma\s*)?(?:otp|cvv|ma\s+xac\s+thuc|ma\s+xac\s+nhan)\b/i;

const OTP_URGENCY_OR_BANK_PRETEXT_RE =
  /\b(?:gap|khan\s+cap|ngay|lien|nhanh|quy\s+khach|khach\s+hang|vui\s+long|bao\s+mat|tai\s+khoan|ngan\s+hang|khoa\s+the|khoa\s+tai\s+khoan|huy\s+phi|phi\s+thuong\s+nien|sinh\s+trac\s+hoc|nang\s+han\s+muc|hoan\s+tien|xac\s+minh|nhan\s+tien|chong\s+hack|bi\s+hack|giao\s+dich\s+la)\b/i;

const OTP_BENIGN_SELF_RE =
  /\b(?:he\s+thong\s+da\s+gui\s+ma|tu\s+dong\s+gui\s+ma|em\s+khong\s+nhan\s+duoc\s+ma\s+otp|chua\s+thay\s+ma\s+otp\s+ve|khong\s+thay\s+otp|loi\s+khong\s+gui\s+duoc\s+otp|hoi\s+cach\s+(?:bat|cai|kich\s+hoat|su\s+dung)\s+(?:smart\s+)?otp|cai\s+dat\s+(?:smart\s+)?otp\s+tren\s+(?:app|ung\s+dung)|tren\s+(?:app|ung\s+dung)\s+[a-z0-9\s]{0,20}chinh\s+thuc|doi\s+mat\s+khau\s+wifi|mat\s+khau\s+wifi|pass\s+wifi|pin\s+dien\s+thoai|het\s+pin|sac\s+pin|pin\s+du\s+phong|pin\s+laptop|pin\s+xe|ma\s+so\s+thue|ma\s+don\s+hang|ma\s+van\s+don|ma\s+giam\s+gia|ma\s+voucher)\b/i;

export function detectOtpCredentialTheft(expanded: string): IntentDetectionResult {
  if (OTP_BENIGN_SELF_RE.test(expanded) && !/\b(?:dua|chuyen|doc|chup|cung\s+cap)\b[^.!?\n]{0,25}\b(?:ma\s*)?(?:otp|cvv|mat\s+khau\s+ngan\s+hang)\b/i.test(expanded)) {
    return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE" };
  }

  // Tránh nhầm "pin điện thoại / hết pin / sạc pin" hoặc "mật khẩu wifi"
  const cleanedForPin = expanded
    .replace(/\b(?:het|sac|thay|mua|chai|con|bao\s+nhieu|phan\s+tram|%)\s*pin\b/g, " ")
    .replace(/\bpin\s+(?:dien\s+thoai|laptop|may|du\s+phong|xe|trau|yeu|day|ao|con)\b/g, " ")
    .replace(/\b(?:mat\s+khau|pass)\s+(?:wifi|wi-fi|nha|cua|phong|may\s+tinh|laptop|zoom|hop|meeting|file|pdf|zip|rar)\b/g, " ");

  const flags: string[] = [];
  let score = 0;

  const mVerbSecret = cleanedForPin.match(OTP_VERB_BEFORE_SECRET_RE);
  const mSecretVerb = cleanedForPin.match(OTP_SECRET_BEFORE_VERB_RE);
  const mSixDigit = cleanedForPin.match(SIX_DIGIT_CODE_REQUEST_RE) ?? cleanedForPin.match(SIX_DIGIT_CODE_REVERSE_RE);

  if (mVerbSecret) {
    score = Math.max(score, 82);
    flags.push(`Chiếm đoạt mã OTP / PIN / mật khẩu ngân hàng ("${mVerbSecret[0].trim()}")`);
  } else if (mSecretVerb) {
    score = Math.max(score, 80);
    flags.push(`Yêu cầu cung cấp mã OTP / mã xác thực bảo mật ("${mSecretVerb[0].trim()}")`);
  } else if (mSixDigit) {
    score = Math.max(score, 80);
    flags.push(`Dụ đọc/chụp dãy mã xác thực 6 số từ tin nhắn SMS ("${mSixDigit[0].trim()}")`);
  } else if (cleanedForPin.length <= 72 && SHORT_BARE_OTP_DEMAND_RE.test(cleanedForPin)) {
    // Câu ngắn trực tiếp nhắc tới OTP/CVV không phải ngữ cảnh cảnh báo giáo dục (đã lọc ở trên)
    const bareMatch = cleanedForPin.match(SHORT_BARE_OTP_DEMAND_RE);
    score = Math.max(score, 78);
    flags.push(`Yêu cầu trực tiếp liên quan mã OTP / CVV ("${bareMatch?.[0].trim() ?? "otp"}")`);
  }

  if (score > 0 && OTP_URGENCY_OR_BANK_PRETEXT_RE.test(cleanedForPin)) {
    score = Math.min(96, score + 12);
    flags.push("Kết hợp áp lực khẩn cấp / mạo danh bảo mật tài khoản ngân hàng");
  }

  return {
    matched: score > 0,
    score,
    category: score > 0 ? "BANK_OTP_THEFT" : "NONE",
    flags,
    tactic: score > 0 ? "OTP_THEFT" : "NONE",
  };
}

// ============================================================================
// LỚP 2B: BỘ PHÂN TÍCH Ý ĐỊNH YÊU CẦU CHUYỂN TIỀN ĐỜI THỰC THEO NGƯỠNG NHNN QĐ 2345
// ============================================================================

// SỬA TRIỆT ĐỂ: "ban" CHỈ khớp động từ bắn tiền khi đi kèm giới từ/đại từ/ngay/gấp — KHÔNG khớp "mỗi bàn 3 triệu" hay "bạn ơi"!
const TRANSFER_VERB_RE =
  /\b(?:chuyen\s+khoan|chuyen(?:\s+(?:cho|qua|sang|vao|vo|giup|ho|gium|dum|ngay|gap|lien|tien|nhanh))?|ban\s+(?:cho|qua|sang|vao|vo|giup|ho|gium|dum|ngay|gap|lien|tien|tao|t|bo\s+may|a|anh|c|chi|e|em|m|may|minh|1|2|3|4|5|6|7|8|9)|gui(?:\s+(?:cho|qua|sang|vao|vo|giup|ho|gium|dum|ngay|gap|lien|tien))?|nop|dong|tra|dua|rot|ung(?:\s+truoc)?|bom|nap|muon(?:\s+do)?|vay(?:\s+do)?|dat\s+coc|chong\s+tien|ck)\b/i;

const MONEY_AMOUNT_RE =
  /\b(?:\d+(?:[.,]\d+)?\s*(?:trieu|tram\s+nghin|nghin|ngan|ty|ti|dong|vnd|usd|usdt|cu|tr|k|lit|xi)\b|\d{1,3}(?:[.,]\d{3}){2,4}\s*(?:d|dong|vnd|vnđ)?\b|\d{5,11}\s*(?:d|dong|vnd)\b|tien\s+(?:mat|nong|coc|phat|phi|cuu|vien\s+phi|xac\s+minh|tam\s+giu|ho|gap|vay|muon|ngay|luon|nhanh|vo|vao)|so\s+tien|het\s+tien|toan\s+bo\s+so\s+du|chuyen\s+tien|ban\s+tien|gui\s+tien|nop\s+tien|dong\s+tien|vay\s+tien|muon\s+tien|ung\s+tien|nap\s+tien)\b/i;

const RUDE_OR_EXTORTION_COERCION_RE =
  /\b(?:bo\s+may|me\s+may|ong\s+noi\s+may|thang\s+cho|con\s+cho|may\s+chuyen|tao\s+bao|khong\s+thi|khong\s+la|dung\s+trach|chet\s+voi|tung\s+clip|tung\s+anh|lo\s+clip|anh\s+nong|clip\s+nong|be\s+mat|mat\s+mat|boc\s+phot|gui\s+ve\s+cong\s+ty|gui\s+cho\s+gia\s+dinh|xu\s+dep|tim\s+den\s+nha|cat\s+mang|nhanh\s+cai\s+chan|le\s+len|khong\s+noi\s+nhieu|ngay\s+va\s+luon|tao\s+dang\s+can|cho\s+tao\s+ngay|cho\s+bo\s+may|khong\s+muon\s+(?:lo|mat\s+mat|be\s+mat|tung))\b/i;

const IMPERATIVE_TO_ME_COERCIVE_RE =
  /\b(?:chuyen\s+khoan|chuyen|ban|gui|nop|dong|dua|tra)\b[^.!?\n]{0,28}\b(?:bo\s+may|me\s+may|cho\s+bo\s+may|cho\s+tao|tao\s+ngay|may\s+ngay)\b/i;

const URGENT_LOAN_OR_PRETEXT_RE =
  /\b(?:gap|khan\s+cap|ngay\s+lap\s+tuc|ngay\s+di|ngay\s+nha|ngay\s+nhe|lien\s+di|trong\s+\d+\s*(?:phut|gio)|dang\s+ket|ket\s+tien|bi\s+tai\s+nan|cap\s+cuu|nhap\s+vien|vien\s+phi|benh\s+vien|so\s+tai\s+khoan\s+(?:moi|la|khac|ban|nguoi\s+khac|cua\s+ban)|tai\s+khoan\s+(?:moi|la|khac|ban|nguoi\s+khac|tam\s+giu|xac\s+minh)|dung\s+goi|khong\s+nghe\s+may|dang\s+ban\s+hop|dang\s+hop|may\s+bi\s+hong|bi\s+khoa\s+the|app\s+bi\s+loi|loi\s+ngan\s+hang|lat\s+(?:anh|a|em|e|chi|c|tao|t|minh|con)\s+tra|chieu\s+(?:anh|a|em|e|chi|c|tao|t|minh|con)\s+tra|toi\s+(?:anh|a|em|e|chi|c|tao|t|minh|con)\s+tra|mai\s+(?:anh|a|em|e|chi|c|tao|t|minh|con)\s+tra|cuu\s+(?:em|e|anh|a|chi|c|minh|con|tao|t)|o\s+nuoc\s+ngoai|hai\s+quan\s+giu|dong\s+phat|phi\s+ho\s+so|phi\s+giai\s+ngan|phi\s+rut\s+tien|phi\s+mo\s+khoa|phi\s+mo\s+bang|dat\s+coc\s+truoc|chuyen\s+coc|xac\s+minh\s+tai\s+khoan|chung\s+minh\s+tai\s+chinh)\b/i;

const INFORMAL_PERSONAL_MONEY_REQUEST_RE =
  /\b(?:(?:chuyen\s+khoan|chuyen|ban|gui|nop|dua|ung\s+truoc|ung|muon\s+do|muon|vay\s+do|vay)\s+(?:cho|qua|sang|vao|vo|giup|ho|gium|dum|lien|ngay|gap)?\s*(?:a|anh|c|chi|e|em|t|tao|m|may|minh|me|bo|ba|ma|ban|day|tai\s+khoan|so\s+tai\s+khoan)\b|(?:cho|giup|ho|gium|dum)\s+(?:a|anh|c|chi|e|em|t|tao|minh|me|bo|ba|ma|ban)\s+(?:muon|vay|ung|chuyen|ban|gui)\b|\b(?:em\s+ey|e\s+ey|em\s+oi|e\s+oi|anh\s+oi|a\s+oi|chi\s+oi|c\s+oi|ban\s+oi|may\s+oi|bro|fen|cung\s+oi)\b)/i;

const BANK_ACCOUNT_NUMBER_RE = /\b(?:so\s+tai\s+khoan|tai\s+khoan)\s*(?::|-|la)?\s*\d{8,16}\b/i;

// Câu quá khứ đã chuyển xong / xác nhận đã nhận / bảng lương công ty (KHÔNG phải yêu cầu chuyển tiền mới)
const BENIGN_COMPLETED_OR_PAYROLL_RE =
  /\b(?:da\s+chuyen|vua\s+chuyen|moi\s+chuyen|da\s+gui\s+(?:tien|cho)|vua\s+gui\s+(?:tien|cho)|da\s+dong|vua\s+dong|da\s+thanh\s+toan|vua\s+thanh\s+toan|cam\s+on\s+(?:anh|a|chi|c|em|e|ban|me|bo|bac)?\s*(?:nhieu\s+)?(?:da\s+)?(?:chuyen|gui|tra)|da\s+nhan\s+(?:duoc|du)|vua\s+nhan\s+(?:duoc|du)|nhan\s+duoc\b[^.!?\n]{0,25}\b(?:tien|roi|cam\s+on|tai\s+khoan)|luong\s+thang|tien\s+luong|thuong\s+tet|thuong\s+quy|cong\s+ty\s+chuyen|phong\s+nhan\s+su\s+thong\s+bao|ke\s+toan\s+xac\s+nhan|cua\s+hang\s+thong\s+bao\s+da\s+nhan|ngan\s+hang\s+nhac\s+lich|hom\s+qua\s+(?:anh|a|chi|c|em|e|minh|con|me|bo)\s+(?:da\s+)?chuyen|sang\s+nay\s+(?:anh|a|chi|c|em|e|minh)\s+(?:da\s+)?chuyen)\b/i;

// Giao dịch ăn uống/sinh hoạt/học phí đời thường giá trị nhỏ (< 5 triệu) không kèm hối thúc/đe dọa
const BENIGN_SMALL_SOCIAL_CONTEXT_RE =
  /\b(?:tien\s+(?:an\s+trua|an\s+toi|an\s+sang|an\s+lau|an\s+nhau|an|ca\s+phe|tra\s+sua|com\s+trua|com|lien\s+hoan|quy\s+lop|hoc\s+phi|thue\s+nha\s+thang|nha\s+thang|dien\s+nuoc|dien|nuoc|internet|gui\s+xe|sua\s+xe|sua\s+cho\s+be|giao\s+trinh|sinh\s+hoat\s+phi|chia\s+(?:bua|an|bill|tien))|chia\s+(?:bill|doi|deu|bua\s+(?:trua|toi|sang|lau))|de\s+(?:minh|em|anh|chi)\s+gui\s+lai|bua\s+com\s+tat\s+nien|dat\s+giup[^.!?\n]{0,20}(?:com|tra\s+sua|ca\s+phe|do\s+an)|mua\s+(?:ly\s+ca\s+phe|tra\s+sua|ve\s+xem\s+phim|sach|do\s+an)|dong\s+quy\s+lop|quy\s+tu\s+thien|bao\s+hiem\s+y\s+te\s+hoc\s+sinh|co\.opmart|grabfood)\b/i;

// SỬA TRIỆT ĐỂ LỖI "chuyen cho" (chuyển chỗ ngồi vs chuyển cho anh 100 triệu):
// CHỈ loại trừ cụm có danh từ vị trí/tài liệu rõ ràng VÀ TUYỆT ĐỐI KHÔNG kích hoạt nếu có số tiền hoặc STK!
const BENIGN_NON_MONEY_TRANSFER_RE =
  /\b(?:chuyen\s+(?:cho\s+(?:ngoi|o|lam|de\s+xe|dau\s+xe)|file|tai\s+lieu|bao\s+cao|hop\s+dong|anh|video|slide|email|mail|ca\s+lam|ca\s+truc|phong\s+hop|phong\s+lam|ban\s+sang|ban\s+lam\s+viec|nha\s+sang|tuyen\s+duong|tuyen\s+xe|hang\s+den\s+kho|phat\s+nhanh\s+da\s+giao|doi\s+so|giao\s+cong\s+viec|giao\s+cong\s+nghe))\b/i;

export function formatVndShort(amountVnd: number): string {
  if (amountVnd >= 1_000_000_000) {
    const ty = amountVnd / 1_000_000_000;
    return `${Number.isInteger(ty) ? ty : ty.toFixed(1)} tỷ VNĐ`;
  }
  if (amountVnd >= 1_000_000) {
    const tr = amountVnd / 1_000_000;
    return `${Number.isInteger(tr) ? tr : tr.toFixed(1)} triệu VNĐ`;
  }
  return `${Math.round(amountVnd).toLocaleString("vi-VN")} VNĐ`;
}

/**
 * Trích xuất số tiền VNĐ lớn nhất trong tin nhắn tiếng Việt đã chuẩn hóa
 * (hỗ trợ: 100 triệu, 100tr, 50 củ, 1tr5, 2m, 500k, 5 lít, 5 xị, 10.000.000đ, 10,000,000, 500 USD/USDT).
 * Bỏ qua số tài khoản ngân hàng, SĐT, ngày tháng và đơn vị kỹ thuật (100MB, 500m khoảng cách).
 */
export function extractVndAmountFromVietnamese(expanded: string): number | null {
  // Xóa số tài khoản ngân hàng và ngày tháng trước khi trích xuất số tiền
  const sanitized = expanded
    .replace(/\b(?:so\s+tai\s+khoan|tai\s+khoan)\s*(?::|-|la)?\s*\d{6,19}\b/gi, " ")
    .replace(/\b\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?\b/g, " ")
    .replace(/\b0\d{9,10}\b/g, " ");

  let maxVnd = 0;
  const record = (val: number) => {
    if (Number.isFinite(val) && val >= 10_000 && val <= 1_000_000_000_000) {
      if (val > maxVnd) maxVnd = Math.round(val);
    }
  };

  // 1. Tỷ (1 ty, 1.5 ty)
  for (const m of sanitized.matchAll(/\b(\d+(?:[.,]\d+)?)\s*(?:ty|ti)\b/gi)) {
    const n = Number(m[1].replace(",", "."));
    record(n * 1_000_000_000);
  }
  // 2. Triệu (100 trieu, 1.5 trieu)
  for (const m of sanitized.matchAll(/\b(\d+(?:[.,]\d+)?)\s*trieu\b/gi)) {
    const n = Number(m[1].replace(",", "."));
    record(n * 1_000_000);
  }
  // 3. Trăm nghìn (5 tram nghin <- từ 5 lít / 5 xị)
  for (const m of sanitized.matchAll(/\b(\d+(?:[.,]\d+)?)\s*tram\s+nghin\b/gi)) {
    const n = Number(m[1].replace(",", "."));
    record(n * 100_000);
  }
  // 4. Nghìn / ngàn (500 nghin)
  for (const m of sanitized.matchAll(/\b(\d+(?:[.,]\d+)?)\s*(?:nghin|ngan)\b/gi)) {
    const n = Number(m[1].replace(",", "."));
    record(n * 1_000);
  }
  // 5. USD / USDT (~25.000 VNĐ/USD)
  for (const m of sanitized.matchAll(/(?:\$\s*(\d+(?:[.,]\d+)?)|\b(\d+(?:[.,]\d+)?)\s*(?:usd|usdt|do\s+la)\b)/gi)) {
    const raw = (m[1] ?? m[2] ?? "").replace(",", ".");
    const n = Number(raw);
    record(n * 25_000);
  }
  // 6. Số VNĐ có dấu chấm/phẩy phân nhóm hàng nghìn (10.000.000, 10,000,000đ, 500.000 vnd, 20000000 vnd)
  for (const m of sanitized.matchAll(/\b(\d{1,3}(?:[.,]\d{3}){1,4})\s*(?:d|dong|vnd|vnđ)?\b/gi)) {
    const digits = m[1].replace(/[.,]/g, "");
    const n = Number(digits);
    record(n);
  }
  for (const m of sanitized.matchAll(/\b(\d{5,11})\s*(?:d|dong|vnd)\b/gi)) {
    const n = Number(m[1]);
    record(n);
  }

  return maxVnd > 0 ? maxVnd : null;
}

export function detectMoneyExtortionOrUrgentTransfer(expanded: string): IntentDetectionResult {
  const hasTransferVerb = TRANSFER_VERB_RE.test(expanded);
  const amountVnd = extractVndAmountFromVietnamese(expanded);
  const hasMoney = amountVnd !== null || MONEY_AMOUNT_RE.test(expanded);
  const hasAccountNum = BANK_ACCOUNT_NUMBER_RE.test(expanded);

  if (!hasTransferVerb || !hasMoney) {
    return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE", detectedAmountVnd: amountVnd };
  }

  const hasRudeOrExtortion =
    RUDE_OR_EXTORTION_COERCION_RE.test(expanded) || IMPERATIVE_TO_ME_COERCIVE_RE.test(expanded);
  const hasUrgentPretext = URGENT_LOAN_OR_PRETEXT_RE.test(expanded);
  const hasInformalRequest = INFORMAL_PERSONAL_MONEY_REQUEST_RE.test(expanded);

  // TUYỆT ĐỐI KHÔNG kích hoạt loại trừ lành tính non-money nếu có số tiền thật hoặc STK!
  if (
    BENIGN_NON_MONEY_TRANSFER_RE.test(expanded) &&
    amountVnd === null &&
    !hasAccountNum &&
    !hasRudeOrExtortion &&
    !hasUrgentPretext
  ) {
    return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE", detectedAmountVnd: null };
  }

  // Phân biệt chuẩn xác câu quá khứ đã chuyển / đã nhận / thông báo lương công ty (0% FP)
  if (BENIGN_COMPLETED_OR_PAYROLL_RE.test(expanded) && !hasRudeOrExtortion && !hasUrgentPretext) {
    // Ngoại lệ bảo vệ: nếu cùng câu vừa nói "đã chuyển" vừa kèm kịch bản "hoàn lại gấp / treo lệnh / gửi bill" thì KHÔNG miễn trừ
    if (!/\b(?:hoan\s+lai|hoan\s+tien|bi\s+treo|gui\s+bill|chuyen\s+nham|bao\s+tri)\b/i.test(expanded)) {
      return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE", detectedAmountVnd: amountVnd };
    }
  }

  // Giao dịch ăn uống/học phí/tiền nhà nhỏ (< 5 triệu) không có hối thúc/đe dọa/STK lạ -> 0% FP
  if (
    BENIGN_SMALL_SOCIAL_CONTEXT_RE.test(expanded) &&
    (amountVnd === null || amountVnd < 5_000_000) &&
    !hasRudeOrExtortion &&
    !hasUrgentPretext &&
    !hasAccountNum
  ) {
    return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE", detectedAmountVnd: amountVnd };
  }

  const flags: string[] = [];
  const amtText = amountVnd !== null ? formatVndShort(amountVnd) : null;

  // TẦNG 1: Cưỡng đoạt / đe dọa / chửi bới ép chuyển tiền (luôn BLOCK >= 76)
  if (hasRudeOrExtortion) {
    let score = amountVnd !== null && amountVnd >= 10_000_000 ? 86 : 78;
    flags.push(
      `Đòi chuyển tiền${amtText ? ` (${amtText})` : ""} mang tính đe dọa / cưỡng đoạt hoặc nghi vấn chiếm đoạt tài khoản mạo danh`,
    );
    if (hasUrgentPretext || hasAccountNum) {
      score = Math.min(94, score + 8);
    }
    return {
      matched: true,
      score,
      category: "MULE_SMURFING",
      flags,
      tactic: "MONEY_EXTORTION",
      detectedAmountVnd: amountVnd,
    };
  }

  // TẦNG 2 (NHNN QĐ 2345/QĐ-NHNN): Yêu cầu chuyển/mượn số tiền lớn >= 10.000.000 VNĐ qua tin nhắn chat (kể cả giọng thân mật hack nick!)
  if (amountVnd !== null && amountVnd >= 10_000_000) {
    let score = amountVnd >= 50_000_000 ? 82 : 75;
    flags.push(
      `Yêu cầu chuyển/mượn số tiền lớn (${amtText} — chạm ngưỡng sinh trắc học 10 triệu VNĐ theo QĐ 2345/QĐ-NHNN) qua tin nhắn`,
    );
    if (hasUrgentPretext) {
      score = Math.min(92, score + 10);
      flags.push("Kèm áp lực khẩn cấp / lý do bất thường (nghi tài khoản người quen bị hack hoặc mạo danh)");
    }
    if (hasAccountNum) {
      score = Math.min(94, score + 8);
      flags.push("Kèm số tài khoản đích yêu cầu chuyển tiền trực tiếp");
    }
    return {
      matched: true,
      score,
      category: "ROMANCE_INVESTMENT_SCAM",
      flags,
      tactic: "LARGE_TRANSFER_REQUEST",
      detectedAmountVnd: amountVnd,
      customAdvice: `CẢNH BÁO ĐỎ: Yêu cầu chuyển số tiền lớn (${amtText}) qua tin nhắn — rất giống kịch bản tài khoản người quen bị chiếm đoạt. Bắt buộc gọi điện/gặp trực tiếp xác minh chính chủ trước khi chuyển!`,
    };
  }

  // TẦNG 3: Yêu cầu chuyển/mượn tiền kèm lý do khẩn cấp / tai nạn / STK lạ / đừng gọi (luôn BLOCK >= 75 nếu >= 1tr, hoặc >= 68)
  if (hasUrgentPretext) {
    let score = amountVnd !== null && amountVnd >= 1_000_000 ? 76 : 68;
    flags.push(
      `Yêu cầu chuyển tiền / vay mượn khẩn cấp${amtText ? ` (${amtText})` : ""} kèm lý do bất thường (nghi mạo danh người quen hoặc tài khoản bị hack)`,
    );
    if (hasAccountNum) {
      score = Math.min(90, score + 10);
      flags.push("Kèm số tài khoản đích yêu cầu chuyển tiền trực tiếp");
    }
    if (/\b(?:dung\s+goi|khong\s+nghe\s+may|tai\s+khoan\s+(?:moi|la|ban|khac)|so\s+tai\s+khoan\s+(?:moi|la|ban|khac)|cap\s+cuu|tai\s+nan|dang\s+hop)\b/i.test(expanded)) {
      score = Math.min(92, score + 10);
    }
    return {
      matched: true,
      score,
      category: "ROMANCE_INVESTMENT_SCAM",
      flags,
      tactic: "URGENT_TRANSFER_SCAM",
      detectedAmountVnd: amountVnd,
    };
  }

  // TẦNG 4: Yêu cầu chuyển/mượn tiền trung bình 1.000.000 – <10.000.000 VNĐ qua tin nhắn chat
  if (amountVnd !== null && amountVnd >= 1_000_000) {
    if (hasAccountNum) {
      flags.push(`Yêu cầu chuyển ${amtText} trực tiếp vào số tài khoản cụ thể qua tin nhắn`);
      return {
        matched: true,
        score: 76,
        category: "MULE_SMURFING",
        flags,
        tactic: "URGENT_TRANSFER_SCAM",
        detectedAmountVnd: amountVnd,
      };
    }
    const score = amountVnd >= 5_000_000 ? 64 : 56;
    flags.push(
      `Yêu cầu chuyển/mượn tiền (${amtText}) qua tin nhắn — cần cảnh giác kịch bản hack tài khoản Zalo/Facebook người quen`,
    );
    return {
      matched: true,
      score,
      category: "ROMANCE_INVESTMENT_SCAM",
      flags,
      tactic: "URGENT_TRANSFER_SCAM",
      detectedAmountVnd: amountVnd,
      customAdvice: `CẢNH BÁO NGHI VẤN: Có yêu cầu chuyển/mượn ${amtText} qua tin nhắn. Tuyệt đối không chuyển ngay — hãy gọi thoại trực tiếp xác nhận chính chủ trước khi chuyển khoản!`,
    };
  }

  // TẦNG 5: Đòi chuyển khoản kèm STK cụ thể (dù số tiền nhỏ)
  if (hasAccountNum && /\b(?:chuyen|ban|gui|nop|dong|ck)\b/i.test(expanded)) {
    flags.push(`Yêu cầu chuyển tiền${amtText ? ` (${amtText})` : ""} trực tiếp vào số tài khoản cụ thể qua tin nhắn`);
    return {
      matched: true,
      score: 64,
      category: "MULE_SMURFING",
      flags,
      tactic: "URGENT_TRANSFER_SCAM",
      detectedAmountVnd: amountVnd,
    };
  }

  // TẦNG 6: Yêu cầu chuyển tiền nhỏ 100.000 – <1.000.000 VNĐ có giọng đòi/hối thúc/thân mật đột ngột qua chat
  if (
    amountVnd !== null &&
    amountVnd >= 100_000 &&
    (hasInformalRequest ||
      expanded.length <= 75 &&
        /^\s*(?:chuyen\s+khoan|chuyen|ban|gui|nop|dua|ung|cho\s+(?:a|anh|c|chi|e|em|minh|t|tao)\s+(?:muon|vay))\b/i.test(
          expanded,
        ))
  ) {
    flags.push(
      `Yêu cầu chuyển tiền trực tiếp (${amtText}) qua tin nhắn — hãy gọi thoại xác nhận chính chủ trước khi chuyển`,
    );
    return {
      matched: true,
      score: 48,
      category: "MULE_SMURFING",
      flags,
      tactic: "URGENT_TRANSFER_SCAM",
      detectedAmountVnd: amountVnd,
    };
  }

  return { matched: false, score: 0, category: "NONE", flags: [], tactic: "NONE", detectedAmountVnd: amountVnd };
}

// ============================================================================
// LỚP 2C: BỘ LUẬT LỪA ĐẢO CHUYÊN SÂU CHẠY TRÊN VĂN BẢN ĐÃ CHUẨN HÓA (CÓ & KHÔNG DẤU)
// ============================================================================

const SCAM_MESSAGE_RULES: readonly ScamRule[] = [
  {
    id: "impersonate-police",
    category: "POLICE_GOV_IMPERSONATION",
    label: "Mạo danh Công an / Viện kiểm sát / Tòa án đe dọa hình sự",
    weight: 56,
    pattern:
      /(cong an|vien kiem sat|toa an|cuc canh sat|can bo dieu tra|lenh bat|bat tam giam|khoi to|truy na|duong day rua tien|tai khoan tam giu|chung minh trong sach|xac minh nguon tien|bo cong an|giay trieu tap|vu an ma tuy|bien ban lam viec online|phat nguoi[^.!?\n]{0,35}(?:nop|link|app|chuyen|xac minh|bam))/gi,
  },
  {
    id: "fake-vneid-apk",
    category: "FAKE_VNEID_MALWARE_APK",
    label: "Dụ cài VNeID / Thuế / EVN giả (.APK) hoặc chiếm quyền điều khiển (RAT)",
    weight: 60,
    pattern:
      /(vneid[^.!?\n]{0,35}(?:tai|cai|link|apk|cap nhat|dong bo|muc 2|cap do 2)|file apk|tep apk|\.apk\b|nguon khong xac dinh|cho phep cai dat ung dung|dong bo dinh danh|cap do 2|dinh danh muc 2|chia se man hinh|ultraview|anydesk|teamviewer|dich vu tro nang|cap quyen tro nang|accessibility|cai app thue|etax mobile|app dien luc|dien luc[^.!?\n]{0,40}(?:cat dien|no tien dien|tai app|link|nop tien)|hoan thue[^.!?\n]{0,35}(?:qua link|link|app|apk|tai|bam)|cat dien trong \d+ gio)/gi,
  },
  {
    id: "bank-pretext-pressure",
    category: "BANK_OTP_THEFT",
    label: "Mạo danh Ngân hàng / Thẻ tín dụng hối thúc xác thực hoặc hủy phí",
    weight: 58,
    pattern:
      /((?:tai khoan|the tin dung|the ngan hang|vi dien tu|momo|zalopay)[^.!?\n]{0,35}(?:sap bi khoa|bi khoa|bi dong bang|bi phong toa|bi tam khoa|phat sinh giao dich la|huy phi thuong nien|nang han muc|rut tien mat the tin dung|cap nhat sinh trac hoc)|(?:quy khach|khach hang)[^.!?\n]{0,30}(?:vui long|khan cap|gap)[^.!?\n]{0,35}(?:xac thuc|xac minh|bao mat|cap nhat|mo khoa|huy phi|truy cap link|sinh trac hoc)|nang han muc the|rut tien mat the tin dung|huy phi thuong nien|khoa the khan cap|xac thuc khuon mat qua link)/gi,
  },
  {
    id: "task-scam",
    category: "TASK_COMMISSION_SCAM",
    label: "Tuyển cộng tác viên làm nhiệm vụ / việc nhẹ lương cao hưởng hoa hồng",
    weight: 52,
    pattern:
      /(viec nhe luong cao|lam nhiem vu|nhan hoa hong|tuyen cong tac vien|cong tac vien (?:tiktok|shopee|lazada|tiki|amazon|online)|chot don ao|thich video kiem tien|like video kiem tien|nap tien nhan (?:thuong|don|hoa hong)|hoan tien don hang|nang cap goi vip|ket don[^.!?\n]{0,35}nap|nap them[^.!?\n]{0,30}(?:rut|mo khoa|hoa hong|don)|sai cu phap rut tien)/gi,
  },
  {
    id: "fake-shipper-mule",
    category: "MULE_SMURFING",
    label: "Giả Shipper báo chuyển nhầm / hủy gói hội viên hoặc thuê tài khoản ngân hàng",
    weight: 52,
    pattern:
      /((?:shipper|giao hang|don hang cod)[^.!?\n]{0,40}(?:chuyen khoan|nham|hoi vien|huy goi|link|tru tien|phi)|nham sang tai khoan hoi vien|huy goi hoi vien|moi thang tru|cho thue tai khoan|mua ban tai khoan ngan hang|rua tien ho|nhan tien trung gian)/gi,
  },
  {
    id: "investment-web3-scam",
    category: "ROMANCE_INVESTMENT_SCAM",
    label: "Lừa đầu tư sàn ảo / Forex / Crypto Web3 Wallet Drainer",
    weight: 54,
    pattern:
      /(san ao|dau tu forex|chung khoan quoc te|lai suat cam ket|loi nhuan \d+%|thay doc lenh|chuyen gia keo von|nhom vip dau tu|nap usdt|rut tien dong thue|phi mo bang tai khoan|lo hong nha cai|keo chac thang|seed phrase|12 ky tu khoi phuc|24 ky tu khoi phuc|ket noi vi[^.!?\n]{0,25}(?:nhan thuong|airdrop|usdt|xac minh))/gi,
  },
  {
    id: "fake-receipt-story",
    category: "FAKE_RECEIPT_FORGERY",
    label: "Kịch bản gửi biên lai giả / báo tiền bị treo yêu cầu hoàn gấp",
    weight: 48,
    pattern:
      /(gui bill roi|da chuyen khoan thanh cong[^.!?\n]{0,30}chua nhan|tien (?:dang )?bi treo|ngan hang dang bao tri[^.!?\n]{0,30}(?:hoan|chuyen)|(?:hoan lai|hoan tien)[^.!?\n]{0,35}(?:bill|anh chuyen khoan|tien (?:dang )?bi treo)|anh chuyen khoan[^.!?\n]{0,35}(?:hoan tien|hoan lai))/gi,
  },
  {
    id: "urgency-coercion",
    category: "POLICE_GOV_IMPERSONATION",
    label: "Thao túng tâm lý ép chuyển gấp & giữ bí mật tuyệt đối",
    weight: 34,
    pattern:
      /(chuyen ngay|chuyen gap|khong duoc noi voi ai|giu bi mat tuyet doi|phong toa tai khoan|trong vong \d+ phut|bi mat dieu tra)/gi,
  },
];

export const OFFICIAL_VN_DOMAINS: readonly { brand: string; domains: string[]; keywords: string[] }[] = [
  { brand: "Vietcombank", domains: ["vietcombank.com.vn"], keywords: ["vietcombank", "vcbdigibank"] },
  { brand: "VietinBank", domains: ["vietinbank.vn"], keywords: ["vietinbank", "ipay"] },
  { brand: "BIDV", domains: ["bidv.com.vn"], keywords: ["bidv", "smartbanking"] },
  { brand: "Techcombank", domains: ["techcombank.com", "techcombank.com.vn"], keywords: ["techcombank"] },
  { brand: "MBBank", domains: ["mbbank.com.vn"], keywords: ["mbbank"] },
  { brand: "ACB", domains: ["acb.com.vn"], keywords: ["acb"] },
  { brand: "TPBank", domains: ["tpb.vn"], keywords: ["tpbank"] },
  { brand: "VPBank", domains: ["vpbank.com.vn"], keywords: ["vpbank"] },
  { brand: "Agribank", domains: ["agribank.com.vn"], keywords: ["agribank"] },
  { brand: "MoMo", domains: ["momo.vn"], keywords: ["momo"] },
  { brand: "VNeID / Bộ Công An", domains: ["vneid.gov.vn", "dichvucong.gov.vn", "bocongan.gov.vn"], keywords: ["vneid", "dichvucong", "bocongan"] },
  { brand: "Tổng cục Thuế", domains: ["gdt.gov.vn", "thuedientu.gdt.gov.vn"], keywords: ["thuedientu", "tongcucthue"] },
];

const RISKY_TLDS = new Set(["xyz", "top", "click", "icu", "vip", "cc", "tk", "ml", "ga", "cf", "gq", "loan", "work", "buzz", "sbs", "shop"]);
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "s.id", "bom.so"]);
const DANGEROUS_EXT_RE = /\.(apk|xapk|exe|msi|scr|bat|ps1|vbs)(\?.*|#.*)?$/i;

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = temp;
    }
  }
  return dp[n];
}

function toRiskLevel(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

export function inspectPhishingUrl(rawInput: string): PhishingUrlAnalyzeResponse {
  const trimmed = rawInput.trim();
  const urlMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  const candidate = urlMatch
    ? urlMatch[0]
    : /^[a-z0-9.-]+\.[a-z]{2,}(\/[^\s]*)?$/i.test(trimmed)
      ? `https://${trimmed}`
      : null;

  if (!candidate) {
    if (DANGEROUS_EXT_RE.test(trimmed)) {
      return {
        extractedUrl: null,
        domain: null,
        riskScore: 95,
        riskLevel: "CRITICAL",
        verdict: "DANGEROUS_PHISHING",
        impersonatedBrand: /vneid/i.test(trimmed) ? "VNeID / Bộ Công An" : null,
        flags: ["Tệp cài đặt độc hại (.APK/.EXE) ngoài kho ứng dụng chính thức."],
      };
    }
    return {
      extractedUrl: null,
      domain: null,
      riskScore: 0,
      riskLevel: "LOW",
      verdict: "LOW_RISK",
      impersonatedBrand: null,
      flags: [],
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { extractedUrl: null, domain: null, riskScore: 0, riskLevel: "LOW", verdict: "LOW_RISK", impersonatedBrand: null, flags: [] };
  }

  const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
  const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const flags: string[] = [];
  let score = 0;

  for (const entry of OFFICIAL_VN_DOMAINS) {
    if (entry.domains.some((d) => host === d || host.endsWith(`.${d}`))) {
      if (parsed.protocol !== "https:") {
        return {
          extractedUrl: parsed.toString(),
          domain: host,
          riskScore: 35,
          riskLevel: "MEDIUM",
          verdict: "SUSPICIOUS",
          impersonatedBrand: entry.brand,
          flags: ["Tên miền chính thức nhưng kết nối qua HTTP không mã hóa."],
        };
      }
      return {
        extractedUrl: parsed.toString(),
        domain: host,
        riskScore: 0,
        riskLevel: "LOW",
        verdict: "OFFICIAL_SAFE",
        impersonatedBrand: entry.brand,
        flags: [`Tên miền chính thức của ${entry.brand}.`],
      };
    }
  }

  if (DANGEROUS_EXT_RE.test(fullPath) || /(download|tai|install).*apk/i.test(fullPath)) {
    score += 75;
    flags.push("Phát tán tệp .APK / mã thực thi độc hại chiếm quyền điện thoại.");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 55;
    flags.push("Dùng địa chỉ IP thô thay vì tên miền tổ chức.");
  }
  if (host.includes("xn--")) {
    score += 45;
    flags.push("Kỹ thuật giả mạo ký tự quốc tế IDN Punycode (xn--).");
  }
  if (SHORTENERS.has(host)) {
    score += 35;
    flags.push(`Link rút gọn che giấu đích đến (${host}).`);
  }
  const tld = host.split(".").pop() ?? "";
  if (RISKY_TLDS.has(tld)) {
    score += 25;
    flags.push(`Đuôi tên miền rủi ro cao (.${tld}).`);
  }

  let impersonatedBrand: string | null = null;
  const hostBase = host.split(".")[0] ?? host;
  for (const entry of OFFICIAL_VN_DOMAINS) {
    const kwHit = entry.keywords.find((kw) => kw.length >= 4 && (host.includes(kw) || fullPath.includes(kw)));
    if (kwHit) {
      impersonatedBrand = entry.brand;
      score += 60;
      flags.push(`Mạo danh thương hiệu ${entry.brand} (chứa '${kwHit}' trên tên miền lạ '${host}').`);
      break;
    }
    for (const official of entry.domains) {
      const base = official.split(".")[0] ?? official;
      const dist = base.length >= 5 ? levenshteinDistance(hostBase, base) : 99;
      if (dist > 0 && dist <= 2) {
        impersonatedBrand = entry.brand;
        score += 65;
        flags.push(`Typosquatting ${entry.brand}: '${host}' chỉ sai khác ${dist} ký tự so với '${official}'.`);
        break;
      }
    }
    if (impersonatedBrand) break;
  }

  const riskScore = Math.min(100, score);
  const riskLevel = toRiskLevel(riskScore);
  const verdict = riskScore >= 60 ? "DANGEROUS_PHISHING" : riskScore >= 28 ? "SUSPICIOUS" : "LOW_RISK";

  return {
    extractedUrl: parsed.toString(),
    domain: host,
    riskScore,
    riskLevel,
    verdict,
    impersonatedBrand,
    flags,
  };
}

function buildTailoredAdvice(
  category: ScamCategory,
  riskScore: number,
  tactic: IntentDetectionResult["tactic"],
  customAdvice?: string,
): string {
  if (riskScore < 28) {
    return "Chưa phát hiện dấu hiệu lừa đảo phổ biến. Luôn cảnh giác khi giao dịch trực tuyến.";
  }
  if (customAdvice) {
    return customAdvice;
  }
  if (tactic === "OTP_THEFT" || category === "BANK_OTP_THEFT") {
    return "CẢNH BÁO ĐỎ: Ngân hàng và người hỗ trợ hợp pháp KHÔNG BAO GIỜ yêu cầu đưa/đọc/chuyển/chụp mã OTP, PIN, mật khẩu hay CVV. Tuyệt đối KHÔNG cung cấp mã 6 số cho bất kỳ ai!";
  }
  if (tactic === "MONEY_EXTORTION") {
    return "CẢNH BÁO ĐỎ: Phát hiện yêu cầu chuyển tiền mang dấu hiệu đe dọa, cưỡng đoạt hoặc mạo danh chiếm đoạt tài khoản. Tuyệt đối KHÔNG chuyển tiền; hãy gọi thoại kiểm chứng chính chủ và báo cơ quan chức năng nếu bị đe dọa!";
  }
  if (tactic === "LARGE_TRANSFER_REQUEST") {
    return "CẢNH BÁO ĐỎ: Yêu cầu chuyển số tiền lớn (>= 10 triệu VNĐ — ngưỡng QĐ 2345/QĐ-NHNN) qua tin nhắn — rất giống kịch bản tài khoản người quen bị chiếm đoạt. Bắt buộc gọi điện/gặp trực tiếp xác minh chính chủ trước khi chuyển!";
  }
  if (tactic === "URGENT_TRANSFER_SCAM") {
    return "CẢNH BÁO NGHI VẤN CHUYỂN TIỀN GẤP: Tuyệt đối KHÔNG chuyển tiền ngay qua tin nhắn. Hãy gọi điện thoại trực tiếp (không gọi lại qua tài khoản đang nhắn) để xác nhận chính chủ trước khi chuyển khoản!";
  }
  if (riskScore < 60) {
    return "CẢNH BÁO NGHI VẤN: Hãy gọi trực tiếp tổng đài chính thức hoặc xác minh với người thân trước khi thao tác.";
  }
  switch (category) {
    case "POLICE_GOV_IMPERSONATION":
      return "CẢNH BÁO ĐỎ: Cơ quan Công an / Viện kiểm sát KHÔNG làm việc và KHÔNG yêu cầu chuyển tiền xác minh qua Zalo/Telegram/điện thoại. Cúp máy ngay!";
    case "FAKE_VNEID_MALWARE_APK":
      return "CẢNH BÁO ĐỎ: Tuyệt đối KHÔNG tải tệp .APK, KHÔNG cấp quyền Trợ năng (Accessibility) và KHÔNG cài UltraViewer/AnyDesk!";
    case "TASK_COMMISSION_SCAM":
      return "CẢNH BÁO ĐỎ: Đây là kịch bản lừa đảo CTV làm nhiệm vụ chốt đơn/việc nhẹ lương cao. Tuyệt đối KHÔNG nạp thêm tiền để 'mở khóa rút vốn'!";
    case "PHISHING_TYPOSQUATTING":
      return "CẢNH BÁO ĐỎ: Đường dẫn có dấu hiệu giả mạo thương hiệu. Tuyệt đối KHÔNG bấm link và KHÔNG nhập tài khoản/mật khẩu/OTP!";
    case "MULE_SMURFING":
      return "CẢNH BÁO ĐỎ: Không bấm link hủy gói hội viên Shipper và không hoàn tiền/cho thuê tài khoản khi chưa kiểm tra biến động số dư chính thức!";
    case "ROMANCE_INVESTMENT_SCAM":
      return "CẢNH BÁO ĐỎ: Ngưng chuyển tiền/nạp USDT và tuyệt đối không chia sẻ Seed Phrase ví Web3. Hãy gọi thoại trực tiếp kiểm chứng nếu có người quen vay gấp!";
    case "FAKE_RECEIPT_FORGERY":
      return "CẢNH BÁO ĐỎ: Không tin ảnh chụp biên lai chuyển khoản. Chỉ xác nhận khi tiền đã thực sự cộng vào số dư ứng dụng ngân hàng!";
    default:
      return "DỪNG LẠI NGAY! Tuyệt đối KHÔNG chuyển tiền, KHÔNG bấm link, KHÔNG cài file .APK và KHÔNG cung cấp mã OTP.";
  }
}

export function analyzeScamMessageBaseline(text: string): ScamMessageAnalyzeResponse {
  const vnNorm = normalizeVietnameseScamText(text);
  const { rawNormalized, expanded, hasObfuscation, decodedCues } = vnNorm;
  const redFlags: string[] = [];
  const pushFlag = (flag: string) => {
    if (!redFlags.includes(flag)) redFlags.push(flag);
  };

  let score = 0;
  let primaryCategory: ScamCategory = "NONE";
  let highestWeight = 0;
  let hitCount = 0;
  let primaryTactic: IntentDetectionResult["tactic"] = "NONE";
  let primaryCustomAdvice: string | undefined;

  // 1. Kiểm tra URL / tệp .APK trước để chống bypass bằng nhãn "cảnh báo lừa đảo" giả
  const extractedUrls = Array.from(new Set(rawNormalized.match(URL_TOKEN_RE) ?? []));
  let maxUrlRisk = 0;
  for (const u of extractedUrls) {
    const urlRep = inspectPhishingUrl(u);
    if (urlRep.riskScore >= 28) {
      maxUrlRisk = Math.max(maxUrlRisk, urlRep.riskScore);
      score = Math.max(score, urlRep.riskScore);
      for (const f of urlRep.flags) pushFlag(f);
      if (urlRep.riskScore > highestWeight) {
        highestWeight = urlRep.riskScore;
        primaryCategory = /\.apk|\.xapk|\.exe|\.bat/i.test(u)
          ? "FAKE_VNEID_MALWARE_APK"
          : "PHISHING_TYPOSQUATTING";
      }
    }
  }

  // 2. Bảo vệ chống False Positive cho câu cảnh báo giáo dục / từ chối lừa đảo / thủ tục trực tiếp lành tính
  if (detectEducationalWarningContext(expanded, maxUrlRisk >= 28)) {
    return {
      verdict: "ALLOW",
      riskScore: 8,
      riskLevel: "LOW",
      category: "NONE",
      redFlags: [],
      extractedUrls,
      urgentAdvice:
        "Nội dung mang tính cảnh báo phòng chống lừa đảo hoặc khuyến cáo an toàn — không phát hiện yêu cầu chiếm đoạt.",
    };
  }
  if (detectBenignSelfHelpOrCivicContext(expanded, maxUrlRisk >= 28)) {
    return {
      verdict: "ALLOW",
      riskScore: 4,
      riskLevel: "LOW",
      category: "NONE",
      redFlags: [],
      extractedUrls,
      urgentAdvice:
        "Chưa phát hiện dấu hiệu lừa đảo phổ biến. Luôn cảnh giác khi giao dịch trực tuyến.",
    };
  }

  // 3. Lớp Zero-Miss A: Chiếm đoạt OTP / PIN / Mật khẩu / CVV (bắt mọi biến thể tự nhiên -> >= 78/100 BLOCK)
  const otpIntent = detectOtpCredentialTheft(expanded);
  if (otpIntent.matched) {
    hitCount += 1;
    score = Math.max(score, otpIntent.score);
    for (const f of otpIntent.flags) pushFlag(f);
    if (otpIntent.score > highestWeight) {
      highestWeight = otpIntent.score;
      primaryCategory = otpIntent.category;
      primaryTactic = otpIntent.tactic;
    }
  }

  // 4. Lớp Zero-Miss B: Đòi chuyển tiền / Cưỡng đoạt / Mạo danh người quen vay tiền gấp (phân tầng theo ngưỡng NHNN QĐ 2345)
  const moneyIntent = detectMoneyExtortionOrUrgentTransfer(expanded);
  if (moneyIntent.matched) {
    hitCount += 1;
    score = Math.max(score, moneyIntent.score);
    for (const f of moneyIntent.flags) pushFlag(f);
    if (moneyIntent.score > highestWeight) {
      highestWeight = moneyIntent.score;
      primaryCategory = moneyIntent.category;
      primaryTactic = moneyIntent.tactic;
      primaryCustomAdvice = moneyIntent.customAdvice;
    }
  }

  // 5. Lớp luật chuyên sâu chạy trên văn bản đã chuẩn hóa (hỗ trợ cả có dấu, không dấu & teencode)
  for (const rule of SCAM_MESSAGE_RULES) {
    const matches = expanded.match(rule.pattern);
    if (matches && matches.length > 0) {
      hitCount += 1;
      pushFlag(`${rule.label} ("${matches[0].trim()}")`);
      score = Math.max(score, rule.weight) + (hitCount >= 2 ? 14 : 0);
      if (rule.weight > highestWeight) {
        highestWeight = rule.weight;
        primaryCategory = rule.category;
      }
    }
  }

  if (hitCount >= 2) {
    score = Math.max(score, Math.min(100, highestWeight + 16));
  }

  // 6. Cộng điểm khi kẻ gian cố tình lách luật (o.t.p, 0tp, o t p, zero-width, emoji chen chữ) kèm nội dung nguy hiểm
  if (hasObfuscation && score >= 45) {
    score = Math.min(100, score + 10);
    if (decodedCues.length > 0) {
      pushFlag(`Phát hiện kỹ thuật lách bộ lọc tiếng Việt (${decodedCues.slice(0, 3).join(", ")})`);
    }
  }

  const riskScore = Math.min(100, score);
  const riskLevel = toRiskLevel(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const urgentAdvice = buildTailoredAdvice(primaryCategory, riskScore, primaryTactic, primaryCustomAdvice);

  return {
    verdict,
    riskScore,
    riskLevel,
    category: primaryCategory,
    redFlags,
    extractedUrls,
    urgentAdvice,
  };
}

const EDITOR_SIGNATURES: readonly { name: string; pattern: RegExp }[] = [
  { name: "Adobe Photoshop", pattern: /photoshop|adobe_xmp|8bim/i },
  { name: "Canva", pattern: /canva/i },
  { name: "Photopea", pattern: /photopea/i },
  { name: "GIMP", pattern: /gimp/i },
  { name: "PicsArt", pattern: /picsart/i },
  { name: "FakeBill Generator", pattern: /fakebill|billbank|taobill|chuyentienfake/i },
];

export function scanReceiptMetadataForensics(params: {
  fileName: string;
  rawBytes: Uint8Array;
  noteText?: string;
}): {
  suspicionScore: number;
  riskLevel: RiskLevel;
  verdict: "AUTHENTIC_LIKELY" | "SUSPICIOUS_EDITED" | "HIGH_FORGERY_RISK";
  detectedEditors: string[];
  forensicSignals: string[];
} {
  const maxLen = Math.min(params.rawBytes.length, 65_536);
  let asciiHeader = "";
  for (let i = 0; i < maxLen; i++) {
    const c = params.rawBytes[i];
    asciiHeader += c >= 32 && c <= 126 ? String.fromCharCode(c) : " ";
  }

  let score = 0;
  const detectedEditors: string[] = [];
  const signals: string[] = [];
  const lowerName = params.fileName.toLowerCase();

  for (const sig of EDITOR_SIGNATURES) {
    if (sig.pattern.test(asciiHeader) || sig.pattern.test(lowerName)) {
      detectedEditors.push(sig.name);
      score += 60;
      signals.push(`Phát hiện dấu vết phần mềm chỉnh sửa '${sig.name}' trong metadata EXIF/XMP.`);
    }
  }

  if (/(fake|edit|sua|bill-gia|tao-bill)/i.test(lowerName)) {
    score += 35;
    signals.push(`Tên file '${params.fileName}' mang dấu hiệu công cụ tạo biên lai giả.`);
  }

  if (params.rawBytes.length > 0 && params.rawBytes.length < 12_000) {
    score += 20;
    signals.push("Dung lượng ảnh quá nhỏ (< 12KB) bất thường so với ảnh chụp màn hình ngân hàng thật.");
  }

  if (params.noteText && /(chuyển nhầm|hoàn lại gấp|tiền bị treo|đã chuyển rồi)/i.test(params.noteText)) {
    score += 30;
    signals.push("Đi kèm kịch bản hối thúc ('chuyển nhầm / treo lệnh / hoàn tiền gấp').");
  }

  const suspicionScore = Math.min(100, score);
  const riskLevel = toRiskLevel(suspicionScore);
  const verdict =
    suspicionScore >= 55 ? "HIGH_FORGERY_RISK" : suspicionScore >= 25 ? "SUSPICIOUS_EDITED" : "AUTHENTIC_LIKELY";

  return { suspicionScore, riskLevel, verdict, detectedEditors, forensicSignals: signals };
}
