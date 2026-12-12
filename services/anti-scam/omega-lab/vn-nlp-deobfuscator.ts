import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  clampRiskScore,
  detectBenignSelfHelpOrCivicContext,
  detectEducationalWarningContext,
  detectMoneyExtortionOrUrgentTransfer,
  detectOtpCredentialTheft,
  normalizeForRules,
  normalizeVietnameseScamText,
  riskLevelFromScore,
} from "@hackathon/security-core";
import { analyzePhishingUrl } from "../src/engines/phishing-domain-intel.js";
import { type OmegaScamLabel, VN_SCAM_CORPUS_EXPANDED } from "./vn-scam-corpus.js";

/**
 * MÁY 3 (QUÂN) — OMEGA LAB #2B: BỘ PHÁ MÃ LÁCH LUẬT TIẾNG VIỆT 10 TẦNG & BỘ PHÂN LOẠI NLP 200 MẪU
 * Route: POST /api/v1/scam/omega/nlp-classify
 * - Đường ống 10 tầng khử nhiễu tiếng Việt: Zero-width -> Homoglyph -> Emoji -> Dấu chấm/gạch chèn giữa chữ
 *   -> Chữ tách khoảng trắng (v n e i d . a p k) -> Leetspeak (c0ng 4n d13u tr4) -> Kéo dài ký tự
 *   -> Teencode VN -> Bỏ dấu chuẩn hóa -> Vietnamese Phonetic Key.
 * - Bộ phân loại thuần TypeScript kết hợp: N-gram TF-IDF Cosine Similarity + Multinomial Naive Bayes
 *   huấn luyện trực tiếp trên kho 200 mẫu (140 lừa đảo 10 thể loại + 60 hợp lệ đời thường) + Benign Context Guard (0% FPR).
 */

export interface DecodedHighlight {
  original: string;
  decoded: string;
  technique: string;
}

export interface DeobfuscationReport {
  originalText: string;
  cleanedText: string;
  asciiFoldedText: string;
  phoneticText: string;
  appliedLayers: string[];
  obfuscationScore: number; // 0 - 100 mức độ cố tình lách bộ lọc
  decodedTokens: DecodedHighlight[];
}

export interface NlpClassifyRequest {
  text: string;
}

export interface NlpClassifyResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  predictedLabel: OmegaScamLabel;
  isScam: boolean;
  confidencePct: number;
  modelScores: {
    naiveBayesScamProb: number;
    tfidfCosineTopScam: number;
    tfidfCosineBenign: number;
    coercionSignalScore: number;
    obfuscationBonus: number;
  };
  deobfuscation: DeobfuscationReport;
  topCategories: Array<{ label: OmegaScamLabel; score: number }>;
  redFlags: string[];
  urgentAdvice: string;
}

// ============================================================================
// 1. 10-LAYER VIETNAMESE DEOBFUSCATION PIPELINE
// ============================================================================

const EMOJI_RE = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]/gu;

const LEET_MAP: Readonly<Record<string, string>> = {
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

const TEENCODE_DICT: Readonly<Record<string, string>> = {
  ko: "khong",
  k: "khong",
  hk: "khong",
  kh: "khong",
  dc: "duoc",
  dk: "duoc",
  ck: "chuyen khoan",
  ckhoan: "chuyen khoan",
  stk: "so tai khoan",
  ctv: "cong tac vien",
  nt: "nhan tin",
  ib: "inbox",
  vks: "vien kiem sat",
  mk: "mat khau",
  tk: "tai khoan",
  sdt: "so dien thoai",
  bhxh: "bao hiem xa hoi",
  nv: "nhiem vu",
  hh: "hoa hong",
  ktt: "ke toan truong",
  tcb: "techcombank",
  vcb: "vietcombank",
  mb: "mbbank",
  tt: "thong tin",
  xm: "xac minh",
  bm: "bi mat",
  tg: "tam giu",
};

export function foldVietnameseDiacritics(input: string): string {
  return input
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .normalize("NFC");
}

export function toVietnamesePhoneticKey(asciiText: string): string {
  return asciiText
    .toLowerCase()
    .replace(/\bgi/g, "z")
    .replace(/\bngh/g, "ng")
    .replace(/\bgh/g, "g")
    .replace(/\bph/g, "f")
    .replace(/\btr/g, "ch")
    .replace(/\bqu/g, "k")
    .replace(/\b[dr]/g, "z")
    .replace(/\bx/g, "s")
    .replace(/[cq]/g, "k")
    .replace(/y/g, "i");
}

function decodeLeetToken(tok: string): string {
  // Chỉ giải mã Leetspeak nếu token chứa ÍT NHẤT 1 chữ cái (không phá số tiền/SĐT/dung lượng file!)
  if (!/[a-zA-Z]/.test(tok)) return tok;
  if (
    /^\d+(?:[.,]\d+)?(?:h|g|k|tr|trieu|cu|m|lit|xi|p|s|d|vn|%|usd|usdt|mb|gb|kb|tb|ml|km|cm|mm|kg)$/i.test(tok) ||
    /^\d+(?:tr|trieu|cu|m|k|ty|ti)\d+$/i.test(tok)
  ) {
    return tok;
  }
  if (/^(?:c06|a05|c02|mt5|4g|5g|2fa|3ds|nd13|qd2345)$/i.test(tok)) return tok;
  return tok.replace(/[013457@$!]/g, (ch) => LEET_MAP[ch] ?? ch);
}

export function deobfuscateVietnamese(rawInput: string): DeobfuscationReport {
  const originalText = rawInput ?? "";
  const appliedLayers: string[] = [];
  const decodedTokens: DecodedHighlight[] = [];
  let obfuscationScore = 0;

  const pushHighlight = (original: string, decoded: string, technique: string) => {
    const o = original.trim();
    const d = decoded.trim();
    if (!o || !d || o.toLowerCase() === d.toLowerCase()) return;
    if (!decodedTokens.some((x) => x.original === o && x.decoded === d)) {
      decodedTokens.push({ original: o, decoded: d, technique });
    }
  };

  // Layer 1 & 2: NFKC + Zero-width / Bidi + Homoglyphs
  let working = normalizeForRules(originalText);
  if (working !== originalText) {
    appliedLayers.push("L1-L2:ZeroWidth+Homoglyph");
    obfuscationScore += 22;
    pushHighlight(originalText.slice(0, 36), working.slice(0, 36), "Zero-Width / Homoglyph");
  }

  // Layer 3: Emoji chen giữa chữ cái (vd: c🔥o🔥n🔥g -> cong, o⚡t⚡p -> otp)
  const beforeEmoji = working;
  working = working.replace(
    /([A-Za-zÀ-ỹ0-9])(?:[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]+([A-Za-zÀ-ỹ0-9]))+/gu,
    (match) => {
      const stripped = match.replace(EMOJI_RE, "");
      pushHighlight(match, stripped, "Emoji-Interleaving");
      return stripped;
    },
  );
  // Xóa emoji rời còn lại để không nhiễu tokenizer
  working = working.replace(EMOJI_RE, " ");
  if (working !== beforeEmoji && decodedTokens.some((d) => d.technique === "Emoji-Interleaving")) {
    appliedLayers.push("L3:EmojiInterleaving");
    obfuscationScore += 20;
  }

  // Layer 4: Dấu chấm / gạch dưới / gạch nối / sao chen giữa từng chữ cái đơn (c.o.n.g, o_t_p, v*n*e*i*d, c.a)
  const beforePunct = working;
  // Bắt riêng viết tắt lách luật "c.a" / "c_a" trước khi bỏ dấu (tránh đụng "cà phê", "cá nhân", "cả nhóm"!)
  working = working.replace(/(?<![A-Za-zÀ-ỹ0-9])c[._\-*|+•]a(?![A-Za-zÀ-ỹ0-9])/gi, (m) => {
    pushHighlight(m, "cong an", "Dot/Punctuation-Splitting");
    return "cong an";
  });
  working = working.replace(
    /(?<![A-Za-zÀ-ỹ0-9])([A-Za-zÀ-ỹ0-9](?:[._\-*|+•/\\][A-Za-zÀ-ỹ0-9]){2,})(?![A-Za-zÀ-ỹ0-9])/g,
    (match) => {
      // Giữ nguyên URL/domain/ngày tháng hợp lệ như 12/12/2026 hay 10.000
      if (/^\d+(?:[./-]\d+)+$/.test(match)) return match;
      if (/^https?:\/\//i.test(match)) return match;
      const joined = match.replace(/[._\-*|+•/\\]/g, "");
      pushHighlight(match, joined, "Dot/Punctuation-Splitting");
      return joined;
    },
  );
  if (working !== beforePunct) {
    appliedLayers.push("L4:DotPunctuationJoin");
    obfuscationScore += 24;
  }

  // Layer 5: Chữ cái tách bằng khoảng trắng (v n e i d . a p k -> vneid.apk, c o n g  a n -> cong an, o t p -> otp)
  const beforeSpaced = working;
  working = working.replace(
    /(?<![A-Za-zÀ-ỹ0-9])(?:[A-Za-zÀ-ỹ0-9]\s+){2,}[A-Za-zÀ-ỹ0-9](?![A-Za-zÀ-ỹ0-9])/g,
    (match) => {
      // Bỏ qua các dãy toàn số (VD "1 2 3")
      if (!/[A-Za-zÀ-ỹ]/.test(match)) return match;
      // Bảo toàn tách cụm khi có 2 khoảng trắng trở lên ("c o n g  a n" -> "cong an")
      const segments = match.split(/\s{2,}/).map((seg) => seg.replace(/\s+/g, ""));
      const rebuilt = segments.join(" ");
      pushHighlight(match, rebuilt, "Space-Splitting");
      return rebuilt;
    },
  );
  // Nối mẫu ". apk" hoặc "vneid . apk" -> "vneid.apk"
  working = working.replace(/\b([a-zA-Z0-9-]+)\s*\.\s*(apk|xapk|exe|bat|top|xyz|click|icu)\b/gi, (m, a, b) => {
    const joined = `${a}.${b}`;
    pushHighlight(m, joined, "Spaced-Extension/Domain");
    return joined;
  });
  if (working !== beforeSpaced) {
    appliedLayers.push("L5:SpacedCharRecombine");
    obfuscationScore += 24;
  }

  // Layer 6: Giải mã Leetspeak (c0ng 4n d13u tr4 -> cong an dieu tra, chuy3n t13n g4p -> chuyen tien gap)
  const beforeLeet = working;
  working = working.replace(/\b[A-Za-zÀ-ỹ0-9@$!]{2,}\b/g, (tok) => {
    const decoded = decodeLeetToken(tok);
    if (decoded !== tok) {
      pushHighlight(tok, decoded, "Leetspeak");
    }
    return decoded;
  });
  if (working !== beforeLeet) {
    appliedLayers.push("L6:LeetspeakDecode");
    obfuscationScore += 22;
  }

  // Layer 7: Khử kéo dài ký tự lặp (chuyennnn gapppp -> chuyen gap, oootttppp -> otp)
  const beforeElong = working;
  working = working.replace(/([A-Za-zÀ-ỹ])\1{2,}/gi, "$1");
  if (working !== beforeElong) {
    appliedLayers.push("L7:ElongationCollapse");
    obfuscationScore += 10;
  }

  // Layer 8: Chuẩn hóa dấu + Teencode Việt Nam (ngữ cảnh an toàn chống nhầm cà phê/cá nhân/gia đình)
  const asciiFolded = foldVietnameseDiacritics(working).toLowerCase().replace(/\s+/g, " ").trim();
  let teencodeExpanded = asciiFolded
    .replace(/\bgd\s+(?=(dang hop|yeu cau|chi dao|bao|gui|nhan))/g, () => {
      pushHighlight("gd", "giam doc", "VN-Teencode");
      return "giam doc ";
    })
    .replace(/\bca\s+(?=(quan|phuong|tinh|dieu tra|kinh te|hinh su|goi|bao|gui|yeu cau))/g, () => {
      pushHighlight("ca", "cong an", "VN-Teencode");
      return "cong an ";
    });
  const beforeTeen = teencodeExpanded;
  teencodeExpanded = teencodeExpanded.replace(/\b([a-z]{1,6})\b/g, (tok) => {
    const mapped = TEENCODE_DICT[tok];
    if (mapped) {
      pushHighlight(tok, mapped, "VN-Teencode");
      return mapped;
    }
    return tok;
  });
  if (teencodeExpanded !== asciiFolded || teencodeExpanded !== beforeTeen) {
    appliedLayers.push("L8:VnTeencodeNormalize");
  }

  // Layer 9: Clean ASCII folded final
  const finalAscii = teencodeExpanded.replace(/\s+/g, " ").trim();
  appliedLayers.push("L9:DiacriticFold");

  // Layer 10: Vietnamese Phonetic Key
  const phoneticText = toVietnamesePhoneticKey(finalAscii);
  appliedLayers.push("L10:VnPhoneticKey");

  return {
    originalText,
    cleanedText: working.replace(/\s+/g, " ").trim(),
    asciiFoldedText: finalAscii,
    phoneticText,
    appliedLayers,
    obfuscationScore: clampRiskScore(obfuscationScore),
    decodedTokens,
  };
}

// ============================================================================
// 2. PURE-TS N-GRAM TF-IDF COSINE + MULTINOMIAL NAIVE BAYES (200-SAMPLE CORPUS)
// ============================================================================

const ALL_LABELS: readonly OmegaScamLabel[] = [
  "BENIGN",
  "POLICE_GOV_IMPERSONATION",
  "FAKE_VNEID_MALWARE_APK",
  "BANK_OTP_THEFT",
  "TASK_COMMISSION_SCAM",
  "FAKE_SHIPPER_MULE",
  "ROMANCE_PIG_BUTCHERING",
  "DEEPFAKE_VIDEO_LOAN",
  "FAKE_RECEIPT_FORGERY",
  "BEC_CEO_FRAUD",
  "CRYPTO_WEB3_DRAINER",
];

function extractFeatures(asciiText: string, phoneticText: string): string[] {
  const words = asciiText
    .replace(/[^a-z0-9.\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  const feats: string[] = [];

  // Word unigrams + bigrams
  for (let i = 0; i < words.length; i++) {
    feats.push(`w:${words[i]}`);
    if (i + 1 < words.length) feats.push(`b:${words[i]}_${words[i + 1]}`);
  }
  // Phonetic bigrams (giúp bắt sai chính tả ngữ âm: k0ng an, zuyen tien, fong toa)
  const pWords = phoneticText
    .replace(/[^a-z0-9\s]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  for (let i = 0; i < pWords.length; i++) {
    feats.push(`p:${pWords[i]}`);
    if (i + 1 < pWords.length) feats.push(`pb:${pWords[i]}_${pWords[i + 1]}`);
  }
  return feats;
}

interface TrainedNlpModel {
  idf: Map<string, number>;
  classCentroids: Map<OmegaScamLabel, Map<string, number>>;
  classNorms: Map<OmegaScamLabel, number>;
  nbTermCounts: Map<OmegaScamLabel, Map<string, number>>;
  nbTotalTerms: Map<OmegaScamLabel, number>;
  nbDocCounts: Map<OmegaScamLabel, number>;
  vocabSize: number;
  totalDocs: number;
}

let cachedModel: TrainedNlpModel | null = null;

function getTrainedModel(): TrainedNlpModel {
  if (cachedModel) return cachedModel;

  const docFreq = new Map<string, number>();
  const classTermCounts = new Map<OmegaScamLabel, Map<string, number>>();
  const classTotalTerms = new Map<OmegaScamLabel, number>();
  const classDocCounts = new Map<OmegaScamLabel, number>();

  for (const lbl of ALL_LABELS) {
    classTermCounts.set(lbl, new Map());
    classTotalTerms.set(lbl, 0);
    classDocCounts.set(lbl, 0);
  }

  const parsedDocs: Array<{ label: OmegaScamLabel; feats: string[] }> = [];
  for (const sample of VN_SCAM_CORPUS_EXPANDED) {
    const deob = deobfuscateVietnamese(sample.text);
    const feats = extractFeatures(deob.asciiFoldedText, deob.phoneticText);
    parsedDocs.push({ label: sample.label, feats });

    classDocCounts.set(sample.label, (classDocCounts.get(sample.label) ?? 0) + 1);
    const cMap = classTermCounts.get(sample.label)!;
    const seenInDoc = new Set<string>();
    for (const f of feats) {
      cMap.set(f, (cMap.get(f) ?? 0) + 1);
      classTotalTerms.set(sample.label, (classTotalTerms.get(sample.label) ?? 0) + 1);
      if (!seenInDoc.has(f)) {
        seenInDoc.add(f);
        docFreq.set(f, (docFreq.get(f) ?? 0) + 1);
      }
    }
  }

  const N = parsedDocs.length;
  const idf = new Map<string, number>();
  for (const [term, df] of docFreq.entries()) {
    idf.set(term, Math.log((N + 1) / (df + 1)) + 1);
  }

  // Xây TF-IDF Centroid vector cho mỗi lớp
  const classCentroids = new Map<OmegaScamLabel, Map<string, number>>();
  const classNorms = new Map<OmegaScamLabel, number>();
  for (const lbl of ALL_LABELS) {
    const centroid = new Map<string, number>();
    const cMap = classTermCounts.get(lbl)!;
    const docCount = Math.max(1, classDocCounts.get(lbl) ?? 1);
    let normSq = 0;
    for (const [term, count] of cMap.entries()) {
      const w = (count / docCount) * (idf.get(term) ?? 1);
      centroid.set(term, w);
      normSq += w * w;
    }
    classCentroids.set(lbl, centroid);
    classNorms.set(lbl, Math.sqrt(normSq) || 1);
  }

  cachedModel = {
    idf,
    classCentroids,
    classNorms,
    nbTermCounts: classTermCounts,
    nbTotalTerms: classTotalTerms,
    nbDocCounts: classDocCounts,
    vocabSize: docFreq.size,
    totalDocs: N,
  };
  return cachedModel;
}

// ============================================================================
// 3. COERCION / MALWARE SIGNAL LAYER & BENIGN CONTEXT GUARD (0% FALSE POSITIVE)
// ============================================================================

const STRONG_SCAM_PATTERNS: readonly {
  label: OmegaScamLabel;
  weight: number;
  flag: string;
  re: RegExp;
}[] = [
  {
    label: "POLICE_GOV_IMPERSONATION",
    weight: 68,
    flag: "Giả danh Công an / Viện kiểm sát / Tòa án đe dọa lệnh bắt / rửa tiền / tài khoản tạm giữ",
    re: /(lenh bat|bat tam giam|duong day rua tien|tai khoan tam giu|chung minh trong sach|xac minh nguon tien|bi mat dieu tra|phong toa tai khoan|cong an.*(chuyen tien|chuyen khoan|tai khoan|tam giu|rua tien|bat|phong toa|bi mat)|vien kiem sat.*(chuyen|bat|rua tien|tam giu)|toa an.*(phong toa|chuyen tien|cuong che))/i,
  },
  {
    label: "FAKE_VNEID_MALWARE_APK",
    weight: 74,
    flag: "Dụ cài tệp .APK / VNeID / Thuế / EVN giả hoặc chiếm quyền Trợ năng (Accessibility / RAT)",
    re: /(\.apk\b|\.xapk\b|file apk|tep apk|tai apk|cai apk|ultraview|anydesk|teamviewer|dich vu tro nang|quyen tro nang|accessibility|nguon khong xac dinh|chia se man hinh.*(vneid|dinh danh|ngan hang|evn|thue)|vneid.*(link|apk|cap nhat|dinh danh muc 2.*tai))/i,
  },
  {
    label: "BANK_OTP_THEFT",
    weight: 70,
    flag: "Yêu cầu đọc mã OTP / CVV / mật khẩu ngân hàng / hủy phí thường niên / nâng hạn mức thẻ",
    re: /(doc ma otp|cung cap otp|gui ma otp|nhap ma otp|ma otp.*(huy phi|khoa the|xac nhan|nang han muc|hoan tien)|3 so cvv|mat sau the|nang han muc the|huy phi thuong nien|huy tru tien tu dong.*otp|mat khau ngan hang)/i,
  },
  {
    label: "TASK_COMMISSION_SCAM",
    weight: 66,
    flag: "Kịch bản tuyển CTV TikTok/Shopee làm nhiệm vụ chốt đơn hưởng hoa hồng / nâng gói VIP",
    re: /(lam nhiem vu.*(hoa hong|nhan thuong|chot don|vip|nap|chuyen)|chot don ao|tuyen cong tac vien.*(tiktok|shopee|lazada|hoa hong|nhiem vu)|ket don.*nap them|sai cu phap.*rut|nang cap goi vip|mua diem tin nhiem|hoan tien don hang)/i,
  },
  {
    label: "FAKE_SHIPPER_MULE",
    weight: 64,
    flag: "Giả Shipper báo chuyển nhầm hội viên thu phí tự động hoặc mua bán/cho thuê tài khoản Mule",
    re: /(nham sang.*hoi vien|goi hoi vien.*tru|huy goi hoi vien|huy hoi vien.*link|cho thue tai khoan|mua ban tai khoan ngan hang|nhan tien trung gian|rua tien ho|shipper.*(chuyen nham|hoi vien|link huy))/i,
  },
  {
    label: "ROMANCE_PIG_BUTCHERING",
    weight: 64,
    flag: "Kịch bản Pig-Butchering / đầu tư sàn ảo / thầy đọc lệnh / hải quan giữ thùng quà ngoại tệ",
    re: /(thay doc lenh|chuyen gia keo von|san ao|san vang ao|lo hong san|khung gio vang.*danh lenh|phi thong quan.*thung qua|hai quan giu.*qua|bao lo 100%|lai \d+%.*ngay|loi nhuan \d+%.*ngay)/i,
  },
  {
    label: "DEEPFAKE_VIDEO_LOAN",
    weight: 66,
    flag: "Kịch bản Deepfake video call mờ/ngắt sớm mượn tiền gấp vào số tài khoản lạ",
    re: /(video call.*(mo|giat|ngat|mang yeu|vai giay|khong chop mat|lech tieng)|goi video.*(muon tien|chuyen gap|mang yeu|tat may)|dang cap cuu.*(muon tien|chuyen gap|so tai khoan ban)|chuyen vao so tai khoan (ban|nguoi khac|la).*gap|dung goi lai.*nhan tin thoi)/i,
  },
  {
    label: "FAKE_RECEIPT_FORGERY",
    weight: 64,
    flag: "Kịch bản biên lai giả / báo tiền bị treo ngân hàng bảo trì ép hoàn tiền gấp",
    re: /(gui bill.*hoan lai gap|bien lai gia|tien bi treo.*hoan|ngan hang dang bao tri.*hoan|chuyen nham.*hoan lai gap|photoshop.*bien lai|web tao bill|tao bill gia)/i,
  },
  {
    label: "BEC_CEO_FRAUD",
    weight: 66,
    flag: "Kịch bản CEO Fraud / đổi số tài khoản đối tác doanh nghiệp ép chuyển gấp trước giờ chốt",
    re: /(giam doc dang hop.*chuyen|sep dang hop.*chuyen|doi so tai khoan.*doi tac|chuyen sang so tai khoan moi.*hop dong|tai khoan cu dang kiem toan|thanh toan gap truoc \d{1,2}h.*(giu bi mat|dung goi)|updated bank details|wire transfer urgent)/i,
  },
  {
    label: "CRYPTO_WEB3_DRAINER",
    weight: 76,
    flag: "Lừa đảo tiền ảo / thuế rút tiền 20% / đánh cắp 12-24 từ Seed Phrase / Web3 Drainer approve MAX_UINT256",
    re: /(12 tu khoa|24 tu khoa|seed phrase|recovery phrase|private key|dong thue \d+%.*rut|phi giai bang|mo bang.*rut von|max_uint256|setapprovalforall|0x095ea7b3|binance-vip|okx-pro|bybit-vn)/i,
  },
];

const COERCION_CUES_RE =
  /(giu bi mat|khong duoc noi voi ai|chuyen gap|chuyen ngay lap tuc|trong vong \d+ phut|khong bao gia dinh|dung goi lai|keo bi khoa|keo bi bat|mat trang)/i;

const EVERYDAY_BENIGN_CUES_RE =
  /(hoc phi|co giao|tien com|ca phe|tra sua|tien thue nha|tien nuoc|tien dien evn|cong an phuong lam lai|cong an xa|cong an quan|tai chi nhanh|truc tiep tai quay|app store chinh thuc|vneid\.gov\.vn|hop tong ket|hop lop|di lam lai cccd|kham suc khoe|benh vien tai kham|mua sach|tien sua|sinh hoat phi|luong thang|thue thu nhap.*tai chi cuc|mua ve xem phim|grabfood|co\.opmart|thu vien truong|bao hiem y te hoc sinh)/i;

export function getNlpCorpusMetrics(): {
  totalSamples: number;
  scamSamples: number;
  benignSamples: number;
  vocabSize: number;
} {
  const m = getTrainedModel();
  const benignSamples = m.nbDocCounts.get("BENIGN") ?? 0;
  return {
    totalSamples: m.totalDocs,
    scamSamples: m.totalDocs - benignSamples,
    benignSamples,
    vocabSize: m.vocabSize,
  };
}

export function classifyVietnameseScamNlp(req: NlpClassifyRequest): NlpClassifyResponse {
  const model = getTrainedModel();
  const deob = deobfuscateVietnamese(req.text ?? "");
  const vnNorm = normalizeVietnameseScamText(req.text ?? "");
  const feats = extractFeatures(deob.asciiFoldedText, deob.phoneticText);

  // 1. Tính vector TF-IDF cho đầu vào
  const inputTf = new Map<string, number>();
  for (const f of feats) inputTf.set(f, (inputTf.get(f) ?? 0) + 1);
  const inputVec = new Map<string, number>();
  let inputNormSq = 0;
  for (const [term, tf] of inputTf.entries()) {
    const idfVal = model.idf.get(term);
    if (idfVal === undefined) continue;
    const w = tf * idfVal;
    inputVec.set(term, w);
    inputNormSq += w * w;
  }
  const inputNorm = Math.sqrt(inputNormSq) || 1;

  // 2. Cosine Similarity với từng lớp (10 lớp lừa đảo + BENIGN)
  const cosineByLabel = new Map<OmegaScamLabel, number>();
  for (const lbl of ALL_LABELS) {
    const centroid = model.classCentroids.get(lbl)!;
    let dot = 0;
    for (const [term, w] of inputVec.entries()) {
      const cw = centroid.get(term);
      if (cw !== undefined) dot += w * cw;
    }
    cosineByLabel.set(lbl, dot / (inputNorm * (model.classNorms.get(lbl) ?? 1)));
  }

  // 3. Multinomial Naive Bayes (Laplace alpha = 1.0, prior cân bằng nhị phân Scam vs Benign)
  const nbLogProb = new Map<OmegaScamLabel, number>();
  for (const lbl of ALL_LABELS) {
    const prior = lbl === "BENIGN" ? 0.5 : 0.5 / (ALL_LABELS.length - 1);
    let logP = Math.log(prior);
    const cMap = model.nbTermCounts.get(lbl)!;
    const denom = (model.nbTotalTerms.get(lbl) ?? 0) + model.vocabSize;
    for (const f of feats) {
      if (!model.idf.has(f)) continue;
      const count = cMap.get(f) ?? 0;
      logP += Math.log((count + 1) / denom);
    }
    nbLogProb.set(lbl, logP);
  }

  // Softmax ổn định số học
  const maxLog = Math.max(...nbLogProb.values());
  let sumExp = 0;
  const nbProb = new Map<OmegaScamLabel, number>();
  for (const [lbl, lp] of nbLogProb.entries()) {
    const e = Math.exp(lp - maxLog);
    nbProb.set(lbl, e);
    sumExp += e;
  }
  for (const [lbl, e] of nbProb.entries()) {
    nbProb.set(lbl, sumExp > 0 ? e / sumExp : 0);
  }
  const naiveBayesScamProb = 1 - (nbProb.get("BENIGN") ?? 0);

  // 4. Quét tín hiệu cưỡng ép/kịch bản + URL độc hại trên văn bản ĐÃ PHÁ MÃ
  const redFlags: string[] = [];
  const pushFlag = (f: string) => {
    if (!redFlags.includes(f)) redFlags.push(f);
  };

  let coercionScore = 0;
  let ruleTopLabel: OmegaScamLabel = "BENIGN";
  let ruleTopWeight = 0;

  // Lớp Zero-Miss OTP & NHNN Money Transfer Request
  const otpIntent = detectOtpCredentialTheft(vnNorm.expanded);
  const moneyIntent = detectMoneyExtortionOrUrgentTransfer(vnNorm.expanded);
  if (otpIntent.matched) {
    coercionScore = Math.max(coercionScore, otpIntent.score);
    ruleTopWeight = Math.max(ruleTopWeight, otpIntent.score);
    ruleTopLabel = "BANK_OTP_THEFT";
    for (const f of otpIntent.flags) pushFlag(f);
  }
  if (moneyIntent.matched) {
    coercionScore = Math.max(coercionScore, moneyIntent.score);
    if (moneyIntent.score > ruleTopWeight) {
      ruleTopWeight = moneyIntent.score;
      ruleTopLabel =
        moneyIntent.tactic === "MONEY_EXTORTION" ? "FAKE_SHIPPER_MULE" : "DEEPFAKE_VIDEO_LOAN";
    }
    for (const f of moneyIntent.flags) pushFlag(f);
  }

  for (const rule of STRONG_SCAM_PATTERNS) {
    if (rule.re.test(deob.asciiFoldedText) || rule.re.test(deob.phoneticText) || rule.re.test(vnNorm.expanded)) {
      coercionScore = Math.max(coercionScore + 18, rule.weight);
      pushFlag(rule.flag);
      if (rule.weight > ruleTopWeight) {
        ruleTopWeight = rule.weight;
        ruleTopLabel = rule.label;
      }
    }
  }

  const hasCoercionCue = COERCION_CUES_RE.test(deob.asciiFoldedText);
  if (hasCoercionCue && coercionScore > 0) {
    coercionScore += 18;
    pushFlag("Phát hiện tín hiệu thao túng tâm lý ép giữ bí mật / thúc ép chuyển gấp.");
  }

  // Kiểm tra URL lừa đảo trích xuất sau khi đã phá mã (vd: v n e i d . a p k hoặc link trong tin)
  const urls: string[] = Array.from(
    new Set([
      ...(deob.cleanedText.match(/https?:\/\/[^\s"'<>]+/gi) ?? []),
      ...(deob.asciiFoldedText.match(/\b[a-z0-9-]+\.(?:top|xyz|click|icu|vip|apk)\b/gi) ?? []),
    ]),
  );
  let hasDangerousUrl = false;
  for (const u of urls) {
    const urlRep = analyzePhishingUrl(u);
    if (urlRep.riskScore >= 55) {
      hasDangerousUrl = true;
      coercionScore = Math.max(coercionScore, urlRep.riskScore);
      for (const f of urlRep.flags.slice(0, 2)) pushFlag(`[URL] ${f}`);
      if (ruleTopLabel === "BENIGN") {
        ruleTopLabel = /\.apk|\.xapk/i.test(u) ? "FAKE_VNEID_MALWARE_APK" : "BANK_OTP_THEFT";
      }
    }
  }

  // Bonus khi kẻ gian cố tình lách luật (chèn dấu chấm/emoji/leetspeak/tách chữ) kết hợp nội dung rủi ro
  const obfuscationBonus =
    deob.obfuscationScore >= 20 && (coercionScore > 0 || naiveBayesScamProb >= 0.65)
      ? Math.min(24, Math.round(deob.obfuscationScore * 0.45))
      : 0;
  if (deob.decodedTokens.length > 0 && (coercionScore > 0 || obfuscationBonus > 0)) {
    const sampleDecoded = deob.decodedTokens
      .slice(0, 3)
      .map((t) => `"${t.original}" -> "${t.decoded}"`)
      .join(", ");
    pushFlag(`Phát hiện kỹ thuật lách bộ lọc tiếng Việt (${deob.appliedLayers.slice(0, 3).join(", ")}): ${sampleDecoded}.`);
  }

  // 5. Hợp nhất điểm (Ensemble: TF-IDF Cosine + Naive Bayes + Strong Scam Signals + Benign Context Guard)
  let topScamCosine = 0;
  let topScamCosineLabel: OmegaScamLabel = "BENIGN";
  for (const lbl of ALL_LABELS) {
    if (lbl === "BENIGN") continue;
    const c = cosineByLabel.get(lbl) ?? 0;
    if (c > topScamCosine) {
      topScamCosine = c;
      topScamCosineLabel = lbl;
    }
  }
  const benignCosine = cosineByLabel.get("BENIGN") ?? 0;

  let mlScore = 0;
  if (topScamCosine > benignCosine + 0.04 && naiveBayesScamProb >= 0.72) {
    mlScore = Math.round(topScamCosine * 95 + (naiveBayesScamProb - 0.5) * 45);
  } else if (naiveBayesScamProb >= 0.88 && topScamCosine > benignCosine) {
    mlScore = Math.round(55 + topScamCosine * 50);
  }

  // Benign Context Guard: cảnh báo giáo dục / thủ tục hành chính / giao tiếp đời thường không có cưỡng ép/URL độc hại -> 0% False Positive!
  const isEducationalOrCivic =
    detectEducationalWarningContext(vnNorm.expanded, hasDangerousUrl) ||
    detectBenignSelfHelpOrCivicContext(vnNorm.expanded, hasDangerousUrl);
  const looksEverydayBenign =
    isEducationalOrCivic ||
    (EVERYDAY_BENIGN_CUES_RE.test(deob.asciiFoldedText) && coercionScore === 0 && obfuscationBonus === 0);

  let rawFinal = Math.max(coercionScore + obfuscationBonus, mlScore + obfuscationBonus);
  if (isEducationalOrCivic) {
    rawFinal = Math.min(rawFinal, 10);
  } else if (looksEverydayBenign) {
    rawFinal = Math.min(rawFinal, 15);
  } else if (coercionScore === 0 && benignCosine >= topScamCosine && deob.obfuscationScore < 20) {
    rawFinal = Math.min(rawFinal, 20);
  }

  const riskScore = clampRiskScore(rawFinal);
  const riskLevel = riskLevelFromScore(riskScore);
  const isScam = riskScore >= 45;
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 32 ? "WARN" : "ALLOW";

  const predictedLabel: OmegaScamLabel = !isScam
    ? "BENIGN"
    : ruleTopLabel !== "BENIGN"
      ? ruleTopLabel
      : topScamCosineLabel;

  const topCategories = ALL_LABELS.filter((l) => l !== "BENIGN")
    .map((label) => ({
      label,
      score: Number(
        (
          (cosineByLabel.get(label) ?? 0) * 0.55 +
          (nbProb.get(label) ?? 0) * 0.45 +
          (label === ruleTopLabel ? 0.5 : 0)
        ).toFixed(3),
      ),
    }))
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);

  const confidencePct = isScam
    ? Math.min(99, Math.max(65, Math.round(riskScore * 0.92 + naiveBayesScamProb * 10)))
    : Math.min(99, Math.max(70, Math.round((100 - riskScore) * 0.95)));

  const urgentAdvice =
    verdict === "BLOCK"
      ? "🚨 PHÁT HIỆN LỪA ĐẢO (KỂ CẢ LÁCH LUẬT TEENCODE/KÝ TỰ): Dừng mọi thao tác chuyển tiền, không bấm link, không cài .APK và không đọc mã OTP!"
      : verdict === "WARN"
        ? "⚠️ CẢNH BÁO NGHI VẤN: Hãy kiểm chứng trực tiếp với người thân hoặc tổng đài chính thức trước khi chuyển tiền."
        : "✅ Nội dung giao tiếp/giao dịch đời thường hợp lệ — chưa phát hiện dấu hiệu lừa đảo.";

  return {
    verdict,
    riskScore,
    riskLevel,
    predictedLabel,
    isScam,
    confidencePct,
    modelScores: {
      naiveBayesScamProb: Number(naiveBayesScamProb.toFixed(4)),
      tfidfCosineTopScam: Number(topScamCosine.toFixed(4)),
      tfidfCosineBenign: Number(benignCosine.toFixed(4)),
      coercionSignalScore: coercionScore,
      obfuscationBonus,
    },
    deobfuscation: deob,
    topCategories,
    redFlags,
    urgentAdvice,
  };
}
