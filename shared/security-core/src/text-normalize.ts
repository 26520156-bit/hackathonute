/**
 * Chuẩn hóa văn bản chống né luật (Zero-width, Bidi, NFD/NFKC, Cyrillic/Greek Homoglyphs).
 * Kế thừa từ trustpay-ai/lib/security/text-normalize.ts.
 */

const INVISIBLE_CHARS = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/g;

const HOMOGLYPHS: Readonly<Record<string, string>> = {
  "а": "a", "А": "A", "в": "b", "В": "B", "е": "e", "Е": "E", "ё": "e", "к": "k", "К": "K",
  "м": "m", "М": "M", "н": "h", "Н": "H", "о": "o", "О": "O", "р": "p", "Р": "P", "с": "c",
  "С": "C", "т": "t", "Т": "T", "у": "y", "У": "Y", "х": "x", "Х": "X", "і": "i", "І": "I",
  "ј": "j", "Ј": "J", "ѕ": "s", "Ѕ": "S", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
  "α": "a", "Α": "A", "β": "b", "Β": "B", "ε": "e", "Ε": "E", "ι": "i", "Ι": "I", "κ": "k",
  "Κ": "K", "ν": "v", "Ν": "N", "ο": "o", "Ο": "O", "ρ": "p", "Ρ": "P", "τ": "t", "Τ": "T",
  "υ": "u", "χ": "x", "Χ": "X", "Ζ": "Z", "Η": "H", "Μ": "M",
};

const HOMOGLYPH_PATTERN = new RegExp(`[${Object.keys(HOMOGLYPHS).join("")}]`, "g");

export function normalizeForRules(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  return input
    .replace(INVISIBLE_CHARS, "")
    .normalize("NFKC")
    .replace(HOMOGLYPH_PATTERN, (ch) => HOMOGLYPHS[ch] ?? ch)
    .normalize("NFC");
}

/** Chữ thường, bỏ dấu tiếng Việt: "Quên hết" thành "quen het". */
export function foldVietnamese(input: string): string {
  return normalizeForRules(input)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase();
}

const LEET: Readonly<Record<string, string>> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", $: "s", "!": "i" };
const TEENCODE: Readonly<Record<string, string>> = {
  wen: "quen", qen: "quen", wa: "qua", ko: "khong", k: "khong", hok: "khong", khg: "khong", kg: "khong",
  trc: "truoc", trk: "truoc", bn: "ban", hd: "huong dan", hdan: "huong dan", mk: "mat khau", z: "vay", lm: "lam", vs: "voi", dc: "duoc",
};

const unleet = (text: string, one: string) =>
  // Chỉ đổi từ có lẫn cả chữ và số, để số tiền và số điện thoại giữ nguyên.
  text.replace(/[a-z0-9@$!]*[a-z][a-z0-9@$!]*/g, (word) => (/[013457@$]|!(?=\w)/.test(word) ? word.replace(/[013457@$]|!(?=\w)/g, (ch) => (ch === "1" ? one : LEET[ch] ?? ch)) : word));

/** Chữ bị tách rời bằng dấu: "q.u.e.n h.e.t", "q-u-e-n". */
const joinSplitLetters = (text: string) =>
  text.replace(/(?<![a-z0-9])[a-z0-9](?:([.\-_*|·•~+/\\,'])[a-z0-9])(?:\1[a-z0-9])+(?![a-z0-9])/g, (run) => run.replace(/[^a-z0-9]/g, ""));

const toPlainWords = (text: string) =>
  text
    .replace(/[.!?;:\n\r]+(?=\s|$)/g, " | ")
    .replace(/[^a-z0-9|]+/g, " ")
    .replace(/(?: \|)+(?= )/g, " |")
    .replace(/[a-z]+/g, (word) => TEENCODE[word] ?? word)
    .replace(/\s+/g, " ")
    .trim();

export interface AttackTextForms {
  /** Chữ thường không dấu, đã gỡ leetspeak, teencode, chữ tách rời. Hết câu được đánh dấu bằng "|". */
  plain: string[];
  /** Chỉ có khi câu bị tách từng chữ bằng dấu cách, ví dụ "q u e n h e t": bỏ hết dấu cách. */
  squeezed: string | null;
}

/** Các dạng đọc được của một câu, để một luật bắt được mọi cách viết lách. */
export function attackTextForms(input: string): AttackTextForms {
  const folded = joinSplitLetters(foldVietnamese(input));
  const plain = [...new Set([toPlainWords(folded), toPlainWords(unleet(folded, "i")), toPlainWords(unleet(folded, "l"))])];
  const spelled = /(?:(?<![a-z0-9])[a-z0-9] +){7,}[a-z0-9](?![a-z0-9])/.test(folded);
  return { plain, squeezed: spelled ? folded.replace(/[^a-z0-9]/g, "") : null };
}
