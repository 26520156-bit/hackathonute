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
