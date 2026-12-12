/**
 * Số điện thoại trợ lý được phép đưa cho người dùng. Cả 13 số đã đối chiếu nguồn ngoài ngày 12/12/2026:
 * trang của chính BIDV, VPBank, Techcombank, VIB, MoMo, ứng dụng của MB Bank và HDBank; các nơi còn lại theo
 * báo và trang tổng hợp. Câu trả lời luôn nhắc ưu tiên số in sau thẻ, vì số tổng đài có thể đổi.
 */
export interface BankContact {
  name: string;
  hotline: string;
  match: RegExp;
}

export const BANKS: readonly BankContact[] = [
  { name: "Vietcombank", hotline: "1900 545 413", match: /\b(?:vietcombank|vcb)\b/ },
  { name: "VietinBank", hotline: "1900 558 868", match: /\b(?:vietinbank|vietin)\b/ },
  { name: "BIDV", hotline: "1900 9247", match: /\bbidv\b/ },
  { name: "Agribank", hotline: "1900 558 818", match: /\bagribank\b/ },
  { name: "Techcombank", hotline: "1800 588 822", match: /\b(?:techcombank|tcb)\b/ },
  { name: "MB Bank", hotline: "1900 545 426", match: /\b(?:mb ?bank|ngan hang mb|quan doi)\b/ },
  { name: "ACB", hotline: "1900 545 486", match: /\bacb\b/ },
  { name: "VPBank", hotline: "1900 545 415", match: /\bvp ?bank\b/ },
  { name: "TPBank", hotline: "1900 585 885", match: /\btp ?bank\b/ },
  { name: "Sacombank", hotline: "1800 585 888", match: /\bsacombank\b/ },
  { name: "HDBank", hotline: "1900 6060", match: /\bhd ?bank\b/ },
  { name: "VIB", hotline: "1900 2200", match: /\bvib\b/ },
  { name: "MoMo", hotline: "1900 545 441", match: /\bmomo\b/ },
];

export const A05_HOTLINE = "069 219 4053";

export const KNOWN_HOTLINE_DIGITS: ReadonlySet<string> = new Set([
  ...BANKS.map((b) => b.hotline.replace(/\D/g, "")),
  "1900555588", // Sacombank, số thứ hai
]);

export function findBank(foldedText: string): BankContact | null {
  return BANKS.find((b) => b.match.test(foldedText)) ?? null;
}
