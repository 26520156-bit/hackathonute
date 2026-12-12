import { normalizeForRules } from "./text-normalize";

/**
 * Kiểm định số điện thoại và số tài khoản theo Quy hoạch kho số viễn thông Việt Nam.
 * Chỉ trả lời "số này có thể tồn tại không", không trả lời "số này của ai" hay "đang mở máy không":
 * việc đó chỉ nhà mạng và cơ quan có thẩm quyền làm được.
 */

export type VnNumberKind = "AUTO" | "PHONE" | "BANK_ACCOUNT";

export type VnNumberStatus =
  | "VALID"
  /** Số tài khoản: độ dài hợp lệ, nhưng chỉ ngân hàng biết có thật hay không. */
  | "UNVERIFIABLE"
  | "INTERNATIONAL"
  | "RETIRED_PREFIX"
  | "SYNTHETIC_FAKE"
  | "INVALID_FORMAT";

export type VnNumberType = "MOBILE" | "LANDLINE" | "HOTLINE" | "EMERGENCY" | "INTERNATIONAL" | "BANK_ACCOUNT" | "UNKNOWN";

export interface VnNumberValidation {
  validFormat: boolean;
  /** null: không áp dụng (số tài khoản, số nước ngoài). */
  existsInVnNumberingPlan: boolean | null;
  status: VnNumberStatus;
  detectedType: VnNumberType;
  carrierOrProvince: string | null;
  countryCode: string | null;
  explanation: string;
}

/** Ba trạng thái không bao giờ được hiện như một số bình thường. */
export const isUnusableNumber = (v: VnNumberValidation): boolean =>
  v.status === "RETIRED_PREFIX" || v.status === "SYNTHETIC_FAKE" || v.status === "INVALID_FORMAT";

// Dải 4 số đứng trước dải 3 số: 0777 và 0775 cấp cho mạng di động ảo dùng hạ tầng MobiFone.
const MOBILE_PREFIXES: ReadonlyArray<readonly [prefix: string, carrier: string]> = [
  ["0777", "VNSKY (mạng ảo trên MobiFone)"],
  ["0775", "FPT (mạng ảo trên MobiFone)"],
  ...["032", "033", "034", "035", "036", "037", "038", "039", "086", "096", "097", "098"].map((p) => [p, "Viettel"] as const),
  ...["081", "082", "083", "084", "085", "088", "091", "094"].map((p) => [p, "VinaPhone"] as const),
  ...["070", "076", "077", "078", "079", "089", "090", "093"].map((p) => [p, "MobiFone"] as const),
  ...["052", "056", "058", "092"].map((p) => [p, "Vietnamobile"] as const),
  ...["059", "099"].map((p) => [p, "Gmobile"] as const),
  ["087", "ITelecom (mạng ảo)"],
  ["055", "Wintel (mạng ảo)"],
];

/** Mã vùng cố định vẫn theo tên 63 tỉnh, thành trước đợt sáp nhập năm 2025. */
const AREA_CODES: Readonly<Record<string, string>> = {
  "024": "Hà Nội", "028": "TP. Hồ Chí Minh",
  "0203": "Quảng Ninh", "0204": "Bắc Giang", "0205": "Lạng Sơn", "0206": "Cao Bằng", "0207": "Tuyên Quang", "0208": "Thái Nguyên", "0209": "Bắc Kạn",
  "0210": "Phú Thọ", "0211": "Vĩnh Phúc", "0212": "Sơn La", "0213": "Lai Châu", "0214": "Lào Cai", "0215": "Điện Biên", "0216": "Yên Bái", "0218": "Hòa Bình", "0219": "Hà Giang",
  "0220": "Hải Dương", "0221": "Hưng Yên", "0222": "Bắc Ninh", "0225": "Hải Phòng", "0226": "Hà Nam", "0227": "Thái Bình", "0228": "Nam Định", "0229": "Ninh Bình",
  "0232": "Quảng Bình", "0233": "Quảng Trị", "0234": "Thừa Thiên Huế", "0235": "Quảng Nam", "0236": "Đà Nẵng", "0237": "Thanh Hóa", "0238": "Nghệ An", "0239": "Hà Tĩnh",
  "0251": "Đồng Nai", "0252": "Bình Thuận", "0254": "Bà Rịa - Vũng Tàu", "0255": "Quảng Ngãi", "0256": "Bình Định", "0257": "Phú Yên", "0258": "Khánh Hòa", "0259": "Ninh Thuận",
  "0260": "Kon Tum", "0261": "Đắk Nông", "0262": "Đắk Lắk", "0263": "Lâm Đồng", "0269": "Gia Lai",
  "0270": "Vĩnh Long", "0271": "Bình Phước", "0272": "Long An", "0273": "Tiền Giang", "0274": "Bình Dương", "0275": "Bến Tre", "0276": "Tây Ninh", "0277": "Đồng Tháp",
  "0290": "Cà Mau", "0291": "Bạc Liêu", "0292": "Cần Thơ", "0293": "Hậu Giang", "0294": "Trà Vinh", "0296": "An Giang", "0297": "Kiên Giang", "0299": "Sóc Trăng",
};

const EMERGENCY: Readonly<Record<string, string>> = {
  "111": "Tổng đài bảo vệ trẻ em", "112": "Tìm kiếm cứu nạn", "113": "Công an", "114": "Cứu hỏa", "115": "Cấp cứu y tế", "156": "Báo cuộc gọi rác, lừa đảo",
};

const COUNTRIES: Readonly<Record<string, string>> = {
  "1": "Mỹ hoặc Canada", "7": "Nga", "33": "Pháp", "44": "Anh", "49": "Đức", "60": "Malaysia", "61": "Úc", "62": "Indonesia", "63": "Philippines", "65": "Singapore", "66": "Thái Lan",
  "81": "Nhật Bản", "82": "Hàn Quốc", "86": "Trung Quốc", "91": "Ấn Độ", "95": "Myanmar", "224": "Guinea", "234": "Nigeria", "371": "Latvia", "375": "Belarus",
  "852": "Hồng Kông", "853": "Macao", "855": "Campuchia", "856": "Lào", "880": "Bangladesh", "881": "mạng vệ tinh quốc tế", "882": "mạng quốc tế ảo", "883": "mạng quốc tế ảo", "886": "Đài Loan", "971": "UAE",
};
/** Đầu số hay xuất hiện trong các vụ giả danh cơ quan Việt Nam và cuộc gọi nháy máy tính cước. */
const HIGH_RISK_COUNTRIES = new Set(["855", "95", "63", "882", "224"]);

// Quy hoạch cũ: 012x, 016x, 018x, 019x là di động 11 số, đã chuyển hết sang 10 số từ 15/09/2018.
const RETIRED_RE = /^01[2689]/;

const isRepeated = (d: string) => d.length >= 6 && /^(\d)\1+$/.test(d);
/** Tăng hoặc giảm đều từng đơn vị, kể cả vòng qua 9 và 0: 0123456789, 1234567890, 0987654321. */
function isSequential(d: string): boolean {
  if (d.length < 6) return false;
  const steps = new Set([...d].slice(1).map((c, i) => (Number(c) - Number(d[i]) + 10) % 10));
  return steps.size === 1 && (steps.has(1) || steps.has(9));
}

const OWNER_NOTE = "Thuê bao có đang mở máy hay đứng tên ai thì chỉ nhà mạng và cơ quan có thẩm quyền được tra cứu, theo Luật 91/2025/QH15.";
const TRY_ACCOUNT = " Nếu đây là số tài khoản, chọn loại Số tài khoản ngân hàng.";

type Verdict = Omit<VnNumberValidation, "validFormat" | "existsInVnNumberingPlan" | "countryCode" | "carrierOrProvince"> & Partial<VnNumberValidation>;
const result = (v: Verdict): VnNumberValidation => ({
  validFormat: !["INVALID_FORMAT", "SYNTHETIC_FAKE", "RETIRED_PREFIX"].includes(v.status),
  existsInVnNumberingPlan: v.status === "VALID",
  carrierOrProvince: null,
  countryCode: "+84",
  ...v,
});

function validateInternational(digits: string): VnNumberValidation {
  const code = [3, 2, 1].map((n) => digits.slice(0, n)).find((c) => COUNTRIES[c]) ?? null;
  if (digits.length < 8 || digits.length > 15) {
    return result({ status: "INVALID_FORMAT", detectedType: "INTERNATIONAL", existsInVnNumberingPlan: null, countryCode: code && `+${code}`, explanation: "Số quốc tế phải có từ 8 đến 15 chữ số, tính cả mã nước." });
  }
  const country = code ? COUNTRIES[code] : null;
  const risky = code !== null && HIGH_RISK_COUNTRIES.has(code);
  return result({
    status: "INTERNATIONAL",
    detectedType: "INTERNATIONAL",
    existsInVnNumberingPlan: null,
    countryCode: code && `+${code}`,
    carrierOrProvince: country ?? null,
    explanation: `${country ? `Số nước ngoài, mã +${code} (${country}).` : "Số nước ngoài, chưa rõ mã nước."} Công an, tòa án, ngân hàng Việt Nam không gọi từ đầu số nước ngoài.${
      risky ? " Đầu số này hay bị dùng để giả danh hoặc nháy máy tính cước. Họ xưng là cơ quan Việt Nam thì cúp máy, đừng gọi lại." : ""
    }`,
  });
}

function validatePhone(d: string, auto: boolean): VnNumberValidation {
  const hint = auto ? TRY_ACCOUNT : "";
  if (EMERGENCY[d]) {
    return result({ status: "VALID", detectedType: "EMERGENCY", carrierOrProvince: EMERGENCY[d], explanation: `Số khẩn cấp: ${EMERGENCY[d]}. Số này chỉ để bạn gọi đi, không bao giờ tự gọi cho bạn.` });
  }
  if (/^1[89]00\d{4,6}$/.test(d)) {
    return result({ status: "VALID", detectedType: "HOTLINE", carrierOrProvince: d.startsWith("1800") ? "Tổng đài miễn cước 1800" : "Tổng đài tính cước 1900", explanation: "Dạng số tổng đài hợp lệ. Kẻ gian vẫn thuê được đầu số này, nên đối chiếu với số trên trang chính thức của đơn vị." });
  }
  if (RETIRED_RE.test(d) && (d.length === 10 || d.length === 11)) {
    return result({
      status: "RETIRED_PREFIX",
      detectedType: "MOBILE",
      existsInVnNumberingPlan: false,
      explanation: `Số không tồn tại. Đầu số cũ ${d.slice(0, 3)}x đã bị Bộ Thông tin và Truyền thông thu hồi từ năm 2018.${isSequential(d) ? " Đây còn là dãy số đếm liên tiếp, thường dùng để điền cho có." : ""}${hint}`,
    });
  }
  if (isRepeated(d) || isSequential(d)) {
    const carrier = d.length === 10 ? MOBILE_PREFIXES.find(([p]) => d.startsWith(p)) : undefined;
    return result({
      status: "SYNTHETIC_FAKE",
      detectedType: "UNKNOWN",
      existsInVnNumberingPlan: false,
      explanation: `${isRepeated(d) ? "Dãy lặp một chữ số" : "Dãy số đếm liên tiếp"}, gần như chắc chắn là số giả lập.${carrier ? ` Đầu ${carrier[0]} của ${carrier[1]} có thật, nhưng dãy này hay được dùng làm số mẫu.` : ""}`,
    });
  }
  if (d.length === 10 && /^0[35789]/.test(d)) {
    const carrier = MOBILE_PREFIXES.find(([p]) => d.startsWith(p));
    if (carrier) {
      return result({
        status: "VALID",
        detectedType: "MOBILE",
        carrierOrProvince: carrier[1],
        explanation: `Đầu số hợp lệ, cấp cho ${carrier[1]} (di động 10 số). Chủ số có thể đã chuyển mạng giữ số. ${OWNER_NOTE}`,
      });
    }
  }
  if (d.startsWith("02")) {
    const code = [d.slice(0, 4), d.slice(0, 3)].find((c) => AREA_CODES[c]);
    if (code && d.length === 11) {
      return result({ status: "VALID", detectedType: "LANDLINE", carrierOrProvince: AREA_CODES[code] as string, explanation: `Số cố định hợp lệ, mã vùng ${code} (${AREA_CODES[code]}). ${OWNER_NOTE}` });
    }
    return result({ status: "INVALID_FORMAT", detectedType: "LANDLINE", explanation: `${code ? `Số cố định ${AREA_CODES[code]} phải đủ 11 số, số này có ${d.length} số.` : `Mã vùng ${d.slice(0, 4)} không có trong quy hoạch số cố định.`}${hint}` });
  }
  return result({
    status: "INVALID_FORMAT",
    detectedType: "UNKNOWN",
    explanation: d.startsWith("0") && d.length === 10
      ? `Đầu số ${d.slice(0, 3)} chưa được cấp cho mạng di động nào tại Việt Nam.${hint}`
      : `Không khớp dạng số điện thoại Việt Nam nào: di động có 10 số, cố định có 11 số, số này có ${d.length} số.${hint}`,
  });
}

function validateAccount(d: string): VnNumberValidation {
  const base = { detectedType: "BANK_ACCOUNT" as const, existsInVnNumberingPlan: null, countryCode: null };
  if (d.length < 6 || d.length > 19) return result({ ...base, status: "INVALID_FORMAT", explanation: `Số tài khoản ngân hàng Việt Nam có từ 6 đến 19 số, số này có ${d.length} số.` });
  if (isRepeated(d) || isSequential(d)) {
    return result({ ...base, status: "SYNTHETIC_FAKE", explanation: `${isRepeated(d) ? "Dãy lặp một chữ số" : "Dãy số đếm liên tiếp"}, gần như chắc chắn là số giả lập.` });
  }
  return result({
    ...base,
    status: "UNVERIFIABLE",
    explanation: "Độ dài phù hợp với số tài khoản ngân hàng. Chỉ ngân hàng biết tài khoản có thật hay không: nhập số vào ứng dụng ngân hàng và xem tên người nhận trước khi chuyển.",
  });
}

/** Trả null khi nội dung không phải là một dãy số (ví dụ đường link). */
export function validateVnNumber(raw: string, kind: VnNumberKind = "AUTO"): VnNumberValidation | null {
  const text = normalizeForRules(String(raw ?? "")).trim();
  if (text.length > 64 || !/^\+?[\d\s().-]*\d[\d\s().-]*$/.test(text)) return null;
  let digits = text.replace(/\D/g, "");

  if (kind === "BANK_ACCOUNT") return validateAccount(digits);
  if (text.startsWith("+") || digits.startsWith("00")) {
    const national = digits.replace(/^00/, "");
    // "0000000000" là số lặp, không phải cuộc gọi quốc tế.
    if (!isRepeated(digits)) {
      if (!national.startsWith("84")) return validateInternational(national);
      digits = `0${national.slice(2)}`;
    }
  }
  if (kind === "PHONE") return validatePhone(digits, false);
  const looksLikePhone = digits.length < 6 || digits.startsWith("0") && digits.length <= 11 || /^1[89]00\d{4,6}$/.test(digits);
  return looksLikePhone ? validatePhone(digits, true) : validateAccount(digits);
}
