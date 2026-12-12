/**
 * MÁY 3 (QUÂN) — FORENSICS V2 (/services/anti-scam/forensics-v2/)
 * Bộ Kiểm Định Cấu Trúc Toán Học Số Định Danh Cá Nhân / CCCD 12 Số 63 Tỉnh Thành Việt Nam
 * theo Luật Căn cước số 26/2023/QH15 (hiệu lực 01/07/2024) & Nghị định 70/2024/NĐ-CP.
 * TUÂN THỦ TUYỆT ĐỐI LUẬT BẢO VỆ DỮ LIỆU CÁ NHÂN 91/2025/QH15 & NĐ 356/2025/NĐ-CP (kế thừa NĐ 13/2023 — ZERO-STORAGE):
 * - Tuyệt đối KHÔNG lưu trữ số định danh/CCCD thô xuống bộ nhớ RAM kéo dài, log hay ổ đĩa.
 * - Mọi đầu ra CHỈ trả về phiên bản đã che mờ (vd: 079******123) cùng kết quả kiểm định toán học.
 */

export interface CccdVerifyRequest {
  cccdNumber: string;
  claimedBirthYear?: number | string;
  claimedGender?: "MALE" | "FEMALE" | "NAM" | "NU" | "NỮ" | string;
  claimedProvince?: string;
  referenceYear?: number;
}

export interface CccdCheckItem {
  code: string;
  passed: boolean;
  severity: "INFO" | "MEDIUM" | "HIGH" | "CRITICAL";
  message: string;
}

export interface CccdMathValidationResult {
  valid: boolean;
  verdict: "VALID_MATH_LOGIC" | "SUSPICIOUS_CCCD" | "INVALID_OR_FABRICATED_CCCD";
  riskScore: number;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  maskedCccd: string;
  decoded: {
    provinceCode: string | null;
    provinceName: string | null;
    centuryDigit: number | null;
    century: number | null;
    gender: "MALE" | "FEMALE" | null;
    genderLabelVi: "Nam" | "Nữ" | null;
    birthYear: number | null;
  };
  crossChecks: {
    birthYearMatched: boolean | null;
    genderMatched: boolean | null;
    provinceMatched: boolean | null;
  };
  checks: CccdCheckItem[];
  decree13Compliance: {
    zeroStorageEnforced: true;
    rawInputPersisted: false;
    maskedFormat: "PPP******SSS";
    activeLegalBasis: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15, NĐ 356/2025/NĐ-CP (thay NĐ 13/2023) & Luật Căn cước 26/2023/QH15, NĐ 70/2024/NĐ-CP";
  };
  processingMs: number;
}

/** Bảng mã chính thức đầy đủ 63 tỉnh / thành phố trực thuộc Trung ương Việt Nam (001..096) */
export const VN_63_PROVINCE_CODES: Readonly<Record<string, string>> = Object.freeze({
  "001": "Thành phố Hà Nội",
  "002": "Tỉnh Hà Giang",
  "004": "Tỉnh Cao Bằng",
  "006": "Tỉnh Bắc Kạn",
  "008": "Tỉnh Tuyên Quang",
  "010": "Tỉnh Lào Cai",
  "011": "Tỉnh Điện Biên",
  "012": "Tỉnh Lai Châu",
  "014": "Tỉnh Sơn La",
  "015": "Tỉnh Yên Bái",
  "017": "Tỉnh Hòa Bình",
  "019": "Tỉnh Thái Nguyên",
  "020": "Tỉnh Lạng Sơn",
  "022": "Tỉnh Quảng Ninh",
  "024": "Tỉnh Bắc Giang",
  "025": "Tỉnh Phú Thọ",
  "026": "Tỉnh Vĩnh Phúc",
  "027": "Tỉnh Bắc Ninh",
  "030": "Tỉnh Hải Dương",
  "031": "Thành phố Hải Phòng",
  "033": "Tỉnh Hưng Yên",
  "034": "Tỉnh Thái Bình",
  "035": "Tỉnh Hà Nam",
  "036": "Tỉnh Nam Định",
  "037": "Tỉnh Ninh Bình",
  "038": "Tỉnh Thanh Hóa",
  "040": "Tỉnh Nghệ An",
  "042": "Tỉnh Hà Tĩnh",
  "044": "Tỉnh Quảng Bình",
  "045": "Tỉnh Quảng Trị",
  "046": "Tỉnh Thừa Thiên Huế",
  "048": "Thành phố Đà Nẵng",
  "049": "Tỉnh Quảng Nam",
  "051": "Tỉnh Quảng Ngãi",
  "052": "Tỉnh Bình Định",
  "054": "Tỉnh Phú Yên",
  "056": "Tỉnh Khánh Hòa",
  "058": "Tỉnh Ninh Thuận",
  "060": "Tỉnh Bình Thuận",
  "062": "Tỉnh Kon Tum",
  "064": "Tỉnh Gia Lai",
  "066": "Tỉnh Đắk Lắk",
  "067": "Tỉnh Đắk Nông",
  "068": "Tỉnh Lâm Đồng",
  "070": "Tỉnh Bình Phước",
  "072": "Tỉnh Tây Ninh",
  "074": "Tỉnh Bình Dương",
  "075": "Tỉnh Đồng Nai",
  "077": "Tỉnh Bà Rịa - Vũng Tàu",
  "079": "Thành phố Hồ Chí Minh",
  "080": "Tỉnh Long An",
  "082": "Tỉnh Tiền Giang",
  "083": "Tỉnh Bến Tre",
  "084": "Tỉnh Trà Vinh",
  "086": "Tỉnh Vĩnh Long",
  "087": "Tỉnh Đồng Tháp",
  "089": "Tỉnh An Giang",
  "091": "Tỉnh Kiên Giang",
  "092": "Thành phố Cần Thơ",
  "093": "Tỉnh Hậu Giang",
  "094": "Tỉnh Sóc Trăng",
  "095": "Tỉnh Bạc Liêu",
  "096": "Tỉnh Cà Mau",
});

interface CenturyGenderRule {
  century: number;
  centuryStartYear: number;
  gender: "MALE" | "FEMALE";
}

const CENTURY_GENDER_MAP: Readonly<Record<number, CenturyGenderRule>> = {
  0: { century: 20, centuryStartYear: 1900, gender: "MALE" },
  1: { century: 20, centuryStartYear: 1900, gender: "FEMALE" },
  2: { century: 21, centuryStartYear: 2000, gender: "MALE" },
  3: { century: 21, centuryStartYear: 2000, gender: "FEMALE" },
  4: { century: 22, centuryStartYear: 2100, gender: "MALE" },
  5: { century: 22, centuryStartYear: 2100, gender: "FEMALE" },
  6: { century: 23, centuryStartYear: 2200, gender: "MALE" },
  7: { century: 23, centuryStartYear: 2200, gender: "FEMALE" },
  8: { century: 24, centuryStartYear: 2300, gender: "MALE" },
  9: { century: 24, centuryStartYear: 2300, gender: "FEMALE" },
};

const PROVINCE_ALIASES: Readonly<Record<string, string>> = {
  hcm: "ho chi minh",
  tphcm: "ho chi minh",
  "tp hcm": "ho chi minh",
  "sai gon": "ho chi minh",
  saigon: "ho chi minh",
  hn: "ha noi",
  hanoi: "ha noi",
  hp: "hai phong",
  dn: "da nang",
  hue: "thua thien hue",
  "tp hue": "thua thien hue",
  brvt: "ba ria vung tau",
  "vung tau": "ba ria vung tau",
  "ba ria": "ba ria vung tau",
  ct: "can tho",
  "dac lac": "dak lak",
  "dac nong": "dak nong",
  "hoa binh": "hoa binh",
};

function normalizeViText(raw: string): string {
  return raw
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeProvinceName(raw: string): string {
  const base = normalizeViText(raw)
    .replace(/^(?:thanh pho|tinh|tp)\s+/i, "")
    .trim();
  return PROVINCE_ALIASES[base] ?? base;
}

function normalizeClaimedGender(raw: string | undefined): "MALE" | "FEMALE" | null {
  if (!raw) return null;
  const n = normalizeViText(raw);
  if (n === "male" || n === "nam" || n === "m" || n === "trai") return "MALE";
  if (n === "female" || n === "nu" || n === "f" || n === "gai") return "FEMALE";
  return null;
}

/** Che mờ CCCD ngay lập tức, KHÔNG BAO GIỜ để lọt chuỗi 12 số gốc ra ngoài */
export function maskCccdDecree13(rawInput: string): string {
  const digits = rawInput.replace(/[\s.-]/g, "");
  if (/^\d{12}$/.test(digits)) {
    return `${digits.slice(0, 3)}******${digits.slice(9)}`;
  }
  if (digits.length >= 6) {
    return `${digits.slice(0, 2)}******${digits.slice(-2)}`;
  }
  return "***INVALID***";
}

function isObviousFabricatedSuffix(suffix6: string): boolean {
  if (/^(\d)\1{5}$/.test(suffix6)) return true; // 000000, 111111, 999999
  if (
    suffix6 === "123456" ||
    suffix6 === "654321" ||
    suffix6 === "012345" ||
    suffix6 === "543210" ||
    suffix6 === "123123" ||
    suffix6 === "000001"
  ) {
    return true;
  }
  return false;
}

export function verifyCccdMathLogic(req: CccdVerifyRequest): CccdMathValidationResult {
  const startedAt = performance.now();
  const raw = typeof req?.cccdNumber === "string" ? req.cccdNumber.trim() : "";
  const digitsOnly = raw.replace(/[\s.-]/g, "");
  const maskedCccd = maskCccdDecree13(raw);
  const currentYear =
    typeof req?.referenceYear === "number" && Number.isFinite(req.referenceYear)
      ? req.referenceYear
      : new Date().getFullYear();

  const checks: CccdCheckItem[] = [];
  let riskScore = 0;

  // 1. Structural 12-digit check
  if (!/^\d{12}$/.test(digitsOnly)) {
    checks.push({
      code: "INVALID_LENGTH_OR_CHARS",
      passed: false,
      severity: "CRITICAL",
      message: `Số CCCD không đúng chuẩn 12 chữ số (độ dài sau chuẩn hóa: ${digitsOnly.length}).`,
    });
    return {
      valid: false,
      verdict: "INVALID_OR_FABRICATED_CCCD",
      riskScore: 95,
      riskLevel: "CRITICAL",
      maskedCccd,
      decoded: {
        provinceCode: null,
        provinceName: null,
        centuryDigit: null,
        century: null,
        gender: null,
        genderLabelVi: null,
        birthYear: null,
      },
      crossChecks: {
        birthYearMatched: null,
        genderMatched: null,
        provinceMatched: null,
      },
      checks,
      decree13Compliance: {
        zeroStorageEnforced: true,
        rawInputPersisted: false,
        maskedFormat: "PPP******SSS",
        activeLegalBasis: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15, NĐ 356/2025/NĐ-CP (thay NĐ 13/2023) & Luật Căn cước 26/2023/QH15, NĐ 70/2024/NĐ-CP",
      },
      processingMs: Number((performance.now() - startedAt).toFixed(2)),
    };
  }

  checks.push({
    code: "FORMAT_12_DIGITS",
    passed: true,
    severity: "INFO",
    message: "Đủ 12 chữ số theo chuẩn Căn cước công dân Việt Nam.",
  });

  // 2. Province code (first 3 digits against official 63-province table)
  const provinceCode = digitsOnly.slice(0, 3);
  const provinceName = VN_63_PROVINCE_CODES[provinceCode] ?? null;
  if (!provinceName) {
    riskScore += 55;
    checks.push({
      code: "INVALID_PROVINCE_CODE",
      passed: false,
      severity: "CRITICAL",
      message: `Mã tỉnh/thành '${provinceCode}' KHÔNG tồn tại trong bảng 63 tỉnh thành Việt Nam (001–096). Dấu hiệu CCCD bịa số!`,
    });
  } else {
    checks.push({
      code: "PROVINCE_CODE_VALID",
      passed: true,
      severity: "INFO",
      message: `Mã tỉnh '${provinceCode}' khớp ${provinceName}.`,
    });
  }

  // 3. Century + Gender digit (4th digit) & 2-digit birth year (5th-6th digits)
  const centuryDigit = Number(digitsOnly[3]);
  const rule = CENTURY_GENDER_MAP[centuryDigit];
  const yy = Number(digitsOnly.slice(4, 6));
  const birthYear = rule.centuryStartYear + yy;
  const gender = rule.gender;
  const genderLabelVi: "Nam" | "Nữ" = gender === "MALE" ? "Nam" : "Nữ";

  if (birthYear > currentYear) {
    riskScore += 55;
    checks.push({
      code: "IMPOSSIBLE_FUTURE_BIRTH_YEAR",
      passed: false,
      severity: "CRITICAL",
      message: `Mã thế kỷ '${centuryDigit}' + năm sinh '${digitsOnly.slice(4, 6)}' tạo ra năm sinh tương lai bất hợp lý (${birthYear} > ${currentYear})!`,
    });
  } else if (currentYear - birthYear > 125) {
    riskScore += 35;
    checks.push({
      code: "IMPLAUSIBLE_AGE_OVER_125",
      passed: false,
      severity: "HIGH",
      message: `Năm sinh giải mã (${birthYear}) tạo độ tuổi bất hợp lý (> 125 tuổi so với năm ${currentYear}).`,
    });
  } else {
    checks.push({
      code: "CENTURY_BIRTH_YEAR_VALID",
      passed: true,
      severity: "INFO",
      message: `Giải mã hợp lệ: Thế kỷ ${rule.century}, giới tính ${genderLabelVi}, năm sinh ${birthYear}.`,
    });
  }

  // 4. Random 6-digit suffix plausibility
  const suffix6 = digitsOnly.slice(6, 12);
  if (isObviousFabricatedSuffix(suffix6)) {
    riskScore += 35;
    checks.push({
      code: "SUSPICIOUS_FABRICATED_SUFFIX",
      passed: false,
      severity: "HIGH",
      message: "6 chữ số ngẫu nhiên cuối có dạng dãy lặp hoặc tuần tự đơn giản — dấu hiệu bịa số CCCD.",
    });
  }

  // 5. Cross-check against claimedBirthYear / claimedGender / claimedProvince from Zalo/ID image
  let birthYearMatched: boolean | null = null;
  if (req.claimedBirthYear !== undefined && req.claimedBirthYear !== null && String(req.claimedBirthYear).trim() !== "") {
    const claimedYear = Number.parseInt(String(req.claimedBirthYear).trim(), 10);
    if (Number.isFinite(claimedYear)) {
      birthYearMatched = claimedYear === birthYear;
      if (!birthYearMatched) {
        riskScore += 50;
        const centuryMismatchHint =
          claimedYear % 100 === yy
            ? ` (SAI MÃ THẾ KỶ ở chữ số thứ 4: năm ${claimedYear} phải thuộc thế kỷ ${Math.floor(claimedYear / 100) + 1}, nhưng chữ số '${centuryDigit}' là thế kỷ ${rule.century}!)`
            : "";
        checks.push({
          code: "BIRTH_YEAR_MISMATCH",
          passed: false,
          severity: "CRITICAL",
          message: `Lệch năm sinh! CCCD giải mã là ${birthYear} nhưng giấy tờ khai báo là ${claimedYear}${centuryMismatchHint}.`,
        });
      } else {
        checks.push({
          code: "BIRTH_YEAR_MATCHED",
          passed: true,
          severity: "INFO",
          message: `Đối chiếu năm sinh khớp chính xác (${birthYear}).`,
        });
      }
    }
  }

  let genderMatched: boolean | null = null;
  const claimedGenderNorm = normalizeClaimedGender(req.claimedGender);
  if (claimedGenderNorm) {
    genderMatched = claimedGenderNorm === gender;
    if (!genderMatched) {
      riskScore += 50;
      checks.push({
        code: "GENDER_CODE_MISMATCH",
        passed: false,
        severity: "CRITICAL",
        message: `Lệch giới tính! Chữ số thứ 4 ('${centuryDigit}') quy định giới tính '${genderLabelVi}', không khớp với khai báo '${claimedGenderNorm === "MALE" ? "Nam" : "Nữ"}'!`,
      });
    } else {
      checks.push({
        code: "GENDER_CODE_MATCHED",
        passed: true,
        severity: "INFO",
        message: `Đối chiếu giới tính khớp chính xác (${genderLabelVi}).`,
      });
    }
  }

  let provinceMatched: boolean | null = null;
  if (typeof req.claimedProvince === "string" && req.claimedProvince.trim().length > 0 && provinceName) {
    const expectedNorm = normalizeProvinceName(provinceName);
    const claimedNorm = normalizeProvinceName(req.claimedProvince);
    provinceMatched =
      expectedNorm === claimedNorm ||
      expectedNorm.includes(claimedNorm) ||
      claimedNorm.includes(expectedNorm);
    if (!provinceMatched) {
      riskScore += 45;
      checks.push({
        code: "PROVINCE_MISMATCH",
        passed: false,
        severity: "HIGH",
        message: `Lệch nơi đăng ký khai sinh! Mã '${provinceCode}' thuộc ${provinceName}, không khớp với khai báo '${req.claimedProvince.trim()}'!`,
      });
    } else {
      checks.push({
        code: "PROVINCE_MATCHED",
        passed: true,
        severity: "INFO",
        message: `Đối chiếu tỉnh/thành khai sinh khớp (${provinceName}).`,
      });
    }
  }

  const finalScore = Math.min(100, Math.max(0, Math.round(riskScore)));
  const hasCriticalFail = checks.some((c) => !c.passed && c.severity === "CRITICAL");
  const hasAnyFail = checks.some((c) => !c.passed);

  const valid = !hasAnyFail;
  const verdict: CccdMathValidationResult["verdict"] =
    hasCriticalFail || finalScore >= 50
      ? "INVALID_OR_FABRICATED_CCCD"
      : hasAnyFail || finalScore >= 25
        ? "SUSPICIOUS_CCCD"
        : "VALID_MATH_LOGIC";
  const riskLevel: CccdMathValidationResult["riskLevel"] =
    finalScore >= 75 ? "CRITICAL" : finalScore >= 45 ? "HIGH" : finalScore >= 25 ? "MEDIUM" : "LOW";

  return {
    valid,
    verdict,
    riskScore: finalScore,
    riskLevel,
    maskedCccd,
    decoded: {
      provinceCode,
      provinceName,
      centuryDigit,
      century: rule.century,
      gender,
      genderLabelVi,
      birthYear,
    },
    crossChecks: {
      birthYearMatched,
      genderMatched,
      provinceMatched,
    },
    checks,
    decree13Compliance: {
      zeroStorageEnforced: true,
      rawInputPersisted: false,
      maskedFormat: "PPP******SSS",
      activeLegalBasis: "Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15, NĐ 356/2025/NĐ-CP (thay NĐ 13/2023) & Luật Căn cước 26/2023/QH15, NĐ 70/2024/NĐ-CP",
    },
    processingMs: Number((performance.now() - startedAt).toFixed(2)),
  };
}
