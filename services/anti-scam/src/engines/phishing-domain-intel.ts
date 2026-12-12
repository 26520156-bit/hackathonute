import type { PhishingUrlAnalyzeResponse, RiskLevel } from "@hackathon/contracts";
import {
  inspectPhishingUrl,
  levenshteinDistance,
  normalizeForRules,
} from "@hackathon/security-core";
import { checkSsrfViolation } from "../../production-lab/live-domain-reputation.js";

/**
 * MÁY 3 (QUÂN) — PHISHING DOMAIN & MALWARE LINK INTELLIGENCE ENGINE
 * Mở rộng 30+ thương hiệu trọng yếu VN, giải mã IDN Punycode (RFC 3492),
 * bắt subdomain đánh lừa, bóc tách query redirect và chấm điểm tệp độc hại (.apk/.xapk/.exe/.bat).
 */

export interface BrandTarget {
  brand: string;
  domains: readonly string[];
  keywords: readonly string[];
}

export const EXTENDED_VN_BRANDS: readonly BrandTarget[] = [
  // Ngân hàng thương mại & Nhà nước
  { brand: "Vietcombank", domains: ["vietcombank.com.vn"], keywords: ["vietcombank", "vcbdigibank", "vcb-digibank"] },
  { brand: "VietinBank", domains: ["vietinbank.vn"], keywords: ["vietinbank", "vietinbankipay", "ipay"] },
  { brand: "BIDV", domains: ["bidv.com.vn"], keywords: ["bidv", "smartbanking", "bidvsmart"] },
  { brand: "Techcombank", domains: ["techcombank.com", "techcombank.com.vn"], keywords: ["techcombank", "tcbmobile"] },
  { brand: "MBBank", domains: ["mbbank.com.vn"], keywords: ["mbbank", "mb-bank"] },
  { brand: "ACB", domains: ["acb.com.vn", "acb.vn"], keywords: ["acbone", "acb-bank", "nganhangacb"] },
  { brand: "VPBank", domains: ["vpbank.com.vn"], keywords: ["vpbank", "vpbankneo"] },
  { brand: "TPBank", domains: ["tpb.vn", "tpbank.vn"], keywords: ["tpbank", "tpb-ebank"] },
  { brand: "Agribank", domains: ["agribank.com.vn"], keywords: ["agribank", "agribankplus"] },
  { brand: "Sacombank", domains: ["sacombank.com.vn", "sacombank.vn"], keywords: ["sacombank", "sacombankpay"] },
  { brand: "VIB", domains: ["vib.com.vn"], keywords: ["myvib", "vibbank", "nganhangvib"] },
  { brand: "HDBank", domains: ["hdbank.com.vn"], keywords: ["hdbank"] },
  { brand: "SHB", domains: ["shb.com.vn"], keywords: ["shbmobile", "shbbank"] },
  { brand: "OCB", domains: ["ocb.com.vn"], keywords: ["ocbomni", "ocbbank"] },
  { brand: "MSB", domains: ["msb.com.vn"], keywords: ["msbbank", "m-bank"] },
  { brand: "SeABank", domains: ["seabank.com.vn"], keywords: ["seabank", "seamobile"] },
  { brand: "Eximbank", domains: ["eximbank.com.vn"], keywords: ["eximbank"] },
  { brand: "LPBank", domains: ["lpbank.com.vn", "lienvietpostbank.com.vn"], keywords: ["lpbank", "lienvietpostbank"] },

  // Ví điện tử & Cổng thanh toán
  { brand: "MoMo", domains: ["momo.vn"], keywords: ["momo", "vimomo"] },
  { brand: "ZaloPay", domains: ["zalopay.vn"], keywords: ["zalopay", "vizalopay"] },
  { brand: "VNPay", domains: ["vnpay.vn", "vnpayment.vn"], keywords: ["vnpay", "vnpayment"] },
  { brand: "ShopeePay", domains: ["shopeepay.vn"], keywords: ["shopeepay"] },

  // Chính phủ, Thuế, Điện lực & Bảo hiểm
  { brand: "VNeID / Bộ Công An", domains: ["vneid.gov.vn", "bocongan.gov.vn", "mps.gov.vn"], keywords: ["vneid", "bocongan", "dinhdanhdientu", "canhsat"] },
  { brand: "Dịch vụ công Quốc gia", domains: ["dichvucong.gov.vn"], keywords: ["dichvucong", "congdichvucong"] },
  { brand: "Tổng cục Thuế", domains: ["gdt.gov.vn", "thuedientu.gdt.gov.vn", "etax.gdt.gov.vn"], keywords: ["thuedientu", "tongcucthue", "etaxmobile", "hoanthue"] },
  { brand: "EVN (Điện lực VN)", domains: ["evn.com.vn", "cskh.evnhanoi.vn", "cskh.evnhcmc.vn", "cskh.evnspc.vn", "cskh.evnnpc.vn", "cskh.evncpc.vn"], keywords: ["evnhanoi", "evnhcmc", "dienluc", "cskhevn", "thanhtoandien"] },
  { brand: "BHXH Việt Nam (VssID)", domains: ["baohiemxahoi.gov.vn"], keywords: ["vssid", "baohiemxahoi", "bhxhvn"] },

  // Thương mại điện tử, Vận chuyển & Ví Crypto phổ biến
  { brand: "Shopee", domains: ["shopee.vn"], keywords: ["shopee", "shopeemall", "ctvshopee"] },
  { brand: "GiaoHangTietKiem", domains: ["giaohangtietkiem.vn", "ghtk.vn"], keywords: ["giaohangtietkiem", "ghtk", "giaohang", "huyhoivien"] },
  { brand: "GiaoHangNhanh", domains: ["ghn.vn"], keywords: ["giaohangnhanh", "ghnexpress"] },
  { brand: "Viettel Post", domains: ["viettelpost.com.vn", "viettelpost.vn"], keywords: ["viettelpost"] },
  { brand: "Binance", domains: ["binance.com"], keywords: ["binance"] },
  { brand: "MetaMask", domains: ["metamask.io"], keywords: ["metamask"] },
  { brand: "OKX", domains: ["okx.com"], keywords: ["okx-airdrop", "okx-pro", "okxclaim"] },
  { brand: "Bybit", domains: ["bybit.com"], keywords: ["bybit"] },
  { brand: "TikTok", domains: ["tiktok.com"], keywords: ["tiktok-nhiemvu", "tiktokctv"] },
];

const DANGEROUS_FILE_RE = /\.(apk|xapk|exe|bat|msi|scr|ps1|vbs|cmd|pif)(\b|\?|#|$)/i;
const LOGIN_LURE_PATH_RE = /(login|signin|verify|xacminh|xacthuc|otp|kyc|update|capnhat|hoantien|nhanthuong|nhangia|nanghanmuc|huyphi|khoathe|dinhdanh|download|tai-app|install|huyhoivien|airdrop|seed|staking|approve|claim|restore|nhiemvu|hoanthue|phatnguoi)/i;
const REDIRECT_PARAM_KEYS = new Set([
  "redirect",
  "redirect_uri",
  "redirect_url",
  "next",
  "url",
  "target",
  "return",
  "return_url",
  "continue",
  "goto",
  "dest",
  "destination",
  "callback",
  "r",
  "u",
]);

const MULTI_PART_TLDS = new Set([
  "com.vn",
  "gov.vn",
  "org.vn",
  "edu.vn",
  "net.vn",
  "info.vn",
  "biz.vn",
  "ac.vn",
  "co.uk",
  "com.au",
  "co.jp",
]);

const RISKY_TLDS = new Set([
  "xyz", "top", "click", "icu", "vip", "cc", "tk", "ml", "ga", "cf", "gq",
  "loan", "work", "buzz", "sbs", "shop", "online", "site", "club", "live", "store", "cfd", "cyou",
]);

function toRiskLevel(score: number): RiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

/**
 * RFC 3492 Punycode decoder thuần TypeScript để giải mã nhãn IDN `xn--...`.
 */
export function decodePunycodeLabel(label: string): string {
  const lower = label.toLowerCase();
  if (!lower.startsWith("xn--")) return label;
  const input = lower.slice(4);
  const base = 36;
  const tMin = 1;
  const tMax = 26;
  const skew = 38;
  const damp = 700;
  let n = 128;
  let bias = 72;
  let i = 0;

  const output: number[] = [];
  const delim = input.lastIndexOf("-");
  let idx = 0;

  if (delim > 0) {
    for (let j = 0; j < delim; j++) {
      output.push(input.charCodeAt(j));
    }
    idx = delim + 1;
  }

  const adapt = (delta: number, numPoints: number, firstTime: boolean): number => {
    let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > ((base - tMin) * tMax) >> 1) {
      d = Math.floor(d / (base - tMin));
      k += base;
    }
    return Math.floor(k + ((base - tMin + 1) * d) / (d + skew));
  };

  const decodeDigit = (cp: number): number => {
    if (cp - 48 < 10) return cp - 22;
    if (cp - 65 < 26) return cp - 65;
    if (cp - 97 < 26) return cp - 97;
    return base;
  };

  try {
    while (idx < input.length) {
      const oldI = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) return label;
        const digit = decodeDigit(input.charCodeAt(idx++));
        if (digit >= base) return label;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const outLen = output.length + 1;
      bias = adapt(i - oldI, outLen, oldI === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      if (n > 0x10ffff) return label;
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint(...output);
  } catch {
    return label;
  }
}

export function decodePunycodeHost(host: string): { decodedHost: string; hadPunycode: boolean } {
  const labels = host.split(".");
  let hadPunycode = false;
  const decoded = labels.map((lbl) => {
    if (lbl.toLowerCase().startsWith("xn--")) {
      hadPunycode = true;
      return decodePunycodeLabel(lbl);
    }
    return lbl;
  });
  return { decodedHost: decoded.join("."), hadPunycode };
}

function splitDomainParts(host: string): { subdomain: string; registrable: string; sld: string; tld: string } {
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 1) {
    return { subdomain: "", registrable: host, sld: host, tld: "" };
  }
  const lastTwo = parts.slice(-2).join(".");
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return {
      subdomain: parts.slice(0, -3).join("."),
      registrable: parts.slice(-3).join("."),
      sld: parts[parts.length - 3] ?? "",
      tld: lastTwo,
    };
  }
  return {
    subdomain: parts.slice(0, -2).join("."),
    registrable: lastTwo,
    sld: parts[parts.length - 2] ?? "",
    tld: parts[parts.length - 1] ?? "",
  };
}

function findOfficialBrand(host: string): BrandTarget | null {
  for (const entry of EXTENDED_VN_BRANDS) {
    if (entry.domains.some((d) => host === d || host.endsWith(`.${d}`))) {
      return entry;
    }
  }
  return null;
}

function extractCandidateUrl(rawInput: string): string | null {
  const trimmed = rawInput.trim();
  const urlMatch = trimmed.match(/https?:\/\/[^\s"'<>]+/i);
  if (urlMatch) return urlMatch[0];
  const bareMatch = trimmed.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s"'<>]*)?/i);
  if (bareMatch) return `https://${bareMatch[0]}`;
  return null;
}

function pushUnique(list: string[], msg: string): void {
  if (!list.includes(msg)) list.push(msg);
}

export function analyzePhishingUrl(urlOrText: string, depth = 0): PhishingUrlAnalyzeResponse {
  const trimmed = (urlOrText ?? "").trim();

  // 0. SSRF Hard-Lock Guard: chặn tuyệt đối IP nội bộ, decimal/hex/octal IP, localhost & file:///gopher://
  const ssrf = checkSsrfViolation(trimmed);
  if (ssrf.blocked) {
    return {
      extractedUrl: trimmed || null,
      domain: ssrf.normalizedIp ?? null,
      riskScore: 100,
      riskLevel: "CRITICAL",
      verdict: "DANGEROUS_PHISHING",
      impersonatedBrand: null,
      flags: [ssrf.reason ?? "Chặn SSRF: địa chỉ nội bộ hoặc giao thức nguy hiểm."],
    };
  }

  const base = inspectPhishingUrl(trimmed);
  const candidate = base.extractedUrl ?? extractCandidateUrl(trimmed);

  // Trường hợp chỉ có tên file thực thi độc hại (.apk/.xapk/.exe/.bat) mà không có domain
  if (!candidate) {
    if (DANGEROUS_FILE_RE.test(trimmed)) {
      const extMatch = trimmed.match(DANGEROUS_FILE_RE);
      const ext = extMatch ? `.${extMatch[1].toLowerCase()}` : ".apk";
      const brandHit = EXTENDED_VN_BRANDS.find((b) =>
        b.keywords.some((kw) => trimmed.toLowerCase().includes(kw)),
      );
      return {
        extractedUrl: null,
        domain: null,
        riskScore: Math.max(base.riskScore, 95),
        riskLevel: "CRITICAL",
        verdict: "DANGEROUS_PHISHING",
        impersonatedBrand: brandHit?.brand ?? base.impersonatedBrand,
        flags: [
          ...base.flags,
          `Phát hiện tệp cài đặt/thực thi nguy hiểm (${ext}) ngoài kho ứng dụng chính thức.`,
        ],
      };
    }
    return base;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return base;
  }

  const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
  const fullPath = `${parsed.pathname}${parsed.search}${parsed.hash}`.toLowerCase();
  const flags: string[] = [...base.flags];
  let score = base.riskScore;
  let impersonatedBrand: string | null = base.impersonatedBrand;

  // 1. Kiểm tra danh sách 30+ thương hiệu chính thức tại Việt Nam
  const officialBrand = findOfficialBrand(host);
  if (officialBrand) {
    // Kiểm tra xem có open-redirect độc hại trong query của chính tên miền hợp pháp hay không
    let maliciousRedirect = false;
    if (depth === 0) {
      for (const [k, v] of parsed.searchParams.entries()) {
        if (REDIRECT_PARAM_KEYS.has(k.toLowerCase()) && /https?:\/\//i.test(v)) {
          const nested = analyzePhishingUrl(v, 1);
          if (nested.riskScore >= 60) {
            maliciousRedirect = true;
            score = Math.max(score, 65);
            pushUnique(
              flags,
              `Cảnh báo Open Redirect: tham số '${k}' chuyển hướng sang đích đáng ngờ '${nested.domain ?? v}'.`,
            );
          }
        }
      }
    }

    if (!maliciousRedirect) {
      if (parsed.protocol !== "https:") {
        return {
          extractedUrl: parsed.toString(),
          domain: host,
          riskScore: 35,
          riskLevel: "MEDIUM",
          verdict: "SUSPICIOUS",
          impersonatedBrand: officialBrand.brand,
          flags: [`Tên miền chính thức của ${officialBrand.brand} nhưng dùng HTTP không mã hóa.`],
        };
      }
      return {
        extractedUrl: parsed.toString(),
        domain: host,
        riskScore: 0,
        riskLevel: "LOW",
        verdict: "OFFICIAL_SAFE",
        impersonatedBrand: officialBrand.brand,
        flags: [`Tên miền chính thức đã xác thực của ${officialBrand.brand}.`],
      };
    }
  }

  // 2. Phát hiện kỹ thuật giả mạo Userinfo `@` trong URL (vd: https://vietcombank.com.vn@evil.top)
  if (parsed.username || parsed.password) {
    score += 70;
    pushUnique(
      flags,
      `Kỹ thuật lừa thị giác bằng ký tự '@' (userinfo='${parsed.username}') để che giấu tên miền thật '${host}'.`,
    );
  }

  // 3. Giải mã IDN Punycode (xn--) & chuẩn hóa Homoglyph
  const { decodedHost, hadPunycode } = decodePunycodeHost(host);
  const normalizedHost = normalizeForRules(decodedHost).toLowerCase();
  if (hadPunycode) {
    score = Math.max(score, score + 45);
    pushUnique(
      flags,
      `Giải mã IDN Punycode: '${host}' -> '${decodedHost}' (nguy cơ giả mạo ký tự đồng dạng Homoglyph).`,
    );
  }

  // 4. Phân tích Subdomain đánh lừa (vd: vietcombank.login-verify.top, vneid.gov.vn.verify.xyz)
  const { subdomain, registrable, sld, tld } = splitDomainParts(normalizedHost);
  if (subdomain) {
    if (/(gov\.vn|com\.vn|bank|secure|login|verify|vneid|dichvucong)/i.test(subdomain)) {
      score += 30;
      pushUnique(
        flags,
        `Subdomain đánh lừa '${subdomain}' gắn trên tên miền gốc lạ '${registrable}'.`,
      );
    }
    const labelCount = normalizedHost.split(".").length;
    if (labelCount >= 4) {
      score += 15;
      pushUnique(flags, `Tên miền có nhiều tầng subdomain bất thường (${labelCount} cấp).`);
    }
  }

  // 5. Đuôi tên miền rủi ro cao
  if (RISKY_TLDS.has(tld)) {
    score = Math.max(score, 25);
    pushUnique(flags, `Đuôi tên miền rủi ro cao (.${tld}).`);
  }

  // 6. Chấm điểm nguy hiểm tệp .apk / .xapk / .exe / .bat (trên path hoặc query)
  const decodedFullPath = (() => {
    try {
      return decodeURIComponent(fullPath);
    } catch {
      return fullPath;
    }
  })();

  const extHit = decodedFullPath.match(DANGEROUS_FILE_RE);
  if (extHit || /(download|tai|install|capnhat).*(apk|xapk|exe|bat)/i.test(decodedFullPath)) {
    const ext = extHit ? `.${extHit[1].toLowerCase()}` : ".apk";
    score = Math.max(score + 35, 85);
    pushUnique(
      flags,
      `Liên kết phát tán tệp nguy hiểm (${ext}) có nguy cơ cài mã độc chiếm quyền thiết bị (RAT).`,
    );
  }

  // 7. Bóc tách tham số query redirect & bẫy đăng nhập
  if (depth === 0) {
    for (const [key, rawVal] of parsed.searchParams.entries()) {
      const lowerKey = key.toLowerCase();
      const val = rawVal.trim();
      if (REDIRECT_PARAM_KEYS.has(lowerKey) && val.length > 0) {
        let decodedVal = val;
        try {
          decodedVal = decodeURIComponent(val);
        } catch {
          // keep raw
        }
        if (/^https?:\/\//i.test(decodedVal) || /\.[a-z]{2,}\//i.test(decodedVal)) {
          score += 25;
          const nested = analyzePhishingUrl(decodedVal, 1);
          pushUnique(
            flags,
            `Bóc tách query redirect '${key}' -> '${nested.domain ?? decodedVal.slice(0, 80)}'.`,
          );
          if (nested.riskScore > 0) {
            score = Math.max(score, nested.riskScore);
            if (!impersonatedBrand && nested.impersonatedBrand) {
              impersonatedBrand = nested.impersonatedBrand;
            }
            for (const nf of nested.flags) pushUnique(flags, `[Redirect] ${nf}`);
          }
        }
      }
      if (DANGEROUS_FILE_RE.test(val)) {
        score = Math.max(score, 90);
        pushUnique(flags, `Tham số query '${key}' trỏ tới tệp cài đặt nguy hiểm.`);
      }
    }
  }

  // 8. Đối chiếu 30+ thương hiệu VN: Subdomain spoofing, Keyword match & Levenshtein Typosquatting
  const compactSld = sld.replace(/[^a-z0-9]/g, "");
  const compactSub = subdomain.replace(/[^a-z0-9]/g, "");
  for (const entry of EXTENDED_VN_BRANDS) {
    // a. Subdomain chứa tên thương hiệu nhưng tên miền gốc không chính thức
    const subKw = entry.keywords.find((kw) => kw.length >= 4 && compactSub.includes(kw.replace(/[^a-z0-9]/g, "")));
    if (subKw) {
      impersonatedBrand = entry.brand;
      score = Math.max(score + 55, 80);
      pushUnique(
        flags,
        `Subdomain mạo danh thương hiệu ${entry.brand} ('${subdomain}' trên miền lạ '${registrable}').`,
      );
      break;
    }

    // b. Keyword xuất hiện trên tên miền gốc hoặc đường dẫn
    const kwHit = entry.keywords.find(
      (kw) =>
        kw.length >= 4 &&
        (normalizedHost.includes(kw) || decodedFullPath.includes(kw)),
    );
    if (kwHit) {
      impersonatedBrand = entry.brand;
      score = Math.max(score + 55, 75);
      pushUnique(
        flags,
        `Mạo danh thương hiệu ${entry.brand} (từ khóa '${kwHit}' trên tên miền không chính thức '${host}').`,
      );
      break;
    }

    // c. Levenshtein Typosquatting trên SLD (kể cả sau khi giải mã Punycode)
    for (const official of entry.domains) {
      const officialSld = splitDomainParts(official).sld;
      if (officialSld.length >= 5 && compactSld.length >= 4) {
        const dist = levenshteinDistance(compactSld, officialSld);
        if (dist > 0 && dist <= 2) {
          impersonatedBrand = entry.brand;
          score = Math.max(score + 60, 80);
          pushUnique(
            flags,
            `Typosquatting ${entry.brand}: '${registrable}' chỉ sai khác ${dist} ký tự so với '${official}'.`,
          );
          break;
        }
      }
    }
    if (impersonatedBrand) break;
  }

  // 9. Dấu hiệu đường dẫn lừa đăng nhập / xác thực trên tên miền lạ
  if (LOGIN_LURE_PATH_RE.test(decodedFullPath)) {
    const match = decodedFullPath.match(LOGIN_LURE_PATH_RE);
    score += impersonatedBrand ? 20 : 18;
    pushUnique(
      flags,
      `Đường dẫn chứa từ khóa dụ đăng nhập/xác thực ('${match?.[0] ?? "verify"}') trên miền không chính thức.`,
    );
  }

  const riskScore = Math.min(100, score);
  const riskLevel = toRiskLevel(riskScore);
  const verdict =
    riskScore >= 60 ? "DANGEROUS_PHISHING" : riskScore >= 28 ? "SUSPICIOUS" : "LOW_RISK";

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
