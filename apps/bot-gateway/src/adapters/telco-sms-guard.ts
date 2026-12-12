import { randomUUID } from "node:crypto";
import type { RiskLevel } from "@hackathon/contracts";
import {
  OFFICIAL_VN_DOMAINS,
  canonicalJson,
  inspectPhishingUrl,
  levenshteinDistance,
  normalizeForRules,
  sha256HexSync,
} from "@hackathon/security-core";
import { familyHub } from "../family-guardian-hub";
import { botMetrics, escalateCriticalToSocAsync } from "../metrics-and-soc";

export type TelcoCarrier = "VIETTEL" | "VNPT" | "MOBIFONE";
export type TelcoSmsAction =
  | "DROP_AT_CARRIER"
  | "QUARANTINE_SMS"
  | "DELIVER_WITH_WARNING"
  | "DELIVER_CLEAN";

export interface TelcoSmsGuardInput {
  carrier?: string;
  senderBrandname: string;
  recipientMasked?: string;
  smsBody: string;
  btsCellMismatch?: boolean;
  senderRouteUnverified?: boolean;
  networkTech?: "2G_GSM" | "4G_LTE" | "5G_NR";
}

export interface TelcoSmsGuardResult {
  ok: boolean;
  platform: "TELCO_SMS";
  carrier: TelcoCarrier;
  senderBrandname: string;
  action: TelcoSmsAction;
  riskScore: number;
  riskLevel: RiskLevel;
  spoofDetected: boolean;
  officialBrandWhitelisted: boolean;
  matchedProtectedBrand: string | null;
  reasons: string[];
  recommendedCarrierBanner: string;
  latencyMs: number;
  auditHash: string;
}

const PROTECTED_BRANDS = [
  "vietcombank",
  "vcb",
  "mbbank",
  "techcombank",
  "bidv",
  "vietinbank",
  "agribank",
  "vpbank",
  "acb",
  "tpbank",
  "sacombank",
  "vneid",
  "bhxh",
  "evn",
  "tongcucthue",
  "bocongan",
  "congan",
  "canhsat",
  "vienkiemsat",
  "toaan",
  "momo",
  "zalopay",
  "vnpay",
  "viettel",
  "vnpt",
  "mobifone",
];

const OFFICIAL_TELCO_BRANDNAME_WHITELIST = new Set([
  "vietcombank",
  "vcb",
  "vcbdigibank",
  "mbbank",
  "mb",
  "techcombank",
  "tcb",
  "bidv",
  "vietinbank",
  "ctg",
  "agribank",
  "vpbank",
  "acb",
  "tpbank",
  "sacombank",
  "vib",
  "shb",
  "hdbank",
  "ocb",
  "msb",
  "seabank",
  "eximbank",
  "lpbank",
  "namabank",
  "ncb",
  "abbank",
  "bacabank",
  "pvcombank",
  "cake",
  "timo",
  "vneid",
  "bhxh",
  "bhxhvn",
  "evn",
  "evnhcm",
  "evnhanoi",
  "evnnpc",
  "evnspc",
  "evncpc",
  "tongcucthue",
  "gdt",
  "bocongan",
  "dichvucong",
  "c06",
  "viettel",
  "vietteltelecom",
  "vinaphone",
  "vnpt",
  "mobifone",
  "vietnamobile",
  "momo",
  "zalopay",
  "vnpay",
  "shopeepay",
  "viettelmoney",
  "shopee",
  "lazada",
  "tiki",
  "sendo",
  "ghtk",
  "ghn",
  "viettelpost",
  "vnpost",
  "jtexpress",
  "spx",
  "grab",
  "be",
  "xanhsm",
]);

function stripDiacriticsAscii(s: string): string {
  return normalizeForRules(s)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase();
}

function detectImpersonatedBrand(brandNorm: string): string | null {
  if (!brandNorm) return null;
  for (const pb of PROTECTED_BRANDS) {
    if (brandNorm === pb) return pb;
    if (pb.length >= 3 && brandNorm.includes(pb)) return pb;
  }
  if (brandNorm.length >= 4) {
    for (const pb of PROTECTED_BRANDS) {
      if (pb.length >= 5) {
        const dist = levenshteinDistance(brandNorm, pb);
        if (dist > 0 && dist <= 2) return pb;
      }
    }
  }
  return null;
}

const LURE_PATTERNS: { re: RegExp; weight: number; label: string }[] = [
  {
    re: /(sinh trac hoc|xac thuc khuon mat|cap nhat cccd|dong bo dinh danh|nang cap dinh danh)/i,
    weight: 34,
    label: "Lure ép cập nhật sinh trắc học / định danh qua SMS",
  },
  {
    re: /(tai khoan.*(bi khoa|tam khoa|dinh chi|phong toa|khoa vinh vien|tam ngung)|khoa the vinh vien|huy phi thuong nien|diem thuong.*het han|doi qua)/i,
    weight: 34,
    label: "Đe dọa khóa/phong tỏa tài khoản hoặc bẫy điểm thưởng gấp",
  },
  {
    re: /(\.apk\b|tai ung dung|cai dat phien ban moi|tai file)/i,
    weight: 40,
    label: "Dụ tải tệp .APK / ứng dụng ngoài kho chính thức",
  },
  {
    re: /(phat nguoi|no thue|cat dien|lenh bat|vien kiem sat|bao hiem bi dinh chi|cong an.*(yeu cau|dieu tra|trieu tap|tam giam))/i,
    weight: 36,
    label: "Mạo danh cơ quan nhà nước đe dọa phạt nguội / nợ thuế / đình chỉ",
  },
  {
    re: /(xac minh ngay|xac thuc ngay|giu bi mat|chuyen tien xac minh|tai khoan tam giu|bam link|truy cap ngay)/i,
    weight: 28,
    label: "Hối thúc xác minh khẩn cấp hoặc ép giữ bí mật chuyển tiền",
  },
  {
    re: /\b(dua|doc|gui|nhap|cung cap|chup)\s+(?:em|anh|chi|minh|a|e|toi|nhanh|gap)?\s*(?:ma\s*)?(?:otp|smart\s*otp|cvv)\b/i,
    weight: 62,
    label: "Yêu cầu cung cấp mã OTP / mã xác thực giao dịch ngân hàng",
  },
  {
    re: /\b(?:chuyen|ck|gui)\s+(?:tien\s+)?(?:cho\s+)?(?:a|anh|e|em|c|chi|toi|tai khoan|stk)\b[^.\n]{0,36}?\b(?:[1-9]\d{1,3})\s*(?:tr|trieu|cu)\b/i,
    weight: 56,
    label: "Yêu cầu chuyển khoản khẩn số tiền lớn (>= 10 triệu) nghi mạo danh",
  },
];

const SUSPICIOUS_SMS_TLD_RE = /\.(top|xyz|vip|click|info|site|online|example|buzz|club|icu|work|shop)\b/i;

export function handleTelcoSmsGuard(input: TelcoSmsGuardInput): TelcoSmsGuardResult {
  const t0 = performance.now();

  const carrierRaw = String(input.carrier ?? "VIETTEL").toUpperCase();
  const carrier: TelcoCarrier =
    carrierRaw === "VNPT" || carrierRaw === "MOBIFONE" ? carrierRaw : "VIETTEL";

  const brand = String(input.senderBrandname ?? "").trim() || "UNKNOWN";
  const body = String(input.smsBody ?? "").trim();
  const brandNorm = stripDiacriticsAscii(brand).replace(/[^a-z0-9]/g, "");
  const bodyAscii = stripDiacriticsAscii(body);
  const hasObfuscatedPolice =
    /(?:c[._\-*|/\s]+(?:o|0)[._\-*|/\s]+n[._\-*|/\s]+g[\s._\-*|/]+(?:a|4)[._\-*|/\s]+n)/i.test(body);

  const isOfficialWhitelisted = OFFICIAL_TELCO_BRANDNAME_WHITELIST.has(brandNorm);
  const matchedProtectedBrand = detectImpersonatedBrand(brandNorm);

  const reasons: string[] = [];
  let score = 0;

  // 0. Brandname official whitelist & impersonation/lookalike check (works even without Fake BTS checkboxes!)
  if (!isOfficialWhitelisted) {
    if (matchedProtectedBrand) {
      score += 46;
      reasons.push(
        `Brandname '${brand}' có dấu hiệu giả mạo / biến thể trái phép của '${matchedProtectedBrand.toUpperCase()}' (không nằm trong danh sách Brandname chính thức của nhà mạng).`,
      );
    } else {
      score += 32;
      reasons.push(
        `Brandname '${brand}' KHÔNG nằm trong Whitelist Brandname chính thức đã đăng ký (ngân hàng / cơ quan nhà nước / nhà mạng VN).`,
      );
    }
  }

  // 1. Fake 2G BTS / IMSI Catcher telemetry signals
  if (input.btsCellMismatch) {
    score += 48;
    reasons.push("Phát hiện trạm phát sóng BTS giả (2G IMSI Catcher — Cell ID không nằm trong danh sách nhà mạng).");
  }
  if (input.senderRouteUnverified) {
    score += 32;
    reasons.push("Tin nhắn Brandname không đi qua cổng SMS Gateway đã đăng ký của nhà mạng.");
  }
  if (input.networkTech === "2G_GSM" && !isOfficialWhitelisted) {
    score += 24;
    reasons.push(`Phát Brandname ngoài Whitelist '${brand}' trên sóng 2G GSM (nguy cơ trạm BTS giả IMSI Catcher).`);
  } else if (input.networkTech === "2G_GSM" && matchedProtectedBrand) {
    score += 18;
    reasons.push("Hạ sóng ép xuống 2G GSM khi phát Brandname ngân hàng/cơ quan nhà nước.");
  }

  // 2. Inspect embedded URLs inside SMS (including unaccented typosquatting & risky TLDs)
  const hasUrlOrDomain = /https?:\/\/|[a-z0-9.-]+\.(top|xyz|vip|click|info|site|online|example|vn|com)\b|\.apk\b/i.test(body);
  if (hasUrlOrDomain) {
    const urlRes = inspectPhishingUrl(body);
    let urlSuspicious = urlRes.verdict === "DANGEROUS_PHISHING" || urlRes.riskScore >= 50;
    let typoBrand: string | null = urlRes.impersonatedBrand;

    if (!urlSuspicious && urlRes.domain && urlRes.verdict !== "OFFICIAL_SAFE") {
      if (SUSPICIOUS_SMS_TLD_RE.test(urlRes.domain)) urlSuspicious = true;
      const tokens = (urlRes.domain.split(".")[0] ?? "").split(/[-_]/).filter((t) => t.length >= 5);
      for (const tok of tokens) {
        for (const entry of OFFICIAL_VN_DOMAINS) {
          for (const off of entry.domains) {
            const offBase = off.split(".")[0] ?? "";
            if (offBase.length >= 5 && levenshteinDistance(tok, offBase) > 0 && levenshteinDistance(tok, offBase) <= 2) {
              urlSuspicious = true;
              typoBrand = entry.brand;
              break;
            }
          }
          if (typoBrand) break;
        }
        if (typoBrand) break;
      }
    }

    if (urlSuspicious) {
      score += 56;
      reasons.push(
        `SMS gắn đường link giả mạo (${urlRes.domain ?? "URL nguy hiểm"}${typoBrand ? ` mạo danh ${typoBrand}` : ""}).`,
      );
    } else if (urlRes.verdict !== "OFFICIAL_SAFE" && matchedProtectedBrand) {
      score += 38;
      reasons.push(`Brandname '${brand}' chèn đường link ngoài tên miền chính thức (${urlRes.domain ?? "link lạ"}).`);
    }
  }

  // 3. Social engineering lure patterns (works on both accented & GSM-7 unaccented Vietnamese!)
  if (hasObfuscatedPolice) {
    score += 58;
    reasons.push("Phát hiện từ khóa mạo danh 'Công an' bị chèn ký tự / mã hóa teencode nhằm né bộ lọc nhà mạng.");
  }
  for (const lure of LURE_PATTERNS) {
    if (lure.re.test(bodyAscii)) {
      score += lure.weight;
      reasons.push(lure.label);
    }
  }

  // Brandname spoofing multiplier when official brand sends unverified link/lure
  if (matchedProtectedBrand && reasons.length >= 2) {
    score = Math.min(100, score + 12);
  }

  const riskScore = Math.min(100, score);
  const riskLevel: RiskLevel =
    riskScore >= 80 ? "CRITICAL" : riskScore >= 55 ? "HIGH" : riskScore >= 28 ? "MEDIUM" : "LOW";

  const action: TelcoSmsAction =
    riskScore >= 80
      ? "DROP_AT_CARRIER"
      : riskScore >= 55
        ? "QUARANTINE_SMS"
        : riskScore >= 28
          ? "DELIVER_WITH_WARNING"
          : "DELIVER_CLEAN";

  const spoofDetected = action === "DROP_AT_CARRIER" || action === "QUARANTINE_SMS";
  const latencyMs = Number(Math.max(0.2, performance.now() - t0).toFixed(2));
  const auditHash = sha256HexSync(
    canonicalJson({ carrier, brand, action, riskScore, btsMismatch: Boolean(input.btsCellMismatch) }),
  );

  botMetrics.record({
    platform: "TELCO_SMS",
    verdict: action,
    severity: riskLevel,
    latencyMs,
    telcoBlocked: spoofDetected,
  });

  if (spoofDetected) {
    familyHub.emitBotEvent({
      id: `sms-bts-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "TELCO_SMS",
      eventType: "TELCO_SMS_BLOCKED",
      severity: riskLevel,
      verdict: action,
      riskScore,
      title: `[${carrier}] Chặn SMS Brandname giả '${brand}'`,
      detail: `${action} · ${reasons[0] ?? "Fake BTS Spoofing"} (${latencyMs}ms)`,
      incidentSha256: auditHash,
      viaLiveBackend: true,
      latencyMs,
    });
  }

  if (riskLevel === "CRITICAL") {
    escalateCriticalToSocAsync({
      platform: "TELCO_SMS",
      category: "FAKE_BTS_BRANDNAME_SPOOF",
      riskScore,
      summary: `[${carrier}] Blocked spoofed Brandname '${brand}' (${action})`,
      auditHash,
    });
  }

  return {
    ok: true,
    platform: "TELCO_SMS",
    carrier,
    senderBrandname: brand,
    action,
    riskScore,
    riskLevel,
    spoofDetected,
    officialBrandWhitelisted: isOfficialWhitelisted,
    matchedProtectedBrand,
    reasons:
      reasons.length > 0
        ? reasons
        : ["Brandname đi đúng luồng SMS Gateway chính chủ, không chứa link lừa đảo hay dấu hiệu trạm BTS giả."],
    recommendedCarrierBanner:
      action === "DROP_AT_CARRIER"
        ? `[${carrier} SHIELD] ĐÃ HỦY TẠI TẦNG NHÀ MẠNG — Nghi vấn trạm BTS giả mạo Brandname ${brand}!`
        : action === "QUARANTINE_SMS"
          ? `[${carrier} SHIELD] ĐÃ CÁCH LY SMS NGHI VẤN — Chờ xác minh Brandname ${brand}.`
          : action === "DELIVER_WITH_WARNING"
            ? `[CẢNH BÁO ${carrier}] Kiểm tra kỹ trước khi làm theo hướng dẫn trong tin nhắn.`
            : "SMS hợp lệ — cho phép chuyển tiếp tới thuê bao.",
    latencyMs,
    auditHash,
  };
}
