import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";
import { analyzePhishingUrl } from "../src/engines/phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — PRODUCTION LAB #3: LÁ CHẮN THƯƠNG MẠI ĐIỆN TỬ & GIAO HÀNG COD VIỆT NAM
 * Route: POST /api/v1/scam/prod/verify-ecommerce
 * Bảo vệ người mua online VN 2026 trước 4 bẫy lớn nhất:
 *  1. Giả Shipper ép chuyển khoản trước / báo chuyển nhầm sang gói hội viên thu phí
 *  2. Kiểm định Mã Vận Đơn & Link tra cứu 6 hãng lớn (GHN, GHTK, ViettelPost, J&T, SPX, VNPost)
 *  3. Cảnh báo Giá Rẻ Bất Thường > 45% (32 mặt hàng hot) + ép đặt cọc ngoài sàn (Bait-and-Deposit)
 *  4. Lừa đảo CTV đánh giá đơn / hoàn tiền sàn TMĐT
 */

export type VnCarrierId = "GHN" | "GHTK" | "VIETTELPOST" | "JNT" | "SPX" | "VNPOST" | "AUTO";

export type EcommerceScamType =
  | "NONE"
  | "FAKE_SHIPPER_COD_PREPAY"
  | "FAKE_TRACKING_LINK_OR_CODE"
  | "BAIT_AND_DEPOSIT_LOW_PRICE"
  | "ECOMMERCE_REVIEW_REFUND_SCAM";

export interface EcommerceVerifyRequest {
  messageText?: string;
  trackingCode?: string;
  carrier?: VnCarrierId;
  trackingUrl?: string;
  productName?: string;
  listedPriceVnd?: number;
  depositRequiredOffPlatform?: boolean;
}

export interface CarrierRule {
  id: Exclude<VnCarrierId, "AUTO">;
  name: string;
  codeRegex: RegExp;
  codeExample: string;
  officialDomains: readonly string[];
  keywords: readonly string[];
}

export const VN_CARRIER_RULES: readonly CarrierRule[] = [
  {
    id: "GHN",
    name: "GiaoHangNhanh (GHN)",
    codeRegex: /^(?:G[A-Z0-9]{7,10}|L[A-Z0-9]{7,10})$/i,
    codeExample: "GA8K9M2P",
    officialDomains: ["ghn.vn", "donhang.ghn.vn"],
    keywords: ["ghn", "giaohangnhanh"],
  },
  {
    id: "GHTK",
    name: "GiaoHangTietKiem (GHTK)",
    codeRegex: /^(?:S\d{7,12}|\d{9,12})$/i,
    codeExample: "S214598761",
    officialDomains: ["giaohangtietkiem.vn", "ghtk.vn", "i.ghtk.vn"],
    keywords: ["ghtk", "giaohangtietkiem"],
  },
  {
    id: "VIETTELPOST",
    name: "Viettel Post",
    codeRegex: /^(?:VTP\d{8,14}|\d{12,15})$/i,
    codeExample: "VTP26041299881",
    officialDomains: ["viettelpost.com.vn", "viettelpost.vn"],
    keywords: ["viettelpost", "vtp"],
  },
  {
    id: "JNT",
    name: "J&T Express",
    codeRegex: /^(?:8\d{11}|JT\d{10,14})$/i,
    codeExample: "812345678901",
    officialDomains: ["jtexpress.vn"],
    keywords: ["jtexpress", "j&t"],
  },
  {
    id: "SPX",
    name: "SPX Express (Shopee Express)",
    codeRegex: /^SPXVN\d{10,14}[A-Z0-9]?$/i,
    codeExample: "SPXVN049821736451",
    officialDomains: ["spx.vn", "shopee.vn"],
    keywords: ["spx", "shopeeexpress", "shopee"],
  },
  {
    id: "VNPOST",
    name: "Vietnam Post (VNPost / EMS)",
    codeRegex: /^[A-Z]{2}\d{9}VN$/i,
    codeExample: "EF123456789VN",
    officialDomains: ["vnpost.vn", "ems.com.vn"],
    keywords: ["vnpost", "buudien", "ems"],
  },
];

export interface ProductRefPrice {
  name: string;
  referencePriceVnd: number;
  aliases: readonly string[];
}

/** Danh mục 32 mặt hàng & dịch vụ hot thường bị kẻ gian rao giá rẻ bất thường dụ chuyển cọc tại VN */
export const VN_HOT_PRODUCT_PRICES_32: readonly ProductRefPrice[] = [
  { name: "iPhone 16 Pro Max", referencePriceVnd: 32_000_000, aliases: ["iphone 16 pro max", "ip 16 pro max", "16 pro max", "16prm"] },
  { name: "iPhone 16 Pro", referencePriceVnd: 28_000_000, aliases: ["iphone 16 pro", "ip 16 pro", "16 pro"] },
  { name: "iPhone 15 Pro Max", referencePriceVnd: 26_000_000, aliases: ["iphone 15 pro max", "ip 15 pro max", "15 pro max", "15prm"] },
  { name: "iPhone 15", referencePriceVnd: 19_000_000, aliases: ["iphone 15", "ip 15"] },
  { name: "iPhone 14 Pro Max", referencePriceVnd: 18_500_000, aliases: ["iphone 14 pro max", "14 pro max", "14prm"] },
  { name: "Samsung Galaxy S25 Ultra", referencePriceVnd: 30_000_000, aliases: ["galaxy s25 ultra", "s25 ultra"] },
  { name: "Samsung Galaxy S24 Ultra", referencePriceVnd: 24_000_000, aliases: ["galaxy s24 ultra", "s24 ultra"] },
  { name: "Samsung Galaxy Z Fold 6", referencePriceVnd: 38_000_000, aliases: ["z fold 6", "zfold 6", "galaxy fold 6"] },
  { name: "MacBook Pro M4", referencePriceVnd: 40_000_000, aliases: ["macbook pro m4", "mbp m4"] },
  { name: "MacBook Air M3", referencePriceVnd: 27_000_000, aliases: ["macbook air m3", "mba m3"] },
  { name: "MacBook Air M2", referencePriceVnd: 22_000_000, aliases: ["macbook air m2", "mba m2"] },
  { name: "iPad Pro M4", referencePriceVnd: 28_000_000, aliases: ["ipad pro m4"] },
  { name: "AirPods Pro 2", referencePriceVnd: 5_800_000, aliases: ["airpods pro 2", "airpod pro 2"] },
  { name: "Apple Watch Ultra 2", referencePriceVnd: 20_000_000, aliases: ["apple watch ultra 2", "watch ultra 2"] },
  { name: "Honda SH 160i", referencePriceVnd: 100_000_000, aliases: ["honda sh 160", "sh 160i", "xe sh160"] },
  { name: "Honda SH Mode", referencePriceVnd: 62_000_000, aliases: ["sh mode", "honda sh mode"] },
  { name: "Honda Vision", referencePriceVnd: 35_000_000, aliases: ["honda vision", "xe vision"] },
  { name: "Honda Air Blade", referencePriceVnd: 44_000_000, aliases: ["air blade", "airblade", "xe ab"] },
  { name: "Yamaha Exciter 155", referencePriceVnd: 50_000_000, aliases: ["exciter 155", "yamaha exciter"] },
  { name: "VinFast VF3", referencePriceVnd: 240_000_000, aliases: ["vinfast vf3", "xe vf3"] },
  { name: "Sony PS5 Slim", referencePriceVnd: 13_000_000, aliases: ["ps5 slim", "playstation 5", "may ps5"] },
  { name: "Nintendo Switch OLED", referencePriceVnd: 7_800_000, aliases: ["switch oled", "nintendo switch"] },
  { name: "Dyson Airwrap", referencePriceVnd: 14_500_000, aliases: ["dyson airwrap", "may say dyson"] },
  { name: "Roborock Q Revo", referencePriceVnd: 15_000_000, aliases: ["roborock q revo", "robot roborock"] },
  { name: "Canon EOS R50", referencePriceVnd: 18_000_000, aliases: ["canon r50", "canon eos r50"] },
  { name: "Sony A7 IV", referencePriceVnd: 52_000_000, aliases: ["sony a7 iv", "sony a7m4", "sony a74"] },
  { name: "Vé máy bay khứ hồi nội địa", referencePriceVnd: 3_500_000, aliases: ["ve may bay khu hoi", "vé máy bay khứ hồi", "ve khu hoi phu quoc"] },
  { name: "Combo Resort 5 sao Phú Quốc 3N2Đ", referencePriceVnd: 6_500_000, aliases: ["combo phu quoc 5 sao", "resort 5 sao phu quoc", "combo phú quốc 5 sao"] },
  { name: "Combo Du lịch Đà Nẵng 3N2Đ", referencePriceVnd: 4_800_000, aliases: ["combo da nang 3n2d", "combo đà nẵng 3n2đ"] },
  { name: "Villa Đà Lạt nguyên căn", referencePriceVnd: 4_500_000, aliases: ["villa da lat nguyen can", "villa đà lạt nguyên căn"] },
  { name: "Vé Concert VIP", referencePriceVnd: 4_500_000, aliases: ["ve concert vip", "vé concert vip", "ve fanzone vip", "vé anh trai vip"] },
  { name: "Tủ lạnh Side by Side Inverter", referencePriceVnd: 18_000_000, aliases: ["tu lanh side by side", "tủ lạnh side by side"] },
];

export interface EcommerceVerifyResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  scamType: EcommerceScamType;
  trackingVerification: {
    trackingCode: string | null;
    matchedCarrier: string | null;
    formatValid: boolean | null;
    urlVerdict: string | null;
  };
  priceAnomaly: {
    matchedProduct: string | null;
    referencePriceVnd: number | null;
    listedPriceVnd: number | null;
    discountDeviationPct: number | null;
    abnormallyCheap: boolean;
  };
  redFlags: string[];
  urgentAdvice: string;
}

const FAKE_SHIPPER_COD_RE =
  /(chuyển (khoản )?trước.*(ship|tiền hàng|nhận hàng|cod)|chuyển khoản vào stk cá nhân.*(shipper|giao hàng)|để hàng ở cổng.*chuyển khoản|chuyển nhầm.*(hội viên|thành viên)|gói hội viên.*trừ \d|hủy gói hội viên.*link|(shipper|nhân viên giao hàng|bưu tá).*(chuyển (khoản )?trước|phí ship trước|chuyển nhầm|hội viên|đòi chuyển trước)|bị phạt nếu không chuyển ngay)/i;

const ECOM_REVIEW_REFUND_RE =
  /(tuyển ctv đánh giá đơn|đánh giá sản phẩm nhận hoa hồng|hoàn tiền đơn hàng.*(nạp thêm|chuyển khoản|link)|đơn hàng lỗi.*hoàn tiền qua link|nhận quà tri ân shopee.*chuyển phí|chốt đơn ảo.*hoa hồng|nâng cấp gói vip.*shopee)/i;

const OFF_PLATFORM_DEPOSIT_RE =
  /(chuyển cọc trước|đặt cọc ngoài sàn|chuyển khoản giữ suất|cọc trước \d+%|không qua shopee|giao dịch ngoài sàn|chuyển tiền trước mới gửi hàng|thanh lý giá sốc.*cọc)/i;

export function verifyEcommerceAndCod(req: EcommerceVerifyRequest): EcommerceVerifyResponse {
  const normText = normalizeForRules(req.messageText ?? "");
  const trackingCode = (req.trackingCode ?? "").trim() || null;
  const trackingUrl = (req.trackingUrl ?? "").trim() || null;
  const redFlags: string[] = [];
  const pushFlag = (f: string) => {
    if (!redFlags.includes(f)) redFlags.push(f);
  };

  let score = 0;
  const typeState: { t: EcommerceScamType; w: number } = { t: "NONE", w: 0 };
  const setType = (t: EcommerceScamType, w: number) => {
    if (w > typeState.w) {
      typeState.w = w;
      typeState.t = t;
    }
  };

  // 1. Kiểm tra kịch bản Giả Shipper COD / Chuyển nhầm hội viên
  if (normText && FAKE_SHIPPER_COD_RE.test(normText)) {
    score = Math.max(score + 25, 78);
    setType("FAKE_SHIPPER_COD_PREPAY", 78);
    pushFlag(
      "Kịch bản Giả Shipper COD: ép chuyển khoản trước vào STK cá nhân khi chưa kiểm hàng hoặc báo 'chuyển nhầm gói hội viên thu phí'.",
    );
  }

  // 2. Kiểm tra lừa đảo CTV đánh giá đơn / hoàn tiền sàn TMĐT
  if (normText && ECOM_REVIEW_REFUND_RE.test(normText)) {
    score = Math.max(score + 25, 76);
    setType("ECOMMERCE_REVIEW_REFUND_SCAM", 76);
    pushFlag("Kịch bản lừa đảo CTV đánh giá đơn hàng / dụ bấm link hoàn tiền ngoài sàn TMĐT.");
  }

  // 3. Kiểm định Mã Vận Đơn 6 hãng vận chuyển VN
  let matchedCarrier: string | null = null;
  let formatValid: boolean | null = null;
  if (trackingCode) {
    const requestedCarrier = req.carrier && req.carrier !== "AUTO" ? req.carrier : null;
    if (requestedCarrier) {
      const rule = VN_CARRIER_RULES.find((c) => c.id === requestedCarrier);
      if (rule) {
        matchedCarrier = rule.name;
        formatValid = rule.codeRegex.test(trackingCode);
        if (!formatValid) {
          score += 52;
          setType("FAKE_TRACKING_LINK_OR_CODE", 58);
          pushFlag(
            `Mã vận đơn '${trackingCode}' SAI chuẩn định dạng của ${rule.name} (chuẩn VD: ${rule.codeExample}).`,
          );
        }
      }
    } else {
      const hit = VN_CARRIER_RULES.find((c) => c.codeRegex.test(trackingCode));
      if (hit) {
        matchedCarrier = hit.name;
        formatValid = true;
      } else {
        formatValid = false;
        score += 48;
        setType("FAKE_TRACKING_LINK_OR_CODE", 55);
        pushFlag(
          `Mã vận đơn '${trackingCode}' không khớp chuẩn của bất kỳ hãng vận chuyển lớn nào tại VN (GHN/GHTK/ViettelPost/J&T/SPX/VNPost).`,
        );
      }
    }
  }

  // 4. Kiểm định Link Tra Cứu Vận Đơn / Link hoàn tiền trong trackingUrl hoặc trong messageText
  let urlVerdict: string | null = null;
  const candidateUrls = new Set<string>();
  if (trackingUrl) candidateUrls.add(trackingUrl);
  for (const m of normText.match(/https?:\/\/[^\s"'<>]+/gi) ?? []) candidateUrls.add(m);
  for (const m of normText.match(/(?<![a-z0-9-])[a-z0-9-]{1,63}\.(?:xyz|top|click|icu|vip|shop)\b/gi) ?? []) {
    candidateUrls.add(`https://${m}`);
  }

  for (const u of candidateUrls) {
    let host = "";
    try {
      host = new URL(u).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      host = "";
    }
    const officialCarrier = VN_CARRIER_RULES.find((c) =>
      c.officialDomains.some((d) => host === d || host.endsWith(`.${d}`)),
    );
    if (officialCarrier) {
      urlVerdict = "OFFICIAL_SAFE";
      continue;
    }

    const urlIntel = analyzePhishingUrl(u);
    urlVerdict = urlIntel.verdict;
    const spoofedLogistics = VN_CARRIER_RULES.find((c) =>
      c.keywords.some((kw) => host.includes(kw) || u.toLowerCase().includes(kw)),
    );
    if (spoofedLogistics) {
      score = Math.max(score + 35, 86);
      setType("FAKE_TRACKING_LINK_OR_CODE", 86);
      pushFlag(
        `Đường dẫn giả mạo hãng vận chuyển/sàn ${spoofedLogistics.name} ('${host || u}') — tên miền chính thức chỉ là ${spoofedLogistics.officialDomains.join(", ")}.`,
      );
    } else if (urlIntel.riskScore >= 50) {
      score = Math.max(score, urlIntel.riskScore);
      setType("FAKE_TRACKING_LINK_OR_CODE", urlIntel.riskScore);
      for (const f of urlIntel.flags.slice(0, 2)) pushFlag(`[Tracking URL] ${f}`);
    }
  }

  // 5. Cảnh báo Giá Rẻ Bất Thường (> 45% so với 32 mặt hàng hot) + ép đặt cọc ngoài sàn
  let matchedProduct: string | null = null;
  let referencePriceVnd: number | null = null;
  let discountDeviationPct: number | null = null;
  let abnormallyCheap = false;

  const productSearchText = `${req.productName ?? ""} ${normText}`.toLowerCase();
  const listedPrice =
    typeof req.listedPriceVnd === "number" && Number.isFinite(req.listedPriceVnd) && req.listedPriceVnd > 0
      ? req.listedPriceVnd
      : null;

  if (listedPrice !== null && productSearchText.trim()) {
    const productHit = VN_HOT_PRODUCT_PRICES_32.find(
      (p) =>
        productSearchText.includes(p.name.toLowerCase()) ||
        p.aliases.some((a) => productSearchText.includes(a.toLowerCase())),
    );
    if (productHit) {
      matchedProduct = productHit.name;
      referencePriceVnd = productHit.referencePriceVnd;
      discountDeviationPct = Number(
        (((referencePriceVnd - listedPrice) / referencePriceVnd) * 100).toFixed(1),
      );

      if (discountDeviationPct > 45) {
        abnormallyCheap = true;
        const offPlatformDeposit =
          Boolean(req.depositRequiredOffPlatform) || OFF_PLATFORM_DEPOSIT_RE.test(normText);
        if (offPlatformDeposit) {
          score = Math.max(score + 30, 88);
          setType("BAIT_AND_DEPOSIT_LOW_PRICE", 88);
          pushFlag(
            `BẪY GIÁ RẺ & ĐẶT CỌC NGOÀI SÀN: '${productHit.name}' rao ${listedPrice.toLocaleString("vi-VN")}đ (rẻ hơn thị trường ${discountDeviationPct}%, tham chiếu ${referencePriceVnd.toLocaleString("vi-VN")}đ) kèm yêu cầu chuyển cọc trước!`,
          );
        } else {
          score = Math.max(score, 58);
          setType("BAIT_AND_DEPOSIT_LOW_PRICE", 58);
          pushFlag(
            `Giá rao bán '${productHit.name}' (${listedPrice.toLocaleString("vi-VN")}đ) thấp bất thường ${discountDeviationPct}% so với giá tham chiếu (${referencePriceVnd.toLocaleString("vi-VN")}đ) — cảnh giác bẫy đặt cọc/hàng giả.`,
          );
        }
      }
    }
  } else if (req.depositRequiredOffPlatform && OFF_PLATFORM_DEPOSIT_RE.test(normText)) {
    score = Math.max(score, 62);
    setType("BAIT_AND_DEPOSIT_LOW_PRICE", 62);
    pushFlag("Yêu cầu chuyển cọc trực tiếp ngoài sàn TMĐT — mất hoàn toàn quyền bảo vệ hoàn tiền của sàn.");
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const urgentAdvice =
    verdict === "BLOCK"
      ? "🚨 CẢNH BÁO LỪA ĐẢO TMĐT / SHIPPER COD: Tuyệt đối KHÔNG chuyển cọc ngoài sàn, KHÔNG chuyển khoản trước cho shipper lạ và KHÔNG bấm link hủy gói hội viên!"
      : verdict === "WARN"
        ? "⚠️ NGHI VẤN ĐƠN HÀNG: Chỉ thanh toán trực tiếp trong ứng dụng Shopee/Lazada/TikTok Shop hoặc kiểm tra đúng hàng rồi mới trả COD."
        : "✅ Đơn hàng / mã vận đơn phù hợp chuẩn TMĐT Việt Nam — luôn kiểm tra kiện hàng trước khi thanh toán COD.";

  return {
    verdict,
    riskScore,
    riskLevel,
    scamType: typeState.t,
    trackingVerification: {
      trackingCode,
      matchedCarrier,
      formatValid,
      urlVerdict,
    },
    priceAnomaly: {
      matchedProduct,
      referencePriceVnd,
      listedPriceVnd: listedPrice,
      discountDeviationPct,
      abnormallyCheap,
    },
    redFlags,
    urgentAdvice,
  };
}
