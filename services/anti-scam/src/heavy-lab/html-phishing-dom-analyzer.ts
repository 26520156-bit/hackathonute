import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, riskLevelFromScore } from "@hackathon/security-core";
import { EXTENDED_VN_BRANDS, analyzePhishingUrl } from "../engines/phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #7: BỘ PHÂN TÍCH MÃ NGUỒN PHISHING KIT (HTML/DOM FORENSICS)
 * Route: POST /api/v1/scam/analyze-html-dom
 * Bắt tận gốc thủ đoạn Phishing Kit phổ biến nhất tại VN 2025-2026:
 *  - JS tuồn mật khẩu/OTP trực tiếp về Telegram Bot (api.telegram.org/bot.../sendMessage) hoặc Discord Webhook
 *  - <form> thu thập password/otp/pin/cvv/cccd gửi sang tên miền ngoài khác thương hiệu trong <title>
 *  - JS làm rối (eval(atob(...)), String.fromCharCode), <iframe> ẩn đánh cắp click & đồng hồ đếm ngược dọa khóa giả
 */

export type PhishingKitType =
  | "CLEAN"
  | "TELEGRAM_EXFIL_PHISHING_KIT"
  | "DISCORD_EXFIL_PHISHING_KIT"
  | "CREDENTIAL_HARVESTER"
  | "OBFUSCATED_SCAM_PAGE";

export interface HtmlDomAnalyzeRequest {
  url?: string;
  htmlSnapshot: string;
}

export interface HtmlDomAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  kitType: PhishingKitType;
  impersonatedBrand: string | null;
  pageTitle: string | null;
  exfilEndpoints: string[];
  externalFormActions: string[];
  indicators: {
    telegramExfilDetected: boolean;
    discordWebhookDetected: boolean;
    credentialFormDetected: boolean;
    obfuscatedJsDetected: boolean;
    hiddenIframeDetected: boolean;
    fakeCountdownDetected: boolean;
  };
  redFlags: string[];
  urgentAdvice: string;
}

const TELEGRAM_BOT_EXFIL_RE =
  /https?:\/\/api\.telegram\.org\/bot[A-Za-z0-9:_-]{1,120}\/(?:sendMessage|sendDocument|sendPhoto)/gi;
const TELEGRAM_CALL_RE = /sendMessage|sendDocument|chat_id/i;

/** Tên máy chủ Telegram rồi tới lệnh gửi, có thể cách nhau bao xa tùy ý: tìm hai bước để không chạy theo bình phương độ dài. */
function hasSplitTelegramCall(html: string): boolean {
  const host = html.search(/api\.telegram\.org/i);
  return host >= 0 && TELEGRAM_CALL_RE.test(html.slice(host));
}
const DISCORD_WEBHOOK_RE = /https?:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d{1,30}\/[A-Za-z0-9_-]{1,200}/gi;

const CREDENTIAL_INPUT_RE =
  /<input\b[^>]{0,1000}?(?:type\s*=\s*["']?password["']?|(?:name|id|placeholder)\s*=\s*["'][^"']{0,200}(?:password|passwd|otp|mã\s*otp|pin|cvv|cccd|cmnd|matkhau|sothe|card)[^"']{0,200}["'])[^>]{0,1000}>/gi;

const OBFUSCATED_JS_RE =
  /(?:eval\s*\(\s*atob\s*\(|Function\s*\(\s*atob\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){4,}|document\.write\s*\(\s*unescape\s*\(|(?:\\x[0-9a-f]{2}){8,})/i;

const HIDDEN_IFRAME_RE =
  /<iframe\b[^>]{0,1000}?(?:opacity\s*:\s*0(?:\D|$)|display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0["']?|height\s*=\s*["']?0["']?)[^>]{0,1000}>/i;

const FAKE_COUNTDOWN_RE =
  /(?:setInterval|countdown|timer|demNguoc)[\s\S]{0,600}(?:khóa tài khoản|đình chỉ|hết hạn sau|tự động khóa|bị khóa vĩnh viễn|account suspended)/i;

function extractTitle(html: string): string | null {
  const m = html.match(/<title[^>]{0,200}>([\s\S]{0,500}?)<\/title>/i);
  return m ? m[1].replace(/\s+/g, " ").trim().slice(0, 140) : null;
}

function getHost(rawUrl?: string): string | null {
  if (!rawUrl) return null;
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
}

export function analyzeHtmlPhishingDom(req: HtmlDomAnalyzeRequest): HtmlDomAnalyzeResponse {
  const html = (req.htmlSnapshot ?? "").slice(0, 250_000);
  const pageUrl = (req.url ?? "").trim();
  const pageHost = getHost(pageUrl);
  const pageTitle = extractTitle(html);

  const redFlags: string[] = [];
  const exfilEndpoints: string[] = [];
  const externalFormActions: string[] = [];
  const pushFlag = (f: string) => {
    if (!redFlags.includes(f)) redFlags.push(f);
  };
  const pushExfil = (e: string) => {
    if (!exfilEndpoints.includes(e)) exfilEndpoints.push(e);
  };

  let score = 0;
  const kitState: { type: PhishingKitType; weight: number } = { type: "CLEAN", weight: 0 };
  const setKit = (type: PhishingKitType, weight: number) => {
    if (weight > kitState.weight) {
      kitState.weight = weight;
      kitState.type = type;
    }
  };

  // 1. Bắt mã JavaScript tuồn mật khẩu/OTP về Telegram Bot của hacker
  const tgMatches = html.match(TELEGRAM_BOT_EXFIL_RE) ?? [];
  const telegramExfilDetected = tgMatches.length > 0 || hasSplitTelegramCall(html);
  if (telegramExfilDetected) {
    score = Math.max(score, 96);
    setKit("TELEGRAM_EXFIL_PHISHING_KIT", 96);
    for (const m of tgMatches.slice(0, 3)) {
      // Che token thật nếu có trong URL Telegram Bot trước khi xuất log
      const masked = m.replace(/\/bot([^/]+)\//, "/bot***REDACTED_BOT_TOKEN***/");
      pushExfil(masked);
    }
    if (tgMatches.length === 0) pushExfil("https://api.telegram.org/bot***SPLIT_SCRIPT***/sendMessage");
    pushFlag(
      "BÁO ĐỘNG ĐỎ PHISHING KIT: Phát hiện mã JavaScript tuồn trực tiếp mật khẩu/OTP về Telegram Bot của tin tặc (api.telegram.org/bot.../sendMessage)!",
    );
  }

  // 2. Bắt Discord Webhook exfiltration
  const discordMatches = html.match(DISCORD_WEBHOOK_RE) ?? [];
  const discordWebhookDetected = discordMatches.length > 0;
  if (discordWebhookDetected) {
    score = Math.max(score, 92);
    setKit("DISCORD_EXFIL_PHISHING_KIT", 92);
    for (const m of discordMatches.slice(0, 3)) {
      pushExfil(m.replace(/\/webhooks\/(\d+)\/[^/\s"']+/, "/webhooks/$1/***REDACTED***"));
    }
    pushFlag("BÁO ĐỘNG ĐỎ PHISHING KIT: Nhúng Discord Webhook ẩn để đánh cắp dữ liệu đăng nhập/OTP.");
  }

  // 3. Nhận diện thương hiệu VN trong <title> / <h1> & đối chiếu với tên miền trang + <form action>
  const headingMatch = html.match(/<h1[^>]{0,500}>([\s\S]{0,2000}?)<\/h1>/i);
  const visibleBrandText = `${pageTitle ?? ""} ${headingMatch ? headingMatch[1] : ""}`.toLowerCase();
  let impersonatedBrand: string | null = null;
  let officialDomainsForBrand: readonly string[] = [];

  for (const brand of EXTENDED_VN_BRANDS) {
    const hit =
      visibleBrandText.includes(brand.brand.toLowerCase()) ||
      brand.keywords.some((kw) => kw.length >= 4 && visibleBrandText.includes(kw));
    if (hit) {
      impersonatedBrand = brand.brand;
      officialDomainsForBrand = brand.domains;
      break;
    }
  }

  const isOfficialPageHost =
    Boolean(pageHost) &&
    officialDomainsForBrand.some((d) => pageHost === d || pageHost!.endsWith(`.${d}`));

  // 4. Phân tích <form> thu thập password / OTP / PIN / CVV / CCCD
  const credInputs = html.match(CREDENTIAL_INPUT_RE) ?? [];
  const credentialFormDetected = credInputs.length > 0;

  const formActionMatches = Array.from(html.matchAll(/<form\b[^>]{0,1000}?\baction\s*=\s*["']([^"']{1,2000})["']/gi));
  for (const m of formActionMatches) {
    const actionUrl = m[1].trim();
    if (/^https?:\/\//i.test(actionUrl)) {
      const actionHost = getHost(actionUrl);
      const isOfficialAction =
        Boolean(actionHost) &&
        officialDomainsForBrand.some((d) => actionHost === d || actionHost!.endsWith(`.${d}`));
      if (actionHost && actionHost !== pageHost && !isOfficialAction) {
        externalFormActions.push(actionUrl);
        score = Math.max(score + 35, 82);
        setKit("CREDENTIAL_HARVESTER", 82);
        pushFlag(
          `Biểu mẫu <form> gửi dữ liệu sang tên miền ngoài '${actionHost}' khác với trang hiển thị${impersonatedBrand ? ` (${impersonatedBrand})` : ""}.`,
        );
      }
    }
  }

  if (credentialFormDetected && impersonatedBrand && !isOfficialPageHost) {
    score = Math.max(score + 40, 85);
    setKit("CREDENTIAL_HARVESTER", 85);
    pushFlag(
      `Trang giả mạo thương hiệu '${impersonatedBrand}' (theo <title> '${pageTitle ?? ""}') chứa ${credInputs.length} ô thu thập mật khẩu/OTP/CVV/CCCD trên tên miền lạ '${pageHost ?? "không xác định"}'.`,
    );
  }

  // 5. Phát hiện JS làm rối (eval(atob(...)), String.fromCharCode)
  const obfuscatedJsDetected = OBFUSCATED_JS_RE.test(html);
  if (obfuscatedJsDetected) {
    score += 40;
    setKit("OBFUSCATED_SCAM_PAGE", 60);
    pushFlag("Phát hiện mã JavaScript làm rối (eval(atob) / String.fromCharCode / hex escape) nhằm che giấu hành vi đánh cắp dữ liệu.");
  }

  // 6. Phát hiện <iframe> ẩn đánh cắp click (Clickjacking)
  const hiddenIframeDetected = HIDDEN_IFRAME_RE.test(html);
  if (hiddenIframeDetected) {
    score += 35;
    setKit("OBFUSCATED_SCAM_PAGE", 55);
    pushFlag("Phát hiện thẻ <iframe> ẩn (opacity:0 / display:none / 0x0) nghi vấn Clickjacking hoặc tải payload ngầm.");
  }

  // 7. Phát hiện đồng hồ đếm ngược dọa khóa tài khoản giả
  const fakeCountdownDetected = FAKE_COUNTDOWN_RE.test(html);
  if (fakeCountdownDetected) {
    score += 25;
    pushFlag("Phát hiện đồng hồ đếm ngược giả mạo đe dọa khóa tài khoản để thao túng tâm lý ép nhập OTP.");
  }

  // 8. Kết hợp phân tích URL nếu có
  if (pageUrl) {
    const urlIntel = analyzePhishingUrl(pageUrl);
    if (urlIntel.riskScore >= 40) {
      score = Math.max(score, urlIntel.riskScore);
      if (!impersonatedBrand && urlIntel.impersonatedBrand) {
        impersonatedBrand = urlIntel.impersonatedBrand;
      }
      for (const f of urlIntel.flags.slice(0, 2)) pushFlag(`[URL] ${f}`);
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const urgentAdvice =
    telegramExfilDetected || discordWebhookDetected
      ? "NGUY HIỂM CỰC ĐỘ! Mã nguồn trang web này chứa Phishing Kit gửi thẳng mật khẩu & mã OTP về Telegram/Discord của hacker. ĐÓNG TAB NGAY LẬP TỨC!"
      : riskScore >= 60
        ? "CẢNH BÁO PHISHING KIT: Trang web giả mạo giao diện thu thập thông tin đăng nhập/OTP. Tuyệt đối KHÔNG điền bất kỳ thông tin nào!"
        : "Chưa phát hiện mã nguồn Phishing Kit hoặc hành vi tuồn dữ liệu ra ngoài.";

  return {
    verdict,
    riskScore,
    riskLevel,
    kitType: kitState.type,
    impersonatedBrand,
    pageTitle,
    exfilEndpoints,
    externalFormActions,
    indicators: {
      telegramExfilDetected,
      discordWebhookDetected,
      credentialFormDetected,
      obfuscatedJsDetected,
      hiddenIframeDetected,
      fakeCountdownDetected,
    },
    redFlags,
    urgentAdvice,
  };
}
