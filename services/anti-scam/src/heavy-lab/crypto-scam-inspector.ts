import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import { clampRiskScore, normalizeForRules, riskLevelFromScore } from "@hackathon/security-core";
import { analyzePhishingUrl } from "../engines/phishing-domain-intel.js";

/**
 * MÁY 3 (QUÂN) — HEAVY LAB #5: CRYPTO, FOREX PIG-BUTCHERING & WEB3 WALLET DRAINER INSPECTOR
 * Route: POST /api/v1/scam/analyze-crypto-scam
 * Phát hiện:
 *  - Pig-Butchering (Nuôi lợn tình cảm + rủ nạp USDT sàn giả)
 *  - Cam kết lãi suất phi lý (2-5%/ngày), cưỡng ép đóng thuế 20% / phí giải băng rút vốn
 *  - Đánh cắp 12/24 từ khóa Seed Phrase / Private Key
 *  - Web3 Drainer calldata (ERC-20 approve MAX_UINT256 0xffffffff..., setApprovalForAll, permit)
 *  - Sàn giao dịch giả mạo (binance-vip.top, okx-pro.xyz, bybit-vn.click, mt5-vip.top...)
 */

export type CryptoThreatType =
  | "NONE"
  | "PIG_BUTCHERING_FAKE_EXCHANGE"
  | "WITHDRAWAL_TAX_FREEZE_EXTORTION"
  | "SEED_PHRASE_PRIVATE_KEY_THEFT"
  | "WEB3_WALLET_DRAINER_APPROVAL"
  | "FAKE_CRYPTO_EXCHANGE_PHISHING";

export interface CryptoScamAnalyzeRequest {
  text?: string;
  url?: string;
  txDataHex?: string;
  txMethodName?: string;
  spenderAddress?: string;
  claimedDailyReturnPct?: number;
}

export interface Web3PayloadInspection {
  methodDetected: string | null;
  unlimitedApprovalDetected: boolean;
  setApprovalForAllTrue: boolean;
  seedOrPrivateKeyExposure: boolean;
}

export interface CryptoScamAnalyzeResponse {
  verdict: ActionVerdict;
  riskScore: number;
  riskLevel: RiskLevel;
  threatType: CryptoThreatType;
  impersonatedExchange: string | null;
  web3Inspection: Web3PayloadInspection;
  redFlags: string[];
  urgentAdvice: string;
}

const OFFICIAL_EXCHANGES = new Set([
  "binance.com",
  "okx.com",
  "bybit.com",
  "coinbase.com",
  "kraken.com",
  "kucoin.com",
  "gate.io",
  "remitano.com",
  "onus.io",
  "exness.com",
]);

const EXCHANGE_BRAND_PATTERNS: readonly { name: string; kw: RegExp }[] = [
  { name: "Binance", kw: /binance/i },
  { name: "OKX", kw: /\bokx\b|okx-/i },
  { name: "Bybit", kw: /bybit/i },
  { name: "Coinbase", kw: /coinbase/i },
  { name: "MetaMask", kw: /metamask/i },
  { name: "Trust Wallet", kw: /trustwallet/i },
  { name: "Exness / MT5 Forex", kw: /exness|mt5|metatrader/i },
];

const CRYPTO_SCRIPT_RULES: readonly {
  threat: CryptoThreatType;
  weight: number;
  label: string;
  pattern: RegExp;
}[] = [
  {
    threat: "SEED_PHRASE_PRIVATE_KEY_THEFT",
    weight: 95,
    label: "Dụ cung cấp 12/24 từ khóa khôi phục (Seed Phrase) hoặc Private Key ví Web3",
    pattern:
      /(12 từ khóa|24 từ khóa|cụm từ khôi phục|seed phrase|recovery phrase|mnemonic|private key|khóa bí mật ví|nhập 12 từ|gửi 12 ký tự ví)/i,
  },
  {
    threat: "WITHDRAWAL_TAX_FREEZE_EXTORTION",
    weight: 82,
    label: "Kịch bản cưỡng ép đóng thuế rút tiền (10-20%) hoặc phí giải băng/mở khóa tài khoản",
    pattern:
      /(đóng thuế \d+%.*rút|thuế thu nhập.*rút tiền|phí giải băng|phí mở băng|mở khóa rút vốn|nạp thêm.*rút tiền|đóng phí chống rửa tiền|xác minh nguồn vốn mới cho rút)/i,
  },
  {
    threat: "PIG_BUTCHERING_FAKE_EXCHANGE",
    weight: 68,
    label: "Cam kết lợi nhuận tiền ảo/Forex phi thực tế (lãi 2-5%/ngày, kèo bao thắng)",
    pattern:
      /(lãi \d+(?:[.,-]\d+)?%\s*\/\s*ngày|lợi nhuận \d+%\s*(mỗi ngày|\/ngày)|cam kết lợi nhuận|bao lời 100%|thầy đọc lệnh|chuyên gia kéo vốn|nạp usdt.*lãi|sàn ảo|nhóm vip forex)/i,
  },
  {
    threat: "PIG_BUTCHERING_FAKE_EXCHANGE",
    weight: 45,
    label: "Dấu hiệu kịch bản 'Nuôi lợn' (Pig-Butchering): làm quen tình cảm kết hợp rủ nạp USDT",
    pattern:
      /(anh hướng dẫn em đầu tư|nạp usdt|mua usdt chuyển vào sàn|tìm hiểu lâu dài.*đầu tư|lỗ hổng sàn|canh khung giờ đánh lệnh)/i,
  },
];

// ERC-20 / ERC-721 / EIP-2612 Function Selectors
const SELECTOR_APPROVE = "0x095ea7b3";
const SELECTOR_SET_APPROVAL_FOR_ALL = "0xa22cb465";
const SELECTOR_INCREASE_ALLOWANCE = "0x39509351";
const SELECTOR_PERMIT = "0xd505accf";

function extractHostsFromText(text: string, explicitUrl?: string): string[] {
  const candidates = new Set<string>();
  if (explicitUrl?.trim()) candidates.add(explicitUrl.trim());
  for (const m of text.match(/https?:\/\/[^\s"'<>]+/gi) ?? []) candidates.add(m);
  for (const m of text.match(/(?<![a-z0-9.-])[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,10}/gi) ?? []) {
    if (/(binance|okx|bybit|coinbase|metamask|trustwallet|exness|mt5|usdt|forex)/i.test(m)) {
      candidates.add(`https://${m}`);
    }
  }
  return Array.from(candidates);
}

export function analyzeCryptoScam(req: CryptoScamAnalyzeRequest): CryptoScamAnalyzeResponse {
  const rawText = req.text ?? "";
  const normalized = normalizeForRules(rawText);
  const redFlags: string[] = [];
  const pushFlag = (f: string) => {
    if (!redFlags.includes(f)) redFlags.push(f);
  };

  let score = 0;
  const threatState: { type: CryptoThreatType; weight: number } = { type: "NONE", weight: 0 };
  let impersonatedExchange: string | null = null;

  const setThreat = (t: CryptoThreatType, weight: number) => {
    if (weight > threatState.weight) {
      threatState.weight = weight;
      threatState.type = t;
    }
  };

  // 1. Quét kịch bản văn bản Pig-Butchering / thuế rút tiền / Seed Phrase
  for (const rule of CRYPTO_SCRIPT_RULES) {
    if (rule.pattern.test(normalized)) {
      score = Math.max(score + 20, rule.weight);
      pushFlag(rule.label);
      setThreat(rule.threat, rule.weight);
    }
  }

  // Kiểm tra Private Key 64-hex lộ trực tiếp trong văn bản
  const hasRawPrivateKey = /\b0x[a-fA-F0-9]{64}\b/.test(rawText);
  const hasSeedRequest = threatState.type === "SEED_PHRASE_PRIVATE_KEY_THEFT" || hasRawPrivateKey;
  if (hasRawPrivateKey) {
    score = Math.max(score, 98);
    pushFlag("PHÁT HIỆN CHUỖI PRIVATE KEY 64-HEX (0x...) — nguy cơ bị rút sạch ví ngay lập tức!");
    setThreat("SEED_PHRASE_PRIVATE_KEY_THEFT", 98);
  }

  // 2. Kiểm tra lãi suất cam kết theo ngày phi lý
  if (typeof req.claimedDailyReturnPct === "number" && req.claimedDailyReturnPct >= 1) {
    const w = req.claimedDailyReturnPct >= 2 ? 78 : 55;
    score = Math.max(score + 25, w);
    pushFlag(
      `Cam kết lãi suất phi thực tế ${req.claimedDailyReturnPct}%/ngày (~${Math.round(req.claimedDailyReturnPct * 365)}%/năm) — dấu hiệu chắc chắn mô hình Ponzi/sàn ảo.`,
    );
    setThreat("PIG_BUTCHERING_FAKE_EXCHANGE", w);
  }

  // 3. Phân tích payload giao dịch Web3 độc hại (Wallet Drainer)
  const hex = (req.txDataHex ?? "").trim().toLowerCase();
  const methodHint = (req.txMethodName ?? "").trim();
  let methodDetected: string | null = methodHint || null;
  let unlimitedApprovalDetected = false;
  let setApprovalForAllTrue = false;

  if (hex.startsWith(SELECTOR_APPROVE) || /^approve$/i.test(methodHint)) {
    methodDetected = "approve(address,uint256)";
    if (/f{16,}/i.test(hex) || /max_uint256|unlimited|0xffffffff/i.test(`${rawText} ${hex}`)) {
      unlimitedApprovalDetected = true;
      score = Math.max(score, 96);
      pushFlag(
        "CẢNH BÁO WEB3 DRAINER: Giao dịch approve() cấp hạn mức VÔ HẠN (MAX_UINT256 = 0xffffffff...) cho hợp đồng lạ!",
      );
      setThreat("WEB3_WALLET_DRAINER_APPROVAL", 96);
    }
  }

  if (
    hex.startsWith(SELECTOR_SET_APPROVAL_FOR_ALL) ||
    /setApprovalForAll/i.test(`${methodHint} ${rawText}`)
  ) {
    methodDetected = "setApprovalForAll(address,bool)";
    const explicitTrue = hex.length >= 138 ? hex.endsWith("1") : true;
    if (explicitTrue) {
      setApprovalForAllTrue = true;
      score = Math.max(score, 95);
      pushFlag(
        "CẢNH BÁO WEB3 DRAINER: Lệnh setApprovalForAll(..., true) trao toàn quyền rút sạch NFT/Token trong ví cho bên thứ 3!",
      );
      setThreat("WEB3_WALLET_DRAINER_APPROVAL", 95);
    }
  }

  if (
    hex.startsWith(SELECTOR_PERMIT) ||
    hex.startsWith(SELECTOR_INCREASE_ALLOWANCE) ||
    /\b(eth_sign|permit2?)\b/i.test(`${methodHint} ${rawText}`)
  ) {
    methodDetected = methodDetected ?? (hex.startsWith(SELECTOR_PERMIT) ? "permit(...)" : "Web3 Blind Signature");
    score = Math.max(score, 80);
    pushFlag(`Cảnh báo chữ ký mù / ủy quyền rút token (${methodDetected}) thường dùng trong tấn công Crypto Drainer.`);
    setThreat("WEB3_WALLET_DRAINER_APPROVAL", 80);
  }

  // 4. Kiểm tra tên miền sàn giao dịch tiền ảo giả mạo (vd: binance-vip.top, okx-pro.xyz)
  const urls = extractHostsFromText(normalized, req.url);
  for (const candidateUrl of urls) {
    let host = "";
    try {
      host = new URL(candidateUrl).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      continue;
    }
    if (OFFICIAL_EXCHANGES.has(host)) continue;

    const exchangeHit = EXCHANGE_BRAND_PATTERNS.find((b) => b.kw.test(host));
    if (exchangeHit) {
      impersonatedExchange = exchangeHit.name;
      score = Math.max(score + 30, 90);
      pushFlag(
        `Tên miền sàn giả mạo ${exchangeHit.name}: '${host}' KHÔNG phải tên miền chính thức của sàn giao dịch.`,
      );
      setThreat("FAKE_CRYPTO_EXCHANGE_PHISHING", 90);
    }

    const phishing = analyzePhishingUrl(candidateUrl);
    if (phishing.riskScore >= 40) {
      score = Math.max(score, phishing.riskScore);
      for (const f of phishing.flags.slice(0, 2)) pushFlag(`[Domain] ${f}`);
    }
  }

  const riskScore = clampRiskScore(score);
  const riskLevel: RiskLevel = riskLevelFromScore(riskScore);
  const verdict: ActionVerdict =
    riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  const finalThreatType = threatState.type;
  const urgentAdvice =
    finalThreatType === "WEB3_WALLET_DRAINER_APPROVAL"
      ? "TỪ CHỐI KÝ GIAO DỊCH NGAY! Nếu đã lỡ ký approve vô hạn / setApprovalForAll, hãy lập tức thu hồi quyền (Revoke) hoặc chuyển tài sản sang ví mới."
      : finalThreatType === "SEED_PHRASE_PRIVATE_KEY_THEFT"
        ? "TUYỆT ĐỐI KHÔNG CHIA SẺ 12/24 TỪ KHÓA (SEED PHRASE) HAY PRIVATE KEY! Không có sàn hay nhân viên hỗ trợ nào được quyền hỏi cụm từ này."
        : riskScore >= 60
          ? "DỪNG NẠP TIỀN NGAY! Đây là bẫy sàn tiền ảo/Forex giả mạo (Pig-Butchering). Tuyệt đối KHÔNG đóng 'thuế 20%' hay 'phí giải băng' — càng nạp càng mất trắng."
          : "Chưa phát hiện dấu hiệu lừa đảo tiền ảo/Web3 rõ rệt. Luôn kiểm tra kỹ tên miền sàn và hợp đồng trước khi ký.";

  return {
    verdict,
    riskScore,
    riskLevel,
    threatType: finalThreatType,
    impersonatedExchange,
    web3Inspection: {
      methodDetected,
      unlimitedApprovalDetected,
      setApprovalForAllTrue,
      seedOrPrivateKeyExposure: hasSeedRequest,
    },
    redFlags,
    urgentAdvice,
  };
}
