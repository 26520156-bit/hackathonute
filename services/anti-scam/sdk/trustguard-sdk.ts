/**
 * MÁY 3 (QUÂN) — TRUSTGUARD EMBEDDABLE BANKING & E-WALLET SDK (B2B2C)
 * Tích hợp chỉ với 3 dòng code vào MoMo / Vietcombank / MBBank / App Fintech:
 *
 *   const guard = TrustGuardSDK.init({ apiBase: "http://localhost:4002", appId: "viettrust-digibank" });
 *   const decision = await guard.preTransferGuard({ amountVnd: 9800000, recipientAccount: "220***9900", note: "..." });
 *   if (decision.verdict !== "ALLOW") showCoolingOffShield(decision);
 *
 * Token do SDK chạy trong trình duyệt ký KHÔNG phải bằng chứng cho Core Banking: người dùng trang đó đọc được khóa.
 * Core Banking phải tự gọi SDK này ở máy chủ của mình với signingKey bí mật, hoặc tự gọi lại API kiểm tra.
 */

export type GuardVerdict = "ALLOW" | "WARN" | "HOLD_COOLING_OFF" | "BLOCK";
export type GuardRiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface TrustGuardInitOptions {
  apiBase?: string;
  appId?: string;
  /** Bỏ trống thì dùng khóa ngẫu nhiên, chỉ kiểm được token do chính phiên này tạo ra. Không bao giờ đặt khóa thật trong mã trình duyệt. */
  signingKey?: string;
  coolingOffSeconds?: number;
  timeoutMs?: number;
}

export interface PreTransferContext {
  amountVnd: number;
  recipientAccount: string;
  recipientName?: string;
  recipientBank?: string;
  transferNote?: string;
  channel?: "MOBILE_BANKING" | "EWALLET" | "WEB_BANKING";
}

export interface SignedDecisionToken {
  version: "TG-1.0";
  decisionId: string;
  appId: string;
  action: "PRE_TRANSFER" | "RECEIPT_INSPECT" | "VIETQR_INSPECT";
  verdict: GuardVerdict;
  riskScore: number;
  riskLevel: GuardRiskLevel;
  coolingOffSec: number;
  issuedAt: string;
  expiresAt: string;
  canonicalPayload: string;
  signatureSha256: string;
}

export interface PreTransferGuardResult {
  verdict: GuardVerdict;
  riskScore: number;
  riskLevel: GuardRiskLevel;
  coolingOffSec: number;
  reasons: string[];
  matchedCampaigns: string[];
  urgentAdvice: string;
  decisionToken: SignedDecisionToken;
}

export interface TransferConfirmHandlers {
  onShieldTriggered?: (result: PreTransferGuardResult) => void;
  onApproved?: (result: PreTransferGuardResult) => void;
}

/** Deterministic Canonical JSON serializer (sorted keys) */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalizeJson(v)).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(",")}}`;
}

const toHex = (bytes: Uint8Array): string => Array.from(bytes).map((x) => x.toString(16).padStart(2, "0")).join("");

/** Pure-JS SHA-256 (FIPS 180-4) — hoạt động đồng nhất trên cả Browser (HTTP/HTTPS) và Node.js */
export const sha256HexPortable = (message: string): string => toHex(sha256Bytes(new TextEncoder().encode(message)));

/** HMAC-SHA256 (RFC 2104). */
export function hmacSha256Hex(key: string, message: string): string {
  const encoder = new TextEncoder();
  const rawKey = encoder.encode(key);
  const block = new Uint8Array(64);
  block.set(rawKey.length > 64 ? sha256Bytes(rawKey) : rawKey);
  const body = encoder.encode(message);
  const inner = new Uint8Array(64 + body.length);
  inner.set(block.map((b) => b ^ 0x36));
  inner.set(body, 64);
  const outer = new Uint8Array(96);
  outer.set(block.map((b) => b ^ 0x5c));
  outer.set(sha256Bytes(inner), 64);
  return toHex(sha256Bytes(outer));
}

/** So hết chuỗi rồi mới kết luận, để thời gian chạy không cho biết đã đúng tới ký tự nào. */
function equalConstantTime(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i % (b.length || 1));
  return diff === 0;
}

function sha256Bytes(bytes: Uint8Array): Uint8Array {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const W = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  H.forEach((word, i) => outView.setUint32(i * 4, word, false));
  return out;
}

function toRiskLevel(score: number): GuardRiskLevel {
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

export class TrustGuardSDK {
  private readonly apiBase: string;
  private readonly appId: string;
  private readonly signingKey: string;
  private readonly coolingOffSeconds: number;
  private readonly timeoutMs: number;

  private constructor(opts: TrustGuardInitOptions = {}) {
    this.apiBase = (opts.apiBase ?? "http://localhost:4002").replace(/\/$/, "");
    this.appId = opts.appId ?? "vn-banking-host";
    this.signingKey = opts.signingKey ?? toHex(crypto.getRandomValues(new Uint8Array(32)));
    this.coolingOffSeconds = opts.coolingOffSeconds ?? 15;
    this.timeoutMs = opts.timeoutMs ?? 2500;
  }

  static init(opts?: TrustGuardInitOptions): TrustGuardSDK {
    return new TrustGuardSDK(opts);
  }

  createSignedDecisionToken(params: {
    action: SignedDecisionToken["action"];
    verdict: GuardVerdict;
    riskScore: number;
    riskLevel: GuardRiskLevel;
    coolingOffSec: number;
    subjectDigest: string;
  }): SignedDecisionToken {
    const now = Date.now();
    const decisionId =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `tg-${now}-${Math.random().toString(16).slice(2, 10)}`;
    const issuedAt = new Date(now).toISOString();
    const expiresAt = new Date(now + 120_000).toISOString();

    const coreObj = {
      version: "TG-1.0",
      decisionId,
      appId: this.appId,
      action: params.action,
      verdict: params.verdict,
      riskScore: params.riskScore,
      riskLevel: params.riskLevel,
      coolingOffSec: params.coolingOffSec,
      subjectDigest: params.subjectDigest,
      issuedAt,
      expiresAt,
    };

    const canonicalPayload = canonicalizeJson(coreObj);
    const signatureSha256 = hmacSha256Hex(this.signingKey, canonicalPayload);

    return {
      version: "TG-1.0",
      decisionId,
      appId: this.appId,
      action: params.action,
      verdict: params.verdict,
      riskScore: params.riskScore,
      riskLevel: params.riskLevel,
      coolingOffSec: params.coolingOffSec,
      issuedAt,
      expiresAt,
      canonicalPayload,
      signatureSha256,
    };
  }

  /** Chữ ký chỉ phủ canonicalPayload, nên các trường bên ngoài phải khớp với nó: nếu không, sửa token.verdict là qua mặt được. */
  verifyDecisionToken(token: SignedDecisionToken, now: number = Date.now()): boolean {
    if (typeof token?.canonicalPayload !== "string" || typeof token.signatureSha256 !== "string") return false;
    if (!equalConstantTime(hmacSha256Hex(this.signingKey, token.canonicalPayload), token.signatureSha256)) return false;
    const signed = JSON.parse(token.canonicalPayload) as Record<string, unknown>;
    const { canonicalPayload: _payload, signatureSha256: _signature, ...visible } = token;
    const matches = Object.entries(visible).every(([key, value]) => signed[key] === value);
    return matches && signed.appId === this.appId && "verdict" in visible && now < Date.parse(String(signed.expiresAt));
  }

  private async postJson<T>(path: string, body: Record<string, unknown>): Promise<T | null> {
    try {
      const res = await fetch(`${this.apiBase}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        signal: AbortSignal.timeout(this.timeoutMs),
        body: JSON.stringify(body),
      });
      if (!res.ok) return null;
      const json = (await res.json()) as { success?: boolean; data?: T };
      return json?.success && json.data ? json.data : null;
    } catch {
      return null;
    }
  }

  async preTransferGuard(ctx: PreTransferContext): Promise<PreTransferGuardResult> {
    const combinedText = [
      ctx.recipientName ? `Người nhận: ${ctx.recipientName}` : "",
      ctx.transferNote ?? "",
    ]
      .filter(Boolean)
      .join(". ");

    const [msgData, graphData, cryptoData] = await Promise.all([
      combinedText
        ? this.postJson<{
            riskScore: number;
            redFlags: string[];
            urgentAdvice?: string;
          }>("/api/v1/scam/analyze-message", { text: combinedText, channel: "WEB" })
        : Promise.resolve(null),
      ctx.recipientAccount
        ? this.postJson<{
            propagatedRiskScore: number;
            campaignNames: string[];
            investigationNotes: string[];
          }>("/api/v1/scam/graph/investigate", { query: ctx.recipientAccount, maxHops: 3 })
        : Promise.resolve(null),
      combinedText
        ? this.postJson<{
            riskScore: number;
            redFlags: string[];
            urgentAdvice?: string;
          }>("/api/v1/scam/analyze-crypto-scam", { text: combinedText })
        : Promise.resolve(null),
    ]);

    let score = 0;
    const reasons: string[] = [];
    const matchedCampaigns: string[] = [];

    if (msgData && msgData.riskScore > 0) {
      score = Math.max(score, msgData.riskScore);
      reasons.push(...(msgData.redFlags ?? []).slice(0, 3));
    }
    if (cryptoData && cryptoData.riskScore > 0) {
      score = Math.max(score, cryptoData.riskScore);
      reasons.push(...(cryptoData.redFlags ?? []).slice(0, 2));
    }
    if (graphData && graphData.propagatedRiskScore > 0) {
      score = Math.max(score, graphData.propagatedRiskScore);
      matchedCampaigns.push(...(graphData.campaignNames ?? []));
      reasons.push(...(graphData.investigationNotes ?? []).slice(0, 2));
    }

    // Dấu hiệu chia nhỏ giao dịch né sinh trắc học Quyết định 2345 (9.000.000 - 9.999.999đ)
    if (ctx.amountVnd >= 9_000_000 && ctx.amountVnd < 10_000_000 && score >= 40) {
      score = Math.min(100, score + 12);
      reasons.push(
        `Số tiền ${ctx.amountVnd.toLocaleString("vi-VN")}đ nằm sát ngưỡng 10 triệu (dấu hiệu né xác thực sinh trắc học QĐ 2345/QĐ-NHNN).`,
      );
    }

    // Offline fallback nếu không gọi được :4002
    if (!msgData && !graphData && !cryptoData && combinedText) {
      if (/(công an|tài khoản tạm giữ|cán bộ điều tra|giữ bí mật|thuế 20%|sàn ảo|binance-vip|mở băng)/i.test(combinedText)) {
        score = 92;
        reasons.push("Cảnh báo cục bộ (Offline SDK Fallback): Nội dung chuyển khoản mang dấu hiệu kịch bản lừa đảo.");
      }
    }

    // Máy chủ không trả lời thì chưa biết gì về giao dịch, không được báo là an toàn.
    if ((combinedText && (!msgData || !cryptoData)) || (ctx.recipientAccount && !graphData)) {
      score = Math.max(score, 28);
      reasons.push("Chưa kiểm tra được đầy đủ vì không kết nối được TrustGuard. Hãy xác minh người nhận trước khi chuyển.");
    }

    const riskScore = Math.min(100, Math.max(0, Math.round(score)));
    const riskLevel = toRiskLevel(riskScore);
    const verdict: GuardVerdict =
      riskScore >= 80
        ? "BLOCK"
        : riskScore >= 50
          ? "HOLD_COOLING_OFF"
          : riskScore >= 28
            ? "WARN"
            : "ALLOW";
    const coolingOffSec = riskScore >= 50 ? this.coolingOffSeconds : 0;

    const subjectDigest = sha256HexPortable(
      canonicalizeJson({
        amountVnd: ctx.amountVnd,
        recipientAccount: ctx.recipientAccount,
        noteHash: sha256HexPortable(ctx.transferNote ?? ""),
      }),
    );

    const decisionToken = this.createSignedDecisionToken({
      action: "PRE_TRANSFER",
      verdict,
      riskScore,
      riskLevel,
      coolingOffSec,
      subjectDigest,
    });

    const urgentAdvice =
      riskScore >= 50
        ? "LÁ CHẮN CHUYỂN KHOẢN ĐÃ KÍCH HOẠT: Dừng giao dịch trong 15 giây để kiểm chứng lại người nhận qua cuộc gọi thoại trực tiếp!"
        : riskScore >= 28
          ? "CẢNH BÁO: Hãy gọi điện xác minh người nhận trước khi chuyển."
          : "Chưa phát hiện dấu hiệu lừa đảo hoặc liên đới mạng lưới Mule.";

    return {
      verdict,
      riskScore,
      riskLevel,
      coolingOffSec,
      reasons: Array.from(new Set(reasons)),
      matchedCampaigns,
      urgentAdvice,
      decisionToken,
    };
  }

  async onBeforeTransferConfirm(
    ctx: PreTransferContext,
    handlers: TransferConfirmHandlers = {},
  ): Promise<PreTransferGuardResult> {
    const result = await this.preTransferGuard(ctx);
    if (result.verdict === "BLOCK" || result.verdict === "HOLD_COOLING_OFF") {
      handlers.onShieldTriggered?.(result);
    } else {
      handlers.onApproved?.(result);
    }
    return result;
  }

  async inspectReceipt(payload: Record<string, unknown>): Promise<{
    analysis: Record<string, unknown> | null;
    decisionToken: SignedDecisionToken;
  }> {
    const analysis = await this.postJson<Record<string, unknown>>(
      "/api/v1/scam/analyze-receipt-deep",
      payload,
    );
    const score = typeof analysis?.suspicionScore === "number" ? analysis.suspicionScore : 0;
    const verdict: GuardVerdict = score >= 55 ? "BLOCK" : score >= 25 || !analysis ? "WARN" : "ALLOW";
    const decisionToken = this.createSignedDecisionToken({
      action: "RECEIPT_INSPECT",
      verdict,
      riskScore: score,
      riskLevel: toRiskLevel(score),
      coolingOffSec: 0,
      subjectDigest: sha256HexPortable(String(payload.fileName ?? "receipt")),
    });
    return { analysis, decisionToken };
  }

  async inspectVietQr(qrPayload: string): Promise<{
    analysis: Record<string, unknown> | null;
    decisionToken: SignedDecisionToken;
  }> {
    const analysis = await this.postJson<Record<string, unknown>>(
      "/api/v1/scam/inspect-vietqr",
      { qrPayload },
    );
    const score = typeof analysis?.riskScore === "number" ? analysis.riskScore : 0;
    const verdict: GuardVerdict = score >= 60 ? "BLOCK" : score >= 28 || !analysis ? "WARN" : "ALLOW";
    const decisionToken = this.createSignedDecisionToken({
      action: "VIETQR_INSPECT",
      verdict,
      riskScore: score,
      riskLevel: toRiskLevel(score),
      coolingOffSec: 0,
      subjectDigest: sha256HexPortable(qrPayload),
    });
    return { analysis, decisionToken };
  }
}
