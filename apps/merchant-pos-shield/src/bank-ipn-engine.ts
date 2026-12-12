import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import {
  CircuitBreaker,
  HttpSecurityError,
  inspectPhishingUrl,
  scanReceiptMetadataForensics,
  sha256HexSync,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import { posLedger, type PosOrderRecord } from "./pos-ledger";
import { buildVietQrPayload, renderVietQrSvg } from "./vietqr-registry";

export type IpnProvider = "SEPAY" | "CASSO" | "GENERIC";

const ANTI_SCAM_URL = process.env.ANTI_SCAM_URL ?? "http://localhost:4002";
const UPSTREAM_TIMEOUT_MS = Number(process.env.POS_UPSTREAM_TIMEOUT_MS ?? 1500);
const m3Breaker = new CircuitBreaker("pos-m3-4002", 3, 10_000);
const IPN_MAX_DRIFT_SEC = 300; // 5 minutes anti-replay drift window

export const IPN_SECRETS: Record<IpnProvider, () => string> = {
  SEPAY: () => (process.env.POS_SEPAY_SECRET || "vietshield-sepay-secret-2026").trim(),
  CASSO: () => (process.env.POS_CASSO_SECRET || "vietshield-casso-secret-2026").trim(),
  GENERIC: () => (process.env.POS_GENERIC_IPN_SECRET || "vietshield-generic-ipn-2026").trim(),
};

export function signIpnPayload(provider: IpnProvider, timestampSec: string, rawBody: string): string {
  const secret = IPN_SECRETS[provider]();
  return createHmac("sha256", secret).update(`${timestampSec}.${rawBody}`, "utf8").digest("hex");
}

export function verifyIpnSignatureAndTimestamp(params: {
  provider: IpnProvider;
  signatureHeader?: string;
  timestampHeader?: string;
  rawBody: string;
}): { ok: boolean; code?: string; message?: string } {
  const tsRaw = (params.timestampHeader ?? "").trim();
  const sigRaw = (params.signatureHeader ?? "").trim().replace(/^sha256=/i, "").toLowerCase();

  if (!tsRaw || !sigRaw) {
    return {
      ok: false,
      code: "MISSING_IPN_SIGNATURE",
      message: "Thiếu header chữ ký X-VietShield-Signature hoặc X-VietShield-Timestamp.",
    };
  }

  const tsNum = Number(tsRaw);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > IPN_MAX_DRIFT_SEC) {
    return {
      ok: false,
      code: "IPN_TIMESTAMP_DRIFT",
      message: "Dấu thời gian IPN lệch quá 5 phút — bị từ chối để chống Replay Attack.",
    };
  }

  const expectedHex = signIpnPayload(params.provider, tsRaw, params.rawBody);
  const a = Buffer.from(sigRaw, "utf8");
  const b = Buffer.from(expectedHex, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return {
      ok: false,
      code: "INVALID_IPN_HMAC",
      message: `Chữ ký HMAC-SHA256 từ cổng ${params.provider} không hợp lệ.`,
    };
  }

  return { ok: true };
}

function formatVndVoice(amount: number): string {
  return `${Math.round(amount).toLocaleString("vi-VN")} đồng`;
}

export function createPosOrder(params: {
  merchantId?: string;
  itemsSummary: string;
  amountVnd: number;
  ttlMinutes?: number;
}): {
  order: PosOrderRecord;
  qrSvg: string;
  qrVersion: number;
  qrModuleCount: number;
  auditHash: string;
} {
  const amountVnd = Math.round(Number(params.amountVnd || 0));
  if (!Number.isFinite(amountVnd) || amountVnd < 1000 || amountVnd > 500_000_000) {
    throw new HttpSecurityError(400, "INVALID_ORDER_AMOUNT", "Số tiền đơn hàng phải từ 1.000đ đến 500.000.000đ.");
  }

  const standee = posLedger.getStandee(params.merchantId);
  const suffix = randomBytes(3).toString("hex").toUpperCase();
  const orderCode = `VS-POS-${suffix}`;
  const now = new Date();
  const ttlMin = Math.max(1, Math.min(60, Number(params.ttlMinutes ?? 15)));
  const expiresAt = new Date(now.getTime() + ttlMin * 60_000).toISOString();

  const vietQrPayload = buildVietQrPayload({
    bankBin: standee.bankBin,
    accountNumber: standee.accountNumber,
    amountVnd,
    purposeNote: orderCode,
    merchantName: standee.merchantName,
    merchantCity: "HO CHI MINH",
    isDynamic: true,
  });

  const order: PosOrderRecord = {
    orderCode,
    merchantId: standee.merchantId,
    itemsSummary: (params.itemsSummary || "Đơn hàng tại quầy").trim().slice(0, 140),
    amountVnd,
    settledVnd: 0,
    status: "PENDING",
    vietQrPayload,
    bankBin: standee.bankBin,
    bankName: standee.bankName,
    accountMasked: standee.accountMasked,
    createdAt: now.toISOString(),
    expiresAt,
  };

  posLedger.saveOrder(order, true);
  const entry = posLedger.appendLedgerEntry({
    eventType: "ORDER_CREATED",
    merchantId: standee.merchantId,
    orderCode,
    amountVnd,
    summary: `Tạo đơn ${orderCode} (${order.itemsSummary}) số tiền ${amountVnd.toLocaleString("vi-VN")}đ.`,
  });

  posLedger.broadcastEvent({
    type: "order_created",
    timestamp: now.toISOString(),
    orderCode,
    amountVnd,
    status: "PENDING",
    title: `Đơn mới ${orderCode} · ${amountVnd.toLocaleString("vi-VN")} ₫`,
    speechText: "",
    severity: "INFO",
    auditHash: entry.entryHash,
  });

  const rendered = renderVietQrSvg(vietQrPayload, `VietQR ${orderCode}`);
  return {
    order,
    qrSvg: rendered.svg,
    qrVersion: rendered.version,
    qrModuleCount: rendered.moduleCount,
    auditHash: entry.entryHash,
  };
}

export function processBankIpn(params: {
  provider: IpnProvider;
  transactionId: string;
  amountVnd: number;
  description: string;
  orderCode?: string;
  senderAccountHint?: string;
  isMuleSuspect?: boolean;
}): {
  statusCode: number;
  ok: boolean;
  provider: IpnProvider;
  transactionId: string;
  orderCode: string | null;
  orderStatus: string;
  expectedAmountVnd: number | null;
  receivedAmountVnd: number;
  differenceVnd: number;
  message: string;
  speechText: string;
  refundProcedure?: string[];
  auditHash: string;
} {
  const txId = params.transactionId.trim();
  const receivedVnd = Math.round(Number(params.amountVnd || 0));
  if (!txId || receivedVnd <= 0) {
    throw new HttpSecurityError(400, "INVALID_IPN_BODY", "Thiếu transactionId hoặc amountVnd hợp lệ.");
  }

  // Idempotency / Replay protection
  if (posLedger.hasSeenIpnTx(txId)) {
    posLedger.incrementMetric("replaysBlocked");
    const entry = posLedger.appendLedgerEntry({
      eventType: "IPN_REPLAY_BLOCKED",
      merchantId: posLedger.getStandee().merchantId,
      orderCode: params.orderCode,
      amountVnd: receivedVnd,
      summary: `Chặn lặp mã giao dịch ngân hàng ${txId} (Replay Attack).`,
    });
    return {
      statusCode: 409,
      ok: false,
      provider: params.provider,
      transactionId: txId,
      orderCode: params.orderCode ?? null,
      orderStatus: "REPLAYED_RECEIPT",
      expectedAmountVnd: null,
      receivedAmountVnd: receivedVnd,
      differenceVnd: 0,
      message: `Mã giao dịch ngân hàng '${txId}' đã được ghi nhận trước đó. Đã từ chối xử lý lặp (HTTP 409).`,
      speechText: "Cảnh báo! Giao dịch này đã được sử dụng trước đó. Không giao hàng.",
      auditHash: entry.entryHash,
    };
  }

  // Extract VS-POS-XXXXXX from description or explicit field
  const codeMatch = (params.orderCode || params.description || "").toUpperCase().match(/VS-POS-[A-Z0-9]{6}/);
  const orderCode = codeMatch ? codeMatch[0] : null;
  const order = orderCode ? posLedger.getOrder(orderCode) : undefined;

  if (!order) {
    // Unmatched overpay / mystery transfer -> Refund Trap Hold!
    posLedger.recordIpnTx(txId, "UNMATCHED", receivedVnd);
    posLedger.incrementMetric("refundTrapsHeld");
    const entry = posLedger.appendLedgerEntry({
      eventType: "REFUND_TRAP_HOLD",
      merchantId: posLedger.getStandee().merchantId,
      amountVnd: receivedVnd,
      summary: `Tiền lạ ${receivedVnd.toLocaleString("vi-VN")}đ (tx=${txId}) không khớp mã đơn — giữ phong tỏa chống bẫy chuyển nhầm đòi tiền mặt.`,
    });
    return {
      statusCode: 200,
      ok: true,
      provider: params.provider,
      transactionId: txId,
      orderCode: null,
      orderStatus: "REFUND_TRAP_HOLD",
      expectedAmountVnd: null,
      receivedAmountVnd: receivedVnd,
      differenceVnd: receivedVnd,
      message: "Dừng lại. Khoản tiền không khớp mã đơn hàng tại quầy — nghi ngờ bẫy chuyển nhầm đòi tiền mặt. Tuyệt đối không hoàn tiền mặt.",
      speechText: "Cảnh báo bẫy chuyển nhầm. Tuyệt đối không đưa tiền mặt cho khách, yêu cầu khách làm việc qua ngân hàng.",
      refundProcedure: [
        "1. Khóa tuyệt đối việc rút tiền mặt hoàn lại cho khách tại quầy.",
        "2. Giữ nguyên số dư trong tài khoản và lập biên bản mã giao dịch IPN.",
        "3. Hướng dẫn người chuyển gửi yêu cầu tra soát hoàn trả qua đúng ngân hàng chuyển tiền (chuẩn Cục A05).",
      ],
      auditHash: entry.entryHash,
    };
  }

  posLedger.recordIpnTx(txId, order.orderCode, receivedVnd);
  order.bankTxRef = txId;
  order.settledVnd = receivedVnd;
  order.settledAt = new Date().toISOString();

  // Case 1: Short-pay ("Thiếu 1 số 0")
  if (receivedVnd < order.amountVnd) {
    const missing = order.amountVnd - receivedVnd;
    order.status = "PARTIAL_PAID_MISMATCH";
    order.fraudReason = `Khách chuyển thiếu ${missing.toLocaleString("vi-VN")}đ (nhận ${receivedVnd.toLocaleString("vi-VN")}đ / đơn ${order.amountVnd.toLocaleString("vi-VN")}đ).`;
    posLedger.saveOrder(order);
    posLedger.incrementMetric("shortPaysBlocked");

    const entry = posLedger.appendLedgerEntry({
      eventType: "SHORT_PAY_MISMATCH",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: receivedVnd,
      summary: `Bắt chiêu thiếu số 0 đơn ${order.orderCode}: nhận ${receivedVnd.toLocaleString("vi-VN")}đ, thiếu ${missing.toLocaleString("vi-VN")}đ.`,
    });
    const speechText = `Cảnh báo thiếu tiền! Đơn ${order.orderCode} chỉ mới nhận ${formatVndVoice(receivedVnd)}, còn thiếu ${formatVndVoice(missing)}.`;
    posLedger.broadcastEvent({
      type: "soundbox_alert",
      timestamp: new Date().toISOString(),
      orderCode: order.orderCode,
      amountVnd: receivedVnd,
      status: "PARTIAL_PAID_MISMATCH",
      title: `Cảnh báo chuyển thiếu ${missing.toLocaleString("vi-VN")} ₫`,
      speechText,
      severity: "WARN",
      auditHash: entry.entryHash,
    });

    return {
      statusCode: 200,
      ok: true,
      provider: params.provider,
      transactionId: txId,
      orderCode: order.orderCode,
      orderStatus: order.status,
      expectedAmountVnd: order.amountVnd,
      receivedAmountVnd: receivedVnd,
      differenceVnd: -missing,
      message: `Cẩn thận. Tài khoản chỉ nhận ${receivedVnd.toLocaleString("vi-VN")}đ thay vì ${order.amountVnd.toLocaleString("vi-VN")}đ (thiếu ${missing.toLocaleString("vi-VN")}đ).`,
      speechText,
      auditHash: entry.entryHash,
    };
  }

  // Case 2: Overpay / Mule Refund Trap ("Chuyển nhầm dư tiền xin rút tiền mặt")
  if (receivedVnd > order.amountVnd || params.isMuleSuspect) {
    const excess = receivedVnd - order.amountVnd;
    order.status = "REFUND_TRAP_HOLD";
    order.fraudReason = `Chuyển dư ${excess.toLocaleString("vi-VN")}đ hoặc có cờ tài khoản trung gian — tạm khóa hoàn tiền mặt chống bẫy chuyển nhầm.`;
    posLedger.saveOrder(order);
    posLedger.incrementMetric("refundTrapsHeld");

    const entry = posLedger.appendLedgerEntry({
      eventType: "REFUND_TRAP_HOLD",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: receivedVnd,
      summary: `Tạm giữ hoàn tiền mặt đơn ${order.orderCode}: khách chuyển dư ${excess.toLocaleString("vi-VN")}đ (tx=${txId}).`,
    });
    const speechText = `Cảnh báo bẫy chuyển nhầm! Khách chuyển dư ${formatVndVoice(excess)}. Tuyệt đối không hoàn tiền mặt tại quầy.`;
    posLedger.broadcastEvent({
      type: "soundbox_alert",
      timestamp: new Date().toISOString(),
      orderCode: order.orderCode,
      amountVnd: receivedVnd,
      status: "REFUND_TRAP_HOLD",
      title: `Khóa hoàn tiền mặt đơn ${order.orderCode} (dư ${excess.toLocaleString("vi-VN")} ₫)`,
      speechText,
      severity: "CRITICAL",
      auditHash: entry.entryHash,
    });

    return {
      statusCode: 200,
      ok: true,
      provider: params.provider,
      transactionId: txId,
      orderCode: order.orderCode,
      orderStatus: order.status,
      expectedAmountVnd: order.amountVnd,
      receivedAmountVnd: receivedVnd,
      differenceVnd: excess,
      message: `Dừng lại. Khoản chuyển vượt mức ${excess.toLocaleString("vi-VN")}đ — kích hoạt khóa hoàn tiền mặt để phòng bẫy chuyển nhầm rửa tiền.`,
      speechText,
      refundProcedure: [
        "1. Không rút tiền mặt đưa lại phần dư cho người đứng tại quầy.",
        "2. Chỉ xử lý hoàn tiền bằng đúng lệnh tra soát ngân hàng về tài khoản nguồn ban đầu.",
        "3. Lưu giữ mã giao dịch IPN và camera quầy làm bằng chứng khi cần phối hợp A05.",
      ],
      auditHash: entry.entryHash,
    };
  }

  // Case 3: Exact Verified Paid!
  order.status = "VERIFIED_PAID";
  order.fraudReason = undefined;
  posLedger.saveOrder(order);
  posLedger.incrementMetric("ipnVerified");

  const entry = posLedger.appendLedgerEntry({
    eventType: "IPN_VERIFIED_PAID",
    merchantId: order.merchantId,
    orderCode: order.orderCode,
    amountVnd: receivedVnd,
    summary: `Xác nhận IPN ${params.provider} đơn ${order.orderCode} đủ ${receivedVnd.toLocaleString("vi-VN")}đ (tx=${txId}).`,
  });
  const speechText = `VietShield xác nhận đã nhận đủ ${formatVndVoice(receivedVnd)} cho đơn ${order.orderCode}.`;
  posLedger.broadcastEvent({
    type: "soundbox_paid",
    timestamp: new Date().toISOString(),
    orderCode: order.orderCode,
    amountVnd: receivedVnd,
    status: "VERIFIED_PAID",
    title: `Đã nhận đủ ${receivedVnd.toLocaleString("vi-VN")} ₫ · ${order.orderCode}`,
    speechText,
    severity: "INFO",
    auditHash: entry.entryHash,
  });

  return {
    statusCode: 200,
    ok: true,
    provider: params.provider,
    transactionId: txId,
    orderCode: order.orderCode,
    orderStatus: order.status,
    expectedAmountVnd: order.amountVnd,
    receivedAmountVnd: receivedVnd,
    differenceVnd: 0,
    message: `Đã đối soát biến động số dư chính xác ${receivedVnd.toLocaleString("vi-VN")}đ qua ${params.provider}.`,
    speechText,
    auditHash: entry.entryHash,
  };
}

// ============================================================================
// RECEIPT FORENSICS + 5 POS SCAM PATTERNS VERIFIER
// ============================================================================

async function runM3ReceiptForensics(params: {
  fileName: string;
  mimeType: string;
  imageBase64: string;
  noteText?: string;
}): Promise<{
  suspicionScore: number;
  detectedEditors: string[];
  forensicSignals: string[];
  dqtSummary: string;
  viaLiveM3: boolean;
}> {
  return m3Breaker.execute(
    async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
      try {
        const [r1, r2] = await Promise.allSettled([
          fetch(`${ANTI_SCAM_URL}/api/v1/scam/analyze-receipt`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(params),
            signal: controller.signal,
          }).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))),
          fetch(`${ANTI_SCAM_URL}/api/v1/scam/omega/binary-forensics`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ fileName: params.fileName, imageBase64: params.imageBase64 }),
            signal: controller.signal,
          }).then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))),
        ]);
        if (r1.status !== "fulfilled") throw new Error("M3 receipt endpoint unreachable");
        const j1 = r1.value as { success?: boolean; data?: Record<string, unknown> };
        const j2 = r2.status === "fulfilled" ? (r2.value as { success?: boolean; data?: Record<string, unknown> }) : null;
        if (!j1.success || !j1.data) throw new Error("Invalid M3 response");
        const score = Math.max(Number(j1.data.suspicionScore ?? 0), Number(j2?.data?.riskScore ?? 0));
        return {
          suspicionScore: Math.min(100, score),
          detectedEditors: Array.isArray(j1.data.detectedEditors) ? j1.data.detectedEditors.map(String) : [],
          forensicSignals: Array.isArray(j1.data.forensicSignals) ? j1.data.forensicSignals.map(String) : [],
          dqtSummary: String(j2?.data?.dqtSignature ?? "Đã đối chiếu JPEG DQT & ELA trên M3 :4002"),
          viaLiveM3: true as boolean,
        };
      } finally {
        clearTimeout(timer);
      }
    },
    () => {
      const cleaned = params.imageBase64.replace(/^data:[^;]+;base64,/i, "");
      const rawBytes = Buffer.from(cleaned, "base64");
      const meta = scanReceiptMetadataForensics({
        fileName: params.fileName,
        rawBytes,
        noteText: params.noteText,
      });
      return {
        suspicionScore: meta.suspicionScore,
        detectedEditors: meta.detectedEditors,
        forensicSignals:
          meta.forensicSignals.length > 0
            ? meta.forensicSignals
            : ["Không tìm thấy thẻ EXIF gốc từ ứng dụng ngân hàng — cần đối chiếu trực tiếp sổ IPN."],
        dqtSummary:
          meta.detectedEditors.length > 0
            ? `Phát hiện dấu vết chỉnh sửa ${meta.detectedEditors.join(", ")} trong EXIF/XMP & DQT`
            : "Phân tích cấu trúc nhị phân cục bộ (Local Fallback)",
        viaLiveM3: false as boolean,
      };
    },
  );
}

export async function verifyCustomerReceipt(params: {
  orderCode: string;
  fileName?: string;
  mimeType?: string;
  imageBase64?: string;
  claimedAmountVnd?: number;
  bankTxRef?: string;
  customerAsksCashRefund?: boolean;
  noteText?: string;
}): Promise<Record<string, unknown>> {
  const order = posLedger.getOrder(params.orderCode.trim().toUpperCase());
  if (!order) {
    throw new HttpSecurityError(404, "ORDER_NOT_FOUND", `Không tìm thấy mã đơn ${params.orderCode}.`);
  }

  let forensics: {
    suspicionScore: number;
    detectedEditors: string[];
    forensicSignals: string[];
    dqtSummary: string;
    viaLiveM3: boolean;
  } | null = null;
  let receiptImageHash: string | null = null;

  // 5. Strict Upload Magic Bytes check (blocks .html / .svg / .exe spoofed as image -> HTTP 415)
  if (params.imageBase64 || params.fileName) {
    const magic = validateUploadMagicBytes({
      base64: params.imageBase64,
      mimeType: params.mimeType ?? "image/jpeg",
      fileName: params.fileName ?? "receipt.jpg",
      allowEmpty: false,
    });
    if (!magic.ok) {
      throw new HttpSecurityError(magic.statusCode, magic.code, magic.message);
    }
    const cleaned = String(params.imageBase64 ?? "").replace(/^data:[^;]+;base64,/i, "");
    receiptImageHash = sha256HexSync(cleaned);
    forensics = await runM3ReceiptForensics({
      fileName: params.fileName ?? "receipt.jpg",
      mimeType: magic.detectedMime ?? params.mimeType ?? "image/jpeg",
      imageBase64: String(params.imageBase64),
      noteText: params.noteText,
    });
  }

  // 4. Refund Trap Check
  if (params.customerAsksCashRefund || order.status === "REFUND_TRAP_HOLD") {
    order.status = "REFUND_TRAP_HOLD";
    posLedger.saveOrder(order);
    posLedger.incrementMetric("refundTrapsHeld");
    const entry = posLedger.appendLedgerEntry({
      eventType: "RECEIPT_REFUND_TRAP_HOLD",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: params.claimedAmountVnd ?? order.amountVnd,
      summary: `Chặn yêu cầu hoàn tiền mặt cho đơn ${order.orderCode} (Bẫy chuyển nhầm).`,
    });
    return {
      success: true,
      orderCode: order.orderCode,
      verdict: "REFUND_TRAP_HOLD",
      fraudType: "REFUND_TRAP_CASH_SCAM",
      riskScore: 94,
      headline: "Dừng lại — Nghi ngờ bẫy chuyển nhầm đòi tiền mặt",
      advice: "Tuyệt đối không hoàn tiền mặt tại quầy. Chỉ xử lý hoàn trả qua lệnh tra soát ngân hàng chuẩn Cục A05.",
      refundProcedure: [
        "1. Không rút tiền mặt trả khách ngay cả khi khách giục gấp.",
        "2. Kiểm tra lại số dư thật trong App Ngân hàng của chủ quán.",
        "3. Hướng dẫn khách yêu cầu ngân hàng chuyển tiền gửi tra soát hoàn trả về đúng tài khoản gốc.",
      ],
      forensics,
      auditHash: entry.entryHash,
    };
  }

  // 3. Replay Receipt Check (reused bankTxRef OR exact same receipt image hash from an earlier order)
  const ref = (params.bankTxRef ?? "").trim();
  const receiptKey = ref ? `TXREF:${ref}` : receiptImageHash ? `IMG:${receiptImageHash}` : "";
  const prevSeen = receiptKey ? posLedger.getSeenReceipt(receiptKey) : undefined;
  if ((prevSeen && prevSeen.orderCode !== order.orderCode) || (ref && posLedger.hasSeenIpnTx(ref) && order.bankTxRef !== ref)) {
    order.status = "REPLAYED_RECEIPT";
    order.fraudReason = `Ảnh biên lai / mã giao dịch đã được sử dụng cho đơn ${prevSeen?.orderCode ?? "trước đó"}.`;
    posLedger.saveOrder(order);
    posLedger.incrementMetric("replaysBlocked");
    const entry = posLedger.appendLedgerEntry({
      eventType: "REPLAYED_RECEIPT_BLOCKED",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: order.amountVnd,
      summary: `Chặn ảnh bill cũ dùng lại trên đơn ${order.orderCode} (trùng với đơn ${prevSeen?.orderCode ?? "trước"}).`,
    });
    const speechText = `Cảnh báo dùng lại ảnh biên lai cũ! Mã giao dịch đã sử dụng cho đơn trước. Không giao hàng.`;
    posLedger.broadcastEvent({
      type: "soundbox_alert",
      timestamp: new Date().toISOString(),
      orderCode: order.orderCode,
      amountVnd: order.amountVnd,
      status: "REPLAYED_RECEIPT",
      title: `Chặn dùng lại bill cũ · ${order.orderCode}`,
      speechText,
      severity: "CRITICAL",
      auditHash: entry.entryHash,
    });
    return {
      success: true,
      orderCode: order.orderCode,
      verdict: "REPLAYED_RECEIPT",
      fraudType: "REPLAYED_OLD_RECEIPT",
      riskScore: 95,
      headline: "Dừng lại — Ảnh biên lai cũ đã được dùng trước đó",
      advice: `Biên lai hoặc mã tham chiếu này đã dùng cho đơn ${prevSeen?.orderCode ?? "khác"}. Không giao hàng.`,
      forensics,
      auditHash: entry.entryHash,
    };
  }

  // 2. Short-Pay Check ("Thiếu 1 số 0")
  if (
    order.status === "PARTIAL_PAID_MISMATCH" ||
    (order.settledVnd > 0 && order.settledVnd < order.amountVnd) ||
    (typeof params.claimedAmountVnd === "number" && params.claimedAmountVnd > 0 && params.claimedAmountVnd < order.amountVnd)
  ) {
    const paid = order.settledVnd || Number(params.claimedAmountVnd ?? 0);
    const missing = Math.max(0, order.amountVnd - paid);
    order.status = "PARTIAL_PAID_MISMATCH";
    posLedger.saveOrder(order);
    posLedger.incrementMetric("shortPaysBlocked");
    const entry = posLedger.appendLedgerEntry({
      eventType: "RECEIPT_SHORT_PAY_BLOCKED",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: paid,
      summary: `Đơn ${order.orderCode} chỉ nhận ${paid.toLocaleString("vi-VN")}đ, thiếu ${missing.toLocaleString("vi-VN")}đ.`,
    });
    return {
      success: true,
      orderCode: order.orderCode,
      verdict: "PARTIAL_PAID_MISMATCH",
      fraudType: "SHORT_PAY_MISSING_ZERO",
      riskScore: 88,
      headline: `Cẩn thận — Khách chuyển thiếu ${missing.toLocaleString("vi-VN")} đ`,
      advice: `Đơn hàng ${order.amountVnd.toLocaleString("vi-VN")}đ nhưng mới nhận ${paid.toLocaleString("vi-VN")}đ. Yêu cầu khách chuyển đủ phần còn thiếu.`,
      expectedAmountVnd: order.amountVnd,
      settledVnd: paid,
      forensics,
      auditHash: entry.entryHash,
    };
  }

  // 1. Fake Bill / Photoshop without real IPN settlement
  if (order.status !== "VERIFIED_PAID") {
    order.status = "FAKE_BILL_BLOCKED";
    order.fraudReason = "Khách đưa ảnh chuyển khoản nhưng hệ thống IPN ngân hàng chưa nhận được tiền thực tế.";
    posLedger.saveOrder(order);
    posLedger.incrementMetric("fakeBillsBlocked");
    const entry = posLedger.appendLedgerEntry({
      eventType: "FAKE_BILL_BLOCKED",
      merchantId: order.merchantId,
      orderCode: order.orderCode,
      amountVnd: order.amountVnd,
      summary: `Chặn bill giả đơn ${order.orderCode}: chưa có biến động số dư IPN (Forensics=${forensics?.suspicionScore ?? 85}/100).`,
    });
    const speechText = `Cảnh báo bill giả! Tài khoản chưa nhận được tiền cho đơn ${order.orderCode}. Tuyệt đối không giao hàng.`;
    posLedger.broadcastEvent({
      type: "soundbox_alert",
      timestamp: new Date().toISOString(),
      orderCode: order.orderCode,
      amountVnd: order.amountVnd,
      status: "FAKE_BILL_BLOCKED",
      title: `Chặn Bill Giả · ${order.orderCode}`,
      speechText,
      severity: "CRITICAL",
      auditHash: entry.entryHash,
    });
    posLedger.escalateSocAsync({
      title: `[POS-SHIELD] Chặn Bill Giả tại quầy (${order.orderCode})`,
      summary: `Khách xuất trình ảnh biên lai nhưng IPN = 0đ. Forensics score=${forensics?.suspicionScore ?? 90}/100.`,
      auditHash: entry.entryHash,
    });

    return {
      success: true,
      orderCode: order.orderCode,
      verdict: "FAKE_BILL_BLOCKED",
      fraudType: "PHOTOSHOP_OR_UNSETTLED_FAKE_BILL",
      riskScore: Math.max(92, forensics?.suspicionScore ?? 92),
      headline: "Dừng lại — Nghi ngờ Bill giả, tiền chưa vào tài khoản",
      advice: "Sổ đối soát biến động số dư IPN ghi nhận 0đ cho đơn này. Tuyệt đối không giao hàng cho đến khi loa VietShield báo nhận đủ tiền.",
      forensics,
      auditHash: entry.entryHash,
    };
  }

  // Verified Paid! Record receipt hash to prevent future replay on another order
  if (receiptKey) posLedger.recordReceiptHash(receiptKey, order.orderCode);
  return {
    success: true,
    orderCode: order.orderCode,
    verdict: "VERIFIED_PAID",
    fraudType: "NONE",
    riskScore: 4,
    headline: `Chưa thấy nguy hiểm — Đơn ${order.orderCode} đã nhận đủ ${order.settledVnd.toLocaleString("vi-VN")} đ`,
    advice: "Biến động số dư ngân hàng khớp 100% số tiền và mã đơn. Nhân viên có thể giao hàng.",
    forensics,
    auditHash: sha256HexSync(`verified:${order.orderCode}:${order.bankTxRef ?? ""}`),
  };
}

export function inspectWidgetLinkOrCod(input: { text: string; merchantId?: string }): Record<string, unknown> {
  const standee = posLedger.getStandee(input.merchantId);
  const raw = (input.text ?? "").trim();
  const urlRes = inspectPhishingUrl(raw);
  const looksLikeCod = /\b(SPXVN|VTP|GHN|GHTK|FAKE-SHIP)\w*\b/i.test(raw) || /(cọc trước|shipper|thu hộ|cod)/i.test(raw);
  const hasScamCue = /(cọc trước|chuyển ngoài sàn|vneid\.apk|đọc mã otp|không đồng kiểm)/i.test(raw);
  const riskScore = Math.min(100, Math.max(urlRes.riskScore, hasScamCue ? 85 : looksLikeCod ? 22 : 5));
  const verdict = riskScore >= 60 ? "BLOCK" : riskScore >= 28 ? "WARN" : "ALLOW";

  return {
    success: true,
    merchantVerified: {
      merchantName: standee.merchantName,
      officialBank: standee.bankName,
      officialAccountMasked: standee.accountMasked,
      fingerprintSha256: standee.fingerprintSha256.slice(0, 16),
    },
    verdict,
    riskScore,
    headline:
      verdict === "BLOCK"
        ? "Dừng lại — Link hoặc yêu cầu COD có dấu hiệu lừa đảo"
        : verdict === "WARN"
          ? "Cẩn thận — Nên kiểm tra lại trên trang chính thức của shop"
          : "Chưa thấy nguy hiểm",
    flags: [
      ...urlRes.flags,
      ...(hasScamCue ? ["Phát hiện yêu cầu đặt cọc ngoài sàn / chia sẻ OTP bất thường."] : []),
    ],
  };
}
