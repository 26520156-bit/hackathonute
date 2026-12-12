import { createHmac, randomUUID } from "node:crypto";
import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  HttpSecurityError,
  timingSafeStringEqual,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import { analyzeMessageForBot, analyzeReceiptForBot, analyzeUrlForBot } from "../backend-client";
import { familyHub, type FamilyCascadeAlert } from "../family-guardian-hub";
import { botMetrics, escalateCriticalToSocAsync } from "../metrics-and-soc";

export interface MessengerWebhookResponse {
  ok: boolean;
  platform: "MESSENGER";
  senderId: string;
  eventType: "TEXT" | "RECEIPT_IMAGE";
  verdict: ActionVerdict | string;
  riskScore: number;
  riskLevel: RiskLevel;
  replyText: string;
  quickReplies: { title: string; payload: string }[];
  familyCascadeAlert: FamilyCascadeAlert | null;
  viaLiveBackend: boolean;
  latencyMs: number;
  auditHash: string;
}

export function verifyMessengerSubscription(
  params: {
    mode: string | null;
    verifyToken: string | null;
    challenge: string | null;
  },
  configuredToken = process.env.MESSENGER_VERIFY_TOKEN ?? "hackathon-messenger-verify-2026",
): { ok: boolean; statusCode: number; body: string } {
  if (params.mode !== "subscribe" || !params.verifyToken || !params.challenge) {
    return { ok: false, statusCode: 403, body: "Forbidden: invalid hub.mode or verify_token." };
  }
  const expected = configuredToken.trim();
  if (!timingSafeStringEqual(params.verifyToken.trim(), expected)) {
    return { ok: false, statusCode: 403, body: "Forbidden: hub.verify_token mismatch." };
  }
  return { ok: true, statusCode: 200, body: params.challenge };
}

/**
 * Meta Messenger Webhook signature verification:
 * X-Hub-Signature-256: sha256=<HMAC-SHA256(appSecret, rawBody)>
 */
export function verifyMessengerHubSignature256(params: {
  signatureHeader: string | undefined;
  rawBody: string;
  appSecret?: string;
}): boolean {
  const secret = (params.appSecret ?? process.env.MESSENGER_APP_SECRET ?? "").trim();
  if (!secret) return true; // Open in local dev when secret not configured
  if (!params.signatureHeader) return false;
  const sig = params.signatureHeader.trim();
  if (!sig.startsWith("sha256=")) return false;

  const expected = `sha256=${createHmac("sha256", secret).update(params.rawBody, "utf8").digest("hex")}`;
  return timingSafeStringEqual(sig, expected);
}

export async function handleMessengerWebhook(
  body: Record<string, unknown>,
  explicitGroupId?: string,
): Promise<MessengerWebhookResponse> {
  const started = Date.now();

  // Support both native Meta Graph API entry[0].messaging[0] AND simplified console payloads
  let senderId = String(body.senderId ?? "demo-fb-user");
  let text = String(body.text ?? "").trim();
  let demoPhotoBase64 = typeof body.demoPhotoBase64 === "string" ? body.demoPhotoBase64 : "";
  let fileName = typeof body.fileName === "string" ? body.fileName : "messenger_receipt.jpg";
  let mimeType = typeof body.mimeType === "string" ? body.mimeType : "image/jpeg";

  if (Array.isArray(body.entry) && body.entry.length > 0) {
    const entry0 = (body.entry[0] ?? {}) as Record<string, unknown>;
    const messaging = Array.isArray(entry0.messaging) ? entry0.messaging : [];
    const ev0 = (messaging[0] ?? {}) as Record<string, unknown>;
    const senderObj = (ev0.sender ?? {}) as Record<string, unknown>;
    const messageObj = (ev0.message ?? {}) as Record<string, unknown>;

    if (senderObj.id) senderId = String(senderObj.id);
    if (typeof messageObj.text === "string") text = messageObj.text.trim();
    if (typeof messageObj.demoPhotoBase64 === "string") demoPhotoBase64 = messageObj.demoPhotoBase64;
    if (typeof messageObj.fileName === "string") fileName = messageObj.fileName;
    if (typeof messageObj.mimeType === "string") mimeType = messageObj.mimeType;
  }

  // 1. Receipt image attachment flow
  if (demoPhotoBase64) {
    const magic = validateUploadMagicBytes({
      base64: demoPhotoBase64,
      mimeType,
      fileName,
      allowEmpty: false,
    });
    if (!magic.ok) {
      throw new HttpSecurityError(magic.statusCode, magic.code, magic.message);
    }

    const rcp = await analyzeReceiptForBot({
      fileName,
      mimeType: magic.detectedMime ?? mimeType,
      imageBase64: demoPhotoBase64,
      noteText: text,
    });

    const isRisky = rcp.verdict === "HIGH_FORGERY_RISK" || rcp.suspicionScore >= 55;
    const replyText = [
      `🧾 [META MESSENGER · GIÁM ĐỊNH ẢNH BIÊN LAI]`,
      `${isRisky ? "🚨 CẢNH BÁO BIÊN LAI CÓ DẤU HIỆU CẮT GHÉP!" : "✅ CHƯA THẤY DẤU HIỆU PHOTOSHOP"} (${rcp.suspicionScore}/100)`,
      `• Dấu vết: ${rcp.forensicSignals.slice(0, 2).join(" | ")}`,
      `• Khuyến nghị: Luôn kiểm tra biến động số dư thực tế trong ứng dụng ngân hàng.`,
    ].join("\n");

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "MESSENGER",
      senderChatId: senderId,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      category: "FAKE_RECEIPT_FORGERY",
      rawSnippet: `Messenger ảnh biên lai ${fileName}`,
      explicitGroupId,
    });

    const latencyMs = Math.max(1, Date.now() - started);
    botMetrics.record({
      platform: "MESSENGER",
      verdict: isRisky ? "BLOCK" : "ALLOW",
      severity: rcp.riskLevel,
      latencyMs,
      familyCascade: Boolean(cascade),
    });

    if (rcp.riskLevel === "CRITICAL") {
      escalateCriticalToSocAsync({
        platform: "MESSENGER",
        category: "FAKE_RECEIPT_FORGERY",
        riskScore: rcp.suspicionScore,
        summary: `Messenger forged receipt ${fileName}: ${rcp.dqtSignature}`,
        auditHash: rcp.auditHash,
      });
    }

    familyHub.emitBotEvent({
      id: `fb-rcp-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "MESSENGER",
      eventType: "RECEIPT_ANALYZED",
      severity: rcp.riskLevel,
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      title: `Messenger Giám định Biên lai (${fileName})`,
      detail: `${rcp.verdict} · Điểm nghi ngờ ${rcp.suspicionScore}/100`,
      incidentSha256: rcp.auditHash,
      viaLiveBackend: rcp.viaLiveBackend,
      latencyMs,
    });

    return {
      ok: true,
      platform: "MESSENGER",
      senderId,
      eventType: "RECEIPT_IMAGE",
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      replyText,
      quickReplies: [
        { title: "📞 Gọi Người thân", payload: "CALL_GUARDIAN" },
        { title: "📄 Xuất hồ sơ A05", payload: "EXPORT_A05" },
      ],
      familyCascadeAlert: cascade,
      viaLiveBackend: rcp.viaLiveBackend,
      latencyMs,
      auditHash: rcp.auditHash,
    };
  }

  // 2. Text & URL inspection flow
  const msgAnalysis = await analyzeMessageForBot(text || "Xin chào", "WEB");
  let urlAnalysis = null;
  if (/https?:\/\/|[a-z0-9.-]+\.(top|xyz|vip|click|vn|com|example)|\.apk\b/i.test(text)) {
    urlAnalysis = await analyzeUrlForBot(text);
  }

  const finalScore = Math.max(msgAnalysis.riskScore, urlAnalysis?.riskScore ?? 0);
  const finalLevel: RiskLevel =
    finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 28 ? "MEDIUM" : "LOW";
  const finalVerdict: ActionVerdict = finalScore >= 60 ? "BLOCK" : finalScore >= 28 ? "WARN" : "ALLOW";

  const cascade = familyHub.triggerCascadeIfLinked({
    platform: "MESSENGER",
    senderChatId: senderId,
    riskScore: finalScore,
    riskLevel: finalLevel,
    category: msgAnalysis.category !== "NONE" ? msgAnalysis.category : "MESSENGER_SCAM_LINK",
    rawSnippet: text,
    explicitGroupId,
  });

  const latencyMs = Math.max(1, Date.now() - started);
  botMetrics.record({
    platform: "MESSENGER",
    verdict: finalVerdict,
    severity: finalLevel,
    latencyMs,
    familyCascade: Boolean(cascade),
  });

  if (finalLevel === "CRITICAL") {
    escalateCriticalToSocAsync({
      platform: "MESSENGER",
      category: msgAnalysis.category !== "NONE" ? msgAnalysis.category : "PHISHING_MESSENGER",
      riskScore: finalScore,
      summary: `Messenger scam message blocked (${finalScore}/100)`,
      auditHash: msgAnalysis.auditHash,
    });
  }

  familyHub.emitBotEvent({
    id: `fb-msg-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    platform: "MESSENGER",
    eventType: "MESSAGE_ANALYZED",
    severity: finalLevel,
    verdict: finalVerdict,
    riskScore: finalScore,
    title: `Messenger Soi tin nhắn (${finalVerdict})`,
    detail: `Rủi ro ${finalScore}/100 · ${urlAnalysis?.domain ?? msgAnalysis.category}`,
    incidentSha256: msgAnalysis.auditHash,
    viaLiveBackend: msgAnalysis.viaLiveBackend,
    latencyMs,
  });

  const replyText = [
    `🛡️ [META MESSENGER · LÁ CHẮN CHỐNG LỪA ĐẢO]`,
    `${finalScore >= 60 ? "🚨 DỪNG LẠI — PHÁT HIỆN NGUY CƠ LỪA ĐẢO CAO!" : finalScore >= 28 ? "⚠️ CẨN THẬN — NỘI DUNG CÓ DẤU HIỆU NGHI VẤN" : "✅ CHƯA THẤY NGUY HIỂM"} (${finalScore}/100)`,
    urlAnalysis?.impersonatedBrand ? `• Mạo danh: ${urlAnalysis.impersonatedBrand} (${urlAnalysis.domain})` : "",
    msgAnalysis.redFlags.length ? `• Dấu hiệu: ${msgAnalysis.redFlags.slice(0, 2).join("; ")}` : "",
    `• Khuyến nghị: ${msgAnalysis.urgentAdvice}`,
  ]
    .filter(Boolean)
    .join("\n");

  return {
    ok: true,
    platform: "MESSENGER",
    senderId,
    eventType: "TEXT",
    verdict: finalVerdict,
    riskScore: finalScore,
    riskLevel: finalLevel,
    replyText,
    quickReplies:
      finalScore >= 60
        ? [
            { title: "🛑 Cúp máy / Chặn ngay", payload: "BLOCK_SCAMMER" },
            { title: "📞 Gọi 113 / Cục A05", payload: "SOS_HOTLINE" },
          ]
        : [],
    familyCascadeAlert: cascade,
    viaLiveBackend: msgAnalysis.viaLiveBackend,
    latencyMs,
    auditHash: msgAnalysis.auditHash,
  };
}
