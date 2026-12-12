import { randomUUID } from "node:crypto";
import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  HttpSecurityError,
  sha256HexSync,
  timingSafeStringEqual,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import {
  analyzeMessageForBot,
  analyzeReceiptForBot,
  analyzeUrlForBot,
} from "../backend-client";
import { familyHub, type FamilyCascadeAlert } from "../family-guardian-hub";

export interface ZaloTemplateAttachment {
  type: "template";
  payload: {
    template_type: "list";
    elements: {
      title: string;
      subtitle: string;
      image_url?: string;
    }[];
    buttons: {
      title: string;
      type: "oa.query.show" | "oa.open.phone" | "oa.open.url";
      payload: Record<string, string>;
    }[];
  };
}

export interface ZaloWebhookResponse {
  ok: boolean;
  platform: "ZALO";
  eventName: string;
  userId: string;
  verdict: ActionVerdict | string;
  riskScore: number;
  riskLevel: RiskLevel;
  replyText: string;
  zaloAttachment: ZaloTemplateAttachment;
  familyCascadeAlert: FamilyCascadeAlert | null;
  viaLiveBackend: boolean;
  outboundMode: "LIVE_API" | "DRY_RUN";
  auditHash?: string;
}

/**
 * Xác thực chữ ký chuẩn Zalo OA Open API v3 (X-ZEvent-Signature):
 * expected = SHA-256(appId + data + timestamp + oaSecret)
 */
export function verifyZaloOaV3Signature(params: {
  signatureHeader?: string;
  rawBody: string;
  parsedBody: Record<string, unknown>;
  oaSecret?: string;
}): boolean {
  const secret = (params.oaSecret ?? process.env.ZALO_OA_SECRET ?? "").trim();
  if (!secret) return true; // Local dev open if secret unset
  if (!params.signatureHeader) return false;

  const provided = params.signatureHeader.trim().replace(/^mac=/i, "").toLowerCase();
  const appId = String(params.parsedBody.app_id ?? "");
  const timestamp = String(params.parsedBody.timestamp ?? "");
  // Zalo OA v3 calculates SHA-256(appId + rawBody + timestamp + oaSecret)
  const expectedFull = sha256HexSync(`${appId}${params.rawBody}${timestamp}${secret}`).toLowerCase();
  const dataField =
    typeof params.parsedBody.data === "string"
      ? params.parsedBody.data
      : params.parsedBody.data
        ? JSON.stringify(params.parsedBody.data)
        : params.rawBody;
  const expectedData = sha256HexSync(`${appId}${dataField}${timestamp}${secret}`).toLowerCase();

  return timingSafeStringEqual(provided, expectedFull) || timingSafeStringEqual(provided, expectedData);
}

function buildZaloAlertAttachment(title: string, subtitle: string): ZaloTemplateAttachment {
  return {
    type: "template",
    payload: {
      template_type: "list",
      elements: [{ title, subtitle }],
      buttons: [
        {
          title: "Cúp máy ngay",
          type: "oa.query.show",
          payload: { content: "HƯỚNG DẪN CÚP MÁY & NGẮT MẠNG KHẨN CẤP" },
        },
        {
          title: "Gọi Người thân",
          type: "oa.open.phone",
          payload: { phone_code: "113" },
        },
        {
          title: "Xuất hồ sơ A05",
          type: "oa.query.show",
          payload: { content: "/dossier" },
        },
      ],
    },
  };
}

async function dispatchZaloOaMessage(
  userId: string,
  text: string,
  attachment: ZaloTemplateAttachment,
): Promise<"LIVE_API" | "DRY_RUN"> {
  const token = process.env.ZALO_OA_ACCESS_TOKEN?.trim();
  if (!token || userId.startsWith("demo-") || userId.startsWith("sim-") || userId.startsWith("test-")) {
    return "DRY_RUN";
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch("https://openapi.zalo.me/v3.0/oa/message/cs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        access_token: token,
      },
      body: JSON.stringify({
        recipient: { user_id: userId },
        message: { text, attachment },
      }),
      signal: controller.signal,
    });
    return res.ok ? "LIVE_API" : "DRY_RUN";
  } catch {
    return "DRY_RUN";
  } finally {
    clearTimeout(timer);
  }
}

export async function handleZaloOaEvent(
  body: Record<string, unknown>,
  explicitGroupId?: string,
): Promise<ZaloWebhookResponse> {
  const eventName = String(body.event_name ?? "user_send_text");
  const sender = (body.sender as Record<string, unknown> | undefined) ?? {};
  const follower = (body.follower as Record<string, unknown> | undefined) ?? {};
  const msg = (body.message as Record<string, unknown> | undefined) ?? {};

  const userId = String(sender.id ?? follower.id ?? body.chatId ?? "demo-zalo-elder");

  // 1. Follow OA greeting
  if (eventName === "follow") {
    const replyText =
      "🛡️ Chào mừng bạn quan tâm Zalo OA Lá Chắn Chống Lừa Đảo 2026! Gửi ngay tin nhắn, đường link lạ hoặc ảnh biên lai để kiểm tra miễn phí 24/7.";
    const att = buildZaloAlertAttachment("Lá Chắn Chống Lừa Đảo 2026", "Sẵn sàng bảo vệ bạn và gia đình 24/7");
    const outboundMode = await dispatchZaloOaMessage(userId, replyText, att);
    return {
      ok: true,
      platform: "ZALO",
      eventName,
      userId,
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      replyText,
      zaloAttachment: att,
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundMode,
    };
  }

  // 2. Image receipt event (user_send_image)
  if (eventName === "user_send_image" || typeof body.demoImageBase64 === "string") {
    const imageBase64 = String(body.demoImageBase64 ?? msg.imageBase64 ?? "");
    const fileName = String(body.fileName ?? "zalo_receipt.jpg");
    const mimeType = String(body.mimeType ?? "image/jpeg");

    const magic = validateUploadMagicBytes({
      base64: imageBase64,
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
      imageBase64,
      noteText: String(msg.text ?? body.noteText ?? ""),
    });

    const isBad = rcp.verdict === "HIGH_FORGERY_RISK" || rcp.suspicionScore >= 55;
    const replyText = `${isBad ? "🚨 CẢNH BÁO BILL GIẢ PHOTOSHOP!" : "⚠️ KẾT QUẢ SOI BIÊN LAI"} (${rcp.suspicionScore}/100)\n• ${rcp.dqtSignature}\n• ${rcp.forensicSignals[0] ?? "Kiểm tra số dư thật trên App Ngân hàng!"}`;
    const att = buildZaloAlertAttachment(
      isBad ? "🚨 BIÊN LAI CÓ DẤU HIỆU GIẢ MẠO!" : "Kết quả soi ảnh biên lai",
      `Điểm nghi ngờ ${rcp.suspicionScore}/100 · Kiểm tra biến động số dư thật`,
    );

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "ZALO",
      senderChatId: userId,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      category: "FAKE_RECEIPT_FORGERY",
      rawSnippet: `Zalo Bill ${fileName}: ${rcp.dqtSignature}`,
      explicitGroupId,
    });

    familyHub.emitBotEvent({
      id: `zl-img-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "ZALO",
      eventType: "RECEIPT_ANALYZED",
      severity: rcp.riskLevel,
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      title: `Zalo OA Giám định Biên lai (${fileName})`,
      detail: `${rcp.verdict} · Điểm ${rcp.suspicionScore}/100`,
      incidentSha256: rcp.auditHash,
      viaLiveBackend: rcp.viaLiveBackend,
      latencyMs: rcp.latencyMs,
    });

    const outboundMode = await dispatchZaloOaMessage(userId, replyText, att);
    return {
      ok: true,
      platform: "ZALO",
      eventName: "user_send_image",
      userId,
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      replyText,
      zaloAttachment: att,
      familyCascadeAlert: cascade,
      viaLiveBackend: rcp.viaLiveBackend,
      outboundMode,
      auditHash: rcp.auditHash,
    };
  }

  // 3. Link event (user_send_link)
  if (eventName === "user_send_link") {
    const attachments = Array.isArray(msg.attachments) ? (msg.attachments as { payload?: { url?: string } }[]) : [];
    const linkUrl = String(attachments[0]?.payload?.url ?? msg.text ?? body.messageText ?? "");
    const u = await analyzeUrlForBot(linkUrl);
    const isDanger = u.verdict === "DANGEROUS_PHISHING" || u.riskScore >= 60;
    const replyText = `${isDanger ? "🚨 LINK LỪA ĐẢO / PHISHING!" : "✅ LINK ĐÃ KIỂM TRA"} (${u.riskScore}/100)\n• Miền: ${u.domain ?? linkUrl}\n• ${u.flags.join(" | ") || "Chưa thấy dấu hiệu giả mạo"}`;
    const att = buildZaloAlertAttachment(
      isDanger ? "🚨 TUYỆT ĐỐI KHÔNG BẤM LINK NÀY!" : "Kết quả soi đường link",
      `${u.domain ?? "URL"} · Rủi ro ${u.riskScore}/100`,
    );

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "ZALO",
      senderChatId: userId,
      riskScore: u.riskScore,
      riskLevel: u.riskLevel,
      category: "PHISHING_TYPOSQUATTING",
      rawSnippet: linkUrl,
      explicitGroupId,
    });

    const outboundMode = await dispatchZaloOaMessage(userId, replyText, att);
    return {
      ok: true,
      platform: "ZALO",
      eventName,
      userId,
      verdict: isDanger ? "BLOCK" : "ALLOW",
      riskScore: u.riskScore,
      riskLevel: u.riskLevel,
      replyText,
      zaloAttachment: att,
      familyCascadeAlert: cascade,
      viaLiveBackend: u.viaLiveBackend,
      outboundMode,
      auditHash: u.auditHash,
    };
  }

  // 4. Text event (user_send_text + supports /family join <6-digit>)
  const text = String(msg.text ?? body.messageText ?? "").trim();
  const joinMatch = text.match(/^\/family\s+join\s+(\d{6})/i);
  if (joinMatch) {
    const joined = familyHub.joinWithCode({
      code: joinMatch[1],
      elderChatId: userId,
      elderName: String(body.senderName ?? "Ba/Mẹ (Zalo)"),
      platform: "ZALO",
    });
    const att = buildZaloAlertAttachment("Vòng Tay Gia Đình", joined.message);
    const outboundMode = await dispatchZaloOaMessage(userId, joined.message, att);
    return {
      ok: joined.ok,
      platform: "ZALO",
      eventName,
      userId,
      verdict: joined.ok ? "ALLOW" : "WARN",
      riskScore: 0,
      riskLevel: "LOW",
      replyText: joined.message,
      zaloAttachment: att,
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundMode,
    };
  }

  const msgRes = await analyzeMessageForBot(text, "ZALO");
  let urlRes = null;
  if (/https?:\/\/|[a-z0-9.-]+\.(top|xyz|vip|click|vn|com|example)|\.apk\b/i.test(text)) {
    urlRes = await analyzeUrlForBot(text);
  }

  const finalScore = Math.max(msgRes.riskScore, urlRes?.riskScore ?? 0);
  const finalLevel: RiskLevel =
    finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 28 ? "MEDIUM" : "LOW";
  const finalVerdict: ActionVerdict = finalScore >= 60 ? "BLOCK" : finalScore >= 28 ? "WARN" : "ALLOW";

  const replyText = [
    `[ZALO OA LÁ CHẮN AI 2026]`,
    `${finalScore >= 60 ? "🚨 CẢNH BÁO NGUY HIỂM CAO — LỪA ĐẢO!" : finalScore >= 28 ? "⚠️ CẢNH BÁO NGHI VẤN" : "✅ AN TOÀN SƠ BỘ"} (${finalScore}/100)`,
    msgRes.redFlags.length ? `• Dấu hiệu: ${msgRes.redFlags.slice(0, 3).join("; ")}` : "",
    `• Khuyến nghị: ${msgRes.urgentAdvice}`,
  ]
    .filter(Boolean)
    .join("\n");

  const att = buildZaloAlertAttachment(
    finalScore >= 60 ? "🚨 CẢNH BÁO LỪA ĐẢO — CÚP MÁY NGAY!" : "Kết quả kiểm tra tin nhắn",
    `Điểm rủi ro: ${finalScore}/100 · ${msgRes.category}`,
  );

  const cascade = familyHub.triggerCascadeIfLinked({
    platform: "ZALO",
    senderChatId: userId,
    riskScore: finalScore,
    riskLevel: finalLevel,
    category: msgRes.category !== "NONE" ? msgRes.category : "SCAM_ALERT",
    rawSnippet: text,
    explicitGroupId,
  });

  familyHub.emitBotEvent({
    id: `zl-txt-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    platform: "ZALO",
    eventType: "MESSAGE_ANALYZED",
    severity: finalLevel,
    verdict: finalVerdict,
    riskScore: finalScore,
    title: `Zalo OA Soi tin nhắn (${finalVerdict})`,
    detail: `Điểm ${finalScore}/100 · ${msgRes.category}`,
    incidentSha256: msgRes.auditHash,
    viaLiveBackend: msgRes.viaLiveBackend,
    latencyMs: msgRes.latencyMs,
  });

  const outboundMode = await dispatchZaloOaMessage(userId, replyText, att);
  return {
    ok: true,
    platform: "ZALO",
    eventName,
    userId,
    verdict: finalVerdict,
    riskScore: finalScore,
    riskLevel: finalLevel,
    replyText,
    zaloAttachment: att,
    familyCascadeAlert: cascade,
    viaLiveBackend: msgRes.viaLiveBackend,
    outboundMode,
    auditHash: msgRes.auditHash,
  };
}
