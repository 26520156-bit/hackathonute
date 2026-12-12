import type {
  BotWebhookInboundEvent,
  PhishingUrlAnalyzeResponse,
  ScamMessageAnalyzeResponse,
} from "@hackathon/contracts";
import { analyzeMessageResilient, analyzeUrlResilient } from "./resilient-client";

export interface BotWebhookReplyPayload {
  received: boolean;
  platform: "TELEGRAM" | "ZALO";
  chatId: string;
  senderName: string;
  analyzedText: string;
  verdict: string;
  riskScore: number;
  riskLevel: string;
  engine: "llm+rules" | "deterministic-rules-fallback";
  viaLiveService: boolean;
  protectionMode: string;
  auditHash?: string;
  replyText: string;
  messageAnalysis: ScamMessageAnalyzeResponse;
  urlAnalysis: PhishingUrlAnalyzeResponse | null;
  outboundDispatched: boolean;
}

function extractInboundEvent(
  platform: "TELEGRAM" | "ZALO",
  rawBody: Record<string, unknown>,
): BotWebhookInboundEvent {
  // 1. Unified BotWebhookInboundEvent format (used by Simulator & M5 QA)
  if (typeof rawBody.messageText === "string" || typeof rawBody.chatId === "string") {
    return {
      platform,
      chatId: String(rawBody.chatId ?? "demo-chat"),
      senderName: typeof rawBody.senderName === "string" ? rawBody.senderName : "Người dùng Demo",
      messageText: typeof rawBody.messageText === "string" ? rawBody.messageText : "",
      imageUrlOrBase64: typeof rawBody.imageUrlOrBase64 === "string" ? rawBody.imageUrlOrBase64 : undefined,
      receivedAt: typeof rawBody.receivedAt === "string" ? rawBody.receivedAt : new Date().toISOString(),
    };
  }

  // 2. Native Telegram Bot API Update payload
  if (platform === "TELEGRAM" && rawBody.message && typeof rawBody.message === "object") {
    const msg = rawBody.message as Record<string, unknown>;
    const chat = (msg.chat as Record<string, unknown> | undefined) ?? {};
    const from = (msg.from as Record<string, unknown> | undefined) ?? {};
    return {
      platform: "TELEGRAM",
      chatId: String(chat.id ?? "telegram-unknown"),
      senderName: String(from.first_name ?? from.username ?? "Telegram User"),
      messageText: String(msg.text ?? msg.caption ?? ""),
      receivedAt: new Date().toISOString(),
    };
  }

  // 3. Native Zalo OA Webhook payload
  if (platform === "ZALO" && rawBody.message && typeof rawBody.message === "object") {
    const msg = rawBody.message as Record<string, unknown>;
    const sender = (rawBody.sender as Record<string, unknown> | undefined) ?? {};
    return {
      platform: "ZALO",
      chatId: String(sender.id ?? "zalo-unknown"),
      senderName: "Zalo OA User",
      messageText: String(msg.text ?? ""),
      receivedAt: new Date().toISOString(),
    };
  }

  return {
    platform,
    chatId: "demo-chat",
    senderName: platform === "TELEGRAM" ? "Telegram User" : "Zalo User",
    messageText: String(rawBody.text ?? ""),
    receivedAt: new Date().toISOString(),
  };
}

function resolveProtectionModeLabel(engine: string, viaLiveService: boolean): string {
  if (!viaLiveService) {
    return "Local Fallback Engine (<50ms)";
  }
  if (engine === "llm+rules") {
    return "Anti-Scam Hybrid AI (LLM + Rules)";
  }
  return "Anti-Scam Live Engine (NLP + Rules)";
}

function buildBotReplyText(
  platform: "TELEGRAM" | "ZALO",
  msgResult: ScamMessageAnalyzeResponse,
  urlResult: PhishingUrlAnalyzeResponse | null,
  engine: string,
  viaLiveService: boolean,
): string {
  const normalizedPlatform: "TELEGRAM" | "ZALO" = platform === "TELEGRAM" ? "TELEGRAM" : "ZALO";
  const maxScore = Math.max(msgResult.riskScore, urlResult?.riskScore ?? 0);
  const badge =
    maxScore >= 60
      ? "🚨 CẢNH BÁO NGUY HIỂM CAO (LỪA ĐẢO / PHISHING)"
      : maxScore >= 28
        ? "⚠️ CẢNH BÁO NGHI VẤN"
        : "✅ AN TOÀN SƠ BỘ";

  const lines: string[] = [
    `[LÁ CHẮN AI 2026 · ${normalizedPlatform} BOT]`,
    `${badge} — Điểm rủi ro: ${maxScore}/100`,
  ];

  const effectiveCategory =
    msgResult.category !== "NONE"
      ? msgResult.category
      : urlResult && urlResult.riskScore >= 28
        ? "PHISHING_TYPOSQUATTING"
        : "NONE";

  if (effectiveCategory !== "NONE") {
    lines.push(`• Phân loại: ${effectiveCategory}`);
  }
  if (urlResult?.impersonatedBrand) {
    lines.push(`• Giả mạo thương hiệu: ${urlResult.impersonatedBrand} (${urlResult.domain ?? "N/A"})`);
  }

  const uniqueFlags: string[] = [];
  for (const f of [...msgResult.redFlags, ...(urlResult?.flags ?? [])]) {
    if (!uniqueFlags.includes(f)) uniqueFlags.push(f);
  }
  const allFlags = uniqueFlags.slice(0, 4);
  if (allFlags.length > 0) {
    lines.push("• Dấu hiệu phát hiện:");
    for (const flag of allFlags) {
      lines.push(`  - ${flag}`);
    }
  }

  const advice =
    urlResult && urlResult.riskScore > msgResult.riskScore && urlResult.riskScore >= 60
      ? "CẢNH BÁO ĐỎ: Đường dẫn có dấu hiệu giả mạo/phát tán mã độc. Tuyệt đối KHÔNG bấm link, KHÔNG cài .APK và KHÔNG nhập mật khẩu/OTP!"
      : msgResult.urgentAdvice;

  lines.push(`• Khuyến nghị: ${advice}`);
  lines.push(`• Chế độ bảo vệ: ${resolveProtectionModeLabel(engine, viaLiveService)}`);

  return lines.join("\n");
}

async function tryDispatchOutbound(
  platform: "TELEGRAM" | "ZALO",
  chatId: string,
  replyText: string,
): Promise<boolean> {
  try {
    if (platform === "TELEGRAM" && process.env.TELEGRAM_BOT_TOKEN && !chatId.startsWith("sim-")) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        const res = await fetch(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ chat_id: chatId, text: replyText }),
          signal: controller.signal,
        });
        return res.ok;
      } finally {
        clearTimeout(timer);
      }
    }

    if (platform === "ZALO" && process.env.ZALO_OA_ACCESS_TOKEN && !chatId.startsWith("sim-")) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        const res = await fetch("https://openapi.zalo.me/v3.0/oa/message/cs", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            access_token: process.env.ZALO_OA_ACCESS_TOKEN,
          },
          body: JSON.stringify({
            recipient: { user_id: chatId },
            message: { text: replyText },
          }),
          signal: controller.signal,
        });
        return res.ok;
      } finally {
        clearTimeout(timer);
      }
    }
  } catch {
    return false;
  }
  return false;
}

export async function handleBotWebhook(
  platform: "TELEGRAM" | "ZALO",
  rawBody: Record<string, unknown>,
): Promise<BotWebhookReplyPayload> {
  const event = extractInboundEvent(platform, rawBody);
  // Giới hạn độ dài tin nhắn webhook (16KB) và dùng regex tuyến tính chống ReDoS (ADV-M4-02)
  const text = (event.messageText ?? "").trim().slice(0, 16_384);

  const msgEnvelope = await analyzeMessageResilient({
    text: text || "(Tin nhắn trống)",
    channel: platform,
    senderId: event.chatId,
  });

  const msgData = msgEnvelope.data!;
  let urlData: PhishingUrlAnalyzeResponse | null = null;

  const hasUrlOrApk =
    /https?:\/\/|\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,4}\.(?:top|xyz|vip|click|vn|com|net|org)\b|\.apk\b/i.test(
      text,
    );
  if (hasUrlOrApk) {
    const urlEnvelope = await analyzeUrlResilient({ urlOrText: text });
    urlData = urlEnvelope.data ?? null;
  }

  const maxScore = Math.max(msgData.riskScore, urlData?.riskScore ?? 0);
  const verdict = maxScore >= 60 ? "BLOCK" : maxScore >= 28 ? "WARN" : "ALLOW";
  const riskLevel =
    maxScore >= 85 ? "CRITICAL" : maxScore >= 60 ? "HIGH" : maxScore >= 28 ? "MEDIUM" : "LOW";

  const normalizedPlatform: "TELEGRAM" | "ZALO" = platform === "TELEGRAM" ? "TELEGRAM" : "ZALO";
  const viaLiveService = Boolean(msgEnvelope.viaLiveService);
  const protectionMode = resolveProtectionModeLabel(msgEnvelope.meta.engine, viaLiveService);
  const replyText = buildBotReplyText(
    normalizedPlatform,
    msgData,
    urlData,
    msgEnvelope.meta.engine,
    viaLiveService,
  );
  const outboundDispatched = await tryDispatchOutbound(normalizedPlatform, event.chatId, replyText);

  return {
    received: true,
    platform: normalizedPlatform,
    chatId: event.chatId,
    senderName: event.senderName ?? "Người dùng",
    analyzedText: text,
    verdict,
    riskScore: maxScore,
    riskLevel,
    engine: msgEnvelope.meta.engine,
    viaLiveService,
    protectionMode,
    auditHash: msgEnvelope.meta.auditHash,
    replyText,
    messageAnalysis: msgData,
    urlAnalysis: urlData,
    outboundDispatched,
  };
}
