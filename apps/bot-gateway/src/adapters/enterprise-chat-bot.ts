import { createHmac, randomUUID } from "node:crypto";
import { timingSafeStringEqual } from "@hackathon/security-core";
import { scanEnterpriseChatForBot } from "../backend-client";
import { familyHub } from "../family-guardian-hub";

const SLACK_MAX_REPLAY_SEC = 300; // 5 minutes anti-replay window

export function verifySlackHmacSignature(params: {
  signatureHeader?: string;
  timestampHeader?: string;
  rawBody: string;
  signingSecret?: string;
  nowEpochSec?: number;
}): { ok: boolean; reason?: string } {
  const secret = (params.signingSecret ?? process.env.SLACK_SIGNING_SECRET ?? "").trim();
  if (!secret) return { ok: true }; // Local dev open if secret unset

  if (!params.signatureHeader || !params.timestampHeader) {
    return { ok: false, reason: "MISSING_SLACK_SIGNATURE_HEADERS" };
  }

  const ts = Number(params.timestampHeader);
  const nowSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > SLACK_MAX_REPLAY_SEC) {
    return { ok: false, reason: "SLACK_REPLAY_ATTACK_TIMESTAMP_EXPIRED" };
  }

  const baseString = `v0:${ts}:${params.rawBody}`;
  const expected = `v0=${createHmac("sha256", secret).update(baseString, "utf8").digest("hex")}`;
  if (!timingSafeStringEqual(params.signatureHeader.trim(), expected)) {
    return { ok: false, reason: "INVALID_SLACK_HMAC_SIGNATURE" };
  }

  return { ok: true };
}

export async function handleSlackWebhook(body: Record<string, unknown>): Promise<Record<string, unknown>> {
  // 1. Slack URL Verification handshake
  if (body.type === "url_verification" && typeof body.challenge === "string") {
    return { challenge: body.challenge };
  }

  const event = (body.event as Record<string, unknown> | undefined) ?? {};
  const text = String(event.text ?? body.text ?? "").trim();
  const channel = String(event.channel ?? body.channel_name ?? "general-dev");
  const user = String(event.user ?? body.user_name ?? "employee");

  const scan = await scanEnterpriseChatForBot(text);
  const hasThreat = scan.verdict === "BLOCK" || scan.dlpFindings.length > 0 || scan.codeFindings.length > 0;

  const dlpLines = scan.dlpFindings.map((f) => `• *[DLP ${f.cls} · ${f.severity}]* Đã che: \`${f.maskedValue}\``);
  const codeLines = scan.codeFindings.map(
    (c) => `• *[CODE ${c.cweId} · Dòng ${c.line}]* ${c.title}\n  ↳ Gợi ý vá: ${c.fix}`,
  );

  const blocks = [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: hasThreat
          ? "🚨 AI DEFENSE ENTERPRISE DLP — PHÁT HIỆN RÒ RỈ BÍ MẬT / LỖI CODE!"
          : "✅ AI Defense Slack Guard — Tin nhắn nội bộ an toàn",
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: hasThreat
          ? `*Kênh:* #${channel} · *Người gửi:* @${user} · *Rủi ro:* ${scan.riskScore}/100 (${scan.verdict})\n${[...dlpLines, ...codeLines].join("\n")}`
          : `*Kênh:* #${channel} · Không phát hiện CCCD, API Key, Private Key hay mã độc Slopsquatting.`,
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*Bản sạch tuân thủ Nghị định 13/2023:*\n\`\`\`${scan.sanitizedSnippet.slice(0, 320)}\`\`\``,
      },
    },
    {
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `Audit SHA-256: \`${scan.auditHash.slice(0, 18)}…\` · Mode: ${scan.viaLiveBackend ? "LIVE M2 (:4001)" : "LOCAL FALLBACK"} · ${scan.latencyMs}ms`,
        },
      ],
    },
  ];

  familyHub.emitBotEvent({
    id: `slk-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    platform: "SLACK",
    eventType: "ENTERPRISE_DLP_ALERT",
    severity: scan.riskLevel,
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    title: `Slack AI-DLP Guard (#${channel})`,
    detail: `DLP=${scan.dlpFindings.length} · CodeSAST=${scan.codeFindings.length} · ${scan.verdict}`,
    incidentSha256: scan.auditHash,
    viaLiveBackend: scan.viaLiveBackend,
    latencyMs: scan.latencyMs,
  });

  return {
    ok: true,
    platform: "SLACK",
    response_type: "ephemeral",
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    riskLevel: scan.riskLevel,
    dlpCount: scan.dlpFindings.length,
    codeCount: scan.codeFindings.length,
    sanitizedSnippet: scan.sanitizedSnippet,
    viaLiveBackend: scan.viaLiveBackend,
    auditHash: scan.auditHash,
    blocks,
  };
}

export async function handleDiscordInteraction(body: Record<string, unknown>): Promise<Record<string, unknown>> {
  // Discord PING verification (type === 1)
  if (body.type === 1) {
    return { type: 1 };
  }

  const data = (body.data as Record<string, unknown> | undefined) ?? {};
  const commandName = String(data.name ?? body.command ?? "ai-scan").replace(/^\//, "");
  const options = Array.isArray(data.options) ? (data.options as { value?: unknown }[]) : [];
  const content = String(options[0]?.value ?? body.content ?? body.text ?? "").trim();

  const scan = await scanEnterpriseChatForBot(content);
  const blocked = scan.verdict === "BLOCK" || scan.dlpFindings.length > 0 || scan.codeFindings.length > 0;

  familyHub.emitBotEvent({
    id: `dsc-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    platform: "DISCORD",
    eventType: "ENTERPRISE_DLP_ALERT",
    severity: scan.riskLevel,
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    title: `Discord /${commandName} Guard`,
    detail: `DLP=${scan.dlpFindings.length} · CodeSAST=${scan.codeFindings.length} · ${scan.verdict}`,
    incidentSha256: scan.auditHash,
    viaLiveBackend: scan.viaLiveBackend,
    latencyMs: scan.latencyMs,
  });

  return {
    ok: true,
    platform: "DISCORD",
    type: 4, // CHANNEL_MESSAGE_WITH_SOURCE
    verdict: scan.verdict,
    riskScore: scan.riskScore,
    dlpCount: scan.dlpFindings.length,
    codeCount: scan.codeFindings.length,
    viaLiveBackend: scan.viaLiveBackend,
    auditHash: scan.auditHash,
    data: {
      flags: 64, // Ephemeral
      embeds: [
        {
          title: blocked
            ? `🚨 Discord /${commandName} — CHẶN RÒ RỈ BÍ MẬT & LỖI CODE!`
            : `✅ Discord /${commandName} — Nội dung an toàn`,
          color: blocked ? 0xdc2626 : 0x059669,
          description: [
            ...scan.dlpFindings.map((f) => `• **${f.cls}** (${f.severity}): \`${f.maskedValue}\``),
            ...scan.codeFindings.map((c) => `• **${c.cweId}** Line ${c.line}: ${c.title} → *${c.fix}*`),
          ].join("\n") || "Không phát hiện bí mật nhạy cảm hay lỗi bảo mật CWE.",
          footer: {
            text: `Audit SHA-256: ${scan.auditHash.slice(0, 16)}… · ${scan.viaLiveBackend ? "LIVE M2 :4001" : "LOCAL FALLBACK"}`,
          },
        },
      ],
    },
  };
}
