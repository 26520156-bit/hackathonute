import { randomUUID } from "node:crypto";
import type { ActionVerdict, RiskLevel } from "@hackathon/contracts";
import {
  HttpSecurityError,
  logStructuredSecurityEvent,
  timingSafeStringEqual,
  validateUploadMagicBytes,
} from "@hackathon/security-core";
import {
  analyzeAudioWavForBot,
  analyzeMessageForBot,
  analyzeReceiptForBot,
  analyzeUrlForBot,
  generateA05DossierForBot,
  inspectPromptForBot,
  lookupScamIntelForBot,
  validateWavMagicBytes,
} from "../backend-client";
import { familyHub, type FamilyCascadeAlert } from "../family-guardian-hub";
import { botMetrics, escalateCriticalToSocAsync } from "../metrics-and-soc";

export interface TelegramInlineButton {
  text: string;
  callback_data: string;
}

export interface TelegramBotResponse {
  ok: boolean;
  platform: "TELEGRAM";
  chatId: string;
  command: string;
  verdict: ActionVerdict | string;
  riskScore: number;
  riskLevel: RiskLevel;
  replyText: string;
  inlineKeyboard: TelegramInlineButton[][];
  familyCascadeAlert: FamilyCascadeAlert | null;
  viaLiveBackend: boolean;
  outboundSent: boolean;
  auditHash?: string;
}

const VN_15_BANK_HOTLINES = [
  "🚨 ĐƯỜNG DÂY NÓNG KHẨN CẤP CHỐNG LỪA ĐẢO VIỆT NAM:",
  "• Cảnh sát khẩn cấp: 113 | Cục An ninh mạng A05 (Bộ Công An): 069.219.4053",
  "• 1. Vietcombank: 1900 545 413 | 2. VietinBank: 1900 558 868",
  "• 3. BIDV: 1900 9247 | 4. Agribank: 1900 558 818",
  "• 5. Techcombank: 1800 588 822 | 6. MBBank: 1900 545 426",
  "• 7. ACB: 1900 545 486 | 8. VPBank: 1900 545 415",
  "• 9. TPBank: 1900 585 885 | 10. Sacombank: 1800 585 888",
  "• 11. HDBank: 1900 6060 | 12. VIB: 1800 8180",
  "• 13. SHB: *6688 | 14. OCB: 1800 6678 | 15. MoMo: 1900 545 441",
].join("\n");

const TELEGRAM_DOJO_BANK = [
  {
    id: "TG-D1",
    prompt: "Người lạ gọi video Zalo xưng Công an C06, yêu cầu tải file VNeID.apk để đồng bộ định danh cấp 2. Đây là?",
    answer: "SCAM",
    explanation: "LỪA ĐẢO 100%! Công an KHÔNG làm việc qua Zalo và VNeID chỉ tải từ Google Play / App Store.",
  },
  {
    id: "TG-D2",
    prompt: "Bạn tự mở ứng dụng Vietcombank chính chủ từ App Store để cập nhật sinh trắc học CCCD gắn chip. Đây là?",
    answer: "SAFE",
    explanation: "AN TOÀN! Chủ động thao tác trong ứng dụng ngân hàng chính chủ là hoàn toàn đúng chuẩn QĐ 2345.",
  },
  {
    id: "TG-D3",
    prompt: "Sàn đầu tư USDT báo tài khoản đang lãi 40,000 USDT nhưng bắt nạp thêm 20% thuế mới cho rút. Đây là?",
    answer: "SCAM",
    explanation: "LỪA ĐẢO PIG-BUTCHERING! Tuyệt đối không nạp thêm tiền để 'giải băng' hay 'đóng thuế rút tiền'.",
  },
];

export function verifyTelegramSecretHeader(
  headerToken: string | undefined,
  configuredSecret = process.env.TELEGRAM_WEBHOOK_SECRET,
): boolean {
  const expected = (configuredSecret ?? "").trim();
  if (!expected) return true; // Open in local dev when secret not configured
  if (!headerToken) return false;
  return timingSafeStringEqual(headerToken.trim(), expected);
}

async function dispatchTelegramReply(
  chatId: string,
  text: string,
  inlineKeyboard: TelegramInlineButton[][],
): Promise<boolean> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token || chatId.startsWith("demo-") || chatId.startsWith("sim-") || chatId.startsWith("test-")) {
    return false;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        reply_markup: inlineKeyboard.length > 0 ? { inline_keyboard: inlineKeyboard } : undefined,
      }),
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTelegramFileBase64(fileId: string): Promise<{ base64: string; fileName: string } | null> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token) return null;
  try {
    const metaRes = await fetch(`https://api.telegram.org/bot${token}/getFile?file_id=${encodeURIComponent(fileId)}`);
    if (!metaRes.ok) return null;
    const meta = (await metaRes.json()) as { ok?: boolean; result?: { file_path?: string } };
    const filePath = meta.result?.file_path;
    if (!meta.ok || !filePath) return null;

    const fileRes = await fetch(`https://api.telegram.org/file/bot${token}/${filePath}`);
    if (!fileRes.ok) return null;
    const buf = Buffer.from(await fileRes.arrayBuffer());
    return {
      base64: buf.toString("base64"),
      fileName: filePath.split("/").pop() || "telegram-receipt.jpg",
    };
  } catch {
    return null;
  }
}

export async function handleTelegramUpdate(
  update: Record<string, unknown>,
  explicitGroupId?: string,
): Promise<TelegramBotResponse> {
  // 1. Handle Inline Keyboard callback_query
  if (update.callback_query && typeof update.callback_query === "object") {
    const cq = update.callback_query as Record<string, unknown>;
    const data = String(cq.data ?? "");
    const msg = (cq.message as Record<string, unknown> | undefined) ?? {};
    const chat = (msg.chat as Record<string, unknown> | undefined) ?? {};
    const chatId = String(chat.id ?? "demo-tg");

    if (data.startsWith("dojo:")) {
      const [, qId, pick] = data.split(":");
      const q = TELEGRAM_DOJO_BANK.find((item) => item.id === qId) ?? TELEGRAM_DOJO_BANK[0];
      const correct = pick === q.answer;
      const replyText = `${correct ? "✅ CHÍNH XÁC!" : "❌ CHƯA ĐÚNG!"}\n${q.explanation}`;
      const outboundSent = await dispatchTelegramReply(chatId, replyText, []);
      return {
        ok: true,
        platform: "TELEGRAM",
        chatId,
        command: "callback:dojo",
        verdict: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        replyText,
        inlineKeyboard: [],
        familyCascadeAlert: null,
        viaLiveBackend: false,
        outboundSent,
      };
    }

    if (data === "action:sos") {
      const outboundSent = await dispatchTelegramReply(chatId, VN_15_BANK_HOTLINES, []);
      return {
        ok: true,
        platform: "TELEGRAM",
        chatId,
        command: "callback:sos",
        verdict: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        replyText: VN_15_BANK_HOTLINES,
        inlineKeyboard: [],
        familyCascadeAlert: null,
        viaLiveBackend: false,
        outboundSent,
      };
    }

    if (data === "action:dossier") {
      const d = generateA05DossierForBot({
        summary: "Yêu cầu xuất hồ sơ chứng cứ nhanh từ nút bấm Telegram",
        channel: "TELEGRAM",
      });
      const outboundSent = await dispatchTelegramReply(chatId, d.textSummary, []);
      return {
        ok: true,
        platform: "TELEGRAM",
        chatId,
        command: "callback:dossier",
        verdict: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        replyText: d.textSummary,
        inlineKeyboard: [],
        familyCascadeAlert: null,
        viaLiveBackend: false,
        outboundSent,
        auditHash: d.evidenceSha256,
      };
    }
  }

  // 2. Extract message (supports native Telegram Update AND simplified demo payload)
  const msg =
    update.message && typeof update.message === "object"
      ? (update.message as Record<string, unknown>)
      : update;
  const chatObj = (msg.chat as Record<string, unknown> | undefined) ?? {};
  const fromObj = (msg.from as Record<string, unknown> | undefined) ?? {};
  const chatId = String(chatObj.id ?? msg.chatId ?? "demo-tg-elder");
  const senderName = String(fromObj.first_name ?? fromObj.username ?? msg.senderName ?? "Người dùng Telegram");
  const rawText = String(msg.text ?? msg.caption ?? msg.messageText ?? "").trim();

  // 3. Handle Voice / Audio .WAV Deepfake Forensics (real getFile OR demoAudioWavBase64)
  const hasDemoAudio = typeof msg.demoAudioWavBase64 === "string" && msg.demoAudioWavBase64.length > 0;
  const hasTelegramVoice =
    (msg.voice && typeof msg.voice === "object") || (msg.audio && typeof msg.audio === "object");

  if (hasDemoAudio || hasTelegramVoice) {
    let audioBase64 = typeof msg.demoAudioWavBase64 === "string" ? msg.demoAudioWavBase64 : "";
    let fileName = typeof msg.fileName === "string" ? msg.fileName : "telegram_voice.wav";

    if (!audioBase64 && hasTelegramVoice) {
      const voiceObj = ((msg.voice ?? msg.audio) as Record<string, unknown> | undefined) ?? {};
      const fileId = typeof voiceObj.file_id === "string" ? voiceObj.file_id : "";
      if (typeof voiceObj.file_name === "string" && voiceObj.file_name) {
        fileName = voiceObj.file_name;
      }
      if (fileId) {
        const fetched = await fetchTelegramFileBase64(fileId);
        if (fetched) {
          audioBase64 = fetched.base64;
          fileName = fetched.fileName;
        }
      }
    }

    // Strict RIFF....WAVE Magic Bytes validation (blocks spoofed EXE/SVG/JPEG)
    const wavCheck = validateWavMagicBytes(audioBase64, fileName);
    if (!wavCheck.ok) {
      throw new HttpSecurityError(wavCheck.statusCode, wavCheck.code, wavCheck.message);
    }

    const audioRes = await analyzeAudioWavForBot({
      fileName,
      audioBase64,
      captionText: rawText,
    });

    const isDeepfake = audioRes.verdict === "HIGH_DEEPFAKE_RISK" || audioRes.deepfakeScore >= 65;
    const replyText = [
      `🎙️ [GIÁM ĐỊNH GIỌNG NÓI DEEPFAKE .WAV · TELEGRAM BOT]`,
      `${isDeepfake ? "🚨 DỪNG LẠI — PHÁT HIỆN NGUY CƠ GIỌNG NÓI AI CLONE / DEEPFAKE!" : audioRes.verdict === "SUSPICIOUS_SYNTHETIC" ? "⚠️ CẨN THẬN — GIỌNG NÓI CÓ DẤU HIỆU TỔNG HỢP" : "✅ CHƯA THẤY DẤU HIỆU DEEPFAKE"} (${audioRes.deepfakeScore}/100)`,
      `• Thông số WAV: ${audioRes.sampleRateHz}Hz · ${audioRes.channels} kênh · ${audioRes.durationSec}s`,
      `• Dấu vết: ${audioRes.voiceSignals.slice(0, 2).join(" | ")}`,
      ``,
      `📌 3 BƯỚC XÁC MINH NGƯỜI THẬT:`,
      ...audioRes.threeHumanChallenges,
    ].join("\n");

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "TELEGRAM",
      senderChatId: chatId,
      riskScore: audioRes.deepfakeScore,
      riskLevel: audioRes.riskLevel,
      category: "DEEPFAKE_VOICE_CLONE",
      rawSnippet: `Ghi âm .wav (${fileName}): ${audioRes.voiceSignals[0] ?? "Voice AI"}`,
      explicitGroupId,
    });

    botMetrics.record({
      platform: "TELEGRAM",
      verdict: isDeepfake ? "BLOCK" : audioRes.verdict === "SUSPICIOUS_SYNTHETIC" ? "WARN" : "ALLOW",
      severity: audioRes.riskLevel,
      latencyMs: audioRes.latencyMs,
      wavDeepfake: isDeepfake,
      familyCascade: Boolean(cascade),
    });

    if (audioRes.riskLevel === "CRITICAL") {
      escalateCriticalToSocAsync({
        platform: "TELEGRAM",
        category: "DEEPFAKE_VOICE_CLONE",
        riskScore: audioRes.deepfakeScore,
        summary: `Telegram WAV Deepfake voice detected (${fileName}, score=${audioRes.deepfakeScore})`,
        auditHash: audioRes.auditHash,
      });
    }

    familyHub.emitBotEvent({
      id: `tg-wav-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "TELEGRAM",
      eventType: "WAV_DEEPFAKE_ANALYZED",
      severity: audioRes.riskLevel,
      verdict: audioRes.verdict,
      riskScore: audioRes.deepfakeScore,
      title: `Telegram Giám định Ghi âm .WAV (${fileName})`,
      detail: `${audioRes.verdict} · Điểm Deepfake ${audioRes.deepfakeScore}/100`,
      incidentSha256: audioRes.auditHash,
      viaLiveBackend: audioRes.viaLiveBackend,
      latencyMs: audioRes.latencyMs,
    });

    const inlineKeyboard: TelegramInlineButton[][] = [
      [
        { text: "📄 Xuất hồ sơ A05", callback_data: "action:dossier" },
        { text: "📞 Đường dây nóng 113/A05", callback_data: "action:sos" },
      ],
    ];
    const outboundSent = await dispatchTelegramReply(chatId, replyText, inlineKeyboard);

    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "voice_wav_deepfake",
      verdict: audioRes.verdict,
      riskScore: audioRes.deepfakeScore,
      riskLevel: audioRes.riskLevel,
      replyText,
      inlineKeyboard,
      familyCascadeAlert: cascade,
      viaLiveBackend: audioRes.viaLiveBackend,
      outboundSent,
      auditHash: audioRes.auditHash,
    };
  }

  // 4. Handle Photo / Receipt Forensics (real getFile OR demoPhotoBase64)
  const hasDemoPhoto = typeof msg.demoPhotoBase64 === "string" && msg.demoPhotoBase64.length > 0;
  const hasTelegramPhoto = Array.isArray(msg.photo) && msg.photo.length > 0;

  if (hasDemoPhoto || hasTelegramPhoto) {
    let imageBase64 = typeof msg.demoPhotoBase64 === "string" ? msg.demoPhotoBase64 : "";
    let fileName = typeof msg.fileName === "string" ? msg.fileName : "telegram_receipt.jpg";
    const mimeType = typeof msg.mimeType === "string" ? msg.mimeType : "image/jpeg";

    if (!imageBase64 && hasTelegramPhoto) {
      const photos = msg.photo as { file_id?: string }[];
      const largest = photos[photos.length - 1];
      if (largest?.file_id) {
        const fetched = await fetchTelegramFileBase64(largest.file_id);
        if (fetched) {
          imageBase64 = fetched.base64;
          fileName = fetched.fileName;
        }
      }
    }

    // Strict Magic Bytes Validation (blocks spoofed .exe/.svg/.html!)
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
      noteText: rawText,
    });

    const isRisky = rcp.verdict === "HIGH_FORGERY_RISK" || rcp.suspicionScore >= 55;
    const replyText = [
      `🧾 [GIÁM ĐỊNH ẢNH BIÊN LAI · TELEGRAM BOT]`,
      `${isRisky ? "🚨 CẢNH BÁO BIÊN LAI GIẢ / PHOTOSHOP!" : rcp.verdict === "SUSPICIOUS_EDITED" ? "⚠️ NGHI NGỜ ĐÃ CHỈNH SỬA" : "✅ CHƯA PHÁT HIỆN CẮT GHÉP"} (${rcp.suspicionScore}/100)`,
      `• Chữ ký DQT/EXIF: ${rcp.dqtSignature}`,
      rcp.detectedEditors.length > 0 ? `• Phần mềm chỉnh sửa: ${rcp.detectedEditors.join(", ")}` : "",
      `• Dấu vết: ${rcp.forensicSignals.slice(0, 2).join(" | ")}`,
      `• Khuyến nghị: Luôn mở App Ngân hàng kiểm tra tiền thực tế đã vào tài khoản chưa!`,
    ]
      .filter(Boolean)
      .join("\n");

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "TELEGRAM",
      senderChatId: chatId,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      category: "FAKE_RECEIPT_FORGERY",
      rawSnippet: `Ảnh biên lai ${fileName}: ${rcp.dqtSignature}`,
      explicitGroupId,
    });

    familyHub.emitBotEvent({
      id: `tg-rcp-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      platform: "TELEGRAM",
      eventType: "RECEIPT_ANALYZED",
      severity: rcp.riskLevel,
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      title: `Telegram Giám định Biên lai (${fileName})`,
      detail: `${rcp.verdict} · Điểm nghi ngờ ${rcp.suspicionScore}/100`,
      incidentSha256: rcp.auditHash,
      viaLiveBackend: rcp.viaLiveBackend,
      latencyMs: rcp.latencyMs,
    });

    const inlineKeyboard: TelegramInlineButton[][] = [
      [
        { text: "📄 Xuất hồ sơ A05", callback_data: "action:dossier" },
        { text: "📞 Đường dây nóng 113/A05", callback_data: "action:sos" },
      ],
    ];
    const outboundSent = await dispatchTelegramReply(chatId, replyText, inlineKeyboard);

    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "photo_receipt",
      verdict: rcp.verdict,
      riskScore: rcp.suspicionScore,
      riskLevel: rcp.riskLevel,
      replyText,
      inlineKeyboard,
      familyCascadeAlert: cascade,
      viaLiveBackend: rcp.viaLiveBackend,
      outboundSent,
      auditHash: rcp.auditHash,
    };
  }

  // 4. Command Router (/start, /check, /url, /lookup, /guard, /family, /dojo, /sos, /dossier)
  const lower = rawText.toLowerCase();

  if (lower === "/start" || lower === "/help" || rawText === "") {
    const replyText = [
      `🛡️ CHÀO MỪNG ĐẾN VỚI LÁ CHẮN AI CHỐNG LỪA ĐẢO 2026!`,
      `Gửi trực tiếp tin nhắn, đường link hoặc ảnh biên lai vào đây để kiểm tra ngay.`,
      ``,
      `📌 Danh sách lệnh nhanh:`,
      `• /check <tin nhắn> — Soi lừa đảo & Teencode 10 tầng`,
      `• /url <link> — Soi link Phishing / VNeID.apk`,
      `• /lookup <stk/sdt> — Tra cứu kho tố giác ẩn danh SHA-256`,
      `• /guard <prompt> — Che PII NĐ 13 & chặn Prompt Injection`,
      `• /family pair — Con tạo mã 6 số bảo vệ Ba/Mẹ`,
      `• /family join <mã 6 số> — Ba/Mẹ ghép nối Vòng Tay Gia Đình`,
      `• /dojo — Trắc nghiệm rèn luyện chống lừa đảo`,
      `• /sos — Đường dây nóng A05, 113 & 15 Ngân hàng VN`,
      `• /dossier <mô tả> — Xuất hồ sơ chứng cứ SHA-256`,
    ].join("\n");
    const kb: TelegramInlineButton[][] = [
      [
        { text: "🥋 Chơi Dojo Chống Lừa Đảo", callback_data: "dojo:TG-D1:SCAM" },
        { text: "📞 Tổng đài SOS 113/A05", callback_data: "action:sos" },
      ],
    ];
    const outboundSent = await dispatchTelegramReply(chatId, replyText, kb);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/start",
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      replyText,
      inlineKeyboard: kb,
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundSent,
    };
  }

  if (lower.startsWith("/sos")) {
    const outboundSent = await dispatchTelegramReply(chatId, VN_15_BANK_HOTLINES, []);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/sos",
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      replyText: VN_15_BANK_HOTLINES,
      inlineKeyboard: [],
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundSent,
    };
  }

  if (lower.startsWith("/dojo")) {
    const q = TELEGRAM_DOJO_BANK[0];
    const replyText = `🥋 [ANTI-SCAM DOJO · TÌNH HUỐNG THỰC CHIẾN]\n\n${q.prompt}\n\nHãy bấm chọn đáp án bên dưới:`;
    const kb: TelegramInlineButton[][] = [
      [
        { text: "✅ AN TOÀN", callback_data: `dojo:${q.id}:SAFE` },
        { text: "🚨 LỪA ĐẢO", callback_data: `dojo:${q.id}:SCAM` },
      ],
    ];
    const outboundSent = await dispatchTelegramReply(chatId, replyText, kb);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/dojo",
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      replyText,
      inlineKeyboard: kb,
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundSent,
    };
  }

  if (lower.startsWith("/dossier")) {
    const desc = rawText.replace(/^\/dossier\s*/i, "").trim() || "Tố giác sự cố lừa đảo công nghệ cao";
    const d = generateA05DossierForBot({ summary: desc, channel: "TELEGRAM" });
    const outboundSent = await dispatchTelegramReply(chatId, d.textSummary, []);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/dossier",
      verdict: "ALLOW",
      riskScore: 0,
      riskLevel: "LOW",
      replyText: d.textSummary,
      inlineKeyboard: [],
      familyCascadeAlert: null,
      viaLiveBackend: false,
      outboundSent,
      auditHash: d.evidenceSha256,
    };
  }

  if (lower.startsWith("/family")) {
    const rest = rawText.replace(/^\/family\s*/i, "").trim();
    if (/^pair/i.test(rest)) {
      const familyName = rest.replace(/^pair\s*/i, "").trim() || "Gia đình An Toàn";
      const pair = familyHub.createPairingCode({
        guardianChatId: chatId,
        guardianName: senderName,
        platform: "TELEGRAM",
        familyName,
      });
      const replyText = [
        `👨‍👩‍👧 ĐÃ TẠO NHÓM VÒNG TAY GIA ĐÌNH '${pair.familyName}'`,
        `• Mã ghép nối 6 chữ số: ${pair.code}`,
        `• Hiệu lực: ${Math.round(pair.expiresInSeconds / 60)} phút`,
        `👉 Hãy gửi mã này cho Ba/Mẹ gõ lệnh: /family join ${pair.code}`,
      ].join("\n");
      const outboundSent = await dispatchTelegramReply(chatId, replyText, []);
      return {
        ok: true,
        platform: "TELEGRAM",
        chatId,
        command: "/family pair",
        verdict: "ALLOW",
        riskScore: 0,
        riskLevel: "LOW",
        replyText,
        inlineKeyboard: [],
        familyCascadeAlert: null,
        viaLiveBackend: false,
        outboundSent,
      };
    }

    const joinMatch = rest.match(/^join\s+(\d{6})/i);
    if (joinMatch) {
      const joined = familyHub.joinWithCode({
        code: joinMatch[1],
        elderChatId: chatId,
        elderName: senderName,
        platform: "TELEGRAM",
      });
      const outboundSent = await dispatchTelegramReply(chatId, joined.message, []);
      return {
        ok: joined.ok,
        platform: "TELEGRAM",
        chatId,
        command: "/family join",
        verdict: joined.ok ? "ALLOW" : "WARN",
        riskScore: 0,
        riskLevel: "LOW",
        replyText: joined.message,
        inlineKeyboard: [],
        familyCascadeAlert: null,
        viaLiveBackend: false,
        outboundSent,
      };
    }
  }

  if (lower.startsWith("/lookup")) {
    const target = rawText.replace(/^\/lookup\s*/i, "").trim();
    const res = await lookupScamIntelForBot(target || "990000000101");
    const replyText = [
      `🔎 [TRA CỨU KHO TỐ GIÁC ẨN DANH SHA-256]`,
      `• Định danh: ${res.maskedIdentifier}`,
      `• Lượt báo cáo: ${res.reportCount}`,
      `• Kết luận: ${res.advice}`,
    ].join("\n");
    const outboundSent = await dispatchTelegramReply(chatId, replyText, []);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/lookup",
      verdict: res.matched ? "BLOCK" : "ALLOW",
      riskScore: res.matched ? 94 : 5,
      riskLevel: res.matched ? "CRITICAL" : "LOW",
      replyText,
      inlineKeyboard: [],
      familyCascadeAlert: null,
      viaLiveBackend: res.viaLiveBackend,
      outboundSent,
      auditHash: res.hashedIdentifier,
    };
  }

  if (lower.startsWith("/guard")) {
    const prompt = rawText.replace(/^\/guard\s*/i, "").trim();
    const g = await inspectPromptForBot(prompt);
    const replyText = [
      `🛡️ [M2 AI DEFENSE · LLM FIREWALL]`,
      `• Phán quyết: ${g.verdict} (Rủi ro: ${g.riskScore}/100 · ${g.attackType})`,
      `• Thực thể PII đã che (NĐ 13): ${g.piiCount}`,
      `• Bản sạch an toàn gửi LLM:\n${g.sanitizedPrompt}`,
    ].join("\n");
    const outboundSent = await dispatchTelegramReply(chatId, replyText, []);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/guard",
      verdict: g.verdict,
      riskScore: g.riskScore,
      riskLevel: g.riskLevel,
      replyText,
      inlineKeyboard: [],
      familyCascadeAlert: null,
      viaLiveBackend: g.viaLiveBackend,
      outboundSent,
      auditHash: g.auditHash,
    };
  }

  if (lower.startsWith("/url")) {
    const targetUrl = rawText.replace(/^\/url\s*/i, "").trim();
    const u = await analyzeUrlForBot(targetUrl);
    const isDanger = u.verdict === "DANGEROUS_PHISHING" || u.riskScore >= 60;
    const replyText = [
      `🔗 [SOI LINK PHISHING & FILE .APK]`,
      `${isDanger ? "🚨 ĐƯỜNG LINK NGUY HIỂM — TUYỆT ĐỐI KHÔNG BẤM!" : u.verdict === "OFFICIAL_SAFE" ? "✅ TÊN MIỀN CHÍNH THỨC AN TOÀN" : "⚠️ ĐÁNG NGỜ"} (${u.riskScore}/100)`,
      `• Tên miền: ${u.domain ?? "Tệp thực thi"}`,
      u.impersonatedBrand ? `• Mạo danh thương hiệu: ${u.impersonatedBrand}` : "",
      u.flags.length ? `• Chi tiết: ${u.flags.join(" | ")}` : "",
    ]
      .filter(Boolean)
      .join("\n");

    const cascade = familyHub.triggerCascadeIfLinked({
      platform: "TELEGRAM",
      senderChatId: chatId,
      riskScore: u.riskScore,
      riskLevel: u.riskLevel,
      category: "PHISHING_TYPOSQUATTING",
      rawSnippet: targetUrl,
      explicitGroupId,
    });

    const outboundSent = await dispatchTelegramReply(chatId, replyText, []);
    return {
      ok: true,
      platform: "TELEGRAM",
      chatId,
      command: "/url",
      verdict: isDanger ? "BLOCK" : u.verdict === "SUSPICIOUS" ? "WARN" : "ALLOW",
      riskScore: u.riskScore,
      riskLevel: u.riskLevel,
      replyText,
      inlineKeyboard: [],
      familyCascadeAlert: cascade,
      viaLiveBackend: u.viaLiveBackend,
      outboundSent,
      auditHash: u.auditHash,
    };
  }

  // Default: /check <text> or direct forwarded text/URL
  const checkText = rawText.replace(/^\/check\s*/i, "").trim();
  const msgAnalysis = await analyzeMessageForBot(checkText, "TELEGRAM");
  let urlAnalysis = null;
  if (/https?:\/\/|[a-z0-9.-]+\.(top|xyz|vip|click|vn|com|example)|\.apk\b/i.test(checkText)) {
    urlAnalysis = await analyzeUrlForBot(checkText);
  }

  const finalScore = Math.max(msgAnalysis.riskScore, urlAnalysis?.riskScore ?? 0);
  const finalLevel: RiskLevel =
    finalScore >= 85 ? "CRITICAL" : finalScore >= 60 ? "HIGH" : finalScore >= 28 ? "MEDIUM" : "LOW";
  const finalVerdict: ActionVerdict = finalScore >= 60 ? "BLOCK" : finalScore >= 28 ? "WARN" : "ALLOW";

  const replyLines = [
    `🛡️ [LÁ CHẮN AI TELEGRAM · KẾT QUẢ PHÂN TÍCH]`,
    `${finalScore >= 60 ? "🚨 CẢNH BÁO LỪA ĐẢO NGUY HIỂM CAO!" : finalScore >= 28 ? "⚠️ CẢNH BÁO NGHI VẤN" : "✅ CHƯA THẤY DẤU HIỆU LỪA ĐẢO"} — Điểm rủi ro: ${finalScore}/100`,
    msgAnalysis.category !== "NONE" ? `• Loại hình: ${msgAnalysis.category}` : "",
    urlAnalysis?.impersonatedBrand ? `• Giả mạo: ${urlAnalysis.impersonatedBrand} (${urlAnalysis.domain})` : "",
    msgAnalysis.redFlags.length ? `• Dấu hiệu: ${msgAnalysis.redFlags.slice(0, 3).join("; ")}` : "",
    `• Khuyến nghị: ${msgAnalysis.urgentAdvice}`,
  ].filter(Boolean);

  const cascade = familyHub.triggerCascadeIfLinked({
    platform: "TELEGRAM",
    senderChatId: chatId,
    riskScore: finalScore,
    riskLevel: finalLevel,
    category: msgAnalysis.category !== "NONE" ? msgAnalysis.category : "SCAM_ALERT",
    rawSnippet: checkText,
    explicitGroupId,
  });

  if (cascade) {
    replyLines.push(`👨‍👩‍👧 ĐÃ BÁO ĐỘNG KHẨN CẤP TỚI ${cascade.notifiedGuardianCount} NGƯỜI THÂN TRONG VÒNG TAY GIA ĐÌNH!`);
  }

  const inlineKeyboard: TelegramInlineButton[][] =
    finalScore >= 60
      ? [
          [
            { text: "📄 Xuất Hồ sơ A05", callback_data: "action:dossier" },
            { text: "📞 Gọi 113 / Cục A05", callback_data: "action:sos" },
          ],
        ]
      : [];

  familyHub.emitBotEvent({
    id: `tg-msg-${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    platform: "TELEGRAM",
    eventType: "MESSAGE_ANALYZED",
    severity: finalLevel,
    verdict: finalVerdict,
    riskScore: finalScore,
    title: `Telegram Soi tin nhắn (${finalVerdict})`,
    detail: `Rủi ro ${finalScore}/100 · ${msgAnalysis.category}`,
    incidentSha256: msgAnalysis.auditHash,
    viaLiveBackend: msgAnalysis.viaLiveBackend,
    latencyMs: msgAnalysis.latencyMs,
  });

  const replyText = replyLines.join("\n");
  const outboundSent = await dispatchTelegramReply(chatId, replyText, inlineKeyboard);

  return {
    ok: true,
    platform: "TELEGRAM",
    chatId,
    command: lower.startsWith("/check") ? "/check" : "auto_message",
    verdict: finalVerdict,
    riskScore: finalScore,
    riskLevel: finalLevel,
    replyText,
    inlineKeyboard,
    familyCascadeAlert: cascade,
    viaLiveBackend: msgAnalysis.viaLiveBackend,
    outboundSent,
    auditHash: msgAnalysis.auditHash,
  };
}

let pollingActive = false;

export function startTelegramPollingIfEnabled(): boolean {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token || process.env.TELEGRAM_POLLING !== "1" || pollingActive) return false;
  pollingActive = true;
  let offset = 0;

  const loop = async () => {
    while (pollingActive) {
      try {
        const res = await fetch(
          `https://api.telegram.org/bot${token}/getUpdates?timeout=25&offset=${offset}`,
        );
        if (res.ok) {
          const json = (await res.json()) as { ok?: boolean; result?: { update_id: number }[] };
          for (const upd of json.result ?? []) {
            offset = Math.max(offset, upd.update_id + 1);
            await handleTelegramUpdate(upd as unknown as Record<string, unknown>);
          }
        }
      } catch (err) {
        logStructuredSecurityEvent("WARN", "bot-gateway", "telegram_polling_retry", {
          reason: err instanceof Error ? err.message : "network",
        });
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  };

  void loop();
  logStructuredSecurityEvent("INFO", "bot-gateway", "telegram_long_polling_started", { polling: true });
  return true;
}
