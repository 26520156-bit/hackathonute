import type { RiskLevel } from "@hackathon/contracts";

/**
 * MÁY 3 (QUÂN) — CITIZEN & ELDERLY BOT ALERT FORMATTER (Telegram MarkdownV2 + Zalo Text)
 * Route: POST /api/v1/scam/format-bot-reply
 * Chuyển hóa kết quả phân tích kỹ thuật (message/url/receipt/vietqr/deepfake/apk)
 * thành thẻ cảnh báo tiếng Việt dễ hiểu, kèm 3 bước hành động cho người lớn tuổi & nút khẩn cấp.
 */

export type BotAlertSourceKind = "message" | "url" | "receipt" | "vietqr" | "deepfake" | "apk";

export interface BotAlertFormatRequest {
  kind: BotAlertSourceKind;
  result: Record<string, unknown>;
  recipientRole?: "ELDERLY" | "CITIZEN" | "ENTERPRISE";
}

export interface BotEmergencyButton {
  id: "HANG_UP_NOW" | "BLOCK_NUMBER" | "EXPORT_A05_REPORT";
  label: string;
  callbackData: string;
  style: "danger" | "warning" | "primary";
}

export interface BotAlertFormatResponse {
  kind: BotAlertSourceKind;
  severityBadge: string;
  riskScore: number;
  riskLevel: RiskLevel;
  headline: string;
  keyReasons: string[];
  elderlyThreeStepAdvice: [string, string, string];
  telegramMarkdownV2: string;
  zaloPlainText: string;
  emergencyButtons: BotEmergencyButton[];
}

function escapeTelegramMdV2(input: string): string {
  return input.replace(/([_*\[\]()~`>#+\-=|{}.!\\])/g, "\\$1");
}

function readNumber(obj: Record<string, unknown>, keys: string[]): number {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === "number" && Number.isFinite(v)) return Math.min(100, Math.max(0, Math.round(v)));
  }
  return 0;
}

function readRiskLevel(obj: Record<string, unknown>, score: number): RiskLevel {
  const raw = obj.riskLevel;
  if (raw === "LOW" || raw === "MEDIUM" || raw === "HIGH" || raw === "CRITICAL") return raw;
  if (score >= 85) return "CRITICAL";
  if (score >= 60) return "HIGH";
  if (score >= 28) return "MEDIUM";
  return "LOW";
}

function readReasons(obj: Record<string, unknown>): string[] {
  const candidates = ["redFlags", "flags", "forensicSignals", "warnings", "detectedSignals"];
  for (const key of candidates) {
    const val = obj[key];
    if (Array.isArray(val)) {
      const cleaned = val
        .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
        .slice(0, 4);
      if (cleaned.length > 0) return cleaned;
    }
  }
  return [];
}

function buildHeadline(kind: BotAlertSourceKind, riskScore: number): string {
  const high = riskScore >= 60;
  const med = riskScore >= 28;
  switch (kind) {
    case "message":
      return high
        ? "PHÁT HIỆN TIN NHẮN / CUỘC GỌI LỪA ĐẢO NGUY HIỂM"
        : med
          ? "CẢNH BÁO TIN NHẮN CÓ DẤU HIỆU NGHI VẤN"
          : "Tin nhắn chưa phát hiện dấu hiệu lừa đảo phổ biến";
    case "url":
      return high
        ? "ĐƯỜNG DẪN GIẢ MẠO (PHISHING) / PHÁT TÁN MÃ ĐỘC"
        : med
          ? "ĐƯỜNG DẪN ĐÁNG NGỜ — KHÔNG NÊN TRUY CẬP"
          : "Đường dẫn có mức rủi ro thấp / chính thức";
    case "receipt":
      return high
        ? "NGHI ÁN BIÊN LAI CHUYỂN KHOẢN GIẢ MẠO (ĐÃ CHỈNH SỬA)"
        : med
          ? "BIÊN LAI CÓ DẤU HIỆU BẤT THƯỜNG — CẦN KIỂM TRA SỐ DƯ"
          : "Ảnh biên lai chưa thấy dấu hiệu cắt ghép rõ rệt";
    case "vietqr":
      return high
        ? "MÃ QR GIẢ MẠO / QUISHING CHỨA LINK ĐỘC"
        : med
          ? "MÃ QR CÓ THÔNG TIN BẤT THƯỜNG — CẨN TRỌNG KHI QUÉT"
          : "Mã VietQR hợp lệ theo chuẩn NAPAS 247";
    case "deepfake":
      return high
        ? "CẢNH BÁO VIDEO CALL DEEPFAKE GIẢ MẠO NGƯỜI THÂN / CÁN BỘ"
        : med
          ? "CUỘC GỌI VIDEO CÓ DẤU HIỆU GIẢ MẠO AI"
          : "Chưa phát hiện dấu hiệu Deepfake rõ rệt";
    case "apk":
      return high
        ? "TỆP .APK MÃ ĐỘC CHIẾM QUYỀN ĐIỆN THOẠI & NGÂN HÀNG (RAT)"
        : med
          ? "TỆP .APK NGOÀI CH PLAY — NGUY CƠ MẤT AN TOÀN"
          : "Gói ứng dụng chưa phát hiện quyền độc hại";
  }
}

function buildElderlyThreeSteps(kind: BotAlertSourceKind, riskScore: number): [string, string, string] {
  if (riskScore < 28) {
    return [
      "Bước 1: Giữ bình tĩnh, kiểm tra kỹ tên người nhận và số tiền trước khi bấm xác nhận.",
      "Bước 2: Không chia sẻ mã OTP, mật khẩu ngân hàng hay ảnh CCCD cho bất kỳ ai.",
      "Bước 3: Nếu còn băn khoăn, hãy hỏi con cháu hoặc gọi tổng đài chính thức của ngân hàng.",
    ];
  }

  switch (kind) {
    case "apk":
      return [
        "Bước 1: TUYỆT ĐỐI KHÔNG BẤM CÀI ĐẶT tệp .APK và KHÔNG bật mục 'Dịch vụ trợ năng'.",
        "Bước 2: Nếu lỡ cài rồi, hãy TẮT NGAY WIFI / 4G (hoặc bật Chế độ máy bay) để cắt kết nối kẻ gian.",
        "Bước 3: Nhờ con cháu mang máy đi gỡ mã độc và gọi ngay ngân hàng khóa tài khoản khẩn cấp.",
      ];
    case "deepfake":
      return [
        "Bước 1: DỪNG CHUYỂN TIỀN VÀ CÚP CUỘC GỌI VIDEO NGAY LẬP TỨC.",
        "Bước 2: Yêu cầu người gọi vẫy tay ngang mũi hoặc gọi lại trực tiếp vào số điện thoại SIM quen thuộc.",
        "Bước 3: Gọi xác nhận với người thân khác trong nhà trước khi gửi bất kỳ đồng tiền nào.",
      ];
    case "receipt":
      return [
        "Bước 1: KHÔNG TIN ẢNH CHỤP BIÊN LAI — kẻ gian có thể tạo ảnh giả chỉ trong 10 giây.",
        "Bước 2: Mở trực tiếp ứng dụng ngân hàng của bác để xem tiền đã thực sự cộng vào số dư chưa.",
        "Bước 3: Tuyệt đối không chuyển 'hoàn tiền nhầm' khi tài khoản chưa báo biến động số dư thật.",
      ];
    default:
      return [
        "Bước 1: CÚP MÁY NGAY, KHÔNG NGHE LỜI HÙ DỌA (Công an, Tòa án không bao giờ làm việc qua điện thoại).",
        "Bước 2: KHÔNG BẤM LINK LẠ, KHÔNG ĐỌC MÃ OTP VÀ KHÔNG CHUYỂN TIỀN vào 'tài khoản tạm giữ'.",
        "Bước 3: Gọi ngay cho con cháu để kiểm chứng hoặc nhấn nút 'Xuất hồ sơ A05' để trình báo Công an.",
      ];
  }
}

export function formatBotAlert(req: BotAlertFormatRequest): BotAlertFormatResponse {
  const kind: BotAlertSourceKind = req.kind ?? "message";
  const result = req.result ?? {};
  const riskScore = readNumber(result, ["riskScore", "suspicionScore"]);
  const riskLevel = readRiskLevel(result, riskScore);
  const severityBadge =
    riskScore >= 60 ? "🚨 NGUY HIỂM ĐỎ" : riskScore >= 28 ? "⚠️ CẢNH BÁO NGHI VẤN" : "✅ AN TOÀN";
  const headline = buildHeadline(kind, riskScore);
  const keyReasons = readReasons(result);
  const elderlyThreeStepAdvice = buildElderlyThreeSteps(kind, riskScore);

  const emergencyButtons: BotEmergencyButton[] = [
    {
      id: "HANG_UP_NOW",
      label: "📞 Cúp máy ngay",
      callbackData: `scam:hangup:${kind}:${riskScore}`,
      style: "danger",
    },
    {
      id: "BLOCK_NUMBER",
      label: "🚫 Chặn số",
      callbackData: `scam:block:${kind}:${riskScore}`,
      style: "warning",
    },
    {
      id: "EXPORT_A05_REPORT",
      label: "📄 Xuất hồ sơ A05",
      callbackData: `scam:export_a05:${kind}:${riskScore}`,
      style: "primary",
    },
  ];

  // Zalo Plain Text (dễ đọc cho người lớn tuổi)
  const zaloLines: string[] = [
    `${severityBadge} (${riskScore}/100 - ${riskLevel})`,
    `${headline}`,
    "",
  ];
  if (keyReasons.length > 0) {
    zaloLines.push("🔎 Dấu hiệu phát hiện:");
    for (const r of keyReasons) zaloLines.push(`• ${r}`);
    zaloLines.push("");
  }
  zaloLines.push("🛡️ HƯỚNG DẪN 3 BƯỚC AN TOÀN:");
  for (const step of elderlyThreeStepAdvice) zaloLines.push(`👉 ${step}`);
  zaloLines.push("");
  zaloLines.push("⚡ Hành động nhanh: [Cúp máy ngay] | [Chặn số] | [Xuất hồ sơ A05]");

  const zaloPlainText = zaloLines.join("\n");

  // Telegram MarkdownV2 (escaped chuẩn RFC Telegram Bot API)
  const tgLines: string[] = [
    `*${escapeTelegramMdV2(severityBadge)}* \\(${escapeTelegramMdV2(`${riskScore}/100 - ${riskLevel}`)}\\)\n*${escapeTelegramMdV2(headline)}*`,
  ];
  if (keyReasons.length > 0) {
    tgLines.push("");
    tgLines.push(`*${escapeTelegramMdV2("🔎 Dấu hiệu phát hiện:")}*`);
    for (const r of keyReasons) {
      tgLines.push(`• ${escapeTelegramMdV2(r)}`);
    }
  }
  tgLines.push("");
  tgLines.push(`*${escapeTelegramMdV2("🛡️ HƯỚNG DẪN 3 BƯỚC CHO NGƯỜI LỚN TUỔI:")}*`);
  for (const step of elderlyThreeStepAdvice) {
    tgLines.push(`👉 ${escapeTelegramMdV2(step)}`);
  }
  tgLines.push("");
  tgLines.push(
    `_${escapeTelegramMdV2("Hành động khẩn cấp: Cúp máy ngay | Chặn số | Xuất hồ sơ A05")}_`,
  );

  const telegramMarkdownV2 = tgLines.join("\n");

  return {
    kind,
    severityBadge,
    riskScore,
    riskLevel,
    headline,
    keyReasons,
    elderlyThreeStepAdvice,
    telegramMarkdownV2,
    zaloPlainText,
    emergencyButtons,
  };
}
