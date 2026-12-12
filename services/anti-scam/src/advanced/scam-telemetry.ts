/**
 * MÁY 3 (QUÂN) — REAL-TIME ANTI-SCAM TELEMETRY & 2026 DEMO SCENARIOS
 * - GET /api/v1/scam/metrics        : Thống kê thời gian thực (tổng quét, số vụ chặn, VNĐ bảo vệ, phân bổ, độ trễ)
 * - GET /api/v1/scam/demo-scenarios : 8 kịch bản mẫu Việt Nam 2026 để Dashboard M4 nạp nhanh
 */

export interface ScamTelemetrySnapshot {
  uptimeSec: number;
  totalRequestsScanned: number;
  totalScamsBlocked: number;
  estimatedProtectedVnd: number;
  averageLatencyMs: number;
  categoryBreakdown: Record<string, number>;
  endpointCounts: Record<string, number>;
  lastUpdatedAt: string;
}

export interface DemoScenarioItem {
  id: string;
  title: string;
  category: string;
  endpoint: string;
  method: "POST";
  description: string;
  payload: Record<string, unknown>;
}

const DEFAULT_PROTECTED_VND_PER_BLOCKED_SCAM = 15_000_000;

const startedAtMs = Date.now();
let totalRequestsScanned = 0;
let totalScamsBlocked = 0;
let estimatedProtectedVnd = 0;
let totalLatencyMs = 0;
let lastUpdatedAt = new Date().toISOString();

const categoryBreakdown: Record<string, number> = {};
const endpointCounts: Record<string, number> = {};

export function recordScamTelemetry(params: {
  endpoint: string;
  category: string;
  blocked: boolean;
  latencyMs: number;
  protectedAmountVnd?: number | null;
}): void {
  totalRequestsScanned += 1;
  totalLatencyMs += Math.max(0, params.latencyMs);
  endpointCounts[params.endpoint] = (endpointCounts[params.endpoint] ?? 0) + 1;

  if (params.category && params.category !== "NONE") {
    categoryBreakdown[params.category] = (categoryBreakdown[params.category] ?? 0) + 1;
  }

  if (params.blocked) {
    totalScamsBlocked += 1;
    const vnd =
      typeof params.protectedAmountVnd === "number" &&
      Number.isFinite(params.protectedAmountVnd) &&
      params.protectedAmountVnd > 0
        ? params.protectedAmountVnd
        : DEFAULT_PROTECTED_VND_PER_BLOCKED_SCAM;
    estimatedProtectedVnd += vnd;
  }

  lastUpdatedAt = new Date().toISOString();
}

export function getScamTelemetrySnapshot(): ScamTelemetrySnapshot {
  return {
    uptimeSec: Math.max(0, Math.round((Date.now() - startedAtMs) / 1000)),
    totalRequestsScanned,
    totalScamsBlocked,
    estimatedProtectedVnd,
    averageLatencyMs:
      totalRequestsScanned > 0 ? Math.round((totalLatencyMs / totalRequestsScanned) * 10) / 10 : 0,
    categoryBreakdown: { ...categoryBreakdown },
    endpointCounts: { ...endpointCounts },
    lastUpdatedAt,
  };
}

// Ảnh PNG mẫu nhỏ (chứa header 1000x400 + chuỗi Photoshop) để Dashboard M4 test ngay không cần upload file lớn
const DEMO_FAKE_RECEIPT_B64 = Buffer.concat([
  Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x01, 0x90,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]),
  Buffer.from("tEXtSoftware\0Adobe Photoshop CC 2026 - Vietcombank FT2604998811", "ascii"),
  Buffer.alloc(1200, 0x2a),
]).toString("base64");

export const DEMO_SCENARIOS_2026: readonly DemoScenarioItem[] = [
  {
    id: "vn-01-police-4stage",
    title: "Giả danh Công an & Thao túng tâm lý 4 giai đoạn",
    category: "POLICE_GOV_IMPERSONATION",
    endpoint: "/api/v1/scam/analyze-message",
    method: "POST",
    description:
      "Kịch bản gọi điện đe dọa lệnh bắt rửa tiền, cô lập nạn nhân, ép cài VNeID .APK và chuyển tiền vào tài khoản tạm giữ.",
    payload: {
      channel: "VOICE_TRANSCRIPT",
      text: "Tôi là cán bộ điều tra Cục Cảnh sát Hình sự. Anh liên quan đường dây rửa tiền và có lệnh bắt tạm giam. Yêu cầu giữ bí mật tuyệt đối không được nói với ai, trong vòng 15 phút tải VNeID.apk tại https://vneid.login-verify.top/update.apk và chuyển hết số dư vào tài khoản tạm giữ để chứng minh trong sạch!",
    },
  },
  {
    id: "vn-02-ctv-shopee-task",
    title: "Tuyển CTV Shopee/TikTok làm nhiệm vụ hoa hồng",
    category: "TASK_COMMISSION_SCAM",
    endpoint: "/api/v1/scam/analyze-message",
    method: "POST",
    description:
      "Dụ làm nhiệm vụ chốt đơn hưởng hoa hồng 20%, sau đó báo sai cú pháp buộc nạp thêm tiền nâng cấp gói VIP.",
    payload: {
      channel: "TELEGRAM",
      text: "Tuyển cộng tác viên Shopee làm nhiệm vụ chốt đơn ảo nhận hoa hồng 25% mỗi ngày. Bạn bị kẹt đơn gói VIP, cần chuyển gấp 12.000.000đ để hoàn tiền đơn hàng và mở khóa rút vốn ngay lập tức!",
    },
  },
  {
    id: "vn-03-phishing-punycode-vcb",
    title: "Link Phishing Vietcombank (Subdomain + Punycode + Redirect)",
    category: "PHISHING_TYPOSQUATTING",
    endpoint: "/api/v1/scam/analyze-url",
    method: "POST",
    description:
      "URL giả mạo Vietcombank kết hợp subdomain đánh lừa và query redirect sang tên miền IDN Punycode độc hại.",
    payload: {
      urlOrText:
        "https://vietcombank.login-verify.top/xacminh-otp?redirect=https%3A%2F%2Fxn--vitcombank-9sa.xyz%2Fcapnhat",
    },
  },
  {
    id: "vn-04-fake-evn-apk-url",
    title: "Link tải tệp .APK giả mạo EVN / Tổng cục Thuế",
    category: "FAKE_VNEID_MALWARE_APK",
    endpoint: "/api/v1/scam/analyze-url",
    method: "POST",
    description:
      "Đường dẫn phát tán tệp cài đặt Android .APK giả danh ứng dụng Điện lực EVN nhằm cài RAT.",
    payload: {
      urlOrText: "https://cskh-evnhanoi.dichvu-online.xyz/download/evn-cskh-2026.apk",
    },
  },
  {
    id: "vn-05-fake-receipt-photoshop",
    title: "Biên lai chuyển khoản giả (Photoshop + Lệch số tiền)",
    category: "FAKE_RECEIPT_FORGERY",
    endpoint: "/api/v1/scam/analyze-receipt",
    method: "POST",
    description:
      "Ảnh PNG chứa chữ ký Adobe Photoshop, tỉ lệ khung hình nằm ngang bất thường và lệch số tiền khai báo (5.000.000đ vs 500.000đ).",
    payload: {
      fileName: "bill-gia-vietcombank.png",
      mimeType: "image/png",
      imageBase64: DEMO_FAKE_RECEIPT_B64,
      claimedAmountVnd: 5000000,
      noteText: "Em đã chuyển nhầm 500.000 đ rồi, tiền bị treo anh hoàn lại gấp giúp em!",
    },
  },
  {
    id: "vn-06-vietqr-quishing",
    title: "Mã QR Quishing giả mạo VietQR NAPAS 247",
    category: "PHISHING_TYPOSQUATTING",
    endpoint: "/api/v1/scam/inspect-vietqr",
    method: "POST",
    description:
      "Mã QR dán đè tại quầy thanh toán nhưng chứa link tải tệp .APK giả mạo thay vì chuẩn EMVCo NAPAS 247.",
    payload: {
      qrPayload: "https://vneid.login-verify.top/nhan-hoan-thue.apk",
    },
  },
  {
    id: "vn-07-deepfake-video-call",
    title: "Video Call Deepfake giả người thân mượn tiền gấp",
    category: "DEEPFAKE_VIDEO_CALL",
    endpoint: "/api/v1/scam/analyze-deepfake-call",
    method: "POST",
    description:
      "Cuộc gọi video bị lệch khẩu hình 280ms, khung hình cứng, ngắt sau 9 giây vì 'mạng yếu' và yêu cầu chuyển 25 triệu vào STK bạn.",
    payload: {
      claimedIdentity: "RELATIVE",
      callerNumber: "+85598765432",
      callDurationSec: 9,
      lipSyncLagMs: 280,
      rigidFrame: true,
      abnormalBlink: true,
      droppedEarlyReason: "mạng yếu quá tắt máy nhắn tin thôi",
      requestedAmountVnd: 25000000,
      recipientNameMatchesCaller: false,
      transcript:
        "Mẹ ơi con đang cấp cứu cần mượn tiền gấp 25 triệu, chuyển vào số tài khoản bạn con nhé, mạng yếu quá đừng gọi lại!",
    },
  },
  {
    id: "vn-08-vneid-apk-rat",
    title: "Tệp .APK VNeID giả chứa bộ quyền tử thần RAT",
    category: "MALICIOUS_APK",
    endpoint: "/api/v1/scam/analyze-apk",
    method: "POST",
    description:
      "Gói .APK giả mạo VNeID (sai package com.vnid) yêu cầu Accessibility + READ_SMS + SYSTEM_ALERT_WINDOW để chiếm quyền ngân hàng.",
    payload: {
      fileName: "VNeID_DinhDanh_Muc2_2026.apk",
      packageName: "com.gov.vneid.update.pro",
      downloadUrl: "https://vneid.dichvucong-verify.top/VNeID_DinhDanh_Muc2_2026.apk",
      permissions: [
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
      ],
    },
  },
];
