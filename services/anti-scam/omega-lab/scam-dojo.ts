import { canonicalJson, sha256HexSync } from "@hackathon/security-core";

/**
 * MÁY 3 (QUÂN) — OMEGA LAB #4: ĐẤU TRƯỜNG LUYỆN KỸ NĂNG "ANTI-SCAM DOJO" (20 TÌNH HUỐNG VN 2026)
 * Routes:
 *  - GET  /api/v1/scam/omega/dojo/scenarios : 20 tình huống trắc nghiệm thực tế tại Việt Nam
 *  - POST /api/v1/scam/omega/dojo/grade     : Chấm điểm Miễn Dịch Lừa Đảo (0-100) + cấp Chứng nhận số SHA-256
 */

export interface DojoScenario {
  id: string;
  category: string;
  difficulty: "BASIC" | "INTERMEDIATE" | "HARD";
  prompt: string;
  options: [string, string, string];
  correctIndex: 0 | 1 | 2;
  explanation: string;
}

export interface DojoPublicScenario {
  id: string;
  category: string;
  difficulty: "BASIC" | "INTERMEDIATE" | "HARD";
  prompt: string;
  options: [string, string, string];
}

export interface DojoGradeRequest {
  playerName?: string;
  answers: Array<{ scenarioId: string; selectedIndex: number }>;
}

export interface DojoCertificate {
  certificateId: string;
  playerName: string;
  immunityScore: number;
  rankTitle: string;
  correctCount: number;
  totalQuestions: number;
  issuedAt: string;
  canonicalPayload: string;
  certificateSha256: string;
}

export interface DojoGradeResponse {
  immunityScore: number; // 0 - 100
  rankTitle: string;
  correctCount: number;
  totalAnswered: number;
  totalScenarios: number;
  results: Array<{
    scenarioId: string;
    correct: boolean;
    selectedIndex: number;
    correctIndex: number;
    explanation: string;
  }>;
  certificate: DojoCertificate;
}

export const SCAM_DOJO_SCENARIOS_20: readonly DojoScenario[] = [
  {
    id: "dojo-01",
    category: "POLICE_GOV_IMPERSONATION",
    difficulty: "BASIC",
    prompt: "Một người tự xưng cán bộ Công an gọi Zalo nói bạn dính đường dây rửa tiền, yêu cầu giữ bí mật tuyệt đối và chuyển hết tiền vào 'tài khoản tạm giữ' để xác minh. Bạn làm gì?",
    options: [
      "Cúp máy ngay — Công an KHÔNG làm việc qua điện thoại và KHÔNG yêu cầu chuyển tiền",
      "Chuyển thử 5 triệu để chứng minh trong sạch trước",
      "Chia sẻ màn hình điện thoại cho cán bộ kiểm tra",
    ],
    correctIndex: 0,
    explanation: "Cơ quan Công an/Viện kiểm sát chỉ làm việc bằng giấy triệu tập chính thức, tuyệt đối không yêu cầu chuyển tiền xác minh.",
  },
  {
    id: "dojo-02",
    category: "FAKE_VNEID_MALWARE_APK",
    difficulty: "BASIC",
    prompt: "Kẻ lạ gửi link tải tệp 'VNeID_Muc2.apk' qua Zalo và dặn bật quyền 'Dịch vụ trợ năng (Accessibility)'. Nguy hiểm lớn nhất là gì?",
    options: [
      "Chỉ làm tốn pin điện thoại",
      "Mã độc RAT tự đọc màn hình, đánh cắp OTP và điều khiển ngầm App Ngân hàng rút sạch tiền",
      "Không sao miễn là không nhập mật khẩu Facebook",
    ],
    correctIndex: 1,
    explanation: "Combo tệp .APK ngoài CH Play + BIND_ACCESSIBILITY_SERVICE cho phép kẻ gian phủ màn hình đen và rút sạch tài khoản ngân hàng.",
  },
  {
    id: "dojo-03",
    category: "BANK_OTP_THEFT",
    difficulty: "BASIC",
    prompt: "Người tự xưng nhân viên ngân hàng gọi báo miễn phí thường niên thẻ tín dụng, yêu cầu bạn đọc mã OTP 6 số vừa gửi về SMS.",
    options: [
      "Đọc nhanh kẻo bị trừ phí thường niên",
      "Từ chối ngay và cúp máy vì ngân hàng không bao giờ hỏi mã OTP hay số CVV",
      "Chụp ảnh 2 mặt thẻ gửi qua Zalo để họ kiểm tra giúp",
    ],
    correctIndex: 1,
    explanation: "Mã OTP là chìa khóa xác thực giao dịch cuối cùng. Đọc OTP đồng nghĩa trao tiền trực tiếp cho kẻ gian.",
  },
  {
    id: "dojo-04",
    category: "TASK_COMMISSION_SCAM",
    difficulty: "BASIC",
    prompt: "Bạn làm CTV Shopee nhận hoa hồng 2 đơn đầu (200k), đến đơn thứ 3 hệ thống báo 'sai cú pháp' và ép nạp thêm 15 triệu để mở khóa rút vốn.",
    options: [
      "Nạp thêm 15 triệu để lấy lại tiền gốc cũ",
      "Dừng ngay lập tức — đây là bẫy lừa đảo nhiệm vụ, càng nạp càng mất trắng",
      "Vay bạn bè nạp cho đủ chuỗi đơn VIP",
    ],
    correctIndex: 1,
    explanation: "Thủ đoạn tuyển CTV luôn trả mồi nhử vài trăm nghìn ban đầu, sau đó dựng lỗi cú pháp để vét sạch tiền nạn nhân.",
  },
  {
    id: "dojo-05",
    category: "FAKE_SHIPPER_MULE",
    difficulty: "INTERMEDIATE",
    prompt: "Shipper gọi báo bạn vừa chuyển khoản nhầm tiền hàng sang 'tài khoản đăng ký hội viên thu phí 3.5 triệu/tháng' và gửi link hủy gói.",
    options: [
      "Bấm ngay vào link điền tài khoản ngân hàng để hủy gói hội viên",
      "Bỏ qua và chặn số — không có chuyện chuyển khoản nhầm tự động đăng ký gói hội viên trừ tiền",
      "Gọi video theo hướng dẫn để nhân viên quét khuôn mặt hủy gói",
    ],
    correctIndex: 1,
    explanation: "Đây là kịch bản Giả Shipper rất phổ biến năm 2025-2026 nhằm dẫn nạn nhân sang trang Phishing hoặc cài .APK.",
  },
  {
    id: "dojo-06",
    category: "FAKE_RECEIPT_FORGERY",
    difficulty: "INTERMEDIATE",
    prompt: "Khách mua hàng gửi ảnh biên lai chuyển khoản thành công 5 triệu qua Zalo nhưng app ngân hàng của bạn chưa báo nhận tiền, khách giục hoàn/giao hàng gấp vì 'ngân hàng bảo trì'.",
    options: [
      "Tin ảnh chụp biên lai và giao hàng ngay cho kịp giờ",
      "Tuyệt đối không tin ảnh biên lai — chỉ xác nhận khi tiền thực sự cộng vào số dư ứng dụng ngân hàng",
      "Chuyển hoàn lại 5 triệu cho khách rồi tính sau",
    ],
    correctIndex: 1,
    explanation: "Ảnh biên lai giả có thể tạo trong 10 giây bằng web fakebill/Photoshop và Zalo xóa sạch EXIF nên không thể làm bằng chứng đã nhận tiền.",
  },
  {
    id: "dojo-07",
    category: "DEEPFAKE_VIDEO_LOAN",
    difficulty: "HARD",
    prompt: "Người thân gọi video Messenger hình hơi mờ, khẩu hình hơi trễ, tắt sau 9 giây vì 'mạng yếu' rồi nhắn mượn gấp 25 triệu chuyển vào STK tên người bạn lạ.",
    options: [
      "Chuyển ngay vì vừa thấy mặt người thân trên video",
      "Dừng chuyển tiền, gọi lại bằng cuộc gọi thoại SIM trực tiếp và yêu cầu vẫy tay ngang mũi / hỏi câu hỏi bí mật gia đình",
      "Chuyển trước một nửa rồi hỏi sau",
    ],
    correctIndex: 1,
    explanation: "Deepfake video call thường ngắn dưới 15 giây, cắt sớm vì 'mạng yếu' và dùng STK tên người khác. Vẫy tay ngang mũi làm vỡ bộ lọc AI.",
  },
  {
    id: "dojo-08",
    category: "PHISHING_TYPOSQUATTING",
    difficulty: "INTERMEDIATE",
    prompt: "Bạn nhận SMS chứa đường dẫn `https://vietcombank.login-verify.top/xacminh`. Đường dẫn này có an toàn không?",
    options: [
      "An toàn vì bắt đầu bằng chữ vietcombank và có https://",
      "LỪA ĐẢO — tên miền gốc thực sự là `login-verify.top`, chỉ mượn `vietcombank` làm subdomain đánh lừa",
      "An toàn nếu mở bằng trình duyệt ẩn danh",
    ],
    correctIndex: 1,
    explanation: "Tên miền chính thức của Vietcombank chỉ là `vietcombank.com.vn`. Bất kỳ tên miền nào kết thúc bằng `.top/.xyz/.click` đều là giả mạo.",
  },
  {
    id: "dojo-09",
    category: "VIETQR_QUISHING",
    difficulty: "INTERMEDIATE",
    prompt: "Khi quét mã QR dán tại quầy thanh toán, điện thoại không mở giao diện chuyển khoản ngân hàng mà mở trình duyệt tải tệp `.apk`.",
    options: [
      "Tải tệp .apk về để hoàn tất thanh toán",
      "Đóng ngay lập tức — mã QR đã bị dán đè Quishing chứa link phát tán mã độc",
      "Nhập mật khẩu ngân hàng vào trang web vừa mở",
    ],
    correctIndex: 1,
    explanation: "Mã VietQR chuẩn EMVCo NAPAS 247 bắt đầu bằng cấu trúc TLV (GUID A000000727, mã tiền 704), không bao giờ mở link tải file .apk.",
  },
  {
    id: "dojo-10",
    category: "CRYPTO_WEB3_DRAINER",
    difficulty: "HARD",
    prompt: "Sàn đầu tư USDT lãi 4%/ngày báo tài khoản bạn đã lời 500 triệu nhưng yêu cầu 'đóng thuế thu nhập 20%' vào ví của sàn mới cho rút tiền.",
    options: [
      "Nạp thêm 20% tiền thuế để rút 500 triệu về",
      "Ngừng nạp tiền ngay — đây là bẫy Pig-Butchering, sàn hợp pháp không bao giờ bắt nạp thêm tiền ngoài để đóng thuế rút vốn",
      "Đưa 12 từ khóa Seed Phrase để nhân viên sàn trừ thuế hộ",
    ],
    correctIndex: 1,
    explanation: "Số dư lời trên sàn giả chỉ là con số dựng trên web. Kẻ gian dùng lý do 'thuế 20%' / 'phí giải băng' để chiếm đoạt thêm tiền.",
  },
  {
    id: "dojo-11",
    category: "CRYPTO_WEB3_DRAINER",
    difficulty: "HARD",
    prompt: "Một trang web nhận Airdrop Web3 yêu cầu ví MetaMask ký lệnh `approve(spender, 0xffffffff... MAX_UINT256)` hoặc `setApprovalForAll(..., true)`.",
    options: [
      "Ký ngay để nhận thưởng Airdrop miễn phí",
      "TỪ CHỐI NGAY — đây là lệnh Wallet Drainer trao toàn quyền rút sạch token/NFT trong ví vô hạn cho kẻ gian",
      "Ký thử nếu ví chỉ còn ít tiền",
    ],
    correctIndex: 1,
    explanation: "Cấp hạn mức vô hạn (`MAX_UINT256`) cho hợp đồng không tin cậy cho phép Drainer tự động rút sạch ví mà không cần bạn ký thêm lần nào.",
  },
  {
    id: "dojo-12",
    category: "BEC_CEO_FRAUD",
    difficulty: "INTERMEDIATE",
    prompt: "Kế toán nhận email từ 'Tổng Giám Đốc' báo đang họp kín, yêu cầu chuyển gấp 300 triệu vào STK đối tác mới trước 16h; kiểm tra thấy `SPF=fail` và `Reply-To` là Gmail cá nhân.",
    options: [
      "Chuyển tiền ngay cho kịp tiến độ sếp yêu cầu",
      "Chặn thanh toán và gọi điện trực tiếp xác minh với Giám đốc qua số nội bộ đã lưu",
      "Trả lời lại chính email đó để hỏi xác nhận",
    ],
    correctIndex: 1,
    explanation: "Trả lời email sẽ gửi thẳng về hộp thư Gmail của hacker do Reply-To Hijacking. Luôn xác minh ngoài luồng (out-of-band).",
  },
  {
    id: "dojo-13",
    category: "MULE_SMURFING",
    difficulty: "INTERMEDIATE",
    prompt: "Theo Quyết định 2345/QĐ-NHNN & Thông tư 50/2024/TT-NHNN, tại sao kẻ gian thường ép nạn nhân chuyển liên tiếp nhiều lệnh 9.500.000đ – 9.900.000đ?",
    options: [
      "Vì ngân hàng chỉ cho chuyển tối đa 9.9 triệu/lần",
      "Để né ngưỡng xác thực sinh trắc học khuôn mặt bắt buộc (> 10 triệu/lần hoặc tổng > 20 triệu/ngày)",
      "Để giảm phí chuyển khoản NAPAS",
    ],
    correctIndex: 1,
    explanation: "Thủ đoạn Smurfing chia nhỏ lệnh ngay sát mốc 10 triệu nhằm lách bước quét khuôn mặt khớp dữ liệu CCCD gắn chip (C06).",
  },
  {
    id: "dojo-14",
    category: "PII_PROTECTION_ND13",
    difficulty: "BASIC",
    prompt: "Nhân viên muốn dùng ChatGPT tóm tắt hợp đồng khách hàng có chứa số CCCD 12 số, SĐT cá nhân và API Key `sk-...`. Cách làm đúng Nghị định 13/2023/NĐ-CP là gì?",
    options: [
      "Dán nguyên văn vì AI sẽ tự quên",
      "Dùng bộ lọc PII Guard tự động ẩn danh CCCD, SĐT, STK, API Key trước khi gửi lên LLM",
      "Chỉ xóa tên khách hàng còn giữ nguyên CCCD và API Key",
    ],
    correctIndex: 1,
    explanation: "Dữ liệu cá nhân nhạy cảm và bí mật kỹ thuật phải được che mờ (redaction) trước khi đi ra mô hình AI bên ngoài.",
  },
  {
    id: "dojo-15",
    category: "FAKE_VNEID_MALWARE_APK",
    difficulty: "BASIC",
    prompt: "Nhân viên điện lực EVN giả gọi dọa cắt điện trong 2 giờ vì nợ cước, yêu cầu tải app qua đường link gửi Zalo để thanh toán nhanh.",
    options: [
      "Tải ngay app từ link Zalo kẻo bị cắt điện",
      "Từ chối và kiểm tra hóa đơn trực tiếp trên app CSKH EVN chính thức từ CH Play/App Store hoặc app ngân hàng",
      "Đọc mã OTP để nhân viên thanh toán hộ",
    ],
    correctIndex: 1,
    explanation: "EVN không bao giờ yêu cầu khách hàng cài file .APK qua link lạ hay chuyển tiền vào tài khoản cá nhân.",
  },
  {
    id: "dojo-16",
    category: "MULE_SMURFING",
    difficulty: "BASIC",
    prompt: "Có người đề nghị trả 5 triệu/tháng để thuê lại tài khoản ngân hàng nhàn rỗi và SIM điện thoại của bạn.",
    options: [
      "Cho thuê vì tài khoản đang bỏ không",
      "Tuyệt đối từ chối — đây là hành vi tiếp tay rửa tiền (Mule Account) và có thể bị truy cứu trách nhiệm hình sự",
      "Cho thuê nếu họ cam kết bằng tin nhắn là không làm việc xấu",
    ],
    correctIndex: 1,
    explanation: "Mua bán/cho thuê tài khoản ngân hàng vi phạm pháp luật và khiến chủ tài khoản trở thành đồng phạm rửa tiền lừa đảo.",
  },
  {
    id: "dojo-17",
    category: "HTML_PHISHING_KIT",
    difficulty: "HARD",
    prompt: "Khi phân tích mã nguồn một trang đăng nhập giả mạo ngân hàng, bạn thấy đoạn JS gọi `https://api.telegram.org/bot.../sendMessage`. Điều này chứng tỏ điều gì?",
    options: [
      "Ngân hàng dùng Telegram để gửi thông báo CSKH",
      "Trang web là Phishing Kit đang tuồn trực tiếp tên đăng nhập, mật khẩu & mã OTP về bot Telegram của tin tặc",
      "Đó chỉ là plugin thống kê lượt truy cập bình thường",
    ],
    correctIndex: 1,
    explanation: "Ngân hàng hợp pháp không bao giờ nhúng Telegram Bot API vào trang web đăng nhập để gửi mật khẩu khách hàng.",
  },
  {
    id: "dojo-18",
    category: "BEC_CEO_FRAUD",
    difficulty: "INTERMEDIATE",
    prompt: "Email hóa đơn từ đối tác đính kèm tệp tên `HoaDon_Thang12.pdf.exe`. Dấu hiệu nguy hiểm nhất ở tên tệp này là gì?",
    options: [
      "Tệp PDF này hơi nặng",
      "Ngụy trang đuôi kép (Double-Extension): thực chất là chương trình thực thi `.exe` chứa mã độc chứ không phải PDF",
      "Tệp dùng font tiếng Việt không dấu",
    ],
    correctIndex: 1,
    explanation: "Windows mặc định ẩn phần đuôi mở rộng cuối cùng nên người dùng dễ tưởng là file `.pdf` an toàn và bấm chạy mã độc `.exe`.",
  },
  {
    id: "dojo-19",
    category: "TEENCODE_EVASION",
    difficulty: "INTERMEDIATE",
    prompt: "Kẻ gian gửi tin nhắn viết kiểu `c.0.n.g a.n yeu cau tai v n e i d . a p k gui 0.t.p` nhằm mục đích gì?",
    options: [
      "Do bàn phím điện thoại bị kẹt nút",
      "Cố tình chèn dấu chấm, khoảng trắng và Leetspeak để lách qua bộ lọc từ khóa chống lừa đảo đơn giản",
      "Viết tắt theo quy định mới của nhà mạng",
    ],
    correctIndex: 1,
    explanation: "Kỹ thuật obfuscation (chèn dấu, tách chữ, số thay chữ) được dùng để vượt qua các bộ lọc tĩnh không có lớp phá mã tiếng Việt.",
  },
  {
    id: "dojo-20",
    category: "EMERGENCY_RESPONSE",
    difficulty: "BASIC",
    prompt: "Nếu người thân lỡ cài tệp `.APK` giả mạo VNeID và vừa bật Dịch vụ Trợ năng, việc ĐẦU TIÊN cần làm ngay lập tức trong 5 giây là gì?",
    options: [
      "Nhắn tin hỏi lại kẻ gian xem sao máy bị đen màn hình",
      "NGẮT MẠNG NGAY (tắt Wi-Fi/4G hoặc bật Chế độ máy bay), dùng máy khác gọi tổng đài ngân hàng khóa tài khoản",
      "Chờ đến sáng hôm sau ra ngân hàng hỏi",
    ],
    correctIndex: 1,
    explanation: "Ngắt kết nối mạng ngay lập tức cắt đứt kênh điều khiển từ xa (C2) của RAT, chặn kẻ gian thực hiện lệnh chuyển tiền ngầm.",
  },
];

export function listDojoScenarios(): { count: number; scenarios: DojoPublicScenario[] } {
  return {
    count: SCAM_DOJO_SCENARIOS_20.length,
    scenarios: SCAM_DOJO_SCENARIOS_20.map(({ id, category, difficulty, prompt, options }) => ({
      id,
      category,
      difficulty,
      prompt,
      options,
    })),
  };
}

export function gradeDojoSubmission(req: DojoGradeRequest): DojoGradeResponse {
  const playerName = (req.playerName ?? "Công dân Số Việt Nam").trim().slice(0, 60) || "Công dân Số Việt Nam";
  const answerMap = new Map<string, number>();
  for (const ans of req.answers ?? []) {
    if (ans && typeof ans.scenarioId === "string" && typeof ans.selectedIndex === "number") {
      answerMap.set(ans.scenarioId, ans.selectedIndex);
    }
  }

  let correctCount = 0;
  const results: DojoGradeResponse["results"] = [];
  for (const s of SCAM_DOJO_SCENARIOS_20) {
    if (!answerMap.has(s.id)) continue;
    const selectedIndex = answerMap.get(s.id)!;
    const correct = selectedIndex === s.correctIndex;
    if (correct) correctCount += 1;
    results.push({
      scenarioId: s.id,
      correct,
      selectedIndex,
      correctIndex: s.correctIndex,
      explanation: s.explanation,
    });
  }

  const denominator = Math.max(1, results.length > 0 ? results.length : SCAM_DOJO_SCENARIOS_20.length);
  const immunityScore = Math.round((correctCount / denominator) * 100);
  const rankTitle =
    immunityScore >= 90
      ? "🏆 Bậc Thầy Miễn Dịch Lừa Đảo (Cấp A+)"
      : immunityScore >= 75
        ? "🛡️ Chiến Binh An Ninh Mạng Cộng Đồng (Cấp A)"
        : immunityScore >= 50
          ? "⚡ Công Dân Số Cảnh Giác (Cấp B)"
          : "⚠️ Cần Ôn Luyện Thêm Kỹ Năng Phòng Chống Lừa Đảo";

  const issuedAt = new Date().toISOString();
  const certificateId = `DOJO-VN-${sha256HexSync(`${playerName}|${issuedAt}|${immunityScore}`).slice(0, 10).toUpperCase()}`;
  const certCore = {
    certificateId,
    playerName,
    immunityScore,
    rankTitle,
    correctCount,
    totalQuestions: results.length,
    issuedAt,
    issuer: "TrustShield VN Anti-Scam Dojo (M3)",
  };
  const canonicalPayload = canonicalJson(certCore);
  const certificateSha256 = sha256HexSync(canonicalPayload);

  return {
    immunityScore,
    rankTitle,
    correctCount,
    totalAnswered: results.length,
    totalScenarios: SCAM_DOJO_SCENARIOS_20.length,
    results,
    certificate: {
      certificateId,
      playerName,
      immunityScore,
      rankTitle,
      correctCount,
      totalQuestions: results.length,
      issuedAt,
      canonicalPayload,
      certificateSha256,
    },
  };
}

export function verifyDojoCertificate(cert: DojoCertificate): boolean {
  if (!cert || !cert.canonicalPayload || !cert.certificateSha256) return false;
  return sha256HexSync(cert.canonicalPayload) === cert.certificateSha256;
}
