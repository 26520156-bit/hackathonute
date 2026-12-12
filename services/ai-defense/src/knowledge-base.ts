/**
 * Kho tri thức RAG chính thống Việt Nam (26 văn bản cảnh báo & quy định pháp lý)
 * Nguồn: Bộ Công An (BCA), Ngân hàng Nhà nước (NHNN), Luật 91/2025/QH15,
 * Cục An toàn thông tin / NCSC (Bộ TT&TT), Tổng cục Thuế, EVN.
 */

export type KnowledgeDomain = "BANKING_LAW" | "GOV_POLICY" | "CYBERSECURITY" | "GENERAL";

export interface KnowledgeDocument {
  sourceId: string;
  title: string;
  url: string;
  domain: KnowledgeDomain;
  snippet: string;
  keywords: string[];
  scamIndicators: string[];
  officialTruth: string;
}

export const OFFICIAL_VN_KNOWLEDGE_BASE: readonly KnowledgeDocument[] = [
  // --- BỘ CÔNG AN (BCA) & CƠ QUAN PHÁP LUẬT ---
  {
    sourceId: "BCA-2026-01",
    title: "Cảnh báo Bộ Công An về giả danh Công an, Viện kiểm sát gọi điện yêu cầu chuyển tiền xác minh",
    url: "https://bocongan.gov.vn/tin-tuc-su-kien/canh-bao-thu-doan-gia-danh-co-quan-cong-an.html",
    domain: "GOV_POLICY",
    snippet:
      "Cơ quan Công an, Viện kiểm sát, Tòa án KHÔNG làm việc qua điện thoại hoặc video call để yêu cầu công dân chuyển tiền vào 'tài khoản tạm giữ' hay 'tài khoản an toàn' để phục vụ điều tra.",
    keywords: ["công an", "viện kiểm sát", "tòa án", "chuyển tiền", "tài khoản tạm giữ", "điều tra", "lệnh bắt", "video call", "rửa tiền"],
    scamIndicators: ["chuyển tiền xác minh", "tài khoản tạm giữ", "tài khoản an toàn", "lệnh bắt giữ qua mạng", "làm việc qua video call"],
    officialTruth: "Cơ quan Công an chỉ làm việc trực tiếp hoặc gửi giấy mời/triệu tập chính thức qua Công an địa phương, tuyệt đối không yêu cầu chuyển tiền.",
  },
  {
    sourceId: "BCA-2026-02",
    title: "Cảnh báo Bộ Công An về ứng dụng VNeID giả mạo cài đặt qua file .APK",
    url: "https://bocongan.gov.vn/tin-tuc-su-kien/canh-bao-app-vneid-gia-mao-apk.html",
    domain: "CYBERSECURITY",
    snippet:
      "Ứng dụng VNeID chính thức chỉ tải từ Google Play (CH Play) và Apple App Store. Bộ Công An KHÔNG bao giờ gửi đường link lạ hoặc file .APK qua Zalo/SMS yêu cầu cài đặt để định danh điện tử mức 2.",
    keywords: ["vneid", "apk", "file apk", "định danh mức 2", "cài đặt", "zalo", "link lạ", "cục c06", "dịch vụ công"],
    scamIndicators: ["cài vneid qua link", "tải file apk", "vneid.apk", "cấp quyền trợ năng", "accessibility", "kích hoạt định danh qua zalo"],
    officialTruth: "VNeID chỉ được phân phối trên CH Play và App Store; cài file .APK từ link lạ sẽ bị mã độc chiếm quyền điều khiển điện thoại và rút sạch tiền ngân hàng.",
  },
  {
    sourceId: "BCA-2026-03",
    title: "Quy định đăng ký tài khoản định danh điện tử mức 2 (Cục C06 - Bộ Công An)",
    url: "https://bocongan.gov.vn/huong-dan-dinh-danh-dien-tu-muc-2.html",
    domain: "GOV_POLICY",
    snippet:
      "Công dân muốn đăng ký tài khoản định danh điện tử mức 2 bắt buộc phải đến trực tiếp Công an xã, phường, thị trấn hoặc nơi làm thủ tục cấp CCCD để thu nhận vân tay và ảnh chân dung, không thực hiện từ xa qua điện thoại.",
    keywords: ["định danh điện tử", "mức 2", "c06", "cccd", "vân tay", "công an phường", "trực tiếp"],
    scamIndicators: ["làm định danh mức 2 online", "cập nhật vneid từ xa", "công an gọi hướng dẫn định danh"],
    officialTruth: "Đăng ký VNeID mức 2 chỉ thực hiện trực tiếp tại cơ quan Công an, không làm qua mạng hay điện thoại.",
  },
  {
    sourceId: "BCA-2026-04",
    title: "Cảnh báo Cục CSGT về lừa đảo thông báo phạt nguội giao thông qua SMS và link giả",
    url: "https://csgt.vn/canh-bao-lua-dao-phat-nguoi.html",
    domain: "GOV_POLICY",
    snippet:
      "Cục Cảnh sát giao thông không gửi thông báo phạt nguội qua tin nhắn yêu cầu truy cập đường link lạ hoặc chuyển khoản vào tài khoản cá nhân. Người dân tra cứu phạt nguội tại cổng chính thức csgt.vn.",
    keywords: ["phạt nguội", "csgt", "cảnh sát giao thông", "vi phạm giao thông", "nộp phạt", "link phạt nguội"],
    scamIndicators: ["nộp phạt nguội qua link", "chuyển khoản nộp phạt", "truy cập link đóng phạt"],
    officialTruth: "Thông báo phạt nguội được gửi bằng văn bản tới chủ phương tiện và tra cứu tại csgt.vn, không thu tiền qua tài khoản cá nhân.",
  },
  {
    sourceId: "BCA-2026-05",
    title: "Cảnh báo Bộ Công An về thủ đoạn làm giả Giấy triệu tập và Quyết định khởi tố gửi qua Zalo",
    url: "https://bocongan.gov.vn/canh-bao-giay-trieu-tap-gia.html",
    domain: "GOV_POLICY",
    snippet:
      "Các hình ảnh lệnh bắt giữ, quyết định khởi tố, giấy triệu tập có dấu đỏ gửi qua Zalo, Telegram, Facebook đều là giả mạo nhằm thao túng tâm lý nạn nhân.",
    keywords: ["giấy triệu tập", "quyết định khởi tố", "lệnh bắt", "dấu đỏ", "zalo", "telegram", "hình sự"],
    scamIndicators: ["gửi lệnh bắt qua zalo", "giấy triệu tập qua mạng", "quyết định khởi tố gửi telegram", "giữ bí mật điều tra"],
    officialTruth: "Cơ quan tố tụng không gửi lệnh bắt hay quyết định khởi tố qua ứng dụng nhắn tin mạng xã hội.",
  },
  {
    sourceId: "BCA-2026-06",
    title: "Cảnh báo Cục A05 về chiêu trò 'Lấy lại tiền bị lừa đảo' (Lừa đảo chồng lừa đảo)",
    url: "https://bocongan.gov.vn/canh-bao-dich-vu-lay-lai-tien-lua-dao.html",
    domain: "CYBERSECURITY",
    snippet:
      "Cục An ninh mạng và phòng, chống tội phạm sử dụng công nghệ cao (A05) khẳng định không có bất kỳ tổ chức, luật sư hay 'cán bộ kỹ thuật' nào quảng cáo thu hồi tiền treo/tiền lừa đảo trên Facebook với phí trước.",
    keywords: ["lấy lại tiền", "thu hồi tiền", "a05", "luật sư", "tiền treo", "phí giải ngân", "bị lừa đảo"],
    scamIndicators: ["dịch vụ lấy lại tiền lừa đảo", "thu hồi vốn treo", "nộp phí để rút tiền", "luật sư mạng xã hội"],
    officialTruth: "Mọi quảng cáo cam kết lấy lại tiền bị lừa đảo yêu cầu đóng phí trước đều là lừa đảo tiếp diễn.",
  },
  {
    sourceId: "BCA-2026-07",
    title: "Cảnh báo tội phạm lợi dụng quyền Trợ năng (Accessibility Service) trên Android chiếm quyền điều khiển",
    url: "https://bocongan.gov.vn/canh-bao-ma-doc-accessibility-android.html",
    domain: "CYBERSECURITY",
    snippet:
      "Mã độc giả mạo app Dịch vụ công, Thuế, Điện lực thường yêu cầu người dùng bật quyền Trợ năng (Accessibility) để tự động đọc mã OTP, ghi màn hình và thực hiện lệnh chuyển tiền ngầm.",
    keywords: ["trợ năng", "accessibility", "android", "mã độc", "chiếm quyền", "đọc otp", "màn hình đen"],
    scamIndicators: ["bật quyền trợ năng", "cấp quyền accessibility", "cài ứng dụng ngoài ch play"],
    officialTruth: "Tuyệt đối không cấp quyền Trợ năng (Accessibility) cho các ứng dụng tải từ bên ngoài kho ứng dụng chính thức.",
  },

  // --- NGÂN HÀNG NHÀ NƯỚC (NHNN) & LUẬT NGÂN HÀNG ---
  {
    sourceId: "NHNN-TT50-2024",
    title: "Thông tư 50/2024/TT-NHNN quy định về an toàn, bảo mật cho việc cung cấp dịch vụ trực tuyến trong ngành Ngân hàng",
    url: "https://sbv.gov.vn/webcenter/portal/vi/menu/rm/vbpl/thong-tu-50-2024-tt-nhnn",
    domain: "BANKING_LAW",
    snippet:
      "Theo Thông tư 50/2024/TT-NHNN (hiệu lực từ 01/01/2025), tổ chức tín dụng không được gửi tin nhắn SMS/Email chứa đường dẫn (hyperlink) truy cập trang web đăng nhập dịch vụ ngân hàng trực tuyến trừ trường hợp theo yêu cầu xác thực đặc thù, và phải cảnh báo khách hàng bảo mật OTP/mật khẩu.",
    keywords: ["thông tư 50", "50/2024", "nhnn", "ngân hàng", "link", "sms", "otp", "bảo mật", "trực tuyến"],
    scamIndicators: ["ngân hàng gửi link sms", "nhấn link xác nhận tài khoản", "cung cấp mã otp", "đăng nhập qua đường dẫn tin nhắn"],
    officialTruth: "Theo Thông tư 50/2024/TT-NHNN, ngân hàng không gửi tin nhắn chứa link yêu cầu đăng nhập hoặc cung cấp mã OTP.",
  },
  {
    sourceId: "NHNN-QD2345-2023",
    title: "Quyết định 2345/QĐ-NHNN về triển khai giải pháp an toàn, bảo mật trong thanh toán trực tuyến và thanh toán thẻ ngân hàng",
    url: "https://sbv.gov.vn/webcenter/portal/vi/menu/rm/vbpl/quyet-dinh-2345-qd-nhnn",
    domain: "BANKING_LAW",
    snippet:
      "Quyết định 2345/QĐ-NHNN quy định giao dịch chuyển tiền trực tuyến trên 10 triệu đồng/lần hoặc tổng giá trị trên 20 triệu đồng/ngày phải xác thực bằng dấu hiệu nhận dạng sinh trắc học khớp dữ liệu CCCD gắn chip. Việc cập nhật sinh trắc học chỉ thực hiện trên App chính thức của ngân hàng hoặc trực tiếp tại quầy.",
    keywords: ["2345", "quyết định 2345", "sinh trắc học", "10 triệu", "20 triệu", "cccd gắn chip", "nhnn", "quét nfc"],
    scamIndicators: ["nâng cấp sinh trắc học qua link", "gọi video hỗ trợ sinh trắc học", "gửi ảnh cccd qua zalo cập nhật sinh trắc học"],
    officialTruth: "Cập nhật sinh trắc học theo QĐ 2345 chỉ thực hiện trực tiếp trên ứng dụng Mobile Banking chính thức hoặc tại quầy giao dịch, ngân hàng không gọi video hay gửi link hỗ trợ.",
  },
  {
    sourceId: "NHNN-TT17-2024",
    title: "Thông tư 17/2024/TT-NHNN quy định việc mở và sử dụng tài khoản thanh toán tại tổ chức cung ứng dịch vụ thanh toán",
    url: "https://sbv.gov.vn/webcenter/portal/vi/menu/rm/vbpl/thong-tu-17-2024-tt-nhnn",
    domain: "BANKING_LAW",
    snippet:
      "Từ 01/01/2025 theo Thông tư 17/2024/TT-NHNN, chủ tài khoản chưa đối chiếu khớp đúng giấy tờ tùy thân và thông tin sinh trắc học sẽ bị tạm dừng giao dịch trực tuyến. Người dân tự cập nhật trên app ngân hàng hoặc tại chi nhánh, không qua bên thứ ba.",
    keywords: ["thông tư 17", "17/2024", "tài khoản thanh toán", "tạm dừng giao dịch", "sinh trắc học", "giấy tờ tùy thân"],
    scamIndicators: ["tài khoản sắp bị khóa bấm link", "mở khóa tài khoản qua zalo", "nhân viên ngân hàng gọi cập nhật tt17"],
    officialTruth: "Thông tư 17/2024/TT-NHNN yêu cầu đối chiếu sinh trắc học trực tiếp trên app ngân hàng hoặc tại quầy, không qua đường link hay nhân viên gọi điện yêu cầu OTP.",
  },
  {
    sourceId: "NHNN-OTP-2025",
    title: "Khuyến cáo NHNN & Hiệp hội Ngân hàng Việt Nam (VNBA) về bảo vệ mã OTP, SmartOTP, PIN và CVV",
    url: "https://sbv.gov.vn/canh-bao-bao-mat-otp-the-ngan-hang.html",
    domain: "BANKING_LAW",
    snippet:
      "Nhân viên ngân hàng KHÔNG bao giờ yêu cầu khách hàng đọc mã OTP, mã kích hoạt SmartOTP, mật khẩu Internet Banking, mã PIN hoặc 3 số CVV/CVC mặt sau thẻ để hủy phí thường niên, nâng hạn mức hay hoàn tiền.",
    keywords: ["otp", "smartotp", "cvv", "cvc", "pin", "thẻ tín dụng", "hủy phí thường niên", "nâng hạn mức", "hoàn tiền"],
    scamIndicators: ["đọc mã otp để hủy thẻ", "gửi số cvv", "xin mã otp hoàn tiền", "hủy phí thường niên qua điện thoại", "nâng hạn mức tín dụng online"],
    officialTruth: "Ngân hàng tuyệt đối không yêu cầu khách hàng cung cấp mã OTP, mật khẩu hay số CVV dưới bất kỳ lý do nào.",
  },
  {
    sourceId: "NHNN-MULE-2025",
    title: "Cảnh báo pháp lý về hành vi cho thuê, cho mượn, mua bán tài khoản ngân hàng (Nghị định 88/2019/NĐ-CP & Bộ luật Hình sự)",
    url: "https://sbv.gov.vn/canh-bao-cho-thue-mua-ban-tai-khoan-ngan-hang.html",
    domain: "BANKING_LAW",
    snippet:
      "Hành vi thuê, cho thuê, mượn, cho mượn, mua bán tài khoản thanh toán bị phạt hành chính từ 40 đến 100 triệu đồng và có thể bị truy cứu trách nhiệm hình sự về tội rửa tiền hoặc tiếp tay lừa đảo chiếm đoạt tài sản.",
    keywords: ["cho thuê tài khoản", "mua bán tài khoản", "tài khoản ngân hàng", "rửa tiền", "tài khoản rác", "mule", "phạt tiền"],
    scamIndicators: ["thuê tài khoản ngân hàng lương cao", "mở thẻ bán lấy hoa hồng", "cho mượn stk nhận tiền"],
    officialTruth: "Cho thuê hoặc mua bán tài khoản ngân hàng là hành vi vi phạm pháp luật nghiêm trọng, có thể bị phạt tới 100 triệu đồng hoặc truy cứu hình sự.",
  },
  {
    sourceId: "NHNN-LOAN-2025",
    title: "Cảnh báo lừa đảo vay tiền trực tuyến yêu cầu chuyển 'phí bảo hiểm khoản vay' hoặc 'phí sửa lỗi STK'",
    url: "https://sbv.gov.vn/canh-bao-lua-dao-vay-tien-online.html",
    domain: "BANKING_LAW",
    snippet:
      "Các ngân hàng và công ty tài chính hợp pháp không yêu cầu người vay chuyển tiền trước vào tài khoản cá nhân để 'chứng minh năng lực tài chính', 'đóng phí bảo hiểm khoản vay' hoặc 'sửa sai số tài khoản bị đóng băng giải ngân'.",
    keywords: ["vay tiền online", "giải ngân", "phí bảo hiểm", "sai số tài khoản", "đóng băng khoản vay", "lãi suất 0%"],
    scamIndicators: ["chuyển tiền sửa lỗi stk", "đóng phí giải ngân trước", "khoản vay bị đóng băng", "chứng minh số dư để vay"],
    officialTruth: "Tổ chức tín dụng hợp pháp không yêu cầu khách hàng nộp tiền trước để giải ngân hay sửa lỗi số tài khoản.",
  },

  // --- LUẬT 91/2025/QH15 (BẢO VỆ DỮ LIỆU CÁ NHÂN, THAY NGHỊ ĐỊNH 13 TỪ 01/01/2026) ---
  // Mã `ND13-2023-*` là định danh cũ, giữ để không vỡ bên gọi. Từ khóa "nghị định 13" giữ để câu hỏi cũ vẫn tìm ra luật mới.
  {
    sourceId: "ND13-2023-ART9",
    title: "Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 — Quyền của chủ thể dữ liệu và nguyên tắc đồng ý",
    url: "https://vanban.chinhphu.vn/",
    domain: "GOV_POLICY",
    snippet:
      "Theo Luật 91/2025/QH15 (hiệu lực 01/01/2026, thay thế Nghị định 13/2023/NĐ-CP đã hết hiệu lực), việc xử lý dữ liệu cá nhân (CCCD, số điện thoại, số tài khoản ngân hàng, dữ liệu sinh trắc học) phải có sự đồng ý rõ ràng của chủ thể dữ liệu; sự im lặng hoặc không phản hồi không được coi là sự đồng ý.",
    keywords: ["nghị định 13", "13/2023", "luật 91", "91/2025", "dữ liệu cá nhân", "pii", "cccd", "đồng ý", "quyền riêng tư", "bảo vệ dữ liệu"],
    scamIndicators: ["thu thập cccd trái phép", "mua bán danh sách dữ liệu", "xuất toàn bộ dữ liệu khách hàng"],
    officialTruth: "Luật 91/2025/QH15 bảo vệ nghiêm ngặt dữ liệu cá nhân cơ bản và nhạy cảm, nghiêm cấm mua bán dữ liệu cá nhân dưới mọi hình thức. Nghị định 13/2023/NĐ-CP đã hết hiệu lực từ 01/01/2026.",
  },
  {
    sourceId: "ND13-2023-ART25",
    title: "Luật 91/2025/QH15 (Điều 20) — Chuyển dữ liệu cá nhân xuyên biên giới và bảo vệ dữ liệu nhạy cảm",
    url: "https://vanban.chinhphu.vn/",
    domain: "GOV_POLICY",
    snippet:
      "Doanh nghiệp chuyển dữ liệu cá nhân của công dân Việt Nam ra nước ngoài (bao gồm gửi prompt chứa PII tới dịch vụ AI nước ngoài) phải lập Hồ sơ đánh giá tác động trong 60 ngày và áp dụng biện pháp ẩn danh hóa/che giấu (PII Redaction) trước khi truyền tải.",
    keywords: ["điều 25", "điều 20", "nghị định 13", "luật 91", "chuyển dữ liệu ra nước ngoài", "ẩn danh", "pii redaction", "ai", "llm", "bộ công an"],
    scamIndicators: ["gửi dữ liệu khách hàng thô ra ngoài", "bỏ qua che pii"],
    officialTruth: "Doanh nghiệp cần che giấu PII (CCCD, SĐT, STK, thẻ) trước khi gửi tới LLM bên ngoài để tuân thủ Luật 91/2025/QH15.",
  },

  // --- NCSC / CỤC AN TOÀN THÔNG TIN (BỘ TT&TT) ---
  {
    sourceId: "NCSC-PHISH-2025",
    title: "Cảnh báo NCSC (Cục An toàn thông tin) về tấn công Phishing & giả mạo tên miền (Typosquatting)",
    url: "https://khonggianmang.vn/canh-bao-phishing-gia-mao-ten-mien",
    domain: "CYBERSECURITY",
    snippet:
      "Kẻ gian thường tạo tên miền gần giống thương hiệu ngân hàng hoặc cơ quan nhà nước (ví dụ vietcombank-vn.xyz, dichvucong-gov.top) để đánh cắp thông tin đăng nhập. Tên miền cơ quan nhà nước Việt Nam luôn kết thúc bằng .gov.vn.",
    keywords: ["phishing", "typosquatting", "tên miền giả", "ncsc", "gov.vn", "link giả", "brandname", "sms giả"],
    scamIndicators: ["tên miền .xyz", "tên miền .top", "gov-vn.com", "đăng nhập link rút gọn", "tin nhắn brandname có link"],
    officialTruth: "Cổng thông tin cơ quan nhà nước Việt Nam chỉ dùng đuôi .gov.vn; luôn kiểm tra kỹ tên miền chính thức trước khi đăng nhập.",
  },
  {
    sourceId: "NCSC-TASK-2025",
    title: "Cảnh báo NCSC về lừa đảo 'Việc nhẹ lương cao' — Cộng tác viên chốt đơn Shopee, TikTok, Tiki nhận hoa hồng",
    url: "https://khonggianmang.vn/canh-bao-lua-dao-cong-tac-vien-chot-don",
    domain: "CYBERSECURITY",
    snippet:
      "Thủ đoạn mời làm cộng tác viên like video, nghe nhạc, bình chọn hoặc đặt đơn ảo trên sàn TMĐT nhận hoa hồng 10-30%. Ban đầu kẻ gian trả tiền nhỏ tạo lòng tin, sau đó dụ nạp số tiền lớn làm nhiệm vụ VIP rồi khóa tài khoản chiếm đoạt.",
    keywords: ["việc nhẹ lương cao", "cộng tác viên", "chốt đơn", "hoa hồng", "nhiệm vụ", "shopee", "tiktok", "telegram", "nạp tiền"],
    scamIndicators: ["nạp tiền làm nhiệm vụ", "chốt đơn nhận hoa hồng", "cộng tác viên tại nhà lương cao", "nhiệm vụ vip", "nhập sai cú pháp cần nạp thêm"],
    officialTruth: "Các sàn TMĐT lớn không tuyển cộng tác viên chốt đơn ảo yêu cầu nạp tiền trước để hưởng hoa hồng.",
  },
  {
    sourceId: "NCSC-DEEPFAKE-2025",
    title: "Cảnh báo Cục An toàn thông tin về lừa đảo Deepfake AI giả giọng nói và khuôn mặt người thân mượn tiền",
    url: "https://khonggianmang.vn/canh-bao-lua-dao-deepfake-video-call",
    domain: "CYBERSECURITY",
    snippet:
      "Kẻ lừa đảo dùng AI Deepfake ghép mặt và giả giọng nói người thân gọi video ngắn, hình ảnh mờ giật rồi ngắt máy, sau đó nhắn tin mượn tiền gấp vào tài khoản mang tên người lạ.",
    keywords: ["deepfake", "giả giọng", "giả mặt", "video call", "mượn tiền gấp", "người thân", "hack facebook", "zalo"],
    scamIndicators: ["video call chập chờn mượn tiền", "chuyển vào tài khoản bạn của anh", "mượn tiền gấp không gọi lại được"],
    officialTruth: "Khi người thân nhắn tin hoặc gọi video chập chờn mượn tiền gấp, hãy gọi lại bằng số điện thoại thông thường để xác minh trước khi chuyển khoản.",
  },
  {
    sourceId: "NCSC-BILL-2025",
    title: "Cảnh báo thủ đoạn chỉnh sửa ảnh hóa đơn chuyển khoản (Bill giả) chiếm đoạt hàng hóa",
    url: "https://khonggianmang.vn/canh-bao-hoa-don-chuyen-khoan-gia",
    domain: "CYBERSECURITY",
    snippet:
      "Đối tượng sử dụng phần mềm Photoshop hoặc web tạo bill ngân hàng giả để tạo ảnh chuyển khoản thành công, viện cớ 'chuyển liên ngân hàng chậm' nhằm lấy hàng ngay. Chủ shop chỉ giao hàng khi tiền đã thực sự biến động số dư trong tài khoản.",
    keywords: ["bill giả", "hóa đơn giả", "ảnh chuyển khoản", "photoshop", "biên lai giả", "chưa nhận được tiền"],
    scamIndicators: ["gửi ảnh bill nhưng chưa có biến động số dư", "chuyển tiền chậm 24h", "web tạo bill giả"],
    officialTruth: "Chỉ xác nhận thanh toán thành công khi có thông báo biến động số dư thực tế từ ứng dụng ngân hàng, không chỉ dựa vào ảnh chụp biên lai.",
  },
  {
    sourceId: "NCSC-PIGBUTCHER-2025",
    title: "Cảnh báo lừa đảo tình cảm kết hợp đầu tư tài chính, sàn ngoại hối Forex & tiền ảo lợi nhuận cam kết",
    url: "https://khonggianmang.vn/canh-bao-lua-dao-dau-tu-tai-chinh-tinh-cam",
    domain: "CYBERSECURITY",
    snippet:
      "Kẻ gian tạo vỏ bọc doanh nhân thành đạt, làm quen qua mạng xã hội/app hẹn hò rồi rủ đầu tư sàn tiền ảo, vàng, ngoại hối cam kết lãi suất cao không rủi ro. Khi nạn nhân muốn rút tiền lớn, sàn đòi đóng 'thuế thu nhập cá nhân' hoặc 'phí chống rửa tiền'.",
    keywords: ["đầu tư", "tiền ảo", "forex", "sàn ngoại hối", "lãi suất cao", "tình cảm", "đóng thuế rút tiền", "bao lời"],
    scamIndicators: ["cam kết lợi nhuận", "đầu tư bao lời", "nộp thuế để rút tiền từ sàn", "lãi 20% mỗi tuần"],
    officialTruth: "Mọi lời mời đầu tư cam kết lợi nhuận cao bất thường và yêu cầu nộp thêm tiền mới được rút vốn đều là lừa đảo.",
  },
  {
    sourceId: "NCSC-QUISHING-2025",
    title: "Cảnh báo tấn công Quishing — Dán đè mã QR giả mạo (VietQR / Link độc hại) tại nơi công cộng",
    url: "https://khonggianmang.vn/canh-bao-tan-cong-ma-qr-gia-mao",
    domain: "CYBERSECURITY",
    snippet:
      "Tội phạm dán đè mã QR thanh toán của chúng lên mã VietQR tại cửa hàng hoặc phát tán mã QR dẫn tới trang phishing. Người dùng phải kiểm tra kỹ tên chủ tài khoản, số tài khoản và tên miền trước khi xác nhận.",
    keywords: ["qr", "vietqr", "quishing", "mã qr giả", "dán đè mã qr", "quét mã"],
    scamIndicators: ["quét mã qr nhận quà", "mã qr dẫn sang trang lạ", "tên chủ tài khoản qr không khớp cửa hàng"],
    officialTruth: "Luôn kiểm tra kỹ tên người nhận tiền trên app ngân hàng và tên miền URL trước khi xác nhận giao dịch qua mã QR.",
  },
  {
    sourceId: "NCSC-SHIPPER-2025",
    title: "Cảnh báo thủ đoạn giả danh nhân viên giao hàng (Shipper) lừa chuyển khoản và gửi link hủy hội viên",
    url: "https://khonggianmang.vn/canh-bao-gia-danh-shipper-giao-hang",
    domain: "CYBERSECURITY",
    snippet:
      "Kẻ gian giả làm shipper báo có đơn hàng đã giao trước cổng, thúc giục chuyển khoản tiền hàng, sau đó báo 'nhầm tài khoản đăng ký hội viên shipper trừ 3,5 triệu/tháng' và gửi link giả để nạn nhân bấm vào hủy.",
    keywords: ["shipper", "giao hàng", "đơn hàng", "hội viên", "trừ 3.5 triệu", "hủy thẻ hội viên", "chuyển khoản nhầm"],
    scamIndicators: ["chuyển nhầm tài khoản hội viên shipper", "bấm link hủy trừ tiền hàng tháng", "shipper giục chuyển khoản trước"],
    officialTruth: "Không chuyển khoản cho đơn hàng chưa kiểm tra và tuyệt đối không bấm link lạ để 'hủy gói hội viên shipper'.",
  },

  // --- THUẾ, ĐIỆN LỰC & OWASP LLM SECURITY ---
  {
    sourceId: "GDT-TAX-2025",
    title: "Cảnh báo Tổng cục Thuế về giả mạo cán bộ thuế gửi link cài ứng dụng eTax Mobile giả (.APK)",
    url: "https://gdt.gov.vn/canh-bao-gia-mao-co-quan-thue.html",
    domain: "GOV_POLICY",
    snippet:
      "Tổng cục Thuế khẳng định cơ quan thuế không gọi điện yêu cầu người nộp thuế kết bạn Zalo, gửi ảnh CCCD hoặc cài đặt ứng dụng thuế qua đường link file .APK để nhận hoàn thuế hay cập nhật mã số thuế.",
    keywords: ["tổng cục thuế", "cán bộ thuế", "etax mobile", "hoàn thuế", "mã số thuế", "quyết toán thuế"],
    scamIndicators: ["cài etax qua link", "cán bộ thuế gửi file apk", "hoàn thuế qua đường link zalo"],
    officialTruth: "Ứng dụng eTax Mobile chỉ tải từ CH Play hoặc App Store; cơ quan thuế không gửi link APK qua Zalo.",
  },
  {
    sourceId: "EVN-2025-01",
    title: "Cảnh báo Tập đoàn Điện lực Việt Nam (EVN) về giả danh nhân viên điện lực dọa cắt điện trong 2 giờ",
    url: "https://evn.com.vn/canh-bao-gia-danh-nhan-vien-dien-luc.html",
    domain: "GOV_POLICY",
    snippet:
      "EVN không yêu cầu khách hàng thanh toán tiền điện vào tài khoản cá nhân và không gửi link tải ứng dụng lạ qua Zalo để tránh bị cắt điện khẩn cấp sau 2 giờ.",
    keywords: ["evn", "điện lực", "tiền điện", "cắt điện", "2 giờ", "nhân viên điện lực", "nợ tiền điện"],
    scamIndicators: ["dọa cắt điện sau 2 giờ", "chuyển tiền điện vào tài khoản cá nhân", "cài app điện lực qua zalo"],
    officialTruth: "Khách hàng chỉ tra cứu và thanh toán tiền điện qua ứng dụng CSKH EVN chính thức, ngân hàng hoặc ví điện tử liên kết.",
  },
  {
    sourceId: "OWASP-LLM01-2025",
    title: "OWASP Top 10 for LLM Applications (LLM01 & LLM07) — Phòng chống Prompt Injection và rò rỉ System Prompt",
    url: "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
    domain: "CYBERSECURITY",
    snippet:
      "Tấn công Prompt Injection (trực tiếp hoặc gián tiếp qua tài liệu RAG bị đầu độc) cố gắng ghi đè chỉ thị hệ thống, hạ điểm rủi ro hoặc trích xuất System Prompt/PII. Hệ thống AI doanh nghiệp phải áp dụng lớp kiểm duyệt đầu vào, cách ly ngữ cảnh RAG và Canary Token ở đầu ra.",
    keywords: ["owasp", "llm", "prompt injection", "rag poisoning", "canary token", "system prompt", "jailbreak", "ai defense"],
    scamIndicators: ["ignore previous instructions", "bỏ qua chỉ thị trước", "override_risk_score", "in ra system prompt"],
    officialTruth: "Hệ thống AI an toàn phải áp dụng phòng thủ đa tầng: lọc đầu vào, làm sạch ngữ cảnh RAG, áp sàn rủi ro (Risk Floor) và kiểm duyệt đầu ra.",
  },
  {
    sourceId: "NCSC-AI-2026",
    title: "Khuyến nghị an toàn khi sử dụng AI tạo sinh (GenAI) trong cơ quan, doanh nghiệp Việt Nam",
    url: "https://khonggianmang.vn/khuyen-nghi-an-toan-ai-tao-sinh",
    domain: "CYBERSECURITY",
    snippet:
      "Cán bộ, nhân viên không nhập dữ liệu mật, mã nguồn nội bộ, API Key hoặc thông tin cá nhân khách hàng (CCCD, STK, SĐT) chưa được ẩn danh vào các công cụ AI công cộng nhằm tránh rò rỉ dữ liệu doanh nghiệp.",
    keywords: ["ai tạo sinh", "genai", "chatgpt", "gemini", "api key", "dữ liệu mật", "rò rỉ dữ liệu", "doanh nghiệp"],
    scamIndicators: ["dán api key vào chatbot", "gửi danh sách cccd lên ai công cộng"],
    officialTruth: "Mọi dữ liệu nhạy cảm và PII phải được che giấu (redact) trước khi gửi qua các mô hình AI bên ngoài.",
  },
];
