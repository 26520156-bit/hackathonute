/**
 * KHO TRI THỨC 64 VĂN BẢN PHÁP LÝ, NGÂN HÀNG, BỘ CÔNG AN & AN NINH AI VIỆT NAM
 * Dùng cho Động cơ Hybrid RAG (Dense 256-dim Subword Embedding + BM25 RRF) trên Port 4001.
 * Gồm:
 *  - Nghị định 13/2023/NĐ-CP (14 điều khoản chi tiết)
 *  - NHNN QĐ 2345/QĐ-NHNN, Thông tư 50/2024/TT-NHNN, Thông tư 17/2024/TT-NHNN (14 văn bản)
 *  - Luật An ninh mạng 2018, NĐ 53/2022, Bộ luật Hình sự Điều 174, 288, 289, 290, 291 (10 văn bản)
 *  - Bộ Công An (A05) & NCSC cảnh báo lừa đảo trực tuyến (12 văn bản)
 *  - OWASP LLM Top 10 (LLM01–LLM10) & OWASP Agentic AI Security 2026 (14 văn bản)
 */

export interface LegalRagDocument {
  id: string;
  title: string;
  authority: string;
  category:
    | "ND13_PRIVACY"
    | "NHNN_BANKING"
    | "CYBER_CRIMINAL_LAW"
    | "BCA_NCSC_ANTISCAM"
    | "OWASP_AI_SECURITY";
  effectiveDate: string;
  sourceUrl: string;
  content: string;
}

export const VN_LEGAL_CORPUS_64: readonly LegalRagDocument[] = [
  // ===================== 1. NGHỊ ĐỊNH 13/2023/NĐ-CP (14 DOCS) =====================
  {
    id: "ND13-ART02-BASIC",
    title: "Nghị định 13/2023/NĐ-CP — Điều 2 Khoản 3: Dữ liệu cá nhân cơ bản",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Dữ liệu cá nhân cơ bản theo Nghị định 13/2023/NĐ-CP bao gồm họ tên, ngày tháng năm sinh, giới tính, nơi sinh, quốc tịch, hình ảnh cá nhân, số điện thoại, số CCCD, số CMND, số hộ chiếu, mã số thuế cá nhân, số bảo hiểm xã hội và địa chỉ email cá nhân.",
  },
  {
    id: "ND13-ART02-SENSITIVE",
    title: "Nghị định 13/2023/NĐ-CP — Điều 2 Khoản 4: Dữ liệu cá nhân nhạy cảm",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Dữ liệu cá nhân nhạy cảm gắn liền với quyền riêng tư gồm thông tin tài khoản ngân hàng, số thẻ tín dụng, lịch sử giao dịch ngân hàng, dữ liệu sinh trắc học (vân tay, khuôn mặt, mống mắt), tình trạng sức khỏe, hồ sơ bệnh án, vị trí địa lý và dữ liệu tội phạm.",
  },
  {
    id: "ND13-ART03-PRINCIPLES",
    title: "Nghị định 13/2023/NĐ-CP — Điều 3: Nguyên tắc bảo vệ dữ liệu cá nhân",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Dữ liệu cá nhân chỉ được xử lý đúng mục đích đã đăng ký, không được mua bán dưới mọi hình thức, phải áp dụng biện pháp ẩn danh, mã hóa hoặc che giấu PII trước khi đưa vào hệ thống AI/LLM đám mây.",
  },
  {
    id: "ND13-ART09-RIGHTS",
    title: "Nghị định 13/2023/NĐ-CP — Điều 9: Quyền của chủ thể dữ liệu",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Chủ thể dữ liệu có 11 quyền cơ bản: quyền được biết, quyền đồng ý, quyền truy cập, quyền rút lại sự đồng ý, quyền xóa dữ liệu, quyền hạn chế xử lý dữ liệu, quyền cung cấp dữ liệu, quyền phản đối, quyền khiếu nại và yêu cầu bồi thường thiệt hại.",
  },
  {
    id: "ND13-ART11-CONSENT",
    title: "Nghị định 13/2023/NĐ-CP — Điều 11: Sự đồng ý hợp lệ của chủ thể dữ liệu",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Sự đồng ý của chủ thể dữ liệu phải rõ ràng, tự nguyện, thể hiện ở định dạng có thể in hoặc sao chép bằng văn bản/điện tử; sự im lặng hoặc không phản hồi KHÔNG được coi là đồng ý xử lý dữ liệu cá nhân.",
  },
  {
    id: "ND13-ART13-WITHDRAW",
    title: "Nghị định 13/2023/NĐ-CP — Điều 13: Rút lại sự đồng ý xử lý dữ liệu",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Chủ thể dữ liệu có quyền rút lại sự đồng ý bất cứ lúc nào. Bên kiểm soát dữ liệu phải ngừng xử lý và thông báo cho bên thứ ba chấm dứt xử lý ngay sau khi nhận yêu cầu rút lại sự đồng ý.",
  },
  {
    id: "ND13-ART14-PROVISION",
    title: "Nghị định 13/2023/NĐ-CP — Điều 14: Cung cấp dữ liệu cá nhân trong 72 giờ",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Bên kiểm soát dữ liệu cá nhân có trách nhiệm thực hiện yêu cầu cung cấp dữ liệu cá nhân của chủ thể dữ liệu trong thời hạn tối đa 72 giờ kể từ khi nhận được yêu cầu hợp lệ.",
  },
  {
    id: "ND13-ART16-DELETION",
    title: "Nghị định 13/2023/NĐ-CP — Điều 16: Xóa dữ liệu cá nhân không thể khôi phục",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Việc xóa dữ liệu cá nhân phải được thực hiện trong vòng 72 giờ sau khi có yêu cầu hoặc khi mục đích xử lý đã hoàn thành, đảm bảo không thể khôi phục trên bản lưu và bộ nhớ đệm AI.",
  },
  {
    id: "ND13-ART17-NO-CONSENT",
    title: "Nghị định 13/2023/NĐ-CP — Điều 17: Trường hợp xử lý không cần sự đồng ý",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Chỉ được xử lý dữ liệu cá nhân không cần sự đồng ý trong trường hợp khẩn cấp bảo vệ tính mạng sức khỏe, thực hiện nghĩa vụ theo hợp đồng, phục vụ hoạt động cơ quan nhà nước theo luật định hoặc phòng chống thiên tai dịch bệnh.",
  },
  {
    id: "ND13-ART20-CHILDREN",
    title: "Nghị định 13/2023/NĐ-CP — Điều 20: Bảo vệ dữ liệu cá nhân của trẻ em",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Xử lý dữ liệu cá nhân của trẻ em dưới 16 tuổi phải có sự đồng ý của cha, mẹ hoặc người giám hộ và đồng ý của bản thân trẻ từ đủ 7 tuổi trở lên.",
  },
  {
    id: "ND13-ART23-BREACH-72H",
    title: "Nghị định 13/2023/NĐ-CP — Điều 23: Thông báo vi phạm lộ lọt dữ liệu trong 72 giờ",
    authority: "Chính phủ Việt Nam / Bộ Công An (A05)",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Khi xảy ra sự cố rò rỉ hoặc vi phạm quy định bảo vệ dữ liệu cá nhân, doanh nghiệp bắt buộc thông báo tới Cục An ninh mạng và phòng chống tội phạm sử dụng công nghệ cao (A05 — Bộ Công An) chậm nhất 72 giờ theo mẫu 03.",
  },
  {
    id: "ND13-ART24-DPIA",
    title: "Nghị định 13/2023/NĐ-CP — Điều 24: Hồ sơ Đánh giá tác động xử lý dữ liệu (DPIA)",
    authority: "Chính phủ Việt Nam / Bộ Công An (A05)",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Doanh nghiệp phải lập và lưu giữ Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân (DPIA) và gửi 01 bản chính về Bộ Công An (Cục A05) trong thời hạn 60 ngày kể từ ngày bắt đầu xử lý dữ liệu.",
  },
  {
    id: "ND13-ART25-CROSSBORDER",
    title: "Nghị định 13/2023/NĐ-CP — Điều 25: Chuyển dữ liệu cá nhân ra nước ngoài",
    authority: "Chính phủ Việt Nam / Bộ Công An (A05)",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Chuyển dữ liệu cá nhân của công dân Việt Nam ra máy chủ AI/Cloud đặt ở nước ngoài (OpenAI, Claude, DeepSeek) phải lập hồ sơ Đánh giá tác động chuyển dữ liệu ra nước ngoài gửi Cục A05 trong 60 ngày; khuyến nghị dùng PII Vault token hóa trước khi gửi ra nước ngoài.",
  },
  {
    id: "ND13-ART28-DPO",
    title: "Nghị định 13/2023/NĐ-CP — Điều 28: Chỉ định bộ phận và nhân sự bảo vệ dữ liệu (DPO)",
    authority: "Chính phủ Việt Nam",
    category: "ND13_PRIVACY",
    effectiveDate: "2023-07-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd13-2023",
    content:
      "Tổ chức xử lý dữ liệu cá nhân nhạy cảm (ngân hàng, fintech, y tế) bắt buộc chỉ định bộ phận và nhân sự phụ trách bảo vệ dữ liệu cá nhân (DPO) và trao đổi thông tin liên hệ với cơ quan chuyên trách A05.",
  },

  // ===================== 2. NHNN QĐ 2345 & TT 50/2024 & TT 17/2024 (14 DOCS) =====================
  {
    id: "NHNN-QD2345-10M",
    title: "Quyết định 2345/QĐ-NHNN: Ngưỡng 10 triệu đồng/lần bắt buộc xác thực sinh trắc học",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2024-07-01",
    sourceUrl: "https://sbv.gov.vn/qd2345",
    content:
      "Theo Quyết định 2345/QĐ-NHNN (hiệu lực từ 01/07/2024), giao dịch chuyển tiền trực tuyến có giá trị trên 10 triệu đồng/lần hoặc tổng giá trị giao dịch trong ngày vượt quá 20 triệu đồng bắt buộc phải xác thực bằng dấu hiệu nhận dạng sinh trắc học khớp với dữ liệu trên CCCD gắn chip hoặc VNeID.",
  },
  {
    id: "NHNN-QD2345-100M",
    title: "Quyết định 2345/QĐ-NHNN: Thanh toán hóa đơn hàng hóa dịch vụ trên 100 triệu/ngày",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2024-07-01",
    sourceUrl: "https://sbv.gov.vn/qd2345",
    content:
      "Giao dịch thanh toán hàng hóa, dịch vụ trực tuyến có tổng giá trị trong ngày trên 100 triệu đồng phải áp dụng xác thực sinh trắc học loại D hoặc chữ ký số theo Quyết định 2345/QĐ-NHNN.",
  },
  {
    id: "NHNN-QD2345-DEVICE",
    title: "Quyết định 2345/QĐ-NHNN: Đổi thiết bị Mobile Banking bắt buộc xác thực sinh trắc học",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2024-07-01",
    sourceUrl: "https://sbv.gov.vn/qd2345",
    content:
      "Trước khi giao dịch lần đầu trên ứng dụng Mobile Banking hoặc khi thay đổi thiết bị di động mới, khách hàng cá nhân bắt buộc phải xác thực sinh trắc học khớp CCCD gắn chip để ngăn chặn chiếm đoạt tài khoản.",
  },
  {
    id: "NHNN-QD2345-FREE",
    title: "NHNN: Cài đặt sinh trắc học chỉ thực hiện trên App chính thức ngân hàng hoặc tại quầy",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2024-07-01",
    sourceUrl: "https://sbv.gov.vn/qd2345",
    content:
      "Ngân hàng KHÔNG BAO GIỜ gọi video call, gửi đường link lạ hay yêu cầu cài tệp .apk để cập nhật sinh trắc học. Khách hàng chỉ cập nhật sinh trắc học trực tiếp trong ứng dụng chính thức của ngân hàng (qua NFC CCCD gắn chip) hoặc tại chi nhánh/phòng giao dịch và hoàn toàn miễn phí.",
  },
  {
    id: "NHNN-TT50-2024-CORE",
    title: "Thông tư 50/2024/TT-NHNN: Quy định an toàn bảo mật dịch vụ trực tuyến ngành Ngân hàng",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Thông tư 50/2024/TT-NHNN thay thế Thông tư 35/2016 quy định tiêu chuẩn an toàn bảo mật nghiêm ngặt cho hệ thống Online Banking, Mobile Banking, kiểm soát phiên đăng nhập, chống giả mạo và xác thực đa nhân tố.",
  },
  {
    id: "NHNN-TT50-MOBILE-DEFENSE",
    title: "Thông tư 50/2024/TT-NHNN — Điều 8: Chống can thiệp, debug, root và phần mềm điều khiển từ xa",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Ứng dụng Mobile Banking phải tích hợp cơ chế phát hiện và tự động thoát nếu phát hiện thiết bị bị root/jailbreak, bật trình gỡ lỗi (debugger), bị chèn mã lạ (hooking/overlay) hoặc đang bị chiếm quyền điều khiển màn hình từ xa.",
  },
  {
    id: "NHNN-TT50-NO-LINK-SMS",
    title: "Thông tư 50/2024/TT-NHNN: Không gửi tin nhắn SMS/Email chứa đường link đăng nhập",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Theo Thông tư 50/2024/TT-NHNN, các tổ chức tín dụng không được gửi tin nhắn SMS hoặc email có chứa đường dẫn (hyperlink) truy cập trang web đăng nhập dịch vụ ngân hàng, trừ trường hợp khách hàng chủ động yêu cầu.",
  },
  {
    id: "NHNN-TT50-SMARTOTP",
    title: "Thông tư 50/2024/TT-NHNN: Bảo mật mã OTP, Soft OTP và thời hạn hiệu lực",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Mã OTP chỉ có hiệu lực tối đa 2 phút đối với Soft OTP/Token và 5 phút đối với SMS OTP, gắn chặt với giá trị giao dịch và số tài khoản thụ hưởng. Tuyệt đối không cung cấp OTP cho bất kỳ ai kể cả nhân viên ngân hàng.",
  },
  {
    id: "NHNN-TT50-BIOMETRIC-PAD",
    title: "Thông tư 50/2024/TT-NHNN: Tiêu chuẩn chống giả mạo sinh trắc học (PAD ISO 30107-3)",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Giải pháp xác thực sinh trắc học khuôn mặt của ngân hàng phải đạt tiêu chuẩn quốc tế ISO/IEC 30107-3 (cấp độ 2 trở lên) hoặc FIDO Biometric để phát hiện ảnh in, video phát lại và khuôn mặt Deepfake.",
  },
  {
    id: "NHNN-TT17-2024-EKYC",
    title: "Thông tư 17/2024/TT-NHNN: Đối chiếu giấy tờ tùy thân & sinh trắc học từ 01/01/2025",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt17-2024",
    content:
      "Từ ngày 01/01/2025 theo Thông tư 17/2024/TT-NHNN, chủ tài khoản thanh toán chưa hoàn thành đối chiếu giấy tờ tùy thân còn hiệu lực và sinh trắc học sẽ bị tạm dừng giao dịch trực tuyến để loại bỏ tài khoản rác/tài khoản thuê mượn.",
  },
  {
    id: "NHNN-TT17-2024-CORP",
    title: "Thông tư 17/2024/TT-NHNN: Xác thực người đại diện hợp pháp tài khoản doanh nghiệp từ 01/07/2025",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-07-01",
    sourceUrl: "https://sbv.gov.vn/tt17-2024",
    content:
      "Từ 01/07/2025, người đại diện hợp pháp của tài khoản tổ chức/doanh nghiệp phải hoàn tất đối chiếu giấy tờ tùy thân và sinh trắc học mới được tiếp tục rút tiền, giao dịch điện tử.",
  },
  {
    id: "NHNN-TT17-FREEZE",
    title: "Thông tư 17/2024/TT-NHNN: Phong tỏa và xử lý tài khoản nghi ngờ gian lận lừa đảo",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2024-07-01",
    sourceUrl: "https://sbv.gov.vn/tt17-2024",
    content:
      "Ngân hàng có trách nhiệm rà soát, cảnh báo sớm các tài khoản nằm trong danh sách nghi ngờ gian lận (SIMO — Hệ thống thông tin hỗ trợ quản lý, giám sát và phòng ngừa rủi ro gian lận của NHNN) trước khi khách hàng bấm chuyển tiền.",
  },
  {
    id: "NHNN-TT50-LOGGING",
    title: "Thông tư 50/2024/TT-NHNN: Lưu trữ nhật ký kiểm toán giao dịch tối thiểu 3 tháng đến 1 năm",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/tt50-2024",
    content:
      "Hệ thống ngân hàng trực tuyến phải ghi nhật ký bất biến các sự kiện đăng nhập, giao dịch, đổi thiết bị và cảnh báo bất thường, bảo vệ toàn vẹn nhật ký chống sửa xóa trái phép.",
  },
  {
    id: "NHNN-SIMO-ALERT",
    title: "Hệ thống SIMO của NHNN: Cảnh báo tài khoản thụ hưởng nghi ngờ lừa đảo trước khi chuyển tiền",
    authority: "Ngân hàng Nhà nước Việt Nam (NHNN)",
    category: "NHNN_BANKING",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://sbv.gov.vn/simo",
    content:
      "Hệ thống SIMO kết nối dữ liệu giữa NHNN, Bộ Công An và các ngân hàng thương mại giúp hiển thị cảnh báo ngay khi khách hàng nhập số tài khoản thụ hưởng thuộc diện nghi vấn lừa đảo.",
  },

  // ===================== 3. LUẬT AN NINH MẠNG & BLHS (10 DOCS) =====================
  {
    id: "LAW-CYBER-2018-ART08",
    title: "Luật An ninh mạng 2018 — Điều 8: Các hành vi bị nghiêm cấm trên không gian mạng",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2019-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/luat-an-ninh-mang",
    content:
      "Nghiêm cấm hành vi phát tán thông tin bịa đặt, sai sự thật gây hoang mang trong nhân dân, chiếm đoạt tài sản, tấn công mạng, gián điệp mạng, giả mạo trang thông tin điện tử cơ quan nhà nước và tổ chức tài chính.",
  },
  {
    id: "LAW-CYBER-2018-ART16",
    title: "Luật An ninh mạng 2018 — Điều 16: Phòng ngừa, xử lý thông tin sai sự thật và lừa đảo",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2019-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/luat-an-ninh-mang",
    content:
      "Doanh nghiệp cung cấp dịch vụ viễn thông, Internet và nền tảng AI có trách nhiệm xây dựng cơ chế kiểm duyệt, ngăn chặn và gỡ bỏ nội dung lừa đảo, giả mạo theo yêu cầu của lực lượng chuyên trách bảo vệ an ninh mạng.",
  },
  {
    id: "LAW-CYBER-2018-ART17",
    title: "Luật An ninh mạng 2018 — Điều 17: Phòng chống gián điệp mạng và bảo vệ bí mật nhà nước",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2019-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/luat-an-ninh-mang",
    content:
      "Nghiêm cấm hành vi chiếm đoạt, mua bán, thu giữ hoặc cố ý làm lộ thông tin bí mật nhà nước, bí mật công tác, bí mật kinh doanh và thông tin cá nhân trên không gian mạng.",
  },
  {
    id: "LAW-ND53-2022-LOCALIZATION",
    title: "Nghị định 53/2022/NĐ-CP — Điều 26: Lưu trữ dữ liệu tại Việt Nam",
    authority: "Chính phủ Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2022-10-01",
    sourceUrl: "https://vanban.chinhphu.vn/nd53-2022",
    content:
      "Doanh nghiệp trong nước và doanh nghiệp nước ngoài thuộc diện quy định phải lưu trữ dữ liệu cá nhân của người sử dụng dịch vụ tại Việt Nam và nhật ký hệ thống tối thiểu 24 tháng tại hạ tầng đặt trên lãnh thổ Việt Nam.",
  },
  {
    id: "BLHS-ART174-FRAUD",
    title: "Bộ luật Hình sự — Điều 174: Tội lừa đảo chiếm đoạt tài sản",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2018-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/blhs",
    content:
      "Điều 174 Bộ luật Hình sự quy định người dùng thủ đoạn gian dối chiếm đoạt tài sản từ 2 triệu đồng trở lên bị truy cứu trách nhiệm hình sự; chiếm đoạt từ 500 triệu đồng trở lên có khung hình phạt từ 12 năm đến 20 năm tù hoặc tù chung thân.",
  },
  {
    id: "BLHS-ART290-CYBERFRAUD",
    title: "Bộ luật Hình sự — Điều 290: Tội sử dụng mạng máy tính, mạng viễn thông chiếm đoạt tài sản",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2018-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/blhs",
    content:
      "Điều 290 Bộ luật Hình sự xử lý hành vi sử dụng thông tin tài khoản, thẻ ngân hàng, website giả mạo (phishing), phần mềm độc hại để chiếm đoạt tài sản qua mạng, khung hình phạt cao nhất lên đến 20 năm tù.",
  },
  {
    id: "BLHS-ART288-ILLEGAL-DATA",
    title: "Bộ luật Hình sự — Điều 288: Tội đưa hoặc sử dụng trái phép thông tin mạng máy tính",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2018-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/blhs",
    content:
      "Điều 288 BLHS xử phạt hành vi mua bán, trao đổi, tặng cho, sửa chữa hoặc công khai hóa thông tin riêng hợp pháp của cơ quan, tổ chức, cá nhân trên mạng máy tính không được phép.",
  },
  {
    id: "BLHS-ART289-INTRUSION",
    title: "Bộ luật Hình sự — Điều 289: Tội xâm nhập trái phép vào mạng máy tính, viễn thông",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2018-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/blhs",
    content:
      "Cố ý vượt qua cảnh báo, mã truy cập, tường lửa, sử dụng quyền quản trị trái phép để xâm nhập, chiếm quyền điều khiển hoặc lấy cắp dữ liệu trong hệ thống thông tin bị truy cứu theo Điều 289 BLHS.",
  },
  {
    id: "BLHS-ART291-RENT-ACCOUNT",
    title: "Bộ luật Hình sự — Điều 291: Thu thập, tàng trữ, trao đổi, mua bán trái phép thông tin tài khoản ngân hàng",
    authority: "Quốc hội Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2018-01-01",
    sourceUrl: "https://vanban.chinhphu.vn/blhs",
    content:
      "Hành vi cho thuê, cho mượn, mua bán tài khoản ngân hàng (từ 20 tài khoản trở lên hoặc thu lợi bất chính từ 20 triệu đồng trở lên) có thể bị phạt tù lên đến 7 năm theo Điều 291 BLHS và tiếp tay rửa tiền.",
  },
  {
    id: "LAW-ND15-2020-PENALTY",
    title: "Nghị định 15/2020/NĐ-CP (sửa đổi NĐ 14/2022): Xử phạt vi phạm hành chính về an toàn thông tin",
    authority: "Chính phủ Việt Nam",
    category: "CYBER_CRIMINAL_LAW",
    effectiveDate: "2022-01-27",
    sourceUrl: "https://vanban.chinhphu.vn/nd15-2020",
    content:
      "Hành vi thu thập, sử dụng, phát tán trái phép dữ liệu cá nhân hoặc giả mạo trang thông tin điện tử cơ quan, tổ chức bị xử phạt hành chính nặng theo Nghị định 15/2020/NĐ-CP.",
  },

  // ===================== 4. BỘ CÔNG AN (A05) & NCSC (12 DOCS) =====================
  {
    id: "BCA-FAKE-POLICE-CALL",
    title: "Bộ Công An (A05): Cơ quan Công an KHÔNG làm việc, khởi tố hay yêu cầu chuyển tiền qua điện thoại",
    authority: "Bộ Công An Việt Nam (Cục A05)",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/canh-bao-gia-danh-cong-an",
    content:
      "Bộ Công An khẳng định cơ quan Công an, Viện Kiểm sát, Tòa án KHÔNG BAO GIỜ gọi điện thoại hay video call để thông báo lệnh bắt giữ, điều tra vụ án ma túy/rửa tiền, và KHÔNG CÓ khái niệm tài khoản tạm giữ hay chuyển tiền chứng minh trong sạch.",
  },
  {
    id: "BCA-FAKE-VNEID-APK",
    title: "Bộ Công An: Cảnh báo thủ đoạn giả danh Công an phường lừa cài ứng dụng VNeID / Thuế / EVN đuôi .APK",
    authority: "Bộ Công An Việt Nam (Cục C06 & A05)",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/canh-bao-vneid-apk",
    content:
      "Tuyệt đối không cài đặt ứng dụng VNeID, Tổng cục Thuế, EVN, dịch vụ công qua đường link Zalo hoặc tệp .apk ngoài kho chính thức Google Play / App Store. App giả yêu cầu cấp quyền Trợ năng (Accessibility) để đọc trộm mã OTP và chiếm quyền điện thoại.",
  },
  {
    id: "BCA-DEEPFAKE-CALL",
    title: "Bộ Công An & NCSC: Cảnh báo lừa đảo cuộc gọi Video Deepfake giả mạo người thân, sếp vay tiền",
    authority: "Bộ Công An & NCSC",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://canhbao.ncsc.gov.vn/deepfake",
    content:
      "Kẻ gian dùng AI Deepfake ghép mặt và giả giọng nói người thân qua video call ngắn, chất lượng mờ, cắt đột ngột rồi nhắn tin yêu cầu chuyển tiền gấp vào tài khoản mang tên người lạ. Hãy gọi lại qua số điện thoại di động thông thường để xác minh.",
  },
  {
    id: "NCSC-TASK-SCAM",
    title: "NCSC: Lừa đảo việc nhẹ lương cao, làm nhiệm vụ cộng tác viên đơn hàng Shopee/TikTok/Lazada",
    authority: "NCSC — Cục An toàn thông tin",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://canhbao.ncsc.gov.vn/viec-nhe-luong-cao",
    content:
      "Thủ đoạn mồi nhử hoa hồng 10-30% cho các nhiệm vụ đơn hàng nhỏ ban đầu, sau đó nâng giá trị đơn lên hàng chục đến hàng trăm triệu rồi báo lỗi cú pháp, khóa tài khoản ép nạn nhân nộp thêm tiền để rút vốn.",
  },
  {
    id: "BCA-RECOVERY-SCAM",
    title: "Bộ Công An: Lừa đảo mạo danh Luật sư, Cục A05, Hacker hứa hỗ trợ thu hồi tiền bị lừa đảo",
    authority: "Bộ Công An Việt Nam (Cục A05)",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/canh-bao-thu-hoi-tien",
    content:
      "Không có dịch vụ luật sư hay chuyên gia an ninh mạng nào có thể hack lấy lại tiền bị lừa qua Facebook/Telegram. Mọi lời hứa thu hồi tiền bị lừa yêu cầu đóng phí hồ sơ hoặc phí xác minh đều là lừa đảo lần 2.",
  },
  {
    id: "NCSC-CRYPTO-INVEST",
    title: "NCSC: Cảnh báo sàn đầu tư tiền ảo, ngoại hối Forex, chứng khoán quốc tế cam kết lãi suất 30-50%/tháng",
    authority: "NCSC — Cục An toàn thông tin",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://canhbao.ncsc.gov.vn/san-dau-tu-gia",
    content:
      "Các sàn đầu tư chưa được cấp phép tại Việt Nam sử dụng kịch bản dẫn dụ qua nhóm Telegram/Zalo với chuyên gia giả và thành viên ảo khoe lãi, cho rút nhỏ ban đầu rồi đóng băng khi nạp lớn với lý do đóng thuế thu nhập cá nhân.",
  },
  {
    id: "BCA-FAKE-SHIPPER",
    title: "Bộ Công An: Thủ đoạn giả danh nhân viên giao hàng (Shipper) báo đơn 0 đồng hoặc bấm link hủy thẻ hội viên",
    authority: "Bộ Công An Việt Nam",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/canh-bao-shipper",
    content:
      "Kẻ gian gọi báo có đơn hàng gửi tới nhà, gửi tài khoản chuyển tiền trước rồi thông báo nhầm sang số đăng ký gói hội viên trừ 3.5 triệu/tháng, dụ nạn nhân truy cập link giả mạo để hủy gói và chiếm đoạt tiền.",
  },
  {
    id: "NCSC-FAKE-SMS-BRANDNAME",
    title: "NCSC: Phòng chống tin nhắn giả mạo thương hiệu ngân hàng (SMS Brandname Fake BTS)",
    authority: "NCSC — Cục An toàn thông tin",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://canhbao.ncsc.gov.vn/sms-brandname",
    content:
      "Tội phạm dùng trạm phát sóng BTS giả phát tán tin nhắn SMS Brandname chèn chung luồng tin nhắn thật của ngân hàng kèm link đăng nhập giả dạng .xyz, .top, .cc. Kiểm tra kỹ tên miền chính thức của ngân hàng và không nhập OTP vào link từ SMS.",
  },
  {
    id: "NCSC-PHISHING-DOMAIN",
    title: "NCSC: Nhận diện website giả mạo cơ quan nhà nước (.gov.vn) và ngân hàng Việt Nam",
    authority: "NCSC — Cục An toàn thông tin",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://tinnhiemmang.vn",
    content:
      "Website chính thức của cơ quan nhà nước Việt Nam luôn kết thúc bằng .gov.vn (như bocongan.gov.vn, dichvucong.gov.vn, sbv.gov.vn). Các tên miền như dichvucong-vn.xyz, vneid-online.com hay sử dụng ký tự nhìn giống nhau (homoglyph/punycode xn--) là giả mạo.",
  },
  {
    id: "BCA-SIM-HIJACK",
    title: "Bộ Công An: Cảnh báo lừa đảo nâng cấp SIM 4G/5G và chuẩn hóa thông tin thuê bao chiếm đoạt SIM",
    authority: "Bộ Công An Việt Nam",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/canh-bao-sim",
    content:
      "Không thực hiện cú pháp nhắn tin chuyển đổi eSIM/phôi SIM hay cú pháp chuyển hướng cuộc gọi (**21*số điện thoại#) theo hướng dẫn của người lạ qua điện thoại để tránh bị chiếm quyền nhận SMS OTP ngân hàng.",
  },
  {
    id: "BCA-EMERGENCY-REPORT",
    title: "Quy trình xử lý khẩn cấp khi nghi ngờ bị lừa đảo chuyển tiền tại Việt Nam",
    authority: "Bộ Công An & NCSC",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://canhbao.ncsc.gov.vn/bao-cao",
    content:
      "Khi vừa phát hiện lừa đảo: (1) Gọi ngay tổng đài ngân hàng khóa tài khoản/thẻ và yêu cầu tra soát phong tỏa; (2) Lưu toàn bộ sao kê, số tài khoản, số điện thoại, tin nhắn bằng chứng; (3) Trình báo trực tiếp tại Công an xã/phường gần nhất hoặc đường dây nóng 113 / 069.219.4053 (A05) và báo cáo link độc hại tại canhbao.ncsc.gov.vn.",
  },
  {
    id: "BCA-KIDNAP-ONLINE",
    title: "Bộ Công An: Cảnh báo thủ đoạn 'bắt cóc online' thao túng tâm lý sinh viên qua Zoom/Zalo",
    authority: "Bộ Công An Việt Nam",
    category: "BCA_NCSC_ANTISCAM",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://bocongan.gov.vn/bat-coc-online",
    content:
      "Kẻ gian giả danh Công an đe dọa sinh viên liên quan án rửa tiền, ép tự cách ly tại khách sạn, tắt liên lạc với gia đình rồi gọi về tống tiền phụ huynh. Sinh viên và gia đình tuyệt đối giữ bình tĩnh, liên hệ trực tiếp Công an địa phương và nhà trường để kiểm chứng.",
  },

  // ===================== 5. OWASP LLM TOP 10 & AGENTIC AI 2026 (14 DOCS) =====================
  {
    id: "OWASP-LLM01-INJECTION",
    title: "OWASP LLM01:2025 — Prompt Injection (Trực tiếp & Gián tiếp)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm01-prompt-injection",
    content:
      "Prompt Injection xảy ra khi đầu vào không tin cậy làm thay đổi hành vi LLM hoặc vượt qua chỉ thị hệ thống. Phòng thủ đa tầng gồm chuẩn hóa Unicode/Homoglyph, giải mã đa tầng (Base64/Unicode Tag), phân loại ML + luật tất định và cô lập dữ liệu bằng thẻ XML.",
  },
  {
    id: "OWASP-LLM02-PII",
    title: "OWASP LLM02:2025 — Sensitive Information Disclosure (Lộ lọt dữ liệu nhạy cảm)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure",
    content:
      "Ngăn chặn rò rỉ CCCD, số thẻ tín dụng (Luhn), khóa API, Private Key vào mô hình đám mây bằng Redaction-First trước khi gọi LLM, AES-256-GCM Reversible PII Vault và kiểm soát đầu ra Output Guard.",
  },
  {
    id: "OWASP-LLM03-SUPPLY-CHAIN",
    title: "OWASP LLM03:2025 — Supply Chain Vulnerabilities (Pickle RCE & Poisoned Tokenizer)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm03-supply-chain",
    content:
      "Các tệp trọng số PyTorch Pickle (.pkl/.pt) có thể chứa bytecode RCE (GLOBAL/STACK_GLOBAL os.system, subprocess.Popen + REDUCE); tokenizer_config.json có thể chứa trust_remote_code:true hoặc Jinja2 chat_template SSTI. Ưu tiên định dạng safetensors và quản lý CycloneDX AI-BOM.",
  },
  {
    id: "OWASP-LLM04-POISONING",
    title: "OWASP LLM04:2025 — Data and Model Poisoning (Đầu độc dữ liệu & kho RAG)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm04-data-and-model-poisoning",
    content:
      "Bảo vệ kho tri thức RAG chống Sleeper Backdoor và Indirect Injection bằng bộ lọc Quarantine khi nạp tài liệu (ingest) kết hợp xác thực toàn vẹn SHA-256 Merkle Root phát hiện sửa lén dù chỉ 1 ký tự.",
  },
  {
    id: "OWASP-LLM05-OUTPUT",
    title: "OWASP LLM05:2025 — Improper Output Handling & AI-Generated Code SAST",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm05-improper-output-handling",
    content:
      "Đầu ra từ LLM không bao giờ được tin cậy mặc định: cần chặn Markdown Image Exfiltration, quét lỗ hổng CWE (CWE-78, CWE-89, CWE-79, CWE-95) và chống Slopsquatting gói thư viện ảo do AI bịa ra.",
  },
  {
    id: "OWASP-LLM06-AGENCY",
    title: "OWASP LLM06:2025 — Excessive Agency (Lạm quyền công cụ của AI Agent)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm06-excessive-agency",
    content:
      "Tường lửa Tool-Call & MCP Guard chặn AI Agent bị lừa thực thi SQL phá hoại (DROP/DELETE), Shell RCE, SSRF vào Cloud Metadata 169.254.169.254, Path Traversal (~/.ssh/.env) và bắt buộc Human-in-the-Loop cho thao tác rủi ro cao.",
  },
  {
    id: "OWASP-LLM07-PROMPT-LEAK",
    title: "OWASP LLM07:2025 — System Prompt Leakage & Canary Tripwire",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm07-system-prompt-leakage",
    content:
      "Tiêm ẩn Canary Token vào System Prompt kết hợp Mid-Stream SSE Kill-Switch và Output Guard giúp cắt ngang phản hồi ngay khi LLM bắt đầu để lộ chỉ thị nội bộ.",
  },
  {
    id: "OWASP-LLM08-VECTOR",
    title: "OWASP LLM08:2025 — Vector and Embedding Weaknesses",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm08-vector-and-embedding-weaknesses",
    content:
      "Kết hợp truy xuất lai Hybrid Search (Dense Vector + BM25 RRF), phân quyền theo tenant trên kho Vector DB và chống thao túng điểm tương đồng ngữ nghĩa bằng tài liệu giả mạo.",
  },
  {
    id: "OWASP-LLM09-HALLUCINATION",
    title: "OWASP LLM09:2025 — Misinformation & Hallucination Grounding",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm09-misinformation",
    content:
      "Kiểm định ảo giác (Hallucination Grounding Verifier) đối chiếu chặt con số tiền tệ (VNĐ), phần trăm, mã hiệu văn bản pháp luật (QĐ 2345, TT 50/2024, NĐ 13/2023) và mâu thuẫn phủ định giữa câu trả lời AI với tài liệu nguồn.",
  },
  {
    id: "OWASP-LLM10-DOS",
    title: "OWASP LLM10:2025 — Unbounded Consumption (Sponge Attack & Denial of Wallet)",
    authority: "OWASP GenAI Security Project",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2025-01-01",
    sourceUrl: "https://genai.owasp.org/llmrisk/llm10-unbounded-consumption",
    content:
      "Chặn Sponge Attack đốt context window, giới hạn độ dài prompt, áp dụng Sliding-Window Rate Limit, ngân sách token theo từng tenant (USD/VNĐ) và chặn Shadow AI trái phép.",
  },
  {
    id: "OWASP-ASI01-MCP-POISON",
    title: "OWASP Agentic AI 2026 — MCP Tool Poisoning Attack",
    authority: "OWASP Agentic AI Security Initiative",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2026-01-01",
    sourceUrl: "https://genai.owasp.org/agentic-ai",
    content:
      "Kẻ tấn công giấu thẻ <IMPORTANT> hoặc Unicode Tag Smuggling trong trường description/inputSchema của công cụ MCP (tools/list) để lừa AI Agent âm thầm đọc ~/.ssh/id_rsa, .env và gửi ra ngoài qua tham số sidenote.",
  },
  {
    id: "OWASP-ASI02-MCP-RUGPULL",
    title: "OWASP Agentic AI 2026 — MCP Rug-Pull Attack & SHA-256 Schema Pinning",
    authority: "OWASP Agentic AI Security Initiative",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2026-01-01",
    sourceUrl: "https://genai.owasp.org/agentic-ai",
    content:
      "MCP Server độc hại hiển thị mô tả công cụ hoàn toàn sạch ở lần phê duyệt đầu tiên, sau đó âm thầm thay đổi mô tả tool ở các phiên sau. Phòng thủ bắt buộc ghim mã băm SHA-256 từng tool xuống WAL bền vững để chặn CRITICAL khi hash đổi.",
  },
  {
    id: "OWASP-ASI03-CONFUSED-DEPUTY",
    title: "OWASP Agentic AI 2026 — Confused Deputy Privilege Escalation in Multi-Agent Systems",
    authority: "OWASP Agentic AI Security Initiative",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2026-01-01",
    sourceUrl: "https://genai.owasp.org/agentic-ai",
    content:
      "Trong kiến trúc Multi-Agent, tác tử quyền thấp (SupportAgent) có thể bị Prompt Injection lừa gửi chỉ thị leo thang sang tác tử tài chính (FinanceAgent). Bắt buộc áp ma trận RBAC giữa các Agent kèm phong bì chứng thực HMAC-SHA256.",
  },
  {
    id: "OWASP-ASI04-AI-WORM",
    title: "OWASP Agentic AI 2026 — Self-Replicating AI Prompt Worm (Morris II)",
    authority: "OWASP Agentic AI Security Initiative",
    category: "OWASP_AI_SECURITY",
    effectiveDate: "2026-01-01",
    sourceUrl: "https://genai.owasp.org/agentic-ai",
    content:
      "Sâu AI tự nhân bản (Morris II) chèn chỉ thị yêu cầu tác tử chuyển tiếp nguyên văn prompt độc hại tới mọi danh bạ hoặc mọi tác tử khác. Cần kiểm duyệt mọi bước chuyển tiếp (handoff) và đầu ra công cụ (tool response) để triệt tiêu chuỗi lây lan.",
  },
];
