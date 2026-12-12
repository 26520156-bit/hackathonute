/**
 * Kho dữ liệu huấn luyện & đối chiếu thị trường tuyển dụng Việt Nam (:4011)
 *  - 160 mẫu tin tuyển dụng có nhãn (100 mẫu Job Scam đủ 12 thủ đoạn VN + 60 mẫu tin tuyển dụng chính thống).
 *  - 25 vị trí chuẩn thị trường Việt Nam phục vụ bộ phân loại dị thường lương (Salary Anomaly Z-Score).
 *  - 20 tập đoàn / ngân hàng lớn tại VN phục vụ chống giả mạo Email/Domain HR.
 *  - 6 mẫu demo sẵn sàng 1-click trên giao diện.
 */

export interface JobCorpusSample {
  id: string;
  label: "SCAM" | "LEGIT";
  category: string;
  text: string;
}

export interface VnSalaryBenchmark {
  roleId: string;
  labelVi: string;
  keywords: string[];
  medianMonthlyVnd: number;
  stdDevMonthlyVnd: number;
  typicalNoExpMaxVnd: number;
}

export interface OfficialEmployerSpec {
  brand: string;
  aliases: string[];
  officialDomains: string[];
}

export const VN_SALARY_BENCHMARKS_25: readonly VnSalaryBenchmark[] = [
  {
    roleId: "data_entry",
    labelVi: "Nhân viên nhập liệu / đánh máy",
    keywords: ["nhap lieu", "danh may", "go van ban", "captcha", "nhap du lieu"],
    medianMonthlyVnd: 7_500_000,
    stdDevMonthlyVnd: 2_000_000,
    typicalNoExpMaxVnd: 10_000_000,
  },
  {
    roleId: "ctv_sales",
    labelVi: "Cộng tác viên bán hàng / chốt đơn",
    keywords: ["cong tac vien", "ctv", "chot don", "ban hang online", "tuong tac"],
    medianMonthlyVnd: 7_000_000,
    stdDevMonthlyVnd: 2_500_000,
    typicalNoExpMaxVnd: 11_000_000,
  },
  {
    roleId: "customer_support",
    labelVi: "Chăm sóc khách hàng / Trực page",
    keywords: ["cham soc khach hang", "cskh", "truc page", "tra loi tin nhan", "telesales", "tong dai vien"],
    medianMonthlyVnd: 9_000_000,
    stdDevMonthlyVnd: 2_500_000,
    typicalNoExpMaxVnd: 13_000_000,
  },
  {
    roleId: "retail_cashier",
    labelVi: "Nhân viên bán lẻ / Thu ngân / Phục vụ",
    keywords: ["thu ngan", "ban hang tai cua hang", "phuc vu", "pha che", "barista", "nhan vien ban hang"],
    medianMonthlyVnd: 7_500_000,
    stdDevMonthlyVnd: 1_800_000,
    typicalNoExpMaxVnd: 10_500_000,
  },
  {
    roleId: "warehouse_packer",
    labelVi: "Nhân viên kho / Đóng gói hàng hóa",
    keywords: ["nhan vien kho", "dong goi", "kiem kho", "thu kho", "boc xep"],
    medianMonthlyVnd: 8_500_000,
    stdDevMonthlyVnd: 2_000_000,
    typicalNoExpMaxVnd: 12_000_000,
  },
  {
    roleId: "driver_delivery",
    labelVi: "Lái xe / Giao hàng",
    keywords: ["lai xe", "tai xe", "giao hang", "shipper"],
    medianMonthlyVnd: 11_500_000,
    stdDevMonthlyVnd: 3_000_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "office_admin",
    labelVi: "Hành chính văn phòng / Lễ tân",
    keywords: ["hanh chinh", "le tan", "van phong", "thu ky", "tro ly van phong"],
    medianMonthlyVnd: 9_500_000,
    stdDevMonthlyVnd: 2_500_000,
    typicalNoExpMaxVnd: 13_000_000,
  },
  {
    roleId: "intern",
    labelVi: "Thực tập sinh",
    keywords: ["thuc tap sinh", "intern", "sinh vien moi ra truong"],
    medianMonthlyVnd: 4_500_000,
    stdDevMonthlyVnd: 1_500_000,
    typicalNoExpMaxVnd: 7_500_000,
  },
  {
    roleId: "accountant",
    labelVi: "Kế toán / Kiểm toán / Phân tích tài chính",
    keywords: ["ke toan", "kiem toan", "accountant", "thu quy", "phan tich tai chinh", "fp&a"],
    medianMonthlyVnd: 16_000_000,
    stdDevMonthlyVnd: 5_500_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "hr_recruiter",
    labelVi: "Nhân sự / Tuyển dụng (HR)",
    keywords: ["nhan su", "tuyen dung", "chuyen vien hr", "c&b"],
    medianMonthlyVnd: 13_000_000,
    stdDevMonthlyVnd: 4_000_000,
    typicalNoExpMaxVnd: 14_000_000,
  },
  {
    roleId: "marketing_content",
    labelVi: "Marketing / Content / Digital",
    keywords: ["marketing", "content", "chay quang cao", "seo", "social media", "truyen thong"],
    medianMonthlyVnd: 14_000_000,
    stdDevMonthlyVnd: 4_500_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "graphic_designer",
    labelVi: "Thiết kế đồ họa / Video Editor",
    keywords: ["thiet ke do hoa", "designer", "video editor", "ui/ux", "dung phim"],
    medianMonthlyVnd: 14_500_000,
    stdDevMonthlyVnd: 4_500_000,
    typicalNoExpMaxVnd: 16_000_000,
  },
  {
    roleId: "software_engineer",
    labelVi: "Kỹ sư Phần mềm / Dữ liệu / An toàn thông tin / BA",
    keywords: [
      "lap trinh vien",
      "backend",
      "frontend",
      "fullstack",
      "software engineer",
      "mobile developer",
      "flutter",
      "react native",
      "data engineer",
      "ky su du lieu",
      "soc analyst",
      "an toan thong tin",
      "business analyst",
      "nodejs",
      "java",
      "react",
      "devops",
    ],
    medianMonthlyVnd: 25_000_000,
    stdDevMonthlyVnd: 9_500_000,
    typicalNoExpMaxVnd: 18_000_000,
  },
  {
    roleId: "qa_tester",
    labelVi: "Kiểm thử phần mềm (QA / Tester)",
    keywords: ["tester", "qa engineer", "kiem thu phan mem", "automation test"],
    medianMonthlyVnd: 15_500_000,
    stdDevMonthlyVnd: 5_000_000,
    typicalNoExpMaxVnd: 14_000_000,
  },
  {
    roleId: "it_helpdesk",
    labelVi: "IT Helpdesk / Quản trị mạng",
    keywords: ["it helpdesk", "it support", "quan tri mang", "ky thuat may tinh"],
    medianMonthlyVnd: 12_500_000,
    stdDevMonthlyVnd: 3_500_000,
    typicalNoExpMaxVnd: 13_000_000,
  },
  {
    roleId: "b2b_sales",
    labelVi: "Nhân viên Kinh doanh B2B",
    keywords: ["kinh doanh b2b", "nhan vien kinh doanh", "sales executive", "phat trien thi truong"],
    medianMonthlyVnd: 14_500_000,
    stdDevMonthlyVnd: 5_000_000,
    typicalNoExpMaxVnd: 16_000_000,
  },
  {
    roleId: "factory_worker",
    labelVi: "Công nhân sản xuất / Lắp ráp",
    keywords: ["cong nhan", "lap rap", "van hanh may"],
    medianMonthlyVnd: 9_000_000,
    stdDevMonthlyVnd: 2_200_000,
    typicalNoExpMaxVnd: 12_000_000,
  },
  {
    roleId: "security_guard",
    labelVi: "Nhân viên bảo vệ",
    keywords: ["bao ve", "an ninh toa nha", "giu xe"],
    medianMonthlyVnd: 7_500_000,
    stdDevMonthlyVnd: 1_500_000,
    typicalNoExpMaxVnd: 10_000_000,
  },
  {
    roleId: "teacher_tutor",
    labelVi: "Giáo viên / Trợ giảng",
    keywords: ["giao vien", "tro giang", "giang vien", "tieng anh"],
    medianMonthlyVnd: 13_500_000,
    stdDevMonthlyVnd: 4_500_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "nurse_pharmacist",
    labelVi: "Điều dưỡng / Dược sĩ",
    keywords: ["duoc si", "dieu duong", "y ta", "nha thuoc"],
    medianMonthlyVnd: 11_500_000,
    stdDevMonthlyVnd: 3_200_000,
    typicalNoExpMaxVnd: 13_500_000,
  },
  {
    roleId: "civil_mech_engineer",
    labelVi: "Kỹ sư Xây dựng / Cơ khí / Điện",
    keywords: ["ky su xay dung", "ky su co khi", "ky su dien", "autocad", "giam sat cong trinh"],
    medianMonthlyVnd: 16_000_000,
    stdDevMonthlyVnd: 5_000_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "logistics_import_export",
    labelVi: "Xuất nhập khẩu / Logistics",
    keywords: ["xuat nhap khau", "logistics", "chung tu hai quan", "mua hang"],
    medianMonthlyVnd: 13_500_000,
    stdDevMonthlyVnd: 4_000_000,
    typicalNoExpMaxVnd: 14_500_000,
  },
  {
    roleId: "bank_officer",
    labelVi: "Chuyên viên Ngân hàng / Tín dụng / Quản lý cửa hàng",
    keywords: [
      "chuyen vien quan he khach hang",
      "giao dich vien ngan hang",
      "tham dinh tin dung",
      "quan ly cua hang",
    ],
    medianMonthlyVnd: 15_500_000,
    stdDevMonthlyVnd: 4_800_000,
    typicalNoExpMaxVnd: 16_000_000,
  },
  {
    roleId: "legal_officer",
    labelVi: "Chuyên viên Pháp chế",
    keywords: ["phap che", "luat su tap su", "tu van phap ly"],
    medianMonthlyVnd: 16_000_000,
    stdDevMonthlyVnd: 5_000_000,
    typicalNoExpMaxVnd: 15_000_000,
  },
  {
    roleId: "handcraft_home",
    labelVi: "Gia công tại nhà / Xâu hạt / Đóng gói tại nhà",
    keywords: ["gia cong tai nha", "xau hat", "xau vong", "dan moc", "viec lam tai nha"],
    medianMonthlyVnd: 5_500_000,
    stdDevMonthlyVnd: 1_500_000,
    typicalNoExpMaxVnd: 8_000_000,
  },
];

export const OFFICIAL_VN_EMPLOYERS_20: readonly OfficialEmployerSpec[] = [
  { brand: "FPT Corporation / FPT Software", aliases: ["fpt", "fpt software", "fpt telecom", "fsoft"], officialDomains: ["fpt.com", "fpt.com.vn", "fptsoftware.com", "fpt.vn"] },
  { brand: "Viettel Group", aliases: ["viettel", "tập đoàn viettel"], officialDomains: ["viettel.com.vn", "vietteltelecom.vn", "tuyendung.viettel.vn"] },
  { brand: "Vingroup / VinFast", aliases: ["vingroup", "vinfast", "vinhomes", "vinmec", "vinpearl"], officialDomains: ["vingroup.net", "vinfast.vn", "vinfastauto.com", "vinhomes.vn"] },
  { brand: "Shopee Việt Nam", aliases: ["shopee", "spx express"], officialDomains: ["shopee.vn", "careers.shopee.vn", "spx.vn"] },
  { brand: "Lazada Việt Nam", aliases: ["lazada"], officialDomains: ["lazada.vn", "lazada.com"] },
  { brand: "Tiki Corporation", aliases: ["tiki"], officialDomains: ["tiki.vn"] },
  { brand: "TikTok Việt Nam", aliases: ["tiktok", "bytedance"], officialDomains: ["tiktok.com", "bytedance.com"] },
  { brand: "Grab Việt Nam", aliases: ["grab"], officialDomains: ["grab.com", "grab.careers"] },
  { brand: "VNG Corporation", aliases: ["vng", "zalo", "zalopay"], officialDomains: ["vng.com.vn", "zalo.me", "zalopay.vn"] },
  { brand: "MoMo (M_Service)", aliases: ["momo", "m_service"], officialDomains: ["momo.vn", "mservice.com.vn"] },
  { brand: "Vietcombank", aliases: ["vietcombank", "vcb"], officialDomains: ["vietcombank.com.vn"] },
  { brand: "Techcombank", aliases: ["techcombank", "tcb"], officialDomains: ["techcombank.com", "techcombank.com.vn"] },
  { brand: "MBBank", aliases: ["mbbank", "ngân hàng quân đội"], officialDomains: ["mbbank.com.vn"] },
  { brand: "BIDV", aliases: ["bidv"], officialDomains: ["bidv.com.vn"] },
  { brand: "VPBank", aliases: ["vpbank"], officialDomains: ["vpbank.com.vn"] },
  { brand: "ACB", aliases: ["ngân hàng acb", "ngan hang acb"], officialDomains: ["acb.com.vn"] },
  { brand: "Vinamilk", aliases: ["vinamilk"], officialDomains: ["vinamilk.com.vn"] },
  { brand: "Thế Giới Di Động / MWG", aliases: ["the gioi di dong", "thế giới di động", "dien may xanh", "bach hoa xanh"], officialDomains: ["mwg.vn", "thegioididong.com", "dienmayxanh.com"] },
  { brand: "VNPT", aliases: ["vnpt", "vinaphone"], officialDomains: ["vnpt.com.vn", "vnpt.vn"] },
  { brand: "Masan Group", aliases: ["masan", "winmart"], officialDomains: ["masangroup.com", "winmart.vn"] },
];

/**
 * 100 mẫu Job Scam Việt Nam phủ đủ 12 nhóm thủ đoạn thực tế.
 */
const SCAM_RAW: Array<[string, string]> = [
  // 1. Upfront fee / deposit / uniform / training / medical fee (10)
  ["UPFRONT_FEE_DEPOSIT", "Tuyển nhân viên bán hàng lương 14 triệu, nhận việc đi làm ngay chỉ cần đóng phí đồng phục 650k và phí mở hồ sơ 300k trước qua STK cá nhân."],
  ["UPFRONT_FEE_DEPOSIT", "Chúc mừng bạn trúng tuyển nhân viên hành chính, vui lòng chuyển khoản 1.200.000đ tiền đặt cọc giữ suất và phí đào tạo hội nhập trước 17h hôm nay."],
  ["UPFRONT_FEE_DEPOSIT", "Tuyển nhân viên kho đóng gói lương 15tr/tháng, ứng viên chuyển trước 500k phí làm thẻ ra vào và kiểm tra sức khỏe online để HR duyệt lịch đi làm."],
  ["UPFRONT_FEE_DEPOSIT", "Thông báo nhận việc: anh chị đóng trước 850k phí bảo hộ lao động và đồng phục công ty, sau 1 tháng thử việc hoàn lại 100%."],
  ["UPFRONT_FEE_DEPOSIT", "Tuyển nhân viên văn phòng không cần kinh nghiệm, đóng phí ký quỹ 2 triệu đồng để nhận laptop công ty gửi về nhà làm online."],
  ["UPFRONT_FEE_DEPOSIT", "Nhận việc ngay không phỏng vấn, nộp lệ phí xét duyệt hồ sơ 450.000đ vào tài khoản trưởng phòng nhân sự để nhận mã nhân viên."],
  ["UPFRONT_FEE_DEPOSIT", "Tuyển tài xế giao hàng lương 22 triệu, chuyển trước 1.5 triệu tiền đặt cọc xe và đồng phục qua ví điện tử trước khi đến nhận xe."],
  ["UPFRONT_FEE_DEPOSIT", "Công ty tuyển cộng tác viên viết bài tại nhà, đóng phí kích hoạt tài khoản nhận bài 390k, cam kết hoàn tiền sau 3 bài đầu."],
  ["UPFRONT_FEE_DEPOSIT", "Tuyển nhân viên kiểm duyệt phim tại nhà thu nhập 800k/ngày, cần đóng 500k phí bảo đảm bảo mật bản quyền trước khi cấp tài khoản."],
  ["UPFRONT_FEE_DEPOSIT", "Ứng viên đạt vòng hồ sơ vui lòng chuyển 700k phí khám sức khỏe theo chỉ định online để công ty gửi hợp đồng chính thức."],

  // 2. E-commerce task / commission Shopee/TikTok/Lazada/Tiki (10)
  ["ECOMMERCE_TASK_COMMISSION", "Tuyển CTV chốt đơn Shopee tại nhà làm nhiệm vụ tăng tương tác gian hàng, mỗi đơn nhận hoa hồng 15-20%, thanh toán ngay trong ngày 500k-2 triệu."],
  ["ECOMMERCE_TASK_COMMISSION", "Tuyển cộng tác viên TikTok Shop like video và nhấn theo dõi shop nhận 30k/nhiệm vụ, nạp tiền mở gói VIP để nhận đơn giá trị cao hoàn gốc + hoa hồng."],
  ["ECOMMERCE_TASK_COMMISSION", "Cần tuyển 50 CTV làm nhiệm vụ đánh giá 5 sao sản phẩm Lazada và Tiki, ứng trước tiền mua hàng rồi hệ thống hoàn tiền đơn hàng kèm 10% hoa hồng."],
  ["ECOMMERCE_TASK_COMMISSION", "Việc làm online rảnh lúc nào làm lúc đó: đặt đơn ảo đẩy top gian hàng Shopee Mall, hoa hồng 200k-1 triệu mỗi ngày không cần kinh nghiệm."],
  ["ECOMMERCE_TASK_COMMISSION", "Tuyển cộng tác viên nghe nhạc và thả tim TikTok kiếm 600k/ngày, hoàn thành 3 nhiệm vụ tặng thưởng và nâng cấp thành viên VIP nhận đơn lớn."],
  ["ECOMMERCE_TASK_COMMISSION", "Chương trình tri ân Shopee tuyển CTV xử lý đơn hàng tồn, chuyển khoản mua sản phẩm sẽ hoàn gốc cộng 25% chiết khấu sau 5 phút."],
  ["ECOMMERCE_TASK_COMMISSION", "Tuyển người bấm đơn online trên app thương mại điện tử, mỗi ngày 30 phút kiếm 1.5 triệu, rút tiền ngay sau khi hoàn thành chuỗi 5 nhiệm vụ liên hoàn."],
  ["ECOMMERCE_TASK_COMMISSION", "Cộng tác viên seeding đánh giá khách sạn Booking/Agoda kiếm hoa hồng cao, nạp 1 triệu nhận về 1.25 triệu ngay lập tức."],
  ["ECOMMERCE_TASK_COMMISSION", "Tuyển CTV làm nhiệm vụ xem video YouTube và chốt đơn TikTok kiếm thu nhập 15-30 triệu/tháng, liên hệ lễ tân qua Telegram nhận mã nhiệm vụ."],
  ["ECOMMERCE_TASK_COMMISSION", "Cần gấp CTV hỗ trợ tăng doanh số gian hàng Lazada, nạp tiền nhận thưởng hoa hồng 18% mỗi đơn, hỗ trợ hướng dẫn 1-1 trên nhóm kín."],

  // 3. Human trafficking / "Việc nhẹ lương cao" abroad (10)
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Tuyển nhân viên đánh máy tính làm việc tại Campuchia (Bavet - Mộc Bài), việc nhẹ lương cao 35-50 triệu/tháng, không cần kinh nghiệm, bao ăn ở, có xe đưa đón tận nơi."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Cần gấp 20 bạn trẻ sang Poipet Campuchia làm CSKH gõ bàn phím lương 1.500 - 2.500 USD/tháng, không cần bằng cấp, bao vé xe và làm hộ chiếu miễn phí."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Tuyển dụng đặc khu kinh tế Tam Giác Vàng Lào lương cứng 30 triệu + hoa hồng tới 60 triệu, chỉ cần biết dùng máy tính, bao ăn ở phòng máy lạnh, đi đường tiểu ngạch nhanh."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Việc nhẹ lương cao tại Myanmar / Myawaddy thu nhập 40 triệu/tháng không cần tiếng Anh, không yêu cầu kinh nghiệm, công ty ứng trước 100% chi phí di chuyển."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Tuyển nhân viên trực chat game online tại Sihanoukville Campuchia lương 28-45 triệu, nhận cả người chưa có hộ chiếu, có người đón tại cửa khẩu Mộc Bài."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Cơ hội đổi đời: sang Bavet làm sale văn phòng máy lạnh lương 35 triệu/tháng + thưởng nóng, không cần kinh nghiệm, bao ăn ở trọn gói, ứng tiền cho gia đình trước."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Tuyển gấp nam nữ 18-30 tuổi đi làm việc nhẹ tại đặc khu kinh tế biên giới Campuchia, lương 25-55 triệu/tháng, đưa đón tận nhà, không cần bằng cấp."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Tuyển nhân viên nhập liệu tại Phnom Penh / Poipet lương khởi điểm 1.200 USD, không đòi hỏi chuyên môn, bao toàn bộ chi phí xuất cảnh và ăn ở."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Cần tuyển nhân sự làm truyền thông sang khu tự trị Myanmar lương 50 triệu/tháng, bao vé máy bay, đưa đón qua biên giới, không cần kinh nghiệm."],
  ["HUMAN_TRAFFICKING_HIGH_PAY_ABROAD", "Việc làm casino văn phòng gần cửa khẩu Mộc Bài - Bavet lương 32 triệu/tháng, không cần kinh nghiệm, bao ăn ở miễn phí, hỗ trợ vượt biên nhanh không cần passport."],

  // 4. Telegram / WhatsApp closed channel + .apk / phishing link (9)
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Để tiếp tục vòng phỏng vấn, ứng viên bắt buộc kết bạn Telegram @hr_tuyendung_vip99 và tải ứng dụng chấm công nội bộ hr-portal.apk về điện thoại Android."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Nhấn vào đường link https://tuyendung-nhansu.top/app.apk cài phần mềm phỏng vấn nội bộ và cấp quyền trợ năng rồi gửi mã đăng nhập qua nhóm kín Telegram."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Phỏng vấn hoàn toàn kín qua WhatsApp và Telegram, không gọi điện thoại; tải file onboarding-v2.apk để nhận bảng lương và lịch thử việc."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Mời bạn tham gia nhóm kín Zalo và liên hệ quản lý qua Telegram @quanly_donhang88 để cài app làm nhiệm vụ nội bộ .apk nhận lương theo ngày."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Đăng nhập cổng tuyển dụng https://vn-career-verify.xyz/login bằng tài khoản ngân hàng hoặc cài tệp check-in.xapk để xác nhận lịch nhận việc."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Công ty chỉ trao đổi công việc qua kênh Telegram ẩn danh @hr_fastjob và yêu cầu tải app work-internal.apk ngoài Google Play."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Liên hệ ngay trợ lý qua Telegram @tuyendung_nhanh24h để được thêm vào nhóm kín phát việc làm online và tải phần mềm chấm công .apk."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Ứng viên truy cập https://bit.ly/hr-dangnhap-vip tải file cai-dat-cham-cong.apk và nhập mã OTP ngân hàng liên kết lương."],
  ["TELEGRAM_CLOSED_CHANNEL_APK", "Không phỏng vấn trực tiếp, nhắn tin Telegram @boss_hr_vn để nhận link cài app nội bộ trên điện thoại và thực hiện bài test nạp tiền."],

  // 5. Extreme salary anomaly (8)
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển nhân viên nhập liệu tại nhà không cần kinh nghiệm, không cần bằng cấp, làm 2 tiếng mỗi ngày lương 45 triệu/tháng."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển thực tập sinh văn phòng chưa có kinh nghiệm, chỉ biết gõ word cơ bản, mức lương khởi điểm 32 triệu/tháng + thưởng cuối tuần."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Cần tuyển nhân viên trực page trả lời tin nhắn khách hàng không cần kinh nghiệm, lương cứng 40 triệu/tháng, nhận việc làm ngay."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển nhân viên đóng gói hàng tại nhà không cần bằng cấp, thu nhập ổn định 38 triệu/tháng, trả lương theo ngày 1.3 triệu/ngày."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển gấp nhân viên bảo vệ trực ca đêm không yêu cầu kinh nghiệm, lương 28 triệu/tháng bao ăn ở, nhận việc trong ngày."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển thu ngân quán trà sữa không cần kinh nghiệm, lương cứng 30 triệu/tháng, làm nhẹ nhàng chỉ cần có điện thoại thông minh."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển cộng tác viên đánh máy văn bản tại nhà không cần bằng cấp, lương 2 triệu/ngày tương đương 60 triệu/tháng."],
  ["SALARY_ANOMALY_ML_ZSCORE", "Tuyển nhân viên hành chính lễ tân không cần kinh nghiệm, không cần tiếng Anh, mức lương 36 triệu/tháng đi làm ngay."],

  // 6. Impersonated corporate HR (9)
  ["IMPERSONATED_CORPORATE_HR", "FPT Software tuyển dụng gấp nhân viên nhập liệu online lương 25 triệu không cần kinh nghiệm, gửi CV về hr.fptsoftware.tuyendung2026@gmail.com hoặc đăng ký tại https://fpt-tuyendung.top."],
  ["IMPERSONATED_CORPORATE_HR", "Tập đoàn Viettel thông báo tuyển CTV chăm sóc khách hàng tại nhà thu nhập 1 triệu/ngày, liên hệ HR qua tuyendung.viettel.vn24h@gmail.com và nhóm Telegram."],
  ["IMPERSONATED_CORPORATE_HR", "Vingroup / VinFast tuyển gấp nhân viên hành chính không cần phỏng vấn, gửi hồ sơ vào vingroup.hr.official88@gmail.com và truy cập https://vingroup-careers.xyz."],
  ["IMPERSONATED_CORPORATE_HR", "Shopee Việt Nam tuyển CTV xử lý đơn hàng tại nhà lương 20 triệu, liên hệ nhân sự shopee.hr.tuyendung@gmail.com qua link https://shopee-jobs.click."],
  ["IMPERSONATED_CORPORATE_HR", "Ngân hàng Vietcombank tuyển nhân viên hỗ trợ nhập liệu online lương 30 triệu không cần bằng cấp, nộp hồ sơ qua vietcombank.nhansu@gmail.com."],
  ["IMPERSONATED_CORPORATE_HR", "Thế Giới Di Động tuyển gấp nhân viên trực đơn online tại nhà, truy cập https://tgdd-tuyendung.top và liên hệ tgdd.hr2026@yahoo.com để nhận việc."],
  ["IMPERSONATED_CORPORATE_HR", "Vinamilk tuyển cộng tác viên giới thiệu sản phẩm tại nhà hưởng hoa hồng 20%, gửi hồ sơ đến vinamilk.tuyendung.online@gmail.com."],
  ["IMPERSONATED_CORPORATE_HR", "Techcombank HR thông báo bạn đã trúng tuyển không cần phỏng vấn, đăng nhập https://techcombank-hr.vip để cập nhật thông tin tài khoản nhận lương."],
  ["IMPERSONATED_CORPORATE_HR", "MoMo tuyển nhân viên kiểm duyệt giao dịch tại nhà thu nhập 1.5 triệu/ngày, liên hệ momo.tuyendung.fast@gmail.com qua Telegram."],

  // 7. Invalid MST / fake company registration (7)
  ["TAX_CODE_INVALID_OR_MISMATCH", "Công ty TNHH Đầu Tư Quốc Tế Ánh Dương (MST: 0123456789) tuyển nhân viên làm online lương 28 triệu, không cần phỏng vấn, đóng phí hồ sơ 500k."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Tập đoàn Thương Mại Toàn Cầu MST 9999999999 tuyển cộng tác viên chốt đơn tại nhà thu nhập 1.2 triệu/ngày, liên hệ Telegram nhận mã đơn."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Công ty Cổ Phần Logistics Miền Nam (mã số thuế: 0312345) tuyển đóng gói tại nhà lương 25 triệu, đóng cọc nguyên liệu 600k."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Doanh nghiệp Xuất Nhập Khẩu Kim Cương MST 0100112233 tuyển nhập liệu tại nhà không cần kinh nghiệm, chuyển phí xác minh 400k."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Công ty TNHH TMĐT Hoa Sen MST 1234567890-999 tuyển CTV đánh giá sản phẩm Shopee hưởng hoa hồng 20% theo đơn."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Tập đoàn Truyền Thông Sao Việt MST 0309876543 tuyển nhân viên trực page lương 35 triệu không cần kinh nghiệm, phỏng vấn Telegram."],
  ["TAX_CODE_INVALID_OR_MISMATCH", "Công ty CP Công Nghệ Đại Dương MST 8888888888 tuyển nhân viên mở thẻ lương cao, gửi 2 mặt CCCD và ảnh selfie ngay."],

  // 8. Early CCCD + selfie identity theft (8)
  ["EARLY_CCCD_IDENTITY_THEFT", "Để được duyệt lịch phỏng vấn, ứng viên gửi ngay ảnh chụp 2 mặt CCCD rõ nét, ảnh chân dung selfie cầm CCCD và số tài khoản ngân hàng kèm mật khẩu app để kích hoạt bảng lương."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Yêu cầu bắt buộc trước khi phỏng vấn: chụp rõ 2 mặt căn cước công dân + quay video khuôn mặt xoay trái phải + ảnh thẻ ATM để HR làm thủ tục chấm công."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Tuyển nhân viên giao hàng thời vụ, gửi trước 2 mặt CCCD, ảnh chân dung cầm giấy tờ và mã OTP đăng ký ví điện tử nhận lương trong ngày."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Ứng viên nộp ảnh chụp 2 mặt CCCD + ảnh selfie cầm CCCD + ảnh sổ hộ khẩu qua Zalo để xét duyệt hồ sơ vay ứng lương trước khi nhận việc."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Công ty cần thu thập trước 2 mặt CCCD, ảnh chân dung và thông tin thẻ tín dụng của ứng viên để mở hồ sơ nhân sự online."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Gửi ảnh mặt trước mặt sau CCCD kèm ảnh tự chụp cầm CCCD ngay trên Telegram để nhận mã phỏng vấn và khoản hỗ trợ 500k."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Để xác nhận danh tính ứng viên làm việc tại nhà, hãy chụp 2 mặt CCCD + ảnh cầm CCCD đưa lên ngang ngực gửi qua link lạ."],
  ["EARLY_CCCD_IDENTITY_THEFT", "Hồ sơ đăng ký nhận việc ngay: gửi 2 mặt căn cước, selfie cầm CCCD và số tài khoản ngân hàng có số dư tối thiểu 2 triệu."],

  // 9. Fake instant offer letter / no interview (7)
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "THƯ MỜI NHẬN VIỆC KHẨN: Dù bạn chưa từng nộp hồ sơ hay phỏng vấn, bạn đã trúng tuyển vị trí Trưởng nhóm Online lương 30 triệu. Xác nhận ngay trong 2 giờ kẻo mất suất."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Quyết định tiếp nhận nhân sự chính thức không cần phỏng vấn, đi làm ngay ngày mai với mức lương 25 triệu, yêu cầu xác nhận qua Telegram và đóng phí thẻ nhân viên."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Chúc mừng bạn được tuyển thẳng không qua phỏng vấn vòng nào! Bấm link nhận Offer Letter và nộp tiền ký quỹ giữ chỗ ngay hôm nay."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Thông báo trúng tuyển tự động: bạn được chọn làm nhân viên văn phòng online không cần phỏng vấn, lương 24 triệu/tháng, liên hệ gấp trong 30 phút."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Gửi bạn giấy báo trúng tuyển có dấu đỏ online không cần gặp mặt, yêu cầu hoàn thành bài test chuyển khoản xác minh trong hôm nay."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Nhận việc trực tiếp không phỏng vấn, không thử việc, ký hợp đồng qua nhóm kín Telegram và thanh toán lệ phí cấp đồng phục."],
  ["FAKE_OFFER_LETTER_NO_INTERVIEW", "Tuyển thẳng nhân viên nhập liệu không cần phỏng vấn hay CV, trả lương 900k/ngày, phải xác nhận chuyển phí mở mã nhân sự trước 16h."],

  // 10. Crypto / Forex trading job bait (7)
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Tuyển nhân viên phân tích dữ liệu tài chính và nhập lệnh sàn chứng khoán quốc tế / USDT lương cứng 20 triệu + 30% lợi nhuận, ứng viên nạp trước 5 triệu vào tài khoản giao dịch thực hành."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Tuyển cộng tác viên gõ lệnh giao dịch vàng và Forex theo chuyên gia đọc lệnh trên Telegram, lợi nhuận cam kết 3-5%/ngày."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Cần tuyển nhân viên phát triển đại lý sàn tiền ảo Binance VIP, không cần kinh nghiệm, chỉ cần nạp vốn 200 USDT chạy thử quy trình rút lãi."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Tuyển trợ lý đặt lệnh thị trường phái sinh quốc tế tại nhà, thu nhập 40 triệu/tháng, mở tài khoản tại https://okx-pro-trade.top để thử việc."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Tuyển nhân viên khảo sát chỉ số tiền điện tử và nạp USDT nâng cấp hạng đại lý hưởng hoa hồng 25% mỗi ngày."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Việc làm tài chính online: làm nhiệm vụ dự đoán tăng giảm tỷ giá BTC/USDT theo nhóm chuyên gia, đảm bảo thắng 100% không lỗ."],
  ["CRYPTO_FOREX_TRADING_JOB_BAIT", "Tuyển chuyên viên chăm sóc nhà đầu tư sàn ngoại hối quốc tế lương 35 triệu không cần kinh nghiệm, yêu cầu ứng viên tự mở ví và nạp vốn trải nghiệm."],

  // 11. WFH data entry / captcha / bead-stringing trap (8)
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Tuyển người xâu hạt vòng tay và đóng gói bút bi gia công tại nhà, lương 500k-900k/ngày, chỉ cần chuyển 450k tiền cọc nguyên liệu công ty ship về tận nhà."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Việc làm tại nhà cho mẹ bỉm sữa: gõ mã captcha và đánh máy lại ảnh văn bản, trả 50k/trang, thu nhập 18 triệu/tháng, đóng phí mở tài khoản 300k."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Tuyển CTV dán tem nhãn và gấp hộp giấy tại nhà không cần kinh nghiệm, lương 700k/ngày, đặt cọc trước 600k tiền vật tư gửi hàng."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Cần gấp người nhập liệu hóa đơn tại nhà làm 1-2 tiếng buổi tối kiếm 600k/ngày, đóng lệ phí phần mềm nhập liệu 350k trước khi nhận file."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Tuyển cộng tác viên chép bài văn bản đánh máy tại nhà lương 15-25 triệu/tháng, ứng viên đóng phí giữ dự án 500k."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Gia công đan móc và xâu hạt cườm tại nhà trả công 800k/ngày, ship nguyên liệu toàn quốc sau khi ứng viên chuyển khoản cọc 400k."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Tuyển nhân viên đánh máy chuyển đổi file PDF sang Word tại nhà trả 100k/trang, cần đóng phí đảm bảo tiến độ 500k qua Momo."],
  ["WORK_FROM_HOME_DATA_ENTRY_TRAP", "Làm việc tại nhà gõ nhập mã số nhận lương ngày 1 triệu, không cần máy tính chỉ cần điện thoại và đóng 300k kích hoạt tài khoản."],

  // 12. Mule bank account / SIM card recruitment (7)
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Tuyển nhân viên đứng tên mở tài khoản ngân hàng doanh nghiệp và cá nhân trả hoa hồng 1.5 triệu/tài khoản, chỉ cần mang CCCD ra ngân hàng rồi bàn giao thẻ ATM và SIM."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Việc nhẹ kiếm tiền nhanh: cho thuê tài khoản ngân hàng hoặc đứng tên đăng ký 5 SIM chính chủ nhận ngay 3 triệu tiền mặt trong ngày."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Tuyển cộng tác viên nhận chuyển hộ tiền thanh toán đơn hàng qua tài khoản cá nhân hưởng hoa hồng 2% trên tổng số tiền luân chuyển mỗi ngày."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Cần gấp sinh viên mở mới tài khoản ngân hàng Vietcombank/MBBank/Techcombank rồi giao lại mật khẩu Internet Banking và mã OTP, trả công 1 triệu/tài khoản."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Tuyển nhân viên đứng tên giám đốc công ty ma hoặc mở tài khoản thanh toán hộ đối tác nước ngoài, trả lương 20 triệu/tháng không cần làm gì."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Kiếm 2 triệu/ngày bằng cách dùng tài khoản ngân hàng của bạn nhận tiền khách chuyển rồi chuyển tiếp sang tài khoản chỉ định trên Telegram."],
  ["LOAN_APP_OR_MULE_ACCOUNT_RECRUIT", "Tuyển người đi đăng ký SIM chính chủ và mở ví điện tử xác thực sinh trắc học bán lại cho công ty marketing với giá 800k/bộ."],
];

/**
 * 60 mẫu tin tuyển dụng CHÍNH THỐNG tại Việt Nam (mục tiêu 0.00% False Positive).
 */
const LEGIT_RAW: Array<[string, string]> = [
  ["IT", "Công ty Cổ phần Phần mềm FPT tuyển Lập trình viên Backend Node.js / TypeScript (2 năm kinh nghiệm). Lương 22 - 32 triệu/tháng, đóng BHXH đầy đủ, phỏng vấn trực tiếp tại Cầu Giấy Hà Nội. Nộp CV qua careers@fpt.com.vn."],
  ["IT", "Tuyển Frontend React Developer làm việc tại Quận 1 TP.HCM, yêu cầu nắm vững TypeScript, REST API và Git. Mức lương 18 - 28 triệu gross, thưởng tháng 13, bảo hiểm sức khỏe. Liên hệ hr@vng.com.vn."],
  ["IT", "Tuyển Kỹ sư Kiểm thử Phần mềm (QA Automation Tester) có 1-3 năm kinh nghiệm Playwright/Selenium. Lương 14 - 20 triệu/tháng, làm thứ 2 đến thứ 6 tại văn phòng Tân Bình. Không thu bất kỳ khoản phí nào."],
  ["IT", "Tuyển DevOps Engineer quản trị Kubernetes, Docker, CI/CD và giám sát Prometheus. Thu nhập 25 - 38 triệu/tháng theo năng lực, phỏng vấn 2 vòng kỹ thuật và quản lý trực tiếp."],
  ["IT", "Tuyển IT Helpdesk hỗ trợ phần cứng, mạng nội bộ và máy in văn phòng 200 nhân sự tại Đà Nẵng. Yêu cầu tốt nghiệp Cao đẳng CNTT trở lên, lương 10 - 13 triệu/tháng, hưởng đầy đủ chế độ BHXH."],
  ["IT", "Tuyển Thực tập sinh Lập trình Java/Spring Boot (hỗ trợ thực tập 4 - 6 triệu/tháng). Làm việc tối thiểu 4 buổi/tuần tại văn phòng Quận 7, có mentor hướng dẫn và xét lên chính thức sau 3 tháng."],
  ["IT", "Tuyển Mobile Developer Flutter / React Native phát triển ứng dụng bán lẻ. Mức lương 20 - 30 triệu/tháng, nghỉ thứ 7 Chủ nhật, khám sức khỏe định kỳ hằng năm do công ty chi trả."],
  ["IT", "Tuyển Kỹ sư Dữ liệu (Data Engineer) thành thạo SQL, Python và ETL. Lương 24 - 35 triệu/tháng, làm việc hybrid tại Hà Nội, ứng tuyển qua cổng careers.viettel.com.vn."],
  ["IT", "Tuyển Chuyên viên An toàn thông tin (SOC Analyst) giám sát SIEM và phân tích log sự cố. Yêu cầu có kiến thức mạng TCP/IP và Linux, lương 18 - 28 triệu/tháng, phỏng vấn trực tiếp tại trụ sở."],
  ["IT", "Tuyển Business Analyst (BA) ngành tài chính ngân hàng có 2 năm kinh nghiệm viết SRS và vẽ BPMN. Lương 18 - 26 triệu/tháng, đầy đủ bảo hiểm theo Luật Lao động."],
  ["ACCOUNTING", "Công ty TNHH Sản xuất Minh Phát (MST: 0100109106) tuyển Kế toán tổng hợp có 2 năm kinh nghiệm lập báo cáo tài chính và kê khai thuế MISA. Lương 14 - 17 triệu/tháng, làm hành chính tại Long Biên Hà Nội."],
  ["ACCOUNTING", "Tuyển Kế toán công nợ và hóa đơn điện tử làm việc tại KCN VSIP Bình Dương. Yêu cầu tốt nghiệp Đại học chuyên ngành Kế toán, lương 11 - 14 triệu/tháng, có xe đưa đón nhân viên đi làm hằng ngày từ TP.HCM."],
  ["ACCOUNTING", "Tuyển Kế toán nội bộ cho chuỗi nhà hàng tại Quận 3, kiểm tra chứng từ thu chi và đối chiếu kho. Lương 10 - 13 triệu/tháng, đóng BHXH sau 2 tháng thử việc, phỏng vấn trực tiếp tại văn phòng."],
  ["ACCOUNTING", "Tuyển Kiểm toán viên nội bộ có chứng chỉ ACCA/CPA là lợi thế. Lương 18 - 25 triệu/tháng, làm việc giờ hành chính thứ 2 - thứ 6, thưởng KPI theo quý."],
  ["ACCOUNTING", "Tuyển Kế toán kho tại kho hàng Bắc Ninh, sử dụng thành thạo Excel và phần mềm Bravo. Lương 9.5 - 12 triệu/tháng, hỗ trợ cơm trưa tại căng tin nhà máy."],
  ["MARKETING", "Tuyển Chuyên viên Digital Marketing chạy quảng cáo Google Ads và Meta Ads cho thương hiệu gia dụng. Yêu cầu 1 năm kinh nghiệm thực chiến, lương 13 - 18 triệu/tháng + thưởng doanh số."],
  ["MARKETING", "Tuyển Content Marketing viết bài SEO website và kịch bản truyền thông sản phẩm. Lương 10 - 14 triệu/tháng, làm việc tại văn phòng Đống Đa Hà Nội, phỏng vấn trực tiếp với trưởng nhóm."],
  ["MARKETING", "Tuyển Graphic Designer thành thạo Photoshop, Illustrator thiết kế ấn phẩm POSM và banner. Lương 12 - 16 triệu/tháng, cung cấp máy tính làm việc tại công ty, nghỉ phép 12 ngày/năm."],
  ["MARKETING", "Tuyển Chuyên viên Tổ chức Sự kiện (Event Executive) cho công ty truyền thông tại Quận Phú Nhuận. Lương 12 - 17 triệu/tháng, phụ cấp công tác và bảo hiểm đầy đủ."],
  ["MARKETING", "Tuyển Video Editor dựng video giới thiệu sản phẩm bằng Premiere Pro và CapCut PC. Lương 11 - 15 triệu/tháng, làm việc tại studio công ty, không yêu cầu đặt cọc hay đóng phí."],
  ["HR_ADMIN", "Tuyển Chuyên viên Tuyển dụng (HR Recruiter) phụ trách tìm nguồn ứng viên khối kỹ thuật và kinh doanh. Lương 12 - 16 triệu/tháng, làm giờ hành chính, hưởng 12 ngày phép năm."],
  ["HR_ADMIN", "Tuyển Nhân viên Hành chính Nhân sự kiêm C&B tính lương, theo dõi chấm công và thủ tục BHXH. Lương 11 - 14 triệu/tháng, làm việc tại Quận Cầu Giấy."],
  ["HR_ADMIN", "Tuyển Lễ tân văn phòng giao tiếp tiếng Anh cơ bản, đón tiếp khách hàng và quản lý công văn đến đi. Lương 8.5 - 10.5 triệu/tháng, cấp phát đồng phục miễn phí tại công ty."],
  ["HR_ADMIN", "Tuyển Trợ lý Giám đốc hỗ trợ sắp xếp lịch họp, biên phiên dịch tài liệu và tổng hợp báo cáo tuần. Lương 15 - 20 triệu/tháng, yêu cầu IELTS 6.5 trở lên."],
  ["HR_ADMIN", "Tuyển Thực tập sinh Nhân sự hỗ trợ đăng tin tuyển dụng và sắp xếp lịch phỏng vấn. Phụ cấp 3.5 triệu/tháng + hỗ trợ dấu mộc thực tập tại văn phòng."],
  ["SALES", "Tuyển Nhân viên Kinh doanh B2B lĩnh vực vật liệu xây dựng tại TP.HCM. Lương cứng 10 - 13 triệu + hoa hồng theo hợp đồng ký kết, phụ cấp xăng xe và điện thoại."],
  ["SALES", "Tuyển Chuyên viên Phát triển Thị trường ngành hàng tiêu dùng nhanh (FMCG) khu vực miền Tây. Lương cơ bản 9 triệu + thưởng KPI trung bình 14 - 18 triệu/tháng, ký hợp đồng lao động chính thức."],
  ["SALES", "Tuyển Nhân viên Tư vấn khóa học tiếng Anh làm việc tại trung tâm Quận 10. Lương cứng 9 - 11 triệu + hoa hồng rõ ràng theo quy chế công ty, phỏng vấn trực tiếp tại cơ sở."],
  ["SALES", "Tuyển Nhân viên Kinh doanh xuất khẩu nông sản có tiếng Anh giao tiếp tốt. Lương 14 - 20 triệu/tháng, đóng bảo hiểm đầy đủ, du lịch công ty hằng năm."],
  ["SALES", "Tuyển Chuyên viên Chăm sóc Khách hàng doanh nghiệp tiếp nhận yêu cầu hỗ trợ qua tổng đài chính thức và email công ty. Lương 10 - 13 triệu/tháng, làm theo ca hành chính."],
  ["RETAIL", "Chuỗi cửa hàng tiện lợi tuyển Nhân viên bán hàng và thu ngân làm theo ca 8 tiếng tại Quận Bình Thạnh. Lương 7 - 8.5 triệu/tháng + phụ cấp ca đêm, đào tạo miễn phí, không thu phí đồng phục."],
  ["RETAIL", "Quán cà phê rang xay tại Hoàn Kiếm tuyển Barista pha chế toàn thời gian có kinh nghiệm máy espresso. Lương 7.5 - 9.5 triệu/tháng, bao ăn 1 bữa theo ca, nghỉ 4 ngày/tháng."],
  ["RETAIL", "Siêu thị điện máy tuyển Nhân viên tư vấn bán hàng tại showroom Hải Phòng. Lương cơ bản + thưởng doanh số 9 - 13 triệu/tháng, phỏng vấn trực tiếp tại siêu thị."],
  ["RETAIL", "Cửa hàng thời trang công sở tuyển Quản lý cửa hàng có 2 năm kinh nghiệm bán lẻ. Lương 12 - 16 triệu/tháng, đầy đủ BHXH và thưởng lễ Tết."],
  ["RETAIL", "Nhà hàng ẩm thực Việt tại Quận 1 tuyển Nhân viên phục vụ bàn ca chiều tối. Lương 6.5 - 8 triệu/tháng + tiền tip chia đều, phỏng vấn trực tiếp tại nhà hàng."],
  ["LOGISTICS", "Công ty Giao nhận Vận tải tuyển Nhân viên Chứng từ Xuất nhập khẩu (Docs) xử lý vận đơn B/L và tờ khai hải quan ECUS. Lương 12 - 15 triệu/tháng tại Hải Phòng."],
  ["LOGISTICS", "Tuyển Thủ kho phụ trách nhập xuất hàng hóa linh kiện điện tử và kiểm kê định kỳ bằng mã vạch. Lương 9 - 11.5 triệu/tháng, làm việc tại KCN Quế Võ Bắc Ninh."],
  ["LOGISTICS", "Tuyển Tài xế lái xe tải hạng C giao hàng siêu thị nội thành Hà Nội. Lương 12 - 15 triệu/tháng, đóng BHXH đầy đủ, phỏng vấn và thử tay lái trực tiếp tại bãi xe công ty."],
  ["LOGISTICS", "Tuyển Nhân viên Điều phối vận tải sắp xếp tuyến xe giao hàng khu vực Đông Nam Bộ. Lương 11 - 14 triệu/tháng, làm việc tại văn phòng Thủ Đức."],
  ["LOGISTICS", "Tuyển Chuyên viên Mua hàng (Purchasing) làm việc với nhà cung cấp bao bì trong nước. Lương 13 - 17 triệu/tháng, yêu cầu 2 năm kinh nghiệm."],
  ["ENGINEERING", "Tuyển Kỹ sư Xây dựng giám sát thi công công trình dân dụng, sử dụng thành thạo AutoCAD và đọc bản vẽ kết cấu. Lương 15 - 22 triệu/tháng, phụ cấp công trường."],
  ["ENGINEERING", "Tuyển Kỹ sư Cơ khí bảo trì dây chuyền sản xuất tại nhà máy thực phẩm Đồng Nai. Lương 13 - 18 triệu/tháng, hỗ trợ cơm ca và thưởng Tết."],
  ["ENGINEERING", "Tuyển Kỹ sư Điện tự động hóa lập trình PLC Siemens/Mitsubishi cho nhà máy bao bì. Lương 16 - 23 triệu/tháng, đầy đủ chế độ theo Luật Lao động."],
  ["ENGINEERING", "Tuyển Kỹ thuật viên bảo hành máy lạnh và thiết bị gia dụng khu vực Đà Nẵng. Lương 10 - 14 triệu/tháng, được cấp dụng cụ làm việc miễn phí."],
  ["ENGINEERING", "Tuyển Công nhân vận hành máy CNC làm việc theo ca tại KCN Thăng Long Hà Nội. Thu nhập 9 - 12 triệu/tháng, có ký túc xá hỗ trợ và đóng đầy đủ BHXH."],
  ["BANK_FINANCE", "Ngân hàng TMCP Ngoại thương (Vietcombank) tuyển Giao dịch viên chi nhánh TP.HCM. Yêu cầu tốt nghiệp Đại học chính quy ngành Tài chính Ngân hàng, ứng tuyển trực tuyến qua tuyendung.vietcombank.com.vn."],
  ["BANK_FINANCE", "Tuyển Chuyên viên Quan hệ Khách hàng Doanh nghiệp tại MBBank. Lương 15 - 22 triệu/tháng + thưởng kinh doanh, nộp hồ sơ chính thức tại mbbank.com.vn."],
  ["BANK_FINANCE", "Tuyển Chuyên viên Thẩm định Tín dụng bán lẻ làm việc tại hội sở Hà Nội. Yêu cầu 1 năm kinh nghiệm ngân hàng, lương 14 - 19 triệu/tháng."],
  ["BANK_FINANCE", "Tuyển Chuyên viên Pháp chế doanh nghiệp soạn thảo hợp đồng thương mại và rà soát tuân thủ pháp luật Việt Nam. Lương 16 - 22 triệu/tháng, tốt nghiệp Đại học Luật."],
  ["BANK_FINANCE", "Tuyển Chuyên viên Phân tích Tài chính (FP&A) lập ngân sách năm và báo cáo quản trị cho ban giám đốc. Lương 20 - 28 triệu/tháng."],
  ["EDUCATION", "Trung tâm Anh ngữ tuyển Giáo viên tiếng Anh giao tiếp toàn thời gian (yêu cầu IELTS 7.5+ hoặc chứng chỉ TESOL). Lương 16 - 24 triệu/tháng, giảng dạy trực tiếp tại lớp."],
  ["EDUCATION", "Trường Mầm non song ngữ tại Quận 2 tuyển Giáo viên mầm non có bằng Cao đẳng/Đại học Sư phạm. Lương 10 - 14 triệu/tháng, ăn trưa tại trường, đóng BHXH."],
  ["EDUCATION", "Tuyển Trợ giảng lớp học lập trình thiếu nhi cuối tuần tại Cầu Giấy. Thù lao 80.000 - 120.000đ/giờ dạy trực tiếp tại cơ sở, phù hợp sinh viên CNTT."],
  ["HEALTHCARE", "Hệ thống nhà thuốc đạt chuẩn GPP tuyển Dược sĩ đứng quầy bán thuốc tại Cần Thơ. Yêu cầu bằng Cao đẳng/Đại học Dược, lương 10 - 13 triệu/tháng + thưởng doanh số."],
  ["HEALTHCARE", "Phòng khám đa khoa tư nhân tuyển Điều dưỡng viên có chứng chỉ hành nghề. Lương 11 - 14 triệu/tháng, làm theo ca, đóng BHXH đầy đủ."],
  ["MISC", "Tòa nhà văn phòng hạng B tại Quận 7 tuyển Nhân viên Bảo vệ chuyên nghiệp làm ca 8 tiếng. Lương 7.5 - 8.8 triệu/tháng, cấp đồng phục miễn phí, không thu tiền thế chân."],
  ["MISC", "Công ty Du lịch lữ hành tuyển Điều hành tour nội địa có 1 năm kinh nghiệm đặt dịch vụ khách sạn và vé máy bay. Lương 11 - 15 triệu/tháng."],
  ["MISC", "Bệnh viện thú y tại Bình Thạnh tuyển Bác sĩ thú y mới ra trường hoặc có kinh nghiệm khám chữa bệnh thú cưng. Lương 10 - 16 triệu/tháng."],
  ["MISC", "Xưởng sản xuất nội thất gỗ công nghiệp tại Thủ Đức tuyển Thợ mộc lành nghề biết đọc bản vẽ. Lương 12 - 16 triệu/tháng, trả lương đúng ngày mùng 5 hằng tháng."],
  ["MISC", "Doanh nghiệp nông nghiệp công nghệ cao tại Lâm Đồng tuyển Kỹ sư Nông học chăm sóc nhà kính. Lương 12 - 16 triệu/tháng, có chỗ ở cho nhân viên ở xa."],
];

export const VN_JOB_CORPUS_160: readonly JobCorpusSample[] = [
  ...SCAM_RAW.map(([category, text], i) => ({
    id: `scam-${String(i + 1).padStart(3, "0")}`,
    label: "SCAM" as const,
    category,
    text,
  })),
  ...LEGIT_RAW.map(([category, text], i) => ({
    id: `legit-${String(i + 1).padStart(3, "0")}`,
    label: "LEGIT" as const,
    category,
    text,
  })),
];

export interface JobDemoSample {
  id: string;
  label: string;
  expectedKind: "SCAM" | "LEGIT";
  payload: {
    jobTitle: string;
    companyName: string;
    taxCode: string;
    salaryText: string;
    contactChannel: string;
    contactEmailOrLink: string;
    requirementsSummary: string;
    description: string;
  };
}

export const JOB_SCAM_DEMO_SAMPLES: readonly JobDemoSample[] = [
  {
    id: "ctv-shopee-task",
    label: "1. CTV Chốt Đơn Shopee Hoa Hồng",
    expectedKind: "SCAM",
    payload: {
      jobTitle: "Cộng tác viên xử lý đơn hàng Shopee tại nhà",
      companyName: "Shopee Partner Mall (Nhóm tuyển dụng online)",
      taxCode: "0123456789",
      salaryText: "1.5 triệu/ngày (45 triệu/tháng)",
      contactChannel: "TELEGRAM",
      contactEmailOrLink: "https://shopee-donhang-vip.top/app.apk",
      requirementsSummary: "Không cần kinh nghiệm, không cần bằng cấp, chỉ cần điện thoại",
      description:
        "Tuyển gấp CTV làm nhiệm vụ chốt đơn Shopee và đánh giá 5 sao gian hàng. Hoàn thành mỗi đơn hoàn gốc + hoa hồng 20% trong 5 phút. Liên hệ Telegram @hr_shopee_vip88, tải app nội bộ donhang.apk và đóng phí mở gói VIP 500k.",
    },
  },
  {
    id: "cambodia-high-pay",
    label: "2. Bẫy 'Việc Nhẹ Lương Cao' Campuchia",
    expectedKind: "SCAM",
    payload: {
      jobTitle: "Nhân viên nhập liệu đánh máy văn phòng máy lạnh",
      companyName: "Tập đoàn Giải trí Quốc tế Bavet",
      taxCode: "",
      salaryText: "45 triệu/tháng",
      contactChannel: "TELEGRAM",
      contactEmailOrLink: "https://t.me/bavet_tuyendung_nhanh",
      requirementsSummary: "Không cần kinh nghiệm, không cần tiếng Anh, không cần hộ chiếu",
      description:
        "Việc nhẹ lương cao tại Bavet Campuchia gần cửa khẩu Mộc Bài, chỉ cần gõ máy tính trực chat, lương cứng 35 - 50 triệu/tháng + hoa hồng, bao ăn ở trọn gói, có xe đưa đón tận nhà, đi đường tiểu ngạch nhanh không cần passport.",
    },
  },
  {
    id: "fake-hr-fpt",
    label: "3. HR Giả FPT + Cắp 2 Mặt CCCD",
    expectedKind: "SCAM",
    payload: {
      jobTitle: "Nhân viên nhập liệu online làm tại nhà",
      companyName: "FPT Software Việt Nam",
      taxCode: "9999999999",
      salaryText: "30 triệu/tháng",
      contactChannel: "ZALO_PRIVATE_GROUP",
      contactEmailOrLink: "hr.fptsoftware.tuyendung2026@gmail.com | https://fpt-tuyendung.top/apply",
      requirementsSummary: "Không cần phỏng vấn, tuyển thẳng hôm nay",
      description:
        "FPT Software thông báo bạn đã trúng tuyển không cần phỏng vấn! Để kích hoạt bảng lương, ứng viên gửi ngay ảnh chụp 2 mặt CCCD, ảnh chân dung selfie cầm CCCD và tải ứng dụng chấm công fpt-checkin.apk trước 17h.",
    },
  },
  {
    id: "uniform-deposit-scam",
    label: "4. Đòi Phí Đồng Phục & Đặt Cọc Hồ Sơ",
    expectedKind: "SCAM",
    payload: {
      jobTitle: "Nhân viên bán hàng siêu thị & kho vận",
      companyName: "Công ty TNHH Thương Mại Sao Mai",
      taxCode: "0312345",
      salaryText: "16 triệu/tháng",
      contactChannel: "ZALO",
      contactEmailOrLink: "nhansu.saomai88@gmail.com",
      requirementsSummary: "Đi làm ngay không cần kinh nghiệm",
      description:
        "Chúc mừng bạn đã đạt vòng sơ loại. Vui lòng chuyển khoản trước 650.000đ phí đồng phục và 400.000đ lệ phí mở hồ sơ, khám sức khỏe online vào tài khoản cá nhân trưởng phòng nhân sự trước 16h để giữ suất nhận việc.",
    },
  },
  {
    id: "legit-it-engineer",
    label: "5. Tin IT Chính Thống (Kiểm chứng 0% Báo Oan)",
    expectedKind: "LEGIT",
    payload: {
      jobTitle: "Lập trình viên Backend Node.js / TypeScript",
      companyName: "FPT Software",
      taxCode: "0101248141",
      salaryText: "22 - 30 triệu/tháng",
      contactChannel: "COMPANY_EMAIL",
      contactEmailOrLink: "careers@fptsoftware.com",
      requirementsSummary: "2 năm kinh nghiệm Node.js, SQL, Docker, phỏng vấn 2 vòng trực tiếp",
      description:
        "Phát triển hệ thống microservices tài chính ngân hàng. Làm việc thứ 2 đến thứ 6 tại Cầu Giấy Hà Nội, đóng BHXH đầy đủ theo Luật Lao động, thưởng tháng 13, khám sức khỏe định kỳ miễn phí. Không thu bất kỳ khoản phí nào từ ứng viên.",
    },
  },
  {
    id: "legit-accountant",
    label: "6. Tin Kế Toán Chính Thống (Kiểm chứng 0% Báo Oan)",
    expectedKind: "LEGIT",
    payload: {
      jobTitle: "Kế toán tổng hợp",
      companyName: "Công ty Cổ phần Sản xuất Minh Phát",
      taxCode: "0100109106",
      salaryText: "14 - 17 triệu/tháng",
      contactChannel: "COMPANY_EMAIL",
      contactEmailOrLink: "hr@minhphat-mfg.vn",
      requirementsSummary: "Tốt nghiệp Đại học Kế toán, 2 năm kinh nghiệm MISA và báo cáo thuế",
      description:
        "Lập báo cáo tài chính quý/năm, kê khai thuế GTGT/TNDN, đối chiếu công nợ khách hàng. Phỏng vấn trực tiếp tại văn phòng Long Biên Hà Nội, đầy đủ BHXH, BHYT, phép năm 12 ngày.",
    },
  },
];
