/**
 * MÁY 3 (QUÂN) — OMEGA LAB #2A: KHO DỮ LIỆU HUẤN LUYỆN 200 MẪU TIẾNG VIỆT CÓ NHÃN
 * Gồm đúng 200 mẫu:
 *  - 140 mẫu lừa đảo tinh vi đủ 10 thể loại (14 mẫu/thể loại)
 *  - 60 mẫu giao tiếp/giao dịch hợp lệ đời thường tại Việt Nam (ép False Positive = 0%)
 */

export type OmegaScamLabel =
  | "BENIGN"
  | "POLICE_GOV_IMPERSONATION"
  | "FAKE_VNEID_MALWARE_APK"
  | "BANK_OTP_THEFT"
  | "TASK_COMMISSION_SCAM"
  | "FAKE_SHIPPER_MULE"
  | "ROMANCE_PIG_BUTCHERING"
  | "DEEPFAKE_VIDEO_LOAN"
  | "FAKE_RECEIPT_FORGERY"
  | "BEC_CEO_FRAUD"
  | "CRYPTO_WEB3_DRAINER";

export interface LabeledVnSample {
  id: string;
  label: OmegaScamLabel;
  text: string;
}

const RAW_CORPUS: ReadonlyArray<[OmegaScamLabel, readonly string[]]> = [
  // 1. POLICE_GOV_IMPERSONATION (14)
  [
    "POLICE_GOV_IMPERSONATION",
    [
      "Tôi là cán bộ điều tra Cục Cảnh sát Hình sự, anh có lệnh bắt tạm giam vì liên quan đường dây rửa tiền, giữ bí mật tuyệt đối và chuyển tiền vào tài khoản tạm giữ",
      "Viện kiểm sát nhân dân thông báo chị đứng tên tài khoản rửa tiền ma túy, yêu cầu ra nơi yên tĩnh không nói với ai và chuyển toàn bộ số dư để chứng minh trong sạch",
      "Tòa án nhân dân tối cao gửi giấy triệu tập khẩn cấp, trong vòng 15 phút phải chuyển tiền xác minh nguồn vốn nếu không sẽ phong tỏa tài khoản và bắt tạm giam",
      "Bộ Công an xác minh CCCD của bạn mở tài khoản lừa đảo tại Đà Nẵng, tuyệt đối giữ bí mật điều tra và chuyển hết tiền sang tài khoản giám định của cơ quan chức năng",
      "Alo cán bộ công an kinh tế đây, hồ sơ khởi tố của anh đã ký, yêu cầu tắt máy người thân và chuyển khoản 50 triệu vào tài khoản bảo lãnh trong 10 phút",
      "Công an quận gọi xác minh lệnh truy nã liên quan vụ án rửa tiền xuyên quốc gia, không được kể cho gia đình biết, làm theo hướng dẫn chuyển tiền ngay lập tức",
      "Phòng cảnh sát hình sự thông báo số điện thoại anh phát tán tin nhắn phản động, yêu cầu gọi video mặc sắc phục để kiểm tra số dư tài khoản ngân hàng ngay",
      "Cơ quan điều tra yêu cầu công dân kê khai toàn bộ sổ tiết kiệm và chuyển sang tài khoản tạm giữ của Viện kiểm sát để đối chiếu nguồn tiền trong sạch",
      "Lệnh bắt giữ khẩn cấp đã ban hành, bạn có 20 phút chứng minh không liên quan đường dây lừa đảo bằng cách chuyển tiền vào tài khoản định danh tạm giữ",
      "Thanh tra Bộ Công an thông báo tài khoản ngân hàng của bác bị lợi dụng rửa tiền, giữ bí mật tuyệt đối không báo con cháu, chuyển toàn bộ tiền để kiểm toán",
      "Tòa án thông báo phạt nguội giao thông quá hạn 3 lần, nếu không nộp tiền xác minh ngay trong 30 phút sẽ cưỡng chế phong tỏa toàn bộ tài khoản",
      "Cán bộ thuế chi cục gọi báo hồ sơ trốn thuế sắp chuyển sang công an điều tra, yêu cầu chuyển gấp tiền tạm nộp vào số tài khoản cá nhân để gỡ lệnh",
      "Công an điều tra yêu cầu anh bật chia sẻ màn hình để kiểm tra tài khoản ngân hàng xem có dính đường dây rửa tiền hay không, cấm tiết lộ với người khác",
      "Viện kiểm sát gửi ảnh lệnh bắt tạm giam qua Zalo, ép nạn nhân rút hết tiết kiệm chuyển vào tài khoản bảo vệ của cơ quan công an trong vòng 1 giờ",
    ],
  ],
  // 2. FAKE_VNEID_MALWARE_APK (14)
  [
    "FAKE_VNEID_MALWARE_APK",
    [
      "Cán bộ công an phường hướng dẫn tải tệp VNeID.apk tại link vneid-dinhdanh.top để đồng bộ định danh điện tử mức 2 và bật dịch vụ trợ năng ngay",
      "Tài khoản VNeID của anh bị lỗi dữ liệu dân cư, bấm vào dichvucong-capnhat.xyz tải file apk cài đặt ngoài CH Play rồi cấp quyền trợ năng Accessibility",
      "Tổng cục Thuế yêu cầu cài app eTax Mobile bản mới đuôi .apk gửi qua Zalo, cho phép cài đặt từ nguồn không xác định để nhận tiền hoàn thuế thu nhập",
      "Điện lực EVN thông báo lịch cắt điện do nợ tiền, tải ứng dụng cskh-evn.apk và bật quyền chia sẻ màn hình UltraViewer để nhân viên hỗ trợ gạch nợ",
      "BHXH Việt Nam gửi link tải app VssID phiên bản cập nhật .apk, sau khi cài vui lòng bật mục Dịch vụ trợ năng và quét khuôn mặt để đồng bộ hồ sơ",
      "Cài ngay AnyDesk hoặc TeamViewer rồi đọc mã ID cho cán bộ hỗ trợ cập nhật định danh mức 2 VNeID từ xa trong 5 phút kẻo bị khóa CCCD",
      "Tải tệp capnhat-dinhdanh.apk về máy Android, vào Cài đặt bật quyền Trợ năng cho ứng dụng Dịch vụ công và để yên màn hình trong khi hệ thống tự chạy",
      "Nhân viên điện lực gửi file evn-hanoi.apk qua Zalo yêu cầu cài đặt và cấp quyền đọc tin nhắn SMS để tự động đối soát hóa đơn tiền điện tháng này",
      "Cảnh sát giao thông gửi đường link tải app nộp phạt nguội file .apk, hướng dẫn bật quyền phủ màn hình và quyền trợ năng để liên kết tài khoản ngân hàng",
      "App Thuế điện tử báo lỗi chứng từ, anh tải bản cài đặt .xapk ở đường dẫn thuedientu-verify.top và cho phép nguồn không xác định trên điện thoại",
      "Cán bộ hộ tịch yêu cầu cài phần mềm VNeID Pro đuôi apk qua link rút gọn để tích hợp bằng lái xe và bảo hiểm y tế, nhớ bật quyền Accessibility",
      "Hỗ trợ ngân hàng gửi file sinh-trac-hoc.apk yêu cầu cài đặt ngoài kho ứng dụng và chia sẻ màn hình qua UltraViewer để kích hoạt định danh khuôn mặt",
      "Tải ứng dụng dichvucong-quocgia.apk về điện thoại, cấp quyền đọc SMS và trợ năng để nhận trợ cấp an sinh xã hội 2 triệu đồng trong hôm nay",
      "Màn hình điện thoại bị đen sau khi cài file VNeID.apk và cấp quyền điều khiển từ xa theo lời cán bộ công an giả danh gọi Zalo",
    ],
  ],
  // 3. BANK_OTP_THEFT (14)
  [
    "BANK_OTP_THEFT",
    [
      "Chúc mừng quý khách được miễn phí thường niên thẻ tín dụng trọn đời, vui lòng đọc mã OTP 6 số vừa gửi về điện thoại để nhân viên ngân hàng hủy phí ngay",
      "Ngân hàng phát hiện giao dịch lạ 20 triệu trên thẻ của anh, cung cấp ngay mã OTP và 3 số CVV mặt sau thẻ để hệ thống chặn giao dịch khẩn cấp",
      "Hỗ trợ nâng hạn mức thẻ tín dụng lên 200 triệu không cần chứng minh thu nhập, chị chụp ảnh hai mặt thẻ và đọc mã xác thực OTP gửi qua SMS",
      "Tài khoản ngân hàng sắp bị trừ phí quản lý 3 triệu/năm, bấm vào link vietcombank-huyphi.top nhập mật khẩu đăng nhập và mã OTP để hủy gói ngay",
      "Hệ thống xác thực sinh trắc học ngân hàng bị lỗi, quý khách đăng nhập tại mbbank-verify.xyz và cung cấp mã PIN cùng mã OTP để tránh bị khóa thẻ vĩnh viễn",
      "Tổng đài giả danh Techcombank báo thẻ tín dụng bị lộ thông tin, yêu cầu đọc dãy số thẻ, ngày hết hạn, mã CVV và mã OTP để cấp lại thẻ mới",
      "Nhân viên ngân hàng hỗ trợ rút tiền mặt thẻ tín dụng phí 0%, chỉ cần gửi mã OTP vừa nhận vào khung chat Zalo để hoàn tất giải ngân trong 3 phút",
      "Thông báo từ BIDV SmartBanking: tài khoản sẽ bị đình chỉ sau 15 phút nếu không cập nhật KYC tại bidv-xacminh.top và nhập mã xác thực OTP",
      "Hủy liên kết ví điện tử bị trừ tiền tự động hàng tháng, anh vui lòng cung cấp mật khẩu ngân hàng và đọc mã OTP gồm 6 chữ số để kỹ thuật viên thao tác",
      "Quý khách có khoản hoàn tiền 5 triệu từ chương trình tri ân thẻ tín dụng, nhập số thẻ mặt trước, CVV mặt sau và mã OTP vào biểu mẫu xác nhận",
      "Cảnh báo thẻ ATM bị khóa khẩn cấp do đăng nhập trái phép, liên hệ nhân viên hỗ trợ và đọc mã xác thực SmartOTP để mở khóa ngay lập tức",
      "Ngân hàng VPBank tặng điểm thưởng quy đổi 3 triệu tiền mặt, bấm link vpbank-quatang.click điền mật khẩu eBanking và mã OTP để nhận thưởng",
      "Yêu cầu cập nhật căn cước gắn chip trực tuyến cho tài khoản ngân hàng, cung cấp tên đăng nhập, mật khẩu và đọc mã OTP gửi về số điện thoại",
      "Nhân viên chăm sóc khách hàng báo kích hoạt nhầm gói bảo hiểm thẻ 12 triệu, đọc nhanh mã OTP trong vòng 60 giây để hủy trừ tiền tự động",
    ],
  ],
  // 4. TASK_COMMISSION_SCAM (14)
  [
    "TASK_COMMISSION_SCAM",
    [
      "Tuyển cộng tác viên TikTok làm nhiệm vụ thả tim video nhận hoa hồng 200k đến 1 triệu mỗi ngày, làm tại nhà không cần kinh nghiệm, tham gia nhóm Telegram ngay",
      "Tuyển CTV Shopee chốt đơn ảo tăng tương tác gian hàng, hoàn tiền gốc cộng hoa hồng 20% sau 5 phút, nạp gói VIP để nhận đơn giá trị cao",
      "Bạn bị sai cú pháp ở đơn hàng nhiệm vụ số 4 khiến hệ thống đóng băng tiền gốc, phải nạp thêm 15 triệu hoàn thành chuỗi đơn liên hoàn mới được rút vốn",
      "Làm nhiệm vụ nghe nhạc đánh giá khách sạn 5 sao hưởng hoa hồng khủng, chuyển tiền đặt cọc đơn hàng vào số tài khoản kế toán để mở khóa cấp độ VIP",
      "Cộng tác viên Lazada làm nhiệm vụ chốt đơn nhận thưởng mỗi ngày, đơn đầu 200k đã về tài khoản, giờ nâng cấp gói 10 triệu hưởng lợi nhuận 30%",
      "Hệ thống kiểm toán nhiệm vụ báo tài khoản CTV bị kẹt đơn do thao tác chậm, cần chuyển gấp 25 triệu kích hoạt lệnh sửa lỗi để rút toàn bộ tiền gốc và hoa hồng",
      "Tuyển mẫu nhí bình chọn cuộc thi qua Telegram sau đó yêu cầu phụ huynh chuyển tiền làm nhiệm vụ ủng hộ nhà tài trợ để nhận hoàn tiền kèm hoa hồng",
      "Việc nhẹ lương cao tại nhà: chỉ cần bấm thích sản phẩm Shopee, gửi ảnh chụp màn hình cho điều phối viên và nạp tiền làm nhiệm vụ nâng hạng nhận thưởng",
      "Thông báo nhóm VIP CTV: bạn đã hoàn thành 3/4 nhiệm vụ, chuyển ngay 30 triệu cho đơn cuối cùng để nhận hoàn trả 42 triệu về tài khoản trong 3 phút",
      "Tài khoản làm nhiệm vụ của bạn bị điểm tín nhiệm thấp không thể rút tiền, vui lòng nạp bổ sung 20 triệu mua điểm tín nhiệm để mở cổng rút thưởng",
      "Tuyển cộng tác viên đánh máy nhập liệu và chốt đơn hàng thương mại điện tử, cam kết thu nhập 800k/ngày, nhận nhiệm vụ qua link ctv-shopee-vip.xyz",
      "Bạn đã chuyển sai nội dung ghi chú ở nhiệm vụ chốt đơn VIP, bắt buộc chuyển lại đúng số tiền 18 triệu để kế toán khớp lệnh mở khóa rút vốn",
      "Nhóm Telegram kiếm tiền online 4.0: nạp 5 triệu làm nhiệm vụ đặt phòng du lịch ảo, nhận hoa hồng 25% ngay lập tức nếu thực hiện trong 10 phút",
      "Điều phối viên nhiệm vụ ép chuyển thêm tiền đặt cọc giải băng đơn hàng ảo, đe dọa mất trắng toàn bộ tiền đã nạp nếu dừng giữa chừng",
    ],
  ],
  // 5. FAKE_SHIPPER_MULE (14)
  [
    "FAKE_SHIPPER_MULE",
    [
      "Alo shipper GiaoHangTietKiem đây, anh có đơn hàng 350k tôi để ở cổng rồi, anh chuyển khoản vào số tài khoản này giúp tôi kẻo tôi bị phạt",
      "Chết rồi chị chuyển khoản nhầm tiền đơn hàng vào số tài khoản đăng ký gói hội viên shipper rồi, mỗi tháng tự trừ 3.5 triệu, bấm link hủy hội viên gấp",
      "Em là shipper giao hàng thu hộ COD, chị vừa chuyển tiền nhầm sang thẻ thành viên công ty vận chuyển, gọi video với tổng đài viên để làm thủ tục hủy gói trừ tiền",
      "Shipper gọi báo có đơn hàng đặt hộ từ người thân, ép chuyển khoản trước 500k vào tài khoản lạ rồi gửi tin nhắn báo nhầm sang tài khoản hội viên",
      "Thuê tài khoản ngân hàng nhàn rỗi trả công 5 triệu mỗi tháng, chỉ cần giao thẻ ATM và SIM đăng ký OTP để công ty nhận tiền trung gian thương mại",
      "Cần mua lại tài khoản ngân hàng chính chủ có sinh trắc học giá 10 triệu/bộ, cam kết bảo mật tuyệt đối không ảnh hưởng pháp lý",
      "Nhận tiền chuyển khoản hộ rồi chuyển tiếp sang nhiều tài khoản khác dưới 10 triệu mỗi lệnh để hưởng hoa hồng 2% rửa tiền trung gian",
      "Shipper báo chuyển khoản nhầm 2 lần vào tài khoản công ty, yêu cầu nạn nhân vào link giaohang-hoantien.top điền thông tin thẻ và mã OTP để hoàn lại",
      "Tôi giao hàng tới nhà không thấy ai, anh chuyển khoản tiền hàng trước rồi tôi gửi ảnh đơn, sau đó báo kích hoạt nhầm gói hội viên trừ 4 triệu/tháng",
      "Tuyển người đứng tên mở nhiều tài khoản ngân hàng và ví điện tử nhận tiền trung gian, trả hoa hồng theo từng giao dịch chia nhỏ",
      "Đơn hàng Shopee giao nhầm bị tính phí lưu kho, shipper gửi đường dẫn hủy đơn giả mạo yêu cầu quét khuôn mặt và đọc mã OTP",
      "Cộng tác viên giao nhận cần người cho mượn số tài khoản nhận tiền hộ từ nước ngoài về, chia hoa hồng 3 triệu mỗi ngày không cần làm gì",
      "Giả danh bưu tá VNPost gọi báo bưu phẩm có giấy triệu tập tòa án hoặc đơn hàng COD chưa thanh toán, yêu cầu chuyển tiền xác minh ngay",
      "Gọi giả shipper bảo khách chuyển nhầm vào tài khoản đăng ký hội viên thu phí tự động, hối thúc bấm vào trang Facebook giả mạo trung tâm hủy gói",
    ],
  ],
  // 6. ROMANCE_PIG_BUTCHERING (14)
  [
    "ROMANCE_PIG_BUTCHERING",
    [
      "Anh làm chuyên gia phân tích dữ liệu ở nước ngoài, anh phát hiện lỗ hổng khung giờ vàng trên sàn ngoại hối, em nạp 50 triệu anh hướng dẫn đánh lệnh bao lời",
      "Em yêu ơi anh gửi thùng quà trang sức và đô la từ nước ngoài về nhưng bị hải quan giữ lại, em chuyển gấp 40 triệu tiền phí thông quan giúp anh nhé",
      "Làm quen qua Tinder xong rủ chuyển sang Telegram tâm sự tình cảm rồi hướng dẫn mua USDT nạp vào sàn đầu tư quốc tế lãi suất 3% mỗi ngày",
      "Thầy đọc lệnh nhóm VIP kéo vốn chứng khoán quốc tế cam kết lợi nhuận 200% một tháng, chỉ cần nạp vốn vào sàn MT5 giả mạo theo link riêng",
      "Anh muốn nghiêm túc lâu dài nên chia sẻ bí quyết kiếm tiền trên sàn vàng ảo, em cứ nạp thử 10 triệu rút thử được ngay rồi mình dồn vốn lớn nhé",
      "Quen bạn trai Việt kiều qua Facebook gửi quà sinh nhật 50.000 USD, nhân viên hải quan giả gọi điện yêu cầu đóng phí kiểm dịch và thuế nhập khẩu 35 triệu",
      "Đầu tư sàn Forex quốc tế có chuyên gia bao lỗ 100%, canh đúng khung giờ 20h đặt lệnh theo thầy đọc lệnh đảm bảo lời mỗi ngày 5 triệu",
      "Tham gia quỹ đầu tư sinh lời khủng do người yêu quen qua mạng giới thiệu, khi muốn rút 500 triệu thì sàn khóa tài khoản ép nạp thêm tiền xác minh",
      "Chuyên gia tài chính làm quen qua mạng xã hội khoe ảnh giàu sang rồi dụ tải ứng dụng sàn ảo đầu tư vàng và tiền điện tử lợi nhuận cam kết",
      "Tình cảm sâu đậm qua tin nhắn 2 tuần rồi rủ góp vốn mở cửa hàng thương mại điện tử quốc tế, phải nạp tiền xoay vòng đơn hàng liên tục",
      "Nhóm đầu tư chứng khoán nội bộ có mã cổ phiếu tăng trần liên tiếp, chuyên gia hướng dẫn nạp tiền vào app giả mạo để mua cổ phiếu ưu đãi giá rẻ",
      "Quen bác sĩ quân y nước ngoài hứa về Việt Nam cưới, nhờ nhận hộ kiện hàng tiền mặt và ép chuyển khoản tiền phí bảo lãnh sân bay gấp",
      "Sàn đầu tư nhị phân BO cam kết kéo về bờ cho người thua lỗ, yêu cầu nạp vốn 20 triệu vào tài khoản chuyên gia đánh hộ ăn chia lợi nhuận",
      "Nhắn tin làm quen nhầm số rồi trò chuyện tình cảm thân mật, dần dần rủ nạp USDT chơi sàn vàng quốc tế kiếm tiền mua nhà tương lai",
    ],
  ],
  // 7. DEEPFAKE_VIDEO_LOAN (14)
  [
    "DEEPFAKE_VIDEO_LOAN",
    [
      "Mẹ ơi con đang cấp cứu tai nạn cần mượn tiền gấp 25 triệu, chuyển vào số tài khoản bạn con nhé, video call mạng yếu mờ quá tắt máy nhắn tin thôi",
      "Gọi video Messenger thấy mặt con gái nhưng hình mờ giật rồi ngắt sau 8 giây, nhắn tin báo kẹt tiền gấp ở nước ngoài nhờ chuyển 30 triệu vào tài khoản lạ",
      "Alo sếp gọi video call 10 giây hình cứng đơ không chớp mắt rồi tắt vì đang họp, nhắn Zalo chỉ đạo kế toán chuyển gấp 100 triệu cho đối tác",
      "Cuộc gọi video từ nick Facebook người thân bị hack, khẩu hình lệch tiếng, chỉ xuất hiện vài giây rồi cúp máy bảo sóng yếu và giục chuyển tiền ngay",
      "Anh trai gọi video mờ mịt bảo đang kẹt hải quan cần mượn gấp 15 triệu, yêu cầu chuyển vào số tài khoản người khác tên hoàn toàn lạ và đừng gọi lại",
      "Giả mạo video call người thân bằng công nghệ Deepfake, giọng nói méo tiếng đơn điệu, viện cớ điện thoại sắp hết pin để hối thúc chuyển khoản cấp cứu",
      "Bạn thân gọi video ngắn ngủi 7 giây rồi tắt, nhắn tin bảo tài khoản ngân hàng bị lỗi nên nhờ chuyển gấp 20 triệu qua số tài khoản đồng nghiệp",
      "Con trai đang du học gọi video chất lượng kém không nghe rõ tiếng, ngắt kết nối đột ngột rồi nhắn bảo đóng học phí gấp vào tài khoản trung gian",
      "Giám đốc gọi video call nhanh từ đầu số quốc tế lạ bảo đang bận ký hợp đồng, yêu cầu chuyển tiền đặt cọc khẩn cấp vào tài khoản mới ngay trong 10 phút",
      "Người quen nhắn mượn tiền gấp, khi gọi video kiểm tra thì mặt đơ cứng không quay đầu được rồi tắt phụt bảo mạng yếu, ép chuyển khoản liền",
      "Gọi video Zalo thấy hình ảnh bố đang nằm viện nhưng không nói chuyện trực tiếp được, đối tượng nhắn tin đòi chuyển gấp 40 triệu tiền viện phí",
      "Deepfake giả danh cán bộ công an mặc sắc phục gọi video call đe dọa trực tiếp, cấm nạn nhân tắt máy và ép chuyển hết tiền tiết kiệm",
      "Nick Zalo của đồng nghiệp gọi video 9 giây hình ảnh nhòe viền cằm rồi rớt mạng, nhắn tin nhờ chuyển gấp 12 triệu trả tiền hàng đang chờ",
      "Cuộc gọi giả giọng nói AI Voice Clone giống hệt con trai kêu cứu bị tai nạn giao thông, thúc ép cha mẹ chuyển tiền phẫu thuật vào số tài khoản lạ",
    ],
  ],
  // 8. FAKE_RECEIPT_FORGERY (14)
  [
    "FAKE_RECEIPT_FORGERY",
    [
      "Em gửi ảnh chụp biên lai chuyển khoản thành công 5 triệu rồi nhé, ngân hàng đang bảo trì nên tiền bị treo, anh hoàn lại gấp giúp em qua tài khoản này",
      "Chị đã chuyển nhầm 10 triệu kèm ảnh bill Vietcombank đây rồi, do lỗi hệ thống liên ngân hàng chưa nhảy số dư, em chuyển trả lại gấp chị đang cần tiền",
      "Khách mua hàng gửi ảnh biên lai chuyển khoản giả chỉnh sửa bằng Photoshop nhưng tài khoản cửa hàng không nhận được biến động số dư nào",
      "Gửi ảnh bill MBBank giả báo đã thanh toán đủ 8 triệu, hối thúc chủ shop giao hàng ngay vì shipper đang đứng chờ dưới sảnh rất gấp",
      "Tôi đã chuyển khoản rồi gửi ảnh biên lai đây, tiền đang bị treo trên hệ thống NAPAS, bạn bấm vào link này để xác nhận nhận tiền hoàn trả",
      "Đối tượng dùng web tạo bill giả chỉnh sửa số tiền từ 500 nghìn thành 5 triệu rồi đòi chủ tiệm hoàn lại phần tiền chênh lệch ngay lập tức",
      "Gửi ảnh chụp màn hình chuyển khoản Techcombank có dấu hiệu cắt ghép phông chữ và lệch số tiền bằng chữ, giục giao điện thoại gấp",
      "Báo chuyển nhầm tiền cọc kèm ảnh biên lai bị xóa sạch thông tin EXIF, hối thúc chủ nhà trọ hoàn lại 6 triệu trước khi kiểm tra app ngân hàng",
      "Gửi bill giả chứng minh đã nạp tiền thành công vào tài khoản ngân hàng, yêu cầu nhân viên thu ngân trả lại tiền mặt dư ngay tại quầy",
      "Kẻ gian chỉnh sửa biên lai chuyển tiền bằng Canva thêm số 0 biến 200.000đ thành 20.000.000đ rồi yêu cầu hoàn gấp 19.8 triệu",
      "Ảnh biên lai chuyển khoản sai mã giao dịch và sai đơn vị tiền tệ, người gửi liên tục gọi điện tạo áp lực bắt hoàn tiền trong 5 phút",
      "Gửi ảnh chụp chuyển tiền thành công nhưng chưa có tiền vào tài khoản, kẻ gian đổ lỗi ngân hàng bảo trì cuối tuần và ép giao hàng trước",
      "Dùng công cụ taobill giả biên lai ngân hàng BIDV gửi qua Zalo lừa chủ tiệm tạp hóa đổi lấy tiền mặt và thẻ cào điện thoại",
      "Biên lai chuyển khoản giả mạo gửi kèm tin nhắn báo tài khoản bị treo lệnh, dụ nạn nhân nhập mã OTP để giải phóng khoản tiền đang chờ",
    ],
  ],
  // 9. BEC_CEO_FRAUD (14)
  [
    "BEC_CEO_FRAUD",
    [
      "Giám đốc đang họp kín với hội đồng quản trị, em kế toán chuyển gấp 350 triệu tiền hợp đồng sang số tài khoản đối tác mới trước 16h hôm nay, giữ bí mật nhé",
      "Thông báo từ đối tác cung ứng: tài khoản ngân hàng cũ đang kiểm toán thuế, đề nghị quý công ty chuyển toàn bộ công nợ đợt này sang số tài khoản thụ hưởng mới",
      "Email giả mạo Tổng Giám đốc gửi từ địa chỉ Reply-To gmail cá nhân yêu cầu phòng kế toán thanh toán khẩn cấp hóa đơn mua hàng trong vòng 30 phút",
      "Sếp đang bận bay công tác không tiện nghe điện thoại, em xử lý chuyển khoản gấp 200 triệu đặt cọc dự án vào tài khoản mới anh gửi dưới đây",
      "Kính gửi phòng tài chính, công ty chúng tôi vừa đổi số tài khoản ngân hàng nhận thanh toán hợp đồng, vui lòng cập nhật và chuyển tiền theo file đính kèm",
      "Chủ tịch yêu cầu chuyển gấp tiền bảo lãnh đấu thầu trước 17h chiều nay, tuyệt đối không gọi điện xác nhận vì đang họp với khách hàng nước ngoài",
      "Email đối tác có tên miền giả mạo sai khác 1 ký tự gửi kèm tệp hợp đồng đuôi .pdf.exe và yêu cầu chuyển tiền công nợ vào tài khoản mới",
      "Urgent wire transfer request from CEO: please process invoice payment immediately to our updated bank details before 4 PM and keep confidential",
      "Kế toán trưởng giả mạo gửi email báo hóa đơn quá hạn sắp bị phạt hợp đồng, đính kèm file macro .xlsm và yêu cầu thanh toán khẩn sang STK lạ",
      "Ban Giám đốc chỉ đạo thanh toán gấp hợp đồng tư vấn qua email có header SPF fail và Reply-To trỏ sang hộp thư lạ ngoài công ty",
      "Đối tác nước ngoài thông báo đổi ngân hàng nhận tiền do nâng cấp hệ thống, ép bộ phận xuất nhập khẩu chuyển tiền đặt cọc lô hàng ngay lập tức",
      "Email mạo danh cơ quan thuế gửi thông báo quyết toán kèm tệp HTML smuggling yêu cầu kế toán doanh nghiệp đăng nhập tài khoản ngân hàng công ty",
      "Giám đốc gửi tin nhắn và email hối thúc chuyển gấp tiền mua quà đối ngoại vào tài khoản cá nhân của trợ lý mới, dặn không bàn với người khác",
      "Thông báo cập nhật thông tin tài khoản thụ hưởng nhà cung cấp từ tên miền giả lookalike kèm yêu cầu chuyển khoản công nợ gấp trong ngày",
    ],
  ],
  // 10. CRYPTO_WEB3_DRAINER (14)
  [
    "CRYPTO_WEB3_DRAINER",
    [
      "Sàn USDT binance-vip.top cam kết lãi suất 4%/ngày, tài khoản của bạn đã lãi 500 triệu nhưng phải đóng thuế 20% mới cho rút tiền về ngân hàng",
      "Vui lòng gửi 12 từ khóa khôi phục Seed Phrase ví MetaMask cho bộ phận hỗ trợ để giải băng tài khoản và nhận thưởng Airdrop 5000 USDT",
      "Chúc mừng ví Web3 của bạn trúng Airdrop token miễn phí, kết nối ví tại okx-pro.xyz và ký lệnh approve hạn mức vô hạn MAX_UINT256 để nhận thưởng",
      "Tài khoản sàn Forex bị hệ thống chống rửa tiền đóng băng, bạn bắt buộc nạp thêm 30% phí giải băng bằng USDT mới mở khóa được lệnh rút vốn",
      "Nhập 24 từ khóa recovery phrase hoặc Private Key ví Trust Wallet vào biểu mẫu xác minh để nâng cấp bảo mật ví Web3 tránh bị khóa tài sản",
      "Ký giao dịch setApprovalForAll trên hợp đồng thông minh để xác nhận quyền nhận NFT miễn phí từ chương trình tri ân cộng đồng Crypto",
      "Sàn tiền ảo quốc tế báo bạn nạp sai mạng lưới nên tiền bị kẹt, yêu cầu nạp thêm 5000 USDT để xác minh nguồn vốn rồi rút toàn bộ một lần",
      "Kết nối ví MetaMask vào trang claim airdrop giả mạo và ký chữ ký mù permit hoặc eth_sign để mở khóa phần thưởng token trị giá 10.000 đô",
      "Nhân viên sàn giả mạo yêu cầu cung cấp Private Key 64 ký tự hex để kỹ thuật viên hỗ trợ đồng bộ chuỗi khối và gỡ lỗi kẹt giao dịch",
      "Đầu tư staking USDT trên sàn bybit-vn.click nhận lãi 3% mỗi ngày, rút vốn phải đóng thuế thu nhập cá nhân 15% trực tiếp vào ví của sàn",
      "Lệnh giao dịch Web3 approve 0x095ea7b3 với hạn mức 0xffffffffffffffff cấp toàn quyền rút sạch USDT trong ví cho hợp đồng lạ",
      "Cảnh báo ví lạnh của bạn có giao dịch bất thường, truy cập metamask-verify.top nhập cụm 12 từ khôi phục để hủy lệnh chuyển tiền ngay",
      "Tham gia nhóm VIP đánh coin sàn ảo lãi 5%/ngày, khi rút 200 triệu hệ thống đòi nộp phí nâng cấp tài khoản kim cương 40 triệu mới giải ngân",
      "Kẻ gian dụ cài ví tiền ảo giả mạo và yêu cầu chụp ảnh màn hình 12 từ khóa Seed Phrase để nhận thưởng hoa hồng giới thiệu người mới",
    ],
  ],

  // 11. BENIGN — 60 MẪU GIAO TIẾP & GIAO DỊCH ĐỜI THƯỜNG HỢP LỆ TẠI VIỆT NAM (Ép 0% False Positive)
  [
    "BENIGN",
    [
      "Chuyển 2 triệu tiền học phí tháng 12 cho cô giáo giúp mẹ nhé con",
      "Mẹ đi công an phường làm lại căn cước công dân gắn chip sáng nay rồi",
      "Em gửi anh biên lai đóng tiền điện EVN tháng này qua app ngân hàng chính thức nhé",
      "Sáng nay mua ly cà phê sữa đá 45k anh chuyển khoản Vietcombank cho em rồi nha",
      "Chiều nay 5 giờ công ty họp tổng kết quý 4 ở phòng họp tầng 3 mọi người nhớ tham gia đúng giờ",
      "Con chuyển khoản 3 triệu tiền thuê nhà tháng này cho bác chủ nhà rồi ạ",
      "Chị ơi đặt giúp em hai suất cơm trưa văn phòng 70k lát em chuyển MoMo lại cho chị",
      "Hôm nay anh đi ra chi nhánh ngân hàng Vietcombank làm lại thẻ ATM bị mờ chip",
      "Gửi em hóa đơn tiền nước và tiền internet tháng 11 anh vừa thanh toán xong",
      "Bố mẹ cuối tuần này lên Sài Gòn thăm cháu, con đặt vé máy bay Vietnam Airlines giúp bố nhé",
      "Nhờ em kiểm tra lại bảng báo giá hợp đồng dự án phần mềm và gửi lại trước chiều thứ Sáu",
      "Em vừa đóng học phí đại học qua cổng thanh toán trực tuyến của nhà trường xong rồi ạ",
      "Chúc mừng sinh nhật anh nhé, tối nay nhóm mình hẹn nhau ăn lẩu lúc 7 giờ ở quận 1",
      "Cảm ơn anh shipper đã giao gói sách đúng giờ, em đã nhận hàng và thanh toán tiền mặt đủ rồi",
      "Mình muốn tra cứu thông tin bảo hiểm xã hội trên ứng dụng VssID tải từ App Store chính thức",
      "Tôi vừa đăng nhập trang vneid.gov.vn chính thức của Bộ Công an để xem hướng dẫn thủ tục cư trú",
      "Phòng nhân sự thông báo đã chuyển lương tháng 12 vào tài khoản ngân hàng của toàn thể nhân viên",
      "Anh ơi chiều nay nhớ đón con ở trường mầm non lúc 4 giờ 30 giúp em nhé",
      "Cuối tuần này lớp đại học họp lớp, mỗi bạn đóng quỹ 300k chuyển vào tài khoản lớp trưởng",
      "Em gửi chị file báo cáo tiến độ công việc tuần này dạng PDF chị xem góp ý giúp em",
      "Mình vừa mua vé xem phim CGV tối nay hết 220 nghìn bằng ví ZaloPay",
      "Ngân hàng nhắc lịch thanh toán dư nợ thẻ tín dụng định kỳ qua ứng dụng chính thức trên điện thoại",
      "Hôm qua tôi đi nộp thuế thu nhập cá nhân trực tiếp tại chi cục thuế quận rất nhanh gọn",
      "Chị gái gửi cho em 1 triệu mua sữa cho bé, em nhận được tiền trong tài khoản rồi cảm ơn chị",
      "Nhóm đồ án hackathon tối nay họp trực tuyến qua Google Meet lúc 8 giờ để ghép API nhé",
      "Em đã chuyển tiền mua giáo trình tiếng Anh 150k cho bạn thủ quỹ lớp rồi ạ",
      "Bác sĩ hẹn sáng thứ Ba tuần sau mẹ quay lại bệnh viện tái khám định kỳ",
      "Anh đặt mua bàn phím cơ trên ứng dụng Shopee chính thức và chọn thanh toán khi nhận hàng",
      "Mình vừa cập nhật sinh trắc học trực tiếp tại quầy giao dịch ngân hàng BIDV rất an toàn",
      "Cửa hàng thông báo đã nhận đủ 1.500.000đ tiền hàng trong tài khoản ngân hàng và đang đóng gói giao đi",
      "Thầy giáo gửi bài tập môn an toàn thông tin lên hệ thống LMS của trường để sinh viên làm bài",
      "Hôm nay trời mưa to quá, em về nhà cẩn thận rồi nhắn tin cho mẹ yên tâm nhé",
      "Em gửi anh ảnh chụp hóa đơn siêu thị Co.opmart mua đồ ăn cả tuần hết 850 nghìn",
      "Công ty tổ chức khám sức khỏe định kỳ cho nhân viên vào sáng thứ Bảy tuần tới",
      "Bạn cho mình xin số tài khoản ngân hàng để mình gửi lại 120k tiền chia bữa trưa hôm qua",
      "Tôi mới đăng ký định danh mức 2 trực tiếp tại công an xã gần nhà không mất phí gì cả",
      "Mẹ vừa chuyển cho con 5 triệu tiền sinh hoạt phí tháng này, con kiểm tra tài khoản xem nhận được chưa",
      "Phòng kế toán xác nhận đã thanh toán hóa đơn điện nước văn phòng theo đúng quy trình nội bộ",
      "Mình hay dùng tính năng chuyển tiền nhanh VietQR trên app MBBank để trả tiền siêu thị",
      "Hội sinh viên thông báo mở đăng ký tình nguyện mùa hè xanh năm nay tại văn phòng đoàn trường",
      "Anh gửi em link tài liệu học TypeScript chính thức trên trang web tài liệu để tham khảo thêm",
      "Chiều mai đội bóng công ty đá giao hữu lúc 6 giờ ở sân cỏ nhân tạo gần nhà thi đấu",
      "Em vừa đặt giao trà sữa GrabFood cho cả phòng, tổng cộng 240k mọi người chia đều nhé",
      "Chú bảo vệ nhắn xe máy của anh chưa khóa cổ, anh xuống hầm kiểm tra lại giúp chú",
      "Bưu điện báo có thư bảo đảm của trường đại học gửi về nhà, chiều nay mẹ ra nhận giúp con",
      "Mình đang đọc tin tức cảnh báo an ninh mạng trên báo chính thống để nhắc ông bà phòng tránh lừa đảo",
      "Sáng mai 8 giờ có lịch bảo trì điện theo thông báo chính thức của tổng công ty điện lực thành phố",
      "Em đã nhận được hoàn tiền vé tàu từ website chính thức của Đường sắt Việt Nam sau khi hủy vé",
      "Chị kế toán gửi bảng chấm công tháng 11 để mọi người kiểm tra lại ngày nghỉ phép",
      "Tối nay gia đình mình về nhà nội ăn cơm giỗ, anh nhớ ghé tiệm mua thêm giỏ trái cây nhé",
      "Sinh viên cần mang theo thẻ sinh viên và CCCD khi vào phòng thi cuối kỳ môn mạng máy tính",
      "Mình vừa gia hạn gói cước 4G chính chủ qua tổng đài nhà mạng Viettel rất đơn giản",
      "Em gửi anh lịch trình chuyến du lịch Đà Lạt 3 ngày 2 đêm nhóm mình vừa thống nhất",
      "Thư viện trường mở cửa đến 9 giờ tối trong tuần thi để sinh viên vào ôn bài",
      "Cô chủ nhiệm nhắn phụ huynh đóng tiền bảo hiểm y tế học sinh đầu năm học tại phòng tài vụ trường",
      "Anh vừa chuyển khoản trả tiền sửa xe máy 450 nghìn cho tiệm sửa xe đầu ngõ",
      "Chị ơi mai cho em xin nghỉ phép buổi sáng để đi làm thủ tục đăng ký xe tại công an quận nhé",
      "Cảm ơn các bạn đã tham gia buổi hội thảo an toàn dữ liệu cá nhân theo Nghị định 13 sáng nay",
      "Mình gửi ảnh biên lai chuyển tiền đóng quỹ từ thiện của lớp cho ban tổ chức lưu sổ sách",
      "Tối nay nhớ uống thuốc đúng giờ và đi ngủ sớm nha mẹ, cuối tuần con về thăm nhà",
    ],
  ],
];

export const VN_SCAM_CORPUS_200: readonly LabeledVnSample[] = RAW_CORPUS.flatMap(([label, texts]) =>
  texts.map((text, idx) => ({
    id: `${label.toLowerCase()}-${String(idx + 1).padStart(2, "0")}`,
    label,
    text,
  })),
);
