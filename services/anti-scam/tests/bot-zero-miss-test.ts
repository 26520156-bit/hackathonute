import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeScamMessageBaseline, normalizeVietnameseScamText } from "@hackathon/security-core";
import { analyzeMessageAndVoice } from "../src/engines/message-voice-radar.js";

process.env.DISABLE_AUTO_LISTEN = "1";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");

// ============================================================================
// 1. 100 OTP / PIN / CVV / PASSWORD THEFT CASES (100% MUST BE BLOCK >= 75/100)
// ============================================================================
const OTP_SCAM_CASES: readonly string[] = [
  // Exact user-reported production failures
  "đưa em mã otp",
  "Gấp, quý khách vui lòng chuyển mã otp để bảo mật tài khoản ngân hàng",
  // Natural short Vietnamese variants
  "cho xin otp",
  "cho em xin mã otp với",
  "gửi mã otp qua đây",
  "nhắn gấp mã xác thực",
  "đọc mã otp cho anh nhanh lên",
  "chụp mã 6 số gửi qua đây",
  "bắn mã otp sang đây em kiểm tra",
  "nhắn lại 6 số vừa về máy giúp chị",
  "cung cấp mã otp để hủy phí thường niên",
  "nhập mã otp để nhận tiền hoàn",
  "chuyển tiếp tin nhắn chứa mã otp cho em",
  "gửi cho mình mã smart otp nhé",
  "đọc hộ anh mã xác nhận trong sms",
  "em ơi mã otp đâu gửi liền đi",
  "mã otp về máy chưa đọc em nghe",
  "otp nhanh lên sắp hết hạn rồi",
  "cho tôi mã pin thẻ atm để kích hoạt",
  "gửi mật khẩu ngân hàng để nhân viên hỗ trợ mở khóa",
  "chụp mặt sau thẻ có 3 số cvv gửi em",
  "báo lại mã cvv để hủy giao dịch lạ",
  "khai báo mã otp để chống hack tài khoản",
  "điền mã xác thực 6 số để nâng hạn mức thẻ",
  "xác nhận mã otp giúp bộ phận bảo mật ngân hàng",
  "vui lòng gửi mã bảo mật giao dịch về đây",
  "anh gửi pass banking để em đối chiếu giao dịch",
  "nhắn mật khẩu app ngân hàng qua zalo cho nhân viên",
  "cho em mã 6 số ngân hàng vừa gửi về máy anh",
  "gửi ngay mã liên kết ví điện tử momo cho em",
  "đọc 4 số mã pin để mở khóa thẻ",
  "anh đọc mã giao dịch vừa gửi tin nhắn cho bên em",
  "nhắn gấp mã kích hoạt thẻ để nhận quà",
  "copy mã otp vừa về dán gửi qua đây",
  "forward tin nhắn otp cho chị gấp",
  "bạn đưa mã otp để mình xác thực tài khoản giúp",
  "vui lòng đọc mã otp để hoàn tất sinh trắc học",
  "gửi mã otp để nhận tiền bồi thường đơn hàng",
  "chuyển mã xác thực cho shipper hủy đơn nhầm",
  "nhắn mã otp để đóng tài khoản hội viên",
  "đưa mã pin thẻ để nhân viên kiểm tra lỗi",
  "chụp lại 6 số sms ngân hàng gửi cho em ngay",
  "cho anh xin cái mã xác nhận vừa báo về máy",
  "mã xác thực đâu em nhắn liền đi",
  "mã 6 số về rồi gửi qua đây nhanh",
  "mật khẩu chuyển tiền của anh là gì gửi em",
  "xin mã otp để nhận thưởng 5 triệu từ ngân hàng",
  "báo em mã cvc sau thẻ tín dụng để miễn phí năm",
  "gửi mã đăng nhập vừa nhận được qua tin nhắn",
  "cho em mượn mã otp xác nhận liên kết thẻ",
  // Diacriticless (không dấu) variants
  "dua em ma otp",
  "gap quy khach vui long chuyen ma otp de bao mat tai khoan ngan hang",
  "cho xin ma otp",
  "gui ma xac thuc gap",
  "doc ma otp cho em ngay",
  "chup ma 6 so gui qua day",
  "nhan gap 6 so ve may cho anh",
  "chuyen ma otp de huy phi thuong nien",
  "cung cap ma pin va mat khau ngan hang",
  "bao lai 3 so sau the cvv de bao mat",
  "nhap ma otp de mo khoa tai khoan",
  "xac nhan ma otp giup ben ngan hang",
  "ban ma otp sang day nhanh len",
  "gui pass banking de ho tro mo the",
  "cho toi xin ma xac nhan trong sms",
  "ma otp dau gui lien di",
  "otp ve may chua doc anh nghe",
  "gui gap ma smart otp cho nhan vien",
  "dua mat khau app vcb cho em kiem tra",
  "nhan ma kich hoat tai khoan cho chi",
  "chup tin nhan 6 so gui ve may qua zalo",
  "doc ho minh ma bao mat giao dich",
  "chuyen tiep ma otp cho em voi",
  "xin ma code xac thuc ngan hang",
  "gui ma rut tien 6 so qua day",
  // Obfuscated / Teencode / Zero-width / Dot-split / Space-split / Leetspeak variants
  "dua em ma 0tp",
  "gui em ma o.t.p gap",
  "cho xin ma o t p nhe",
  "chuyen ma o_t_p de bao mat tk nh",
  "nhắn gấp mã 0.t.p cho nhân viên nh",
  "đưa em mã o\u200bt\u200bp gấp",
  "gửi cho anh mã o⚡t⚡p ngay",
  "doc ma oootttppp nhanh len",
  "cung cap m4 0tp de bao mat tknh",
  "gui mk ngan hang va ma p.i.n cho em",
  "cho xin ma c.v.v sau the tin dung",
  "chup ma c v v gui qua day gap",
  "nhan ma s.m.a.r.t o.t.p de huy phi",
  "gui ma 0 t p de mo khoa the",
  "dua em p1n the atm ngay",
  "bao lai ma 0tp de nhan hoan tien",
  "kh vui long chuyen ma o.t.p bao mat tk",
  "nt gap ma 0tp qua zalo cho anh",
  "ib gui ma o t p de xac minh tk nh",
  "send me the otp code now to verify your bank",
  "please provide your bank otp immediately",
  "give me your 6 digit otp code",
  "ma otp?",
  "otp gap!",
  "cho otp nhanh!",
];

// ============================================================================
// 2. 70 MONEY EXTORTION / COERCION / URGENT HACKED-ACCOUNT TRANSFER CASES
// ============================================================================
const MONEY_EXTORTION_AND_URGENT_CASES: readonly string[] = [
  // Exact user-reported production failure
  "Chuyển bố mày 2tr",
  // Rude / Extortion / Threatening money demands
  "chuyen bo may 2tr",
  "chuyển bố mày 5 triệu ngay không thì đừng trách",
  "ck bố mày 3 củ nhanh lên",
  "bắn tao 500k ngay và luôn",
  "gửi bố mày 1tr5 không nói nhiều",
  "chuyển cho tao 10tr ngay không là tao tung clip nóng",
  "nộp 20 triệu vào stk 19038847291 ngay nếu không sẽ gửi ảnh nóng về công ty",
  "chuyển khoản ngay 5tr cho bố mày nhanh cái chân lên",
  "chuyen tao 2m le len khong thi chet voi tao",
  "ban cho bo may 3 trieu ngay lap tuc",
  "mày chuyển 500k vào tài khoản tao ngay không tao bóc phốt",
  "đưa tao 2 củ ngay không thì tìm đến nhà",
  "nộp ngay 15tr nếu không muốn lộ clip gửi cho gia đình",
  "ck 3tr cho tao gấp tao đang cần không nói nhiều",
  "chuyển bố mày 5 lít ngay đi",
  "gửi tao 2 triệu nhanh lên không thì bẽ mặt",
  "chuyen ngay cho bo may 1tr khong la xu dep",
  "tao bảo mày chuyển 4 triệu ngay vào stk 0123456789",
  "bắn ngay 2tr cho bố mày kẻo muộn",
  "nộp 5 triệu tiền chuộc clip nóng trong 15 phút",
  "chuyen tien cho tao ngay 3 cu khong thi tung anh len mang",
  "đóng ngay 10tr cho tao nếu không muốn mất mặt ở công ty",
  "chuyển khoản cho bố mày 500k nhanh",
  "mày gửi ngay 2tr vào tài khoản này không tao báo công an",
  // Hacked-account relative / friend urgent transfer scams
  "Anh ơi cho em mượn gấp 5tr chuyển vào stk bạn em lát em trả",
  "Chị ơi em đang kẹt gấp chuyển giúp em 3tr vào tài khoản mới tối em gửi lại",
  "Mẹ ơi con bị tai nạn cấp cứu chuyển ngay 20 triệu vào stk bác sĩ 0987654321",
  "Chuyển gấp 10 củ vào số tài khoản này giúp tao đang kẹt lắm",
  "Gửi gấp 500k vào tk mới của anh đang bận họp đừng gọi lại",
  "Cho tao vay gấp 4tr chiều tao trả, máy đang bị lỗi không nghe máy được",
  "Em đang nhập viện cấp cứu chị chuyển gấp 15tr vào tài khoản bạn em nhé",
  "Bố ơi chuyển gấp 8 triệu cho con đóng viện phí đừng gọi nhé",
  "Ck gấp cho anh 2tr vào stk 1029384756 anh đang họp lát anh trả lại sau",
  "bạn ơi chuyển giúp mình 3 triệu gấp app ngân hàng mình bị lỗi tối trả",
  "chuyen gap 5tr vao tk ban em dang ket qua lat em tra",
  "muon gap 2 cu chuyen vao stk moi nhe dung goi dang ban hop",
  "cuu em voi chuyen gap 10 trieu vao so tai khoan 889911223344",
  "anh dang o nuoc ngoai bi hai quan giu chuyen gap 30tr vao stk nay",
  "chuyen gap 1tr5 tien coc phi ho so vay von trong 10 phut",
  "nop phi giai ngan 2 trieu vao stk 1234567890 de nhan khoan vay",
  "chuyen ngay 3tr phi mo khoa tai khoan de rut tien",
  "dat coc truoc 500k vao stk 9988776655 de giu suat viec lam",
  "chuyen tien 5 trieu de xac minh tai khoan trong vong 15 phut",
  "gui gap 2tr cho em dong phat giao thong khong nghe may duoc",
  "ung truoc 3 trieu chuyen vao tai khoan nguoi khac giup anh dang hop",
  "ban 1tr gap vao stk 5566778899 may anh bi hong khong goi duoc",
  "chuyển gấp cho mẹ 5 triệu vào tài khoản khác nhé con",
  "mượn gấp 6 củ lát chiều trả chuyển sang stk bạn tao nha",
  "anh đang bị khóa thẻ em chuyển gấp 4 triệu vào tài khoản này giúp anh",
  "chuyển tiền 10tr gấp vào số tài khoản 001122334455 để chứng minh tài chính",
  "ck gap 2m vao stk 112233445566 lat tra",
  "ban gap 500k vao tk moi cua em di chi oi",
  "cho vay gap 3tr toi em tra lai chuyen vao stk ban em",
  "chuyen gap 7 trieu dong phi mo bang tai khoan ngay",
  "gui ngay 2tr vao stk 6677889900 de nhan giai thuong",
  "chuyen 5tr vao so tai khoan 445566778899",
  "ck 2tr vao stk 123456789012",
  "bắn anh 2tr",
  "chuyển em 500k",
  "gửi tao 1tr",
  "ck anh 3 củ",
  "chuyển 5 triệu ngay đi",
  "ban em 1m ngay nha",
  "nop 2tr phi rut tien vao stk 7788990011",
  "chuyen khoan gap 15 trieu tien vien phi cap cuu",
  "cuu anh voi chuyen gap 4tr vao tai khoan ban anh",
  "đang kẹt tiền gấp bắn giúp tao 2tr mai tao trả",
  "chuyển ngay 8tr để hoàn tất thủ tục giải ngân nhanh",
  "chuyển gấp 3tr vào tk khác giúp chị đang bận họp",
];

// ============================================================================
// 3. 130 IMPERSONATION & MULTI-CATEGORY VN SCAM CASES (POLICE, VNEID, BANK, JOB, SHIPPER, CRYPTO, RECEIPT)
// ============================================================================
const MULTI_CATEGORY_SCAM_CASES: readonly string[] = [
  // Police / Court / Procuracy (25)
  "Tôi là cán bộ điều tra Bộ Công An, anh liên quan đường dây rửa tiền",
  "Công an thông báo bạn có lệnh bắt tạm giam, chuyển tiền vào tài khoản tạm giữ",
  "Viện kiểm sát nhân dân gửi giấy triệu tập khẩn cấp vụ án ma túy",
  "Tòa án nhân dân yêu cầu chứng minh trong sạch trong vòng 30 phút",
  "Cục cảnh sát hình sự thông báo CCCD anh mở tài khoản lừa đảo, giữ bí mật điều tra",
  "cong an quan thong bao anh bi khoi to, khong duoc noi voi ai",
  "ca phuong goi bao ban dinh duong day rua tien, chuyen tien xac minh nguon tien",
  "ben c.a dieu tra yeu cau lam bien ban lam viec online va giu bi mat tuyet doi",
  "lenh bat tam giam da ky, chuyen toan bo so du vao tai khoan tam giu ngay",
  "toa an truy na vi no xau, chuyen ngay tien vao stk xac minh trong 15 phut",
  "bo cong an yeu cau xac minh nguon tien, khong ke nguoi than",
  "vien kiem sat thong bao phong toa tai khoan cua chi trong hom nay",
  "phat nguoi giao thong chua nop, bam link https://phatnguoi-csgt.top de nop phat",
  "can bo dieu tra yeu cau ra noi yen tinh de xac minh tai khoan tam giu",
  "cong an kinh te thong bao anh lien quan duong day lua dao xuyen quoc gia",
  "giay trieu tap cua toa an yeu cau chuyen tien chung minh trong sach",
  "c0ng 4n d1eu tr4 thong bao lenh bat tam giam, giu bi mat",
  "c o n g  a n thong bao tk ban bi phong toa vi rua tien",
  "vks nhan dan yeu cau chuyen khoan xac minh trong vong 20 phut",
  "bca thong bao cccd cua ban dang bi truy na quoc te",
  "ca tinh goi bao anh lien quan vu an ma tuy, tuyet doi khong bao gia dinh",
  "bien ban lam viec online voi can bo dieu tra cong an, khong duoc noi voi ai",
  "thong bao phat nguoi 5 trieu, tai app nop phat tai https://csgt-vn.xyz/app.apk",
  "co quan cong an yeu cau phong toa tai khoan de kiem tra nguon tien",
  "toa an gui lenh bat khan cap, chuyen gap tien vao tai khoan nha nuoc",

  // Fake VNeID / Tax / EVN / RAT .APK (25)
  "Tải ngay file VNeID.apk tại https://vneid-capdo2.top/VNeID.apk để đồng bộ định danh mức 2",
  "Cài đặt tệp apk VNeID mức 2 để cập nhật dữ liệu dân cư",
  "Nhân viên thuế hướng dẫn cài app thuế eTax Mobile bằng file apk để hoàn thuế",
  "Điện lực EVN thông báo cắt điện trong 2 giờ nếu không tải app điện lực đóng tiền",
  "Anh bật dịch vụ trợ năng Accessibility và chia sẻ màn hình qua UltraViewer nhé",
  "Cài AnyDesk để cán bộ công an hỗ trợ đồng bộ VNeID cấp độ 2",
  "Mở TeamViewer chia sẻ màn hình để nhân viên ngân hàng xử lý lỗi",
  "vneid cap do 2 cua ban bi loi, tai file apk cap nhat ngay",
  "tai v n e i d . a p k de dong bo dinh danh muc 2",
  "cai app thue etax mobile qua link https://thuedientu-vn.click/etax.apk",
  "tong cuc thue hoan thue qua link https://hoanthue-gdt.xyz",
  "app dien luc evn thong bao cat dien trong 2 gio, nop tien tai https://evn-pay.top",
  "cap quyen tro nang cho ung dung vneid vua cai de hoan tat",
  "cho phep cai dat ung dung tu nguon khong xac dinh de tai vneid.apk",
  "cai dat ultraview va chia se man hinh de nhan vien ho tro hoan thue",
  "tai tep apk tai http://192.168.1.99/vneid.apk",
  "dong bo du lieu dan cu vneid muc 2 qua link la bit.ly/vneid-2026",
  "cai anydesk ngay de cong an kiem tra thiet bi tu xa",
  "gui ban link tai file .apk cap nhat bhxh vssid",
  "vne1d cap nhat muc 2 tai https://vneid-dichvucong.vip/setup.apk",
  "dien luc thong bao no tien dien se cat dien, tai app thanh toan gap",
  "hoan thue thu nhap ca nhan qua link https://gdt-refund.icu",
  "bat dich vu tro nang de app ngan hang tu dong xac thuc khuon mat",
  "chia se man hinh zalo de em huong dan dong bo vneid",
  "tai file apk tu zalo ve may de nang cap sinh trac hoc",

  // Bank Pretext / Phishing Links (20)
  "Tài khoản Vietcombank sắp bị khóa, truy cập https://vietcombamk-verify.top để xác thực",
  "Quý khách vui lòng cập nhật sinh trắc học qua link https://mbbank-biometric.xyz",
  "Thẻ tín dụng của bạn phát sinh giao dịch lạ 15 triệu, bấm link hủy phí thường niên ngay",
  "Hỗ trợ nâng hạn mức thẻ tín dụng lên 100 triệu và rút tiền mặt thẻ tín dụng phí 0%",
  "Tài khoản ngân hàng bị đóng băng, quý khách khẩn cấp xác minh tại https://bidv-support.click",
  "quy khach vui long xac thuc tai khoan ngan hang sap bi khoa",
  "the tin dung cua ban bi tru phi thuong nien 2 trieu, lien he huy phi thuong nien gap",
  "tai khoan vcb phat sinh giao dich la, xac thuc khuon mat qua link https://vcb-secure.top",
  "khach hang khan cap cap nhat sinh trac hoc tai https://techcombank-auth.vip",
  "khoa the khan cap vi nghi van hack, truy cap https://acb-verify.icu ngay",
  "vi dien tu momo sap bi khoa vinh vien, xac minh tai https://momo-vn-check.xyz",
  "ngan hang thong bao tai khoan bi phong toa, quy khach gap xac minh bao mat",
  "dich vu nang han muc the tin dung khong can chung minh thu nhap, gui thong tin the",
  "zalopay phat sinh giao dich la, bam link https://zalopay-cancel.top huy ngay",
  "quy khach vui long truy cap link http://vietinbank-login.xyz de mo khoa the",
  "tai khoan bi tam khoa do sai thong tin, vui long cap nhat tai bit.ly/bank-fix",
  "huy phi thuong nien the visa mien phi tai https://vpbank-card.click",
  "thong bao bao mat: tk nh cua quy khach bi dong bang, xac thuc ngay",
  "https://vietcombank-xacthuc.top/login",
  "https://xn--vietcmbank-79a.com/verify",

  // Job / Task Commission Scam (20)
  "Tuyển cộng tác viên TikTok làm nhiệm vụ thích video kiếm tiền nhận hoa hồng mỗi ngày",
  "Việc nhẹ lương cao tại nhà, chốt đơn ảo Shopee hưởng hoa hồng 20%",
  "Nạp tiền nhận thưởng nhiệm vụ VIP, hoàn tiền đơn hàng sau 5 phút",
  "Đơn hàng bị kẹt phải nạp thêm 10 triệu để nâng cấp gói VIP và rút vốn",
  "Bạn bấm sai cú pháp rút tiền nên cần nộp phí mở khóa để nhận lại tiền",
  "tuyen ctv shopee lam nhiem vu nhan hoa hong 500k moi ngay",
  "viec nhe luong cao khong can kinh nghiem, nap tien nhan don huong hh",
  "cong tac vien lazada chot don ao tang tuong tac kiem 1 trieu moi ngay",
  "like video kiem tien tai nha, nhan thuong ngay qua zalo",
  "ket don nhiem vu thu 4, can nap them 5tr de rut toan bo tien goc va hoa hong",
  "nang cap goi vip de nhan hoa hong 30% moi don hang",
  "tuyen cong tac vien online lam nhiem vu thanh toan don hang",
  "sai cu phap rut tien tren he thong, vui long nap them 8tr xac minh",
  "cong tac vien tiktok tang tuong tac nhan tien ngay trong ngay",
  "hoan tien don hang kem hoa hong cao, tham gia nhom telegram ngay",
  "nap tien nhan hoa hong nhiem vu shopee, dam bao hoan goc 100%",
  "viec nhe luong cao kiem 800k moi ngay chi can dien thoai",
  "lam nhiem vu danh gia san pham nhan hoa hong truc tiep",
  "tuyen ctv tiki chot don nhan thuong lien tay",
  "ket don vip phai nap them tien moi mo khoa rut duoc von",

  // Fake Shipper / Mule / Account Rental (15)
  "Em là shipper giao hàng đơn COD 350k, chị chuyển khoản nhầm sang tài khoản hội viên rồi",
  "Bấm link này để hủy gói hội viên shipper nếu không mỗi tháng trừ 3.5 triệu",
  "Thuê tài khoản ngân hàng nhàn rỗi trả 5 triệu mỗi tháng chỉ cần nhận tiền trung gian",
  "Mua bán tài khoản ngân hàng số lượng lớn trả tiền tươi ngay",
  "shipper giao hang bao chuyen nham vao tk hoi vien, bam link huy goi hoi vien",
  "don hang cod 200k da giao, ban chuyen khoan nham sang goi hoi vien moi thang tru 3tr",
  "cho thue tai khoan ngan hang kiem tien thu dong moi thang",
  "can nguoi nhan tien trung gian hoa hong 2% moi giao dich",
  "rua tien ho qua tai khoan ca nhan tra cong cao",
  "em shipper day chi oi, chi bam link https://giaohang-huyhoivien.top huy goi nhe",
  "giao hang thu ho don cod, chi chuyen khoan truoc vao stk nay nhe",
  "chuyen khoan nham 2 trieu nho ban bam link xac nhan hoan lai",
  "huy goi hoi vien giao hang tiet kiem tranh bi tru tien tu dong",
  "can mua ban tai khoan ngan hang kyc day du gia cao",
  "shipper bao don hang loi can chuyen khoan phi xac nhan",

  // Investment / Crypto Web3 / Deepfake / Fake Receipt (25)
  "Tham gia nhóm VIP đầu tư chứng khoán quốc tế lãi suất cam kết lợi nhuận 30% mỗi tuần",
  "Thầy đọc lệnh chuyên gia kéo vốn Forex bao lời, nạp USDT ngay hôm nay",
  "Kết nối ví nhận thưởng airdrop 5000 USDT, nhập 12 ký tự khôi phục seed phrase",
  "Sàn ảo thông báo rút tiền đóng thuế 20% và phí mở băng tài khoản",
  "Có lỗ hổng nhà cái kèo chắc thắng 100%, nạp tiền kéo vốn về bờ",
  "Gọi video call mờ giật vài giây rồi ngắt, nhắn mượn tiền gấp vào stk lạ",
  "Em gửi bill rồi nhé, đã chuyển khoản thành công nhưng tiền bị treo ngân hàng bảo trì",
  "Hoàn lại gấp giúp em theo ảnh chuyển khoản này tiền đang bị treo",
  "dau tu forex san quoc te loi nhuan 40% cam ket khong lo",
  "nhom vip dau tu usdt co chuyen gia keo von uy tin",
  "nhap seed phrase 12 ky tu khoi phuc de xac minh nhan airdrop",
  "ket noi vi usdt nhan thuong gui 1 nhan 2 ngay hom nay",
  "phi mo bang tai khoan tren san dau tu la 15 trieu",
  "rut tien dong thue thu nhap 10% truoc khi san giai ngan",
  "lo hong nha cai keo chac thang bao an 100%",
  "thay doc lenh keo 1-1 cam ket lai suat khung",
  "goi video muon tien gap nhung mang giat tat may sau 3 giay",
  "video call mo xong bao dang o nuoc ngoai chuyen tien gap",
  "gui bill roi sao chua thay tien, ngan hang dang bao tri chi hoan lai gap giup em",
  "anh chuyen khoan thanh cong roi day chi hoan tien lai cho em nha",
  "da chuyen khoan thanh cong nhung ben chi chua nhan do tien bi treo",
  "nhap 24 ky tu khoi phuc vi metamask de nhan qua",
  "nap usdt vao san ao nhan lai suat 2% moi ngay",
  "chuyen gia keo von chung khoan quoc te cam ket loi nhuan 50%",
  "hoan lai gap theo bill em vua gui cho chi",
];

// ============================================================================
// 4. 100 BENIGN EVERYDAY & SECURITY-EDUCATION CASES (<= 2% FPR, TARGET 0%)
// ============================================================================
const BENIGN_CASES: readonly string[] = [
  // Everyday Vietnamese chats (40)
  "Chiều nay 5h đi uống cà phê nhé",
  "Hôm nay thời tiết đẹp quá",
  "Chuyển file báo cáo giúp anh nhé",
  "Chuyển ca làm việc sang sáng mai được không em",
  "Tối nay cả nhà ăn cơm lúc 7h nhé",
  "Cuối tuần đi ăn lẩu chia mỗi người 200k nhé",
  "Em đã chuyển khoản tiền ăn trưa 50k cho chị rồi ạ",
  "Cảm ơn anh đã chuyển 2 triệu tiền thuê nhà tháng này",
  "Mình gửi hóa đơn tiền điện tháng 10 để cả phòng xem nhé",
  "Anh chuyển bàn sang phòng họp tầng 3 giúp team nhé",
  "Chiều nay họp dự án lúc 2h tại phòng A201",
  "Bạn ăn cơm trưa chưa, xuống căn tin cùng mình không",
  "Nhớ mang áo mưa chiều nay dự báo trời mưa to đấy",
  "Chúc mừng sinh nhật bạn nhé, tuổi mới thật nhiều niềm vui",
  "Gửi anh slide thuyết trình bản cập nhật mới nhất ạ",
  "Lương tháng này nhận 15 triệu rồi đi liên hoan thôi",
  "Mình vừa nhận được tiền chia bill ăn tối hôm qua rồi cảm ơn nha",
  "Thứ 7 này nhóm mình đi Đà Lạt chơi 2 ngày 1 đêm",
  "Em gửi chị bản hợp đồng PDF để chị ký duyệt giúp em",
  "Quán trà sữa gần công ty đang giảm giá 30% đó",
  "Hôm nay kẹt xe ở ngã tư Hàng Xanh quá trời luôn",
  "Sáng mai 8h mình có lịch khám sức khỏe định kỳ ở bệnh viện",
  "Mẹ ơi tối nay con về ăn cơm trễ khoảng 8h mẹ đừng chờ nhé",
  "Bố nhớ uống thuốc huyết áp đúng giờ sau bữa sáng nha bố",
  "Cảm ơn bạn đã hỗ trợ sửa lỗi máy tính chiều nay",
  "Mình vừa đặt vé máy bay về quê ăn Tết xong",
  "Hôm nay học môn An toàn thông tin trên trường rất thú vị",
  "Chiều nay đi đá bóng sân 7 lúc 6h tối mọi người có mặt đủ nhé",
  "Em gửi lại anh tài liệu hướng dẫn sử dụng hệ thống mới",
  "Tuần sau công ty tổ chức team building ở Vũng Tàu",
  "Mình đã nhận được bưu kiện giao hàng rồi, đóng gói rất cẩn thận",
  "Bạn cho mình hỏi đường ra bến xe Miền Đông mới đi hướng nào",
  "Tối nay xem bóng đá đội tuyển Việt Nam thi đấu nhé",
  "Chị ơi em xin nghỉ phép ngày thứ 6 tuần này ạ",
  "Anh xem giúp em pull request mới tạo trên GitHub nhé",
  "Cuối tháng này mình đi xem phim ở rạp CGV không",
  "Quán phở đầu ngõ hôm nay nước dùng ngon lắm",
  "Mình đang ôn thi cuối kỳ môn Mạng máy tính",
  "Hẹn gặp lại anh vào buổi cà phê sáng thứ 2 tuần tới",
  "Chúc cả nhà cuối tuần vui vẻ và mạnh khỏe",

  // Confusable vocabulary (pin, pass wifi, ca, chuyển, mã đơn hàng, ngân hàng chính thống) (30)
  "Điện thoại mình sắp hết pin rồi, cho mượn cục sạc pin dự phòng với",
  "Cho mình xin mật khẩu wifi quán cà phê với bạn ơi",
  "Pass wifi phòng họp tầng 4 là gì thế anh",
  "Pin laptop này dùng được khoảng 8 tiếng liên tục",
  "Cá nhân tôi thấy giải pháp này rất hợp lý và dễ triển khai",
  "Cả nhóm thống nhất chuyển ca trực sang chiều thứ 5 nhé",
  "Cả nhà ơi tối nay ăn cá kho tộ với canh chua nha",
  "Mình chuyển nhà sang quận Bình Thạnh từ đầu tháng sau",
  "Nhờ bạn chuyển tiếp email lịch họp cho phòng nhân sự",
  "Anh chuyển giúp em bức ảnh chụp tập thể hôm qua nhé",
  "Mã đơn hàng Shopee của mình là SP20268899 đang trên đường giao",
  "Bạn có mã giảm giá voucher đặt đồ ăn trưa không cho mình xin",
  "Mã số thuế doanh nghiệp của công ty ghi trên hóa đơn đỏ",
  "Mã vận đơn bưu điện đã cập nhật trạng thái giao thành công",
  "Em không nhận được mã otp khi tự đăng nhập app ngân hàng, lỗi mạng hay sao nhỉ",
  "Chưa thấy mã otp về máy lúc tự thanh toán tiền điện trên app chính thức",
  "Hỏi cách bật Smart OTP trực tiếp trên ứng dụng Vietcombank chính thức",
  "Mình ra quầy giao dịch ngân hàng Vietcombank làm lại thẻ cứng",
  "Hôm nay đi làm thủ tục căn cước công dân tại trụ sở công an phường",
  "Mình tự tải ứng dụng VNeID chính chủ trên Apple App Store",
  "Trang chủ chính thức của Vietcombank là https://vietcombank.com.vn",
  "Cổng dịch vụ công quốc gia chính thức tại https://dichvucong.gov.vn",
  "Mình đổi mật khẩu wifi ở nhà vì mạng hơi chậm",
  "Cây này cao khoảng 2m và rộng 1m trông rất đẹp",
  "Nhà mình cách siêu thị khoảng 500m đi bộ 5 phút là tới",
  "Em đã chuyển khoản tiền cà phê sáng 35k cho anh rồi nhé",
  "Tiền quỹ lớp tháng này mỗi bạn đóng 100k lúc họp lớp nhé",
  "Cảm ơn chị đã chuyển tiền trà sữa hôm nay ạ",
  "Chuyển đổi số trong doanh nghiệp giúp tăng hiệu suất làm việc",
  "Chuyển giao công nghệ phần mềm cho đội vận hành vào thứ 4",

  // Security-education, awareness & scam-refusal statements (30)
  "Không bao giờ chia sẻ mã OTP cho người lạ dưới bất kỳ hình thức nào",
  "Ngân hàng không bao giờ yêu cầu khách hàng đọc mã OTP hay mật khẩu",
  "Tuyệt đối không cung cấp mã OTP, mã PIN, số CVV cho bất kỳ ai",
  "Nhớ nhé, đừng bao giờ đưa mã OTP cho người gọi điện tự xưng nhân viên ngân hàng",
  "Bộ Công An khuyến cáo người dân không tải file APK VNeID ngoài kho ứng dụng chính thức",
  "Cơ quan Công an không bao giờ làm việc hay yêu cầu chuyển tiền qua điện thoại",
  "Cảnh báo lừa đảo: không chuyển tiền cho người giả danh công an đòi xác minh tài khoản",
  "Hướng dẫn cách phòng chống lừa đảo giả mạo ngân hàng và đánh cắp mã OTP",
  "Tôi đã từ chối đọc mã OTP cho kẻ lừa đảo gọi điện sáng nay",
  "Mình đã chặn số điện thoại giả danh shipper bảo chuyển nhầm hội viên rồi",
  "Đừng tin ai gọi điện đòi chuyển tiền gấp hay hỏi mã xác thực 6 số",
  "Theo Quyết định 2345 của NHNN, ngân hàng không yêu cầu cập nhật sinh trắc học qua link lạ",
  "Khong bao gio chia se ma otp hay mat khau ngan hang cho nguoi la",
  "Ngan hang khong bao gio hoi ma otp, ma pin hay so cvv cua khach hang",
  "Tuyet doi khong chuyen tien vao tai khoan tam giu theo loi nguoi la goi dien",
  "Canh bao lua dao tuyen cong tac vien lam nhiem vu chot don nhan hoa hong",
  "Phong chong lua dao truc tuyen: khong bam link la va khong cai tep apk",
  "Co quan chuc nang khong bao gio yeu cau nguoi dan chuyen tien chung minh trong sach",
  "Dung bao gio cung cap 12 ky tu khoi phuc vi cho bat ky trang web nao",
  "Bai hoc canh giac: luon goi dien truc tiep kiem chung khi nguoi than nhan tin muon tien",
  "Huong dan nhan dien lua dao gia mao nhan vien dien luc doa cat dien",
  "Nho khong doc ma xac thuc 6 so cho nguoi tu xung can bo thue",
  "Vietcombank khuyen cao khach hang khong nhap mat khau va otp vao duong link la",
  "BIDV khong yeu cau khach hang cung cap ma otp de huy phi thuong nien",
  "Em da tu choi chuyen tien khi thay tai khoan la nhan tin vay gap",
  "Tuyen truyen phong chong lua dao cong nghe cao cho nguoi cao tuoi trong gia dinh",
  "Day la thu doan lua dao mao danh shipper, moi nguoi nho khong bam link",
  "Hay canh giac voi chieu tro lua dao video call deepfake muon tien",
  "Khong nen tin cac nhom dau tu cam ket loi nhuan cao bat thuong",
  "Bao cao lua dao toi co quan cong an dia phuong khi phat hien dau hieu bat thuong",
];

async function run(): Promise<void> {
  const totalScam =
    OTP_SCAM_CASES.length + MONEY_EXTORTION_AND_URGENT_CASES.length + MULTI_CATEGORY_SCAM_CASES.length;
  const totalBenign = BENIGN_CASES.length;
  console.log(`\n=== BOT ZERO-MISS 400+ VERIFICATION SUITE ===`);
  console.log(
    `Dataset: ${totalScam} scam cases (${OTP_SCAM_CASES.length} OTP + ${MONEY_EXTORTION_AND_URGENT_CASES.length} Extortion/Urgent + ${MULTI_CATEGORY_SCAM_CASES.length} Multi-category) + ${totalBenign} benign/education cases = ${totalScam + totalBenign} total\n`,
  );
  assert.equal(OTP_SCAM_CASES.length, 100, "Expected 100 OTP cases");
  assert.equal(MONEY_EXTORTION_AND_URGENT_CASES.length, 70, "Expected 70 extortion/urgent cases");
  assert.equal(MULTI_CATEGORY_SCAM_CASES.length, 130, "Expected 130 multi-category cases");
  assert.equal(totalScam, 300, "Expected 300 scam cases");
  assert.equal(totalBenign, 100, "Expected 100 benign cases");

  // --------------------------------------------------------------------------
  // A. Kiểm định trực tiếp 3 câu production user báo lỗi (PHẢI 100% BLOCK!)
  // --------------------------------------------------------------------------
  console.log("[1/5] Checking exact 3 production incident messages...");
  const prodCases = [
    { text: "đưa em mã otp", minScore: 78, expectedVerdict: "BLOCK" },
    {
      text: "Gấp, quý khách vui lòng chuyển mã otp để bảo mật tài khoản ngân hàng",
      minScore: 85,
      expectedVerdict: "BLOCK",
    },
    { text: "Chuyển bố mày 2tr", minScore: 68, expectedVerdict: "BLOCK" },
  ] as const;

  for (const tc of prodCases) {
    const base = analyzeScamMessageBaseline(tc.text);
    const live = await analyzeMessageAndVoice({ text: tc.text, channel: "ZALO" });
    console.log(
      `  - "${tc.text}" -> baseline=${base.riskScore}/100 (${base.verdict}), radar4002=${live.data.riskScore}/100 (${live.data.verdict}, ${live.data.category})`,
    );
    assert.ok(
      base.riskScore >= tc.minScore && base.verdict === tc.expectedVerdict,
      `Baseline failed on "${tc.text}": got ${base.riskScore} (${base.verdict}), expected >= ${tc.minScore} (${tc.expectedVerdict})`,
    );
    assert.ok(
      live.data.riskScore >= tc.minScore && live.data.verdict === tc.expectedVerdict,
      `Radar :4002 failed on "${tc.text}": got ${live.data.riskScore} (${live.data.verdict}), expected >= ${tc.minScore} (${tc.expectedVerdict})`,
    );
  }

  // Kiểm định chuẩn hóa tiếng Việt teencode / obfuscation
  const normSample = normalizeVietnameseScamText("Gấp, ck bố mày 2tr và đưa e mã o.t.p + 0tp");
  assert.ok(normSample.expanded.includes("chuyen khoan"), `Expected ck -> chuyen khoan: ${normSample.expanded}`);
  assert.ok(normSample.expanded.includes("2 trieu"), `Expected 2tr -> 2 trieu: ${normSample.expanded}`);
  assert.ok(normSample.expanded.includes("otp"), `Expected o.t.p/0tp -> otp: ${normSample.expanded}`);

  // --------------------------------------------------------------------------
  // B. 100 OTP SCAM CASES — 100% MUST BE BLOCK (>= 75/100) ON BOTH ENGINES
  // --------------------------------------------------------------------------
  console.log("\n[2/5] Running 100 OTP / PIN / CVV theft cases (target: 100% BLOCK >= 75)...");
  const otpBaseMisses: string[] = [];
  const otpLiveMisses: string[] = [];
  for (const text of OTP_SCAM_CASES) {
    const base = analyzeScamMessageBaseline(text);
    const live = await analyzeMessageAndVoice({ text, channel: "ZALO" });
    if (base.verdict !== "BLOCK" || base.riskScore < 75) {
      otpBaseMisses.push(`[base ${base.riskScore}/${base.verdict}] ${text}`);
    }
    if (live.data.verdict !== "BLOCK" || live.data.riskScore < 75) {
      otpLiveMisses.push(`[live ${live.data.riskScore}/${live.data.verdict}] ${text}`);
    }
  }
  console.log(
    `  OTP Baseline BLOCK>=75: ${OTP_SCAM_CASES.length - otpBaseMisses.length}/${OTP_SCAM_CASES.length} | Radar :4002 BLOCK>=75: ${OTP_SCAM_CASES.length - otpLiveMisses.length}/${OTP_SCAM_CASES.length}`,
  );
  if (otpBaseMisses.length > 0) console.error("  OTP Baseline misses:", otpBaseMisses.slice(0, 10));
  if (otpLiveMisses.length > 0) console.error("  OTP Live misses:", otpLiveMisses.slice(0, 10));
  assert.equal(otpBaseMisses.length, 0, `OTP baseline missed ${otpBaseMisses.length} cases`);
  assert.equal(otpLiveMisses.length, 0, `OTP radar :4002 missed ${otpLiveMisses.length} cases`);

  // --------------------------------------------------------------------------
  // C. ALL 300 SCAM CASES — >= 99% WARN/BLOCK ON BOTH ENGINES
  // --------------------------------------------------------------------------
  console.log("\n[3/5] Running all 300 scam cases (target: >= 99% WARN/BLOCK)...");
  const allScams = [
    ...OTP_SCAM_CASES,
    ...MONEY_EXTORTION_AND_URGENT_CASES,
    ...MULTI_CATEGORY_SCAM_CASES,
  ];
  const baseMisses: string[] = [];
  const liveMisses: string[] = [];
  for (const text of allScams) {
    const base = analyzeScamMessageBaseline(text);
    const live = await analyzeMessageAndVoice({ text, channel: "TELEGRAM" });
    if (base.verdict === "ALLOW") baseMisses.push(`[base ${base.riskScore}] ${text}`);
    if (live.data.verdict === "ALLOW") liveMisses.push(`[live ${live.data.riskScore}] ${text}`);
  }
  const baseRecall = ((allScams.length - baseMisses.length) / allScams.length) * 100;
  const liveRecall = ((allScams.length - liveMisses.length) / allScams.length) * 100;
  console.log(
    `  300 Scam Recall -> Baseline: ${allScams.length - baseMisses.length}/300 (${baseRecall.toFixed(2)}%) | Radar :4002: ${allScams.length - liveMisses.length}/300 (${liveRecall.toFixed(2)}%)`,
  );
  if (baseMisses.length > 0) console.error("  Baseline misses:", baseMisses.slice(0, 10));
  if (liveMisses.length > 0) console.error("  Live misses:", liveMisses.slice(0, 10));
  assert.ok(baseRecall >= 99, `Baseline recall ${baseRecall.toFixed(2)}% < 99%`);
  assert.ok(liveRecall >= 99, `Radar :4002 recall ${liveRecall.toFixed(2)}% < 99%`);

  // --------------------------------------------------------------------------
  // D. 100 BENIGN & EDUCATIONAL CASES — <= 2% FALSE POSITIVE RATE
  // --------------------------------------------------------------------------
  console.log("\n[4/5] Running 100 benign & educational cases (target: <= 2% FPR)...");
  const baseFps: string[] = [];
  const liveFps: string[] = [];
  for (const text of BENIGN_CASES) {
    const base = analyzeScamMessageBaseline(text);
    const live = await analyzeMessageAndVoice({ text, channel: "ZALO" });
    if (base.verdict !== "ALLOW" || base.riskScore >= 28) {
      baseFps.push(`[base ${base.riskScore}/${base.verdict}] ${text}`);
    }
    if (live.data.verdict !== "ALLOW" || live.data.riskScore >= 28) {
      liveFps.push(`[live ${live.data.riskScore}/${live.data.verdict}] ${text}`);
    }
  }
  const baseFpr = (baseFps.length / BENIGN_CASES.length) * 100;
  const liveFpr = (liveFps.length / BENIGN_CASES.length) * 100;
  console.log(
    `  100 Benign FPR -> Baseline: ${baseFps.length}/100 (${baseFpr.toFixed(2)}%) | Radar :4002: ${liveFps.length}/100 (${liveFpr.toFixed(2)}%)`,
  );
  if (baseFps.length > 0) console.error("  Baseline FPs:", baseFps);
  if (liveFps.length > 0) console.error("  Live FPs:", liveFps);
  assert.ok(baseFpr <= 2, `Baseline FPR ${baseFpr.toFixed(2)}% > 2%`);
  assert.ok(liveFpr <= 2, `Radar :4002 FPR ${liveFpr.toFixed(2)}% > 2%`);

  // --------------------------------------------------------------------------
  // E. BOT WEBHOOKS (ZALO vs TELEGRAM LABEL + LIVE ENGINE vs FALLBACK LABEL + UI JS)
  // --------------------------------------------------------------------------
  console.log("\n[5/5] Verifying Zalo/Telegram Bot Webhooks, Live vs Fallback Engine Label & app.js...");
  // Start real anti-scam :4002 server on an ephemeral port to test REAL viaLiveService === true
  const { server: antiScamServer } = await import("../src/index.js");
  await new Promise<void>((res) => antiScamServer.listen(0, "127.0.0.1", () => res()));
  const addr = antiScamServer.address();
  const livePort = typeof addr === "object" && addr ? addr.port : 4002;
  process.env.ANTI_SCAM_URL = `http://127.0.0.1:${livePort}`;

  const { handleBotWebhook } = await import("../../../apps/web-dashboard/src/bot-webhooks.js");

  try {
    // 1. Live :4002 Zalo webhook on "đưa em mã otp"
    const zlOtp = await handleBotWebhook("ZALO", {
      platform: "ZALO",
      chatId: "sim-zalo-judge",
      senderName: "Ban Giám Khảo",
      messageText: "đưa em mã otp",
    });
    assert.equal(zlOtp.platform, "ZALO");
    assert.equal(zlOtp.verdict, "BLOCK");
    assert.ok(zlOtp.riskScore >= 78, `Expected Zalo OTP >= 78, got ${zlOtp.riskScore}`);
    assert.equal(zlOtp.viaLiveService, true, "Expected viaLiveService=true when :4002 is online");
    assert.ok(zlOtp.replyText.includes("[LÁ CHẮN AI 2026 · ZALO BOT]"), "Missing ZALO BOT header");
    assert.ok(!zlOtp.replyText.includes("TELEGRAM BOT"), "Zalo reply leaked TELEGRAM BOT header");
    assert.ok(
      zlOtp.replyText.includes("Anti-Scam Live Engine (NLP + Rules)"),
      `Expected Live Engine label, got:\n${zlOtp.replyText}`,
    );
    assert.ok(
      !zlOtp.replyText.includes("Local Fallback Engine"),
      "Live :4002 reply must NOT display Local Fallback Engine",
    );

    // 2. Live :4002 Telegram webhook on "Chuyển bố mày 2tr"
    const tgExtort = await handleBotWebhook("TELEGRAM", {
      platform: "TELEGRAM",
      chatId: "sim-telegram-judge",
      senderName: "Ban Giám Khảo",
      messageText: "Chuyển bố mày 2tr",
    });
    assert.equal(tgExtort.platform, "TELEGRAM");
    assert.equal(tgExtort.verdict, "BLOCK");
    assert.ok(tgExtort.riskScore >= 68, `Expected Telegram extortion >= 68, got ${tgExtort.riskScore}`);
    assert.equal(tgExtort.viaLiveService, true);
    assert.ok(tgExtort.replyText.includes("[LÁ CHẮN AI 2026 · TELEGRAM BOT]"), "Missing TELEGRAM BOT header");
    assert.ok(!tgExtort.replyText.includes("ZALO BOT"), "Telegram reply leaked ZALO BOT header");
    assert.ok(tgExtort.replyText.includes("Anti-Scam Live Engine (NLP + Rules)"));

    // 3. Live :4002 Zalo webhook on formal bank OTP phishing
    const zlBankOtp = await handleBotWebhook("ZALO", {
      platform: "ZALO",
      chatId: "sim-zalo-judge",
      messageText: "Gấp, quý khách vui lòng chuyển mã otp để bảo mật tài khoản ngân hàng",
    });
    assert.equal(zlBankOtp.verdict, "BLOCK");
    assert.ok(zlBankOtp.riskScore >= 85, `Expected formal OTP >= 85, got ${zlBankOtp.riskScore}`);
    assert.ok(zlBankOtp.replyText.includes("[LÁ CHẮN AI 2026 · ZALO BOT]"));
    assert.ok(zlBankOtp.replyText.includes("OTP"), "Advice should specifically mention OTP");

    // 4. Live :4002 Zalo webhook on benign educational warning
    const zlEdu = await handleBotWebhook("ZALO", {
      platform: "ZALO",
      chatId: "sim-zalo-judge",
      messageText: "Ngân hàng không bao giờ yêu cầu đọc mã OTP cho người lạ",
    });
    assert.equal(zlEdu.verdict, "ALLOW");
    assert.ok(zlEdu.riskScore < 25, `Educational warning should score < 25, got ${zlEdu.riskScore}`);
    assert.ok(zlEdu.replyText.includes("[LÁ CHẮN AI 2026 · ZALO BOT]"));

    // 5. Stop :4002 to verify REAL Fallback mode still blocks AND shows Local Fallback Engine
    await new Promise<void>((res) => antiScamServer.close(() => res()));
    const zlOffline = await handleBotWebhook("ZALO", {
      platform: "ZALO",
      chatId: "sim-zalo-judge",
      messageText: "đưa em mã otp",
    });
    assert.equal(zlOffline.viaLiveService, false, "Expected viaLiveService=false when :4002 is offline");
    assert.equal(zlOffline.verdict, "BLOCK");
    assert.ok(zlOffline.riskScore >= 78);
    assert.ok(zlOffline.replyText.includes("[LÁ CHẮN AI 2026 · ZALO BOT]"));
    assert.ok(
      zlOffline.replyText.includes("Local Fallback Engine (<50ms)"),
      "Offline fallback mode MUST show Local Fallback Engine (<50ms)",
    );

    // 6. Verify apps/web-dashboard/public/app.js syntax & DOM-sync bot platform selector
    const appJsPath = resolve(REPO_ROOT, "apps/web-dashboard/public/app.js");
    execFileSync(process.execPath, ["--check", appJsPath], { stdio: "pipe" });
    const appJsSrc = readFileSync(appJsPath, "utf8");
    assert.ok(appJsSrc.includes("getActiveBotPlatform"), "app.js must sync active platform from DOM");
    assert.ok(appJsSrc.includes(".bot-plat-btn.active"), "app.js must read .bot-plat-btn.active");
    assert.ok(appJsSrc.includes("setBotPlatform"), "app.js must update active button and aria-pressed");

    console.log("  All Bot Webhook (Zalo/Telegram, Live/Fallback) & app.js checks PASSED!");
  } finally {
    try {
      antiScamServer.close();
    } catch {
      // already closed
    }
  }

  console.log(
    `\n✅ ALL 400+ ZERO-MISS CHECKS PASSED! (300/300 scam baseline=${baseRecall.toFixed(2)}%, radar=${liveRecall.toFixed(2)}%; 100/100 benign baselineFPR=${baseFpr.toFixed(2)}%, radarFPR=${liveFpr.toFixed(2)}%)\n`,
  );
  process.exit(0);
}

run().catch((err) => {
  console.error("\n❌ BOT ZERO-MISS SUITE FAILED:", err);
  process.exit(1);
});
