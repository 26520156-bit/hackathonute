import type { Lang } from "./text-guard";

type Text = Record<Lang, string>;
type Steps = Record<Lang, readonly string[]>;

/** Một kiểu lừa đảo. `match` chạy trên văn bản đã bỏ dấu. */
export interface ScamTopic {
  id: string;
  match: RegExp;
  /** Cụm danh từ, ghép được vào câu "Tin này giống kiểu ...". */
  title: Text;
  how: Text;
  steps: Steps;
  law: Text;
}

const FRAUD_LAW: Text = {
  vi: "Điều 174 Bộ luật Hình sự, tội lừa đảo chiếm đoạt tài sản",
  en: "Article 174 of the Vietnamese Penal Code, fraud to obtain property",
};
const NETWORK_LAW: Text = {
  vi: "Điều 174 và Điều 290 Bộ luật Hình sự, lừa đảo và dùng mạng máy tính để chiếm đoạt tài sản",
  en: "Articles 174 and 290 of the Vietnamese Penal Code, fraud and using computer networks to take property",
};

/** Thứ tự là thứ tự ưu tiên: kiểu cụ thể đứng trước kiểu chung. */
export const SCAM_TOPICS: readonly ScamTopic[] = [
  {
    id: "recovery",
    match: /\b(?:(?:lay|thu hoi|doi) lai (?:duoc )?tien|ho tro thu hoi|hoan tien lua dao|recover(?:y)? (?:my |the |your )?(?:money|funds)|get my money back)\b/,
    title: { vi: "nhận lấy lại tiền đã mất", en: "a recovery service that promises your money back" },
    how: {
      vi: "Người vừa mất tiền hay bị lừa lần hai. Bên nhận lấy lại tiền đòi phí trước, đòi mật khẩu hoặc xưng là luật sư, công an mạng. Chỉ ngân hàng và cơ quan công an xử lý được khoản tiền đó, và họ không thu phí trước qua chuyển khoản.",
      en: "People who just lost money are often targeted a second time. The service asks for an upfront fee or your passwords, or claims to be a lawyer or the cyber police. Only your bank and the police can act on that money, and they do not take upfront fees by transfer.",
    },
    steps: {
      vi: ["Không trả phí, không đưa mật khẩu hay mã OTP cho bên nhận lấy lại tiền.", "Gọi ngân hàng đã chuyển tiền, yêu cầu tra soát và đề nghị tạm khóa tài khoản nhận.", "Nộp đơn tố giác ở công an phường hoặc xã, kèm sao kê và tin nhắn.", "Giữ nguyên mọi tin nhắn của cả hai lần."],
      en: ["Pay no fee and share no password or OTP with anyone who offers to recover money.", "Call the bank you sent from, ask for a trace and ask them to hold the receiving account.", "File a report at your local police station with the statement and the messages.", "Keep every message from both contacts."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "wrong-transfer",
    match: /\b(?:chuyen (?:khoan )?nham|nham tai khoan|tien la vao tai khoan|sent .{0,20}by mistake|wrong transfer|transferred .{0,20}by mistake)\b/,
    title: { vi: "chuyển nhầm tiền rồi đòi trả lại", en: "the fake wrong transfer" },
    how: {
      vi: "Kẻ gian chuyển một khoản vào tài khoản của bạn rồi gọi đòi trả vào số khác. Khoản đó có thể là tiền vay đứng tên bạn, hoặc tiền của nạn nhân khác. Trả vào số lạ thì bạn vẫn còn nợ hoặc bị kéo vào vụ việc.",
      en: "Someone sends money to your account, then asks you to return it to a different account. It may be a loan taken in your name or another victim's money. If you send it to the new account, you can still owe it or be drawn into the case.",
    },
    steps: {
      vi: ["Không tự chuyển trả, không bấm liên kết hoàn tiền.", "Gọi ngân hàng của bạn, báo có khoản tiền lạ và nhờ hoàn về đúng tài khoản gửi.", "Không tiêu khoản tiền đó.", "Nếu họ dọa, báo công an phường hoặc xã."],
      en: ["Do not send it back yourself and do not open any refund link.", "Call your bank, report the unknown credit and ask them to return it to the sending account.", "Do not spend the money.", "If they threaten you, report it to the local police."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "sextortion",
    match: /\b(?:anh nhay cam|anh nong|clip nong|clip nhay cam|tong tien|sextortion|nude(?:s)?|blackmail)\b/,
    title: { vi: "tống tiền bằng ảnh hoặc clip nhạy cảm", en: "blackmail with intimate images" },
    how: {
      vi: "Trả tiền thường không làm họ dừng, mà cho họ biết bạn sẽ trả tiếp. Ảnh nhiều khi là ảnh ghép. Lỗi nằm ở người tống tiền, không phải ở bạn.",
      en: "Paying rarely stops them. It shows them you will pay again. The images are often fabricated. The person at fault is the one blackmailing you, not you.",
    },
    steps: {
      vi: ["Không chuyển tiền và ngừng trả lời.", "Chụp lại tin nhắn, đường dẫn trang cá nhân, số tài khoản họ đưa.", "Khóa danh sách bạn bè, báo cáo tài khoản đó cho nền tảng.", "Kể với một người bạn tin, rồi báo công an. Nếu bạn dưới 18 tuổi, gọi tổng đài bảo vệ trẻ em 111."],
      en: ["Send no money and stop replying.", "Screenshot the messages, the profile link and the account number they gave you.", "Hide your friends list and report the account to the platform.", "Tell someone you trust, then report it to the police. If you are under 18 in Vietnam, call the child helpline 111."],
    },
    law: { vi: "Điều 170 Bộ luật Hình sự, tội cưỡng đoạt tài sản", en: "Article 170 of the Vietnamese Penal Code, extortion" },
  },
  {
    id: "family",
    match: /\b(?:(?:con|chau|bo|me|nguoi nha|nguoi than)\b.{0,40}\b(?:cap cuu|tai nan|benh vien|vien phi|mo gap)|deepfake|goi video .{0,30}(?:vay|muon|tien)|(?:vay|muon) tien .{0,30}(?:video|zalo|facebook)|(?:my|your) (?:son|daughter|child|mother|father|parent|relative)\b.{0,50}\b(?:accident|hospital|emergency)|voice clon\w*)\b/,
    title: { vi: "giả người thân đang gặp nạn", en: "a fake family emergency" },
    how: {
      vi: "Kẻ gian dùng tài khoản bị chiếm, giọng nói hoặc khuôn mặt giả để xin tiền gấp. Dấu hiệu chung là rất gấp, không cho bạn gọi lại, và số tài khoản mang tên người khác.",
      en: "The caller uses a hijacked account, a cloned voice or a faked face to ask for urgent money. The common signs are extreme urgency, no chance to call back, and an account in someone else's name.",
    },
    steps: {
      vi: ["Ngắt máy, gọi lại bằng số bạn đã lưu từ trước cho chính người đó.", "Không gọi được thì gọi một người khác ở gần họ, hoặc gọi thẳng trường học, bệnh viện.", "Hỏi một chuyện chỉ hai người biết.", "Chưa gặp được người thật thì chưa chuyển tiền."],
      en: ["Hang up and call the person back on the number you already had.", "If they do not answer, call someone near them, or the school or hospital directly.", "Ask something only the two of you know.", "Send nothing until you have reached the real person."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "apk-vneid",
    match: /\b(?:vneid|dinh danh (?:muc|cap|dien tu)|cap do 2|\w*\.?apk|chia se man hinh|teamviewer|anydesk|ultraview(?:er)?|remote (?:app|access)|screen shar\w*)\b/,
    title: { vi: "dụ cài ứng dụng giả để chiếm điện thoại", en: "a fake app that takes over your phone" },
    how: {
      vi: "Ứng dụng giả xin quyền Trợ năng, rồi tự đọc tin nhắn OTP và tự chuyển tiền. VNeID thật chỉ có trên App Store và Google Play. Công an không hướng dẫn cài ứng dụng qua điện thoại hay qua liên kết.",
      en: "The fake app asks for accessibility permission, then reads your OTP messages and moves money by itself. The real VNeID is only on the App Store and Google Play. The police do not walk people through installing apps by phone or by link.",
    },
    steps: {
      vi: ["Không bấm liên kết, không cài tệp .apk, không chia sẻ màn hình.", "Cần làm định danh thì tới thẳng công an phường hoặc xã.", "Đã lỡ cài thì bật chế độ máy bay, dùng máy khác gọi ngân hàng khóa tài khoản."],
      en: ["Do not open the link, install the .apk file or share your screen.", "If you need digital ID, go to your local police office in person.", "If you already installed it, turn on airplane mode and use another phone to ask your bank to lock the account."],
    },
    law: { vi: "Điều 286 và Điều 290 Bộ luật Hình sự, phát tán mã độc và dùng mạng để chiếm đoạt tài sản", en: "Articles 286 and 290 of the Vietnamese Penal Code, spreading malware and using networks to take property" },
  },
  {
    id: "police",
    match: /\b(?:cong an|canh sat|vien kiem sat|toa an|can bo dieu tra|lenh bat|rua tien|bat tam giam|tai khoan (?:tam giu|an toan)|police|prosecutor|arrest warrant|money laundering|safe account)\b/,
    title: { vi: "giả danh công an, viện kiểm sát hoặc tòa án", en: "someone posing as the police, a prosecutor or a court" },
    how: {
      vi: "Cơ quan công an làm việc bằng giấy mời hoặc giấy triệu tập, gặp trực tiếp tại trụ sở. Họ không điều tra qua điện thoại, không gửi lệnh bắt qua Zalo và không có tài khoản nào để bạn chuyển tiền vào chứng minh trong sạch.",
      en: "The Vietnamese police work with written summonses and meet you at a station. They do not investigate by phone, send arrest warrants over chat, or have an account where you deposit money to prove your innocence.",
    },
    steps: {
      vi: ["Cúp máy. Cúp máy không làm bạn phạm luật.", "Không chuyển tiền, không đọc mã OTP, không cài ứng dụng họ gửi.", "Gọi công an phường hoặc xã nơi bạn ở, bằng số bạn tự tìm, để hỏi lại.", "Kể với người nhà. Họ bắt giữ bí mật là để không ai can bạn."],
      en: ["Hang up. Hanging up does not break any law.", "Send no money, read out no OTP and install nothing they send.", "Call your local police office on a number you looked up yourself and ask.", "Tell your family. They demand secrecy so nobody can stop you."],
    },
    law: { vi: "Điều 174 và Điều 341 Bộ luật Hình sự, lừa đảo và làm giả tài liệu của cơ quan nhà nước", en: "Articles 174 and 341 of the Vietnamese Penal Code, fraud and forging state documents" },
  },
  {
    id: "job",
    match: /\b(?:viec nhe luong cao|lam nhiem vu|cong tac vien|chot don|hoa hong|tuyen dung|viec lam|phi (?:ho so|dao tao|dong phuc)|dat coc .{0,20}viec|lam them online|job offer|recruit\w*|task job|commission|part[- ]time job)\b/,
    title: { vi: "việc nhẹ lương cao và làm nhiệm vụ nạp tiền", en: "an easy online job that asks you to deposit money" },
    how: {
      vi: "Vài nhiệm vụ đầu trả tiền thật để bạn tin. Sau đó họ bắt nạp khoản lớn hơn mới cho rút, rồi viện lỗi để đòi nạp tiếp. Công ty thật trả lương cho bạn chứ không thu phí hồ sơ, đồng phục hay tiền cọc.",
      en: "The first few tasks pay real money to earn your trust. Then you must deposit a larger sum before you can withdraw, and each new error needs another deposit. Real employers pay you. They do not charge application, uniform or deposit fees.",
    },
    steps: {
      vi: ["Không nạp thêm, kể cả khi họ nói nạp nốt sẽ rút được hết.", "Tra mã số thuế công ty trên trang của Tổng cục Thuế và gọi số ghi ở đó.", "Không gửi ảnh CCCD trước khi gặp trực tiếp và có hợp đồng.", "Lưu lại nhóm chat, số tài khoản và biên lai đã chuyển."],
      en: ["Deposit nothing more, even if they say one last payment unlocks everything.", "Look up the company's tax code on the official tax site and call the number listed there.", "Send no ID photo before you meet in person and have a contract.", "Save the chat group, account numbers and transfer receipts."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "invest",
    match: /\b(?:dau tu|tien ao|tien so|crypto|bitcoin|forex|san giao dich|chung khoan quoc te|loi nhuan|cam ket lai|invest\w*|trading platform|guaranteed (?:profit|return)s?)\b/,
    title: { vi: "sàn đầu tư cam kết lãi cao", en: "an investment platform with guaranteed returns" },
    how: {
      vi: "Số dư lãi trên màn hình do họ tự nhập. Bạn rút được khoản nhỏ lúc đầu, đến khoản lớn thì bị đòi thuế, phí xác minh. Không kênh đầu tư hợp pháp nào cam kết lãi cố định cao và không rủi ro.",
      en: "They type in the profit you see on screen. Small withdrawals work at first, then larger ones need a tax or verification fee. No lawful investment guarantees high fixed returns with no risk.",
    },
    steps: {
      vi: ["Ngừng nạp tiền. Không đóng thuế hay phí để rút.", "Thử rút toàn bộ số còn lại và chụp lại kết quả.", "Kiểm tra tên công ty ở Ủy ban Chứng khoán Nhà nước hoặc Ngân hàng Nhà nước.", "Rời nhóm chat có người khoe lãi. Họ thường cùng một đường dây."],
      en: ["Stop depositing. Pay no tax or fee to withdraw.", "Try to withdraw the full balance and screenshot the result.", "Check the company with the State Securities Commission or the State Bank.", "Leave chat groups where members show off profits. They are usually part of the scheme."],
    },
    law: NETWORK_LAW,
  },
  {
    id: "romance",
    match: /\b(?:quen qua mang|nguoi yeu (?:qua mang|online)|ban trai (?:tay|nuoc ngoai)|gui qua tu nuoc ngoai|hai quan giu|tinh cam|online (?:boyfriend|girlfriend|dating)|met online|customs fee|romance)\b/,
    title: { vi: "kết bạn, hẹn hò qua mạng rồi xin tiền", en: "an online relationship that turns into requests for money" },
    how: {
      vi: "Họ làm quen nhiều tuần, kể chuyện thương cảm, rồi nhờ đóng phí hải quan, viện phí hoặc rủ đầu tư chung. Họ luôn có lý do để không gặp và không gọi video rõ mặt.",
      en: "They build trust for weeks with a moving story, then ask for a customs fee, hospital bill or a shared investment. There is always a reason they cannot meet or show their face clearly on video.",
    },
    steps: {
      vi: ["Không chuyển tiền cho người bạn chưa gặp ngoài đời.", "Tìm ngược ảnh đại diện trên Google Hình ảnh.", "Hải quan không thu phí qua tài khoản cá nhân. Gọi Tổng cục Hải quan nếu có người nói giữ quà.", "Kể chuyện này với một người thân."],
      en: ["Send no money to someone you have not met in person.", "Run a reverse image search on their profile photo.", "Customs does not collect fees through personal accounts. Ask the customs office directly about any parcel.", "Talk it over with someone close to you."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "delivery",
    match: /\b(?:shipper|giao hang|buu kien|don hang|buu dien|viettel ?post|ghtk|ghn|parcel|delivery|package|courier)\b/,
    title: { vi: "giả người giao hàng", en: "a fake delivery message" },
    how: {
      vi: "Họ gọi lúc bạn vắng nhà, bảo chuyển khoản trước rồi gửi liên kết hủy hội viên giả. Đơn thật xem được trong ứng dụng mua hàng.",
      en: "They call when you are out, ask for a transfer, then send a fake link to cancel a membership. A real order shows up in the shopping app.",
    },
    steps: {
      vi: ["Mở ứng dụng mua hàng xem có đơn đó không.", "Chỉ trả tiền khi đã cầm hàng, hoặc trả trong ứng dụng.", "Không bấm liên kết hủy hội viên, không quét mã QR họ gửi."],
      en: ["Open your shopping app and check that the order exists.", "Pay only when you hold the parcel, or inside the app.", "Open no cancellation link and scan no QR code they send."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "loan",
    match: /\b(?:vay (?:tien|online|nhanh|qua app)|giai ngan|tin dung den|app vay|khung bo doi no|doi no|loan app|quick loan|debt collector)\b/,
    title: { vi: "cho vay qua mạng và đòi nợ kiểu đe dọa", en: "a predatory or fake online loan" },
    how: {
      vi: "Bên cho vay giả bắt đóng phí bảo hiểm, phí mở khóa trước khi giải ngân rồi biến mất. Bên cho vay nặng lãi thì lấy danh bạ để đe dọa người quen của bạn.",
      en: "Fake lenders charge insurance or unlocking fees before paying out, then vanish. Predatory lenders copy your contacts and threaten the people you know.",
    },
    steps: {
      vi: ["Không đóng phí trước khi nhận được tiền vay.", "Chụp lại tin nhắn đe dọa, số gọi đến, hợp đồng nếu có.", "Gỡ ứng dụng, thu hồi quyền danh bạ và ảnh.", "Bị đe dọa thì báo công an phường hoặc xã. Không vay chỗ khác để trả."],
      en: ["Pay no fee before you receive the loan.", "Screenshot threats, caller numbers and any contract.", "Remove the app and revoke its access to contacts and photos.", "Report threats to the local police. Do not borrow elsewhere to pay."],
    },
    law: { vi: "Điều 174, Điều 170 và Điều 201 Bộ luật Hình sự, tùy việc lừa đảo, cưỡng đoạt hay cho vay lãi nặng", en: "Articles 174, 170 or 201 of the Vietnamese Penal Code, depending on fraud, extortion or usury" },
  },
  {
    id: "telecom-utility",
    match: /\b(?:khoa sim|khoa so|chuan hoa thue bao|cat dien|hoa don dien|evn|tien dien|thue dien tu|tong cuc thue|bao hiem xa hoi|sim lock|electricity bill|tax refund|hoan thue)\b/,
    title: { vi: "giả nhà mạng, điện lực hoặc cơ quan thuế", en: "a fake notice from a phone, power or tax office" },
    how: {
      vi: "Họ dọa khóa SIM, cắt điện hoặc truy thu thuế để bạn làm theo ngay. Cơ quan thật báo qua ứng dụng chính thức và không gửi tệp cài đặt.",
      en: "They threaten to lock your SIM, cut the power or claim back taxes so you act at once. Real offices notify you in their official app and never send install files.",
    },
    steps: {
      vi: ["Cúp máy, không bấm phím theo hướng dẫn và không đọc mã.", "Mở ứng dụng chính thức của nhà mạng, điện lực hoặc eTax Mobile để xem thông báo.", "Cần hỏi thì gọi số ghi trên hóa đơn cũ."],
      en: ["Hang up, press no keys and read out no code.", "Check the official app of your carrier, power company or tax office.", "If you need to ask, call the number on an old bill."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "prize",
    match: /\b(?:trung thuong|qua tang|tri an khach hang|nhan thuong|voucher|you(?:'ve| have) won|prize|lottery|gift card)\b/,
    title: { vi: "báo trúng thưởng hoặc tặng quà", en: "a fake prize or gift" },
    how: {
      vi: "Giải thưởng không có thật. Phí nhận giải hoặc thông tin thẻ của bạn mới là thứ họ cần.",
      en: "There is no prize. What they want is the claim fee or your card details.",
    },
    steps: {
      vi: ["Không đóng phí nhận thưởng, không nhập số thẻ.", "Vào trang hoặc ứng dụng chính thức của hãng xem có chương trình đó không.", "Chặn số và báo cáo tin nhắn rác tới 5656."],
      en: ["Pay no claim fee and enter no card number.", "Check the brand's official site or app for the promotion.", "Block the number and report the spam message to 5656."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "shopping",
    match: /\b(?:mua (?:hang )?(?:online|qua mang)|dat coc|hang gia|bill (?:gia|chuyen khoan)|bien lai gia|anh chuyen khoan|fake receipt|deposit .{0,20}(?:shop|seller)|online shopping)\b/,
    title: { vi: "mua bán qua mạng, đòi cọc hoặc đưa biên lai giả", en: "an online sale with a deposit demand or a fake receipt" },
    how: {
      vi: "Người mua giả gửi ảnh chuyển khoản tự làm để lấy hàng. Người bán giả nhận cọc rồi chặn bạn. Ảnh chụp màn hình không phải bằng chứng đã có tiền.",
      en: "Fake buyers send a made-up transfer screenshot to get the goods. Fake sellers take a deposit and block you. A screenshot does not prove that money arrived.",
    },
    steps: {
      vi: ["Bán hàng thì chỉ giao khi ứng dụng ngân hàng của bạn báo có tiền.", "Mua hàng thì chọn trả khi nhận hàng hoặc thanh toán qua sàn.", "Tra số tài khoản người bán trên trang cảnh báo trước khi cọc."],
      en: ["When selling, hand over goods only after your own banking app shows the money.", "When buying, choose cash on delivery or pay inside the marketplace.", "Check the seller's account number on a scam warning site before paying a deposit."],
    },
    law: FRAUD_LAW,
  },
  {
    id: "bank-otp",
    match: /\b(?:otp|ma xac (?:thuc|nhan)|ma pin|cvv|mat khau|internet banking|khoa the|khoa tai khoan|nhan vien ngan hang|tai khoan (?:bi|se bi) (?:khoa|tru|phong toa)|phi thuong nien|bank (?:staff|account)|one[- ]time (?:code|password)|verify your account)\b/,
    title: { vi: "giả ngân hàng để lấy mã OTP", en: "a fake bank message that wants your OTP" },
    how: {
      vi: "Mã OTP là chữ ký của bạn cho một lệnh chuyển tiền. Người cần mã đó từ bạn là người đang rút tiền của bạn. Ngân hàng không hỏi OTP, và từ năm 2025 không được gửi tin nhắn kèm liên kết đăng nhập cho khách.",
      en: "An OTP is your signature on a transfer. Whoever asks you for it is taking your money. Banks never ask for an OTP, and since 2025 Vietnamese banks may not send messages with login links.",
    },
    steps: {
      vi: ["Không đọc, không nhập mã OTP ở bất kỳ đâu ngoài ứng dụng ngân hàng do chính bạn mở.", "Không bấm liên kết trong tin nhắn. Tự mở ứng dụng ngân hàng để xem.", "Gọi số in sau thẻ để hỏi lại."],
      en: ["Never read out or type an OTP anywhere except the banking app you opened yourself.", "Do not open the link. Open your banking app directly.", "Call the number on the back of your card to check."],
    },
    law: NETWORK_LAW,
  },
  {
    id: "qr",
    match: /\b(?:ma qr|qr code|quet (?:ma|qr)|vietqr)\b/,
    title: { vi: "mã QR dẫn tới trang giả hoặc tài khoản lạ", en: "a QR code that leads to a fake page or a stranger's account" },
    how: {
      vi: "Mã QR chỉ là một địa chỉ được vẽ thành hình. Nó có thể mở trang giả, tải tệp cài đặt hoặc điền sẵn tài khoản của kẻ gian.",
      en: "A QR code is an address drawn as a picture. It can open a fake page, download an install file or fill in the scammer's account.",
    },
    steps: {
      vi: ["Quét bằng ứng dụng ngân hàng thì đọc kỹ tên người nhận trước khi bấm chuyển.", "Không quét mã dán đè lên mã khác, không quét mã người lạ gửi.", "Mã mở ra trang đòi đăng nhập ngân hàng thì đóng lại."],
      en: ["When paying, read the recipient's name before you confirm.", "Do not scan a sticker placed over another code or a code from a stranger.", "If the code opens a banking login page, close it."],
    },
    law: NETWORK_LAW,
  },
];

export const topicById = (id: string | null) => SCAM_TOPICS.find((t) => t.id === id) ?? null;

/** Loại do dịch vụ chống lừa đảo trả về, đổi sang chủ đề của trợ lý. */
export const CATEGORY_TO_TOPIC: Readonly<Record<string, string>> = {
  POLICE_GOV_IMPERSONATION: "police",
  FAKE_VNEID_MALWARE_APK: "apk-vneid",
  BANK_OTP_THEFT: "bank-otp",
  TASK_COMMISSION_SCAM: "job",
  FAKE_RECEIPT_FORGERY: "shopping",
  ROMANCE_INVESTMENT_SCAM: "invest",
  PHISHING_TYPOSQUATTING: "bank-otp",
};

/** Câu hỏi thường gặp không phải một vụ lừa cụ thể. */
export const CITIZEN_FAQ: readonly { id: string; match: RegExp; text: Text }[] = [
  {
    id: "biometric-2345",
    match: /\b(?:2345|sinh trac hoc|quet (?:khuon )?mat|10 trieu|20 trieu|biometric|face scan|(?:10|20) million)\b/,
    text: {
      vi: [
        "Từ ngày 01/07/2024, Quyết định 2345/QĐ-NHNN bắt buộc quét khuôn mặt khi bạn chuyển tiền trong hai trường hợp:",
        "",
        "- Một lần chuyển trên 10 triệu đồng.",
        "- Tổng tiền chuyển trong ngày vượt 20 triệu đồng.",
        "",
        "Lần đầu dùng ứng dụng ngân hàng trên máy mới cũng phải xác thực khuôn mặt.",
        "",
        "Việc này chặn kẻ đã có mật khẩu và OTP của bạn, nhưng không chặn được khi chính bạn bị dụ chuyển. Nếu có người bảo chia nhỏ dưới 10 triệu cho khỏi quét mặt, hoặc gọi video xin quét mặt giúp, đó là dấu hiệu lừa đảo.",
      ].join("\n"),
      en: [
        "Since 1 July 2024, Decision 2345/QĐ-NHNN requires a face scan for transfers in two cases:",
        "",
        "- A single transfer above 10 million VND.",
        "- Transfers that add up to more than 20 million VND in one day.",
        "",
        "The first use of a banking app on a new phone also needs a face scan.",
        "",
        "This stops someone who has your password and OTP. It does not stop you from being talked into a transfer. If anyone asks you to split a transfer below 10 million, or offers to scan your face over a video call, treat it as a scam.",
      ].join("\n"),
    },
  },
  {
    id: "report",
    match: /\b(?:to giac|trinh bao|bao cong an|to cao|lam don|don trinh bao|a05|report\b.{0,30}\b(?:scam\w*|fraud|police)|report (?:it|this)|file a report)\b/,
    text: {
      vi: [
        "Bạn nộp đơn tố giác ở công an phường hoặc xã nơi bạn ở. Nơi đó phải nhận đơn, kể cả khi kẻ lừa ở tỉnh khác, theo Điều 145 và Điều 146 Bộ luật Tố tụng hình sự.",
        "",
        "Mang theo:",
        "",
        "1. Căn cước công dân và đơn tố giác: chuyện xảy ra lúc nào, bạn chuyển bao nhiêu, vào tài khoản nào.",
        "2. Sao kê hoặc biên lai chuyển tiền có mã giao dịch.",
        "3. Ảnh chụp tin nhắn, số điện thoại gọi đến, đường dẫn trang web. Đừng xóa bản gốc trong máy.",
        "",
        "Cục An ninh mạng A05 có đường dây 069 219 4053. Trường hợp đang diễn ra thì gọi 113. Nộp xong, bạn xin giấy biên nhận để theo dõi.",
        "",
        "Gọi ngân hàng trước khi đi nộp đơn, vì tiền chỉ giữ lại được khi còn trong tài khoản nhận.",
      ].join("\n"),
      en: [
        "File the report at the police office of the ward or commune where you live. They must accept it even if the scammer is in another province, under Articles 145 and 146 of the Criminal Procedure Code.",
        "",
        "Bring:",
        "",
        "1. Your ID card and a written report: when it happened, how much you sent and to which account.",
        "2. The bank statement or receipt with the transaction code.",
        "3. Screenshots of messages, caller numbers and web addresses. Keep the originals on your phone.",
        "",
        "The A05 cybersecurity department hotline is 069 219 4053. If it is happening right now, call 113. Ask for a receipt so you can follow up.",
        "",
        "Call your bank before you go, because money can only be held while it is still in the receiving account.",
      ].join("\n"),
    },
  },
  {
    id: "link-check",
    match: /\b(?:(?:nhan biet|kiem tra|phan biet).{0,30}(?:link|lien ket|trang web|website|ten mien)|(?:spot|check|tell).{0,30}(?:link|website|url|domain))\b/,
    text: {
      vi: [
        "Đọc tên miền từ phải sang trái, dừng ở dấu gạch chéo đầu tiên. Phần ngay trước đuôi mới là chủ trang.",
        "",
        "- `vietcombank.com.vn` là trang thật.",
        "- `vietcombank.com.vn.dang-nhap.top` là trang của `dang-nhap.top`.",
        "- `vietc0mbank.vn` đổi chữ o thành số 0.",
        "",
        "Cơ quan nhà nước dùng đuôi `.gov.vn`. Hình ổ khóa chỉ nói đường truyền được mã hóa, không nói trang đó đáng tin.",
        "",
        "Bạn dán liên kết vào đây, tôi kiểm tra giúp mà không mở nó.",
      ].join("\n"),
      en: [
        "Read the domain from right to left and stop at the first slash. The part just before the ending is the owner.",
        "",
        "- `vietcombank.com.vn` is the real site.",
        "- `vietcombank.com.vn.dang-nhap.top` belongs to `dang-nhap.top`.",
        "- `vietc0mbank.vn` swaps the letter o for a zero.",
        "",
        "Vietnamese government sites end in `.gov.vn`. The padlock only means the connection is encrypted. It does not mean the site is honest.",
        "",
        "Paste the link here and I will check it without opening it.",
      ].join("\n"),
    },
  },
];
