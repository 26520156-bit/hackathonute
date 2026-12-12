/**
 * Hướng dẫn sử dụng, ô tìm nhanh trên sidebar và dòng gợi ý đầu mỗi trang.
 * Ba nơi này dùng chung một bảng FEATURES, nên thêm trang mới chỉ cần thêm một dòng ở đây.
 */
(() => {
  const $ = (id) => document.getElementById(id);

  /** Khóa là data-page. Tên hiển thị lấy từ sidebar. */
  const FEATURES = {
    "tin-nhan": {
      find: "sms zalo telegram messenger link url đường dẫn công an vneid otp trúng thưởng nợ phạt nguội",
      when: "Bạn nhận tin nhắn hoặc đường link lạ, bị giục bấm, giục chuyển tiền hoặc đòi mã OTP.",
      steps: ["Chép tin nhắn hoặc link, đừng bấm vào.", "Dán vào ô rồi bấm Kiểm tra tin nhắn.", "Làm theo phần Việc cần làm ngay."],
    },
    "bien-lai": {
      find: "bill chuyển khoản ảnh giả qr vietqr photoshop ngân hàng bán hàng",
      when: "Có người gửi ảnh chuyển khoản, hoặc đưa mã QR bảo bạn quét.",
      steps: ["Chọn ảnh biên lai, hoặc mở thẻ Mã QR.", "Bấm Kiểm tra.", "Mở app ngân hàng xem tiền đã vào chưa rồi mới giao hàng."],
    },
    "cuoc-goi": {
      find: "gọi điện deepfake giọng giả video giả mặt công an shipper ngân hàng người thân mượn tiền",
      when: "Bạn muốn nghe thử một cuộc gọi lừa đảo, hoặc nghi video người thân bị giả mặt.",
      steps: ["Bấm Nghe cuộc gọi mẫu để quen kịch bản.", "Mở thẻ Video giả mặt khi có người gọi video mượn tiền.", "Nghi ngờ thì cúp máy và gọi lại số bạn đã lưu."],
    },
    "tro-ly-ai": {
      find: "hỏi đáp chat cấp cứu bị lừa rồi chuyển tiền rồi khẩn cấp khóa thẻ công an 113 otp",
      when: "Bạn không biết bắt đầu từ đâu, hoặc vừa chuyển tiền cho người lạ.",
      steps: ["Kể chuyện đang xảy ra như nhắn cho người thân.", "Nếu vừa mất tiền, gọi ngân hàng trước, trợ lý có sẵn số tổng đài.", "Bấm Tải biên bản để giữ lại cuộc trò chuyện."],
    },
    "ghi-am-viec-lam": {
      find: "google meet zoom gọi video call mặt giả ai deepfake gọi công an ngân hàng shipper ghi âm micro otp việc làm tuyển dụng việc nhẹ lương cao cộng tác viên campuchia đặt cọc",
      when: "Đang có người lạ gọi xưng công an, ngân hàng, shipper, hoặc bạn gặp tin tuyển dụng trả lương quá cao.",
      steps: ["Bật loa ngoài, chọn Chế độ A, bấm Bắt đầu nghe và bảo vệ.", "Với tin tuyển dụng, mở thẻ 2. Với cuộc gọi Google Meet, mở thẻ 4 để soi mặt thật hay giả.", "Mức cảnh báo lên cao thì cúp máy ngay."],
    },
    "bao-ve-man-hinh": {
      find: "màn hình otp mật khẩu cccd khuôn mặt pin quay chia sẻ điều khiển từ xa",
      when: "Bạn sắp nhập mật khẩu, OTP, CCCD và muốn có lớp hỏi lại trước khi gửi.",
      steps: ["Bấm Cho phép (ALLOW) rồi chọn màn hình cần canh. Trên điện thoại thì chụp màn hình và chọn ảnh.", "Đăng ký khuôn mặt hoặc mã PIN.", "Xong việc bấm Tắt và thu hồi quyền."],
    },
    "trustpay-ai": {
      find: "chuyển tiền chuyển khoản thanh toán giao dịch an toàn người nhận",
      when: "Bạn sắp chuyển tiền và muốn kiểm tra người nhận trước.",
      steps: ["Chờ ứng dụng TrustPay AI tải xong trong khung.", "Nhập giao dịch bạn sắp thực hiện.", "Đọc mức cảnh báo rồi mới chuyển."],
    },
    "pos-shield": {
      find: "pos bill giả cửa hàng quán thu ngân loa báo tiền qr dán đè mica hộ kinh doanh sepay casso",
      when: "Bạn bán hàng và khách đưa ảnh chuyển khoản, hoặc sợ mã QR ở quầy bị dán đè.",
      steps: ["Nhập số tiền rồi tạo đơn để có mã QR riêng.", "Chờ báo tiền về, hoặc mở thẻ 2 để soi ảnh bill.", "Đầu ca, mở thẻ 3 để kiểm tra mã QR trên quầy."],
    },
    "giam-ho": {
      find: "cha mẹ ông bà người già người thân giữ lệnh 30 giây duyệt pin",
      when: "Bạn muốn kịp xem lại cùng cha mẹ, ông bà khi họ sắp chuyển khoản lớn.",
      steps: ["Nhập lệnh chuyển rồi bấm Giữ lệnh chuyển này.", "Trong 30 giây, gọi cho người thân hỏi rõ.", "Duyệt bằng PIN, hoặc khóa khẩn cấp nếu thấy lạ."],
    },
    "email-web": {
      find: "email thư sếp kế toán đổi số tài khoản website giả mật khẩu html",
      when: "Bạn nhận email đòi chuyển tiền, hoặc vào một trang web đòi đăng nhập trông lạ.",
      steps: ["Dán nội dung email, hoặc mở thẻ Mã nguồn trang web.", "Bấm Kiểm tra.", "Gọi lại cho người gửi bằng số bạn đã lưu."],
    },
    "apk-crypto": {
      find: "cài app ứng dụng apk vneid dịch vụ công tiền ảo tiền số coin usdt sàn đầu tư lãi cao",
      when: "Có người bảo bạn cài ứng dụng ngoài cửa hàng, hoặc rủ nạp tiền vào sàn tiền số.",
      steps: ["Chọn thẻ Ứng dụng APK hoặc Tiền số.", "Nhập thông tin ứng dụng hoặc lời mời bạn nhận được.", "Chỉ cài từ App Store hoặc Google Play."],
    },
    "do-thi": {
      find: "mạng lưới dòng tiền tài khoản lừa đảo merkle bloom ngân hàng",
      when: "Bạn muốn xem các tài khoản lừa đảo nối với nhau và tiền chạy qua đâu.",
      steps: ["Mở thẻ Mạng lưới tội phạm.", "Bấm vào một điểm để xem liên hệ của nó.", "Mở thẻ Dòng tiền để xem đường đi."],
    },
    "phap-ly-vn": {
      find: "luật đơn tố giác a05 công an tra soát ngân hàng nghị định điều khoản tố cáo",
      when: "Bạn đã bị lừa và cần đơn tố giác, hoặc muốn kiểm tra một văn bản dẫn luật có đúng không.",
      steps: ["Mở thẻ 2 để soạn đơn tố giác và thư tra soát.", "Điền thông tin vụ việc, tạo đơn rồi tải về.", "Nộp tại công an nơi bạn ở, kèm bằng chứng."],
    },
    "ho-so": {
      find: "tra cứu số điện thoại số tài khoản stk số lạ báo cáo a05 công an bằng chứng",
      when: "Bạn muốn biết một số điện thoại hay số tài khoản đã bị báo cáo chưa.",
      steps: ["Nhập số cần tra rồi bấm Tra cứu.", "Xem số đó có thật và đã bị báo cáo chưa.", "Mở thẻ Soạn hồ sơ tố giác nếu cần nộp công an."],
    },
    "hoc-vien": {
      find: "học luyện tập kịch bản chứng chỉ nhân viên đào tạo",
      when: "Bạn muốn luyện nhận ra lừa đảo, một mình hoặc cho cả công ty.",
      steps: ["Chọn lộ trình hợp với bạn.", "Trả lời từng tình huống và đọc giải thích.", "Học đủ thì nhận chứng chỉ số."],
    },
    dojo: {
      find: "học luyện phản xạ trắc nghiệm tình huống chơi",
      when: "Bạn có vài phút và muốn thử xem mình có bị lừa không.",
      steps: ["Đọc tình huống.", "Chọn lừa đảo hay bình thường.", "Đọc giải thích rồi sang câu tiếp."],
    },
    "bot-da-kenh": {
      find: "bot telegram zalo messenger sms brandname bts giả gia đình",
      when: "Bạn muốn kiểm tra tin nhắn ngay trong Zalo, Telegram, hoặc nhận SMS ngân hàng trông lạ.",
      steps: ["Chọn Zalo OA hoặc Telegram.", "Gõ tin nhắn đáng ngờ rồi bấm Gửi.", "Mở thẻ 4 nếu bạn nhận SMS ngân hàng trông lạ."],
    },
    "di-dong-sdk": {
      find: "điện thoại app mobile sos ngân hàng mẫu sdk tích hợp",
      when: "Bạn muốn xem bản dùng trên điện thoại, hoặc cách một ngân hàng gắn lớp chống lừa đảo.",
      steps: ["Chọn thẻ ứng dụng điện thoại hoặc ngân hàng mẫu.", "Bấm một ví dụ có sẵn.", "Bấm Mở rộng để xem toàn màn hình."],
    },
    "tuong-lua": {
      find: "prompt injection rò rỉ pii cccd llm jailbreak lệnh ngụy trang system prompt",
      when: "Bạn cần chặn prompt injection và che dữ liệu cá nhân trước khi gửi tới mô hình.",
      steps: ["Dán câu lệnh rồi bấm Kiểm tra câu lệnh.", "Mở thẻ Lệnh ngụy trang nếu nội dung bị mã hóa.", "Dùng thẻ Gia cố system prompt để vá lỗ hổng."],
    },
    rag: {
      find: "rag ảo giác tài liệu nguồn kiểm chứng số liệu bịa đầu độc",
      when: "AI trả lời dựa trên tài liệu nội bộ và bạn cần biết câu nào bịa.",
      steps: ["Dán câu trả lời của AI.", "Bấm Kiểm chứng để đối chiếu với nguồn.", "Mở thẻ Tài liệu bị sửa lén để kiểm tra kho."],
    },
    "agent-mcp": {
      find: "agent mcp công cụ lệnh phá dữ liệu sql tool",
      when: "AI agent của bạn được quyền chạy lệnh hoặc gọi công cụ.",
      steps: ["Nhập lệnh agent sắp chạy.", "Bấm Kiểm tra lệnh.", "Mở thẻ Công cụ MCP bị tráo và ghim bản sạch."],
    },
    "mcp-gateway": {
      find: "mcp gateway tool poisoning rug pull ssrf phê duyệt",
      when: "Bạn cho agent dùng máy chủ MCP và cần một cổng kiểm soát ở giữa.",
      steps: ["Lấy danh sách công cụ sạch để ghim chữ ký.", "Bấm một kiểu tấn công thử.", "Duyệt hoặc từ chối lệnh cần người xem."],
    },
    "du-lieu": {
      find: "dlp cccd số thẻ mật khẩu tài liệu mã hóa aes che dữ liệu rò rỉ",
      when: "Bạn sắp chia sẻ tài liệu có thể chứa CCCD, số thẻ hoặc mật khẩu.",
      steps: ["Dán hoặc chọn tài liệu.", "Bấm Quét tài liệu.", "Dùng thẻ Két mã hóa nếu vẫn cần gửi cho AI."],
    },
    "ma-nguon": {
      find: "code mã nguồn sast lỗ hổng multi agent đa tác tử",
      when: "Bạn dùng AI viết mã và muốn soi lỗ hổng trước khi gộp.",
      steps: ["Dán đoạn mã.", "Bấm Soi mã nguồn.", "Sửa theo từng dòng được chỉ ra."],
    },
    "chinh-sach": {
      find: "chính sách policy owasp bật tắt lớp bảo vệ tuân thủ",
      when: "Bạn cần bật, tắt lớp bảo vệ hoặc báo cáo mức phủ OWASP.",
      steps: ["Chọn lớp cần bật hoặc tắt.", "Bấm Áp dụng, có hiệu lực ngay.", "Mở thẻ Danh mục OWASP để xem mức phủ."],
    },
    "giam-sat": {
      find: "soc bản đồ sự kiện cảnh báo trực tiếp số liệu",
      when: "Bạn trực hệ thống và cần nhìn nhanh đang có gì xảy ra.",
      steps: ["Xem hàng số liệu đầu trang.", "Theo dõi luồng sự kiện.", "Mở Nhật ký khi cần bằng chứng."],
    },
    "ban-do-sandbox": {
      find: "bản đồ vệ tinh soc gps bts sandbox ngân hàng số copilot",
      when: "Bạn muốn thử kịch bản tấn công trên ngân hàng mẫu, hoặc xem điểm nóng trên bản đồ.",
      steps: ["Chọn thẻ ngân hàng số, copilot hoặc bản đồ.", "Bấm một kịch bản có sẵn.", "Xem lớp nào đã chặn."],
    },
    "soc-ops": {
      find: "soc siem kms sự cố playbook soar báo cáo 72 giờ",
      when: "Bạn xử lý sự cố và cần kịch bản phản ứng, truy vấn nhật ký hoặc biểu mẫu báo cáo.",
      steps: ["Mở thẻ Sự cố và chọn vụ việc.", "Chạy playbook phù hợp.", "Tải biểu mẫu báo cáo 72 giờ nếu có lộ dữ liệu."],
    },
    "red-team": {
      find: "red team tấn công thử nghiệm diễn tập pentest",
      when: "Bạn muốn biết lớp bảo vệ hiện tại chặn được những đòn nào.",
      steps: ["Bấm Chạy 15 đòn tấn công.", "Xem đòn nào lọt.", "Sang Chính sách động để bật thêm lớp."],
    },
    "nhat-ky": {
      find: "honeypot bẫy khóa giả nhật ký log audit băm",
      when: "Bạn muốn giăng bẫy kẻ tấn công, hoặc chứng minh nhật ký không bị sửa.",
      steps: ["Bấm Giăng bẫy để phát khóa giả.", "Mở thẻ Nhật ký chuỗi băm.", "Bấm Kiểm tra toàn bộ nhật ký."],
    },
    "taxii-exchange": {
      find: "taxii stix tình báo chỉ báo chia sẻ ngân hàng blocklist",
      when: "Bạn cần nhận hoặc chia sẻ danh sách tên miền, tài khoản xấu với đơn vị khác.",
      steps: ["Chọn bộ sưu tập cần xem.", "Gửi chỉ báo và chờ đơn vị khác xác nhận.", "Xuất tệp đúng định dạng tường lửa của bạn."],
    },
    "cong-api": {
      find: "api openapi tài liệu tích hợp lập trình endpoint",
      when: "Bạn là lập trình viên và muốn gọi dịch vụ này từ hệ thống của mình.",
      steps: ["Chọn AI Defense hoặc Anti-Scam.", "Mở một endpoint và bấm thử.", "Chép ví dụ vào mã của bạn."],
    },
  };

  /** [câu mô tả tình huống, việc làm ngay, các trang nên mở] */
  const SITUATIONS = {
    CITIZEN_SHIELD: [
      ["Tôi vừa bị lừa chuyển tiền", "Gọi ngân hàng của bạn ngay để xin giữ tiền, rồi soạn đơn tố giác.", ["tro-ly-ai", "phap-ly-vn"]],
      ["Có người gọi xưng công an, ngân hàng, shipper", "Không đọc OTP, không chuyển tiền. Cúp máy được thì cúp.", ["ghi-am-viec-lam", "cuoc-goi"]],
      ["Gọi video Google Meet, nghi người bên kia dùng mặt giả", "Nhờ họ quay mặt sang bên và đưa tay qua mặt. Mở thẻ 4 để AI soi cùng bạn.", ["ghi-am-viec-lam"]],
      ["Nhận tin nhắn hoặc đường link lạ", "Đừng bấm vào link. Chép nội dung rồi kiểm tra.", ["tin-nhan"]],
      ["Khách đưa ảnh chuyển khoản, hoặc mã QR lạ", "Chỉ giao hàng khi tiền đã vào tài khoản.", ["bien-lai", "pos-shield"]],
      ["Thấy tin tuyển dụng việc nhẹ lương cao", "Không đóng phí, không gửi ảnh CCCD, không đi xa một mình.", ["ghi-am-viec-lam"]],
      ["Sắp nhập mật khẩu, OTP hay CCCD", "Bật lớp hỏi lại bằng khuôn mặt hoặc mã PIN.", ["bao-ve-man-hinh"], ["btnPiiShield", "Bật khiên trên trang này"]],
      ["Sắp chuyển tiền cho người chưa quen", "Kiểm tra người nhận trước.", ["trustpay-ai", "ho-so"]],
      ["Bị rủ cài file .apk hoặc đầu tư tiền ảo", "Chưa cài, chưa nạp tiền.", ["apk-crypto"]],
      ["Muốn bảo vệ cha mẹ, ông bà", "Giữ lệnh chuyển lớn 30 giây, hoặc bật chữ to và đọc to.", ["giam-ho"], ["btnToggleSeniorMode", "Bật, tắt chế độ người cao tuổi"]],
      ["Muốn tập nhận ra lừa đảo", "Mỗi tình huống khoảng một phút.", ["dojo", "hoc-vien"]],
    ],
    ENTERPRISE_SOC: [
      ["Sợ prompt injection hoặc nhân viên dán dữ liệu khách vào AI", "Kiểm tra và che dữ liệu trước khi gửi mô hình.", ["tuong-lua", "du-lieu"]],
      ["AI trả lời sai nguồn hoặc bịa số liệu", "Đối chiếu câu trả lời với văn bản gốc.", ["rag"]],
      ["AI agent được chạy lệnh, gọi công cụ MCP", "Xem trước lệnh và ghim công cụ sạch.", ["agent-mcp", "mcp-gateway"]],
      ["Muốn thử tấn công hệ thống của mình", "Chạy đòn mẫu rồi xem đòn nào lọt.", ["red-team", "ban-do-sandbox"]],
      ["Đang có sự cố cần xử lý", "Xem sự kiện, chạy kịch bản phản ứng, giữ bằng chứng.", ["soc-ops", "giam-sat", "nhat-ky"]],
    ],
  };

  const fold = (text) => text.normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[đĐ]/g, "d").toLowerCase();
  const navButton = (page) => document.querySelector(`.nav [data-open-page="${page}"]`);
  const nameOf = (page) => navButton(page).textContent.trim();
  const matches = (page, query) => {
    const haystack = ` ${fold(`${nameOf(page)} ${FEATURES[page].find}`)}`;
    return fold(query).split(/\s+/).filter(Boolean).every((word) => haystack.includes(` ${word}`));
  };
  const el = (tag, className, ...children) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.append(...children);
    return node;
  };
  const button = (text, className, data = {}) => {
    const node = el("button", className, text);
    node.type = "button";
    Object.assign(node.dataset, data);
    return node;
  };

  // ------------------------------------------------------------------ Sidebar: mở đúng nhóm, tìm nhanh
  const folds = [...document.querySelectorAll(".nav-fold")];
  const navSearch = $("navSearch");
  let openBeforeSearch = null;

  function filterNav() {
    const query = navSearch.value.trim();
    if (query && !openBeforeSearch) openBeforeSearch = folds.map((f) => f.open);
    $("sidebar").classList.toggle("is-searching", Boolean(query));
    let total = 0;
    folds.forEach((group, i) => {
      const items = [...group.querySelectorAll(".nav-item")];
      let shown = 0;
      for (const item of items) {
        item.hidden = Boolean(query) && !matches(item.dataset.openPage, query);
        if (!item.hidden) shown += 1;
      }
      group.hidden = shown === 0;
      group.querySelector(".nav-count").textContent = shown;
      if (query) group.open = true;
      else if (openBeforeSearch) group.open = openBeforeSearch[i];
      total += shown;
    });
    if (!query) openBeforeSearch = null;
    $("navSearchEmpty").hidden = total > 0;
  }
  function closeMobileSidebar() {
    document.body.dataset.nav = "closed";
    const btnOpenNav = $("btnOpenNav");
    if (btnOpenNav) btnOpenNav.setAttribute("aria-expanded", "false");
    const btnMobAll = $("btnMobileNavAll");
    if (btnMobAll) btnMobAll.setAttribute("aria-expanded", "false");
  }

  navSearch.addEventListener("input", filterNav);
  navSearch.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      const firstMatch = document.querySelector(".nav-fold:not([hidden]) .nav-item:not([hidden])");
      if (firstMatch) {
        closeMobileSidebar();
        firstMatch.click();
      }
    }
    if (e.key === "Escape" && navSearch.value) {
      e.stopPropagation();
      navSearch.value = "";
      filterNav();
    }
  });

  function revealCurrent() {
    if (navSearch.value) {
      navSearch.value = "";
      filterNav();
    }
    const current = document.querySelector('.nav .nav-item[aria-current="page"]');
    if (!current) return;
    current.closest(".nav-fold").open = true;
    // Chỉ cuộn trong sidebar, không kéo cả trang.
    const side = $("sidebar");
    const top = current.offsetTop - side.offsetTop;
    if (side.scrollHeight > side.clientHeight && (top < side.scrollTop || top > side.scrollTop + side.clientHeight - 60)) side.scrollTop = top - 120;
  }
  document.addEventListener("tool:open", revealCurrent);

  // ------------------------------------------------------------------ Dòng gợi ý đầu mỗi trang
  const stepList = (page) => el("ol", "guide-mini", ...FEATURES[page].steps.map((step) => el("li", "", step)));
  for (const page of document.querySelectorAll(".page")) {
    const feature = FEATURES[page.dataset.page];
    if (!feature) continue;
    const summary = el("summary", "", "Khi nào dùng mục này");
    const hint = el("details", "page-hint", summary, el("p", "", feature.when), stepList(page.dataset.page));
    page.querySelector(".page-head").after(hint);
  }

  // ------------------------------------------------------------------ Hộp thoại hướng dẫn & iOS Mobile Fix
  const guide = $("userGuide");
  const tabs = [...guide.querySelectorAll('[role="tab"]')];
  let showOther = false;

  function injectMobileGuideStyles() {
    if (document.head.querySelector("style[data-user-guide-fix]")) return;
    const style = document.createElement("style");
    style.setAttribute("data-user-guide-fix", "1");
    style.textContent = [
      "@media (max-width: 900px) {",
      "  dialog#userGuide.guide {",
      "    position: fixed !important;",
      "    inset: auto 0 0 0 !important;",
      "    left: 0 !important;",
      "    right: 0 !important;",
      "    bottom: var(--guide-vv-bottom, 0px) !important;",
      "    top: auto !important;",
      "    width: 100vw !important;",
      "    max-width: 100vw !important;",
      "    height: var(--guide-vv-h, calc(100dvh - var(--safe-top, 54px) - 16px)) !important;",
      "    max-height: var(--guide-vv-h, calc(100dvh - var(--safe-top, 54px) - 16px)) !important;",
      "    margin: 0 !important;",
      "    overflow: hidden !important;",
      "    border-radius: 16px 16px 0 0 !important;",
      "    box-sizing: border-box !important;",
      "  }",
      "  dialog#userGuide.guide:not([open]) { display: none !important; }",
      "  dialog#userGuide.guide[open] { display: flex !important; flex-direction: column !important; }",
      "  dialog#userGuide.guide .guide-head,",
      "  dialog#userGuide.guide .guide-tabs { flex: 0 0 auto !important; }",
      "  dialog#userGuide.guide .guide-body {",
      "    flex: 1 1 auto !important;",
      "    min-height: 0 !important;",
      "    overflow-y: auto !important;",
      "    -webkit-overflow-scrolling: touch !important;",
      "    overscroll-behavior: contain !important;",
      "    padding-bottom: calc(28px + env(safe-area-inset-bottom, 0px)) !important;",
      "  }",
      "  dialog#userGuide.guide input { font-size: 16px !important; min-height: 44px !important; }",
      "}",
    ].join("\n");
    document.head.appendChild(style);
  }

  function syncGuideViewport() {
    if (!guide) return;
    if (window.innerWidth > 900) {
      guide.style.removeProperty("--guide-vv-h");
      guide.style.removeProperty("--guide-vv-bottom");
      return;
    }
    const vv = window.visualViewport;
    const vh = vv ? vv.height : window.innerHeight;
    const offsetBottom = vv ? Math.max(0, Math.round(window.innerHeight - (vv.height + vv.offsetTop))) : 0;
    const cap = Math.max(260, Math.floor(vh - 20));
    guide.style.setProperty("--guide-vv-h", `${cap}px`);
    guide.style.setProperty("--guide-vv-bottom", `${offsetBottom}px`);
  }

  injectMobileGuideStyles();
  window.addEventListener("resize", syncGuideViewport, { passive: true });
  window.addEventListener("orientationchange", syncGuideViewport, { passive: true });
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", syncGuideViewport, { passive: true });
    window.visualViewport.addEventListener("scroll", syncGuideViewport, { passive: true });
  }

  function selectTab(tab) {
    for (const t of tabs) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      $(t.getAttribute("aria-controls")).hidden = !on;
    }
    guide.querySelector(".guide-body").scrollTop = 0;
  }
  tabs.forEach((tab) => tab.addEventListener("click", () => selectTab(tab)));

  function situationList(persona) {
    const rows = SITUATIONS[persona].map(([title, advice, pages, extra]) => {
      const go = el("div", "actions", ...pages.map((page) => button(nameOf(page), "btn", { openPage: page })));
      if (extra) go.append(button(extra[1], "quiet-btn", { click: extra[0] }));
      return el("li", "", el("strong", "", title), el("p", "", advice), go);
    });
    return el("ul", "guide-list", ...rows);
  }
  const MODE_NAME = { CITIZEN_SHIELD: "người dân", ENTERPRISE_SOC: "doanh nghiệp" };
  function renderSituations() {
    const persona = document.body.dataset.persona;
    const other = persona === "CITIZEN_SHIELD" ? "ENTERPRISE_SOC" : "CITIZEN_SHIELD";
    const parts = [situationList(persona)];
    if (showOther) parts.push(el("h3", "", `Tình huống của ${MODE_NAME[other]}`), situationList(other));
    $("guideSituationList").replaceChildren(...parts);
    $("btnGuideOtherMode").setAttribute("aria-pressed", String(showOther));
    $("btnGuideOtherMode").textContent = `${showOther ? "Ẩn" : "Xem thêm"} tình huống của ${MODE_NAME[other]}`;
  }
  $("btnGuideOtherMode").addEventListener("click", () => {
    showOther = !showOther;
    renderSituations();
  });

  function renderFeatures() {
    const query = $("guideSearch").value.trim();
    const pages = [...document.querySelectorAll(".nav .nav-item")].map((b) => b.dataset.openPage).filter((page) => !query || matches(page, query));
    // Chế độ đang dùng lên trước.
    const mine = (page) => Number(navButton(page).closest(".nav").dataset.persona === document.body.dataset.persona);
    pages.sort((a, b) => mine(b) - mine(a));
    $("guideSearchEmpty").hidden = pages.length > 0;
    $("guideFeatureList").replaceChildren(
      el("ul", "guide-list", ...pages.map((page) =>
        el("li", "", el("strong", "", nameOf(page)), el("p", "", FEATURES[page].when), stepList(page), el("div", "actions", button("Mở tính năng này", "btn", { openPage: page }))),
      )),
    );
  }
  $("guideSearch").addEventListener("input", renderFeatures);
  $("guideSearch").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      const firstOpenBtn = $("guideFeatureList")?.querySelector("button[data-open-page]");
      if (firstOpenBtn) {
        firstOpenBtn.click();
        if (guide.open) guide.close();
      }
    } else if (e.key === "Escape" && $("guideSearch").value) {
      e.stopPropagation();
      e.preventDefault();
      $("guideSearch").value = "";
      renderFeatures();
    }
  });

  function openGuide() {
    showOther = false;
    $("guideSearch").value = "";
    renderSituations();
    renderFeatures();
    selectTab(tabs[0]);
    closeMobileSidebar();
    syncGuideViewport();
    if (!guide.open) guide.showModal();
    syncGuideViewport();
  }
  $("btnCloseUserGuide").addEventListener("click", () => guide.close());
  $("btnGuideToSituation").addEventListener("click", () => selectTab(tabs[0]));
  guide.addEventListener("click", (e) => {
    const mode = e.target.closest("[data-guide-mode]");
    if (mode) {
      window.ui.openPersona(mode.dataset.guideMode);
      renderSituations();
      renderFeatures();
      selectTab(tabs[0]);
      return;
    }
    // Bấm ra nền mờ, hoặc bấm nút dẫn đi nơi khác, thì đóng trước để trang kia nhận con trỏ.
    if (e.target === guide || e.target.closest("[data-open-page], [data-click], [data-install-trigger]")) guide.close();
  });

  // ------------------------------------------------------------------ Lời chào lần đầu
  const welcome = $("guideWelcome");
  const markSeen = () => {
    welcome.hidden = true;
    try {
      localStorage.setItem("ts_guide_seen", "1");
    } catch {
      // Trình duyệt chặn lưu trữ: lời chào sẽ hiện lại ở lần sau.
    }
  };
  try {
    welcome.hidden = localStorage.getItem("ts_guide_seen") === "1";
  } catch {
    welcome.hidden = false;
  }
  $("btnWelcomeDismiss").addEventListener("click", markSeen);
  for (const opener of document.querySelectorAll("[data-open-guide]")) {
    opener.addEventListener("click", () => {
      markSeen();
      openGuide();
    });
  }

  revealCurrent();
  window.ui.openGuide = openGuide;
})();
