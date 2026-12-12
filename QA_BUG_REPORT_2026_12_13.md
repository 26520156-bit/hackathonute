# Báo Cáo Kiểm Thử & Danh Sách Bug (Kèm Test Case)

- **URL kiểm thử**: `https://hackathonute.vercel.app/` (truy cập qua `#app-guardian` và kiểm tra lại từ đầu theo danh sách chức năng yêu cầu)
- **Ngày kiểm thử**: 13/12/2026
- **Phạm vi**: Chỉ kiểm thử và ghi nhận bug đối với các chức năng do người dùng chỉ định.

---

## 1. Tổng Quan Kết Quả

| Mức độ nghiêm trọng | Số lượng Bug | Mã Bug |
|---|---:|---|
| **Critical (Nghiêm trọng)** | 3 | BUG-01, BUG-07, BUG-23 |
| **High (Cao)** | 6 | BUG-02, BUG-03, BUG-04, BUG-05, BUG-08, BUG-19 |
| **Medium (Trung bình)** | 8 | BUG-06, BUG-09, BUG-10, BUG-12, BUG-15, BUG-16, BUG-17, BUG-18 |
| **Low (Thấp / UX / Nội dung)** | 7 | BUG-11, BUG-13, BUG-14, BUG-20, BUG-21, BUG-22, BUG-24 |
| **Tổng cộng** | **24** | BUG-01 → BUG-24 |

---

## 2. Bảng Trạng Thái Theo Chức Năng Kiểm Thử

| STT | Chức năng / Module | Kết quả chung | Bug ghi nhận |
|---|---|---|---|
| 1 | Canh màn hình, khuôn mặt và PIN (`bao-ve-man-hinh`) | **CÓ BUG** | BUG-01, BUG-02, BUG-03 *(Quét khuôn mặt ĐT + Liveness PASS)* |
| 2 | TrustPay AI (Nguyên bản) (`trustpay-ai`) | **CÓ BUG** | BUG-04 *(Mở tab mới hoạt động bình thường)* |
| 3 | Chống bill giả tại quầy — POS Shield (`pos-shield`) | **CÓ BUG** | BUG-05, BUG-06 *(Tạo đơn Enter, VietQR, giả lập IPN, QR dán đè, số âm PASS)* |
| 4 | Người giám hộ gia đình và XAI (`giam-ho`) | **CÓ BUG** | BUG-07, BUG-08 *(7 yếu tố XAI gồm > 800 km/h PASS)* |
| 5 | Email và web giả (`email-web`) | **CÓ BUG** | BUG-09, BUG-10, BUG-11 *(Phát hiện BEC `.pdf.exe` & HTML gửi OTP Telegram PASS)* |
| 6 | Mã độc APK và crypto (`apk-crypto`) | **CÓ BUG** | BUG-12, BUG-13, BUG-14 *(Phân tích `VNeID.apk` & chặn `approve(0xEvil, MAX_UINT256)` PASS)* |
| 7 | Đồ thị và mật mã (`do-thi`) | **CÓ BUG** | BUG-15, BUG-16, BUG-17, BUG-18 *(Cô lập cụm, Merkle sửa 1 bit báo giả mạo, Bloom PSI PASS)* |
| 8 | Pháp lý VN và đơn A05 (`phap-ly-vn`) | **CÓ BUG** | BUG-19 *(Trích dẫn Luật 91/2025/QH15, QĐ 2345, BLHS 174 & 290, validate & tải `.json` PASS)* |
| 9 | Tra cứu và hồ sơ A05 (`ho-so`) | **PASS (0 bug)** | Không có |
| 10 | Học viện 60 kịch bản (`hoc-vien`) | **CÓ BUG (nhẹ)** | BUG-20 *(Tìm kiếm, làm bài, cấp & xác thực Ed25519, sửa 1 chữ báo giả mạo PASS)* |
| 11 | Luyện phản xạ Dojo (`dojo`) | **CÓ BUG (nhẹ)** | BUG-21 *(Làm câu hỏi & chấm điểm PASS)* |
| 12 | Bot Telegram, Zalo và SMS giả (`bot-da-kenh`) | **CÓ BUG (nhẹ)** | BUG-22 *(Fake BTS SMS, Meta Messenger, Chat Zalo/Telegram bot PASS)* |
| 13 | App điện thoại và SDK ngân hàng (`di-dong-sdk`) | **CÓ BUG** | BUG-23, BUG-24 *(PWA 5 nút đáy, luồng 9.8tr + audit SHA-256, kịch bản 25tr C06 PASS)* |

---

## 3. Chi Tiết Các Bug & Test Case Tương Ứng

### Nhóm 1 & 2 — Màn hình, TrustPay, POS Shield và Người giám hộ

#### BUG-01 — Mất trạng thái Mã PIN giữa các request (`HTTP 404 PIN_NOT_CONFIGURED`) làm hỏng khóa brute-force và Quên PIN
- **Mã Test Case**: `TC-PIN-001`
- **Chức năng**: Canh màn hình, khuôn mặt và PIN (`bao-ve-man-hinh` — Tab 3: `3. Mã PIN & Khôi phục (Máy tính)`)
- **Mức độ**: Critical
- **Điều kiện tiên quyết**: Đã bấm `Cho phép (ALLOW)` và tạo Mã PIN `246810` thành công (`HTTP 200`, badge chuyển sang `Đã cài đặt (scrypt)`).
- **Dữ liệu đầu vào**:
  - Mã PIN đã tạo: `246810`
  - Mã PIN sai để thử: `111111`
  - Thông tin khôi phục mặc định (`Nguyễn Văn Mẫu`, `1998-05-15`, `0600000101`, `mau.demo@example.vn`, `Tiểu học Nguyễn Du`), PIN mới: `135790`
- **Các bước thực hiện**:
  1. Tại Tab 3, nhập `246810` và bấm `Lưu Mã PIN & Hồ sơ khôi phục (scrypt)`.
  2. Nhập PIN sai `111111` và bấm `Xác thực Mã PIN` 3 lần liên tiếp.
  3. Bấm `Quên mã PIN?`, giữ thông tin đã đăng ký, nhập PIN mới `135790` rồi bấm `Xác minh hồ sơ & Đặt lại Mã PIN`.
- **Kết quả mong đợi**:
  - Nhập sai lần 1, 2 trả về `HTTP 403` giảm số lần thử còn lại (`2`, `1`); lần 3 trả `HTTP 423 LOCKED` và khóa 5 phút.
  - Luồng `Quên mã PIN?` xác minh đúng thông tin đã đăng ký và đặt lại PIN thành công (`HTTP 200`).
- **Kết quả thực tế**:
  - Cả 3 lần gọi `POST /api/v1/guardian/pin/verify` đều trả về **`HTTP 404` (`PIN_NOT_CONFIGURED`)**: *"Máy tính này chưa cài đặt Mã PIN. Vui lòng vào Tab 3 để tạo Mã PIN 6 số trước."* Badge trạng thái tự quay lại `Chưa cài đặt`.
  - Khi bấm `Xác minh hồ sơ & Đặt lại Mã PIN`, `POST /api/v1/guardian/pin/recover` cũng trả về **`HTTP 404`**: *"Tài khoản chưa có hồ sơ Mã PIN để khôi phục."*
- **Trạng thái**: `FAIL`

---

#### BUG-02 — Hiển thị sai banner khóa `"Đã khóa chống dò PIN (404 · LOCKED)"` khi API trả 404
- **Mã Test Case**: `TC-PIN-002`
- **Chức năng**: Canh màn hình, khuôn mặt và PIN (`bao-ve-man-hinh` — Tab 3)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Đang ở Tab 3 (`3. Mã PIN & Khôi phục (Máy tính)`).
- **Các bước thực hiện**:
  1. Bấm nút `Thử nhập sai 3 lần (Khóa 5 phút)`.
  2. Quan sát network và thông báo hiển thị trên giao diện.
- **Kết quả mong đợi**: Hệ thống chỉ hiển thị trạng thái đã khóa khi backend xác nhận 3 lần `403` liên tiếp và trả về `HTTP 423 LOCKED` (khớp với trạng thái thực tế).
- **Kết quả thực tế**: 3 request `POST /api/v1/guardian/pin/verify` lần lượt trả `404`, `403 (attemptsRemaining: 2)`, `404`, nhưng UI lại ghép hiển thị mâu thuẫn: **`"Đã khóa chống dò PIN (404 · LOCKED)"`** đi kèm thông báo *"Máy tính này chưa cài đặt Mã PIN. Vui lòng vào Tab 3 để tạo Mã PIN 6 số trước."*
- **Trạng thái**: `FAIL`

---

#### BUG-03 — Quay màn hình (`getDisplayMedia`) không hoạt động và hiện `"Not supported"` sau khi bấm ALLOW
- **Mã Test Case**: `TC-SCR-001`
- **Chức năng**: Canh màn hình, khuôn mặt và PIN (`bao-ve-man-hinh` — Tab 1: `1. Cấp phép & Màn hình Live`)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Mở module `bao-ve-man-hinh` ở chế độ `Máy tính · Mã PIN`.
- **Các bước thực hiện**:
  1. Bấm `Cho phép (ALLOW)`.
  2. Quan sát khu vực Consent Token.
  3. Tại Tab 1, bấm nút `Bắt đầu quay màn hình (getDisplayMedia)`.
- **Kết quả mong đợi**: Không hiện chữ `"Not supported"` khó hiểu sau khi đã cấp `ALLOW (4/4 quyền)`; bấm `Bắt đầu quay màn hình (getDisplayMedia)` sẽ mở hộp thoại chọn màn hình hoặc hiển thị thông báo lỗi tiếng Việt rõ ràng trong khung quay màn hình nếu môi trường không hỗ trợ.
- **Kết quả thực tế**:
  - Ngay dưới Consent Token hiển thị chuỗi **`Not supported`**.
  - Bấm `Bắt đầu quay màn hình (getDisplayMedia)` không mở hộp thoại chọn màn hình, không có thông báo lỗi trong khung và trạng thái vẫn giữ im ở `"Đang dừng / Đã dừng quay màn hình an toàn"`.
- **Trạng thái**: `FAIL`

---

#### BUG-04 — Giao diện TrustPay AI nhúng trong iframe bị che khuất ~80% nội dung và tràn khung phải
- **Mã Test Case**: `TC-TP-001`
- **Chức năng**: TrustPay AI (Nguyên bản) (`trustpay-ai` — `#app-trustpay`)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Điều hướng tới mục `TrustPay AI` (`#app-trustpay`).
- **Các bước thực hiện**:
  1. Mở mục `TrustPay AI` chứa iframe `https://trustpay-ai-tau.vercel.app/?embed=1`.
  2. Kiểm tra khả năng hiển thị trọn vẹn của giao diện bên trong khung và kiểm tra nhãn nút mở tab riêng.
- **Kết quả mong đợi**: Giao diện `https://trustpay-ai-tau.vercel.app/` hiển thị trọn vẹn, vừa vặn trong khung iframe; nút mở sang tab riêng hoạt động bình thường.
- **Kết quả thực tế**: Thanh điều hướng trên cùng hiển thị, nhưng bên dưới thanh điều hướng có một khối chữ nhật tối màu lớn che khuất **~80% vùng nội dung/hero** và tràn ra khỏi mép phải iframe (chỉ lộ một dải hẹp bên trái `"< 120 ms Tốc độ soi AI"`). *(Lưu ý thêm: nút mở tab ngoài có nhãn là `Mở TrustPay AI toàn màn hình`, không phải `Mở rộng`; khi bấm mở sang tab riêng thì hiển thị đầy đủ bình thường.)*
- **Trạng thái**: `FAIL`

---

#### BUG-05 — API `/api/v1/pos/verify-receipt` trả `HTTP 404` khi bấm `"3. Khách đưa Bill giả chưa vào tiền"`
- **Mã Test Case**: `TC-POS-001`
- **Chức năng**: Chống bill giả tại quầy — POS Shield (`pos-shield` — `#app-pos`)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Đang ở Tab 1 (`1. Quầy Thu Ngân & Loa Báo Tiền`) của `pos-shield`.
- **Các bước thực hiện**:
  1. Bấm nút `3. Khách đưa Bill giả chưa vào tiền`.
  2. Theo dõi Network tab và kết quả hiển thị trên UI.
- **Kết quả mong đợi**: Backend tạo đơn và đối soát biên lai giả thành công (không lỗi `404`), sau đó hiển thị cảnh báo đỏ chặn bill giả.
- **Kết quả thực tế**: Request `POST /api/v1/pos/orders` tạo đơn `VS-POS-B1E7A2` thành công (`HTTP 201`), nhưng request tiếp theo `POST /api/v1/pos/verify-receipt` thất bại với **`HTTP 404`** (*"Không tìm thấy mã đơn VS-POS-B1E7A2."*). UI vẫn hiện banner đỏ `FAKE_BILL_BLOCKED` bất chấp lỗi `404` từ API.
- **Trạng thái**: `FAIL`

---

#### BUG-06 — Khu vực `"Nhật ký Loa Soundbox thời gian thực (SSE)"` không hiển thị log khi IPN tiền về thật
- **Mã Test Case**: `TC-POS-002`
- **Chức năng**: Chống bill giả tại quầy — POS Shield (`pos-shield` — Tab 1)
- **Mức độ**: Medium
- **Điều kiện tiên quyết**: `Loa đọc tiền: Bật` và `• Loa SSE đang nghe` đang hoạt động; đã có đơn hàng `PENDING` (ví dụ `75000` VNĐ, mã `VS-POS-B3BE20`).
- **Các bước thực hiện**:
  1. Bấm `1. Khách chuyển đúng tiền IPN`.
  2. Quan sát thẻ đơn hàng và khu vực `Nhật ký Loa Soundbox thời gian thực (SSE)` ở cuối trang.
- **Kết quả mong đợi**: Khi `POST /api/v1/pos/demo/simulate-ipn` trả `HTTP 200` (`VERIFIED_PAID`, kèm `speechText`), khu vực `Nhật ký Loa Soundbox thời gian thực (SSE)` ghi nhận và hiển thị dòng nhật ký phát loa tương ứng.
- **Kết quả thực tế**: Thẻ đơn hàng cập nhật `VERIFIED_PAID`, nhưng mục `Nhật ký Loa Soundbox thời gian thực (SSE)` vẫn **trống hoàn toàn**, không ghi nhận sự kiện SSE nào.
- **Trạng thái**: `FAIL`

---

#### BUG-07 — Phiên Cooling-Off biến mất ngay (`NOT_FOUND`), làm hỏng cả duyệt PIN đúng lẫn khóa 3 lần sai PIN
- **Mã Test Case**: `TC-GRD-001`
- **Chức năng**: Người giám hộ gia đình và XAI (`giam-ho` — Tab 1: `Giữ lệnh 30 giây`)
- **Mức độ**: Critical
- **Điều kiện tiên quyết**: Đang ở Tab `Giữ lệnh 30 giây` với STK mặc định `990000000101` và SĐT giám hộ `0600000101`.
- **Dữ liệu đầu vào**:
  - Mã PIN đúng (theo `demoPinHint`): `202699`
  - Mã PIN sai: `111111`
- **Các bước thực hiện**:
  1. Bấm `Giữ lệnh chuyển này` (`POST /api/scam/intel/guardian/challenge` -> `200`, `COOLING_OFF`).
  2. Trong vòng 2 giây, nhập đúng PIN `202699` và bấm `Duyệt lệnh`.
  3. Tạo phiên giữ lệnh mới khác, bấm `Trình diễn: nhập sai PIN, bấm 3 lần để thấy khóa 5 phút` 3 lần liên tiếp.
- **Kết quả mong đợi**:
  - Nhập đúng PIN `202699` phải duyệt lệnh thành công.
  - Nhập sai PIN 3 lần phải trả `INVALID_PIN` ở lần 1, 2 và kích hoạt khóa 5 phút ở lần 3.
- **Kết quả thực tế**:
  - Ngay sau khi tạo phiên giữ lệnh, bấm `Duyệt lệnh` với PIN đúng `202699` lập tức trả về `status: "NOT_FOUND"`, `ok: false` (*"Phiên Cooling-Off không tồn tại hoặc đã hết hạn (TTL 10 phút)."*).
  - Khi bấm `nhập sai PIN` 3 lần: lần 1 trả `INVALID_PIN` (`1/3 lần`), nhưng lần 2 và lần 3 đều trả `status: "NOT_FOUND"`, không thể kích hoạt khóa 5 phút.
- **Trạng thái**: `FAIL`

---

#### BUG-08 — Nút `"Khóa khẩn cấp 24 giờ"` không chặn được việc tạo lệnh giữ chuyển tiền mới trên cùng tài khoản
- **Mã Test Case**: `TC-GRD-002`
- **Chức năng**: Người giám hộ gia đình và XAI (`giam-ho` — Tab 1: `Giữ lệnh 30 giây`)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Đã có STK `990000000101` ở màn hình `Giữ lệnh 30 giây`.
- **Các bước thực hiện**:
  1. Bấm `Khóa khẩn cấp 24 giờ` -> API trả `PANIC_FROZEN_24H` (ví dụ mã `PANIC-MXKTQY6S`), banner đỏ thông báo đóng băng toàn bộ giao dịch trong 24h.
  2. Bấm `Giữ lệnh chuyển này` lần nữa cho chính STK `990000000101`.
- **Kết quả mong đợi**: Tài khoản đang bị `PANIC_FROZEN_24H` phải từ chối/chặn không cho tạo challenge chuyển tiền mới.
- **Kết quả thực tế**: `POST /api/scam/intel/guardian/challenge` vẫn trả về `HTTP 200` với `status: "COOLING_OFF"` như bình thường, không áp dụng trạng thái đóng băng 24h vừa kích hoạt.
- **Trạng thái**: `FAIL`

---

### Nhóm 3 — Kiểm tra chuyên sâu

#### BUG-09 — Thẻ kết quả tab `Email` (`#email`) giữ nguyên nền hồng/đỏ khi chuyển từ `BLOCK` sang `ALLOW`
- **Mã Test Case**: `TC-EML-001`
- **Chức năng**: Email và web giả (`email-web` — Tab `Email` `#email`)
- **Mức độ**: Medium
- **Các bước thực hiện**:
  1. Bấm `Giả giám đốc đòi đổi tài khoản` -> `Kiểm tra email` (ra kết quả `BLOCK`, `100/100`, thẻ nền hồng/đỏ).
  2. Xóa trắng các ô nhập, đổi `SPF` = `Đạt`, `DKIM` = `Đạt` và bấm `Kiểm tra email`.
- **Kết quả mong đợi**: Khi kết quả chuyển sang `ALLOW` (`0/100`), nền thẻ kết quả phải đổi sang màu xanh an toàn.
- **Kết quả thực tế**: Tiêu đề đổi sang màu xanh `"✓ Chưa thấy nguy hiểm"` (`0/100`), nhưng **nền thẻ kết quả vẫn giữ màu hồng/đỏ** của lần quét `BLOCK` trước đó.
- **Trạng thái**: `FAIL`

---

#### BUG-10 — Huy hiệu `.cwe-pill` bị cắt mép phải và gắn sai ngữ nghĩa cho dòng 4 ở tab `Mã nguồn trang web` (`#html`)
- **Mã Test Case**: `TC-HTM-001`
- **Chức năng**: Email và web giả (`email-web` — Tab `Mã nguồn trang web` `#html`)
- **Mức độ**: Medium
- **Các bước thực hiện**:
  1. Chọn mẫu `Trang ngân hàng giả gửi OTP về Telegram` và bấm `Kiểm tra trang web`.
  2. Quan sát khung code highlight `#domHighlightedView` tại dòng 4 và dòng 10.
- **Kết quả mong đợi**:
  - Huy hiệu CWE/phân loại không bị cắt khuất khỏi khung nhìn.
  - Dòng 4 (`<input name="smartotp"...>`) có nhãn phân biệt ô nhập dữ liệu nhạy cảm với dòng 10 (`fetch(...)` gửi dữ liệu ra ngoài).
- **Kết quả thực tế**:
  - Các dòng dài tràn ngang khiến `<span class="cwe-pill">gửi dữ liệu ra ngoài</span>` ở cuối dòng 4 và dòng 10 **bị cắt khuất khỏi khung nhìn bên phải** nếu không cuộn ngang.
  - Dòng 4 (`<input name="smartotp">`) bị gắn cùng nhãn `"gửi dữ liệu ra ngoài"` như dòng 10 (`fetch(...)`).
- **Trạng thái**: `FAIL`

---

#### BUG-11 — Tab `Mã nguồn trang web` (`#html`) không báo lỗi khi gửi ô HTML rỗng
- **Mã Test Case**: `TC-HTM-002`
- **Chức năng**: Email và web giả (`email-web` — Tab `Mã nguồn trang web` `#html`)
- **Mức độ**: Low
- **Các bước thực hiện**:
  1. Để trống ô `Mã nguồn HTML`.
  2. Bấm `Kiểm tra trang web`.
- **Kết quả mong đợi**: Hiển thị thông báo tiếng Việt nhắc người dùng nhập mã nguồn HTML.
- **Kết quả thực tế**: Không gửi request và không hiển thị bất kỳ thông báo lỗi/nhắc nhở nào trên UI.
- **Trạng thái**: `FAIL`

---

#### BUG-12 — Thẻ kết quả tab `Ứng dụng APK` (`#apk`) và `Tiền số` (`#crypto`) giữ nguyên nền hồng/đỏ khi chuyển `BLOCK` -> `ALLOW`
- **Mã Test Case**: `TC-APK-001`
- **Chức năng**: Mã độc APK và crypto (`apk-crypto` — `#apk` và `#crypto`)
- **Mức độ**: Medium
- **Các bước thực hiện**:
  1. Ở `#apk`: kiểm tra mẫu `VNeID_DinhDanhCap2_2026.apk` (`BLOCK`), sau đó xóa `Tên tệp`, `Tải từ đâu`, bỏ chọn cả 3 quyền và bấm `Kiểm tra ứng dụng` (`ALLOW`, `0/100`).
  2. Ở `#crypto`: kiểm tra `approve(0xEvil, MAX_UINT256)` (`BLOCK`), sau đó nhập `"Chuyển 10 USDT sang ví cá nhân để trả phí gas"` và bấm `Kiểm tra` (`ALLOW`, `0/100`).
- **Kết quả mong đợi**: Nền thẻ kết quả chuyển sang màu xanh lá tương ứng trạng thái `ALLOW`.
- **Kết quả thực tế**: Cả `#apk` và `#crypto` đều đổi tiêu đề thành xanh `"✓ Chưa thấy nguy hiểm"` (`0/100`) nhưng **nền thẻ vẫn giữ màu hồng/đỏ** của lần `BLOCK` trước.
- **Trạng thái**: `FAIL`

---

#### BUG-13 — Hiện tiêu đề mồ côi `"Nó chiếm điện thoại thế nào"` khi không có mối nguy & sai lệch số tầng (5 tầng thay vì 4) ở `#apk`
- **Mã Test Case**: `TC-APK-002`
- **Chức năng**: Mã độc APK và crypto (`apk-crypto` — Tab `Ứng dụng APK` `#apk`)
- **Mức độ**: Low
- **Các bước thực hiện**:
  1. Quét `VNeID_DinhDanhCap2_2026.apk` để xem số tầng chuỗi tấn công.
  2. Xóa toàn bộ thông tin, bỏ tick cả 3 quyền và bấm `Kiểm tra ứng dụng` (`killChainStages: []`).
- **Kết quả mong đợi**:
  - Khi `killChainStages` rỗng, ẩn tiêu đề `"Nó chiếm điện thoại thế nào"`.
  - Chuỗi tấn công khớp đặc tả 4 tầng (hoặc đánh số rõ ràng).
- **Kết quả thực tế**:
  - Khi `killChainStages: []`, tiêu đề `"Nó chiếm điện thoại thế nào"` vẫn hiển thị trơ trọi với phần danh sách rỗng bên dưới.
  - Khi quét `VNeID.apk`, UI hiển thị **5 tầng** chuỗi tấn công (và tiêu đề từng tầng không đánh số thứ tự) thay vì 4 tầng như yêu cầu kiểm thử.
- **Trạng thái**: `FAIL`

---

#### BUG-14 — Tab `Tiền số` (`#crypto`) im lặng không phản hồi khi bấm `"Kiểm tra"` với ô nhập rỗng
- **Mã Test Case**: `TC-CRP-001`
- **Chức năng**: Mã độc APK và crypto (`apk-crypto` — Tab `Tiền số` `#crypto`)
- **Mức độ**: Low
- **Các bước thực hiện**: Để trống ô nhập liệu ở `#crypto` và bấm `Kiểm tra`.
- **Kết quả mong đợi**: Hiển thị thông báo nhắc người dùng nhập nội dung/lệnh giao dịch cần kiểm tra.
- **Kết quả thực tế**: Không gọi API và không hiện thông báo phản hồi nào.
- **Trạng thái**: `FAIL`

---

#### BUG-15 — Rò rỉ banner `"Đã cô lập..."` giữa các chiến dịch khác nhau ở `#graph`
- **Mã Test Case**: `TC-GRP-001`
- **Chức năng**: Đồ thị và mật mã (`do-thi` — Tab `Mạng lưới tội phạm` `#graph`)
- **Mức độ**: Medium
- **Các bước thực hiện**:
  1. Tại Chiến dịch 1 (`Chiến dịch Giả Công an & Mã độc VNeID.apk`), bấm `Cô lập cả nhóm`.
  2. Chọn chuyển sang Chiến dịch 5 (`Cụm Rửa tiền Chia nhỏ Lệnh < 10tr (Né QĐ 2345)`).
- **Kết quả mong đợi**: Khi chuyển sang chiến dịch chưa bị cô lập, banner xác nhận cô lập của Chiến dịch 1 phải được ẩn/reset.
- **Kết quả thực tế**: Banner `"Đã cô lập toàn bộ cụm mule 'Chiến dịch Giả Công an & Mã độc VNeID.apk'..."` vẫn hiển thị phía trên đồ thị của Chiến dịch 5 dù Chiến dịch 5 chưa bị cô lập (nút `Cô lập cả nhóm` vẫn đang bật).
- **Trạng thái**: `FAIL`

---

#### BUG-16 — Nền khung kết quả bị trễ 1 nhịp / giữ màu sai ở `#merkle` và `#flow`
- **Mã Test Case**: `TC-MRK-001`
- **Chức năng**: Đồ thị và mật mã (`do-thi` — Tab `Cây chứng cứ` `#merkle` và Tab `Dòng tiền` `#flow`)
- **Mức độ**: Medium
- **Các bước thực hiện**:
  1. Vào `#merkle`, bấm `Hồ sơ biên lai` (trạng thái xanh `Còn nguyên`).
  2. Bấm `Thử sửa lén 1 bit` **lần thứ nhất**.
  3. Quan sát nền khung kết quả bên phải (và kiểm tra tương tự ở `#flow` khi chuyển `ALLOW` -> `BLOCK`).
- **Kết quả mong đợi**: Ngay lần bấm đầu tiên vào `Thử sửa lén 1 bit`, khung kết quả chuyển sang nền hồng/đỏ đồng bộ với cảnh báo `"Đã bị sửa"`.
- **Kết quả thực tế**: Ở lần bấm thứ nhất vào `Thử sửa lén 1 bit`, tiêu đề chuyển đỏ `"Đã bị sửa"` nhưng **nền khung kết quả vẫn màu xanh nhạt** (chỉ chuyển sang màu hồng ở lần bấm thứ hai). Tương tự ở `#flow`, chuyển từ `ALLOW` sang `BLOCK` giữ nền xanh nhạt sau tiêu đề đỏ `"Giống rửa tiền"`.
- **Trạng thái**: `FAIL`

---

#### BUG-17 — Nhãn cạnh SVG (edge labels) đè lên nhãn nút (node labels) trên đồ thị `#graph` và `#flow`
- **Mã Test Case**: `TC-GRP-002`
- **Chức năng**: Đồ thị và mật mã (`do-thi` — `#graph`, `#flow`)
- **Mức độ**: Medium
- **Các bước thực hiện**: Mở Chiến dịch 1 và Chiến dịch 5 tại `#graph`, hoặc mẫu `Dòng tiền rửa tiền` tại `#flow`.
- **Kết quả mong đợi**: Nhãn cạnh và nhãn nút trên đồ thị SVG tách biệt, dễ đọc, không đè chữ lên nhau.
- **Kết quả thực tế**: Nhãn `"Chứa mã độc"` đè lên `"vneid-capdo2.top"` (Chiến dịch 1), `"SPLIT_9.8M_TX"` / `"SPLIT_9.9M_TX"` đè lên nhãn tài khoản (Chiến dịch 5), và nhãn cạnh trên `#flow` đè lên `"Mule B (Pass-Through 112s)"`.
- **Trạng thái**: `FAIL`

---

#### BUG-18 — Bloom PSI (`#bloom`) vẫn gửi truy vấn và trả `BLOCK` cho `99*******101` khi ô tài khoản rỗng/khoảng trắng
- **Mã Test Case**: `TC-BLM-001`
- **Chức năng**: Đồ thị và mật mã (`do-thi` — Tab `Đối chiếu ngân hàng` `#bloom`)
- **Mức độ**: Medium
- **Dữ liệu đầu vào**: `""` hoặc `"   "`
- **Các bước thực hiện**:
  1. Xóa trắng ô nhập số tài khoản (hoặc nhập khoảng trắng `"   "`).
  2. Bấm `Hỏi các ngân hàng`.
- **Kết quả mong đợi**: Báo lỗi yêu cầu nhập số tài khoản hợp lệ, không gửi truy vấn hoặc tự thay thế bằng dữ liệu mẫu.
- **Kết quả thực tế**: Vẫn gửi `POST /api/scam/crypto/bloom-psi` (`HTTP 200`) và trả về **`verdict: "BLOCK"` cho tài khoản mặc định `99*******101`** (kèm 3 ngân hàng cảnh báo), gây hiểu nhầm cho người dùng.
- **Trạng thái**: `FAIL`

---

### Nhóm 4 — Báo cáo pháp lý, học phòng vệ và kênh khác

#### BUG-19 — Nút `"Xác minh chữ ký Ed25519"` trên đơn tố giác A05 trả lỗi `HTTP 404` và im lặng trên UI
- **Mã Test Case**: `TC-LGL-001`
- **Chức năng**: Pháp lý VN và đơn A05 (`phap-ly-vn` — `#app-legal`, Tab 2)
- **Mức độ**: High
- **Điều kiện tiên quyết**: Đã nhập đủ thông tin hợp lệ và tạo xong Đơn tố giác A05 (`POST /api/v1/legal/generate-denunciation` -> `HTTP 201`, ví dụ mã `TOGIAC-5D61C0A01E71`).
- **Các bước thực hiện**:
  1. Tạo đơn tố giác A05 thành công.
  2. Bấm nút `Xác minh chữ ký Ed25519`.
- **Kết quả mong đợi**: Hệ thống xác thực chữ ký Ed25519 của hồ sơ vừa tạo (`HTTP 200`) và hiển thị banner xác nhận chữ ký hợp lệ trên UI.
- **Kết quả thực tế**: Request `GET /api/v1/legal/dossiers/TOGIAC-5D61C0A01E71/verify` trả về **`HTTP 404`** (dữ liệu hồ sơ lưu trên bộ nhớ tạm bị mất giữa các serverless instance) và giao diện không hiển thị bất kỳ thông báo kết quả xác minh nào.
- **Trạng thái**: `FAIL`

---

#### BUG-20 — Số đếm trên tiêu đề danh sách tình huống Học viện không cập nhật khi lọc tìm kiếm
- **Mã Test Case**: `TC-ACA-001`
- **Chức năng**: Học viện 60 kịch bản (`hoc-vien` — `#app-academy`)
- **Mức độ**: Low
- **Dữ liệu đầu vào**: Từ khóa tìm kiếm `"VNeID"`
- **Các bước thực hiện**:
  1. Gõ `"VNeID"` vào ô `"Tìm tình huống (VD: VNeID, BEC, MCP, Bill giả)..."` rồi ấn `Enter`.
  2. Quan sát danh sách tình huống và số lượng hiển thị ở tiêu đề danh sách.
- **Kết quả mong đợi**: Danh sách lọc còn 1 tình huống (`CIT-01`) và tiêu đề cập nhật thành `"Danh sách tình huống (1)"`.
- **Kết quả thực tế**: Danh sách lọc đúng còn 1 mục (`CIT-01`), nhưng tiêu đề vẫn giữ nguyên **`"Danh sách tình huống (20)"`**.
- **Trạng thái**: `FAIL`

---

#### BUG-21 — Lỗi định dạng chữ viết không đồng nhất ở phản hồi Dojo Câu 3
- **Mã Test Case**: `TC-DOJ-001`
- **Chức năng**: Luyện phản xạ Dojo (`dojo` — `#dojo`)
- **Mức độ**: Low
- **Các bước thực hiện**: Làm tới Câu 3 trong bộ câu hỏi phản xạ Dojo và xem nội dung giải thích sau khi chọn đáp án.
- **Kết quả mong đợi**: Thuật ngữ tiếng Anh viết chuẩn thống nhất (ví dụ `"pig-butchering"` hoặc `"Pig-Butchering"`).
- **Kết quả thực tế**: Nội dung giải thích hiển thị chuỗi bị viết hoa lệch chuẩn: **`"Lừa đảo pig-BUTCHERING."`**.
- **Trạng thái**: `FAIL`

---

#### BUG-22 — Lỗi nền `HTTP 400` ở endpoint `/api/bot/family/join` khi mở module Bot đa kênh
- **Mã Test Case**: `TC-BOT-001`
- **Chức năng**: Bot Telegram, Zalo và SMS giả (`bot-da-kenh` — `#app-bot`)
- **Mức độ**: Low
- **Các bước thực hiện**:
  1. Điều hướng vào `#app-bot` (Tab 1 `1. Vòng Tay Gia Đình` tải tự động).
  2. Kiểm tra danh sách Network requests thất bại.
- **Kết quả mong đợi**: Trang khởi tạo sạch sẽ, không phát sinh request lỗi `4xx/5xx`.
- **Kết quả thực tế**: Khi mở `#app-bot`, request `POST /api/bot/family/join` bị ghi nhận trả về **`HTTP 400`** trên nền. *(Các chức năng Fake BTS SMS, Meta Messenger và Chat bot Zalo/Telegram đều hoạt động `PASS`.)*
- **Trạng thái**: `FAIL`

---

#### BUG-23 — Lớp phủ modal lá chắn (`div.shield-scroll`) che khuất nút `"Thử sửa giả mạo Token (Tamper Test)"`, không thực hiện được kịch bản Tamper Test trước khi bấm `"Vẫn tiếp tục"`
- **Mã Test Case**: `TC-SDK-001`
- **Chức năng**: App điện thoại và SDK ngân hàng (`di-dong-sdk` — Tab `Ngân Hàng Mẫu Gắn SDK`)
- **Mức độ**: Critical
- **Điều kiện tiên quyết**: Đang ở Tab `Ngân Hàng Mẫu Gắn SDK` (`#app-sdk`).
- **Các bước thực hiện**:
  1. Bấm `Xác nhận chuyển 9.800.000đ` -> Lá chắn đỏ đếm ngược `15s` hiện ra.
  2. Trước khi bấm `Vẫn tiếp tục`, thử bấm nút `🧪 Thử sửa giả mạo Token (Tamper Test)` ở cột bên phải để sửa giả mạo token, sau đó bấm `Vẫn tiếp tục`.
- **Kết quả mong đợi**: Người dùng có thể bấm `Thử sửa giả mạo Token (Tamper Test)` trong lúc lá chắn đang mở, sau đó bấm `Vẫn tiếp tục` và Core Banking từ chối ngay lập tức với cảnh báo đỏ.
- **Kết quả thực tế**: Khi lá chắn đỏ đang mở, phần tử overlay **`div.shield-scroll`** phủ toàn bộ chiều ngang iframe (che trùm cả cột điện thoại bên trái lẫn bảng Token SHA-256 bên phải), dẫn đến nút `🧪 Thử sửa giả mạo Token (Tamper Test)` **bị che khuất hoàn toàn và không thể click được** (`ELEMENT_OCCLUDED: div.shield-scroll`). Nếu bấm `Hủy giao dịch an toàn` để đóng modal thì mới bấm được nút Tamper Test, nhưng lúc đó không còn nút `Vẫn tiếp tục` để test luồng Core Banking từ chối khi bấm tiếp tục.
- **Trạng thái**: `FAIL`

---

#### BUG-24 — Ô nhập nội dung tin nhắn ở mục `Kiểm tra Shipper COD` trong Mobile Super-App PWA không hỗ trợ phím `Enter` để gửi
- **Mã Test Case**: `TC-PWA-001`
- **Chức năng**: App điện thoại và SDK ngân hàng (`di-dong-sdk` — Tab `Mobile Super-App PWA` -> nút đáy `🔬 Bill Lab`)
- **Mức độ**: Low
- **Các bước thực hiện**:
  1. Mở Tab `Mobile Super-App PWA`, chạm nút đáy `Bill Lab`.
  2. Cuộn xuống mục `Kiểm Tra Shipper COD & Mã Vận Đơn TMĐT VN`, nhập nội dung vào ô textarea tin nhắn rồi nhấn phím `Enter`.
- **Kết quả mong đợi**: Nhấn `Enter` kích hoạt kiểm tra (hoặc nhất quán với ô mã vận đơn bên trên và nút `Teencode`).
- **Kết quả thực tế**: Nhấn `Enter` trong ô textarea tin nhắn COD chỉ xuống dòng, không kích hoạt gửi kiểm tra (chỉ hoạt động khi nhấn `Enter` tại ô mã vận đơn hoặc bấm nút `Kiểm Tra An Toàn COD / TMĐT`).
- **Trạng thái**: `FAIL`

---

## 4. Ghi Chú Tổng Hợp Nguyên Nhân Kỹ Thuật (Quan Sát Từ Network & UI)

1. **Mất trạng thái in-memory trên Vercel Serverless Functions** *(BUG-01, BUG-05, BUG-07, BUG-19)*: Các API lưu trạng thái tạm trong bộ nhớ process (PIN scrypt, đơn POS mới tạo, phiên Guardian Cooling-Off, hồ sơ A05 mới ký) thường xuyên trả `404` / `NOT_FOUND` ở request ngay kế tiếp do chạy qua các serverless instance khác nhau.
2. **State & CSS thẻ kết quả không reset đồng bộ** *(BUG-09, BUG-12, BUG-15, BUG-16)*: Màu nền thẻ kết quả ở nhóm 3 (`#email`, `#apk`, `#crypto`, `#flow`, `#merkle`) và banner cô lập ở `#graph` không reset đúng ngay lần chuyển trạng thái đầu tiên.
3. **Modal overlay chặn tương tác panel phụ** *(BUG-23)*: `div.shield-scroll` ở `Ngân Hàng Mẫu Gắn SDK` phủ kín toàn khung khiến nút `Tamper Test` ở cột phải không thao tác được khi lá chắn đang mở.
